#![cfg(target_os = "linux")]
#[path = "common/audit.rs"]
mod audit;
#[path = "common/types.rs"]
mod types;


use ad_export::audit::Audit;
use ad_export::collect::{Collected, SearchCounts};
use ad_export::credential::settings_sops;
use ad_export::directory::Deadlines;
use ad_export::error::{CredentialError, WriteError};
use ad_export::isolate::Isolation;
use ad_export::outcome::{all_failures, Bound, ConnectOutcome, SearchOutcome};
use ad_export::round::{
    connect_class, credential_failure, deadlines_of, note_failure, note_success, real_search, real_secret, real_write, run_round, search_class,
    write_failure, Context, Failure, Round, RoundSteps, Summary, CLASS_CREDENTIAL,
};
use ad_export::settings::{parse_ad_export_settings, AdExportSettings, TenantEntry};
use ad_export::types::Classes;
use ad_export::write::write_snapshot;
use ad_posture::limits::Limits;
use audit::audited;
use core_config::sops::{placeholder_error, SopsFailure};
use core_config::sops_run::SopsRun;
use rustix::process::geteuid;
use secrecy::{ExposeSecret, SecretString};
use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::Duration;
use tempfile::TempDir;
use time::OffsetDateTime;
use tracing::Dispatch;
use types::TestResult;


const THREE: usize = 3;


const TWO: usize = 2;


const ENTRIES: u64 = 7;


const PAGES: u64 = 8;


const REFERENCES: u64 = 9;


const NULLS: u64 = 4;


const ELAPSED_MILLIS: u64 = 1_500;


const ONE_PAST: u64 = 5;


const LOG_MARKER_PASSWORD: &str = "MARKERPASSWORD";


const PAGE_SECONDS: u64 = 30;


const SMALL_DEADLINE: u64 = 20;


const TINY_DEADLINE: u64 = 5;


const BIG_DEADLINE: u64 = 600;


const TEN: u64 = 10;


const REPEATS: usize = 5;


static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(tracing_subscriber::fmt().with_writer(io::sink).finish()));


#[derive(Clone)]
struct Capture(Arc<Mutex<Vec<u8>>>);


impl Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


fn captured<Output>(action: impl FnOnce() -> Output) -> (Output, String) {
    LazyLock::force(&ANCHOR);
    let store = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&store);
    let dispatch = Dispatch::new(
        tracing_subscriber::fmt()
            .with_writer(move || Capture(Arc::clone(&sink)))
            .with_ansi(false)
            .with_max_level(tracing::Level::TRACE)
            .finish(),
    );
    let output = tracing::dispatcher::with_default(&dispatch, action);
    let text = String::from_utf8_lossy(&store.lock().unwrap_or_else(PoisonError::into_inner)).into_owned();
    (output, text)
}


struct Lab {
    root: TempDir,
    settings: AdExportSettings,
    file: String,
}


fn lab_with(tenants: usize, deadline: u64) -> Result<Lab, Box<dyn std::error::Error>> {
    let root = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let entries: String = (0..tenants)
        .map(|index| {
            let directory = root.path().join(format!("d{index}"));
            format!(
                "  - name: 't{index}'\n    snapshot_file: '{}/t{index}.json'\n    ldaps_url: 'ldaps://dc{index}.example'\n    bind_dn: 'CN=svc'\n    base_dn: 'DC=t{index}'\n    ca_file: '/etc/ca.pem'\n    bind_password: 'sops:ad.enc.yaml#bind.password'\n",
                directory.display()
            )
        })
        .collect();
    (0..tenants).try_for_each(|index| fs::create_dir(root.path().join(format!("d{index}"))))?;
    let file = root.path().join("settings.yaml").display().to_string();
    let text = format!(
        "audit_file: '/var/log/a.log'\nsecrets_dir: '/etc/secrets'\nage_key_file: '/etc/age.key'\ninterval_seconds: 3600\ndeadline_seconds: {deadline}\ntenants:\n{entries}"
    );
    let settings = parse_ad_export_settings(&text, &file)?;
    Ok(Lab { root, settings, file })
}


fn lab(tenants: usize) -> Result<Lab, Box<dyn std::error::Error>> {
    lab_with(tenants, SMALL_DEADLINE)
}


fn snapshot_path(lab: &Lab, index: usize) -> std::path::PathBuf {
    lab.root.path().join(format!("d{index}")).join(format!("t{index}.json"))
}


fn entry_of(name: &str) -> Vec<u8> {
    format!("{{\"dn\":\"{name}\"}}").into_bytes()
}


fn collected_for(entry: &TenantEntry) -> Collected {
    Collected {
        entries: vec![entry_of(&entry.name)],
        counts: SearchCounts {
            entries: 1,
            pages: 1,
            ..SearchCounts::default()
        },
    }
}


fn password_of(entry: &TenantEntry) -> SecretString {
    SecretString::from(format!("pw-{}", entry.name))
}


fn sops_error() -> CredentialError {
    CredentialError::Sops(placeholder_error(SopsFailure::Grammar))
}


struct Calls {
    secret: AtomicUsize,
    search: AtomicUsize,
    write: AtomicUsize,
}


fn calls() -> Calls {
    Calls {
        secret: AtomicUsize::new(0),
        search: AtomicUsize::new(0),
        write: AtomicUsize::new(0),
    }
}


fn run_with(lab: &Lab, steps: &RoundSteps, stop: &dyn Fn() -> bool, classes: &mut Classes) -> Summary {
    audited(io::sink(), |audit| run_audited(lab, steps, stop, classes, audit)).0
}


fn run_audited(lab: &Lab, steps: &RoundSteps, stop: &dyn Fn() -> bool, classes: &mut Classes, audit: &Audit) -> Summary {
    let round = Round {
        settings: &lab.settings,
        settings_file: Path::new(&lab.file),
        euid: geteuid().as_raw(),
        steps,
        context: &context_of(lab),
        stop,
        audit,
    };
    run_round(&round, classes)
}


fn context_of(lab: &Lab) -> Context {
    Context {
        isolation: Isolation {
            prlimit: "/nonexistent/prlimit".into(),
            program: "/nonexistent/program".into(),
        },
        sops: settings_sops(&lab.settings, Arc::new(AtomicUsize::new(0))),
        run: SopsRun {
            program: "/nonexistent/sops".into(),
            home: "/nonexistent".into(),
            deadline: Duration::from_secs(1),
        },
    }
}


fn never() -> bool {
    false
}


#[test]
fn each_tenant_is_written_under_its_own_path_with_one_secret_resolution_each() -> TestResult {
    let lab = lab(THREE)?;
    let counts = calls();
    let secret = |_context: &Context, entry: &TenantEntry| {
        counts.secret.fetch_add(1, Ordering::SeqCst);
        Ok(password_of(entry))
    };
    let search = |_context: &Context, entry: &TenantEntry, password: &SecretString, deadlines: &Deadlines, limits: &Limits, page: Duration| {
        counts.search.fetch_add(1, Ordering::SeqCst);
        assert_eq!(password.expose_secret(), format!("pw-{}", entry.name));
        assert_eq!(*deadlines, deadlines_of(&lab.settings));
        assert_eq!(*limits, Limits::default());
        assert_eq!(page, Duration::from_secs(PAGE_SECONDS.min(SMALL_DEADLINE)));
        Ok(collected_for(entry))
    };
    let write = |_context: &Context, collected: &Collected, target: &ad_export::target::Target| {
        counts.write.fetch_add(1, Ordering::SeqCst);
        write_snapshot(collected, OffsetDateTime::now_utc(), target)
    };
    let steps = RoundSteps {
        secret: &secret,
        search: &search,
        write: &write,
    };
    let mut classes = Classes::new();
    let summary = run_with(&lab, &steps, &never, &mut classes);
    assert_eq!(
        summary,
        Summary {
            written: THREE,
            failed: 0,
            skipped: 0
        }
    );
    assert_eq!(counts.secret.load(Ordering::SeqCst), THREE);
    assert_eq!(counts.search.load(Ordering::SeqCst), THREE);
    (0..THREE).try_for_each(|index| -> TestResult {
        let text = fs::read_to_string(snapshot_path(&lab, index))?;
        assert!(text.contains(&format!("\"dn\":\"t{index}\"")));
        (0..THREE)
            .filter(|other| *other != index)
            .for_each(|other| assert!(!text.contains(&format!("\"dn\":\"t{other}\""))));
        Ok(())
    })
}


#[test]
fn a_failing_tenant_is_logged_by_name_and_the_others_run_and_its_old_file_stays() -> TestResult {
    let lab = lab(THREE)?;
    fs::write(snapshot_path(&lab, 1), b"OLD BYTES")?;
    let counts = calls();
    let secret = |_context: &Context, entry: &TenantEntry| Ok(password_of(entry));
    let search = |_context: &Context, entry: &TenantEntry, _password: &SecretString, _: &Deadlines, _: &Limits, _: Duration| {
        counts.search.fetch_add(1, Ordering::SeqCst);
        if entry.name == "t1" {
            Err(SearchOutcome::Connect(ConnectOutcome::Refused))
        } else {
            Ok(collected_for(entry))
        }
    };
    let write = |_context: &Context, collected: &Collected, target: &ad_export::target::Target| {
        counts.write.fetch_add(1, Ordering::SeqCst);
        write_snapshot(collected, OffsetDateTime::now_utc(), target)
    };
    let steps = RoundSteps {
        secret: &secret,
        search: &search,
        write: &write,
    };
    let mut classes = Classes::new();
    let (summary, log) = captured(|| run_with(&lab, &steps, &never, &mut classes));
    assert_eq!((summary.written, summary.failed), (TWO, 1));
    assert_eq!(counts.write.load(Ordering::SeqCst), TWO);
    assert_eq!(fs::read(snapshot_path(&lab, 1))?, b"OLD BYTES");
    assert!(fs::read_to_string(snapshot_path(&lab, 0))?.contains("t0"));
    assert!(fs::read_to_string(snapshot_path(&lab, TWO))?.contains("t2"));
    assert!(log.contains("tenant=\"t1\"") || log.contains("tenant=t1"));
    assert!(log.contains("refused"));
    assert_eq!(classes.get(&1), Some(&"refused"));
    Ok(())
}


#[test]
fn a_credential_failure_skips_the_search_and_the_write_of_that_tenant_only() -> TestResult {
    let lab = lab(THREE)?;
    let counts = calls();
    let secret = |_context: &Context, entry: &TenantEntry| {
        counts.secret.fetch_add(1, Ordering::SeqCst);
        if entry.name == "t1" {
            Err(sops_error())
        } else {
            Ok(password_of(entry))
        }
    };
    let search = |_context: &Context, entry: &TenantEntry, _password: &SecretString, _: &Deadlines, _: &Limits, _: Duration| {
        counts.search.fetch_add(1, Ordering::SeqCst);
        assert_ne!(entry.name, "t1");
        Ok(collected_for(entry))
    };
    let write = |_context: &Context, collected: &Collected, target: &ad_export::target::Target| {
        counts.write.fetch_add(1, Ordering::SeqCst);
        write_snapshot(collected, OffsetDateTime::now_utc(), target)
    };
    let steps = RoundSteps {
        secret: &secret,
        search: &search,
        write: &write,
    };
    let mut classes = Classes::new();
    let summary = run_with(&lab, &steps, &never, &mut classes);
    assert_eq!((summary.written, summary.failed), (TWO, 1));
    assert_eq!(counts.secret.load(Ordering::SeqCst), THREE);
    assert_eq!(counts.search.load(Ordering::SeqCst), TWO);
    assert_eq!(counts.write.load(Ordering::SeqCst), TWO);
    assert_eq!(classes.get(&1), Some(&CLASS_CREDENTIAL));
    assert!(!snapshot_path(&lab, 1).exists());
    Ok(())
}


#[test]
fn a_failed_target_is_skipped_before_its_secret_is_resolved() -> TestResult {
    let lab = lab(THREE)?;
    fs::remove_dir(lab.root.path().join("d1"))?;
    let counts = calls();
    let secret = |_context: &Context, entry: &TenantEntry| {
        counts.secret.fetch_add(1, Ordering::SeqCst);
        assert_ne!(entry.name, "t1");
        Ok(password_of(entry))
    };
    let search = |_context: &Context, entry: &TenantEntry, _password: &SecretString, _: &Deadlines, _: &Limits, _: Duration| Ok(collected_for(entry));
    let write =
        |_context: &Context, collected: &Collected, target: &ad_export::target::Target| write_snapshot(collected, OffsetDateTime::now_utc(), target);
    let steps = RoundSteps {
        secret: &secret,
        search: &search,
        write: &write,
    };
    let mut classes = Classes::new();
    let summary = run_with(&lab, &steps, &never, &mut classes);
    assert_eq!((summary.written, summary.failed), (TWO, 1));
    assert_eq!(counts.secret.load(Ordering::SeqCst), TWO);
    assert!(classes.contains_key(&1));
    Ok(())
}


#[test]
fn a_stop_during_tenant_one_of_three_skips_the_other_two() -> TestResult {
    let lab = lab(THREE)?;
    let counts = calls();
    let secret = |_context: &Context, entry: &TenantEntry| {
        counts.secret.fetch_add(1, Ordering::SeqCst);
        Ok(password_of(entry))
    };
    let search = |_context: &Context, entry: &TenantEntry, _password: &SecretString, _: &Deadlines, _: &Limits, _: Duration| Ok(collected_for(entry));
    let write =
        |_context: &Context, collected: &Collected, target: &ad_export::target::Target| write_snapshot(collected, OffsetDateTime::now_utc(), target);
    let steps = RoundSteps {
        secret: &secret,
        search: &search,
        write: &write,
    };
    let stop = || counts.secret.load(Ordering::SeqCst) >= 1;
    let mut classes = Classes::new();
    let (summary, log) = captured(|| run_with(&lab, &steps, &stop, &mut classes));
    assert_eq!(
        summary,
        Summary {
            written: 1,
            failed: 0,
            skipped: TWO
        }
    );
    assert_eq!(counts.secret.load(Ordering::SeqCst), 1);
    assert!(snapshot_path(&lab, 0).exists());
    assert!(!snapshot_path(&lab, 1).exists());
    assert!(log.contains("stop: tenants skipped"));
    assert!(log.contains("skipped=2"));
    Ok(())
}


#[test]
fn a_class_repeated_for_five_rounds_logs_once_and_a_return_to_ok_logs_once() -> TestResult {
    let lab = lab(1)?;
    let failing = AtomicUsize::new(REPEATS);
    let secret = |_context: &Context, entry: &TenantEntry| Ok(password_of(entry));
    let search = |_context: &Context, entry: &TenantEntry, _password: &SecretString, _: &Deadlines, _: &Limits, _: Duration| {
        if failing.load(Ordering::SeqCst) > 0 {
            failing.fetch_sub(1, Ordering::SeqCst);
            Err(SearchOutcome::Connect(ConnectOutcome::Timeout))
        } else {
            Ok(collected_for(entry))
        }
    };
    let write =
        |_context: &Context, collected: &Collected, target: &ad_export::target::Target| write_snapshot(collected, OffsetDateTime::now_utc(), target);
    let steps = RoundSteps {
        secret: &secret,
        search: &search,
        write: &write,
    };
    let mut classes = Classes::new();
    let (_, log) = captured(|| {
        (0..=REPEATS).for_each(|_| {
            run_with(&lab, &steps, &never, &mut classes);
        })
    });
    assert_eq!(log.matches("the tenant snapshot was not written").count(), 1);
    assert_eq!(log.matches("the tenant snapshot is written again").count(), 1);
    assert_eq!(log.matches("tenant snapshot written").count(), 1);
    assert!(classes.is_empty());
    Ok(())
}


#[test]
fn a_changed_class_logs_again_and_the_write_kind_is_on_the_line_only() -> TestResult {
    let mut classes = Classes::new();
    let first = write_failure(WriteError::RenameFailed(io::ErrorKind::PermissionDenied));
    let second = write_failure(WriteError::SyncFailed(io::ErrorKind::PermissionDenied));
    let (((), log), _) = audited(io::sink(), |audit| {
        captured(|| {
            note_failure("t0", 0, first, &mut classes, audit);
            note_failure("t0", 0, first, &mut classes, audit);
            note_failure("t0", 0, second, &mut classes, audit);
        })
    });
    assert_eq!(log.matches("the tenant snapshot was not written").count(), TWO);
    assert!(log.contains("PermissionDenied"));
    assert_eq!(first.class, "rename_failed");
    assert_eq!(classes.get(&0), Some(&"sync_failed"));
    Ok(())
}


#[test]
fn the_info_line_carries_the_counts_and_never_a_secret() -> TestResult {
    let mut classes = Classes::new();
    let counts = SearchCounts {
        entries: ENTRIES,
        pages: PAGES,
        references: REFERENCES,
        null_values: NULLS,
        ..SearchCounts::default()
    };
    let (((), log), _) = audited(io::sink(), |audit| {
        captured(|| note_success("t0", 0, counts, Duration::from_millis(ELAPSED_MILLIS), &mut classes, audit))
    });
    [
        format!("entries={ENTRIES}"),
        format!("pages={PAGES}"),
        format!("references={REFERENCES}"),
        format!("null_values={NULLS}"),
        format!("elapsed_ms={ELAPSED_MILLIS}"),
        "t0".to_owned(),
    ]
    .iter()
    .for_each(|field| assert!(log.contains(field.as_str()), "missing {field} in {log}"));
    assert!(!log.contains(LOG_MARKER_PASSWORD));
    Ok(())
}


#[test]
fn the_deadlines_are_each_the_constant_capped_at_the_total() -> TestResult {
    let at = |seconds: u64| -> Result<Deadlines, Box<dyn std::error::Error>> { Ok(deadlines_of(&lab_with(1, seconds)?.settings)) };
    let small = at(SMALL_DEADLINE)?;
    assert_eq!(
        (small.connect, small.tls, small.bind, small.total),
        (
            Duration::from_secs(TEN),
            Duration::from_secs(TEN),
            Duration::from_secs(TEN),
            Duration::from_secs(SMALL_DEADLINE)
        )
    );
    let tiny = at(TINY_DEADLINE)?;
    assert_eq!(
        (tiny.connect, tiny.tls, tiny.bind, tiny.total),
        (
            Duration::from_secs(TINY_DEADLINE),
            Duration::from_secs(TINY_DEADLINE),
            Duration::from_secs(TINY_DEADLINE),
            Duration::from_secs(TINY_DEADLINE)
        )
    );
    let big = at(BIG_DEADLINE)?;
    assert_eq!(big.total, Duration::from_secs(BIG_DEADLINE));
    assert_eq!(big.bind, Duration::from_secs(TEN));
    assert_ne!(big, Deadlines::default());
    Ok(())
}


#[test]
fn every_failure_has_its_own_class_and_the_kind_stays_out_of_it() -> TestResult {
    let kind = io::ErrorKind::NotFound;
    let writes = [
        WriteError::BadEntry,
        WriteError::OverCap,
        WriteError::BadClock,
        WriteError::BadTarget,
        WriteError::DirRefused("x"),
        WriteError::DirFailed(kind),
        WriteError::Collision(0),
        WriteError::TempRefused(kind),
        WriteError::TempSwapped,
        WriteError::TempProtected,
        WriteError::ModeFailed(kind),
        WriteError::WriteFailed(kind),
        WriteError::SyncFailed(kind),
        WriteError::RenameFailed(kind),
        WriteError::DirSyncFailed(kind),
    ];
    let searches = all_failures();
    let classes: Vec<&str> = writes
        .iter()
        .map(|error| write_failure(*error).class)
        .chain(searches.iter().map(|outcome| search_class(*outcome)))
        .chain([credential_failure(sops_error()).class])
        .collect();
    let distinct: BTreeSet<&str> = classes.iter().copied().collect();
    assert_eq!(distinct.len(), classes.len());
    assert!(classes
        .iter()
        .all(|class| !class.is_empty() && !class.contains("NotFound") && !class.contains(' ')));
    assert_eq!(write_failure(WriteError::DirFailed(kind)).kind, Some(kind));
    assert_eq!(write_failure(WriteError::BadEntry).kind, None);
    assert_eq!(
        search_class(SearchOutcome::OverCap {
            bound: Bound::Bytes,
            observed: ONE_PAST
        }),
        "over_cap_bytes"
    );
    assert_eq!(connect_class(ConnectOutcome::TlsUntrusted), "tls_untrusted");
    assert_eq!(
        Failure {
            class: CLASS_CREDENTIAL,
            kind: None,
            cause: Some("grammar")
        },
        credential_failure(sops_error())
    );
    Ok(())
}


#[test]
fn the_real_steps_each_fail_or_write_through_their_own_function() -> TestResult {
    let lab = lab(1)?;
    let context = context_of(&lab);
    let entry = lab.settings.tenants.first().ok_or("no tenant")?;
    assert!(real_secret(&context, entry).is_err());
    let deadlines = deadlines_of(&lab.settings);
    assert!(real_search(
        &context,
        entry,
        &password_of(entry),
        &deadlines,
        &Limits::default(),
        Duration::from_secs(1)
    )
    .is_err());
    let mut planned = ad_export::target::plan_targets(&lab.settings, Path::new(&lab.file), geteuid().as_raw());
    let target = planned.pop().ok_or("no target")??;
    let written = real_write(&context, &collected_for(entry), &target)?;
    assert!(written.bytes > 0);
    assert!(fs::read_to_string(snapshot_path(&lab, 0))?.contains("\"dn\":\"t0\""));
    Ok(())
}


#[test]
fn the_targets_are_planned_once_so_a_hard_linked_pair_is_refused_before_either_writes() -> TestResult {
    let lab = lab(TWO)?;
    fs::write(snapshot_path(&lab, 0), b"SHARED")?;
    fs::hard_link(snapshot_path(&lab, 0), snapshot_path(&lab, 1))?;
    let counts = calls();
    let secret = |_context: &Context, entry: &TenantEntry| Ok(password_of(entry));
    let search = |_context: &Context, entry: &TenantEntry, _password: &SecretString, _: &Deadlines, _: &Limits, _: Duration| Ok(collected_for(entry));
    let write = |_context: &Context, collected: &Collected, target: &ad_export::target::Target| {
        counts.write.fetch_add(1, Ordering::SeqCst);
        write_snapshot(collected, OffsetDateTime::now_utc(), target)
    };
    let steps = RoundSteps {
        secret: &secret,
        search: &search,
        write: &write,
    };
    let mut classes = Classes::new();
    let summary = run_with(&lab, &steps, &never, &mut classes);
    assert_eq!((summary.written, summary.failed), (0, TWO));
    assert_eq!(counts.write.load(Ordering::SeqCst), 0);
    assert_eq!(fs::read(snapshot_path(&lab, 0))?, b"SHARED");
    assert_eq!(classes.get(&0), Some(&"collision"));
    assert_eq!(classes.get(&1), Some(&"collision"));
    Ok(())
}
