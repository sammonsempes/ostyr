#![cfg(target_os = "linux")]
#[path = "common/audit.rs"]
mod audit_log;
#[path = "common/capture.rs"]
mod capture;
#[path = "common/lab.rs"]
mod lab;
#[path = "common/types.rs"]
mod types;


use ad_export::audit::{entry_for, ACTION_FAILED, ACTION_OK, KEY_CLASS, KEY_TENANT};
use ad_export::collect::Collected;
use ad_export::directory::Deadlines;
use ad_export::error::{CredentialError, ServiceError, WriteError};
use ad_export::outcome::{ConnectOutcome, SearchOutcome};
use ad_export::round::{credential_failure, run_round, sops_label, Context, Round, RoundSteps, Summary};
use ad_export::serve::{run_service, Environment};
use ad_export::settings::TenantEntry;
use ad_export::target::Target;
use ad_export::types::Classes;
use ad_export::write::{write_snapshot, Written};
use ad_posture::limits::Limits;
use audit_log::audited;
use capture::captured;
use core_audit::model::Outcome;
use core_config::sops::{placeholder_error, SopsFailure};
use core_config::sops_run::{check_home, SopsRun};
use lab::{collected_for, context_of, lab, password_of, snapshot_path, Lab};
use rustix::process::geteuid;
use secrecy::SecretString;
use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::Duration;
use time::OffsetDateTime;
use types::TestResult;


const THREE: usize = 3;


const TWO: usize = 2;


const FOUR: usize = 4;


const FIVE: usize = 5;


const SEVEN: usize = 7;


const MAX_TENANTS: usize = 64;


const NO_ROOT: u32 = 1_000;


const HANG_GUARD: Duration = Duration::from_secs(120);


const BINARY: &str = env!("CARGO_BIN_EXE_ostyr-ad-export");


#[derive(Clone, Default)]
struct Shared(Arc<Mutex<Vec<u8>>>);


impl Write for Shared {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


struct Broken;


impl Write for Broken {
    fn write(&mut self, _bytes: &[u8]) -> io::Result<usize> {
        Err(io::Error::other("the audit file is unwritable"))
    }

    fn flush(&mut self) -> io::Result<()> {
        Err(io::Error::other("the audit file is unwritable"))
    }
}


fn text_of(store: &Shared) -> String {
    String::from_utf8_lossy(&store.0.lock().unwrap_or_else(PoisonError::into_inner)).into_owned()
}


fn not_root() -> u32 {
    NO_ROOT
}


fn never() -> bool {
    false
}


/// Runs `count` rounds on a real audit log over the writer; answers each round's summary, the count of searches and the failed appends.
fn rounds<Writer: Write>(
    lab: &Lab,
    count: usize,
    writer: Writer,
    search_plan: &dyn Fn(usize, &str) -> Option<SearchOutcome>,
    write_plan: &dyn Fn(usize) -> Option<WriteError>,
) -> (Vec<Summary>, usize, u64) {
    let current = AtomicUsize::new(0);
    let searches = AtomicUsize::new(0);
    let secret = |_: &Context, entry: &TenantEntry| Ok(password_of(entry, 0));
    let search = |_: &Context, entry: &TenantEntry, _: &SecretString, _: &Deadlines, _: &Limits, _: Duration| {
        searches.fetch_add(1, Ordering::SeqCst);
        search_plan(current.load(Ordering::SeqCst), &entry.name).map_or_else(|| Ok(collected_for(entry)), Err)
    };
    let write = |_: &Context, collected: &Collected, target: &Target| -> Result<Written, WriteError> {
        write_plan(current.load(Ordering::SeqCst)).map_or_else(|| write_snapshot(collected, OffsetDateTime::now_utc(), target), Err)
    };
    let steps = RoundSteps {
        secret: &secret,
        search: &search,
        write: &write,
    };
    let context = context_of(lab);
    let mut classes = Classes::new();
    let (summaries, failures) = audited(writer, |audit| {
        let round = Round {
            settings: &lab.settings,
            settings_file: Path::new(&lab.file),
            euid: geteuid().as_raw(),
            steps: &steps,
            context: &context,
            stop: &never,
            audit,
        };
        (0..count)
            .map(|index| {
                current.store(index, Ordering::SeqCst);
                run_round(&round, &mut classes)
            })
            .collect::<Vec<_>>()
    });
    (summaries, searches.load(Ordering::SeqCst), failures)
}


fn timeout() -> Option<SearchOutcome> {
    Some(SearchOutcome::Connect(ConnectOutcome::Timeout))
}


fn refused() -> Option<SearchOutcome> {
    Some(SearchOutcome::Connect(ConnectOutcome::Refused))
}


fn healthy_write(_round: usize) -> Option<WriteError> {
    None
}


fn lines_of(text: &str) -> usize {
    text.lines().count()
}


#[test]
fn a_class_is_audited_once_per_change_and_the_return_to_ok_once() -> TestResult {
    let lab = lab(1)?;
    let store = Shared::default();
    let search = |round: usize, _: &str| if round < FIVE { timeout() } else { None };
    let (_, _, failures) = rounds(&lab, SEVEN, store.clone(), &search, &healthy_write);
    let text = text_of(&store);
    assert_eq!(failures, 0);
    assert_eq!(text.matches(ACTION_FAILED).count(), 1, "{text}");
    assert_eq!(text.matches(ACTION_OK).count(), 1, "{text}");
    assert_eq!(lines_of(&text), TWO);
    assert!(text.contains("timeout"));
    assert!(snapshot_path(&lab, 0).exists());
    Ok(())
}


#[test]
fn a_changed_class_gets_its_own_record() -> TestResult {
    let lab = lab(1)?;
    let store = Shared::default();
    let search = |round: usize, _: &str| match round {
        0..TWO => timeout(),
        TWO..FOUR => refused(),
        _ => None,
    };
    rounds(&lab, FIVE, store.clone(), &search, &healthy_write);
    let text = text_of(&store);
    assert_eq!(text.matches(ACTION_FAILED).count(), TWO, "{text}");
    assert_eq!(text.matches(ACTION_OK).count(), 1);
    assert!(text.contains("timeout") && text.contains("refused"));
    Ok(())
}


#[test]
fn the_record_holds_the_class_and_never_the_error_kind() -> TestResult {
    let lab = lab(1)?;
    let store = Shared::default();
    let write = |_: usize| Some(WriteError::RenameFailed(io::ErrorKind::PermissionDenied));
    rounds(&lab, 1, store.clone(), &|_, _| None, &write);
    let text = text_of(&store);
    assert!(text.contains("rename_failed"), "{text}");
    assert!(!text.contains("PermissionDenied") && !text.to_ascii_lowercase().contains("permission"));
    Ok(())
}


#[test]
fn no_record_names_a_dn_a_url_a_password_or_a_reference() -> TestResult {
    let lab = lab(1)?;
    let store = Shared::default();
    let search = |round: usize, _: &str| if round.is_multiple_of(TWO) { timeout() } else { None };
    rounds(&lab, FOUR, store.clone(), &search, &healthy_write);
    let text = text_of(&store);
    assert!(lines_of(&text) >= THREE);
    ["CN=svc", "DC=t0", "dc0.example", "pw-t0", "ad.enc.yaml", "bind.password", "/etc/ca.pem"]
        .iter()
        .for_each(|marker| assert!(!text.contains(marker), "{marker} in {text}"));
    assert!(text.contains("\"all\"") || text.contains("all"));
    Ok(())
}


#[test]
fn a_class_that_flaps_every_round_gives_one_record_per_tenant_per_round() -> TestResult {
    let lab = lab(MAX_TENANTS)?;
    let store = Shared::default();
    let search = |round: usize, _: &str| if round.is_multiple_of(TWO) { timeout() } else { None };
    (1..=THREE).try_for_each(|count| -> TestResult {
        let single = Shared::default();
        rounds(&lab, count, single.clone(), &search, &healthy_write);
        assert_eq!(lines_of(&text_of(&single)), count * MAX_TENANTS);
        Ok(())
    })?;
    rounds(&lab, 1, store.clone(), &|_, _| timeout(), &healthy_write);
    assert_eq!(lines_of(&text_of(&store)), MAX_TENANTS);
    Ok(())
}


#[test]
fn a_repeated_class_adds_no_record_for_any_tenant() -> TestResult {
    let lab = lab(THREE)?;
    let store = Shared::default();
    rounds(&lab, FOUR, store.clone(), &|_, _| timeout(), &healthy_write);
    assert_eq!(lines_of(&text_of(&store)), THREE);
    Ok(())
}


#[test]
fn an_unwritable_audit_file_is_logged_and_counted_and_the_round_goes_on() -> TestResult {
    let lab = lab(THREE)?;
    let ((summaries, searches, failures), log) = captured(|| rounds(&lab, 1, Broken, &|_, _| timeout(), &healthy_write));
    assert_eq!(searches, THREE);
    assert_eq!(failures, THREE as u64);
    assert_eq!(summaries.first().map(|summary| summary.failed), Some(THREE));
    assert_eq!(log.matches("the audit record could not be appended").count(), THREE);
    let ((healthy, _, broken), _) = captured(|| rounds(&lab, 1, Broken, &|_, name| if name == "t0" { timeout() } else { None }, &healthy_write));
    assert_eq!(broken, 1);
    assert_eq!(healthy.first().map(|summary| (summary.written, summary.failed)), Some((TWO, 1)));
    assert!(snapshot_path(&lab, 1).exists() && snapshot_path(&lab, TWO).exists());
    Ok(())
}


#[test]
fn the_entry_is_tenant_all_with_the_tenant_name_and_the_class_only() -> TestResult {
    let failed = entry_for("acme", Some("timeout"));
    assert_eq!(
        (failed.tenant.as_str(), failed.action.as_str(), failed.outcome),
        ("all", ACTION_FAILED, Outcome::Failure)
    );
    assert_eq!(
        failed.parameters.keys().map(String::as_str).collect::<BTreeSet<_>>(),
        BTreeSet::from([KEY_CLASS, KEY_TENANT])
    );
    assert_eq!(failed.parameters.get(KEY_TENANT).map(String::as_str), Some("acme"));
    assert_eq!(failed.parameters.get(KEY_CLASS).map(String::as_str), Some("timeout"));
    let ok = entry_for("acme", None);
    assert_eq!((ok.tenant.as_str(), ok.action.as_str(), ok.outcome), ("all", ACTION_OK, Outcome::Success));
    assert_eq!(ok.parameters.keys().map(String::as_str).collect::<Vec<_>>(), vec![KEY_TENANT]);
    Ok(())
}


fn sops_variants() -> Vec<(SopsFailure, &'static str)> {
    let kind = io::ErrorKind::NotFound;
    vec![
        (SopsFailure::Grammar, "grammar"),
        (SopsFailure::VaultUnsupported, "vault_unsupported"),
        (SopsFailure::File("x"), "file_refused"),
        (SopsFailure::Io { step: "sops home", kind }, "home_unreadable"),
        (SopsFailure::Io { step: "sops wait", kind }, "io"),
        (SopsFailure::Key("x"), "key_refused"),
        (SopsFailure::KeySourceRefused("x"), "key_source_refused"),
        (SopsFailure::Target("x"), "target_refused"),
        (SopsFailure::ToolRefused("x"), "tool_refused"),
        (SopsFailure::Spawn(kind), "spawn"),
        (SopsFailure::Timeout, "timeout"),
        (SopsFailure::Decrypt { exit: Some(1) }, "decrypt"),
        (SopsFailure::TooLarge, "too_large"),
        (SopsFailure::Empty, "empty"),
        (SopsFailure::NotUtf8, "not_utf8"),
        (SopsFailure::Busy, "busy"),
    ]
}


#[test]
fn every_credential_cause_has_its_own_fixed_label() -> TestResult {
    let labels: Vec<&str> = sops_variants().iter().map(|(failure, _)| sops_label(failure)).collect();
    let expected: Vec<&str> = sops_variants().iter().map(|(_, label)| *label).collect();
    assert_eq!(labels, expected);
    assert_eq!(labels.iter().collect::<BTreeSet<_>>().len(), labels.len());
    sops_variants().into_iter().for_each(|(failure, label)| {
        let found = credential_failure(CredentialError::Sops(placeholder_error(failure)));
        assert_eq!((found.class, found.kind, found.cause), ("credential", None, Some(label)));
    });
    Ok(())
}


#[test]
fn the_warn_line_of_a_credential_failure_carries_the_label_as_kind() -> TestResult {
    sops_variants().into_iter().try_for_each(|(failure, label)| -> TestResult {
        let lab = lab(1)?;
        let pending = Mutex::new(Some(failure));
        let secret = |_: &Context, _: &TenantEntry| -> Result<SecretString, CredentialError> {
            let taken = pending.lock().unwrap_or_else(PoisonError::into_inner).take();
            Err(CredentialError::Sops(placeholder_error(taken.unwrap_or(SopsFailure::Grammar))))
        };
        let search = |_: &Context, entry: &TenantEntry, _: &SecretString, _: &Deadlines, _: &Limits, _: Duration| Ok(collected_for(entry));
        let write = |_: &Context, collected: &Collected, target: &Target| write_snapshot(collected, OffsetDateTime::now_utc(), target);
        let steps = RoundSteps {
            secret: &secret,
            search: &search,
            write: &write,
        };
        let context = context_of(&lab);
        let store = Shared::default();
        let (_, log) = captured(|| {
            audited(store.clone(), |audit| {
                let round = Round {
                    settings: &lab.settings,
                    settings_file: Path::new(&lab.file),
                    euid: geteuid().as_raw(),
                    steps: &steps,
                    context: &context,
                    stop: &never,
                    audit,
                };
                run_round(&round, &mut Classes::new())
            })
        });
        assert!(log.contains(&format!("kind=\"{label}\"")), "{label}: {log}");
        assert!(log.contains("credential"));
        assert!(text_of(&store).contains("credential"));
        assert!(!text_of(&store).contains(&format!("\"{label}\"")));
        Ok(())
    })
}


fn settings_with_audit(root: &Path, audit_file: &str) -> Result<PathBuf, io::Error> {
    fs::create_dir_all(root.join("out"))?;
    let file = root.join("settings.yaml");
    let text = format!(
        "audit_file: '{audit_file}'\nsecrets_dir: '/nonexistent/secrets'\nage_key_file: '/nonexistent/age.key'\ninterval_seconds: 3600\ndeadline_seconds: 20\ntenants:\n  - name: 'acme'\n    snapshot_file: '{}/out/acme.json'\n    ldaps_url: 'ldaps://dc.example'\n    bind_dn: 'CN=svc'\n    base_dn: 'DC=x'\n    ca_file: '/etc/ca.pem'\n    bind_password: 'sops:ad.enc.yaml#bind.password'\n",
        root.display()
    );
    fs::write(&file, text)?;
    Ok(file)
}


#[test]
fn an_audit_file_that_cannot_be_opened_exits_with_a_named_error() -> TestResult {
    let root = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let missing = format!("{}/absent/audit.log", root.path().display());
    let directory = format!("{}/out", root.path().display());
    [missing, directory].iter().try_for_each(|audit_file| -> TestResult {
        let file = settings_with_audit(root.path(), audit_file)?;
        let environment = Environment {
            current: Ok(PathBuf::from(BINARY)),
            euid: not_root,
            sops: SopsRun {
                program: "/nonexistent/sops".into(),
                home: "/nonexistent".into(),
                deadline: Duration::from_secs(1),
            },
        };
        let (finished, outcome) = channel();
        let arguments = [file.display().to_string()];
        thread::spawn(move || {
            let result = run_service(&arguments, (&mut io::empty(), &mut io::sink()), environment);
            if finished.send(result).is_err() {
                tracing::error!("the test stopped listening");
            }
        });
        let result = outcome
            .recv_timeout(HANG_GUARD)
            .map_err(|_| "run_service kept serving: the audit file was not opened")?;
        let error = result.err().ok_or("the service started")?;
        assert!(matches!(error, ServiceError::Audit(_)), "{error}");
        assert!(error.to_string().contains("audit_file_refused"));
        Ok(())
    })
}


#[test]
fn the_sops_home_label_follows_the_step_text_core_config_really_uses() -> TestResult {
    let failure = check_home(Path::new("/nonexistent/sops-home"), 0).err().ok_or("a missing home passed")?;
    assert_eq!(
        sops_label(&failure),
        "home_unreadable",
        "core-config changed the step text of the home check"
    );
    Ok(())
}
