use crate::audit_log::audited;
use crate::lab::{collected_for, context_of, lab, password_of, Lab};
use crate::types::TestResult;
use ad_export::collect::Collected;
use ad_export::directory::Deadlines;
use ad_export::error::{CredentialError, WriteError};
use ad_export::heartbeat::{
    absolute_clean, change_of, check_heartbeat, check_snapshot, conclude_round, health_threshold_seconds, prepare_heartbeat, protected_of,
    round_healthy, start_pulse, threshold_fits, Change, PrepareError, AGE_MAX_SECONDS, HEARTBEAT_MARGIN_SECONDS,
};
use ad_export::outcome::{all_failures, SearchOutcome};
use ad_export::reload::{check_start_only, load_served, served_state, start_only_of, Served};
use ad_export::round::{Context, Round, RoundSteps, Summary};
use ad_export::serve::{remaining_wait, serve, Control};
use ad_export::settings::{load_ad_export_settings, parse_ad_export_settings, AdExportSettings, TenantEntry};
use ad_export::target::plan_targets;
use ad_export::types::SALT_BYTES;
use ad_export::write::{temp_name, write_snapshot, Written};
use ad_posture::limits::Limits;
use core_config::heartbeat::HeartbeatError;
use core_config::sops::{placeholder_error, SopsFailure};
use rustix::process::geteuid;
use secrecy::SecretString;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::{Duration, SystemTime};
use time::OffsetDateTime;
use tracing::Dispatch;


const INTERVAL: u64 = 3_600;


const MARGIN_SECONDS: u64 = 300;


const HEALTHCHECK_CAP: u64 = 86_400;


const PRIVATE_MODE: u32 = 0o600;


const ACCEPTED: &str = "accepted";


const DEADLINE: u64 = 20;


const STEP: u64 = 100;


const OLD_SECONDS: u64 = 1_000_000;


const TWO: usize = 2;


const THREE: u64 = 3;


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


fn good_secret(_: &Context, entry: &TenantEntry) -> Result<SecretString, CredentialError> {
    Ok(password_of(entry, 0))
}


fn good_search(_: &Context, entry: &TenantEntry, _: &SecretString, _: &Deadlines, _: &Limits, _: Duration) -> Result<Collected, SearchOutcome> {
    Ok(collected_for(entry))
}


fn good_write(_: &Context, collected: &Collected, target: &ad_export::target::Target) -> Result<Written, WriteError> {
    write_snapshot(collected, OffsetDateTime::now_utc(), target)
}


fn never() -> bool {
    false
}


fn with_heartbeat(lab: &mut Lab) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let directory = lab.root.path().join("hb");
    fs::create_dir(&directory)?;
    let path = directory.join("heartbeat");
    lab.settings.heartbeat_file = Some(path.display().to_string());
    Ok(path)
}


fn serve_rounds(lab: &Lab, steps: &RoundSteps, wait: &dyn Fn(Duration) -> bool, rounds: u64) -> u64 {
    LazyLock::force(&ANCHOR);
    let clock_ticks = AtomicU64::new(0);
    let clock = || Duration::from_secs(clock_ticks.fetch_add(STEP, Ordering::SeqCst));
    let context = context_of(lab);
    let live = || {
        Arc::new(Served {
            settings: lab.settings.clone(),
            salt: [0; SALT_BYTES],
        })
    };
    let (done, _) = audited(io::sink(), |audit| {
        let round = Round {
            settings: &lab.settings,
            settings_file: Path::new(&lab.file),
            euid: geteuid().as_raw(),
            steps,
            context: &context,
            stop: &never,
            audit,
        };
        serve(&round, &Control { wait, clock: &clock }, &live, rounds)
    });
    done
}


fn keep_going(_: Duration) -> bool {
    false
}


fn good_steps() -> RoundSteps<'static> {
    RoundSteps {
        secret: &good_secret,
        search: &good_search,
        write: &good_write,
    }
}


fn modified(path: &Path) -> Result<SystemTime, Box<dyn std::error::Error>> {
    Ok(fs::metadata(path)?.modified()?)
}


fn make_old(path: &Path) -> Result<SystemTime, Box<dyn std::error::Error>> {
    let old = SystemTime::UNIX_EPOCH + Duration::from_secs(OLD_SECONDS);
    fs::OpenOptions::new().write(true).open(path)?.set_modified(old)?;
    Ok(old)
}


#[test]
fn serve_as_main_calls_it_creates_the_heartbeat_after_a_healthy_round_and_never_before_the_write() -> TestResult {
    let mut lab = lab(1)?;
    let path = with_heartbeat(&mut lab)?;
    let seen_at_write = Mutex::new(Vec::new());
    let write = |context: &Context, collected: &Collected, target: &ad_export::target::Target| {
        seen_at_write.lock().unwrap_or_else(PoisonError::into_inner).push(path.exists());
        good_write(context, collected, target)
    };
    let steps = RoundSteps {
        secret: &good_secret,
        search: &good_search,
        write: &write,
    };
    assert!(!path.exists());
    assert_eq!(serve_rounds(&lab, &steps, &|_| true, 1), 1);
    assert!(path.exists(), "a healthy round touches the heartbeat file");
    assert_eq!(fs::metadata(&path)?.len(), 0);
    assert_eq!(
        seen_at_write.lock().map_err(|_| "poisoned")?.clone(),
        vec![false],
        "the touch comes after the write"
    );
    Ok(())
}


#[test]
fn no_heartbeat_path_creates_nothing() -> TestResult {
    let lab = lab(1)?;
    assert_eq!(serve_rounds(&lab, &good_steps(), &|_| true, 1), 1);
    assert!(lab.settings.heartbeat_file.is_none());
    assert!(!lab.root.path().join("hb").exists());
    Ok(())
}


fn failing_credential() -> CredentialError {
    CredentialError::Sops(placeholder_error(SopsFailure::Empty))
}


fn all_write_errors() -> Vec<WriteError> {
    let kind = io::ErrorKind::Other;
    vec![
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
    ]
}


#[test]
fn every_failure_class_of_a_round_leaves_the_heartbeat_untouched() -> TestResult {
    let outcomes = all_failures();
    let outcome_count = outcomes.len();
    let write_count = all_write_errors().len();
    let touched = (0..outcome_count + write_count + 1).try_fold(Vec::new(), |mut found, class| {
        let mut lab = lab(1)?;
        let path = with_heartbeat(&mut lab)?;
        let outcome = outcomes.get(class).copied();
        let write_error = Mutex::new(
            class
                .checked_sub(outcome_count)
                .and_then(|position| all_write_errors().into_iter().nth(position)),
        );
        let search = |context: &Context, entry: &TenantEntry, secret: &SecretString, deadlines: &Deadlines, limits: &Limits, page: Duration| {
            outcome.map_or_else(|| good_search(context, entry, secret, deadlines, limits, page), Err)
        };
        let secret = |context: &Context, entry: &TenantEntry| {
            if class == outcome_count + write_count {
                Err(failing_credential())
            } else {
                good_secret(context, entry)
            }
        };
        let write = |context: &Context, collected: &Collected, target: &ad_export::target::Target| {
            write_error
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take()
                .map_or_else(|| good_write(context, collected, target), Err)
        };
        let steps = RoundSteps {
            secret: &secret,
            search: &search,
            write: &write,
        };
        serve_rounds(&lab, &steps, &|_| true, 1);
        found.push((class, path.exists()));
        Ok::<_, Box<dyn std::error::Error>>(found)
    })?;
    assert_eq!(touched.len(), outcome_count + write_count + 1);
    assert!(
        touched.iter().all(|(_, exists)| !exists),
        "a failure class touched the heartbeat: {touched:?}"
    );
    Ok(())
}


#[test]
fn a_tenant_that_cannot_be_planned_keeps_the_heartbeat_away() -> TestResult {
    let mut lab = lab(1)?;
    let path = with_heartbeat(&mut lab)?;
    fs::remove_dir(lab.root.path().join("d0"))?;
    serve_rounds(&lab, &good_steps(), &|_| true, 1);
    assert!(!path.exists());
    Ok(())
}


#[test]
fn two_tenants_one_failing_keep_the_heartbeat_away_and_both_good_touch_it() -> TestResult {
    let mut lab = lab(TWO)?;
    let path = with_heartbeat(&mut lab)?;
    let search = |context: &Context, entry: &TenantEntry, secret: &SecretString, deadlines: &Deadlines, limits: &Limits, page: Duration| {
        if entry.name == "t1" {
            Err(SearchOutcome::Empty)
        } else {
            good_search(context, entry, secret, deadlines, limits, page)
        }
    };
    let steps = RoundSteps {
        secret: &good_secret,
        search: &search,
        write: &good_write,
    };
    serve_rounds(&lab, &steps, &|_| true, 1);
    assert!(!path.exists(), "one tenant failing is an unhealthy round");
    assert!(lab.root.path().join("d0").join("t0.json").exists(), "the other tenant is still written");
    serve_rounds(&lab, &good_steps(), &|_| true, 1);
    assert!(path.exists());
    Ok(())
}


#[test]
fn a_failed_round_then_a_good_one_touches_only_after_the_good_one() -> TestResult {
    let mut lab = lab(1)?;
    let path = with_heartbeat(&mut lab)?;
    let rounds = AtomicUsize::new(0);
    let existed_after_first = Mutex::new(None);
    let search = |context: &Context, entry: &TenantEntry, secret: &SecretString, deadlines: &Deadlines, limits: &Limits, page: Duration| {
        let round = rounds.fetch_add(1, Ordering::SeqCst);
        if round == 0 {
            Err(SearchOutcome::Empty)
        } else {
            *existed_after_first.lock().unwrap_or_else(PoisonError::into_inner) = Some(path.exists());
            good_search(context, entry, secret, deadlines, limits, page)
        }
    };
    let steps = RoundSteps {
        secret: &good_secret,
        search: &search,
        write: &good_write,
    };
    assert_eq!(serve_rounds(&lab, &steps, &|_| false, TWO as u64), TWO as u64);
    assert_eq!(*existed_after_first.lock().map_err(|_| "poisoned")?, Some(false));
    assert!(path.exists());
    Ok(())
}


#[test]
fn the_pause_between_rounds_touches_nothing() -> TestResult {
    let mut lab = lab(1)?;
    let path = with_heartbeat(&mut lab)?;
    let old = Mutex::new(None);
    let at_second_write = Mutex::new(None);
    let rounds = AtomicUsize::new(0);
    let write = |context: &Context, collected: &Collected, target: &ad_export::target::Target| {
        if rounds.fetch_add(1, Ordering::SeqCst) == 1 {
            *at_second_write.lock().unwrap_or_else(PoisonError::into_inner) = Some(modified(&path));
        }
        good_write(context, collected, target)
    };
    let steps = RoundSteps {
        secret: &good_secret,
        search: &good_search,
        write: &write,
    };
    let wait = |_: Duration| {
        let mut frozen = old.lock().unwrap_or_else(PoisonError::into_inner);
        if frozen.is_none() {
            *frozen = make_old(&path).ok();
        }
        false
    };
    assert_eq!(serve_rounds(&lab, &steps, &wait, TWO as u64), TWO as u64);
    let frozen = old.lock().map_err(|_| "poisoned")?.ok_or("the wait never ran")?;
    let seen = at_second_write.lock().map_err(|_| "poisoned")?.take().ok_or("no second write")?;
    assert_eq!(seen?, frozen, "the pause and the start of the next round leave the file as it was");
    assert!(modified(&path)? > frozen, "the end of the second healthy round touches it");
    Ok(())
}


#[test]
fn a_failed_round_waits_the_rest_of_the_interval_never_a_shorter_retry() -> TestResult {
    let lab = lab(1)?;
    let search = |_: &Context, _: &TenantEntry, _: &SecretString, _: &Deadlines, _: &Limits, _: Duration| Err(SearchOutcome::Empty);
    let steps = RoundSteps {
        secret: &good_secret,
        search: &search,
        write: &good_write,
    };
    let waits = Mutex::new(Vec::new());
    let wait = |limit: Duration| {
        waits.lock().unwrap_or_else(PoisonError::into_inner).push(limit);
        false
    };
    assert_eq!(serve_rounds(&lab, &steps, &wait, THREE), THREE);
    let expected = remaining_wait(&lab.settings, Duration::from_secs(STEP));
    assert_eq!(expected, Duration::from_secs(INTERVAL - STEP));
    assert_eq!(waits.lock().map_err(|_| "poisoned")?.clone(), vec![expected; THREE as usize]);
    Ok(())
}


#[test]
fn a_heartbeat_that_cannot_be_touched_never_stops_the_service() -> TestResult {
    let mut lab = lab(1)?;
    lab.settings.heartbeat_file = Some(lab.root.path().join("no-such-directory").join("heartbeat").display().to_string());
    let (done, text) = captured(|| serve_rounds(&lab, &good_steps(), &keep_going, 1));
    assert_eq!(done, 1);
    assert!(text.contains("heartbeat touch failing"), "{text}");
    Ok(())
}


fn summary(written: usize, failed: usize, skipped: usize) -> Summary {
    Summary { written, failed, skipped }
}


#[test]
fn the_verdict_is_healthy_only_when_every_tenant_was_written_and_nothing_else_happened() -> TestResult {
    assert!(round_healthy(summary(TWO, 0, 0), TWO));
    assert!(!round_healthy(summary(1, 1, 0), TWO));
    assert!(!round_healthy(summary(1, 0, 1), TWO));
    assert!(!round_healthy(summary(0, 0, 0), 1));
    assert!(!round_healthy(summary(TWO, 1, 0), TWO), "a failed count alone is unhealthy");
    assert!(!round_healthy(summary(TWO, 0, 1), TWO), "a skipped count alone is unhealthy");
    assert!(!round_healthy(summary(THREE as usize, 0, 0), TWO));
    Ok(())
}


#[test]
fn the_start_state_is_not_healthy_and_a_failing_first_round_logs_nothing() -> TestResult {
    let lab = lab(1)?;
    let now = SystemTime::now();
    assert!(!start_pulse().healthy);
    let ((), first) = captured(|| {
        let after = conclude_round(start_pulse(), &lab.settings, summary(0, 1, 0), now);
        assert!(!after.healthy);
    });
    assert!(!first.contains("heartbeat"), "no verdict change, no line: {first}");
    Ok(())
}


#[test]
fn one_line_per_verdict_change_with_fixed_text_and_the_failing_count_only() -> TestResult {
    let lab = lab(1)?;
    let now = SystemTime::now();
    let bad = summary(0, 1, 0);
    let good = summary(1, 0, 0);
    let (last, text) = captured(|| {
        let rounds = [bad, good, good, bad, bad, good];
        rounds
            .iter()
            .fold(start_pulse(), |pulse, round| conclude_round(pulse, &lab.settings, *round, now))
    });
    assert!(last.healthy);
    assert_eq!(text.matches("heartbeat resumed").count(), TWO, "{text}");
    assert_eq!(text.matches("heartbeat paused").count(), 1, "{text}");
    assert!(text.contains("failing=1"), "{text}");
    assert!(!text.contains("t0"), "no tenant name: {text}");
    assert_eq!(change_of(false, true), Change::Recovered);
    assert_eq!(change_of(true, false), Change::Degraded);
    assert_eq!(change_of(true, true), Change::Unchanged);
    assert_eq!(change_of(false, false), Change::Unchanged);
    Ok(())
}


#[test]
fn a_stop_skipped_round_counts_its_skipped_tenants_in_the_log() -> TestResult {
    let lab = lab(1)?;
    let (_, text) = captured(|| {
        let healthy = conclude_round(start_pulse(), &lab.settings, summary(1, 0, 0), SystemTime::now());
        conclude_round(healthy, &lab.settings, summary(0, 0, 1), SystemTime::now())
    });
    assert!(text.contains("heartbeat paused") && text.contains("failing=1"), "{text}");
    Ok(())
}


#[test]
fn the_threshold_is_the_interval_the_longest_round_and_300_seconds_and_must_fit_the_healthcheck_cap() -> TestResult {
    let lab = lab(TWO)?;
    let longest = ad_export::settings::round_seconds(TWO, DEADLINE);
    assert_eq!(
        health_threshold_seconds(INTERVAL, TWO, DEADLINE),
        INTERVAL + longest + HEARTBEAT_MARGIN_SECONDS
    );
    assert_eq!(HEARTBEAT_MARGIN_SECONDS, MARGIN_SECONDS);
    assert!(threshold_fits(&lab.settings));
    let limits = include_str!("../../../healthcheck/src/limits.rs");
    assert!(
        limits.contains(&format!("pub const AGE_MAX_SECONDS: u64 = {};", "86_400")),
        "the healthcheck cap moved"
    );
    assert_eq!(AGE_MAX_SECONDS, HEALTHCHECK_CAP);
    let edge = AGE_MAX_SECONDS - longest - HEARTBEAT_MARGIN_SECONDS;
    let mut settings = lab.settings.clone();
    settings.interval_seconds = edge;
    assert!(threshold_fits(&settings));
    settings.interval_seconds = edge + 1;
    assert!(!threshold_fits(&settings));
    Ok(())
}


struct Layout {
    root: tempfile::TempDir,
    file: PathBuf,
}


fn layout() -> Result<Layout, Box<dyn std::error::Error>> {
    let root = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    ["cfg", "aud", "sec", "agek", "snap", "cad", "run"]
        .iter()
        .try_for_each(|name| fs::create_dir(root.path().join(name)))?;
    let file = root.path().join("cfg").join("settings.yaml");
    Ok(Layout { root, file })
}


fn path_in(layout: &Layout, relative: &str) -> PathBuf {
    layout.root.path().join(relative)
}


fn settings_text(layout: &Layout, heartbeat: &Path, interval: u64) -> String {
    let root = layout.root.path().display();
    format!(
        "audit_file: '{root}/aud/audit.log'\nsecrets_dir: '{root}/sec'\nage_key_file: '{root}/agek/age.key'\nheartbeat_file: '{}'\ninterval_seconds: {interval}\ndeadline_seconds: {DEADLINE}\ntenants:\n  - name: 'acme'\n    snapshot_file: '{root}/snap/acme.json'\n    ldaps_url: 'ldaps://dc.example'\n    bind_dn: 'CN=svc'\n    base_dn: 'DC=x'\n    ca_file: '{root}/cad/ca.pem'\n    bind_password: 'sops:ad.enc.yaml#bind.password'\n",
        heartbeat.display()
    )
}


fn parse_with(layout: &Layout, heartbeat: &Path) -> Result<AdExportSettings, ad_export::error::ServiceError> {
    let file = layout.file.display().to_string();
    Ok(parse_ad_export_settings(&settings_text(layout, heartbeat, INTERVAL), &file)?)
}


fn refusal_of(layout: &Layout, heartbeat: &Path) -> String {
    parse_with(layout, heartbeat)
        .err()
        .map_or_else(|| ACCEPTED.to_owned(), |error| error.to_string())
}


fn refused_place(layout: &Layout, heartbeat: &Path) -> bool {
    refusal_of(layout, heartbeat).contains("settings.heartbeat_file must not be a file of the service")
}


fn assert_protected(layout: &Layout, file: &str, directory: &str) {
    assert!(refused_place(layout, &path_in(layout, file)), "the file itself is accepted: {file}");
    let inside = path_in(layout, directory).join("heartbeat");
    assert!(refused_place(layout, &inside), "a heartbeat inside {directory} is accepted");
}


#[test]
fn a_clean_heartbeat_elsewhere_is_accepted_and_start_only() -> TestResult {
    let layout = layout()?;
    let settings = parse_with(&layout, &path_in(&layout, "run/heartbeat"))?;
    assert_eq!(settings.heartbeat_file, Some(path_in(&layout, "run/heartbeat").display().to_string()));
    let served = Served {
        settings,
        salt: [0; SALT_BYTES],
    };
    assert!(served_state(&served).contains_key("heartbeat_file"));
    let mut moved = Served {
        settings: served.settings.clone(),
        salt: [0; SALT_BYTES],
    };
    moved.settings.heartbeat_file = Some(path_in(&layout, "run/other").display().to_string());
    let error = check_start_only(&start_only_of(&served.settings), &moved)
        .err()
        .map(|failure| failure.to_string());
    assert_eq!(
        error,
        Some("settings.heartbeat_file is start-only: restart the service to change it".to_owned())
    );
    moved.settings.heartbeat_file = None;
    assert!(check_start_only(&start_only_of(&served.settings), &moved).is_err());
    assert!(check_start_only(&start_only_of(&served.settings), &served).is_ok());
    Ok(())
}


#[test]
fn a_relative_or_dotted_or_odd_heartbeat_path_is_refused_by_name() -> TestResult {
    let layout = layout()?;
    ["run/heartbeat", "/run/../etc/heartbeat", "/run/./heartbeat", "/run/", "/run//heartbeat"]
        .iter()
        .try_for_each(|text| {
            let message = refusal_of(&layout, Path::new(text));
            (message.contains("settings.heartbeat_file must be a clean absolute path"))
                .then_some(())
                .ok_or(format!("{text}: {message}"))
        })?;
    Ok(())
}


#[test]
fn the_settings_file_and_its_directory_are_protected() -> TestResult {
    let layout = layout()?;
    assert_protected(&layout, "cfg/settings.yaml", "cfg");
    Ok(())
}


#[test]
fn the_audit_file_and_its_directory_are_protected() -> TestResult {
    let layout = layout()?;
    assert_protected(&layout, "aud/audit.log", "aud");
    Ok(())
}


#[test]
fn the_age_key_file_and_its_directory_are_protected() -> TestResult {
    let layout = layout()?;
    assert_protected(&layout, "agek/age.key", "agek");
    Ok(())
}


#[test]
fn a_snapshot_file_and_its_directory_are_protected() -> TestResult {
    let layout = layout()?;
    assert_protected(&layout, "snap/acme.json", "snap");
    Ok(())
}


#[test]
fn a_ca_file_and_its_directory_are_protected() -> TestResult {
    let layout = layout()?;
    assert_protected(&layout, "cad/ca.pem", "cad");
    Ok(())
}


#[test]
fn the_sops_file_and_secrets_dir_at_any_depth_are_protected() -> TestResult {
    let layout = layout()?;
    assert_protected(&layout, "sec/ad.enc.yaml", "sec");
    fs::create_dir(path_in(&layout, "sec/deeper"))?;
    assert!(refused_place(&layout, &path_in(&layout, "sec/deeper/heartbeat")));
    Ok(())
}


#[test]
fn secrets_dir_is_protected_even_when_every_sops_file_sits_in_a_subdirectory() -> TestResult {
    let layout = layout()?;
    fs::create_dir(path_in(&layout, "sec/sub"))?;
    let heartbeat = path_in(&layout, "sec/heartbeat");
    let text = settings_text(&layout, &heartbeat, INTERVAL).replace("sops:ad.enc.yaml", "sops:sub/ad.enc.yaml");
    let message = parse_ad_export_settings(&text, &layout.file.display().to_string())
        .err()
        .map(|error| error.to_string());
    assert!(
        message.is_some_and(|found| found.contains("must not be a file of the service")),
        "secrets_dir itself is not protected"
    );
    Ok(())
}


#[test]
fn a_heartbeat_in_a_parent_of_a_protected_directory_is_accepted() -> TestResult {
    let layout = layout()?;
    assert!(parse_with(&layout, &path_in(&layout, "heartbeat")).is_ok());
    Ok(())
}


#[test]
fn a_symlinked_protected_directory_does_not_hide_a_snapshot_or_its_directory() -> TestResult {
    let layout = layout()?;
    std::os::unix::fs::symlink(path_in(&layout, "snap"), path_in(&layout, "slink"))?;
    let root = layout.root.path().display();
    let text = settings_text(&layout, &path_in(&layout, "snap/heartbeat"), INTERVAL)
        .replace(&format!("{root}/snap/acme.json"), &format!("{root}/slink/acme.json"));
    let file = layout.file.display().to_string();
    let refused = |heartbeat: &Path| {
        let candidate = text.replace(
            &path_in(&layout, "snap/heartbeat").display().to_string(),
            &heartbeat.display().to_string(),
        );
        parse_ad_export_settings(&candidate, &file)
            .err()
            .map_or_else(|| ACCEPTED.to_owned(), |error| error.to_string())
    };
    assert!(refused(&path_in(&layout, "snap/heartbeat")).contains("must not be a file of the service"));
    assert!(refused(&path_in(&layout, "snap/acme.json")).contains("must not be a file of the service"));
    fs::create_dir(path_in(&layout, "snap/deeper"))?;
    assert!(refused(&path_in(&layout, "snap/deeper/heartbeat")).contains("must not be a file of the service"));
    Ok(())
}


#[test]
fn the_threshold_beyond_the_healthcheck_cap_is_refused_naming_the_interval_only_with_a_heartbeat() -> TestResult {
    let layout = layout()?;
    let file = layout.file.display().to_string();
    let heartbeat = path_in(&layout, "run/heartbeat");
    let longest = ad_export::settings::round_seconds(1, DEADLINE);
    let edge = AGE_MAX_SECONDS - longest - HEARTBEAT_MARGIN_SECONDS;
    assert!(parse_ad_export_settings(&settings_text(&layout, &heartbeat, edge), &file).is_ok());
    let over = parse_ad_export_settings(&settings_text(&layout, &heartbeat, edge + 1), &file)
        .err()
        .map(|error| error.to_string());
    let message = over.ok_or("the threshold above the cap was accepted")?;
    assert!(message.contains("settings.interval_seconds"), "{message}");
    assert!(!message.contains(&heartbeat.display().to_string()), "{message}");
    let plain = settings_text(&layout, &heartbeat, edge + 1).replace(&format!("heartbeat_file: '{}'\n", heartbeat.display()), "");
    assert!(parse_ad_export_settings(&plain, &file).is_ok(), "no heartbeat, no threshold rule");
    Ok(())
}


#[test]
fn a_reload_that_moves_a_ca_file_onto_the_heartbeat_is_refused() -> TestResult {
    let layout = layout()?;
    let heartbeat = path_in(&layout, "run/heartbeat");
    fs::write(&layout.file, settings_text(&layout, &heartbeat, INTERVAL))?;
    assert!(load_served(&layout.file, [0; SALT_BYTES]).is_ok());
    let moved = settings_text(&layout, &heartbeat, INTERVAL)
        .replace(&format!("{}/cad/ca.pem", layout.root.path().display()), &heartbeat.display().to_string());
    fs::write(&layout.file, moved)?;
    let message = load_ad_export_settings(&layout.file)
        .err()
        .map_or_else(|| ACCEPTED.to_owned(), |error| error.to_string());
    assert!(
        message.contains("a snapshot_file is also") || message.contains("settings.heartbeat_file"),
        "{message}"
    );
    let sops_moved = settings_text(&layout, &heartbeat, INTERVAL).replace("sops:ad.enc.yaml", "sops:../run/heartbeat.yaml");
    fs::write(&layout.file, sops_moved)?;
    assert!(load_ad_export_settings(&layout.file).is_err());
    Ok(())
}


fn prepared(layout: &Layout, heartbeat: &Path) -> Result<Result<(), PrepareError>, Box<dyn std::error::Error>> {
    let settings = parse_with(layout, heartbeat)?;
    Ok(prepare_heartbeat(&settings, &layout.file))
}


fn assert_hard_link_is_shared(name: &str, target: &str) -> TestResult {
    let layout = layout()?;
    let target_path = path_in(&layout, target);
    fs::write(&target_path, b"precious")?;
    let heartbeat = path_in(&layout, "run/heartbeat");
    fs::hard_link(&target_path, &heartbeat)?;
    let outcome = prepared(&layout, &heartbeat)?;
    assert!(matches!(outcome, Err(PrepareError::Stale(HeartbeatError::Shared))), "{name}: {outcome:?}");
    assert_eq!(fs::read(&target_path)?, b"precious", "{name}: the file was kept");
    Ok(())
}


#[test]
fn a_heartbeat_hard_linked_to_the_settings_file_is_refused_and_kept() -> TestResult {
    assert_hard_link_is_shared("settings", "cfg/settings.yaml")
}


#[test]
fn a_heartbeat_hard_linked_to_the_audit_file_is_refused_and_kept() -> TestResult {
    assert_hard_link_is_shared("audit", "aud/audit.log")
}


#[test]
fn a_heartbeat_hard_linked_to_the_age_key_is_refused_and_kept() -> TestResult {
    assert_hard_link_is_shared("age", "agek/age.key")
}


#[test]
fn a_heartbeat_hard_linked_to_a_snapshot_is_refused_and_kept() -> TestResult {
    assert_hard_link_is_shared("snapshot", "snap/acme.json")
}


#[test]
fn a_heartbeat_hard_linked_to_a_ca_file_is_refused_and_kept() -> TestResult {
    assert_hard_link_is_shared("ca", "cad/ca.pem")
}


#[test]
fn a_heartbeat_hard_linked_to_the_sops_file_is_refused_and_kept() -> TestResult {
    assert_hard_link_is_shared("sops", "sec/ad.enc.yaml")
}


#[test]
fn a_leaf_symlink_to_a_snapshot_is_removed_and_the_snapshot_kept() -> TestResult {
    let layout = layout()?;
    let snapshot = path_in(&layout, "snap/acme.json");
    fs::write(&snapshot, b"precious")?;
    let heartbeat = path_in(&layout, "run/heartbeat");
    std::os::unix::fs::symlink(&snapshot, &heartbeat)?;
    assert!(prepared(&layout, &heartbeat)?.is_ok());
    assert!(fs::symlink_metadata(&heartbeat).is_err(), "the link is gone");
    assert_eq!(fs::read(&snapshot)?, b"precious");
    Ok(())
}


#[test]
fn a_fifo_at_the_heartbeat_path_is_removed_and_a_stale_empty_file_too() -> TestResult {
    let layout = layout()?;
    let heartbeat = path_in(&layout, "run/heartbeat");
    rustix::fs::mknodat(
        rustix::fs::CWD,
        &heartbeat,
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(PRIVATE_MODE),
        0,
    )?;
    assert!(prepared(&layout, &heartbeat)?.is_ok());
    assert!(fs::symlink_metadata(&heartbeat).is_err());
    fs::write(&heartbeat, b"")?;
    fs::set_permissions(&heartbeat, std::os::unix::fs::PermissionsExt::from_mode(PRIVATE_MODE))?;
    assert!(prepared(&layout, &heartbeat)?.is_ok());
    assert!(!heartbeat.exists());
    assert!(prepared(&layout, &heartbeat)?.is_ok(), "an absent file is fine");
    Ok(())
}


#[test]
fn a_stale_file_with_content_is_refused_and_a_setting_refused_at_prepare_names_the_field() -> TestResult {
    let layout = layout()?;
    let heartbeat = path_in(&layout, "run/heartbeat");
    fs::write(&heartbeat, b"not empty")?;
    fs::set_permissions(&heartbeat, std::os::unix::fs::PermissionsExt::from_mode(PRIVATE_MODE))?;
    let outcome = prepared(&layout, &heartbeat)?;
    assert!(matches!(outcome, Err(PrepareError::Stale(HeartbeatError::NotEmpty))), "{outcome:?}");
    let mut settings = parse_with(&layout, &heartbeat)?;
    settings.heartbeat_file = Some(path_in(&layout, "aud/audit.log").display().to_string());
    let refused = prepare_heartbeat(&settings, &layout.file)
        .err()
        .map_or_else(|| ACCEPTED.to_owned(), |error| error.to_string());
    assert!(
        refused.starts_with("settings.heartbeat_file must not be a file of the service"),
        "{refused}"
    );
    settings.heartbeat_file = None;
    assert!(prepare_heartbeat(&settings, &layout.file).is_ok());
    Ok(())
}


#[test]
fn the_heartbeat_hard_linked_at_a_tenants_temp_name_is_temp_protected_and_kept() -> TestResult {
    let mut lab = lab(1)?;
    let heartbeat = with_heartbeat(&mut lab)?;
    fs::write(&heartbeat, b"")?;
    let temp = lab.root.path().join("d0").join(temp_name("t0.json"));
    fs::hard_link(&heartbeat, &temp)?;
    let planned = plan_targets(&lab.settings, Path::new(&lab.file), geteuid().as_raw());
    assert!(matches!(planned.first(), Some(Err(WriteError::TempProtected))), "{:?}", planned.first());
    assert!(heartbeat.exists());
    Ok(())
}


#[test]
fn a_snapshot_that_is_the_heartbeat_by_hard_link_is_a_collision() -> TestResult {
    let mut lab = lab(1)?;
    let heartbeat = with_heartbeat(&mut lab)?;
    fs::write(&heartbeat, b"")?;
    fs::hard_link(&heartbeat, lab.root.path().join("d0").join("t0.json"))?;
    let planned = plan_targets(&lab.settings, Path::new(&lab.file), geteuid().as_raw());
    assert!(matches!(planned.first(), Some(Err(WriteError::Collision(0)))), "{:?}", planned.first());
    Ok(())
}


const CANNOT_BE_ABSOLUTE: &str = "a path of the service cannot be made absolute";


#[test]
fn a_path_that_cannot_be_made_absolute_is_a_named_refusal_at_every_step_and_dots_are_folded() -> TestResult {
    let lab = lab(1)?;
    let mut settings = lab.settings.clone();
    settings.heartbeat_file = Some("/hb/heartbeat".to_owned());
    assert_eq!(check_snapshot(&settings, Path::new("")), Err(CANNOT_BE_ABSOLUTE));
    assert!(check_snapshot(&settings, Path::new(&lab.file)).is_ok());
    let mut no_secrets = settings.clone();
    no_secrets.secrets_dir = String::new();
    assert_eq!(check_snapshot(&no_secrets, Path::new(&lab.file)), Err(CANNOT_BE_ABSOLUTE));
    let mut no_audit = settings.clone();
    no_audit.audit_file = String::new();
    assert_eq!(check_snapshot(&no_audit, Path::new(&lab.file)), Err(CANNOT_BE_ABSOLUTE));
    let protected = protected_of(&settings, Path::new(&lab.file))?;
    assert_eq!(check_heartbeat(Path::new(""), &protected), Err(CANNOT_BE_ABSOLUTE));
    let prepared = prepare_heartbeat(&settings, Path::new(""));
    assert!(matches!(prepared, Err(PrepareError::Setting(CANNOT_BE_ABSOLUTE))), "{prepared:?}");
    assert_eq!(absolute_clean(Path::new("/a/b/../c"))?, PathBuf::from("/a/c"));
    assert_eq!(check_heartbeat(Path::new("/a/../hb/heartbeat"), &protected), Ok(()));
    Ok(())
}
