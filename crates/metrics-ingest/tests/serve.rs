#![cfg(unix)]
#[path = "../../siem-ingest/tests/nats_stub/mod.rs"]
mod nats_stub;
mod serve_support;


use core_audit::log::continue_log;
use core_audit::model::Outcome;
use core_config::error::WatchError;
use core_config::heartbeat::HeartbeatError;
use core_config::reload::{reload_entry, ReloadContext};
use metrics_ingest::consumer_settings::context_for;
use metrics_ingest::consumer_settings::{ConsumerSettingsError, OpenError};
use metrics_ingest::serve::{audit_to_file, exit_status, install_logging, run, Exit, ServeError, EXIT_CYCLE_CAP, EXIT_STOPPED, USAGE};
use nats_stub::{kill_connections, lock, start_stub, wait_until, Queued, Stub};
use serve_support::types::{TestError, TestResult};
use serve_support::{settings_text, write_settings, EVENT};
use siem_ingest::error::NatsError;
use std::fs::{self, File};
use std::io::{self, ErrorKind};
use std::net::TcpListener;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock};
use std::thread::spawn;
use tempfile::{tempdir, TempDir};


static SUBSCRIBER: LazyLock<bool> = LazyLock::new(|| {
    let subscriber = tracing_subscriber::fmt().with_writer(io::sink).finish();
    tracing::subscriber::set_global_default(subscriber).is_ok()
});


const TWO: usize = 2;


const TWO_LINKS: u64 = 2;


const LONG_DIFF: usize = 10_000;


fn arguments(path: &Path) -> Vec<String> {
    vec![path.display().to_string()]
}


fn failure_of(path: &Path) -> Result<ServeError, TestError> {
    let stop = Arc::new(AtomicBool::new(true));
    run(&arguments(path), &stop, 1).err().ok_or_else(|| "the service started".into())
}


#[test]
fn the_exit_status_names_the_cycle_cap() -> TestResult {
    assert_eq!(exit_status(Exit::Stopped), EXIT_STOPPED);
    assert_eq!(exit_status(Exit::CycleCap), EXIT_CYCLE_CAP);
    assert_ne!(EXIT_CYCLE_CAP, EXIT_STOPPED);
    assert_eq!(format!("{:?} {:?}", Exit::Stopped, ServeError::Usage), "Stopped Usage");
    Ok(())
}


#[test]
fn a_wrong_argument_count_is_the_usage() -> TestResult {
    let stop = Arc::new(AtomicBool::new(true));
    assert!(matches!(run(&[], &stop, 1), Err(ServeError::Usage)));
    assert!(matches!(run(&["a".to_owned(), "b".to_owned()], &stop, 1), Err(ServeError::Usage)));
    assert_eq!(ServeError::Usage.to_string(), USAGE);
    Ok(())
}


#[test]
fn a_missing_or_invalid_settings_file_is_refused() -> TestResult {
    let dir = tempdir()?;
    let missing = failure_of(&dir.path().join("absent.yaml"))?;
    assert!(matches!(missing, ServeError::Config(_)), "{missing}");
    assert!(missing.to_string().contains("absent.yaml"), "{missing}");
    let invalid = write_settings(dir.path(), "audit_file: [\n")?;
    assert!(matches!(failure_of(&invalid)?, ServeError::Config(_)));
    Ok(())
}


#[test]
fn a_settings_file_without_an_absolute_audit_file_is_refused_at_start() -> TestResult {
    let dir = tempdir()?;
    let none = write_settings(dir.path(), "ingest:\n  nats_consumer: metrics-ingest\n")?;
    let refused = failure_of(&none)?;
    assert!(matches!(refused, ServeError::AuditPath(_)), "{refused}");
    assert!(refused.to_string().contains("audit_file"), "{refused}");
    let relative = write_settings(dir.path(), "audit_file: audit.log\n")?;
    assert!(matches!(failure_of(&relative)?, ServeError::AuditPath(_)));
    Ok(())
}


#[test]
fn an_audit_file_that_cannot_be_opened_is_refused_at_start() -> TestResult {
    let dir = tempdir()?;
    let audit = dir.path().join("absent-directory").join("audit.log");
    let path = write_settings(dir.path(), &settings_text(1, &audit, ""))?;
    let refused = failure_of(&path)?;
    assert!(matches!(refused, ServeError::Audit(_)), "{refused}");
    assert!(refused.to_string().contains("audit file"), "{refused}");
    Ok(())
}


#[test]
fn an_invalid_ingest_section_is_refused_at_start() -> TestResult {
    let dir = tempdir()?;
    let audit = dir.path().join("audit.log");
    let path = write_settings(dir.path(), &settings_text(1, &audit, "").replace("metric_samples", "bad`table"))?;
    let refused = failure_of(&path)?;
    assert!(matches!(refused, ServeError::Open(_)), "{refused}");
    Ok(())
}


#[test]
fn a_stop_that_is_already_raised_runs_no_cycle_and_the_audit_file_exists() -> TestResult {
    let dir = tempdir()?;
    let audit = dir.path().join("audit.log");
    let path = write_settings(dir.path(), &settings_text(1, &audit, ""))?;
    let stop = Arc::new(AtomicBool::new(true));
    assert_eq!(run(&arguments(&path), &stop, 1)?, Exit::Stopped);
    assert!(audit.exists());
    Ok(())
}


#[test]
fn a_loop_that_reaches_its_cycle_cap_is_reported_as_such() -> TestResult {
    assert!(*SUBSCRIBER);
    let dir = tempdir()?;
    let audit = dir.path().join("audit.log");
    let held = TcpListener::bind("127.0.0.1:0")?;
    let path = write_settings(dir.path(), &settings_text(held.local_addr()?.port(), &audit, ""))?;
    let stop = Arc::new(AtomicBool::new(false));
    assert_eq!(run(&arguments(&path), &stop, 1)?, Exit::CycleCap);
    assert!(!stop.load(Ordering::SeqCst));
    Ok(())
}


#[test]
fn a_configured_spool_is_polled_beside_the_loop_and_stops_with_it() -> TestResult {
    assert!(*SUBSCRIBER);
    let dir = tempdir()?;
    let audit = dir.path().join("audit.log");
    let held = TcpListener::bind("127.0.0.1:0")?;
    let extra = format!("relay_spool:\n  dir: {}\n  relay_name: edge-1\n", dir.path().display());
    let path = write_settings(dir.path(), &settings_text(held.local_addr()?.port(), &audit, &extra))?;
    let stop = Arc::new(AtomicBool::new(false));
    assert_eq!(run(&arguments(&path), &stop, 1)?, Exit::CycleCap);
    Ok(())
}


#[test]
fn one_served_round_stores_nothing_old_dead_letters_a_bad_identity_then_the_stop_ends_the_loop() -> TestResult {
    let dir = tempdir()?;
    let audit = dir.path().join("audit.log");
    let stub = start_stub(None, |state| {
        state.queue.push_back(Queued {
            subject: "events.a".to_owned(),
            payload: EVENT.as_bytes().to_vec(),
            extra_headers: 0,
            repeated_values: 0,
            message_ids: vec!["a:agent1:1:0".to_owned()],
        });
        state.queue.push_back(Queued {
            subject: "events.a".to_owned(),
            payload: EVENT.as_bytes().to_vec(),
            extra_headers: 0,
            repeated_values: 0,
            message_ids: Vec::new(),
        });
    })?;
    let path = write_settings(dir.path(), &settings_text(stub.port, &audit, ""))?;
    let stop = Arc::new(AtomicBool::new(false));
    let raise = Arc::clone(&stop);
    let observed = Stub {
        port: stub.port,
        hub: Arc::clone(&stub.hub),
    };
    let watcher = spawn(move || {
        let outcome = wait_until(&observed, |state| state.acks.len() >= TWO && !state.published.is_empty()).map_err(|error| error.to_string());
        raise.store(true, Ordering::SeqCst);
        outcome
    });
    assert_eq!(run(&arguments(&path), &stop, u64::MAX)?, Exit::Stopped);
    watcher.join().map_err(|_| "the watcher panicked")??;
    {
        let state = lock(&stub.hub);
        assert_eq!(state.acks.len(), TWO);
        let letter = state.published.first().ok_or("no dead letter")?;
        assert_eq!(letter.subject, "dead.events.a");
        assert_eq!(letter.payload, EVENT.as_bytes());
        assert!(letter.headers.contains("identity_unusable"), "{}", letter.headers);
    }
    kill_connections(&stub);
    Ok(())
}


#[test]
fn a_failed_audit_append_is_an_error_for_the_engine() -> TestResult {
    assert!(*SUBSCRIBER);
    let dir = tempdir()?;
    let file = dir.path().join("audit.log");
    fs::write(&file, "")?;
    let audit = audit_to_file(&Arc::new(continue_log(File::open(&file)?)?));
    let context: ReloadContext = context_for(&file, "ingest");
    let entry = reload_entry(
        &context,
        Outcome::Success,
        [("result", "applied".to_owned()), ("diff", "x".repeat(LONG_DIFF))],
    );
    assert!(audit(entry).is_err());
    Ok(())
}


#[test]
fn an_invalid_log_directive_is_refused_before_any_subscriber_is_installed() -> TestResult {
    let refused = install_logging(Some("target=notalevel"));
    assert!(matches!(refused, Err(ServeError::Directives(_))));
    Ok(())
}


#[test]
fn every_failure_kind_has_a_fixed_one_line_text() -> TestResult {
    let watch = ServeError::from(WatchError::FileName(PathBuf::from("bad name")));
    assert!(watch.to_string().starts_with("cannot watch the settings file"), "{watch}");
    let nats = ServeError::from(NatsError::CaEmpty);
    assert!(!nats.to_string().is_empty());
    let signals = ServeError::from(io::Error::other("no handler"));
    assert!(signals.to_string().starts_with("cannot register the signal handlers"), "{signals}");
    let open = ServeError::from(OpenError::Ingest(ConsumerSettingsError::Refused { field: "x", reason: "y" }));
    assert_eq!(open.to_string(), "x y");
    let audit_path = ServeError::from(ConsumerSettingsError::Refused {
        field: "audit_file",
        reason: "z",
    });
    assert_eq!(audit_path.to_string(), "audit_file z");
    Ok(())
}


const AUDIT_TEXT: &str = "audit bytes";


const PRIVATE_MODE: u32 = 0o600;


struct Setup {
    dir: TempDir,
    audit: PathBuf,
    heartbeat: PathBuf,
}


fn heartbeat_setup() -> Result<Setup, TestError> {
    let dir = tempdir()?;
    let audit = dir.path().join("audit.log");
    let heartbeat = dir.path().join("beat");
    Ok(Setup { dir, audit, heartbeat })
}


fn settings_with(setup: &Setup, port: u16, extra_ingest: &str, heartbeat: &Path) -> Result<PathBuf, TestError> {
    let text = format!(
        "{}heartbeat_file: {}\n",
        settings_text(port, &setup.audit, extra_ingest),
        heartbeat.display()
    );
    write_settings(setup.dir.path(), &text)
}


fn start_with(path: &Path, stopped: bool, cycles: u64) -> Result<Exit, ServeError> {
    let stop = Arc::new(AtomicBool::new(stopped));
    run(&[path.display().to_string()], &stop, cycles)
}


fn refused_heartbeat(path: &Path) -> Result<HeartbeatError, TestError> {
    match start_with(path, true, 1) {
        Err(ServeError::Heartbeat(refusal)) => Ok(refusal),
        other => Err(format!("not a heartbeat refusal: {other:?}").into()),
    }
}


fn write_private(path: &Path, text: &str) -> TestResult {
    fs::write(path, text)?;
    fs::set_permissions(path, fs::Permissions::from_mode(PRIVATE_MODE))?;
    Ok(())
}


fn audit_untouched(setup: &Setup) -> TestResult {
    assert_eq!(fs::read_to_string(&setup.audit)?, AUDIT_TEXT);
    Ok(())
}


#[test]
fn a_stop_before_serving_leaves_no_heartbeat_and_removes_a_stale_one() -> TestResult {
    let setup = heartbeat_setup()?;
    let path = settings_with(&setup, 1, "", &setup.heartbeat)?;
    assert_eq!(start_with(&path, true, 1)?, Exit::Stopped);
    assert!(!setup.heartbeat.exists());
    write_private(&setup.heartbeat, "")?;
    assert_eq!(start_with(&path, true, 1)?, Exit::Stopped);
    assert!(!setup.heartbeat.exists());
    Ok(())
}


#[test]
fn a_fifo_and_a_symlink_at_the_path_are_removed_and_the_target_is_untouched() -> TestResult {
    let setup = heartbeat_setup()?;
    let victim = setup.dir.path().join("victim");
    write_private(&victim, AUDIT_TEXT)?;
    let path = settings_with(&setup, 1, "", &setup.heartbeat)?;
    symlink(&victim, &setup.heartbeat)?;
    assert_eq!(start_with(&path, true, 1)?, Exit::Stopped);
    assert!(fs::symlink_metadata(&setup.heartbeat).is_err());
    assert_eq!(fs::read_to_string(&victim)?, AUDIT_TEXT);
    assert!(Command::new("mkfifo").arg(&setup.heartbeat).status()?.success());
    assert_eq!(start_with(&path, true, 1)?, Exit::Stopped);
    assert!(fs::symlink_metadata(&setup.heartbeat).is_err());
    Ok(())
}


#[test]
fn a_non_empty_file_at_the_path_is_refused_and_kept() -> TestResult {
    let setup = heartbeat_setup()?;
    write_private(&setup.heartbeat, "keep me")?;
    let path = settings_with(&setup, 1, "", &setup.heartbeat)?;
    assert_eq!(refused_heartbeat(&path)?, HeartbeatError::NotEmpty);
    assert_eq!(fs::read_to_string(&setup.heartbeat)?, "keep me");
    Ok(())
}


#[test]
fn a_hard_link_of_the_audit_file_is_refused_and_both_names_stay() -> TestResult {
    let setup = heartbeat_setup()?;
    write_private(&setup.audit, AUDIT_TEXT)?;
    fs::hard_link(&setup.audit, &setup.heartbeat)?;
    let path = settings_with(&setup, 1, "", &setup.heartbeat)?;
    assert_eq!(refused_heartbeat(&path)?, HeartbeatError::Shared);
    audit_untouched(&setup)?;
    assert_eq!(fs::metadata(&setup.heartbeat)?.nlink(), TWO_LINKS);
    Ok(())
}


#[test]
fn a_hard_link_of_a_store_settings_file_is_refused_and_both_names_stay() -> TestResult {
    let setup = heartbeat_setup()?;
    let password = setup.dir.path().join("clickhouse.password");
    write_private(&password, "secret")?;
    fs::hard_link(&password, &setup.heartbeat)?;
    let extra = format!("  clickhouse_password_file: {}\n", password.display());
    let path = settings_with(&setup, 1, &extra, &setup.heartbeat)?;
    assert_eq!(refused_heartbeat(&path)?, HeartbeatError::Shared);
    assert_eq!(fs::read_to_string(&password)?, "secret");
    assert_eq!(fs::metadata(&setup.heartbeat)?.nlink(), TWO_LINKS);
    Ok(())
}


#[test]
fn a_hard_link_of_the_settings_file_is_refused_and_both_names_stay() -> TestResult {
    let setup = heartbeat_setup()?;
    let path = settings_with(&setup, 1, "", &setup.heartbeat)?;
    fs::hard_link(&path, &setup.heartbeat)?;
    assert_eq!(refused_heartbeat(&path)?, HeartbeatError::Shared);
    assert_eq!(fs::metadata(&path)?.nlink(), TWO_LINKS);
    assert!(fs::read_to_string(&setup.heartbeat)?.contains("heartbeat_file"));
    Ok(())
}


#[test]
fn a_protected_file_reached_through_a_symlinked_parent_is_refused_and_kept() -> TestResult {
    let setup = heartbeat_setup()?;
    write_private(&setup.audit, AUDIT_TEXT)?;
    let alias = setup.dir.path().join("alias");
    symlink(setup.dir.path(), &alias)?;
    let path = settings_with(&setup, 1, "", &alias.join("audit.log"))?;
    let refusal = refused_heartbeat(&path);
    assert!(
        matches!(
            refusal,
            Ok(HeartbeatError::Io {
                kind: ErrorKind::NotADirectory
            })
        ),
        "{refusal:?}"
    );
    audit_untouched(&setup)?;
    Ok(())
}


#[test]
fn a_heartbeat_setting_that_names_a_service_file_is_refused_at_start() -> TestResult {
    let setup = heartbeat_setup()?;
    let same_as_audit = settings_with(&setup, 1, "", &setup.audit)?;
    assert!(matches!(start_with(&same_as_audit, true, 1), Err(ServeError::Config(_))));
    let relative = settings_with(&setup, 1, "", Path::new("beat"))?;
    assert!(matches!(start_with(&relative, true, 1), Err(ServeError::Config(_))));
    assert!(!setup.audit.exists());
    Ok(())
}


#[test]
fn a_service_that_reached_its_bus_touches_the_file_after_its_first_cycle() -> TestResult {
    let setup = heartbeat_setup()?;
    let stub = start_stub(None, |_| ())?;
    let path = settings_with(&setup, stub.port, "", &setup.heartbeat)?;
    let outcome = start_with(&path, false, 1);
    kill_connections(&stub);
    assert_eq!(outcome?, Exit::CycleCap);
    assert_eq!(fs::metadata(&setup.heartbeat)?.len(), 0);
    Ok(())
}


#[test]
fn a_service_whose_bus_does_not_answer_never_touches_the_file() -> TestResult {
    let setup = heartbeat_setup()?;
    let held = TcpListener::bind("127.0.0.1:0")?;
    let path = settings_with(&setup, held.local_addr()?.port(), "", &setup.heartbeat)?;
    assert_eq!(start_with(&path, false, 1)?, Exit::CycleCap);
    assert!(!setup.heartbeat.exists());
    Ok(())
}
