#![cfg(unix)]
mod common;


use common::types::TestResult;
use core_audit::error::AuditError;
use core_audit::log::{append, genesis_log};
use core_audit::model::NewEntry;
use core_config::error::ConfigError;
use core_config::heartbeat::{beat_if_reached, HeartbeatState, Verdict, HEARTBEAT_PERIOD_SECONDS};
use core_config::reload::{reload, ReloadOutcome};
use core_config::types::SharedAuditFn;
use core_pg::settings::PgSettings;
use metrics_ingest::agent_writer::idle_front;
use metrics_ingest::cardinality::CardinalityState;
use metrics_ingest::consume::{run_loop, Hooks, LoopSummary};
use metrics_ingest::consumer_settings::{open_consumer, ConsumerFile};
use metrics_ingest::heartbeat::{check_heartbeat_setting, heartbeat_others, pulse_due, pulse_once, real_now, Beating, Pulse, HEARTBEAT_PERIOD_MS};
use metrics_ingest::insert::{Batch, InsertError};
use metrics_ingest::settings::MetricsSettings;
use siem_ingest::model::{Delivery, Wiring};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime};
use tempfile::tempdir;


const NOW: u64 = 1_790_230_470_084_404_000;


const CAP: u64 = 100;


const RETRY_CAP_SECONDS: u64 = 300;


const THREE: u64 = 3;


const TWO: u64 = 2;


const TWO_SLEEPS: usize = 2;


const FIVE_CYCLES: usize = 5;


const THREE_CYCLES: usize = 3;


const MILLIS: u64 = 1000;


const MAX_PATH: usize = 4096;


const HALF_PERIOD_MS: u64 = HEARTBEAT_PERIOD_MS / 2;


const EVENT: &str = r#"{"event":{"dataset":"ostyr.host_metrics"},"host":{"name":"claimed"},"metrics":{"system.uptime":5}}"#;


const BAD_EVENT: &str = r#"{"event":{"dataset":"ostyr.host_metrics"},"metrics":"#;


const BASE: &str = "audit_file: /var/lib/metrics/audit.log\ningest:\n  nats_consumer: metrics-ingest\n  clickhouse_table: metric_samples\n  backoff_initial_ms: 500000\n  backoff_max_ms: 500000\n  max_batch_messages: 5\nlimits:\n  max_batch_rows: 100\n";


fn held<Item>(mutex: &Mutex<Item>) -> MutexGuard<'_, Item> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}


fn audit() -> Arc<SharedAuditFn> {
    let log = genesis_log(io::sink());
    Arc::new(move |entry: NewEntry| -> Result<_, AuditError> { append(&log, entry) })
}


fn delivery(payload: &str) -> Delivery {
    Delivery {
        subject: "events.a".to_owned(),
        payload: payload.as_bytes().to_vec(),
        token: 1,
        message_ids: vec!["a:agent:1:0".to_owned()],
        stored_nanos: Some(NOW),
        stream_sequence: None,
    }
}


fn scripted_wiring(plan: &'static [&'static str], calls: &Arc<AtomicUsize>) -> Wiring {
    let counter = Arc::clone(calls);
    Wiring {
        fetch: Box::new(move |_| {
            let index = counter.fetch_add(1, Ordering::SeqCst);
            match plan.get(index).copied() {
                Some("down") => Err("the bus is down".into()),
                Some("event") => Ok(vec![delivery(EVENT)]),
                Some("bad") => Ok(vec![delivery(BAD_EVENT)]),
                _ => Ok(Vec::new()),
            }
        }),
        ack: Box::new(|_, _| Ok(())),
        dead_letter: Box::new(|_, _, _| Ok(())),
        progress: Arc::new(|| Ok(())),
        pulls: Default::default(),
    }
}


struct Run {
    summary: LoopSummary,
    seen: Vec<bool>,
    sleeps: Vec<Duration>,
    sent: u64,
}


fn drive(plan: &'static [&'static str], send_fails: bool, step_ms: u64, heartbeat: &Path) -> Result<Run, Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let settings = dir.path().join("metrics.yaml");
    fs::write(&settings, BASE)?;
    let engines = open_consumer(settings, &audit())?;
    let calls = Arc::new(AtomicUsize::new(0));
    let mut wiring = scripted_wiring(plan, &calls);
    let sent = Arc::new(AtomicUsize::new(0));
    let sent_count = Arc::clone(&sent);
    let send = move |_: &MetricsSettings, batches: &[Batch]| -> Result<usize, InsertError> {
        sent_count.fetch_add(1, Ordering::SeqCst);
        if send_fails {
            Err(InsertError { sent: 0 })
        } else {
            Ok(batches.len())
        }
    };
    let sleeps: Arc<Mutex<Vec<Duration>>> = Arc::default();
    let sleep_log = Arc::clone(&sleeps);
    let sleep = move |delay: Duration| held(&sleep_log).push(delay);
    let clock = Arc::new(AtomicU64::new(0));
    let beat_clock = Arc::clone(&clock);
    let now_clock = move || (beat_clock.load(Ordering::SeqCst), SystemTime::now());
    let beating = Beating {
        path: Some(heartbeat),
        now: &now_clock,
        touch: beat_if_reached,
    };
    let now = || NOW;
    let hooks = Hooks {
        now: &now,
        sleep: &sleep,
        send: &send,
        beating: &beating,
        max_cycles: CAP,
    };
    let seen: Arc<Mutex<Vec<bool>>> = Arc::default();
    let seen_log = Arc::clone(&seen);
    let watched = heartbeat.to_path_buf();
    let stop_calls = Arc::clone(&calls);
    let plan_len = plan.len();
    let stop = move || {
        held(&seen_log).push(watched.exists());
        clock.fetch_add(step_ms, Ordering::SeqCst);
        stop_calls.load(Ordering::SeqCst) >= plan_len
    };
    let summary = run_loop(
        &mut wiring,
        &engines,
        (&mut CardinalityState::default(), &mut idle_front()),
        (&hooks, &stop),
    );
    let seen_out = held(&seen).clone();
    let sleeps_out = held(&sleeps).clone();
    Ok(Run {
        summary,
        seen: seen_out,
        sleeps: sleeps_out,
        sent: u64::try_from(sent.load(Ordering::SeqCst))?,
    })
}


#[test]
fn nothing_is_touched_before_the_first_cycle_or_while_a_store_is_unreached() -> TestResult {
    let dir = tempdir()?;
    let file = dir.path().join("beat");
    let run = drive(&["down", "event", "event", "empty"], true, 0, &file)?;
    assert_eq!(run.seen, vec![false, false, false, false, true]);
    assert_eq!(run.summary.touches, 1);
    assert_eq!(run.summary.verdict_changes, THREE);
    assert_eq!(run.sent, TWO);
    assert_eq!(run.summary.failures, THREE);
    Ok(())
}


#[test]
fn an_unreached_round_waits_at_most_the_retry_cap_even_with_a_long_backoff() -> TestResult {
    let dir = tempdir()?;
    let file = dir.path().join("beat");
    let run = drive(&["down", "event"], true, 0, &file)?;
    assert_eq!(run.sleeps, vec![Duration::from_secs(RETRY_CAP_SECONDS); TWO_SLEEPS]);
    Ok(())
}


#[test]
fn a_clickhouse_that_answers_after_a_failure_brings_the_file_back() -> TestResult {
    let dir = tempdir()?;
    let file = dir.path().join("beat");
    let run = drive(&["event"], false, 0, &file)?;
    assert_eq!(run.seen, vec![false, true]);
    assert_eq!((run.sent, run.summary.verdict_changes, run.summary.failures), (1, 0, 0));
    Ok(())
}


#[test]
fn a_malformed_event_never_makes_the_service_unhealthy() -> TestResult {
    let dir = tempdir()?;
    let file = dir.path().join("beat");
    let run = drive(&["bad", "bad"], true, 0, &file)?;
    assert_eq!(run.seen, vec![false, true, true]);
    assert_eq!((run.sent, run.summary.verdict_changes, run.summary.failures), (0, 0, 0));
    Ok(())
}


#[test]
fn the_file_is_touched_once_per_period_at_the_cycle_boundary() -> TestResult {
    let dir = tempdir()?;
    let file = dir.path().join("beat");
    let run = drive(&["empty"; FIVE_CYCLES], false, HALF_PERIOD_MS, &file)?;
    assert_eq!(run.summary.touches, THREE);
    Ok(())
}


#[test]
fn a_failing_touch_never_stops_the_loop() -> TestResult {
    let dir = tempdir()?;
    let file = dir.path().join("beat");
    fs::write(&file, "not empty")?;
    let run = drive(&["empty"; THREE_CYCLES], false, HEARTBEAT_PERIOD_MS, &file)?;
    assert_eq!(
        (run.summary.cycles, run.summary.touches, run.summary.touch_failures),
        (THREE, THREE, THREE)
    );
    assert_eq!(fs::read_to_string(&file)?, "not empty");
    Ok(())
}


#[test]
fn a_loop_without_a_heartbeat_file_touches_nothing() -> TestResult {
    let counter = AtomicU64::new(0);
    let now = || (counter.fetch_add(1, Ordering::SeqCst), SystemTime::now());
    let beating = Beating {
        path: None,
        now: &now,
        touch: beat_if_reached,
    };
    let pulse = pulse_once(Pulse::default(), &beating, Verdict::Reached);
    assert_eq!(pulse, Pulse::default());
    assert_eq!(counter.load(Ordering::SeqCst), 1);
    Ok(())
}


#[test]
fn an_unreached_boundary_does_not_spend_the_period() -> TestResult {
    let dir = tempdir()?;
    let file = dir.path().join("beat");
    let now = || (0, SystemTime::now());
    let beating = Beating {
        path: Some(&file),
        now: &now,
        touch: beat_if_reached,
    };
    let unreached = pulse_once(
        Pulse::default(),
        &beating,
        Verdict::Unreached {
            store: core_config::heartbeat::StoreName::Nats,
        },
    );
    assert_eq!(unreached, Pulse::default());
    assert!(!file.exists());
    let reached = pulse_once(unreached, &beating, Verdict::Reached);
    assert_eq!((reached.touches, reached.last_ms), (1, Some(0)));
    assert!(file.exists());
    fs::remove_file(&file)?;
    assert_eq!(pulse_once(reached, &beating, Verdict::Reached), reached);
    assert!(!file.exists());
    assert_eq!(reached.state, HeartbeatState::default());
    Ok(())
}


#[test]
fn the_period_is_the_core_config_cadence() -> TestResult {
    assert_eq!(HEARTBEAT_PERIOD_MS, HEARTBEAT_PERIOD_SECONDS * MILLIS);
    assert!(pulse_due(None, 0));
    assert!(!pulse_due(Some(0), HEARTBEAT_PERIOD_MS - 1));
    assert!(pulse_due(Some(0), HEARTBEAT_PERIOD_MS));
    assert!(!pulse_due(Some(HEARTBEAT_PERIOD_MS), 0));
    let (first, _) = real_now();
    let (second, _) = real_now();
    assert!(second >= first);
    Ok(())
}


fn file_with(heartbeat: &str) -> ConsumerFile {
    ConsumerFile {
        audit_file: PathBuf::from("/var/lib/metrics/audit.log"),
        heartbeat_file: Some(PathBuf::from(heartbeat)),
        ..ConsumerFile::default()
    }
}


fn refusal_of(file: &ConsumerFile) -> Result<String, Box<dyn std::error::Error>> {
    match check_heartbeat_setting(file, Path::new("/etc/metrics.yaml")) {
        Err(ConfigError::WatchedFile { file: name, reason }) => Ok(format!("{name}: {reason}")),
        other => Err(format!("not refused: {other:?}").into()),
    }
}


#[test]
fn the_heartbeat_setting_is_absolute_bounded_and_none_of_the_files_the_service_reads() -> TestResult {
    assert!(check_heartbeat_setting(&file_with("/run/ostyr-heartbeat/beat"), Path::new("/etc/metrics.yaml")).is_ok());
    assert!(check_heartbeat_setting(&ConsumerFile::default(), Path::new("/etc/metrics.yaml")).is_ok());
    assert!(refusal_of(&file_with("beat"))?.contains("absolute"));
    assert!(refusal_of(&file_with(&format!("/{}", "a".repeat(MAX_PATH))))?.contains("too long"));
    assert!(refusal_of(&file_with("/run/../etc/beat"))?.contains(".."));
    assert!(refusal_of(&file_with("/etc/metrics.yaml"))?.contains("heartbeat_file"));
    assert!(refusal_of(&file_with("/var/lib/metrics/audit.log"))?.contains("must differ"));
    Ok(())
}


#[test]
fn every_file_the_service_reads_is_protected() -> TestResult {
    let mut file = file_with("/run/beat");
    file.ingest.clickhouse_ca_file = Some(PathBuf::from("/p/ch-ca"));
    file.ingest.nats_ca_file = Some(PathBuf::from("/p/nats-ca"));
    file.ingest.nats_credentials_file = Some(PathBuf::from("/p/nats-creds"));
    file.ingest.nats_password_file = Some(PathBuf::from("/p/nats-pass"));
    file.ingest.audit_file = Some(PathBuf::from("/p/ingest-audit"));
    file.cmdb_postgres = Some(PgSettings {
        host: "db".to_owned(),
        port: 1,
        database: "d".to_owned(),
        user: "u".to_owned(),
        password_file: "/p/pg-pass".to_owned(),
        ca_file: "/p/pg-ca".to_owned(),
        connect_timeout_secs: 1,
        statement_timeout_secs: 1,
    });
    let protected: Vec<String> = heartbeat_others(&file).iter().map(|path| path.display().to_string()).collect();
    let expected = [
        file.ingest.clickhouse_password_file.display().to_string(),
        "/var/lib/metrics/audit.log".to_owned(),
        "/p/ch-ca".to_owned(),
        "/p/nats-ca".to_owned(),
        "/p/nats-creds".to_owned(),
        "/p/nats-pass".to_owned(),
        "/p/ingest-audit".to_owned(),
        "/p/pg-pass".to_owned(),
        "/p/pg-ca".to_owned(),
    ];
    assert_eq!(protected, expected);
    expected.iter().try_for_each(|name| -> TestResult {
        let mut aimed = file.clone();
        aimed.heartbeat_file = Some(PathBuf::from(name));
        assert!(refusal_of(&aimed)?.contains("must differ"), "{name}");
        Ok(())
    })
}


#[test]
fn a_reload_that_changes_the_heartbeat_file_is_refused_whole_by_every_engine() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("metrics.yaml");
    let first = format!("{BASE}heartbeat_file: /run/ostyr-heartbeat/beat\n");
    fs::write(&path, &first)?;
    let engines = open_consumer(path.clone(), &audit())?;
    fs::write(&path, format!("{BASE}heartbeat_file: /run/ostyr-heartbeat/other\n"))?;
    [reload(&engines.ingest), reload(&engines.limits), reload(&engines.cmdb)]
        .iter()
        .try_for_each(|outcome| -> TestResult {
            assert!(
                matches!(outcome, ReloadOutcome::Refused { reason } if reason.contains("heartbeat_file")),
                "{outcome:?}"
            );
            Ok(())
        })?;
    fs::write(&path, BASE)?;
    let dropped = reload(&engines.ingest);
    assert!(
        matches!(&dropped, ReloadOutcome::Refused { reason } if reason.contains("heartbeat_file")),
        "{dropped:?}"
    );
    fs::write(&path, &first)?;
    assert!(matches!(
        reload(&engines.ingest),
        ReloadOutcome::Unchanged | ReloadOutcome::Applied { .. }
    ));
    Ok(())
}
