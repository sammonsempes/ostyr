#[path = "postgres/certs.rs"]
mod certs;
mod common;
#[path = "postgres/fake.rs"]
mod fake;
#[path = "../../siem-ingest/tests/nats_stub/mod.rs"]
mod nats_stub;
mod subject;
#[path = "postgres/types.rs"]
mod types;
#[cfg(unix)]
mod unopened_state;


use alerts::entity::{entity_text, EntityText, MAX_ENTITY_SOURCE_CHARS};
use alerts::error::StoreError;
use alerts::id::alert_id;
use alerts::model::Severity;
use alerts::types::RowFuture;
use certs::{loopback, make_pki};
use common::types::{MigrateRefusal, Script, Tables, TestResult};
use core_audit::error::AuditError;
use core_audit::log::{append, genesis_log};
use core_audit::model::NewEntry;
use core_config::heartbeat::{round_start, round_verdict, unreached_only, StoreName, Verdict};
use core_config::reload::{current_config, reload, ReloadContext, ReloadEngine, ReloadOutcome};
use core_pg::error::PgError;
use core_pg::scope::{tenant_of, TenantScope};
use detection::detect::{
    checkpoint_if_dirty, checkpoint_path, clock_ms, collect_alerts, commit_in_place, detect_batch, detection_sink, engine_for, identity_of,
    is_permanent, new_detector, received_ms, record_of, restore_state, save_all, sum_losses, valid_tenant, warn_lost,
};
use detection::error::{DetectionError, SinkError};
use detection::events_lost::LOSS_TIMING;
#[cfg(unix)]
use detection::heartbeat::Beating;
use detection::id::{event_identity, payload_hash, set_digest, MAX_EVENT_ID_CHARS};
#[cfg(unix)]
use detection::model::RetroService;
use detection::model::{
    AlertRecord, AlertStore, CommitPolicy, Detector, FixedPaths, LossTiming, Losses, PgStore, SinkKind, LATE_ALERT_MS, LOSS_REPORT_SECONDS,
    MAX_ALERTS_PER_BATCH, MAX_ALERT_LINE_BYTES, MAX_GROUP_FIELDS, MAX_STORED_EVENT_IDS, SHARES_PER_BATCH,
};
use detection::pg::{
    alert_of, commit_pg, commit_pg_unless_stopped, commit_with, has_open_link, late_key, open_pg_store, open_pg_store_with, pg_commit,
    screen_records, severity_of, stored_ids, system_micros,
};
use detection::reload_signals::RELOAD_SPAWN;
#[cfg(unix)]
use detection::retro_start::real_adapters;
#[cfg(unix)]
use detection::retro_thread::guarded_insert;
#[cfg(unix)]
use detection::run::run_detection_beating;
use detection::run::{detection_pipeline, run_detection, run_service, run_service_with};
#[cfg(unix)]
use detection::settings::open_retro_engine;
use detection::settings::{check_backoff, check_fixed, fixed_paths, load_detection_file, open_ingest, open_pg_engine, open_rules_engine};
#[cfg(unix)]
use detection::state_dir::open_state_dir;
use detection::store::{
    bound_record, commit_alerts, cut_text, file_commit, line_id, load_seen, move_file, new_store, open_alert_store, rotate_to_new, rotated_name,
    sync_directory, temp_name, OMITTED_KEY,
};
use detection::types::{AlertSinkFn, AlertSyncFn, AlertWriter, RotateFn, SourcedAlert};
use fake::{Fake, Mode, Reply};
use nats_stub::{kill_connections, lock, start_stub, wait_until, Queued, Stub};
use rcgen::SanType;
use serde_json::Value;
use siem_ingest::identity::{is_agent_id, MAX_AGENT_ID_BYTES};
use siem_ingest::losses::count_hole;
use siem_ingest::model::{Document, Identity, Pipeline, Wiring};
use siem_ingest::pipeline::run_cycle;
use siem_ingest::types::SharedRecord;
#[cfg(unix)]
use std::cell::Cell;
use std::collections::HashSet;
use std::error::Error;
use std::fs;
use std::io::{self, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::channel;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};
use stream_correlation::engine::{process_event, snapshot, Engine};
use stream_correlation::field::MAX_HIT_TEXT_CHARS;
use stream_correlation::level::Level;
use stream_correlation::trim::{map_bytes, WindowBudget, WINDOW_BUDGET};
use stream_correlation::window::{Alert, State, MAX_EVENTS_PER_GROUP, MAX_LATE_GROUPS_PER_RULE};
use tempfile::{tempdir, TempDir};
use time::OffsetDateTime;
use tokio::runtime::{Builder, Runtime};
use tracing::dispatcher::with_default;
use tracing::Dispatch;
use types::{Handler, LoopEnd};


const TWO: usize = 2;


const THREE: usize = 3;


const FIVE: usize = 5;


const HUNDRED: usize = 100;


const CLOCK_READINGS: usize = 1_000_000;


const LONG_NAME: usize = 300;


/// The first loss is told at the next cycle.
const AT_ONCE: LossTiming = LossTiming {
    hold_seconds: 0,
    interval_seconds: 3600,
};


const KINDS: usize = 7;


/// Fourteen distinct numbers, no sum of two kinds alike.
const HELD: [u64; KINDS] = [1, 2, 3, 4, 5, 6, 7];


const LOST: [u64; KINDS] = [100, 200, 300, 400, 500, 600, 700];


const SUMS: [u64; KINDS] = [101, 202, 303, 404, 505, 606, 707];


const SMALL_BUDGET_BYTES: usize = 8_192;


const HEX_LEN: usize = 64;


const DEDUPE_WINDOW_MS: i64 = 600_000;


const MICROS_PER_MILLI: u64 = 1000;


const RETRIES: usize = 200;


const SMALL_LINE: usize = 16;


const LARGE_LINE: usize = 4096;


const SMALL_IDS: usize = 1;


const HALF: usize = 2;


const MAPPING: &str = include_str!("../../sigma-sql/mappings/ecs.yaml");


const WHOAMI: &str = "title: Whoami
id: whoami
logsource:
  category: process_creation
detection:
  selection:
    Image|endswith: /whoami
  condition: selection
";


const SEEN_ONCE: &str = "title: Whoami seen
id: whoami-seen
correlation:
  type: event_count
  rules:
    - whoami
  timespan: 5m
  condition:
    gte: 1
";


const SEEN_TWICE: &str = "title: Whoami twice
id: whoami-twice
correlation:
  type: event_count
  rules:
    - whoami
  timespan: 5m
  condition:
    gte: 2
";


const ID_TWICE: &str = "title: Id twice
id: id-twice
correlation:
  type: event_count
  rules:
    - id-tool
  timespan: 5m
  condition:
    gte: 2
";


const LATE_TEXT: &str = "late events not judged by a rule over several events";


const AHEAD_TEXT: &str = "events dated after their receipt";


const UNSTAMPED_TEXT: &str = "events without a stored time, windows use their own time";


const DROPPED_TEXT: &str = "windows full, oldest groups or hits dropped";


const TRIMMED_TEXT: &str = "windows over budget, heaviest groups cut";


const CUT_TEXT: &str = "events with a text cut in the windows";


const REPEATED_TEXT: &str = "events already in a window, not counted again";


const TWO_HOURS_MS: i64 = 7_200_000;


const TEN_OCLOCK_MS: i64 = 1_794_304_800_000;


const END_OF_TIME_MS: i64 = 253_402_300_799_000;


const STORED_NANOS_PER_MILLI: u64 = 1_000_000;


const LARGEST_STORED_MS: i64 = 18_446_744_073_709;


const CLOCK_NANOS: i128 = 1_794_304_800_234_999_999;


const CLOCK_MS: i64 = 1_794_304_800_234;


const SECOND_MS: i64 = 1000;


const NOT_WHOAMI: &str = "title: Id
id: id-tool
logsource:
  category: process_creation
detection:
  selection:
    Image|endswith: /id
  condition: selection
";


const ID_SEEN: &str = "title: Id seen
id: id-seen
correlation:
  type: event_count
  rules:
    - id-tool
  timespan: 5m
  condition:
    gte: 1
";


#[derive(Clone, Default)]
struct Shared(Arc<Mutex<Vec<u8>>>);


impl Write for Shared {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.0.lock().map_err(|_| io::Error::other("poisoned"))?.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


struct Flaky {
    fail: Arc<AtomicBool>,
    flakes: Arc<AtomicUsize>,
    torn: bool,
    shared: Shared,
}


fn spend_flake(flakes: &AtomicUsize) -> bool {
    flakes.try_update(Ordering::SeqCst, Ordering::SeqCst, |left| left.checked_sub(1)).is_ok()
}


impl Write for Flaky {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        if self.fail.load(Ordering::SeqCst) || spend_flake(&self.flakes) {
            if self.torn {
                let half = buffer.get(..buffer.len() / HALF).unwrap_or(&[]);
                self.shared.write_all(half)?;
            }
            Err(io::Error::other("disk full"))
        } else {
            self.shared.write(buffer)
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


struct Broken;


impl Read for Broken {
    fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::other("read failed"))
    }
}


fn text_of(shared: &Shared) -> Result<String, Box<dyn Error + Send + Sync>> {
    let bytes = shared.0.lock().map_err(|_| "poisoned")?.clone();
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}


fn parse_records(text: &str) -> Result<Vec<AlertRecord>, Box<dyn Error + Send + Sync>> {
    Ok(text.lines().flat_map(serde_json::from_str::<AlertRecord>).collect())
}


fn records_of(shared: &Shared) -> Result<Vec<AlertRecord>, Box<dyn Error + Send + Sync>> {
    parse_records(&text_of(shared)?)
}


fn event_text(id: &str, executable: &str, second: usize, extra: &str) -> String {
    format!(
        r#"{{"@timestamp":"2026-11-10T10:00:{second:02}Z","ecs":{{"version":"8.11"}},"event":{{"id":"{id}","kind":"event","category":["process"]}},"process":{{"executable":"{executable}"}},"host":{{"name":"h1"}}{extra}}}"#
    )
}


fn whoami(id: &str, second: usize) -> String {
    event_text(id, "/usr/bin/whoami", second, "")
}


fn document(payload: &str) -> Document {
    Document {
        payload: payload.as_bytes().to_vec(),
        timestamp: OffsetDateTime::UNIX_EPOCH,
        identity: None,
        agent_id: None,
    }
}


fn documents(payloads: &[String]) -> Vec<Document> {
    payloads.iter().map(|payload| document(payload)).collect()
}


fn fixed_clock() -> OffsetDateTime {
    OffsetDateTime::UNIX_EPOCH
}


fn no_sleep(_delay: Duration) {}


fn refusing_commit(_store: &AlertStore, _tenant: &str, _records: &[AlertRecord]) -> Result<usize, SinkError> {
    Err(SinkError::Write(io::Error::other("store down")))
}


struct Bench {
    dir: TempDir,
    path: PathBuf,
    rules: Arc<ReloadEngine<stream_correlation::ruleset::RuleSet>>,
    ingest: Arc<ReloadEngine<siem_ingest::settings::IngestSettings>>,
    audit: Shared,
}


fn audit_fn(audit: &Shared) -> Box<core_config::types::SharedAuditFn> {
    let log = genesis_log(audit.clone());
    Box::new(move |entry: NewEntry| -> Result<_, AuditError> { append(&log, entry) })
}


fn context(path: &Path) -> ReloadContext {
    ReloadContext {
        actor_id: "test".to_owned(),
        tenant: core_audit::tenant::AUDIT_TENANT.to_owned(),
        module: "detection".to_owned(),
        target: path.display().to_string(),
        origin: "test-reload".to_owned(),
    }
}


fn detection_yaml(dir: &Path, port: u16, extra: &str) -> String {
    let base = dir.display();
    format!(
        "audit_file: {base}/audit.log\ncheckpoint_dir: {base}/checkpoints\nalerts_file: {base}/alerts.jsonl\nmapping_file: {base}/mapping.yaml\nrule_files:\n  - {base}/rules.yaml\ningest:\n  nats_url: \"nats://127.0.0.1:{port}\"\n  nats_fetch_deadline_ms: 200\n  nats_request_timeout_ms: 5000\n  max_batch_messages: 1\n  retry_attempts: 1\n  nats_consumer: detection\n{extra}"
    )
}


fn write_bench(rules: &[&str], port: u16, extra: &str) -> Result<(TempDir, PathBuf), Box<dyn Error + Send + Sync>> {
    let dir = tempdir()?;
    let path = dir.path().join("detection.yaml");
    fs::write(dir.path().join("mapping.yaml"), MAPPING)?;
    fs::write(dir.path().join("rules.yaml"), rules.join("\n---\n"))?;
    fs::write(&path, detection_yaml(dir.path(), port, extra))?;
    Ok((dir, path))
}


fn bench_with(rules: &[&str], extra: &str) -> Result<Bench, Box<dyn Error + Send + Sync>> {
    let (dir, path) = write_bench(rules, 1, extra)?;
    let audit = Shared::default();
    let engine = open_rules_engine(path.clone(), fixed_of(&path)?, audit_fn(&audit), context(&path))?;
    let ingest = open_ingest(path.clone(), fixed_of(&path)?, audit_fn(&audit), context(&path))?;
    Ok(Bench {
        dir,
        path,
        rules: Arc::new(engine),
        ingest: Arc::new(ingest),
        audit,
    })
}


fn bench(rules: &[&str]) -> Result<Bench, Box<dyn Error + Send + Sync>> {
    bench_with(rules, "")
}


fn fixed_of(path: &Path) -> Result<FixedPaths, Box<dyn Error + Send + Sync>> {
    Ok(fixed_paths(&load_detection_file(path)?))
}


fn no_rotation() -> RotateFn {
    Box::new(|| Err(io::Error::other("no rotation")))
}


fn memory_store(writer: Flaky, fail_sync: Arc<AtomicBool>) -> Arc<AlertStore> {
    let sync: AlertSyncFn = Box::new(move || {
        if fail_sync.load(Ordering::SeqCst) {
            Err(io::Error::other("sync failed"))
        } else {
            Ok(())
        }
    });
    let output: (AlertWriter, AlertSyncFn) = (Box::new(writer), sync);
    Arc::new(new_store(output, no_rotation(), HashSet::new(), false, usize::MAX))
}


fn seen_of(store: &AlertStore) -> Result<HashSet<String>, Box<dyn Error + Send + Sync>> {
    match store {
        AlertStore::File(inner) => Ok(inner.lock().map_err(|_| "poisoned")?.seen.clone()),
        AlertStore::Postgres(_) => Err("not a file store".into()),
    }
}


struct Gear {
    detector: Detector,
    output: Shared,
    fail: Arc<AtomicBool>,
    flakes: Arc<AtomicUsize>,
    fail_sync: Arc<AtomicBool>,
    stopping: Arc<AtomicBool>,
    progress_calls: Arc<AtomicUsize>,
    progress_fails: Arc<AtomicBool>,
}


fn gear(bench: &Bench, limits: (usize, usize)) -> Gear {
    let output = Shared::default();
    let fail = Arc::new(AtomicBool::new(false));
    let flakes = Arc::new(AtomicUsize::new(0));
    let fail_sync = Arc::new(AtomicBool::new(false));
    let stopping = Arc::new(AtomicBool::new(true));
    let progress_calls = Arc::new(AtomicUsize::new(0));
    let progress_fails = Arc::new(AtomicBool::new(false));
    let writer = Flaky {
        fail: Arc::clone(&fail),
        flakes: Arc::clone(&flakes),
        torn: false,
        shared: output.clone(),
    };
    let stop_flag = Arc::clone(&stopping);
    let calls = Arc::clone(&progress_calls);
    let failing = Arc::clone(&progress_fails);
    let policy = CommitPolicy {
        ingest: Arc::clone(&bench.ingest),
        progress: Arc::new(move || {
            calls.fetch_add(1, Ordering::SeqCst);
            if failing.load(Ordering::SeqCst) {
                Err("bus refused".into())
            } else {
                Ok(())
            }
        }),
        stop: Arc::new(move || stop_flag.load(Ordering::SeqCst)),
        sleep: no_sleep,
        max_attempts: RETRIES as u32,
        record: None,
    };
    let detector = new_detector(
        Arc::clone(&bench.rules),
        memory_store(writer, Arc::clone(&fail_sync)),
        file_commit,
        limits,
        bench.dir.path().join("checkpoints"),
        policy,
        (Default::default(), LOSS_TIMING),
    );
    Gear {
        detector,
        output,
        fail,
        flakes,
        fail_sync,
        stopping,
        progress_calls,
        progress_fails,
    }
}


fn default_gear(bench: &Bench) -> Gear {
    gear(bench, (MAX_ALERTS_PER_BATCH, THREE))
}


#[test]
fn the_alert_id_is_stable_and_order_independent() -> TestResult {
    let first = vec!["e1".to_owned(), "e2".to_owned()];
    let reversed = vec!["e2".to_owned(), "e1".to_owned()];
    let id = alert_id("a", "rule", &first);
    assert_eq!(id, alert_id("a", "rule", &reversed));
    assert_eq!(id.len(), HEX_LEN);
    assert!(id.chars().all(|digit| digit.is_ascii_hexdigit()));
    Ok(())
}


#[test]
fn the_alert_id_changes_with_tenant_rule_and_events() -> TestResult {
    let events = vec!["e1".to_owned()];
    let id = alert_id("a", "rule", &events);
    assert_ne!(id, alert_id("b", "rule", &events));
    assert_ne!(id, alert_id("a", "other", &events));
    assert_ne!(id, alert_id("a", "rule", &["e2".to_owned()]));
    assert_ne!(id, alert_id("a", "rule", &["e1".to_owned(), "e1".to_owned()]));
    Ok(())
}


#[test]
fn the_alert_id_is_length_prefixed() -> TestResult {
    assert_ne!(alert_id("ab", "c", &[]), alert_id("a", "bc", &[]));
    assert_ne!(alert_id("a", "b", &["c".to_owned()]), alert_id("a", "bc", &[]));
    Ok(())
}


#[test]
fn an_event_identity_carries_the_id_and_the_payload_hash() -> TestResult {
    let hash = payload_hash(b"payload");
    assert_eq!(event_identity(Some("e1"), b"payload"), format!("e1:{hash}"));
    assert_eq!(event_identity(None, b"payload"), hash);
    let long = "x".repeat(MAX_EVENT_ID_CHARS + THREE);
    let identity = event_identity(Some(&long), b"payload");
    assert_eq!(identity.len(), MAX_EVENT_ID_CHARS + 1 + hash.len());
    Ok(())
}


#[test]
fn the_same_event_id_with_another_payload_gets_another_identity() -> TestResult {
    let first: Value = serde_json::from_str(&whoami("same", 0))?;
    let second: Value = serde_json::from_str(&whoami("same", 1))?;
    assert_ne!(
        identity_of(&first, whoami("same", 0).as_bytes()),
        identity_of(&second, whoami("same", 1).as_bytes())
    );
    let anonymous: Value = serde_json::from_str("{}")?;
    assert_eq!(identity_of(&anonymous, b"{}"), payload_hash(b"{}"));
    Ok(())
}


#[test]
fn a_matching_event_produces_one_stored_alert_under_the_batch_tenant() -> TestResult {
    let bench = bench(&[WHOAMI, SEEN_ONCE])?;
    let gear = default_gear(&bench);
    detect_batch(&gear.detector, "a", &documents(&[whoami("e1", 0)]))?;
    let records = records_of(&gear.output)?;
    assert_eq!(records.len(), 1);
    let record = records.first().ok_or("no record")?;
    assert_eq!((record.tenant.as_str(), record.rule_id.as_str()), ("a", "whoami-seen"));
    assert!(record.event_ids.first().ok_or("no event")?.starts_with("e1:"));
    assert_eq!(record.id, alert_id("a", "whoami-seen", &record.event_ids));
    assert!(gear.detector.dirty.load(Ordering::SeqCst));
    Ok(())
}


#[test]
fn a_payload_that_claims_another_tenant_is_stored_under_the_subject_tenant() -> TestResult {
    let bench = bench(&[WHOAMI, SEEN_ONCE])?;
    let gear = default_gear(&bench);
    let claim = event_text("e1", "/bin/whoami", 0, r#","tenant":"b","organization":{"id":"b"}"#);
    detect_batch(&gear.detector, "a", &documents(&[claim]))?;
    let records = records_of(&gear.output)?;
    assert_eq!(records.iter().map(|record| record.tenant.as_str()).collect::<Vec<_>>(), ["a"]);
    assert!(!text_of(&gear.output)?.contains("\"tenant\":\"b\""));
    Ok(())
}


#[test]
fn windows_never_mix_tenants() -> TestResult {
    let bench = bench(&[WHOAMI, SEEN_TWICE])?;
    let gear = default_gear(&bench);
    detect_batch(&gear.detector, "a", &documents(&[whoami("a1", 0)]))?;
    detect_batch(&gear.detector, "b", &documents(&[whoami("b1", 1)]))?;
    assert!(records_of(&gear.output)?.is_empty());
    detect_batch(&gear.detector, "a", &documents(&[whoami("a2", TWO)]))?;
    let records = records_of(&gear.output)?;
    assert_eq!(records.len(), 1);
    let record = records.first().ok_or("no record")?;
    assert_eq!(record.tenant, "a");
    assert!(record.event_ids.iter().all(|event| event.starts_with('a')));
    Ok(())
}


#[test]
fn the_alerts_of_one_batch_are_capped_and_the_excess_is_counted() -> TestResult {
    let bench = bench(&[WHOAMI, SEEN_ONCE])?;
    let gear = gear(&bench, (TWO, THREE));
    let payloads: Vec<String> = (0..FIVE).map(|second| whoami(&format!("e{second}"), second)).collect();
    detect_batch(&gear.detector, "a", &documents(&payloads))?;
    assert_eq!(records_of(&gear.output)?.len(), TWO);
    assert_eq!(gear.detector.refused.load(Ordering::SeqCst), THREE as u64);
    Ok(())
}


#[test]
fn a_store_failure_fails_the_batch_and_the_redelivery_yields_one_alert() -> TestResult {
    let bench = bench(&[WHOAMI, SEEN_TWICE])?;
    let gear = default_gear(&bench);
    let first = documents(&[whoami("e1", 0)]);
    let second = documents(&[whoami("e2", 1)]);
    detect_batch(&gear.detector, "a", &first)?;
    gear.fail.store(true, Ordering::SeqCst);
    assert!(detect_batch(&gear.detector, "a", &second).is_err());
    assert!(detect_batch(&gear.detector, "a", &second).is_err());
    gear.fail.store(false, Ordering::SeqCst);
    detect_batch(&gear.detector, "a", &second)?;
    detect_batch(&gear.detector, "a", &second)?;
    let records = records_of(&gear.output)?;
    assert_eq!(records.len(), 1);
    assert_eq!(records.first().ok_or("no record")?.event_ids.len(), TWO);
    Ok(())
}


#[test]
fn a_failed_batch_restores_the_windows() -> TestResult {
    let bench = bench(&[WHOAMI, SEEN_TWICE])?;
    let mut gear = default_gear(&bench);
    detect_batch(&gear.detector, "a", &documents(&[whoami("e1", 0)]))?;
    let engine = engine_for(&gear.detector, "a")?;
    let before = snapshot(&engine);
    gear.detector.commit = refusing_commit;
    assert!(detect_batch(&gear.detector, "a", &documents(&[whoami("e2", 1)])).is_err());
    assert_eq!(snapshot(&engine), before);
    let sink = detection_sink(Arc::new(gear.detector));
    assert!(sink("a", &documents(&[whoami("e2", 1)])).is_err());
    Ok(())
}


#[test]
fn a_payload_that_is_not_json_is_counted_and_skipped() -> TestResult {
    let bench = bench(&[WHOAMI, SEEN_ONCE])?;
    let gear = default_gear(&bench);
    let engine = engine_for(&gear.detector, "a")?;
    let invalid = AtomicU64::new(0);
    let alerts = collect_alerts(&engine, &documents(&["not json".to_owned(), whoami("e1", 0)]), &invalid);
    assert_eq!((alerts.len(), invalid.load(Ordering::SeqCst)), (1, 1));
    let record = record_of("a", alerts.into_iter().next().ok_or("no alert")?);
    assert_eq!(record.tenant, "a");
    Ok(())
}


#[test]
fn only_a_plain_tenant_gets_an_engine_and_their_number_is_capped() -> TestResult {
    let bench = bench(&[WHOAMI, SEEN_ONCE])?;
    let gear = gear(&bench, (MAX_ALERTS_PER_BATCH, TWO));
    assert!(valid_tenant("tenant-1_a"));
    assert!(!valid_tenant(""));
    assert!(!valid_tenant("../x"));
    assert!(!valid_tenant("-x"));
    assert!(!valid_tenant("_x"));
    assert!(!valid_tenant(&"a".repeat(core_pg::scope::MAX_TENANT_BYTES + 1)));
    assert!(valid_tenant("a.b-c_d"));
    assert!(matches!(engine_for(&gear.detector, "../x"), Err(DetectionError::InvalidTenant)));
    assert!(matches!(engine_for(&gear.detector, ""), Err(DetectionError::InvalidTenant)));
    engine_for(&gear.detector, "a")?;
    engine_for(&gear.detector, "b")?;
    engine_for(&gear.detector, "a")?;
    assert!(matches!(
        engine_for(&gear.detector, "c"),
        Err(DetectionError::TooManyTenants { max: TWO })
    ));
    Ok(())
}


#[test]
fn the_windows_survive_a_restart_through_the_checkpoint() -> TestResult {
    let bench = bench(&[WHOAMI, SEEN_TWICE])?;
    fs::create_dir_all(bench.dir.path().join("checkpoints"))?;
    let gear = default_gear(&bench);
    detect_batch(&gear.detector, "a", &documents(&[whoami("a1", 0)]))?;
    assert_eq!(save_all(&gear.detector)?, 1);
    let restarted = default_gear(&bench);
    detect_batch(&restarted.detector, "a", &documents(&[whoami("a2", 1)]))?;
    assert_eq!(records_of(&restarted.output)?.len(), 1);
    Ok(())
}


#[test]
fn a_corrupt_checkpoint_refuses_the_tenant_and_a_failed_save_stays_dirty() -> TestResult {
    let bench = bench(&[WHOAMI, SEEN_ONCE])?;
    let gear = default_gear(&bench);
    detect_batch(&gear.detector, "a", &documents(&[whoami("a1", 0)]))?;
    assert!(save_all(&gear.detector).is_err());
    checkpoint_if_dirty(&gear.detector);
    assert!(gear.detector.dirty.load(Ordering::SeqCst));
    fs::create_dir_all(bench.dir.path().join("checkpoints"))?;
    checkpoint_if_dirty(&gear.detector);
    assert!(!gear.detector.dirty.load(Ordering::SeqCst));
    checkpoint_if_dirty(&gear.detector);
    fs::write(checkpoint_path(&bench.dir.path().join("checkpoints"), "z"), "not a checkpoint")?;
    assert!(matches!(
        engine_for(&gear.detector, "z"),
        Err(DetectionError::StateUnopened { kind: "corrupt" })
    ));
    assert!(detect_batch(&gear.detector, "z", &documents(&[whoami("z1", 0)])).is_err());
    Ok(())
}


#[test]
fn restoring_a_saved_state_puts_the_windows_back() -> TestResult {
    let bench = bench(&[WHOAMI, SEEN_TWICE])?;
    let gear = default_gear(&bench);
    let engine = engine_for(&gear.detector, "a")?;
    let empty = snapshot(&engine);
    let event: Value = serde_json::from_str(&whoami("e1", 0))?;
    process_event(&engine, "e1", &event);
    assert_ne!(snapshot(&engine), empty);
    restore_state(&engine, empty.clone());
    assert_eq!(snapshot(&engine), empty);
    Ok(())
}


#[test]
fn the_rules_reload_live_and_an_invalid_file_keeps_the_old_ones() -> TestResult {
    let bench = bench(&[WHOAMI, SEEN_ONCE])?;
    let gear = default_gear(&bench);
    detect_batch(&gear.detector, "a", &documents(&[whoami("e1", 0)]))?;
    assert_eq!(records_of(&gear.output)?.len(), 1);
    let rules_file = bench.dir.path().join("rules.yaml");
    fs::write(&rules_file, "title: broken\ncorrelation:\n  type: sequence\n")?;
    assert!(matches!(reload(&bench.rules), ReloadOutcome::Refused { .. }));
    detect_batch(&gear.detector, "a", &documents(&[whoami("e2", 1)]))?;
    assert_eq!(records_of(&gear.output)?.len(), TWO);
    assert!(text_of(&bench.audit)?.contains("refused"));
    fs::write(&rules_file, [NOT_WHOAMI, ID_SEEN].join("\n---\n"))?;
    assert!(matches!(reload(&bench.rules), ReloadOutcome::Applied { .. }));
    detect_batch(&gear.detector, "a", &documents(&[whoami("e3", THREE)]))?;
    assert_eq!(records_of(&gear.output)?.len(), TWO);
    detect_batch(&gear.detector, "a", &documents(&[event_text("e4", "/usr/bin/id", FIVE, "")]))?;
    assert_eq!(records_of(&gear.output)?.len(), THREE);
    Ok(())
}


#[test]
fn a_change_of_the_rule_file_list_applies_through_the_service_file() -> TestResult {
    let bench = bench(&[WHOAMI, SEEN_ONCE])?;
    let other = bench.dir.path().join("more.yaml");
    fs::write(&other, [NOT_WHOAMI, ID_SEEN].join("\n---\n"))?;
    fs::write(
        &bench.path,
        detection_yaml(bench.dir.path(), 1, "").replace("rules.yaml\n", &format!("rules.yaml\n  - {}\n", other.display())),
    )?;
    assert!(matches!(reload(&bench.rules), ReloadOutcome::Applied { .. }));
    let gear = default_gear(&bench);
    detect_batch(&gear.detector, "a", &documents(&[event_text("e1", "/usr/bin/id", 0, "")]))?;
    assert_eq!(records_of(&gear.output)?.len(), 1);
    Ok(())
}


#[test]
fn the_ingest_settings_take_the_detection_consumer_and_refuse_a_bad_change() -> TestResult {
    let (dir, path) = write_bench(&[WHOAMI, SEEN_ONCE], 1, "")?;
    let audit = Shared::default();
    let engine = open_ingest(path.clone(), fixed_of(&path)?, audit_fn(&audit), context(&path))?;
    assert_eq!(current_config(&engine).nats_consumer, "detection");
    fs::write(
        &path,
        detection_yaml(dir.path(), 1, "").replace("nats_consumer: detection", "nats_consumer: siem-ingest"),
    )?;
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { .. }));
    assert_eq!(current_config(&engine).nats_consumer, "detection");
    assert!(matches!(
        open_ingest(path.clone(), fixed_of(&path)?, audit_fn(&audit), context(&path)),
        Err(DetectionError::Ingest(_))
    ));
    fs::write(&path, detection_yaml(dir.path(), 1, "  max_batch_messages: 0\n"))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { .. }));
    assert_eq!(current_config(&engine).max_batch_messages, 1);
    assert!(text_of(&audit)?.contains("refused"));
    fs::write(
        &path,
        detection_yaml(dir.path(), 1, "").replace("nats_consumer: detection", "nats_consumer: other"),
    )?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    assert_eq!(current_config(&engine).nats_consumer, "other");
    Ok(())
}


#[test]
fn first_settings_must_be_valid_and_known() -> TestResult {
    let (dir, path) = write_bench(&[WHOAMI, SEEN_ONCE], 1, "")?;
    let baseline = fixed_of(&path)?;
    fs::write(&path, detection_yaml(dir.path(), 1, "  max_batch_messages: 0\n"))?;
    let audit = Shared::default();
    let invalid = open_ingest(path.clone(), baseline.clone(), audit_fn(&audit), context(&path));
    assert!(matches!(invalid, Err(DetectionError::Config(_) | DetectionError::Ingest(_))));
    fs::write(&path, detection_yaml(dir.path(), 1, "").replace("ingest:", "unknown: 1\ningest:"))?;
    assert!(load_detection_file(&path).is_err());
    assert!(open_rules_engine(path.clone(), baseline.clone(), audit_fn(&audit), context(&path)).is_err());
    fs::write(&path, detection_yaml(dir.path(), 1, "  nats_user: someone\n"))?;
    assert!(matches!(
        open_ingest(path.clone(), baseline, audit_fn(&audit), context(&path)),
        Err(DetectionError::Ingest(_))
    ));
    Ok(())
}


#[test]
fn an_ingest_heartbeat_file_is_refused_at_load_and_on_reload_and_the_top_level_one_is_kept() -> TestResult {
    let (dir, path) = write_bench(&[WHOAMI, SEEN_ONCE], 1, "")?;
    let audit = Shared::default();
    let engine = open_ingest(path.clone(), fixed_of(&path)?, audit_fn(&audit), context(&path))?;
    let hidden = "  heartbeat_file: /secret-path-marker/hb\n";
    fs::write(&path, detection_yaml(dir.path(), 1, hidden))?;
    let outcome = reload(&engine);
    assert!(
        matches!(&outcome, ReloadOutcome::Refused { reason } if reason.contains("ingest.heartbeat_file") && !reason.contains("secret-path-marker")),
        "{outcome:?}"
    );
    assert!(current_config(&engine).heartbeat_file.is_none());
    assert!(text_of(&audit)?.contains("denied"));
    let opened = open_ingest(path.clone(), fixed_of(&path)?, audit_fn(&audit), context(&path));
    assert!(matches!(opened, Err(DetectionError::Ingest(_))));
    let top = detection_yaml(dir.path(), 1, "").replace("ingest:", &format!("heartbeat_file: {}/hb\ningest:", dir.path().display()));
    fs::write(&path, top)?;
    assert!(open_ingest(path.clone(), fixed_of(&path)?, audit_fn(&audit), context(&path)).is_ok());
    Ok(())
}


fn record(id: &str, tenant: &str) -> AlertRecord {
    AlertRecord {
        id: id.to_owned(),
        tenant: tenant.to_owned(),
        rule_id: "rule".to_owned(),
        rule_title: "Rule".to_owned(),
        level: Level::Medium,
        group: Default::default(),
        first_ms: 0,
        last_ms: 1,
        event_ids: vec!["e1".to_owned()],
        dedupe: None,
        agent_id: None,
        subject: Default::default(),
    }
}


fn line_of(id: &str) -> Result<String, Box<dyn Error + Send + Sync>> {
    Ok(serde_json::to_string(&record(id, "a"))?)
}


#[test]
fn the_file_sink_stores_each_alert_once_and_counts_the_new_ones() -> TestResult {
    let bench = bench(&[WHOAMI, SEEN_ONCE])?;
    let gear = default_gear(&bench);
    let store = &gear.detector.store;
    let batch = vec![record("x1", "a"), record("x2", "a"), record("x1", "a")];
    assert_eq!(file_commit(store, "a", &batch)?, TWO);
    assert_eq!(file_commit(store, "a", &batch)?, 0);
    assert_eq!(file_commit(store, "a", &[])?, 0);
    assert_eq!(records_of(&gear.output)?.len(), TWO);
    assert!(matches!(file_commit(store, "a", &[record("x3", "b")]), Err(SinkError::TenantMismatch)));
    assert_eq!(records_of(&gear.output)?.len(), TWO);
    Ok(())
}


#[test]
fn a_failed_write_is_an_error_and_the_retry_starts_on_a_new_line() -> TestResult {
    let output = Shared::default();
    let fail = Arc::new(AtomicBool::new(true));
    let writer = Flaky {
        fail: Arc::clone(&fail),
        flakes: Arc::new(AtomicUsize::new(0)),
        torn: true,
        shared: output.clone(),
    };
    let store = memory_store(writer, Arc::new(AtomicBool::new(false)));
    let batch = vec![record("x1", "a"), record("x2", "a")];
    assert!(matches!(file_commit(&store, "a", &batch), Err(SinkError::Write(_))));
    fail.store(false, Ordering::SeqCst);
    assert_eq!(file_commit(&store, "a", &batch)?, TWO);
    let text = text_of(&output)?;
    assert_eq!(parse_records(&text)?.len(), TWO);
    assert!(text.contains("\n{"));
    Ok(())
}


#[test]
fn after_a_failed_sync_the_ids_are_not_remembered_and_the_retry_writes_them_again() -> TestResult {
    let bench = bench(&[WHOAMI, SEEN_ONCE])?;
    let gear = default_gear(&bench);
    gear.fail_sync.store(true, Ordering::SeqCst);
    let batch = vec![record("x1", "a")];
    assert!(matches!(file_commit(&gear.detector.store, "a", &batch), Err(SinkError::Sync(_))));
    assert!(seen_of(&gear.detector.store)?.is_empty());
    assert!(matches!(file_commit(&gear.detector.store, "a", &batch), Err(SinkError::Sync(_))));
    gear.fail_sync.store(false, Ordering::SeqCst);
    assert_eq!(file_commit(&gear.detector.store, "a", &batch)?, 1);
    assert_eq!(file_commit(&gear.detector.store, "a", &batch)?, 0);
    let written = records_of(&gear.output)?;
    assert_eq!(written.len(), THREE);
    assert!(written.iter().all(|stored| stored.id == "x1"));
    Ok(())
}


#[test]
fn the_ids_in_a_file_are_read_and_damaged_lines_are_skipped() -> TestResult {
    let mut bytes = format!("{}\n\n{{\"id\":\"cut\n{}\n", line_of("x1")?, line_of("x2")?).into_bytes();
    bytes.extend_from_slice(b"\xff\xfe\n");
    bytes.extend_from_slice(line_of("x3")?.as_bytes());
    let seen = load_seen(&mut BufReader::new(bytes.as_slice()), LARGE_LINE, SMALL_LINE)?;
    assert_eq!(seen, HashSet::from(["x1".to_owned(), "x2".to_owned(), "x3".to_owned()]));
    assert_eq!(line_id("   ", 1), None);
    assert_eq!(line_id("{", 1), None);
    Ok(())
}


#[test]
fn too_many_ids_or_a_read_error_refuse_the_file_and_an_oversized_line_is_skipped() -> TestResult {
    let long = format!("{}\n{}\n", line_of("x1")?, line_of("x2")?);
    let skipped = load_seen(&mut BufReader::new(long.as_bytes()), SMALL_LINE, SMALL_LINE)?;
    assert!(skipped.is_empty());
    let two = format!("{}\n{}\n", line_of("x1")?, line_of("x2")?);
    assert!(matches!(
        load_seen(&mut BufReader::new(two.as_bytes()), LARGE_LINE, SMALL_IDS),
        Err(SinkError::TooManyAlerts { max: SMALL_IDS })
    ));
    assert!(matches!(
        load_seen(&mut BufReader::new(Broken), LARGE_LINE, SMALL_LINE),
        Err(SinkError::Read(_))
    ));
    Ok(())
}


#[test]
fn the_alerts_file_keeps_its_ids_across_a_restart_and_a_torn_tail() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("alerts.jsonl");
    let first = open_alert_store(&path, LARGE_LINE, TWO)?;
    assert_eq!(file_commit(&first, "a", &[record("x1", "a"), record("x2", "a")])?, TWO);
    drop(first);
    let mut tail = fs::OpenOptions::new().append(true).open(&path)?;
    tail.write_all(b"{\"id\":\"torn")?;
    drop(tail);
    let second = open_alert_store(&path, LARGE_LINE, TWO)?;
    assert_eq!(file_commit(&second, "a", &[record("x1", "a"), record("x3", "a")])?, 1);
    drop(second);
    let text = fs::read_to_string(&path)?;
    let ids: Vec<String> = parse_records(&text)?.into_iter().map(|stored| stored.id).collect();
    assert_eq!(ids, ["x1", "x2", "x3"]);
    assert_eq!(seen_of(&open_alert_store(&path, LARGE_LINE, TWO)?)?.len(), THREE);
    Ok(())
}


#[test]
fn an_alerts_file_that_cannot_be_opened_is_an_error() -> TestResult {
    let dir = tempdir()?;
    assert!(matches!(
        open_alert_store(dir.path(), LARGE_LINE, TWO),
        Err(SinkError::Open { .. }) | Err(SinkError::Read(_))
    ));
    assert!(matches!(
        open_alert_store(&dir.path().join("missing").join("alerts"), LARGE_LINE, TWO),
        Err(SinkError::Open { .. })
    ));
    Ok(())
}


struct Rig {
    bench: Bench,
    stub: Stub,
    detector: Arc<Detector>,
    output: Shared,
    fail: Arc<AtomicBool>,
    flakes: Arc<AtomicUsize>,
    stopping: Arc<AtomicBool>,
    pipeline: Pipeline,
}


fn queued(subject: &str, payload: &str) -> Queued {
    Queued {
        subject: subject.to_owned(),
        payload: payload.as_bytes().to_vec(),
        extra_headers: 0,
        repeated_values: 0,
        message_ids: Vec::new(),
    }
}


fn rig(rules: &[&str]) -> Result<Rig, Box<dyn Error + Send + Sync>> {
    rig_with(rules, "")
}


fn rig_with(rules: &[&str], extra: &str) -> Result<Rig, Box<dyn Error + Send + Sync>> {
    let short_wait = extra.contains(SHORT_WAIT_SETTING);
    let stub = start_stub(None, |state| {
        state.config_patch = short_wait.then(|| serde_json::json!({"ack_wait": SHORT_WAIT_NANOS}))
    })?;
    let (dir, path) = write_bench(rules, stub.port, extra)?;
    let audit = Shared::default();
    let rules_engine = Arc::new(open_rules_engine(path.clone(), fixed_of(&path)?, audit_fn(&audit), context(&path))?);
    let ingest = Arc::new(open_ingest(path.clone(), fixed_of(&path)?, audit_fn(&audit), context(&path))?);
    let bench = Bench {
        dir,
        path,
        rules: Arc::clone(&rules_engine),
        ingest: Arc::clone(&ingest),
        audit,
    };
    let Gear {
        detector: mut bare,
        output,
        fail,
        flakes,
        stopping,
        ..
    } = default_gear(&bench);
    let wiring = siem_ingest::nats::nats_wiring(Arc::clone(&ingest))?;
    bare.retry.progress = Arc::clone(&wiring.progress);
    bare.loss_timing = AT_ONCE;
    let detector = Arc::new(bare);
    let pipeline = detection_pipeline(ingest, Arc::clone(&detector), wiring, (fixed_clock, no_sleep));
    Ok(Rig {
        bench,
        stub,
        detector,
        output,
        fail,
        flakes,
        stopping,
        pipeline,
    })
}


fn acks(rig: &Rig) -> Vec<String> {
    lock(&rig.stub.hub).acks.clone()
}


#[test]
fn a_matching_event_is_stored_then_acknowledged() -> TestResult {
    let mut rig = rig(&[WHOAMI, SEEN_ONCE])?;
    lock(&rig.stub.hub).queue.push_back(queued("events.a", &whoami("e1", 0)));
    let report = run_cycle(&mut rig.pipeline)?;
    assert_eq!((report.fetched, report.acknowledged), (1, 1));
    wait_until(&rig.stub, |state| state.acks.len() == 1)?;
    assert_eq!(acks(&rig), ["+ACK"]);
    assert_eq!(records_of(&rig.output)?.len(), 1);
    assert!(rig.bench.path.exists());
    Ok(())
}


#[test]
fn a_failing_store_leaves_the_message_unacknowledged_and_the_redelivery_stores_one_alert() -> TestResult {
    let mut rig = rig(&[WHOAMI, SEEN_ONCE])?;
    let payload = whoami("e1", 0);
    rig.fail.store(true, Ordering::SeqCst);
    lock(&rig.stub.hub).queue.push_back(queued("events.a", &payload));
    let failed = run_cycle(&mut rig.pipeline)?;
    assert_eq!((failed.acknowledged, failed.redelivered), (0, 1));
    wait_until(&rig.stub, |state| state.acks.len() == 1)?;
    assert_eq!(acks(&rig), ["-NAK"]);
    assert!(records_of(&rig.output)?.is_empty());
    rig.fail.store(false, Ordering::SeqCst);
    lock(&rig.stub.hub).queue.push_back(queued("events.a", &payload));
    run_cycle(&mut rig.pipeline)?;
    lock(&rig.stub.hub).queue.push_back(queued("events.a", &payload));
    run_cycle(&mut rig.pipeline)?;
    wait_until(&rig.stub, |state| state.acks.len() == THREE)?;
    assert_eq!(acks(&rig), ["-NAK", "+ACK", "+ACK"]);
    assert_eq!(records_of(&rig.output)?.len(), 1);
    Ok(())
}


#[test]
fn an_event_published_for_one_tenant_never_alerts_under_another() -> TestResult {
    let mut rig = rig(&[WHOAMI, SEEN_ONCE])?;
    let claim = event_text("e1", "/bin/whoami", 0, r#","tenant":"b""#);
    lock(&rig.stub.hub).queue.push_back(queued("events.a", &claim));
    run_cycle(&mut rig.pipeline)?;
    wait_until(&rig.stub, |state| !state.acks.is_empty())?;
    let records = records_of(&rig.output)?;
    assert_eq!(records.iter().map(|stored| stored.tenant.as_str()).collect::<Vec<_>>(), ["a"]);
    lock(&rig.stub.hub).queue.push_back(queued("events.b", &whoami("e2", 1)));
    run_cycle(&mut rig.pipeline)?;
    wait_until(&rig.stub, |state| state.acks.len() == TWO)?;
    let tenants: Vec<String> = records_of(&rig.output)?.into_iter().map(|stored| stored.tenant).collect();
    assert_eq!(tenants, ["a", "b"]);
    assert!(rig.detector.engines.lock().map_err(|_| "poisoned")?.contains_key("b"));
    Ok(())
}


#[test]
fn a_failing_fetch_backs_off_and_the_loop_ends_with_a_checkpoint() -> TestResult {
    let bench = bench(&[WHOAMI, SEEN_ONCE])?;
    fs::create_dir_all(bench.dir.path().join("checkpoints"))?;
    let audit = Shared::default();
    let ingest = Arc::new(open_ingest(
        bench.path.clone(),
        fixed_of(&bench.path)?,
        audit_fn(&audit),
        context(&bench.path),
    )?);
    let detector = Arc::new(default_gear(&bench).detector);
    let wiring = Wiring {
        fetch: Box::new(|_| Err("bus down".into())),
        ack: Box::new(|_, _| Ok(())),
        dead_letter: Box::new(|_, _, _| Ok(())),
        progress: Arc::new(|| Ok(())),
        pulls: Default::default(),
    };
    let mut pipeline = detection_pipeline(ingest, Arc::clone(&detector), wiring, (fixed_clock, no_sleep));
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&calls);
    let stop = Box::new(move || counter.fetch_add(1, Ordering::SeqCst) >= THREE);
    let summary = run_detection(&mut pipeline, Arc::clone(&detector), stop)?;
    assert_eq!((summary.cycles, summary.fetch_failures), (THREE as u64, THREE as u64));
    Ok(())
}


#[test]
fn the_loop_saves_the_windows_after_a_committed_batch_and_a_final_save_failure_is_an_error() -> TestResult {
    let bench = bench(&[WHOAMI, SEEN_TWICE])?;
    let gear = default_gear(&bench);
    let detector = Arc::new(gear.detector);
    let (_dir, path) = write_bench(&[WHOAMI, SEEN_TWICE], 1, "")?;
    let audit = Shared::default();
    let ingest = Arc::new(open_ingest(path.clone(), fixed_of(&path)?, audit_fn(&audit), context(&path))?);
    let feeding = Arc::clone(&detector);
    let wiring = Wiring {
        fetch: Box::new(move |_| {
            detect_batch(&feeding, "a", &documents(&[whoami("e1", 0)]))?;
            Ok(Vec::new())
        }),
        ack: Box::new(|_, _| Ok(())),
        dead_letter: Box::new(|_, _, _| Ok(())),
        progress: Arc::new(|| Ok(())),
        pulls: Default::default(),
    };
    let mut pipeline = detection_pipeline(ingest, Arc::clone(&detector), wiring, (fixed_clock, no_sleep));
    let stop_after = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&stop_after);
    let outcome = run_detection(
        &mut pipeline,
        Arc::clone(&detector),
        Box::new(move || counter.fetch_add(1, Ordering::SeqCst) >= TWO),
    );
    assert!(outcome.is_err());
    fs::create_dir_all(bench.dir.path().join("checkpoints"))?;
    let again = run_detection(&mut pipeline, Arc::clone(&detector), Box::new(|| true))?;
    assert_eq!(again.cycles, 0);
    assert!(checkpoint_path(&bench.dir.path().join("checkpoints"), "a").exists());
    Ok(())
}


#[test]
fn an_event_is_acknowledged_while_the_store_refuses_the_alert_of_lost_events() -> TestResult {
    let mut rig = rig(&[WHOAMI, SEEN_TWICE])?;
    rig.stopping.store(false, Ordering::SeqCst);
    rig.flakes.store(LARGE_LINE, Ordering::SeqCst);
    count_hole(&rig.detector.pulls, FIVE as u64, 1);
    [whoami("e1", 0), event_text("e2", "/usr/bin/id", 1, "")]
        .iter()
        .for_each(|payload| lock(&rig.stub.hub).queue.push_back(queued("events.a", payload)));
    let hub = Arc::clone(&rig.stub.hub);
    let calls = AtomicUsize::new(0);
    let stop = Box::new(move || lock(&hub).acks.len() >= TWO || calls.fetch_add(1, Ordering::SeqCst) >= HUNDRED);
    fs::create_dir_all(rig.bench.dir.path().join("checkpoints"))?;
    run_detection(&mut rig.pipeline, Arc::clone(&rig.detector), stop)?;
    assert_eq!(acks(&rig), ["+ACK", "+ACK"]);
    let tries = LARGE_LINE - rig.flakes.load(Ordering::SeqCst);
    assert!((1..RETRIES).contains(&tries), "{tries}");
    assert!(records_of(&rig.output)?.is_empty());
    Ok(())
}


/// The service over a bus whose sequences jump from 1 to 7, stopped once an alert is stored or after `cycles`: how many were stored before the stop, then all of them.
fn service_over_a_hole(cycles: usize, timing: Option<LossTiming>) -> Result<(usize, Vec<AlertRecord>), Box<dyn Error + Send + Sync>> {
    let (dir, stub, path) = service_files("")?;
    let alerts_file = dir.path().join("alerts.jsonl");
    ["1", "7"].iter().enumerate().for_each(|(i, sequence)| {
        let mut state = lock(&stub.hub);
        state.sequences.push_back((*sequence).to_owned());
        state
            .queue
            .push_back(queued("events.a", &event_text(&format!("e{i}"), "/usr/bin/id", i, "")));
    });
    let (watched, calls) = (alerts_file.clone(), AtomicUsize::new(0));
    let before = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&before);
    let stop = Box::new(move || {
        let found = fs::read_to_string(&watched).map_or(0, |text| text.lines().count());
        counted.store(found, Ordering::SeqCst);
        found > 0 || calls.fetch_add(1, Ordering::SeqCst) >= cycles
    });
    match timing {
        Some(given) => run_service_with(&path, stop, file_commit, RELOAD_SPAWN, given)?,
        None => run_service(&path, stop, file_commit)?,
    };
    Ok((before.load(Ordering::SeqCst), parse_records(&fs::read_to_string(&alerts_file)?)?))
}


#[test]
fn the_service_tells_the_events_its_own_bus_reader_counted_lost() -> TestResult {
    let (before, stored) = service_over_a_hole(HUNDRED, Some(AT_ONCE))?;
    assert_eq!((before, stored.len()), (1, 1));
    let alert = stored.first().ok_or("no alert")?;
    assert_eq!((alert.rule_id.as_str(), alert.tenant.as_str()), ("detection.events-lost", "a"));
    assert_eq!(alert.group.get("lost_events").map(String::as_str), Some("5"));
    assert!((CLOCK_MS..END_OF_TIME_MS).contains(&alert.last_ms), "{}", alert.last_ms);
    Ok(())
}


#[test]
fn the_production_service_holds_a_first_loss_back_until_its_stop() -> TestResult {
    let (before, stored) = service_over_a_hole(TWO * FIVE, None)?;
    assert_eq!((before, stored.len()), (0, 1));
    Ok(())
}


fn service_files(extra: &str) -> Result<(TempDir, Stub, PathBuf), Box<dyn Error + Send + Sync>> {
    let stub = start_stub(None, |_| ())?;
    let (dir, path) = write_bench(&[WHOAMI, SEEN_TWICE], stub.port, extra)?;
    Ok((dir, stub, path))
}


#[test]
fn the_service_runs_over_the_bus_and_survives_a_restart_without_a_duplicate_alert() -> TestResult {
    let (dir, stub, path) = service_files("")?;
    let payloads = [whoami("e1", 0), whoami("e2", 1)];
    payloads
        .iter()
        .for_each(|payload| lock(&stub.hub).queue.push_back(queued("events.a", payload)));
    let first = Arc::clone(&stub.hub);
    let stop = Box::new(move || lock(&first).acks.len() >= TWO);
    let summary = run_service(&path, stop, file_commit)?;
    assert!(summary.cycles > 0);
    let alerts_file = dir.path().join("alerts.jsonl");
    assert_eq!(parse_records(&fs::read_to_string(&alerts_file)?)?.len(), 1);
    assert!(dir.path().join("checkpoints").join("a.json").exists());
    assert!(fs::read_to_string(dir.path().join("audit.log"))?.is_empty());
    payloads
        .iter()
        .for_each(|payload| lock(&stub.hub).queue.push_back(queued("events.a", payload)));
    let second = Arc::clone(&stub.hub);
    let restart_stop = Box::new(move || lock(&second).acks.len() >= TWO * TWO);
    run_service(&path, restart_stop, file_commit)?;
    assert_eq!(parse_records(&fs::read_to_string(&alerts_file)?)?.len(), 1);
    Ok(())
}


#[cfg(unix)]
fn refusing_spawn(_body: core_config::types::ReloadBody) -> io::Result<std::thread::JoinHandle<()>> {
    Err(io::Error::other("OS-TEXT-MARKER-77"))
}


#[cfg(unix)]
#[test]
fn a_refused_reload_thread_ends_the_service_start_with_the_named_error() -> TestResult {
    let (dir, _stub, path) = service_files("")?;
    let refused = run_service_with(&path, Box::new(|| true), file_commit, refusing_spawn, LOSS_TIMING)
        .err()
        .ok_or("the start went on")?;
    assert!(
        matches!(&refused, DetectionError::ReloadStart(named) if named.stream == "ingest"),
        "{refused:?}"
    );
    let shown = format!("{refused} {refused:?}");
    assert!(!shown.contains("OS-TEXT-MARKER-77"), "{shown}");
    assert!(!dir.path().join("alerts.jsonl").exists() || fs::read_to_string(dir.path().join("alerts.jsonl"))?.is_empty());
    Ok(())
}


#[test]
fn reload_on_stream_is_gone_from_the_reload_sources() -> TestResult {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let texts = [src.join("reload_signals.rs"), src.join("run.rs")]
        .iter()
        .map(fs::read_to_string)
        .collect::<Result<Vec<String>, io::Error>>()?;
    assert!(texts.iter().all(|text| !text.contains("reload_on_stream")));
    Ok(())
}


#[test]
fn the_service_refuses_to_start_on_a_bad_file() -> TestResult {
    let (dir, path) = write_bench(&[WHOAMI, SEEN_ONCE], 1, "")?;
    fs::write(dir.path().join("rules.yaml"), "title: broken\ncorrelation:\n  type: sequence\n")?;
    assert!(run_service(&path, Box::new(|| true), file_commit).is_err());
    fs::write(&path, "audit_file: x\n")?;
    assert!(run_service(&path, Box::new(|| true), file_commit).is_err());
    Ok(())
}


#[test]
fn a_host_metric_event_is_acknowledged_and_never_dead_lettered() -> TestResult {
    let mut rig = rig(&[WHOAMI, SEEN_ONCE])?;
    let metrics = r#"{"@timestamp":"2026-01-01T00:00:00Z","event":{"dataset":"ostyr.host_metrics"}}"#;
    lock(&rig.stub.hub).queue.push_back(queued("events.a", metrics));
    let report = run_cycle(&mut rig.pipeline)?;
    wait_until(&rig.stub, |state| !state.acks.is_empty())?;
    assert_eq!(report.skipped, 1);
    assert_eq!(report.dead_lettered, 0);
    assert!(lock(&rig.stub.hub).published.is_empty());
    assert!(records_of(&rig.output)?.is_empty());
    Ok(())
}


#[test]
fn a_document_the_batcher_refuses_is_dead_lettered_not_detected() -> TestResult {
    let mut rig = rig(&[WHOAMI, SEEN_ONCE])?;
    lock(&rig.stub.hub).queue.push_back(queued("events.a", "not json"));
    let report = run_cycle(&mut rig.pipeline)?;
    wait_until(&rig.stub, |state| !state.published.is_empty() && !state.acks.is_empty())?;
    assert_eq!(report.dead_lettered, 1);
    let state = lock(&rig.stub.hub);
    let letter = state.published.first().ok_or("no dead letter")?;
    assert_eq!(letter.subject, "dead.events.a");
    assert!(letter.headers.contains("Ostyr-Tenant: a"));
    assert_eq!(letter.payload, b"not json");
    assert!(records_of(&rig.output)?.is_empty());
    Ok(())
}


#[test]
fn the_loop_recovers_after_the_server_drops_every_connection() -> TestResult {
    let mut rig = rig(&[WHOAMI, SEEN_ONCE])?;
    lock(&rig.stub.hub).queue.push_back(queued("events.a", &whoami("e1", 0)));
    run_cycle(&mut rig.pipeline)?;
    wait_until(&rig.stub, |state| state.acks.len() == 1)?;
    kill_connections(&rig.stub);
    lock(&rig.stub.hub).queue.push_back(queued("events.a", &whoami("e2", 1)));
    let recovered = (0..RETRIES).any(|_| run_cycle(&mut rig.pipeline).is_ok_and(|report| report.acknowledged > 0));
    assert!(recovered);
    assert_eq!(records_of(&rig.output)?.len(), TWO);
    Ok(())
}


const HUGE_TEXT: usize = 1_100_000;


const MANY_FIELDS: usize = 20;


const MANY_IDS: usize = 300;


const STORE_LIMIT: usize = 4096;


const SHORT_WAIT_SETTING: &str = "nats_ack_wait_ms: 2000";


const SHORT_WAIT_NANOS: u64 = 2_000_000_000;


const ACK_WAIT_SHORT: &str = "  max_batch_age_seconds: 1\n  nats_ack_wait_ms: 2000\n  backoff_initial_ms: 500\n  backoff_max_ms: 500\n";


fn ids_of(path: &Path) -> Result<Vec<String>, Box<dyn Error + Send + Sync>> {
    Ok(parse_records(&fs::read_to_string(path)?)?.into_iter().map(|stored| stored.id).collect())
}


static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(tracing_subscriber::fmt().with_writer(io::sink).finish()));


fn captured_logs(action: impl FnOnce() -> Result<(), core_config::types::BoxError>) -> Result<String, Box<dyn Error + Send + Sync>> {
    captured_at(tracing::Level::WARN, action)
}


fn captured_at(
    level: tracing::Level,
    action: impl FnOnce() -> Result<(), core_config::types::BoxError>,
) -> Result<String, Box<dyn Error + Send + Sync>> {
    LazyLock::force(&ANCHOR);
    let captured = Shared::default();
    let writer = captured.clone();
    let dispatch = Dispatch::new(
        tracing_subscriber::fmt()
            .with_max_level(level)
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish(),
    );
    with_default(&dispatch, action)?;
    text_of(&captured)
}


fn earlier(payload: &str) -> String {
    payload.replace("T10:00:", "T08:00:")
}


fn earliest(payload: &str) -> String {
    payload.replace("T10:00:", "T06:00:")
}


#[test]
fn the_commit_is_retried_in_place_until_the_store_recovers() -> TestResult {
    let bench = bench(&[WHOAMI, SEEN_ONCE])?;
    let gear = default_gear(&bench);
    gear.stopping.store(false, Ordering::SeqCst);
    gear.flakes.store(THREE, Ordering::SeqCst);
    detect_batch(&gear.detector, "a", &documents(&[whoami("e1", 0)]))?;
    assert_eq!(records_of(&gear.output)?.len(), 1);
    assert_eq!(gear.flakes.load(Ordering::SeqCst), 0);
    assert_eq!(gear.progress_calls.load(Ordering::SeqCst), 0);
    Ok(())
}


#[test]
fn a_retry_past_half_the_ack_wait_tells_the_bus_and_a_refused_notice_does_not_stop_it() -> TestResult {
    let bench = bench_with(&[WHOAMI, SEEN_ONCE], ACK_WAIT_SHORT)?;
    let gear = default_gear(&bench);
    gear.stopping.store(false, Ordering::SeqCst);
    gear.flakes.store(THREE + 1, Ordering::SeqCst);
    detect_batch(&gear.detector, "a", &documents(&[whoami("e1", 0)]))?;
    assert_eq!(gear.progress_calls.load(Ordering::SeqCst), TWO);
    gear.progress_fails.store(true, Ordering::SeqCst);
    gear.flakes.store(TWO, Ordering::SeqCst);
    detect_batch(&gear.detector, "a", &documents(&[whoami("e2", 1)]))?;
    assert_eq!(gear.progress_calls.load(Ordering::SeqCst), THREE);
    assert_eq!(records_of(&gear.output)?.len(), TWO);
    Ok(())
}


#[test]
fn a_retry_ends_when_the_service_stops_at_the_attempt_cap_or_with_no_attempt() -> TestResult {
    let bench = bench(&[WHOAMI, SEEN_ONCE])?;
    let mut gear = default_gear(&bench);
    gear.fail.store(true, Ordering::SeqCst);
    let batch = documents(&[whoami("e1", 0)]);
    assert!(detect_batch(&gear.detector, "a", &batch).is_err());
    gear.stopping.store(false, Ordering::SeqCst);
    gear.detector.retry.max_attempts = THREE as u32;
    let capped = detect_batch(&gear.detector, "a", &batch).err().ok_or("no error at the cap")?;
    assert_eq!(capped.to_string(), "cannot write the alerts file");
    gear.detector.retry.max_attempts = 0;
    let none = detect_batch(&gear.detector, "a", &batch).err().ok_or("no error without attempts")?;
    assert_eq!(none.to_string(), "the store kept refusing the alerts until the retry cap");
    assert!(records_of(&gear.output)?.is_empty());
    Ok(())
}


#[test]
fn events_older_than_the_lateness_are_counted_per_batch() -> TestResult {
    let late_batch = documents(&[earlier(&whoami("e2", 1)), earlier(&whoami("e3", TWO))]);
    let once = bench(&[WHOAMI, SEEN_ONCE])?;
    let judged = default_gear(&once);
    detect_batch(&judged.detector, "a", &documents(&[whoami("e1", 0)]))?;
    let quiet = captured_logs(|| detect_batch(&judged.detector, "a", &late_batch))?;
    assert_eq!(judged.detector.late.load(Ordering::SeqCst), 0);
    let records = records_of(&judged.output)?;
    assert_eq!(records.len(), THREE);
    let times: Vec<i64> = records.iter().map(|record| record.last_ms).collect();
    let on_time = *times.first().ok_or("no record")?;
    assert_eq!(
        times,
        [
            on_time,
            on_time - TWO_HOURS_MS + SECOND_MS,
            on_time - TWO_HOURS_MS + SECOND_MS + SECOND_MS
        ]
    );
    assert!(!quiet.contains(LATE_TEXT), "{quiet}");
    let twice = bench(&[WHOAMI, SEEN_TWICE])?;
    let mut missed = default_gear(&twice);
    let clock = held_clock(&mut missed.detector);
    detect_batch(&missed.detector, "a", &documents(&[whoami("e1", 0), earlier(&whoami("kept", 0))]))?;
    assert_eq!(missed.detector.late.load(Ordering::SeqCst), 0);
    let older_batch = documents(&[earliest(&whoami("e2", 1)), earliest(&whoami("e3", TWO))]);
    clock.store(LOSS_REPORT_SECONDS, Ordering::SeqCst);
    let warned = captured_logs(|| detect_batch(&missed.detector, "a", &older_batch))?;
    assert_eq!(missed.detector.late.load(Ordering::SeqCst), TWO as u64);
    assert!(records_of(&missed.output)?.is_empty());
    let line = warned.lines().find(|line| line.contains(LATE_TEXT)).ok_or("no warning")?;
    assert!(
        line.contains("WARN") && line.contains("tenant=\"a\"") && line.contains("late=2"),
        "{line}"
    );
    let after = captured_logs(|| detect_batch(&missed.detector, "a", &documents(&[whoami("e4", 1)])))?;
    assert_eq!(missed.detector.late.load(Ordering::SeqCst), TWO as u64);
    assert!(!after.contains(LATE_TEXT), "{after}");
    Ok(())
}


fn seen_thrice(id: &str, group_by: &str) -> String {
    format!(
        "title: Whoami thrice {id}\nid: {id}\ncorrelation:\n  type: event_count\n  rules:\n    - whoami\n{group_by}  timespan: 5m\n  condition:\n    gte: 3\n"
    )
}


fn thrice_rules() -> [String; TWO] {
    [seen_thrice("by-host", "  group-by:\n    - host.name\n"), seen_thrice("by-none", "")]
}


fn thrice_bench() -> Result<Bench, Box<dyn Error + Send + Sync>> {
    let [by_host, by_none] = thrice_rules();
    bench(&[WHOAMI, &by_host, &by_none])
}


/// The document as the bus gives it, `after_ms` after 2026-11-10T10:00:00Z.
fn stored(payload: &str, after_ms: i64) -> Result<Document, Box<dyn Error + Send + Sync>> {
    let stored_ms = u64::try_from(TEN_OCLOCK_MS + after_ms)?;
    Ok(stamped(payload, stored_ms * STORED_NANOS_PER_MILLI))
}


fn stamped(payload: &str, stored_nanos: u64) -> Document {
    Document {
        identity: Some(Identity { sequence: 1, stored_nanos }),
        ..document(payload)
    }
}


fn far(payload: &str) -> String {
    payload.replace("2026-11-10T10:00:00Z", "9999-12-31T23:59:59Z")
}


fn far_of_another_host(id: &str) -> String {
    far(&whoami(id, 0)).replace("\"h1\"", "\"liar\"")
}


/// Three events three hours old, each delivered behind a newer line of the same host.
fn backlog() -> Result<Vec<Document>, Box<dyn Error + Send + Sync>> {
    [("old1", "new1", 1), ("old2", "new2", TWO), ("old3", "", THREE)]
        .iter()
        .flat_map(|(old, new, second)| {
            let after_ms = *second as i64 * SECOND_MS;
            let newer = (!new.is_empty()).then(|| stored(&whoami(new, *second), after_ms));
            [Some(stored(&whoami(old, *second).replace("T10:00:", "T07:00:"), after_ms)), newer]
        })
        .flatten()
        .collect()
}


/// One text per alert: its rule, then the ids its events were sent with.
fn rules_and_ids(shared: &Shared) -> Result<Vec<String>, Box<dyn Error + Send + Sync>> {
    Ok(records_of(shared)?
        .iter()
        .map(|record| {
            record.event_ids.iter().fold(record.rule_id.clone(), |text, id| {
                format!("{text} {}", id.split(':').next().unwrap_or(""))
            })
        })
        .collect())
}


fn fired_by_both(ids: &str) -> [String; TWO] {
    ["by-host", "by-none"].map(|rule| format!("{rule} {ids}"))
}


fn counts_of(detector: &Detector) -> (u64, u64, u64) {
    (
        detector.late.load(Ordering::SeqCst),
        detector.ahead.load(Ordering::SeqCst),
        detector.unstamped.load(Ordering::SeqCst),
    )
}


#[test]
fn an_event_dated_9999_never_blinds_a_rule_over_the_events_of_another_host() -> TestResult {
    let bench = thrice_bench()?;
    let gear = default_gear(&bench);
    let poison = [stored(&far_of_another_host("far"), -TWO_HOURS_MS)?];
    let logs = captured_logs(|| detect_batch(&gear.detector, "a", &poison))?;
    let line = logs.lines().find(|line| line.contains(AHEAD_TEXT)).ok_or("no warning")?;
    assert!(
        line.contains("WARN") && line.contains("tenant=\"a\"") && line.contains("ahead=1"),
        "{line}"
    );
    assert_eq!(logs.lines().count(), 1, "{logs}");
    let batch = [
        stored(&whoami("e1", 1), SECOND_MS)?,
        stored(&whoami("e2", TWO), TWO as i64 * SECOND_MS)?,
        stored(&whoami("e3", THREE), THREE as i64 * SECOND_MS)?,
    ];
    let quiet = captured_logs(|| detect_batch(&gear.detector, "a", &batch))?;
    assert_eq!(quiet, "");
    assert_eq!(rules_and_ids(&gear.output)?, fired_by_both("e1 e2 e3"));
    assert_eq!(counts_of(&gear.detector), (0, 1, 0));
    Ok(())
}


#[test]
fn a_backlog_three_hours_old_behind_newer_lines_fires_with_its_own_times() -> TestResult {
    let bench = thrice_bench()?;
    let gear = default_gear(&bench);
    detect_batch(&gear.detector, "a", &backlog()?)?;
    assert_eq!(rules_and_ids(&gear.output)?, fired_by_both("old1 old2 old3"));
    let three_hours = TWO_HOURS_MS + TWO_HOURS_MS / HALF as i64;
    records_of(&gear.output)?.iter().for_each(|record| {
        assert_eq!(record.first_ms, TEN_OCLOCK_MS - three_hours + SECOND_MS);
        assert_eq!(record.last_ms, TEN_OCLOCK_MS - three_hours + THREE as i64 * SECOND_MS);
    });
    assert_eq!(counts_of(&gear.detector), (0, 0, 0));
    Ok(())
}


#[test]
fn events_dated_9999_and_stored_an_hour_apart_in_one_batch_are_each_judged_at_their_own_receipt() -> TestResult {
    let bench = thrice_bench()?;
    let batch = |gap_ms: i64| -> Result<Vec<Document>, Box<dyn Error + Send + Sync>> {
        (0..THREE)
            .map(|i| stored(&far(&whoami(&format!("e{i}"), 0)), i as i64 * gap_ms))
            .collect()
    };
    let apart = default_gear(&bench);
    detect_batch(&apart.detector, "a", &batch(TWO_HOURS_MS / HALF as i64)?)?;
    assert!(records_of(&apart.output)?.is_empty());
    assert_eq!(counts_of(&apart.detector), (0, THREE as u64, 0));
    let together = default_gear(&bench);
    detect_batch(&together.detector, "a", &batch(SECOND_MS)?)?;
    assert_eq!(rules_and_ids(&together.output)?, fired_by_both("e0 e1 e2"));
    Ok(())
}


/// A `whoami` of another host, an hour before 2026-11-10T10:00:00Z.
fn hour_old_of(host: &str) -> String {
    whoami(host, 0).replace("T10:00:", "T09:00:").replace("\"h1\"", &format!("\"{host}\""))
}


/// The victim's three events three hours old, each followed by a newer late event of a new host when `attacked`.
fn victim_backlog(attacked: bool) -> Result<Vec<Document>, Box<dyn Error + Send + Sync>> {
    (1..=THREE)
        .flat_map(|i| {
            let after_ms = i as i64 * SECOND_MS;
            let old = stored(&whoami(&format!("v{i}"), i).replace("T10:00:", "T07:00:"), after_ms);
            let flood = attacked.then(|| stored(&hour_old_of(&format!("more{i}")), after_ms));
            [Some(old), flood]
        })
        .flatten()
        .collect()
}


#[test]
fn late_keys_that_push_the_backlog_of_a_host_out_are_told_once_by_the_batch_that_commits() -> TestResult {
    let [by_host, _] = thrice_rules();
    let bench = bench(&[WHOAMI, &by_host])?;
    let calm = default_gear(&bench);
    let live = stored(&whoami("live", 0), 0)?;
    detect_batch(&calm.detector, "a", std::slice::from_ref(&live))?;
    detect_batch(&calm.detector, "a", &victim_backlog(false)?)?;
    assert_eq!(rules_and_ids(&calm.output)?, ["by-host v1 v2 v3"]);
    let mut gear = default_gear(&bench);
    let clock = held_clock(&mut gear.detector);
    let mut fill = vec![live];
    (0..MAX_LATE_GROUPS_PER_RULE).try_for_each(|i| -> TestResult {
        fill.push(stored(&hour_old_of(&format!("liar{i}")), 0)?);
        Ok(())
    })?;
    assert_eq!(captured_logs(|| detect_batch(&gear.detector, "a", &fill))?, "");
    let mut batch = victim_backlog(true)?;
    (1..=THREE).try_for_each(|i| -> TestResult {
        let witness = whoami(&format!("w{i}"), i).replace("\"h1\"", "\"witness\"");
        batch.push(stored(&witness, i as i64 * SECOND_MS)?);
        Ok(())
    })?;
    gear.fail.store(true, Ordering::SeqCst);
    let mut refused = false;
    let failed = captured_logs(|| {
        refused = detect_batch(&gear.detector, "a", &batch).is_err();
        Ok(())
    })?;
    assert!(refused);
    assert_eq!(failed, "");
    gear.fail.store(false, Ordering::SeqCst);
    let told = captured_logs(|| detect_batch(&gear.detector, "a", &batch))?;
    assert_eq!(rules_and_ids(&gear.output)?, ["by-host w1 w2 w3"]);
    assert_eq!(told.lines().count(), 1, "{told}");
    assert!(
        told.contains(DROPPED_TEXT) && told.contains("WARN") && told.contains("tenant=\"a\" dropped_groups=6 dropped_events=0"),
        "{told}"
    );
    let counters = snapshot(engine_for(&gear.detector, "a")?.as_ref()).counters;
    assert_eq!((counters.dropped_groups, counters.dropped_events), ((THREE + THREE) as u64, 0));
    let next = [stored(&whoami("next", FIVE), FIVE as i64 * SECOND_MS)?];
    assert_eq!(captured_logs(|| detect_batch(&gear.detector, "a", &next))?, "");
    clock.store(LOSS_REPORT_SECONDS, Ordering::SeqCst);
    let one = [stored(&hour_old_of("one"), FIVE as i64 * SECOND_MS)?];
    let single = captured_logs(|| detect_batch(&gear.detector, "a", &one))?;
    assert!(single.contains("dropped_groups=1 dropped_events=0"), "{single}");
    Ok(())
}


/// The clock of the loss lines, moved by hand.
fn held_clock(detector: &mut Detector) -> Arc<AtomicU64> {
    let seconds = Arc::new(AtomicU64::new(0));
    let read = Arc::clone(&seconds);
    let start = Instant::now();
    detector.now = Box::new(move || start + Duration::from_secs(read.load(Ordering::SeqCst)));
    seconds
}


/// One `whoami` of `host` for each id, all at the same second.
fn whoami_of(host: &str, ids: std::ops::Range<usize>) -> Result<Vec<Document>, Box<dyn Error + Send + Sync>> {
    ids.map(|i| stored(&whoami(&format!("e{i}"), 0).replace("\"h1\"", &format!("\"{host}\"")), 0))
        .collect()
}


fn never_bench(group_by: &str) -> Result<Bench, Box<dyn Error + Send + Sync>> {
    bench(&[WHOAMI, &seen_thrice("never", group_by).replace("gte: 3", "gte: 5000")])
}


#[test]
fn hits_over_the_cap_of_one_group_are_told_once_a_minute_and_tenant_with_their_sum() -> TestResult {
    let bench = never_bench("")?;
    let mut gear = default_gear(&bench);
    let seconds = held_clock(&mut gear.detector);
    let told = |tenant: &str, ids: std::ops::Range<usize>| captured_logs(|| detect_batch(&gear.detector, tenant, &whoami_of("h1", ids)?));
    assert_eq!(told("a", 0..MAX_EVENTS_PER_GROUP)?, "");
    let next = MAX_EVENTS_PER_GROUP + FIVE;
    let first = told("a", MAX_EVENTS_PER_GROUP..next)?;
    assert_eq!(first.lines().count(), 1, "{first}");
    assert!(
        first.contains(DROPPED_TEXT) && first.contains("tenant=\"a\" dropped_groups=0 dropped_events=5"),
        "{first}"
    );
    assert_eq!(told("a", next..next + 1)?, "");
    let other = told("b", 0..next)?;
    assert!(other.contains("tenant=\"b\" dropped_groups=0 dropped_events=5"), "{other}");
    seconds.store(LOSS_REPORT_SECONDS - 1, Ordering::SeqCst);
    assert_eq!(told("a", next + 1..next + TWO)?, "");
    seconds.store(LOSS_REPORT_SECONDS, Ordering::SeqCst);
    let summed = told("a", next + TWO..next + THREE)?;
    assert_eq!(summed.lines().count(), 1, "{summed}");
    assert!(summed.contains("tenant=\"a\" dropped_groups=0 dropped_events=3"), "{summed}");
    seconds.store(LOSS_REPORT_SECONDS + LOSS_REPORT_SECONDS, Ordering::SeqCst);
    assert_eq!(told("a", 0..0)?, "");
    Ok(())
}


#[test]
fn each_loss_of_one_is_told_alone_and_no_loss_says_nothing() -> TestResult {
    let none = Losses::default();
    let cases = [
        (Losses { dropped_groups: 1, ..none }, DROPPED_TEXT, "dropped_groups=1 dropped_events=0"),
        (Losses { dropped_events: 1, ..none }, DROPPED_TEXT, "dropped_groups=0 dropped_events=1"),
        (Losses { trimmed_groups: 1, ..none }, TRIMMED_TEXT, "trimmed_groups=1 trimmed_hits=0"),
        (Losses { trimmed_hits: 1, ..none }, TRIMMED_TEXT, "trimmed_groups=0 trimmed_hits=1"),
        (Losses { late: 1, ..none }, LATE_TEXT, "late=1"),
        (Losses { ahead: 1, ..none }, AHEAD_TEXT, "ahead=1"),
        (Losses { unstamped: 1, ..none }, UNSTAMPED_TEXT, "unstamped=1"),
    ];
    cases.iter().try_for_each(|(losses, text, counts)| -> TestResult {
        let told = told_by(|| warn_lost("a", losses))?;
        assert_eq!(told.lines().count(), 1, "{told}");
        assert!(
            told.contains("WARN") && told.contains(text) && told.contains(&format!("tenant=\"a\" {counts}")),
            "{told}"
        );
        Ok(())
    })?;
    assert_eq!(told_by(|| warn_lost("a", &none))?, "");
    Ok(())
}


fn told_by(act: impl FnOnce()) -> Result<String, Box<dyn Error + Send + Sync>> {
    captured_logs(|| {
        act();
        Ok(())
    })
}


/// One late event no window keeps, one dated after its receipt and one without a stored time, sent as a batch of `round`.
fn mistimed(round: usize) -> Result<Vec<Document>, Box<dyn Error + Send + Sync>> {
    Ok(vec![
        stored(&earliest(&whoami(&format!("late{round}"), 0)), 0)?,
        stored(&far(&whoami(&format!("far{round}"), 0)), 0)?,
        document(&whoami(&format!("bare{round}"), 0)),
    ])
}


fn mistimed_lines(told: &str) -> Vec<String> {
    told.lines()
        .filter_map(|line| line.split_once("tenant=").map(|(_, counts)| counts.to_owned()))
        .collect()
}


#[test]
fn late_ahead_and_unstamped_events_are_told_once_a_minute_with_their_sum() -> TestResult {
    let bench = never_bench("")?;
    let mut gear = default_gear(&bench);
    let seconds = held_clock(&mut gear.detector);
    let fill = [stored(&whoami("now", 0), 0)?, stored(&earlier(&whoami("old", 0)), 0)?];
    let told = |batch: Vec<Document>| captured_logs(|| detect_batch(&gear.detector, "a", &batch)).map(|text| mistimed_lines(&text));
    assert!(told(fill.to_vec())?.is_empty());
    let first = ["\"a\" late=1", "\"a\" ahead=1", "\"a\" unstamped=1"];
    assert_eq!(told(mistimed(0)?)?, first);
    seconds.store(LOSS_REPORT_SECONDS - 1, Ordering::SeqCst);
    assert!(told(mistimed(1)?)?.is_empty());
    seconds.store(LOSS_REPORT_SECONDS, Ordering::SeqCst);
    assert_eq!(told(mistimed(TWO)?)?, ["\"a\" late=2", "\"a\" ahead=2", "\"a\" unstamped=2"]);
    assert_eq!(counts_of(&gear.detector), (THREE as u64, THREE as u64, THREE as u64));
    Ok(())
}


/// What the loop the service runs says and returns, over one cycle per batch of each tenant, none for a silent bus; each cycle ends `seconds` after the start, and `blocked` leaves a file in place of the checkpoint directory.
fn told_and_saved(cycles: &[(&[usize], u64)], tenants: &'static [&str], blocked: bool) -> Result<LoopEnd, Box<dyn Error + Send + Sync>> {
    let bench = never_bench("")?;
    let checkpoints = bench.dir.path().join("checkpoints");
    if !blocked {
        fs::create_dir_all(&checkpoints)?;
    }
    let mut gear = default_gear(&bench);
    let clock = held_clock(&mut gear.detector);
    let detector = Arc::new(gear.detector);
    let feeding = Arc::clone(&detector);
    let plan: Vec<(Vec<usize>, u64)> = cycles.iter().map(|(rounds, seconds)| (rounds.to_vec(), *seconds)).collect();
    let next = AtomicUsize::new(0);
    let fetched = Arc::new(AtomicUsize::new(0));
    let ended = Arc::clone(&fetched);
    let wiring = Wiring {
        fetch: Box::new(move |_| {
            let (rounds, seconds) = plan.get(next.fetch_add(1, Ordering::SeqCst)).ok_or("no cycle planned")?;
            tenants.iter().try_for_each(|tenant| {
                rounds
                    .iter()
                    .try_for_each(|round| detect_batch(&feeding, tenant, &[stored(&far(&whoami(&format!("far{round}"), 0)), 0)?]))
            })?;
            if blocked {
                fs::write(&checkpoints, "")?;
            }
            clock.store(*seconds, Ordering::SeqCst);
            tracing::warn!("cycle over");
            fetched.fetch_add(1, Ordering::SeqCst);
            Ok(Vec::new())
        }),
        ack: Box::new(|_, _| Ok(())),
        dead_letter: Box::new(|_, _, _| Ok(())),
        progress: Arc::new(|| Ok(())),
        pulls: Default::default(),
    };
    let mut pipeline = detection_pipeline(Arc::clone(&bench.ingest), Arc::clone(&detector), wiring, (fixed_clock, no_sleep));
    let planned = cycles.len();
    let stop = Box::new(move || ended.load(Ordering::SeqCst) >= planned);
    let mut outcome = Err(DetectionError::InvalidTenant);
    let told = captured_logs(|| {
        outcome = run_detection(&mut pipeline, detector, stop);
        Ok(())
    })?;
    Ok((outcome, told.split("cycle over").map(mistimed_lines).collect()))
}


fn lines_of_the_loop(cycles: &[(&[usize], u64)], tenants: &'static [&str]) -> Result<Vec<Vec<String>>, Box<dyn Error + Send + Sync>> {
    let (outcome, lines) = told_and_saved(cycles, tenants, false)?;
    assert_eq!(outcome?.fetch_failures, 0);
    Ok(lines)
}


#[test]
fn what_a_silent_tenant_holds_back_is_told_by_the_loop_when_the_minute_ends_and_once() -> TestResult {
    let minute = LOSS_REPORT_SECONDS;
    let told = lines_of_the_loop(
        &[
            (&[0], 0),
            (&[1, TWO], minute - 1),
            (&[], minute),
            (&[], minute + minute),
            (&[], minute + minute),
        ],
        &["a"],
    )?;
    let line = |ahead: usize| vec![format!("\"a\" ahead={ahead}")];
    assert_eq!(told, [line(1), vec![], vec![], line(TWO), vec![], vec![]]);
    Ok(())
}


#[test]
fn what_is_held_back_is_told_when_the_loop_stops_before_the_minute_ends() -> TestResult {
    let told = lines_of_the_loop(&[(&[0], 0), (&[1, TWO, THREE], 1)], &["a"])?;
    assert_eq!(told, [vec!["\"a\" ahead=1".to_owned()], vec![], vec!["\"a\" ahead=3".to_owned()]]);
    Ok(())
}


#[test]
fn two_silent_tenants_are_both_told_when_the_minute_ends_and_both_at_the_stop() -> TestResult {
    let minute = LOSS_REPORT_SECONDS;
    let told = lines_of_the_loop(&[(&[0], 0), (&[1, TWO], 1), (&[], minute), (&[THREE], minute)], &["a", "b"])?;
    let both = |ahead: usize| vec![format!("\"a\" ahead={ahead}"), format!("\"b\" ahead={ahead}")];
    assert_eq!(told, [both(1), vec![], vec![], both(TWO), both(1)]);
    Ok(())
}


#[test]
fn a_loop_that_stops_on_a_checkpoint_it_cannot_write_returns_the_error_and_still_tells_the_loss() -> TestResult {
    let (outcome, told) = told_and_saved(&[(&[0], 0), (&[1], 1)], &["a"], true)?;
    assert!(matches!(outcome, Err(DetectionError::Correlation(_))), "{outcome:?}");
    let line = vec!["\"a\" ahead=1".to_owned()];
    assert_eq!(told, [line.clone(), vec![], line]);
    Ok(())
}


#[test]
fn two_losses_are_added_kind_by_kind() -> TestResult {
    let losses = |[dropped_groups, dropped_events, trimmed_groups, trimmed_hits, late, ahead, unstamped]: [u64; KINDS]| Losses {
        dropped_groups,
        dropped_events,
        trimmed_groups,
        trimmed_hits,
        late,
        ahead,
        unstamped,
    };
    let held = losses(HELD);
    let lost = losses(LOST);
    assert_eq!(sum_losses(&held, &lost), losses(SUMS));
    Ok(())
}


#[test]
fn a_restart_tells_the_losses_of_its_own_batches_and_never_the_saved_ones() -> TestResult {
    let bench = never_bench("")?;
    fs::create_dir_all(bench.dir.path().join("checkpoints"))?;
    let filled = default_gear(&bench);
    detect_batch(&filled.detector, "a", &whoami_of("h1", 0..MAX_EVENTS_PER_GROUP + FIVE)?)?;
    save_all(&filled.detector)?;
    let restarted = default_gear(&bench);
    let next = MAX_EVENTS_PER_GROUP + FIVE;
    let told = captured_logs(|| detect_batch(&restarted.detector, "a", &whoami_of("h1", next..next + 1)?))?;
    assert_eq!(told.lines().count(), 1, "{told}");
    assert!(told.contains("tenant=\"a\" dropped_groups=0 dropped_events=1"), "{told}");
    let saved = snapshot(engine_for(&restarted.detector, "a")?.as_ref()).counters;
    assert_eq!(saved.dropped_events, (FIVE + 1) as u64);
    Ok(())
}


#[test]
fn a_detector_starts_with_the_production_budget_and_a_clock_that_runs() -> TestResult {
    let bench = never_bench("")?;
    let detector = default_gear(&bench).detector;
    assert_eq!(detector.budget, WINDOW_BUDGET);
    let built = Instant::now();
    assert!((0..CLOCK_READINGS).any(|_| Instant::now() > built));
    assert!((detector.now)() > built);
    Ok(())
}


/// Room for the hits of a few groups and no more.
fn small_budget() -> WindowBudget {
    WindowBudget {
        live: SMALL_BUDGET_BYTES,
        late: SMALL_BUDGET_BYTES,
    }
}


fn window_sizes(engine: &Engine) -> Vec<(String, usize)> {
    snapshot(engine)
        .rules
        .values()
        .flat_map(|windows| windows.groups.iter().map(|(key, hits)| (key.clone(), hits.len())))
        .collect()
}


#[test]
fn a_heavy_host_is_cut_before_the_commit_told_and_put_back_when_the_commit_fails() -> TestResult {
    let [by_host, _] = thrice_rules();
    let never = seen_thrice("never", "  group-by:\n    - host.name\n").replace("gte: 3", "gte: 5000");
    let bench = bench(&[WHOAMI, &by_host.replace("- whoami", "- id-tool"), NOT_WHOAMI, &never])?;
    let mut gear = default_gear(&bench);
    gear.detector.budget = small_budget();
    let seconds = held_clock(&mut gear.detector);
    let engine = engine_for(&gear.detector, "a")?;
    detect_batch(&gear.detector, "a", &whoami_of("victim", 0..THREE)?)?;
    let before = snapshot(&engine);
    let flood = whoami_of("heavy", THREE..THREE + HUNDRED)?;
    gear.fail.store(true, Ordering::SeqCst);
    let mut firing = flood.clone();
    (1..=THREE).try_for_each(|i| -> TestResult {
        firing.push(stored(&event_text(&format!("i{i}"), "/usr/bin/id", i, ""), 0)?);
        Ok(())
    })?;
    let mut refused = false;
    let failed = captured_logs(|| {
        refused = detect_batch(&gear.detector, "a", &firing).is_err();
        Ok(())
    })?;
    assert!(refused);
    assert_eq!((failed.as_str(), &snapshot(&engine)), ("", &before));
    gear.fail.store(false, Ordering::SeqCst);
    let told = captured_logs(|| detect_batch(&gear.detector, "a", &firing))?;
    let sizes = window_sizes(&engine);
    let kept = sizes
        .iter()
        .find(|(key, _)| key == "heavy")
        .map(|(_, count)| *count)
        .ok_or("no heavy group")?;
    assert!((1..HUNDRED).contains(&kept), "{sizes:?}");
    assert!(sizes.contains(&("victim".to_owned(), THREE)), "{sizes:?}");
    assert!(map_bytes(&snapshot(&engine).rules.get("never").ok_or("no rule")?.groups) <= SMALL_BUDGET_BYTES);
    assert_eq!(told.lines().count(), 1, "{told}");
    let expected = format!("tenant=\"a\" trimmed_groups=0 trimmed_hits={}", HUNDRED - kept);
    assert!(told.contains("WARN") && told.contains(TRIMMED_TEXT) && told.contains(&expected), "{told}");
    seconds.store(LOSS_REPORT_SECONDS, Ordering::SeqCst);
    let long = "k".repeat(LARGE_LINE);
    let removed = captured_logs(|| detect_batch(&gear.detector, "a", &whoami_of(&long, 0..1)?))?;
    assert!(removed.contains(CUT_TEXT) && removed.contains("tenant=\"a\" cut_texts=1"), "{removed}");
    Ok(())
}


#[test]
fn a_group_too_heavy_for_the_budget_is_removed_and_told() -> TestResult {
    let bench = never_bench("  group-by:\n    - host.name\n")?;
    let mut gear = default_gear(&bench);
    gear.detector.budget = WindowBudget {
        live: LARGE_LINE,
        late: LARGE_LINE,
    };
    let batch: Vec<Document> = (0..FIVE)
        .map(|i| whoami_of(&format!("{i}{}", "k".repeat(MAX_HIT_TEXT_CHARS - 1)), i..i + 1))
        .collect::<Result<Vec<_>, _>>()?
        .concat();
    let told = captured_logs(|| detect_batch(&gear.detector, "a", &batch))?;
    assert!(told.contains(TRIMMED_TEXT) && told.contains("trimmed_groups=5 trimmed_hits=0"), "{told}");
    assert!(window_sizes(engine_for(&gear.detector, "a")?.as_ref()).is_empty());
    Ok(())
}


#[test]
fn a_checkpoint_over_the_budget_is_cut_once_at_load_and_told() -> TestResult {
    let bench = never_bench("  group-by:\n    - host.name\n")?;
    fs::create_dir_all(bench.dir.path().join("checkpoints"))?;
    let filled = default_gear(&bench);
    detect_batch(&filled.detector, "a", &whoami_of("heavy", 0..HUNDRED)?)?;
    detect_batch(&filled.detector, "a", &whoami_of("victim", 0..THREE)?)?;
    save_all(&filled.detector)?;
    let mut restarted = default_gear(&bench);
    restarted.detector.budget = small_budget();
    let told = captured_logs(|| {
        engine_for(&restarted.detector, "a")?;
        Ok(())
    })?;
    let engine = engine_for(&restarted.detector, "a")?;
    let trimmed = snapshot(&engine).counters.trimmed_hits;
    assert!(trimmed > 0 && window_sizes(&engine).contains(&("victim".to_owned(), THREE)));
    assert_eq!(told.lines().count(), 1, "{told}");
    assert!(told.contains(TRIMMED_TEXT) && told.contains(&format!("trimmed_hits={trimmed}")), "{told}");
    let whole = default_gear(&bench);
    let quiet = captured_logs(|| {
        engine_for(&whole.detector, "a")?;
        Ok(())
    })?;
    assert_eq!(quiet, "");
    Ok(())
}


#[test]
fn a_long_name_is_cut_in_the_windows_told_by_count_and_stored_like_its_source() -> TestResult {
    let bench = bench(&[
        WHOAMI,
        &seen_thrice("grouped", "  group-by:\n    - host.name\n").replace("gte: 3", "gte: 1"),
        SEEN_ONCE,
    ])?;
    let gear = default_gear(&bench);
    let lengths = [LONG_NAME, MAX_ENTITY_SOURCE_CHARS, MAX_ENTITY_SOURCE_CHARS + 1];
    lengths.iter().try_for_each(|length| -> TestResult {
        ["h", "\u{4e2d}"].iter().try_for_each(|unit| -> TestResult {
            let host = unit.repeat(*length);
            let engine = engine_for(&gear.detector, "a")?;
            let alerts = collect_alerts(&engine, &whoami_of(&host, 0..1)?, &gear.detector.invalid);
            assert_eq!(alerts.len(), TWO);
            alerts.into_iter().try_for_each(|alert| -> TestResult {
                let stored = alert_of(&record_of("a", alert), 0)?;
                let (name, refused) = match entity_text(&host) {
                    EntityText::Named(text) => (Some(text), Value::Null),
                    EntityText::TooLong => (None, Value::String("too_long".to_owned())),
                    EntityText::Absent => (None, Value::Null),
                };
                assert_eq!(refused.is_null(), *length <= MAX_ENTITY_SOURCE_CHARS);
                let summary: Value = serde_json::from_str(&stored.summary.text)?;
                assert_eq!((stored.host_name, summary.get("entity_host_refused")), (name, Some(&refused)));
                Ok(())
            })
        })
    })?;
    let long = "k".repeat(MAX_ENTITY_SOURCE_CHARS + 1);
    let told = captured_logs(|| detect_batch(&gear.detector, "a", &whoami_of(&long, 1..THREE)?))?;
    assert!(told.contains(CUT_TEXT) && told.contains("tenant=\"a\" cut_texts=2"), "{told}");
    assert_eq!(told.lines().filter(|line| line.contains(CUT_TEXT)).count(), 1, "{told}");
    assert!(!told.contains("kkk"), "{told}");
    Ok(())
}


#[test]
fn a_batch_delivered_again_counts_once_and_a_new_event_fires_with_the_ids_of_both() -> TestResult {
    let bench = thrice_bench()?;
    let times: [fn(&str) -> String; TWO] = [str::to_owned, earlier];
    times.iter().try_for_each(|dated| -> TestResult {
        let gear = default_gear(&bench);
        let event = |id: &str, second: usize| stored(&dated(&whoami(id, second)), second as i64 * SECOND_MS);
        let batch = [event("e1", 1)?, event("e2", TWO)?];
        let first = captured_at(tracing::Level::INFO, || detect_batch(&gear.detector, "a", &batch))?;
        assert_eq!(first, "");
        gear.fail.store(true, Ordering::SeqCst);
        let mut refused = false;
        let failed = captured_at(tracing::Level::INFO, || {
            let fires = [event("e1", 1)?, event("e3", THREE)?];
            refused = detect_batch(&gear.detector, "a", &fires).is_err();
            Ok(())
        })?;
        assert!(refused && !failed.contains(REPEATED_TEXT), "{failed}");
        gear.fail.store(false, Ordering::SeqCst);
        let again = captured_at(tracing::Level::INFO, || detect_batch(&gear.detector, "a", &batch))?;
        assert_eq!(again.lines().count(), 1, "{again}");
        assert!(
            again.contains("INFO") && again.contains(REPEATED_TEXT) && again.contains("tenant=\"a\" repeated=2"),
            "{again}"
        );
        let third = captured_at(tracing::Level::INFO, || detect_batch(&gear.detector, "a", &[event("e1", 1)?]))?;
        assert!(third.contains("tenant=\"a\" repeated=1"), "{third}");
        assert!(records_of(&gear.output)?.is_empty());
        assert_eq!(counts_of(&gear.detector), (0, 0, 0));
        detect_batch(&gear.detector, "a", &[event("e3", THREE)?])?;
        assert_eq!(rules_and_ids(&gear.output)?, fired_by_both("e1 e2 e3"));
        Ok(())
    })
}


#[test]
fn events_that_share_an_event_id_with_other_content_each_count() -> TestResult {
    let bench = thrice_bench()?;
    let gear = default_gear(&bench);
    let batch: Vec<Document> = (1..=THREE)
        .map(|second| stored(&whoami("same", second), second as i64 * SECOND_MS))
        .collect::<Result<_, _>>()?;
    detect_batch(&gear.detector, "a", &batch)?;
    assert_eq!(rules_and_ids(&gear.output)?, fired_by_both("same same same"));
    Ok(())
}


#[test]
fn a_failed_commit_then_the_same_stored_batch_gives_the_same_alerts_and_counts_once() -> TestResult {
    let bench = thrice_bench()?;
    let retried = default_gear(&bench);
    let mut batch = backlog()?;
    batch.push(stored(&far_of_another_host("far"), 0)?);
    batch.push(document(&whoami("bare", 0)));
    retried.fail.store(true, Ordering::SeqCst);
    let engine = engine_for(&retried.detector, "a")?;
    let before = snapshot(&engine);
    assert!(detect_batch(&retried.detector, "a", &batch).is_err());
    assert_eq!(snapshot(&engine), before);
    assert_eq!(counts_of(&retried.detector), (0, 0, 0));
    retried.fail.store(false, Ordering::SeqCst);
    detect_batch(&retried.detector, "a", &batch)?;
    let straight = default_gear(&bench);
    detect_batch(&straight.detector, "a", &batch)?;
    let records = records_of(&retried.output)?;
    assert_eq!(
        rules_and_ids(&retried.output)?.get(..TWO),
        Some(fired_by_both("old1 old2 old3").as_slice())
    );
    assert_eq!(records, records_of(&straight.output)?);
    assert_eq!(snapshot(&engine), snapshot(engine_for(&straight.detector, "a")?.as_ref()));
    assert_eq!(counts_of(&retried.detector), (0, 1, 1));
    Ok(())
}


fn saved_times(state: &State) -> Vec<i64> {
    state
        .rules
        .values()
        .flat_map(|windows| windows.groups.values().chain(windows.late.values()))
        .flatten()
        .map(|hit| hit.timestamp_ms)
        .collect()
}


#[test]
fn a_checkpoint_poisoned_by_a_date_in_9999_heals_at_load_and_the_rule_fires_again() -> TestResult {
    let [_, by_none] = thrice_rules();
    let bench = bench(&[WHOAMI, &by_none])?;
    fs::create_dir_all(bench.dir.path().join("checkpoints"))?;
    let poisoned = default_gear(&bench);
    detect_batch(&poisoned.detector, "a", &documents(&[far_of_another_host("far")]))?;
    assert_eq!(saved_times(&snapshot(engine_for(&poisoned.detector, "a")?.as_ref())), [END_OF_TIME_MS]);
    save_all(&poisoned.detector)?;
    let restarted = default_gear(&bench);
    let before = clock_ms(OffsetDateTime::now_utc());
    let engine = engine_for(&restarted.detector, "a")?;
    let after = clock_ms(OffsetDateTime::now_utc());
    let healed = saved_times(&snapshot(&engine));
    assert_eq!(healed.len(), 1);
    assert!(healed.iter().all(|time| (before..=after).contains(time)), "{before} {healed:?} {after}");
    let next = after - TEN_OCLOCK_MS + 1;
    let batch = [stored(&far(&whoami("e1", 0)), next)?, stored(&far(&whoami("e2", 0)), next + 1)?];
    detect_batch(&restarted.detector, "a", &batch)?;
    assert_eq!(rules_and_ids(&restarted.output)?, ["by-none far e1 e2"]);
    Ok(())
}


#[test]
fn an_event_without_a_stored_time_still_alerts_and_is_counted_once_per_batch() -> TestResult {
    let bench = bench(&[WHOAMI, SEEN_ONCE])?;
    let gear = default_gear(&bench);
    let bare = documents(&[whoami("e1", 0), far(&whoami("e2", 0))]);
    let logs = captured_logs(|| detect_batch(&gear.detector, "a", &bare))?;
    let line = logs.lines().find(|line| line.contains(UNSTAMPED_TEXT)).ok_or("no warning")?;
    assert!(
        line.contains("WARN") && line.contains("tenant=\"a\"") && line.contains("unstamped=2"),
        "{line}"
    );
    assert_eq!(logs.lines().count(), 1, "{logs}");
    let times: Vec<i64> = records_of(&gear.output)?.iter().map(|record| record.last_ms).collect();
    assert_eq!(times, [TEN_OCLOCK_MS, END_OF_TIME_MS]);
    assert_eq!(counts_of(&gear.detector), (0, 0, TWO as u64));
    let mixed = [stored(&whoami("e3", 1), SECOND_MS)?, document(&whoami("e4", TWO))];
    detect_batch(&gear.detector, "a", &mixed)?;
    assert_eq!(counts_of(&gear.detector), (0, 0, THREE as u64));
    Ok(())
}


#[test]
fn the_stored_time_is_in_whole_milliseconds_and_the_largest_one_does_not_panic() -> TestResult {
    let payload = far(&whoami("e1", 0));
    let at = |nanos: u64| received_ms(&stamped(&payload, nanos));
    assert_eq!(received_ms(&document(&payload)), None);
    assert_eq!(
        (at(0), at(STORED_NANOS_PER_MILLI - 1), at(STORED_NANOS_PER_MILLI)),
        (Some(0), Some(0), Some(1))
    );
    assert_eq!(at(u64::MAX), Some(LARGEST_STORED_MS));
    assert_eq!(clock_ms(OffsetDateTime::from_unix_timestamp_nanos(CLOCK_NANOS)?), CLOCK_MS);
    let bench = bench(&[WHOAMI, SEEN_ONCE])?;
    let gear = default_gear(&bench);
    detect_batch(&gear.detector, "a", &[stamped(&payload, u64::MAX)])?;
    let times: Vec<i64> = records_of(&gear.output)?.iter().map(|record| record.last_ms).collect();
    assert_eq!(times, [LARGEST_STORED_MS]);
    Ok(())
}


#[test]
fn the_service_pipeline_judges_an_event_at_the_time_the_bus_stored_it() -> TestResult {
    let mut rig = rig(&[WHOAMI, SEEN_ONCE])?;
    let forged = far(&event_text(
        "e1",
        "/usr/bin/whoami",
        0,
        r#","stored_nanos":1,"received_ms":1,"Nats-Msg-Id":"x""#,
    ));
    lock(&rig.stub.hub).queue.push_back(queued("events.a", &forged));
    run_cycle(&mut rig.pipeline)?;
    wait_until(&rig.stub, |state| state.acks.len() == 1)?;
    let times: Vec<i64> = records_of(&rig.output)?.iter().map(|record| record.last_ms).collect();
    assert_eq!(times, [i64::try_from(nats_stub::STORED_NANOS / STORED_NANOS_PER_MILLI)?]);
    assert_eq!(counts_of(&rig.detector), (0, 1, 0));
    Ok(())
}


#[test]
fn a_redelivered_late_batch_gives_the_same_alerts_and_a_failed_commit_restores_the_state() -> TestResult {
    let bench = bench(&[WHOAMI, SEEN_ONCE, NOT_WHOAMI, ID_TWICE])?;
    let gear = default_gear(&bench);
    let id_tool = event_text("i1", "/usr/bin/id", 0, "");
    detect_batch(&gear.detector, "a", &documents(&[whoami("e1", 0), id_tool.clone(), earlier(&id_tool)]))?;
    let batch = documents(&[
        earlier(&whoami("e2", 1)),
        earlier(&whoami("e3", TWO)),
        earliest(&event_text("e4", "/usr/bin/id", 1, "")),
    ]);
    let engine = engine_for(&gear.detector, "a")?;
    let before = snapshot(&engine);
    gear.fail.store(true, Ordering::SeqCst);
    assert!(detect_batch(&gear.detector, "a", &batch).is_err());
    assert_eq!(snapshot(&engine), before);
    assert_eq!(gear.detector.late.load(Ordering::SeqCst), 0);
    gear.fail.store(false, Ordering::SeqCst);
    detect_batch(&gear.detector, "a", &batch)?;
    let stored = records_of(&gear.output)?;
    assert_eq!(stored.len(), THREE);
    assert_eq!(gear.detector.late.load(Ordering::SeqCst), 1);
    let ids = |alerts: Vec<SourcedAlert>| -> Vec<String> { alerts.into_iter().map(|found| record_of("a", found).id).collect() };
    let again = ids(collect_alerts(&engine, &batch, &AtomicU64::new(0)));
    assert_eq!(again, stored.iter().skip(1).map(|record| record.id.clone()).collect::<Vec<String>>());
    detect_batch(&gear.detector, "a", &batch)?;
    assert_eq!(records_of(&gear.output)?.len(), THREE);
    Ok(())
}


#[test]
fn a_later_batch_never_commits_before_a_failed_one_and_every_alert_is_stored_in_order() -> TestResult {
    let mut rig = rig(&[WHOAMI, SEEN_ONCE])?;
    rig.stopping.store(false, Ordering::SeqCst);
    rig.flakes.store(TWO, Ordering::SeqCst);
    lock(&rig.stub.hub).queue.push_back(queued("events.a", &whoami("e1", 0)));
    lock(&rig.stub.hub).queue.push_back(queued("events.a", &whoami("e2", 1)));
    run_cycle(&mut rig.pipeline)?;
    run_cycle(&mut rig.pipeline)?;
    wait_until(&rig.stub, |state| state.acks.len() == TWO)?;
    assert_eq!(acks(&rig), ["+ACK", "+ACK"]);
    let records = records_of(&rig.output)?;
    let firsts: Vec<&str> = records
        .iter()
        .flat_map(|stored| stored.event_ids.first())
        .flat_map(|event| event.get(..TWO))
        .collect();
    assert_eq!(firsts, ["e1", "e2"]);
    assert_eq!(rig.flakes.load(Ordering::SeqCst), 0);
    Ok(())
}


#[test]
fn a_long_store_outage_keeps_the_batch_alive_on_the_bus_with_in_progress_acknowledgements() -> TestResult {
    let mut rig = rig_with(&[WHOAMI, SEEN_ONCE], ACK_WAIT_SHORT)?;
    rig.stopping.store(false, Ordering::SeqCst);
    rig.flakes.store(THREE + 1, Ordering::SeqCst);
    lock(&rig.stub.hub).queue.push_back(queued("events.a", &whoami("e1", 0)));
    run_cycle(&mut rig.pipeline)?;
    wait_until(&rig.stub, |state| state.acks.len() == THREE)?;
    assert_eq!(acks(&rig), ["+WPI", "+WPI", "+ACK"]);
    assert_eq!(records_of(&rig.output)?.len(), 1);
    Ok(())
}


#[test]
fn a_stop_during_a_store_outage_ends_the_service_with_nothing_stored() -> TestResult {
    let (dir, stub, path) = service_files("")?;
    lock(&stub.hub).queue.push_back(queued("events.a", &whoami("e1", 0)));
    let hub = Arc::clone(&stub.hub);
    let stop = Box::new(move || !lock(&hub).pulls.is_empty());
    let summary = run_service(&path, stop, refusing_commit)?;
    assert_eq!(summary.cycles, 1);
    assert!(fs::read_to_string(dir.path().join("alerts.jsonl"))?.is_empty());
    Ok(())
}


#[test]
fn a_change_of_a_start_only_setting_is_refused_and_audited() -> TestResult {
    let bench = bench(&[WHOAMI, SEEN_ONCE])?;
    let original = detection_yaml(bench.dir.path(), 1, "");
    ["alerts.jsonl", "checkpoints", "audit.log"].iter().try_for_each(|name| -> TestResult {
        fs::write(&bench.path, original.replace(name, &format!("moved-{name}")))?;
        assert!(matches!(reload(&bench.rules), ReloadOutcome::Refused { .. }));
        assert!(matches!(reload(&bench.ingest), ReloadOutcome::Refused { .. }));
        fs::write(&bench.path, &original)?;
        assert!(!matches!(reload(&bench.rules), ReloadOutcome::Refused { .. }));
        assert!(!matches!(reload(&bench.ingest), ReloadOutcome::Refused { .. }));
        Ok(())
    })?;
    assert!(text_of(&bench.audit)?.contains("refused"));
    Ok(())
}


fn long_record() -> AlertRecord {
    AlertRecord {
        rule_title: "t".repeat(HUGE_TEXT),
        level: Level::Medium,
        group: (0..MANY_FIELDS).map(|index| (format!("k{index:02}"), "v".repeat(HUGE_TEXT))).collect(),
        event_ids: (0..MANY_IDS).map(|index| format!("e{index}")).collect(),
        ..record("x1", "a")
    }
}


#[test]
fn a_record_is_bounded_when_written_so_the_file_always_reopens() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("alerts.jsonl");
    let store = open_alert_store(&path, STORE_LIMIT, TWO)?;
    assert_eq!(file_commit(&store, "a", &[long_record()])?, 1);
    drop(store);
    let text = fs::read_to_string(&path)?;
    assert!(text.lines().all(|line| line.len() <= MAX_ALERT_LINE_BYTES));
    let stored = parse_records(&text)?.pop().ok_or("no record")?;
    assert_eq!(stored.id, "x1");
    assert!(stored.rule_title.ends_with(&format!("[cut, {HUGE_TEXT} chars]")));
    assert!(stored.group.contains_key(OMITTED_KEY));
    assert_eq!(stored.group.len(), MAX_GROUP_FIELDS + 1);
    assert_eq!(stored.event_ids.len(), MAX_STORED_EVENT_IDS + 1);
    assert!(stored.event_ids.last().ok_or("no ids")?.contains("more event ids omitted"));
    assert_eq!(ids_of(&path)?, ["x1"]);
    assert_eq!(seen_of(&open_alert_store(&path, STORE_LIMIT, TWO)?)?.len(), 1);
    assert_eq!(bound_record(&record("x2", "a")), record("x2", "a"));
    assert_eq!(cut_text("abc", THREE), "abc");
    Ok(())
}


#[test]
fn an_oversized_or_torn_line_never_stops_the_service_from_restarting() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("alerts.jsonl");
    let giant = "x".repeat(MAX_ALERT_LINE_BYTES + 1);
    fs::write(&path, format!("{giant}\n{}\n{{\"id\":\"torn", line_of("x1")?))?;
    let store = open_alert_store(&path, STORE_LIMIT, TWO)?;
    assert_eq!(seen_of(&store)?, HashSet::from(["x1".to_owned()]));
    assert_eq!(file_commit(&store, "a", &[record("x2", "a")])?, 1);
    Ok(())
}


#[test]
fn a_full_alerts_file_is_rotated_with_a_bounded_number_of_old_files() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("alerts.jsonl");
    let store = open_alert_store(&path, TWO, TWO)?;
    let commit = |ids: &[&str]| file_commit(&store, "a", &ids.iter().map(|id| record(id, "a")).collect::<Vec<_>>());
    assert_eq!(commit(&["x1", "x2"])?, TWO);
    assert_eq!(commit(&["x3", "x4", "x5"])?, THREE);
    assert_eq!(ids_of(&rotated_name(&path, 1))?, ["x1", "x2"]);
    assert_eq!(ids_of(&path)?, ["x3", "x4", "x5"]);
    assert_eq!(commit(&["x6"])?, 1);
    assert_eq!(ids_of(&rotated_name(&path, TWO))?, ["x1", "x2"]);
    assert_eq!(ids_of(&rotated_name(&path, 1))?, ["x3", "x4", "x5"]);
    assert_eq!(commit(&["x1"])?, 1);
    assert_eq!(commit(&["x7", "x8"])?, TWO);
    assert_eq!(commit(&["x9"])?, 1);
    assert!(!rotated_name(&path, THREE).exists());
    assert_eq!(ids_of(&rotated_name(&path, TWO))?, ["x6", "x1"]);
    assert_eq!(ids_of(&path)?, ["x9"]);
    assert_eq!(commit(&["x9"])?, 0);
    Ok(())
}


#[test]
fn a_rotation_that_fails_is_an_error_and_the_alerts_are_not_stored() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("alerts.jsonl");
    let store = open_alert_store(&path, 1, 1)?;
    assert_eq!(file_commit(&store, "a", &[record("x1", "a")])?, 1);
    fs::create_dir(temp_name(&path))?;
    assert!(matches!(file_commit(&store, "a", &[record("x2", "a")]), Err(SinkError::Rotate(_))));
    let memory = Arc::new(new_store(
        (Box::new(Shared::default()), Box::new(|| Ok(()))),
        no_rotation(),
        HashSet::new(),
        false,
        0,
    ));
    assert!(matches!(file_commit(&memory, "a", &[record("x3", "a")]), Err(SinkError::Rotate(_))));
    Ok(())
}


fn flaky_move(from: &Path, to: &Path) -> io::Result<()> {
    let mut marker = to.as_os_str().to_owned();
    marker.push(".fault");
    if PathBuf::from(marker).exists() {
        Err(io::Error::other("injected rename failure"))
    } else {
        move_file(from, to)
    }
}


const ALL_SLOTS: [usize; 4] = [0, 1, 2, 3];


const THREE_SLOTS: [usize; 3] = [0, 1, 2];


const ROTATION_RETRIES: usize = 10;


const ACK_WAIT_MS: u64 = 10_000;


fn snapshot_of(path: &Path, numbers: &[usize]) -> Result<Vec<Option<String>>, io::Error> {
    numbers
        .iter()
        .map(|number| {
            let name = if *number == 0 { path.to_path_buf() } else { rotated_name(path, *number) };
            name.exists().then(|| fs::read_to_string(name)).transpose()
        })
        .collect()
}


#[test]
fn a_rotation_failing_at_each_step_and_retried_loses_no_rotated_file() -> TestResult {
    ["alerts.jsonl.3", "alerts.jsonl.2", "alerts.jsonl.1"]
        .iter()
        .try_for_each(|fault| -> TestResult {
            let dir = tempdir()?;
            let path = dir.path().join("alerts.jsonl");
            [("", "current"), (".1", "one"), (".2", "two"), (".3", "three")]
                .iter()
                .try_for_each(|(suffix, text)| fs::write(dir.path().join(format!("alerts.jsonl{suffix}")), text))?;
            let marker = dir.path().join(format!("{fault}.fault"));
            fs::write(&marker, "")?;
            (0..ROTATION_RETRIES).try_for_each(|_| -> TestResult {
                assert!(rotate_to_new(&path, THREE, flaky_move, sync_directory).is_err());
                assert_eq!(fs::read_to_string(&path)?, "current");
                Ok(())
            })?;
            fs::remove_file(&marker)?;
            let _output = rotate_to_new(&path, THREE, flaky_move, sync_directory)?;
            assert_eq!(
                snapshot_of(&path, &ALL_SLOTS)?,
                [
                    Some(String::new()),
                    Some("current".to_owned()),
                    Some("one".to_owned()),
                    Some("two".to_owned())
                ]
            );
            Ok(())
        })
}


#[test]
fn a_rotation_failing_on_the_last_step_keeps_the_rotated_files_and_recovers() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("alerts.jsonl");
    fs::write(&path, "current")?;
    fs::write(rotated_name(&path, 1), "one")?;
    fs::write(format!("{}.fault", path.display()), "")?;
    (0..ROTATION_RETRIES).try_for_each(|_| -> TestResult {
        assert!(rotate_to_new(&path, TWO, flaky_move, sync_directory).is_err());
        assert_eq!(
            snapshot_of(&path, &THREE_SLOTS)?,
            [None, Some("current".to_owned()), Some("one".to_owned())]
        );
        Ok(())
    })?;
    fs::remove_file(format!("{}.fault", path.display()))?;
    let _output = rotate_to_new(&path, TWO, flaky_move, sync_directory)?;
    assert_eq!(
        snapshot_of(&path, &THREE_SLOTS)?,
        [Some(String::new()), Some("current".to_owned()), Some("one".to_owned())]
    );
    Ok(())
}


#[test]
fn a_rotation_that_cannot_open_the_new_file_or_remove_the_oldest_changes_nothing() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("alerts.jsonl");
    fs::write(&path, "current")?;
    fs::write(rotated_name(&path, 1), "one")?;
    fs::create_dir(temp_name(&path))?;
    (0..ROTATION_RETRIES).try_for_each(|_| -> TestResult {
        assert!(rotate_to_new(&path, 1, flaky_move, sync_directory).is_err());
        assert_eq!(snapshot_of(&path, &[0, 1])?, [Some("current".to_owned()), Some("one".to_owned())]);
        Ok(())
    })?;
    fs::remove_dir(temp_name(&path))?;
    fs::remove_file(rotated_name(&path, 1))?;
    fs::create_dir(rotated_name(&path, 1))?;
    (0..ROTATION_RETRIES).try_for_each(|_| -> TestResult {
        assert!(rotate_to_new(&path, 1, flaky_move, sync_directory).is_err());
        assert_eq!(fs::read_to_string(&path)?, "current");
        Ok(())
    })
}


#[test]
fn a_rotation_with_the_current_file_missing_just_moves_the_new_one_in() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("alerts.jsonl");
    let _output = rotate_to_new(&path, 0, flaky_move, sync_directory)?;
    assert!(path.exists());
    assert!(!temp_name(&path).exists());
    Ok(())
}


#[test]
fn a_backoff_that_could_outlast_the_progress_ack_is_refused() -> TestResult {
    let with = |backoff_max_ms: u64| siem_ingest::settings::IngestSettings {
        nats_ack_wait_ms: ACK_WAIT_MS,
        backoff_max_ms,
        ..Default::default()
    };
    assert!(check_backoff(&with(ACK_WAIT_MS / TWO as u64)).is_err());
    assert!(check_backoff(&with(ACK_WAIT_MS / TWO as u64 - 1)).is_ok());
    Ok(())
}


#[test]
fn a_service_file_that_differs_from_the_start_baseline_is_refused() -> TestResult {
    let (_dir, path) = write_bench(&[WHOAMI], 1, "")?;
    let mut baseline = fixed_of(&path)?;
    baseline.alerts_file = PathBuf::from("/elsewhere");
    let audit = Shared::default();
    assert!(open_ingest(path.clone(), baseline.clone(), audit_fn(&audit), context(&path)).is_err());
    assert!(open_rules_engine(path.clone(), baseline, audit_fn(&audit), context(&path)).is_err());
    Ok(())
}


fn checking_sync(path: &Path) -> io::Result<()> {
    if temp_name(path).exists() || !rotated_name(path, 1).exists() {
        Err(io::Error::other("directory flushed before the renames"))
    } else if PathBuf::from(format!("{}.syncfault", path.display())).exists() {
        Err(io::Error::other("injected directory sync failure"))
    } else {
        Ok(())
    }
}


#[test]
fn the_rotation_flushes_the_directory_after_both_renames() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("alerts.jsonl");
    fs::write(&path, "current")?;
    let _output = rotate_to_new(&path, TWO, move_file, checking_sync)?;
    assert_eq!(fs::read_to_string(rotated_name(&path, 1))?, "current");
    assert!(!temp_name(&path).exists());
    fs::write(format!("{}.syncfault", path.display()), "")?;
    assert!(rotate_to_new(&path, TWO, move_file, checking_sync).is_err());
    Ok(())
}


#[test]
fn the_directory_sync_works_on_a_directory_and_fails_on_a_missing_one() -> TestResult {
    let dir = tempdir()?;
    sync_directory(&dir.path().join("alerts.jsonl"))?;
    assert!(sync_directory(&dir.path().join("missing").join("alerts.jsonl")).is_err());
    Ok(())
}


#[test]
fn the_record_id_is_the_alert_store_id_and_matches_the_t163_vector() -> TestResult {
    let events = vec!["e1".to_owned(), "e2".to_owned()];
    let vector = alert_id("a", "r", &events);
    assert!(vector.starts_with("2d6c7e2f"), "{vector}");
    let record = record_of(
        "a",
        (
            Alert {
                rule_id: "r".to_owned(),
                rule_title: "R".to_owned(),
                level: Level::Medium,
                group: Default::default(),
                first_ms: 0,
                last_ms: 1,
                event_ids: vec!["e2".to_owned(), "e1".to_owned()],
                dedupe: None,
            },
            None,
            Default::default(),
        ),
    );
    assert_eq!(record.id, vector);
    Ok(())
}


const PG_SECTION: &str =
    "postgres:\n  host: 127.0.0.1\n  database: ostyr\n  user: ostyr\n  password_file: /nonexistent/pass\n  ca_file: /nonexistent/ca\n";


#[test]
fn the_sink_setting_is_validated() -> TestResult {
    let (_dir, file_path) = write_bench(&[WHOAMI, SEEN_ONCE], 1, "")?;
    assert_eq!(load_detection_file(&file_path)?.sink, SinkKind::File);
    let (_bad_dir, bad_path) = write_bench(&[WHOAMI, SEEN_ONCE], 1, "sink: elsewhere\n")?;
    assert!(load_detection_file(&bad_path).is_err());
    let (_missing_dir, missing_path) = write_bench(&[WHOAMI, SEEN_ONCE], 1, "sink: postgres\n")?;
    let audit = Shared::default();
    assert!(open_pg_engine(missing_path.clone(), fixed_of(&missing_path)?, audit_fn(&audit), context(&missing_path)).is_err());
    let (_pg_dir, pg_path) = write_bench(&[WHOAMI, SEEN_ONCE], 1, &format!("sink: postgres\n{PG_SECTION}"))?;
    let engine = open_pg_engine(pg_path.clone(), fixed_of(&pg_path)?, audit_fn(&audit), context(&pg_path))?;
    assert_eq!(current_config(&engine).host, "127.0.0.1");
    assert_eq!(load_detection_file(&pg_path)?.sink, SinkKind::Postgres);
    Ok(())
}


#[test]
fn a_live_change_of_the_sink_is_refused() -> TestResult {
    let (_dir, path) = write_bench(&[WHOAMI, SEEN_ONCE], 1, "")?;
    let baseline = fixed_of(&path)?;
    let (_other, changed) = write_bench(&[WHOAMI, SEEN_ONCE], 1, &format!("sink: postgres\n{PG_SECTION}"))?;
    let file = load_detection_file(&changed)?;
    let file_sink = FixedPaths {
        sink: SinkKind::File,
        ..fixed_paths(&file)
    };
    assert!(check_fixed(&file_sink, file.clone()).is_err());
    assert!(check_fixed(&fixed_paths(&file), file).is_ok());
    assert_eq!(baseline.sink, SinkKind::File);
    Ok(())
}


const PG_CLOCK_MICROS: u64 = 1_700_000_000_000_000;


const MIN_NOW_MICROS: u64 = 1_700_000_000_000_000;


const TITLE_LIMIT: usize = 256;


const BEYOND_RANGE_MS: i64 = 253_402_304_399_000;


const BEFORE_YEAR_ZERO_MS: i64 = -62_167_222_800_000;


const POLL_ATTEMPTS: usize = 2000;


const COMMIT_HANG_GUARD: Duration = Duration::from_secs(60);


const INSERT_CALL: &str = "FROM alerts_insert_deduped(";


const FUNCTIONS_MARKER: &str = "FROM pg_catalog.pg_proc";


const POLL_STEP: Duration = Duration::from_millis(5);


fn fixed_micros() -> u64 {
    PG_CLOCK_MICROS
}


fn next_scripted(script: &Script) -> Option<&'static str> {
    script.lock().ok().and_then(|mut queue| queue.pop_front())
}


fn pg_handler(failing: Arc<AtomicBool>, hangup: Arc<AtomicBool>, script: Script, migrate: MigrateRefusal, unpinned: Arc<AtomicBool>) -> Handler {
    Arc::new(move |sql| {
        if sql.contains(INSERT_CALL) {
            if hangup.load(Ordering::SeqCst) {
                Reply::Hangup
            } else if failing.load(Ordering::SeqCst) {
                Reply::Error("XX000")
            } else {
                match next_scripted(&script) {
                    Some("") | None => Reply::Rows(vec![vec!["1".to_owned(), "0".to_owned(), "0".to_owned()]]),
                    Some(code) => Reply::Error(code),
                }
            }
        } else if sql.contains("INSERT INTO public.schema_migrations") {
            migrate.lock().ok().and_then(|code| *code).map_or(Reply::Done, Reply::Error)
        } else if sql.contains(FUNCTIONS_MARKER) && unpinned.load(Ordering::SeqCst) {
            Reply::Rows(vec![vec!["planted()".to_owned(), String::new()]])
        } else {
            Reply::Done
        }
    })
}


struct Database {
    runtime: Runtime,
    fake: Fake,
    failing: Arc<AtomicBool>,
    hangup: Arc<AtomicBool>,
    script: Script,
    migrate: MigrateRefusal,
    unpinned: Arc<AtomicBool>,
    files: TempDir,
    section: String,
}


fn database() -> Result<Database, Box<dyn Error + Send + Sync>> {
    let pki = make_pki(SanType::IpAddress(loopback())).map_err(|error| error.to_string())?;
    let runtime = Builder::new_multi_thread().worker_threads(TWO).enable_all().build()?;
    let failing = Arc::new(AtomicBool::new(false));
    let hangup = Arc::new(AtomicBool::new(false));
    let script: Script = Arc::default();
    let migrate: MigrateRefusal = Arc::default();
    let unpinned = Arc::new(AtomicBool::new(false));
    let handler = pg_handler(
        Arc::clone(&failing),
        Arc::clone(&hangup),
        Arc::clone(&script),
        Arc::clone(&migrate),
        Arc::clone(&unpinned),
    );
    let fake = runtime.block_on(fake::start(Mode::Tls(pki.server), "p", handler))?;
    let files = tempdir()?;
    write_secret(files.path().join("pg.pass"), "p")?;
    fs::write(files.path().join("ca.pem"), &pki.ca_pem)?;
    let section = format!(
        "postgres:\n  host: 127.0.0.1\n  port: {}\n  database: ostyr\n  user: ostyr\n  password_file: {}\n  ca_file: {}\n  connect_timeout_secs: 2\n",
        fake.port,
        files.path().join("pg.pass").display(),
        files.path().join("ca.pem").display()
    );
    Ok(Database {
        runtime,
        fake,
        failing,
        hangup,
        script,
        migrate,
        unpinned,
        files,
        section,
    })
}


fn statements_of(database: &mut Database) -> Vec<String> {
    std::iter::repeat_with(|| database.fake.statements.try_recv())
        .take(POLL_ATTEMPTS)
        .take_while(Result::is_ok)
        .flatten()
        .collect()
}


fn stored_docs(statements: &[String], tenant: &str) -> Result<Vec<Value>, Box<dyn Error + Send + Sync>> {
    let prefix = format!("PARAMS {tenant}|");
    statements
        .iter()
        .filter_map(|entry| entry.strip_prefix(&prefix))
        .filter_map(|text| text.rsplit_once('|').map(|(document, _max_rows)| document))
        .map(|text| {
            let items: Vec<Value> = serde_json::from_str(text)?;
            Ok(Value::Array(items.iter().filter_map(|item| item.get("alert").cloned()).collect()))
        })
        .collect()
}


fn pg_store_over(bench: &Bench) -> Result<PgStore, Box<dyn Error + Send + Sync>> {
    let engine = open_pg_engine(bench.path.clone(), fixed_of(&bench.path)?, audit_fn(&bench.audit), context(&bench.path))?;
    Ok(open_pg_store(Arc::new(engine), fixed_micros)?)
}


fn pg_bench() -> Result<(Database, Bench), Box<dyn Error + Send + Sync>> {
    let database = database()?;
    assert!(database.files.path().exists());
    let bench = bench_with(&[WHOAMI, SEEN_ONCE], &format!("sink: postgres\n{}", database.section))?;
    Ok((database, bench))
}


fn alert_record(tenant: &str, events: &[&str]) -> AlertRecord {
    AlertRecord {
        id: "unused".to_owned(),
        tenant: tenant.to_owned(),
        rule_id: "rule".to_owned(),
        rule_title: "Rule".to_owned(),
        level: Level::Medium,
        group: [("host.name".to_owned(), "h1".to_owned())].into_iter().collect(),
        first_ms: 0,
        last_ms: 1,
        event_ids: events.iter().map(|event| (*event).to_owned()).collect(),
        dedupe: None,
        agent_id: None,
        subject: Default::default(),
    }
}


fn memory_rows(origin: &Tables) -> impl Fn(TenantScope, &'static str, Vec<String>) -> RowFuture<'static> {
    let shared = Arc::clone(origin);
    move |scope, _sql, params| -> RowFuture<'static> {
        let tables = Arc::clone(&shared);
        Box::pin(async move {
            let docs: Vec<Value> = serde_json::from_str(params.first().map_or("[]", String::as_str)).map_err(|_| PgError::InvalidTenant)?;
            let ids: Vec<String> = docs
                .iter()
                .filter_map(|doc| doc.pointer("/alert/id").and_then(Value::as_str).map(str::to_owned))
                .collect();
            let mut guard = tables.lock().map_err(|_| PgError::InvalidTenant)?;
            let table = guard.entry(tenant_of(&scope).to_owned()).or_default();
            let fresh = ids.iter().filter(|id| !table.contains(id)).count();
            table.extend(ids.into_iter().filter(|id| !table.contains(id)).collect::<Vec<_>>());
            Ok(vec![vec![fresh.to_string(), "0".to_owned(), "0".to_owned()]])
        })
    }
}


fn plain_runtime() -> Result<Runtime, Box<dyn Error + Send + Sync>> {
    Ok(Builder::new_current_thread().enable_all().build()?)
}


#[test]
fn an_alert_is_stored_once_under_the_batch_tenant_and_a_replay_adds_nothing() -> TestResult {
    let tables: Tables = Arc::default();
    let exec = memory_rows(&tables);
    let runtime = plain_runtime()?;
    let batch = [alert_record("a", &["e1", "e2"])];
    assert_eq!(commit_with(&runtime, &exec, "a", &batch, PG_CLOCK_MICROS)?, 1);
    assert_eq!(commit_with(&runtime, &exec, "a", &batch, PG_CLOCK_MICROS + 1)?, 0);
    let stored = tables.lock().map_err(|_| "poisoned")?;
    assert_eq!(stored.get("a").map(Vec::len), Some(1));
    assert!(stored.get("b").is_none());
    assert_eq!(
        stored.get("a").and_then(|ids| ids.first()),
        Some(&alert_id("a", "rule", &["e1".to_owned(), "e2".to_owned()]))
    );
    Ok(())
}


#[test]
fn the_scope_is_the_batch_tenant_only() -> TestResult {
    let tables: Tables = Arc::default();
    let exec = memory_rows(&tables);
    let runtime = plain_runtime()?;
    let foreign = [alert_record("b", &["e1"])];
    assert!(matches!(
        commit_with(&runtime, &exec, "a", &foreign, PG_CLOCK_MICROS),
        Err(SinkError::Store(StoreError::TenantMismatch))
    ));
    assert!(matches!(
        commit_with(&runtime, &exec, "-x", &[], PG_CLOCK_MICROS),
        Err(SinkError::Database(_))
    ));
    assert!(tables.lock().map_err(|_| "poisoned")?.is_empty());
    assert_eq!(commit_with(&runtime, &exec, "b", &foreign, PG_CLOCK_MICROS)?, 1);
    let stored = tables.lock().map_err(|_| "poisoned")?;
    assert_eq!((stored.get("a"), stored.get("b").map(Vec::len)), (None, Some(1)));
    Ok(())
}


#[test]
fn a_store_failure_is_returned() -> TestResult {
    let runtime = plain_runtime()?;
    let failing =
        |_scope: TenantScope, _sql: &'static str, _params: Vec<String>| -> RowFuture<'static> { Box::pin(async { Err(PgError::InvalidTenant) }) };
    assert!(matches!(
        commit_with(&runtime, &failing, "a", &[alert_record("a", &["e1"])], PG_CLOCK_MICROS),
        Err(SinkError::Store(_))
    ));
    Ok(())
}


#[test]
fn two_long_event_ids_with_different_payloads_keep_their_hash_and_get_different_alert_ids() -> TestResult {
    let long = "A".repeat(HUGE_TEXT);
    let first = event_identity(Some(&long), b"one");
    let second = event_identity(Some(&long), b"two");
    let alert_first = alert_of(&alert_record("a", &[first.as_str()]), 0)?;
    let alert_second = alert_of(&alert_record("a", &[second.as_str()]), 0)?;
    assert_eq!(alert_first.event_ids, [first]);
    assert_ne!(alert_first.id, alert_second.id);
    Ok(())
}


#[test]
fn the_mapping_bounds_every_field_and_derives_the_id_from_what_is_stored() -> TestResult {
    let alert = alert_of(&alert_record("a", &["e2", "e1"]), PG_CLOCK_MICROS)?;
    assert_eq!(alert.event_ids, ["e1", "e2"]);
    assert_eq!(alert.id, alert_id("a", "rule", &alert.event_ids));
    assert_eq!((alert.host_name.as_deref(), alert.user_name.as_deref()), (Some("h1"), None));
    assert_eq!(
        (alert.event_time.as_str(), alert.created_micros),
        ("1970-01-01T00:00:00.001Z", PG_CLOCK_MICROS)
    );
    let many: Vec<String> = (0..HUNDRED + THREE).map(|number| format!("e{number:04}")).collect();
    let crowded = AlertRecord {
        event_ids: many.clone(),
        ..alert_record("a", &[])
    };
    let stored = alert_of(&crowded, 0)?;
    assert_eq!(stored.event_ids.len(), HUNDRED);
    assert_eq!(stored.id, alert_id("a", "rule", &stored.event_ids));
    assert_eq!(alert_of(&crowded, 1)?.id, stored.id);
    let hostile = AlertRecord {
        rule_id: "r\0".repeat(HUGE_TEXT),
        rule_title: "t".repeat(HUGE_TEXT),
        group: (0..MAX_GROUP_FIELDS * TWO)
            .map(|number| (format!("k{number}"), "v".repeat(HUGE_TEXT)))
            .collect(),
        ..alert_record("a", &["x\0y"])
    };
    let bounded = alert_of(&hostile, 0)?;
    assert!(!bounded.rule_id.contains('\0') && !bounded.event_ids.iter().any(|id| id.contains('\0')));
    assert!(bounded.rule_title.chars().count() <= TITLE_LIMIT);
    assert!(bounded.summary.truncated);
    let nameless = AlertRecord {
        group: [("host.name".to_owned(), String::new()), ("user.name".to_owned(), "u".to_owned())]
            .into_iter()
            .collect(),
        ..alert_record("a", &["e1"])
    };
    let anonymous = alert_of(&nameless, 0)?;
    assert_eq!((anonymous.host_name, anonymous.user_name.as_deref()), (None, Some("u")));
    assert!(system_micros() > MIN_NOW_MICROS);
    Ok(())
}


#[test]
fn a_sink_given_the_other_kind_of_store_refuses() -> TestResult {
    let (_database, bench) = pg_bench()?;
    let pg = AlertStore::Postgres(pg_store_over(&bench)?);
    assert!(matches!(file_commit(&pg, "a", &[]), Err(SinkError::WrongStore)));
    let dir = tempdir()?;
    let file = open_alert_store(&dir.path().join("alerts.jsonl"), LARGE_LINE, TWO)?;
    assert!(matches!(pg_commit(&file, "a", &[]), Err(SinkError::WrongStore)));
    assert_eq!(commit_alerts(&file, "a", &[record("x1", "a")])?, 1);
    assert_eq!(commit_alerts(&pg, "a", &[])?, 0);
    Ok(())
}


#[test]
fn the_connection_is_kept_migrated_once_and_survives_a_refusal_from_the_database() -> TestResult {
    let (mut database, bench) = pg_bench()?;
    let store = pg_store_over(&bench)?;
    let batch = [alert_record("a", &["e1", "e2"])];
    assert_eq!(commit_pg(&store, "a", &batch)?, 1);
    assert_eq!(commit_pg(&store, "a", &batch)?, 1);
    database.failing.store(true, Ordering::SeqCst);
    assert!(matches!(commit_pg(&store, "a", &batch), Err(SinkError::Store(_))));
    assert!(store.link.lock().map_err(|_| "poisoned")?.is_some());
    database.failing.store(false, Ordering::SeqCst);
    assert_eq!(commit_pg(&store, "a", &batch)?, 1);
    let statements = statements_of(&mut database);
    let docs = stored_docs(&statements, "a")?;
    assert_eq!(docs.len(), THREE);
    let ids: Vec<Option<&str>> = docs
        .iter()
        .map(|doc| doc.get(0).and_then(|alert| alert.get("id")).and_then(Value::as_str))
        .collect();
    assert!(ids.first().is_some_and(Option::is_some));
    assert!(ids.iter().all(|id| *id == ids.first().copied().flatten()));
    assert_eq!(
        statements
            .iter()
            .filter(|entry| entry.contains("INSERT INTO public.schema_migrations"))
            .count(),
        alerts::store::MIGRATIONS.len()
    );
    let passwords: Vec<Vec<u8>> = std::iter::repeat_with(|| database.fake.passwords.try_recv())
        .take(POLL_ATTEMPTS)
        .take_while(Result::is_ok)
        .flatten()
        .collect();
    assert_eq!(passwords, [b"p".to_vec()]);
    assert_eq!(stored_docs(&statements, "b")?.len(), 0);
    let created = docs
        .iter()
        .all(|doc| doc.get(0).and_then(|alert| alert.get("created")).and_then(Value::as_u64) == Some(PG_CLOCK_MICROS));
    assert!(created);
    Ok(())
}


#[test]
fn a_closed_connection_is_replaced_and_an_unreachable_database_is_an_error() -> TestResult {
    let (database, bench) = pg_bench()?;
    let store = pg_store_over(&bench)?;
    let batch = [alert_record("a", &["e1"])];
    assert_eq!(commit_pg(&store, "a", &batch)?, 1);
    drop(database.runtime);
    let closed = (0..POLL_ATTEMPTS).any(|_| {
        std::thread::sleep(POLL_STEP);
        store
            .link
            .lock()
            .map(|slot| slot.as_ref().is_some_and(tokio_postgres::Client::is_closed))
            .unwrap_or(false)
    });
    assert!(closed);
    assert!(matches!(commit_pg(&store, "a", &batch), Err(SinkError::Database(_))));
    assert!(store.link.lock().map_err(|_| "poisoned")?.is_none());
    Ok(())
}


#[test]
fn an_unrepaired_function_fails_the_commit_at_the_first_read() -> TestResult {
    let (mut database, bench) = pg_bench()?;
    database.unpinned.store(true, Ordering::SeqCst);
    let store = pg_store_over(&bench)?;
    let (sender, receiver) = channel();
    std::thread::spawn(move || sender.send(commit_pg(&store, "a", &[alert_record("a", &["e1"])])));
    let result = receiver.recv_timeout(COMMIT_HANG_GUARD)?;
    assert!(matches!(
        result,
        Err(SinkError::Database(PgError::FunctionSearchPath { total: 1, functions })) if functions == "planted()"
    ));
    let statements = statements_of(&mut database);
    assert_eq!(statements.iter().filter(|entry| entry.contains(FUNCTIONS_MARKER)).count(), 1);
    Ok(())
}


#[test]
fn a_stopped_commit_reconnects_never() -> TestResult {
    let (database, bench) = pg_bench()?;
    let store = pg_store_over(&bench)?;
    let batch = [alert_record("a", &["e1"])];
    assert!(matches!(
        commit_pg_unless_stopped(&store, true, "a", &batch),
        Err(SinkError::RetroStopped)
    ));
    assert_eq!(commit_pg_unless_stopped(&store, true, "a", &[])?, 0);
    assert_eq!(commit_pg_unless_stopped(&store, false, "a", &batch)?, 1);
    assert_eq!(commit_pg_unless_stopped(&store, true, "a", &batch)?, 1);
    let Database { mut fake, .. } = database;
    let passwords = std::iter::repeat_with(|| fake.passwords.try_recv()).take_while(Result::is_ok).count();
    assert_eq!(passwords, 1);
    Ok(())
}


/// The drop is injected as the `stop` of `guarded_insert`, so it lands between the entry and the commit; the old two-lock form (a link check, then a second lock) has no deterministic injection point now that the stop is a `bool`.
#[cfg(unix)]
#[test]
fn a_connection_dropped_as_the_stop_is_read_is_not_replaced() -> TestResult {
    let (database, bench) = pg_bench()?;
    let ch_pass = database.files.path().join("ch.pass");
    write_secret(&ch_pass, "c")?;
    let retro = format!(
        "{}retro:\n  tenants: [a]\n  reader:\n    url: \"http://127.0.0.1:1\"\n    user: reader\n    password_file: {}\n    database: ostyr\n    timeout_ms: 5000\n    max_rows: 100\n    max_execution_seconds: {}\n    max_rows_to_read: 1000000\n",
        database.section,
        ch_pass.display(),
        detection::retro::MAX_EXECUTION_SECONDS
    );
    let (dir, path) = write_bench(&[WHOAMI], 1, &format!("sink: postgres\n{retro}"))?;
    let rules = open_rules_engine(path.clone(), fixed_of(&path)?, audit_fn(&bench.audit), context(&path))?;
    let config = open_retro_engine(path.clone(), fixed_of(&path)?, audit_fn(&bench.audit), context(&path))?;
    let pg = open_pg_engine(path.clone(), fixed_of(&path)?, audit_fn(&bench.audit), context(&path))?;
    let service = RetroService {
        rules: Arc::new(rules),
        config: Arc::new(config),
        store: open_pg_store(Arc::new(pg), fixed_micros)?,
        tenants: vec!["a".to_owned()],
        state_dir: open_state_dir(&dir.path().join("checkpoints"))?,
    };
    let batch = [alert_record("a", &["e1"])];
    let adapters = real_adapters();
    let Database { runtime, mut fake, .. } = database;
    let running = || false;
    assert_eq!(guarded_insert(&service, &adapters, &running, "a", &batch)?, 1);
    let passwords_before = std::iter::repeat_with(|| fake.passwords.try_recv()).take_while(Result::is_ok).count();
    assert_eq!(passwords_before, 1);
    assert!(has_open_link(&service.store));
    let held = Cell::new(Some(runtime));
    let drop_as_the_stop_is_read = || {
        drop(held.take());
        (0..POLL_ATTEMPTS).for_each(|_| {
            if has_open_link(&service.store) {
                std::thread::sleep(POLL_STEP);
            }
        });
        true
    };
    assert!(matches!(
        guarded_insert(&service, &adapters, &drop_as_the_stop_is_read, "a", &batch),
        Err(SinkError::RetroStopped)
    ));
    assert!(!has_open_link(&service.store));
    assert!(fake.passwords.try_recv().is_err());
    Ok(())
}


#[test]
fn a_store_reports_an_open_link_only_while_its_connection_is_usable() -> TestResult {
    let (database, bench) = pg_bench()?;
    let store = pg_store_over(&bench)?;
    assert!(!has_open_link(&store));
    assert_eq!(commit_pg(&store, "a", &[alert_record("a", &["e1"])])?, 1);
    assert!(has_open_link(&store));
    drop(database.runtime);
    let closed = (0..POLL_ATTEMPTS).any(|_| {
        std::thread::sleep(POLL_STEP);
        !has_open_link(&store)
    });
    assert!(closed);
    Ok(())
}


#[test]
fn an_event_identity_over_the_store_limit_is_refused_not_cut() -> TestResult {
    let long = "x".repeat(alerts::store::MAX_EVENT_ID_CHARS + 1);
    assert!(matches!(
        alert_of(&alert_record("a", &[long.as_str()]), 0),
        Err(SinkError::EventIdTooLong { .. })
    ));
    let tables: Tables = Arc::default();
    let exec = memory_rows(&tables);
    let refused = commit_with(&plain_runtime()?, &exec, "a", &[alert_record("a", &[long.as_str()])], 0);
    assert!(matches!(refused, Err(SinkError::EventIdTooLong { .. })));
    assert!(tables.lock().map_err(|_| "poisoned")?.is_empty());
    Ok(())
}


#[test]
fn an_empty_commit_never_connects_and_a_non_empty_one_fails_typed_on_a_dropped_database() -> TestResult {
    let (database, bench) = pg_bench()?;
    let store = pg_store_over(&bench)?;
    drop(database.runtime);
    assert_eq!(commit_pg(&store, "a", &[])?, 0);
    assert!(store.link.lock().map_err(|_| "poisoned")?.is_none());
    let batch = [alert_record("a", &["e1"])];
    assert!(matches!(commit_pg(&store, "a", &batch), Err(SinkError::Database(_))));
    Ok(())
}


#[test]
fn a_failed_store_leaves_the_batch_unacknowledged_and_the_redelivery_stores_the_same_alert() -> TestResult {
    let (mut database, bench) = pg_bench()?;
    let stopping = Arc::new(AtomicBool::new(true));
    let stop_flag = Arc::clone(&stopping);
    let policy = CommitPolicy {
        ingest: Arc::clone(&bench.ingest),
        progress: Arc::new(|| Ok(())),
        stop: Arc::new(move || stop_flag.load(Ordering::SeqCst)),
        sleep: no_sleep,
        max_attempts: RETRIES as u32,
        record: None,
    };
    let detector = new_detector(
        Arc::clone(&bench.rules),
        Arc::new(AlertStore::Postgres(pg_store_over(&bench)?)),
        commit_alerts,
        (MAX_ALERTS_PER_BATCH, THREE),
        bench.dir.path().join("checkpoints"),
        policy,
        (Default::default(), LOSS_TIMING),
    );
    let batch = documents(&[whoami("e1", 0)]);
    database.failing.store(true, Ordering::SeqCst);
    assert!(detect_batch(&detector, "a", &batch).is_err());
    database.failing.store(false, Ordering::SeqCst);
    detect_batch(&detector, "a", &batch)?;
    let statements = statements_of(&mut database);
    assert_eq!(statements.iter().filter(|entry| entry.contains(INSERT_CALL)).count(), TWO);
    let docs = stored_docs(&statements, "a")?;
    assert_eq!(docs.len(), 1);
    let stored = docs.first().and_then(|doc| doc.get(0)).ok_or("no alert")?;
    let events: Vec<String> = serde_json::from_value(stored.get("event_ids").cloned().ok_or("no events")?)?;
    assert_eq!(
        stored.get("id").and_then(Value::as_str),
        Some(alert_id("a", "whoami-seen", &events).as_str())
    );
    Ok(())
}


#[test]
fn the_service_runs_with_the_postgres_sink() -> TestResult {
    let mut database = database()?;
    let (dir, stub, path) = service_files(&format!("sink: postgres\n{}", database.section))?;
    let payloads = [whoami("e1", 0), whoami("e2", 1)];
    payloads
        .iter()
        .for_each(|payload| lock(&stub.hub).queue.push_back(queued("events.a", payload)));
    let hub = Arc::clone(&stub.hub);
    let stop = Box::new(move || lock(&hub).acks.len() >= TWO);
    let summary = run_service(&path, stop, commit_alerts)?;
    assert!(summary.cycles > 0);
    let statements = statements_of(&mut database);
    let docs = stored_docs(&statements, "a")?;
    assert_eq!(docs.len(), 1);
    assert_eq!(
        docs.first()
            .and_then(|doc| doc.get(0))
            .and_then(|alert| alert.get("rule_id"))
            .and_then(Value::as_str),
        Some("whoami-twice")
    );
    assert!(!dir.path().join("alerts.jsonl").exists() || fs::read_to_string(dir.path().join("alerts.jsonl"))?.is_empty());
    Ok(())
}


#[cfg(unix)]
fn retro_section(files: &Path) -> Result<String, Box<dyn Error + Send + Sync>> {
    write_secret(files.join("ch.pass"), "reader")?;
    Ok(format!(
        "retro:\n  tenants: [a]\n  reader:\n    url: \"http://127.0.0.1:1\"\n    user: reader\n    password_file: {}\n    database: ostyr\n    timeout_ms: 5000\n    max_rows: 100\n    max_execution_seconds: 30\n    max_rows_to_read: 1000000\n",
        files.join("ch.pass").display()
    ))
}


#[cfg(unix)]
#[test]
fn the_service_runs_the_retro_thread_beside_the_bus_and_ends_it_with_the_service() -> TestResult {
    use std::os::unix::fs::PermissionsExt;
    let database = database()?;
    let retro = retro_section(database.files.path())?;
    let (dir, stub, path) = service_files(&format!("sink: postgres\n{}{retro}", database.section))?;
    lock(&stub.hub).queue.push_back(queued("events.a", &whoami("e1", 0)));
    let hub = Arc::clone(&stub.hub);
    let stop = Box::new(move || !lock(&hub).acks.is_empty());
    let summary = run_service(&path, stop, commit_alerts)?;
    assert!(summary.cycles > 0);
    assert_eq!(
        fs::metadata(dir.path().join("checkpoints"))?.permissions().mode() & MODE_MASK,
        MODE_OWNER_ONLY
    );
    Ok(())
}


#[cfg(unix)]
#[test]
fn a_retro_section_without_the_postgres_sink_refuses_the_start_and_so_does_a_planted_checkpoint_link() -> TestResult {
    let database = database()?;
    let retro = retro_section(database.files.path())?;
    let (dir, _stub, path) = service_files(&retro)?;
    assert!(matches!(
        run_service(&path, Box::new(|| true), file_commit),
        Err(DetectionError::Config(_))
    ));
    let (planted, _other, other_path) = service_files(&format!("sink: postgres\n{}", database.section))?;
    let real = planted.path().join("real");
    fs::create_dir(&real)?;
    std::os::unix::fs::symlink(&real, planted.path().join("checkpoints"))?;
    assert!(matches!(
        run_service(&other_path, Box::new(|| true), commit_alerts),
        Err(DetectionError::StateDir(_))
    ));
    drop(dir);
    Ok(())
}


#[cfg(unix)]
const MODE_MASK: u32 = 0o777;


#[cfg(unix)]
const MODE_OWNER_ONLY: u32 = 0o700;


const SWAP_HANG_GUARD: Duration = Duration::from_secs(180);


const ENGINE_COUNT: usize = 3;


const UUID_TEXT_LENGTH: usize = 36;


#[test]
fn a_start_only_swap_is_denied_and_audited_under_all_by_each_of_the_three_engines() -> TestResult {
    let database = database()?;
    let (dir, stub, path) = service_files(&format!("sink: postgres\n{}", database.section))?;
    let audit_path = dir.path().join("audit.log");
    let swapped = fs::read_to_string(&path)?.replace("audit.log", "swapped.log");
    let edited = AtomicBool::new(false);
    let started = Instant::now();
    let guard_fired = Arc::new(AtomicBool::new(false));
    let fired = Arc::clone(&guard_fired);
    let hub = Arc::clone(&stub.hub);
    let (watched_path, watched_audit) = (path.clone(), audit_path.clone());
    let stop = Box::new(move || {
        let running = !lock(&hub).pulls.is_empty();
        if running && !edited.swap(true, Ordering::SeqCst) {
            fs::write(&watched_path, &swapped).is_err()
        } else {
            let denied = fs::read_to_string(&watched_audit).map_or(0, |text| text.lines().filter(|line| line.contains("\"denied\"")).count());
            let expired = started.elapsed() > SWAP_HANG_GUARD;
            fired.store(expired, Ordering::SeqCst);
            denied >= THREE || expired
        }
    });
    run_service(&path, stop, commit_alerts)?;
    assert!(!guard_fired.load(Ordering::SeqCst), "hang guard fired before the three denied records");
    let records: Vec<Value> = fs::read_to_string(&audit_path)?
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    let text_of = |record: &Value, name: &str| record.get(name).and_then(Value::as_str).unwrap_or("").to_owned();
    let mut found: Vec<String> = records.iter().map(|record| text_of(record, "request_id")).collect();
    found.sort();
    assert_eq!(found.len(), ENGINE_COUNT, "{records:?}");
    assert!(found.iter().all(|id| id.len() == UUID_TEXT_LENGTH), "{records:?}");
    found.dedup();
    assert_eq!(found.len(), ENGINE_COUNT, "{records:?}");
    let mut origins: Vec<String> = records
        .iter()
        .map(|record| record.pointer("/parameters/origin").and_then(Value::as_str).unwrap_or("").to_owned())
        .collect();
    origins.sort();
    origins.dedup();
    assert_eq!(origins.len(), ENGINE_COUNT, "{records:?}");
    assert!(origins.iter().all(|origin| !origin.is_empty()), "{records:?}");
    assert!(records.iter().all(|record| text_of(record, "tenant") == "all"), "{records:?}");
    assert!(records.iter().all(|record| text_of(record, "outcome") == "denied"), "{records:?}");
    Ok(())
}


const OVER_INSERT: usize = 501;


const MANY_ALERTS: usize = 600;


const LAST_INSTANT: &str = "9999-12-31T23:59:59.999Z";


const FIRST_INSTANT: &str = "0000-01-01T00:00:00Z";


fn permanent_for_a(store: &AlertStore, tenant: &str, records: &[AlertRecord]) -> Result<usize, SinkError> {
    if tenant == "a" {
        Err(SinkError::EventIdTooLong { max: 1 })
    } else {
        file_commit(store, tenant, records)
    }
}


#[test]
fn an_event_time_outside_years_0_to_9999_is_clamped_and_the_original_is_kept_in_the_summary() -> TestResult {
    let late = AlertRecord {
        last_ms: BEYOND_RANGE_MS,
        ..alert_record("a", &["e"])
    };
    let early = AlertRecord {
        last_ms: BEFORE_YEAR_ZERO_MS,
        ..alert_record("a", &["e"])
    };
    let (after, before, inside) = (alert_of(&late, 0)?, alert_of(&early, 0)?, alert_of(&alert_record("a", &["e"]), 0)?);
    assert_eq!((after.event_time.as_str(), before.event_time.as_str()), (LAST_INSTANT, FIRST_INSTANT));
    assert!(after.summary.text.contains(&format!("\"last_ms\":{BEYOND_RANGE_MS}")) && after.summary.text.contains("\"event_time_clamped\":true"));
    assert!(before.summary.text.contains(&format!("\"last_ms\":{BEFORE_YEAR_ZERO_MS}")));
    assert!(inside.summary.text.contains("\"event_time_clamped\":false"));
    let extreme = AlertRecord {
        last_ms: i64::MIN,
        ..alert_record("a", &["e"])
    };
    assert_eq!(alert_of(&extreme, 0)?.event_time, FIRST_INSTANT);
    Ok(())
}


#[test]
fn more_alerts_than_one_insert_holds_are_stored_in_chunks() -> TestResult {
    let tables: Tables = Arc::default();
    let inserts = AtomicUsize::new(0);
    let inner = memory_rows(&tables);
    let exec = |scope: TenantScope, sql: &'static str, params: Vec<String>| -> RowFuture<'static> {
        inserts.fetch_add(1, Ordering::SeqCst);
        inner(scope, sql, params)
    };
    let runtime = plain_runtime()?;
    let names: Vec<String> = (0..OVER_INSERT).map(|number| format!("e{number}")).collect();
    let batch: Vec<AlertRecord> = names.iter().map(|name| alert_record("a", &[name.as_str()])).collect();
    assert_eq!(commit_with(&runtime, &exec, "a", &batch, PG_CLOCK_MICROS)?, OVER_INSERT);
    assert_eq!(inserts.load(Ordering::SeqCst), TWO);
    assert_eq!(tables.lock().map_err(|_| "poisoned")?.get("a").map(Vec::len), Some(OVER_INSERT));
    Ok(())
}


#[test]
fn a_permanent_refusal_is_counted_and_acknowledged_and_never_blocks_another_tenant() -> TestResult {
    let bench = bench(&[WHOAMI, SEEN_ONCE])?;
    let mut gear = default_gear(&bench);
    gear.detector.commit = permanent_for_a;
    gear.stopping.store(false, Ordering::SeqCst);
    detect_batch(&gear.detector, "a", &documents(&[whoami("e1", 0)]))?;
    assert!(records_of(&gear.output)?.is_empty());
    detect_batch(&gear.detector, "b", &documents(&[whoami("e1", 0)]))?;
    assert_eq!(records_of(&gear.output)?.len(), 1);
    let counts = gear.detector.permanent.lock().map_err(|_| "poisoned")?;
    assert_eq!(counts.len(), 1);
    assert_eq!(counts.get("an event identity is longer than 1 characters"), Some(&1));
    Ok(())
}


fn permanent_for_bad(store: &AlertStore, tenant: &str, records: &[AlertRecord]) -> Result<usize, SinkError> {
    if records.iter().any(|record| record.event_ids.iter().any(|id| id.starts_with("bad"))) {
        Err(SinkError::EventIdTooLong { max: 1 })
    } else {
        file_commit(store, tenant, records)
    }
}


#[test]
fn a_refused_record_never_drops_the_valid_records_of_its_batch() -> TestResult {
    let bench = bench(&[WHOAMI, SEEN_ONCE])?;
    let mut gear = default_gear(&bench);
    gear.detector.commit = permanent_for_bad;
    detect_batch(&gear.detector, "a", &documents(&[whoami("bad", 0), whoami("good", 1)]))?;
    assert_eq!(records_of(&gear.output)?.len(), 1);
    let counts = gear.detector.permanent.lock().map_err(|_| "poisoned")?;
    assert_eq!(counts.get("an event identity is longer than 1 characters"), Some(&1));
    Ok(())
}


fn permanent_then_transient(_store: &AlertStore, _tenant: &str, records: &[AlertRecord]) -> Result<usize, SinkError> {
    if records.len() > 1 {
        Err(SinkError::TenantMismatch)
    } else {
        Err(SinkError::Write(io::Error::other("down")))
    }
}


#[test]
fn a_transient_failure_while_isolating_the_records_is_returned() -> TestResult {
    let bench = bench(&[WHOAMI, SEEN_ONCE])?;
    let mut gear = default_gear(&bench);
    gear.detector.commit = permanent_then_transient;
    gear.stopping.store(true, Ordering::SeqCst);
    let records = [alert_record("a", &["e1"]), alert_record("a", &["e2"])];
    assert!(matches!(commit_in_place(&gear.detector, "a", &records), Err(SinkError::Write(_))));
    Ok(())
}


#[test]
fn a_tenant_core_pg_refuses_gets_no_engine_and_never_blocks_another_tenant() -> TestResult {
    let bench = bench(&[WHOAMI, SEEN_ONCE])?;
    let gear = default_gear(&bench);
    detect_batch(&gear.detector, "-x", &documents(&[whoami("e1", 0), whoami("e2", 1)]))?;
    detect_batch(&gear.detector, "b", &documents(&[whoami("e1", 0)]))?;
    assert_eq!(records_of(&gear.output)?.len(), 1);
    let counts = gear.detector.permanent.lock().map_err(|_| "poisoned")?;
    assert_eq!(counts.values().copied().sum::<u64>(), TWO as u64);
    assert!(counts.keys().all(|kind| !kind.contains("-x")));
    Ok(())
}


#[test]
fn only_a_refusal_the_store_would_repeat_is_permanent() -> TestResult {
    let range = OffsetDateTime::from_unix_timestamp(i64::MAX).err().ok_or("in range")?;
    let json = serde_json::from_str::<Value>("{").err().ok_or("parsed")?;
    let permanent = [
        SinkError::EventIdTooLong { max: 1 },
        SinkError::EventTimeRange(range),
        SinkError::EventTimeFormat(time::error::Format::InvalidComponent("year")),
        SinkError::TenantMismatch,
        SinkError::Database(PgError::InvalidTenant),
        SinkError::Serialize(json),
        SinkError::Store(StoreError::IdMismatch),
        SinkError::Store(StoreError::TooManyAlerts { limit: 1 }),
        SinkError::Store(StoreError::FieldEmpty { field: "rule_title" }),
    ];
    assert!(permanent.iter().all(is_permanent));
    let transient = [
        SinkError::Exhausted,
        SinkError::WrongStore,
        SinkError::Write(io::Error::other("down")),
        SinkError::Database(PgError::ConnectTimeout { seconds: 1 }),
        SinkError::Store(StoreError::Pg(PgError::InvalidTenant)),
        SinkError::Store(StoreError::BadRow { column: 0 }),
        SinkError::Store(StoreError::Busy),
        SinkError::Store(StoreError::BadCursor),
        SinkError::Store(StoreError::BadEvents(serde_json::from_str::<Value>("{").err().ok_or("parsed")?)),
    ];
    assert!(!transient.iter().any(is_permanent));
    Ok(())
}


#[test]
fn an_event_in_year_10000_or_before_year_0_never_stalls_detection_and_is_stored_clamped() -> TestResult {
    let (mut database, bench) = pg_bench()?;
    let stopping = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&stopping);
    let policy = CommitPolicy {
        ingest: Arc::clone(&bench.ingest),
        progress: Arc::new(|| Ok(())),
        stop: Arc::new(move || stop_flag.load(Ordering::SeqCst)),
        sleep: no_sleep,
        max_attempts: RETRIES as u32,
        record: None,
    };
    let detector = new_detector(
        Arc::clone(&bench.rules),
        Arc::new(AlertStore::Postgres(pg_store_over(&bench)?)),
        commit_alerts,
        (MAX_ALERTS_PER_BATCH, THREE),
        bench.dir.path().join("checkpoints"),
        policy,
        (Default::default(), LOSS_TIMING),
    );
    let late = whoami("e1", 0).replace("2026-11-10T10:00:00Z", "9999-12-31T23:59:59-01:00");
    let early = whoami("e2", 0).replace("2026-11-10T10:00:00Z", "0000-01-01T00:00:00+01:00");
    detect_batch(&detector, "a", &documents(&[late]))?;
    detect_batch(&detector, "c", &documents(&[early]))?;
    detect_batch(&detector, "b", &documents(&[whoami("e3", 0)]))?;
    let statements = statements_of(&mut database);
    assert_eq!(stored_docs(&statements, "b")?.len(), 1);
    assert_eq!(stored_docs(&statements, "a")?.len(), 1);
    assert_eq!(stored_docs(&statements, "c")?.len(), 1);
    assert!(detector.permanent.lock().map_err(|_| "poisoned")?.is_empty());
    Ok(())
}


const OVER_SOURCE_CHARS: usize = 1_025;


const FULL_GROUP_FIELDS: usize = 16;


#[test]
fn a_too_long_entity_is_counted_per_field_and_its_flag_survives_a_full_group() -> TestResult {
    let (mut database, bench) = pg_bench()?;
    let stopping = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&stopping);
    let policy = CommitPolicy {
        ingest: Arc::clone(&bench.ingest),
        progress: Arc::new(|| Ok(())),
        stop: Arc::new(move || stop_flag.load(Ordering::SeqCst)),
        sleep: no_sleep,
        max_attempts: RETRIES as u32,
        record: None,
    };
    let detector = new_detector(
        Arc::clone(&bench.rules),
        Arc::new(AlertStore::Postgres(pg_store_over(&bench)?)),
        commit_alerts,
        (MAX_ALERTS_PER_BATCH, THREE),
        bench.dir.path().join("checkpoints"),
        policy,
        (Default::default(), LOSS_TIMING),
    );
    let long = "\u{1F600}".repeat(OVER_SOURCE_CHARS);
    let mut record = alert_record("a", &["e1"]);
    record.group.insert("host.name".to_owned(), long.clone());
    record.group.insert("user.name".to_owned(), long.clone());
    (0..FULL_GROUP_FIELDS).for_each(|index| {
        record.group.insert(format!("field{index:02}"), long.clone());
    });
    assert_eq!(commit_in_place(&detector, "a", &[record])?, 1);
    {
        let counts = detector.permanent.lock().map_err(|_| "poisoned")?;
        assert_eq!(counts.get("host_too_long"), Some(&1));
        assert_eq!(counts.get("user_too_long"), Some(&1));
    }
    let statements = statements_of(&mut database);
    let docs = stored_docs(&statements, "a")?;
    let stored = docs.first().and_then(|doc| doc.get(0)).ok_or("no alert")?;
    assert!(stored.get("host_name").is_none_or(Value::is_null));
    let summary = stored
        .get("summary")
        .and_then(Value::as_str)
        .or_else(|| stored.pointer("/summary/text").and_then(Value::as_str))
        .ok_or("no summary")?;
    assert!(summary.contains("\"entity_host_refused\":\"too_long\""));
    assert!(summary.contains("\"entity_user_refused\":\"too_long\""));
    assert!(summary.find("entity_host_refused") < summary.find("\"group\""));
    Ok(())
}


#[test]
fn six_hundred_matching_events_in_one_batch_are_all_stored() -> TestResult {
    let (mut database, bench) = pg_bench()?;
    let stopping = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&stopping);
    let policy = CommitPolicy {
        ingest: Arc::clone(&bench.ingest),
        progress: Arc::new(|| Ok(())),
        stop: Arc::new(move || stop_flag.load(Ordering::SeqCst)),
        sleep: no_sleep,
        max_attempts: RETRIES as u32,
        record: None,
    };
    let detector = new_detector(
        Arc::clone(&bench.rules),
        Arc::new(AlertStore::Postgres(pg_store_over(&bench)?)),
        commit_alerts,
        (MAX_ALERTS_PER_BATCH, THREE),
        bench.dir.path().join("checkpoints"),
        policy,
        (Default::default(), LOSS_TIMING),
    );
    let payloads: Vec<String> = (0..MANY_ALERTS)
        .map(|number| whoami(&format!("e{number}"), number % SECONDS_PER_MINUTE))
        .collect();
    detect_batch(&detector, "a", &documents(&payloads))?;
    let statements = statements_of(&mut database);
    let stored: usize = stored_docs(&statements, "a")?.iter().map(|doc| doc.as_array().map_or(0, Vec::len)).sum();
    assert_eq!(stored, MANY_ALERTS);
    assert_eq!(statements.iter().filter(|entry| entry.contains(INSERT_CALL)).count(), TWO);
    Ok(())
}


#[test]
fn every_level_is_stored_with_its_own_severity() -> TestResult {
    let expected = [
        (Level::Informational, Severity::Informational),
        (Level::Low, Severity::Low),
        (Level::Medium, Severity::Medium),
        (Level::High, Severity::High),
        (Level::Critical, Severity::Critical),
    ];
    for (level, severity) in expected {
        let record = AlertRecord {
            level,
            ..alert_record("a", &["e1"])
        };
        assert_eq!(severity_of(level), severity);
        assert_eq!(alert_of(&record, 0)?.severity, severity);
    }
    Ok(())
}


const SECONDS_PER_MINUTE: usize = 60;


const REFUSED_BEFORE_SQL: usize = 599;


fn pg_detector(bench: &Bench) -> Result<Detector, Box<dyn Error + Send + Sync>> {
    let stopping = Arc::new(AtomicBool::new(true));
    let policy = CommitPolicy {
        ingest: Arc::clone(&bench.ingest),
        progress: Arc::new(|| Ok(())),
        stop: Arc::new(move || stopping.load(Ordering::SeqCst)),
        sleep: no_sleep,
        max_attempts: RETRIES as u32,
        record: None,
    };
    Ok(new_detector(
        Arc::clone(&bench.rules),
        Arc::new(AlertStore::Postgres(pg_store_over(bench)?)),
        commit_alerts,
        (MAX_ALERTS_PER_BATCH, THREE),
        bench.dir.path().join("checkpoints"),
        policy,
        (Default::default(), LOSS_TIMING),
    ))
}


fn connections_of(database: &mut Database) -> usize {
    std::iter::repeat_with(|| database.fake.passwords.try_recv())
        .take(POLL_ATTEMPTS)
        .take_while(Result::is_ok)
        .count()
}


#[test]
fn records_the_store_refuses_are_screened_in_memory_and_cost_no_connection() -> TestResult {
    let (mut database, bench) = pg_bench()?;
    let detector = pg_detector(&bench)?;
    let names: Vec<String> = (0..=REFUSED_BEFORE_SQL).map(|number| format!("e{number}")).collect();
    let batch: Vec<AlertRecord> = names
        .iter()
        .enumerate()
        .map(|(number, name)| AlertRecord {
            rule_title: if number == 0 { "ok".to_owned() } else { String::new() },
            ..alert_record("a", &[name.as_str()])
        })
        .collect();
    assert_eq!(commit_in_place(&detector, "a", &batch)?, 1);
    assert_eq!(connections_of(&mut database), 1);
    let statements = statements_of(&mut database);
    assert_eq!(statements.iter().filter(|entry| entry.contains(INSERT_CALL)).count(), 1);
    let counts = detector.permanent.lock().map_err(|_| "poisoned")?;
    assert_eq!(counts.get("field `rule_title` is empty"), Some(&(REFUSED_BEFORE_SQL as u64)));
    assert_eq!(counts.len(), 1);
    Ok(())
}


#[test]
fn a_batch_the_store_refuses_entirely_never_connects() -> TestResult {
    let (mut database, bench) = pg_bench()?;
    let detector = pg_detector(&bench)?;
    let batch = [AlertRecord {
        rule_title: String::new(),
        ..alert_record("a", &["e1"])
    }];
    assert_eq!(commit_in_place(&detector, "a", &batch)?, 0);
    assert_eq!(connections_of(&mut database), 0);
    assert!(matches!(screen_records("-x", &batch), Err(SinkError::Database(_))));
    Ok(())
}


#[test]
fn a_transport_failure_drops_the_connection_and_the_next_commit_reconnects() -> TestResult {
    let (mut database, bench) = pg_bench()?;
    let store = pg_store_over(&bench)?;
    let batch = [alert_record("a", &["e1"])];
    assert_eq!(commit_pg(&store, "a", &batch)?, 1);
    database.hangup.store(true, Ordering::SeqCst);
    assert!(matches!(commit_pg(&store, "a", &batch), Err(SinkError::Store(_))));
    assert!(store.link.lock().map_err(|_| "poisoned")?.is_none());
    database.hangup.store(false, Ordering::SeqCst);
    assert_eq!(commit_pg(&store, "a", &batch)?, 1);
    assert_eq!(connections_of(&mut database), TWO);
    Ok(())
}


#[test]
fn a_tenant_over_the_cap_is_counted_and_acknowledged_not_redelivered() -> TestResult {
    let bench = bench(&[WHOAMI, SEEN_ONCE])?;
    let gear = gear(&bench, (MAX_ALERTS_PER_BATCH, 1));
    detect_batch(&gear.detector, "a", &documents(&[whoami("e1", 0)]))?;
    detect_batch(&gear.detector, "b", &documents(&[whoami("e1", 0), whoami("e2", 1)]))?;
    assert_eq!(records_of(&gear.output)?.len(), 1);
    let counts = gear.detector.permanent.lock().map_err(|_| "poisoned")?;
    assert_eq!(counts.get("more than 1 tenants"), Some(&(TWO as u64)));
    Ok(())
}


fn server_error(code: &str) -> SinkError {
    SinkError::Store(StoreError::Pg(PgError::Server {
        code: code.to_owned(),
        class: "test",
    }))
}


fn database_refuses_bad(store: &AlertStore, tenant: &str, records: &[AlertRecord]) -> Result<usize, SinkError> {
    if records.iter().any(|record| record.event_ids.iter().any(|id| id.starts_with("bad"))) {
        Err(server_error("23514"))
    } else {
        file_commit(store, tenant, records)
    }
}


fn database_refuses_bad_text(store: &AlertStore, tenant: &str, records: &[AlertRecord]) -> Result<usize, SinkError> {
    if records.iter().any(|record| record.event_ids.iter().any(|id| id.starts_with("bad"))) {
        Err(server_error("22P02"))
    } else {
        file_commit(store, tenant, records)
    }
}


#[test]
fn a_record_the_database_refuses_is_counted_by_sqlstate_and_the_others_are_stored() -> TestResult {
    let bench = bench(&[WHOAMI, SEEN_ONCE])?;
    let mut gear = default_gear(&bench);
    gear.detector.commit = database_refuses_bad;
    detect_batch(&gear.detector, "a", &documents(&[whoami("bad", 0), whoami("good", 1)]))?;
    assert_eq!(records_of(&gear.output)?.len(), 1);
    let counts = gear.detector.permanent.lock().map_err(|_| "poisoned")?;
    assert_eq!(counts.len(), 1);
    assert_eq!(counts.values().copied().sum::<u64>(), 1);
    drop(counts);
    gear.detector.commit = database_refuses_bad_text;
    detect_batch(&gear.detector, "a", &documents(&[whoami("bad2", TWO), whoami("good2", THREE)]))?;
    assert_eq!(records_of(&gear.output)?.len(), TWO);
    assert_eq!(gear.detector.permanent.lock().map_err(|_| "poisoned")?.len(), TWO);
    Ok(())
}


#[test]
fn the_fake_database_refuses_one_record_and_the_others_are_stored_over_one_connection() -> TestResult {
    let (mut database, bench) = pg_bench()?;
    let detector = pg_detector(&bench)?;
    let batch = [alert_record("a", &["e1"]), alert_record("a", &["e2"]), alert_record("a", &["e3"])];
    database.script.lock().map_err(|_| "poisoned")?.extend(["23514", "", "23514"]);
    assert_eq!(commit_in_place(&detector, "a", &batch)?, TWO);
    assert_eq!(connections_of(&mut database), 1);
    let counts = detector.permanent.lock().map_err(|_| "poisoned")?;
    assert_eq!(
        counts
            .iter()
            .filter(|(kind, _)| kind.contains("23514"))
            .map(|(_, count)| *count)
            .sum::<u64>(),
        1
    );
    assert_eq!(counts.len(), 1);
    Ok(())
}


#[test]
fn a_migration_the_database_refuses_with_a_constraint_error_is_retried_and_never_counted_refused() -> TestResult {
    let (database, bench) = pg_bench()?;
    let detector = pg_detector(&bench)?;
    *database.migrate.lock().map_err(|_| "poisoned")? = Some("23514");
    let batch = [alert_record("a", &["e1"]), alert_record("a", &["e2"])];
    assert!(matches!(
        commit_in_place(&detector, "a", &batch),
        Err(SinkError::Database(PgError::Server { .. }))
    ));
    assert!(detector.permanent.lock().map_err(|_| "poisoned")?.is_empty());
    *database.migrate.lock().map_err(|_| "poisoned")? = None;
    assert_eq!(commit_in_place(&detector, "a", &batch)?, 1);
    Ok(())
}


#[test]
fn a_serialization_failure_stays_transient_and_other_server_classes_too() -> TestResult {
    assert!(!is_permanent(&server_error("40001")));
    assert!(!is_permanent(&server_error("08006")));
    assert!(!is_permanent(&server_error("invalid")));
    assert!(is_permanent(&server_error("22P02")));
    assert!(is_permanent(&server_error("23514")));
    assert!(!is_permanent(&SinkError::Database(PgError::Server {
        code: "23505".to_owned(),
        class: "test"
    })));
    assert!(!is_permanent(&SinkError::Database(PgError::Server {
        code: "40001".to_owned(),
        class: "test"
    })));
    let bench = bench(&[WHOAMI, SEEN_ONCE])?;
    let mut gear = default_gear(&bench);
    gear.stopping.store(true, Ordering::SeqCst);
    gear.detector.commit = |_store, _tenant, _records| Err(server_error("40001"));
    assert!(commit_in_place(&gear.detector, "a", &[alert_record("a", &["e1"])]).is_err());
    assert!(gear.detector.permanent.lock().map_err(|_| "poisoned")?.is_empty());
    Ok(())
}


const OVER_IDS: usize = 150;


fn many_ids(tail: &str) -> Vec<String> {
    (0..OVER_IDS)
        .map(|number| {
            if number < OVER_IDS - 1 {
                format!("a{number:04}")
            } else {
                format!("z{tail}")
            }
        })
        .collect()
}


#[test]
fn an_alert_over_the_id_cap_stores_a_digest_slot_and_two_tails_give_two_ids() -> TestResult {
    let first = alert_of(
        &AlertRecord {
            event_ids: many_ids("1"),
            ..alert_record("a", &["e"])
        },
        0,
    )?;
    let second = alert_of(
        &AlertRecord {
            event_ids: many_ids("2"),
            ..alert_record("a", &["e"])
        },
        0,
    )?;
    assert_eq!(first.event_ids.len(), alerts::store::MAX_EVENT_IDS);
    assert!(first.event_ids.last().is_some_and(|last| last.starts_with("digest:")));
    assert_eq!(
        first.event_ids.get(..alerts::store::MAX_EVENT_IDS - 1),
        second.event_ids.get(..alerts::store::MAX_EVENT_IDS - 1)
    );
    assert_ne!(first.id, second.id);
    assert_eq!(first.id, alert_id("a", &first.rule_id, &first.event_ids));
    let exact: Vec<String> = (0..alerts::store::MAX_EVENT_IDS).map(|number| format!("a{number:04}")).collect();
    assert_eq!(stored_ids(exact.clone()), exact);
    assert!(!set_digest(&exact).is_empty());
    Ok(())
}


#[cfg(unix)]
const SECRET_MODE: u32 = 0o600;


#[cfg(unix)]
fn write_secret(path: impl AsRef<std::path::Path>, content: impl AsRef<[u8]>) -> std::io::Result<()> {
    std::fs::write(path.as_ref(), content)?;
    std::fs::set_permissions(path.as_ref(), std::os::unix::fs::PermissionsExt::from_mode(SECRET_MODE))
}


#[cfg(not(unix))]
fn write_secret(path: impl AsRef<std::path::Path>, content: impl AsRef<[u8]>) -> std::io::Result<()> {
    std::fs::write(path.as_ref(), content)
}


#[cfg(unix)]
const BEAT_PERIOD_MS: u64 = 60_000;


#[cfg(unix)]
const BEAT_START_MS: u64 = 7000;


#[cfg(unix)]
const BEAT_CYCLES: usize = 4;


#[cfg(unix)]
struct BeatObserved {
    at_boundary: Vec<Option<u128>>,
    in_cycle: Vec<Option<u128>>,
}


#[cfg(unix)]
fn beat_mtime(path: &Path) -> Option<u128> {
    fs::metadata(path)
        .and_then(|metadata| metadata.modified())
        .ok()
        .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|elapsed| elapsed.as_millis())
}


#[cfg(unix)]
fn beat_record(seen: &Arc<Mutex<Vec<Option<u128>>>>, path: &Path) {
    if let Ok(mut list) = seen.lock() {
        list.push(beat_mtime(path));
    }
}


#[cfg(unix)]
fn beating_at(path: Option<PathBuf>, clock: &Arc<AtomicU64>, ended: Option<Arc<AtomicBool>>) -> Beating {
    let reading = Arc::clone(clock);
    Beating {
        path,
        now: Box::new(move || {
            let millis = reading.load(Ordering::SeqCst);
            (millis, std::time::UNIX_EPOCH + Duration::from_millis(millis))
        }),
        touch: core_config::heartbeat::beat,
        record: Arc::new(Mutex::new(core_config::heartbeat::round_start())),
        retro_ended: ended,
        unopened: Arc::default(),
    }
}


#[cfg(unix)]
fn drive_beating(path: Option<PathBuf>, ended: Option<Arc<AtomicBool>>, script: &[u64]) -> Result<BeatObserved, Box<dyn Error + Send + Sync>> {
    let bench = bench(&[WHOAMI, SEEN_ONCE])?;
    fs::create_dir_all(bench.dir.path().join("checkpoints"))?;
    let probe = bench.dir.path().join("probe");
    let watched = path.clone().unwrap_or(probe);
    let detector = Arc::new(default_gear(&bench).detector);
    let in_cycle: Arc<Mutex<Vec<Option<u128>>>> = Arc::default();
    let at_boundary: Arc<Mutex<Vec<Option<u128>>>> = Arc::default();
    let clock = Arc::new(AtomicU64::new(BEAT_START_MS));
    let fetching = Arc::clone(&in_cycle);
    let fetch_probe = watched.clone();
    let wiring = Wiring {
        fetch: Box::new(move |_| {
            beat_record(&fetching, &fetch_probe);
            Err("bus down".into())
        }),
        ack: Box::new(|_, _| Ok(())),
        dead_letter: Box::new(|_, _, _| Ok(())),
        progress: Arc::new(|| Ok(())),
        pulls: Default::default(),
    };
    let mut pipeline = detection_pipeline(Arc::clone(&bench.ingest), Arc::clone(&detector), wiring, (fixed_clock, no_sleep));
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&calls);
    let boundary = Arc::clone(&at_boundary);
    let steps = script.to_vec();
    let moving = Arc::clone(&clock);
    let stop = Box::new(move || {
        let call = counter.fetch_add(1, Ordering::SeqCst);
        beat_record(&boundary, &watched);
        if let Some(next) = steps.get(call) {
            moving.store(*next, Ordering::SeqCst);
        }
        call >= BEAT_CYCLES
    });
    run_detection_beating(&mut pipeline, detector, stop, beating_at(path, &clock, ended))?;
    let first = at_boundary.lock().map_err(|_| "poisoned")?.clone();
    let second = in_cycle.lock().map_err(|_| "poisoned")?.clone();
    Ok(BeatObserved {
        at_boundary: first,
        in_cycle: second,
    })
}


#[cfg(unix)]
#[test]
fn the_file_is_touched_once_a_period_at_a_cycle_boundary_after_a_completed_cycle_and_never_inside_a_cycle() -> TestResult {
    let dir = tempdir()?;
    let script = [
        BEAT_START_MS,
        BEAT_START_MS + BEAT_PERIOD_MS - 1,
        BEAT_START_MS + BEAT_PERIOD_MS,
        BEAT_START_MS + BEAT_PERIOD_MS,
    ];
    let seen = drive_beating(Some(dir.path().join("beat")), None, &script)?;
    let first = Some(u128::from(BEAT_START_MS));
    let second = Some(u128::from(BEAT_START_MS + BEAT_PERIOD_MS));
    assert_eq!(seen.at_boundary, [None, first, first, second, second]);
    assert_eq!(seen.in_cycle, [None, first, first, second]);
    Ok(())
}


#[cfg(unix)]
#[test]
fn an_ended_retro_thread_stops_the_touches_and_no_file_means_none() -> TestResult {
    let dir = tempdir()?;
    let script = [
        BEAT_START_MS,
        BEAT_START_MS + BEAT_PERIOD_MS,
        BEAT_START_MS + BEAT_PERIOD_MS,
        BEAT_START_MS + BEAT_PERIOD_MS,
    ];
    let ended = Arc::new(AtomicBool::new(true));
    let stopped = drive_beating(Some(dir.path().join("beat")), Some(ended), &script)?;
    assert!(stopped.at_boundary.iter().chain(&stopped.in_cycle).all(Option::is_none));
    let silent = drive_beating(None, None, &script)?;
    assert!(silent.at_boundary.iter().chain(&silent.in_cycle).all(Option::is_none));
    Ok(())
}


fn pg_detector_recording(bench: &Bench, record: &SharedRecord, commit: AlertSinkFn) -> Result<Detector, Box<dyn Error + Send + Sync>> {
    let policy = CommitPolicy {
        ingest: Arc::clone(&bench.ingest),
        progress: Arc::new(|| Ok(())),
        stop: Arc::new(|| true),
        sleep: no_sleep,
        max_attempts: RETRIES as u32,
        record: Some(Arc::clone(record)),
    };
    Ok(new_detector(
        Arc::clone(&bench.rules),
        Arc::new(AlertStore::Postgres(pg_store_over(bench)?)),
        commit,
        (MAX_ALERTS_PER_BATCH, THREE),
        bench.dir.path().join("checkpoints"),
        policy,
        (Default::default(), LOSS_TIMING),
    ))
}


fn pg_verdict(record: &SharedRecord, previous: Verdict) -> Result<Verdict, Box<dyn Error + Send + Sync>> {
    let mut guard = record.lock().map_err(|_| "poisoned")?;
    let round = std::mem::replace(&mut *guard, round_start());
    Ok(round_verdict(&round, previous))
}


fn fresh_record() -> SharedRecord {
    Arc::new(Mutex::new(round_start()))
}


#[test]
fn a_postgres_commit_that_exhausts_is_unreached_and_a_later_commit_that_answers_is_reached() -> TestResult {
    let (database, bench) = pg_bench()?;
    let record = fresh_record();
    let detector = pg_detector_recording(&bench, &record, commit_alerts)?;
    database.failing.store(true, Ordering::SeqCst);
    assert!(detect_batch(&detector, "a", &documents(&[whoami("e1", 0)])).is_err());
    let flagged = pg_verdict(&record, Verdict::Reached)?;
    assert_eq!(flagged, unreached_only(StoreName::Pg));
    database.failing.store(false, Ordering::SeqCst);
    detect_batch(&detector, "a", &documents(&[whoami("e2", 0)]))?;
    assert_eq!(pg_verdict(&record, flagged)?, Verdict::Reached);
    Ok(())
}


#[test]
fn an_empty_batch_leaves_a_flagged_pg_flagged() -> TestResult {
    let (_database, bench) = pg_bench()?;
    let record = fresh_record();
    let detector = pg_detector_recording(&bench, &record, commit_alerts)?;
    assert_eq!(commit_in_place(&detector, "a", &[])?, 0);
    let flagged = unreached_only(StoreName::Pg);
    assert_eq!(pg_verdict(&record, flagged)?, flagged);
    Ok(())
}


#[test]
fn one_tenant_transient_and_another_ok_in_one_cycle_is_reached() -> TestResult {
    let (database, bench) = pg_bench()?;
    let record = fresh_record();
    let detector = pg_detector_recording(&bench, &record, commit_alerts)?;
    database.failing.store(true, Ordering::SeqCst);
    assert!(detect_batch(&detector, "a", &documents(&[whoami("e1", 0)])).is_err());
    database.failing.store(false, Ordering::SeqCst);
    detect_batch(&detector, "b", &documents(&[whoami("e1", 0)]))?;
    assert_eq!(pg_verdict(&record, Verdict::Reached)?, Verdict::Reached);
    Ok(())
}


#[test]
fn records_the_database_refuses_for_good_are_an_answer_and_stay_reached() -> TestResult {
    let (_database, bench) = pg_bench()?;
    let record = fresh_record();
    let detector = pg_detector_recording(&bench, &record, database_refuses_bad)?;
    detect_batch(&detector, "a", &documents(&[whoami("bad", 0)]))?;
    assert_eq!(detector.permanent.lock().map_err(|_| "poisoned")?.values().copied().sum::<u64>(), 1);
    assert_eq!(pg_verdict(&record, unreached_only(StoreName::Pg))?, Verdict::Reached);
    Ok(())
}


#[test]
fn the_file_sink_records_nothing() -> TestResult {
    let bench = bench(&[WHOAMI, SEEN_ONCE])?;
    let mut gear = default_gear(&bench);
    let record = fresh_record();
    gear.detector.retry.record = Some(Arc::clone(&record));
    detect_batch(&gear.detector, "a", &documents(&[whoami("e1", 0)]))?;
    assert_eq!(records_of(&gear.output)?.len(), 1);
    let flagged = unreached_only(StoreName::Pg);
    assert_eq!(pg_verdict(&record, flagged)?, flagged);
    Ok(())
}


#[test]
fn a_postgres_commit_without_a_record_still_commits() -> TestResult {
    let (_database, bench) = pg_bench()?;
    let record = fresh_record();
    let mut detector = pg_detector_recording(&bench, &record, commit_alerts)?;
    detector.retry.record = None;
    detect_batch(&detector, "a", &documents(&[whoami("e1", 0)]))?;
    let flagged = unreached_only(StoreName::Pg);
    assert_eq!(pg_verdict(&record, flagged)?, flagged);
    Ok(())
}


#[cfg(unix)]
fn heartbeat_service(port: u16) -> Result<(TempDir, PathBuf, PathBuf), Box<dyn Error + Send + Sync>> {
    let probe = tempdir()?;
    let beat = probe.path().join("hb");
    let extra = format!("heartbeat_file: {}\n", beat.display());
    let (files, path) = write_bench(&[WHOAMI, SEEN_ONCE], port, &extra)?;
    let beat_in_files = files.path().join("hb");
    fs::write(
        &path,
        fs::read_to_string(&path)?.replace(&beat.display().to_string(), &beat_in_files.display().to_string()),
    )?;
    Ok((files, path, beat_in_files))
}


#[cfg(unix)]
fn run_cycles(path: &Path, cycles: usize) -> TestResult {
    let counter = Arc::new(AtomicUsize::new(0));
    let stop = Box::new(move || counter.fetch_add(1, Ordering::SeqCst) >= cycles);
    run_service(path, stop, file_commit)?;
    Ok(())
}


#[cfg(unix)]
#[test]
fn through_run_service_an_answering_bus_touches_and_a_refused_bus_never_does() -> TestResult {
    let stub = start_stub(None, |_| ())?;
    let (_files, path, beat) = heartbeat_service(stub.port)?;
    run_cycles(&path, THREE)?;
    assert!(beat.exists());
    let (_down_files, down_path, down_beat) = heartbeat_service(1)?;
    run_cycles(&down_path, THREE)?;
    assert!(!down_beat.exists());
    Ok(())
}


#[cfg(unix)]
fn pg_heartbeat_service(database: &Database) -> Result<(TempDir, Stub, PathBuf, PathBuf), Box<dyn Error + Send + Sync>> {
    let probe = tempdir()?;
    let placeholder = probe.path().join("hb");
    let extra = format!("heartbeat_file: {}\nsink: postgres\n{}", placeholder.display(), database.section);
    let stub = start_stub(None, |_| ())?;
    let (dir, path) = write_bench(&[WHOAMI, SEEN_ONCE], stub.port, &extra)?;
    let beat = dir.path().join("hb");
    fs::write(
        &path,
        fs::read_to_string(&path)?.replace(&placeholder.display().to_string(), &beat.display().to_string()),
    )?;
    lock(&stub.hub).queue.push_back(queued("events.a", &whoami("e1", 0)));
    Ok((dir, stub, path, beat))
}


#[cfg(unix)]
#[test]
fn through_run_service_an_exhausted_postgres_commit_leaves_the_heartbeat_untouched() -> TestResult {
    let database = database()?;
    database.failing.store(true, Ordering::SeqCst);
    let (_dir, _stub, path, beat) = pg_heartbeat_service(&database)?;
    let calls = Arc::new(AtomicUsize::new(0));
    let stop = Box::new(move || calls.fetch_add(1, Ordering::SeqCst) >= 1);
    run_service(&path, stop, commit_alerts)?;
    assert!(!beat.exists());
    Ok(())
}


#[cfg(unix)]
#[test]
fn through_run_service_a_postgres_commit_that_answers_touches_the_heartbeat() -> TestResult {
    let database = database()?;
    database.failing.store(true, Ordering::SeqCst);
    let (_dir, stub, path, beat) = pg_heartbeat_service(&database)?;
    let failing = Arc::clone(&database.failing);
    let hub = Arc::clone(&stub.hub);
    let calls = Arc::new(AtomicUsize::new(0));
    let stop = Box::new(move || {
        let seen = calls.fetch_add(1, Ordering::SeqCst);
        failing.store(seen < 1, Ordering::SeqCst);
        seen > 1 && !lock(&hub).acks.is_empty()
    });
    run_service(&path, stop, commit_alerts)?;
    assert!(beat.exists());
    Ok(())
}


fn refusing_runtime(workers: usize) -> std::io::Result<tokio::runtime::Runtime> {
    Err(std::io::Error::new(
        std::io::ErrorKind::WouldBlock,
        format!("worker refused for {workers}"),
    ))
}


#[test]
fn refused_worker_is_a_named_runtime_error() -> Result<(), Box<dyn Error + Send + Sync>> {
    let (_database, bench) = pg_bench()?;
    let engine = open_pg_engine(bench.path.clone(), fixed_of(&bench.path)?, audit_fn(&bench.audit), context(&bench.path))?;
    let refused = open_pg_store_with(Arc::new(engine), fixed_micros, refusing_runtime);
    assert!(matches!(refused, Err(SinkError::Runtime(_))));
    Ok(())
}


fn deduped_record(event: &str, key: &str) -> AlertRecord {
    AlertRecord {
        dedupe: Some(stream_correlation::window::DedupeSpec {
            key: key.to_owned(),
            window_ms: DEDUPE_WINDOW_MS,
        }),
        last_ms: (PG_CLOCK_MICROS / MICROS_PER_MILLI) as i64,
        ..alert_record("a", &[event])
    }
}


fn dedupe_items(statements: &[String]) -> Result<Vec<Value>, Box<dyn Error + Send + Sync>> {
    let prefix = "PARAMS a|";
    statements
        .iter()
        .filter_map(|entry| entry.strip_prefix(prefix))
        .filter_map(|text| text.rsplit_once('|').map(|(document, _max)| document))
        .try_fold(Vec::new(), |mut all, text| {
            all.extend(serde_json::from_str::<Vec<Value>>(text)?);
            Ok(all)
        })
}


/// The store's own clock decides, through the commit the service calls.
#[test]
fn a_postgres_batch_folds_a_late_alert_apart_from_the_one_on_time() -> TestResult {
    let (mut database, bench) = pg_bench()?;
    let detector = pg_detector(&bench)?;
    let good = "a".repeat(HEX_LEN);
    let live = deduped_record("e1", &good);
    let late = AlertRecord {
        last_ms: live.last_ms - LATE_ALERT_MS - 1,
        ..deduped_record("e2", &good)
    };
    commit_in_place(&detector, "a", &[live, late])?;
    let items = dedupe_items(&statements_of(&mut database))?;
    let keys: Vec<Option<String>> = items
        .iter()
        .map(|item| item.get("dedupe_key").and_then(Value::as_str).map(str::to_owned))
        .collect();
    assert_eq!(keys, [Some(good.clone()), Some(late_key(&good))]);
    assert!(detector.permanent.lock().map_err(|_| "poisoned")?.is_empty());
    Ok(())
}


#[test]
fn a_postgres_batch_with_one_bad_dedupe_key_stores_every_alert_and_counts_the_one() -> TestResult {
    let (mut database, bench) = pg_bench()?;
    let detector = pg_detector(&bench)?;
    let good = "a".repeat(HEX_LEN);
    let batch = [deduped_record("e1", &good), deduped_record("e2", "NOT-A-KEY"), alert_record("a", &["e3"])];
    assert_eq!(commit_in_place(&detector, "a", &batch)?, 1);
    let items = dedupe_items(&statements_of(&mut database))?;
    assert_eq!(items.len(), THREE);
    let keys: Vec<Option<&str>> = items.iter().map(|item| item.get("dedupe_key").and_then(Value::as_str)).collect();
    assert_eq!(keys, [Some(good.as_str()), None, None]);
    let windows: Vec<Option<u64>> = items.iter().map(|item| item.get("window_micros").and_then(Value::as_u64)).collect();
    assert_eq!(windows, [Some(DEDUPE_WINDOW_MS as u64 * MICROS_PER_MILLI), None, None]);
    let counts = detector.permanent.lock().map_err(|_| "poisoned")?;
    assert_eq!(counts.get("dedupe_refused"), Some(&1));
    assert_eq!(counts.len(), 1);
    Ok(())
}


const EXCEPTION_SEEN: &str = "title: Whoami seen
id: whoami-seen
correlation:
  type: event_count
  rules:
    - whoami
  group-by:
    - host.name
  timespan: 5m
  condition:
    gte: 1
  dedupe:
    key: [host.name]
    window_seconds: 600
";


#[cfg(unix)]
fn host_event(id: &str, host: &str, second: usize) -> String {
    whoami(id, second).replace("\"h1\"", &format!("\"{host}\""))
}


#[cfg(unix)]
#[test]
fn through_the_service_an_exceptions_file_suppresses_the_excepted_host_only() -> TestResult {
    let stub = start_stub(None, |_| ())?;
    let (dir, path) = write_bench(&[WHOAMI, EXCEPTION_SEEN], stub.port, "")?;
    let exceptions = dir.path().join("exceptions.yaml");
    fs::write(
        &exceptions,
        "exceptions:\n  - rule: whoami\n    match:\n      - field: host.name\n        value: h1\n",
    )?;
    let text = fs::read_to_string(&path)?;
    fs::write(&path, format!("{text}exceptions_file: {}\n", exceptions.display()))?;
    [host_event("e1", "h1", 0), host_event("e2", "h2", 1)]
        .iter()
        .for_each(|payload| lock(&stub.hub).queue.push_back(queued("events.a", payload)));
    let hub = Arc::clone(&stub.hub);
    let summary = run_service(&path, Box::new(move || lock(&hub).acks.len() >= TWO), file_commit)?;
    assert!(summary.cycles > 0);
    let records = parse_records(&fs::read_to_string(dir.path().join("alerts.jsonl"))?)?;
    assert_eq!(records.len(), 1);
    assert_eq!(
        records.first().and_then(|record| record.group.get("host.name")).map(String::as_str),
        Some("h2")
    );
    assert!(records.first().is_some_and(|record| record.dedupe.is_some()));
    Ok(())
}


const EXCEPTION_FOR_H1: &str = "exceptions:\n  - rule: whoami\n    match:\n      - field: host.name\n        value: h1\n";


const EXCEPTION_FOR_H9: &str = "exceptions:\n  - rule: whoami\n    match:\n      - field: host.name\n        value: h9\n";


const REWRITE_EVERY: usize = 40;


const POLL: Duration = Duration::from_millis(50);


fn rename_in(dir: &Path, text: &str) -> io::Result<()> {
    let staged = dir.join("exceptions.staged");
    fs::write(&staged, text)?;
    fs::rename(&staged, dir.join("exceptions.yaml"))
}


/// The effect is the only proof of a reload: the audit record is written before the swap (the next test), so each try is a new event until one alerts.
#[test]
fn an_exceptions_file_replaced_while_the_service_runs_takes_effect_without_a_signal() -> TestResult {
    let stub = start_stub(None, |_| ())?;
    let (dir, path) = write_bench(&[WHOAMI, SEEN_ONCE], stub.port, "")?;
    fs::write(dir.path().join("exceptions.yaml"), EXCEPTION_FOR_H1)?;
    let extra = format!("exceptions_file: {}/exceptions.yaml\n", dir.path().display());
    fs::write(&path, detection_yaml(dir.path(), stub.port, &extra))?;
    lock(&stub.hub).queue.push_back(queued("events.a", &whoami("e1", 0)));
    let ended = Arc::new(AtomicBool::new(false));
    let hub = Arc::clone(&stub.hub);
    let helper_dir = dir.path().to_path_buf();
    let helper_ended = Arc::clone(&ended);
    let helper = std::thread::spawn(move || {
        let acked = |count: usize| {
            (0..RETRIES).any(|_| {
                let done = lock(&hub).acks.len() >= count;
                if !done {
                    std::thread::sleep(POLL);
                }
                done
            })
        };
        let alerted = || fs::read_to_string(helper_dir.join("alerts.jsonl")).is_ok_and(|text| !text.is_empty());
        let silent = acked(1) && !alerted();
        let applied = silent
            && (0..RETRIES).any(|attempt| {
                let written = !attempt.is_multiple_of(REWRITE_EVERY) || rename_in(&helper_dir, EXCEPTION_FOR_H9).is_ok();
                lock(&hub).queue.push_back(queued("events.a", &whoami(&format!("try{attempt}"), 1)));
                let judged = written && acked(attempt + TWO);
                std::thread::sleep(POLL);
                judged && alerted()
            });
        helper_ended.store(true, Ordering::SeqCst);
        applied
    });
    let stopping = Arc::clone(&ended);
    run_service(&path, Box::new(move || stopping.load(Ordering::SeqCst)), file_commit)?;
    assert!(helper.join().map_err(|_| "helper panicked")?, "the replacement never took effect");
    let records = parse_records(&fs::read_to_string(dir.path().join("alerts.jsonl"))?)?;
    assert!(!records.is_empty());
    assert!(records
        .iter()
        .all(|record| record.rule_id == "whoami-seen" && record.event_ids.iter().all(|id| id.starts_with("try"))));
    Ok(())
}


/// The swap is held on an event: the record is there, the old exception still judges, and the new one does once released.
#[test]
fn an_audited_exceptions_change_has_no_effect_before_its_swap() -> TestResult {
    let bench = bench(&[WHOAMI, SEEN_ONCE])?;
    fs::write(bench.dir.path().join("exceptions.yaml"), EXCEPTION_FOR_H1)?;
    let text = fs::read_to_string(&bench.path)?;
    fs::write(
        &bench.path,
        format!("{text}exceptions_file: {}/exceptions.yaml\n", bench.dir.path().display()),
    )?;
    let (entered_sender, entered) = channel::<()>();
    let (release, released) = channel::<()>();
    let slots = Mutex::new((entered_sender, released));
    let written = Shared::default();
    let log = genesis_log(written.clone());
    let audit = move |entry: NewEntry| {
        let recorded = append(&log, entry);
        let held = slots.lock().map_err(|_| AuditError::LogPoisoned)?;
        held.0.send(()).map_err(|_| AuditError::LogPoisoned)?;
        held.1.recv_timeout(COMMIT_HANG_GUARD).map_err(|_| AuditError::LogPoisoned)?;
        recorded
    };
    let rules = Arc::new(open_rules_engine(
        bench.path.clone(),
        fixed_of(&bench.path)?,
        Box::new(audit),
        context(&bench.path),
    )?);
    let held = Bench {
        rules: Arc::clone(&rules),
        ..bench
    };
    let gear = default_gear(&held);
    rename_in(held.dir.path(), EXCEPTION_FOR_H9)?;
    let reloading = std::thread::spawn(move || matches!(reload(&rules), ReloadOutcome::Refused { .. }));
    entered.recv_timeout(COMMIT_HANG_GUARD)?;
    let audited = !text_of(&written)?.is_empty();
    let before = detect_batch(&gear.detector, "a", &documents(&[whoami("e1", 0)]));
    let silent = records_of(&gear.output)?.is_empty();
    release.send(())?;
    assert!(!reloading.join().map_err(|_| "the reload panicked")?);
    before?;
    assert!(audited && silent);
    detect_batch(&gear.detector, "a", &documents(&[whoami("e2", 1)]))?;
    assert_eq!(records_of(&gear.output)?.len(), 1);
    Ok(())
}


const CUT_LINE: &str = "alerts over the batch limits refused";


const TEN: usize = 10;


const TWELVE: usize = 12;


const SERVICE_EVENTS: usize = 1000;


const SERVICE_RULES: usize = 5;


fn sent_by(agent_id: &str, payload: &str) -> Document {
    Document {
        agent_id: Some(agent_id.to_owned()),
        ..document(payload)
    }
}


/// `count` events of one agent, each its own payload.
fn flood_of(agent_id: &str, count: usize) -> Vec<Document> {
    (0..count)
        .map(|number| sent_by(agent_id, &whoami(&format!("{agent_id}-{number}"), number % SECONDS_PER_MINUTE)))
        .collect()
}


fn agents_of(records: &[AlertRecord]) -> Vec<Option<&str>> {
    records.iter().map(|record| record.agent_id.as_deref()).collect()
}


fn stored_by(records: &[AlertRecord], agent_id: Option<&str>) -> usize {
    records.iter().filter(|record| record.agent_id.as_deref() == agent_id).count()
}


fn seen_as(id: &str) -> String {
    SEEN_ONCE.replace("whoami-seen", id)
}


fn told_cut(gear: &Gear, batch: &[Document]) -> Result<String, Box<dyn Error + Send + Sync>> {
    captured_logs(|| detect_batch(&gear.detector, "a", batch))
}


#[test]
fn each_alert_of_one_event_reaches_the_store_with_the_certificate_that_sent_it_never_the_claimed_one() -> TestResult {
    let (mut database, bench) = pg_bench()?;
    let detector = pg_detector(&bench)?;
    let claims = event_text("e1", "/bin/whoami", 0, r#","agent":{"id":"pc02"},"ostyr":{"agent":"pc02"}"#);
    let batch = [sent_by("pc01", &claims), sent_by("pc02", &whoami("e2", 1)), document(&whoami("e3", TWO))];
    detect_batch(&detector, "a", &batch)?;
    let items = dedupe_items(&statements_of(&mut database))?;
    let agents: Vec<Option<&str>> = items.iter().map(|item| item.get("agent_id").and_then(Value::as_str)).collect();
    assert_eq!(agents, [Some("pc01"), Some("pc02"), None]);
    let events: Vec<Option<&str>> = items
        .iter()
        .map(|item| item.pointer("/alert/event_ids/0").and_then(Value::as_str))
        .collect();
    assert!(events
        .iter()
        .zip(["e1:", "e2:", "e3:"])
        .all(|(id, start)| id.is_some_and(|text| text.starts_with(start))));
    Ok(())
}


#[test]
fn an_alert_of_several_events_names_no_agent_whoever_sent_them() -> TestResult {
    for senders in [["pc01", "pc01", "pc02"], ["pc01", "pc01", "pc01"]] {
        let bench = bench(&[WHOAMI, SEEN_TWICE, &seen_thrice("thrice", "")])?;
        let gear = default_gear(&bench);
        let batch: Vec<Document> = senders
            .iter()
            .enumerate()
            .map(|(number, agent)| sent_by(agent, &whoami(&format!("e{number}"), number)))
            .collect();
        detect_batch(&gear.detector, "a", &batch)?;
        let records = records_of(&gear.output)?;
        let counted: Vec<usize> = records.iter().map(|record| record.event_ids.len()).collect();
        assert_eq!((agents_of(&records), counted), (vec![None, None], vec![TWO, THREE]));
    }
    Ok(())
}


/// Else a full share of the last sender would swallow the alert of a victim's window.
#[test]
fn the_event_that_completes_a_window_of_others_is_not_charged_to_its_sender() -> TestResult {
    let bench = bench(&[WHOAMI, &seen_thrice("thrice", ""), SEEN_ONCE])?;
    let gear = gear(&bench, (1, THREE));
    let batch = [
        sent_by("victim", &whoami("v1", 0)),
        sent_by("evil", &whoami("x1", 1)),
        sent_by("evil", &whoami("x2", TWO)),
    ];
    detect_batch(&gear.detector, "a", &batch)?;
    let records = records_of(&gear.output)?;
    assert_eq!(agents_of(&records), [Some("victim"), Some("evil"), None]);
    assert_eq!(records.last().map(|record| record.rule_id.as_str()), Some("thrice"));
    assert_eq!(gear.detector.refused.load(Ordering::SeqCst), 1);
    Ok(())
}


#[test]
fn an_agent_that_floods_a_batch_loses_its_own_alerts_and_the_last_of_another_is_stored() -> TestResult {
    let bench = bench(&[WHOAMI, SEEN_ONCE])?;
    let gear = gear(&bench, (FIVE, THREE));
    let mut batch = flood_of("evil", FIVE + THREE);
    batch.extend(flood_of("victim", 1));
    let told = told_cut(&gear, &batch)?;
    let records = records_of(&gear.output)?;
    assert_eq!((stored_by(&records, Some("evil")), stored_by(&records, Some("victim"))), (FIVE, 1));
    assert_eq!(gear.detector.refused.load(Ordering::SeqCst), THREE as u64);
    assert_eq!(told.matches(CUT_LINE).count(), 1, "{told}");
    let line = "tenant=\"a\" over_share=3 over_total=0 agents=\"evil=3\" others=\"0 agents, 0 alerts\"";
    assert!(told.contains(line), "{told}");
    assert!(told_cut(&gear, &flood_of("calm", FIVE))?.is_empty());
    Ok(())
}


#[test]
fn in_a_full_share_each_rule_has_its_turn_and_what_is_kept_stays_in_the_order_found() -> TestResult {
    let id_tool = |number: usize| sent_by("pc01", &event_text(&format!("i{number}"), "/usr/bin/id", number, ""));
    let bench = bench(&[WHOAMI, SEEN_ONCE, NOT_WHOAMI, ID_SEEN])?;
    let gear = gear(&bench, (FIVE, THREE));
    let mut batch = flood_of("pc01", TEN);
    batch.extend([id_tool(1), id_tool(TWO)]);
    detect_batch(&gear.detector, "a", &batch)?;
    let kept: Vec<String> = records_of(&gear.output)?
        .iter()
        .flat_map(|record| record.event_ids.iter().filter_map(|id| id.split(':').next().map(str::to_owned)))
        .collect();
    assert_eq!(kept, ["pc01-0", "pc01-1", "pc01-2", "i1", "i2"]);
    Ok(())
}


#[test]
fn ten_floods_fill_the_total_in_turns_and_the_two_alerts_of_the_last_agent_are_stored() -> TestResult {
    let bench = bench(&[WHOAMI, SEEN_ONCE])?;
    let gear = gear(&bench, (TEN, THREE));
    let mut batch: Vec<Document> = (0..TEN).flat_map(|number| flood_of(&format!("evil{number}"), TEN - 1)).collect();
    batch.extend(flood_of("victim", TWO));
    let told = told_cut(&gear, &batch)?;
    let records = records_of(&gear.output)?;
    assert_eq!((records.len(), stored_by(&records, Some("victim"))), (TEN * SHARES_PER_BATCH, TWO));
    assert!((0..TEN).all(|number| (TWO..=THREE).contains(&stored_by(&records, Some(&format!("evil{number}"))))));
    assert_eq!(gear.detector.refused.load(Ordering::SeqCst), (batch.len() - records.len()) as u64);
    assert!(told.contains("over_share=0 over_total=62 "), "{told}");
    Ok(())
}


#[test]
fn the_line_of_a_cut_names_ten_agents_the_largest_first_then_counts_the_others() -> TestResult {
    let bench = bench(&[WHOAMI, SEEN_ONCE])?;
    let gear = gear(&bench, (1, THREE));
    let mut batch: Vec<Document> = (1..TWELVE).flat_map(|number| flood_of(&format!("pc{number:02}"), number + 1)).collect();
    batch.extend((0..TWELVE + 1).map(|number| document(&whoami(&format!("n{number}"), number))));
    let told = told_cut(&gear, &batch)?;
    let named = "agents=\"(no agent)=13, pc11=12, pc10=11, pc09=10, pc08=9, pc07=8, pc06=7, pc05=6, pc04=5, pc03=3\"";
    assert!(told.contains("over_share=78 over_total=9 "), "{told}");
    assert!(told.contains(&format!("{named} others=\"2 agents, 3 alerts\"")), "{told}");
    Ok(())
}


/// The alerts one service run stores for `SERVICE_EVENTS` events of `agents` agents in one batch, each event seen by `rules` rules.
fn service_flood(agents: usize, rules: usize) -> Result<Vec<AlertRecord>, Box<dyn Error + Send + Sync>> {
    let stub = start_stub(None, |_| ())?;
    let seen: Vec<String> = (0..rules).map(|number| seen_as(&format!("seen-{number}"))).collect();
    let mut texts = vec![WHOAMI];
    texts.extend(seen.iter().map(String::as_str));
    let (dir, path) = write_bench(&texts, stub.port, "")?;
    let settings = fs::read_to_string(&path)?
        .replace("max_batch_messages: 1\n", "max_batch_messages: 1000\n  max_batch_age_seconds: 14\n")
        .replace("nats_fetch_deadline_ms: 200\n", "nats_fetch_deadline_ms: 14000\n");
    fs::write(&path, settings)?;
    lock(&stub.hub).queue.extend((0..SERVICE_EVENTS).map(|number| Queued {
        message_ids: vec![format!("a:pc{}:1:{number}", number % agents)],
        ..queued("events.a", &whoami(&format!("e{number}"), number % SECONDS_PER_MINUTE))
    }));
    let hub = Arc::clone(&stub.hub);
    run_service(&path, Box::new(move || lock(&hub).acks.len() >= SERVICE_EVENTS), file_commit)?;
    parse_records(&fs::read_to_string(dir.path().join("alerts.jsonl"))?)
}


#[test]
fn the_shipped_share_is_a_thousand_for_each_agent_and_three_thousand_for_the_batch() -> TestResult {
    let alone = service_flood(1, TWO)?;
    assert_eq!((alone.len(), stored_by(&alone, Some("pc0"))), (SERVICE_EVENTS, SERVICE_EVENTS));
    let several = service_flood(TWO * TWO, SERVICE_RULES)?;
    assert_eq!(several.len(), THREE * SERVICE_EVENTS);
    assert_eq!(stored_by(&several, Some("pc3")), THREE * SERVICE_EVENTS / (TWO * TWO));
    Ok(())
}


#[test]
fn a_file_filled_by_a_whole_batch_opens_again() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("alerts.jsonl");
    let batch: Vec<AlertRecord> = (0..MAX_ALERTS_PER_BATCH * SHARES_PER_BATCH)
        .map(|number| record(&format!("x{number}"), "a"))
        .collect();
    let store = open_alert_store(&path, TWO, TWO)?;
    file_commit(&store, "a", &[record("first", "a")])?;
    file_commit(&store, "a", &batch)?;
    drop(store);
    assert_eq!(seen_of(&open_alert_store(&path, TWO, TWO)?)?.len(), batch.len() + 1);
    Ok(())
}


#[test]
fn two_agents_that_name_one_host_fold_apart_and_one_agent_folds_with_itself() -> TestResult {
    let database = database()?;
    let bench = bench_with(&[WHOAMI, EXCEPTION_SEEN], &format!("sink: postgres\n{}", database.section))?;
    let mut held = database;
    let detector = pg_detector(&bench)?;
    let batch = [
        sent_by("evil", &whoami("e1", 0)),
        sent_by("victim", &whoami("e2", 1)),
        sent_by("victim", &whoami("e3", TWO)),
        document(&whoami("e4", THREE)),
    ];
    detect_batch(&detector, "a", &batch)?;
    let items = dedupe_items(&statements_of(&mut held))?;
    let keys: Vec<&str> = items.iter().filter_map(|item| item.get("dedupe_key").and_then(Value::as_str)).collect();
    assert_eq!(keys.len(), batch.len());
    assert_eq!(keys.get(1), keys.get(TWO));
    assert_eq!(keys.iter().collect::<HashSet<_>>().len(), THREE);
    Ok(())
}


#[test]
fn a_commit_that_fails_then_the_redelivery_gives_the_same_alerts_and_agents_and_counts_the_cut_once() -> TestResult {
    let bench = bench(&[WHOAMI, SEEN_ONCE])?;
    let gear = gear(&bench, (TWO, THREE));
    let mut batch = flood_of("pc01", THREE);
    batch.extend(flood_of("pc02", 1));
    gear.fail.store(true, Ordering::SeqCst);
    assert!(detect_batch(&gear.detector, "a", &batch).is_err());
    assert_eq!(gear.detector.refused.load(Ordering::SeqCst), 0);
    gear.fail.store(false, Ordering::SeqCst);
    detect_batch(&gear.detector, "a", &batch)?;
    let stored = records_of(&gear.output)?;
    assert_eq!(agents_of(&stored), [Some("pc01"), Some("pc01"), Some("pc02")]);
    assert_eq!(gear.detector.refused.load(Ordering::SeqCst), 1);
    detect_batch(&gear.detector, "a", &batch)?;
    assert_eq!(records_of(&gear.output)?, stored);
    Ok(())
}


/// What the bus accepts as an agent is what the store keeps, so no alert loses its name between the two.
#[test]
fn the_bus_and_the_store_agree_on_what_an_agent_id_is() -> TestResult {
    let (longest, longer) = ("a".repeat(HEX_LEN), "a".repeat(HEX_LEN + 1));
    let texts = [
        "pc01", "PC_01-b", "-", "0", "", "pc.corp", "a:b", "a b", "\u{e9}", "a\n", &longest, &longer,
    ];
    let bus: Vec<bool> = texts.iter().map(|text| is_agent_id(text, MAX_AGENT_ID_BYTES)).collect();
    let store: Vec<bool> = texts.iter().map(|text| alerts::store::is_agent_id(text)).collect();
    assert_eq!(bus, store);
    assert_eq!(bus.iter().filter(|accepted| **accepted).count(), FIVE);
    Ok(())
}


#[test]
fn a_line_written_before_the_agent_was_kept_loads_and_one_without_an_agent_is_written_as_before() -> TestResult {
    let old = r#"{"id":"x","tenant":"a","rule_id":"r","rule_title":"R","level":"low","group":{},"first_ms":0,"last_ms":1,"event_ids":["e1"]}"#;
    let record: AlertRecord = serde_json::from_str(old)?;
    assert_eq!(record.agent_id, None);
    assert_eq!(serde_json::to_string(&record)?, old);
    let named = AlertRecord {
        agent_id: Some("pc01".to_owned()),
        ..record
    };
    assert_eq!(
        serde_json::from_str::<AlertRecord>(&serde_json::to_string(&bound_record(&named))?)?,
        named
    );
    Ok(())
}
