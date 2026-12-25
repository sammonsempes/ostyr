#![cfg(unix)]

#[path = "rule_pack_support/recorded/types.rs"]
mod recorded;
#[path = "rule_pack_support/types.rs"]
mod types;


use agent_channel::app::reload_context;
use alerts::error::StoreError;
use alerts::model::DedupeReport;
use alerts::types::RowFuture;
use core_audit::log::{append, genesis_log};
use core_audit::model::NewEntry;
use core_audit::tenant::AUDIT_TENANT;
use core_config::reload::{current_config, reload, ReloadEngine, ReloadOutcome};
use core_config::types::SharedAuditFn;
use core_config::watch::stop_watcher;
use core_pg::scope::TenantScope;
use detection::detect::{commit_in_place, detect_batch, is_permanent, new_detector, report_due, report_suppressed, suppressed_counts};
use detection::error::SinkError;
use detection::events_lost::LOSS_TIMING;
use detection::model::{AlertRecord, AlertStore, CommitPolicy, Detector, RuleSource, MAX_ALERTS_PER_BATCH, MODULE};
use detection::pg::{add_reports, commit_with, dedupe_input, report_dedupe};
use detection::run::watch_source;
use detection::settings::{
    attach_exceptions, check_exceptions_apply, fixed_paths, heartbeat_others, load_detection_file, open_ingest, open_rules_engine,
    read_exceptions_file, EXCEPTIONS_FILE_KEY, EXCEPTION_KEY_PREFIX,
};
use detection::store::{file_commit, new_store};
use detection::types::{AlertSyncFn, AlertWriter};
use recorded::Recorded;
use siem_ingest::model::Document;
use siem_ingest::settings::IngestSettings;
use std::cell::Cell;
use std::collections::HashSet;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};
use stream_correlation::checkpoint::save_checkpoint;
use stream_correlation::level::Level;
use stream_correlation::ruleset::RuleSet;
use stream_correlation::window::DedupeSpec;
use tempfile::TempDir;
use time::OffsetDateTime;
use tracing::dispatcher::{with_default, Dispatch};
use types::{TestError, TestResult};


const MAPPING: &str = include_str!("../../sigma-sql/mappings/ecs.yaml");


const SHIPPED_SERVICE: &str = include_str!("../../../deploy/compose/config/detection.yaml");


const SHIPPED_MAPPING: &str = include_str!("../../../deploy/compose/config/detection-mapping.yaml");


const SHIPPED_RULES: &str = include_str!("../../../deploy/compose/config/detection-rules.yaml");


const SHIPPED_EXCEPTIONS: &str = include_str!("../../../deploy/compose/config/detection-exceptions.yaml");


const SHIPPED_MAPPING_KEY: &str = "mapping.detection-mapping.yaml";


const POSTGRES: &str = "ostyr-postgres-1";


const CLICKHOUSE: &str = "ostyr-clickhouse-1";


const ROOT_USER: &str = "0";


const POSTGRES_USER: &str = "999";


const CLICKHOUSE_USER: &str = "101";


const SHELLS: usize = 5;


const SHIPPED_WINDOW_MS: i64 = 3_600_000;


const POLL: Duration = Duration::from_millis(50);


const MAX_POLLS: usize = 200;


const MANY_ENTRIES: usize = 257;


const OVER_INSERT: usize = 501;


const TENANTS: usize = 3;


const MILLIS: i64 = 1000;


const FOLDED: u64 = 7;


const UNCAPPED: u64 = 9;


const REFUSED: u64 = 4;


const REWRITE_EVERY: usize = 40;


const DIGEST_LENGTH: usize = 64;


const WINDOW_SECONDS: i64 = 600;


const WINDOW_MS: i64 = 600_000;


const PERIOD: Duration = Duration::from_secs(60);


const LOG_SECOND_BATCH: usize = 2;


const WHOAMI: &str = "title: Whoami
id: whoami
logsource:
  category: process_creation
detection:
  selection:
    Image|endswith: /whoami
  condition: selection
";


const CONTAINS: &str = "title: Whoami contains
id: whoami-contains
logsource:
  category: process_creation
detection:
  selection:
    Image|contains: whoami
  condition: selection
";


const RETRO_WHOAMI: &str = "title: Whoami
id: whoami
tags:
  - ostyr.retro
logsource:
  category: process_creation
detection:
  selection:
    Image|endswith: /whoami
  condition: selection
";


const SEEN: &str = "title: Whoami seen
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


const CONTAINS_SEEN: &str = "title: Contains seen
id: contains-seen
correlation:
  type: event_count
  rules:
    - whoami-contains
  group-by:
    - host.name
  timespan: 5m
  condition:
    gte: 1
";


const SEEN_ON_RENAMED: &str = "title: Whoami seen
id: whoami-seen
correlation:
  type: event_count
  rules:
    - whoami-renamed
  group-by:
    - host.name
  timespan: 5m
  condition:
    gte: 1
";


const RENAMED: &str = "title: Whoami
id: whoami-renamed
logsource:
  category: process_creation
detection:
  selection:
    Image|endswith: /whoami
  condition: selection
";


static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(tracing_subscriber::fmt().with_writer(io::sink).finish()));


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
    shared: Shared,
}


impl Write for Flaky {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        if self.fail.load(Ordering::SeqCst) {
            Err(io::Error::other("disk full"))
        } else {
            self.shared.write(buffer)
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


struct Rig {
    dir: TempDir,
    path: PathBuf,
    rules: Arc<ReloadEngine<RuleSet>>,
    ingest: Arc<ReloadEngine<IngestSettings>>,
    recorded: Recorded,
}


struct Gear {
    detector: Detector,
    output: Shared,
    fail: Arc<AtomicBool>,
}


fn recording() -> (Box<SharedAuditFn>, Recorded) {
    let recorded: Recorded = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&recorded);
    let log = genesis_log(io::sink());
    let audit: Box<SharedAuditFn> = Box::new(move |entry: NewEntry| {
        sink.lock().unwrap_or_else(PoisonError::into_inner).push(entry.clone());
        append(&log, entry)
    });
    (audit, recorded)
}


fn audited(recorded: &Recorded) -> String {
    format!("{:?}", recorded.lock().unwrap_or_else(PoisonError::into_inner))
}


fn wait_for(condition: impl Fn() -> bool) -> bool {
    (0..MAX_POLLS).any(|_| {
        let done = condition();
        if !done {
            thread::sleep(POLL);
        }
        done
    })
}


fn service_yaml(base: &Path, port: u16, with_exceptions: bool) -> String {
    let dir = base.display();
    let exceptions = if with_exceptions {
        format!("exceptions_file: {dir}/exceptions.yaml\n")
    } else {
        String::new()
    };
    format!(
        "audit_file: {dir}/audit.log\ncheckpoint_dir: {dir}/checkpoints\nalerts_file: {dir}/alerts.jsonl\nmapping_file: {dir}/mapping.yaml\nrule_files:\n  - {dir}/rules.yaml\n{exceptions}ingest:\n  nats_url: \"nats://127.0.0.1:{port}\"\n  nats_fetch_deadline_ms: 200\n  nats_request_timeout_ms: 5000\n  max_batch_messages: 1\n  retry_attempts: 1\n  nats_consumer: detection\n"
    )
}


fn write_files(rules: &[&str], exceptions: Option<&str>, port: u16) -> Result<(TempDir, PathBuf), TestError> {
    fs::create_dir_all(env!("CARGO_TARGET_TMPDIR"))?;
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let path = dir.path().join("detection.yaml");
    fs::write(dir.path().join("mapping.yaml"), MAPPING)?;
    fs::write(dir.path().join("rules.yaml"), rules.join("\n---\n"))?;
    if let Some(text) = exceptions {
        fs::write(dir.path().join("exceptions.yaml"), text)?;
    }
    fs::write(&path, service_yaml(dir.path(), port, exceptions.is_some()))?;
    Ok((dir, path))
}


/// The four files compose ships, with only their container paths moved to a scratch directory.
fn shipped_rig() -> Result<Rig, TestError> {
    fs::create_dir_all(env!("CARGO_TARGET_TMPDIR"))?;
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let base = dir.path().display().to_string();
    let service = SHIPPED_SERVICE
        .replace("/etc/ostyr", &base)
        .replace("/var/lib/ostyr-detection", &base)
        .replace("/run/ostyr-heartbeat", &base);
    let path = dir.path().join("detection.yaml");
    fs::write(&path, service)?;
    fs::write(dir.path().join("detection-mapping.yaml"), SHIPPED_MAPPING)?;
    fs::write(dir.path().join("detection-rules.yaml"), SHIPPED_RULES)?;
    fs::write(dir.path().join("detection-exceptions.yaml"), SHIPPED_EXCEPTIONS)?;
    open_rig(dir, path)
}


fn rig(rules: &[&str], exceptions: Option<&str>) -> Result<Rig, TestError> {
    let (dir, path) = write_files(rules, exceptions, 1)?;
    open_rig(dir, path)
}


fn open_rig(dir: TempDir, path: PathBuf) -> Result<Rig, TestError> {
    let (audit, recorded) = recording();
    let file = load_detection_file(&path)?;
    let engine = open_rules_engine(
        path.clone(),
        fixed_paths(&file),
        audit,
        reload_context(&path, MODULE, AUDIT_TENANT, "rules"),
    )?;
    let (ingest_audit, _ignored) = recording();
    let ingest = open_ingest(
        path.clone(),
        fixed_paths(&file),
        ingest_audit,
        reload_context(&path, MODULE, AUDIT_TENANT, "ingest"),
    )?;
    Ok(Rig {
        dir,
        path,
        rules: Arc::new(engine),
        ingest: Arc::new(ingest),
        recorded,
    })
}


fn exceptions_text(entries: &[(&str, &str)]) -> String {
    let body: String = entries
        .iter()
        .map(|(rule, host)| format!("  - rule: {rule}\n    match:\n      - field: host.name\n        value: {host}\n"))
        .collect();
    format!("exceptions:\n{body}")
}


fn event(id: &str, host: &str, second: usize) -> String {
    format!(
        r#"{{"@timestamp":"2026-11-10T10:00:{second:02}Z","ecs":{{"version":"8.11"}},"event":{{"id":"{id}","kind":"event","category":["process"]}},"process":{{"executable":"/usr/bin/whoami"}},"host":{{"name":"{host}"}}}}"#
    )
}


/// An exec event of the agent in a container, with the fields measured on the lab.
fn shell(id: &str, container: (&str, &str), executable: &str, user: &str) -> String {
    let (container_id, container_name) = container;
    let process_name = executable.rsplit('/').next().unwrap_or(executable);
    format!(
        r#"{{"@timestamp":"2026-12-23T10:00:00Z","container":{{"id":"{container_id}","name":"{container_name}","runtime":"docker"}},"ecs":{{"version":"8.11"}},"event":{{"id":"{id}","category":["process"],"dataset":"ostyr.exec","kind":"event","type":["start"]}},"host":{{"name":"h1"}},"process":{{"executable":"{executable}","name":"{process_name}","parent":{{"pid":10}},"pid":11,"real_group":{{"id":"{user}"}},"real_user":{{"id":"{user}"}}}}}}"#
    )
}


fn ids_alert(id: &str, host: &str, rule: &str) -> String {
    format!(
        r#"{{"@timestamp":"2026-12-23T10:00:00Z","ecs":{{"version":"8.11"}},"event":{{"id":"{id}","category":["network"],"dataset":"suricata.alert","kind":"event","type":["info"]}},"host":{{"name":"{host}"}},"rule":{{"name":"{rule}"}}}}"#
    )
}


/// The distinct dedupe keys of the records: what the store folds on.
fn fold_keys(records: &[AlertRecord]) -> Result<HashSet<String>, TestError> {
    records
        .iter()
        .map(|record| {
            let dedupe = record.dedupe.as_ref().ok_or("an alert of a shipped rule with a dedupe carries none")?;
            assert_eq!(dedupe.window_ms, SHIPPED_WINDOW_MS);
            Ok(dedupe.key.clone())
        })
        .collect()
}


fn alerts_of(events: &[String]) -> Result<(Vec<AlertRecord>, u64), TestError> {
    let rig = shipped_rig()?;
    let gear = gear(&rig);
    detect_batch(&gear.detector, "a", &documents(events))?;
    Ok((records_of(&gear.output)?, suppressed_counts(&gear.detector).values().sum()))
}


fn documents(payloads: &[String]) -> Vec<Document> {
    payloads
        .iter()
        .map(|payload| Document {
            payload: payload.as_bytes().to_vec(),
            timestamp: OffsetDateTime::UNIX_EPOCH,
            identity: None,
            agent_id: None,
        })
        .collect()
}


fn no_sleep(_delay: Duration) {}


fn gear(rig: &Rig) -> Gear {
    let output = Shared::default();
    let fail = Arc::new(AtomicBool::new(false));
    let writer = Flaky {
        fail: Arc::clone(&fail),
        shared: output.clone(),
    };
    let sync: AlertSyncFn = Box::new(|| Ok(()));
    let pair: (AlertWriter, AlertSyncFn) = (Box::new(writer), sync);
    let store = Arc::new(new_store(
        pair,
        Box::new(|| Err(io::Error::other("no rotation"))),
        HashSet::new(),
        false,
        usize::MAX,
    ));
    let policy = CommitPolicy {
        ingest: Arc::clone(&rig.ingest),
        progress: Arc::new(|| Ok(())),
        stop: Arc::new(|| true),
        sleep: no_sleep,
        max_attempts: 1,
        record: None,
    };
    let detector = new_detector(
        Arc::clone(&rig.rules),
        store,
        file_commit,
        (MAX_ALERTS_PER_BATCH, TENANTS),
        rig.dir.path().join("checkpoints"),
        policy,
        (Default::default(), LOSS_TIMING),
    );
    Gear { detector, output, fail }
}


fn records_of(output: &Shared) -> Result<Vec<AlertRecord>, TestError> {
    let bytes = output.0.lock().map_err(|_| "poisoned")?.clone();
    Ok(String::from_utf8_lossy(&bytes)
        .lines()
        .flat_map(serde_json::from_str::<AlertRecord>)
        .collect())
}


fn rule_ids(records: &[AlertRecord]) -> Vec<String> {
    let mut ids: Vec<String> = records.iter().map(|record| record.rule_id.clone()).collect();
    ids.sort();
    ids
}


fn captured_logs(action: impl FnOnce()) -> Result<String, TestError> {
    LazyLock::force(&ANCHOR);
    let captured = Shared::default();
    let writer = captured.clone();
    let dispatch = Dispatch::new(
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish(),
    );
    with_default(&dispatch, action);
    let bytes = captured.0.lock().map_err(|_| "poisoned")?.clone();
    Ok(String::from_utf8(bytes)?)
}


fn the_only_digest(rig: &Rig) -> Result<String, TestError> {
    let rules = current_config(&rig.rules);
    Ok(rules.exceptions.entries.first().ok_or("no exception loaded")?.digest.clone())
}


fn applied(outcome: ReloadOutcome) -> Result<Vec<String>, TestError> {
    match outcome {
        ReloadOutcome::Applied { keys } => Ok(keys),
        other => Err(format!("not applied: {other:?}").into()),
    }
}


fn refused(outcome: ReloadOutcome) -> Result<String, TestError> {
    match outcome {
        ReloadOutcome::Refused { reason } => Ok(reason),
        other => Err(format!("not refused: {other:?}").into()),
    }
}


fn replace_exceptions(rig: &Rig, text: &str) -> TestResult {
    fs::write(rig.dir.path().join("exceptions.yaml"), text)?;
    Ok(())
}


fn spec(key: &str, window_ms: i64) -> Option<DedupeSpec> {
    Some(DedupeSpec {
        key: key.to_owned(),
        window_ms,
    })
}


fn record_with(dedupe: Option<DedupeSpec>) -> AlertRecord {
    AlertRecord {
        id: "x".to_owned(),
        tenant: "a".to_owned(),
        rule_id: "r".to_owned(),
        rule_title: "R".to_owned(),
        level: Level::Medium,
        group: Default::default(),
        first_ms: 0,
        last_ms: 1,
        event_ids: vec!["e1".to_owned()],
        dedupe,
        agent_id: None,
        subject: Default::default(),
    }
}


#[test]
fn an_excepted_event_is_suppressed_and_counted_while_a_near_miss_and_another_rule_still_alert() -> TestResult {
    let rig = rig(&[WHOAMI, CONTAINS, SEEN, CONTAINS_SEEN], Some(&exceptions_text(&[("whoami", "h1")])))?;
    let gear = gear(&rig);
    detect_batch(&gear.detector, "a", &documents(&[event("e1", "h1", 0)]))?;
    assert_eq!(rule_ids(&records_of(&gear.output)?), ["contains-seen"]);
    detect_batch(
        &gear.detector,
        "a",
        &documents(&[event("e2", "H1", 1), event("e3", "h2", LOG_SECOND_BATCH)]),
    )?;
    let records = records_of(&gear.output)?;
    assert_eq!(
        rule_ids(&records),
        ["contains-seen", "contains-seen", "contains-seen", "whoami-seen", "whoami-seen"]
    );
    let counts = suppressed_counts(&gear.detector);
    assert_eq!(counts.get(&the_only_digest(&rig)?), Some(&1));
    assert_eq!(counts.len(), 1);
    Ok(())
}


#[test]
fn the_suppression_counts_sum_over_the_tenants_and_reach_one_info_line_per_change() -> TestResult {
    let rig = rig(&[WHOAMI, SEEN], Some(&exceptions_text(&[("whoami", "h1")])))?;
    let gear = gear(&rig);
    let logs = captured_logs(|| {
        let first = detect_batch(&gear.detector, "a", &documents(&[event("e1", "h1", 0)]));
        let second = detect_batch(&gear.detector, "b", &documents(&[event("e2", "h1", 1)]));
        let quiet = detect_batch(&gear.detector, "a", &documents(&[event("e3", "h9", LOG_SECOND_BATCH)]));
        assert!(first.is_ok() && second.is_ok() && quiet.is_ok());
    })?;
    let digest = the_only_digest(&rig)?;
    assert_eq!(suppressed_counts(&gear.detector).get(&digest), Some(&(LOG_SECOND_BATCH as u64)));
    assert_eq!(logs.matches("events suppressed by exceptions").count(), LOG_SECOND_BATCH);
    assert!(logs.contains("total=1") && logs.contains("total=2"), "{logs}");
    assert_eq!(logs.matches("exception suppression count").count(), 1, "{logs}");
    assert!(logs.contains(&digest));
    assert!(!logs.contains("h1"), "{logs}");
    Ok(())
}


#[test]
fn a_failed_batch_and_its_redelivery_count_a_suppression_once() -> TestResult {
    let rig = rig(&[WHOAMI, SEEN], Some(&exceptions_text(&[("whoami", "h1")])))?;
    let gear = gear(&rig);
    let batch = documents(&[event("e1", "h1", 0)]);
    gear.fail.store(true, Ordering::SeqCst);
    let first = detect_batch(&gear.detector, "a", &batch);
    assert!(first.is_ok(), "no alert is written, so the batch commits");
    assert_eq!(suppressed_counts(&gear.detector).values().sum::<u64>(), 1);
    let both = documents(&[event("e1", "h1", 0), event("e2", "h2", 1)]);
    assert!(detect_batch(&gear.detector, "b", &both).is_err());
    assert_eq!(suppressed_counts(&gear.detector).values().sum::<u64>(), 1);
    gear.fail.store(false, Ordering::SeqCst);
    detect_batch(&gear.detector, "b", &both)?;
    assert_eq!(suppressed_counts(&gear.detector).values().sum::<u64>(), LOG_SECOND_BATCH as u64);
    Ok(())
}


#[test]
fn the_report_is_due_once_and_then_after_a_full_period() -> TestResult {
    let start = Instant::now();
    assert!(report_due(None, start, PERIOD));
    assert!(!report_due(Some(start), start + PERIOD - Duration::from_secs(1), PERIOD));
    assert!(report_due(Some(start), start + PERIOD, PERIOD));
    assert!(!report_due(Some(start + PERIOD), start, PERIOD));
    Ok(())
}


#[test]
fn an_unchanged_total_logs_nothing() -> TestResult {
    let rig = rig(&[WHOAMI, SEEN], Some(&exceptions_text(&[("whoami", "h1")])))?;
    let gear = gear(&rig);
    let logs = captured_logs(|| report_suppressed(&gear.detector))?;
    assert!(logs.is_empty(), "{logs}");
    Ok(())
}


#[test]
fn the_exceptions_swap_with_the_rules_and_an_invalid_file_keeps_the_old_set_audited() -> TestResult {
    let rig = rig(&[WHOAMI, SEEN], Some(&exceptions_text(&[("whoami", "h1")])))?;
    let digest = the_only_digest(&rig)?;
    let entries = format!("{}\n", exceptions_text(&[("whoami", "h1")]));
    let too_many: String = format!(
        "exceptions:\n{}",
        (0..MANY_ENTRIES)
            .map(|number| format!("  - rule: whoami\n    match:\n      - field: host.name\n        value: h{number}\n"))
            .collect::<String>()
    );
    let refusals = [
        (
            "tag",
            "exceptions: !!seq\n  - rule: whoami\n    match:\n      - field: host.name\n        value: h1\n".to_owned(),
        ),
        (
            "anchor",
            "exceptions:\n  - &a\n    rule: whoami\n    match:\n      - field: host.name\n        value: h1\n".to_owned(),
        ),
        ("too many", too_many),
        ("wrong rule", exceptions_text(&[("whoami-typo", "h1")])),
        ("not a file", entries.replace("exceptions", "other")),
    ];
    refusals.iter().try_for_each(|(name, text)| -> TestResult {
        replace_exceptions(&rig, text)?;
        let reason = refused(reload(&rig.rules))?;
        assert!(!reason.is_empty(), "{name}");
        let kept = current_config(&rig.rules);
        assert_eq!(kept.exceptions.entries.len(), 1, "{name}");
        assert_eq!(
            kept.exceptions.entries.first().map(|entry| entry.digest.as_str()),
            Some(digest.as_str()),
            "{name}"
        );
        Ok(())
    })?;
    let trail = audited(&rig.recorded);
    assert!(trail.contains("exceptions.yaml"), "{trail}");
    assert_eq!(rig.recorded.lock().unwrap_or_else(PoisonError::into_inner).len(), refusals.len());
    replace_exceptions(&rig, &exceptions_text(&[("whoami", "h2")]))?;
    let keys = applied(reload(&rig.rules))?;
    assert!(keys.contains(&format!("exception.{digest}")), "{keys:?}");
    assert!(
        keys.iter()
            .any(|key| key.starts_with("exception.") && *key != format!("exception.{digest}")),
        "{keys:?}"
    );
    assert_ne!(the_only_digest(&rig)?, digest);
    Ok(())
}


#[test]
fn renaming_a_rule_and_its_exception_in_one_commit_is_one_swap_and_half_of_it_is_refused() -> TestResult {
    let rig = rig(&[WHOAMI, SEEN], Some(&exceptions_text(&[("whoami", "h1")])))?;
    fs::write(rig.dir.path().join("rules.yaml"), [RENAMED, SEEN_ON_RENAMED].join("\n---\n"))?;
    let half = refused(reload(&rig.rules))?;
    assert!(half.contains("exceptions_file") || half.contains("exceptions"), "{half}");
    assert_eq!(
        current_config(&rig.rules).bases.first().and_then(|base| base.id.clone()).as_deref(),
        Some("whoami")
    );
    replace_exceptions(&rig, &exceptions_text(&[("whoami-renamed", "h1")]))?;
    let keys = applied(reload(&rig.rules))?;
    assert!(keys.iter().any(|key| key.starts_with("exception.")), "{keys:?}");
    let swapped = current_config(&rig.rules);
    assert_eq!(swapped.bases.first().and_then(|base| base.id.clone()).as_deref(), Some("whoami-renamed"));
    assert_eq!(swapped.exceptions.entries.len(), 1);
    Ok(())
}


#[test]
fn removing_the_setting_swaps_to_the_empty_set_and_a_missing_file_is_refused() -> TestResult {
    let rig = rig(&[WHOAMI, SEEN], Some(&exceptions_text(&[("whoami", "h1")])))?;
    fs::remove_file(rig.dir.path().join("exceptions.yaml"))?;
    let reason = refused(reload(&rig.rules))?;
    assert!(reason.contains("exceptions_file") || reason.contains("exceptions.yaml"), "{reason}");
    assert_eq!(current_config(&rig.rules).exceptions.entries.len(), 1);
    fs::write(&rig.path, service_yaml(rig.dir.path(), 1, false))?;
    let keys = applied(reload(&rig.rules))?;
    assert!(keys.iter().any(|key| key.starts_with("exception.")), "{keys:?}");
    assert!(current_config(&rig.rules).exceptions.entries.is_empty());
    assert!(!current_config(&rig.rules).evidence.contains_key(EXCEPTIONS_FILE_KEY));
    Ok(())
}


#[test]
fn an_exception_on_a_retro_rule_is_refused_at_start_and_at_reload() -> TestResult {
    let (dir, path) = write_files(&[RETRO_WHOAMI, SEEN], Some(&exceptions_text(&[("whoami", "h1")])), 1)?;
    let file = load_detection_file(&path)?;
    let (audit, _recorded) = recording();
    let opened = open_rules_engine(
        path.clone(),
        fixed_paths(&file),
        audit,
        reload_context(&path, MODULE, AUDIT_TENANT, "rules"),
    );
    let error = opened.err().ok_or("the exception on a retro rule was accepted")?;
    assert!(error.to_string().contains("exceptions do not apply to retro rules"), "{error}");
    drop(dir);
    let rig = rig(&[WHOAMI, SEEN], Some(&exceptions_text(&[("whoami", "h1")])))?;
    fs::write(rig.dir.path().join("rules.yaml"), [RETRO_WHOAMI, SEEN].join("\n---\n"))?;
    let reason = refused(reload(&rig.rules))?;
    assert!(reason.contains("retro"), "{reason}");
    assert_eq!(current_config(&rig.rules).exceptions.entries.len(), 1);
    Ok(())
}


#[test]
fn a_symlinked_exceptions_file_is_refused_by_the_trusted_reader() -> TestResult {
    let rig = rig(&[WHOAMI, SEEN], Some(&exceptions_text(&[("whoami", "h1")])))?;
    let real = rig.dir.path().join("real.yaml");
    fs::write(&real, exceptions_text(&[("whoami", "h2")]))?;
    let link = rig.dir.path().join("exceptions.yaml");
    fs::remove_file(&link)?;
    std::os::unix::fs::symlink(&real, &link)?;
    let reason = refused(reload(&rig.rules))?;
    assert!(reason.contains("symlink"), "{reason}");
    assert_eq!(current_config(&rig.rules).exceptions.entries.len(), 1);
    Ok(())
}


#[test]
fn the_helpers_attach_check_and_read_what_the_loader_uses() -> TestResult {
    let rig = rig(&[WHOAMI, SEEN], Some(&exceptions_text(&[("whoami", "h1")])))?;
    let rules = RuleSet::clone(&current_config(&rig.rules));
    let path = rig.dir.path().join("exceptions.yaml");
    let read = read_exceptions_file(&path, &rules)?;
    assert_eq!(read.entries.len(), 1);
    assert!(check_exceptions_apply(&rules, &read).is_ok());
    let plain = attach_exceptions(rules.clone(), None)?;
    assert_eq!(plain.exceptions.entries.len(), 1);
    let attached = attach_exceptions(
        RuleSet {
            exceptions: Default::default(),
            ..rules
        },
        Some(&path),
    )?;
    assert_eq!(attached.exceptions.entries.len(), 1);
    assert_eq!(attached.evidence.get(EXCEPTIONS_FILE_KEY), Some(&path.display().to_string()));
    let file = load_detection_file(&rig.path)?;
    assert!(heartbeat_others(&file).contains(&path.as_path()));
    Ok(())
}


#[test]
fn the_exceptions_file_is_watched_with_the_rules_and_its_replacement_reloads() -> TestResult {
    let rig = rig(&[WHOAMI, SEEN], Some(&exceptions_text(&[("whoami", "h1")])))?;
    let file = load_detection_file(&rig.path)?;
    let source = RuleSource::Files {
        mapping_file: rig.dir.path().join("mapping.yaml"),
        rule_files: vec![rig.dir.path().join("rules.yaml")],
    };
    let exceptions = rig.dir.path().join("exceptions.yaml");
    let guards = watch_source(&rig.rules, (&source, &rig.path, file.exceptions_file.as_deref()), true)?;
    let before = the_only_digest(&rig)?;
    let replacement = exceptions_text(&[("whoami", "h3")]);
    let polls = Cell::new(0usize);
    let seen = wait_for(|| {
        let attempt = polls.get();
        polls.set(attempt + 1);
        let written = !attempt.is_multiple_of(REWRITE_EVERY) || replace_exceptions(&rig, &replacement).is_ok();
        written && the_only_digest(&rig).is_ok_and(|digest| digest != before)
    });
    guards.into_iter().for_each(stop_watcher);
    assert!(seen, "the replacement never reloaded: {}", audited(&rig.recorded));
    assert!(exceptions.exists());
    Ok(())
}


#[test]
fn a_rule_with_a_dedupe_hands_its_key_to_the_sink_and_two_hosts_never_share_a_key() -> TestResult {
    let rig = rig(&[WHOAMI, SEEN], None)?;
    let gear = gear(&rig);
    detect_batch(
        &gear.detector,
        "a",
        &documents(&[event("e1", "h1", 0), event("e2", "h2", 1), event("e3", "h1", LOG_SECOND_BATCH)]),
    )?;
    let records = records_of(&gear.output)?;
    assert_eq!(records.len(), TENANTS);
    let keys: Vec<(String, String)> = records
        .iter()
        .map(|record| -> Result<(String, String), TestError> {
            let dedupe = record.dedupe.as_ref().ok_or("an alert of a rule with dedupe carries none")?;
            assert_eq!((dedupe.key.len(), dedupe.window_ms), (DIGEST_LENGTH, WINDOW_MS));
            assert_eq!(WINDOW_SECONDS * MILLIS, dedupe.window_ms);
            Ok((
                record.group.get("host.name").cloned().ok_or("an alert without its host")?,
                dedupe.key.clone(),
            ))
        })
        .collect::<Result<_, _>>()?;
    let key_of = |host: &str| {
        keys.iter()
            .filter(|(name, _)| name == host)
            .map(|(_, key)| key.clone())
            .collect::<HashSet<String>>()
    };
    assert_eq!(key_of("h1").len(), 1);
    assert_eq!(key_of("h2").len(), 1);
    assert!(key_of("h1").is_disjoint(&key_of("h2")));
    Ok(())
}


#[test]
fn a_rule_without_a_dedupe_writes_no_field_and_an_old_line_still_reads() -> TestResult {
    let plain = serde_json::to_string(&record_with(None))?;
    assert!(!plain.contains("dedupe"), "{plain}");
    let marked = serde_json::to_string(&record_with(spec(&"a".repeat(DIGEST_LENGTH), WINDOW_MS)))?;
    assert!(marked.contains("\"dedupe\""), "{marked}");
    let old: AlertRecord = serde_json::from_str(&plain)?;
    assert_eq!(old.dedupe, None);
    let round: AlertRecord = serde_json::from_str(&marked)?;
    assert_eq!(round.dedupe.map(|found| found.window_ms), Some(WINDOW_MS));
    Ok(())
}


#[test]
fn the_dedupe_a_store_would_refuse_is_dropped_for_that_record_only() -> TestResult {
    let good = record_with(spec(&"a".repeat(DIGEST_LENGTH), WINDOW_MS));
    assert_eq!(dedupe_input(&good).map(|input| input.window_ms), Some(WINDOW_MS));
    assert!(dedupe_input(&record_with(None)).is_none());
    assert!(dedupe_input(&record_with(spec("short", WINDOW_MS))).is_none());
    assert!(dedupe_input(&record_with(spec(&"A".repeat(DIGEST_LENGTH), WINDOW_MS))).is_none());
    assert!(dedupe_input(&record_with(spec(&"a".repeat(DIGEST_LENGTH), 1))).is_none());
    assert!(dedupe_input(&record_with(spec(&"a".repeat(DIGEST_LENGTH), WINDOW_MS * MILLIS))).is_none());
    Ok(())
}


#[test]
fn the_folded_and_uncapped_counts_are_logged_with_counts_only() -> TestResult {
    let both = captured_logs(|| {
        report_dedupe(&DedupeReport {
            inserted: 1,
            folded: FOLDED,
            uncapped: UNCAPPED,
            agent_refused: 0,
        })
    })?;
    assert!(
        both.contains(&format!("folded={FOLDED}")) && both.contains(&format!("uncapped={UNCAPPED}")),
        "{both}"
    );
    let none = captured_logs(|| {
        report_dedupe(&DedupeReport {
            inserted: 1,
            folded: 0,
            uncapped: 0,
            agent_refused: 0,
        })
    })?;
    assert!(none.is_empty(), "{none}");
    let folded_only = captured_logs(|| {
        report_dedupe(&DedupeReport {
            inserted: 0,
            folded: 1,
            uncapped: 0,
            agent_refused: 0,
        })
    })?;
    assert!(folded_only.contains("folded=1") && !folded_only.contains("uncapped"), "{folded_only}");
    let uncapped_only = captured_logs(|| {
        report_dedupe(&DedupeReport {
            inserted: 0,
            folded: 0,
            uncapped: 1,
            agent_refused: 0,
        })
    })?;
    assert!(
        uncapped_only.contains(" WARN ") && uncapped_only.contains("uncapped=1") && !uncapped_only.contains("folded"),
        "{uncapped_only}"
    );
    Ok(())
}


#[test]
fn a_refused_agent_id_is_logged_as_a_count_only() -> TestResult {
    let logs = captured_logs(|| {
        report_dedupe(&DedupeReport {
            agent_refused: 1,
            ..DedupeReport::default()
        })
    })?;
    assert!(
        logs.contains(" WARN ") && logs.contains("agent_refused=1") && !logs.contains("folded") && !logs.contains("uncapped"),
        "{logs}"
    );
    Ok(())
}


#[test]
fn two_reports_are_added_count_by_count() -> TestResult {
    let first = DedupeReport {
        inserted: 1,
        folded: FOLDED,
        uncapped: UNCAPPED,
        agent_refused: REFUSED,
    };
    let sum = add_reports(&first, &first);
    assert_eq!(
        (sum.inserted, sum.folded, sum.uncapped, sum.agent_refused),
        (1 + 1, FOLDED + FOLDED, UNCAPPED + UNCAPPED, REFUSED + REFUSED)
    );
    Ok(())
}


#[test]
fn the_store_dedupe_refusals_are_permanent() -> TestResult {
    assert!(is_permanent(&SinkError::Store(StoreError::BadDedupeKey)));
    assert!(is_permanent(&SinkError::Store(StoreError::BadDedupeWindow {
        min_ms: 1,
        max_ms: LOG_SECOND_BATCH as i64
    })));
    assert!(!is_permanent(&SinkError::Store(StoreError::Busy)));
    Ok(())
}


#[test]
fn a_file_sink_batch_is_never_screened_for_dedupe() -> TestResult {
    let rig = rig(&[WHOAMI, SEEN], None)?;
    let gear = gear(&rig);
    let bad = record_with(spec("short", 1));
    assert!(commit_in_place(&gear.detector, "a", std::slice::from_ref(&bad)).is_ok());
    assert!(gear.detector.permanent.lock().map_err(|_| "poisoned")?.is_empty());
    assert!(matches!(gear.detector.store.as_ref(), AlertStore::File(_)));
    Ok(())
}


#[test]
fn more_than_one_insert_of_deduped_alerts_sums_the_reports_and_logs_them() -> TestResult {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let exec = |_scope: TenantScope, _sql: &'static str, _params: Vec<String>| -> RowFuture<'static> {
        Box::pin(async { Ok(vec![vec!["1".to_owned(), "2".to_owned(), "3".to_owned()]]) })
    };
    let batch: Vec<AlertRecord> = (0..OVER_INSERT)
        .map(|number| AlertRecord {
            id: format!("id{number}"),
            event_ids: vec![format!("e{number}")],
            ..record_with(None)
        })
        .collect();
    let stored = Mutex::new(0);
    let logs = captured_logs(|| {
        *stored.lock().unwrap_or_else(PoisonError::into_inner) = commit_with(&runtime, &exec, "a", &batch, 1).unwrap_or(usize::MAX);
    })?;
    assert_eq!(*stored.lock().map_err(|_| "poisoned")?, LOG_SECOND_BATCH);
    assert!(logs.contains("folded=4"), "{logs}");
    assert!(logs.contains("uncapped=6"), "{logs}");
    Ok(())
}


#[test]
fn a_checkpoint_written_before_the_suppression_counts_loads_and_counts_from_zero() -> TestResult {
    let rig = rig(&[WHOAMI, SEEN], Some(&exceptions_text(&[("whoami", "h1")])))?;
    let checkpoints = rig.dir.path().join("checkpoints");
    fs::create_dir_all(&checkpoints)?;
    let file = checkpoints.join("a.json");
    save_checkpoint(&file, &stream_correlation::window::State::default())?;
    let mut old: serde_json::Value = serde_json::from_str(&fs::read_to_string(&file)?)?;
    let removed = old
        .pointer_mut("/state")
        .and_then(serde_json::Value::as_object_mut)
        .and_then(|state| state.remove("suppressed"));
    assert!(removed.is_some(), "{old}");
    fs::write(&file, serde_json::to_string(&old)?)?;
    let gear = gear(&rig);
    detect_batch(&gear.detector, "a", &documents(&[event("e1", "h1", 0)]))?;
    assert_eq!(suppressed_counts(&gear.detector).values().sum::<u64>(), 1);
    Ok(())
}


#[test]
fn a_batch_reads_the_rules_snapshot_once() -> TestResult {
    let text = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src").join("detect.rs"))?;
    let body = text
        .split("pub fn collect_alerts")
        .nth(1)
        .and_then(|rest| rest.split("\n}\n").next())
        .ok_or("no collect_alerts")?;
    assert_eq!(body.matches("current_config(&engine.rules)").count(), 1);
    assert!(!body.contains("process_event("));
    Ok(())
}


#[test]
fn shipped_five_shells_of_one_container_share_one_fold_key_and_another_container_or_host_has_its_own() -> TestResult {
    let first: Vec<String> = (0..SHELLS)
        .map(|number| shell(&format!("e{number}"), ("aaaaaaaaaaaa", "web"), "/bin/sh", ROOT_USER))
        .collect();
    let (records, suppressed) = alerts_of(&first)?;
    assert_eq!((records.len(), suppressed), (SHELLS, 0));
    assert!(records.iter().all(|record| record.rule_id == "container-shell-seen"));
    let one = fold_keys(&records)?;
    assert_eq!(one.len(), 1);
    let other_host = shell("e8", ("aaaaaaaaaaaa", "web"), "/bin/sh", ROOT_USER).replace("\"h1\"", "\"h2\"");
    let (others, _) = alerts_of(&[shell("e9", ("bbbbbbbbbbbb", "web"), "/bin/sh", ROOT_USER), other_host])?;
    let apart = fold_keys(&others)?;
    assert_eq!(apart.len(), LOG_SECOND_BATCH);
    assert!(apart.is_disjoint(&one));
    Ok(())
}


#[test]
fn shipped_exceptions_silence_the_postgres_healthcheck_and_count_it() -> TestResult {
    let (records, suppressed) = alerts_of(&[shell("e1", ("aaaaaaaaaaaa", POSTGRES), "/bin/sh", ROOT_USER)])?;
    assert_eq!((rule_ids(&records), suppressed), (Vec::new(), 1));
    Ok(())
}


#[test]
fn shipped_exceptions_silence_the_clickhouse_healthcheck_and_count_it() -> TestResult {
    let (records, suppressed) = alerts_of(&[shell("e1", ("cccccccccccc", CLICKHOUSE), "/bin/sh", CLICKHOUSE_USER)])?;
    assert_eq!((rule_ids(&records), suppressed), (Vec::new(), 1));
    Ok(())
}


#[test]
fn shipped_exceptions_miss_by_one_field_and_the_shell_alerts() -> TestResult {
    let nameless = shell("e1", ("aaaaaaaaaaaa", POSTGRES), "/bin/sh", ROOT_USER).replace("\"name\":\"ostyr-postgres-1\",", "");
    let near_misses = [
        (
            "a program started by the postgres server",
            shell("e1", ("aaaaaaaaaaaa", POSTGRES), "/bin/sh", POSTGRES_USER),
        ),
        ("bash in postgres", shell("e1", ("aaaaaaaaaaaa", POSTGRES), "/bin/bash", ROOT_USER)),
        (
            "another container",
            shell("e1", ("aaaaaaaaaaaa", "ostyr-postgres-2"), "/bin/sh", ROOT_USER),
        ),
        ("no container name", nameless),
        ("root in clickhouse", shell("e1", ("cccccccccccc", CLICKHOUSE), "/bin/sh", ROOT_USER)),
        (
            "bash in clickhouse",
            shell("e1", ("cccccccccccc", CLICKHOUSE), "/bin/bash", CLICKHOUSE_USER),
        ),
        (
            "the clickhouse user elsewhere",
            shell("e1", ("cccccccccccc", "web"), "/bin/sh", CLICKHOUSE_USER),
        ),
    ];
    near_misses.iter().try_for_each(|(name, event)| -> TestResult {
        let (records, suppressed) = alerts_of(std::slice::from_ref(event))?;
        assert_eq!((rule_ids(&records), suppressed), (vec!["container-shell-seen".to_owned()], 0), "{name}");
        Ok(())
    })
}


#[test]
fn shipped_exceptions_never_silence_an_escape_tool_in_an_excepted_container() -> TestResult {
    let same_fields = shell("e4", ("aaaaaaaaaaaa", POSTGRES), "/bin/sh", ROOT_USER).replace("\"name\":\"sh\"", "\"name\":\"nsenter\"");
    let (records, suppressed) = alerts_of(&[
        shell("e1", ("aaaaaaaaaaaa", POSTGRES), "/usr/bin/nsenter", ROOT_USER),
        shell("e2", ("cccccccccccc", CLICKHOUSE), "/usr/bin/apt-get", CLICKHOUSE_USER),
        shell("e3", ("cccccccccccc", CLICKHOUSE), "/tmp/sh", CLICKHOUSE_USER),
        same_fields,
    ])?;
    assert_eq!(
        (rule_ids(&records), suppressed),
        (
            [
                "container-escape-tool-seen",
                "container-escape-tool-seen",
                "container-escape-tool-seen",
                "container-shell-seen",
                "tmp-process-seen",
            ]
            .map(str::to_owned)
            .to_vec(),
            0
        )
    );
    Ok(())
}


#[test]
fn shipped_ids_alerts_fold_by_host_and_rule_name() -> TestResult {
    let (same, _) = alerts_of(&[ids_alert("e1", "h1", "ET SCAN"), ids_alert("e2", "h1", "ET SCAN")])?;
    assert_eq!((same.len(), fold_keys(&same)?.len()), (LOG_SECOND_BATCH, 1));
    let (apart, _) = alerts_of(&[
        ids_alert("e1", "h1", "ET SCAN"),
        ids_alert("e2", "h2", "ET SCAN"),
        ids_alert("e3", "h1", "ET EXPLOIT"),
    ])?;
    assert_eq!((apart.len(), fold_keys(&apart)?.len()), (TENANTS, TENANTS));
    Ok(())
}


#[test]
fn shipped_dedupes_are_the_two_named_ones_only() -> TestResult {
    let rig = shipped_rig()?;
    let rules = current_config(&rig.rules);
    let deduped: Vec<(&str, &[String], i64)> = rules
        .correlations
        .iter()
        .filter_map(|rule| {
            rule.dedupe
                .as_ref()
                .map(|dedupe| (rule.id.as_str(), dedupe.key.as_slice(), dedupe.window_ms))
        })
        .collect();
    let ids_key = ["host.name", "rule.name"].map(str::to_owned);
    let shell_key = ["host.name", "container.id"].map(str::to_owned);
    assert_eq!(
        deduped,
        [
            ("ids-alert-seen", ids_key.as_slice(), SHIPPED_WINDOW_MS),
            ("container-shell-seen", shell_key.as_slice(), SHIPPED_WINDOW_MS)
        ]
    );
    assert_eq!(rules.exceptions.entries.len(), LOG_SECOND_BATCH);
    Ok(())
}


fn exception_keys(rig: &Rig) -> Vec<String> {
    current_config(&rig.rules)
        .exceptions
        .entries
        .iter()
        .map(|entry| format!("{EXCEPTION_KEY_PREFIX}{}", entry.digest))
        .collect()
}


fn edit_shipped(rig: &Rig, name: &str, text: &str, from: &str, to: &str) -> TestResult {
    let edited = text.replace(from, to);
    assert_ne!(edited, text);
    fs::write(rig.dir.path().join(name), edited)?;
    Ok(())
}


fn edit_shipped_mapping(rig: &Rig) -> TestResult {
    edit_shipped(
        rig,
        "detection-mapping.yaml",
        SHIPPED_MAPPING,
        "Dataset: event.dataset",
        "Dataset: event.module",
    )
}


fn edit_shipped_exceptions(rig: &Rig) -> TestResult {
    edit_shipped(rig, "detection-exceptions.yaml", SHIPPED_EXCEPTIONS, "\"101\"", "\"102\"")
}


/// The keys an edit of the exceptions file must name (the entry that left and the one that came), read from a second rig.
fn expected_exception_changes() -> Result<Vec<String>, TestError> {
    let other = shipped_rig()?;
    let before = exception_keys(&other);
    edit_shipped_exceptions(&other)?;
    applied(reload(&other.rules))?;
    let after = exception_keys(&other);
    let removed = before.iter().filter(|key| !after.contains(key));
    let added = after.iter().filter(|key| !before.contains(key));
    let changed: Vec<String> = removed.chain(added).cloned().collect();
    assert_eq!(changed.len(), LOG_SECOND_BATCH);
    Ok(changed)
}


fn sorted(mut keys: Vec<String>) -> Vec<String> {
    keys.sort();
    keys
}


/// The reload names exactly the expected keys, in its outcome and in one audit record, and the evidence still holds the mapping, the file and every entry.
fn assert_shipped_swap(rig: &Rig, expected: &[String]) -> TestResult {
    assert_eq!(sorted(applied(reload(&rig.rules))?), sorted(expected.to_vec()));
    let trail = audited(&rig.recorded);
    assert_eq!(rig.recorded.lock().unwrap_or_else(PoisonError::into_inner).len(), 1, "{trail}");
    assert!(expected.iter().all(|key| trail.contains(key)), "{trail}");
    let evidence = current_config(&rig.rules).evidence.clone();
    assert!(evidence.contains_key(SHIPPED_MAPPING_KEY), "{evidence:?}");
    assert!(evidence.contains_key(EXCEPTIONS_FILE_KEY), "{evidence:?}");
    assert_eq!(exception_keys(rig).len(), LOG_SECOND_BATCH);
    assert!(exception_keys(rig).iter().all(|key| evidence.contains_key(key)), "{evidence:?}");
    Ok(())
}


#[test]
fn shipped_mapping_edited_alone_is_applied_beside_the_exceptions() -> TestResult {
    let rig = shipped_rig()?;
    let before = exception_keys(&rig);
    edit_shipped_mapping(&rig)?;
    assert_shipped_swap(&rig, &[SHIPPED_MAPPING_KEY.to_owned()])?;
    assert_eq!(exception_keys(&rig), before);
    Ok(())
}


#[test]
fn shipped_exceptions_edited_alone_are_applied_and_named_beside_the_mapping() -> TestResult {
    let rig = shipped_rig()?;
    let mapping = current_config(&rig.rules).evidence.get(SHIPPED_MAPPING_KEY).cloned();
    let expected = expected_exception_changes()?;
    edit_shipped_exceptions(&rig)?;
    assert_shipped_swap(&rig, &expected)?;
    assert_eq!(current_config(&rig.rules).evidence.get(SHIPPED_MAPPING_KEY).cloned(), mapping);
    Ok(())
}


#[test]
fn shipped_mapping_and_exceptions_edited_together_are_one_swap_naming_each() -> TestResult {
    let rig = shipped_rig()?;
    let mut expected = expected_exception_changes()?;
    expected.push(SHIPPED_MAPPING_KEY.to_owned());
    edit_shipped_mapping(&rig)?;
    edit_shipped_exceptions(&rig)?;
    assert_shipped_swap(&rig, &expected)?;
    Ok(())
}
