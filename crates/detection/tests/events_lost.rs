//! The alert of the events that detection never read, through the loop the service runs, with injected clocks and an injected store.

#[path = "events_lost/types.rs"]
mod types;


use core_audit::log::{append, genesis_log};
use core_audit::model::NewEntry;
use core_config::reload::{reload, ReloadContext, ReloadEngine, ReloadOutcome};
use core_config::types::SharedAuditFn;
use core_pg::scope::tenant_scope;
use detection::detect::{checkpoint_path, detect_batch, new_detector};
use detection::error::{DetectionError, SinkError};
use detection::events_lost::{loss_record, tell_lost_events, EVENTS_LOST_RULE, LOSS_ALERT_GROWTH, LOSS_ALERT_HOLD_SECONDS, LOSS_TIMING};
use detection::model::{AlertRecord, AlertStore, CommitPolicy, Detector, LossTiming, LOSS_REPORT_SECONDS, MAX_ALERTS_PER_BATCH};
use detection::pg::{alert_of, check_record};
use detection::run::{detection_pipeline, run_detection};
use detection::settings::{fixed_paths, load_detection_file, open_ingest, open_rules_engine};
use detection::store::{file_commit, new_store};
use siem_ingest::losses::count_hole;
use siem_ingest::model::{Document, PullCounts, Wiring};
use siem_ingest::settings::IngestSettings;
use std::collections::HashSet;
use std::error::Error;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};
use stream_correlation::level::Level;
use stream_correlation::ruleset::RuleSet;
use tempfile::{tempdir, TempDir};
use time::OffsetDateTime;
use tracing::dispatcher::with_default;
use tracing::Dispatch;
use types::{Act, Step, TestResult};


const HOLD: u64 = 300;


const HOUR: u64 = 3600;


const RETRY: u64 = 60;


const TRIES: u32 = 200;


const TENANTS: usize = 4;


const FIFTY: u64 = 50;


const TEN: u64 = 10;


const NINETY_NINE: u64 = 99;


const HUNDRED: u64 = 100;


const SEVEN: u64 = 7;


const PIECES: u64 = 218;


const PIECE: u64 = 402;


const LAST_PIECE: u64 = 97;


const TWO: usize = 2;


const NOON_MS: i64 = 1_798_200_000_000;


const EVENING_MS: i64 = 1_798_221_600_000;


const MAPPING: &str = include_str!("../../sigma-sql/mappings/ecs.yaml");


const WHOAMI: &str = "title: Whoami\nid: whoami\nlogsource:\n  category: process_creation\ndetection:\n  selection:\n    Image|endswith: /whoami\n  condition: selection\n";


static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(tracing_subscriber::fmt().with_writer(io::sink).finish()));


fn noon() -> OffsetDateTime {
    OffsetDateTime::UNIX_EPOCH + time::Duration::milliseconds(NOON_MS)
}


fn evening() -> OffsetDateTime {
    OffsetDateTime::UNIX_EPOCH + time::Duration::milliseconds(EVENING_MS)
}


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


/// What the store does with each write: it keeps every try, whether the checkpoint existed then, and fails while `down`, `slow` seconds later.
#[derive(Clone, Default)]
struct Store {
    kept: Shared,
    tried: Shared,
    saved: Arc<Mutex<Vec<bool>>>,
    checkpoint: PathBuf,
    down: Arc<AtomicBool>,
    slow: Arc<AtomicU64>,
    seconds: Arc<AtomicU64>,
}


impl Write for Store {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.tried.write_all(buffer)?;
        self.saved
            .lock()
            .map_err(|_| io::Error::other("poisoned"))?
            .push(self.checkpoint.exists());
        self.seconds.fetch_add(self.slow.load(Ordering::SeqCst), Ordering::SeqCst);
        if self.down.load(Ordering::SeqCst) {
            Err(io::Error::other("store down"))
        } else {
            self.kept.write(buffer)
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


struct Rig {
    dir: TempDir,
    ingest: Arc<ReloadEngine<IngestSettings>>,
    detector: Detector,
    store: Store,
}


fn audit() -> Box<SharedAuditFn> {
    let log = genesis_log(io::sink());
    Box::new(move |entry: NewEntry| append(&log, entry))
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


fn correlation(id: &str) -> String {
    format!(
        "{WHOAMI}---\ntitle: Seen\nid: {id}\ncorrelation:\n  type: event_count\n  rules:\n    - whoami\n  timespan: 5m\n  condition:\n    gte: 5\n"
    )
}


fn write_files(dir: &Path, rule: &str) -> Result<PathBuf, io::Error> {
    let base = dir.display();
    let path = dir.join("detection.yaml");
    fs::write(dir.join("mapping.yaml"), MAPPING)?;
    fs::write(dir.join("rules.yaml"), correlation(rule))?;
    fs::write(
        &path,
        format!("audit_file: {base}/audit.log\ncheckpoint_dir: {base}/checkpoints\nalerts_file: {base}/alerts.jsonl\nmapping_file: {base}/mapping.yaml\nrule_files:\n  - {base}/rules.yaml\ningest:\n  nats_consumer: detection\n"),
    )?;
    Ok(path)
}


fn open_rules(path: &Path) -> Result<ReloadEngine<RuleSet>, DetectionError> {
    open_rules_engine(path.to_path_buf(), fixed_paths(&load_detection_file(path)?), audit(), context(path))
}


fn no_sleep(_delay: Duration) {}


/// The clocks stand still: the monotonic one shows `store.seconds`, the other noon.
fn rig() -> Result<Rig, Box<dyn Error + Send + Sync>> {
    let dir = tempdir()?;
    let path = write_files(dir.path(), "seen")?;
    let checkpoints = dir.path().join("checkpoints");
    fs::create_dir(&checkpoints)?;
    let rules = Arc::new(open_rules(&path)?);
    let ingest = Arc::new(open_ingest(
        path.clone(),
        fixed_paths(&load_detection_file(&path)?),
        audit(),
        context(&path),
    )?);
    let store = Store {
        checkpoint: checkpoint_path(&checkpoints, "a"),
        ..Store::default()
    };
    let output = (Box::new(store.clone()) as _, Box::new(|| Ok(())) as _);
    let policy = CommitPolicy {
        ingest: Arc::clone(&ingest),
        progress: Arc::new(|| Ok(())),
        stop: Arc::new(|| false),
        sleep: no_sleep,
        max_attempts: TRIES,
        record: None,
    };
    let mut detector = new_detector(
        Arc::clone(&rules),
        Arc::new(new_store(
            output,
            Box::new(|| Err(io::Error::other("no rotation"))),
            HashSet::new(),
            false,
            usize::MAX,
        )),
        file_commit,
        (MAX_ALERTS_PER_BATCH, TENANTS),
        checkpoints,
        policy,
        (Arc::new(PullCounts::default()), LOSS_TIMING),
    );
    let (start, seconds) = (Instant::now(), Arc::clone(&store.seconds));
    detector.now = Box::new(move || start + Duration::from_secs(seconds.load(Ordering::SeqCst)));
    detector.wall = noon;
    Ok(Rig {
        dir,
        ingest,
        detector,
        store,
    })
}


fn records(text: &Shared) -> Result<Vec<AlertRecord>, Box<dyn Error + Send + Sync>> {
    let bytes = text.0.lock().map_err(|_| "poisoned")?.clone();
    Ok(String::from_utf8(bytes)?
        .lines()
        .filter(|line| !line.is_empty())
        .map(serde_json::from_str::<AlertRecord>)
        .collect::<Result<_, _>>()?)
}


/// The number each alert gives in its group.
fn told(text: &Shared) -> Result<Vec<String>, Box<dyn Error + Send + Sync>> {
    Ok(records(text)?
        .iter()
        .filter_map(|record| record.group.get("lost_events").cloned())
        .collect())
}


fn numbers(expected: &[u64]) -> Vec<String> {
    expected.iter().map(ToString::to_string).collect()
}


fn event(date: &str) -> Document {
    Document {
        payload: format!(r#"{{"@timestamp":"{date}","ecs":{{"version":"8.11"}},"event":{{"id":"e1","category":["process"]}},"process":{{"executable":"/usr/bin/whoami"}}}}"#).into_bytes(),
        timestamp: OffsetDateTime::UNIX_EPOCH,
        identity: None,
        agent_id: None,
    }
}


/// A batch that raises no alert.
fn batch(tenant: &'static str) -> Act {
    Box::new(move |detector| detect_batch(detector, tenant, &[event("2020-01-01T00:00:00Z"), event("2099-01-01T00:00:00Z")]))
}


/// A loss as siem-ingest counts it.
fn lose(count: u64) -> Act {
    Box::new(move |detector| {
        let after = detector.pulls.lost_total.load(Ordering::SeqCst) + count + 1;
        count_hole(&detector.pulls, count, after);
        Ok(())
    })
}


fn quiet() -> Act {
    Box::new(|_| Ok(()))
}


fn turn(down: &Arc<AtomicBool>, value: bool) -> Act {
    let flag = Arc::clone(down);
    Box::new(move |_| {
        flag.store(value, Ordering::SeqCst);
        Ok(())
    })
}


/// The alerts kept at each boundary, how the loop ended, and what is left to look at.
struct Seen {
    counts: Vec<usize>,
    outcome: Result<u64, DetectionError>,
    detector: Arc<Detector>,
    store: Store,
    dir: TempDir,
}


/// Runs the loop of the service over one cycle per step, then stops it.
fn drive(rig: Rig, steps: Vec<Step>) -> Result<Seen, Box<dyn Error + Send + Sync>> {
    let Rig {
        dir,
        ingest,
        detector: bare,
        store,
    } = rig;
    let detector = Arc::new(bare);
    let feeding = Arc::clone(&detector);
    let seconds = Arc::clone(&store.seconds);
    let planned = steps.len();
    let next = Arc::new(AtomicUsize::new(0));
    let turn_of = Arc::clone(&next);
    let wiring = Wiring {
        fetch: Box::new(move |_| {
            let (second, act) = steps.get(turn_of.fetch_add(1, Ordering::SeqCst)).ok_or("no cycle planned")?;
            act(&feeding)?;
            seconds.store(*second, Ordering::SeqCst);
            Ok(Vec::new())
        }),
        ack: Box::new(|_, _| Ok(())),
        dead_letter: Box::new(|_, _, _| Ok(())),
        progress: Arc::new(|| Ok(())),
        pulls: Default::default(),
    };
    let mut pipeline = detection_pipeline(ingest, Arc::clone(&detector), wiring, (noon, no_sleep));
    let counts = Arc::new(Mutex::new(Vec::new()));
    let (counting, kept) = (Arc::clone(&counts), store.kept.clone());
    let stop = Box::new(move || {
        let stored = records(&kept).map_or(usize::MAX, |found| found.len());
        if let Ok(mut list) = counting.lock() {
            list.push(stored);
        }
        next.load(Ordering::SeqCst) >= planned
    });
    let outcome = run_detection(&mut pipeline, Arc::clone(&detector), stop).map(|report| report.fetch_failures);
    let seen = counts.lock().map_err(|_| "poisoned")?.clone();
    Ok(Seen {
        counts: seen,
        outcome,
        detector,
        store,
        dir,
    })
}


fn captured(act: impl FnOnce() -> Result<Seen, Box<dyn Error + Send + Sync>>) -> Result<(Seen, String), Box<dyn Error + Send + Sync>> {
    LazyLock::force(&ANCHOR);
    let text = Shared::default();
    let writer = text.clone();
    let dispatch = Dispatch::new(
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::WARN)
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish(),
    );
    let seen = with_default(&dispatch, act)?;
    let bytes = text.0.lock().map_err(|_| "poisoned")?.clone();
    Ok((seen, String::from_utf8(bytes)?))
}


#[test]
fn a_loss_is_told_once_300_seconds_after_it_was_seen_with_its_number_and_no_batch_in_between() -> TestResult {
    let steps = vec![
        (0, batch("a")),
        (TEN, lose(FIFTY)),
        (TEN + HOLD - 1, quiet()),
        (TEN + HOLD, quiet()),
        (TEN + HOLD + 1, quiet()),
        (TEN + HOLD + HOUR + HOUR, quiet()),
    ];
    let seen = drive(rig()?, steps)?;
    assert_eq!(seen.outcome?, 0);
    assert_eq!(seen.counts, [0, 0, 0, 0, 1, 1, 1]);
    let stored = records(&seen.store.kept)?;
    assert_eq!(stored.len(), 1);
    let alert = stored.first().ok_or("no alert")?;
    assert_eq!(alert, &loss_record("a", (FIFTY, FIFTY + 1, FIFTY), (NOON_MS, NOON_MS)));
    assert_eq!(
        (alert.rule_id.as_str(), alert.level, alert.tenant.as_str()),
        ("detection.events-lost", Level::High, "a")
    );
    assert_eq!(alert.rule_title, "Events lost before detection read them: 50");
    let group: Vec<(&str, &str)> = alert.group.iter().map(|(field, value)| (field.as_str(), value.as_str())).collect();
    assert_eq!(group, [("lost_before", "51"), ("lost_events", "50")]);
    assert_eq!(alert.event_ids, [format!("events-lost:51:50:{NOON_MS}")]);
    assert!(alert.dedupe.is_none());
    Ok(())
}


#[test]
fn a_loss_in_many_pieces_is_told_with_its_sum_never_with_its_first_piece() -> TestResult {
    let pieces = (0..PIECES).map(|i| (i * LAST_PIECE / (PIECES - 1), lose(PIECE)));
    let steps = std::iter::once((0, batch("a"))).chain(pieces).chain([(HOLD, quiet())]).collect();
    let seen = drive(rig()?, steps)?;
    assert_eq!(told(&seen.store.kept)?, numbers(&[PIECES * PIECE]));
    assert_eq!((seen.counts.iter().sum::<usize>(), seen.counts.last()), (1, Some(&1)));
    Ok(())
}


#[test]
fn a_small_second_loss_waits_for_the_hour_and_is_told_with_its_own_number() -> TestResult {
    let steps = vec![
        (0, batch("a")),
        (0, lose(FIFTY)),
        (HOLD, quiet()),
        (HOLD + 1, lose(TEN)),
        (HOLD + HOLD + 1, quiet()),
        (HOLD + HOUR - 1, quiet()),
        (HOLD + HOUR, quiet()),
        (HOLD + HOUR + HOUR + HOLD, quiet()),
    ];
    let seen = drive(rig()?, steps)?;
    assert_eq!(seen.counts, [0, 0, 0, 1, 1, 1, 1, TWO, TWO]);
    assert_eq!(told(&seen.store.kept)?, numbers(&[FIFTY, TEN]));
    Ok(())
}


#[test]
fn a_loss_first_seen_late_in_the_hour_still_waits_its_300_seconds() -> TestResult {
    let late = HOLD + HOUR - 1;
    let steps = vec![
        (0, batch("a")),
        (0, lose(FIFTY)),
        (HOLD, quiet()),
        (late, lose(TEN)),
        (late + HOLD - 1, quiet()),
        (late + HOLD, quiet()),
    ];
    assert_eq!(drive(rig()?, steps)?.counts, [0, 0, 0, 1, 1, 1, TWO]);
    Ok(())
}


#[test]
fn a_loss_ten_times_the_last_number_does_not_wait_for_the_hour() -> TestResult {
    let start = || vec![(0, batch("a")), (0, lose(TEN)), (HOLD, quiet())];
    let small: Vec<Step> = start()
        .into_iter()
        .chain([(HOLD + HOLD, lose(NINETY_NINE)), (HOLD + HOLD, lose(1)), (HOLD + HOLD + 1, quiet())])
        .collect();
    let seen = drive(rig()?, small)?;
    assert_eq!(seen.counts, [0, 0, 0, 1, 1, TWO, TWO]);
    assert_eq!(told(&seen.store.kept)?, numbers(&[TEN, HUNDRED]));
    let early: Vec<Step> = start()
        .into_iter()
        .chain([(HOLD + HOLD - 1, lose(HUNDRED)), (HOLD + HOLD, quiet())])
        .collect();
    assert_eq!(drive(rig()?, early)?.counts, [0, 0, 0, 1, 1, TWO]);
    Ok(())
}


#[test]
fn a_stop_tells_at_once_what_the_hour_still_held_back() -> TestResult {
    let steps = vec![
        (0, batch("a")),
        (0, lose(FIFTY)),
        (HOLD, quiet()),
        (HOLD + 1, lose(TEN)),
        (HOLD + RETRY * SEVEN, quiet()),
    ];
    let seen = drive(rig()?, steps)?;
    assert_eq!(seen.counts, [0, 0, 0, 1, 1, 1]);
    assert_eq!(told(&seen.store.kept)?, numbers(&[FIFTY, TEN]));
    Ok(())
}


#[test]
fn a_stop_one_second_after_a_first_loss_tells_it_once_the_windows_are_saved() -> TestResult {
    let rig = rig()?;
    let checkpoint = rig.store.checkpoint.clone();
    let forget: Act = Box::new(move |_| Ok(fs::remove_file(&checkpoint)?));
    let seen = drive(rig, vec![(0, batch("a")), (0, lose(FIFTY)), (1, forget)])?;
    assert_eq!(seen.counts, [0, 0, 0, 0]);
    assert_eq!(told(&seen.store.kept)?, numbers(&[FIFTY]));
    assert_eq!(*seen.store.saved.lock().map_err(|_| "poisoned")?, [true]);
    Ok(())
}


#[test]
fn a_stop_whose_checkpoint_cannot_be_written_stores_the_alert_and_returns_the_error() -> TestResult {
    let rig = rig()?;
    let checkpoints = rig.dir.path().join("checkpoints");
    let block: Act = Box::new(move |detector| {
        fs::remove_dir_all(&checkpoints)?;
        fs::write(&checkpoints, "")?;
        lose(FIFTY)(detector)
    });
    let seen = drive(rig, vec![(0, batch("a")), (1, block)])?;
    assert!(matches!(seen.outcome, Err(DetectionError::Correlation(_))));
    assert_eq!(told(&seen.store.kept)?, numbers(&[FIFTY]));
    assert!(seen.dir.path().join("checkpoints").is_file());
    Ok(())
}


#[test]
fn a_tenant_whose_checkpoint_cannot_be_read_is_still_told_of_the_loss() -> TestResult {
    let rig = rig()?;
    fs::write(&rig.store.checkpoint, "not a checkpoint")?;
    let refused: Act = Box::new(|detector| {
        assert!(batch("a")(detector).is_err());
        lose(FIFTY)(detector)
    });
    let seen = drive(rig, vec![(0, refused), (HOLD, quiet())])?;
    assert_eq!(seen.counts, [0, 0, 1]);
    assert_eq!(told(&seen.store.kept)?, numbers(&[FIFTY]));
    Ok(())
}


#[test]
fn a_refused_tenant_is_never_told_and_the_first_valid_one_is() -> TestResult {
    let steps = vec![
        (0, batch("-x")),
        (0, lose(FIFTY)),
        (HOLD, quiet()),
        (HOLD + 1, batch("b")),
        (HOLD + 1, quiet()),
    ];
    let seen = drive(rig()?, steps)?;
    assert_eq!(seen.counts, [0, 0, 0, 0, 1, 1]);
    let tenants: Vec<String> = records(&seen.store.kept)?.into_iter().map(|alert| alert.tenant).collect();
    assert_eq!(tenants, ["b"]);
    Ok(())
}


#[test]
fn a_stop_before_any_tenant_was_seen_says_the_number_once_and_stores_nothing() -> TestResult {
    let (seen, logs) = captured(|| drive(rig()?, vec![(0, lose(FIFTY)), (HOLD, quiet())]))?;
    assert!(records(&seen.store.tried)?.is_empty());
    assert_eq!(logs.lines().count(), 1, "{logs}");
    assert!(logs.contains("no alert raised") && logs.contains("untold=50"), "{logs}");
    let (_, silent) = captured(|| drive(rig()?, vec![(0, quiet())]))?;
    assert_eq!(silent, "");
    Ok(())
}


#[test]
fn an_alert_the_store_did_not_take_is_tried_again_each_minute_unchanged_and_later_losses_wait_for_the_next() -> TestResult {
    let rig = rig()?;
    let down = Arc::clone(&rig.store.down);
    let steps = vec![
        (0, batch("a")),
        (0, lose(FIFTY)),
        (HOLD, turn(&down, true)),
        (HOLD + 1, lose(SEVEN)),
        (HOLD + RETRY - 1, turn(&down, false)),
        (HOLD + RETRY, quiet()),
        (HOLD + RETRY, quiet()),
        (HOLD + RETRY + HOUR - 1, quiet()),
        (HOLD + RETRY + HOUR, quiet()),
    ];
    let (seen, logs) = captured(|| drive(rig, steps))?;
    assert_eq!(seen.counts, [0, 0, 0, 0, 0, 0, 1, 1, 1, TWO]);
    let tried = records(&seen.store.tried)?;
    assert_eq!(told(&seen.store.tried)?, numbers(&[FIFTY, FIFTY, SEVEN]));
    assert_eq!(tried.first(), tried.get(1));
    assert_ne!(tried.first().map(|alert| &alert.id), tried.last().map(|alert| &alert.id));
    let lines: Vec<&str> = logs.lines().filter(|line| line.contains("lost events")).collect();
    assert_eq!(lines.len(), 1, "{logs}");
    assert!(logs.contains("was not stored") && logs.contains("untold=50"), "{logs}");
    Ok(())
}


#[test]
fn a_store_slower_than_a_minute_to_refuse_is_left_alone_for_a_minute_after_its_answer() -> TestResult {
    let mut rig = rig()?;
    detect_batch(&rig.detector, "a", &[])?;
    lose(FIFTY)(&rig.detector)?;
    tell_lost_events(&rig.detector, false);
    rig.store.seconds.store(HOLD, Ordering::SeqCst);
    rig.store.down.store(true, Ordering::SeqCst);
    rig.store.slow.store(RETRY, Ordering::SeqCst);
    tell_lost_events(&rig.detector, false);
    tell_lost_events(&rig.detector, false);
    assert_eq!(told(&rig.store.tried)?, numbers(&[FIFTY]));
    rig.detector.wall = evening;
    rig.store.seconds.fetch_add(RETRY, Ordering::SeqCst);
    tell_lost_events(&rig.detector, false);
    let tried = records(&rig.store.tried)?;
    assert_eq!((tried.len(), tried.first()), (TWO, tried.last()));
    Ok(())
}


#[test]
fn a_stop_stores_the_waiting_alert_then_one_with_what_was_lost_since() -> TestResult {
    let rig = rig()?;
    let down = Arc::clone(&rig.store.down);
    let steps = vec![
        (0, batch("a")),
        (0, lose(FIFTY)),
        (HOLD, turn(&down, true)),
        (HOLD + 1, lose(SEVEN)),
        (HOLD + 1, turn(&down, false)),
    ];
    let seen = drive(rig, steps)?;
    assert_eq!(seen.counts, [0, 0, 0, 0, 0, 0]);
    assert_eq!(told(&seen.store.kept)?, numbers(&[FIFTY, SEVEN]));
    Ok(())
}


#[test]
fn a_stop_while_the_store_is_down_tries_once_and_says_the_whole_number() -> TestResult {
    let rig = rig()?;
    let down = Arc::clone(&rig.store.down);
    let steps = vec![(0, batch("a")), (0, lose(FIFTY)), (HOLD, turn(&down, true)), (HOLD + 1, lose(SEVEN))];
    let (seen, logs) = captured(|| drive(rig, steps))?;
    assert_eq!(seen.outcome?, 0);
    assert_eq!(told(&seen.store.tried)?, numbers(&[FIFTY, FIFTY]));
    assert!(logs.lines().last().is_some_and(|line| line.contains("untold=57")), "{logs}");
    Ok(())
}


#[test]
fn a_batch_without_an_alert_is_committed_while_the_store_refuses_the_alert_of_the_loss() -> TestResult {
    let rig = rig()?;
    let down = Arc::clone(&rig.store.down);
    let steps = vec![(0, batch("a")), (0, lose(FIFTY)), (HOLD, turn(&down, true)), (HOLD + 1, batch("a"))];
    let seen = drive(rig, steps)?;
    assert_eq!(seen.outcome?, 0);
    assert_eq!(told(&seen.store.tried)?, numbers(&[FIFTY, FIFTY]));
    Ok(())
}


fn refuse_for_good(store: &AlertStore, tenant: &str, alerts: &[AlertRecord]) -> Result<usize, SinkError> {
    file_commit(store, tenant, alerts)?;
    Err(SinkError::TenantMismatch)
}


#[test]
fn an_alert_the_store_refuses_for_good_is_counted_once_and_never_sent_again() -> TestResult {
    let mut rig = rig()?;
    rig.detector.commit = refuse_for_good;
    let steps = vec![
        (0, batch("a")),
        (0, lose(FIFTY)),
        (HOLD, quiet()),
        (HOLD + RETRY, quiet()),
        (HOLD + RETRY + 1, lose(TEN)),
        (HOLD + HOUR, quiet()),
    ];
    let seen = drive(rig, steps)?;
    assert_eq!(told(&seen.store.tried)?, numbers(&[FIFTY, TEN]));
    let refused: Vec<u64> = seen.detector.permanent.lock().map_err(|_| "poisoned")?.values().copied().collect();
    assert_eq!(refused, [TWO as u64]);
    Ok(())
}


#[test]
fn the_times_of_the_alert_are_those_of_the_clock_never_of_an_event() -> TestResult {
    let mut rig = rig()?;
    batch("a")(&rig.detector)?;
    lose(FIFTY)(&rig.detector)?;
    tell_lost_events(&rig.detector, false);
    rig.detector.wall = evening;
    rig.store.seconds.store(HOLD, Ordering::SeqCst);
    tell_lost_events(&rig.detector, false);
    let stored = records(&rig.store.kept)?;
    let times: Vec<(i64, i64)> = stored.iter().map(|alert| (alert.first_ms, alert.last_ms)).collect();
    assert_eq!(times, [(NOON_MS, EVENING_MS)]);
    Ok(())
}


#[test]
fn a_total_already_told_is_never_told_again_though_the_clock_goes_on() -> TestResult {
    let mut rig = rig()?;
    batch("a")(&rig.detector)?;
    lose(FIFTY)(&rig.detector)?;
    tell_lost_events(&rig.detector, false);
    rig.store.seconds.store(HOLD, Ordering::SeqCst);
    tell_lost_events(&rig.detector, false);
    rig.detector.wall = evening;
    [HOUR, HOLD].iter().for_each(|later| {
        rig.store.seconds.fetch_add(*later, Ordering::SeqCst);
        tell_lost_events(&rig.detector, false);
    });
    tell_lost_events(&rig.detector, true);
    assert_eq!(told(&rig.store.kept)?, numbers(&[FIFTY]));
    Ok(())
}


#[test]
fn a_stream_made_again_with_the_same_numbers_gives_another_alert() -> TestResult {
    let loss = (FIFTY, FIFTY + 1, FIFTY);
    let first = loss_record("a", loss, (NOON_MS, NOON_MS));
    assert_eq!(first.id, loss_record("a", loss, (NOON_MS, EVENING_MS)).id);
    let others = [
        loss_record("a", loss, (EVENING_MS, EVENING_MS)),
        loss_record("a", (FIFTY, FIFTY, FIFTY), (NOON_MS, NOON_MS)),
        loss_record("a", (FIFTY, FIFTY + 1, HUNDRED), (NOON_MS, NOON_MS)),
        loss_record("b", loss, (NOON_MS, NOON_MS)),
    ];
    let ids: HashSet<&String> = others.iter().chain([&first]).map(|alert| &alert.id).collect();
    assert_eq!(ids.len(), others.len() + 1);
    Ok(())
}


#[test]
fn the_store_takes_the_largest_number_and_shows_it_whole() -> TestResult {
    let alert = loss_record("a", (u64::MAX, u64::MAX, u64::MAX), (i64::MIN, i64::MAX));
    check_record(&tenant_scope("a")?, &alert)?;
    let stored = alert_of(&alert, 0)?;
    assert_eq!(stored.rule_title, "Events lost before detection read them: 18446744073709551615");
    assert_eq!((stored.id, stored.host_name, stored.user_name), (alert.id, None, None));
    assert!(stored.summary.text.contains(r#""lost_events":"18446744073709551615""#));
    Ok(())
}


#[test]
fn a_rule_with_the_id_of_the_alert_is_refused_at_start_and_on_reload_and_the_old_rules_stay() -> TestResult {
    let dir = tempdir()?;
    let path = write_files(dir.path(), EVENTS_LOST_RULE)?;
    let refused = open_rules(&path).err().ok_or("the id was accepted at start")?;
    assert!(refused.to_string().contains("the id of the alert of lost events"), "{refused}");
    write_files(dir.path(), "detection.events-lost-2")?;
    let engine = open_rules(&path)?;
    let ids = || -> Vec<String> {
        core_config::reload::current_config(&engine)
            .correlations
            .iter()
            .map(|rule| rule.id.clone())
            .collect()
    };
    assert_eq!(ids(), ["detection.events-lost-2"]);
    write_files(dir.path(), EVENTS_LOST_RULE)?;
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { .. }));
    assert_eq!(ids(), ["detection.events-lost-2"]);
    Ok(())
}


#[test]
fn the_production_times_are_five_minutes_and_an_hour() -> TestResult {
    let timing = LossTiming {
        hold_seconds: HOLD,
        interval_seconds: HOUR,
    };
    assert_eq!((LOSS_TIMING, LOSS_ALERT_HOLD_SECONDS), (timing, HOLD));
    assert_eq!((LOSS_ALERT_GROWTH, LOSS_REPORT_SECONDS), (TEN, RETRY));
    Ok(())
}
