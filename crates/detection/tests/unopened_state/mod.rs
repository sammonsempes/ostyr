//! A tenant whose saved state cannot be opened: the heartbeat stops, the log says it once, nothing of the file is told and nothing is replaced.

mod types;


use crate::common::types::TestResult;
use crate::nats_stub::{lock, start_stub, Queued, Stub};
use core_audit::log::{append, genesis_log};
use core_audit::model::NewEntry;
use core_config::reload::ReloadContext;
use core_config::types::SharedAuditFn;
use detection::detect::{check_saved_states, detect_batch, engine_for, new_detector, save_all, tenant_of_file, unopened_kind};
use detection::error::DetectionError;
use detection::events_lost::LOSS_TIMING;
use detection::model::{AlertRecord, CommitPolicy, Detector, MAX_ALERTS_PER_BATCH, MAX_ROTATED_FILES, MAX_STORED_ALERTS};
use detection::retro_cursor::CURSOR_FILE;
use detection::run::run_service;
use detection::settings::{fixed_paths, load_detection_file, open_ingest, open_rules_engine};
use detection::store::{file_commit, open_alert_store};
use siem_ingest::model::{Document, PullCounts};
use std::error::Error;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;
use stream_correlation::checkpoint::{load_checkpoint, save_checkpoint};
use stream_correlation::engine::snapshot;
use stream_correlation::error::CorrelationError;
use stream_correlation::window::State;
use tempfile::{tempdir, TempDir};
use time::OffsetDateTime;
use tracing::dispatcher::with_default;
use tracing::Dispatch;
use types::{Fallible, Plant};


const MARKER: &str = "MARKERSTATE";


const DELIVERIES: usize = 50;


/// Cycles after which a test that waits for something gives up.
const CYCLE_GUARD: usize = 300;


const TWO: usize = 2;


const THREE: usize = 3;


const KINDS: usize = 4;


const PRIVATE_MODE: u32 = 0o700;


const MAPPING: &str = include_str!("../../../sigma-sql/mappings/ecs.yaml");


const RULES: &str = "title: Whoami\nid: whoami\nlogsource:\n  category: process_creation\ndetection:\n  selection:\n    Image|endswith: /whoami\n  condition: selection\n---\ntitle: Twice\nid: twice\ncorrelation:\n  type: event_count\n  rules:\n    - whoami\n  timespan: 5m\n  condition:\n    gte: 2\n";


/// Joined to `RULES`: the values of a field are kept in the hits.
const RULES_OF_VALUES: &str = "title: Names\nid: names\ncorrelation:\n  type: value_count\n  rules:\n    - whoami\n  timespan: 5m\n  condition:\n    field: user.name\n    gte: 50\n";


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


struct Service {
    dir: TempDir,
    stub: Stub,
    path: PathBuf,
}


fn service() -> Fallible<Service> {
    let stub = start_stub(None, |_| ())?;
    let dir = tempdir()?;
    let base = dir.path().display();
    let path = dir.path().join("detection.yaml");
    fs::write(dir.path().join("mapping.yaml"), MAPPING)?;
    fs::write(dir.path().join("rules.yaml"), RULES)?;
    fs::write(
        &path,
        format!(
            "audit_file: {base}/audit.log\ncheckpoint_dir: {base}/checkpoints\nalerts_file: {base}/alerts.jsonl\nheartbeat_file: {base}/hb\nmapping_file: {base}/mapping.yaml\nrule_files:\n  - {base}/rules.yaml\ningest:\n  nats_url: \"nats://127.0.0.1:{}\"\n  nats_fetch_deadline_ms: 200\n  nats_request_timeout_ms: 5000\n  max_batch_messages: 1\n  retry_attempts: 1\n  nats_consumer: detection\n",
            stub.port
        ),
    )?;
    Ok(Service { dir, stub, path })
}


fn state_file(service: &Service, name: &str) -> Fallible<PathBuf> {
    let checkpoints = service.dir.path().join("checkpoints");
    fs::create_dir_all(&checkpoints)?;
    private(&checkpoints)?;
    Ok(checkpoints.join(name))
}


fn private(directory: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(directory, fs::Permissions::from_mode(PRIVATE_MODE))
}


fn beaten(service: &Service) -> bool {
    service.dir.path().join("hb").exists()
}


fn whoami(id: usize) -> String {
    format!(
        r#"{{"@timestamp":"2026-11-10T10:00:00Z","ecs":{{"version":"8.11"}},"event":{{"id":"e{id}","category":["process"]}},"process":{{"executable":"/usr/bin/whoami"}}}}"#
    )
}


fn send(stub: &Stub, subject: &str, id: usize) {
    lock(&stub.hub).queue.push_back(Queued {
        subject: subject.to_owned(),
        payload: whoami(id).into_bytes(),
        extra_headers: 0,
        repeated_values: 0,
        message_ids: Vec::new(),
    });
}


/// Tenant and events of each alert of the rule under test.
fn alerts(service: &Service) -> Fallible<Vec<(String, usize)>> {
    let text = fs::read_to_string(service.dir.path().join("alerts.jsonl"))?;
    let records: Vec<AlertRecord> = text
        .lines()
        .filter(|line| !line.is_empty())
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    Ok(records
        .into_iter()
        .filter(|record| record.rule_id == "twice")
        .map(|record| (record.tenant, record.event_ids.len()))
        .collect())
}


fn captured<Value>(act: impl FnOnce() -> Fallible<Value>) -> Fallible<(Value, String)> {
    LazyLock::force(&ANCHOR);
    let text = Shared::default();
    let writer = text.clone();
    let dispatch = Dispatch::new(
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish(),
    );
    let value = with_default(&dispatch, act)?;
    let bytes = text.0.lock().map_err(|_| "poisoned")?.clone();
    Ok((value, String::from_utf8(bytes)?))
}


/// Runs the service until `done`, asked at each cycle boundary, and gives its log; a condition never met is an error.
fn run_until(service: &Service, done: impl Fn() -> bool + Send + Sync + 'static) -> Fallible<String> {
    let calls = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&calls);
    let stop = Box::new(move || counted.fetch_add(1, Ordering::SeqCst) >= CYCLE_GUARD || done());
    let (_, log) = captured(|| Ok(run_service(&service.path, stop, file_commit)?))?;
    if calls.load(Ordering::SeqCst) > CYCLE_GUARD {
        Err(format!("the condition was never met: {log}").into())
    } else {
        Ok(log)
    }
}


fn run_cycles(service: &Service, cycles: usize) -> Fallible<String> {
    let calls = AtomicUsize::new(0);
    run_until(service, move || calls.fetch_add(1, Ordering::SeqCst) >= cycles)
}


/// Runs the service until the bus got `count` answers.
fn run_answers(service: &Service, count: usize) -> Fallible<String> {
    let hub = Arc::clone(&service.stub.hub);
    run_until(service, move || lock(&hub).acks.len() >= count)
}


fn answers(service: &Service) -> Vec<String> {
    lock(&service.stub.hub).acks.clone()
}


fn lines<'a>(log: &'a str, text: &str) -> Vec<&'a str> {
    log.lines().filter(|line| line.contains(text)).collect()
}


const REFUSED_LINE: &str = "saved state cannot be opened, this tenant is not judged";


const OPENED_LINE: &str = "saved state opened, this tenant is judged again";


#[test]
fn a_corrupt_state_stops_the_heartbeat_is_told_once_in_50_deliveries_and_shows_nothing_of_the_file() -> TestResult {
    let service = service()?;
    let file = state_file(&service, "a.json")?;
    let corrupt = format!(r#"{{"version":1,"state":"{MARKER}"}}"#);
    fs::write(&file, &corrupt)?;
    (0..DELIVERIES).for_each(|i| send(&service.stub, "events.a", i));
    let log = run_answers(&service, DELIVERIES)?;
    assert_eq!(answers(&service), vec!["-NAK"; DELIVERIES]);
    assert!(!beaten(&service));
    let errors = lines(&log, "ERROR");
    assert_eq!(errors.len(), 1, "{log}");
    let told = errors.first().ok_or("no line")?;
    assert!(told.contains(REFUSED_LINE) && told.contains(r#"tenant="a" kind="corrupt""#), "{told}");
    assert!(told.contains(&file.display().to_string()), "{told}");
    let refusals = lines(&log, "sink refused the batch");
    assert_eq!(refusals.len(), DELIVERIES);
    assert!(
        refusals.iter().all(|line| line.contains("saved state cannot be opened: corrupt")),
        "{log}"
    );
    assert!(!log.contains(MARKER), "{log}");
    assert_eq!(fs::read_to_string(&file)?, corrupt);
    Ok(())
}


#[test]
fn each_kind_of_refusal_is_named_and_stops_the_heartbeat_before_any_event() -> TestResult {
    let version = |file: &Path| -> io::Result<()> {
        save_checkpoint(file, &State::default()).map_err(io::Error::other)?;
        let text = fs::read_to_string(file)?.replace(r#""version":1"#, r#""version":2"#);
        fs::write(file, text)
    };
    let bytes = |file: &Path| fs::write(file, [b'{', u8::MAX]);
    let directory = |file: &Path| fs::create_dir(file);
    let empty = |file: &Path| fs::write(file, "");
    let cases: [(&str, Plant); KINDS] = [
        ("other version", version),
        ("corrupt", bytes),
        ("unreadable", directory),
        ("corrupt", empty),
    ];
    cases.iter().try_for_each(|(kind, plant)| {
        let service = service()?;
        plant(&state_file(&service, "a.json")?)?;
        let log = run_cycles(&service, THREE)?;
        assert_eq!(lines(&log, "ERROR").len(), 1, "{log}");
        assert_eq!(lines(&log, &format!(r#"tenant="a" kind="{kind}""#)).len(), 1, "{kind}: {log}");
        assert!(!beaten(&service), "{kind}");
        Ok(())
    })
}


#[test]
fn a_refused_read_is_unreadable_and_a_file_that_is_not_text_is_corrupt() -> TestResult {
    let refused = |kind: io::ErrorKind| {
        unopened_kind(&CorrelationError::CheckpointIo {
            path: "p".to_owned(),
            source: io::Error::from(kind),
        })
    };
    assert_eq!(refused(io::ErrorKind::PermissionDenied), "unreadable");
    assert_eq!(refused(io::ErrorKind::InvalidData), "corrupt");
    let version = CorrelationError::CheckpointVersion {
        path: "p".to_owned(),
        found: 0,
        expected: 1,
    };
    assert_eq!(unopened_kind(&version), "other version");
    Ok(())
}


#[test]
fn a_file_put_right_while_the_service_runs_opens_with_its_windows_and_the_heartbeat_comes_back() -> TestResult {
    let service = service()?;
    let file = state_file(&service, "a.json")?;
    send(&service.stub, "events.a", 1);
    run_answers(&service, 1)?;
    let saved = fs::read(&file)?;
    fs::write(&file, saved.get(..saved.len() - 1).ok_or("empty state")?)?;
    fs::remove_file(service.dir.path().join("hb"))?;
    [TWO, THREE].iter().for_each(|id| send(&service.stub, "events.a", *id));
    let (hub, beat, target) = (Arc::clone(&service.stub.hub), service.dir.path().join("hb"), file.clone());
    let early = Arc::new(AtomicUsize::new(0));
    let seen_early = Arc::clone(&early);
    let log = run_until(&service, move || {
        let mut state = lock(&hub);
        let answered = state.acks.len();
        if answered == THREE && seen_early.load(Ordering::SeqCst) == 0 {
            seen_early.store(usize::from(beat.exists()) + 1, Ordering::SeqCst);
            state.queue.push_back(Queued {
                subject: "events.a".to_owned(),
                payload: whoami(TWO).into_bytes(),
                extra_headers: 0,
                repeated_values: 0,
                message_ids: Vec::new(),
            });
            fs::write(&target, &saved).is_err()
        } else {
            answered > THREE && beat.exists()
        }
    })?;
    assert_eq!(early.load(Ordering::SeqCst), 1);
    assert_eq!(answers(&service), ["+ACK", "-NAK", "-NAK", "+ACK"]);
    assert_eq!(alerts(&service)?, [("a".to_owned(), TWO)]);
    assert_eq!((lines(&log, REFUSED_LINE).len(), lines(&log, OPENED_LINE).len()), (1, 1), "{log}");
    assert!(lines(&log, OPENED_LINE)
        .iter()
        .all(|line| line.contains("INFO") && line.contains(r#"tenant="a""#)));
    Ok(())
}


#[test]
fn a_first_start_and_a_good_state_are_healthy_and_told_by_no_line() -> TestResult {
    let service = service()?;
    [1, TWO].iter().try_for_each(|id| -> TestResult {
        send(&service.stub, "events.a", *id);
        let log = run_answers(&service, *id)?;
        assert!(beaten(&service));
        assert!(lines(&log, "saved state").is_empty() && lines(&log, "ERROR").is_empty(), "{log}");
        Ok(fs::remove_file(service.dir.path().join("hb"))?)
    })?;
    assert_eq!(alerts(&service)?, [("a".to_owned(), TWO)]);
    Ok(())
}


#[test]
fn beside_a_corrupt_tenant_the_other_still_alerts_and_the_heartbeat_stops() -> TestResult {
    let service = service()?;
    fs::write(state_file(&service, "a.json")?, "{")?;
    [1, TWO].iter().for_each(|id| {
        send(&service.stub, "events.a", *id);
        send(&service.stub, "events.b", *id);
    });
    let log = run_answers(&service, TWO + TWO)?;
    assert_eq!(alerts(&service)?, [("b".to_owned(), TWO)]);
    assert!(!beaten(&service));
    assert_eq!(lines(&log, "ERROR").len(), 1, "{log}");
    assert!(state_file(&service, "b.json")?.is_file());
    Ok(())
}


#[test]
fn a_refused_tenant_name_the_retro_cursors_and_other_files_leave_the_heartbeat_going() -> TestResult {
    let service = service()?;
    ["-x.json", CURSOR_FILE, "a.json.bad", "a.tmp", ".json"]
        .iter()
        .try_for_each(|name| -> TestResult { Ok(fs::write(state_file(&service, name)?, "{")?) })?;
    send(&service.stub, "events.-x", 1);
    let log = run_cycles(&service, THREE)?;
    assert!(beaten(&service), "{log}");
    assert!(lines(&log, REFUSED_LINE).is_empty(), "{log}");
    assert_eq!(answers(&service), ["+ACK"]);
    Ok(())
}


#[test]
fn a_file_name_gives_its_tenant_or_none() -> TestResult {
    let tenant = |name: &str| tenant_of_file(&Path::new("/state").join(name)).map(str::to_owned);
    assert_eq!(tenant("default.json").as_deref(), Some("default"));
    assert_eq!(
        ["-x.json", CURSOR_FILE, "default.json.bad", "default.tmp", ".json"].map(tenant),
        [None, None, None, None, None]
    );
    assert_eq!(tenant_of_file(Path::new("/")), None);
    Ok(())
}


fn no_sleep(_delay: Duration) {}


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


/// The detector of the service without its bus, for at most `max_tenants`.
fn detector(service: &Service, max_tenants: usize) -> Fallible<Detector> {
    let path = &service.path;
    let fixed = || load_detection_file(path).map(|file| fixed_paths(&file));
    let policy = CommitPolicy {
        ingest: Arc::new(open_ingest(path.clone(), fixed()?, audit(), context(path))?),
        progress: Arc::new(|| Ok(())),
        stop: Arc::new(|| false),
        sleep: no_sleep,
        max_attempts: 1,
        record: None,
    };
    Ok(new_detector(
        Arc::new(open_rules_engine(path.clone(), fixed()?, audit(), context(path))?),
        Arc::new(open_alert_store(
            &service.dir.path().join("alerts.jsonl"),
            MAX_STORED_ALERTS,
            MAX_ROTATED_FILES,
        )?),
        file_commit,
        (MAX_ALERTS_PER_BATCH, max_tenants),
        service.dir.path().join("checkpoints"),
        policy,
        (Arc::new(PullCounts::default()), LOSS_TIMING),
    ))
}


fn event() -> Document {
    Document {
        payload: whoami(1).into_bytes(),
        timestamp: OffsetDateTime::UNIX_EPOCH,
        identity: None,
        agent_id: None,
    }
}


fn unopened(detector: &Detector) -> Fallible<Vec<String>> {
    Ok(detector.unopened.lock().map_err(|_| "poisoned")?.iter().cloned().collect())
}


#[test]
fn the_refusal_holds_its_kind_only_in_its_text_its_debug_and_its_sources() -> TestResult {
    let service = service()?;
    fs::write(state_file(&service, "a.json")?, format!(r#"{{"version":1,"state":"{MARKER}"}}"#))?;
    let detector = detector(&service, TWO)?;
    let refused = engine_for(&detector, "a").err().ok_or("the state was opened")?;
    assert!(matches!(&refused, DetectionError::StateUnopened { kind: "corrupt", .. }));
    assert_eq!(refused.to_string(), "the tenant's saved state cannot be opened: corrupt");
    assert_eq!(format!("{refused:?}"), r#"StateUnopened { kind: "corrupt" }"#);
    assert!(refused.source().is_none());
    Ok(())
}


#[test]
fn a_refused_name_and_a_tenant_over_the_cap_never_enter_the_set() -> TestResult {
    let service = service()?;
    ["-x.json", "c.json"]
        .iter()
        .try_for_each(|name| -> TestResult { Ok(fs::write(state_file(&service, name)?, "{")?) })?;
    let detector = detector(&service, 1)?;
    engine_for(&detector, "b")?;
    detect_batch(&detector, "-x", &[event()])?;
    detect_batch(&detector, "c", &[event()])?;
    assert!(engine_for(&detector, "-x").is_err());
    assert!(unopened(&detector)?.is_empty());
    Ok(())
}


#[test]
fn the_check_at_the_start_keeps_no_engine_and_at_most_the_tenants_allowed() -> TestResult {
    let service = service()?;
    ["a", "b", "c"]
        .iter()
        .try_for_each(|tenant| -> TestResult { Ok(fs::write(state_file(&service, &format!("{tenant}.json"))?, "{")?) })?;
    let detector = detector(&service, TWO)?;
    let ((), log) = captured(|| {
        check_saved_states(&detector);
        check_saved_states(&detector);
        Ok(())
    })?;
    assert_eq!(unopened(&detector)?.len(), TWO);
    assert_eq!(lines(&log, "ERROR").len(), TWO, "{log}");
    ["a", "b", "c"]
        .iter()
        .try_for_each(|tenant| -> TestResult { Ok(save_checkpoint(&state_file(&service, &format!("{tenant}.json"))?, &State::default())?) })?;
    check_saved_states(&detector);
    assert!(detector.engines.lock().map_err(|_| "poisoned")?.is_empty());
    assert_eq!(unopened(&detector)?.len(), TWO);
    unopened(&detector)?
        .iter()
        .try_for_each(|tenant| engine_for(&detector, tenant).map(|_| ()))?;
    assert!(unopened(&detector)?.is_empty());
    Ok(())
}


#[test]
fn a_directory_that_cannot_be_listed_is_told_and_nothing_is_kept() -> TestResult {
    let service = service()?;
    let detector = detector(&service, TWO)?;
    let ((), log) = captured(|| {
        check_saved_states(&detector);
        Ok(())
    })?;
    assert_eq!(lines(&log, "saved states not checked at the start").len(), 1, "{log}");
    assert!(unopened(&detector)?.is_empty());
    Ok(())
}


const LONG_TEXT: usize = 65_536;


const DEPTH: usize = 100;


/// Texts an agent chooses that reach a window: its group, its hits and their identity.
fn hostile_events() -> Vec<String> {
    let deep = format!("{}1{}", "[".repeat(DEPTH), "]".repeat(DEPTH));
    [
        r#""\u0000\u001b\u001f\"\\""#.to_owned(),
        format!(r#""{}""#, "x".repeat(LONG_TEXT)),
        r#""\ud83d\ude00\u2028\ufeff""#.to_owned(),
        "18446744073709551615".to_owned(),
        "1e308".to_owned(),
        "-0.0".to_owned(),
        r#""NaN""#.to_owned(),
        "null".to_owned(),
        "[]".to_owned(),
        deep,
    ]
    .iter()
    .map(|value| {
        format!(
            r#"{{"@timestamp":"2026-11-10T10:00:00Z","ecs":{{"version":"8.11"}},"event":{{"id":{value},"category":["process"]}},"process":{{"executable":"/usr/bin/whoami"}},"host":{{"name":{value}}},"user":{{"name":{value}}}}}"#
        )
    })
    .collect()
}


#[test]
fn what_an_agent_puts_in_the_windows_is_always_read_back() -> TestResult {
    let service = service()?;
    let grouped = RULES
        .replace("gte: 2", "gte: 50")
        .replace("  timespan", "  group-by: [host.name]\n  timespan");
    fs::write(service.dir.path().join("rules.yaml"), format!("{grouped}---\n{}", RULES_OF_VALUES))?;
    let file = state_file(&service, "a.json")?;
    let documents: Vec<Document> = hostile_events()
        .into_iter()
        .map(|payload| Document {
            payload: payload.into_bytes(),
            ..event()
        })
        .collect();
    let first = detector(&service, TWO)?;
    detect_batch(&first, "a", &documents)?;
    save_all(&first)?;
    let saved = load_checkpoint(&file)?.ok_or("nothing saved")?;
    assert_eq!(saved, snapshot(&*engine_for(&first, "a")?));
    assert_eq!(saved.counters.processed, documents.len() as u64);
    assert!(saved.rules.values().any(|rule| rule.groups.len() > TWO));
    let second = detector(&service, TWO)?;
    engine_for(&second, "a")?;
    assert!(unopened(&second)?.is_empty());
    Ok(())
}
