#[path = "losses_support/types.rs"]
mod losses_types;
mod nats_stub;


use core_audit::error::AuditError;
use core_audit::log::{append, genesis_log};
use core_audit::model::NewEntry;
use core_config::main_helpers::checked_multi_thread_runtime;
use core_config::reload::ReloadEngine;
use losses_types::{Step, TestResult};
use nats_stub::{kill_connections, lock, start_stub, wait_until, Queued, Stub, StubState};
use siem_ingest::batcher::new_batcher;
use siem_ingest::losses::{count_hole, missing, MAX_SUSPECTED};
use siem_ingest::model::{Link, LoopReport, PullCounts, SessionTarget, Wiring};
use siem_ingest::nats::{fetch_batch, nats_wiring, nats_wiring_with, siem_target};
use siem_ingest::pipeline::{new_pipeline, run_loop_capped};
use siem_ingest::settings::{open_settings, IngestSettings};
use std::error::Error;
use std::fs;
use std::io;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::thread::sleep;
use std::time::Duration;
use tempfile::{tempdir, TempDir};
use time::OffsetDateTime;


const EVENT: &str = r#"{"@timestamp":"2026-01-01T00:00:00Z","ecs":{"version":"8.11"},"event":{"kind":"event"}}"#;


const MALFORMED: &str = r#"{"@timestamp":"#;


const REFUSED_PULL: &str = "409 Exceeded MaxRequestBatch";


const UNREADABLE: &str = "none";


const LOSS_LINE: &str = "events lost on the bus before they were read";


const RESTART_LINE: &str = "the bus stream restarted below the last sequence read";


const FIRST_START_LINE: &str = "first start on this durable";


const TENANT_FILTER: &str = "events.tenant-a";


const THREE_A_BATCH: &str = "max_batch_messages: 3\n";


const MANY_HEADERS: usize = 20;


const FETCH_MAX: usize = 10;


const POLLS: usize = 2000;


const POLL_MS: u64 = 10;


const UNCHECKED_LINE: &str = "a suspected loss could not be checked";


const FULL_LINE: &str = "too many suspected holes on the bus, counted lost unchecked";


/// The server's position after a failed pull that began at 4: ten messages with a hole of five, and ten with none.
const PAST_A_HOLE: u64 = 18;


const PAST_NO_HOLE: u64 = 13;


const AFTER_THE_HOLE: u64 = 14;


const FIFTEEN: u64 = 15;


const NINETEEN: u64 = 19;


const TEN: u64 = 10;


const TWO: u64 = 2;


const THREE: u64 = 3;


const FOUR: u64 = 4;


const FIVE: u64 = 5;


const SIX: u64 = 6;


const SEVEN: u64 = 7;


const EIGHT: u64 = 8;


const NINE: u64 = 9;


const FIFTY: u64 = 50;


const HUNDRED: u64 = 100;


const AFTER_THE_STOP: u64 = 151;


const RESTORED: u64 = 490;


const AFTER_THE_RESTORE: u64 = 494;


const FAR_AHEAD: u64 = 600;


const BOUND: u64 = 64;


struct Outcome {
    report: LoopReport,
    total: u64,
    before: u64,
    left: u64,
    logs: String,
}


#[derive(Clone)]
struct Capture(Arc<Mutex<Vec<u8>>>);


impl io::Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0
            .lock()
            .map_err(|error| io::Error::other(error.to_string()))?
            .extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


static ANCHOR: LazyLock<tracing::Dispatch> = LazyLock::new(|| tracing::Dispatch::new(tracing_subscriber::fmt().with_writer(io::sink).finish()));


fn engine_for(dir: &TempDir, stub: &Stub, extra: &str) -> Result<Arc<ReloadEngine<IngestSettings>>, Box<dyn Error + Send + Sync>> {
    let path = dir.path().join("ingest.yaml");
    let text = "nats_fetch_deadline_ms: 200\nnats_request_timeout_ms: 50000\nnats_ping_interval_ms: 1000\n";
    fs::write(&path, format!("nats_url: \"nats://127.0.0.1:{}\"\n{text}{extra}", stub.port))?;
    let log = genesis_log(io::sink());
    let engine = open_settings(path, Box::new(move |entry: NewEntry| -> Result<_, AuditError> { append(&log, entry) }))?;
    Ok(Arc::new(engine))
}


fn message(payload: &str, extra_headers: usize) -> Queued {
    Queued {
        subject: "events.tenant-a".to_owned(),
        payload: payload.as_bytes().to_vec(),
        extra_headers,
        repeated_values: 0,
        message_ids: Vec::new(),
    }
}


fn put(state: &mut StubState, sequence: &str, queued: Queued) {
    state.pull_status = None;
    state.sequences.push_back(sequence.to_owned());
    state.queue.push_back(queued);
}


/// One pull that brings these stream sequences, in this order.
fn pull(sequences: &'static str) -> Step {
    Box::new(move |state| sequences.split(' ').for_each(|sequence| put(state, sequence, message(EVENT, 0))))
}


/// One pull of every second sequence from 1 on, which leaves this many holes of one.
fn pull_with_holes(holes: u64) -> Step {
    Box::new(move |state| (0..=holes).for_each(|index| put(state, &(index * TWO + 1).to_string(), message(EVENT, 0))))
}


/// A pull that finds nothing.
fn quiet() -> Step {
    Box::new(|state| state.pull_status = None)
}


/// The same step, with the acknowledgement floor the server gives from then on; without one the floor is the highest sequence served.
fn floor_at(floor: u64, step: Step) -> Step {
    Box::new(move |state| {
        state.consumer_floor = Some(floor);
        step(state);
    })
}


/// A pull that fails, so the session is dropped, and the position the server then gives at the next opening.
fn broken_pull(delivered: u64) -> Step {
    Box::new(move |state| {
        state.pull_status = Some(REFUSED_PULL.to_owned());
        state.consumer_delivered = delivered;
    })
}


fn drive_wiring(
    stub: &Stub,
    wiring: Wiring,
    engine: &Arc<ReloadEngine<IngestSettings>>,
    steps: Vec<Step>,
) -> Result<Outcome, Box<dyn Error + Send + Sync>> {
    LazyLock::force(&ANCHOR);
    let pulls = Arc::clone(&wiring.pulls);
    let batcher = new_batcher(
        Arc::clone(engine),
        Box::new(|_tenant, _documents| Ok(())),
        Box::new(|| OffsetDateTime::UNIX_EPOCH),
        Box::new(|_delay| {}),
    );
    let mut pipeline = new_pipeline(batcher, wiring);
    let cycle = AtomicUsize::new(0);
    let hub = Arc::clone(&stub.hub);
    let stop = move || {
        let next = steps.get(cycle.fetch_add(1, Ordering::SeqCst));
        next.into_iter().for_each(|step| step(&mut lock(&hub)));
        next.is_none()
    };
    let bytes = Arc::new(Mutex::new(Vec::new()));
    let writer = Capture(Arc::clone(&bytes));
    let subscriber = tracing_subscriber::fmt().with_ansi(false).with_writer(move || writer.clone()).finish();
    let report = tracing::subscriber::with_default(subscriber, || run_loop_capped(&mut pipeline, &stop, u64::MAX));
    let logs = String::from_utf8(bytes.lock().map_err(|_| "poisoned")?.clone())?;
    Ok(Outcome {
        report,
        total: pulls.lost_total.load(Ordering::SeqCst),
        before: pulls.lost_before.load(Ordering::SeqCst),
        left: pulls.lost.load(Ordering::SeqCst),
        logs,
    })
}


/// One cycle of the production loop over `nats_wiring` for each step, then one that finds nothing.
fn drive_from(delivered: u64, mut steps: Vec<Step>) -> Result<Outcome, Box<dyn Error + Send + Sync>> {
    let stub = start_stub(None, |state| state.consumer_delivered = delivered)?;
    let dir = tempdir()?;
    let engine = engine_for(&dir, &stub, "")?;
    steps.push(quiet());
    drive_wiring(&stub, nats_wiring(Arc::clone(&engine))?, &engine, steps)
}


fn drive(steps: Vec<Step>) -> Result<Outcome, Box<dyn Error + Send + Sync>> {
    drive_from(0, steps)
}


fn lost(steps: Vec<Step>) -> Result<u64, Box<dyn Error + Send + Sync>> {
    let outcome = drive(steps)?;
    assert_eq!((outcome.report.lost, outcome.left), (outcome.total, 0));
    assert_eq!(outcome.logs.contains(LOSS_LINE), outcome.total > 0, "{}", outcome.logs);
    assert!(!outcome.logs.contains(RESTART_LINE), "{}", outcome.logs);
    assert!(!outcome.logs.contains(FULL_LINE), "{}", outcome.logs);
    Ok(outcome.total)
}


#[test]
fn a_hole_is_counted_once_wherever_it_falls() -> TestResult {
    let between = drive(vec![pull("1 2 3"), pull("10"), pull("11")])?;
    assert_eq!((between.report.lost, between.total, between.before, between.left), (SIX, SIX, TEN, 0));
    assert_eq!(between.logs.matches(LOSS_LINE).count(), 1, "{}", between.logs);
    assert!(between.logs.contains("lost=6 sequence=10"), "{}", between.logs);
    assert_eq!(lost(vec![pull("1 2 3 10 11")])?, SIX);
    assert_eq!(lost(vec![pull("1 2"), pull("3 5 6 9")])?, THREE);
    Ok(())
}


#[test]
fn the_totals_add_up_over_two_cycles_with_a_hole() -> TestResult {
    let outcome = drive(vec![pull("1"), pull("4"), pull("8")])?;
    assert_eq!((outcome.report.lost, outcome.total, outcome.before, outcome.left), (FIVE, FIVE, EIGHT, 0));
    assert_eq!(outcome.logs.matches(LOSS_LINE).count() as u64, TWO, "{}", outcome.logs);
    assert!(outcome.logs.contains("lost=2 sequence=4") && outcome.logs.contains("lost=3 sequence=8"));
    Ok(())
}


#[test]
fn a_redelivery_or_a_disorder_loses_nothing() -> TestResult {
    assert_eq!(lost(vec![pull("1 2 3"), pull("5 4 6")])?, 0);
    assert_eq!(lost(vec![pull("1 2 3"), pull("2 3 1 4"), pull("4 4 5")])?, 0);
    assert_eq!(lost(vec![pull("1 2 3"), pull("2"), pull("4")])?, 0);
    assert_eq!(lost(vec![pull("1 2 3"), pull("5 5 9")])?, FOUR);
    Ok(())
}


#[test]
fn a_refused_an_unreadable_or_a_dead_message_is_not_a_loss() -> TestResult {
    let refused: Step = Box::new(|state| {
        put(state, "2", message(EVENT, MANY_HEADERS));
        put(state, "3", message(EVENT, 0));
    });
    assert_eq!(lost(vec![pull("1"), refused])?, 0);
    let unreadable: Step = Box::new(|state| {
        put(state, UNREADABLE, message(EVENT, 0));
        put(state, "2", message(EVENT, 0));
    });
    assert_eq!(lost(vec![pull("1"), unreadable])?, 0);
    let dead: Step = Box::new(|state| {
        put(state, "2", message(MALFORMED, 0));
        put(state, "3", message(EVENT, 0));
    });
    let stub = start_stub(None, |_state| {})?;
    let dir = tempdir()?;
    let engine = engine_for(&dir, &stub, THREE_A_BATCH)?;
    let outcome = drive_wiring(
        &stub,
        nats_wiring(Arc::clone(&engine))?,
        &engine,
        vec![pull("1"), dead, pull("4"), quiet()],
    )?;
    assert_eq!((outcome.report.dead_lettered, outcome.total), (1, 0));
    let state = lock(&stub.hub);
    let letter = state.published.first().ok_or("no dead letter")?;
    assert_eq!(
        (letter.subject.as_str(), letter.payload.as_slice()),
        ("dead.events.tenant-a", MALFORMED.as_bytes())
    );
    assert!(letter.headers.contains("Ostyr-Tenant: tenant-a"), "{}", letter.headers);
    Ok(())
}


#[test]
fn what_was_dropped_while_the_service_was_stopped_is_counted_at_the_first_pull() -> TestResult {
    let outcome = drive_from(HUNDRED, vec![pull("151")])?;
    assert_eq!((outcome.report.lost, outcome.before), (FIFTY, AFTER_THE_STOP));
    assert!(!outcome.logs.contains(FIRST_START_LINE), "{}", outcome.logs);
    assert_eq!(drive_from(HUNDRED, vec![pull("99 100 101")])?.total, 0);
    Ok(())
}


#[test]
fn a_new_durable_starts_at_its_first_message_and_says_so() -> TestResult {
    let outcome = drive(vec![pull("900"), pull("901")])?;
    assert_eq!((outcome.total, outcome.report.fetch_failures), (0, 0));
    assert_eq!(outcome.logs.matches(FIRST_START_LINE).count(), 1, "{}", outcome.logs);
    assert_eq!(drive(vec![pull("900"), pull("903")])?.total, TWO);
    Ok(())
}


#[test]
fn a_hole_inside_a_failed_pull_is_counted_once_the_rest_came_back() -> TestResult {
    let outcome = drive(vec![pull("1 2 3"), broken_pull(PAST_A_HOLE), pull("4 5 6 7 8 14 15 16 17 18 19")])?;
    assert_eq!((outcome.total, outcome.report.lost, outcome.before), (FIVE, FIVE, AFTER_THE_HOLE));
    assert_eq!(outcome.report.fetch_failures, 1);
    assert_eq!(outcome.logs.matches(LOSS_LINE).count(), 1, "{}", outcome.logs);
    assert_eq!(
        lost(vec![pull("1 2 3"), broken_pull(PAST_NO_HOLE), pull("4 5 6 7 8 9 10 11 12 13 14")])?,
        0
    );
    assert_eq!(lost(vec![pull("1 2 3"), broken_pull(THREE), pull("1 2 3 4")])?, 0);
    assert_eq!(lost(vec![pull("1 2 3"), broken_pull(FIVE), pull("4 6")])?, 1);
    Ok(())
}


#[test]
fn a_failed_pull_that_never_comes_back_is_lost_only_when_the_floor_has_passed_it() -> TestResult {
    let waiting = || vec![pull("1 2 3"), broken_pull(PAST_A_HOLE), floor_at(THREE, pull("19"))];
    assert_eq!(lost(waiting())?, 0);
    let purged = drive(waiting().into_iter().chain([floor_at(NINETEEN, quiet())]).collect())?;
    assert_eq!((purged.total, purged.before), (FIFTEEN, NINETEEN));
    Ok(())
}


/// The old connection's pull is served after the new session read the server's position: its message comes back after the ack wait, so nothing is lost.
#[test]
fn a_message_that_went_to_the_pull_of_the_old_connection_is_not_a_loss() -> TestResult {
    let late = || vec![pull("1 2 3"), broken_pull(THREE), floor_at(THREE, pull("5")), quiet()];
    assert_eq!(lost(late())?, 0);
    let back = late().into_iter().chain([pull("4 6"), floor_at(SIX, quiet())]).collect();
    assert_eq!(lost(back)?, 0);
    let purged = drive(late().into_iter().chain([floor_at(FIVE, quiet()), quiet()]).collect())?;
    assert_eq!((purged.total, purged.report.lost, purged.before), (1, 1, FIVE));
    Ok(())
}


#[test]
fn a_hole_is_lost_when_the_floor_reaches_its_last_sequence_not_before() -> TestResult {
    assert_eq!(lost(vec![pull("1 2 3"), floor_at(FOUR, pull("9"))])?, 0);
    assert_eq!(lost(vec![pull("1 2 3"), floor_at(SEVEN, pull("9"))])?, 0);
    assert_eq!(lost(vec![pull("1 2 3"), floor_at(EIGHT, pull("9"))])?, FIVE);
    let two = vec![pull("1 2 3"), floor_at(SIX, pull("5 9"))];
    let outcome = drive(two)?;
    assert_eq!((outcome.total, outcome.before), (1, FIVE));
    let split = vec![pull("1 2 3"), floor_at(THREE, pull("9")), pull("6 4"), floor_at(NINE, quiet())];
    assert_eq!(lost(split)?, THREE);
    Ok(())
}


#[test]
fn the_server_is_asked_for_the_floor_only_while_a_hole_is_suspected() -> TestResult {
    let stub = start_stub(None, |_state| {})?;
    let dir = tempdir()?;
    let engine = engine_for(&dir, &stub, "")?;
    let steps = vec![pull("1 2 3"), pull("4"), quiet(), pull("6"), quiet(), quiet(), pull("7")];
    let outcome = drive_wiring(&stub, nats_wiring(Arc::clone(&engine))?, &engine, steps)?;
    assert_eq!(outcome.total, 1);
    let state = lock(&stub.hub);
    assert_eq!(state.infos, ["JS.EVENTS.API.CONSUMER.INFO.events.siem-ingest"; TWO as usize]);
    Ok(())
}


#[test]
fn a_floor_the_server_does_not_give_leaves_the_hole_suspected_and_the_reading_goes_on() -> TestResult {
    let refused: Step = Box::new(|state| {
        state.fail_info = true;
        put(state, "10", message(EVENT, 0));
    });
    let answered: Step = Box::new(|state| state.fail_info = false);
    let outcome = drive(vec![pull("1 2 3"), pull("9"), refused, answered])?;
    assert_eq!((outcome.total, outcome.report.fetch_failures), (FIVE, 0));
    assert_eq!(outcome.logs.matches(UNCHECKED_LINE).count(), 1, "{}", outcome.logs);
    Ok(())
}


#[test]
fn a_hole_past_the_bound_is_counted_at_once_and_says_so() -> TestResult {
    assert_eq!(MAX_SUSPECTED as u64, BOUND);
    assert_eq!(lost(vec![floor_at(0, pull_with_holes(BOUND))])?, 0);
    let full = drive(vec![floor_at(0, pull_with_holes(BOUND + TWO))])?;
    assert_eq!((full.total, full.report.lost, full.before), (TWO, TWO, (BOUND + TWO) * TWO + 1));
    assert_eq!(full.logs.matches(FULL_LINE).count(), 1, "{}", full.logs);
    assert!(full.logs.contains("holes=2 count=2"), "{}", full.logs);
    let settled = drive(vec![floor_at(0, pull_with_holes(BOUND + TWO)), floor_at(FAR_AHEAD, quiet())])?;
    assert_eq!((settled.total, settled.logs.matches(FULL_LINE).count()), (BOUND + TWO, 1));
    let top = BOUND * TWO + 1;
    let opened = drive(vec![floor_at(0, pull_with_holes(BOUND)), broken_pull(top + FIVE), quiet()])?;
    assert_eq!((opened.total, opened.logs.matches(FULL_LINE).count()), (FIVE, 1));
    Ok(())
}


#[test]
fn a_stream_created_again_starts_the_count_again() -> TestResult {
    let outcome = drive(vec![
        pull("500"),
        floor_at(0, broken_pull(0)),
        pull("1 2"),
        pull("8"),
        floor_at(EIGHT, quiet()),
    ])?;
    assert_eq!((outcome.total, outcome.before), (FIVE, EIGHT));
    assert_eq!(outcome.logs.matches(RESTART_LINE).count(), 1, "{}", outcome.logs);
    assert_eq!(outcome.logs.matches(FIRST_START_LINE).count(), 1, "{}", outcome.logs);
    let steps = vec![
        floor_at(0, pull("500 504")),
        broken_pull(RESTORED),
        pull("491"),
        pull("494"),
        floor_at(FAR_AHEAD, quiet()),
    ];
    let restored = drive(steps)?;
    assert_eq!((restored.total, restored.before), (TWO, AFTER_THE_RESTORE));
    assert!(restored.logs.contains("seen=504 delivered=490 unchecked=3"), "{}", restored.logs);
    Ok(())
}


#[test]
fn a_filter_on_one_tenant_never_counts_a_jump() -> TestResult {
    let stub = start_stub(None, |state| {
        state.config_patch = Some(serde_json::json!({"filter_subject": TENANT_FILTER}));
        state.consumer_delivered = 1;
    })?;
    let dir = tempdir()?;
    let engine = engine_for(&dir, &stub, "")?;
    let target = SessionTarget {
        filter_subject: TENANT_FILTER.to_owned(),
        ..siem_target()
    };
    let wiring = nats_wiring_with(Arc::clone(&engine), checked_multi_thread_runtime, target)?;
    let steps = vec![pull("10 20"), broken_pull(FAR_AHEAD), pull("900"), quiet()];
    let outcome = drive_wiring(&stub, wiring, &engine, steps)?;
    assert_eq!((outcome.report.lost, outcome.total, outcome.report.fetch_failures), (0, 0, 1));
    assert_eq!(lock(&stub.hub).infos.len() as u64, TWO);
    Ok(())
}


fn link_for(engine: Arc<ReloadEngine<IngestSettings>>) -> Result<Link, Box<dyn Error + Send + Sync>> {
    Ok(Link {
        target: siem_target(),
        runtime: checked_multi_thread_runtime(1)?,
        settings: engine,
        session: Mutex::new(None),
        next_token: AtomicU64::new(1),
        refused_field: Mutex::new(None),
        pulls: Arc::default(),
        position: Mutex::default(),
    })
}


fn is_dropped(link: &Link) -> bool {
    link.session
        .lock()
        .is_ok_and(|slot| slot.as_ref().is_some_and(|session| session.dropped.load(Ordering::SeqCst)))
}


#[test]
fn a_hole_across_a_lost_connection_is_counted_once() -> TestResult {
    let stub = start_stub(None, |_state| {})?;
    let dir = tempdir()?;
    let link = link_for(engine_for(&dir, &stub, "")?)?;
    pull("1 2 3")(&mut lock(&stub.hub));
    assert_eq!(fetch_batch(&link, FETCH_MAX)?.len() as u64, THREE);
    kill_connections(&stub);
    let seen = (0..POLLS).any(|_| {
        is_dropped(&link) || {
            sleep(Duration::from_millis(POLL_MS));
            false
        }
    });
    assert!(seen, "the disconnection was not seen");
    {
        let mut state = lock(&stub.hub);
        state.consumer_delivered = THREE;
        pull("1 2 3 9")(&mut state);
    }
    assert_eq!(fetch_batch(&link, FETCH_MAX)?.len() as u64, FOUR);
    wait_until(&stub, |state| state.infos.len() as u64 == TWO)?;
    pull("10")(&mut lock(&stub.hub));
    assert_eq!(fetch_batch(&link, FETCH_MAX)?.len(), 1);
    assert_eq!(link.pulls.lost.load(Ordering::SeqCst), FIVE);
    assert_eq!(link.pulls.lost_total.load(Ordering::SeqCst), FIVE);
    Ok(())
}


#[test]
fn the_counts_saturate_and_a_zero_is_no_hole() -> TestResult {
    let pulls = PullCounts::default();
    count_hole(&pulls, 0, FIVE);
    assert_eq!(pulls.lost_before.load(Ordering::SeqCst), 0);
    count_hole(&pulls, u64::MAX - 1, SIX);
    count_hole(&pulls, FIVE, EIGHT);
    assert_eq!(pulls.lost.load(Ordering::SeqCst), u64::MAX);
    assert_eq!(pulls.lost_total.load(Ordering::SeqCst), u64::MAX);
    assert_eq!(pulls.lost_before.load(Ordering::SeqCst), EIGHT);
    assert_eq!(missing(&[(1, u64::MAX), (1, THREE)]), u64::MAX);
    assert_eq!(missing(&[(0, u64::MAX)]), u64::MAX);
    Ok(())
}
