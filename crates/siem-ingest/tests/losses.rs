#[path = "losses_support/types.rs"]
mod losses_types;
mod nats_stub;


use core_audit::error::AuditError;
use core_audit::log::{append, genesis_log};
use core_audit::model::NewEntry;
use core_config::main_helpers::checked_multi_thread_runtime;
use core_config::reload::{current_config, ReloadEngine};
use losses_types::{Sink, Step, TestResult};
use nats_stub::{kill_connections, lock, start_stub, wait_until, Queued, Stub, StubState};
use siem_ingest::batcher::new_batcher;
use siem_ingest::losses::{count_hole, missing, MAX_SUSPECTED};
use siem_ingest::model::{AckAction, Delivery, Link, LoopReport, Position, PullCounts, SessionTarget, Unsettled, Wiring};
use siem_ingest::nats::{confirm_losses, fetch_batch, handed_back_limit, nats_wiring, nats_wiring_with, open_session, siem_target};
use siem_ingest::pipeline::{new_pipeline, run_loop_capped};
use siem_ingest::settings::{open_settings, IngestSettings, LIMIT_MAX_BATCH_MESSAGES};
use siem_ingest::types::ClockFn;
use siem_ingest::unsettled::{forget_above, note_answer, note_given};
use std::collections::{BTreeSet, HashMap};
use std::error::Error;
use std::fs;
use std::io;
use std::sync::atomic::{AtomicI64, AtomicU64, AtomicUsize, Ordering};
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


const ONE_ATTEMPT: &str = "max_batch_messages: 3\nretry_attempts: 1\n";


const REFUSED_LINE: &str = "events handed back to the bus were dropped before they were stored";


const OLDEST_LINE: &str = "too many events handed back to the bus, the oldest counted lost unchecked";


const UNKNOWN_LINE: &str = "the acknowledgement token is unknown to the NATS session";


const NO_SESSION_LINE: &str = "no NATS session is open";


/// Far past the age at which an open batch is flushed.
const AGED_SECONDS: i64 = 3_600;


/// A server payload limit and a pull byte cap under the size of one message, so that this message is fetched alone.
const SMALL_CAP: &str = "max_batch_bytes: 4096\nmax_message_bytes: 1024\n";


const SMALL_LIMIT: usize = 512;


const LARGE: usize = 6000;


const ALWAYS: usize = usize::MAX;


const SHORT_REQUEST_MS: u64 = 3_000;


/// The timer wheel of the paused clock may end a deadline one tick late.
const TICK_MS: u128 = 1;


const LAB_PENDING: i64 = 1000;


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


/// A store that refuses its inserts up to this one and takes the later ones.
fn refusing(inserts: usize) -> Sink {
    let seen = AtomicUsize::new(0);
    Box::new(move |_tenant, _documents| {
        if seen.fetch_add(1, Ordering::SeqCst) < inserts {
            Err("the store is down".into())
        } else {
            Ok(())
        }
    })
}


fn drive_wiring(
    stub: &Stub,
    wiring: Wiring,
    engine: &Arc<ReloadEngine<IngestSettings>>,
    steps: Vec<Step>,
) -> Result<Outcome, Box<dyn Error + Send + Sync>> {
    drive_with_sink(stub, wiring, engine, (refusing(0), steps))
}


fn drive_with_sink(
    stub: &Stub,
    wiring: Wiring,
    engine: &Arc<ReloadEngine<IngestSettings>>,
    (sink, steps): (Sink, Vec<Step>),
) -> Result<Outcome, Box<dyn Error + Send + Sync>> {
    drive_with_clock(stub, wiring, engine, (sink, Box::new(|| OffsetDateTime::UNIX_EPOCH), steps))
}


fn drive_with_clock(
    stub: &Stub,
    wiring: Wiring,
    engine: &Arc<ReloadEngine<IngestSettings>>,
    (sink, clock, steps): (Sink, Box<ClockFn>, Vec<Step>),
) -> Result<Outcome, Box<dyn Error + Send + Sync>> {
    LazyLock::force(&ANCHOR);
    let pulls = Arc::clone(&wiring.pulls);
    let batcher = new_batcher(Arc::clone(engine), sink, clock, Box::new(|_delay| {}));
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


/// The production loop over a store that refuses its first inserts, three messages a batch, one attempt each.
fn drive_refused(refusals: usize, configure: impl FnOnce(&mut StubState), mut steps: Vec<Step>) -> Result<Outcome, Box<dyn Error + Send + Sync>> {
    let stub = start_stub(None, configure)?;
    let dir = tempdir()?;
    let engine = engine_for(&dir, &stub, ONE_ATTEMPT)?;
    steps.push(quiet());
    let wiring = nats_wiring(Arc::clone(&engine))?;
    drive_with_sink(&stub, wiring, &engine, (refusing(refusals), steps))
}


fn refused_total(refusals: usize, steps: Vec<Step>) -> Result<u64, Box<dyn Error + Send + Sync>> {
    let outcome = drive_refused(refusals, |_state| {}, steps)?;
    assert_eq!((outcome.report.lost, outcome.left), (outcome.total, 0));
    assert!(!outcome.logs.contains(OLDEST_LINE), "{}", outcome.logs);
    Ok(outcome.total)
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


#[test]
fn events_the_store_refused_and_the_bus_dropped_are_lost() -> TestResult {
    let refused = || floor_at(0, pull("1 2 3"));
    assert_eq!(refused_total(ALWAYS, vec![refused(), quiet()])?, 0);
    assert_eq!(refused_total(ALWAYS, vec![refused(), floor_at(TWO, quiet())])?, TWO);
    let outcome = drive_refused(ALWAYS, |_state| {}, vec![refused(), floor_at(THREE, quiet()), quiet()])?;
    assert_eq!(
        (outcome.report.lost, outcome.total, outcome.before, outcome.left),
        (THREE, THREE, FOUR, 0)
    );
    assert_eq!(outcome.logs.matches(REFUSED_LINE).count(), 1, "{}", outcome.logs);
    assert!(outcome.logs.contains("lost=3 sequence=4"), "{}", outcome.logs);
    assert_eq!(refused_total(0, vec![refused(), floor_at(THREE, quiet())])?, 0);
    Ok(())
}


#[test]
fn a_refused_event_that_comes_back_and_is_stored_is_not_lost() -> TestResult {
    let back = || vec![floor_at(0, pull("1 2 3")), pull("1 2 3"), floor_at(THREE, quiet())];
    assert_eq!(refused_total(1, back())?, 0);
    assert_eq!(refused_total(ALWAYS, back())?, THREE);
    let terminated: Step = Box::new(|state| put(state, "2", message(EVENT, MANY_HEADERS)));
    assert_eq!(
        refused_total(1, vec![floor_at(0, pull("1 2 3")), terminated, floor_at(THREE, quiet())])?,
        TWO
    );
    let in_flight = vec![floor_at(0, pull("1 2 3")), pull("1 2"), floor_at(THREE, quiet()), pull("4"), quiet()];
    assert_eq!(refused_total(1, in_flight)?, 1);
    Ok(())
}


#[test]
fn a_hole_and_a_refused_batch_are_counted_together() -> TestResult {
    let steps = vec![floor_at(0, pull("1 2 3")), pull("9"), floor_at(EIGHT, quiet())];
    let outcome = drive_refused(1, |_state| {}, steps)?;
    assert_eq!((outcome.total, outcome.before), (EIGHT, NINE));
    let refused_last = vec![floor_at(0, pull("1 2")), pull("6"), floor_at(SIX, quiet())];
    let mixed = drive_refused(1, |_state| {}, refused_last)?;
    assert_eq!((mixed.total, mixed.before), (SIX, SEVEN));
    Ok(())
}


/// The session is replaced while the batch is open, so no acknowledgement of it reaches the bus: only what the store said decides.
#[test]
fn a_batch_of_a_replaced_session_is_lost_when_refused_and_not_when_stored() -> TestResult {
    let replaced = || vec![floor_at(0, pull("1 2")), broken_pull(TWO), pull("3")];
    let then = |floor: u64| replaced().into_iter().chain([floor_at(floor, quiet())]).collect::<Vec<Step>>();
    let refused = drive_refused(ALWAYS, |_state| {}, then(THREE))?;
    assert_eq!((refused.total, refused.report.fetch_failures), (THREE, 1));
    assert_eq!(refused.logs.matches(UNKNOWN_LINE).count() as u64, TWO, "{}", refused.logs);
    assert_eq!(refused_total(ALWAYS, then(0))?, 0);
    let stored = drive_refused(0, |_state| {}, then(THREE))?;
    assert_eq!(stored.total, 0);
    assert_eq!(stored.logs.matches(UNKNOWN_LINE).count() as u64, TWO, "{}", stored.logs);
    Ok(())
}


/// After a replaced session the bus delivers again what the pipeline still holds: two copies of one event, of which one stored is enough.
#[test]
fn one_stored_copy_of_an_event_is_enough() -> TestResult {
    let copies = || {
        vec![
            floor_at(0, pull("1 2")),
            broken_pull(TWO),
            pull("3 1 2"),
            floor_at(NINE, pull("4")),
            quiet(),
        ]
    };
    assert_eq!(refused_total(1, copies())?, 1);
    let stored_then_refused: Sink = {
        let first = AtomicUsize::new(0);
        Box::new(move |_tenant, _documents| {
            if first.fetch_add(1, Ordering::SeqCst) == 0 {
                Ok(())
            } else {
                Err("the store is down".into())
            }
        })
    };
    let stub = start_stub(None, |_state| {})?;
    let dir = tempdir()?;
    let engine = engine_for(&dir, &stub, ONE_ATTEMPT)?;
    let outcome = drive_with_sink(&stub, nats_wiring(Arc::clone(&engine))?, &engine, (stored_then_refused, copies()))?;
    assert_eq!((outcome.total, outcome.before), (1, FIVE));
    Ok(())
}


#[test]
fn a_dead_letter_settles_an_event_only_when_it_was_published() -> TestResult {
    let mixed = |fail: bool| -> Step {
        Box::new(move |state| {
            state.consumer_floor = Some(0);
            state.fail_publish = fail;
            put(state, "1", message(MALFORMED, 0));
            put(state, "2", message(EVENT, 0));
            put(state, "3", message(EVENT, 0));
        })
    };
    let published = drive_refused(ALWAYS, |_state| {}, vec![mixed(false), floor_at(THREE, quiet())])?;
    assert_eq!((published.report.dead_lettered, published.total), (1, TWO));
    let failed = drive_refused(ALWAYS, |_state| {}, vec![mixed(true), floor_at(THREE, quiet())])?;
    assert_eq!((failed.report.dead_letter_failed, failed.total), (1, THREE));
    Ok(())
}


#[test]
fn past_the_pending_limit_of_the_durable_the_oldest_refused_event_is_counted_at_once() -> TestResult {
    let limited = |limit: i64| move |state: &mut StubState| state.config_patch = Some(serde_json::json!({"max_ack_pending": limit}));
    let two_batches = || vec![floor_at(0, pull("1 2 3")), pull("4 5 6")];
    let full = drive_refused(ALWAYS, limited(FIVE as i64), two_batches())?;
    assert_eq!((full.total, full.report.lost, full.before), (1, 1, TWO));
    assert_eq!(full.logs.matches(OLDEST_LINE).count(), 1, "{}", full.logs);
    assert!(full.logs.contains("count=1 limit=5"), "{}", full.logs);
    let rest = two_batches().into_iter().chain([quiet(), floor_at(SIX, quiet())]).collect();
    assert_eq!(drive_refused(ALWAYS, limited(FIVE as i64), rest)?.total, SIX);
    let dropped = two_batches().into_iter().chain([floor_at(SIX, quiet())]).collect();
    let checked = drive_refused(ALWAYS, limited(FIVE as i64), dropped)?;
    assert_eq!((checked.total, checked.logs.contains(OLDEST_LINE)), (SIX, false));
    let exact = drive_refused(ALWAYS, limited(SIX as i64), two_batches())?;
    assert_eq!((exact.total, exact.logs.contains(OLDEST_LINE)), (0, false));
    let unlimited = drive_refused(ALWAYS, limited(-1), two_batches())?;
    assert_eq!((unlimited.total, unlimited.logs.contains(OLDEST_LINE)), (0, false));
    assert_eq!(handed_back_limit(-1), LIMIT_MAX_BATCH_MESSAGES);
    assert_eq!(handed_back_limit(LAB_PENDING), LAB_PENDING as usize);
    Ok(())
}


#[test]
fn a_stream_that_restarts_lower_keeps_only_the_refused_events_below_its_position() -> TestResult {
    let steps = vec![
        floor_at(0, pull("490 491 492")),
        broken_pull(RESTORED),
        quiet(),
        floor_at(FAR_AHEAD, quiet()),
    ];
    let outcome = drive_refused(ALWAYS, |_state| {}, steps)?;
    assert_eq!((outcome.total, outcome.before), (1, RESTORED + 1));
    assert!(outcome.logs.contains("seen=492 delivered=490 unchecked=2"), "{}", outcome.logs);
    let mut unsettled = Unsettled {
        given: HashMap::from([(1, THREE), (TWO, FOUR)]),
        holders: HashMap::from([(THREE, 1), (FOUR, TWO)]),
        handed_back: BTreeSet::from([TWO, THREE, FIVE, SIX]),
    };
    assert_eq!(forget_above(&mut unsettled, THREE), TWO);
    let kept = Unsettled {
        given: HashMap::from([(1, THREE)]),
        holders: HashMap::from([(THREE, 1)]),
        handed_back: BTreeSet::from([TWO, THREE]),
    };
    assert_eq!(unsettled, kept);
    Ok(())
}


fn given(token: u64, stream_sequence: Option<u64>) -> Delivery {
    Delivery {
        subject: String::new(),
        payload: Vec::new(),
        token,
        message_ids: Vec::new(),
        stored_nanos: None,
        stream_sequence,
    }
}


#[test]
fn every_answer_leaves_nothing_in_flight_behind() -> TestResult {
    let mut unsettled = Unsettled::default();
    note_given(&mut unsettled, &[given(1, Some(NINE)), given(TWO, Some(NINE)), given(THREE, None)]);
    note_answer(&mut unsettled, THREE, AckAction::Nak);
    note_answer(&mut unsettled, TWO, AckAction::Nak);
    assert_eq!(unsettled.handed_back, BTreeSet::from([NINE]));
    note_answer(&mut unsettled, TWO, AckAction::Ack);
    assert_eq!(unsettled.handed_back, BTreeSet::from([NINE]));
    note_answer(&mut unsettled, 1, AckAction::Ack);
    assert_eq!(unsettled, Unsettled::default());
    Ok(())
}


#[test]
fn a_lone_refusal_leaves_nothing_in_flight_behind() -> TestResult {
    let mut unsettled = Unsettled::default();
    note_given(&mut unsettled, &[given(1, Some(NINE))]);
    note_answer(&mut unsettled, 1, AckAction::Nak);
    let waiting = Unsettled {
        handed_back: BTreeSet::from([NINE]),
        ..Unsettled::default()
    };
    assert_eq!(unsettled, waiting);
    Ok(())
}


/// The pull that fails drops the session, then the open batch comes of age in the same cycle: its refusal finds no session and still counts.
#[test]
fn a_batch_refused_while_no_session_is_open_is_lost() -> TestResult {
    let seconds = Arc::new(AtomicI64::new(0));
    let later = Arc::clone(&seconds);
    let aged_broken: Step = Box::new(move |state| {
        later.store(AGED_SECONDS, Ordering::SeqCst);
        broken_pull(TWO)(state);
    });
    let stub = start_stub(None, |_state| {})?;
    let dir = tempdir()?;
    let engine = engine_for(&dir, &stub, ONE_ATTEMPT)?;
    let clock = Box::new(move || OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(seconds.load(Ordering::SeqCst)));
    let steps = vec![floor_at(0, pull("1 2")), aged_broken, floor_at(TWO, quiet()), quiet()];
    let outcome = drive_with_clock(&stub, nats_wiring(Arc::clone(&engine))?, &engine, (refusing(ALWAYS), clock, steps))?;
    assert_eq!(outcome.logs.matches(NO_SESSION_LINE).count() as u64, TWO, "{}", outcome.logs);
    assert_eq!((outcome.total, outcome.report.lost, outcome.before), (TWO, TWO, THREE));
    assert_eq!(outcome.report.fetch_failures, 1);
    Ok(())
}


#[test]
fn a_refused_batch_is_still_followed_after_the_session_is_opened_again() -> TestResult {
    let reopened = |delivered: u64| vec![floor_at(0, pull("1 2 3")), broken_pull(delivered), floor_at(delivered, quiet())];
    assert_eq!(refused_total(ALWAYS, reopened(THREE))?, THREE);
    assert_eq!(refused_total(ALWAYS, reopened(FIVE))?, FIVE);
    Ok(())
}


#[test]
fn a_floor_the_server_does_not_give_leaves_the_refused_batch_followed() -> TestResult {
    let unanswered: Step = Box::new(|state| state.fail_info = true);
    let answered: Step = Box::new(|state| state.fail_info = false);
    let steps = vec![floor_at(0, pull("1 2 3")), unanswered, floor_at(THREE, answered)];
    let outcome = drive_refused(ALWAYS, |_state| {}, steps)?;
    assert_eq!((outcome.total, outcome.report.lost, outcome.before), (THREE, THREE, FOUR));
    assert_eq!(outcome.logs.matches(UNCHECKED_LINE).count(), 1, "{}", outcome.logs);
    Ok(())
}


#[test]
fn the_bound_on_refused_events_holds_while_the_server_gives_no_floor() -> TestResult {
    let limited = |state: &mut StubState| state.config_patch = Some(serde_json::json!({"max_ack_pending": FIVE}));
    let unanswered: Step = Box::new(|state| state.fail_info = true);
    let outcome = drive_refused(ALWAYS, limited, vec![floor_at(0, pull("1 2 3")), pull("4 5 6"), unanswered])?;
    assert_eq!((outcome.total, outcome.before), (1, TWO));
    assert!(outcome.logs.contains("count=1 limit=5"), "{}", outcome.logs);
    assert!(outcome.logs.contains(UNCHECKED_LINE), "{}", outcome.logs);
    Ok(())
}


#[test]
fn a_refused_batch_under_a_filter_on_one_tenant_is_not_followed() -> TestResult {
    let stub = start_stub(None, |state| {
        state.config_patch = Some(serde_json::json!({"filter_subject": TENANT_FILTER}))
    })?;
    let dir = tempdir()?;
    let engine = engine_for(&dir, &stub, ONE_ATTEMPT)?;
    let target = SessionTarget {
        filter_subject: TENANT_FILTER.to_owned(),
        ..siem_target()
    };
    let wiring = nats_wiring_with(Arc::clone(&engine), checked_multi_thread_runtime, target)?;
    let outcome = drive_with_sink(&stub, wiring, &engine, (refusing(ALWAYS), vec![pull("1 2 3"), quiet(), quiet()]))?;
    assert_eq!((outcome.total, lock(&stub.hub).infos.len()), (0, 1));
    Ok(())
}


#[test]
fn a_reader_of_every_tenant_under_another_name_counts_too() -> TestResult {
    let stub = start_stub(None, |_state| {})?;
    let dir = tempdir()?;
    let engine = engine_for(&dir, &stub, "")?;
    let target = SessionTarget {
        connection_name: "detection".to_owned(),
        ..siem_target()
    };
    let wiring = nats_wiring_with(Arc::clone(&engine), checked_multi_thread_runtime, target)?;
    let outcome = drive_wiring(&stub, wiring, &engine, vec![pull("1 2 3"), pull("9"), quiet()])?;
    assert_eq!((outcome.report.lost, outcome.total), (FIVE, FIVE));
    Ok(())
}


#[test]
fn a_message_fetched_alone_counts_as_an_arrival() -> TestResult {
    let stub = start_stub(None, |state| state.max_payload = SMALL_LIMIT)?;
    let dir = tempdir()?;
    let engine = engine_for(&dir, &stub, SMALL_CAP)?;
    let alone = |sequence: &'static str| -> Step { Box::new(move |state| put(state, sequence, message(&"x".repeat(LARGE), 0))) };
    let steps = vec![pull("1 2 3"), alone("4"), pull("5"), alone("9"), quiet()];
    let outcome = drive_wiring(&stub, nats_wiring(Arc::clone(&engine))?, &engine, steps)?;
    assert_eq!((outcome.total, outcome.before, outcome.report.head_pulled_alone), (THREE, NINE, TWO));
    Ok(())
}


#[test]
fn a_loss_found_before_a_pull_that_fails_is_reported_by_the_next_cycle() -> TestResult {
    let outcome = drive(vec![pull("1 2 3"), floor_at(NINE, pull("9")), broken_pull(NINE), quiet()])?;
    assert_eq!((outcome.report.lost, outcome.total, outcome.left), (FIVE, FIVE, 0));
    assert_eq!(outcome.report.fetch_failures, 1);
    assert_eq!(outcome.logs.matches(LOSS_LINE).count(), 1, "{}", outcome.logs);
    Ok(())
}


/// The clock of the runtime is paused once the session is open, so only the deadline of the question moves it.
#[test]
fn a_floor_the_server_never_gives_is_waited_for_until_the_request_deadline() -> TestResult {
    LazyLock::force(&ANCHOR);
    let stub = start_stub(None, |_state| {})?;
    let dir = tempdir()?;
    let engine = engine_for(&dir, &stub, "")?;
    let opened_with = current_config(&engine);
    let asked_with = IngestSettings {
        nats_request_timeout_ms: SHORT_REQUEST_MS,
        ..IngestSettings::clone(&opened_with)
    };
    let suspected = Position {
        highest: NINE,
        suspected: vec![(FOUR, EIGHT)],
        ..Position::default()
    };
    let mut position = suspected.clone();
    let pulls = PullCounts::default();
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let waited = runtime.block_on(async {
        let session = open_session(&opened_with, &siem_target()).await?;
        lock(&stub.hub).silent_info = true;
        tokio::time::pause();
        let start = tokio::time::Instant::now();
        confirm_losses(&session, &asked_with, &mut position, &pulls).await;
        Ok::<_, Box<dyn Error + Send + Sync>>(start.elapsed().as_millis())
    })?;
    assert!(
        (u128::from(SHORT_REQUEST_MS)..=u128::from(SHORT_REQUEST_MS) + TICK_MS).contains(&waited),
        "{waited} ms"
    );
    assert_eq!((position, pulls.lost_total.load(Ordering::SeqCst)), (suspected, 0));
    Ok(())
}
