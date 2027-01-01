//! One line per machine for its heartbeats: what it says, how often, what bounds it, and that a slow bus costs the events nothing. Tokio's clock moves only by hand.


mod common;
#[path = "../../siem-ingest/tests/nats_stub/mod.rs"]
mod nats_stub;


use agent_channel::model::Identity;
use agent_channel::proto::EventBatch;
use common::types::TestResult;
use core_audit::log::{append, genesis_log};
use core_config::reload::ReloadContext;
use core_config::rfc3339::{parse_rfc3339, Rfc3339Refusals};
use event_gateway::beat::{
    count_beat, has_place, lock_told, new_desk, publish_beats, queue_beat, start_beats, BEAT_INDEX, BEAT_QUEUE, BEAT_SPACING, MAX_BEAT_AGE,
    MAX_BEAT_AGENTS,
};
use event_gateway::model::{BeatDesk, BeatEnd, BeatLine, Gateway, RefusalCounts, Refusals, SummaryTask, LIMIT_COUNT};
use event_gateway::publish::{gateway_sink, log_summary, refusal_counts};
use event_gateway::session::{new_gateway, session_for, settings_of};
use event_gateway::settings::open_settings;
use nats_stub::{kill_connections, lock, start_stub, wait_until, Stub, StubState};
use serde_json::{json, Value};
use siem_ingest::identity::{agent_from_ids, MAX_AGENT_ID_BYTES};
use siem_ingest::types::ClockFn;
use std::collections::HashMap;
use std::error::Error;
use std::fs;
use std::io::{self, Write};
use std::sync::atomic::Ordering;
use std::sync::mpsc::{channel, Sender};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;
use tempfile::{tempdir, TempDir};
use tokio::sync::mpsc::Receiver;
use tokio::time::{advance, pause, Instant};
use tracing::Dispatch;


const HANG_GUARD: Duration = Duration::from_secs(600);


const PING_MS: u64 = 600_000;


/// Longer than any time a test moves the clock by, so a held publish does not fail meanwhile.
const PATIENT_MS: u64 = 600_000;


const MAX_TURNS: usize = 100_000;


const TICK: Duration = Duration::from_millis(1);


const START: &str = "2026-12-26T10:00:00.125Z";


const START_MILLIS: &str = "1798279200125";


const FLEET: usize = 2000;


const ACCEPTED: usize = 1025;


const LEFT_OUT: usize = 975;


const TWO: usize = 2;


const TWO_LINES: u64 = 2;


const QUEUED_LINES: u64 = 1024;


const SPACING: Duration = Duration::from_secs(25);


const FORTY: Duration = Duration::from_secs(40);


const FIVE_MINUTES: Duration = Duration::from_secs(300);


static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(tracing_subscriber::fmt().with_writer(io::sink).finish()));


#[derive(Clone)]
struct Capture(Arc<Mutex<Vec<u8>>>);


impl Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().map_err(|_| io::Error::other("poisoned"))?.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


struct Rig {
    _dir: TempDir,
    _release: Sender<()>,
    gateway: Arc<Gateway>,
}


/// The gateway with its NATS session open, then the clock stopped: a running blocking task keeps tokio from moving it while real sockets are waited for.
async fn rig(stub: &Stub, extra: &str) -> Result<Rig, Box<dyn Error + Send + Sync>> {
    let dir = tempdir()?;
    let path = dir.path().join("gateway.yaml");
    fs::write(
        &path,
        format!(
            "nats_url: \"nats://127.0.0.1:{}\"\nping_interval_ms: {PING_MS}\npublish_timeout_ms: {PATIENT_MS}\n{extra}",
            stub.port
        ),
    )?;
    let log = genesis_log(io::sink());
    let engine = Arc::new(open_settings(
        path.clone(),
        Box::new(move |entry| append(&log, entry)),
        ReloadContext {
            actor_id: "test".to_owned(),
            tenant: core_audit::tenant::PLATFORM_TENANT.to_owned(),
            module: "event-gateway".to_owned(),
            target: path.display().to_string(),
            origin: "test".to_owned(),
        },
    )?);
    let gateway = Arc::new(new_gateway(engine));
    session_for(&gateway, &settings_of(&gateway)).await?;
    let (release, released) = channel::<()>();
    tokio::task::spawn_blocking(move || released.recv_timeout(HANG_GUARD).is_ok());
    pause();
    Ok(Rig {
        _dir: dir,
        _release: release,
        gateway,
    })
}


/// A wall clock that starts at `START` and follows tokio's.
fn wall_clock() -> Result<Box<ClockFn>, Box<dyn Error + Send + Sync>> {
    let start = parse_rfc3339(START, &Rfc3339Refusals::default())?;
    let origin = Instant::now();
    Ok(Box::new(move || start + origin.elapsed()))
}


struct Desk {
    desk: BeatDesk,
    _publishing: SummaryTask,
}


fn open_desk(rig: &Rig) -> Result<Desk, Box<dyn Error + Send + Sync>> {
    let (desk, waiting) = new_desk(&rig.gateway.refusals, wall_clock()?);
    let handle = tokio::spawn(publish_beats(Arc::clone(&rig.gateway), waiting));
    Ok(Desk {
        desk,
        _publishing: SummaryTask { handle },
    })
}


fn lone_desk() -> Result<(BeatDesk, Receiver<BeatLine>), Box<dyn Error + Send + Sync>> {
    Ok(new_desk(&Arc::new(Refusals::default()), wall_clock()?))
}


fn machine(name: &str) -> Identity {
    Identity {
        tenant: "lab".to_owned(),
        agent_id: name.to_owned(),
    }
}


fn numbered(rank: usize) -> Identity {
    machine(&format!("m{rank}"))
}


fn counts(rig: &Rig) -> RefusalCounts {
    refusal_counts(&rig.gateway.refusals)
}


async fn until(stub: &Stub, condition: impl Fn(&StubState) -> bool + Send + 'static) -> TestResult {
    let shared = Stub {
        port: stub.port,
        hub: Arc::clone(&stub.hub),
    };
    tokio::task::spawn_blocking(move || wait_until(&shared, condition)).await??;
    Ok(())
}


/// Lets the other tasks run until `reached`, without moving the clock.
async fn settled(reached: impl Fn() -> bool) -> TestResult {
    let mut done = reached();
    let mut turns = 0;
    while !done && turns < MAX_TURNS {
        tokio::task::spawn_blocking(std::thread::yield_now).await?;
        done = reached();
        turns += 1;
    }
    if done {
        Ok(())
    } else {
        Err("the condition was not reached".into())
    }
}


#[derive(Debug, PartialEq)]
struct Sent {
    id: String,
    subject: String,
    event: Value,
}


/// The published messages in the order the stub got them.
fn sent(stub: &Stub) -> Result<Vec<Sent>, Box<dyn Error + Send + Sync>> {
    lock(&stub.hub)
        .published
        .iter()
        .map(|message| {
            Ok(Sent {
                id: message.headers.split("Nats-Msg-Id: ").nth(1).ok_or("no message id")?.trim().to_owned(),
                subject: message.subject.clone(),
                event: serde_json::from_slice(&message.payload)?,
            })
        })
        .collect()
}


fn times(stub: &Stub) -> Result<Vec<Value>, Box<dyn Error + Send + Sync>> {
    Ok(sent(stub)?
        .iter()
        .filter_map(|message| message.event.get("@timestamp").cloned())
        .collect())
}


fn agents(stub: &Stub) -> Result<Vec<String>, Box<dyn Error + Send + Sync>> {
    Ok(sent(stub)?
        .iter()
        .filter_map(|message| message.id.split(':').nth(1).map(str::to_owned))
        .collect())
}


#[tokio::test]
async fn a_heartbeat_gives_one_line_of_its_machine_whose_id_siem_ingest_reads_back() -> TestResult {
    let stub = start_stub(None, |_| {})?;
    let rig = rig(&stub, "").await?;
    let (sink, _publishing) = start_beats(&rig.gateway, wall_clock()?);
    sink(&machine("agent-1"), "0.1.0");
    sink(&machine("agent-1"), "0.1.0");
    until(&stub, |state| !state.published.is_empty()).await?;
    settled(|| counts(&rig).beats_published == 1).await?;
    let event = json!({
        "@timestamp": START,
        "ecs": {"version": "8.11"},
        "event": {"kind": "state", "category": ["package"], "type": ["info"], "dataset": "ostyr.agent.beat"},
        "package": {"name": "ostyr-agent", "version": "0.1.0"},
        "tenant": "lab",
    });
    let id = format!("lab:agent-1:{START_MILLIS}:4294967295");
    let expected = Sent {
        id: id.clone(),
        subject: "events.lab".to_owned(),
        event,
    };
    assert_eq!(sent(&stub)?, vec![expected]);
    assert_eq!(
        agent_from_ids(&[id], "lab", MAX_AGENT_ID_BYTES).map_err(|refusal| refusal.to_string())?,
        "agent-1"
    );
    let told = counts(&rig);
    assert_eq!((told.beats_published, told.beats_skipped, told.beats_failed), (1, 1, 0));
    kill_connections(&stub);
    Ok(())
}


#[test]
fn the_rank_of_a_beat_is_above_every_line_of_a_batch() -> TestResult {
    const { assert!(BEAT_INDEX > LIMIT_COUNT) }
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_machine_gives_one_line_in_25_seconds_and_another_machine_has_its_own() -> TestResult {
    let (desk, mut waiting) = lone_desk()?;
    let (one, other) = (machine("agent-1"), machine("agent-2"));
    let same_name = Identity {
        tenant: "office".to_owned(),
        ..one.clone()
    };
    assert_eq!(queue_beat(&desk, &one, "1"), None);
    assert_eq!(queue_beat(&desk, &other, "1"), None);
    assert_eq!(queue_beat(&desk, &same_name, "1"), None);
    advance(SPACING - TICK).await;
    assert_eq!(queue_beat(&desk, &one, "2"), Some(BeatEnd::Skipped));
    advance(TICK).await;
    assert_eq!(queue_beat(&desk, &one, "2"), None);
    advance(SPACING - TICK).await;
    assert_eq!(queue_beat(&desk, &one, "3"), Some(BeatEnd::Skipped));
    drop(desk);
    let lines: Vec<(Identity, String)> = (0..BEAT_QUEUE)
        .map_while(|_| waiting.try_recv().ok())
        .map(|line| (line.identity, line.version))
        .collect();
    let expected = [(one.clone(), "1"), (other, "1"), (same_name, "1"), (one, "2")];
    assert_eq!(lines, expected.map(|(identity, version)| (identity, version.to_owned())));
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn an_identity_that_is_no_subject_token_gives_no_line_and_takes_no_place() -> TestResult {
    let (desk, mut waiting) = lone_desk()?;
    for (tenant, agent) in [
        ("lab", "pc.corp"),
        ("lab", "a:b"),
        ("lab", ""),
        ("lab.b", "agent-1"),
        ("-lab", "agent-1"),
        ("a:b", "agent-1"),
        ("*", "agent-1"),
    ] {
        let strange = Identity {
            tenant: tenant.to_owned(),
            agent_id: agent.to_owned(),
        };
        assert_eq!(queue_beat(&desk, &strange, "1"), Some(BeatEnd::Refused), "{strange:?}");
    }
    assert!(lock_told(&desk).is_empty());
    assert!(waiting.try_recv().is_err());
    Ok(())
}


#[tokio::test]
async fn a_held_bus_keeps_1025_lines_drops_the_rest_and_gives_them_in_order() -> TestResult {
    let stub = start_stub(None, |_| {})?;
    let rig = rig(&stub, "").await?;
    let Desk { desk, _publishing } = open_desk(&rig)?;
    let held = rig.gateway.link.lock().await;
    assert_eq!(queue_beat(&desk, &numbered(0), "1"), None);
    settled(|| desk.queue.capacity() == BEAT_QUEUE).await?;
    let ends: Vec<Option<BeatEnd>> = (1..FLEET).map(|rank| queue_beat(&desk, &numbered(rank), "1")).collect();
    let (kept, left): (Vec<_>, Vec<_>) = ends.into_iter().partition(Option::is_none);
    assert_eq!((kept.len() + 1, left.len()), (ACCEPTED, LEFT_OUT));
    assert!(left.iter().all(|end| *end == Some(BeatEnd::QueueFull)));
    assert_eq!(lock_told(&desk).len(), ACCEPTED);
    drop(held);
    until(&stub, |state| state.published.len() == ACCEPTED).await?;
    settled(|| counts(&rig).beats_published == QUEUED_LINES + 1).await?;
    assert_eq!(agents(&stub)?, (0..ACCEPTED).map(|rank| format!("m{rank}")).collect::<Vec<_>>());
    assert_eq!(queue_beat(&desk, &numbered(ACCEPTED), "1"), None);
    kill_connections(&stub);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_full_table_refuses_a_new_machine_until_the_spacing_of_another_is_over() -> TestResult {
    let (desk, _waiting) = lone_desk()?;
    lock_told(&desk).insert(numbered(0), Instant::now());
    advance(TICK).await;
    let later = Instant::now();
    lock_told(&desk).extend((1..MAX_BEAT_AGENTS).map(|rank| (numbered(rank), later)));
    let newcomer = machine("newcomer");
    advance(BEAT_SPACING - TICK - TICK).await;
    assert_eq!(queue_beat(&desk, &newcomer, "1"), Some(BeatEnd::TableFull));
    assert_eq!(lock_told(&desk).len(), MAX_BEAT_AGENTS);
    advance(TICK).await;
    assert_eq!(queue_beat(&desk, &numbered(0), "1"), None);
    assert_eq!(queue_beat(&desk, &newcomer, "1"), Some(BeatEnd::TableFull));
    advance(TICK).await;
    assert_eq!(queue_beat(&desk, &newcomer, "1"), None);
    assert_eq!(lock_told(&desk).len(), TWO);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn the_last_place_of_the_table_is_given_and_nothing_is_forgotten_before() -> TestResult {
    let old = Instant::now();
    let mut told: HashMap<Identity, Instant> = (1..MAX_BEAT_AGENTS).map(|rank| (numbered(rank), old)).collect();
    advance(BEAT_SPACING).await;
    assert!(has_place(&mut told, &machine("last"), Instant::now()));
    assert_eq!(told.len(), MAX_BEAT_AGENTS - 1);
    Ok(())
}


#[tokio::test]
async fn a_line_keeps_the_time_of_its_heartbeat_however_late_it_is_published() -> TestResult {
    let stub = start_stub(None, |_| {})?;
    let rig = rig(&stub, "").await?;
    let Desk { desk, _publishing } = open_desk(&rig)?;
    let held = rig.gateway.link.lock().await;
    assert_eq!(queue_beat(&desk, &machine("in-hand"), "1"), None);
    settled(|| desk.queue.capacity() == BEAT_QUEUE).await?;
    assert_eq!(queue_beat(&desk, &machine("waiting"), "1"), None);
    advance(FORTY).await;
    drop(held);
    until(&stub, |state| state.published.len() == TWO).await?;
    assert_eq!(times(&stub)?, vec![json!(START), json!(START)]);
    kill_connections(&stub);
    Ok(())
}


#[tokio::test]
async fn a_line_older_than_a_minute_at_its_turn_is_dropped_and_counted() -> TestResult {
    let stub = start_stub(None, |_| {})?;
    let rig = rig(&stub, "").await?;
    let Desk { desk, _publishing } = open_desk(&rig)?;
    let held = rig.gateway.link.lock().await;
    assert_eq!(queue_beat(&desk, &machine("in-hand"), "1"), None);
    settled(|| desk.queue.capacity() == BEAT_QUEUE).await?;
    assert_eq!(queue_beat(&desk, &machine("gone"), "1"), None);
    advance(FIVE_MINUTES - MAX_BEAT_AGE - TICK).await;
    assert_eq!(queue_beat(&desk, &machine("just-late"), "1"), None);
    advance(TICK).await;
    assert_eq!(queue_beat(&desk, &machine("just-in-time"), "1"), None);
    advance(MAX_BEAT_AGE).await;
    drop(held);
    settled(|| counts(&rig).beats_published == TWO_LINES).await?;
    assert_eq!(agents(&stub)?, ["in-hand", "just-in-time"]);
    assert_eq!(times(&stub)?, vec![json!(START), json!("2026-12-26T10:04:00.125Z")]);
    assert_eq!(counts(&rig).beats_late, TWO_LINES);
    kill_connections(&stub);
    Ok(())
}


#[tokio::test]
async fn an_unanswered_beat_and_a_full_queue_take_no_place_and_no_count_of_the_events() -> TestResult {
    let stub = start_stub(None, |state| state.silent_publish = true)?;
    let rig = rig(&stub, "max_in_flight_batches: 1\n").await?;
    let Desk { desk, _publishing } = open_desk(&rig)?;
    assert_eq!(queue_beat(&desk, &numbered(0), "1"), None);
    until(&stub, |state| state.published.len() == 1).await?;
    (1..=BEAT_QUEUE).for_each(|rank| assert_eq!(queue_beat(&desk, &numbered(rank), "1"), None));
    assert_eq!(desk.queue.capacity(), 0);
    let windows = || {
        (
            rig.gateway.in_flight.load(Ordering::SeqCst),
            rig.gateway.window_attempted.load(Ordering::SeqCst),
            rig.gateway.window_confirmed.load(Ordering::SeqCst),
        )
    };
    assert_eq!(windows(), (0, 0, 0));
    lock(&stub.hub).silent_publish = false;
    let batch = EventBatch {
        sequence: 1,
        ecs_json: b"{}".to_vec(),
        ..EventBatch::default()
    };
    gateway_sink(Arc::clone(&rig.gateway))(numbered(0), batch).await?;
    assert_eq!(windows(), (0, 1, 1));
    assert_eq!(desk.queue.capacity(), 0);
    advance(Duration::from_millis(PATIENT_MS) + FORTY).await;
    settled(|| counts(&rig).beats_late == QUEUED_LINES).await?;
    assert_eq!((counts(&rig).beats_failed, windows()), (1, (0, 1, 1)));
    kill_connections(&stub);
    Ok(())
}


#[tokio::test]
async fn a_line_that_never_gets_the_session_is_given_up_after_the_two_timeouts() -> TestResult {
    let stub = start_stub(None, |_| {})?;
    let rig = rig(&stub, "").await?;
    let Desk { desk, _publishing } = open_desk(&rig)?;
    let held = rig.gateway.link.lock().await;
    assert_eq!(queue_beat(&desk, &machine("agent-1"), "1"), None);
    settled(|| desk.queue.capacity() == BEAT_QUEUE).await?;
    let settings = settings_of(&rig.gateway);
    advance(Duration::from_millis(settings.connect_timeout_ms) + Duration::from_millis(settings.publish_timeout_ms) + TICK).await;
    settled(|| counts(&rig).beats_failed == 1).await?;
    drop(held);
    assert_eq!(queue_beat(&desk, &machine("agent-1"), "1"), None);
    settled(|| counts(&rig).beats_published == 1).await?;
    assert_eq!((agents(&stub)?.len(), counts(&rig).beats_failed), (1, 1));
    kill_connections(&stub);
    Ok(())
}


#[tokio::test]
async fn a_failed_publish_is_counted_never_tried_again_and_the_next_heartbeat_is_published() -> TestResult {
    let stub = start_stub(None, |state| state.fail_publish = true)?;
    let rig = rig(&stub, "").await?;
    let Desk { desk, _publishing } = open_desk(&rig)?;
    assert_eq!(queue_beat(&desk, &machine("agent-1"), "1"), None);
    settled(|| counts(&rig).beats_failed == 1).await?;
    assert_eq!(lock(&stub.hub).published.len(), 1);
    lock(&stub.hub).fail_publish = false;
    advance(BEAT_SPACING).await;
    assert_eq!(queue_beat(&desk, &machine("agent-1"), "1"), None);
    settled(|| counts(&rig).beats_published == 1).await?;
    assert_eq!(times(&stub)?, vec![json!(START), json!("2026-12-26T10:00:25.125Z")]);
    assert_eq!(counts(&rig).beats_failed, 1);
    kill_connections(&stub);
    Ok(())
}


#[tokio::test]
async fn the_publishing_ends_with_its_task() -> TestResult {
    let stub = start_stub(None, |_| {})?;
    let rig = rig(&stub, "").await?;
    let (sink, publishing) = start_beats(&rig.gateway, wall_clock()?);
    drop(publishing);
    let mut rank = 0;
    while counts(&rig).beats_queue_full == 0 && rank < BEAT_QUEUE {
        tokio::task::yield_now().await;
        sink(&numbered(rank), "1");
        rank += 1;
    }
    assert_eq!(counts(&rig).beats_queue_full, 1);
    assert!(rank < BEAT_QUEUE);
    Ok(())
}


#[test]
fn each_end_has_its_counter_and_only_a_lost_line_is_warned_about() -> TestResult {
    LazyLock::force(&ANCHOR);
    let refusals = Refusals::default();
    let captured = Capture(Arc::new(Mutex::new(Vec::new())));
    let writer = captured.clone();
    let subscriber = tracing_subscriber::fmt().with_ansi(false).with_writer(move || writer.clone()).finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    let summary = || -> Result<(RefusalCounts, Vec<String>), Box<dyn Error + Send + Sync>> {
        let told = log_summary(&refusals);
        let bytes = std::mem::take(&mut *captured.0.lock().map_err(|error| error.to_string())?);
        let text = String::from_utf8(bytes)?;
        Ok((told, text.lines().filter(|line| line.contains(" WARN ")).map(str::to_owned).collect()))
    };
    [BeatEnd::Published, BeatEnd::Skipped, BeatEnd::Refused]
        .into_iter()
        .for_each(|end| count_beat(&refusals, end));
    let (told, quiet) = summary()?;
    assert_eq!((told.beats_published, told.beats_skipped, told.beats_refused), (1, 1, 1));
    assert!(quiet.is_empty(), "{quiet:?}");
    [BeatEnd::TableFull, BeatEnd::QueueFull, BeatEnd::Late, BeatEnd::Failed]
        .into_iter()
        .for_each(|end| count_beat(&refusals, end));
    let (lost, warned) = summary()?;
    assert_eq!((lost.beats_table_full, lost.beats_queue_full), (1, 1));
    assert_eq!((lost.beats_late, lost.beats_failed), (1, 1));
    assert_eq!(warned.iter().filter(|line| line.contains("lost=4")).count(), 1, "{warned:?}");
    assert!(summary()?.1.is_empty());
    Ok(())
}
