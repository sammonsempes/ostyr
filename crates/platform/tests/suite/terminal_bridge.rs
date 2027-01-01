use crate::claim_wire::{
    drop_connections, inject, inject_burst, inject_raw, lock, mute_connections, refuse_connections, start_wire, Server, Wire, RECEIPT,
};
use crate::commands::Site;
use crate::shell_open::{point_nats_at, production_path_of, shell_site, ANSWERED_PROBE_MS, SILENT_PROBE_MS};
use crate::terminal_register::{held, register_opened_at, sql_store, Reads, ROW_TEXTS};
use crate::types::{ClosedRows, RowTries, SqlSeen, TestError, TestResult};
use agent_command::shell_claim::new_shell_secret;
use agent_command::shell_frame::{open, open_channel, seal, Channel, Message, Outgoing, Role};
use agent_command::types::FillFn;
use async_nats::connection::State;
use async_nats::{Client, ConnectOptions, Event, Subscriber};
use command_issue::issue::IssueAction;
use futures_util::{FutureExt, StreamExt};
use platform::commands_nats::NatsSettings;
use platform::shell_open::{ShellOpenRuntime, ShellPath};
use platform::terminal_bridge::{
    apply, bridge_ends, bridge_request_of, confirm_subscription, connect_terminal, deliver, demoted, elapsed_seconds, final_reason, flush_end,
    next_loss, note_loss, publish_all, row_close, run_session, session_clock, settle_bridge, spawn_session, subject_of, subscribe_confirmed,
    BridgeError, BridgeGuard, BridgeRequest, NatsLoss, OrderFate, RowWatch, SessionEnds, Wiring, ABANDON_SECONDS, ITEMS_BYTES, ITEMS_CAPACITY,
    MAX_SESSION_STEPS, ROW_UNSETTLED, SUBJECT_IN, SUBJECT_OUT,
};
use platform::terminal_caps::{
    join, live_count, new_table, reserve, session_sides, start_recording, stop_table, AgentSide, CapLimits, CapRefusal, CapTable, Joined, LiveKey,
    QueuedItem, Reservation, SessionTerms, STATE_CLOSING, STATE_JOINED, STATE_RECORDED,
};
use platform::terminal_wire::ClientItem;
use remote_shell::claim_model::SecretStore;
use remote_shell::error::StoreError;
use remote_shell::frames_model::{AgentItem, Closed, Identity, Step};
use remote_shell::secret_store::{keep_secret, reserve_secret};
use remote_shell::session::CloseReason;
use remote_shell::sign_model::OrderRequest;
use remote_shell::store_model::{Param, Statement};
use remote_shell::types::{SharedStore, StoreFuture};
use std::future::{pending, Future};
use std::panic::resume_unwind;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;
use tokio::sync::mpsc::Sender;
use tokio::sync::{watch, Semaphore};
use tokio::task::unconstrained;
use tokio::time::{timeout, Instant};
use tracing::Dispatch;
use zeroize::Zeroizing;


const TENANT: &str = "acme";


const AGENT: &str = "agent1";


const SESSION: &str = "0123456789abcdef0123456789abcdef";


const OTHER_SESSION: &str = "fedcba9876543210fedcba9876543210";


const START: u64 = 1_000;


const POLL: Duration = Duration::from_millis(5);


const EARLY_FRAME: &[u8] = &[1, 2, 3];


const SECOND: usize = 2;


const SEVEN: u64 = 7;


const SEVEN_BYTE: u8 = 7;


/// Far fewer than the subscription holds, and enough that a fair choice leaves the input out with probability 2^-200.
const FLOOD_TICKS: usize = 200;


/// A wall clock no monotonic time since a start could reach.
const FIXED_WALL: u64 = 4_000_000_000;


/// How far a wall clock steps in these tests: more than any wait they make.
const CLOCK_STEP: u64 = 120;


const PRODUCTION_SUBSCRIPTION: usize = 512;


const PRODUCTION_CLIENT: usize = 256;


const PRODUCTION_ITEMS: usize = 2_048;


/// The life of a ticket, 30 s, and 5 s of clock skew.
const PRODUCTION_ABANDON: u64 = 35;


const PRODUCTION_INPUT: usize = 32;


const PRODUCTION_BYTES: usize = 8_388_608;


/// `LARGE_ITEMS` items of `LARGE_BYTES` fill the bytes of one session exactly.
const LARGE_ITEMS: usize = 128;


const LARGE_BYTES: usize = 65_536;


/// What a chatty login profile printed before any browser joined (lab `R04T8BW`).
const CHATTY_FRAMES: usize = 88;


const CHATTY_BYTES: usize = 19_781;


const BURST: usize = 600;


const MARKER_SUBJECT: &str = "marker";


const ARRIVED_SUBJECT: &str = "arrived";


/// What a session nobody reads holds once it heard one agent tick: the attach and the tick.
const ATTACH_AND_TICK: usize = 2;


const AN_HOUR: Duration = Duration::from_secs(3_600);


/// What an ended session leaves on a dead link, in this order: its tick, its end, the end of its subscription, its flush.
const TICK_END_UNSUBSCRIBE_FLUSH: usize = 4;


const BUSY_ANSWERS: usize = 3;


/// Agent ticks queued ahead of the agent's end: far under the cooperative budget, so a ready frame never yields to a timer by itself.
const QUEUED_TICKS: usize = 8;


const ROW_TRIES: u32 = 40;


const ROW_PAUSE: Duration = Duration::from_millis(250);


const ROW_LIMIT: Duration = Duration::from_secs(20);


const PRODUCTION_POLL: Duration = Duration::from_secs(1);


const PRODUCTION_STEPS: u64 = 10_000_000;


const MAX_SECONDS: u32 = 600;


const IDLE_SECONDS: u32 = 300;


const CONNECT_MS: u64 = 2_000;


const SLOW_CONNECT_MS: u64 = 50;


const PROBE_MS: u64 = 100;


const POLLS: u32 = 2_000;


const HANG_GUARD: Duration = Duration::from_secs(30);


const FILL_BYTE: u8 = 0x5a;


const OVER_MAX_PAYLOAD: usize = 1_048_577;


const FILL: FillFn = |buffer| {
    buffer.fill(FILL_BYTE);
    Ok(())
};


const LIMITS: CapLimits = CapLimits {
    per_subject: 2,
    per_tenant: 8,
    global: 64,
};


pub fn plain_subscribe<'a>(
    client: &'a Client,
    subject: String,
    _limit: Duration,
) -> Pin<Box<dyn Future<Output = Result<async_nats::Subscriber, BridgeError>> + Send + 'a>> {
    Box::pin(async move {
        client
            .subscribe(subject)
            .await
            .map_err(|error| BridgeError::Subscribe(siem_ingest::error::NatsError::Request(error.into())))
    })
}


async fn reached(condition: impl Fn() -> bool) -> TestResult {
    let mut met = false;
    for _poll in 0..POLLS {
        met = met || condition();
        if !met {
            tokio::time::sleep(POLL).await;
        }
    }
    if met {
        Ok(())
    } else {
        Err("the condition was not reached".into())
    }
}


async fn until(server: &Server, condition: impl Fn(&Wire) -> bool) -> TestResult {
    reached(|| condition(&lock(&server.hub))).await
}


pub struct Rig {
    server: Server,
    table: Arc<CapTable>,
    secrets: Arc<SecretStore>,
    clock: Arc<AtomicU64>,
    closed_rows: ClosedRows,
    client: Client,
    losses: watch::Sender<Option<NatsLoss>>,
}


fn identity_of(session: &str) -> Identity {
    Identity {
        tenant: TENANT.to_owned(),
        agent: AGENT.to_owned(),
        session_id: session.to_owned(),
    }
}


fn identity() -> Identity {
    identity_of(SESSION)
}


fn out_subject() -> String {
    subject_of(SUBJECT_OUT, &identity())
}


fn in_subject() -> String {
    subject_of(SUBJECT_IN, &identity())
}


fn store_of(closed: &ClosedRows, rows: usize) -> SharedStore {
    let recorder = Arc::clone(closed);
    Arc::new(move |_scope, statement: Statement| -> StoreFuture {
        if let [Param::Text(session), Param::Int(_closed_at), Param::Text(reason)] = statement.params.as_slice() {
            if let Ok(mut held) = recorder.lock() {
                held.push((session.clone(), reason.clone()));
            }
        }
        Box::pin(async move { Ok(vec![Vec::new(); rows]) })
    })
}


pub fn anchored() {
    LazyLock::force(&ANCHOR);
}


static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(tracing_subscriber::fmt().with_writer(std::io::sink).finish()));


async fn new_rig() -> Result<Rig, TestError> {
    anchored();
    let server = start_wire()?;
    let client = async_nats::connect(format!("127.0.0.1:{}", server.port)).await?;
    Ok(Rig {
        server,
        table: new_table(LIMITS),
        secrets: Arc::new(SecretStore::default()),
        clock: Arc::new(AtomicU64::new(START)),
        closed_rows: Arc::new(Mutex::new(Vec::new())),
        client,
        losses: watch::channel(None).0,
    })
}


async fn ends_of(rig: &Rig, rows: usize, max_steps: u64) -> Result<SessionEnds, TestError> {
    ends_on(rig, SESSION, rows, max_steps, reserved_side(rig, SESSION)?).await
}


async fn ends_named(rig: &Rig, session: &str) -> Result<SessionEnds, TestError> {
    ends_on(rig, session, 1, MAX_SESSION_STEPS, reserved_side(rig, session)?).await
}


fn reserved_side(rig: &Rig, session: &str) -> Result<(AgentSide, Arc<Reservation>), TestError> {
    let (agent, client) = session_sides();
    let key = LiveKey {
        tenant: TENANT.to_owned(),
        subject: "alice".to_owned(),
        session: session.to_owned(),
    };
    let terms = SessionTerms {
        max_seconds: u64::from(MAX_SECONDS),
        clock: Arc::new(|| START),
    };
    Ok((agent, reserve(&rig.table, key, terms, client)?))
}


async fn ends_on(
    rig: &Rig,
    session: &str,
    rows: usize,
    max_steps: u64,
    (agent, reservation): (AgentSide, Arc<Reservation>),
) -> Result<SessionEnds, TestError> {
    let AgentSide {
        items,
        input,
        agent_end,
        client_end,
    } = agent;
    let subject = subject_of(SUBJECT_OUT, &identity_of(session));
    let subscription = rig.client.subscribe(subject.clone()).await?;
    until(&rig.server, |wire| wire.subscriptions.iter().any(|held| held.pattern == subject)).await?;
    let ticking = Arc::clone(&rig.clock);
    Ok(SessionEnds {
        wiring: Wiring {
            client: rig.client.clone(),
            identity: identity_of(session),
            secrets: Arc::clone(&rig.secrets),
            clock: Arc::new(move || ticking.load(Ordering::SeqCst)),
            items,
            room: Arc::new(Semaphore::new(ITEMS_BYTES)),
            publish_limit: HANG_GUARD,
            store: store_of(&rig.closed_rows, rows),
            state: Arc::clone(&reservation.state),
        },
        subscription,
        loss: rig.losses.subscribe(),
        stop: rig.table.stop.subscribe(),
        poll: POLL,
        max_steps,
        input,
        agent_end,
        client_end,
        row: RowWatch {
            session: session.to_owned(),
            state: Arc::clone(&reservation.state),
            owed: Arc::new(AtomicBool::new(true)),
        },
        reservation,
    })
}


async fn finished(handle: tokio::task::JoinHandle<CloseReason>) -> Result<CloseReason, TestError> {
    Ok(timeout(HANG_GUARD, handle).await??)
}


fn closed_sessions(rig: &Rig) -> Result<Vec<String>, TestError> {
    let held = rig.closed_rows.lock().map_err(|_| "poisoned")?;
    Ok(held.iter().map(|(session, _reason)| session.clone()).collect())
}


fn closed_rows(rig: &Rig) -> Result<Vec<(String, String)>, TestError> {
    Ok(rig.closed_rows.lock().map_err(|_| "poisoned")?.clone())
}


fn keep(rig: &Rig) -> TestResult {
    reserve_secret(&rig.secrets, TENANT, SESSION, START)?;
    keep_secret(&rig.secrets, TENANT, SESSION, new_shell_secret(FILL)?, START);
    Ok(())
}


fn agent_channel() -> Result<Channel, TestError> {
    Ok(open_channel(new_shell_secret(FILL)?, Role::Agent, TENANT, AGENT, SESSION)?)
}


fn published_on(rig: &Rig, subject: &str) -> usize {
    lock(&rig.server.hub).published.iter().filter(|(seen, _body)| seen == subject).count()
}


async fn wait_published(rig: &Rig, count: usize) -> TestResult {
    let subject = in_subject();
    until(&rig.server, |wire| {
        wire.published.iter().filter(|(seen, _body)| *seen == subject).count() >= count
    })
    .await
}


/// One agent tick written after the receipts of `sent` messages: the bridge reads its one subscription in order, so whoever hears the tick knows they were read.
async fn tick_after_receipts(server: &Server, agent: &mut Channel, sent: usize) -> TestResult {
    until(server, |wire| wire.receipted.len() >= sent).await?;
    let mut message = vec![1];
    message.extend_from_slice(&seal(&mut agent.send, &Outgoing::Tick)?);
    inject(server, &out_subject(), None, &message)?;
    Ok(())
}


/// `tick_after_receipts` for a session nobody reads: returns once the tick waits behind the attach.
async fn receipts_read(rig: &Rig, agent: &mut Channel, queue: &Sender<QueuedItem>, sent: usize) -> TestResult {
    tick_after_receipts(&rig.server, agent, sent).await?;
    reached(|| waiting_items(queue) == ATTACH_AND_TICK).await
}


async fn live(rig: &Rig, ends: SessionEnds) -> Result<tokio::task::JoinHandle<CloseReason>, TestError> {
    keep(rig)?;
    let handle = tokio::spawn(run_session(ends));
    inject(&rig.server, &out_subject(), None, &[0])?;
    wait_published(rig, 1).await?;
    Ok(handle)
}


#[tokio::test]
async fn a_frame_before_the_attach_ends_the_session_and_closes_the_unrecorded_row() -> TestResult {
    let rig = new_rig().await?;
    let ends = ends_of(&rig, 1, MAX_SESSION_STEPS).await?;
    let handle = tokio::spawn(run_session(ends));
    inject(&rig.server, &out_subject(), None, EARLY_FRAME)?;
    assert_eq!(finished(handle).await?, CloseReason::FrameError);
    assert_eq!(closed_sessions(&rig)?, [SESSION]);
    assert_eq!(live_count(&rig.table), 0);
    Ok(())
}


#[tokio::test]
async fn an_empty_message_and_a_flagged_one_are_frame_errors() -> TestResult {
    let rig = new_rig().await?;
    let ends = ends_of(&rig, 1, MAX_SESSION_STEPS).await?;
    let handle = tokio::spawn(run_session(ends));
    inject(&rig.server, &out_subject(), None, &[])?;
    assert_eq!(finished(handle).await?, CloseReason::FrameError);
    let flagged = new_rig().await?;
    let flagged_ends = ends_of(&flagged, 1, MAX_SESSION_STEPS).await?;
    let waiting = tokio::spawn(run_session(flagged_ends));
    let headers = b"NATS/1.0\r\nX: y\r\n\r\n";
    inject_raw(&flagged.server, &out_subject(), &|sid| {
        let mut bytes = format!("HMSG {} {sid} {} {}\r\n", out_subject(), headers.len(), headers.len() + 1).into_bytes();
        bytes.extend_from_slice(headers);
        bytes.extend_from_slice(&[0]);
        bytes.extend_from_slice(b"\r\n");
        bytes
    })?;
    assert_eq!(finished(waiting).await?, CloseReason::FrameError);
    Ok(())
}


#[tokio::test]
async fn an_attach_with_no_secret_ends_secret_expired() -> TestResult {
    let rig = new_rig().await?;
    let ends = ends_of(&rig, 1, MAX_SESSION_STEPS).await?;
    let handle = tokio::spawn(run_session(ends));
    inject(&rig.server, &out_subject(), None, &[0])?;
    assert_eq!(finished(handle).await?, CloseReason::SecretExpired);
    Ok(())
}


#[tokio::test]
async fn a_closed_stream_ends_claim_failed_and_a_row_already_closed_is_only_logged() -> TestResult {
    let rig = new_rig().await?;
    let (_guard, buffer) = crate::commands_site::capture();
    let mut ends = ends_of(&rig, 1, MAX_SESSION_STEPS).await?;
    let register = register_opened_at(i64::try_from(START)?);
    held(&register).closed = Some((i64::try_from(START)?, "user_close".to_owned()));
    ends.wiring.store = sql_store(&register);
    ends.subscription.unsubscribe().await?;
    assert_eq!(finished(tokio::spawn(run_session(ends))).await?, CloseReason::ClaimFailed);
    assert_eq!(held(&register).asked, ["close", "read"]);
    let log = crate::commands_site::logged(&buffer);
    assert!(log.contains("already_closed") && !log.contains("terminal_row_left_open"));
    Ok(())
}


#[tokio::test]
async fn no_attach_within_the_deadline_ends_claim_failed() -> TestResult {
    let rig = new_rig().await?;
    let mut ends = ends_of(&rig, 1, MAX_SESSION_STEPS).await?;
    let calls = AtomicU64::new(0);
    ends.wiring.clock = Arc::new(move || {
        if calls.fetch_add(1, Ordering::SeqCst) == 0 {
            START
        } else {
            START + remote_shell::frames_model::ATTACH_DEADLINE_SECONDS
        }
    });
    let handle = tokio::spawn(run_session(ends));
    assert_eq!(finished(handle).await?, CloseReason::ClaimFailed);
    Ok(())
}


#[tokio::test]
async fn the_step_cap_ends_the_session_and_still_closes_the_row() -> TestResult {
    let rig = new_rig().await?;
    let ends = ends_of(&rig, 1, 0).await?;
    assert_eq!(finished(tokio::spawn(run_session(ends))).await?, CloseReason::ChannelDead);
    assert_eq!(closed_sessions(&rig)?, [SESSION]);
    Ok(())
}


#[tokio::test]
async fn a_live_bridge_with_no_browser_ticks_delivers_agent_data_and_never_closes_a_recorded_row() -> TestResult {
    let rig = new_rig().await?;
    let ends = ends_of(&rig, 1, MAX_SESSION_STEPS).await?;
    let mut joined = join(&rig.table, TENANT, SESSION)?;
    assert!(start_recording(&joined.state));
    let handle = live(&rig, ends).await?;
    let mut agent = agent_channel()?;
    let mut message = vec![1];
    message.extend_from_slice(&seal(&mut agent.send, &Outgoing::Data(b"hello"))?);
    inject(&rig.server, &out_subject(), None, &message)?;
    let attached = timeout(HANG_GUARD, joined.items.recv()).await?.ok_or("no item")?;
    assert!(matches!(attached.item, AgentItem::Attached));
    let queued = timeout(HANG_GUARD, joined.items.recv()).await?.ok_or("no item")?;
    assert!(matches!(&queued.item, AgentItem::Data(bytes) if bytes.as_slice() == b"hello"));
    tick_after_receipts(&rig.server, &mut agent, 1).await?;
    timeout(HANG_GUARD, joined.items.recv()).await?.ok_or("no item")?;
    rig.clock.store(START + ABANDON_SECONDS, Ordering::SeqCst);
    wait_published(&rig, SECOND).await?;
    tick_after_receipts(&rig.server, &mut agent, SECOND).await?;
    timeout(HANG_GUARD, joined.items.recv()).await?.ok_or("no item")?;
    rig.clock
        .store(START + ABANDON_SECONDS + remote_shell::frames_model::TICK_DEAD_SECONDS, Ordering::SeqCst);
    assert_eq!(finished(handle).await?, CloseReason::ChannelDead);
    assert!(closed_sessions(&rig)?.is_empty());
    Ok(())
}


#[tokio::test]
async fn an_unjoined_live_bridge_is_abandoned_once_and_closes_its_row() -> TestResult {
    let rig = new_rig().await?;
    let ends = ends_of(&rig, 1, MAX_SESSION_STEPS).await?;
    let state = Arc::clone(&ends.wiring.state);
    let queue = ends.wiring.items.clone();
    let handle = live(&rig, ends).await?;
    receipts_read(&rig, &mut agent_channel()?, &queue, 1).await?;
    rig.clock.store(START + ABANDON_SECONDS, Ordering::SeqCst);
    wait_published(&rig, SECOND).await?;
    assert_eq!(state.load(Ordering::SeqCst), STATE_CLOSING);
    assert_eq!(
        join(&rig.table, TENANT, SESSION).err().map(|refusal| refusal.to_string()),
        Some("bridge_closing".to_owned())
    );
    rig.clock
        .store(START + ABANDON_SECONDS + remote_shell::frames_model::END_WAIT_SECONDS, Ordering::SeqCst);
    assert_eq!(finished(handle).await?, CloseReason::UnauthenticatedEnd);
    assert_eq!(closed_sessions(&rig)?, [SESSION]);
    assert_eq!(published_on(&rig, &in_subject()), SECOND);
    Ok(())
}


#[tokio::test]
async fn an_unjoined_live_bridge_whose_agent_ends_in_time_is_recorded_abandoned() -> TestResult {
    let rig = new_rig().await?;
    let ends = ends_of(&rig, 1, MAX_SESSION_STEPS).await?;
    let queue = ends.wiring.items.clone();
    let handle = live(&rig, ends).await?;
    let mut agent = agent_channel()?;
    receipts_read(&rig, &mut agent, &queue, 1).await?;
    rig.clock.store(START + ABANDON_SECONDS, Ordering::SeqCst);
    wait_published(&rig, SECOND).await?;
    let mut message = vec![1];
    message.extend_from_slice(&seal(&mut agent.send, &Outgoing::End { reason: 0 })?);
    inject(&rig.server, &out_subject(), None, &message)?;
    assert_eq!(finished(handle).await?, CloseReason::Abandoned);
    assert_eq!(closed_rows(&rig)?, [(SESSION.to_owned(), "abandoned".to_owned())]);
    Ok(())
}


#[tokio::test]
async fn a_recorded_browser_is_never_abandoned() -> TestResult {
    let rig = new_rig().await?;
    let ends = ends_of(&rig, 1, MAX_SESSION_STEPS).await?;
    let state = Arc::clone(&ends.wiring.state);
    let mut joined = join(&rig.table, TENANT, SESSION)?;
    assert!(start_recording(&joined.state));
    let handle = live(&rig, ends).await?;
    let mut agent = agent_channel()?;
    tick_after_receipts(&rig.server, &mut agent, 1).await?;
    for _attached_then_tick in 0..SECOND {
        timeout(HANG_GUARD, joined.items.recv()).await?.ok_or("no item")?;
    }
    rig.clock.store(START + ABANDON_SECONDS, Ordering::SeqCst);
    wait_published(&rig, SECOND).await?;
    assert_eq!(state.load(Ordering::SeqCst), STATE_RECORDED);
    tick_after_receipts(&rig.server, &mut agent, SECOND).await?;
    timeout(HANG_GUARD, joined.items.recv()).await?.ok_or("no item")?;
    rig.clock
        .store(START + ABANDON_SECONDS + remote_shell::frames_model::TICK_DEAD_SECONDS, Ordering::SeqCst);
    assert_eq!(finished(handle).await?, CloseReason::ChannelDead);
    Ok(())
}


#[tokio::test]
async fn a_full_items_queue_or_a_failed_publish_ends_the_session_and_never_as_agent_exit() -> TestResult {
    let rig = new_rig().await?;
    let ends = ends_of(&rig, 1, MAX_SESSION_STEPS).await?;
    let (wiring, loss) = (&ends.wiring, &ends.loss);
    let ticks = |count: usize| Step {
        items: (0..count).map(|_| AgentItem::Tick).collect(),
        ..Step::default()
    };
    assert!(deliver(wiring, Vec::new()));
    assert!(deliver(wiring, (0..ITEMS_CAPACITY).map(|_| AgentItem::Tick).collect()));
    assert!(!deliver(wiring, vec![AgentItem::Tick]));
    assert!(!deliver(wiring, vec![AgentItem::Tick, AgentItem::Tick]));
    let after_full = apply(wiring, loss, ticks(1)).await;
    assert_eq!(
        after_full,
        Some(Closed {
            reason: CloseReason::ChannelDead,
            end: None
        })
    );
    let exit = Closed {
        reason: CloseReason::AgentExit,
        end: None,
    };
    let kept = Closed {
        reason: CloseReason::CountMismatch,
        end: None,
    };
    assert_eq!(
        apply(
            wiring,
            loss,
            Step {
                closed: Some(exit),
                ..ticks(1)
            }
        )
        .await,
        Some(Closed {
            reason: CloseReason::ChannelDead,
            end: None
        })
    );
    assert_eq!(
        apply(
            wiring,
            loss,
            Step {
                closed: Some(kept),
                ..ticks(1)
            }
        )
        .await,
        Some(kept)
    );
    assert_eq!(demoted(CloseReason::AgentExit), CloseReason::ChannelDead);
    assert_eq!(demoted(CloseReason::UserClose), CloseReason::UserClose);
    assert!(apply(wiring, loss, Step::default()).await.is_none());
    Ok(())
}


#[tokio::test]
async fn a_close_whose_platform_end_cannot_be_published_is_not_agent_exit() -> TestResult {
    let rig = new_rig().await?;
    let ends = ends_of(&rig, 1, MAX_SESSION_STEPS).await?;
    let (wiring, loss) = (&ends.wiring, &ends.loss);
    assert!(publish_all(wiring, loss, vec![vec![1]]).await);
    assert!(!publish_all(wiring, loss, vec![vec![0; OVER_MAX_PAYLOAD]]).await);
    let exit = Closed {
        reason: CloseReason::AgentExit,
        end: None,
    };
    let step = Step {
        publish: vec![vec![0; OVER_MAX_PAYLOAD]],
        closed: Some(exit),
        ..Step::default()
    };
    assert_eq!(
        apply(wiring, loss, step).await.map(|closed| closed.reason),
        Some(CloseReason::ChannelDead)
    );
    Ok(())
}


#[tokio::test]
async fn the_row_close_names_each_refusal() -> TestResult {
    let rig = new_rig().await?;
    let store = store_of(&rig.closed_rows, 1);
    row_close(&store, &identity(), CloseReason::Abandoned, START).await?;
    row_close(&store, &identity(), CloseReason::Abandoned, u64::MAX).await?;
    let bad_tenant = Identity {
        tenant: "-x".to_owned(),
        ..identity()
    };
    assert!(matches!(
        row_close(&store, &bad_tenant, CloseReason::Abandoned, START).await,
        Err(BridgeError::Scope(_))
    ));
    let register = register_opened_at(i64::try_from(START)?);
    let rows = sql_store(&register);
    let before = row_close(&rows, &identity(), CloseReason::Abandoned, START - 1).await;
    assert!(matches!(before, Err(BridgeError::Row(StoreError::CloseBeforeOpen { .. }))));
    let neighbour = Identity {
        tenant: "other".to_owned(),
        ..identity()
    };
    let foreign = row_close(&rows, &neighbour, CloseReason::Abandoned, START).await;
    assert!(matches!(&foreign, Err(BridgeError::Row(StoreError::Unknown { .. }))));
    let told = format!("{foreign:?}");
    assert!(ROW_TEXTS.iter().all(|text| !told.contains(text)) && !told.contains(TENANT), "{told}");
    assert_eq!(held(&register).closed, None);
    row_close(&rows, &identity(), CloseReason::Abandoned, START).await?;
    let again = row_close(&rows, &identity(), CloseReason::UserClose, START + 1).await;
    assert!(matches!(again, Err(BridgeError::Row(StoreError::AlreadyClosed { .. }))));
    assert_eq!(held(&register).closed, Some((i64::try_from(START)?, "abandoned".to_owned())));
    let refusing: SharedStore = Arc::new(|_scope, _statement| -> StoreFuture { Box::pin(async { Err(StoreError::Invalid { field: "x" }) }) });
    assert!(matches!(
        row_close(&refusing, &identity(), CloseReason::Abandoned, START).await,
        Err(BridgeError::Row(_))
    ));
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn the_clock_is_wall_time_at_the_start_plus_the_monotonic_time_since() -> TestResult {
    let origin = Instant::now();
    let clock = session_clock(START, origin);
    assert_eq!(clock(), START);
    tokio::time::advance(Duration::from_secs(SEVEN)).await;
    assert_eq!(elapsed_seconds(origin), SEVEN);
    assert_eq!(clock(), START + SEVEN);
    assert_eq!(session_clock(u64::MAX, origin)(), u64::MAX);
    Ok(())
}


#[test]
fn only_an_open_shell_order_has_a_bridge_and_its_ids_come_from_the_order() -> TestResult {
    let order = OrderRequest {
        tenant: TENANT.to_owned(),
        agent_id: AGENT.to_owned(),
        action: agent_command::model::Action::Ping,
        issued_at: START,
    };
    let open = IssueAction::OpenShell {
        session_id: SESSION.to_owned(),
        asset: "web01".to_owned(),
        ticket: "INC-1".to_owned(),
        requester: "alice".to_owned(),
        approvers: Vec::new(),
        max_seconds: MAX_SECONDS,
        idle_seconds: IDLE_SECONDS,
    };
    assert_eq!(
        bridge_request_of(&order, &open),
        Some(BridgeRequest {
            tenant: TENANT.to_owned(),
            agent: AGENT.to_owned(),
            session: SESSION.to_owned(),
            requester: "alice".to_owned(),
            max_seconds: MAX_SECONDS,
            issued_at: START,
        })
    );
    assert!(bridge_request_of(&order, &IssueAction::Ping).is_none());
    assert_eq!(subject_of("shell.in", &identity()), format!("shell.in.{TENANT}.{AGENT}.{SESSION}"));
    Ok(())
}


#[tokio::test]
async fn a_guard_aborts_its_task_unless_the_order_went_out() -> TestResult {
    let waiting = || BridgeGuard {
        owed: Arc::new(AtomicBool::new(true)),
        handle: Some(tokio::spawn(async {
            pending::<()>().await;
            CloseReason::ChannelDead
        })),
    };
    let dropped = waiting();
    let watcher = dropped.handle.as_ref().map(tokio::task::JoinHandle::abort_handle).ok_or("no handle")?;
    settle_bridge(dropped, OrderFate::Unconfirmed);
    for _poll in 0..POLLS {
        if !watcher.is_finished() {
            tokio::time::sleep(POLL).await;
        }
    }
    assert!(watcher.is_finished());
    let kept = waiting();
    let keeper = kept.handle.as_ref().map(tokio::task::JoinHandle::abort_handle).ok_or("no handle")?;
    settle_bridge(kept, OrderFate::Published);
    assert!(!keeper.is_finished());
    keeper.abort();
    Ok(())
}


#[tokio::test]
async fn a_spawned_session_frees_its_reservation_when_it_ends() -> TestResult {
    let rig = new_rig().await?;
    let ends = ends_of(&rig, 1, 0).await?;
    let mut guard = spawn_session(ends);
    let handle = guard.handle.take().ok_or("no handle")?;
    assert_eq!(finished(handle).await?, CloseReason::ChannelDead);
    assert_eq!(live_count(&rig.table), 0);
    Ok(())
}


fn settings_for(port: u16) -> NatsSettings {
    NatsSettings {
        url: format!("nats://127.0.0.1:{port}"),
        connect_timeout_ms: CONNECT_MS,
        ..NatsSettings::default()
    }
}


#[tokio::test]
async fn the_connection_has_its_own_deadline_and_names_each_refusal() -> TestResult {
    let server = start_wire()?;
    let (client, loss) = connect_terminal(&settings_for(server.port)).await?;
    assert_eq!(*loss.borrow(), None);
    drop(client);
    let silent = std::net::TcpListener::bind("127.0.0.1:0")?;
    let port = silent.local_addr()?.port();
    let slow = NatsSettings {
        connect_timeout_ms: SLOW_CONNECT_MS,
        ..settings_for(port)
    };
    assert!(matches!(connect_terminal(&slow).await, Err(BridgeError::Connect(_))));
    let bad_file = NatsSettings {
        user: Some("platform".to_owned()),
        password_file: Some("/nonexistent/ostyr-password".into()),
        ..settings_for(port)
    };
    assert!(matches!(connect_terminal(&bad_file).await, Err(BridgeError::Options(_))));
    Ok(())
}


#[tokio::test]
async fn the_subscription_is_on_the_server_only_after_the_probe_comes_back() -> TestResult {
    let server = start_wire()?;
    lock(&server.hub).echo = true;
    let client = async_nats::connect(format!("127.0.0.1:{}", server.port)).await?;
    let subscription = subscribe_confirmed(&client, out_subject(), HANG_GUARD).await?;
    let subject = out_subject();
    assert!(lock(&server.hub).subscriptions.iter().any(|held| held.pattern == subject));
    drop(subscription);
    Ok(())
}


#[tokio::test]
async fn a_probe_that_never_comes_back_and_a_closed_client_are_named_failures() -> TestResult {
    let server = start_wire()?;
    let client = async_nats::connect(format!("127.0.0.1:{}", server.port)).await?;
    let silent = subscribe_confirmed(&client, out_subject(), Duration::from_millis(PROBE_MS)).await;
    assert!(matches!(silent, Err(BridgeError::Subscribe(_))));
    let options = ConnectOptions::new();
    let closed = options.connect(format!("127.0.0.1:{}", server.port)).await?;
    closed.drain().await?;
    let refused = subscribe_confirmed(&closed, out_subject(), HANG_GUARD).await;
    assert!(matches!(refused, Err(BridgeError::Subscribe(_))));
    Ok(())
}


#[tokio::test]
async fn the_production_confirmation_is_the_probe_and_waits_for_it() -> TestResult {
    let server = start_wire()?;
    lock(&server.hub).echo = true;
    let client = async_nats::connect(format!("127.0.0.1:{}", server.port)).await?;
    let subscription = confirm_subscription(&client, out_subject(), HANG_GUARD).await?;
    let subject = out_subject();
    assert!(lock(&server.hub).subscriptions.iter().any(|held| held.pattern == subject));
    drop(subscription);
    Ok(())
}


fn session_request() -> BridgeRequest {
    BridgeRequest {
        tenant: TENANT.to_owned(),
        agent: AGENT.to_owned(),
        session: SESSION.to_owned(),
        requester: "alice".to_owned(),
        max_seconds: MAX_SECONDS,
        issued_at: START,
    }
}


/// The production path of a shell site, its NATS settings reloaded to point at `port`.
async fn production_path(port: u16, publish_ms: u64) -> Result<(Site, Arc<ShellPath>), TestError> {
    let site = shell_site().await?;
    point_nats_at(&site, port, publish_ms)?;
    let path = production_path_of(&site)?;
    Ok((site, path))
}


/// What `bridge_ends` builds for `main`, over a double that answers the probe.
async fn production_ends() -> Result<(Server, Arc<ShellPath>, SessionEnds), TestError> {
    let server = start_wire()?;
    lock(&server.hub).echo = true;
    let (_site, path) = production_path(server.port, ANSWERED_PROBE_MS).await?;
    let ends = timeout(HANG_GUARD, bridge_ends(&path, &session_request())).await??;
    Ok((server, path, ends))
}


fn fixed_wall() -> u64 {
    FIXED_WALL
}


#[tokio::test]
async fn the_production_ends_carry_the_responders_secrets_and_the_production_limits() -> TestResult {
    let server = start_wire()?;
    lock(&server.hub).echo = true;
    let (_site, mut path) = production_path(server.port, ANSWERED_PROBE_MS).await?;
    Arc::make_mut(&mut path).runtime.commands.clock = fixed_wall;
    let ends = timeout(HANG_GUARD, bridge_ends(&path, &session_request())).await??;
    let wall = (ends.wiring.clock)();
    assert!(wall >= FIXED_WALL && wall < FIXED_WALL + HANG_GUARD.as_secs(), "session clock: {wall}");
    let joined = join(&path.runtime.terminal, TENANT, SESSION)?;
    assert_eq!((joined.tenant.as_str(), joined.session.as_str()), (TENANT, SESSION));
    assert_eq!(
        (joined.requester.as_str(), joined.max_seconds),
        (session_request().requester.as_str(), u64::from(MAX_SECONDS))
    );
    let of_joined = (joined.clock)();
    assert!(
        of_joined >= wall && of_joined < wall + HANG_GUARD.as_secs(),
        "the clock of the recorder: {of_joined}"
    );
    assert_eq!(joined.input.max_capacity(), PRODUCTION_INPUT);
    assert!(Arc::ptr_eq(&joined.reservation, &ends.reservation));
    assert_eq!(ends.wiring.state.load(Ordering::SeqCst), STATE_JOINED);
    assert!(Arc::ptr_eq(&ends.wiring.secrets, &path.runtime.claims.secrets));
    assert_eq!(ends.wiring.items.max_capacity(), PRODUCTION_ITEMS);
    assert_eq!(ends.wiring.room.available_permits(), PRODUCTION_BYTES);
    assert_eq!(ends.wiring.publish_limit, Duration::from_millis(ANSWERED_PROBE_MS));
    assert_eq!(ends.poll, PRODUCTION_POLL);
    assert_eq!(ends.max_steps, PRODUCTION_STEPS);
    assert_eq!(live_count(&path.runtime.terminal), 1);
    let limits = path.runtime.terminal.limits;
    assert_eq!(
        (limits.per_subject, limits.per_tenant, limits.global),
        (LIMITS.per_subject, LIMITS.per_tenant, LIMITS.global)
    );
    drop(ends);
    assert_eq!(live_count(&path.runtime.terminal), 1);
    drop(joined);
    assert_eq!(live_count(&path.runtime.terminal), 0);
    Ok(())
}


#[tokio::test]
async fn the_production_subscription_keeps_its_capacity_of_a_burst() -> TestResult {
    let (server, _path, ends) = production_ends().await?;
    let SessionEnds {
        mut subscription, wiring, ..
    } = ends;
    let mut marker = confirm_subscription(&wiring.client, MARKER_SUBJECT.to_owned(), HANG_GUARD).await?;
    assert_eq!(inject_burst(&server, &out_subject(), "reply", EARLY_FRAME, BURST)?, 1);
    inject(&server, MARKER_SUBJECT, None, &[])?;
    timeout(HANG_GUARD, marker.next()).await?.ok_or("no marker")?;
    let kept = (0..BURST)
        .filter(|_index| matches!(unconstrained(subscription.next()).now_or_never(), Some(Some(_message))))
        .count();
    assert_eq!(kept, PRODUCTION_SUBSCRIPTION);
    Ok(())
}


fn data(length: usize) -> AgentItem {
    AgentItem::Data(Zeroizing::new(vec![FILL_BYTE; length]))
}


fn data_items(count: usize, length: usize) -> Vec<AgentItem> {
    (0..count).map(|_| data(length)).collect()
}


fn waiting_items(items: &Sender<QueuedItem>) -> usize {
    items.max_capacity() - items.capacity()
}


#[tokio::test]
async fn the_item_queue_is_bounded_in_frames_and_in_bytes() -> TestResult {
    let (_guard, buffer) = crate::commands_site::capture();
    let (_server, path, ends) = production_ends().await?;
    let (_frames_server, _frames_path, frames) = production_ends().await?;
    assert!(deliver(&frames.wiring, data_items(PRODUCTION_ITEMS, 1)));
    assert!(!deliver(&frames.wiring, vec![data(1)]));
    let after_frames = crate::commands_site::logged(&buffer);
    assert!(after_frames.contains("queue_full") && !after_frames.contains("queue_bytes"));
    assert_eq!(frames.wiring.room.available_permits(), PRODUCTION_BYTES - PRODUCTION_ITEMS);

    let mut joined = join(&path.runtime.terminal, TENANT, SESSION)?;
    let wiring = &ends.wiring;
    assert!(deliver(wiring, data_items(LARGE_ITEMS, LARGE_BYTES)));
    assert_eq!(waiting_items(&wiring.items), LARGE_ITEMS);
    assert!(!deliver(wiring, vec![data(1), AgentItem::Tick]));
    assert_eq!(waiting_items(&wiring.items), LARGE_ITEMS);
    assert!(crate::commands_site::logged(&buffer).contains("queue_bytes"));
    assert!(deliver(wiring, vec![AgentItem::Tick]));
    let taken = joined.items.recv().await.ok_or("no item")?;
    assert!(!deliver(wiring, vec![data(1)]));
    drop(taken);
    assert!(deliver(wiring, vec![data(LARGE_BYTES)]));
    assert!(!deliver(wiring, vec![data(1)]));
    Ok(())
}


#[tokio::test]
async fn a_chatty_unjoined_shell_is_still_joinable() -> TestResult {
    let (server, path, mut ends) = production_ends().await?;
    ends.wiring.clock = Arc::new(fixed_wall);
    let secrets = Arc::clone(&path.runtime.claims.secrets);
    reserve_secret(&secrets, TENANT, SESSION, FIXED_WALL)?;
    keep_secret(&secrets, TENANT, SESSION, new_shell_secret(FILL)?, FIXED_WALL);
    let queue = ends.wiring.items.clone();
    let _guard = spawn_session(ends);
    inject(&server, &out_subject(), None, &[0])?;
    let mut agent = agent_channel()?;
    let sizes: Vec<usize> = (0..CHATTY_FRAMES)
        .map(|index| CHATTY_BYTES / CHATTY_FRAMES + usize::from(index < CHATTY_BYTES % CHATTY_FRAMES))
        .collect();
    assert_eq!(sizes.iter().sum::<usize>(), CHATTY_BYTES);
    let chunks: Vec<Vec<u8>> = (u8::MIN..).zip(&sizes).map(|(index, size)| vec![index; *size]).collect();
    for chunk in &chunks {
        let mut message = vec![1];
        message.extend_from_slice(&seal(&mut agent.send, &Outgoing::Data(chunk))?);
        inject(&server, &out_subject(), None, &message)?;
    }
    reached(|| waiting_items(&queue) == CHATTY_FRAMES + 1).await?;
    let mut joined = join(&path.runtime.terminal, TENANT, SESSION)?;
    let first = joined.items.recv().await.ok_or("no attach")?;
    assert!(matches!(first.item, AgentItem::Attached));
    for chunk in &chunks {
        let queued = joined.items.recv().await.ok_or("no data")?;
        assert!(matches!(&queued.item, AgentItem::Data(bytes) if bytes.as_slice() == chunk.as_slice()));
    }
    Ok(())
}


#[tokio::test]
async fn a_publish_that_cannot_leave_is_cut() -> TestResult {
    let (server, _path, mut ends) = production_ends().await?;
    let _losses = silently_cut(&server, &mut ends).await?;
    ends.wiring.publish_limit = Duration::from_millis(PROBE_MS);
    let (wiring, loss) = (&ends.wiring, &ends.loss);
    assert!(timeout(HANG_GUARD, publish_all(wiring, loss, vec![vec![1]; PRODUCTION_CLIENT])).await?);
    assert!(!timeout(HANG_GUARD, publish_all(wiring, loss, vec![vec![1]])).await?);
    let step = Step {
        publish: vec![vec![1]],
        closed: Some(Closed {
            reason: CloseReason::AgentExit,
            end: None,
        }),
        ..Step::default()
    };
    let closed = timeout(HANG_GUARD, apply(wiring, loss, step)).await?;
    assert_eq!(closed.map(|ended| ended.reason), Some(CloseReason::ChannelDead));
    Ok(())
}


#[tokio::test]
async fn the_production_bridge_waits_for_the_probe_and_ends_at_the_publish_deadline() -> TestResult {
    let server = start_wire()?;
    let (_site, path) = production_path(server.port, SILENT_PROBE_MS).await?;
    let silent = timeout(HANG_GUARD, bridge_ends(&path, &session_request())).await?;
    assert!(matches!(silent, Err(BridgeError::Subscribe(_))));
    let subject = out_subject();
    until(&server, |wire| wire.subscriptions.iter().any(|held| held.pattern == subject)).await?;
    assert_eq!(live_count(&path.runtime.terminal), 0);
    Ok(())
}


/// Subscribes only when it is handed the publish timeout of the settings file.
fn subscribe_under_the_publish_limit<'a>(
    client: &'a Client,
    subject: String,
    limit: Duration,
) -> Pin<Box<dyn Future<Output = Result<async_nats::Subscriber, BridgeError>> + Send + 'a>> {
    if limit == Duration::from_millis(ANSWERED_PROBE_MS) {
        plain_subscribe(client, subject, limit)
    } else {
        Box::pin(async { Err(BridgeError::Cap(CapRefusal::GlobalFull)) })
    }
}


#[tokio::test]
async fn the_probe_deadline_is_the_publish_timeout_of_the_settings() -> TestResult {
    let server = start_wire()?;
    let (_site, production) = production_path(server.port, ANSWERED_PROBE_MS).await?;
    let path = ShellPath {
        runtime: ShellOpenRuntime {
            confirm: subscribe_under_the_publish_limit,
            ..production.runtime.clone()
        },
        ..ShellPath::clone(&production)
    };
    assert!(bridge_ends(&path, &session_request()).await.is_ok());
    Ok(())
}


#[tokio::test]
async fn a_refused_item_is_logged_and_an_earlier_success_never_hides_a_later_failure() -> TestResult {
    let (_guard, buffer) = crate::commands_site::capture();
    let rig = new_rig().await?;
    let ends = ends_of(&rig, 1, MAX_SESSION_STEPS).await?;
    let wiring = &ends.wiring;
    assert!(deliver(wiring, (0..ITEMS_CAPACITY - 1).map(|_| AgentItem::Tick).collect()));
    assert!(!crate::commands_site::logged(&buffer).contains("terminal_items_refused"));
    assert!(!deliver(wiring, vec![AgentItem::Tick, AgentItem::Tick]));
    assert!(crate::commands_site::logged(&buffer).contains("terminal_items_refused"));
    Ok(())
}


/// The production ends with the agent's secret kept and a clock that never moves.
async fn ready_ends() -> Result<(Server, Arc<ShellPath>, SessionEnds), TestError> {
    let (server, path, mut ends) = production_ends().await?;
    ends.wiring.clock = Arc::new(fixed_wall);
    let secrets = &path.runtime.claims.secrets;
    reserve_secret(secrets, TENANT, SESSION, FIXED_WALL)?;
    keep_secret(secrets, TENANT, SESSION, new_shell_secret(FILL)?, FIXED_WALL);
    Ok((server, path, ends))
}


/// The attach and the agent's sealed end, waiting in the bridge's own subscription; the marker is kept so nothing else is queued on the client.
async fn agent_already_ended(server: &Server, ends: &SessionEnds) -> Result<Subscriber, TestError> {
    let mut agent = agent_channel()?;
    let mut end = vec![1];
    end.extend_from_slice(&seal(&mut agent.send, &Outgoing::End { reason: 0 })?);
    let mut marker = confirm_subscription(&ends.wiring.client, MARKER_SUBJECT.to_owned(), HANG_GUARD).await?;
    inject(server, &out_subject(), None, &[0])?;
    inject(server, &out_subject(), None, &end)?;
    inject(server, MARKER_SUBJECT, None, &[])?;
    timeout(HANG_GUARD, marker.next()).await?.ok_or("no marker")?;
    Ok(marker)
}


/// A dead link that nothing reports: the connection ends, the next one never answers, and the injected receiver stays silent.
async fn silently_cut(server: &Server, ends: &mut SessionEnds) -> Result<watch::Sender<Option<NatsLoss>>, TestError> {
    mute_connections(server);
    let client = ends.wiring.client.clone();
    reached(|| client.connection_state() == State::Disconnected).await?;
    let (losses, loss) = watch::channel(None);
    ends.loss = loss;
    Ok(losses)
}


/// What the platform sent on `shell.in`, opened by the agent: a tick, or its end.
fn platform_words(server: &Server) -> Result<Vec<&'static str>, TestError> {
    let subject = in_subject();
    let mut agent = agent_channel()?;
    let sent: Vec<Vec<u8>> = lock(&server.hub)
        .published
        .iter()
        .filter(|(seen, _body)| *seen == subject)
        .map(|(_seen, body)| body.clone())
        .collect();
    sent.iter()
        .map(|body| {
            let (_kind, frame) = body.split_first().ok_or("an empty message")?;
            Ok(match open(&mut agent.receive, frame)? {
                Message::Tick => "tick",
                Message::End { .. } => "end",
                _other => "other",
            })
        })
        .collect()
}


/// Records the `closed_at` of each try and answers by the number of the tries before it.
fn counting_store(tries: &RowTries, answer: fn(usize) -> Result<Vec<remote_shell::types::Row>, StoreError>) -> SharedStore {
    let recorder = Arc::clone(tries);
    Arc::new(move |_scope, statement: Statement| -> StoreFuture {
        let mut held = recorder.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let before = held.len();
        held.extend(statement.params.iter().filter_map(|param| match param {
            Param::Int(closed_at) => Some(*closed_at),
            _other => None,
        }));
        Box::pin(async move { answer(before) })
    })
}


fn busy() -> StoreError {
    StoreError::Lease(alerts::error::StoreError::Busy)
}


fn tries_of(tries: &RowTries) -> Vec<i64> {
    tries.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone()
}


/// Runs a session whose connection was lost before its first step, so that only its row close is left: no socket is waited for on the paused clock.
async fn only_the_row_close(mut ends: SessionEnds) -> Result<Duration, TestError> {
    let (losses, loss) = watch::channel(Some(NatsLoss::Disconnected));
    ends.loss = loss;
    tokio::time::pause();
    let begun = Instant::now();
    assert_eq!(finished(tokio::spawn(run_session(ends))).await?, CloseReason::ChannelDead);
    let spent = begun.elapsed();
    tokio::time::resume();
    drop(losses);
    Ok(spent)
}


/// On the paused clock each pause may round up by a millisecond: less than one more pause in all.
fn took(spent: Duration, expected: Duration) -> bool {
    spent >= expected && spent < expected + ROW_PAUSE
}


#[tokio::test]
async fn the_last_platform_end_reaches_the_server() -> TestResult {
    let (server, _path, mut ends) = ready_ends().await?;
    let rows = ClosedRows::default();
    ends.wiring.store = store_of(&rows, 1);
    drop(agent_already_ended(&server, &ends).await?);
    assert_eq!(finished(tokio::spawn(run_session(ends))).await?, CloseReason::AgentExit);
    let subject = in_subject();
    until(&server, |wire| {
        wire.published.iter().filter(|(seen, _body)| *seen == subject).count() == SECOND
    })
    .await?;
    assert_eq!(platform_words(&server)?, ["tick", "end"]);
    assert_eq!(*rows.lock().map_err(|_| "poisoned")?, [(SESSION.to_owned(), "agent_exit".to_owned())]);
    Ok(())
}


#[tokio::test]
async fn a_flush_that_never_returns_is_cut_and_is_never_agent_exit() -> TestResult {
    let (_guard, buffer) = crate::commands_site::capture();
    let (server, _path, mut ends) = ready_ends().await?;
    let rows = ClosedRows::default();
    ends.wiring.store = store_of(&rows, 1);
    let _marker = agent_already_ended(&server, &ends).await?;
    let _losses = silently_cut(&server, &mut ends).await?;
    ends.wiring.publish_limit = Duration::from_millis(PROBE_MS);
    assert_eq!(finished(tokio::spawn(run_session(ends))).await?, CloseReason::ChannelDead);
    assert_eq!(*rows.lock().map_err(|_| "poisoned")?, [(SESSION.to_owned(), "channel_dead".to_owned())]);
    assert!(crate::commands_site::logged(&buffer).contains("terminal_flush_failed"));
    Ok(())
}


#[tokio::test]
async fn a_joined_client_learns_the_end_only_once_the_reason_is_final() -> TestResult {
    let (_guard, buffer) = crate::commands_site::capture();
    let (server, path, mut ends) = ready_ends().await?;
    let rows = ClosedRows::default();
    ends.wiring.store = store_of(&rows, 1);
    let mut joined = join(&path.runtime.terminal, TENANT, SESSION)?;
    assert!(start_recording(&joined.state));
    let _marker = agent_already_ended(&server, &ends).await?;
    let _losses = silently_cut(&server, &mut ends).await?;
    ends.wiring.publish_limit = Duration::from_millis(PROBE_MS);
    let handle = tokio::spawn(run_session(ends));
    assert!(matches!(
        timeout(HANG_GUARD, joined.items.recv()).await?.map(|queued| queued.item),
        Some(AgentItem::Attached)
    ));
    assert!(matches!(
        timeout(HANG_GUARD, joined.items.recv()).await?.map(|queued| queued.item),
        Some(AgentItem::Ended { .. })
    ));
    assert!(timeout(HANG_GUARD, joined.items.recv()).await?.is_none());
    assert!(crate::commands_site::logged(&buffer).contains("terminal_flush_failed"));
    assert_eq!(timeout(HANG_GUARD, joined.client_end).await??, CloseReason::ChannelDead);
    assert_eq!(finished(handle).await?, CloseReason::ChannelDead);
    assert!(rows.lock().map_err(|_| "poisoned")?.is_empty());
    Ok(())
}


#[tokio::test]
async fn the_subscription_and_the_input_end_before_the_flush() -> TestResult {
    let (server, path, mut ends) = ready_ends().await?;
    let joined = join(&path.runtime.terminal, TENANT, SESSION)?;
    let _marker = agent_already_ended(&server, &ends).await?;
    let _losses = silently_cut(&server, &mut ends).await?;
    ends.wiring.publish_limit = HANG_GUARD;
    let (client, state) = (ends.wiring.client.clone(), Arc::clone(&ends.wiring.state));
    let handle = tokio::spawn(run_session(ends));
    reached(|| state.load(Ordering::SeqCst) == STATE_CLOSING).await?;
    assert!(joined.input.is_closed());
    let free = (0..PRODUCTION_CLIENT)
        .filter(|_index| matches!(unconstrained(client.publish("free", bytes::Bytes::new())).now_or_never(), Some(Ok(()))))
        .count();
    assert_eq!(free, PRODUCTION_CLIENT - TICK_END_UNSUBSCRIBE_FLUSH);
    handle.abort();
    Ok(())
}


#[tokio::test]
async fn a_connection_lost_during_the_flush_or_before_it_is_never_agent_exit() -> TestResult {
    let (_guard, buffer) = crate::commands_site::capture();
    let (_server, _path, ends) = ready_ends().await?;
    let (losses, loss) = watch::channel(None);
    assert!(flush_end(&ends.wiring, &loss).await.is_ok());
    assert_eq!(final_reason(&ends.wiring, &loss, CloseReason::AgentExit).await, CloseReason::AgentExit);
    assert_eq!(
        final_reason(&ends.wiring, &loss, CloseReason::ChannelDead).await,
        CloseReason::ChannelDead
    );
    let (flushed, _before) = timeout(HANG_GUARD, async {
        tokio::join!(biased; flush_end(&ends.wiring, &loss), async { losses.send_replace(Some(NatsLoss::Disconnected)) })
    })
    .await?;
    assert!(matches!(flushed, Err(BridgeError::Lost)));
    assert!(!crate::commands_site::logged(&buffer).contains("terminal_flush_failed"));
    assert_eq!(final_reason(&ends.wiring, &loss, CloseReason::AgentExit).await, CloseReason::ChannelDead);
    assert!(crate::commands_site::logged(&buffer).contains("terminal_flush_failed"));
    Ok(())
}


/// A production session whose connection really drops, its timers an hour away: the reason, and the log.
async fn dropped_session(attached: bool) -> Result<(CloseReason, String), TestError> {
    let (_guard, buffer) = crate::commands_site::capture();
    let (server, _path, mut ends) = ready_ends().await?;
    ends.wiring.store = store_of(&ClosedRows::default(), 1);
    ends.poll = AN_HOUR;
    let handle = tokio::spawn(run_session(ends));
    if attached {
        inject(&server, &out_subject(), None, &[0])?;
        let subject = in_subject();
        until(&server, |wire| wire.published.iter().any(|(seen, _body)| *seen == subject)).await?;
    }
    drop_connections(&server);
    let reason = finished(handle).await?;
    Ok((reason, crate::commands_site::logged(&buffer)))
}


#[tokio::test]
async fn a_dropped_connection_ends_the_session_at_once() -> TestResult {
    for attached in [false, true] {
        let (reason, log) = dropped_session(attached).await?;
        assert_eq!(reason, CloseReason::ChannelDead);
        assert_eq!(log.matches("nats_disconnected").count(), 1);
        assert!(!log.contains("terminal_flush_failed"));
    }
    Ok(())
}


#[tokio::test]
async fn a_disconnect_publishes_nothing_and_a_slow_consumer_sends_the_platform_end_then_closes() -> TestResult {
    for (loss, words) in [
        (NatsLoss::Disconnected, ["tick"].as_slice()),
        (NatsLoss::SlowConsumer, ["tick", "end"].as_slice()),
    ] {
        let (_guard, buffer) = crate::commands_site::capture();
        let (server, _path, mut ends) = ready_ends().await?;
        ends.wiring.store = store_of(&ClosedRows::default(), 1);
        ends.poll = AN_HOUR;
        let (losses, injected) = watch::channel(None);
        ends.loss = injected;
        let handle = tokio::spawn(run_session(ends));
        inject(&server, &out_subject(), None, &[0])?;
        let subject = in_subject();
        until(&server, |wire| wire.published.iter().any(|(seen, _body)| *seen == subject)).await?;
        losses.send_replace(Some(loss));
        assert_eq!(finished(handle).await?, CloseReason::ChannelDead);
        until(&server, |wire| wire.closed == 1).await?;
        assert_eq!(platform_words(&server)?, words);
        assert_eq!(crate::commands_site::logged(&buffer).matches(&loss.to_string()).count(), 1);
    }
    Ok(())
}


#[tokio::test]
async fn a_burst_the_production_subscription_drops_ends_the_session_as_a_slow_consumer() -> TestResult {
    let (_guard, buffer) = crate::commands_site::capture();
    let (server, _path, mut ends) = ready_ends().await?;
    ends.wiring.store = store_of(&ClosedRows::default(), 1);
    inject_burst(&server, &out_subject(), "reply", EARLY_FRAME, BURST)?;
    assert_eq!(timeout(HANG_GUARD, next_loss(&mut ends.loss)).await?, NatsLoss::SlowConsumer);
    assert_eq!(finished(tokio::spawn(run_session(ends))).await?, CloseReason::ChannelDead);
    assert_eq!(crate::commands_site::logged(&buffer).matches("slow_consumer").count(), 1);
    Ok(())
}


#[tokio::test]
async fn the_first_loss_is_kept_but_a_disconnect_replaces_a_slow_consumer() -> TestResult {
    let (losses, mut loss) = watch::channel(None);
    note_loss(&losses, &Event::Connected);
    assert!(!loss.has_changed()? && loss.borrow().is_none());
    note_loss(&losses, &Event::SlowConsumer(1));
    assert!(loss.has_changed()?);
    assert_eq!(next_loss(&mut loss).await, NatsLoss::SlowConsumer);
    for same in [Event::SlowConsumer(1), Event::Connected] {
        note_loss(&losses, &same);
        assert!(!loss.has_changed()?);
    }
    note_loss(&losses, &Event::Disconnected);
    assert!(loss.has_changed()?);
    assert_eq!(next_loss(&mut loss).await, NatsLoss::Disconnected);
    for later in [Event::SlowConsumer(1), Event::Disconnected] {
        note_loss(&losses, &later);
        assert!(!loss.has_changed()?);
        assert_eq!(next_loss(&mut loss).await, NatsLoss::Disconnected);
    }
    Ok(())
}


/// The agent's end is read, then the subscription overflows, then the connection drops while the platform's end is being written.
#[tokio::test]
async fn a_disconnect_hidden_behind_a_slow_consumer_is_never_agent_exit() -> TestResult {
    let (_server, _path, ends) = ready_ends().await?;
    let (losses, loss) = watch::channel(None);
    note_loss(&losses, &Event::SlowConsumer(1));
    let (last, ()) = timeout(HANG_GUARD, async {
        tokio::join!(biased; final_reason(&ends.wiring, &loss, CloseReason::AgentExit), async { note_loss(&losses, &Event::Disconnected) })
    })
    .await?;
    assert_eq!(last, CloseReason::ChannelDead);
    Ok(())
}


#[tokio::test]
async fn a_connection_that_can_report_nothing_more_counts_as_disconnected() -> TestResult {
    let (losses, mut loss) = watch::channel(None);
    drop(losses);
    assert_eq!(timeout(HANG_GUARD, next_loss(&mut loss)).await?, NatsLoss::Disconnected);
    Ok(())
}


#[tokio::test]
async fn a_join_after_the_end_is_refused_while_the_row_close_retries() -> TestResult {
    let (server, path, mut ends) = ready_ends().await?;
    let (losses, loss) = watch::channel(Some(NatsLoss::Disconnected));
    ends.loss = loss;
    let (asked, gate) = (Arc::new(Semaphore::new(0)), Arc::new(Semaphore::new(0)));
    let (seen, held) = (Arc::clone(&asked), Arc::clone(&gate));
    ends.wiring.store = Arc::new(move |_scope, _statement| -> StoreFuture {
        seen.add_permits(1);
        let opened = Arc::clone(&held);
        Box::pin(async move {
            let _opened = opened.acquire_owned().await.map_err(|_closed| busy())?;
            Ok(vec![Vec::new()])
        })
    });
    let handle = tokio::spawn(run_session(ends));
    let _asked = timeout(HANG_GUARD, asked.acquire()).await??;
    assert_eq!(
        join(&path.runtime.terminal, TENANT, SESSION).err().map(|refusal| refusal.to_string()),
        Some("bridge_closing".to_owned())
    );
    until(&server, |wire| wire.closed == 1).await?;
    assert_eq!(live_count(&path.runtime.terminal), 1);
    gate.add_permits(1);
    assert_eq!(finished(handle).await?, CloseReason::ChannelDead);
    assert_eq!(live_count(&path.runtime.terminal), 0);
    drop(losses);
    Ok(())
}


#[tokio::test]
async fn a_row_close_waits_for_a_busy_pool() -> TestResult {
    let (_guard, buffer) = crate::commands_site::capture();
    let (_server, _path, mut ends) = ready_ends().await?;
    let tries = RowTries::default();
    ends.wiring.store = counting_store(&tries, |before| if before < BUSY_ANSWERS { Err(busy()) } else { Ok(vec![Vec::new()]) });
    let ticking = Arc::new(AtomicU64::new(START));
    let read = Arc::clone(&ticking);
    ends.wiring.clock = Arc::new(move || read.fetch_add(1, Ordering::SeqCst));
    assert!(took(only_the_row_close(ends).await?, ROW_PAUSE * u32::try_from(BUSY_ANSWERS)?));
    let closed_at = tries_of(&tries);
    assert_eq!(closed_at.len(), BUSY_ANSWERS + 1);
    let at_the_close = i64::try_from(ticking.load(Ordering::SeqCst) - 1)?;
    assert!(at_the_close > i64::try_from(START)?);
    assert!(
        closed_at.iter().all(|at| *at == at_the_close),
        "closed_at: {closed_at:?}, clock at the close: {at_the_close}"
    );
    assert!(!crate::commands_site::logged(&buffer).contains("terminal_row"));
    Ok(())
}


#[tokio::test]
async fn a_row_already_closed_is_never_tried_again() -> TestResult {
    let (_guard, buffer) = crate::commands_site::capture();
    let (_server, _path, mut ends) = ready_ends().await?;
    let register = register_opened_at(i64::try_from(START)?);
    let first_close = Some((i64::try_from(START)?, "user_close".to_owned()));
    held(&register).closed.clone_from(&first_close);
    ends.wiring.store = sql_store(&register);
    assert!(took(only_the_row_close(ends).await?, Duration::ZERO));
    assert_eq!(held(&register).asked, ["close", "read"]);
    assert_eq!(held(&register).closed, first_close);
    let log = crate::commands_site::logged(&buffer);
    assert!(log.contains("already_closed") && !log.contains("terminal_row_left_open"));
    Ok(())
}


/// Zero rows and the row still open, or no row at all: one close, one read, and one error with the session.
#[tokio::test]
async fn a_close_that_matched_nothing_is_named_unless_the_row_is_closed() -> TestResult {
    for known in [true, false] {
        let (_guard, buffer) = crate::commands_site::capture();
        let (_server, _path, mut ends) = ready_ends().await?;
        let register = register_opened_at(i64::try_from(FIXED_WALL + 1)?);
        held(&register).known = known;
        ends.wiring.store = sql_store(&register);
        assert!(took(only_the_row_close(ends).await?, Duration::ZERO));
        assert_eq!(held(&register).asked, ["close", "read"]);
        assert_eq!(held(&register).closed, None);
        let log = crate::commands_site::logged(&buffer);
        let lines: Vec<&str> = log.lines().filter(|line| line.contains("terminal_row")).collect();
        assert_eq!(lines.len(), 1, "{log}");
        assert!(
            lines
                .iter()
                .all(|line| line.contains("ERROR") && line.contains("terminal_row_left_open") && line.contains(SESSION)),
            "{log}"
        );
    }
    Ok(())
}


/// The first close went through and its answer was lost: the second try reads the row closed, and nothing is an error.
#[tokio::test]
async fn a_close_whose_answer_was_lost_is_no_failure() -> TestResult {
    let (_guard, buffer) = crate::commands_site::capture();
    let (_server, _path, mut ends) = ready_ends().await?;
    let register = register_opened_at(i64::try_from(FIXED_WALL)?);
    held(&register).lost_answers = 1;
    ends.wiring.store = sql_store(&register);
    assert!(took(only_the_row_close(ends).await?, ROW_PAUSE));
    assert_eq!(held(&register).asked, ["close", "close", "read"]);
    assert_eq!(held(&register).closed, Some((i64::try_from(FIXED_WALL)?, "channel_dead".to_owned())));
    let log = crate::commands_site::logged(&buffer);
    assert!(log.contains("already_closed") && !log.contains("ERROR"), "{log}");
    Ok(())
}


/// A row that cannot be read back is never taken for closed: a refused read is tried again, a silent one is cut at the one limit of the close.
#[tokio::test]
async fn a_row_that_cannot_be_read_back_is_left_open_by_name() -> TestResult {
    for (reads, spent, asked) in [
        (Reads::Refused, ROW_PAUSE * (ROW_TRIES - 1), usize::try_from(ROW_TRIES)?),
        (Reads::Silent, ROW_LIMIT, 1),
    ] {
        let (_guard, buffer) = crate::commands_site::capture();
        let (_server, _path, mut ends) = ready_ends().await?;
        let register = register_opened_at(i64::try_from(FIXED_WALL + 1)?);
        held(&register).reads = reads;
        ends.wiring.store = sql_store(&register);
        assert!(took(only_the_row_close(ends).await?, spent), "{reads:?}");
        assert_eq!(held(&register).asked, ["close", "read"].repeat(asked), "{reads:?}");
        let log = crate::commands_site::logged(&buffer);
        assert_eq!(log.matches("terminal_row_left_open").count(), 1, "{log}");
        assert!(!log.contains("already_closed"), "{log}");
    }
    Ok(())
}


fn wall_behind() -> u64 {
    FIXED_WALL - CLOCK_STEP
}


fn wall_ahead() -> u64 {
    FIXED_WALL + CLOCK_STEP
}


/// The production ends of an order signed at `FIXED_WALL` whose bridge then reads `wall`, over a register whose row opened with the order.
pub struct SteppedBridge {
    pub server: Server,
    pub site: Site,
    pub path: Arc<ShellPath>,
    pub ends: SessionEnds,
    pub register: SqlSeen,
    pub began: Instant,
}


async fn bridge_under(wall: fn() -> u64) -> Result<SteppedBridge, TestError> {
    let server = start_wire()?;
    lock(&server.hub).echo = true;
    let (site, mut path) = production_path(server.port, ANSWERED_PROBE_MS).await?;
    Arc::make_mut(&mut path).runtime.commands.clock = wall;
    let request = BridgeRequest {
        issued_at: FIXED_WALL,
        ..session_request()
    };
    let began = Instant::now();
    let mut ends = timeout(HANG_GUARD, bridge_ends(&path, &request)).await??;
    let register = register_opened_at(i64::try_from(FIXED_WALL)?);
    ends.wiring.store = sql_store(&register);
    Ok(SteppedBridge {
        server,
        site,
        path,
        ends,
        register,
        began,
    })
}


/// The wall clock went back between the open and the bridge.
pub async fn bridge_after_a_step_back() -> Result<SteppedBridge, TestError> {
    bridge_under(wall_behind).await
}


#[tokio::test]
async fn the_session_clock_never_starts_before_the_order() -> TestResult {
    for (wall, from) in [(wall_behind as fn() -> u64, FIXED_WALL), (wall_ahead, FIXED_WALL + CLOCK_STEP)] {
        let bridge = bridge_under(wall).await?;
        assert!(lock(&bridge.server.hub).subscriptions.iter().any(|seen| seen.pattern == out_subject()));
        let joined = join(&bridge.path.runtime.terminal, TENANT, SESSION)?;
        for read in [(bridge.ends.wiring.clock)(), (joined.clock)()] {
            assert!(read >= from && read <= from + bridge.began.elapsed().as_secs(), "{read} from {from}");
        }
    }
    Ok(())
}


/// Nobody claims nor joins: the attach deadline ends the session, and its row closes at or after its open, at the first try.
#[tokio::test]
async fn a_session_never_joined_after_a_step_back_closes_its_row() -> TestResult {
    let (_guard, buffer) = crate::commands_site::capture();
    let mut bridge = bridge_after_a_step_back().await?;
    let (calls, started) = (AtomicU64::new(0), Arc::clone(&bridge.ends.wiring.clock));
    bridge.ends.wiring.clock = Arc::new(move || {
        let waited = calls.fetch_add(1, Ordering::SeqCst).min(1) * remote_shell::frames_model::ATTACH_DEADLINE_SECONDS;
        started() + waited
    });
    assert_eq!(finished(tokio::spawn(run_session(bridge.ends))).await?, CloseReason::ClaimFailed);
    let register = held(&bridge.register);
    assert_eq!(register.asked, ["close"]);
    let (at, word) = register.closed.clone().ok_or("the row is open")?;
    assert!(word == "claim_failed" && at >= register.opened_at, "{word} at {at}");
    assert!(!crate::commands_site::logged(&buffer).contains("terminal_row"));
    Ok(())
}


#[tokio::test]
async fn forty_refusals_leave_the_row_open_with_one_error_line() -> TestResult {
    let (_guard, buffer) = crate::commands_site::capture();
    let (_server, _path, mut ends) = ready_ends().await?;
    let tries = RowTries::default();
    ends.wiring.store = counting_store(&tries, |_before| Err(busy()));
    assert!(took(only_the_row_close(ends).await?, ROW_PAUSE * (ROW_TRIES - 1)));
    assert_eq!(tries_of(&tries).len(), usize::try_from(ROW_TRIES)?);
    let log = crate::commands_site::logged(&buffer);
    let lines: Vec<&str> = log.lines().filter(|line| line.contains("terminal_row")).collect();
    assert_eq!(lines.len(), 1);
    assert!(lines.iter().all(|line| line.contains("ERROR") && line.contains(SESSION)));
    Ok(())
}


/// A stored value that cannot be read is tried again too: an earlier try may have committed.
#[tokio::test]
async fn an_unreadable_stored_value_is_tried_forty_times() -> TestResult {
    let (_server, _path, mut ends) = ready_ends().await?;
    let tries = RowTries::default();
    ends.wiring.store = counting_store(&tries, |_before| Err(StoreError::StoredValue { field: "close_reason" }));
    assert!(took(only_the_row_close(ends).await?, ROW_PAUSE * (ROW_TRIES - 1)));
    assert_eq!(tries_of(&tries).len(), usize::try_from(ROW_TRIES)?);
    Ok(())
}


#[tokio::test]
async fn the_production_row_close_waits_while_every_connection_of_the_module_is_held() -> TestResult {
    let (_guard, buffer) = crate::commands_site::capture();
    let (_server, path, ends) = ready_ends().await?;
    let every = u32::try_from(path.permits.available_permits())?;
    let _held = Arc::clone(&path.permits).try_acquire_many_owned(every)?;
    assert!(took(only_the_row_close(ends).await?, ROW_PAUSE * (ROW_TRIES - 1)));
    assert!(crate::commands_site::logged(&buffer).contains("terminal_row_left_open"));
    Ok(())
}


#[tokio::test]
async fn a_row_close_that_never_answers_is_cut_at_its_one_limit() -> TestResult {
    let (_guard, buffer) = crate::commands_site::capture();
    let (_server, path, mut ends) = ready_ends().await?;
    ends.wiring.store = Arc::new(|_scope, _statement| -> StoreFuture { Box::pin(pending()) });
    assert!(took(only_the_row_close(ends).await?, ROW_LIMIT));
    let log = crate::commands_site::logged(&buffer);
    assert!(log.contains("terminal_row_left_open") && log.contains("ran out of time"));
    assert_eq!(live_count(&path.runtime.terminal), 0);
    Ok(())
}


/// A live session polled by hand, so nothing is read between the queueing of frames and the moment a timer is due.
struct HeldSession {
    server: Server,
    agent: Channel,
    marker: Option<Subscriber>,
    now: Arc<AtomicU64>,
    client: Option<Joined>,
    bridge: Option<Client>,
    queue: Sender<QueuedItem>,
    session: Pin<Box<dyn Future<Output = CloseReason>>>,
}


async fn published_while_driven(held: &mut HeldSession, count: usize) -> TestResult {
    let subject = in_subject();
    tokio::select! {
        biased;
        reason = held.session.as_mut() => Err(format!("the session ended early: {reason:?}").into()),
        seen = until(&held.server, |wire| wire.published.iter().filter(|(on, _body)| *on == subject).count() >= count) => seen,
    }
}


/// A session polled by hand and not attached yet; its client joined it when `joined` says so.
async fn held_session(joined: bool) -> Result<HeldSession, TestError> {
    let (server, path, mut ends) = ready_ends().await?;
    ends.wiring.store = store_of(&ClosedRows::default(), 1);
    let now = Arc::new(AtomicU64::new(FIXED_WALL));
    let read = Arc::clone(&now);
    ends.wiring.clock = Arc::new(move || read.load(Ordering::SeqCst));
    let marker = confirm_subscription(&ends.wiring.client, MARKER_SUBJECT.to_owned(), HANG_GUARD).await?;
    let (bridge, queue) = (Some(ends.wiring.client.clone()), ends.wiring.items.clone());
    Ok(HeldSession {
        bridge,
        queue,
        server,
        agent: agent_channel()?,
        marker: Some(marker),
        now,
        client: joined.then(|| join(&path.runtime.terminal, TENANT, SESSION)).transpose()?,
        session: Box::pin(run_session(ends)),
    })
}


async fn held_live_session(joined: bool) -> Result<HeldSession, TestError> {
    let mut held = held_session(joined).await?;
    inject(&held.server, &out_subject(), None, &[0])?;
    published_while_driven(&mut held, 1).await?;
    Ok(held)
}


/// Drives the session until it has read the receipt of its first tick, before the clock of a test passes the receipt limit.
async fn first_receipt_read(held: &mut HeldSession) -> TestResult {
    let (server, agent, queue) = (&held.server, &mut held.agent, &held.queue);
    let heard = async {
        tick_after_receipts(server, agent, 1).await?;
        reached(|| waiting_items(queue) == ATTACH_AND_TICK).await
    };
    tokio::select! {
        biased;
        reason = held.session.as_mut() => Err(format!("the session ended early: {reason:?}").into()),
        outcome = heard => outcome,
    }
}


/// Returns once the server holds all the bridge has published: the commands of one connection arrive in order.
async fn all_arrived(held: &HeldSession) -> TestResult {
    let arrivals = |wire: &Wire| wire.published.iter().filter(|(on, _body)| on == ARRIVED_SUBJECT).count();
    let before = arrivals(&lock(&held.server.hub));
    let bridge = held.bridge.as_ref().ok_or("no bridge client")?;
    bridge.publish(ARRIVED_SUBJECT, bytes::Bytes::new()).await?;
    until(&held.server, |wire| arrivals(wire) > before).await
}


/// `ticks` agent ticks then the agent's end, all waiting in the bridge's subscription while the session is not polled.
async fn queue_frames(held: &mut HeldSession, ticks: usize) -> TestResult {
    let parts = (0..ticks).map(|_| Outgoing::Tick).chain([Outgoing::End { reason: 0 }]);
    for part in parts {
        let mut message = vec![1];
        message.extend_from_slice(&seal(&mut held.agent.send, &part)?);
        inject(&held.server, &out_subject(), None, &message)?;
    }
    inject(&held.server, MARKER_SUBJECT, None, &[])?;
    let marker = held.marker.as_mut().ok_or("no marker subscription")?;
    timeout(HANG_GUARD, marker.next()).await?.ok_or("no marker")?;
    Ok(())
}


/// Moves the session clock to `seconds` after the start and makes the next tick of the session due.
async fn tick_due_at(held: &HeldSession, seconds: u64) {
    held.now.store(FIXED_WALL + seconds, Ordering::SeqCst);
    tokio::time::pause();
    tokio::time::advance(PRODUCTION_POLL).await;
    tokio::time::resume();
}


#[tokio::test]
async fn a_queued_frame_never_beats_the_due_abandon_timer() -> TestResult {
    let mut held = held_live_session(false).await?;
    first_receipt_read(&mut held).await?;
    queue_frames(&mut held, QUEUED_TICKS).await?;
    tick_due_at(&held, ABANDON_SECONDS).await;
    assert_eq!(timeout(HANG_GUARD, held.session.as_mut()).await?, CloseReason::Abandoned);
    Ok(())
}


#[tokio::test]
async fn a_queued_frame_never_beats_the_due_end_wait() -> TestResult {
    let mut held = held_live_session(false).await?;
    first_receipt_read(&mut held).await?;
    tick_due_at(&held, ABANDON_SECONDS).await;
    published_while_driven(&mut held, SECOND).await?;
    queue_frames(&mut held, QUEUED_TICKS).await?;
    tick_due_at(&held, ABANDON_SECONDS + remote_shell::frames_model::END_WAIT_SECONDS).await;
    assert_eq!(timeout(HANG_GUARD, held.session.as_mut()).await?, CloseReason::UnauthenticatedEnd);
    Ok(())
}


fn typed(byte: u8) -> ClientItem {
    ClientItem::Data(Zeroizing::new(vec![byte]))
}


/// What the agent opens of everything the platform sent on `shell.in`, in order.
fn opened_by_the_agent(held: &mut HeldSession) -> Result<Vec<String>, TestError> {
    let subject = in_subject();
    let sent: Vec<Vec<u8>> = lock(&held.server.hub)
        .published
        .iter()
        .filter(|(seen, _body)| *seen == subject)
        .map(|(_seen, body)| body.clone())
        .collect();
    sent.iter()
        .map(|body| {
            let (_kind, frame) = body.split_first().ok_or("an empty message")?;
            Ok(match open(&mut held.agent.receive, frame)? {
                Message::Tick => "tick".to_owned(),
                Message::End { .. } => "end".to_owned(),
                Message::Data(bytes) => format!("data {}", String::from_utf8_lossy(&bytes)),
                Message::Resize { cols, rows } => format!("resize {cols} {rows}"),
            })
        })
        .collect()
}


/// Everything the session published has reached the server once its connection is closed.
async fn end_of(held: &mut HeldSession) -> Result<CloseReason, TestError> {
    let reason = timeout(HANG_GUARD, held.session.as_mut()).await?;
    drop(held.marker.take());
    drop(held.bridge.take());
    until(&held.server, |wire| wire.closed == 1).await?;
    Ok(reason)
}


#[tokio::test]
async fn input_before_the_attach_reaches_the_agent() -> TestResult {
    let mut held = held_session(true).await?;
    let client = held.client.take().ok_or("no client")?;
    let (cols, rows) = (1, 1 + 1);
    client.input.try_send(ClientItem::Resize { cols, rows })?;
    client.input.try_send(typed(b'x'))?;
    assert!(held.session.as_mut().now_or_never().is_none());
    assert_eq!(client.input.capacity(), PRODUCTION_INPUT - SECOND);
    inject(&held.server, &out_subject(), None, &[0])?;
    published_while_driven(&mut held, SECOND + 1).await?;
    assert_eq!(opened_by_the_agent(&mut held)?, ["tick", "resize 1 2", "data x"]);
    Ok(())
}


#[tokio::test]
async fn a_message_too_large_for_one_frame_leaves_as_two() -> TestResult {
    let mut held = held_live_session(true).await?;
    let client = held.client.take().ok_or("no client")?;
    client.input.try_send(ClientItem::Data(Zeroizing::new(vec![b'x'; LARGE_BYTES])))?;
    published_while_driven(&mut held, SECOND + 1).await?;
    let lengths: Vec<usize> = opened_by_the_agent(&mut held)?
        .iter()
        .skip(1)
        .map(|word| word.len() - "data ".len())
        .collect();
    assert_eq!(lengths.iter().sum::<usize>(), LARGE_BYTES);
    Ok(())
}


/// The agent always has a frame ready: the one key typed still leaves before the agent's end is read.
#[tokio::test]
async fn a_flood_of_agent_frames_never_starves_the_input() -> TestResult {
    let mut held = held_live_session(true).await?;
    queue_frames(&mut held, FLOOD_TICKS).await?;
    held.client.as_ref().ok_or("no client")?.input.try_send(typed(b'x'))?;
    assert_eq!(end_of(&mut held).await?, CloseReason::AgentExit);
    assert_eq!(opened_by_the_agent(&mut held)?, ["tick", "data x", "end"]);
    Ok(())
}


/// A full input queue is ready too: the agent's end is read before the whole of it has left.
#[tokio::test]
async fn a_full_input_queue_never_starves_the_agent() -> TestResult {
    let mut held = held_live_session(true).await?;
    queue_frames(&mut held, 0).await?;
    let client = held.client.take().ok_or("no client")?;
    for _item in 0..PRODUCTION_INPUT {
        client.input.try_send(typed(b'x'))?;
    }
    assert_eq!(end_of(&mut held).await?, CloseReason::AgentExit);
    assert!(opened_by_the_agent(&mut held)?.len() < PRODUCTION_INPUT + SECOND);
    Ok(())
}


/// The input alone is gone: that is no end, and the agent's output still arrives.
#[tokio::test]
async fn a_closed_input_is_not_an_end() -> TestResult {
    let mut held = held_live_session(true).await?;
    let mut client = held.client.take().ok_or("no client")?;
    drop(client.input);
    queue_frames(&mut held, FLOOD_TICKS).await?;
    assert_eq!(end_of(&mut held).await?, CloseReason::AgentExit);
    let mut received = 0;
    for _item in 0..FLOOD_TICKS + SECOND {
        received += usize::from(client.items.recv().await.is_some());
    }
    assert_eq!(received, FLOOD_TICKS + SECOND);
    Ok(())
}


#[tokio::test]
async fn the_clients_end_wins_over_a_due_timer_and_over_the_agents_own_end() -> TestResult {
    for due in [false, true] {
        let mut held = held_live_session(true).await?;
        first_receipt_read(&mut held).await?;
        queue_frames(&mut held, QUEUED_TICKS).await?;
        let client = held.client.take().ok_or("no client")?;
        assert!(client.agent_end.send(CloseReason::UserClose).is_ok());
        if due {
            tick_due_at(&held, ABANDON_SECONDS).await;
        }
        assert_eq!(end_of(&mut held).await?, CloseReason::UserClose, "timer due: {due}");
        assert_eq!(opened_by_the_agent(&mut held)?, ["tick", "end"]);
    }
    Ok(())
}


#[tokio::test]
async fn a_lost_connection_wins_over_the_clients_end() -> TestResult {
    let (_server, path, mut ends) = ready_ends().await?;
    ends.wiring.store = store_of(&ClosedRows::default(), 1);
    let (_losses, loss) = watch::channel(Some(NatsLoss::Disconnected));
    ends.loss = loss;
    let joined = join(&path.runtime.terminal, TENANT, SESSION)?;
    assert!(joined.agent_end.send(CloseReason::UserClose).is_ok());
    assert_eq!(finished(tokio::spawn(run_session(ends))).await?, CloseReason::ChannelDead);
    Ok(())
}


/// The reasons a recorder gives: the agent gets the platform's sealed end, and the row and the client the same reason. `agent_exit` is only the agent's to say.
#[tokio::test]
async fn each_end_of_the_client_side_closes_the_agent_with_its_reason() -> TestResult {
    for (told, kept, word) in [
        (CloseReason::IdleTimeout, CloseReason::IdleTimeout, "idle_timeout"),
        (CloseReason::MaxDuration, CloseReason::MaxDuration, "max_duration"),
        (CloseReason::RecordingFailed, CloseReason::RecordingFailed, "recording_failed"),
        (CloseReason::UserClose, CloseReason::UserClose, "user_close"),
        (CloseReason::AgentExit, CloseReason::ChannelDead, "channel_dead"),
    ] {
        let (server, path, mut ends) = ready_ends().await?;
        let rows = ClosedRows::default();
        ends.wiring.store = store_of(&rows, 1);
        ends.poll = AN_HOUR;
        let joined = join(&path.runtime.terminal, TENANT, SESSION)?;
        let handle = tokio::spawn(run_session(ends));
        let subject = in_subject();
        let sent = |count: usize| {
            let on = subject.clone();
            move |wire: &Wire| wire.published.iter().filter(|(seen, _body)| *seen == on).count() == count
        };
        inject(&server, &out_subject(), None, &[0])?;
        until(&server, sent(1)).await?;
        assert!(joined.agent_end.send(told).is_ok());
        until(&server, sent(SECOND)).await?;
        assert_eq!(platform_words(&server)?, ["tick", "end"]);
        let mut message = vec![1];
        message.extend_from_slice(&seal(&mut agent_channel()?.send, &Outgoing::End { reason: 0 })?);
        inject(&server, &out_subject(), None, &message)?;
        assert_eq!(finished(handle).await?, kept);
        assert_eq!(timeout(HANG_GUARD, joined.client_end).await??, kept);
        assert_eq!(*rows.lock().map_err(|_| "poisoned")?, [(SESSION.to_owned(), word.to_owned())]);
    }
    Ok(())
}


/// Before the attach the end is immediate; the row is the bridge's while no recorder took it, and never once one did.
#[tokio::test]
async fn a_client_dropped_before_the_first_item_ends_the_session_channel_dead_in_any_state() -> TestResult {
    for recorded in [false, true] {
        let (_server, path, mut ends) = ready_ends().await?;
        let rows = ClosedRows::default();
        ends.wiring.store = store_of(&rows, 1);
        ends.poll = AN_HOUR;
        let joined = join(&path.runtime.terminal, TENANT, SESSION)?;
        assert_eq!(recorded, recorded && start_recording(&joined.state));
        let handle = tokio::spawn(run_session(ends));
        drop(joined);
        assert_eq!(finished(handle).await?, CloseReason::ChannelDead, "recorded: {recorded}");
        let bare: &[(String, String)] = &[(SESSION.to_owned(), "channel_dead".to_owned())];
        assert_eq!(rows.lock().map_err(|_| "poisoned")?.as_slice(), if recorded { &[] } else { bare });
        assert_eq!(live_count(&path.runtime.terminal), 0);
    }
    Ok(())
}


#[tokio::test]
async fn a_joined_bridge_that_never_records_is_abandoned_and_its_row_closed() -> TestResult {
    let rig = new_rig().await?;
    let ends = ends_of(&rig, 1, MAX_SESSION_STEPS).await?;
    let joined = join(&rig.table, TENANT, SESSION)?;
    let queue = ends.wiring.items.clone();
    let handle = live(&rig, ends).await?;
    assert_eq!(joined.state.load(Ordering::SeqCst), STATE_JOINED);
    let mut agent = agent_channel()?;
    receipts_read(&rig, &mut agent, &queue, 1).await?;
    rig.clock.store(START + PRODUCTION_ABANDON, Ordering::SeqCst);
    wait_published(&rig, SECOND).await?;
    assert!(!start_recording(&joined.state));
    let mut message = vec![1];
    message.extend_from_slice(&seal(&mut agent.send, &Outgoing::End { reason: 0 })?);
    inject(&rig.server, &out_subject(), None, &message)?;
    assert_eq!(finished(handle).await?, CloseReason::Abandoned);
    assert_eq!(timeout(HANG_GUARD, joined.client_end).await??, CloseReason::Abandoned);
    assert_eq!(closed_rows(&rig)?, [(SESSION.to_owned(), "abandoned".to_owned())]);
    Ok(())
}


#[tokio::test]
async fn nothing_is_published_after_a_failure_or_on_a_lost_connection() -> TestResult {
    let (_guard, buffer) = crate::commands_site::capture();
    let rig = new_rig().await?;
    let ends = ends_of(&rig, 1, MAX_SESSION_STEPS).await?;
    let (wiring, loss) = (&ends.wiring, &ends.loss);
    assert!(!publish_all(wiring, loss, vec![vec![0; OVER_MAX_PAYLOAD], vec![1]]).await);
    rig.losses.send_replace(Some(NatsLoss::Disconnected));
    assert!(!publish_all(wiring, loss, vec![vec![1]]).await);
    rig.losses.send_replace(Some(NatsLoss::SlowConsumer));
    assert!(publish_all(wiring, loss, vec![vec![SEVEN_BYTE]]).await);
    wait_published(&rig, 1).await?;
    let bodies: Vec<Vec<u8>> = lock(&rig.server.hub).published.iter().map(|(_subject, body)| body.clone()).collect();
    assert_eq!(bodies, [vec![SEVEN_BYTE]]);
    let log = crate::commands_site::logged(&buffer);
    assert_eq!(log.matches("terminal_publish_failed").count(), SECOND);
    assert!(log.contains("terminal connection lost"));
    Ok(())
}


/// The first connection, then the one reconnection: the client's task is gone and nothing knocks again.
#[tokio::test]
async fn a_refused_client_gives_up_after_one_reconnection() -> TestResult {
    let server = start_wire()?;
    let (client, _loss) = connect_terminal(&settings_for(server.port)).await?;
    refuse_connections(&server);
    reached(|| {
        matches!(
            unconstrained(client.publish("free", bytes::Bytes::new())).now_or_never(),
            Some(Err(_gone))
        )
    })
    .await?;
    assert_eq!(lock(&server.hub).connections, SECOND);
    Ok(())
}


fn rows_left_open(buffer: &crate::types::Captured) -> usize {
    crate::commands_site::logged(buffer)
        .lines()
        .filter(|line| line.contains("terminal_row_left_open") && line.contains("ERROR") && line.contains(SESSION) && line.contains(ROW_UNSETTLED))
        .count()
}


/// The clock is first read to start the session, then by its first timer: that read unwinds with a payload no log may show.
#[tokio::test]
async fn a_session_that_panics_names_its_open_row_unless_a_recorder_owns_it() -> TestResult {
    for (recorded, lines) in [(false, 1), (true, 0)] {
        let (_guard, buffer) = crate::commands_site::capture();
        let (_server, path, mut ends) = ready_ends().await?;
        let joined = join(&path.runtime.terminal, TENANT, SESSION)?;
        assert_eq!(recorded, recorded && start_recording(&joined.state));
        let reads = AtomicU64::new(0);
        ends.wiring.clock = Arc::new(move || {
            if reads.fetch_add(1, Ordering::SeqCst) > 0 {
                resume_unwind(Box::new(MARKER_SUBJECT));
            }
            FIXED_WALL
        });
        let ended = timeout(HANG_GUARD, tokio::spawn(run_session(ends))).await?;
        assert!(ended.is_err_and(|error| error.is_panic()));
        assert_eq!(rows_left_open(&buffer), lines, "recorded: {recorded}");
        assert!(!crate::commands_site::logged(&buffer).contains(MARKER_SUBJECT));
        assert_eq!(live_count(&path.runtime.terminal), 1);
        drop(joined);
        assert_eq!(live_count(&path.runtime.terminal), 0);
    }
    Ok(())
}


/// The task is aborted before its first poll: only an order that may still run leaves a row nobody closes.
#[tokio::test]
async fn a_bridge_dropped_with_its_order_names_its_open_row_only_when_nobody_closes_it() -> TestResult {
    for (fate, lines) in [(OrderFate::Unconfirmed, 1), (OrderFate::Refused, 0)] {
        let (_guard, buffer) = crate::commands_site::capture();
        let (_server, path, ends) = ready_ends().await?;
        settle_bridge(spawn_session(ends), fate);
        reached(|| live_count(&path.runtime.terminal) == 0).await?;
        assert_eq!(rows_left_open(&buffer), lines, "{fate:?}");
    }
    Ok(())
}


/// Keys typed behind the first tick: three fill the window, the others wait.
const PASTED: &[u8] = b"abcde";


/// What leaves while no receipt comes: the first tick and three keys.
const IN_THE_WINDOW: usize = 4;


const RECEIPT_LIMIT: u64 = 30;


/// Withholds every receipt of `session`: a gateway whose agent's side takes nothing.
fn withhold(server: &Server, session: &str) {
    lock(&server.hub).withheld.push(session.to_owned());
}


/// Drives the session until its client has heard `count` ticks of the agent, all sent now: enough turns for any input that may leave to have left.
async fn agent_ticks_heard(held: &mut HeldSession, count: usize) -> TestResult {
    for _tick in 0..count {
        let mut message = vec![1];
        message.extend_from_slice(&seal(&mut held.agent.send, &Outgoing::Tick)?);
        inject(&held.server, &out_subject(), None, &message)?;
    }
    let mut heard = 0;
    let items = &mut held.client.as_mut().ok_or("no client")?.items;
    let all = async {
        for _item in 0..count + SECOND {
            if heard < count {
                heard += usize::from(matches!(items.recv().await.map(|queued| queued.item), Some(AgentItem::Tick)));
            }
        }
    };
    tokio::select! {
        biased;
        reason = held.session.as_mut() => Err(TestError::from(format!("the session ended early: {reason:?}"))),
        limited = timeout(HANG_GUARD, all) => limited.map_err(TestError::from),
    }?;
    assert_eq!(heard, count);
    Ok(())
}


/// A live session with five keys typed and no receipt: the window is closed.
async fn stalled_session() -> Result<HeldSession, TestError> {
    let mut held = held_session(true).await?;
    withhold(&held.server, SESSION);
    inject(&held.server, &out_subject(), None, &[0])?;
    published_while_driven(&mut held, 1).await?;
    let input = held.client.as_ref().ok_or("no client")?.input.clone();
    PASTED.iter().try_for_each(|key| input.try_send(typed(*key)))?;
    published_while_driven(&mut held, IN_THE_WINDOW).await?;
    Ok(held)
}


fn waiting_input(held: &HeldSession) -> Result<usize, TestError> {
    Ok(PRODUCTION_INPUT - held.client.as_ref().ok_or("no client")?.input.capacity())
}


fn sent_by(server: &Server, session: &str) -> usize {
    lock(&server.hub)
        .published
        .iter()
        .filter(|(subject, _body)| subject.starts_with(SUBJECT_IN) && subject.ends_with(session))
        .count()
}


#[tokio::test]
async fn input_waits_for_receipts_and_is_not_lost() -> TestResult {
    let mut held = stalled_session().await?;
    let behind = PASTED.len() + 1 - IN_THE_WINDOW;
    for receipts in 0..=behind {
        published_while_driven(&mut held, IN_THE_WINDOW + receipts).await?;
        agent_ticks_heard(&mut held, FLOOD_TICKS).await?;
        all_arrived(&held).await?;
        assert_eq!(sent_by(&held.server, SESSION), IN_THE_WINDOW + receipts);
        assert_eq!(waiting_input(&held)?, behind - receipts);
        inject(&held.server, &out_subject(), None, RECEIPT)?;
    }
    assert_eq!(
        opened_by_the_agent(&mut held)?,
        ["tick", "data a", "data b", "data c", "data d", "data e"]
    );
    Ok(())
}


/// The agent's output, the ends of the client's side, a lost connection and the timers all go on while the input waits.
#[tokio::test]
async fn a_closed_window_stops_nothing_else() -> TestResult {
    let mut output = stalled_session().await?;
    let mut message = vec![1];
    message.extend_from_slice(&seal(&mut output.agent.send, &Outgoing::Data(b"still here"))?);
    inject(&output.server, &out_subject(), None, &message)?;
    agent_ticks_heard(&mut output, 1).await?;

    for told in [CloseReason::UserClose, CloseReason::MaxDuration] {
        let mut held = stalled_session().await?;
        let client = held.client.take().ok_or("no client")?;
        assert!(client.agent_end.send(told).is_ok());
        published_while_driven(&mut held, IN_THE_WINDOW + 1).await?;
        queue_frames(&mut held, 0).await?;
        assert_eq!(end_of(&mut held).await?, told);
        assert_eq!(opened_by_the_agent(&mut held)?, ["tick", "data a", "data b", "data c", "end"]);
    }

    let mut lost = stalled_session().await?;
    drop_connections(&lost.server);
    assert_eq!(timeout(HANG_GUARD, lost.session.as_mut()).await?, CloseReason::ChannelDead);

    let mut late = stalled_session().await?;
    tick_due_at(&late, RECEIPT_LIMIT).await;
    assert_eq!(end_of(&mut late).await?, CloseReason::ChannelDead);
    assert_eq!(sent_by(&late.server, SESSION), IN_THE_WINDOW);
    Ok(())
}


/// Each session counts its own receipts: one gets none, the other's forty keys all leave.
#[tokio::test]
async fn one_stalled_session_does_not_slow_another() -> TestResult {
    let rig = new_rig().await?;
    withhold(&rig.server, SESSION);
    let mut handles = Vec::new();
    let mut inputs = Vec::new();
    for session in [SESSION, OTHER_SESSION] {
        let ends = ends_named(&rig, session).await?;
        reserve_secret(&rig.secrets, TENANT, session, START)?;
        keep_secret(&rig.secrets, TENANT, session, new_shell_secret(FILL)?, START);
        inputs.push(join(&rig.table, TENANT, session)?);
        handles.push(tokio::spawn(run_session(ends)));
        inject(&rig.server, &subject_of(SUBJECT_OUT, &identity_of(session)), None, &[0])?;
        reached(|| sent_by(&rig.server, session) == 1).await?;
    }
    let (stalled, other) = (inputs.first().ok_or("no session")?, inputs.last().ok_or("no session")?);
    for _key in 0..PRODUCTION_INPUT {
        stalled.input.try_send(typed(b'x'))?;
    }
    reached(|| sent_by(&rig.server, SESSION) == IN_THE_WINDOW).await?;
    for _key in 0..FLOOD_TICKS {
        timeout(HANG_GUARD, other.input.send(typed(b'y'))).await??;
    }
    reached(|| sent_by(&rig.server, OTHER_SESSION) == FLOOD_TICKS + 1).await?;
    assert_eq!(sent_by(&rig.server, SESSION), IN_THE_WINDOW);
    assert_eq!(stalled.input.capacity(), IN_THE_WINDOW - 1);
    handles.iter().for_each(tokio::task::JoinHandle::abort);
    Ok(())
}


/// The stop is heard once: the agent gets the platform's end and its own is still read, before the timers.
#[tokio::test]
async fn the_agents_end_is_read_after_the_stop() -> TestResult {
    let (server, path, mut ends) = ready_ends().await?;
    let rows = ClosedRows::default();
    ends.wiring.store = store_of(&rows, 1);
    ends.poll = AN_HOUR;
    let mut joined = join(&path.runtime.terminal, TENANT, SESSION)?;
    let handle = tokio::spawn(run_session(ends));
    inject(&server, &out_subject(), None, &[0])?;
    until(&server, |wire| {
        wire.published.iter().filter(|(on, _body)| *on == in_subject()).count() == 1
    })
    .await?;
    assert_eq!(stop_table(&path.runtime.terminal), Some(1));
    until(&server, |wire| {
        wire.published.iter().filter(|(on, _body)| *on == in_subject()).count() == SECOND
    })
    .await?;
    assert_eq!(platform_words(&server)?, ["tick", "end"]);
    let mut message = vec![1];
    message.extend_from_slice(&seal(&mut agent_channel()?.send, &Outgoing::End { reason: 0 })?);
    inject(&server, &out_subject(), None, &message)?;
    assert_eq!(finished(handle).await?, CloseReason::ChannelDead);
    let mut agent_ended = false;
    for _item in 0..ITEMS_CAPACITY {
        if let Ok(queued) = joined.items.try_recv() {
            agent_ended = agent_ended || matches!(queued.item, AgentItem::Ended { authenticated: true, .. });
        }
    }
    assert!(agent_ended, "the agent's own end was not read");
    assert_eq!(*rows.lock().map_err(|_| "poisoned")?, [(SESSION.to_owned(), "channel_dead".to_owned())]);
    Ok(())
}


/// An open reserved its bridge before the stop and starts it after: the stop is seen all the same.
#[tokio::test]
async fn a_session_started_after_the_stop_ends_at_once() -> TestResult {
    let rig = new_rig().await?;
    stop_after_the_reservation(&rig, false).await?;
    let late = new_rig().await?;
    stop_after_the_reservation(&late, true).await
}


/// `seen` says that the receiver already saw the value of the stop, as a wait for a change would need it unseen.
async fn stop_after_the_reservation(rig: &Rig, seen: bool) -> TestResult {
    let mut ends = ends_of(rig, 1, MAX_SESSION_STEPS).await?;
    ends.poll = AN_HOUR;
    assert_eq!(stop_table(&rig.table), Some(1));
    if seen {
        ends.stop.mark_unchanged();
    }
    assert_eq!(finished(tokio::spawn(run_session(ends))).await?, CloseReason::ChannelDead);
    assert_eq!(closed_rows(rig)?, [(SESSION.to_owned(), "channel_dead".to_owned())]);
    assert_eq!(live_count(&rig.table), 0);
    Ok(())
}


/// Real bridges on the table of another test; their rows are its `closed_rows`.
pub async fn rig_on(table: &Arc<CapTable>) -> Result<Rig, TestError> {
    Ok(Rig {
        table: Arc::clone(table),
        ..new_rig().await?
    })
}


/// The bridge of one session, not attached yet, on sides reserved by the caller.
pub async fn bridge_on(rig: &Rig, session: &str, sides: (AgentSide, Arc<Reservation>)) -> TestResult {
    let ends = ends_on(rig, session, 1, MAX_SESSION_STEPS, sides).await?;
    drop(tokio::spawn(run_session(ends)));
    Ok(())
}


pub fn rows_closed_by(rig: &Rig) -> Result<Vec<(String, String)>, TestError> {
    let mut rows = closed_rows(rig)?;
    rows.sort();
    Ok(rows)
}


/// A real bridge on the sides of another test's session, live, with a gateway that sends no receipt.
pub struct StalledBridge {
    rig: Rig,
    handle: tokio::task::JoinHandle<CloseReason>,
}


pub async fn stalled_bridge(side: AgentSide, reservation: Arc<Reservation>) -> Result<StalledBridge, TestError> {
    let rig = new_rig().await?;
    withhold(&rig.server, SESSION);
    let ends = ends_on(&rig, SESSION, 1, MAX_SESSION_STEPS, (side, reservation)).await?;
    let handle = live(&rig, ends).await?;
    Ok(StalledBridge { rig, handle })
}


/// The bridge was told the client's end: its own end leaves behind the paste, and it waits the agent's for the usual time only.
pub async fn stalled_bridge_ends(bridge: StalledBridge) -> TestResult {
    reached(|| sent_by(&bridge.rig.server, SESSION) == IN_THE_WINDOW + 1).await?;
    bridge
        .rig
        .clock
        .store(START + remote_shell::frames_model::END_WAIT_SECONDS, Ordering::SeqCst);
    assert_eq!(finished(bridge.handle).await?, CloseReason::UnauthenticatedEnd);
    assert!(closed_rows(&bridge.rig)?.is_empty());
    Ok(())
}
