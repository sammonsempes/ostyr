//! The order stream an agent asks to keep open: when it looks at the store, what ends it, and what it holds. Tokio's clock moves only when a test advances it.
#![cfg(unix)]


mod common;
#[path = "../../siem-ingest/tests/nats_stub/mod.rs"]
mod nats_stub;


use agent_channel::limits::{lock_load, system_now};
use agent_channel::model::{ChannelSettings, Counters, Identity, ServerState, Subscription, MAX_SUBSCRIBE_ENVELOPES, SUBSCRIBE_STREAM_SECONDS};
use agent_channel::proto::SubscribeRequest;
use agent_channel::services::subscribe;
use agent_channel::settings::shared_settings;
use agent_channel::types::SharedState;
use common::types::TestResult;
use core_audit::log::{append, genesis_log};
use core_config::reload::ReloadContext;
use event_gateway::model::{Gateway, RefusalCounts};
use event_gateway::orders::{first_look_wait, order_stream, orders_source, MAX_ORDER_LOOKS, ORDER_LOOK_SECONDS};
use event_gateway::publish::{gateway_sink, refusal_counts};
use event_gateway::session::{new_gateway, session_for, settings_of};
use event_gateway::settings::open_settings;
use futures_util::StreamExt;
use nats_stub::{kill_connections, lock, start_stub, wait_until, StoredOrder, Stub, DIRECT_GET_SUBJECT};
use std::error::Error;
use std::fs;
use std::io::{self, Write};
use std::sync::atomic::Ordering;
use std::sync::mpsc::{channel, Sender};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::Duration;
use tempfile::{tempdir, TempDir};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tonic::{Request, Status};
use tracing::subscriber::{set_default, DefaultGuard};
use tracing::Dispatch;


const HANG_GUARD: Duration = Duration::from_secs(600);


/// Real waits of `REAL_WAIT` before a test says that something never came.
const MAX_REAL_WAITS: u32 = 120_000;


const REAL_WAIT: Duration = Duration::from_millis(1);


/// Tokio rounds each timer up to a millisecond, so a step of the clock is a little over its second.
const TIMER_SLACK: Duration = Duration::from_millis(2);


const POLLS: usize = 16;


const PING_MS: u64 = 600_000;


const AGENT: &str = "agent-1";


const SUBJECT: &str = "orders.lab.agent-1";


const FETCH_PLACES: usize = 16;


/// No more than the fetch places, so that no look is refused.
const OPENED_TOGETHER: usize = FETCH_PLACES;


const HELD_SECONDS: u32 = 60;


const TWO: u64 = 2;


const GETS_BEFORE_THE_FAILURE: usize = 2;


const LATE_ORDERS: u64 = 65;


const LAST_FIRST_LOOK: usize = 5;


const FIRST_LOOK_MIN: Duration = Duration::from_secs(1);


const FIRST_LOOK_SPREAD: u64 = 4_000;


struct Rig {
    _dir: TempDir,
    _release: Sender<()>,
    gateway: Arc<Gateway>,
    state: SharedState,
}


/// The gateway with its NATS session open, then the clock stopped: a running blocking task keeps tokio from moving it while real sockets are waited for.
async fn rig(stub: &Stub) -> Result<Rig, Box<dyn Error + Send + Sync>> {
    let dir = tempdir()?;
    let path = dir.path().join("gateway.yaml");
    fs::write(
        &path,
        format!("nats_url: \"nats://127.0.0.1:{}\"\nping_interval_ms: {PING_MS}\n", stub.port),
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
    let audit = genesis_log(io::sink());
    let state = Arc::new(ServerState {
        settings: shared_settings(ChannelSettings::default()),
        counters: Counters::default(),
        load: Mutex::default(),
        events: gateway_sink(Arc::clone(&gateway)),
        commands: orders_source(Arc::clone(&gateway)),
        presence: Mutex::default(),
        audit: Box::new(move |entry| append(&audit, entry)),
        now: Box::new(system_now),
        beats: None,
    });
    let (release, released) = channel::<()>();
    tokio::task::spawn_blocking(move || released.recv_timeout(HANG_GUARD).is_ok());
    tokio::time::pause();
    Ok(Rig {
        _dir: dir,
        _release: release,
        gateway,
        state,
    })
}


fn identity() -> Identity {
    Identity {
        tenant: "lab".to_owned(),
        agent_id: AGENT.to_owned(),
    }
}


fn store(stub: &Stub, sequence: u64) {
    lock(&stub.hub).orders.push(StoredOrder {
        subject: SUBJECT.to_owned(),
        sequence,
        payload: sequence.to_string().into_bytes(),
    });
}


fn gets(stub: &Stub) -> usize {
    lock(&stub.hub).requests.len()
}


fn counts(rig: &Rig) -> RefusalCounts {
    refusal_counts(&rig.gateway.refusals)
}


fn held_streams(rig: &Rig) -> usize {
    lock_load(&rig.state).get(&identity()).map_or(0, |load| load.streams)
}


/// What the agent's end of one stream saw: the envelopes, and the second the stream ended.
#[derive(Default)]
struct Seen {
    envelopes: Vec<String>,
    ended: Option<u64>,
}


struct Reader {
    seen: Arc<Mutex<Seen>>,
    task: JoinHandle<()>,
}


fn lock_seen(seen: &Mutex<Seen>) -> std::sync::MutexGuard<'_, Seen> {
    seen.lock().unwrap_or_else(PoisonError::into_inner)
}


fn read(stream: impl futures_util::Stream<Item = Vec<u8>> + Send + 'static) -> Reader {
    let seen: Arc<Mutex<Seen>> = Arc::default();
    let shared = Arc::clone(&seen);
    let started = Instant::now();
    let task = tokio::spawn(async move {
        stream
            .for_each(|envelope| {
                lock_seen(&shared).envelopes.push(String::from_utf8_lossy(&envelope).into_owned());
                std::future::ready(())
            })
            .await;
        lock_seen(&shared).ended = Some(started.elapsed().as_secs());
    });
    Reader { seen, task }
}


fn texts(reader: &Reader) -> Vec<String> {
    lock_seen(&reader.seen).envelopes.clone()
}


fn ended(reader: &Reader) -> Option<u64> {
    lock_seen(&reader.seen).ended
}


async fn ask(rig: &Rig, wait_seconds: u32) -> Result<Reader, Status> {
    let mut request = Request::new(SubscribeRequest {
        wait_seconds,
        ..SubscribeRequest::default()
    });
    request.extensions_mut().insert(identity());
    let response = subscribe(Arc::clone(&rig.state), request).await?;
    Ok(read(
        response
            .into_inner()
            .filter_map(|item| std::future::ready(item.ok().map(|sent| sent.envelope))),
    ))
}


async fn polls() {
    for _ in 0..POLLS {
        tokio::task::yield_now().await;
    }
}


/// Lets every task run until no get is in flight: an empty look is then waiting on the clock.
async fn settle(rig: &Rig) -> TestResult {
    let mut waits = 0;
    let mut quiet = 0;
    while quiet < POLLS && waits < MAX_REAL_WAITS {
        tokio::task::yield_now().await;
        if rig.gateway.orders_in_flight.load(Ordering::SeqCst) == 0 {
            quiet += 1;
        } else {
            quiet = 0;
            waits += 1;
            tokio::task::spawn_blocking(|| std::thread::sleep(REAL_WAIT)).await?;
        }
    }
    (quiet == POLLS).then_some(()).ok_or_else(|| "a get never ended".into())
}


/// One second of the stopped clock, then what it woke.
async fn second(rig: &Rig) -> TestResult {
    tokio::time::advance(Duration::from_secs(1) + TIMER_SLACK).await;
    settle(rig).await
}


async fn seconds(rig: &Rig, count: u64) -> TestResult {
    for _ in 0..count {
        second(rig).await?;
    }
    Ok(())
}


/// The seconds at which a get was made, second 0 included, while the clock runs for `count` seconds.
async fn looks(rig: &Rig, stub: &Stub, count: usize) -> Result<Vec<usize>, Box<dyn Error + Send + Sync>> {
    let mut made = vec![0; gets(stub)];
    for at in 1..=count {
        second(rig).await?;
        let new = gets(stub) - made.len();
        made.extend(vec![at; new]);
    }
    Ok(made)
}


#[tokio::test]
async fn a_stream_that_does_not_wait_ends_after_its_one_empty_get() -> TestResult {
    let stub = start_stub(None, |_| {})?;
    let rig = rig(&stub).await?;
    let reader = ask(&rig, 0).await?;
    settle(&rig).await?;
    assert_eq!((ended(&reader), gets(&stub)), (Some(0), 1));
    assert_eq!(held_streams(&rig), 0);
    kill_connections(&stub);
    Ok(())
}


async fn looks_until_the_server_ends_it(asked: u32) -> TestResult {
    let bound = usize::try_from(SUBSCRIBE_STREAM_SECONDS)?;
    let stub = start_stub(None, |_| {})?;
    let rig = rig(&stub).await?;
    let reader = ask(&rig, asked).await?;
    settle(&rig).await?;
    let made = looks(&rig, &stub, bound - 1).await?;
    assert_eq!((ended(&reader), held_streams(&rig)), (None, 1));
    let first = made.get(1).copied().ok_or("no second look")?;
    assert!((1..=LAST_FIRST_LOOK).contains(&first), "{made:?}");
    let expected: Vec<usize> = std::iter::once(0)
        .chain((first..bound).step_by(usize::try_from(ORDER_LOOK_SECONDS)?))
        .collect();
    assert_eq!(made, expected);
    assert!(made.len() <= usize::try_from(MAX_ORDER_LOOKS)? + 1);
    second(&rig).await?;
    assert_eq!(ended(&reader), Some(SUBSCRIBE_STREAM_SECONDS));
    assert_eq!((held_streams(&rig), gets(&stub)), (0, made.len()));
    assert_eq!(counts(&rig).orders_failed, 0);
    Ok(())
}


#[tokio::test]
async fn a_held_stream_looks_every_five_seconds_and_ends_at_sixty() -> TestResult {
    looks_until_the_server_ends_it(HELD_SECONDS).await
}


#[tokio::test]
async fn the_number_the_agent_asks_for_changes_nothing_above_zero() -> TestResult {
    looks_until_the_server_ends_it(u32::MAX).await
}


#[tokio::test]
async fn the_smallest_wait_is_held_like_the_largest() -> TestResult {
    looks_until_the_server_ends_it(1).await
}


#[tokio::test]
async fn the_looks_of_a_stream_are_counted_without_the_clock_of_the_channel() -> TestResult {
    let stub = start_stub(None, |_| {})?;
    let rig = rig(&stub).await?;
    let subscription = Subscription {
        identity: identity(),
        wait: true,
    };
    let reader = read(order_stream(Arc::clone(&rig.gateway), &subscription));
    settle(&rig).await?;
    seconds(&rig, SUBSCRIBE_STREAM_SECONDS * TWO).await?;
    assert!(ended(&reader).is_some_and(|at| at > SUBSCRIBE_STREAM_SECONDS), "{:?}", ended(&reader));
    assert_eq!(gets(&stub), usize::try_from(MAX_ORDER_LOOKS)? + 1);
    Ok(())
}


#[tokio::test]
async fn an_order_given_while_the_stream_is_held_is_sent_once_at_the_next_look_and_so_is_the_one_after_it() -> TestResult {
    let stub = start_stub(None, |_| {})?;
    let rig = rig(&stub).await?;
    let reader = ask(&rig, HELD_SECONDS).await?;
    settle(&rig).await?;
    seconds(&rig, ORDER_LOOK_SECONDS * TWO).await?;
    assert!(texts(&reader).is_empty());
    store(&stub, 1);
    seconds(&rig, ORDER_LOOK_SECONDS).await?;
    assert_eq!(texts(&reader), vec!["1".to_owned()]);
    store(&stub, TWO);
    seconds(&rig, ORDER_LOOK_SECONDS).await?;
    let both = vec!["1".to_owned(), "2".to_owned()];
    assert_eq!(texts(&reader), both);
    seconds(&rig, ORDER_LOOK_SECONDS).await?;
    assert_eq!((texts(&reader), ended(&reader)), (both, None));
    let hub = lock(&stub.hub);
    assert!(hub.requests.iter().all(|subject| subject == DIRECT_GET_SUBJECT), "{:?}", hub.requests);
    let published = hub.published.iter().map(|sent| (&sent.subject, &sent.headers, &sent.payload)).next();
    assert!(published.is_none(), "{published:?}");
    Ok(())
}


#[tokio::test]
async fn sixty_four_orders_are_sent_after_empty_looks_and_the_next_one_is_not() -> TestResult {
    let stub = start_stub(None, |_| {})?;
    let rig = rig(&stub).await?;
    let reader = ask(&rig, HELD_SECONDS).await?;
    settle(&rig).await?;
    seconds(&rig, ORDER_LOOK_SECONDS * TWO).await?;
    let empty = gets(&stub);
    assert!(empty > 1);
    (1..=LATE_ORDERS).for_each(|sequence| store(&stub, sequence));
    seconds(&rig, ORDER_LOOK_SECONDS).await?;
    assert_eq!(texts(&reader).len(), MAX_SUBSCRIBE_ENVELOPES);
    assert!(ended(&reader).is_some());
    assert_eq!(gets(&stub), empty + MAX_SUBSCRIBE_ENVELOPES);
    Ok(())
}


#[tokio::test]
async fn an_error_of_the_store_ends_a_held_stream_and_is_counted() -> TestResult {
    let stub = start_stub(None, |_| {})?;
    let rig = rig(&stub).await?;
    let reader = ask(&rig, HELD_SECONDS).await?;
    settle(&rig).await?;
    assert_eq!(ended(&reader), None);
    lock(&stub.hub).direct_status = Some("503 No".to_owned());
    seconds(&rig, ORDER_LOOK_SECONDS).await?;
    assert!(ended(&reader).is_some());
    assert_eq!((counts(&rig).orders_failed, gets(&stub)), (1, GETS_BEFORE_THE_FAILURE));
    Ok(())
}


static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(tracing_subscriber::fmt().with_writer(io::sink).finish()));


#[derive(Clone)]
struct Capture(Arc<Mutex<Vec<u8>>>);


impl Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


fn capture() -> (Capture, DefaultGuard) {
    LazyLock::force(&ANCHOR);
    let kept = Capture(Arc::default());
    let writer = kept.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_writer(move || writer.clone())
        .finish();
    (kept, set_default(subscriber))
}


#[tokio::test]
async fn a_look_that_finds_every_fetch_place_taken_is_empty_and_counted_and_the_next_one_delivers() -> TestResult {
    let (log, _guard) = capture();
    let stub = start_stub(None, |_| {})?;
    let rig = rig(&stub).await?;
    store(&stub, 1);
    rig.gateway.orders_in_flight.fetch_add(FETCH_PLACES, Ordering::SeqCst);
    let reader = ask(&rig, HELD_SECONDS).await?;
    let ends_at_once = ask(&rig, 0).await?;
    polls().await;
    assert_eq!((ended(&reader), ended(&ends_at_once)), (None, Some(0)));
    assert_eq!((counts(&rig).orders_busy, counts(&rig).orders_failed, gets(&stub)), (TWO, 0, 0));
    let text = String::from_utf8(log.0.lock().unwrap_or_else(PoisonError::into_inner).clone())?;
    assert_eq!(text.matches("orders not relayed").count(), 1, "{text}");
    rig.gateway.orders_in_flight.fetch_sub(FETCH_PLACES, Ordering::SeqCst);
    seconds(&rig, ORDER_LOOK_SECONDS).await?;
    assert_eq!((texts(&reader), ended(&reader)), (vec!["1".to_owned()], None));
    Ok(())
}


#[tokio::test]
async fn a_client_that_goes_away_gives_its_stream_and_its_fetch_place_back() -> TestResult {
    let stub = start_stub(None, |_| {})?;
    let rig = rig(&stub).await?;
    let waiting = ask(&rig, HELD_SECONDS).await?;
    settle(&rig).await?;
    assert_eq!(held_streams(&rig), 1);
    waiting.task.abort();
    assert!(waiting.task.await.is_err_and(|error| error.is_cancelled()));
    assert_eq!(held_streams(&rig), 0);
    let before = gets(&stub);
    lock(&stub.hub).silent_direct = true;
    let looking = ask(&rig, HELD_SECONDS).await?;
    let shared = Stub {
        port: stub.port,
        hub: Arc::clone(&stub.hub),
    };
    tokio::task::spawn_blocking(move || wait_until(&shared, |state| state.requests.len() > before)).await??;
    assert_eq!((held_streams(&rig), rig.gateway.orders_in_flight.load(Ordering::SeqCst)), (1, 1));
    looking.task.abort();
    assert!(looking.task.await.is_err_and(|error| error.is_cancelled()));
    assert_eq!((held_streams(&rig), rig.gateway.orders_in_flight.load(Ordering::SeqCst)), (0, 0));
    Ok(())
}


#[tokio::test]
async fn streams_opened_together_do_not_look_together() -> TestResult {
    let stub = start_stub(None, |_| {})?;
    let rig = rig(&stub).await?;
    let subscription = Subscription {
        identity: identity(),
        wait: true,
    };
    let readers: Vec<Reader> = (0..OPENED_TOGETHER)
        .map(|_| read(order_stream(Arc::clone(&rig.gateway), &subscription)))
        .collect();
    settle(&rig).await?;
    assert_eq!(gets(&stub), OPENED_TOGETHER);
    let made = looks(&rig, &stub, LAST_FIRST_LOOK).await?;
    let seconds_used: std::collections::HashSet<usize> = made.iter().skip(OPENED_TOGETHER).copied().collect();
    assert!(seconds_used.len() > 1, "{made:?}");
    assert!(readers.iter().all(|reader| ended(reader).is_none()));
    Ok(())
}


#[test]
fn the_first_wait_is_drawn_between_one_second_and_the_period_of_the_looks() -> TestResult {
    assert_eq!(first_look_wait(0), FIRST_LOOK_MIN);
    assert_eq!(first_look_wait(FIRST_LOOK_SPREAD), Duration::from_secs(ORDER_LOOK_SECONDS));
    assert_eq!(first_look_wait(FIRST_LOOK_SPREAD + 1), FIRST_LOOK_MIN);
    Ok(())
}
