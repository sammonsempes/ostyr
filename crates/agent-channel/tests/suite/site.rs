//! One agent and one server over real mTLS on one thread, with tokio's clock moved only by the test: a front counts and cuts the connections, a router in front of the real one notes and refuses the heartbeats.
use crate::app::{fixture, Fixture};
use crate::harness::{long_tempdir, start_server_routed, RunningServer};
use crate::services::settings;
use crate::state::discarding_audit;
use crate::types::{Picked, TestResult};
use agent_channel::agent_app::{run_agent_with, AgentFile, AgentOutcome};
use agent_channel::client::run_commands_until;
use agent_channel::error::AppError;
use agent_channel::gate::EventGate;
use agent_channel::model::{
    ChannelSettings, CommandRun, Counters, Executors, FileReaders, Identity, ServerState, ServerTlsPaths, Subscription, EVENTS_PATH, HEARTBEAT_PATH,
    REPORT_PATH, SUBSCRIBE_PATH,
};
use agent_channel::proto::EventBatch;
use agent_channel::relay::HoldDown;
use agent_channel::services::channel_router;
use agent_channel::session::ORDER_WAIT_SECONDS;
use agent_channel::settings::shared_settings;
use agent_channel::spool_dirs::{open_spool_dirs_with, SpoolDirs};
use agent_channel::tls::plain_readers;
use agent_channel::types::{CommandSource, EventSink, PauseFuture, SharedState, StopFuture};
use agent_command::model::{ResetMemory, Verifier};
use axum::body::Body;
use futures_util::stream;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder;
use hyper_util::service::TowerToHyperService;
use std::collections::HashMap;
use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::net::{Shutdown, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Sender};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{ReadHalf, WriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::Instant;
use tonic::Status;


/// Turns of the runtime after each step: the agent and the server share its thread, so a turn is one exchange whatever the load.
const TURNS: usize = 24;


const REAL_TURN: Duration = Duration::from_micros(200);


const HOLD_GUARD: Duration = Duration::from_secs(1_200);


/// Tokio rounds a timer up to a millisecond.
const TIMER_SLACK: Duration = Duration::from_millis(2);


const MAX_FRONT_CONNECTIONS: usize = 10_000;


const FRONT_BUFFER: usize = 65_536;


const MAX_FRONT_READS: u64 = 100_000_000;


const TOLD_ROUTES: usize = 4;


const MAX_TURNS: usize = 20_000;


/// How a route of the server behaves from now on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    Real,
    RefusedOnRate,
    Failed,
    Silent,
}


/// What the server saw and how it is told to behave.
pub struct Desk {
    pub started: Instant,
    pub beats: Mutex<Vec<u64>>,
    pub answered: Mutex<Vec<u64>>,
    pub beat_answer: Mutex<Answer>,
    pub report_answer: Mutex<Answer>,
    pub subscribe_answer: Mutex<Answer>,
    pub events_answer: Mutex<Answer>,
    pub reports: AtomicU64,
    pub received: Mutex<Vec<(u64, u64)>>,
    pub sink_open: watch::Sender<bool>,
    pub orders: watch::Sender<Vec<Vec<u8>>>,
    pub subscriptions: AtomicU64,
    pub asked: AtomicU64,
    pub endless_lines: Mutex<Option<PathBuf>>,
    pub line_at: Mutex<Option<(usize, PathBuf)>>,
}


/// The port the agent dials: it counts the connections and can cut them all.
pub struct Front {
    pub address: SocketAddr,
    pub dials: Arc<AtomicUsize>,
    pub cut: watch::Sender<u64>,
    pub handle: JoinHandle<()>,
}


pub struct Site {
    _release: Sender<()>,
    _dir: tempfile::TempDir,
    pub dirs: SpoolDirs,
    pub agent: AgentFile,
    pub desk: Arc<Desk>,
    pub front: Front,
    pub server: RunningServer,
    pub hold: HoldDown,
    pub memory: Arc<ResetMemory>,
}


pub fn kept<Value>(shared: &Mutex<Value>) -> std::sync::MutexGuard<'_, Value> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}


fn accept_any_acl(_directory: &fs::File, _shown: &Path) -> Result<(), sys_windows::types::DirAclError> {
    Ok(())
}


/// Runs the claim and the settle at once, so that no thread races the clock of the test.
pub fn inline_spawn(_name: &'static str, job: Box<dyn FnOnce() + Send + 'static>) -> io::Result<()> {
    job();
    Ok(())
}


/// The orders given so far, then the next ones while the agent waits; `wait` false ends after those given.
fn orders_of(desk: &Arc<Desk>, keep_open: bool) -> CommandSource {
    let shared = Arc::clone(desk);
    Box::new(move |asked: Subscription| {
        shared.subscriptions.fetch_add(1, Ordering::SeqCst);
        let given = shared.orders.subscribe();
        let waits = asked.wait && keep_open;
        Box::pin(stream::unfold((given, 0), move |(mut orders, next)| async move {
            let known = orders.borrow().get(next).cloned();
            let order = match known {
                None if waits => orders
                    .wait_for(|list| list.len() > next)
                    .await
                    .ok()
                    .and_then(|list| list.get(next).cloned()),
                other => other,
            };
            order.map(|envelope| (envelope, (orders, next + 1)))
        }))
    })
}


/// Notes each batch when it arrives, and confirms it once the sink is open.
fn sink_of(desk: &Arc<Desk>) -> EventSink {
    let shared = Arc::clone(desk);
    Box::new(move |_identity: Identity, batch: EventBatch| {
        let seen = Arc::clone(&shared);
        Box::pin(async move {
            let at = seen.started.elapsed().as_secs();
            let total = {
                let mut received = kept(&seen.received);
                received.push((batch.sequence, at));
                received.len()
            };
            refill(&seen, total)?;
            seen.sink_open.subscribe().wait_for(|open| *open).await?;
            Ok(())
        })
    })
}


/// A producer that never stops writes a full claim again each time one was received; another writes one line when batch number `line_at` arrives.
fn refill(desk: &Desk, total: usize) -> io::Result<()> {
    if let Some((_count, spool)) = kept(&desk.line_at).as_ref().filter(|(count, _spool)| *count == total) {
        append_lines(spool, 1)?;
    }
    let full = agent_channel::spool::MAX_SPOOL_BATCHES;
    match kept(&desk.endless_lines).as_ref() {
        Some(spool) if total.is_multiple_of(full) => append_lines(spool, full),
        _ => Ok(()),
    }
}


pub fn append_lines(spool: &Path, count: usize) -> io::Result<()> {
    let mut file = OpenOptions::new().append(true).create(true).open(spool)?;
    file.write_all("{\"event\":1}\n".repeat(count).as_bytes())
}


async fn answer(chosen: Answer, forward: axum::Router, request: http::Request<Body>) -> http::Response<Body> {
    match chosen {
        Answer::Real => tower::ServiceExt::oneshot(forward, request).await.unwrap_or_else(|never| match never {}),
        Answer::RefusedOnRate => Status::resource_exhausted("request rate exceeded").into_http::<Body>(),
        Answer::Failed => Status::internal("broken").into_http::<Body>(),
        Answer::Silent => {
            let _unread = request;
            std::future::pending().await
        }
    }
}


fn note_beat(desk: &Desk, list: &Mutex<Vec<u64>>) {
    kept(list).push(desk.started.elapsed().as_secs());
}


/// One route in front of the real one, which behaves as the desk says at each request.
fn told_route(router: axum::Router, path: &'static str, desk: &Arc<Desk>, real: &axum::Router, picked: Picked) -> axum::Router {
    let shared = Arc::clone(desk);
    let inner = real.clone();
    router.route_service(
        path,
        tower::service_fn(move |request: http::Request<Body>| {
            let seen = Arc::clone(&shared);
            let forward = inner.clone();
            async move {
                let chosen = picked(&seen);
                if path == HEARTBEAT_PATH {
                    note_beat(&seen, &seen.beats);
                }
                if path == SUBSCRIBE_PATH {
                    seen.asked.fetch_add(1, Ordering::SeqCst);
                }
                if path == REPORT_PATH {
                    seen.reports.fetch_add(1, Ordering::SeqCst);
                }
                let response = answer(chosen, forward, request).await;
                let refused = response.headers().contains_key("grpc-status");
                if path == HEARTBEAT_PATH && !refused {
                    note_beat(&seen, &seen.answered);
                }
                Ok::<_, std::convert::Infallible>(response)
            }
        }),
    )
}


fn told_router(desk: &Arc<Desk>, state: &SharedState) -> axum::Router {
    let real = channel_router(Arc::clone(state));
    let routes: [(&'static str, Picked); TOLD_ROUTES] = [
        (HEARTBEAT_PATH, |told| *kept(&told.beat_answer)),
        (REPORT_PATH, |told| *kept(&told.report_answer)),
        (SUBSCRIBE_PATH, |told| *kept(&told.subscribe_answer)),
        (EVENTS_PATH, |told| *kept(&told.events_answer)),
    ];
    routes.into_iter().fold(axum::Router::new(), |router, (path, picked)| {
        told_route(router, path, desk, &real, picked)
    })
}


/// One direction, each read acknowledged at once: the kernel else keeps the acknowledgement 40 ms, and the sender (no `TCP_NODELAY`) waits for it.
async fn relay_bytes(mut from: ReadHalf<'_>, mut to: WriteHalf<'_>) -> io::Result<()> {
    let mut buffer = vec![0; FRONT_BUFFER];
    let mut open = true;
    let mut reads = 0;
    while open && reads < MAX_FRONT_READS {
        let count = from.read(&mut buffer).await?;
        socket2::SockRef::from(from.as_ref()).set_tcp_quickack(true)?;
        to.write_all(buffer.get(..count).ok_or(io::ErrorKind::InvalidData)?).await?;
        open = count > 0;
        reads += 1;
    }
    to.shutdown().await
}


/// Carries both directions until an end or the cut; a cut shuts the sockets down, because a child forked by another test can still hold them.
async fn carry(mut inbound: TcpStream, target: SocketAddr, mut cut: watch::Receiver<u64>) -> io::Result<()> {
    let mut outbound = TcpStream::connect(target).await?;
    inbound.set_nodelay(true)?;
    outbound.set_nodelay(true)?;
    let cut_off = {
        let (from_agent, to_agent) = inbound.split();
        let (from_server, to_server) = outbound.split();
        tokio::select! {
            carried = async { tokio::try_join!(relay_bytes(from_agent, to_server), relay_bytes(from_server, to_agent)) } => carried.map(|_ended| false)?,
            changed = cut.changed() => changed.is_ok(),
        }
    };
    if cut_off {
        socket2::SockRef::from(&inbound).shutdown(Shutdown::Both)?;
        socket2::SockRef::from(&outbound).shutdown(Shutdown::Both)?;
    }
    Ok(())
}


async fn start_front(target: SocketAddr) -> io::Result<Front> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let dials = Arc::new(AtomicUsize::new(0));
    let cut = watch::Sender::new(0);
    let counted = Arc::clone(&dials);
    let cutting = cut.clone();
    let handle = tokio::spawn(async move {
        let mut open = JoinSet::new();
        while counted.load(Ordering::SeqCst) < MAX_FRONT_CONNECTIONS {
            match listener.accept().await {
                Ok((inbound, _peer)) => {
                    counted.fetch_add(1, Ordering::SeqCst);
                    let told = cutting.subscribe();
                    open.spawn(async move {
                        if let Err(error) = carry(inbound, target, told).await {
                            tracing::info!(%error, "front connection ended");
                        }
                    });
                }
                Err(error) => tracing::warn!(%error, "front accept failed"),
            }
        }
    });
    Ok(Front { address, dials, cut, handle })
}


fn new_desk() -> Desk {
    Desk {
        started: Instant::now(),
        beats: Mutex::default(),
        answered: Mutex::default(),
        beat_answer: Mutex::new(Answer::Real),
        report_answer: Mutex::new(Answer::Real),
        subscribe_answer: Mutex::new(Answer::Real),
        events_answer: Mutex::new(Answer::Real),
        reports: AtomicU64::new(0),
        received: Mutex::default(),
        sink_open: watch::Sender::new(true),
        orders: watch::Sender::default(),
        subscriptions: AtomicU64::new(0),
        asked: AtomicU64::new(0),
        endless_lines: Mutex::default(),
        line_at: Mutex::default(),
    }
}


/// Limits that no test meets by accident; the window of the rate follows tokio's clock.
pub fn wide() -> ChannelSettings {
    settings(|bounds| {
        bounds.max_requests_per_window = u32::MAX;
        bounds.request_timeout_seconds = HOLD_GUARD.as_secs();
        bounds.first_request_timeout_seconds = HOLD_GUARD.as_secs();
    })
}


/// A site with an empty spool and no order; `keep_open` false is a gateway of before `wait_seconds`.
pub async fn site(limits: ChannelSettings, keep_open: bool) -> Result<Site, Box<dyn Error>> {
    let dir = long_tempdir()?;
    let Fixture { server, mut agent } = fixture(dir.path())?;
    fs::write(&agent.spool_file, "")?;
    let paths = ServerTlsPaths {
        certificate: server.certificate,
        key: server.key,
        agent_ca: server.agent_ca,
        device_ca: None,
    };
    let (release, released) = channel::<()>();
    tokio::task::spawn_blocking(move || released.recv_timeout(HOLD_GUARD).is_ok());
    tokio::time::pause();
    let desk = Arc::new(new_desk());
    let state: SharedState = Arc::new(ServerState {
        settings: shared_settings(limits),
        counters: Counters::default(),
        load: Mutex::new(HashMap::new()),
        events: sink_of(&desk),
        commands: orders_of(&desk, keep_open),
        presence: Mutex::new(HashMap::new()),
        audit: discarding_audit(),
        now: Box::new(|| Instant::now().into_std()),
        beats: None,
    });
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let revocation = crate::harness::empty_revocation(&paths)?;
    let running = start_server_routed(&paths, revocation, Arc::clone(&state), listener, told_router(&desk, &state)).await?;
    let front = start_front(running.address).await?;
    agent.server = front.address.to_string();
    let dirs = open_spool_dirs_with(&agent, accept_any_acl)?;
    Ok(Site {
        _release: release,
        _dir: dir,
        dirs,
        agent,
        desk,
        front,
        server: running,
        hold: HoldDown::default(),
        memory: Arc::default(),
    })
}


pub fn real_pause(delay: Duration) -> PauseFuture {
    Box::pin(tokio::time::sleep(delay))
}


pub async fn run(site: &Site, executors: &Executors<'_>) -> Result<AgentOutcome, AppError> {
    let readers = FileReaders {
        spawn: inline_spawn,
        ..plain_readers()
    };
    run_agent_with(&site.agent, &site.dirs, &real_pause, executors, &site.hold, &site.memory, &readers).await
}


/// Lets everything that needs no clock happen.
pub async fn turns() -> TestResult {
    for _ in 0..TURNS {
        tokio::task::spawn_blocking(|| std::thread::sleep(REAL_TURN)).await?;
    }
    Ok(())
}


pub async fn steps(count: u64, length: Duration) -> TestResult {
    for _ in 0..count {
        tokio::time::advance(length + TIMER_SLACK).await;
        turns().await?;
    }
    Ok(())
}


/// Moves the clock second by second.
pub async fn seconds(count: u64) -> TestResult {
    steps(count, Duration::from_secs(1)).await
}


/// Waits, the clock stopped, until the server saw what the test wants.
pub async fn until(what: &str, seen: impl Fn() -> bool) -> TestResult {
    let mut waited = 0;
    while !seen() && waited < MAX_TURNS {
        tokio::task::spawn_blocking(|| std::thread::sleep(REAL_TURN)).await?;
        waited += 1;
    }
    seen().then_some(()).ok_or_else(|| format!("never seen: {what}").into())
}


pub fn dials(site: &Site) -> usize {
    site.front.dials.load(Ordering::SeqCst)
}


pub fn beats(site: &Site) -> Vec<u64> {
    kept(&site.desk.beats).clone()
}


pub fn received(site: &Site) -> Vec<u64> {
    kept(&site.desk.received).iter().map(|(sequence, _at)| *sequence).collect()
}


pub fn set(slot: &Mutex<Answer>, answer: Answer) {
    *kept(slot) = answer;
}


pub async fn close(site: Site) -> TestResult {
    site.front.handle.abort();
    site.server.shutdown.send(()).map_err(|()| "server already stopped")?;
    site.server.handle.await?;
    Ok(())
}


/// The orders of a server that never ends its stream, asked with the wait of a run.
pub async fn orders_without_end(site: &Site, verifier: &Verifier, stop: StopFuture, gate: &EventGate) -> Result<CommandRun, Box<dyn Error>> {
    let given = Arc::clone(&site.desk);
    let endless = tower::service_fn(move |_request: http::Request<hyper::body::Incoming>| {
        given.subscriptions.fetch_add(1, Ordering::SeqCst);
        let mut response = http::Response::new(Body::from_stream(stream::pending::<Result<Vec<u8>, io::Error>>()));
        response
            .headers_mut()
            .insert(http::header::CONTENT_TYPE, http::HeaderValue::from_static("application/grpc"));
        std::future::ready(Ok::<_, std::convert::Infallible>(response))
    });
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let serving = tokio::spawn(async move {
        match listener.accept().await {
            Ok((tcp, _peer)) => {
                let served = Builder::new(TokioExecutor::new())
                    .http2_only()
                    .serve_connection(TokioIo::new(tcp), TowerToHyperService::new(endless))
                    .await;
                tracing::info!(?served, "endless server connection ended");
            }
            Err(error) => tracing::warn!(%error, "endless server accept failed"),
        }
    });
    let channel = crate::unary::dial(address).await?;
    let run = run_commands_until(channel, verifier, &|| 0, &|_command| Ok(()), stop, (ORDER_WAIT_SECONDS, gate)).await?;
    serving.abort();
    Ok(run)
}
