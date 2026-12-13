use crate::deny::{classify, Cidr, Verdict};
use crate::egress::{parse_connect_target, EgressEntry};
use crate::types::{ConnectFn, ResolveFn, SpawnThreadFn};
use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpStream};
use std::ops::ControlFlow;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{channel, RecvTimeoutError};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};


pub const MAX_PROXY_CONNECTIONS: usize = 16;


pub const MAX_HEAD_BYTES: usize = 8_192;


pub const MAX_HEAD_LINES: usize = 32;


pub const HEAD_SECONDS: u64 = 10;


pub const IDLE_SECONDS: u64 = 60;


pub const MAX_EGRESS_BYTES: u64 = 268_435_456;


pub const RESOLVE_SECONDS: u64 = 5;


pub const CONNECT_SECONDS: u64 = 10;


pub const HEAD_SLACK: usize = 2;


pub const PRINTABLE_FIRST: u8 = 0x20;


pub const PRINTABLE_LAST: u8 = 0x7e;


pub const MAX_ACCEPTS: u64 = 1_000_000;


pub const MAX_ADDRESSES: usize = 16;


pub const HEAD_CHUNK_BYTES: usize = 1_024;


pub const RELAY_CHUNK_BYTES: usize = 16_384;


pub const HEAD_END: &str = "\r\n\r\n";


pub const HEAD_TERMINATOR: &[u8] = HEAD_END.as_bytes();


pub const LINE_END: &str = "\r\n";


pub const METHOD: &str = "CONNECT";


pub const VERSION: &str = "HTTP/1.1";


pub const PROXY_AUTHORIZATION: &str = "proxy-authorization";


pub const OK_REPLY: &[u8] = b"HTTP/1.1 200 Connection Established\r\n\r\n";


pub const BAD_REQUEST_REPLY: &[u8] = b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n";


pub const BAD_METHOD_REPLY: &[u8] = b"HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\n\r\n";


pub const FORBIDDEN_REPLY: &[u8] = b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n";


pub const UNAVAILABLE_REPLY: &[u8] = b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n";


/// The bounds of one run's proxy; tests inject small ones.
#[derive(Debug, Clone)]
pub struct EgressLimits {
    pub max_connections: usize,
    pub max_head_bytes: usize,
    pub max_head_lines: usize,
    pub head: Duration,
    pub idle: Duration,
    pub max_bytes: u64,
    pub resolve: Duration,
    pub connect: Duration,
}


pub fn default_limits() -> EgressLimits {
    EgressLimits {
        max_connections: MAX_PROXY_CONNECTIONS,
        max_head_bytes: MAX_HEAD_BYTES,
        max_head_lines: MAX_HEAD_LINES,
        head: Duration::from_secs(HEAD_SECONDS),
        idle: Duration::from_secs(IDLE_SECONDS),
        max_bytes: MAX_EGRESS_BYTES,
        resolve: Duration::from_secs(RESOLVE_SECONDS),
        connect: Duration::from_secs(CONNECT_SECONDS),
    }
}


/// What a run may reach: its signed destinations, the operator's lifted private networks and the runner's own subnets.
#[derive(Debug, Clone, Default)]
pub struct EgressPolicy {
    pub entries: Vec<EgressEntry>,
    pub lifted: Vec<Cidr>,
    pub own: Vec<Cidr>,
}


/// The name lookup, the connect and the thread start, injected so tests need no network.
#[derive(Clone)]
pub struct EgressHost {
    pub resolve: ResolveFn,
    pub connect: ConnectFn,
    pub spawn: SpawnThreadFn,
}


/// What the run's proxy refused or reached, by closed reason; never any host text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EgressReport {
    pub not_declared: u64,
    pub bad_request: u64,
    pub denied_address: u64,
    pub resolve_failed: u64,
    pub limit: u64,
    pub connection_cap: u64,
    pub resolver_cap: u64,
    pub relayed_bytes: u64,
    pub bytes_at_cap: bool,
}


#[derive(Debug, Default)]
pub struct Counters {
    pub not_declared: AtomicU64,
    pub bad_request: AtomicU64,
    pub denied_address: AtomicU64,
    pub resolve_failed: AtomicU64,
    pub limit: AtomicU64,
    pub connection_cap: AtomicU64,
    pub resolver_cap: AtomicU64,
    pub relayed: AtomicU64,
    pub at_cap: AtomicBool,
}


/// The sockets of live connections, so a stop can close every one of them.
#[derive(Debug, Default)]
pub struct Registry {
    pub clients: BTreeMap<u64, Arc<UnixStream>>,
    pub upstreams: BTreeMap<u64, Arc<TcpStream>>,
}


pub struct Shared {
    pub policy: EgressPolicy,
    pub host: EgressHost,
    pub limits: EgressLimits,
    pub counters: Counters,
    pub active: AtomicUsize,
    pub resolvers: AtomicUsize,
    pub next_id: AtomicU64,
    pub stop: AtomicBool,
    pub registry: Mutex<Registry>,
    pub workers: Mutex<Vec<JoinHandle<()>>>,
    pub lookups: Mutex<Vec<JoinHandle<()>>>,
}


/// The running proxy; dropping it stops it, closes every socket and joins every thread.
pub struct EgressServer {
    pub shared: Arc<Shared>,
    pub acceptor: Option<JoinHandle<()>>,
    pub wake: PathBuf,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    BadRequest,
    BadMethod,
    NotDeclared,
    Denied,
    Unreachable,
    Limit,
    ResolverCap,
}


#[derive(Debug, PartialEq, Eq)]
pub enum Head {
    Complete { text: String, extra: Vec<u8> },
    Oversize,
    Gone,
}


pub fn locked<Value>(mutex: &Mutex<Value>) -> MutexGuard<'_, Value> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}


pub fn count(counter: &AtomicU64) {
    counter.fetch_add(1, Ordering::SeqCst);
}


/// A shutdown that failed (the peer was already gone) is noted by its kind.
pub fn note(result: io::Result<()>) {
    if let Err(error) = result {
        log::debug!("a proxy socket was already closed: {:?}", error.kind());
    }
}


pub fn std_spawn(work: Box<dyn FnOnce() + Send + 'static>) -> io::Result<JoinHandle<()>> {
    std::thread::Builder::new().spawn(work)
}


/// The absolute name (trailing dot, never the search list), resolved by the system.
pub fn system_resolve(host: &str) -> io::Result<Vec<IpAddr>> {
    let absolute = format!("{host}.");
    std::net::ToSocketAddrs::to_socket_addrs(&(absolute.as_str(), 0)).map(|addresses| addresses.map(|address| address.ip()).collect())
}


pub fn system_connect(address: SocketAddr, limit: Duration) -> io::Result<TcpStream> {
    TcpStream::connect_timeout(&address, limit)
}


pub fn system_egress_host() -> EgressHost {
    EgressHost {
        resolve: Arc::new(system_resolve),
        connect: Arc::new(system_connect),
        spawn: std_spawn,
    }
}


/// A write of a fixed reply that failed is noted by its kind.
pub fn respond(sink: &mut dyn Write, reply: &[u8]) {
    if let Err(error) = sink.write_all(reply).and_then(|()| sink.flush()) {
        log::debug!("a proxy reply was not written: {:?}", error.kind());
    }
}


pub fn find_end(buffer: &[u8]) -> Option<usize> {
    buffer
        .windows(HEAD_TERMINATOR.len())
        .position(|window| window == HEAD_TERMINATOR)
        .map(|start| start.saturating_add(HEAD_TERMINATOR.len()))
}


pub fn split_head(mut buffer: Vec<u8>, end: usize) -> Head {
    let extra = buffer.split_off(end);
    String::from_utf8(buffer).map_or(Head::Oversize, |text| Head::Complete { text, extra })
}


pub fn read_more(stream: &UnixStream, buffer: &mut Vec<u8>, deadline: Instant) -> io::Result<()> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    (!remaining.is_zero())
        .then_some(())
        .ok_or_else(|| io::Error::from(io::ErrorKind::TimedOut))?;
    stream.set_read_timeout(Some(remaining))?;
    let mut chunk = vec![0; HEAD_CHUNK_BYTES];
    let mut source = stream;
    let count = source.read(&mut chunk)?;
    (count > 0).then_some(()).ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
    chunk.truncate(count);
    buffer.extend_from_slice(&chunk);
    Ok(())
}


/// The request head, whole within one deadline and at most `max_head_bytes`; bytes after the blank line are tunnel data and are returned untouched.
pub fn read_head(stream: &UnixStream, limits: &EgressLimits) -> Head {
    let deadline = Instant::now() + limits.head;
    let bound = limits.max_head_bytes.saturating_add(HEAD_SLACK);
    (0..bound)
        .try_fold(Vec::<u8>::new(), |mut buffer, _| match find_end(&buffer) {
            Some(end) if end <= limits.max_head_bytes => ControlFlow::Break(split_head(buffer, end)),
            Some(_) => ControlFlow::Break(Head::Oversize),
            None if buffer.len() > limits.max_head_bytes => ControlFlow::Break(Head::Oversize),
            None => match read_more(stream, &mut buffer, deadline) {
                Ok(()) => ControlFlow::Continue(buffer),
                Err(_) => ControlFlow::Break(Head::Gone),
            },
        })
        .break_value()
        .unwrap_or(Head::Gone)
}


pub fn printable(line: &str) -> bool {
    line.bytes().all(|byte| matches!(byte, PRINTABLE_FIRST..=PRINTABLE_LAST | b'\t'))
}


pub fn header_ok(line: &str) -> bool {
    line.split_once(':').is_some_and(|(name, _)| {
        !name.is_empty() && !name.eq_ignore_ascii_case(PROXY_AUTHORIZATION) && name.bytes().all(|byte| byte.is_ascii_graphic())
    })
}


pub fn check_request_line(line: &str) -> Result<EgressEntry, Refusal> {
    let parts: Vec<&str> = line.split(' ').collect();
    match parts.as_slice() {
        [method, target, version] if *method == METHOD && *version == VERSION => parse_connect_target(target).ok_or(Refusal::NotDeclared),
        [method, _, _] if *method != METHOD => Err(Refusal::BadMethod),
        _ => Err(Refusal::BadRequest),
    }
}


/// `CONNECT host:port HTTP/1.1` and at most `max_head_lines` plain header lines, no `Proxy-Authorization`; the target must pass the host grammar.
pub fn parse_head(text: &str, max_lines: usize) -> Result<EgressEntry, Refusal> {
    let body = text.strip_suffix(HEAD_END).ok_or(Refusal::BadRequest)?;
    let mut lines = body.split(LINE_END);
    let request = lines.next().ok_or(Refusal::BadRequest)?;
    let headers: Vec<&str> = lines.collect();
    (printable(request) && headers.len() <= max_lines && headers.iter().all(|line| printable(line) && header_ok(line)))
        .then_some(())
        .ok_or(Refusal::BadRequest)?;
    check_request_line(request)
}


/// A lookup in its own thread so a stuck resolver cannot hold the worker; its permit comes back only when the lookup itself ends.
pub fn resolve_bounded(shared: &Arc<Shared>, host: &str) -> Result<Vec<IpAddr>, Refusal> {
    let live = shared.resolvers.fetch_add(1, Ordering::SeqCst);
    if live >= shared.limits.max_connections {
        shared.resolvers.fetch_sub(1, Ordering::SeqCst);
        Err(Refusal::ResolverCap)
    } else {
        let (sender, receiver) = channel();
        let resolve = Arc::clone(&shared.host.resolve);
        let owner = Arc::clone(shared);
        let name = host.to_owned();
        let started = (shared.host.spawn)(Box::new(move || {
            let outcome = resolve(&name);
            owner.resolvers.fetch_sub(1, Ordering::SeqCst);
            if sender.send(outcome).is_err() {
                log::debug!("a lookup finished after its connection stopped waiting");
            }
        }));
        match started {
            Ok(handle) => {
                keep(&shared.lookups, handle);
                lookup_answer(receiver.recv_timeout(shared.limits.resolve))
            }
            Err(error) => {
                log::warn!("a lookup thread did not start: {:?}", error.kind());
                shared.resolvers.fetch_sub(1, Ordering::SeqCst);
                Err(Refusal::Unreachable)
            }
        }
    }
}


pub fn lookup_answer(answer: Result<io::Result<Vec<IpAddr>>, RecvTimeoutError>) -> Result<Vec<IpAddr>, Refusal> {
    match answer {
        Ok(Ok(addresses)) if !addresses.is_empty() => Ok(addresses.into_iter().take(MAX_ADDRESSES).collect()),
        Ok(Ok(_)) => Err(Refusal::Unreachable),
        Ok(Err(error)) => {
            log::debug!("a lookup failed: {:?}", error.kind());
            Err(Refusal::Unreachable)
        }
        Err(_) => {
            log::debug!("a lookup did not answer in time");
            Err(Refusal::Unreachable)
        }
    }
}


pub fn keep(list: &Mutex<Vec<JoinHandle<()>>>, handle: JoinHandle<()>) {
    let mut handles = locked(list);
    handles.retain(|each| !each.is_finished());
    handles.push(handle);
}


/// Addresses that pass both deny lists, in answer order; none left is a refusal.
pub fn allowed_addresses(policy: &EgressPolicy, addresses: &[IpAddr]) -> Result<Vec<IpAddr>, Refusal> {
    let passing: Vec<IpAddr> = addresses
        .iter()
        .copied()
        .filter(|address| classify(*address, &policy.lifted, &policy.own) == Verdict::Allowed)
        .collect();
    (!passing.is_empty()).then_some(passing).ok_or(Refusal::Denied)
}


/// The first address that connects within one budget; the connect goes to the checked address.
pub fn connect_first(shared: &Shared, addresses: &[IpAddr], port: u16) -> Result<TcpStream, Refusal> {
    let started = Instant::now();
    addresses
        .iter()
        .find_map(|address| {
            let remaining = shared.limits.connect.saturating_sub(started.elapsed());
            (!remaining.is_zero())
                .then(|| connect_logged((shared.host.connect)(SocketAddr::new(*address, port), remaining)))
                .flatten()
        })
        .ok_or(Refusal::Unreachable)
}


pub fn connect_logged(result: io::Result<TcpStream>) -> Option<TcpStream> {
    match result {
        Ok(stream) => Some(stream),
        Err(error) => {
            log::debug!("an upstream connect failed: {:?}", error.kind());
            None
        }
    }
}


pub fn count_refusal(counters: &Counters, refusal: Refusal) {
    match refusal {
        Refusal::BadRequest | Refusal::BadMethod => count(&counters.bad_request),
        Refusal::NotDeclared => count(&counters.not_declared),
        Refusal::Denied => count(&counters.denied_address),
        Refusal::Unreachable => count(&counters.resolve_failed),
        Refusal::Limit => count(&counters.limit),
        Refusal::ResolverCap => {
            count(&counters.limit);
            count(&counters.resolver_cap);
        }
    }
}


pub fn refusal_reply(refusal: Refusal) -> &'static [u8] {
    match refusal {
        Refusal::BadRequest => BAD_REQUEST_REPLY,
        Refusal::BadMethod => BAD_METHOD_REPLY,
        Refusal::NotDeclared | Refusal::Denied => FORBIDDEN_REPLY,
        Refusal::Unreachable | Refusal::Limit | Refusal::ResolverCap => UNAVAILABLE_REPLY,
    }
}


/// One direction: chunks counted against the run's byte cap, each write under the idle deadline; the end of the stream is `Ok`.
pub fn pump(shared: &Shared, source: &mut dyn Read, sink: &mut dyn Write) -> io::Result<()> {
    let mut reader = BufReader::with_capacity(RELAY_CHUNK_BYTES, source);
    (0..=shared.limits.max_bytes)
        .try_fold((), |(), _| {
            let step = reader.fill_buf().and_then(|chunk| forward(shared, chunk, sink));
            match step {
                Ok(0) => ControlFlow::Break(Ok(())),
                Ok(length) => {
                    reader.consume(length);
                    ControlFlow::Continue(())
                }
                Err(error) => ControlFlow::Break(Err(error)),
            }
        })
        .break_value()
        .unwrap_or(Ok(()))
}


/// Counts the chunk against the run's cap before it is written; over the cap nothing is written and the tunnel fails.
pub fn forward(shared: &Shared, chunk: &[u8], sink: &mut dyn Write) -> io::Result<usize> {
    let length = u64::try_from(chunk.len()).unwrap_or(u64::MAX);
    let total = shared.counters.relayed.fetch_add(length, Ordering::SeqCst).saturating_add(length);
    if total > shared.limits.max_bytes {
        shared.counters.at_cap.store(true, Ordering::SeqCst);
        Err(io::Error::other("the byte cap of the run is reached"))
    } else {
        sink.write_all(chunk).map(|()| chunk.len())
    }
}


pub fn close_both(client: &UnixStream, upstream: &TcpStream) {
    note(client.shutdown(Shutdown::Both));
    note(upstream.shutdown(Shutdown::Both));
}


/// After a direction ended: an end of stream passes on as a half-close, a failure closes the tunnel.
pub fn finish_direction(outcome: io::Result<()>, client: &UnixStream, upstream: &TcpStream, towards_upstream: bool) {
    match outcome {
        Ok(_) if towards_upstream => note(upstream.shutdown(Shutdown::Write)),
        Ok(_) => note(client.shutdown(Shutdown::Write)),
        Err(error) => {
            log::debug!("a tunnel ended: {:?}", error.kind());
            close_both(client, upstream);
        }
    }
}


/// The tunnel of one accepted `CONNECT`: the upstream direction runs on a helper thread that is joined before this returns.
pub fn tunnel(shared: &Arc<Shared>, client: &Arc<UnixStream>, upstream: &Arc<TcpStream>, extra: &[u8]) {
    let first = upstream
        .set_write_timeout(Some(shared.limits.idle))
        .and_then(|()| upstream.set_read_timeout(Some(shared.limits.idle)));
    let second = client
        .set_write_timeout(Some(shared.limits.idle))
        .and_then(|()| client.set_read_timeout(Some(shared.limits.idle)));
    let primed = first.and(second).and_then(|()| {
        let mut sink = &**upstream;
        sink.write_all(extra)
    });
    match primed {
        Err(error) => {
            log::debug!("a tunnel could not start: {:?}", error.kind());
            close_both(client, upstream);
        }
        Ok(()) => {
            let (back_shared, back_client, back_upstream) = (Arc::clone(shared), Arc::clone(client), Arc::clone(upstream));
            let helper = (shared.host.spawn)(Box::new(move || {
                let mut source = &*back_upstream;
                let mut sink = &*back_client;
                let outcome = pump(&back_shared, &mut source, &mut sink);
                finish_direction(outcome, &back_client, &back_upstream, false);
            }));
            let mut source = &**client;
            let mut sink = &**upstream;
            let outcome = pump(shared, &mut source, &mut sink);
            finish_direction(outcome, client, upstream, true);
            match helper {
                Ok(handle) => {
                    if handle.join().is_err() {
                        log::warn!("a tunnel thread panicked");
                    }
                }
                Err(error) => {
                    log::warn!("a tunnel thread did not start: {:?}", error.kind());
                    close_both(client, upstream);
                }
            }
        }
    }
}


/// The permit of one connection: its slot and its registered sockets come back on drop, on every path.
pub struct Permit<'a> {
    pub shared: &'a Shared,
    pub id: u64,
}


impl Drop for Permit<'_> {
    fn drop(&mut self) {
        let mut registry = locked(&self.shared.registry);
        registry.clients.remove(&self.id);
        registry.upstreams.remove(&self.id);
        self.shared.active.fetch_sub(1, Ordering::SeqCst);
    }
}


/// Registers a socket and closes it at once when a stop already began (the stop sets its flag before it walks the registry).
pub fn register_client(shared: &Shared, id: u64, client: &Arc<UnixStream>) {
    locked(&shared.registry).clients.insert(id, Arc::clone(client));
    if shared.stop.load(Ordering::SeqCst) {
        note(client.shutdown(Shutdown::Both));
    }
}


pub fn register_upstream(shared: &Shared, id: u64, upstream: &Arc<TcpStream>) {
    locked(&shared.registry).upstreams.insert(id, Arc::clone(upstream));
    if shared.stop.load(Ordering::SeqCst) {
        note(upstream.shutdown(Shutdown::Both));
    }
}


/// Everything between an accepted connection and its tunnel; a refusal is returned for counting and a fixed reply.
pub fn admit(shared: &Arc<Shared>, client: &Arc<UnixStream>, id: u64) -> Result<(Arc<TcpStream>, Vec<u8>), Refusal> {
    (shared.counters.relayed.load(Ordering::SeqCst) < shared.limits.max_bytes)
        .then_some(())
        .ok_or(Refusal::Limit)?;
    let (text, extra) = match read_head(client, &shared.limits) {
        Head::Complete { text, extra } => Ok((text, extra)),
        Head::Oversize | Head::Gone => Err(Refusal::BadRequest),
    }?;
    let target = parse_head(&text, shared.limits.max_head_lines)?;
    shared.policy.entries.contains(&target).then_some(()).ok_or(Refusal::NotDeclared)?;
    let addresses = resolve_bounded(shared, &target.host)?;
    let passing = allowed_addresses(&shared.policy, &addresses)?;
    let upstream = Arc::new(connect_first(shared, &passing, target.port)?);
    register_upstream(shared, id, &upstream);
    Ok((upstream, extra))
}


pub fn serve_connection(shared: &Arc<Shared>, client: Arc<UnixStream>, id: u64) {
    let permit = Permit { shared, id };
    register_client(shared, id, &client);
    match admit(shared, &client, id) {
        Ok((upstream, extra)) => {
            let mut sink = &*client;
            respond(&mut sink, OK_REPLY);
            tunnel(shared, &client, &upstream, &extra);
        }
        Err(refusal) => {
            count_refusal(&shared.counters, refusal);
            let mut sink = &*client;
            respond(&mut sink, refusal_reply(refusal));
        }
    }
    note(client.shutdown(Shutdown::Both));
    drop(permit);
}


/// A connection over the cap is closed at once and counted; otherwise a worker thread serves it.
pub fn accept_one(shared: &Arc<Shared>, client: UnixStream) {
    let live = shared.active.fetch_add(1, Ordering::SeqCst);
    if live >= shared.limits.max_connections {
        shared.active.fetch_sub(1, Ordering::SeqCst);
        count(&shared.counters.limit);
        count(&shared.counters.connection_cap);
        note(client.shutdown(Shutdown::Both));
    } else {
        let id = shared.next_id.fetch_add(1, Ordering::SeqCst);
        let worker_shared = Arc::clone(shared);
        let arc_client = Arc::new(client);
        let kept = Arc::clone(&arc_client);
        let started = (shared.host.spawn)(Box::new(move || serve_connection(&worker_shared, arc_client, id)));
        match started {
            Ok(handle) => keep(&shared.workers, handle),
            Err(error) => {
                log::warn!("a connection thread did not start: {:?}", error.kind());
                shared.active.fetch_sub(1, Ordering::SeqCst);
                count(&shared.counters.limit);
                note(kept.shutdown(Shutdown::Both));
            }
        }
    }
}


/// One accept result: false ends the acceptor (a stop, or a listener that failed).
pub fn accept_step(shared: &Arc<Shared>, accepted: io::Result<UnixStream>) -> bool {
    match accepted {
        Ok(client) if shared.stop.load(Ordering::SeqCst) => {
            note(client.shutdown(Shutdown::Both));
            false
        }
        Ok(client) => {
            accept_one(shared, client);
            true
        }
        Err(error) => {
            log::warn!("the proxy listener failed: {:?}", error.kind());
            false
        }
    }
}


pub fn accept_all(shared: &Arc<Shared>, listener: &UnixListener) {
    (0..MAX_ACCEPTS)
        .try_for_each(|_| {
            if accept_step(shared, listener.accept().map(|(client, _)| client)) {
                Ok(())
            } else {
                Err(())
            }
        })
        .unwrap_or(());
}


/// Starts the acceptor on the listener; the policy is the run's own and nothing is shared with another run.
pub fn serve_egress(listener: UnixListener, policy: EgressPolicy, host: EgressHost, limits: EgressLimits) -> io::Result<EgressServer> {
    let wake = listener
        .local_addr()?
        .as_pathname()
        .map(PathBuf::from)
        .ok_or_else(|| io::Error::other("the proxy listener has no path"))?;
    let spawn = host.spawn;
    let shared = Arc::new(Shared {
        policy,
        host,
        limits,
        counters: Counters::default(),
        active: AtomicUsize::new(0),
        resolvers: AtomicUsize::new(0),
        next_id: AtomicU64::new(0),
        stop: AtomicBool::new(false),
        registry: Mutex::new(Registry::default()),
        workers: Mutex::new(Vec::new()),
        lookups: Mutex::new(Vec::new()),
    });
    let acceptor_shared = Arc::clone(&shared);
    let acceptor = spawn(Box::new(move || accept_all(&acceptor_shared, &listener)))?;
    Ok(EgressServer {
        shared,
        acceptor: Some(acceptor),
        wake,
    })
}


pub fn join_all(list: &Mutex<Vec<JoinHandle<()>>>) {
    let handles = std::mem::take(&mut *locked(list));
    handles.into_iter().for_each(|handle| {
        if handle.join().is_err() {
            log::warn!("a proxy thread panicked");
        }
    });
}


pub fn snapshot(shared: &Shared) -> EgressReport {
    let counters = &shared.counters;
    EgressReport {
        not_declared: counters.not_declared.load(Ordering::SeqCst),
        bad_request: counters.bad_request.load(Ordering::SeqCst),
        denied_address: counters.denied_address.load(Ordering::SeqCst),
        resolve_failed: counters.resolve_failed.load(Ordering::SeqCst),
        limit: counters.limit.load(Ordering::SeqCst),
        connection_cap: counters.connection_cap.load(Ordering::SeqCst),
        resolver_cap: counters.resolver_cap.load(Ordering::SeqCst),
        relayed_bytes: counters.relayed.load(Ordering::SeqCst),
        bytes_at_cap: counters.at_cap.load(Ordering::SeqCst),
    }
}


/// Stops the proxy: the flag first, then the acceptor is woken and joined, every registered socket is closed, every worker and lookup thread is joined.
pub fn stop_egress(server: &mut EgressServer) -> EgressReport {
    let shared = &server.shared;
    shared.stop.store(true, Ordering::SeqCst);
    if let Some(acceptor) = server.acceptor.take() {
        match UnixStream::connect(&server.wake) {
            Ok(woken) => {
                drop(woken);
                if acceptor.join().is_err() {
                    log::warn!("the proxy acceptor panicked");
                }
            }
            Err(error) => log::warn!("the proxy acceptor could not be woken and is left to end by itself: {:?}", error.kind()),
        }
    }
    {
        let registry = locked(&shared.registry);
        registry.clients.values().for_each(|client| note(client.shutdown(Shutdown::Both)));
        registry.upstreams.values().for_each(|upstream| note(upstream.shutdown(Shutdown::Both)));
    }
    join_all(&shared.workers);
    join_all(&shared.lookups);
    snapshot(shared)
}


impl Drop for EgressServer {
    fn drop(&mut self) {
        stop_egress(self);
    }
}
