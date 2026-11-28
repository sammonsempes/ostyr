use crate::admission::{gauges, take_permit};
use crate::claims::check_expectation;
use crate::copy::run_copy;
use crate::error::{FrameError, TokenError};
use crate::frame::{encode_gate_request, read_request_relay_async};
use crate::gate_model::{
    End, Ended, Gate, Halves, Paired, PendingViewer, PoolRefusal, Refusal, DEFAULT_CONN, MODULE, REASON_ACCEPT, REASON_BAD_PEER, REASON_CONN_TYPE,
    REASON_ENCODE, REASON_FIRST_FRAME_TIMEOUT, REASON_FRAME_BODY, REASON_FRAME_HEADER, REASON_FRAME_READ, REASON_HANDSHAKE_SOURCE,
    REASON_HANDSHAKE_TOTAL, REASON_KEEPALIVE, REASON_NO_PENDING_VIEWER, REASON_PAIR_MISMATCH, REASON_PAIR_TIMEOUT, REASON_PENDING_SOURCE,
    REASON_PENDING_TOTAL, REASON_RANDOM, REASON_SECOND_HALF, REASON_SESSIONS_SOURCE, REASON_SESSIONS_TOTAL, REASON_UPSTREAM, UPSTREAM_UUID_BYTES,
};
use crate::model::{RelayClaims, RequestRelay, Role, SESSION_ID_LENGTH};
use crate::token::{check_token, signed_claims};
use crate::types::{BoxRead, ConnectFn, Nonce, PendingTable, SharedStop};
use core_audit::model::{Actor, ActorKind, NewEntry, Outcome};
use data_encoding::HEXLOWER;
use futures_util::{stream, StreamExt};
#[cfg(unix)]
use rustix::io::Errno;
use socket2::{SockRef, TcpKeepalive};
use std::collections::hash_map::Entry;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use time::OffsetDateTime;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::time::{interval_at, sleep, timeout, Instant};
use tracing::{info, warn};


pub const DECLARED_KEYS: [&str; 11] = [
    "result",
    "diff",
    "reason",
    "changed_settings",
    "changed_files",
    "diff_sha256",
    "source",
    "count",
    "bytes",
    "duration_seconds",
    "overflow",
];


pub const KEEPALIVE_IDLE_SECONDS: u64 = 30;


pub const KEEPALIVE_INTERVAL_SECONDS: u64 = 10;


pub const PAIRED_ACTION: &str = "remote_desktop.relay.paired";


pub const ENDED_ACTION: &str = "remote_desktop.relay.ended";


pub const REFUSED_ACTION: &str = "remote_desktop.relay.refused";


pub const SUMMARY_ACTION: &str = "remote_desktop.relay.refusals";


pub const SOURCE_NONE: &str = "none";


#[cfg(unix)]
pub const RESOURCE_ERRNOS: [i32; 4] = [
    Errno::MFILE.raw_os_error(),
    Errno::NFILE.raw_os_error(),
    Errno::NOBUFS.raw_os_error(),
    Errno::NOMEM.raw_os_error(),
];


#[cfg(not(unix))]
pub const RESOURCE_ERRNOS: [i32; 0] = [];


pub fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |elapsed| elapsed.as_secs())
}


/// `SO_KEEPALIVE` with a probe after `KEEPALIVE_IDLE_SECONDS` of silence, then every `KEEPALIVE_INTERVAL_SECONDS`.
pub fn enable_keepalive(stream: &TcpStream) -> io::Result<()> {
    let keepalive = TcpKeepalive::new()
        .with_time(Duration::from_secs(KEEPALIVE_IDLE_SECONDS))
        .with_interval(Duration::from_secs(KEEPALIVE_INTERVAL_SECONDS));
    SockRef::from(stream).set_tcp_keepalive(&keepalive)
}


pub fn split_stream(stream: TcpStream) -> Halves {
    let (read, write) = stream.into_split();
    Halves {
        read: Box::new(read),
        write: Box::new(write),
    }
}


/// The production connector: a plain TCP connection to the given address.
pub fn tcp_connect() -> ConnectFn {
    Box::new(|address| Box::pin(async move { TcpStream::connect(address).await.map(split_stream) }))
}


pub fn refuse(reason: &str) -> Refusal {
    Refusal {
        reason: reason.to_owned(),
        session: None,
    }
}


pub fn refuse_signed(reason: &str, session: [u8; SESSION_ID_LENGTH]) -> Refusal {
    Refusal {
        reason: reason.to_owned(),
        session: Some(session),
    }
}


pub fn pool_reason(refusal: PoolRefusal, total: &'static str, source: &'static str) -> &'static str {
    match refusal {
        PoolRefusal::Total => total,
        PoolRefusal::Source => source,
    }
}


pub fn frame_reason(error: &FrameError) -> &'static str {
    match error {
        FrameError::Truncated | FrameError::Read(_) => REASON_FRAME_READ,
        FrameError::TooLarge | FrameError::EmptyBody | FrameError::NonMinimalHeader => REASON_FRAME_HEADER,
        FrameError::Malformed | FrameError::WrongVariant | FrameError::NonCanonical | FrameError::EmptyField => REASON_FRAME_BODY,
    }
}


/// A fixed snake_case name per token refusal: the audit redacts any text containing the word `token`, so these names avoid it.
pub fn token_reason(error: &TokenError) -> &'static str {
    match error {
        TokenError::TooLarge => "oversize",
        TokenError::BadEncoding(_) => "bad_encoding",
        TokenError::Malformed(_) => "malformed",
        TokenError::UnknownKey => "unknown_key",
        TokenError::KeyRevoked => "key_revoked",
        TokenError::KeyOutsideValidity => "key_validity",
        TokenError::BadSignature => "bad_signature",
        TokenError::KeyIdMismatch => "key_id_mismatch",
        TokenError::InvalidLifetime => "invalid_lifetime",
        TokenError::LifetimeTooLong => "lifetime_too_long",
        TokenError::Expired => "expired",
        TokenError::NotYetValid => "not_yet_valid",
        TokenError::Claims(_) => "claims",
        TokenError::BadExpectation => "bad_expectation",
        TokenError::MissingRole => "missing_role",
        TokenError::WrongRole => "wrong_role",
        TokenError::WrongPeer => "wrong_peer",
        TokenError::WrongTenant => "wrong_tenant",
        TokenError::Replayed => "replayed",
        TokenError::ReplayFull => "replay_full",
    }
}


pub fn session_hex(session: [u8; SESSION_ID_LENGTH]) -> String {
    HEXLOWER.encode(&session)
}


pub fn end_name(end: End) -> &'static str {
    match end {
        End::PeerClosed => "peer_closed",
        End::ReadFailed => "read_failed",
        End::WriteFailed => "write_failed",
        End::WriteTimeout => "write_timeout",
        End::Idle => "idle",
        End::Lifetime => "lifetime",
    }
}


pub fn audit_entry(gate: &Gate, action: &str, target: &str, parameters: &[(&str, String)]) -> NewEntry {
    NewEntry {
        timestamp: OffsetDateTime::now_utc(),
        actor: Actor {
            kind: ActorKind::System,
            id: MODULE.to_owned(),
        },
        tenant: gate.tenant.clone(),
        module: MODULE.to_owned(),
        action: action.to_owned(),
        target: target.to_owned(),
        outcome: Outcome::Success,
        request_id: action.to_owned(),
        justification: None,
        parameters: parameters.iter().map(|(key, value)| ((*key).to_owned(), value.clone())).collect(),
    }
}


/// An audit failure is logged with its reason and never stops the gate.
pub fn record_audit(gate: &Gate, entry: NewEntry) {
    if let Err(error) = (gate.audit)(entry) {
        let reason = error.to_string();
        warn!(reason = reason.as_str(), "relay gate audit append failed");
    }
}


/// Counts the refusal per reason; a refusal after the signature is also kept per `(session, reason)`, up to `max_audit_keys` of them.
pub fn note_refusal(gate: &Gate, refusal: &Refusal) {
    let mut book = gate.book.lock().unwrap_or_else(PoisonError::into_inner);
    *book.counts.entry(refusal.reason.clone()).or_insert(0) += 1;
    if let Some(session) = refusal.session {
        let key = (session, refusal.reason.clone());
        if book.signed.contains_key(&key) || book.signed.len() < gate.limits.max_audit_keys {
            *book.signed.entry(key).or_insert(0) += 1;
        } else {
            book.overflow += 1;
        }
    }
}


/// Ends an interval: one log line and one audit record per reason, one audit record per `(session, reason)` with its count, then the book is empty.
pub fn flush_refusals(gate: &Gate) {
    let book = std::mem::take(&mut *gate.book.lock().unwrap_or_else(PoisonError::into_inner));
    let (live_sessions, session_sources) = gauges(&gate.sessions);
    let (pending, pending_sources) = gauges(&gate.pending_pool);
    info!(live_sessions, session_sources, pending, pending_sources, "relay gate gauges");
    for (reason, count) in &book.counts {
        let counted = count.to_string();
        let line = format!("{reason}: {counted}");
        info!(refusals = line.as_str(), "relay gate refusals in the interval");
        let parameters = [("reason", reason.clone()), ("count", counted)];
        record_audit(gate, audit_entry(gate, SUMMARY_ACTION, SOURCE_NONE, &parameters));
    }
    for ((session, reason), count) in &book.signed {
        let target = session_hex(*session);
        let parameters = [("reason", reason.clone()), ("count", count.to_string())];
        record_audit(gate, audit_entry(gate, REFUSED_ACTION, &target, &parameters));
    }
    if book.overflow > 0 {
        let parameters = [("overflow", book.overflow.to_string())];
        record_audit(gate, audit_entry(gate, SUMMARY_ACTION, SOURCE_NONE, &parameters));
    }
}


/// Reads and decodes the first frame under one deadline from accept; nothing past it is read.
pub async fn read_first(gate: &Gate, read: &mut BoxRead) -> Result<RequestRelay, Refusal> {
    match timeout(gate.limits.first_frame, read_request_relay_async(read)).await {
        Err(_elapsed) => Err(refuse(REASON_FIRST_FRAME_TIMEOUT)),
        Ok(Err(error)) => Err(refuse(frame_reason(&error))),
        Ok(Ok(request)) => Ok(request),
    }
}


/// Everything that needs no pool and burns nothing: connection type, peer grammar, signature, claims grammar.
pub fn identify(gate: &Gate, request: &RequestRelay) -> Result<RelayClaims, Refusal> {
    if request.conn_type != DEFAULT_CONN {
        Err(refuse(REASON_CONN_TYPE))
    } else if check_expectation(&request.id, &gate.tenant).is_err() {
        Err(refuse(REASON_BAD_PEER))
    } else {
        signed_claims(&gate.verifier, &request.token, (gate.now)()).map_err(|error| refuse(token_reason(&error)))
    }
}


/// The full check for the role the signature named; the single-use step is the last one.
pub fn verify_claims(gate: &Gate, request: &RequestRelay, claims: &RelayClaims) -> Result<(), Refusal> {
    check_token(&gate.verifier, &request.token, claims.role, &request.id, &gate.tenant, (gate.now)())
        .map(|_verified| ())
        .map_err(|error| refuse_signed(token_reason(&error), claims.session_id))
}


/// Removes the entry only when it still holds this token: dropping it drops the sender and wakes the waiting viewer.
pub fn remove_pending(table: &PendingTable, uuid: &str, nonce: Nonce) {
    let mut pending = table.lock().unwrap_or_else(PoisonError::into_inner);
    if pending.get(uuid).is_some_and(|entry| entry.claims.nonce == nonce) {
        pending.remove(uuid);
    }
}


pub async fn expire_pending(gate: Arc<Gate>, uuid: String, nonce: Nonce) {
    sleep(gate.limits.pair).await;
    remove_pending(&gate.pending, &uuid, nonce);
}


/// Inserts the viewer under the table lock (a second half for the uuid is refused) and starts its expiry.
pub fn register_viewer(gate: &Arc<Gate>, uuid: &str, claims: &RelayClaims) -> Result<oneshot::Receiver<Paired>, Refusal> {
    let (deliver, receiver) = oneshot::channel();
    let inserted = match gate.pending.lock().unwrap_or_else(PoisonError::into_inner).entry(uuid.to_owned()) {
        Entry::Occupied(_) => false,
        Entry::Vacant(slot) => {
            slot.insert(PendingViewer {
                claims: claims.clone(),
                deliver,
            });
            true
        }
    };
    if inserted {
        tokio::spawn(expire_pending(Arc::clone(gate), uuid.to_owned(), claims.nonce));
        Ok(receiver)
    } else {
        Err(refuse_signed(REASON_SECOND_HALF, claims.session_id))
    }
}


pub fn same_session(viewer: &RelayClaims, device: &RelayClaims) -> bool {
    viewer.session_id == device.session_id
        && viewer.device_peer_id == device.device_peer_id
        && viewer.tenant == device.tenant
        && viewer.conn_type == device.conn_type
}


/// Look-up, comparison, removal and delivery under one lock: a device with no pending viewer, another session or no waiting task is refused.
pub fn pair_device(table: &PendingTable, uuid: &str, claims: &RelayClaims, paired: Paired) -> Result<(), Refusal> {
    let mut pending = table.lock().unwrap_or_else(PoisonError::into_inner);
    match pending.entry(uuid.to_owned()) {
        Entry::Vacant(_) => Err(refuse_signed(REASON_NO_PENDING_VIEWER, claims.session_id)),
        Entry::Occupied(entry) if !same_session(&entry.get().claims, claims) => Err(refuse_signed(REASON_PAIR_MISMATCH, claims.session_id)),
        Entry::Occupied(entry) => entry
            .remove()
            .deliver
            .send(paired)
            .map_err(|_unsent| refuse_signed(REASON_NO_PENDING_VIEWER, claims.session_id)),
    }
}


/// A fresh 128 bit identifier for hbbr, one per admitted pair: nothing the peer chose reaches hbbr.
pub fn upstream_uuid(gate: &Gate, session: [u8; SESSION_ID_LENGTH]) -> Result<String, Refusal> {
    let mut random = [u8::MIN; UPSTREAM_UUID_BYTES];
    (gate.fill)(&mut random).map_err(|_error| refuse_signed(REASON_RANDOM, session))?;
    Ok(HEXLOWER.encode(&random))
}


/// Connects to hbbr under the connect deadline and writes the re-encoded first frame under the write deadline.
pub async fn open_upstream(gate: &Gate, frame: &[u8], session: [u8; SESSION_ID_LENGTH]) -> Result<Halves, Refusal> {
    let failed = || refuse_signed(REASON_UPSTREAM, session);
    let mut upstream = timeout(gate.limits.connect, (gate.connect)(gate.upstream))
        .await
        .map_err(|_elapsed| failed())?
        .map_err(|_error| failed())?;
    timeout(gate.limits.write, upstream.write.write_all(frame))
        .await
        .map_err(|_elapsed| failed())?
        .map_err(|_error| failed())?;
    Ok(upstream)
}


/// Runs only after both halves are verified and paired: two upstream connections, then the copy.
pub async fn serve_session(gate: &Gate, viewer: Halves, paired: Paired, claims: &RelayClaims, peer: IpAddr) -> Result<(), Refusal> {
    let session = claims.session_id;
    let uuid = upstream_uuid(gate, session)?;
    let frame = encode_gate_request(&uuid, &gate.relay_key).map_err(|_error| refuse_signed(REASON_ENCODE, session))?;
    let upstream_viewer = open_upstream(gate, &frame, session).await?;
    let upstream_device = open_upstream(gate, &frame, session).await?;
    let target = session_hex(session);
    let started = Instant::now();
    let source = peer.to_string();
    let opened = [("source", source.clone())];
    record_audit(gate, audit_entry(gate, PAIRED_ACTION, &target, &opened));
    let Paired { device, permit } = paired;
    let Ended { end, bytes } = run_copy(viewer, device, upstream_viewer, upstream_device, &gate.limits).await;
    drop(permit);
    let closed = [
        ("source", source),
        ("reason", end_name(end).to_owned()),
        ("bytes", bytes.to_string()),
        ("duration_seconds", started.elapsed().as_secs().to_string()),
    ];
    record_audit(gate, audit_entry(gate, ENDED_ACTION, &target, &closed));
    Ok(())
}


/// The viewer half: caps, full token check, registration, wait for the device, then the session.
pub async fn run_viewer(gate: &Arc<Gate>, client: Halves, peer: IpAddr, request: &RequestRelay, claims: &RelayClaims) -> Result<(), Refusal> {
    let slot = take_permit(&gate.pending_pool, peer)
        .map_err(|refusal| refuse_signed(pool_reason(refusal, REASON_PENDING_TOTAL, REASON_PENDING_SOURCE), claims.session_id))?;
    verify_claims(gate, request, claims)?;
    let receiver = register_viewer(gate, &request.uuid, claims)?;
    let paired = receiver.await.map_err(|_closed| refuse_signed(REASON_PAIR_TIMEOUT, claims.session_id))?;
    drop(slot);
    serve_session(gate, client, paired, claims, peer).await
}


/// The device half: session slot, full token check, then hand the connection to the waiting viewer's task.
pub fn run_device(gate: &Gate, client: Halves, peer: IpAddr, request: &RequestRelay, claims: &RelayClaims) -> Result<(), Refusal> {
    let permit = take_permit(&gate.sessions, peer)
        .map_err(|refusal| refuse_signed(pool_reason(refusal, REASON_SESSIONS_TOTAL, REASON_SESSIONS_SOURCE), claims.session_id))?;
    verify_claims(gate, request, claims)?;
    pair_device(&gate.pending, &request.uuid, claims, Paired { device: client, permit })
}


pub async fn run_half(gate: &Arc<Gate>, mut client: Halves, peer: IpAddr) -> Result<(), Refusal> {
    let handshake =
        take_permit(&gate.handshakes, peer).map_err(|refusal| refuse(pool_reason(refusal, REASON_HANDSHAKE_TOTAL, REASON_HANDSHAKE_SOURCE)))?;
    let request = read_first(gate, &mut client.read).await?;
    let claims = identify(gate, &request)?;
    drop(handshake);
    match claims.role {
        Role::Viewer => run_viewer(gate, client, peer, &request, &claims).await,
        Role::Device => run_device(gate, client, peer, &request, &claims),
    }
}


pub async fn handle_connection(gate: Arc<Gate>, client: Halves, peer: IpAddr) {
    if let Err(refusal) = run_half(&gate, client, peer).await {
        note_refusal(&gate, &refusal);
    }
}


/// Descriptor, buffer or memory exhaustion: the next accept would fail the same way, so the loop pauses first.
pub fn is_resource_error(error: &io::Error) -> bool {
    error.raw_os_error().is_some_and(|code| RESOURCE_ERRNOS.contains(&code))
}


/// Keepalive on the client socket, then its connection task; a failing option closes the socket and is counted.
pub fn admit_stream(gate: &Arc<Gate>, stream: TcpStream, peer: SocketAddr) {
    match (gate.keepalive)(&stream) {
        Err(_error) => note_refusal(gate, &refuse(REASON_KEEPALIVE)),
        Ok(()) => {
            tokio::spawn(handle_connection(Arc::clone(gate), split_stream(stream), peer.ip()));
        }
    }
}


/// Every accept error is counted; only a resource error pauses, so a descriptor shortage cannot spin.
pub async fn handle_accepted(gate: &Arc<Gate>, result: io::Result<(TcpStream, SocketAddr)>) {
    match result {
        Err(error) => {
            note_refusal(gate, &refuse(REASON_ACCEPT));
            if is_resource_error(&error) {
                sleep(gate.limits.accept_pause).await;
            }
        }
        Ok((stream, peer)) => admit_stream(gate, stream, peer),
    }
}


pub async fn accept_loop(gate: Arc<Gate>, listener: TcpListener, stop: SharedStop) {
    let accepting = &listener;
    stream::unfold((), |()| async move { Some((accepting.accept().await, ())) })
        .take_until(stop)
        .for_each(|result| handle_accepted(&gate, result))
        .await;
}


/// One flush per interval, and a last one when `stop` completes.
pub async fn summary_loop(gate: Arc<Gate>, stop: SharedStop) {
    let every = gate.limits.summary;
    stream::unfold(interval_at(Instant::now() + every, every), |mut ticker| async move {
        ticker.tick().await;
        Some(((), ticker))
    })
    .take_until(stop)
    .for_each(|()| async { flush_refusals(&gate) })
    .await;
    flush_refusals(&gate);
}


/// Accepts and summarises until `stop` completes.
pub async fn serve(gate: Arc<Gate>, listener: TcpListener, stop: SharedStop) {
    tokio::join!(accept_loop(Arc::clone(&gate), listener, stop.clone()), summary_loop(gate, stop));
}
