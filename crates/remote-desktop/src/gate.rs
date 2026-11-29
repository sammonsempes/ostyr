use crate::admission::{gauges, take_permit};
use crate::claims::check_expectation;
use crate::copy::run_copy;
use crate::error::{FrameError, TokenError};
use crate::frame::{encode_gate_request, read_request_relay_async};
use crate::gate_model::{
    Admission, Arrival, End, Ended, Gate, Halves, Pair, Paired, PendingHalf, Permit, PoolRefusal, Refusal, Snapshot, Table, DEFAULT_CONN,
    HALVES_PER_SESSION, MODULE, REASON_ACCEPT, REASON_BAD_PEER, REASON_CANCELLED, REASON_CONN_TYPE, REASON_DEAD_FULL, REASON_ENCODE,
    REASON_FIRST_FRAME_TIMEOUT, REASON_FRAME_BODY, REASON_FRAME_HEADER, REASON_FRAME_READ, REASON_HANDSHAKE_SOURCE, REASON_HANDSHAKE_TOTAL,
    REASON_KEEPALIVE, REASON_KEY_CHANGED, REASON_PAIR_MISMATCH, REASON_PAIR_TIMEOUT, REASON_PENDING_SOURCE, REASON_PENDING_TOTAL, REASON_RANDOM,
    REASON_SECOND_HALF, REASON_SESSIONS_SOURCE, REASON_SESSIONS_TOTAL, REASON_SESSION_USED, REASON_TENANT_CHANGED, REASON_UPSTREAM,
    UPSTREAM_UUID_BYTES,
};
use crate::model::{RelayClaims, RequestRelay, Role, CLOCK_SKEW_SECONDS};
use crate::token::{check_key, check_token, signed_claims};
use crate::types::{BoxRead, ConnectFn, Nonce, PendingKey, PendingTable, SessionId, SharedStop};
use core_audit::model::{Actor, ActorKind, NewEntry, Outcome};
use core_config::reload::current_config;
use data_encoding::HEXLOWER;
use futures_util::{stream, StreamExt};
#[cfg(unix)]
use rustix::io::Errno;
use socket2::{SockRef, TcpKeepalive};
use std::collections::hash_map::{Entry, OccupiedEntry};
use std::collections::{BTreeMap, HashMap};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use time::OffsetDateTime;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, watch};
use tokio::time::{interval_at, sleep, timeout, Instant};
use tracing::{info, warn};


pub const DECLARED_KEYS: [&str; 13] = [
    "result",
    "diff",
    "reason",
    "changed_settings",
    "changed_files",
    "diff_sha256",
    "viewer_source",
    "device_source",
    "viewer_subject",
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
        tenant: None,
    }
}


/// A refusal after the signature: the session id and the tenant are the verified claims'.
pub fn refuse_signed(reason: &str, claims: &RelayClaims) -> Refusal {
    Refusal {
        reason: reason.to_owned(),
        session: Some(claims.session_id),
        tenant: Some(claims.tenant.clone()),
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


pub fn session_hex(session: SessionId) -> String {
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
        End::Cancelled => "cancelled",
    }
}


pub fn audit_entry(tenant: &str, action: &str, target: &str, parameters: &[(&str, String)]) -> NewEntry {
    NewEntry {
        timestamp: OffsetDateTime::now_utc(),
        actor: Actor {
            kind: ActorKind::System,
            id: MODULE.to_owned(),
        },
        tenant: tenant.to_owned(),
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


/// Counts the refusal per `(tenant, reason)`; a refusal after the signature is also kept per `(tenant, session, reason)`, up to `max_audit_keys`.
pub fn note_refusal(gate: &Gate, refusal: &Refusal) {
    let tenant = refusal.tenant.clone().unwrap_or_else(|| gate.tenant.clone());
    let mut book = gate.book.lock().unwrap_or_else(PoisonError::into_inner);
    *book.counts.entry((tenant.clone(), refusal.reason.clone())).or_insert(0) += 1;
    if let Some(session) = refusal.session {
        let key = (tenant, session, refusal.reason.clone());
        if book.signed.contains_key(&key) || book.signed.len() < gate.limits.max_audit_keys {
            *book.signed.entry(key).or_insert(0) += 1;
        } else {
            book.overflow += 1;
        }
    }
}


/// Ends an interval: one log line and one audit record per `(tenant, reason)`, one per `(tenant, session, reason)` with its count, then the book is empty.
pub fn flush_refusals(gate: &Gate) {
    let book = std::mem::take(&mut *gate.book.lock().unwrap_or_else(PoisonError::into_inner));
    let (live_sessions, session_sources) = gauges(&gate.sessions);
    let (pending, pending_sources) = gauges(&gate.pending_pool);
    info!(live_sessions, session_sources, pending, pending_sources, "relay gate gauges");
    for ((tenant, reason), count) in &book.counts {
        let counted = count.to_string();
        let line = format!("{reason}: {counted}");
        info!(refusals = line.as_str(), "relay gate refusals in the interval");
        let parameters = [("reason", reason.clone()), ("count", counted)];
        record_audit(gate, audit_entry(tenant, SUMMARY_ACTION, SOURCE_NONE, &parameters));
    }
    for ((tenant, session, reason), count) in &book.signed {
        let target = session_hex(*session);
        let parameters = [("reason", reason.clone()), ("count", count.to_string())];
        record_audit(gate, audit_entry(tenant, REFUSED_ACTION, &target, &parameters));
    }
    if book.overflow > 0 {
        let parameters = [("overflow", book.overflow.to_string())];
        record_audit(gate, audit_entry(&gate.tenant, SUMMARY_ACTION, SOURCE_NONE, &parameters));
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
        .map_err(|error| refuse_signed(token_reason(&error), claims))
}


pub fn new_table(tenant: &str) -> Table {
    Table {
        tenant: tenant.to_owned(),
        pending: HashMap::new(),
        dead: BTreeMap::new(),
        live: HashMap::new(),
    }
}


/// Removes the entry only when it still holds this key, role and token: dropping it drops the sender and wakes the waiting task.
pub fn remove_pending(table: &PendingTable, key: &PendingKey, role: Role, nonce: Nonce) {
    let mut guard = table.lock().unwrap_or_else(PoisonError::into_inner);
    if guard
        .pending
        .get(key)
        .is_some_and(|entry| entry.role == role && entry.claims.nonce == nonce)
    {
        guard.pending.remove(key);
    }
}


pub async fn expire_pending(gate: Arc<Gate>, key: PendingKey, role: Role, nonce: Nonce) {
    sleep(gate.limits.pair).await;
    remove_pending(&gate.pending, &key, role, nonce);
}


pub fn snapshot_of(gate: &Gate) -> Snapshot {
    Snapshot {
        upstream: gate.upstream,
        relay_key: gate.relay_key.clone(),
    }
}


/// The signing key is still present, not revoked and valid now; looked up again under the table lock.
pub fn check_half_key(gate: &Gate, claims: &RelayClaims, now: u64) -> Result<(), Refusal> {
    let keys = current_config(&gate.verifier.keys);
    keys.keys
        .get(&claims.key_id)
        .ok_or(TokenError::UnknownKey)
        .and_then(|key| check_key(key, now))
        .map_err(|_error| refuse_signed(REASON_KEY_CHANGED, claims))
}


/// The re-checks under the table lock that apply to every half: tenant, dead session, signing key.
pub fn check_arrival(gate: &Gate, table: &Table, claims: &RelayClaims, now: u64) -> Result<(), Refusal> {
    if claims.tenant != table.tenant {
        Err(refuse_signed(REASON_TENANT_CHANGED, claims))
    } else if table.dead.contains_key(&claims.session_id) {
        Err(refuse_signed(REASON_SESSION_USED, claims))
    } else {
        check_half_key(gate, claims, now)
    }
}


/// The device, tenant and connection type of the two halves must be equal; the session and the uuid are the table key.
pub fn same_peer(waiting: &RelayClaims, arriving: &RelayClaims) -> bool {
    waiting.device_peer_id == arriving.device_peer_id && waiting.tenant == arriving.tenant && waiting.conn_type == arriving.conn_type
}


/// An arriving half meets the waiting half of its key: same role, other device, a full dead set or a changed key refuse the arriving half alone.
pub fn check_pairing(gate: &Gate, waiting: &PendingHalf, arriving: &RelayClaims, dead_count: usize, now: u64) -> Result<(), Refusal> {
    if waiting.role == arriving.role {
        Err(refuse_signed(REASON_SECOND_HALF, arriving))
    } else if !same_peer(&waiting.claims, arriving) {
        Err(refuse_signed(REASON_PAIR_MISMATCH, arriving))
    } else if dead_count >= gate.verifier.max_live_tokens / HALVES_PER_SESSION {
        Err(refuse_signed(REASON_DEAD_FULL, arriving))
    } else {
        check_half_key(gate, &waiting.claims, now).map_err(|_changed| refuse_signed(REASON_KEY_CHANGED, arriving))
    }
}


/// Removes the waiting half, hands it the arriving one, and only when it took it records the dead session and the cancel sender.
pub fn deliver_pair(
    gate: &Gate,
    entry: OccupiedEntry<'_, PendingKey, PendingHalf>,
    dead: &mut BTreeMap<SessionId, u64>,
    live: &mut HashMap<SessionId, watch::Sender<bool>>,
    arrival: Arrival,
) -> Result<Admission, Refusal> {
    let claims = arrival.claims.clone();
    let until = entry.get().claims.expires_at.max(claims.expires_at).saturating_add(CLOCK_SKEW_SECONDS);
    let (cancel_sender, cancel) = watch::channel(false);
    let paired = Paired {
        other: arrival,
        snapshot: snapshot_of(gate),
        cancel,
    };
    entry.remove().deliver.send(paired).map_or_else(
        |_unsent| Err(refuse_signed(REASON_PAIR_TIMEOUT, &claims)),
        |()| {
            dead.insert(claims.session_id, until);
            live.insert(claims.session_id, cancel_sender);
            Ok(Admission::Paired)
        },
    )
}


/// Look-up, re-checks, insert-or-pair and the move into the live map happen under one table lock; a half that waits gets its resources back.
pub fn admit_half(gate: &Arc<Gate>, uuid: &str, arrival: Arrival) -> Result<Admission, Refusal> {
    let now = (gate.now)();
    let mut guard = gate.pending.lock().unwrap_or_else(PoisonError::into_inner);
    let table = &mut *guard;
    table.dead.retain(|_session, until| *until > now);
    check_arrival(gate, table, &arrival.claims, now)?;
    let key: PendingKey = (arrival.claims.session_id, uuid.to_owned());
    match table.pending.entry(key.clone()) {
        Entry::Vacant(slot) => {
            let (deliver, receiver) = oneshot::channel();
            let (role, nonce) = (arrival.claims.role, arrival.claims.nonce);
            slot.insert(PendingHalf {
                role,
                claims: arrival.claims.clone(),
                deliver,
            });
            tokio::spawn(expire_pending(Arc::clone(gate), key, role, nonce));
            Ok(Admission::Waiting(receiver, Box::new(arrival)))
        }
        Entry::Occupied(entry) => {
            check_pairing(gate, entry.get(), &arrival.claims, table.dead.len(), now)?;
            deliver_pair(gate, entry, &mut table.dead, &mut table.live, arrival)
        }
    }
}


pub fn remove_live(table: &PendingTable, session: SessionId) {
    table.lock().unwrap_or_else(PoisonError::into_inner).live.remove(&session);
}


/// A fresh 128 bit identifier for hbbr, one per admitted pair: nothing the peer chose reaches hbbr.
pub fn upstream_uuid(gate: &Gate, claims: &RelayClaims) -> Result<String, Refusal> {
    let mut random = [u8::MIN; UPSTREAM_UUID_BYTES];
    (gate.fill)(&mut random).map_err(|_error| refuse_signed(REASON_RANDOM, claims))?;
    Ok(HEXLOWER.encode(&random))
}


/// Connects to hbbr under the connect deadline and writes the re-encoded first frame under the write deadline.
pub async fn open_upstream(gate: &Gate, frame: &[u8], upstream: SocketAddr, claims: &RelayClaims) -> Result<Halves, Refusal> {
    let failed = || refuse_signed(REASON_UPSTREAM, claims);
    let mut connected = timeout(gate.limits.connect, (gate.connect)(upstream))
        .await
        .map_err(|_elapsed| failed())?
        .map_err(|_error| failed())?;
    timeout(gate.limits.write, connected.write.write_all(frame))
        .await
        .map_err(|_elapsed| failed())?
        .map_err(|_error| failed())?;
    Ok(connected)
}


/// A session cancelled before an upstream connect never makes one.
pub fn check_cancel(cancel: &watch::Receiver<bool>, claims: &RelayClaims) -> Result<(), Refusal> {
    if *cancel.borrow() {
        Err(refuse_signed(REASON_CANCELLED, claims))
    } else {
        Ok(())
    }
}


pub async fn open_checked(
    gate: &Gate,
    frame: &[u8],
    snapshot: &Snapshot,
    claims: &RelayClaims,
    cancel: &watch::Receiver<bool>,
) -> Result<Halves, Refusal> {
    check_cancel(cancel, claims)?;
    open_upstream(gate, frame, snapshot.upstream, claims).await
}


/// Runs only after both halves are verified and paired: two upstream connections, then the copy.
pub async fn relay_pair(gate: &Gate, pair: Pair, cancel: watch::Receiver<bool>) -> Result<(), Refusal> {
    let Pair {
        viewer,
        device,
        viewer_source,
        device_source,
        claims,
        snapshot,
        permits,
    } = pair;
    let uuid = upstream_uuid(gate, &claims)?;
    let frame = encode_gate_request(&uuid, &snapshot.relay_key).map_err(|_error| refuse_signed(REASON_ENCODE, &claims))?;
    let upstream_viewer = open_checked(gate, &frame, &snapshot, &claims, &cancel).await?;
    sleep(gate.limits.upstream_gap).await;
    let upstream_device = open_checked(gate, &frame, &snapshot, &claims, &cancel).await?;
    let target = session_hex(claims.session_id);
    let started = Instant::now();
    let identity = [
        ("viewer_source", viewer_source.to_string()),
        ("device_source", device_source.to_string()),
        ("viewer_subject", claims.viewer_subject.clone()),
    ];
    record_audit(gate, audit_entry(&claims.tenant, PAIRED_ACTION, &target, &identity));
    let Ended { end, bytes } = run_copy(viewer, device, upstream_viewer, upstream_device, &gate.limits, cancel).await;
    drop(permits);
    let closed: Vec<(&str, String)> = identity
        .iter()
        .cloned()
        .chain([
            ("reason", end_name(end).to_owned()),
            ("bytes", bytes.to_string()),
            ("duration_seconds", started.elapsed().as_secs().to_string()),
        ])
        .collect();
    record_audit(gate, audit_entry(&claims.tenant, ENDED_ACTION, &target, &closed));
    Ok(())
}


/// Orders the two halves by role; the pair carries the viewer's claims and both session slots.
pub fn order_pair(own: Arrival, paired: Paired) -> (Pair, watch::Receiver<bool>) {
    let Paired { other, snapshot, cancel } = paired;
    let (viewer, device) = if own.claims.role == Role::Viewer { (own, other) } else { (other, own) };
    let pair = Pair {
        viewer: viewer.client,
        device: device.client,
        viewer_source: viewer.source,
        device_source: device.source,
        claims: viewer.claims,
        snapshot,
        permits: [viewer.permit, device.permit],
    };
    (pair, cancel)
}


/// The waiting half's task serves the pair; the live entry goes when the session ends, however it ends.
pub async fn serve_session(gate: &Gate, own: Arrival, paired: Paired) -> Result<(), Refusal> {
    let (pair, cancel) = order_pair(own, paired);
    let session = pair.claims.session_id;
    let outcome = relay_pair(gate, pair, cancel).await;
    remove_live(&gate.pending, session);
    outcome
}


/// A waiting half: until the other half hands its connection over, or the entry expires and the sender is dropped.
pub async fn await_pair(gate: &Gate, receiver: oneshot::Receiver<Paired>, waiting: Arrival, pending_slot: Permit) -> Result<(), Refusal> {
    let paired = receiver.await.map_err(|_closed| refuse_signed(REASON_PAIR_TIMEOUT, &waiting.claims))?;
    drop(pending_slot);
    serve_session(gate, waiting, paired).await
}


/// One half, any role: caps before the token is spent, the full check, then the table decides.
pub async fn run_half(gate: &Arc<Gate>, mut client: Halves, peer: IpAddr) -> Result<(), Refusal> {
    let handshake =
        take_permit(&gate.handshakes, peer).map_err(|refusal| refuse(pool_reason(refusal, REASON_HANDSHAKE_TOTAL, REASON_HANDSHAKE_SOURCE)))?;
    let request = read_first(gate, &mut client.read).await?;
    let claims = identify(gate, &request)?;
    drop(handshake);
    let pending_slot = take_permit(&gate.pending_pool, peer)
        .map_err(|refusal| refuse_signed(pool_reason(refusal, REASON_PENDING_TOTAL, REASON_PENDING_SOURCE), &claims))?;
    let session_slot = take_permit(&gate.sessions, peer)
        .map_err(|refusal| refuse_signed(pool_reason(refusal, REASON_SESSIONS_TOTAL, REASON_SESSIONS_SOURCE), &claims))?;
    verify_claims(gate, &request, &claims)?;
    let arrival = Arrival {
        client,
        permit: session_slot,
        source: peer,
        claims,
    };
    match admit_half(gate, &request.uuid, arrival)? {
        Admission::Waiting(receiver, waiting) => await_pair(gate, receiver, *waiting, pending_slot).await,
        Admission::Paired => Ok(()),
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
