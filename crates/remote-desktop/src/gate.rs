use crate::admission::{gauges, take_permit};
use crate::claims::check_expectation;
use crate::copy::run_copy;
use crate::error::{FrameError, TokenError};
use crate::frame::{encode_gate_request, read_request_relay_async};
use crate::gate_model::{
    Admission, Arrival, Beating, DeadTokenless, Deadline, End, Ended, Event, Gate, GateSettings, Halves, Joined, ListenSwitch, LiveSession, Pair,
    Paired, PendingHalf, Permit, PoolRefusal, Refusal, Snapshot, Table, TokenlessAdmission, TokenlessArrival, TokenlessJoin, TokenlessPaired,
    TokenlessWait, DEFAULT_CONN, HALVES_PER_SESSION, MAX_UPSTREAM_ATTEMPTS, MODULE, REASON_ACCEPT, REASON_BAD_PEER, REASON_BAD_UUID,
    REASON_CANCELLED, REASON_CONN_TYPE, REASON_DEAD_FULL, REASON_ENCODE, REASON_FIRST_FRAME_TIMEOUT, REASON_FRAME_BODY, REASON_FRAME_HEADER,
    REASON_FRAME_READ, REASON_HANDSHAKE_SOURCE, REASON_HANDSHAKE_TOTAL, REASON_KEEPALIVE, REASON_KEY_CHANGED, REASON_PAIR_MISMATCH,
    REASON_PAIR_TIMEOUT, REASON_PENDING_SOURCE, REASON_PENDING_TOTAL, REASON_RANDOM, REASON_SECOND_HALF, REASON_SESSIONS_SOURCE,
    REASON_SESSIONS_TOTAL, REASON_SESSION_ENDED, REASON_SESSION_USED, REASON_TENANT_CHANGED, REASON_TOKENLESS_DISABLED, REASON_TOKENLESS_FULL,
    REASON_TOKENLESS_SOURCE, REASON_TOKENLESS_TIMEOUT, REASON_UPSTREAM, REASON_UPSTREAM_LOST, UPSTREAM_UUID_BYTES, UUID_DASHES, UUID_LENGTH,
};
use crate::heartbeat::{heartbeat_tick, note_upstream};
use crate::model::{RelayClaims, RelayKeys, RequestRelay, Role, CLOCK_SKEW_SECONDS};
use crate::replay::observe_clock;
use crate::token::{check_key, check_token, signed_claims};
use crate::types::{
    Books, BoxRead, ConnectFn, Delivery, ListenerFn, Nonce, PendingKey, PendingTable, SessionId, SharedStop, TokenlessDelivery, TokenlessKey,
};
use core_audit::model::{Actor, ActorKind, NewEntry, Outcome};
use core_config::reload::current_config;
use core_config::types::ConfigState;
use data_encoding::HEXLOWER;
use futures_util::{stream, StreamExt};
#[cfg(unix)]
use rustix::io::Errno;
use socket2::{SockRef, TcpKeepalive};
use std::collections::hash_map::{Entry, OccupiedEntry};
use std::collections::{BTreeMap, HashMap};
use std::io::{self, Cursor};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use time::OffsetDateTime;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, watch};
use tokio::time::{interval, interval_at, sleep, timeout, Instant, MissedTickBehavior};
use tracing::{debug, info, warn};


pub const DECLARED_KEYS: [&str; 15] = [
    "result",
    "diff",
    "reason",
    "changed_settings",
    "changed_files",
    "diff_sha256",
    "origin",
    "viewer_source",
    "device_source",
    "viewer_subject",
    "count",
    "bytes",
    "duration_seconds",
    "overflow",
    "viewer_mode",
];


pub const KEEPALIVE_IDLE_SECONDS: u64 = 30;


pub const KEEPALIVE_INTERVAL_SECONDS: u64 = 10;


pub const PAIRED_ACTION: &str = "remote_desktop.relay.paired";


pub const ENDED_ACTION: &str = "remote_desktop.relay.ended";


pub const REFUSED_ACTION: &str = "remote_desktop.relay.refused";


pub const SUMMARY_ACTION: &str = "remote_desktop.relay.refusals";


pub const SOURCE_NONE: &str = "none";


pub const TOKENLESS_PURGED_ACTION: &str = "remote_desktop.relay.tokenless_purged";


pub const VIEWER_MODE_KEY: &str = "viewer_mode";


pub const VIEWER_MODE_TOKENLESS: &str = "tokenless";


pub const KEYS_PURGED_ACTION: &str = "remote_desktop.relay.keys_purged";


pub const TENANT_PURGED_ACTION: &str = "remote_desktop.relay.tenant_purged";


#[cfg(unix)]
pub const RESOURCE_ERRNOS: [i32; 4] = [
    Errno::MFILE.raw_os_error(),
    Errno::NFILE.raw_os_error(),
    Errno::NOBUFS.raw_os_error(),
    Errno::NOMEM.raw_os_error(),
];


#[cfg(not(unix))]
pub const RESOURCE_ERRNOS: [i32; 0] = [];


/// One snapshot of the live settings: a half or a pair uses the same one throughout.
pub fn current_settings(gate: &Gate) -> Arc<GateSettings> {
    current_config(&gate.live)
}


/// The settings as the reload diff sees them: one line per setting.
pub fn settings_state(settings: &GateSettings) -> ConfigState {
    let agent = settings
        .agent_keys_file
        .as_ref()
        .map_or_else(|| "none".to_owned(), |path| path.display().to_string());
    [
        ("listen", settings.listen.to_string()),
        ("upstream", settings.upstream.to_string()),
        ("tenant", settings.tenant.clone()),
        ("keys_file", settings.keys_file.display().to_string()),
        ("agent_keys_file", agent),
        ("relay_public_key_file", settings.relay_public_key_file.display().to_string()),
        ("allow_tokenless_viewer", settings.allow_tokenless_viewer.to_string()),
    ]
    .into_iter()
    .map(|(name, value)| (name.to_owned(), value))
    .collect()
}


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
        TokenError::MissingSessionEnd => "missing_session_end",
        TokenError::InvalidSessionEnd => "invalid_session_end",
        TokenError::SessionEndTooLong => "session_end_too_long",
        TokenError::SessionEnded => REASON_SESSION_ENDED,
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
        End::SessionEnd => "session_end",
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
    let tenant = refusal.tenant.clone().unwrap_or_else(|| current_settings(gate).tenant.clone());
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
    let tenant = current_settings(gate).tenant.clone();
    flush_refusals_for(gate, &tenant);
}


/// The flush with the tenant the unsigned overflow figure is audited under.
pub fn flush_refusals_for(gate: &Gate, overflow_tenant: &str) {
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
        record_audit(gate, audit_entry(overflow_tenant, SUMMARY_ACTION, SOURCE_NONE, &parameters));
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
pub fn identify(gate: &Gate, settings: &GateSettings, request: &RequestRelay) -> Result<RelayClaims, Refusal> {
    if request.conn_type != DEFAULT_CONN {
        Err(refuse(REASON_CONN_TYPE))
    } else if check_expectation(&request.id, &settings.tenant).is_err() {
        Err(refuse(REASON_BAD_PEER))
    } else {
        signed_claims(&gate.verifier, &request.token, (gate.now)()).map_err(|error| refuse(token_reason(&error)))
    }
}


/// The full check for the role the signature named; the single-use step is the last one.
pub fn verify_claims(gate: &Gate, settings: &GateSettings, request: &RequestRelay, claims: &RelayClaims) -> Result<(), Refusal> {
    check_token(&gate.verifier, &request.token, claims.role, &request.id, &settings.tenant, (gate.now)())
        .map(|_verified| ())
        .map_err(|error| refuse_signed(token_reason(&error), claims))
}


pub fn new_table(tenant: &str) -> Table {
    Table {
        tenant: tenant.to_owned(),
        pending: HashMap::new(),
        dead: BTreeMap::new(),
        live: HashMap::new(),
        tokenless: HashMap::new(),
        dead_tokenless: HashMap::new(),
        generation: 0,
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


/// Removes the waiting tokenless viewer only when it is still the entry of this generation: dropping it drops the sender and wakes its task.
pub fn remove_tokenless(table: &PendingTable, tokenless_key: &TokenlessKey, generation: u64) {
    let mut guard = table.lock().unwrap_or_else(PoisonError::into_inner);
    if guard.tokenless.get(tokenless_key).is_some_and(|wait| wait.generation == generation) {
        guard.tokenless.remove(tokenless_key);
    }
}


pub async fn expire_tokenless(gate: Arc<Gate>, tokenless_key: TokenlessKey, generation: u64) {
    sleep(gate.limits.tokenless_wait).await;
    remove_tokenless(&gate.pending, &tokenless_key, generation);
}


/// A reload that turns the setting off refuses every waiting tokenless viewer under the table lock; returns how many were still waiting. Waiting device halves stay.
pub fn refuse_tokenless(gate: &Gate) -> usize {
    let mut guard = gate.pending.lock().unwrap_or_else(PoisonError::into_inner);
    guard.tokenless.drain().fold(0, |count, (_key, wait)| {
        count + usize::from(wait.deliver.send(Err(REASON_TOKENLESS_DISABLED)).is_ok())
    })
}


pub fn snapshot_of(gate: &Gate) -> Snapshot {
    Snapshot {
        upstream: current_settings(gate).upstream,
        relay_key: gate.relay_key.clone(),
    }
}


/// The signing key is still present, not revoked and valid now; looked up again under the table lock.
pub fn check_half_key(gate: &Gate, claims: &RelayClaims, now: u64) -> Result<(), Refusal> {
    let keys = current_config(&gate.verifier.keys);
    if key_unusable(&keys, &claims.key_id, now) {
        Err(refuse_signed(REASON_KEY_CHANGED, claims))
    } else {
        Ok(())
    }
}


/// The key id is absent from the keys, revoked or outside its validity at `now`.
pub fn key_unusable(keys: &RelayKeys, key_id: &str, now: u64) -> bool {
    keys.keys.get(key_id).is_none_or(|key| check_key(key, now).is_err())
}


/// The re-checks under the table lock that apply to every half: tenant, dead session, signing key.
pub fn check_arrival(gate: &Gate, table: &Table, claims: &RelayClaims, now: u64) -> Result<(), Refusal> {
    if claims.tenant != table.tenant {
        Err(refuse_signed(REASON_TENANT_CHANGED, claims))
    } else if table.dead.contains_key(&claims.session_id) {
        Err(refuse_signed(REASON_SESSION_USED, claims))
    } else if session_over(claims, now) {
        Err(refuse_signed(REASON_SESSION_ENDED, claims))
    } else {
        check_half_key(gate, claims, now)
    }
}


/// The device, tenant, connection type and session end of the two halves must be equal; the session and the uuid are the table key.
pub fn same_peer(waiting: &RelayClaims, arriving: &RelayClaims) -> bool {
    waiting.device_peer_id == arriving.device_peer_id
        && waiting.tenant == arriving.tenant
        && waiting.session_until == arriving.session_until
        && waiting.conn_type == arriving.conn_type
}


/// The session end of a half has passed on the gate's wall clock.
pub fn session_over(claims: &RelayClaims, now: u64) -> bool {
    now >= claims.session_until
}


/// The cut of a session paired now: the signed session end on the high-water wall clock, or `Limits.lifetime` when that is nearer.
pub fn deadline_of(gate: &Gate, session_until: u64) -> Deadline {
    let wall = observe_clock(&gate.verifier, (gate.now)());
    let remaining = Duration::from_secs(session_until.saturating_sub(wall));
    let paired_at = Instant::now();
    if remaining <= gate.limits.lifetime {
        Deadline {
            at: paired_at + remaining,
            end: End::SessionEnd,
        }
    } else {
        Deadline {
            at: paired_at + gate.limits.lifetime,
            end: End::Lifetime,
        }
    }
}


/// The session end of a pair is the device half's.
pub fn device_session_until(first: &RelayClaims, second: &RelayClaims) -> u64 {
    if first.role == Role::Device {
        first.session_until
    } else {
        second.session_until
    }
}


/// An arriving half meets the waiting half of its key: same role, other device, a full dead set or a changed key refuse the arriving half alone.
pub fn check_pairing(gate: &Gate, waiting: &PendingHalf, arriving: &RelayClaims, dead_count: usize, now: u64) -> Result<(), Refusal> {
    if waiting.role == arriving.role {
        Err(refuse_signed(REASON_SECOND_HALF, arriving))
    } else if session_over(&waiting.claims, now) {
        Err(refuse_signed(REASON_SESSION_ENDED, arriving))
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
    live: &mut HashMap<SessionId, LiveSession>,
    arrival: Arrival,
) -> Result<Admission, Refusal> {
    let claims = arrival.claims.clone();
    let key_ids = vec![entry.get().claims.key_id.clone(), claims.key_id.clone()];
    let until = entry.get().claims.expires_at.max(claims.expires_at).saturating_add(CLOCK_SKEW_SECONDS);
    let (cancel_sender, cancel) = watch::channel(false);
    let deadline = deadline_of(gate, device_session_until(&entry.get().claims, &claims));
    let paired = Paired {
        other: arrival,
        snapshot: snapshot_of(gate),
        cancel,
        deadline,
    };
    entry.remove().deliver.send(Ok(Joined::Signed(paired))).map_or_else(
        |_unsent| Err(refuse_signed(REASON_PAIR_TIMEOUT, &claims)),
        |()| {
            dead.insert(claims.session_id, until);
            live.insert(
                claims.session_id,
                LiveSession {
                    cancel: cancel_sender,
                    key_ids,
                },
            );
            Ok(Admission::Paired)
        },
    )
}


/// `(uuid, peer id)` of a signed device half whose uuid is canonical: the only halves a tokenless viewer can meet.
pub fn device_key_of(uuid: &str, claims: &RelayClaims) -> Option<TokenlessKey> {
    (claims.role == Role::Device && is_canonical_uuid(uuid)).then(|| (uuid.to_owned(), claims.device_peer_id.clone()))
}


/// Exactly 36 characters, `8-4-4-4-12` lowercase hexadecimal: the only uuid form a tokenless half is paired on.
pub fn is_canonical_uuid(uuid: &str) -> bool {
    uuid.len() == UUID_LENGTH
        && uuid.bytes().enumerate().all(|(index, byte)| {
            if UUID_DASHES.contains(&index) {
                byte == b'-'
            } else {
                matches!(byte, b'0'..=b'9' | b'a'..=b'f')
            }
        })
}


/// The waiting signed device half of a tokenless key, if any.
pub fn is_device_of(key: &PendingKey, half: &PendingHalf, tokenless_key: &TokenlessKey) -> bool {
    half.role == Role::Device && key.1 == tokenless_key.0 && half.claims.device_peer_id == tokenless_key.1
}


pub fn find_device<'a>(pending: &'a HashMap<PendingKey, PendingHalf>, tokenless_key: &TokenlessKey) -> Option<(&'a PendingKey, &'a PendingHalf)> {
    pending.iter().find(|(key, half)| is_device_of(key, half, tokenless_key))
}


pub fn prune_dead(table: &mut Table, now: u64) {
    table.dead.retain(|_session, until| *until > now);
    table.dead_tokenless.retain(|_key, dead| dead.until > now);
}


/// Records a tokenless pairing: the session is dead for good (as a signed pair), the key too, and the live map holds the device's key alone.
pub fn record_tokenless(books: Books<'_>, tokenless_key: TokenlessKey, claims: &RelayClaims, cancel: watch::Sender<bool>) {
    let (dead, live, dead_tokenless) = books;
    let until = claims.expires_at.saturating_add(CLOCK_SKEW_SECONDS);
    dead.insert(claims.session_id, until);
    live.insert(
        claims.session_id,
        LiveSession {
            cancel,
            key_ids: vec![claims.key_id.clone()],
        },
    );
    dead_tokenless.insert(
        tokenless_key,
        DeadTokenless {
            session: claims.session_id,
            tenant: claims.tenant.clone(),
            until,
        },
    );
}


/// A signed device half arrives where a tokenless viewer waits under its key: the viewer is handed the device half, and the pairing is recorded.
pub fn meet_viewer(
    gate: &Gate,
    entry: OccupiedEntry<'_, TokenlessKey, TokenlessWait>,
    books: Books<'_>,
    arrival: Arrival,
) -> Result<Admission, Refusal> {
    if books.0.len() >= gate.verifier.max_live_tokens / HALVES_PER_SESSION {
        Err(refuse_signed(REASON_DEAD_FULL, &arrival.claims))
    } else {
        let claims = arrival.claims.clone();
        let (cancel_sender, cancel) = watch::channel(false);
        let deadline = deadline_of(gate, claims.session_until);
        let paired = TokenlessPaired {
            device: arrival,
            snapshot: snapshot_of(gate),
            cancel,
            deadline,
        };
        let (tokenless_key, wait) = entry.remove_entry();
        wait.deliver.send(Ok(paired)).map_or_else(
            |_unsent| Err(refuse_signed(REASON_PAIR_TIMEOUT, &claims)),
            |()| {
                record_tokenless(books, tokenless_key, &claims, cancel_sender);
                Ok(Admission::Paired)
            },
        )
    }
}


/// Insert-or-pair of a signed half under the table lock; a second device half of one tokenless key is refused alone.
pub fn seat_half(gate: &Arc<Gate>, table: &mut Table, uuid: &str, arrival: Arrival, now: u64) -> Result<Admission, Refusal> {
    let key: PendingKey = (arrival.claims.session_id, uuid.to_owned());
    let second_device = device_key_of(uuid, &arrival.claims).is_some_and(|tokenless_key| find_device(&table.pending, &tokenless_key).is_some());
    if second_device {
        Err(refuse_signed(REASON_SECOND_HALF, &arrival.claims))
    } else {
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
}


/// Look-up, re-checks, insert-or-pair and the move into the live map happen under one table lock; a half that waits gets its resources back.
pub fn admit_half(gate: &Arc<Gate>, uuid: &str, arrival: Arrival) -> Result<Admission, Refusal> {
    let now = (gate.now)();
    let mut guard = gate.pending.lock().unwrap_or_else(PoisonError::into_inner);
    let table = &mut *guard;
    prune_dead(table, now);
    check_arrival(gate, table, &arrival.claims, now)?;
    let viewer = device_key_of(uuid, &arrival.claims).and_then(|tokenless_key| match table.tokenless.entry(tokenless_key) {
        Entry::Occupied(entry) => Some(entry),
        Entry::Vacant(_) => None,
    });
    match viewer {
        Some(entry) => meet_viewer(gate, entry, (&mut table.dead, &mut table.live, &mut table.dead_tokenless), arrival),
        None => seat_half(gate, table, uuid, arrival, now),
    }
}


/// The setting, the key's dead index and the waiting viewer of the key, in that order; a refusal here names no session unless the key was paired.
pub fn check_tokenless_arrival(gate: &Gate, table: &Table, tokenless_key: &TokenlessKey) -> Result<(), Refusal> {
    if !current_settings(gate).allow_tokenless_viewer {
        Err(refuse(REASON_TOKENLESS_DISABLED))
    } else if let Some(dead) = table.dead_tokenless.get(tokenless_key) {
        Err(Refusal {
            reason: REASON_SESSION_USED.to_owned(),
            session: Some(dead.session),
            tenant: Some(dead.tenant.clone()),
        })
    } else if table.tokenless.contains_key(tokenless_key) {
        Err(refuse(REASON_SECOND_HALF))
    } else {
        Ok(())
    }
}


/// A tokenless viewer meets the waiting device half: a full dead set or a changed key refuses the viewer alone and the device half stays.
pub fn check_viewer_meets(gate: &Gate, device: &PendingHalf, dead_count: usize, now: u64) -> Result<(), Refusal> {
    if dead_count >= gate.verifier.max_live_tokens / HALVES_PER_SESSION {
        Err(refuse(REASON_DEAD_FULL))
    } else if session_over(&device.claims, now) {
        Err(refuse(REASON_SESSION_ENDED))
    } else {
        check_half_key(gate, &device.claims, now).map_err(|_changed| refuse(REASON_KEY_CHANGED))
    }
}


/// The device half was removed from the table: it is handed the viewer, and only when it took it the pairing is recorded.
pub fn meet_device(
    gate: &Gate,
    table: &mut Table,
    tokenless_key: TokenlessKey,
    device: PendingHalf,
    viewer: TokenlessArrival,
) -> Result<TokenlessAdmission, Refusal> {
    let (cancel_sender, cancel) = watch::channel(false);
    let deadline = deadline_of(gate, device.claims.session_until);
    let join = TokenlessJoin {
        viewer,
        snapshot: snapshot_of(gate),
        cancel,
        deadline,
    };
    device.deliver.send(Ok(Joined::Tokenless(join))).map_or_else(
        |_unsent| Err(refuse(REASON_PAIR_TIMEOUT)),
        |()| {
            record_tokenless(
                (&mut table.dead, &mut table.live, &mut table.dead_tokenless),
                tokenless_key,
                &device.claims,
                cancel_sender,
            );
            Ok(TokenlessAdmission::Paired)
        },
    )
}


/// No device half waits: the viewer waits under its key for `tokenless_wait`, the generation tells its expiry from a later entry of the key.
pub fn seat_viewer(gate: &Arc<Gate>, table: &mut Table, tokenless_key: TokenlessKey, viewer: TokenlessArrival) -> TokenlessAdmission {
    table.generation = table.generation.saturating_add(1);
    let generation = table.generation;
    let (deliver, receiver) = oneshot::channel();
    table.tokenless.insert(tokenless_key.clone(), TokenlessWait { generation, deliver });
    tokio::spawn(expire_tokenless(Arc::clone(gate), tokenless_key, generation));
    TokenlessAdmission::Waiting(receiver, Box::new(viewer))
}


/// A tokenless viewer under the table lock: it pairs at once with the waiting device half of its `(uuid, peer id)`, or it waits.
pub fn admit_tokenless(gate: &Arc<Gate>, uuid: &str, peer_id: &str, viewer: TokenlessArrival) -> Result<TokenlessAdmission, Refusal> {
    let now = (gate.now)();
    let mut guard = gate.pending.lock().unwrap_or_else(PoisonError::into_inner);
    let table = &mut *guard;
    prune_dead(table, now);
    let tokenless_key: TokenlessKey = (uuid.to_owned(), peer_id.to_owned());
    check_tokenless_arrival(gate, table, &tokenless_key)?;
    find_device(&table.pending, &tokenless_key)
        .map(|(_key, device)| check_viewer_meets(gate, device, table.dead.len(), now))
        .transpose()?;
    let found = table.pending.extract_if(|key, half| is_device_of(key, half, &tokenless_key)).next();
    match found {
        Some((_key, device)) => meet_device(gate, table, tokenless_key, device, viewer),
        None => Ok(seat_viewer(gate, table, tokenless_key, viewer)),
    }
}


/// Hands a waiting half the fixed reason it was removed for; a half whose task is gone is only logged.
pub fn refuse_half(half: PendingHalf, reason: &'static str) {
    if half.deliver.send(Err(reason)).is_err() {
        debug!(reason, "removed pending half already gone");
    }
}


/// After a keys change: pending halves and live sessions whose key is unusable are refused or cancelled; returns the tenant and both counts.
pub fn purge_keys(gate: &Gate, keys: &RelayKeys) -> (String, usize, usize) {
    let now = (gate.now)();
    let mut guard = gate.pending.lock().unwrap_or_else(PoisonError::into_inner);
    let table = &mut *guard;
    let stale: Vec<PendingKey> = table
        .pending
        .iter()
        .filter(|(_, half)| key_unusable(keys, &half.claims.key_id, now))
        .map(|(key, _)| key.clone())
        .collect();
    let refused = stale.iter().filter_map(|key| table.pending.remove(key)).fold(0, |count, half| {
        refuse_half(half, REASON_KEY_CHANGED);
        count + 1
    });
    let cancelled = table
        .live
        .extract_if(|_, session| session.key_ids.iter().any(|key_id| key_unusable(keys, key_id, now)))
        .fold(0, |count, (_, session)| {
            session.cancel.send_replace(true);
            count + 1
        });
    (table.tenant.clone(), refused, cancelled)
}


/// Installs a new tenant under the table lock, flushing, refusing and cancelling the old one's; returns the old tenant and both counts.
pub fn switch_tenant(gate: &Gate, new_tenant: &str) -> (String, usize, usize) {
    let mut guard = gate.pending.lock().unwrap_or_else(PoisonError::into_inner);
    let table = &mut *guard;
    flush_refusals_for(gate, &table.tenant);
    let old_tenant = std::mem::replace(&mut table.tenant, new_tenant.to_owned());
    let refused = table.pending.drain().fold(0, |count, (_, half)| {
        refuse_half(half, REASON_TENANT_CHANGED);
        count + 1
    });
    let cancelled = table.live.drain().fold(0, |count, (_, session)| {
        session.cancel.send_replace(true);
        count + 1
    });
    (old_tenant, refused, cancelled)
}


/// One audit record under `tenant` with the number of halves refused and sessions cancelled, only when there were any.
pub fn audit_purge(gate: &Gate, tenant: &str, action: &str, counts: (usize, usize)) {
    let total = counts.0 + counts.1;
    if total > 0 {
        record_audit(gate, audit_entry(tenant, action, SOURCE_NONE, &[("count", total.to_string())]));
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


/// Waits one settle window on the first leg: EOF or a read error is a lost registration (`None`); a byte that arrives is put back in front of the leg.
pub async fn settle_first_leg(gate: &Gate, first: Halves) -> Option<Halves> {
    let Halves { mut read, write } = first;
    let mut probe = [u8::MIN; 1];
    match timeout(gate.limits.upstream_settle, read.read(&mut probe)).await {
        Err(_elapsed) => Some(Halves { read, write }),
        Ok(Ok(0) | Err(_)) => None,
        Ok(Ok(_)) => Some(Halves {
            read: Box::new(Cursor::new(probe.to_vec()).chain(read)),
            write,
        }),
    }
}


/// One attempt: a fresh gate uuid, both legs, then the first leg must not close at once (`None`: hbbr lost the registration).
pub async fn open_registered(
    gate: &Gate,
    snapshot: &Snapshot,
    claims: &RelayClaims,
    cancel: &watch::Receiver<bool>,
) -> Result<Option<(Halves, Halves)>, Refusal> {
    let uuid = upstream_uuid(gate, claims)?;
    let frame = encode_gate_request(&uuid, &snapshot.relay_key).map_err(|_error| refuse_signed(REASON_ENCODE, claims))?;
    let first = open_checked(gate, &frame, snapshot, claims, cancel).await?;
    sleep(gate.limits.upstream_gap).await;
    let second = open_checked(gate, &frame, snapshot, claims, cancel).await?;
    Ok(settle_first_leg(gate, first).await.map(|settled| (settled, second)))
}


/// Up to `MAX_UPSTREAM_ATTEMPTS` attempts, each with a fresh gate uuid; `None` when hbbr kept losing the registration.
pub async fn open_legs(
    gate: &Gate,
    snapshot: &Snapshot,
    claims: &RelayClaims,
    cancel: &watch::Receiver<bool>,
) -> Result<Option<(Halves, Halves)>, Refusal> {
    let mut legs = None;
    let mut attempts = 0;
    while legs.is_none() && attempts < MAX_UPSTREAM_ATTEMPTS {
        legs = open_registered(gate, snapshot, claims, cancel).await?;
        attempts += 1;
    }
    Ok(legs)
}


/// What the heartbeat window learns from the upstream legs: established, lost registration or a connect or write failure, else nothing.
pub fn upstream_outcome(opened: &Result<Option<(Halves, Halves)>, Refusal>) -> Option<bool> {
    match opened {
        Ok(legs) => Some(legs.is_some()),
        Err(refusal) if refusal.reason == REASON_UPSTREAM => Some(false),
        Err(_) => None,
    }
}


/// Runs only after both halves are verified and paired: two upstream connections (retried with a fresh uuid when hbbr lost the registration), then the copy.
pub async fn relay_pair(gate: &Gate, pair: Pair, cancel: watch::Receiver<bool>) -> Result<(), Refusal> {
    let Pair {
        viewer,
        device,
        viewer_source,
        device_source,
        claims,
        snapshot,
        deadline,
        permits,
        tokenless,
    } = pair;
    let opened = open_legs(gate, &snapshot, &claims, &cancel).await;
    note_upstream(&gate.window, upstream_outcome(&opened));
    let (upstream_viewer, upstream_device) = opened?.ok_or_else(|| refuse_signed(REASON_UPSTREAM_LOST, &claims))?;
    let target = session_hex(claims.session_id);
    let started = Instant::now();
    let viewer_identity = if tokenless {
        (VIEWER_MODE_KEY, VIEWER_MODE_TOKENLESS.to_owned())
    } else {
        ("viewer_subject", claims.viewer_subject.clone())
    };
    let identity = [
        ("viewer_source", viewer_source.to_string()),
        ("device_source", device_source.to_string()),
        viewer_identity,
    ];
    record_audit(gate, audit_entry(&claims.tenant, PAIRED_ACTION, &target, &identity));
    let Ended { end, bytes } = run_copy(viewer, device, upstream_viewer, upstream_device, &gate.limits, deadline, cancel).await;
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
    let Paired {
        other,
        snapshot,
        cancel,
        deadline,
    } = paired;
    let (viewer, device) = if own.claims.role == Role::Viewer { (own, other) } else { (other, own) };
    let pair = Pair {
        viewer: viewer.client,
        device: device.client,
        viewer_source: viewer.source,
        device_source: device.source,
        claims: viewer.claims,
        snapshot,
        deadline,
        permits: [viewer.permit, device.permit],
        tokenless: false,
    };
    (pair, cancel)
}


/// The pair of a tokenless viewer and a signed device half: session, tenant, connection type and key come from the device claims alone.
pub fn tokenless_pair(viewer: TokenlessArrival, device: Arrival, snapshot: Snapshot, deadline: Deadline) -> Pair {
    Pair {
        viewer: viewer.client,
        device: device.client,
        viewer_source: viewer.source,
        device_source: device.source,
        claims: device.claims,
        snapshot,
        deadline,
        permits: [viewer.permit, device.permit],
        tokenless: true,
    }
}


/// The waiting half's task serves the pair; the live entry goes when the session ends, however it ends.
pub async fn serve_session(gate: &Gate, own: Arrival, paired: Paired) -> Result<(), Refusal> {
    let (pair, cancel) = order_pair(own, paired);
    serve_pair(gate, pair, cancel).await
}


pub async fn serve_pair(gate: &Gate, pair: Pair, cancel: watch::Receiver<bool>) -> Result<(), Refusal> {
    let session = pair.claims.session_id;
    let outcome = relay_pair(gate, pair, cancel).await;
    remove_live(&gate.pending, session);
    outcome
}


/// A waiting half: until the other half hands its connection over, or the entry expires and the sender is dropped.
pub async fn await_pair(gate: &Gate, receiver: oneshot::Receiver<Delivery>, waiting: Arrival, pending_slot: Permit) -> Result<(), Refusal> {
    let delivery: Delivery = receiver.await.map_err(|_closed| refuse_signed(REASON_PAIR_TIMEOUT, &waiting.claims))?;
    let joined = delivery.map_err(|reason| refuse_signed(reason, &waiting.claims))?;
    drop(pending_slot);
    match joined {
        Joined::Signed(paired) => serve_session(gate, waiting, paired).await,
        Joined::Tokenless(TokenlessJoin {
            viewer,
            snapshot,
            cancel,
            deadline,
        }) => serve_pair(gate, tokenless_pair(viewer, waiting, snapshot, deadline), cancel).await,
    }
}


/// A waiting tokenless viewer: until the device half hands its connection over, or the entry expires or a reload refuses it.
pub async fn await_tokenless(
    gate: &Gate,
    receiver: oneshot::Receiver<TokenlessDelivery>,
    waiting: TokenlessArrival,
    tokenless_slot: Permit,
) -> Result<(), Refusal> {
    let delivery: TokenlessDelivery = receiver.await.map_err(|_closed| refuse(REASON_TOKENLESS_TIMEOUT))?;
    let TokenlessPaired {
        device,
        snapshot,
        cancel,
        deadline,
    } = delivery.map_err(refuse)?;
    drop(tokenless_slot);
    serve_pair(gate, tokenless_pair(waiting, device, snapshot, deadline), cancel).await
}


/// A signed half: caps before the token is spent, the full check, then the table decides.
pub async fn run_signed(gate: &Arc<Gate>, client: Halves, peer: IpAddr, handshake: Permit, request: RequestRelay) -> Result<(), Refusal> {
    let settings = current_settings(gate);
    let claims = identify(gate, &settings, &request)?;
    drop(handshake);
    let pending_slot = take_permit(&gate.pending_pool, peer)
        .map_err(|refusal| refuse_signed(pool_reason(refusal, REASON_PENDING_TOTAL, REASON_PENDING_SOURCE), &claims))?;
    let session_slot = take_permit(&gate.sessions, peer)
        .map_err(|refusal| refuse_signed(pool_reason(refusal, REASON_SESSIONS_TOTAL, REASON_SESSIONS_SOURCE), &claims))?;
    verify_claims(gate, &settings, &request, &claims)?;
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


/// What a tokenless half must satisfy before it takes any slot: connection type, the setting, the peer grammar, a canonical uuid.
pub fn check_tokenless(settings: &GateSettings, request: &RequestRelay) -> Result<(), Refusal> {
    if request.conn_type != DEFAULT_CONN {
        Err(refuse(REASON_CONN_TYPE))
    } else if !settings.allow_tokenless_viewer {
        Err(refuse(REASON_TOKENLESS_DISABLED))
    } else if check_expectation(&request.id, &settings.tenant).is_err() {
        Err(refuse(REASON_BAD_PEER))
    } else if !is_canonical_uuid(&request.uuid) {
        Err(refuse(REASON_BAD_UUID))
    } else {
        Ok(())
    }
}


/// A viewer half with no token: its own pool and a session slot are taken before the table decides; no claims exist for it.
pub async fn run_tokenless(gate: &Arc<Gate>, client: Halves, peer: IpAddr, handshake: Permit, request: RequestRelay) -> Result<(), Refusal> {
    let settings = current_settings(gate);
    check_tokenless(&settings, &request)?;
    drop(handshake);
    let tokenless_slot =
        take_permit(&gate.tokenless_pool, peer).map_err(|refusal| refuse(pool_reason(refusal, REASON_TOKENLESS_FULL, REASON_TOKENLESS_SOURCE)))?;
    let session_slot =
        take_permit(&gate.sessions, peer).map_err(|refusal| refuse(pool_reason(refusal, REASON_SESSIONS_TOTAL, REASON_SESSIONS_SOURCE)))?;
    let viewer = TokenlessArrival {
        client,
        permit: session_slot,
        source: peer,
    };
    match admit_tokenless(gate, &request.uuid, &request.id, viewer)? {
        TokenlessAdmission::Waiting(receiver, waiting) => await_tokenless(gate, receiver, *waiting, tokenless_slot).await,
        TokenlessAdmission::Paired => Ok(()),
    }
}


/// One half, any role: a handshake slot, the first frame, then the signed or the tokenless path (no token field at all).
pub async fn run_half(gate: &Arc<Gate>, mut client: Halves, peer: IpAddr) -> Result<(), Refusal> {
    let handshake =
        take_permit(&gate.handshakes, peer).map_err(|refusal| refuse(pool_reason(refusal, REASON_HANDSHAKE_TOTAL, REASON_HANDSHAKE_SOURCE)))?;
    let request = read_first(gate, &mut client.read).await?;
    if request.token.is_empty() {
        run_tokenless(gate, client, peer, handshake, request).await
    } else {
        run_signed(gate, client, peer, handshake, request).await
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


/// Takes the staged listener, if any, in place of the current one; a listener that cannot be registered is counted and the old one kept.
pub fn switch_listener(gate: &Gate, switch: &ListenSwitch, convert: ListenerFn, current: TcpListener) -> TcpListener {
    let staged = switch.staged.lock().unwrap_or_else(PoisonError::into_inner).take();
    match staged.map(convert) {
        Some(Ok(replacement)) => replacement,
        Some(Err(_error)) => {
            note_refusal(gate, &refuse(REASON_ACCEPT));
            current
        }
        None => current,
    }
}


/// One step: an accept result, or `None` after the staged listener was swapped in, which happens between two accepts (an accepted connection is never touched).
pub async fn accept_or_switch(
    gate: &Gate,
    switch: &ListenSwitch,
    convert: ListenerFn,
    current: TcpListener,
) -> (Option<io::Result<(TcpStream, SocketAddr)>>, TcpListener) {
    let event = tokio::select! {
        accepted = current.accept() => Some(accepted),
        () = switch.notify.notified() => None,
    };
    match event {
        Some(result) => (Some(result), current),
        None => (None, switch_listener(gate, switch, convert, current)),
    }
}


/// Accepts until `stop` completes, with a persistent heartbeat tick merged into the same stream (an accept flood cannot starve it).
pub async fn accept_loop(gate: Arc<Gate>, listener: TcpListener, switch: Arc<ListenSwitch>, convert: ListenerFn, stop: SharedStop) {
    let (looking, staging) = (Arc::clone(&gate), Arc::clone(&switch));
    let accepts = stream::unfold(listener, |current| {
        let (watching, waiting) = (Arc::clone(&looking), Arc::clone(&staging));
        async move {
            let (item, next) = accept_or_switch(&watching, &waiting, convert, current).await;
            Some((Event::Accept(item), next))
        }
    });
    let mut ticker = interval(gate.limits.heartbeat_period);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let ticks = stream::unfold(ticker, |mut waiting| async move {
        waiting.tick().await;
        Some((Event::Tick, waiting))
    });
    let served = &gate;
    stream::select(accepts, ticks)
        .take_until(stop)
        .fold(Beating::default(), |beating, event| async move {
            match event {
                Event::Accept(item) => {
                    if let Some(result) = item {
                        handle_accepted(served, result).await;
                    }
                    beating
                }
                Event::Tick => heartbeat_tick(served, beating, SystemTime::now()),
            }
        })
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
pub async fn serve(gate: Arc<Gate>, listener: TcpListener, switch: Arc<ListenSwitch>, convert: ListenerFn, stop: SharedStop) {
    tokio::join!(
        accept_loop(Arc::clone(&gate), listener, switch, convert, stop.clone()),
        summary_loop(gate, stop)
    );
}
