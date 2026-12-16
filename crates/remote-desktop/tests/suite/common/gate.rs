use super::types::TestResult;
use super::{claims, context, key_entry, setup_with, token_for, valid_keys_text, LIFETIME, NOW, OTHER_SEED, PEER, RELAY_SEED, SMALL_CAP, TENANT};
use core_audit::model::NewEntry;
use core_config::reload::{open_engine, reload};
use core_config::types::SharedAuditFn;
use prost::Message;
use remote_desktop::admission::new_pool;
use remote_desktop::frame::minimal_header_length;
use remote_desktop::gate::{handle_connection, new_table, settings_state};
use remote_desktop::gate_model::{Gate, GateSettings, Halves, Limits, RefusalBook, UpstreamWindow};
use remote_desktop::model::{RelayClaims, RendezvousMessage, RendezvousUnion, RequestRelay, Role, NONCE_LENGTH};
use remote_desktop::sign::os_random;
use remote_desktop::types::{ConnectFn, FillFn, KeepaliveFn};
use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tempfile::TempDir;
use tokio::io::{duplex, split, AsyncWriteExt, DuplexStream};
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};


pub const UUID: &str = "client-chosen-uuid-0001";


pub const CLIENT_KEY: &str = "clientPublicKeyBase64Text=";


pub const RELAY_KEY: &str = "relayPublicKeyBase64Text=";


pub const VIEWER_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));


pub const DEVICE_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 20));


pub const OTHER_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 30));


pub const LENGTH_SHIFT: u32 = 2;


pub const TWO: usize = 2;


pub const THREE: usize = 3;


pub const FOUR: usize = 4;


pub const GARBAGE_FRAME: [u8; 4] = [0x0c, 0xff, 0xff, 0xff];


pub const DUPLEX_BYTES: usize = 65_536;


pub const POLL_LIMIT: usize = 5_000;


pub const POLL_MILLIS: u64 = 2;


pub const HANG_GUARD_SECONDS: u64 = 30;


pub const VIEWER_NONCE: u8 = 1;


pub const DEVICE_NONCE: u8 = 2;


pub const THIRD_NONCE: u8 = 3;


pub const SHORT_MILLIS: u64 = 50;


pub const UPSTREAM_ADDRESS: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 21_127);


pub const LISTEN_PORT: u16 = 21_117;


pub struct Rig {
    pub gate: Arc<Gate>,
    pub audit: Arc<Mutex<Vec<NewEntry>>>,
    pub keys_path: PathBuf,
    pub connects: Arc<AtomicUsize>,
    pub upstreams: Arc<Mutex<Vec<DuplexStream>>>,
    pub settings: Arc<Mutex<GateSettings>>,
    pub _dir: TempDir,
}


pub fn gate_settings() -> GateSettings {
    GateSettings {
        listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), LISTEN_PORT),
        upstream: UPSTREAM_ADDRESS,
        tenant: TENANT.to_owned(),
        keys_file: PathBuf::from("keys.yaml"),
        agent_keys_file: None,
        relay_public_key_file: PathBuf::from("relay.pub"),
        allow_tokenless_viewer: false,
    }
}


pub fn fixed_now() -> u64 {
    NOW
}


pub fn failing_fill(_buffer: &mut [u8]) -> Result<(), getrandom::Error> {
    Err(getrandom::Error::UNSUPPORTED)
}


pub fn no_keepalive(_stream: &tokio::net::TcpStream) -> io::Result<()> {
    Ok(())
}


pub fn duplex_connector(connects: Arc<AtomicUsize>, upstreams: Arc<Mutex<Vec<DuplexStream>>>) -> ConnectFn {
    Box::new(move |_address| {
        let counted = Arc::clone(&connects);
        let kept = Arc::clone(&upstreams);
        Box::pin(async move {
            counted.fetch_add(1, Ordering::SeqCst);
            let (near, far) = duplex(DUPLEX_BYTES);
            kept.lock().unwrap_or_else(PoisonError::into_inner).push(far);
            let (read, write) = split(near);
            Ok(Halves {
                read: Box::new(read),
                write: Box::new(write),
            })
        })
    })
}


pub fn recording_audit(entries: &Arc<Mutex<Vec<NewEntry>>>) -> Box<SharedAuditFn> {
    let kept = Arc::clone(entries);
    let log = core_audit::log::genesis_log(io::sink());
    Box::new(move |entry| {
        kept.lock().unwrap_or_else(PoisonError::into_inner).push(entry.clone());
        core_audit::log::append(&log, entry)
    })
}


pub fn failing_keepalive(_stream: &tokio::net::TcpStream) -> io::Result<()> {
    Err(io::Error::from(io::ErrorKind::Unsupported))
}


pub fn rig_with(
    limits: Limits,
    connect: Option<ConnectFn>,
    fill: FillFn,
    relay_key: &str,
    audit: Option<Box<SharedAuditFn>>,
) -> Result<Rig, Box<dyn std::error::Error>> {
    rig_full(limits, connect, fill, relay_key, audit, no_keepalive)
}


pub fn rig_full(
    limits: Limits,
    connect: Option<ConnectFn>,
    fill: FillFn,
    relay_key: &str,
    audit: Option<Box<SharedAuditFn>>,
    keepalive: KeepaliveFn,
) -> Result<Rig, Box<dyn std::error::Error>> {
    rig_all(
        limits,
        connect,
        fill,
        relay_key,
        audit,
        keepalive,
        (&valid_keys_text(), SMALL_CAP * SMALL_CAP),
    )
}


pub fn two_keys(first_revoked: bool, second_revoked: bool) -> String {
    let until = NOW + LIFETIME * LIFETIME;
    format!(
        "keys:\n{}{}",
        key_entry("relay-1", "relay", RELAY_SEED, NOW - LIFETIME, until, first_revoked),
        key_entry("relay-2", "relay", OTHER_SEED, NOW - LIFETIME, until, second_revoked)
    )
}


pub fn rig_keyed(limits: Limits, keys_text: &str) -> Result<Rig, Box<dyn std::error::Error>> {
    rig_all(limits, None, os_random, RELAY_KEY, None, no_keepalive, (keys_text, SMALL_CAP * SMALL_CAP))
}


pub fn rig_capped(limits: Limits, live_tokens: usize) -> Result<Rig, Box<dyn std::error::Error>> {
    rig_all(limits, None, os_random, RELAY_KEY, None, no_keepalive, (&valid_keys_text(), live_tokens))
}


pub fn rig_all(
    limits: Limits,
    connect: Option<ConnectFn>,
    fill: FillFn,
    relay_key: &str,
    audit: Option<Box<SharedAuditFn>>,
    keepalive: KeepaliveFn,
    keys: (&str, usize),
) -> Result<Rig, Box<dyn std::error::Error>> {
    let (keys_text, live_tokens) = keys;
    let prepared = setup_with(keys_text, live_tokens)?;
    let keys_path = prepared._dir.path().join("keys.yaml");
    let entries = Arc::new(Mutex::new(Vec::new()));
    let connects = Arc::new(AtomicUsize::new(0));
    let upstreams = Arc::new(Mutex::new(Vec::new()));
    let shared = Arc::new(Mutex::new(gate_settings()));
    let settings = Arc::clone(&shared);
    let settings_log = core_audit::log::genesis_log(io::sink());
    let live = Arc::new(open_engine(
        Box::new(move || Ok(shared.lock().unwrap_or_else(PoisonError::into_inner).clone())),
        settings_state,
        Vec::new(),
        Box::new(move |entry| core_audit::log::append(&settings_log, entry)),
        context(),
    )?);
    let gate = Gate {
        live,
        relay_key: relay_key.to_owned(),
        verifier: prepared.verifier,
        limits,
        handshakes: new_pool(limits.max_handshakes, limits.max_handshakes_per_source),
        pending_pool: new_pool(limits.max_pending, limits.max_pending_per_source),
        sessions: new_pool(limits.max_sessions, limits.max_sessions_per_source),
        tokenless_pool: new_pool(limits.max_tokenless, limits.max_tokenless_per_source),
        pending: Mutex::new(new_table(TENANT)),
        book: Mutex::new(RefusalBook::default()),
        audit: audit.unwrap_or_else(|| recording_audit(&entries)),
        connect: connect.unwrap_or_else(|| duplex_connector(Arc::clone(&connects), Arc::clone(&upstreams))),
        now: fixed_now,
        fill,
        keepalive,
        window: UpstreamWindow::default(),
        heartbeat: None,
    };
    Ok(Rig {
        gate: Arc::new(gate),
        audit: entries,
        keys_path,
        connects,
        upstreams,
        settings,
        _dir: prepared._dir,
    })
}


pub fn set_tokenless(rig: &Rig, allowed: bool) {
    rig.settings.lock().unwrap_or_else(PoisonError::into_inner).allow_tokenless_viewer = allowed;
    reload(&rig.gate.live);
}


pub fn rig_tokenless(limits: Limits) -> Result<Rig, Box<dyn std::error::Error>> {
    let built = rig_with(limits, None, os_random, RELAY_KEY, None)?;
    set_tokenless(&built, true);
    Ok(built)
}


pub fn rig(limits: Limits) -> Result<Rig, Box<dyn std::error::Error>> {
    rig_with(limits, None, os_random, RELAY_KEY, None)
}


pub fn device_claims(session: u8, nonce: u8) -> RelayClaims {
    RelayClaims {
        role: Role::Device,
        viewer_subject: String::new(),
        nonce: [nonce; NONCE_LENGTH],
        ..claims(session)
    }
}


pub fn request_with(claims_value: &RelayClaims, uuid: &str) -> Result<RequestRelay, Box<dyn std::error::Error>> {
    Ok(RequestRelay {
        id: PEER.to_owned(),
        uuid: uuid.to_owned(),
        token: token_for(claims_value)?,
        licence_key: CLIENT_KEY.to_owned(),
        ..RequestRelay::default()
    })
}


pub fn viewer_request(nonce: u8, uuid: &str) -> Result<RequestRelay, Box<dyn std::error::Error>> {
    request_with(&claims(nonce), uuid)
}


pub fn device_request(session: u8, nonce: u8, uuid: &str) -> Result<RequestRelay, Box<dyn std::error::Error>> {
    request_with(&device_claims(session, nonce), uuid)
}


pub fn frame_of(request: RequestRelay) -> Vec<u8> {
    let body = RendezvousMessage {
        union: Some(RendezvousUnion::RequestRelay(request)),
    }
    .encode_to_vec();
    let length = u32::try_from(body.len()).unwrap_or(u32::MAX);
    let header_length = minimal_header_length(length);
    let tagged = (length << LENGTH_SHIFT) | (u32::try_from(header_length).unwrap_or(u32::MAX) - 1);
    let mut frame: Vec<u8> = tagged.to_le_bytes().into_iter().take(header_length).collect();
    frame.extend_from_slice(&body);
    frame
}


pub fn client() -> (Halves, DuplexStream) {
    let (near, far) = duplex(DUPLEX_BYTES);
    let (read, write) = split(near);
    (
        Halves {
            read: Box::new(read),
            write: Box::new(write),
        },
        far,
    )
}


pub async fn drive_bytes(rig: &Rig, bytes: &[u8], peer: IpAddr) -> Result<(JoinHandle<()>, DuplexStream), Box<dyn std::error::Error>> {
    let (halves, mut far) = client();
    let task = tokio::spawn(handle_connection(Arc::clone(&rig.gate), halves, peer));
    far.write_all(bytes).await?;
    Ok((task, far))
}


pub async fn drive(rig: &Rig, request: RequestRelay, peer: IpAddr) -> Result<(JoinHandle<()>, DuplexStream), Box<dyn std::error::Error>> {
    drive_bytes(rig, &frame_of(request), peer).await
}


pub async fn wait_until(condition: impl Fn() -> bool) {
    let mut attempts = 0;
    while !condition() && attempts < POLL_LIMIT {
        sleep(Duration::from_millis(POLL_MILLIS)).await;
        attempts += 1;
    }
}


pub async fn finished(task: JoinHandle<()>) -> TestResult {
    timeout(Duration::from_secs(HANG_GUARD_SECONDS), task).await??;
    Ok(())
}


pub fn pending_count(rig: &Rig) -> usize {
    rig.gate.pending.lock().unwrap_or_else(PoisonError::into_inner).pending.len()
}


pub fn refusal_counts(rig: &Rig) -> BTreeMap<String, u64> {
    let book = rig.gate.book.lock().unwrap_or_else(PoisonError::into_inner);
    book.counts.iter().fold(BTreeMap::new(), |mut totals, ((_tenant, reason), count)| {
        *totals.entry(reason.clone()).or_insert(0) += count;
        totals
    })
}


pub fn connect_count(rig: &Rig) -> usize {
    rig.connects.load(Ordering::SeqCst)
}


pub fn actions(rig: &Rig) -> Vec<String> {
    rig.audit
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .map(|entry| entry.action.clone())
        .collect()
}


const FAR_SECONDS: u64 = 86_400;


/// A deadline no test reaches: the pairs built by hand run until their own end.
pub fn far_deadline() -> remote_desktop::gate_model::Deadline {
    remote_desktop::gate_model::Deadline {
        at: tokio::time::Instant::now() + std::time::Duration::from_secs(FAR_SECONDS),
        end: remote_desktop::gate_model::End::Lifetime,
    }
}
