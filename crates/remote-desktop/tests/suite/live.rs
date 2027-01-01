use crate::common::gate::{client, frame_of, wait_until, DEVICE_IP, HANG_GUARD_SECONDS, VIEWER_IP};
use crate::common::types::TestResult;
use crate::common::{
    bind_held, held_listener, host_ip, key_entry, relay_keys_text, replace_file, signing_key, KEY_ID, OTHER_SEED, PEER, RELAY_SEED, TENANT,
};
use core_config::reload::{current_config, reload, ReloadOutcome};
use remote_desktop::app::{
    apply_keys, apply_settings, bind_nonblocking, live_gate, open_runtime, run_runtime, stage_listener, LiveContext, Paths, Runtime,
};
use remote_desktop::frame::{decode_request_relay, read_frame_async};
use remote_desktop::gate::{accept_or_switch, audit_purge, handle_connection, refuse_half, settings_state, switch_listener, unix_now};
use remote_desktop::gate_model::{GateSettings, Limits, ListenSwitch, PendingHalf};
use remote_desktop::model::{ConnType, RelayClaims, RequestRelay, Role, NONCE_LENGTH, SESSION_ID_LENGTH};
use remote_desktop::sign::memory_signer;
use remote_desktop::token::issue_token;
use remote_desktop::types::BindFn;
use std::fs;
use std::future::Future;
use std::net::SocketAddr;
use std::panic::Location;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex, OnceLock, PoisonError};
use std::time::Duration;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::timeout;


const RELAY_KEY_TEXT: &str = "o40NYb9457qcHRoOv8DvAH9Em3IcvpSVhmh0UQcVncM=\n";


const DAY: u64 = 86_400;


const LIFETIME_SECONDS: u64 = 60;


const HALVES: usize = 2;


const GARBAGE_FRAME: [u8; 4] = [0x0c, 0xff, 0xff, 0xff];


const UUID: &str = "live-uuid-0001";


const OTHER_TENANT: &str = "globex";


const SECOND_NONCE: u8 = 2;


const THIRD_NONCE: u8 = 3;


const UNUSED_PORT_TEXT: &str = "127.0.0.1:21117";


pub struct Live {
    pub dir: TempDir,
    pub paths: Paths,
    pub runtime: Runtime,
    pub hbbr: TcpListener,
}


fn settings_file(dir: &TempDir, listen: &str, upstream: &str, tenant: &str, keys: &str, extra: &str) -> String {
    format!(
        "listen: {listen}\nupstream: {upstream}\ntenant: {tenant}\nkeys_file: {keys}\nrelay_public_key_file: {}\n{extra}",
        dir.path().join("relay.pub").display()
    )
}


fn keys_path(dir: &TempDir) -> PathBuf {
    dir.path().join("keys.yaml")
}


async fn start_listening(listen: &str, bind: BindFn) -> Result<Live, Box<dyn std::error::Error>> {
    start_with(listen, bind, "").await
}


async fn start_with(listen: &str, bind: BindFn, extra: &str) -> Result<Live, Box<dyn std::error::Error>> {
    let hbbr = TcpListener::bind((host_ip()?, 0)).await?;
    let dir = tempfile::tempdir()?;
    let now = unix_now();
    fs::write(keys_path(&dir), relay_keys_text(now - DAY, now + DAY, false))?;
    fs::write(dir.path().join("relay.pub"), RELAY_KEY_TEXT)?;
    let settings = settings_file(
        &dir,
        listen,
        &hbbr.local_addr()?.to_string(),
        TENANT,
        &keys_path(&dir).display().to_string(),
        extra,
    );
    let paths = Paths {
        settings: dir.path().join("gate.yaml"),
        audit: dir.path().join("audit.log"),
        heartbeat: None,
    };
    fs::write(&paths.settings, settings)?;
    let (runtime, _settings) = open_runtime(&paths, Limits::default(), bind)?;
    Ok(Live { dir, paths, runtime, hbbr })
}


async fn start() -> Result<Live, Box<dyn std::error::Error>> {
    start_listening(UNUSED_PORT_TEXT, bind_nonblocking).await
}


fn rewrite_settings(live: &Live, listen: &str, upstream: &str, tenant: &str, keys: &Path, extra: &str) -> TestResult {
    replace_file(
        &live.paths.settings,
        &settings_file(&live.dir, listen, upstream, tenant, &keys.display().to_string(), extra),
    )?;
    Ok(())
}


fn hbbr_text(live: &Live) -> Result<String, Box<dyn std::error::Error>> {
    Ok(live.hbbr.local_addr()?.to_string())
}


fn token(now: u64, role: Role, session: u8, nonce: u8, tenant: &str) -> Result<String, Box<dyn std::error::Error>> {
    let value = RelayClaims {
        key_id: KEY_ID.to_owned(),
        role,
        conn_type: ConnType::DefaultConn,
        tenant: tenant.to_owned(),
        session_id: [session; SESSION_ID_LENGTH],
        device_peer_id: PEER.to_owned(),
        viewer_subject: if role == Role::Viewer { "alice".to_owned() } else { String::new() },
        not_before: now,
        expires_at: now + LIFETIME_SECONDS,
        session_until: now + LIFETIME_SECONDS,
        nonce: [nonce; NONCE_LENGTH],
    };
    Ok(issue_token(&memory_signer(signing_key(RELAY_SEED)), &value)?)
}


fn frame(role: Role, session: u8, nonce: u8, tenant: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    frame_with_uuid(unix_now(), role, session, nonce, UUID, tenant)
}


/// The viewer and device frames of session 1, issued at one `now`: halves whose session ends differ are refused `pair_mismatch`.
fn pair_frames(now: u64) -> Result<[Vec<u8>; HALVES], Box<dyn std::error::Error>> {
    Ok([
        frame_with_uuid(now, Role::Viewer, 1, 1, UUID, TENANT)?,
        frame_with_uuid(now, Role::Device, 1, SECOND_NONCE, UUID, TENANT)?,
    ])
}


fn frame_with_uuid(now: u64, role: Role, session: u8, nonce: u8, uuid: &str, tenant: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    Ok(frame_of(RequestRelay {
        id: PEER.to_owned(),
        uuid: uuid.to_owned(),
        token: token(now, role, session, nonce, tenant)?,
        licence_key: "client-key".to_owned(),
        ..RequestRelay::default()
    }))
}


async fn half(live: &Live, bytes: &[u8], ip: std::net::IpAddr) -> Result<(JoinHandle<()>, DuplexStream), Box<dyn std::error::Error>> {
    let (halves, mut far) = client();
    let task = tokio::spawn(handle_connection(Arc::clone(&live.runtime.gate), halves, ip));
    far.write_all(bytes).await?;
    Ok((task, far))
}


fn pending_count(live: &Live) -> usize {
    live.runtime.gate.pending.lock().unwrap_or_else(PoisonError::into_inner).pending.len()
}


fn live_count(live: &Live) -> usize {
    live.runtime.gate.pending.lock().unwrap_or_else(PoisonError::into_inner).live.len()
}


fn table_tenant(live: &Live) -> String {
    live.runtime.gate.pending.lock().unwrap_or_else(PoisonError::into_inner).tenant.clone()
}


fn refusals(live: &Live, tenant: &str, reason: &str) -> u64 {
    let book = live.runtime.gate.book.lock().unwrap_or_else(PoisonError::into_inner);
    book.counts.get(&(tenant.to_owned(), reason.to_owned())).copied().unwrap_or(0)
}


fn audit_text(live: &Live) -> Result<String, Box<dyn std::error::Error>> {
    Ok(fs::read_to_string(&live.paths.audit)?)
}


/// The hang guard; an elapsed wait names the line that waited.
#[track_caller]
fn guarded<Output>(future: impl Future<Output = Output>) -> impl Future<Output = Result<Output, Box<dyn std::error::Error>>> {
    let place = Location::caller();
    async move {
        timeout(Duration::from_secs(HANG_GUARD_SECONDS), future)
            .await
            .map_err(|elapsed| format!("{elapsed}: {place}").into())
    }
}


async fn paired_sessions(
    live: &Live,
) -> Result<(TcpStream, TcpStream, [DuplexStream; HALVES], [JoinHandle<()>; HALVES]), Box<dyn std::error::Error>> {
    let [viewer_frame, device_frame] = pair_frames(unix_now())?;
    let (viewer_task, viewer) = half(live, &viewer_frame, VIEWER_IP).await?;
    let (device_task, device) = half(live, &device_frame, DEVICE_IP).await?;
    let (first, _) = guarded(live.hbbr.accept()).await??;
    let (second, _) = guarded(live.hbbr.accept()).await??;
    wait_until(|| live_count(live) == 1).await;
    Ok((first, second, [viewer, device], [viewer_task, device_task]))
}


#[track_caller]
fn read_until_eof(stream: &mut TcpStream) -> impl Future<Output = TestResult> + '_ {
    let read = guarded(async move { stream.read_to_end(&mut Vec::new()).await });
    async move {
        read.await??;
        Ok(())
    }
}


#[tokio::test]
async fn a_tenant_change_refuses_every_pending_half_under_the_old_tenant_and_installs_the_new_one() -> TestResult {
    let live = start().await?;
    let (viewer_task, _viewer) = half(&live, &frame(Role::Viewer, 1, 1, TENANT)?, VIEWER_IP).await?;
    wait_until(|| pending_count(&live) == 1).await;
    rewrite_settings(&live, UNUSED_PORT_TEXT, &hbbr_text(&live)?, OTHER_TENANT, &keys_path(&live.dir), "")?;
    assert!(matches!(reload(&live.runtime.settings_engine), ReloadOutcome::Applied { .. }));
    guarded(viewer_task).await??;
    assert_eq!(pending_count(&live), 0);
    assert_eq!(table_tenant(&live), OTHER_TENANT);
    assert_eq!(refusals(&live, TENANT, "tenant_changed"), 1);
    let (device_task, _device) = half(&live, &frame(Role::Device, 1, SECOND_NONCE, TENANT)?, DEVICE_IP).await?;
    guarded(device_task).await??;
    assert_eq!(refusals(&live, TENANT, "wrong_tenant"), 1);
    assert_eq!(pending_count(&live), 0);
    assert!(audit_text(&live)?.contains("remote_desktop.relay.tenant_purged"));
    Ok(())
}


#[tokio::test]
async fn a_reload_that_turns_tokenless_off_refuses_the_waiting_viewer_and_keeps_the_device() -> TestResult {
    let live = start().await?;
    assert!(!current_config(&live.runtime.settings_engine).allow_tokenless_viewer);
    rewrite_settings(
        &live,
        UNUSED_PORT_TEXT,
        &hbbr_text(&live)?,
        TENANT,
        &keys_path(&live.dir),
        "allow_tokenless_viewer: true\n",
    )?;
    assert!(matches!(reload(&live.runtime.settings_engine), ReloadOutcome::Applied { .. }));
    assert!(current_config(&live.runtime.settings_engine).allow_tokenless_viewer);
    let uuid = "0123abcd-4567-89ab-cdef-0123456789ab";
    let (device_task, _device) = half(
        &live,
        &frame_with_uuid(unix_now(), Role::Device, 1, SECOND_NONCE, uuid, TENANT)?,
        DEVICE_IP,
    )
    .await?;
    wait_until(|| pending_count(&live) == 1).await;
    let waiting = frame_of(RequestRelay {
        id: PEER.to_owned(),
        uuid: "fedc0123-4567-89ab-cdef-0123456789ab".to_owned(),
        ..RequestRelay::default()
    });
    let (viewer_task, _viewer) = half(&live, &waiting, VIEWER_IP).await?;
    wait_until(|| live.runtime.gate.pending.lock().unwrap_or_else(PoisonError::into_inner).tokenless.len() == 1).await;
    rewrite_settings(
        &live,
        UNUSED_PORT_TEXT,
        &hbbr_text(&live)?,
        TENANT,
        &keys_path(&live.dir),
        "allow_tokenless_viewer: false\n",
    )?;
    assert!(matches!(reload(&live.runtime.settings_engine), ReloadOutcome::Applied { .. }));
    guarded(viewer_task).await??;
    assert_eq!(refusals(&live, TENANT, "tokenless_disabled"), 1);
    assert_eq!(pending_count(&live), 1);
    assert!(!current_config(&live.runtime.settings_engine).allow_tokenless_viewer);
    assert!(audit_text(&live)?.contains("allow_tokenless_viewer"));
    assert!(audit_text(&live)?.contains("remote_desktop.relay.tokenless_purged"));
    device_task.abort();
    Ok(())
}


#[tokio::test]
async fn a_tenant_change_cancels_every_live_session() -> TestResult {
    let live = start().await?;
    let (mut first, mut second, _clients, tasks) = paired_sessions(&live).await?;
    rewrite_settings(&live, UNUSED_PORT_TEXT, &hbbr_text(&live)?, OTHER_TENANT, &keys_path(&live.dir), "")?;
    assert!(matches!(reload(&live.runtime.settings_engine), ReloadOutcome::Applied { .. }));
    read_until_eof(&mut first).await?;
    read_until_eof(&mut second).await?;
    for task in tasks {
        guarded(task).await??;
    }
    assert_eq!(live_count(&live), 0);
    let text = audit_text(&live)?;
    assert!(text.contains("remote_desktop.relay.tenant_purged") && text.contains("cancelled"));
    Ok(())
}


#[tokio::test]
async fn a_revoked_key_refuses_its_pending_halves_and_cancels_its_live_sessions() -> TestResult {
    let live = start().await?;
    let (mut first, mut second, _clients, tasks) = paired_sessions(&live).await?;
    let (pending_task, _pending) = half(&live, &frame(Role::Viewer, THIRD_NONCE, THIRD_NONCE, TENANT)?, VIEWER_IP).await?;
    wait_until(|| pending_count(&live) == 1).await;
    let now = unix_now();
    replace_file(&keys_path(&live.dir), &relay_keys_text(now - DAY, now + DAY, true))?;
    assert!(matches!(reload(&live.runtime.context.keys_engine), ReloadOutcome::Applied { .. }));
    guarded(pending_task).await??;
    read_until_eof(&mut first).await?;
    read_until_eof(&mut second).await?;
    for task in tasks {
        guarded(task).await??;
    }
    assert_eq!(refusals(&live, TENANT, "key_changed"), 1);
    assert_eq!((pending_count(&live), live_count(&live)), (0, 0));
    assert!(audit_text(&live)?.contains("remote_desktop.relay.keys_purged"));
    Ok(())
}


#[tokio::test]
async fn a_token_accepted_before_a_keys_reload_is_still_refused_as_replayed_after_it() -> TestResult {
    let live = start().await?;
    let spent = frame(Role::Viewer, 1, 1, TENANT)?;
    let (first_task, _first) = half(&live, &spent, VIEWER_IP).await?;
    wait_until(|| pending_count(&live) == 1).await;
    let now = unix_now();
    let widened = format!(
        "{}{}",
        relay_keys_text(now - DAY, now + DAY, false),
        key_entry("relay-2", "relay", OTHER_SEED, now - DAY, now + DAY, false)
    );
    replace_file(&keys_path(&live.dir), &widened)?;
    assert!(matches!(reload(&live.runtime.context.keys_engine), ReloadOutcome::Applied { .. }));
    assert!(current_config(&live.runtime.context.keys_engine).keys.contains_key("relay-2"));
    let (replay_task, _replay) = half(&live, &spent, DEVICE_IP).await?;
    guarded(replay_task).await??;
    assert_eq!(refusals(&live, TENANT, "replayed"), 1);
    assert_eq!(pending_count(&live), 1);
    first_task.abort();
    Ok(())
}


#[tokio::test]
async fn new_key_files_are_read_by_the_same_engine_and_the_replay_set_survives() -> TestResult {
    let live = start().await?;
    let spent = frame(Role::Viewer, 1, 1, TENANT)?;
    let (first_task, _first) = half(&live, &spent, VIEWER_IP).await?;
    wait_until(|| pending_count(&live) == 1).await;
    let now = unix_now();
    let second_keys = live.dir.path().join("keys2.yaml");
    let widened = format!(
        "{}{}",
        relay_keys_text(now - DAY, now + DAY, false),
        key_entry("relay-2", "relay", OTHER_SEED, now - DAY, now + DAY, false)
    );
    fs::write(&second_keys, widened)?;
    rewrite_settings(&live, UNUSED_PORT_TEXT, &hbbr_text(&live)?, TENANT, &second_keys, "")?;
    reload(&live.runtime.settings_engine);
    assert!(current_config(&live.runtime.context.keys_engine).keys.contains_key("relay-2"));
    assert_eq!(
        live.runtime.context.paths.lock().unwrap_or_else(PoisonError::into_inner).keys,
        second_keys
    );
    let (replay_task, _replay) = half(&live, &spent, DEVICE_IP).await?;
    guarded(replay_task).await??;
    assert_eq!(refusals(&live, TENANT, "replayed"), 1);
    first_task.abort();
    Ok(())
}


#[tokio::test]
async fn an_invalid_new_keys_file_refuses_the_whole_settings_reload_and_keeps_the_old_files() -> TestResult {
    let live = start().await?;
    let broken = live.dir.path().join("broken.yaml");
    fs::write(&broken, "keys: nope\n")?;
    rewrite_settings(&live, UNUSED_PORT_TEXT, &hbbr_text(&live)?, OTHER_TENANT, &broken, "")?;
    assert!(matches!(reload(&live.runtime.settings_engine), ReloadOutcome::Refused { .. }));
    assert_eq!(current_config(&live.runtime.settings_engine).tenant, TENANT);
    assert_eq!(table_tenant(&live), TENANT);
    assert_eq!(
        live.runtime.context.paths.lock().unwrap_or_else(PoisonError::into_inner).keys,
        keys_path(&live.dir)
    );
    assert!(audit_text(&live)?.contains("refused"));
    Ok(())
}


#[tokio::test]
async fn an_agent_keys_file_sharing_a_relay_key_is_refused_and_a_distinct_one_is_applied() -> TestResult {
    let live = start().await?;
    let now = unix_now();
    let sharing = live.dir.path().join("agent-sharing.yaml");
    fs::write(
        &sharing,
        format!("keys:\n{}", key_entry(KEY_ID, "routine", OTHER_SEED, now - DAY, now + DAY, false)),
    )?;
    let extra = format!("agent_keys_file: {}\n", sharing.display());
    rewrite_settings(&live, UNUSED_PORT_TEXT, &hbbr_text(&live)?, TENANT, &keys_path(&live.dir), &extra)?;
    assert!(matches!(reload(&live.runtime.settings_engine), ReloadOutcome::Refused { .. }));
    assert!(current_config(&live.runtime.settings_engine).agent_keys_file.is_none());
    let distinct = live.dir.path().join("agent-distinct.yaml");
    fs::write(
        &distinct,
        format!(
            "keys:\n{}",
            key_entry("agent-1", "routine", crate::common::AGENT_SEED, now - DAY, now + DAY, false)
        ),
    )?;
    let accepted = format!("agent_keys_file: {}\n", distinct.display());
    rewrite_settings(&live, UNUSED_PORT_TEXT, &hbbr_text(&live)?, TENANT, &keys_path(&live.dir), &accepted)?;
    reload(&live.runtime.settings_engine);
    assert_eq!(
        live.runtime.context.paths.lock().unwrap_or_else(PoisonError::into_inner).agent,
        Some(distinct)
    );
    Ok(())
}


#[tokio::test]
async fn a_changed_upstream_applies_to_new_pairs_only() -> TestResult {
    let live = start().await?;
    let second_hbbr = TcpListener::bind((host_ip()?, 0)).await?;
    rewrite_settings(
        &live,
        UNUSED_PORT_TEXT,
        &second_hbbr.local_addr()?.to_string(),
        TENANT,
        &keys_path(&live.dir),
        "",
    )?;
    assert!(matches!(reload(&live.runtime.settings_engine), ReloadOutcome::Applied { .. }));
    let [viewer_frame, device_frame] = pair_frames(unix_now())?;
    let (_viewer_task, _viewer) = half(&live, &viewer_frame, VIEWER_IP).await?;
    let (_device_task, _device) = half(&live, &device_frame, DEVICE_IP).await?;
    let (mut leg, _) = guarded(second_hbbr.accept()).await??;
    let forwarded = decode_request_relay(&read_frame_async(&mut leg).await?)?;
    assert_eq!(forwarded.licence_key, RELAY_KEY_TEXT.trim_end());
    Ok(())
}


#[tokio::test]
async fn an_upstream_that_is_not_a_local_address_is_refused_and_the_old_one_kept() -> TestResult {
    let live = start().await?;
    let before = current_config(&live.runtime.settings_engine).upstream;
    rewrite_settings(&live, UNUSED_PORT_TEXT, "192.0.2.1:21127", TENANT, &keys_path(&live.dir), "")?;
    assert!(matches!(reload(&live.runtime.settings_engine), ReloadOutcome::Refused { .. }));
    assert_eq!(current_config(&live.runtime.settings_engine).upstream, before);
    Ok(())
}


#[tokio::test]
async fn the_relay_key_content_or_path_changing_is_refused_and_the_old_key_kept() -> TestResult {
    let live = start().await?;
    fs::write(live.dir.path().join("relay.pub"), "bm90LXRoZS1vbGQta2V5\n")?;
    rewrite_settings(&live, UNUSED_PORT_TEXT, &hbbr_text(&live)?, OTHER_TENANT, &keys_path(&live.dir), "")?;
    assert!(matches!(reload(&live.runtime.settings_engine), ReloadOutcome::Refused { .. }));
    assert_eq!(live.runtime.gate.relay_key, RELAY_KEY_TEXT.trim_end());
    assert_eq!(table_tenant(&live), TENANT);
    fs::write(live.dir.path().join("relay.pub"), RELAY_KEY_TEXT)?;
    let moved = live.dir.path().join("moved.pub");
    fs::write(&moved, RELAY_KEY_TEXT)?;
    let text = format!(
        "listen: {UNUSED_PORT_TEXT}\nupstream: {}\ntenant: {TENANT}\nkeys_file: {}\nrelay_public_key_file: {}\n",
        hbbr_text(&live)?,
        keys_path(&live.dir).display(),
        moved.display()
    );
    replace_file(&live.paths.settings, &text)?;
    assert!(matches!(reload(&live.runtime.settings_engine), ReloadOutcome::Refused { .. }));
    assert!(audit_text(&live)?.contains("refused"));
    fs::remove_file(live.dir.path().join("relay.pub"))?;
    assert!(matches!(reload(&live.runtime.settings_engine), ReloadOutcome::Refused { .. }));
    Ok(())
}


static RELOAD_HELD: LazyLock<std::io::Result<std::net::TcpListener>> = LazyLock::new(held_listener);


static STAGING_HELD: LazyLock<std::io::Result<std::net::TcpListener>> = LazyLock::new(held_listener);


fn bind_reload_held(configured: SocketAddr) -> std::io::Result<std::net::TcpListener> {
    bind_held(&RELOAD_HELD, configured)
}


fn bind_staging_held(configured: SocketAddr) -> std::io::Result<std::net::TcpListener> {
    bind_held(&STAGING_HELD, configured)
}


fn held_address(held: &std::io::Result<std::net::TcpListener>) -> Result<SocketAddr, Box<dyn std::error::Error>> {
    Ok(held.as_ref().map_err(|error| error.to_string())?.local_addr()?)
}


fn stop_of(stopped: oneshot::Receiver<()>) -> remote_desktop::types::ShutdownSignal {
    Box::pin(async move {
        drop(stopped.await);
    })
}


#[tokio::test]
async fn a_changed_listen_is_bound_before_the_old_socket_is_dropped_and_a_busy_one_is_refused() -> TestResult {
    let listener = TcpListener::bind((host_ip()?, 0)).await?;
    let first = listener.local_addr()?;
    let live = start_listening(&first.to_string(), bind_reload_held).await?;
    let hbbr = hbbr_text(&live)?;
    let keys = keys_path(&live.dir);
    let settings_engine = Arc::clone(&live.runtime.settings_engine);
    let context = Arc::clone(&live.runtime.context);
    let gate = Arc::clone(&live.runtime.gate);
    let (stop, stopped) = oneshot::channel::<()>();
    let serving = tokio::spawn(run_runtime(live.runtime, listener, stop_of(stopped)));
    let held = TcpListener::bind("127.0.0.1:0").await?;
    let busy = held.local_addr()?;
    let text = |listen: &str| {
        format!(
            "listen: {listen}\nupstream: {hbbr}\ntenant: {TENANT}\nkeys_file: {}\nrelay_public_key_file: {}\n",
            keys.display(),
            live.dir.path().join("relay.pub").display()
        )
    };
    replace_file(&live.paths.settings, &text(&busy.to_string()))?;
    assert!(matches!(reload(&settings_engine), ReloadOutcome::Refused { .. }));
    assert_eq!(current_config(&settings_engine).listen, first);
    assert!(TcpStream::connect(first).await.is_ok());
    let second = held_address(&RELOAD_HELD)?;
    replace_file(&live.paths.settings, &text(&second.to_string()))?;
    reload(&settings_engine);
    wait_until(|| context.switch.staged.lock().unwrap_or_else(PoisonError::into_inner).is_none()).await;
    let mut connected = guarded(TcpStream::connect(second)).await??;
    connected.write_all(&GARBAGE_FRAME).await?;
    wait_until(|| {
        gate.book
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .counts
            .contains_key(&(TENANT.to_owned(), "frame_body".to_owned()))
    })
    .await;
    wait_until(|| std::net::TcpStream::connect(first).is_err()).await;
    assert!(std::net::TcpStream::connect(first).is_err());
    drop(stop);
    guarded(serving).await???;
    Ok(())
}


#[tokio::test]
async fn a_wildcard_listen_is_not_replaced_by_a_specific_address_on_the_same_port() -> TestResult {
    let listener = TcpListener::bind("0.0.0.0:0").await?;
    let port = listener.local_addr()?.port();
    let wildcard = format!("0.0.0.0:{port}");
    let live = start_listening(&wildcard, bind_nonblocking).await?;
    let specific = format!("127.0.0.1:{port}");
    rewrite_settings(&live, &specific, &hbbr_text(&live)?, TENANT, &keys_path(&live.dir), "")?;
    assert!(matches!(reload(&live.runtime.settings_engine), ReloadOutcome::Refused { .. }));
    assert_eq!(current_config(&live.runtime.settings_engine).listen.to_string(), wildcard);
    assert!(audit_text(&live)?.contains("refused"));
    drop(listener);
    Ok(())
}


fn standalone(live: &Live, gate: remote_desktop::types::GateCell, bind: BindFn) -> LiveContext {
    LiveContext {
        gate,
        paths: Arc::clone(&live.runtime.context.paths),
        keys_engine: Arc::clone(&live.runtime.context.keys_engine),
        keys_watch: Mutex::new(None),
        switch: Arc::new(ListenSwitch::default()),
        applied: Mutex::new((*current_config(&live.runtime.settings_engine)).clone()),
        bind,
    }
}


fn current_settings_of(live: &Live) -> GateSettings {
    (*current_config(&live.runtime.settings_engine)).clone()
}


fn failing_convert(_staged: std::net::TcpListener) -> std::io::Result<TcpListener> {
    Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
}


#[tokio::test]
async fn hooks_that_run_before_the_gate_exists_only_log() -> TestResult {
    let live = start().await?;
    let empty: remote_desktop::types::GateCell = Arc::new(OnceLock::new());
    assert!(live_gate(&empty).is_none());
    assert!(live_gate(&live.runtime.context.gate).is_some());
    apply_keys(&empty, &current_config(&live.runtime.context.keys_engine));
    let context = standalone(&live, empty, bind_nonblocking);
    let mut changed = current_settings_of(&live);
    changed.tenant = OTHER_TENANT.to_owned();
    apply_settings(&context, &changed);
    assert_eq!(context.applied.lock().unwrap_or_else(PoisonError::into_inner).tenant, OTHER_TENANT);
    assert_eq!(table_tenant(&live), TENANT);
    Ok(())
}


#[tokio::test]
async fn key_files_that_cannot_be_watched_are_logged_and_the_old_keys_stay() -> TestResult {
    let live = start().await?;
    let context = standalone(&live, Arc::clone(&live.runtime.context.gate), bind_nonblocking);
    let mut moved = current_settings_of(&live);
    moved.keys_file = live.dir.path().join("absent-directory").join("keys.yaml");
    apply_settings(&context, &moved);
    assert!(context.keys_watch.lock().unwrap_or_else(PoisonError::into_inner).is_none());
    assert!(current_config(&live.runtime.context.keys_engine).keys.contains_key(KEY_ID));
    Ok(())
}


#[tokio::test]
async fn a_listen_change_signals_the_accept_loop_and_other_changes_do_not() -> TestResult {
    let live = start().await?;
    let context = standalone(&live, Arc::clone(&live.runtime.context.gate), bind_nonblocking);
    let mut changed = current_settings_of(&live);
    let upstream_holder = TcpListener::bind((host_ip()?, 0)).await?;
    let listen_holder = TcpListener::bind((host_ip()?, 0)).await?;
    changed.upstream = upstream_holder.local_addr()?;
    apply_settings(&context, &changed);
    changed.listen = listen_holder.local_addr()?;
    apply_settings(&context, &changed);
    guarded(context.switch.notify.notified()).await?;
    assert!(
        timeout(Duration::from_millis(crate::common::gate::SHORT_MILLIS), context.switch.notify.notified())
            .await
            .is_err()
    );
    Ok(())
}


#[tokio::test]
async fn staging_binds_a_changed_listen_replaces_a_stale_one_and_refuses_a_busy_one() -> TestResult {
    let live = start().await?;
    let context = standalone(&live, Arc::clone(&live.runtime.context.gate), bind_staging_held);
    let unchanged = current_settings_of(&live);
    stage_listener(&context, &unchanged).map_err(|error| error.to_string())?;
    assert!(context.switch.staged.lock().unwrap_or_else(PoisonError::into_inner).is_none());
    let mut changed = unchanged;
    changed.listen = held_address(&STAGING_HELD)?;
    stage_listener(&context, &changed).map_err(|error| error.to_string())?;
    stage_listener(&context, &changed).map_err(|error| error.to_string())?;
    let staged_address = context
        .switch
        .staged
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .as_ref()
        .map(std::net::TcpListener::local_addr);
    assert_eq!(staged_address.transpose()?, Some(changed.listen));
    let held = TcpListener::bind("127.0.0.1:0").await?;
    changed.listen = held.local_addr()?;
    assert!(stage_listener(&context, &changed).is_err());
    assert!(context.switch.staged.lock().unwrap_or_else(PoisonError::into_inner).is_none());
    Ok(())
}


#[tokio::test]
async fn the_accept_loop_swaps_only_a_staged_listener_that_registers() -> TestResult {
    let live = start().await?;
    let gate = &live.runtime.gate;
    let switch = ListenSwitch::default();
    let current = TcpListener::bind("127.0.0.1:0").await?;
    let current_address = current.local_addr()?;
    let kept = switch_listener(gate, &switch, TcpListener::from_std, current);
    assert_eq!(kept.local_addr()?, current_address);
    let staged = std::net::TcpListener::bind("127.0.0.1:0")?;
    staged.set_nonblocking(true)?;
    let staged_address = staged.local_addr()?;
    *switch.staged.lock().unwrap_or_else(PoisonError::into_inner) = Some(staged);
    let kept_after_failure = switch_listener(gate, &switch, failing_convert, kept);
    assert_eq!(kept_after_failure.local_addr()?, current_address);
    assert_eq!(refusals(&live, TENANT, "accept_failed"), 1);
    let restaged = std::net::TcpListener::bind("127.0.0.1:0")?;
    restaged.set_nonblocking(true)?;
    let restaged_address = restaged.local_addr()?;
    *switch.staged.lock().unwrap_or_else(PoisonError::into_inner) = Some(restaged);
    let swapped = switch_listener(gate, &switch, TcpListener::from_std, kept_after_failure);
    assert_eq!(swapped.local_addr()?, restaged_address);
    assert_ne!(staged_address, restaged_address);
    switch.notify.notify_one();
    let (item, same) = guarded(accept_or_switch(gate, &switch, TcpListener::from_std, swapped)).await?;
    assert!(item.is_none());
    assert_eq!(same.local_addr()?, restaged_address);
    Ok(())
}


#[tokio::test]
async fn a_removed_pending_half_whose_task_is_gone_is_only_logged_and_a_quiet_purge_audits_nothing() -> TestResult {
    let live = start().await?;
    let (deliver, receiver) = oneshot::channel();
    drop(receiver);
    let now = unix_now();
    let claims_value = RelayClaims {
        key_id: KEY_ID.to_owned(),
        role: Role::Viewer,
        conn_type: ConnType::DefaultConn,
        tenant: TENANT.to_owned(),
        session_id: [1; SESSION_ID_LENGTH],
        device_peer_id: PEER.to_owned(),
        viewer_subject: "alice".to_owned(),
        not_before: now,
        expires_at: now + LIFETIME_SECONDS,
        session_until: now + LIFETIME_SECONDS,
        nonce: [1; NONCE_LENGTH],
    };
    refuse_half(
        PendingHalf {
            role: Role::Viewer,
            claims: claims_value,
            deliver,
        },
        "tenant_changed",
    );
    audit_purge(&live.runtime.gate, TENANT, "remote_desktop.relay.quiet", (0, 0));
    assert!(!audit_text(&live)?.contains("remote_desktop.relay.quiet"));
    let mut with_agent = current_settings_of(&live);
    with_agent.agent_keys_file = Some(live.dir.path().join("agent.yaml"));
    assert!(settings_state(&with_agent)
        .get("agent_keys_file")
        .is_some_and(|value| value.ends_with("agent.yaml")));
    assert_eq!(
        settings_state(&current_settings_of(&live)).get("agent_keys_file").map(String::as_str),
        Some("none")
    );
    Ok(())
}
