//! The start-only heartbeat file: touched from the accept loop's tick, only while NATS answers and the last window of publishes was confirmed.


use crate::error::GatewayError;
use crate::model::{CheckGuard, Gateway, GatewayFile, GatewaySettings, TickState};
use crate::session::{session_for, settings_of};
use agent_channel::model::ServerTick;
use agent_channel::server_app::ServerFile;
use async_nats::connection::State;
use core_config::heartbeat::{beat, check_heartbeat_path, remove_stale, HeartbeatState, HEARTBEAT_PERIOD_SECONDS};
use core_config::load::load_file;
use siem_ingest::nats::millis;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tracing::{info, warn};


/// The files of the service a heartbeat touch must never reach: the two settings files, every audit, key, certificate and list file, and the NATS files.
pub fn protected_files<'a>(server_path: &'a Path, server: &'a ServerFile, gateway: &'a GatewayFile, settings: &'a GatewaySettings) -> Vec<&'a Path> {
    let always = [
        server_path,
        gateway.settings_file.as_path(),
        gateway.audit_file.as_path(),
        server.settings_file.as_path(),
        server.audit_file.as_path(),
        server.revocation_file.as_path(),
        server.events_file.as_path(),
        server.certificate.as_path(),
        server.key.as_path(),
        server.agent_ca.as_path(),
    ];
    let optional = [
        server.device_ca.as_deref(),
        settings.nats_ca_file.as_deref(),
        settings.nats_credentials_file.as_deref(),
        settings.nats_password_file.as_deref(),
    ];
    always.into_iter().chain(optional.into_iter().flatten()).collect()
}


/// Start only, before any bind or watch: refuses a heartbeat path that names or sits under a file or directory the service uses, then removes a stale one.
pub fn prepare_heartbeat(server_path: &Path, gateway_path: &Path, server: &ServerFile, gateway: &GatewayFile) -> Result<(), GatewayError> {
    gateway.heartbeat_file.iter().try_for_each(|heartbeat| {
        let settings = load_file::<GatewaySettings>(&gateway.settings_file)?;
        let protected = protected_files(server_path, server, gateway, &settings);
        check_heartbeat_path(heartbeat, gateway_path, &protected).map_err(GatewayError::HeartbeatSetting)?;
        if heartbeat.starts_with(&server.commands_dir) {
            Err(GatewayError::HeartbeatSetting("must not be below commands_dir"))
        } else {
            Ok(remove_stale(heartbeat, &protected)?)
        }
    })
}


/// The window verdict: a window with a confirmation is reached, one with attempts and none is unreached, one with no attempt keeps the previous verdict.
pub fn window_verdict(attempted: u64, confirmed: u64, previous: bool) -> bool {
    if confirmed > 0 {
        true
    } else if attempted > 0 {
        false
    } else {
        previous
    }
}


/// One line per change of health, fixed words.
pub fn log_health(previous: bool, healthy: bool, nats_ok: bool, reached: bool) {
    if healthy && !previous {
        info!("heartbeat resumed");
    } else if !healthy && previous {
        warn!(nats_ok, window_reached = reached, "heartbeat paused");
    }
}


/// Whether the gateway holds a connected NATS client within the connect deadline; a failed or backed-off connect is `false`.
pub async fn check_nats(gateway: &Gateway) -> bool {
    let settings = settings_of(gateway);
    let outcome = tokio::time::timeout(millis(settings.connect_timeout_ms), session_for(gateway, &settings)).await;
    let state = outcome.ok().and_then(Result::ok).map(|(client, _)| client.connection_state());
    state == Some(State::Connected)
}


/// Starts one check unless the last one is still running; the result is read by the next tick.
pub fn spawn_check(state: &TickState) {
    if !state.check_running.swap(true, Ordering::SeqCst) {
        let guard = CheckGuard {
            running: Arc::clone(&state.check_running),
        };
        let gateway = Arc::clone(&state.gateway);
        let result = Arc::clone(&state.check_result);
        tokio::spawn(async move {
            let connected = check_nats(&gateway).await;
            result.store(connected, Ordering::SeqCst);
            drop(guard);
        });
    }
}


/// One tick, synchronous: read and reset the last check, close the window, touch only when both are good, then start the next check.
pub fn on_tick(state: &mut TickState) {
    let nats_ok = state.check_result.swap(false, Ordering::SeqCst);
    let attempted = state.gateway.window_attempted.swap(0, Ordering::SeqCst);
    let confirmed = state.gateway.window_confirmed.swap(0, Ordering::SeqCst);
    state.reached = window_verdict(attempted, confirmed, state.reached);
    let healthy = nats_ok && state.reached;
    state.beat = touch_if(&state.path, healthy, state.beat);
    log_health(state.healthy, healthy, nats_ok, state.reached);
    state.healthy = healthy;
    spawn_check(state);
}


/// The touch, only when healthy; a failure is logged on change by `beat` and never stops the service.
pub fn touch_if(path: &Path, healthy: bool, state: HeartbeatState) -> HeartbeatState {
    if healthy {
        beat(path, SystemTime::now(), state)
    } else {
        state
    }
}


pub fn tick_state(gateway: Arc<Gateway>, path: PathBuf) -> TickState {
    TickState {
        gateway,
        path,
        check_result: Arc::new(AtomicBool::new(false)),
        check_running: Arc::new(AtomicBool::new(false)),
        reached: true,
        healthy: false,
        beat: HeartbeatState::default(),
    }
}


/// The tick the accept loop runs every `HEARTBEAT_PERIOD_SECONDS`.
pub fn gateway_tick(gateway: Arc<Gateway>, path: PathBuf) -> ServerTick {
    let mut state = tick_state(gateway, path);
    ServerTick {
        period: Duration::from_secs(HEARTBEAT_PERIOD_SECONDS),
        on_tick: Box::new(move || on_tick(&mut state)),
    }
}
