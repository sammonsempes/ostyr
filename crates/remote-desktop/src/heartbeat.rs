use crate::gate::current_settings;
use crate::gate_model::{Beating, Gate, UpstreamWindow};
use crate::model::{RelayKey, RelayKeys};
use core_config::heartbeat::beat;
use core_config::reload::current_config;
use std::net::{IpAddr, UdpSocket};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::PoisonError;
use std::time::SystemTime;
use tracing::{info, warn};


/// An address this host owns: not unspecified, loopback or multicast, and a UDP socket can bind it (the kernel refuses an address no interface holds).
pub fn is_local_address(address: IpAddr) -> bool {
    !address.is_unspecified() && !address.to_canonical().is_loopback() && !address.is_multicast() && UdpSocket::bind((address, 0)).is_ok()
}


pub fn bump(counter: &AtomicU64) {
    counter.fetch_add(1, Ordering::SeqCst);
}


pub fn take(counter: &AtomicU64) -> u64 {
    counter.swap(0, Ordering::SeqCst)
}


/// Notes one pair's upstream outcome: `Some(true)` legs established, `Some(false)` hbbr not reached, `None` (a cancel) counts as neither.
pub fn note_upstream(window: &UpstreamWindow, outcome: Option<bool>) {
    match outcome {
        Some(true) => bump(&window.ok),
        Some(false) => bump(&window.failed),
        None => {}
    }
}


/// Whether the window's pairs reached hbbr: a success wins, a failure alone loses, no attempt keeps `previous`.
pub fn window_reached(ok: u64, failed: u64, previous: bool) -> bool {
    if ok > 0 {
        true
    } else if failed > 0 {
        false
    } else {
        previous
    }
}


/// A key that is not revoked and covers `now` (`not_before <= now < not_after`).
pub fn key_valid_at(key: &RelayKey, now: u64) -> bool {
    !key.revoked && key.not_before <= now && now < key.not_after
}


pub fn any_key_valid(keys: &RelayKeys, now: u64) -> bool {
    keys.keys.values().any(|key| key_valid_at(key, now))
}


/// The clock the verifier judges tokens by: the later of the gate clock and the replay set's high-water mark.
pub fn verifier_clock(gate: &Gate) -> u64 {
    let high_water = gate.verifier.replay.lock().unwrap_or_else(PoisonError::into_inner).high_water;
    (gate.now)().max(high_water)
}


/// The keys engine holds a key set with at least one usable key, and the live upstream is still an address of this host.
pub fn gate_ready(gate: &Gate) -> bool {
    any_key_valid(&current_config(&gate.verifier.keys), verifier_clock(gate)) && is_local_address(current_settings(gate).upstream.ip())
}


/// Logs each change of the two verdicts once, in fixed words.
pub fn log_verdicts(before: Beating, reached: bool, ready: bool) {
    if before.reached && !reached {
        warn!("hbbr unreached, heartbeat paused");
    } else if reached && !before.reached {
        info!("hbbr reached, heartbeat resumed");
    }
    if before.ready && !ready {
        warn!("no usable key or upstream, heartbeat paused");
    } else if ready && !before.ready {
        info!("usable key and upstream, heartbeat resumed");
    }
}


/// One tick: adopts the window and readiness verdicts, then touches the file only while both hold.
pub fn heartbeat_tick(gate: &Gate, beating: Beating, now: SystemTime) -> Beating {
    let reached = window_reached(take(&gate.window.ok), take(&gate.window.failed), beating.reached);
    let ready = gate_ready(gate);
    log_verdicts(beating, reached, ready);
    let state = match &gate.heartbeat {
        Some(path) if reached && ready => beat(path, now, beating.state),
        _ => beating.state,
    };
    Beating { reached, ready, state }
}
