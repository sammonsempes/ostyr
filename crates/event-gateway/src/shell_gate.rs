use crate::error::ShellRefusal;
use crate::model::{Gateway, Refusals};
use crate::shell_stream::session_id_is_token;
use crate::types::SeenSessions;
use agent_channel::model::{GateError, Identity};
use agent_channel::shell_gate::gate_add;
use agent_command::codec::decode_exact;
use agent_command::model::{Action, Command, Envelope, CLOCK_SKEW_SECONDS, MAX_LIFETIME_SECONDS, MAX_SHELL_SECONDS};
use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{MutexGuard, PoisonError};
use tracing::{debug, warn};


/// Sessions the gateway remembers at once, taken ones included, so a replayed order adds nothing.
pub const MAX_SEEN_SESSIONS: usize = 1024;


pub const MAX_SEEN_SESSIONS_PER_TENANT: usize = 64;


/// Tenants named in a cap WARN per summary interval; the next one gives one global WARN instead.
pub const MAX_WARNED_TENANTS: usize = 64;


/// The set entry that records the one global overflow WARN of an interval; no tenant name can equal it.
pub const WARN_OVERFLOW_MARKER: &str = "*";


/// The envelope and the command inside it, both bounded by the 64 KiB the relay already enforced; the signature is not checked here.
pub fn decode_order(payload: &[u8]) -> Result<Command, agent_command::error::CodecError> {
    let envelope: Envelope = decode_exact(payload)?;
    decode_exact(&envelope.command)
}


/// No code holding the lock can panic, so a poisoned lock still guards consistent data.
pub fn lock_seen(gateway: &Gateway) -> MutexGuard<'_, SeenSessions> {
    gateway.shell_seen.lock().unwrap_or_else(PoisonError::into_inner)
}


/// The certificate identity decides: an order naming another agent or tenant adds nothing.
pub fn check_target(identity: &Identity, command: &Command) -> Result<(), ShellRefusal> {
    if command.agent_id != identity.agent_id || command.tenant != identity.tenant {
        Err(ShellRefusal::Mismatch)
    } else {
        Ok(())
    }
}


/// The agent's own time rules, so a forged order cannot pin an entry: positive lifetime, at most `MAX_LIFETIME_SECONDS`, not issued in the future, not expired.
pub fn check_window(command: &Command, now: u64) -> Result<(), ShellRefusal> {
    let lifetime = command
        .expires_at
        .checked_sub(command.issued_at)
        .filter(|seconds| (1..=MAX_LIFETIME_SECONDS).contains(seconds));
    let issued = Some(command.issued_at).filter(|issued_at| *issued_at <= now.saturating_add(CLOCK_SKEW_SECONDS));
    if lifetime.zip(issued).is_none() {
        Err(ShellRefusal::Lifetime)
    } else if now > command.expires_at.saturating_add(CLOCK_SKEW_SECONDS) {
        Err(ShellRefusal::Expired)
    } else {
        Ok(())
    }
}


/// Adds one session to the gate unless it was already seen; the seen set and the gate are updated under the seen lock.
pub fn add_session(gateway: &Gateway, identity: &Identity, session_id: &str, start_deadline: u64, max_seconds: u64) -> Result<(), GateError> {
    let now = (gateway.shell_gate.clock)();
    let key = (identity.clone(), session_id.to_owned());
    let mut seen = lock_seen(gateway);
    seen.retain(|_key, deadline| *deadline >= now);
    let of_tenant = seen.keys().filter(|(owner, _session)| owner.tenant == identity.tenant).count();
    if seen.contains_key(&key) {
        Err(GateError::Duplicate)
    } else if seen.len() >= MAX_SEEN_SESSIONS {
        Err(GateError::Full)
    } else if of_tenant >= MAX_SEEN_SESSIONS_PER_TENANT {
        Err(GateError::TenantFull)
    } else {
        gate_add(
            &gateway.shell_gate,
            &identity.tenant,
            &identity.agent_id,
            session_id,
            start_deadline,
            max_seconds,
        )?;
        seen.insert(key, start_deadline);
        Ok(())
    }
}


/// No code holding the lock can panic, so a poisoned lock still guards consistent data.
pub fn lock_warned(refusals: &Refusals) -> MutexGuard<'_, HashSet<String>> {
    refusals.shell_warned.lock().unwrap_or_else(PoisonError::into_inner)
}


/// A cap hit is a loud WARN naming the tenant, once per tenant per summary interval; the set is bounded and its overflow is one global WARN.
pub fn warn_cap_hit(refusals: &Refusals, tenant: &str, refusal: &ShellRefusal) {
    let mut warned = lock_warned(refusals);
    if warned.contains(tenant) {
        debug!(%refusal, "shell gate cap hit again in this interval");
    } else if warned.len() < MAX_WARNED_TENANTS {
        warned.insert(tenant.to_owned());
        warn!(tenant = %tenant, %refusal, "shell gate cap reached, a tenant may be unable to open a terminal");
    } else if warned.insert(WARN_OVERFLOW_MARKER.to_owned()) {
        warn!("shell gate cap reached for more tenants than are named in this interval");
    } else {
        debug!(%refusal, "shell gate cap overflow already warned in this interval");
    }
}


/// Forgets the tenants warned about, at each summary line.
pub fn clear_warned(refusals: &Refusals) {
    lock_warned(refusals).clear();
    refusals.shell_slow_warned.store(false, Ordering::SeqCst);
}


/// Whether the refusal is a full gate or a full seen set.
pub fn is_cap_hit(refusal: &ShellRefusal) -> bool {
    matches!(refusal, ShellRefusal::Gate(GateError::Full | GateError::TenantFull))
}


/// The counter of one refusal.
pub fn refusal_counter<'a>(refusals: &'a Refusals, refusal: &ShellRefusal) -> &'a AtomicU64 {
    match refusal {
        ShellRefusal::Mismatch => &refusals.shell_gate_mismatch,
        ShellRefusal::Lifetime => &refusals.shell_gate_lifetime,
        ShellRefusal::Expired => &refusals.shell_gate_expired,
        ShellRefusal::Gate(GateError::Full) => &refusals.shell_gate_full,
        ShellRefusal::Gate(GateError::Duplicate) => &refusals.shell_gate_duplicate,
        ShellRefusal::Gate(GateError::TenantFull) => &refusals.shell_gate_tenant_full,
        ShellRefusal::Gate(GateError::InvalidSessionId) => &refusals.shell_gate_invalid,
    }
}


/// A session id that cannot be one NATS subject token (a `.`) adds nothing, so the attach is a plain `PermissionDenied`.
pub fn session_token(session_id: &str) -> Result<(), ShellRefusal> {
    if session_id_is_token(session_id) {
        Ok(())
    } else {
        Err(ShellRefusal::Gate(GateError::InvalidSessionId))
    }
}


/// Adds the session of an `OpenShell` command under the connection's identity; any other action adds nothing.
pub fn admit_command(gateway: &Gateway, identity: &Identity, command: &Command) -> Result<bool, ShellRefusal> {
    match &command.action {
        Action::OpenShell { session_id, max_seconds, .. } => {
            check_target(identity, command)?;
            check_window(command, (gateway.shell_gate.clock)())?;
            let start_deadline = command.expires_at.saturating_add(CLOCK_SKEW_SECONDS);
            let lifetime = u64::from(*max_seconds).min(u64::from(MAX_SHELL_SECONDS));
            session_token(session_id)?;
            add_session(gateway, identity, session_id, start_deadline, lifetime)?;
            Ok(true)
        }
        _ => Ok(false),
    }
}


/// Called for each order the gateway relays: the gateway is an untrusted relay and the agent verifies the signature, so a bogus entry gives nobody a shell.
pub fn gate_from_order(gateway: &Gateway, identity: &Identity, payload: &[u8]) {
    match decode_order(payload) {
        Ok(command) => match admit_command(gateway, identity, &command) {
            Ok(added) => {
                gateway.refusals.shell_gate_added.fetch_add(u64::from(added), Ordering::SeqCst);
            }
            Err(refusal) => {
                refusal_counter(&gateway.refusals, &refusal).fetch_add(1, Ordering::SeqCst);
                if is_cap_hit(&refusal) {
                    warn_cap_hit(&gateway.refusals, &identity.tenant, &refusal);
                }
                debug!(%refusal, "shell order added nothing to the gate");
            }
        },
        Err(_error) => {
            gateway.refusals.shell_gate_invalid.fetch_add(1, Ordering::SeqCst);
            debug!("order not decodable, nothing added to the shell gate");
        }
    }
}
