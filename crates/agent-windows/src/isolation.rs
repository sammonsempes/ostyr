//! The `Isolate` order: the plan is the session's own endpoints, every check runs before any filter, the read-back decides the audit words.

use crate::types::{IsolateFn, IsolationStatusFn, Settled};
use agent_channel::agent_app::AgentFile;
use agent_channel::relay::endpoint_addresses;
use agent_channel::spool_dirs::spool_entry_paths;
use agent_channel::types::EntriesJudge;
use std::net::{IpAddr, SocketAddr};
use sys_windows::isolation_plan::render_plan;
use sys_windows::isolation_types::{
    Action, ConditionValue, Field, FilterSpec, Finding, IsolationError, IsolationPlan, IsolationStatus, Layer, MatchType, PortRange, PortRanges,
    Verdict,
};
use tracing::{error, warn};


pub const REASON_PLAN_REFUSED: &str = "plan_refused";


pub const REASON_WFP_UNAVAILABLE: &str = "wfp_unavailable";


pub const REASON_MISMATCH: &str = "mismatch";


pub const REASON_FAILED: &str = "failed";


pub const REASON_ENDPOINT_NOT_LISTED: &str = "channel_endpoint_not_listed";


pub const REASON_STATE_ABSENT: &str = "verifier_state_absent";


pub const REASON_STATE_REFUSED: &str = "verifier_state_refused";


pub const FILTERS_APPLIED: &str = "filters_applied";


pub const FILTERS_ABSENT: &str = "filters_absent";


pub const FILTERS_UNKNOWN: &str = "filters_unknown";


pub const STATE_ACTIVE: &str = "active";


pub const STATE_ACTIVE_OVERRIDABLE: &str = "active_overridable";


pub const STATE_ABSENT: &str = "absent";


pub const STATE_MISMATCH: &str = "mismatch";


pub const STATE_UNKNOWN: &str = "unknown";


/// The default dynamic local port range: the listing check compares addresses and ports only, so any valid range serves.
pub const CHECK_PORT_LOW: u16 = 49_152;


pub const CHECK_PORT_HIGH: u16 = 65_535;


/// What the `Isolate` order needs: the agent file the session runs on, the addresses the running channel uses, the judge and the two WFP calls.
pub struct IsolationEnv {
    pub agent: AgentFile,
    pub channel: Vec<SocketAddr>,
    pub judge: EntriesJudge,
    pub isolate: IsolateFn,
    pub status: IsolationStatusFn,
}


/// The two calls, in order, and whether the second ran.
pub struct Applied {
    pub applied: Result<(), IsolationError>,
    pub read: Option<Result<IsolationStatus, IsolationError>>,
}


#[cfg(windows)]
pub const ISOLATE_FN: IsolateFn = sys_windows::isolation_native::isolate;


#[cfg(windows)]
pub const ISOLATION_STATUS_FN: IsolationStatusFn = sys_windows::isolation_native::isolation_status_of;


/// Off Windows there is no filtering engine: both calls answer `EngineUnavailable`.
#[cfg(not(windows))]
pub fn engine_missing_isolate(_plan: &IsolationPlan) -> Result<(), IsolationError> {
    Err(IsolationError::EngineUnavailable { code: 0 })
}


#[cfg(not(windows))]
pub fn engine_missing_status(_plan: &IsolationPlan) -> Result<IsolationStatus, IsolationError> {
    Err(IsolationError::EngineUnavailable { code: 0 })
}


#[cfg(not(windows))]
pub const ISOLATE_FN: IsolateFn = engine_missing_isolate;


#[cfg(not(windows))]
pub const ISOLATION_STATUS_FN: IsolationStatusFn = engine_missing_status;


/// The fixed reason of a failed call, never the error text.
pub fn reason_of(error: &IsolationError) -> &'static str {
    match error {
        IsolationError::EmptyPlan | IsolationError::TooManyEndpoints { .. } | IsolationError::Endpoint { .. } => REASON_PLAN_REFUSED,
        IsolationError::EngineUnavailable { .. } => REASON_WFP_UNAVAILABLE,
        IsolationError::Mismatch(_) => REASON_MISMATCH,
        _ => REASON_FAILED,
    }
}


fn address_value(address: &SocketAddr) -> ConditionValue {
    match address.ip() {
        IpAddr::V4(v4) => ConditionValue::Uint32(u32::from(v4)),
        IpAddr::V6(v6) => ConditionValue::Bytes16(v6.octets()),
    }
}


fn names(spec: &FilterSpec, field: Field, value: &ConditionValue) -> bool {
    spec.conditions
        .iter()
        .any(|condition| condition.field == field && condition.match_type == MatchType::Equal && condition.value == *value)
}


/// True when a permit of `layer` names the address and the port.
pub fn permits(specs: &[FilterSpec], layer: Layer, address: &SocketAddr) -> bool {
    specs.iter().any(|spec| {
        spec.layer == layer
            && spec.action == Action::Permit
            && names(spec, Field::RemoteAddress, &address_value(address))
            && names(spec, Field::RemotePort, &ConditionValue::Uint16(address.port()))
    })
}


/// True when every address the channel uses has its connect permit and its inbound transport permit in the rendered plan; an empty channel is never listed.
pub fn channel_listed(channel: &[SocketAddr], specs: &[FilterSpec]) -> bool {
    !channel.is_empty()
        && channel.iter().all(|address| {
            let (connect, inbound) = if address.is_ipv4() {
                (Layer::ConnectV4, Layer::InboundTransportV4)
            } else {
                (Layer::ConnectV6, Layer::InboundTransportV6)
            };
            permits(specs, connect, address) && permits(specs, inbound, address)
        })
}


/// The verifier's state file must exist and every fixed entry of the spool directories must pass the judge: a deleted state would let an old Isolate replay.
pub fn state_check(env: &IsolationEnv) -> Result<(), &'static str> {
    match std::fs::symlink_metadata(&env.agent.state_file) {
        Ok(_) => (env.judge)(&spool_entry_paths(&env.agent)).map_err(|failure| {
            warn!(%failure, "isolate refused, an entry of the spool directories is refused");
            REASON_STATE_REFUSED
        }),
        Err(failure) if failure.kind() == std::io::ErrorKind::NotFound => Err(REASON_STATE_ABSENT),
        Err(failure) => {
            warn!(%failure, "isolate refused, the verifier state cannot be read");
            Err(REASON_STATE_REFUSED)
        }
    }
}


/// The plan and every check that runs before a WFP call: state, endpoints, the channel listed in the rendered plan.
pub fn prepare(env: &IsolationEnv) -> Result<IsolationPlan, &'static str> {
    state_check(env)?;
    let endpoints = endpoint_addresses(&env.agent).map_err(|failure| {
        warn!(%failure, "isolate refused, the agent file endpoints are refused");
        REASON_PLAN_REFUSED
    })?;
    let plan = IsolationPlan { endpoints };
    let range = PortRange {
        low: CHECK_PORT_LOW,
        high: CHECK_PORT_HIGH,
    };
    let specs = render_plan(&plan, &PortRanges { v4: range, v6: range }).map_err(|failure| reason_of(&failure))?;
    if channel_listed(&env.channel, &specs) {
        Ok(plan)
    } else {
        Err(REASON_ENDPOINT_NOT_LISTED)
    }
}


/// Applies the plan, then reads it back once unless nothing can have been applied (a refused plan, a stopped engine).
pub fn apply(isolate: IsolateFn, status: IsolationStatusFn, plan: &IsolationPlan) -> Applied {
    let applied = isolate(plan);
    let touched = applied
        .as_ref()
        .err()
        .map(reason_of)
        .is_none_or(|reason| reason == REASON_MISMATCH || reason == REASON_FAILED);
    Applied {
        read: touched.then(|| status(plan)),
        applied,
    }
}


/// The state word of a read-back.
pub fn state_word(status: &IsolationStatus) -> &'static str {
    match (&status.verdict, status.findings.is_empty()) {
        (Verdict::Isolated, true) => STATE_ACTIVE,
        (Verdict::Isolated, false) => STATE_ACTIVE_OVERRIDABLE,
        (Verdict::Absent, _) => STATE_ABSENT,
        (Verdict::Mismatch(_), _) => STATE_MISMATCH,
        (Verdict::Object(_), _) => STATE_UNKNOWN,
    }
}


/// What the read-back says about our filters: some there, none there, or not known.
pub fn filters_word(read: &Result<IsolationStatus, IsolationError>) -> &'static str {
    match read {
        Ok(status) => match status.verdict {
            Verdict::Isolated | Verdict::Mismatch(_) => FILTERS_APPLIED,
            Verdict::Absent => FILTERS_ABSENT,
            Verdict::Object(_) => FILTERS_UNKNOWN,
        },
        Err(_) => FILTERS_UNKNOWN,
    }
}


/// Fixed counts of the findings, never a foreign name, key or description.
pub fn counts_text(status: &IsolationStatus) -> String {
    let count = |wanted: fn(&Finding) -> bool| status.findings.iter().filter(|finding| wanted(finding)).count();
    let sublayers = count(|finding| matches!(finding, Finding::ForeignTopSublayer { .. }));
    let permits = count(|finding| matches!(finding, Finding::HardPermit { .. }));
    let callouts = count(|finding| matches!(finding, Finding::CalloutFilter { .. }));
    format!("foreign_sublayers={sublayers} hard_permits={permits} callouts={callouts}")
}


/// The order's result from the two calls: ok only when the read-back says the filters are active; any other answer is `mismatch` with the filters left in place.
pub fn settle_applied(done: Applied) -> Settled {
    match (done.applied, done.read) {
        (Ok(()), Some(Ok(status))) if matches!(state_word(&status), STATE_ACTIVE | STATE_ACTIVE_OVERRIDABLE) => (
            Ok(format!("isolated isolation={} {}", state_word(&status), counts_text(&status))),
            Some(FILTERS_APPLIED),
        ),
        (Ok(()), Some(read)) => (Err(REASON_MISMATCH), Some(filters_word(&read))),
        (Ok(()), None) => (Err(REASON_MISMATCH), Some(FILTERS_UNKNOWN)),
        (Err(failure), read) => (Err(reason_of(&failure)), read.as_ref().map(filters_word)),
    }
}


/// Runs one `Isolate` order: the checks, then the WFP calls on the blocking pool.
pub async fn isolate_order(env: &IsolationEnv) -> Settled {
    match prepare(env) {
        Err(reason) => (Err(reason), None),
        Ok(plan) => {
            let (isolate, status) = (env.isolate, env.status);
            tokio::task::spawn_blocking(move || settle_applied(apply(isolate, status, &plan)))
                .await
                .unwrap_or_else(|failure| {
                    error!(%failure, "the isolation did not finish");
                    (Err(REASON_FAILED), Some(FILTERS_UNKNOWN))
                })
        }
    }
}
