//! The `Isolate` order: the plan is the session's own endpoints, every check runs before any filter, the read-back decides the audit words.

use crate::types::{IsolateWithFn, ListingFn, RangeReadFn, ReleaseFn, Settled};
use agent_channel::agent_app::AgentFile;
use agent_channel::blocking::start_on_thread;
use agent_channel::error::BlockingError;
use agent_channel::relay::endpoint_addresses;
use agent_channel::spool_dirs::spool_entry_paths;
use agent_channel::types::{EntriesJudge, SpawnFn};
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use sys_windows::isolation_plan::render_plan;
use sys_windows::isolation_types::{
    Action, ConditionValue, Field, FilterSpec, Finding, IsolationError, IsolationPlan, IsolationStatus, Layer, ListedStatus, MatchType, PortRange,
    PortRanges, RangeCheck, Verdict,
};
use sys_windows::range_workers::claim_worker;
use sys_windows::types::RangeWorkers;
use tracing::{debug, error, warn};


pub const REASON_PLAN_REFUSED: &str = "plan_refused";


pub const REASON_WFP_UNAVAILABLE: &str = "wfp_unavailable";


pub const REASON_MISMATCH: &str = "mismatch";


pub const REASON_FAILED: &str = "failed";


pub const REASON_RANGE_UNAVAILABLE: &str = "range_unavailable";


pub const REASON_WORKER_UNAVAILABLE: &str = "worker_unavailable";


pub const REASON_WORKER_LOST: &str = "worker_lost";


/// The `last_isolate` reason of an order that never ran because its `.started` record could not be written.
pub const REASON_AUDIT_UNAVAILABLE: &str = "audit_unavailable";


/// The thread name of the filters' apply.
pub const APPLY_THREAD: &str = "isolate-apply";


/// The thread name of one CollectStatus isolation read.
pub const READ_THREAD: &str = "isolation-read";


/// Abandoned dynamic range reads allowed at once for the Isolate order.
pub const MAX_RANGE_WORKERS: usize = 2;


/// Abandoned CollectStatus isolation reads allowed at once.
pub const MAX_STATUS_READS: usize = 2;


/// The deadline of one CollectStatus isolation read; the WFP and WMI calls cannot be cancelled, a cut read is abandoned.
pub const ISOLATION_READ_SECONDS: u64 = 20;


pub const READ_PLAN_REFUSED: &str = "plan_refused";


pub const READ_WFP_UNAVAILABLE: &str = "wfp_unavailable";


pub const READ_FAILED: &str = "failed";


pub const READ_TIMEOUT: &str = "timeout";


pub const READ_BUSY: &str = "busy";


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
    pub isolate: IsolateWithFn,
    pub listing: ListingFn,
    pub range: RangeReadFn,
    pub workers: RangeWorkers,
    pub reads: RangeWorkers,
    pub read_timeout: Duration,
    pub spawn: SpawnFn,
}


/// The two calls, in order, and whether the second ran.
pub struct Applied {
    pub applied: Result<(), IsolationError>,
    pub read: Option<Result<IsolationStatus, IsolationError>>,
}


#[cfg(windows)]
pub const ISOLATE_FN: IsolateWithFn = sys_windows::isolation_native::isolate_with;


#[cfg(windows)]
pub const RELEASE_FN: ReleaseFn = sys_windows::isolation_native::release;


#[cfg(windows)]
pub const LISTING_FN: ListingFn = sys_windows::isolation_native::isolation_listing;


/// The machine's dynamic range under the capped, bounded read of sys-windows.
#[cfg(windows)]
pub fn read_range(workers: &RangeWorkers) -> Result<PortRanges, IsolationError> {
    sys_windows::port_range_native::read_port_ranges_capped(sys_windows::range_workers::PORT_RANGE_DEADLINE, workers)
}


#[cfg(windows)]
pub const RANGE_FN: RangeReadFn = read_range;


/// Off Windows there is no filtering engine: every call answers `EngineUnavailable`.
#[cfg(not(windows))]
pub fn engine_missing_isolate(_plan: &IsolationPlan, _ranges: &PortRanges) -> Result<(), IsolationError> {
    Err(IsolationError::EngineUnavailable { code: 0 })
}


#[cfg(not(windows))]
pub fn engine_missing_release() -> Result<sys_windows::isolation_types::ReleaseOutcome, IsolationError> {
    Err(IsolationError::EngineUnavailable { code: 0 })
}


#[cfg(not(windows))]
pub const RELEASE_FN: ReleaseFn = engine_missing_release;


#[cfg(not(windows))]
pub fn engine_missing_listing(_plan: &IsolationPlan, _ranges: Option<&PortRanges>) -> Result<ListedStatus, IsolationError> {
    Err(IsolationError::EngineUnavailable { code: 0 })
}


#[cfg(not(windows))]
pub fn engine_missing_range(_workers: &RangeWorkers) -> Result<PortRanges, IsolationError> {
    Err(IsolationError::EngineUnavailable { code: 0 })
}


#[cfg(not(windows))]
pub const ISOLATE_FN: IsolateWithFn = engine_missing_isolate;


#[cfg(not(windows))]
pub const LISTING_FN: ListingFn = engine_missing_listing;


#[cfg(not(windows))]
pub const RANGE_FN: RangeReadFn = engine_missing_range;


/// The fixed reason of a failed call, never the error text.
pub fn reason_of(error: &IsolationError) -> &'static str {
    match error {
        IsolationError::EmptyPlan | IsolationError::TooManyEndpoints { .. } | IsolationError::Endpoint { .. } => REASON_PLAN_REFUSED,
        IsolationError::EngineUnavailable { .. } => REASON_WFP_UNAVAILABLE,
        IsolationError::PortRange(_) => REASON_RANGE_UNAVAILABLE,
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


/// Reads the range once, applies the plan with it, then reads it back with the same range unless nothing can have been applied (no range, a refused plan, a stopped engine).
pub fn apply(calls: (IsolateWithFn, ListingFn, RangeReadFn), workers: &RangeWorkers, plan: &IsolationPlan) -> Applied {
    let (isolate, listing, range) = calls;
    match range(workers) {
        Err(failure) => Applied {
            applied: Err(failure),
            read: None,
        },
        Ok(ranges) => {
            let applied = isolate(plan, &ranges);
            let touched = applied
                .as_ref()
                .err()
                .map(reason_of)
                .is_none_or(|reason| reason == REASON_MISMATCH || reason == REASON_FAILED);
            Applied {
                read: touched.then(|| listing(plan, Some(&ranges)).map(|listed| listed.status)),
                applied,
            }
        }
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


/// The settled outcome of a thread that never started (no filter was touched, an earlier isolation may stand) or was lost (the filters are unknown).
pub fn blocked_settled(failure: &BlockingError) -> Settled {
    match failure {
        BlockingError::Unavailable { .. } => (Err(REASON_WORKER_UNAVAILABLE), None),
        BlockingError::Lost => (Err(REASON_WORKER_LOST), Some(FILTERS_UNKNOWN)),
    }
}


/// Waits for a thread that was started, or passes on the refusal to start it.
pub async fn joined<Output>(started: Result<impl Future<Output = Result<Output, BlockingError>>, BlockingError>) -> Result<Output, BlockingError> {
    match started {
        Ok(future) => future.await,
        Err(failure) => Err(failure),
    }
}


/// Applies the plan on a named thread; a thread that cannot start or is lost is a fixed reason, never a panic.
pub async fn apply_order(env: &IsolationEnv, plan: IsolationPlan) -> Settled {
    let calls = (env.isolate, env.listing, env.range);
    let workers = env.workers.clone();
    let started = start_on_thread(env.spawn, APPLY_THREAD, move || settle_applied(apply(calls, &workers, &plan)));
    joined(started).await.unwrap_or_else(|failure| {
        error!(%failure, "the isolation did not finish");
        blocked_settled(&failure)
    })
}


/// Runs one `Isolate` order: the checks, then the WFP calls on their own thread.
pub async fn isolate_order(env: &IsolationEnv) -> Settled {
    match prepare(env) {
        Err(reason) => (Err(reason), None),
        Ok(plan) => apply_order(env, plan).await,
    }
}


/// The fixed read word of a failed listing, never the error text.
pub fn read_word(error: &IsolationError) -> &'static str {
    match reason_of(error) {
        REASON_PLAN_REFUSED => READ_PLAN_REFUSED,
        REASON_WFP_UNAVAILABLE => READ_WFP_UNAVAILABLE,
        _ => READ_FAILED,
    }
}


/// The range word of a listing.
pub fn range_word(range: RangeCheck) -> &'static str {
    match range {
        RangeCheck::Checked => "checked",
        RangeCheck::Unverified => "unverified",
    }
}


/// The plan from the agent file, the range through the capped read (any failure lists without it), then one listing.
pub fn read_listing(agent: &AgentFile, calls: (ListingFn, RangeReadFn), workers: &RangeWorkers) -> Result<ListedStatus, &'static str> {
    let endpoints = endpoint_addresses(agent).map_err(|failure| {
        warn!(%failure, "the status read refused the agent file endpoints");
        READ_PLAN_REFUSED
    })?;
    let plan = IsolationPlan { endpoints };
    let (listing, range) = calls;
    let ranges = range(workers)
        .inspect_err(|_failure| debug!("the port range read failed, listing without it"))
        .ok();
    listing(&plan, ranges.as_ref()).map_err(|failure| read_word(&failure))
}


/// The isolation part of the status line: fixed words and counts only.
pub fn head_text(answer: &Result<ListedStatus, &'static str>) -> String {
    match answer {
        Ok(listed) => format!(
            "isolation={} range={} read=ok {}",
            state_word(&listed.status),
            range_word(listed.range),
            counts_text(&listed.status)
        ),
        Err(word) => format!("isolation={STATE_UNKNOWN} range=none read={word}"),
    }
}


/// One isolation read under the second cap and its own deadline: at the cap nothing starts (`busy`), a cut read is abandoned and keeps its slot until it ends.
pub async fn isolation_read(env: &IsolationEnv) -> Result<ListedStatus, &'static str> {
    match claim_worker(&env.reads) {
        None => Err(READ_BUSY),
        Some(claim) => {
            let (agent, workers, calls) = (env.agent.clone(), env.workers.clone(), (env.listing, env.range));
            let started = start_on_thread(env.spawn, READ_THREAD, move || {
                let answer = read_listing(&agent, calls, &workers);
                drop(claim);
                let word = answer.as_ref().err().copied().unwrap_or("ok");
                debug!(read = word, "isolation status read finished");
                answer
            });
            match tokio::time::timeout(env.read_timeout, joined(started)).await {
                Ok(Ok(done)) => done,
                Ok(Err(failure)) => {
                    error!(%failure, "the isolation status read did not finish");
                    Err(READ_FAILED)
                }
                Err(_elapsed) => Err(READ_TIMEOUT),
            }
        }
    }
}


/// The isolation part of the status line from one capped read.
pub async fn isolation_head(env: &IsolationEnv) -> String {
    head_text(&isolation_read(env).await)
}
