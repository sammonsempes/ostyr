use crate::types::Guid;
use std::net::SocketAddr;
use thiserror::Error;


/// The size of an IPv6 address, the `FWP_BYTE_ARRAY16_TYPE` payload.
pub const ADDRESS_BYTES: usize = 16;


/// The endpoints (the agent's own channel) that stay reachable while the device is isolated.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IsolationPlan {
    pub endpoints: Vec<SocketAddr>,
}


/// Why one plan endpoint is refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PlanFault {
    ZeroPort,
    Unspecified,
    Loopback,
    Multicast,
    Broadcast,
    Embedded,
    LinkLocal,
    Scoped,
    Duplicate,
}


/// The dynamic local port range of a family, both ends included.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PortRange {
    pub low: u16,
    pub high: u16,
}


/// The dynamic TCP port range per family: what the agent's own connect can bind to.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PortRanges {
    pub v4: PortRange,
    pub v6: PortRange,
}


/// Why the dynamic port range could not be used; never carries what the platform answered.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PortRangeFault {
    Unreadable,
    Timeout,
    NoRows,
    Disagree,
    Invalid,
    Busy,
}


/// How the listed filters differ from the rendered plan: counts only, never filter content.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MismatchReason {
    ListingTooLarge { count: usize, max: usize },
    Differs { missing: usize, extra: usize },
    PortRangeChanged,
}


/// A provider or sublayer that is absent or whose fields differ from what isolation creates.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ObjectFault {
    ProviderMissing,
    SublayerMissing,
    ProviderNotPersistent,
    ProviderDisabled,
    ProviderService,
    SublayerNotPersistent,
    SublayerWeight(u16),
    SublayerProvider,
}


#[derive(Debug, Error)]
pub enum IsolationError {
    #[error("the dynamic port range is unusable: {0:?}")]
    PortRange(PortRangeFault),
    #[error("the isolation plan has no endpoint")]
    EmptyPlan,
    #[error("the isolation plan has {count} endpoints, at most {max}")]
    TooManyEndpoints { count: usize, max: usize },
    #[error("isolation endpoint {index} refused: {fault:?}")]
    Endpoint { index: usize, fault: PlanFault },
    #[error("the installed filters differ from the plan: {0:?}")]
    Mismatch(MismatchReason),
    #[error("an existing provider or sublayer differs: {0:?}")]
    Object(ObjectFault),
    #[error("the filtering engine is not running (code {code:#x})")]
    EngineUnavailable { code: u32 },
    #[error("the filtering engine did not answer in time during {operation}")]
    Timeout { operation: &'static str },
    #[error("{operation} failed with code {code:#x}")]
    Windows { operation: &'static str, code: u32 },
    #[error("the filtering engine returned an unreadable {what}")]
    Unreadable { what: &'static str },
    #[error("a filter holds a field, match type or value that isolation never renders")]
    Unrenderable,
}


/// What a release found: something to remove, or nothing of Ostyr's at all.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReleaseOutcome {
    Released,
    Absent,
}


/// A WFP filtering layer; `Other` is any layer the platform lists that isolation does not use.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum Layer {
    ConnectV4,
    ConnectV6,
    RecvAcceptV4,
    RecvAcceptV6,
    ForwardV4,
    ForwardV6,
    InboundTransportV4,
    InboundTransportV6,
    Other(Guid),
}


#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum Action {
    Block,
    Permit,
    Callout,
    Other,
}


#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum Field {
    RemoteAddress,
    RemotePort,
    LocalPort,
    Protocol,
    Flags,
    Direction,
    AleUserId,
    Other(Guid),
}


#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum MatchType {
    Equal,
    FlagsAllSet,
    Range,
    Other(i32),
}


#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum Direction {
    Outbound,
    Inbound,
}


/// A condition value with the WFP data type it is encoded as: `FWP_UINT8`, `FWP_UINT16`, `FWP_UINT32`, `FWP_BYTE_ARRAY16_TYPE`, a descriptor.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum ConditionValue {
    Uint8(u8),
    Uint16(u16),
    Range(u16, u16),
    Uint32(u32),
    Bytes16([u8; ADDRESS_BYTES]),
    Flags(u32),
    Direction(Direction),
    Descriptor(Vec<u8>),
    Unsupported(i32),
}


#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Condition {
    pub field: Field,
    pub match_type: MatchType,
    pub value: ConditionValue,
}


/// One filter reduced to what is compared: everything except its name and runtime ids.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct FilterSpec {
    pub layer: Layer,
    pub sublayer: Guid,
    pub provider: Option<Guid>,
    pub action: Action,
    pub weight: u64,
    pub flags: u32,
    pub conditions: Vec<Condition>,
}


#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProviderInfo {
    pub key: Guid,
    pub persistent: bool,
    pub flags: u32,
    pub has_service_name: bool,
}


#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SubLayerInfo {
    pub key: Guid,
    pub provider: Option<Guid>,
    pub weight: u16,
    pub persistent: bool,
}


/// What the status reports about the isolation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Verdict {
    Absent,
    Isolated,
    Mismatch(MismatchReason),
    Object(ObjectFault),
}


/// Something outside Ostyr's objects that can out-rank or bypass the block.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Finding {
    ForeignTopSublayer { key: Guid },
    HardPermit { layer: Layer, sublayer: Guid },
    CalloutFilter { layer: Layer, sublayer: Guid },
}


#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IsolationStatus {
    pub verdict: Verdict,
    pub findings: Vec<Finding>,
}


/// Whether the dynamic port range was read for a status: `Unverified` means the installed range was judged without reading the machine's.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RangeCheck {
    Checked,
    Unverified,
}


/// A status and how its port range was judged.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ListedStatus {
    pub status: IsolationStatus,
    pub range: RangeCheck,
}
