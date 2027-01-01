use crate::isolation_plan::{layer_from_key, layer_key};
use crate::isolation_types::{Action, Condition, ConditionValue, Direction, Field, FilterSpec, IsolationError, MatchType, ADDRESS_BYTES};
use crate::types::Guid;


/// The `FWPM_FILTER_FLAG_INDEXED` bit: the engine sets it itself on a filter it indexes (measured live: 0x41 for a port filter written as 0x1), so a read-back drops it.
pub const FILTER_FLAG_INDEXED: u32 = 0x40;


/// The `FWPM_FILTER_FLAG_DISABLED` bit.
pub const FILTER_FLAG_DISABLED: u32 = 0x20;


/// Filters read per `FwpmFilterEnum0` call.
pub const LISTING_PAGE: u32 = 256;


/// Sublayers read before the listing is refused.
pub const MAX_LISTED_SUBLAYERS: usize = 4_096;


/// Conditions read from one filter; more are reported by a marker condition that never equals a rendered one.
pub const MAX_WIRE_CONDITIONS: usize = 64;


/// Bytes read from one security descriptor value.
pub const MAX_WIRE_DESCRIPTOR_BYTES: usize = 1_024;


/// How long the engine lets a transaction wait for another one, in milliseconds.
pub const TRANSACTION_WAIT_MILLIS: u32 = 10_000;


pub const DATA_UINT8: i32 = 1;


pub const DATA_UINT16: i32 = 2;


pub const DATA_UINT32: i32 = 3;


pub const DATA_UINT64: i32 = 4;


pub const DATA_RANGE: i32 = 258;


pub const DATA_BYTE_ARRAY16: i32 = 11;


pub const DATA_SECURITY_DESCRIPTOR: i32 = 14;


pub const MATCH_EQUAL: i32 = 0;


pub const MATCH_RANGE: i32 = 5;


pub const MATCH_FLAGS_ALL_SET: i32 = 6;


pub const ACTION_BLOCK: u32 = 0x1001;


pub const ACTION_PERMIT: u32 = 0x1002;


pub const ACTION_CALLOUT_UNKNOWN: u32 = 0x4005;


pub const ACTION_CALLOUT_TERMINATING: u32 = 0x5003;


pub const ACTION_CALLOUT_INSPECTION: u32 = 0x6004;


pub const DIRECTION_OUTBOUND: u32 = 0;


pub const DIRECTION_INBOUND: u32 = 1;


pub const FWP_E_FILTER_NOT_FOUND: u32 = 0x8032_0003;


pub const FWP_E_PROVIDER_NOT_FOUND: u32 = 0x8032_0005;


pub const FWP_E_SUBLAYER_NOT_FOUND: u32 = 0x8032_0007;


pub const FWP_E_TIMEOUT: u32 = 0x8032_0012;


pub const RPC_S_UNKNOWN_IF: u32 = 1717;


pub const RPC_S_SERVER_UNAVAILABLE: u32 = 1722;


pub const EPT_S_NOT_REGISTERED: u32 = 1753;


pub const ERROR_SERVICE_NOT_ACTIVE: u32 = 1062;


const ENGINE_UNAVAILABLE_CODES: [u32; 4] = [RPC_S_UNKNOWN_IF, RPC_S_SERVER_UNAVAILABLE, EPT_S_NOT_REGISTERED, ERROR_SERVICE_NOT_ACTIVE];


pub const REMOTE_ADDRESS_KEY: Guid = 0xb235_ae9a_1d64_49b8_a44c_5ff3_d909_5045;


pub const REMOTE_PORT_KEY: Guid = 0xc35a_604d_d22b_4e1a_91b4_68f6_74ee_674b;


pub const LOCAL_PORT_KEY: Guid = 0x0c1b_a1af_5765_453f_af22_a8f7_91ac_775b;


pub const PROTOCOL_KEY: Guid = 0x3971_ef2b_623e_4f9a_8cb1_6e79_b806_b9a7;


pub const FLAGS_KEY: Guid = 0x632c_e23b_5167_435c_86d7_e903_684a_a80c;


pub const DIRECTION_KEY: Guid = 0x8784_c146_ca97_44d6_9fd1_19fb_1840_cbf7;


pub const ALE_USER_ID_KEY: Guid = 0xaf04_3a0a_b34d_4f86_979c_c903_71af_6e66;


const MARKER_MATCH: i32 = -1;


/// A condition value as the platform stores it: the data type is implied by the variant.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WireValue {
    Uint8(u8),
    Uint16(u16),
    Range(u16, u16),
    Uint32(u32),
    Array16([u8; ADDRESS_BYTES]),
    Blob(Vec<u8>),
    Unsupported(i32),
}


#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WireCondition {
    pub field: Guid,
    pub match_type: i32,
    pub value: WireValue,
}


/// A filter as the platform stores it, owned: `weight` is `None` unless it is a 64-bit value.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WireFilter {
    pub layer: Guid,
    pub sublayer: Guid,
    pub provider: Option<Guid>,
    pub action: u32,
    pub weight: Option<u64>,
    pub flags: u32,
    pub conditions: Vec<WireCondition>,
    pub declared_conditions: usize,
}


/// The condition key of a field.
pub fn field_key(field: Field) -> Guid {
    match field {
        Field::RemoteAddress => REMOTE_ADDRESS_KEY,
        Field::RemotePort => REMOTE_PORT_KEY,
        Field::LocalPort => LOCAL_PORT_KEY,
        Field::Protocol => PROTOCOL_KEY,
        Field::Flags => FLAGS_KEY,
        Field::Direction => DIRECTION_KEY,
        Field::AleUserId => ALE_USER_ID_KEY,
        Field::Other(key) => key,
    }
}


/// The field of a condition key; any other key keeps itself in `Other`.
pub fn field_from_key(key: Guid) -> Field {
    [
        Field::RemoteAddress,
        Field::RemotePort,
        Field::LocalPort,
        Field::Protocol,
        Field::Flags,
        Field::Direction,
        Field::AleUserId,
    ]
    .into_iter()
    .find(|field| field_key(*field) == key)
    .unwrap_or(Field::Other(key))
}


pub fn match_raw(match_type: MatchType) -> i32 {
    match match_type {
        MatchType::Equal => MATCH_EQUAL,
        MatchType::FlagsAllSet => MATCH_FLAGS_ALL_SET,
        MatchType::Range => MATCH_RANGE,
        MatchType::Other(raw) => raw,
    }
}


/// The match type of a raw value; every one isolation never renders keeps its number.
pub fn match_from_raw(raw: i32) -> MatchType {
    match raw {
        MATCH_EQUAL => MatchType::Equal,
        MATCH_FLAGS_ALL_SET => MatchType::FlagsAllSet,
        MATCH_RANGE => MatchType::Range,
        other => MatchType::Other(other),
    }
}


pub fn action_raw(action: Action) -> Option<u32> {
    match action {
        Action::Block => Some(ACTION_BLOCK),
        Action::Permit => Some(ACTION_PERMIT),
        Action::Callout | Action::Other => None,
    }
}


pub fn action_from_raw(raw: u32) -> Action {
    match raw {
        ACTION_BLOCK => Action::Block,
        ACTION_PERMIT => Action::Permit,
        ACTION_CALLOUT_UNKNOWN | ACTION_CALLOUT_TERMINATING | ACTION_CALLOUT_INSPECTION => Action::Callout,
        _other => Action::Other,
    }
}


/// The `FWP_BYTE_BLOB` size of a descriptor of `length` bytes: above `MAX_WIRE_DESCRIPTOR_BYTES` it is refused, never clamped.
pub fn blob_size(length: usize) -> Result<u32, IsolationError> {
    if length > MAX_WIRE_DESCRIPTOR_BYTES {
        Err(IsolationError::Unrenderable)
    } else {
        u32::try_from(length).map_err(|_error| IsolationError::Unrenderable)
    }
}


/// The `FWP_DATA_TYPE` of a value.
pub fn data_type(value: &WireValue) -> i32 {
    match value {
        WireValue::Uint8(_) => DATA_UINT8,
        WireValue::Uint16(_) => DATA_UINT16,
        WireValue::Range(_, _) => DATA_RANGE,
        WireValue::Uint32(_) => DATA_UINT32,
        WireValue::Array16(_) => DATA_BYTE_ARRAY16,
        WireValue::Blob(_) => DATA_SECURITY_DESCRIPTOR,
        WireValue::Unsupported(raw) => *raw,
    }
}


fn value_to_wire(value: &ConditionValue) -> Result<WireValue, IsolationError> {
    match value {
        ConditionValue::Uint8(number) => Ok(WireValue::Uint8(*number)),
        ConditionValue::Uint16(number) => Ok(WireValue::Uint16(*number)),
        ConditionValue::Range(low, high) => Ok(WireValue::Range(*low, *high)),
        ConditionValue::Uint32(number) | ConditionValue::Flags(number) => Ok(WireValue::Uint32(*number)),
        ConditionValue::Bytes16(bytes) => Ok(WireValue::Array16(*bytes)),
        ConditionValue::Direction(Direction::Outbound) => Ok(WireValue::Uint32(DIRECTION_OUTBOUND)),
        ConditionValue::Direction(Direction::Inbound) => Ok(WireValue::Uint32(DIRECTION_INBOUND)),
        ConditionValue::Descriptor(bytes) => Ok(WireValue::Blob(bytes.clone())),
        ConditionValue::Unsupported(_raw) => Err(IsolationError::Unrenderable),
    }
}


/// The typed value of a stored one: the field decides how a 32-bit or blob value reads; anything else keeps its raw type in `Unsupported`.
pub fn value_from_wire(field: Field, wire: WireValue) -> ConditionValue {
    match (field, wire) {
        (Field::Flags, WireValue::Uint32(number)) => ConditionValue::Flags(number),
        (Field::Direction, WireValue::Uint32(DIRECTION_OUTBOUND)) => ConditionValue::Direction(Direction::Outbound),
        (Field::Direction, WireValue::Uint32(DIRECTION_INBOUND)) => ConditionValue::Direction(Direction::Inbound),
        (Field::AleUserId, WireValue::Blob(bytes)) => ConditionValue::Descriptor(bytes),
        (Field::Flags | Field::Direction | Field::AleUserId, other) => ConditionValue::Unsupported(data_type(&other)),
        (_any, WireValue::Uint8(number)) => ConditionValue::Uint8(number),
        (_any, WireValue::Uint16(number)) => ConditionValue::Uint16(number),
        (_any, WireValue::Range(low, high)) => ConditionValue::Range(low, high),
        (_any, WireValue::Uint32(number)) => ConditionValue::Uint32(number),
        (_any, WireValue::Array16(bytes)) => ConditionValue::Bytes16(bytes),
        (_any, other) => ConditionValue::Unsupported(data_type(&other)),
    }
}


/// A stored range value: only two `FWP_UINT16` bounds read as a range; any other bound type (or a null range) is `Unsupported`, never a match.
pub fn range_value(low_type: i32, high_type: i32, low: u16, high: u16) -> WireValue {
    if low_type == DATA_UINT16 && high_type == DATA_UINT16 {
        WireValue::Range(low, high)
    } else {
        WireValue::Unsupported(DATA_RANGE)
    }
}


fn condition_to_wire(condition: &Condition) -> Result<WireCondition, IsolationError> {
    Ok(WireCondition {
        field: field_key(condition.field),
        match_type: match_raw(condition.match_type),
        value: value_to_wire(&condition.value)?,
    })
}


/// A filter of the plan as the platform stores it; anything isolation never renders is `Unrenderable`.
pub fn to_wire(spec: &FilterSpec) -> Result<WireFilter, IsolationError> {
    let action = action_raw(spec.action).ok_or(IsolationError::Unrenderable)?;
    let conditions = spec.conditions.iter().map(condition_to_wire).collect::<Result<Vec<_>, _>>()?;
    Ok(WireFilter {
        layer: layer_key(spec.layer),
        sublayer: spec.sublayer,
        provider: spec.provider,
        action,
        weight: Some(spec.weight),
        flags: spec.flags,
        declared_conditions: conditions.len(),
        conditions,
    })
}


fn condition_from_wire(wire: WireCondition) -> Condition {
    let field = field_from_key(wire.field);
    Condition {
        field,
        match_type: match_from_raw(wire.match_type),
        value: value_from_wire(field, wire.value),
    }
}


fn overflow_marker() -> Condition {
    Condition {
        field: Field::Other(0),
        match_type: MatchType::Other(MARKER_MATCH),
        value: ConditionValue::Unsupported(MARKER_MATCH),
    }
}


/// A stored filter reduced to what is compared. A weight that is not a 64-bit value, and conditions beyond those read, give values no rendered filter has.
pub fn from_wire(wire: WireFilter) -> FilterSpec {
    let missing = wire.declared_conditions > wire.conditions.len();
    let conditions = wire
        .conditions
        .into_iter()
        .map(condition_from_wire)
        .chain(missing.then(overflow_marker))
        .collect();
    FilterSpec {
        layer: layer_from_key(wire.layer),
        sublayer: wire.sublayer,
        provider: wire.provider,
        action: action_from_raw(wire.action),
        weight: wire.weight.unwrap_or(u64::MAX),
        flags: wire.flags & !FILTER_FLAG_INDEXED,
        conditions,
    }
}


/// The error of a failed platform call: a stopped engine and a transaction timeout are named, anything else keeps the operation and the code.
pub fn windows_failure(operation: &'static str, code: u32) -> IsolationError {
    if ENGINE_UNAVAILABLE_CODES.contains(&code) {
        IsolationError::EngineUnavailable { code }
    } else if code == FWP_E_TIMEOUT {
        IsolationError::Timeout { operation }
    } else {
        IsolationError::Windows { operation, code }
    }
}
