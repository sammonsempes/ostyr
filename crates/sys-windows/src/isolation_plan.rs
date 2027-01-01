use crate::isolation_types::{
    Action, Condition, ConditionValue, Field, FilterSpec, IsolationError, IsolationPlan, Layer, MatchType, PlanFault, PortRange, PortRanges,
};
use crate::types::Guid;
use std::net::{IpAddr, SocketAddr};


pub const PROVIDER_KEY: Guid = 0xa7fd_e958_1202_4c8d_b72b_3286_c0c1_c1ab;


pub const SUBLAYER_KEY: Guid = 0xbe21_7ef3_465e_412b_ae89_011a_77e2_d131;


pub const SUBLAYER_WEIGHT: u16 = 0xFFFF;


pub const MAX_ISOLATION_ENDPOINTS: usize = 5;


pub const MAX_LISTED_FILTERS: usize = 65_536;


pub const BLOCK_WEIGHT: u64 = 0;


pub const PERMIT_WEIGHT: u64 = 0x100;


pub const FILTER_FLAG_PERSISTENT: u32 = 0x1;


pub const FILTER_FLAG_CLEAR_ACTION_RIGHT: u32 = 0x8;


pub const PROVIDER_FLAG_DISABLED: u32 = 0x10;


pub const CONDITION_FLAG_IS_LOOPBACK: u32 = 0x1;


pub const PROTOCOL_ICMP: u8 = 1;


pub const PROTOCOL_TCP: u8 = 6;


pub const PROTOCOL_UDP: u8 = 17;


pub const PROTOCOL_ICMPV6: u8 = 58;


pub const ICMPV6_PACKET_TOO_BIG: u16 = 2;


pub const ICMPV6_MLD_QUERY: u16 = 130;


pub const ICMPV6_ROUTER_SOLICITATION: u16 = 133;


pub const ICMPV6_ROUTER_ADVERTISEMENT: u16 = 134;


pub const ICMPV6_NEIGHBOUR_SOLICITATION: u16 = 135;


pub const ICMPV6_NEIGHBOUR_ADVERTISEMENT: u16 = 136;


pub const ICMPV4_DESTINATION_UNREACHABLE: u16 = 3;


pub const ICMPV4_FRAGMENTATION_NEEDED: u16 = 4;


pub const DHCPV4_CLIENT_PORT: u16 = 68;


pub const DHCPV4_SERVER_PORT: u16 = 67;


pub const DHCPV6_CLIENT_PORT: u16 = 546;


pub const DHCPV6_SERVER_PORT: u16 = 547;


pub const ACCESS_MATCH_FILTER: u32 = 0x1;


pub const SERVICE_SID_AUTHORITY: u32 = 80;


pub const DHCP_SERVICE_SID_PARTS: [u32; 5] = [2_940_520_708, 3_855_866_260, 481_812_779, 327_648_279, 1_710_889_582];


const SID_REVISION: u8 = 1;


const SID_AUTHORITY_NT: u8 = 5;


const SID_SUBAUTHORITY_COUNT: u8 = 6;


const ACL_REVISION: u8 = 2;


const DESCRIPTOR_REVISION: u8 = 1;


const CONTROL_DACL_PRESENT_SELF_RELATIVE: u16 = 0x8004;


const DESCRIPTOR_HEADER_BYTES: u32 = 20;


const SID_BYTES: u16 = 32;


const ACE_HEADER_BYTES: u16 = 8;


const ACL_HEADER_BYTES: u16 = 8;


const ACE_BYTES: u16 = ACE_HEADER_BYTES + SID_BYTES;


const ACL_BYTES: u16 = ACL_HEADER_BYTES + ACE_BYTES;


const LAYER_CONNECT_V4: Guid = 0xc38d_57d1_05a7_4c33_904f_7fbc_eee6_0e82;


const LAYER_CONNECT_V6: Guid = 0x4a72_393b_319f_44bc_84c3_ba54_dcb3_b6b4;


const LAYER_RECV_ACCEPT_V4: Guid = 0xe1cd_9fe7_f4b5_4273_96c0_592e_487b_8650;


const LAYER_RECV_ACCEPT_V6: Guid = 0xa3b4_2c97_9f04_4672_b87e_cee9_c483_257f;


const LAYER_FORWARD_V4: Guid = 0xa82a_cc24_4ee1_4ee1_b465_fd1d_25cb_10a4;


const LAYER_FORWARD_V6: Guid = 0x7b96_4818_19c7_493a_b71f_832c_3684_d28c;


const LAYER_INBOUND_TRANSPORT_V4: Guid = 0x5926_dfc8_e3cf_4426_a283_dc39_3f5d_0f9d;


const LAYER_INBOUND_TRANSPORT_V6: Guid = 0x634a_869f_fc23_4b90_b0c1_bf62_0a36_ae6f;


const ALE_LAYERS: [Layer; 4] = [Layer::ConnectV4, Layer::ConnectV6, Layer::RecvAcceptV4, Layer::RecvAcceptV6];


const FORWARD_LAYERS: [Layer; 2] = [Layer::ForwardV4, Layer::ForwardV6];


const TRANSPORT_LAYERS: [Layer; 2] = [Layer::InboundTransportV4, Layer::InboundTransportV6];


const ND_CONNECT_TYPES: [u16; 3] = [ICMPV6_ROUTER_SOLICITATION, ICMPV6_NEIGHBOUR_SOLICITATION, ICMPV6_NEIGHBOUR_ADVERTISEMENT];


const ND_ACCEPT_TYPES: [u16; 3] = [ICMPV6_ROUTER_ADVERTISEMENT, ICMPV6_NEIGHBOUR_SOLICITATION, ICMPV6_NEIGHBOUR_ADVERTISEMENT];


const MAPPED_SEGMENT: u16 = 0xffff;


const NAT64_FIRST: u16 = 0x64;


const NAT64_SECOND: u16 = 0xff9b;


const SIX_TO_FOUR: u16 = 0x2002;


const TEREDO_FIRST: u16 = 0x2001;


const EMBEDDING_PREFIXES: [&[u16]; 7] = [
    &[0, 0, 0, 0, 0, 0],
    &[0, 0, 0, 0, 0, MAPPED_SEGMENT],
    &[0, 0, 0, 0, MAPPED_SEGMENT, 0],
    &[NAT64_FIRST, NAT64_SECOND, 0, 0, 0, 0],
    &[NAT64_FIRST, NAT64_SECOND, 1],
    &[SIX_TO_FOUR],
    &[TEREDO_FIRST, 0],
];


/// The GUID of a layer; `Other` keeps its own.
pub fn layer_key(layer: Layer) -> Guid {
    match layer {
        Layer::ConnectV4 => LAYER_CONNECT_V4,
        Layer::ConnectV6 => LAYER_CONNECT_V6,
        Layer::RecvAcceptV4 => LAYER_RECV_ACCEPT_V4,
        Layer::RecvAcceptV6 => LAYER_RECV_ACCEPT_V6,
        Layer::ForwardV4 => LAYER_FORWARD_V4,
        Layer::ForwardV6 => LAYER_FORWARD_V6,
        Layer::InboundTransportV4 => LAYER_INBOUND_TRANSPORT_V4,
        Layer::InboundTransportV6 => LAYER_INBOUND_TRANSPORT_V6,
        Layer::Other(key) => key,
    }
}


/// The layer of a GUID: one of the eight isolation layers or `Other`.
pub fn layer_from_key(key: Guid) -> Layer {
    [
        Layer::ConnectV4,
        Layer::ConnectV6,
        Layer::RecvAcceptV4,
        Layer::RecvAcceptV6,
        Layer::ForwardV4,
        Layer::ForwardV6,
        Layer::InboundTransportV4,
        Layer::InboundTransportV6,
    ]
    .into_iter()
    .find(|layer| layer_key(*layer) == key)
    .unwrap_or(Layer::Other(key))
}


/// True for an IPv6 address in an IPv4-embedding or translation range (`::` and `::1` excepted).
pub fn ipv4_embedding(address: &IpAddr) -> bool {
    match address {
        IpAddr::V4(_) => false,
        IpAddr::V6(v6) => {
            let segments = v6.segments();
            let special = v6.is_unspecified() || v6.is_loopback();
            !special && EMBEDDING_PREFIXES.iter().any(|prefix| segments.starts_with(prefix))
        }
    }
}


fn endpoint_fault(endpoint: &SocketAddr) -> Option<PlanFault> {
    let address = endpoint.ip();
    let scoped = matches!(endpoint, SocketAddr::V6(v6) if v6.scope_id() != 0 || v6.flowinfo() != 0);
    let link_local = matches!(address, IpAddr::V6(v6) if v6.is_unicast_link_local());
    let broadcast = matches!(address, IpAddr::V4(v4) if v4.is_broadcast());
    if scoped {
        Some(PlanFault::Scoped)
    } else if endpoint.port() == 0 {
        Some(PlanFault::ZeroPort)
    } else if link_local {
        Some(PlanFault::LinkLocal)
    } else if ipv4_embedding(&address) {
        Some(PlanFault::Embedded)
    } else if address.is_loopback() {
        Some(PlanFault::Loopback)
    } else if address.is_unspecified() {
        Some(PlanFault::Unspecified)
    } else if address.is_multicast() {
        Some(PlanFault::Multicast)
    } else if broadcast {
        Some(PlanFault::Broadcast)
    } else {
        None
    }
}


/// Refuses an empty plan, more than `MAX_ISOLATION_ENDPOINTS` endpoints and any unusable or duplicate endpoint, by index and fault.
pub fn validate_plan(plan: &IsolationPlan) -> Result<(), IsolationError> {
    if plan.endpoints.is_empty() {
        Err(IsolationError::EmptyPlan)
    } else if plan.endpoints.len() > MAX_ISOLATION_ENDPOINTS {
        Err(IsolationError::TooManyEndpoints {
            count: plan.endpoints.len(),
            max: MAX_ISOLATION_ENDPOINTS,
        })
    } else {
        plan.endpoints.iter().enumerate().try_for_each(|(index, endpoint)| {
            let duplicate = plan.endpoints.iter().take(index).any(|earlier| earlier == endpoint);
            match endpoint_fault(endpoint).or(duplicate.then_some(PlanFault::Duplicate)) {
                Some(fault) => Err(IsolationError::Endpoint { index, fault }),
                None => Ok(()),
            }
        })
    }
}


fn equal(field: Field, value: ConditionValue) -> Condition {
    Condition {
        field,
        match_type: MatchType::Equal,
        value,
    }
}


fn filter(layer: Layer, action: Action, weight: u64, conditions: Vec<Condition>) -> FilterSpec {
    FilterSpec {
        layer,
        sublayer: SUBLAYER_KEY,
        provider: Some(PROVIDER_KEY),
        action,
        weight,
        flags: FILTER_FLAG_PERSISTENT,
        conditions,
    }
}


fn permit(layer: Layer, conditions: Vec<Condition>) -> FilterSpec {
    filter(layer, Action::Permit, PERMIT_WEIGHT, conditions)
}


fn loopback_permit(layer: Layer) -> FilterSpec {
    permit(
        layer,
        vec![Condition {
            field: Field::Flags,
            match_type: MatchType::FlagsAllSet,
            value: ConditionValue::Flags(CONDITION_FLAG_IS_LOOPBACK),
        }],
    )
}


fn range_condition(range: PortRange) -> Condition {
    Condition {
        field: Field::LocalPort,
        match_type: MatchType::Range,
        value: ConditionValue::Range(range.low, range.high),
    }
}


fn endpoint_permit(endpoint: &SocketAddr, v4_layer: Layer, v6_layer: Layer, local_ranges: Option<&PortRanges>) -> FilterSpec {
    let (layer, address, local_range) = match endpoint.ip() {
        IpAddr::V4(v4) => (v4_layer, ConditionValue::Uint32(u32::from(v4)), local_ranges.map(|ranges| ranges.v4)),
        IpAddr::V6(v6) => (v6_layer, ConditionValue::Bytes16(v6.octets()), local_ranges.map(|ranges| ranges.v6)),
    };
    let mut conditions = vec![
        equal(Field::RemoteAddress, address),
        equal(Field::RemotePort, ConditionValue::Uint16(endpoint.port())),
        equal(Field::Protocol, ConditionValue::Uint8(PROTOCOL_TCP)),
    ];
    conditions.extend(local_range.map(range_condition));
    permit(layer, conditions)
}


fn icmp(layer: Layer, protocol: u8, message_type: u16, code: Option<u16>) -> FilterSpec {
    let mut conditions = vec![
        equal(Field::Protocol, ConditionValue::Uint8(protocol)),
        equal(Field::LocalPort, ConditionValue::Uint16(message_type)),
    ];
    conditions.extend(code.map(|value| equal(Field::RemotePort, ConditionValue::Uint16(value))));
    permit(layer, conditions)
}


fn dhcp_ports(client: u16, server: u16) -> Vec<Condition> {
    vec![
        equal(Field::Protocol, ConditionValue::Uint8(PROTOCOL_UDP)),
        equal(Field::LocalPort, ConditionValue::Uint16(client)),
        equal(Field::RemotePort, ConditionValue::Uint16(server)),
    ]
}


fn dhcp(layer: Layer, client: u16, server: u16) -> FilterSpec {
    let mut conditions = dhcp_ports(client, server);
    conditions.push(equal(Field::AleUserId, ConditionValue::Descriptor(dhcp_descriptor())));
    permit(layer, conditions)
}


fn transport_dhcp(layer: Layer, client: u16, server: u16) -> FilterSpec {
    permit(layer, dhcp_ports(client, server))
}


/// The self-relative descriptor that grants `NT SERVICE\Dhcp` the match-filter right: the `ALE_USER_ID` condition value.
pub fn dhcp_descriptor() -> Vec<u8> {
    let subauthorities = std::iter::once(SERVICE_SID_AUTHORITY).chain(DHCP_SERVICE_SID_PARTS);
    let mut bytes = vec![DESCRIPTOR_REVISION, 0];
    bytes.extend(CONTROL_DACL_PRESENT_SELF_RELATIVE.to_le_bytes());
    bytes.extend([0u32, 0, 0, DESCRIPTOR_HEADER_BYTES].iter().flat_map(|value| value.to_le_bytes()));
    bytes.extend([ACL_REVISION, 0]);
    bytes.extend(ACL_BYTES.to_le_bytes());
    bytes.extend(1u16.to_le_bytes());
    bytes.extend(0u16.to_le_bytes());
    bytes.extend([0u8, 0]);
    bytes.extend(ACE_BYTES.to_le_bytes());
    bytes.extend(ACCESS_MATCH_FILTER.to_le_bytes());
    bytes.extend([SID_REVISION, SID_SUBAUTHORITY_COUNT, 0, 0, 0, 0, 0, SID_AUTHORITY_NT]);
    bytes.extend(subauthorities.flat_map(u32::to_le_bytes));
    bytes
}


/// Sorts the conditions of every filter, then the filters: the order a multiset comparison needs.
pub fn normalise(mut filters: Vec<FilterSpec>) -> Vec<FilterSpec> {
    filters.iter_mut().for_each(|spec| spec.conditions.sort());
    filters.sort();
    filters
}


/// The whole filter set of a plan, normalised; the two transport endpoint permits also name the family's dynamic local port range.
pub fn render_plan(plan: &IsolationPlan, ranges: &PortRanges) -> Result<Vec<FilterSpec>, IsolationError> {
    validate_plan(plan)?;
    let blocks = ALE_LAYERS
        .into_iter()
        .chain(FORWARD_LAYERS)
        .chain(TRANSPORT_LAYERS)
        .map(|layer| filter(layer, Action::Block, BLOCK_WEIGHT, Vec::new()));
    let loopbacks = ALE_LAYERS.into_iter().chain(TRANSPORT_LAYERS).map(loopback_permit);
    let endpoints = plan
        .endpoints
        .iter()
        .map(|endpoint| endpoint_permit(endpoint, Layer::ConnectV4, Layer::ConnectV6, None));
    let replies = plan
        .endpoints
        .iter()
        .map(|endpoint| endpoint_permit(endpoint, Layer::InboundTransportV4, Layer::InboundTransportV6, Some(ranges)));
    let connect_nd = ND_CONNECT_TYPES
        .into_iter()
        .map(|kind| icmp(Layer::ConnectV6, PROTOCOL_ICMPV6, kind, None));
    let accept_nd = ND_ACCEPT_TYPES
        .into_iter()
        .map(|kind| icmp(Layer::RecvAcceptV6, PROTOCOL_ICMPV6, kind, None));
    let transport_nd = ND_ACCEPT_TYPES
        .into_iter()
        .chain([ICMPV6_MLD_QUERY])
        .map(|kind| icmp(Layer::InboundTransportV6, PROTOCOL_ICMPV6, kind, None));
    let path_mtu = [
        icmp(Layer::RecvAcceptV6, PROTOCOL_ICMPV6, ICMPV6_PACKET_TOO_BIG, None),
        icmp(
            Layer::RecvAcceptV4,
            PROTOCOL_ICMP,
            ICMPV4_DESTINATION_UNREACHABLE,
            Some(ICMPV4_FRAGMENTATION_NEEDED),
        ),
        icmp(Layer::InboundTransportV6, PROTOCOL_ICMPV6, ICMPV6_PACKET_TOO_BIG, None),
        icmp(
            Layer::InboundTransportV4,
            PROTOCOL_ICMP,
            ICMPV4_DESTINATION_UNREACHABLE,
            Some(ICMPV4_FRAGMENTATION_NEEDED),
        ),
    ];
    let dhcps = [
        dhcp(Layer::ConnectV4, DHCPV4_CLIENT_PORT, DHCPV4_SERVER_PORT),
        dhcp(Layer::RecvAcceptV4, DHCPV4_CLIENT_PORT, DHCPV4_SERVER_PORT),
        dhcp(Layer::ConnectV6, DHCPV6_CLIENT_PORT, DHCPV6_SERVER_PORT),
        dhcp(Layer::RecvAcceptV6, DHCPV6_CLIENT_PORT, DHCPV6_SERVER_PORT),
        transport_dhcp(Layer::InboundTransportV4, DHCPV4_CLIENT_PORT, DHCPV4_SERVER_PORT),
        transport_dhcp(Layer::InboundTransportV6, DHCPV6_CLIENT_PORT, DHCPV6_SERVER_PORT),
    ];
    Ok(normalise(
        blocks
            .chain(loopbacks)
            .chain(endpoints)
            .chain(replies)
            .chain(transport_nd)
            .chain(connect_nd)
            .chain(accept_nd)
            .chain(path_mtu)
            .chain(dhcps)
            .collect(),
    ))
}
