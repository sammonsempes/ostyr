use crate::ranges::RANGES;
use crate::types::TestResult;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use sys_windows::descriptor::{parse_acl, sid_to_string};
use sys_windows::isolation_plan::*;
use sys_windows::isolation_types::{
    Action, Condition, ConditionValue, Field, FilterSpec, IsolationError, IsolationPlan, Layer, MatchType, PlanFault,
};


const TRANSPORT: [Layer; 2] = [Layer::InboundTransportV4, Layer::InboundTransportV6];


const CHANNEL_PORT: u16 = 8443;


const RELAY_PORT: u16 = 443;


const FIXED_FILTERS: usize = 34;


const PER_ENDPOINT_FILTERS: usize = 2;


const DOCUMENTATION_V4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);


const DOCUMENTATION_V4_VALUE: u32 = 0xC000_0201;


const DOCUMENTATION_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);


const SCOPE: u32 = 3;


const MULTICAST_V4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 1);


const BLOCK_FILTERS: usize = 8;


const LOOPBACK_FILTERS: usize = 6;


const DHCP_FILTERS: usize = 6;


const PAIR: usize = 2;


const ACCEPT_V6_PERMITS: usize = 6;


const ACCEPT_V4_PERMITS: usize = 3;


const CONNECT_LAYER_KEY: u128 = 0xc38d_57d1_05a7_4c33_904f_7fbc_eee6_0e82;


const FORWARD_V6_LAYER_KEY: u128 = 0x7b96_4818_19c7_493a_b71f_832c_3684_d28c;


const TRANSPORT_V4_LAYER_KEY: u128 = 0x5926_dfc8_e3cf_4426_a283_dc39_3f5d_0f9d;


const TRANSPORT_V6_LAYER_KEY: u128 = 0x634a_869f_fc23_4b90_b0c1_bf62_0a36_ae6f;


const TOO_MANY: usize = 6;


const FLOW: u32 = 7;


const EXTRA_ENDPOINTS: u8 = 6;


const SID_PREFIX: &str = "S-1-5-80-";


const SHA1_BLOCK_BYTES: usize = 64;


const SHA1_PAD_TO: usize = 56;


const SHA1_ROUNDS: usize = 80;


const SHA1_WORD_BYTES: usize = 4;


const SHA1_STATE_WORDS: usize = 5;


const SHA1_MAJORITY_GROUP: usize = 2;


const SHA1_INITIAL: [u32; SHA1_STATE_WORDS] = [0x6745_2301, 0xEFCD_AB89, 0x98BA_DCFE, 0x1032_5476, 0xC3D2_E1F0];


const SHA1_ROUND_CONSTANTS: [u32; 4] = [0x5A82_7999, 0x6ED9_EBA1, 0x8F1B_BCDC, 0xCA62_C1D6];


const SHA1_BACK: [usize; 4] = [3, 8, 14, 16];


const SHA1_GROUP: usize = 20;


const SHA1_LEFT_ONE: u32 = 1;


const SHA1_LEFT_FIVE: u32 = 5;


const SHA1_LEFT_THIRTY: u32 = 30;


const SHA1_PAD_BYTE: u8 = 0x80;


const BITS_PER_BYTE: u64 = 8;


const SHA1_ABC: [u32; SHA1_STATE_WORDS] = [0xa999_3e36, 0x4706_816a, 0xba3e_2571, 0x7850_c26c, 0x9cd0_d89d];


fn endpoint(address: IpAddr, port: u16) -> SocketAddr {
    SocketAddr::new(address, port)
}


fn plan_of(endpoints: Vec<SocketAddr>) -> IsolationPlan {
    IsolationPlan { endpoints }
}


fn one_v4() -> IsolationPlan {
    plan_of(vec![endpoint(IpAddr::V4(DOCUMENTATION_V4), CHANNEL_PORT)])
}


fn rendered(plan: &IsolationPlan) -> Result<Vec<FilterSpec>, IsolationError> {
    render_plan(plan, &RANGES)
}


fn sha1(message: &[u8]) -> [u32; SHA1_STATE_WORDS] {
    let padding = (SHA1_PAD_TO + SHA1_BLOCK_BYTES - (message.len() + 1) % SHA1_BLOCK_BYTES) % SHA1_BLOCK_BYTES;
    let mut data = message.to_vec();
    data.push(SHA1_PAD_BYTE);
    data.extend(std::iter::repeat_n(0u8, padding));
    data.extend((u64::try_from(message.len()).unwrap_or(0) * BITS_PER_BYTE).to_be_bytes());
    data.chunks(SHA1_BLOCK_BYTES).fold(SHA1_INITIAL, |state, block| {
        let mut words: Vec<u32> = block
            .chunks(SHA1_WORD_BYTES)
            .map(|word| word.iter().fold(0u32, |value, byte| (value << BITS_PER_BYTE) | u32::from(*byte)))
            .collect();
        (words.len()..SHA1_ROUNDS).for_each(|i| {
            let mixed = SHA1_BACK
                .iter()
                .fold(0u32, |value, back| value ^ words.get(i - back).copied().unwrap_or(0));
            words.push(mixed.rotate_left(SHA1_LEFT_ONE));
        });
        let end = words
            .iter()
            .enumerate()
            .fold(state, |[reg_a, reg_b, reg_c, reg_d, reg_e], (round, word)| {
                let group = round / SHA1_GROUP;
                let mix = match group {
                    0 => (reg_b & reg_c) | (!reg_b & reg_d),
                    SHA1_MAJORITY_GROUP => (reg_b & reg_c) | (reg_b & reg_d) | (reg_c & reg_d),
                    _ => reg_b ^ reg_c ^ reg_d,
                };
                let constant = SHA1_ROUND_CONSTANTS.get(group).copied().unwrap_or(0);
                let next = reg_a
                    .rotate_left(SHA1_LEFT_FIVE)
                    .wrapping_add(mix)
                    .wrapping_add(reg_e)
                    .wrapping_add(constant)
                    .wrapping_add(*word);
                [next, reg_a, reg_b.rotate_left(SHA1_LEFT_THIRTY), reg_c, reg_d]
            });
        let [s0, s1, s2, s3, s4] = state;
        let [e0, e1, e2, e3, e4] = end;
        [
            s0.wrapping_add(e0),
            s1.wrapping_add(e1),
            s2.wrapping_add(e2),
            s3.wrapping_add(e3),
            s4.wrapping_add(e4),
        ]
    })
}


fn only(filters: &[FilterSpec], layer: Layer, action: Action) -> Vec<&FilterSpec> {
    filters.iter().filter(|spec| spec.layer == layer && spec.action == action).collect()
}


fn has_condition(spec: &FilterSpec, field: Field, value: &ConditionValue) -> bool {
    spec.conditions
        .iter()
        .any(|condition| condition.field == field && &condition.value == value)
}


#[test]
fn the_sha1_used_to_derive_the_service_sid_matches_a_known_answer() -> TestResult {
    assert_eq!(sha1(b"abc"), SHA1_ABC);
    Ok(())
}


#[test]
fn the_dhcp_service_sid_is_derived_from_its_uppercase_service_name() -> TestResult {
    let units: Vec<u8> = "DHCP".encode_utf16().flat_map(u16::to_le_bytes).collect();
    assert_eq!(sha1(&units).map(u32::swap_bytes), DHCP_SERVICE_SID_PARTS);
    Ok(())
}


#[test]
fn the_trusted_installer_derivation_matches_a_known_sid() -> TestResult {
    let units: Vec<u8> = "TRUSTEDINSTALLER".encode_utf16().flat_map(u16::to_le_bytes).collect();
    let parts = sha1(&units).map(|part| part.swap_bytes().to_string()).join("-");
    assert_eq!(
        format!("{SID_PREFIX}{parts}"),
        "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
    );
    Ok(())
}


#[test]
fn the_dhcp_descriptor_grants_the_match_right_to_the_dhcp_service_only() -> TestResult {
    let bytes = dhcp_descriptor();
    let acl = parse_acl(bytes.get(DESCRIPTOR_DACL_OFFSET..).ok_or("short descriptor")?)?;
    let parts = DHCP_SERVICE_SID_PARTS.map(|part| part.to_string()).join("-");
    assert_eq!(acl.len(), 1);
    let ace = acl.first().ok_or("no ace")?;
    assert_eq!((ace.kind, ace.mask), (0, ACCESS_MATCH_FILTER));
    assert_eq!(ace.sid, format!("{SID_PREFIX}{parts}"));
    assert_eq!(sid_to_string(bytes.get(ACE_SID_OFFSET..).ok_or("short")?)?, ace.sid);
    Ok(())
}


const DESCRIPTOR_DACL_OFFSET: usize = 20;


const ACE_SID_OFFSET: usize = 36;


#[test]
fn layer_keys_round_trip_and_an_unknown_layer_keeps_its_own() -> TestResult {
    let layers = [
        Layer::ConnectV4,
        Layer::ConnectV6,
        Layer::RecvAcceptV4,
        Layer::RecvAcceptV6,
        Layer::ForwardV4,
        Layer::ForwardV6,
        Layer::InboundTransportV4,
        Layer::InboundTransportV6,
        Layer::Other(SCOPE.into()),
    ];
    layers.iter().for_each(|layer| assert_eq!(layer_from_key(layer_key(*layer)), *layer));
    assert_eq!(layer_key(Layer::ConnectV4), CONNECT_LAYER_KEY);
    assert_eq!(layer_key(Layer::ForwardV6), FORWARD_V6_LAYER_KEY);
    assert_eq!(layer_key(Layer::InboundTransportV4), TRANSPORT_V4_LAYER_KEY);
    assert_eq!(layer_key(Layer::InboundTransportV6), TRANSPORT_V6_LAYER_KEY);
    Ok(())
}


#[test]
fn an_empty_plan_is_refused() -> TestResult {
    assert!(matches!(validate_plan(&plan_of(Vec::new())), Err(IsolationError::EmptyPlan)));
    Ok(())
}


#[test]
fn a_plan_over_the_bound_is_refused() -> TestResult {
    let endpoints = (1..=EXTRA_ENDPOINTS)
        .map(|last| endpoint(IpAddr::V4(Ipv4Addr::from(DOCUMENTATION_V4_VALUE + u32::from(last))), CHANNEL_PORT))
        .collect();
    let result = validate_plan(&plan_of(endpoints));
    assert!(matches!(
        result,
        Err(IsolationError::TooManyEndpoints {
            count: TOO_MANY,
            max: MAX_ISOLATION_ENDPOINTS
        })
    ));
    Ok(())
}


#[test]
fn a_plan_at_the_bound_is_accepted() -> TestResult {
    let endpoints = (1..=u8::try_from(MAX_ISOLATION_ENDPOINTS)?)
        .map(|last| endpoint(IpAddr::V4(Ipv4Addr::from(DOCUMENTATION_V4_VALUE + u32::from(last))), CHANNEL_PORT))
        .collect();
    validate_plan(&plan_of(endpoints))?;
    Ok(())
}


fn fault_of(address: SocketAddr) -> Option<PlanFault> {
    match validate_plan(&plan_of(vec![endpoint(IpAddr::V4(DOCUMENTATION_V4), RELAY_PORT), address])) {
        Err(IsolationError::Endpoint { index: 1, fault }) => Some(fault),
        _other => None,
    }
}


fn v6(text: &str, port: u16) -> Result<SocketAddr, std::net::AddrParseError> {
    Ok(endpoint(IpAddr::V6(text.parse()?), port))
}


#[test]
fn every_unusable_endpoint_is_refused_by_name() -> TestResult {
    assert_eq!(fault_of(endpoint(IpAddr::V4(DOCUMENTATION_V4), 0)), Some(PlanFault::ZeroPort));
    assert_eq!(
        fault_of(endpoint(IpAddr::V4(Ipv4Addr::UNSPECIFIED), CHANNEL_PORT)),
        Some(PlanFault::Unspecified)
    );
    assert_eq!(
        fault_of(endpoint(IpAddr::V6(Ipv6Addr::UNSPECIFIED), CHANNEL_PORT)),
        Some(PlanFault::Unspecified)
    );
    assert_eq!(
        fault_of(endpoint(IpAddr::V4(Ipv4Addr::LOCALHOST), CHANNEL_PORT)),
        Some(PlanFault::Loopback)
    );
    assert_eq!(
        fault_of(endpoint(IpAddr::V6(Ipv6Addr::LOCALHOST), CHANNEL_PORT)),
        Some(PlanFault::Loopback)
    );
    assert_eq!(fault_of(endpoint(IpAddr::V4(MULTICAST_V4), CHANNEL_PORT)), Some(PlanFault::Multicast));
    assert_eq!(fault_of(v6("ff02::1", CHANNEL_PORT)?), Some(PlanFault::Multicast));
    assert_eq!(
        fault_of(endpoint(IpAddr::V4(Ipv4Addr::BROADCAST), CHANNEL_PORT)),
        Some(PlanFault::Broadcast)
    );
    assert_eq!(fault_of(v6("fe80::1", CHANNEL_PORT)?), Some(PlanFault::LinkLocal));
    assert_eq!(fault_of(endpoint(IpAddr::V4(DOCUMENTATION_V4), RELAY_PORT)), Some(PlanFault::Duplicate));
    Ok(())
}


#[test]
fn an_endpoint_that_embeds_an_ipv4_address_is_refused_never_folded() -> TestResult {
    let embedded = [
        "::ffff:192.0.2.1",
        "::192.0.2.1",
        "::1:2",
        "64:ff9b::192.0.2.1",
        "64:ff9b:1::1",
        "2002:c000:201::1",
        "2001:0:1::1",
        "::ffff:0:1",
    ];
    embedded.iter().try_for_each(|text| {
        assert_eq!(fault_of(v6(text, CHANNEL_PORT)?), Some(PlanFault::Embedded), "{text}");
        Ok::<(), std::net::AddrParseError>(())
    })?;
    assert_eq!(fault_of(v6("2001:db8::1", CHANNEL_PORT)?), None);
    Ok(())
}


#[test]
fn a_scope_id_or_a_flow_label_is_refused() -> TestResult {
    let scoped = SocketAddr::V6(SocketAddrV6::new(DOCUMENTATION_V6, CHANNEL_PORT, 0, SCOPE));
    let flowed = SocketAddr::V6(SocketAddrV6::new(DOCUMENTATION_V6, CHANNEL_PORT, FLOW, 0));
    assert_eq!(fault_of(scoped), Some(PlanFault::Scoped));
    assert_eq!(fault_of(flowed), Some(PlanFault::Scoped));
    Ok(())
}


#[test]
fn a_port_alone_makes_a_second_endpoint_distinct() -> TestResult {
    assert_eq!(fault_of(endpoint(IpAddr::V4(DOCUMENTATION_V4), CHANNEL_PORT)), None);
    Ok(())
}


#[test]
fn a_rendered_plan_has_the_fixed_filters_and_two_per_endpoint() -> TestResult {
    assert_eq!(rendered(&one_v4())?.len(), FIXED_FILTERS + PER_ENDPOINT_FILTERS);
    let two = plan_of(vec![
        endpoint(IpAddr::V4(DOCUMENTATION_V4), CHANNEL_PORT),
        endpoint(IpAddr::V6(DOCUMENTATION_V6), RELAY_PORT),
    ]);
    assert_eq!(rendered(&two)?.len(), FIXED_FILTERS + PER_ENDPOINT_FILTERS * PAIR);
    Ok(())
}


#[test]
fn an_invalid_plan_renders_nothing() -> TestResult {
    assert!(matches!(rendered(&plan_of(Vec::new())), Err(IsolationError::EmptyPlan)));
    Ok(())
}


#[test]
fn every_filter_is_persistent_and_owned_by_the_ostyr_provider_and_sublayer() -> TestResult {
    rendered(&one_v4())?.iter().for_each(|spec| {
        assert_eq!(spec.sublayer, SUBLAYER_KEY);
        assert_eq!(spec.provider, Some(PROVIDER_KEY));
        assert_eq!(spec.flags, FILTER_FLAG_PERSISTENT);
    });
    Ok(())
}


#[test]
fn the_block_all_weighs_less_than_every_permit() -> TestResult {
    let filters = rendered(&one_v4())?;
    let blocks: Vec<&FilterSpec> = filters.iter().filter(|spec| spec.action == Action::Block).collect();
    let permits: Vec<&FilterSpec> = filters.iter().filter(|spec| spec.action == Action::Permit).collect();
    assert_eq!(blocks.len(), BLOCK_FILTERS);
    assert!(blocks.iter().all(|spec| spec.weight == BLOCK_WEIGHT && spec.conditions.is_empty()));
    assert!(permits.iter().all(|spec| spec.weight == PERMIT_WEIGHT));
    let top_block = blocks.iter().map(|spec| spec.weight).max().ok_or("no block")?;
    assert!(permits.iter().all(|spec| spec.weight > top_block));
    Ok(())
}


#[test]
fn forwarded_traffic_is_blocked_with_no_permit() -> TestResult {
    let filters = rendered(&one_v4())?;
    [Layer::ForwardV4, Layer::ForwardV6].iter().for_each(|layer| {
        assert_eq!(only(&filters, *layer, Action::Block).len(), 1);
        assert_eq!(only(&filters, *layer, Action::Permit).len(), 0);
    });
    [Layer::ConnectV4, Layer::ConnectV6, Layer::RecvAcceptV4, Layer::RecvAcceptV6]
        .iter()
        .for_each(|layer| {
            assert_eq!(only(&filters, *layer, Action::Block).len(), 1);
        });
    Ok(())
}


#[test]
fn loopback_is_permitted_by_the_flags_condition_on_the_six_layers() -> TestResult {
    let filters = rendered(&one_v4())?;
    let loopback = Condition {
        field: Field::Flags,
        match_type: MatchType::FlagsAllSet,
        value: ConditionValue::Flags(CONDITION_FLAG_IS_LOOPBACK),
    };
    let count = filters.iter().filter(|spec| spec.conditions == vec![loopback.clone()]).count();
    assert_eq!(count, LOOPBACK_FILTERS);
    Ok(())
}


#[test]
fn an_ipv4_endpoint_is_permitted_at_connect_only_with_a_host_order_address() -> TestResult {
    let filters = rendered(&one_v4())?;
    let address = ConditionValue::Uint32(DOCUMENTATION_V4_VALUE);
    let at = |layer: Layer| -> Vec<&FilterSpec> {
        only(&filters, layer, Action::Permit)
            .into_iter()
            .filter(|spec| has_condition(spec, Field::RemoteAddress, &address))
            .collect()
    };
    assert_eq!((at(Layer::ConnectV4).len(), at(Layer::RecvAcceptV4).len()), (1, 0));
    at(Layer::ConnectV4).iter().for_each(|spec| {
        assert!(has_condition(spec, Field::RemotePort, &ConditionValue::Uint16(CHANNEL_PORT)));
        assert!(has_condition(spec, Field::Protocol, &ConditionValue::Uint8(PROTOCOL_TCP)));
    });
    Ok(())
}


#[test]
fn no_rendered_filter_carries_a_direction_and_no_accept_filter_an_endpoint_address() -> TestResult {
    let two = plan_of(vec![
        endpoint(IpAddr::V4(DOCUMENTATION_V4), CHANNEL_PORT),
        endpoint(IpAddr::V6(DOCUMENTATION_V6), RELAY_PORT),
    ]);
    let filters = rendered(&two)?;
    assert!(filters
        .iter()
        .all(|spec| spec.conditions.iter().all(|condition| condition.field != Field::Direction)));
    let accept_layers = [Layer::RecvAcceptV4, Layer::RecvAcceptV6];
    assert!(filters
        .iter()
        .filter(|spec| accept_layers.contains(&spec.layer))
        .all(|spec| spec.conditions.iter().all(|condition| condition.field != Field::RemoteAddress)));
    Ok(())
}


#[test]
fn neighbour_discovery_dhcp_and_loopback_keep_their_accept_permits() -> TestResult {
    let filters = rendered(&one_v4())?;
    let accept_permits = |layer: Layer| only(&filters, layer, Action::Permit);
    assert_eq!(accept_permits(Layer::RecvAcceptV6).len(), ACCEPT_V6_PERMITS);
    assert_eq!(accept_permits(Layer::RecvAcceptV4).len(), ACCEPT_V4_PERMITS);
    Ok(())
}


#[test]
fn an_ipv6_endpoint_is_a_sixteen_byte_array_on_the_v6_layers() -> TestResult {
    let filters = rendered(&plan_of(vec![endpoint(IpAddr::V6(DOCUMENTATION_V6), RELAY_PORT)]))?;
    let address = ConditionValue::Bytes16(DOCUMENTATION_V6.octets());
    let found = filters
        .iter()
        .filter(|spec| has_condition(spec, Field::RemoteAddress, &address))
        .collect::<Vec<_>>();
    assert_eq!(found.len(), PER_ENDPOINT_FILTERS);
    let mut layers: Vec<Layer> = found.iter().map(|spec| spec.layer).collect();
    layers.sort();
    assert_eq!(layers, vec![Layer::ConnectV6, Layer::InboundTransportV6]);
    Ok(())
}


#[test]
fn neighbour_discovery_types_differ_by_direction() -> TestResult {
    let filters = rendered(&one_v4())?;
    let types_at = |layer: Layer| -> Vec<u16> {
        let mut found: Vec<u16> = only(&filters, layer, Action::Permit)
            .into_iter()
            .filter(|spec| has_condition(spec, Field::Protocol, &ConditionValue::Uint8(PROTOCOL_ICMPV6)))
            .filter_map(|spec| {
                spec.conditions.iter().find_map(|condition| match (condition.field, &condition.value) {
                    (Field::LocalPort, ConditionValue::Uint16(kind)) => Some(*kind),
                    _other => None,
                })
            })
            .collect();
        found.sort();
        found
    };
    assert_eq!(
        types_at(Layer::ConnectV6),
        vec![ICMPV6_ROUTER_SOLICITATION, ICMPV6_NEIGHBOUR_SOLICITATION, ICMPV6_NEIGHBOUR_ADVERTISEMENT]
    );
    assert_eq!(
        types_at(Layer::RecvAcceptV6),
        vec![
            ICMPV6_PACKET_TOO_BIG,
            ICMPV6_ROUTER_ADVERTISEMENT,
            ICMPV6_NEIGHBOUR_SOLICITATION,
            ICMPV6_NEIGHBOUR_ADVERTISEMENT
        ]
    );
    Ok(())
}


#[test]
fn path_mtu_is_icmpv4_type_three_code_four_inbound() -> TestResult {
    let filters = rendered(&one_v4())?;
    let found: Vec<&FilterSpec> = only(&filters, Layer::RecvAcceptV4, Action::Permit)
        .into_iter()
        .filter(|spec| has_condition(spec, Field::Protocol, &ConditionValue::Uint8(PROTOCOL_ICMP)))
        .collect();
    assert_eq!(found.len(), 1);
    let first = found.first().ok_or("none")?;
    assert!(has_condition(
        first,
        Field::LocalPort,
        &ConditionValue::Uint16(ICMPV4_DESTINATION_UNREACHABLE)
    ));
    assert!(has_condition(
        first,
        Field::RemotePort,
        &ConditionValue::Uint16(ICMPV4_FRAGMENTATION_NEEDED)
    ));
    assert_eq!(
        only(&filters, Layer::ConnectV4, Action::Permit)
            .iter()
            .filter(|spec| has_condition(spec, Field::Protocol, &ConditionValue::Uint8(PROTOCOL_ICMP)))
            .count(),
        0
    );
    Ok(())
}


#[test]
fn dhcp_is_permitted_for_the_dhcp_service_at_both_layers_of_both_families() -> TestResult {
    let filters = rendered(&one_v4())?;
    let udp = ConditionValue::Uint8(PROTOCOL_UDP);
    let descriptor = ConditionValue::Descriptor(dhcp_descriptor());
    let found: Vec<&FilterSpec> = filters.iter().filter(|spec| has_condition(spec, Field::Protocol, &udp)).collect();
    assert_eq!(found.len(), DHCP_FILTERS);
    found
        .iter()
        .for_each(|spec| assert_eq!(has_condition(spec, Field::AleUserId, &descriptor), !TRANSPORT.contains(&spec.layer)));
    let pair = |layer: Layer, client: u16, server: u16| {
        found.iter().any(|spec| {
            spec.layer == layer
                && has_condition(spec, Field::LocalPort, &ConditionValue::Uint16(client))
                && has_condition(spec, Field::RemotePort, &ConditionValue::Uint16(server))
        })
    };
    assert!(pair(Layer::ConnectV4, DHCPV4_CLIENT_PORT, DHCPV4_SERVER_PORT));
    assert!(pair(Layer::RecvAcceptV4, DHCPV4_CLIENT_PORT, DHCPV4_SERVER_PORT));
    assert!(pair(Layer::ConnectV6, DHCPV6_CLIENT_PORT, DHCPV6_SERVER_PORT));
    assert!(pair(Layer::RecvAcceptV6, DHCPV6_CLIENT_PORT, DHCPV6_SERVER_PORT));
    assert!(pair(Layer::InboundTransportV4, DHCPV4_CLIENT_PORT, DHCPV4_SERVER_PORT));
    assert!(pair(Layer::InboundTransportV6, DHCPV6_CLIENT_PORT, DHCPV6_SERVER_PORT));
    Ok(())
}


#[test]
fn the_rendered_set_is_sorted_and_the_same_for_a_reordered_plan() -> TestResult {
    let first = endpoint(IpAddr::V4(DOCUMENTATION_V4), CHANNEL_PORT);
    let second = endpoint(IpAddr::V6(DOCUMENTATION_V6), RELAY_PORT);
    let forward = rendered(&plan_of(vec![first, second]))?;
    let backward = rendered(&plan_of(vec![second, first]))?;
    assert_eq!(forward, backward);
    assert!(forward.windows(PAIR).all(|pair| pair.first() <= pair.get(1)));
    Ok(())
}


#[test]
fn normalise_sorts_the_conditions_of_a_filter() -> TestResult {
    let mut spec = rendered(&one_v4())?
        .into_iter()
        .find(|candidate| candidate.conditions.len() > 1)
        .ok_or("none")?;
    spec.conditions.reverse();
    let sorted = normalise(vec![spec]);
    let conditions = &sorted.first().ok_or("none")?.conditions;
    assert!(conditions.windows(PAIR).all(|pair| pair.first() <= pair.get(1)));
    Ok(())
}


#[test]
fn embedding_ranges_are_the_ones_agent_channel_refuses() -> TestResult {
    assert!(!ipv4_embedding(&IpAddr::V4(DOCUMENTATION_V4)));
    assert!(!ipv4_embedding(&IpAddr::V6(Ipv6Addr::UNSPECIFIED)));
    assert!(!ipv4_embedding(&IpAddr::V6(Ipv6Addr::LOCALHOST)));
    assert!(ipv4_embedding(&IpAddr::V6("::ffff:1.2.3.4".parse()?)));
    Ok(())
}
