use crate::ranges::{RANGES, V4_RANGE, V6_RANGE};
use crate::types::TestResult;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use sys_windows::isolation_plan::*;
use sys_windows::isolation_types::{Action, Condition, ConditionValue, Field, FilterSpec, IsolationPlan, Layer, MatchType};


const TRANSPORT: [Layer; 2] = [Layer::InboundTransportV4, Layer::InboundTransportV6];


const CHANNEL_PORT: u16 = 8443;


const RELAY_PORT: u16 = 443;


const ENDPOINTS: usize = 2;


const ENDPOINT_CONDITIONS: usize = 4;


const V4_PERMITS: usize = 4;


const V6_PERMITS: usize = 8;


const DOCUMENTATION_V4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);


const DOCUMENTATION_V4_VALUE: u32 = 0xC000_0201;


const DOCUMENTATION_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);


fn plan() -> IsolationPlan {
    IsolationPlan {
        endpoints: vec![
            SocketAddr::new(IpAddr::V4(DOCUMENTATION_V4), CHANNEL_PORT),
            SocketAddr::new(IpAddr::V6(DOCUMENTATION_V6), RELAY_PORT),
        ],
    }
}


fn has(spec: &FilterSpec, field: Field, value: &ConditionValue) -> bool {
    spec.conditions
        .iter()
        .any(|condition| condition.field == field && &condition.value == value)
}


fn at(filters: &[FilterSpec], layer: Layer, action: Action) -> Vec<&FilterSpec> {
    filters.iter().filter(|spec| spec.layer == layer && spec.action == action).collect()
}


fn icmp_types(filters: &[FilterSpec], layer: Layer, protocol: u8) -> Vec<(u16, Option<u16>)> {
    let mut found: Vec<(u16, Option<u16>)> = at(filters, layer, Action::Permit)
        .into_iter()
        .filter(|spec| has(spec, Field::Protocol, &ConditionValue::Uint8(protocol)))
        .filter_map(|spec| {
            let kind = spec.conditions.iter().find_map(|condition| match (condition.field, &condition.value) {
                (Field::LocalPort, ConditionValue::Uint16(kind)) => Some(*kind),
                _other => None,
            })?;
            let code = spec.conditions.iter().find_map(|condition| match (condition.field, &condition.value) {
                (Field::RemotePort, ConditionValue::Uint16(code)) => Some(*code),
                _other => None,
            });
            Some((kind, code))
        })
        .collect();
    found.sort();
    found
}


#[test]
fn no_transport_filter_carries_an_ale_only_condition() -> TestResult {
    let filters = render_plan(&plan(), &RANGES)?;
    let transport: Vec<&FilterSpec> = filters.iter().filter(|spec| TRANSPORT.contains(&spec.layer)).collect();
    assert!(!transport.is_empty());
    transport.iter().for_each(|spec| {
        assert!(spec
            .conditions
            .iter()
            .all(|condition| condition.field != Field::AleUserId && condition.field != Field::Direction));
    });
    Ok(())
}


#[test]
fn every_transport_endpoint_permit_names_tcp_the_address_and_the_port() -> TestResult {
    let filters = render_plan(&plan(), &RANGES)?;
    let with_address: Vec<&FilterSpec> = filters
        .iter()
        .filter(|spec| TRANSPORT.contains(&spec.layer))
        .filter(|spec| spec.conditions.iter().any(|condition| condition.field == Field::RemoteAddress))
        .collect();
    assert_eq!(with_address.len(), ENDPOINTS);
    with_address.iter().for_each(|spec| {
        assert_eq!(spec.action, Action::Permit);
        assert!(has(spec, Field::Protocol, &ConditionValue::Uint8(PROTOCOL_TCP)));
        assert_eq!(spec.conditions.len(), ENDPOINT_CONDITIONS);
    });
    let v4 = with_address.iter().find(|spec| spec.layer == Layer::InboundTransportV4).ok_or("no v4")?;
    assert!(has(v4, Field::RemoteAddress, &ConditionValue::Uint32(DOCUMENTATION_V4_VALUE)));
    assert!(has(v4, Field::RemotePort, &ConditionValue::Uint16(CHANNEL_PORT)));
    let v6 = with_address.iter().find(|spec| spec.layer == Layer::InboundTransportV6).ok_or("no v6")?;
    assert!(has(v6, Field::RemoteAddress, &ConditionValue::Bytes16(DOCUMENTATION_V6.octets())));
    assert!(has(v6, Field::RemotePort, &ConditionValue::Uint16(RELAY_PORT)));
    Ok(())
}


#[test]
fn each_transport_layer_has_one_unconditioned_block_and_the_expected_permits() -> TestResult {
    let filters = render_plan(&plan(), &RANGES)?;
    TRANSPORT.iter().for_each(|layer| {
        let blocks = at(&filters, *layer, Action::Block);
        assert_eq!(blocks.len(), 1);
        assert!(blocks.iter().all(|spec| spec.weight == BLOCK_WEIGHT && spec.conditions.is_empty()));
    });
    assert_eq!(at(&filters, Layer::InboundTransportV4, Action::Permit).len(), V4_PERMITS);
    assert_eq!(at(&filters, Layer::InboundTransportV6, Action::Permit).len(), V6_PERMITS);
    Ok(())
}


#[test]
fn transport_icmp_permits_are_the_measured_types() -> TestResult {
    let filters = render_plan(&plan(), &RANGES)?;
    assert_eq!(
        icmp_types(&filters, Layer::InboundTransportV4, PROTOCOL_ICMP),
        vec![(ICMPV4_DESTINATION_UNREACHABLE, Some(ICMPV4_FRAGMENTATION_NEEDED))]
    );
    assert_eq!(
        icmp_types(&filters, Layer::InboundTransportV6, PROTOCOL_ICMPV6),
        vec![
            (ICMPV6_PACKET_TOO_BIG, None),
            (ICMPV6_MLD_QUERY, None),
            (ICMPV6_ROUTER_ADVERTISEMENT, None),
            (ICMPV6_NEIGHBOUR_SOLICITATION, None),
            (ICMPV6_NEIGHBOUR_ADVERTISEMENT, None)
        ]
    );
    Ok(())
}


#[test]
fn transport_loopback_is_permitted_by_the_flags_condition() -> TestResult {
    let filters = render_plan(&plan(), &RANGES)?;
    let loopback = Condition {
        field: Field::Flags,
        match_type: MatchType::FlagsAllSet,
        value: ConditionValue::Flags(CONDITION_FLAG_IS_LOOPBACK),
    };
    TRANSPORT.iter().for_each(|layer| {
        let found = at(&filters, *layer, Action::Permit);
        assert_eq!(found.iter().filter(|spec| spec.conditions == vec![loopback.clone()]).count(), 1);
    });
    Ok(())
}


#[test]
fn transport_dhcp_is_udp_from_the_server_port_to_the_client_port() -> TestResult {
    let filters = render_plan(&plan(), &RANGES)?;
    let udp = ConditionValue::Uint8(PROTOCOL_UDP);
    let pair = |layer: Layer, client: u16, server: u16| {
        at(&filters, layer, Action::Permit).iter().any(|spec| {
            has(spec, Field::Protocol, &udp)
                && has(spec, Field::LocalPort, &ConditionValue::Uint16(client))
                && has(spec, Field::RemotePort, &ConditionValue::Uint16(server))
        })
    };
    assert!(pair(Layer::InboundTransportV4, DHCPV4_CLIENT_PORT, DHCPV4_SERVER_PORT));
    assert!(pair(Layer::InboundTransportV6, DHCPV6_CLIENT_PORT, DHCPV6_SERVER_PORT));
    Ok(())
}


#[test]
fn the_transport_endpoint_permit_names_the_family_range() -> TestResult {
    let filters = render_plan(&plan(), &RANGES)?;
    let range_of = |layer: Layer| -> Option<(MatchType, ConditionValue)> {
        at(&filters, layer, Action::Permit)
            .into_iter()
            .filter(|spec| spec.conditions.iter().any(|condition| condition.field == Field::RemoteAddress))
            .flat_map(|spec| spec.conditions.iter())
            .find(|condition| condition.field == Field::LocalPort)
            .map(|condition| (condition.match_type, condition.value.clone()))
    };
    assert_eq!(
        range_of(Layer::InboundTransportV4),
        Some((MatchType::Range, ConditionValue::Range(V4_RANGE.low, V4_RANGE.high)))
    );
    assert_eq!(
        range_of(Layer::InboundTransportV6),
        Some((MatchType::Range, ConditionValue::Range(V6_RANGE.low, V6_RANGE.high)))
    );
    Ok(())
}


#[test]
fn nothing_but_the_two_transport_endpoint_permits_names_a_range() -> TestResult {
    let filters = render_plan(&plan(), &RANGES)?;
    let with_range: Vec<&FilterSpec> = filters
        .iter()
        .filter(|spec| {
            spec.conditions
                .iter()
                .any(|condition| matches!(condition.value, ConditionValue::Range(_, _)))
        })
        .collect();
    assert_eq!(with_range.len(), ENDPOINTS);
    assert!(with_range
        .iter()
        .all(|spec| TRANSPORT.contains(&spec.layer) && has(spec, Field::Protocol, &ConditionValue::Uint8(PROTOCOL_TCP))));
    Ok(())
}
