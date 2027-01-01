use crate::ranges::{RANGES, TINY_HIGH, TINY_LOW, V4_RANGE, V6_RANGE};
use crate::types::{TestResult, WireChange};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use sys_windows::isolation_plan::*;
use sys_windows::isolation_status::compare_listing;
use sys_windows::isolation_types::{
    Action, Condition, ConditionValue, Direction, Field, FilterSpec, IsolationError, IsolationPlan, Layer, MatchType, MismatchReason, ADDRESS_BYTES,
};
use sys_windows::isolation_wire::*;


const DOCUMENTATION_V4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);


const DOCUMENTATION_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);


const PORT: u16 = 8443;


const SECOND_PORT: u16 = 9443;


const UNKNOWN_TYPE: i32 = 7;


const UNKNOWN_MATCH: i32 = 3;


const UNKNOWN_FIELD: u128 = 0x42;


const UNKNOWN_ACTION: u32 = 0x1003;


const OVER_CAP: usize = MAX_WIRE_CONDITIONS + 1;


const UNKNOWN_CODE: u32 = 5;


const BAD_DIRECTION: u32 = 2;


const ARRAY_FILL: u8 = 7;


const PLATFORM_MATCH_RANGE: i32 = 5;


const PLATFORM_RANGE_TYPE: i32 = 258;


fn plan() -> IsolationPlan {
    IsolationPlan {
        endpoints: vec![
            SocketAddr::new(IpAddr::V4(DOCUMENTATION_V4), PORT),
            SocketAddr::new(IpAddr::V6(DOCUMENTATION_V6), SECOND_PORT),
        ],
    }
}


fn rendered() -> Result<Vec<FilterSpec>, IsolationError> {
    render_plan(&plan(), &RANGES)
}


fn first_with(field: Field) -> Result<FilterSpec, Box<dyn std::error::Error>> {
    rendered()?
        .into_iter()
        .find(|spec| spec.conditions.iter().any(|condition| condition.field == field))
        .ok_or_else(|| "no rendered filter holds the field".into())
}


#[test]
fn every_rendered_filter_survives_the_round_trip() -> TestResult {
    let specs = rendered()?;
    assert!(!specs.is_empty());
    let back = specs.iter().map(|spec| to_wire(spec).map(from_wire)).collect::<Result<Vec<_>, _>>()?;
    assert_eq!(back, specs);
    assert!(compare_listing(&specs, &back).is_ok());
    Ok(())
}


#[test]
fn encodings_follow_the_platform_types() -> TestResult {
    let v4 = to_wire(&first_with(Field::RemoteAddress)?)?;
    assert_eq!(v4.weight, Some(PERMIT_WEIGHT));
    assert_eq!(v4.action, ACTION_PERMIT);
    assert_eq!(v4.flags, FILTER_FLAG_PERSISTENT);
    let kinds: Vec<i32> = v4.conditions.iter().map(|condition| data_type(&condition.value)).collect();
    assert_eq!(kinds, vec![DATA_UINT32, DATA_UINT16, DATA_UINT8]);
    let loopback = to_wire(&first_with(Field::Flags)?)?;
    let first = loopback.conditions.first().ok_or("no condition")?;
    assert_eq!(first.match_type, MATCH_FLAGS_ALL_SET);
    assert_eq!(first.value, WireValue::Uint32(CONDITION_FLAG_IS_LOOPBACK));
    let dhcp = to_wire(&first_with(Field::AleUserId)?)?;
    assert!(dhcp
        .conditions
        .iter()
        .any(|condition| data_type(&condition.value) == DATA_SECURITY_DESCRIPTOR));
    let mut with_direction = first_with(Field::RemoteAddress)?;
    with_direction.conditions.push(Condition {
        field: Field::Direction,
        match_type: MatchType::Equal,
        value: ConditionValue::Direction(Direction::Outbound),
    });
    let direction = to_wire(&with_direction)?;
    assert!(direction
        .conditions
        .iter()
        .any(|condition| condition.field == DIRECTION_KEY && condition.value == WireValue::Uint32(DIRECTION_OUTBOUND)));
    let block = rendered()?.into_iter().find(|spec| spec.action == Action::Block).ok_or("no block")?;
    assert_eq!(to_wire(&block)?.weight, Some(BLOCK_WEIGHT));
    assert_eq!(to_wire(&block)?.action, ACTION_BLOCK);
    Ok(())
}


#[test]
fn the_ipv6_address_is_sixteen_bytes() -> TestResult {
    let spec = rendered()?
        .into_iter()
        .find(|spec| spec.layer == Layer::ConnectV6 && spec.conditions.iter().any(|condition| condition.field == Field::RemoteAddress))
        .ok_or("no v6 permit")?;
    let wire = to_wire(&spec)?;
    assert!(wire.conditions.iter().any(|condition| data_type(&condition.value) == DATA_BYTE_ARRAY16));
    Ok(())
}


#[test]
fn field_keys_are_distinct_and_unknown_keys_are_kept() -> TestResult {
    let fields = [
        Field::RemoteAddress,
        Field::RemotePort,
        Field::LocalPort,
        Field::Protocol,
        Field::Flags,
        Field::Direction,
        Field::AleUserId,
    ];
    fields.iter().for_each(|field| assert_eq!(field_from_key(field_key(*field)), *field));
    let mut keys: Vec<u128> = fields.iter().map(|field| field_key(*field)).collect();
    keys.sort_unstable();
    keys.dedup();
    assert_eq!(keys.len(), fields.len());
    assert_eq!(field_from_key(UNKNOWN_FIELD), Field::Other(UNKNOWN_FIELD));
    assert_eq!(field_key(Field::Other(UNKNOWN_FIELD)), UNKNOWN_FIELD);
    Ok(())
}


#[test]
fn match_types_and_actions_map_both_ways() -> TestResult {
    assert_eq!(match_from_raw(match_raw(MatchType::Equal)), MatchType::Equal);
    assert_eq!(match_from_raw(match_raw(MatchType::FlagsAllSet)), MatchType::FlagsAllSet);
    assert_eq!(match_from_raw(UNKNOWN_MATCH), MatchType::Other(UNKNOWN_MATCH));
    assert_eq!(match_raw(MatchType::Other(UNKNOWN_MATCH)), UNKNOWN_MATCH);
    assert_eq!(action_from_raw(ACTION_BLOCK), Action::Block);
    assert_eq!(action_from_raw(ACTION_PERMIT), Action::Permit);
    assert_eq!(action_from_raw(ACTION_CALLOUT_UNKNOWN), Action::Callout);
    assert_eq!(action_from_raw(ACTION_CALLOUT_TERMINATING), Action::Callout);
    assert_eq!(action_from_raw(ACTION_CALLOUT_INSPECTION), Action::Callout);
    assert_eq!(action_from_raw(UNKNOWN_ACTION), Action::Other);
    assert_eq!(action_raw(Action::Block), Some(ACTION_BLOCK));
    assert_eq!(action_raw(Action::Permit), Some(ACTION_PERMIT));
    assert_eq!(action_raw(Action::Callout), None);
    assert_eq!(action_raw(Action::Other), None);
    Ok(())
}


fn assert_reads_as_a_change(change: impl FnOnce(&mut WireFilter)) -> TestResult {
    let specs = rendered()?;
    let target = first_with(Field::RemoteAddress)?;
    let mut wire = to_wire(&target)?;
    change(&mut wire);
    let changed = from_wire(wire);
    assert_ne!(changed, target);
    let listing: Vec<FilterSpec> = specs.iter().filter(|spec| **spec != target).cloned().chain([changed]).collect();
    assert!(matches!(
        compare_listing(&specs, &listing),
        Err(IsolationError::Mismatch(MismatchReason::Differs { missing: 1, extra: 1 }))
    ));
    Ok(())
}


#[test]
fn a_narrowed_or_changed_filter_of_ours_never_reads_as_the_rendered_one() -> TestResult {
    assert_reads_as_a_change(|wire| {
        wire.conditions.iter_mut().for_each(|condition| condition.match_type = UNKNOWN_MATCH);
    })?;
    assert_reads_as_a_change(|wire| {
        wire.conditions
            .iter_mut()
            .for_each(|condition| condition.value = WireValue::Unsupported(UNKNOWN_TYPE));
    })?;
    assert_reads_as_a_change(|wire| {
        wire.conditions.iter_mut().for_each(|condition| condition.field = UNKNOWN_FIELD);
    })?;
    assert_reads_as_a_change(|wire| wire.weight = None)?;
    assert_reads_as_a_change(|wire| wire.action = UNKNOWN_ACTION)?;
    assert_reads_as_a_change(|wire| wire.declared_conditions = OVER_CAP)?;
    assert_reads_as_a_change(|wire| {
        wire.conditions.pop();
    })
}


#[test]
fn no_rendered_filter_reads_as_itself_after_any_change_the_parser_cannot_follow() -> TestResult {
    rendered()?.iter().try_for_each(|spec| -> TestResult {
        let wire = to_wire(spec)?;
        let changes: Vec<WireChange> = vec![
            Box::new(|filter| filter.weight = None),
            Box::new(|filter| filter.action = UNKNOWN_ACTION),
            Box::new(|filter| filter.declared_conditions += 1),
            Box::new(|filter| filter.flags = 0),
            Box::new(|filter| filter.provider = None),
            Box::new(|filter| {
                filter.conditions.pop();
                filter.declared_conditions = filter.conditions.len();
            }),
            Box::new(|filter| filter.conditions.iter_mut().for_each(|condition| condition.match_type = UNKNOWN_MATCH)),
        ];
        let applicable = changes.iter().filter(|change| {
            let mut changed = wire.clone();
            change(&mut changed);
            changed != wire
        });
        applicable.for_each(|change| {
            let mut changed = wire.clone();
            change(&mut changed);
            assert_ne!(&from_wire(changed), spec);
        });
        Ok(())
    })
}


#[test]
fn a_filter_with_more_conditions_than_were_read_gets_a_marker() -> TestResult {
    let mut wire = to_wire(&first_with(Field::RemoteAddress)?)?;
    let read = wire.conditions.len();
    wire.declared_conditions = OVER_CAP;
    let spec = from_wire(wire);
    assert_eq!(spec.conditions.len(), read + 1);
    assert!(spec.conditions.iter().any(|condition| condition.field == Field::Other(0)));
    Ok(())
}


#[test]
fn a_value_reads_by_its_field() -> TestResult {
    assert_eq!(value_from_wire(Field::Flags, WireValue::Uint32(1)), ConditionValue::Flags(1));
    assert_eq!(
        value_from_wire(Field::Direction, WireValue::Uint32(DIRECTION_INBOUND)),
        ConditionValue::Direction(Direction::Inbound)
    );
    assert_eq!(
        value_from_wire(Field::Direction, WireValue::Uint32(DIRECTION_OUTBOUND)),
        ConditionValue::Direction(Direction::Outbound)
    );
    assert_eq!(
        value_from_wire(Field::Direction, WireValue::Uint32(BAD_DIRECTION)),
        ConditionValue::Unsupported(DATA_UINT32)
    );
    assert_eq!(
        value_from_wire(Field::Direction, WireValue::Uint8(0)),
        ConditionValue::Unsupported(DATA_UINT8)
    );
    assert_eq!(
        value_from_wire(Field::Flags, WireValue::Blob(vec![1])),
        ConditionValue::Unsupported(DATA_SECURITY_DESCRIPTOR)
    );
    assert_eq!(
        value_from_wire(Field::AleUserId, WireValue::Blob(vec![1])),
        ConditionValue::Descriptor(vec![1])
    );
    assert_eq!(
        value_from_wire(Field::AleUserId, WireValue::Uint16(1)),
        ConditionValue::Unsupported(DATA_UINT16)
    );
    assert_eq!(value_from_wire(Field::RemotePort, WireValue::Uint8(1)), ConditionValue::Uint8(1));
    assert_eq!(value_from_wire(Field::RemotePort, WireValue::Uint16(1)), ConditionValue::Uint16(1));
    assert_eq!(value_from_wire(Field::RemotePort, WireValue::Uint32(1)), ConditionValue::Uint32(1));
    assert_eq!(
        value_from_wire(Field::RemoteAddress, WireValue::Array16([ARRAY_FILL; ADDRESS_BYTES])),
        ConditionValue::Bytes16([ARRAY_FILL; ADDRESS_BYTES])
    );
    assert_eq!(
        value_from_wire(Field::RemotePort, WireValue::Blob(vec![1])),
        ConditionValue::Unsupported(DATA_SECURITY_DESCRIPTOR)
    );
    assert_eq!(
        value_from_wire(Field::RemotePort, WireValue::Unsupported(UNKNOWN_TYPE)),
        ConditionValue::Unsupported(UNKNOWN_TYPE)
    );
    assert_eq!(data_type(&WireValue::Unsupported(UNKNOWN_TYPE)), UNKNOWN_TYPE);
    Ok(())
}


#[test]
fn what_isolation_never_renders_is_refused_by_name() -> TestResult {
    let callout = FilterSpec {
        action: Action::Callout,
        ..first_with(Field::RemoteAddress)?
    };
    assert!(matches!(to_wire(&callout), Err(IsolationError::Unrenderable)));
    let odd = FilterSpec {
        conditions: vec![Condition {
            field: Field::Protocol,
            match_type: MatchType::Equal,
            value: ConditionValue::Unsupported(UNKNOWN_TYPE),
        }],
        ..first_with(Field::RemoteAddress)?
    };
    assert!(matches!(to_wire(&odd), Err(IsolationError::Unrenderable)));
    let inbound = FilterSpec {
        conditions: vec![Condition {
            field: Field::Direction,
            match_type: MatchType::Equal,
            value: ConditionValue::Direction(Direction::Inbound),
        }],
        ..first_with(Field::RemoteAddress)?
    };
    let wire = to_wire(&inbound)?;
    assert_eq!(
        wire.conditions.first().map(|condition| &condition.value),
        Some(&WireValue::Uint32(DIRECTION_INBOUND))
    );
    assert_eq!(from_wire(wire), inbound);
    Ok(())
}


#[test]
fn platform_failures_are_named_by_kind() -> TestResult {
    assert!(matches!(
        windows_failure("op", RPC_S_SERVER_UNAVAILABLE),
        IsolationError::EngineUnavailable {
            code: RPC_S_SERVER_UNAVAILABLE
        }
    ));
    assert!(matches!(
        windows_failure("op", RPC_S_UNKNOWN_IF),
        IsolationError::EngineUnavailable { .. }
    ));
    assert!(matches!(
        windows_failure("op", EPT_S_NOT_REGISTERED),
        IsolationError::EngineUnavailable { .. }
    ));
    assert!(matches!(
        windows_failure("op", ERROR_SERVICE_NOT_ACTIVE),
        IsolationError::EngineUnavailable { .. }
    ));
    assert!(matches!(
        windows_failure("op", FWP_E_TIMEOUT),
        IsolationError::Timeout { operation: "op" }
    ));
    assert!(matches!(
        windows_failure("op", UNKNOWN_CODE),
        IsolationError::Windows {
            operation: "op",
            code: UNKNOWN_CODE
        }
    ));
    assert!(windows_failure("op", UNKNOWN_CODE).to_string().contains("0x5"));
    Ok(())
}


#[test]
fn the_descriptor_cap_holds_the_rendered_descriptor() -> TestResult {
    assert!(dhcp_descriptor().len() <= MAX_WIRE_DESCRIPTOR_BYTES);
    Ok(())
}


#[test]
fn a_descriptor_above_the_cap_is_refused_never_clamped() -> TestResult {
    assert_eq!(blob_size(0)?, 0);
    assert_eq!(usize::try_from(blob_size(MAX_WIRE_DESCRIPTOR_BYTES)?)?, MAX_WIRE_DESCRIPTOR_BYTES);
    assert!(matches!(blob_size(MAX_WIRE_DESCRIPTOR_BYTES + 1), Err(IsolationError::Unrenderable)));
    assert!(matches!(blob_size(usize::MAX), Err(IsolationError::Unrenderable)));
    Ok(())
}


#[test]
fn the_engine_set_indexed_bit_is_dropped_and_no_other_flag_bit_is() -> TestResult {
    let spec = rendered()?.into_iter().next().ok_or("no filter")?;
    let wire = to_wire(&spec)?;
    let indexed = WireFilter {
        flags: wire.flags | FILTER_FLAG_INDEXED,
        ..wire.clone()
    };
    assert_eq!(from_wire(indexed), spec);
    let disabled = WireFilter {
        flags: wire.flags | FILTER_FLAG_DISABLED,
        ..wire
    };
    assert_ne!(from_wire(disabled), spec);
    Ok(())
}


fn transport_permit(layer: Layer) -> Result<FilterSpec, Box<dyn std::error::Error>> {
    rendered()?
        .into_iter()
        .find(|spec| {
            spec.layer == layer
                && spec
                    .conditions
                    .iter()
                    .any(|condition| matches!(condition.value, ConditionValue::Range(_, _)))
        })
        .ok_or_else(|| "no transport permit with a range".into())
}


fn range_wire(layer: Layer) -> Result<(WireFilter, usize), Box<dyn std::error::Error>> {
    let wire = to_wire(&transport_permit(layer)?)?;
    let at = wire
        .conditions
        .iter()
        .position(|condition| matches!(condition.value, WireValue::Range(_, _)))
        .ok_or("no range condition")?;
    Ok((wire, at))
}


#[test]
fn a_range_is_encoded_as_a_uint16_range_with_the_range_match() -> TestResult {
    let (wire, at) = range_wire(Layer::InboundTransportV4)?;
    let condition = wire.conditions.get(at).ok_or("no condition")?;
    assert_eq!(condition.field, LOCAL_PORT_KEY);
    assert_eq!(condition.match_type, MATCH_RANGE);
    assert_eq!(condition.value, WireValue::Range(V4_RANGE.low, V4_RANGE.high));
    assert_eq!(data_type(&condition.value), DATA_RANGE);
    assert_eq!((MATCH_RANGE, DATA_RANGE), (PLATFORM_MATCH_RANGE, PLATFORM_RANGE_TYPE));
    let (v6, v6_at) = range_wire(Layer::InboundTransportV6)?;
    assert_eq!(
        v6.conditions.get(v6_at).map(|found| found.value.clone()),
        Some(WireValue::Range(V6_RANGE.low, V6_RANGE.high))
    );
    Ok(())
}


#[test]
fn a_range_with_non_uint16_bounds_reads_unsupported() -> TestResult {
    assert_eq!(
        range_value(DATA_UINT16, DATA_UINT16, TINY_LOW, TINY_HIGH),
        WireValue::Range(TINY_LOW, TINY_HIGH)
    );
    assert_eq!(
        range_value(DATA_UINT32, DATA_UINT16, TINY_LOW, TINY_HIGH),
        WireValue::Unsupported(DATA_RANGE)
    );
    assert_eq!(
        range_value(DATA_UINT16, DATA_UINT32, TINY_LOW, TINY_HIGH),
        WireValue::Unsupported(DATA_RANGE)
    );
    assert_eq!(
        range_value(DATA_UINT8, DATA_UINT8, TINY_LOW, TINY_HIGH),
        WireValue::Unsupported(DATA_RANGE)
    );
    let (mut wire, at) = range_wire(Layer::InboundTransportV4)?;
    let spec = from_wire(wire.clone());
    wire.conditions.get_mut(at).ok_or("no condition")?.value = range_value(DATA_UINT32, DATA_UINT32, V4_RANGE.low, V4_RANGE.high);
    let read = from_wire(wire);
    assert_ne!(read, spec);
    assert!(read
        .conditions
        .iter()
        .any(|condition| matches!(condition.value, ConditionValue::Unsupported(DATA_RANGE))));
    assert!(compare_listing(&[spec], &[read]).is_err());
    Ok(())
}


#[test]
fn a_range_read_with_low_and_high_swapped_or_on_another_field_never_matches() -> TestResult {
    let spec = transport_permit(Layer::InboundTransportV4)?;
    let (mut swapped, swapped_at) = range_wire(Layer::InboundTransportV4)?;
    swapped.conditions.get_mut(swapped_at).ok_or("no condition")?.value = WireValue::Range(V4_RANGE.high, V4_RANGE.low);
    assert_ne!(from_wire(swapped), spec);
    let (mut elsewhere, elsewhere_at) = range_wire(Layer::InboundTransportV4)?;
    elsewhere.conditions.get_mut(elsewhere_at).ok_or("no condition")?.field = REMOTE_PORT_KEY;
    assert_ne!(from_wire(elsewhere), spec);
    let (mut other_match, match_at) = range_wire(Layer::InboundTransportV4)?;
    other_match.conditions.get_mut(match_at).ok_or("no condition")?.match_type = MATCH_EQUAL;
    assert_ne!(from_wire(other_match), spec);
    Ok(())
}


#[test]
fn the_v4_range_never_stands_for_the_v6_layer() -> TestResult {
    let v4 = transport_permit(Layer::InboundTransportV4)?;
    let v6 = transport_permit(Layer::InboundTransportV6)?;
    assert_ne!(V4_RANGE, V6_RANGE);
    assert!(v4.conditions.contains(&Condition {
        field: Field::LocalPort,
        match_type: MatchType::Range,
        value: ConditionValue::Range(V4_RANGE.low, V4_RANGE.high),
    }));
    assert!(v6.conditions.contains(&Condition {
        field: Field::LocalPort,
        match_type: MatchType::Range,
        value: ConditionValue::Range(V6_RANGE.low, V6_RANGE.high),
    }));
    assert!(!v6
        .conditions
        .iter()
        .any(|condition| condition.value == ConditionValue::Range(V4_RANGE.low, V4_RANGE.high)));
    Ok(())
}
