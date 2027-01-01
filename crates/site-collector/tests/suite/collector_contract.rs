use crate::types::TestResult;
use core_export::collector_line::{check_collector_line, CollectorKind, CollectorLineError, MAX_COLLECTOR_LABELS, MAX_COLLECTOR_LINE_BYTES};
use core_export::ecs::{to_json, EcsEvent};
use site_collector::event::{flow_events, trap_event};
use site_collector::flow_model::{FlowBatch, FlowRecord};
use site_collector::forward::build_event;
use site_collector::forward_model::FACILITY_NAMES;
use site_collector::model::{SyslogRecord, TrapKind, TrapRecord, TrapVarbind, TrapVersion, MAX_TRAP_FRAME_BYTES};
use site_collector::trap_frame::{encode_trap_frame, TrapFrame};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use time::OffsetDateTime;


const NOW_SECONDS: i64 = 1_800_000_000;


const PEER: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));


const PEER_V6: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff));


const PEER_MAPPED: IpAddr = IpAddr::V6(Ipv4Addr::new(192, 0, 2, 10).to_ipv6_mapped());


const CLAIMED: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 99);


const FLOW_SOURCE: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);


const FLOW_DESTINATION: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);


const SEVERITIES: usize = 8;


const MILLIS: i64 = 1000;


const HOST_CHARACTERS: usize = 300;


const APP_CHARACTERS: usize = 300;


const MESSAGE_CHARACTERS: usize = 5000;


const MANY_VARBINDS: usize = 24;


const OID_CHARACTERS: usize = 300;


const SHORT_VALUE: usize = 30;


const LONG_VALUE: usize = 1500;


const LOCAL7_DEBUG: u8 = 191;


const EPOCH: &str = "00112233445566778899aabbccddeeff";


const SEQUENCE: u64 = u64::MAX;


fn now() -> Result<OffsetDateTime, time::error::ComponentRange> {
    OffsetDateTime::from_unix_timestamp(NOW_SECONDS)
}


fn accepted(kind: CollectorKind, event: &EcsEvent) -> TestResult {
    let line = to_json(event)?;
    assert!(line.len() < MAX_COLLECTOR_LINE_BYTES);
    let decoded = check_collector_line(kind, line.as_bytes())?;
    assert!(decoded.labels.len() < MAX_COLLECTOR_LABELS);
    Ok(())
}


fn trap(version: TrapVersion, varbinds: Vec<TrapVarbind>) -> TrapRecord {
    TrapRecord {
        version,
        kind: TrapKind::Inform,
        trap_oid: "\"".repeat(OID_CHARACTERS),
        agent_address: Some(CLAIMED),
        uptime_ticks: u32::MAX,
        request_id: Some(u32::MAX),
        varbinds,
        varbinds_omitted: usize::MAX,
    }
}


fn varbinds(count: usize, value_length: usize) -> Vec<TrapVarbind> {
    (0..count)
        .map(|_| TrapVarbind {
            oid: "1.3.6.1.2.1.2.2.1.1.2".to_owned(),
            value: "\"".repeat(value_length),
        })
        .collect()
}


fn flow(start_ms: i64) -> FlowRecord {
    FlowRecord {
        source: IpAddr::V4(FLOW_SOURCE),
        destination: IpAddr::V4(FLOW_DESTINATION),
        next_hop: PEER,
        input_interface: u32::MAX,
        output_interface: u32::MAX,
        packets: u64::MAX,
        octets: u64::MAX,
        start_unix_ms: start_ms,
        end_unix_ms: start_ms,
        source_port: u16::MAX,
        destination_port: u16::MAX,
        tcp_flags: u8::MAX,
        protocol: u8::MAX,
        tos: u8::MAX,
        source_as: u32::MAX,
        destination_as: u32::MAX,
    }
}


#[test]
fn the_worst_syslog_line_passes() -> TestResult {
    let record = SyslogRecord {
        priority: LOCAL7_DEBUG,
        timestamp: Some(NOW_SECONDS),
        host: Some("!".repeat(HOST_CHARACTERS)),
        app: Some("\"".repeat(APP_CHARACTERS)),
        message: "\"".repeat(MESSAGE_CHARACTERS),
        structured_data: Vec::new(),
    };
    accepted(
        CollectorKind::Syslog,
        &build_event(SEQUENCE, EPOCH, &record, (Some(PEER_V6), None), now()?),
    )?;
    accepted(
        CollectorKind::Syslog,
        &build_event(SEQUENCE, EPOCH, &record, (Some(PEER_MAPPED), None), now()?),
    )
}


#[test]
fn every_facility_and_the_unknown_one_pass_or_are_refused_as_the_producer_names_them() -> TestResult {
    let results = (0..=u8::MAX)
        .map(|priority| {
            let record = SyslogRecord {
                priority,
                timestamp: None,
                host: None,
                app: None,
                message: "m".to_owned(),
                structured_data: Vec::new(),
            };
            let line = to_json(&build_event(1, EPOCH, &record, (Some(PEER), None), now()?))?;
            Ok(check_collector_line(CollectorKind::Syslog, line.as_bytes()).is_ok())
        })
        .collect::<Result<Vec<_>, Box<dyn std::error::Error>>>()?;
    let accepted_count = results.iter().filter(|accepted_line| **accepted_line).count();
    let facilities_with_priorities = FACILITY_NAMES.len() * SEVERITIES;
    assert_eq!(accepted_count, facilities_with_priorities);
    Ok(())
}


#[test]
fn the_worst_trap_lines_pass() -> TestResult {
    let many = trap(TrapVersion::V1, varbinds(MANY_VARBINDS, SHORT_VALUE));
    let long = trap(TrapVersion::V2c, varbinds(1, LONG_VALUE));
    [many, long].iter().try_for_each(|record| -> TestResult {
        let frame = encode_trap_frame(&TrapFrame {
            version: 1,
            source: PEER,
            record,
        })?;
        assert!(frame.len() <= MAX_TRAP_FRAME_BYTES);
        accepted(CollectorKind::SnmpTrap, &trap_event(record, PEER_V6, EPOCH, SEQUENCE, now()?))
    })
}


#[test]
fn the_worst_flow_lines_pass_clamped_or_not() -> TestResult {
    let now_ms = NOW_SECONDS * MILLIS;
    let batch = FlowBatch {
        export_unix_ms: now_ms,
        exporter_uptime_ms: u32::MAX,
        sequence: u32::MAX,
        engine_type: u8::MAX,
        engine_id: u8::MAX,
        sampling_mode: u16::MAX,
        sampling_interval: u16::MAX,
        records: vec![flow(now_ms), flow(0)],
    };
    flow_events(&batch, PEER_V6, EPOCH, SEQUENCE, now()?)
        .iter()
        .try_for_each(|event| accepted(CollectorKind::Netflow, event))
}


#[test]
fn a_line_of_one_kind_is_refused_by_another() -> TestResult {
    let record = SyslogRecord {
        priority: LOCAL7_DEBUG,
        timestamp: None,
        host: None,
        app: None,
        message: "m".to_owned(),
        structured_data: Vec::new(),
    };
    let line = to_json(&build_event(1, EPOCH, &record, (Some(PEER), None), now()?))?;
    assert_eq!(
        check_collector_line(CollectorKind::Netflow, line.as_bytes()).err(),
        Some(CollectorLineError::DatasetNotAllowed)
    );
    Ok(())
}
