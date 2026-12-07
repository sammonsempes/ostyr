#![cfg(unix)]

#[path = "support/logging.rs"]
mod logging;
#[path = "support/types.rs"]
mod types;


use logging::captured;
use serde_json::{json, Value};
use site_collector::error::{ForwardError, TrapFrameError};
use site_collector::forward::{event_line, forward_error_kind, forward_once, is_unknown_version, write_cursor};
use site_collector::forward_model::{ForwardLimits, ForwardReport};
use site_collector::listen::{handle_datagram, open_runtime, receive_buffer_len};
use site_collector::listen_model::{ListenerKind, ListenerSettings, Runtime};
use site_collector::model::{MAX_TRAP_BYTES, MAX_TRAP_FRAME_BYTES, MAX_VARBINDS_CEILING};
use site_collector::spool::{append, open_spool, read_from, spool_stats, sync_range};
use site_collector::spool_model::{Priority, Record, SpoolConfig, MAX_FRAME_BYTES};
use site_collector::trap_frame::{decode_trap_frame, encode_trap_frame, TrapFrame};
use site_collector::trap_listen::{handle_trap_datagram, handle_trap_with};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use tempfile::TempDir;
use time::OffsetDateTime;
use types::TestResult;


const V1_COLDSTART: &[u8] = include_bytes!("fixtures/snmp/v1_coldstart.bin");


const V1_ENTERPRISE: &[u8] = include_bytes!("fixtures/snmp/v1_enterprise.bin");


const V2C_TRAP: &[u8] = include_bytes!("fixtures/snmp/v2c_trap.bin");


const V2C_INFORM: &[u8] = include_bytes!("fixtures/snmp/v2c_inform.bin");


const V2C_COMMUNITY: &[u8] = include_bytes!("fixtures/snmp/v2c_community.bin");


const V2C_BIG: &[u8] = include_bytes!("fixtures/snmp/v2c_big_frame.bin");


const V2C_GET: &[u8] = include_bytes!("fixtures/snmp/v2c_get.bin");


const COMMUNITY_TEXT: &str = "Netw0rk-Site7";


const NOW_SECONDS: i64 = 1_800_000_000;


const NOW_MONOTONIC: u64 = 1_000_000;


const RATE: u64 = 1_000_000;


const SHARE: u64 = 99;


const UNKNOWN_SHARE: u64 = 50;


const SOURCES: usize = 4096;


const BATCH: usize = 500;


const SEGMENTS: u64 = 256;


const MANY: usize = 100;


const ONE_MIB: u64 = 1 << 20;


const TRAP_PORT: u16 = 162;


const SMALL_RATE: u64 = 10;


const RETRY_REQUEST_ID: u32 = 77;


const RETRIES: u32 = 2;


const SMALL_SHARE: u64 = 50;


const SOURCE_BURST: u64 = 5;


const FLOOD: usize = 20;


const FOUR: u64 = 4;


const YEAR: i32 = 2027;


const TWO_PARSE_DROPS: u64 = 2;


const HOST_A: u8 = 10;


const HOST_B: u8 = 11;


const HOST_NINE: u8 = 9;


const NOISE_BYTE: u8 = 0x30;


const UPTIME: u32 = 5;


const SEQUENCE_TWO: u64 = 2;


const NET_FIRST: u8 = 192;


const NET_THIRD: u8 = 2;


const UNKNOWN_FRAME_VERSION: u64 = 2;


const OVER_BOUND: usize = MAX_TRAP_FRAME_BYTES + 1;


const TOO_MANY_VARBINDS: usize = MAX_VARBINDS_CEILING + 1;


fn settings(kind: ListenerKind) -> ListenerSettings {
    ListenerSettings {
        listen: "127.0.0.1:0".to_owned(),
        kind,
        flow: Default::default(),
        tenant: "acme".to_owned(),
        rate_per_second: RATE,
        burst: RATE,
        source_share_percent: SHARE,
        unknown_share_percent: UNKNOWN_SHARE,
        max_sources: SOURCES,
        forward_batch_records: BATCH,
        drop_unknown: false,
        sources: Vec::new(),
        audit_file: None,
        spool_dir: None,
        agent_spool_file: None,
        heartbeat_file: None,
        bind_failed: Arc::default(),
    }
}


fn runtime_with(dir: &Path, settings: ListenerSettings) -> Result<Runtime, Box<dyn std::error::Error>> {
    let spool_dir = dir.join("spool");
    fs::create_dir_all(&spool_dir)?;
    let spool = open_spool(
        &spool_dir,
        SpoolConfig {
            segment_max_bytes: MAX_FRAME_BYTES,
            total_max_bytes: MAX_FRAME_BYTES * SEGMENTS,
        },
    )?;
    Ok(open_runtime(Arc::new(settings), spool)?)
}


fn peer(last: u8) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(NET_FIRST, 0, NET_THIRD, last)), TRAP_PORT)
}


fn host_a_mapped() -> Ipv6Addr {
    Ipv4Addr::new(NET_FIRST, 0, NET_THIRD, HOST_A).to_ipv6_mapped()
}


fn now() -> Result<OffsetDateTime, time::error::ComponentRange> {
    OffsetDateTime::from_unix_timestamp(NOW_SECONDS)
}


fn forward(runtime: &mut Runtime, agent_spool: &Path) -> Result<ForwardReport, Box<dyn std::error::Error>> {
    let limits = ForwardLimits {
        kind: ListenerKind::SnmpTrap,
        max_records: MANY,
        agent_spool_max_bytes: ONE_MIB,
    };
    Ok(forward_once(&mut runtime.spool, agent_spool, &limits, now()?, write_cursor, sync_range)?)
}


fn lines_of(path: &Path) -> Result<Vec<Value>, Box<dyn std::error::Error>> {
    fs::read_to_string(path)?.lines().map(|line| Ok(serde_json::from_str(line)?)).collect()
}


fn failing_encoder(_frame: &TrapFrame) -> Result<Vec<u8>, serde_json::Error> {
    serde_json::from_str::<Vec<u8>>("x")
}


fn record_value() -> Value {
    json!({
        "version": "V2c",
        "kind": "TrapV2",
        "trap_oid": "1.3.6.1.6.3.1.1.5.3",
        "agent_address": null,
        "uptime_ticks": UPTIME,
        "request_id": RETRY_REQUEST_ID,
        "varbinds": [{"oid": "1.3.6.1.2.1.2.2.1.1.7", "value": "7"}],
        "varbinds_omitted": 0
    })
}


fn with_key(mut value: Value, key: &str, replacement: Value) -> Value {
    if let Some(map) = value.as_object_mut() {
        map.insert(key.to_owned(), replacement);
    }
    value
}


fn frame_value() -> Value {
    json!({"v": 1, "source": "192.0.2.9", "record": record_value()})
}


fn frame_bytes(value: &Value) -> Result<Vec<u8>, serde_json::Error> {
    serde_json::to_vec(value)
}


fn frame_with(key: &str, value: Value) -> Result<Vec<u8>, serde_json::Error> {
    let mut frame = frame_value();
    if let Some(map) = frame.as_object_mut() {
        map.insert(key.to_owned(), value);
    }
    frame_bytes(&frame)
}


fn record_without_request_id() -> Value {
    let mut record = record_value();
    if let Some(map) = record.as_object_mut() {
        map.remove("request_id");
    }
    record
}


fn frame_without(key: &str) -> Result<Vec<u8>, serde_json::Error> {
    let mut frame = frame_value();
    if let Some(map) = frame.as_object_mut() {
        map.remove(key);
    }
    frame_bytes(&frame)
}


fn record_of_frame(sequence: u64, payload: Vec<u8>) -> Record {
    Record {
        priority: Priority::Low,
        sequence,
        payload,
    }
}


#[test]
fn the_snmp_trap_kind_is_named_in_the_settings_and_has_its_own_buffer() -> TestResult {
    assert_eq!(serde_json::from_str::<ListenerKind>("\"snmp_trap\"")?, ListenerKind::SnmpTrap);
    assert_eq!(receive_buffer_len(ListenerKind::SnmpTrap), MAX_TRAP_BYTES + 1);
    assert!(serde_json::from_str::<ListenerKind>("\"snmptrap\"").is_err());
    Ok(())
}


#[test]
fn v1_v2c_and_inform_datagrams_reach_the_agent_spool_as_trap_events() -> TestResult {
    let dir = TempDir::new()?;
    let mut runtime = runtime_with(dir.path(), settings(ListenerKind::SnmpTrap))?;
    [V1_COLDSTART, V1_ENTERPRISE, V2C_TRAP, V2C_INFORM]
        .iter()
        .for_each(|datagram| handle_datagram(&mut runtime, peer(HOST_A), datagram, NOW_MONOTONIC, YEAR));
    assert_eq!((runtime.stats.received, runtime.stats.accepted), (FOUR, FOUR));
    let agent_spool = dir.path().join("agent.spool");
    let report = forward(&mut runtime, &agent_spool)?;
    assert_eq!(report.forwarded, FOUR);
    let lines = lines_of(&agent_spool)?;
    assert_eq!(lines.len(), FOUR as usize);
    let kinds = lines
        .iter()
        .map(|line| line.pointer("/labels/snmp_kind").and_then(Value::as_str).unwrap_or("missing").to_owned())
        .collect::<Vec<_>>();
    assert_eq!(kinds, ["trap_v1", "trap_v1", "trap_v2", "inform"]);
    assert!(lines
        .iter()
        .all(|line| line.pointer("/event/dataset") == Some(&json!("collector.snmp_trap"))));
    assert!(lines.iter().all(|line| line.pointer("/source/ip") == Some(&json!("192.0.2.10"))));
    Ok(())
}


#[test]
fn a_frame_without_request_id_still_decodes_as_version_one() -> TestResult {
    let (_source, record) = decode_trap_frame(&frame_bytes(&with_key(frame_value(), "record", record_without_request_id()))?)?;
    assert_eq!(record.request_id, None);
    Ok(())
}


#[test]
fn a_retried_inform_keeps_the_same_request_id_in_both_events() -> TestResult {
    let dir = TempDir::new()?;
    let mut runtime = runtime_with(dir.path(), settings(ListenerKind::SnmpTrap))?;
    (0..RETRIES).for_each(|_| handle_datagram(&mut runtime, peer(HOST_A), V2C_INFORM, NOW_MONOTONIC, YEAR));
    let agent_spool = dir.path().join("agent.spool");
    forward(&mut runtime, &agent_spool)?;
    let lines = lines_of(&agent_spool)?;
    let keys = lines
        .iter()
        .map(|line| {
            ["/source/ip", "/labels/snmp_request_id", "/labels/snmp_uptime_ticks"]
                .iter()
                .map(|pointer| line.pointer(pointer).cloned().unwrap_or(Value::Null))
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>();
    assert_eq!(keys.len(), RETRIES as usize);
    assert_eq!(keys.first(), keys.get(1));
    assert!(keys.iter().flatten().all(|value| !value.is_null()));
    let sequences = lines.iter().map(|line| line.pointer("/labels/collector_sequence")).collect::<Vec<_>>();
    assert_ne!(sequences.first(), sequences.get(1));
    Ok(())
}


#[test]
fn the_community_reaches_no_spool_file_event_or_log() -> TestResult {
    let dir = TempDir::new()?;
    let mut runtime = runtime_with(dir.path(), settings(ListenerKind::SnmpTrap))?;
    let ((), log) = captured(|| {
        handle_datagram(&mut runtime, peer(HOST_B), V2C_COMMUNITY, NOW_MONOTONIC, YEAR);
        handle_datagram(
            &mut runtime,
            peer(HOST_B),
            V2C_COMMUNITY.split_last().map(|(_, rest)| rest).unwrap_or(b""),
            NOW_MONOTONIC,
            YEAR,
        );
    });
    assert_eq!((runtime.stats.accepted, runtime.stats.dropped_parse), (1, 1));
    let agent_spool = dir.path().join("agent.spool");
    forward(&mut runtime, &agent_spool)?;
    let spooled = fs::read_dir(dir.path().join("spool"))?
        .map(|entry| Ok(fs::read(entry?.path())?))
        .collect::<Result<Vec<_>, Box<dyn std::error::Error>>>()?;
    assert!(spooled.iter().all(|bytes| !String::from_utf8_lossy(bytes).contains(COMMUNITY_TEXT)));
    assert!(!fs::read_to_string(&agent_spool)?.contains(COMMUNITY_TEXT));
    assert!(fs::read_to_string(&agent_spool)?.contains("[redacted]"));
    assert!(!log.contains(COMMUNITY_TEXT), "{log}");
    Ok(())
}


#[test]
fn a_v4_mapped_peer_is_recorded_as_its_v4_address() -> TestResult {
    let dir = TempDir::new()?;
    let mut runtime = runtime_with(dir.path(), settings(ListenerKind::SnmpTrap))?;
    let mapped = SocketAddr::new(IpAddr::V6(host_a_mapped()), TRAP_PORT);
    handle_trap_datagram(&mut runtime, mapped, V2C_TRAP, NOW_MONOTONIC);
    let agent_spool = dir.path().join("agent.spool");
    forward(&mut runtime, &agent_spool)?;
    assert_eq!(
        lines_of(&agent_spool)?.first().and_then(|line| line.pointer("/source/ip").cloned()),
        Some(json!("192.0.2.10"))
    );
    Ok(())
}


#[test]
fn a_declared_source_is_stored_high_and_an_undeclared_one_low() -> TestResult {
    let dir = TempDir::new()?;
    let mut declared = settings(ListenerKind::SnmpTrap);
    declared.sources = vec![peer(HOST_A).ip()];
    let mut runtime = runtime_with(dir.path(), declared)?;
    handle_trap_datagram(&mut runtime, peer(HOST_A), V2C_TRAP, NOW_MONOTONIC);
    handle_trap_datagram(&mut runtime, peer(HOST_B), V2C_TRAP, NOW_MONOTONIC);
    let priorities = read_from(&runtime.spool, 0, MANY)?
        .iter()
        .map(|record| record.priority)
        .collect::<Vec<_>>();
    assert_eq!(priorities, [Priority::High, Priority::Low]);
    Ok(())
}


#[test]
fn a_flooding_source_is_limited_by_its_own_share_and_leaves_room_for_another() -> TestResult {
    let dir = TempDir::new()?;
    let mut limited = settings(ListenerKind::SnmpTrap);
    limited.rate_per_second = SMALL_RATE;
    limited.burst = SMALL_RATE;
    limited.source_share_percent = SMALL_SHARE;
    limited.sources = vec![peer(HOST_B).ip()];
    let mut runtime = runtime_with(dir.path(), limited)?;
    (0..FLOOD).for_each(|_| handle_trap_datagram(&mut runtime, peer(HOST_A), V2C_TRAP, NOW_MONOTONIC));
    assert_eq!(runtime.stats.accepted, SOURCE_BURST);
    assert_eq!(runtime.stats.dropped_rate, FLOOD as u64 - SOURCE_BURST);
    assert_eq!(spool_stats(&runtime.spool).next_sequence, SOURCE_BURST);
    handle_trap_datagram(&mut runtime, peer(HOST_B), V2C_TRAP, NOW_MONOTONIC);
    assert_eq!(runtime.stats.accepted, SOURCE_BURST + 1);
    Ok(())
}


#[test]
fn an_undeclared_source_is_dropped_when_only_declared_ones_are_wanted() -> TestResult {
    let dir = TempDir::new()?;
    let mut strict = settings(ListenerKind::SnmpTrap);
    strict.drop_unknown = true;
    let mut runtime = runtime_with(dir.path(), strict)?;
    handle_trap_datagram(&mut runtime, peer(HOST_A), V2C_TRAP, NOW_MONOTONIC);
    assert_eq!(
        (
            runtime.stats.dropped_unknown,
            runtime.stats.accepted,
            spool_stats(&runtime.spool).next_sequence
        ),
        (1, 0, 0)
    );
    Ok(())
}


#[test]
fn oversized_malformed_and_unsupported_datagrams_are_counted_and_never_stored() -> TestResult {
    let dir = TempDir::new()?;
    let mut runtime = runtime_with(dir.path(), settings(ListenerKind::SnmpTrap))?;
    let oversized = vec![NOISE_BYTE; MAX_TRAP_BYTES + 1];
    handle_trap_datagram(&mut runtime, peer(HOST_A), &oversized, NOW_MONOTONIC);
    assert_eq!(runtime.stats.dropped_too_long, 1);
    handle_trap_datagram(&mut runtime, peer(HOST_A), b"not a trap", NOW_MONOTONIC);
    handle_trap_datagram(&mut runtime, peer(HOST_A), V2C_GET, NOW_MONOTONIC);
    assert_eq!(runtime.stats.dropped_parse, TWO_PARSE_DROPS);
    assert_eq!((runtime.stats.accepted, spool_stats(&runtime.spool).next_sequence), (0, 0));
    Ok(())
}


#[test]
fn a_rendered_trap_over_the_frame_bound_is_counted_as_too_long() -> TestResult {
    let dir = TempDir::new()?;
    let mut runtime = runtime_with(dir.path(), settings(ListenerKind::SnmpTrap))?;
    handle_trap_datagram(&mut runtime, peer(HOST_A), V2C_BIG, NOW_MONOTONIC);
    assert_eq!(
        (
            runtime.stats.dropped_too_long,
            runtime.stats.accepted,
            spool_stats(&runtime.spool).next_sequence
        ),
        (1, 0, 0)
    );
    Ok(())
}


#[test]
fn an_encoder_failure_is_counted_and_logged_without_the_datagram() -> TestResult {
    let dir = TempDir::new()?;
    let mut runtime = runtime_with(dir.path(), settings(ListenerKind::SnmpTrap))?;
    let ((), log) = captured(|| handle_trap_with(&mut runtime, peer(HOST_A), V2C_COMMUNITY, NOW_MONOTONIC, failing_encoder));
    assert_eq!((runtime.stats.spool_errors, runtime.stats.accepted), (1, 0));
    assert!(log.contains("cannot encode a trap frame"), "{log}");
    assert!(!log.contains(COMMUNITY_TEXT), "{log}");
    Ok(())
}


#[test]
fn a_failing_spool_is_counted_and_logged() -> TestResult {
    let dir = TempDir::new()?;
    let mut runtime = runtime_with(dir.path(), settings(ListenerKind::SnmpTrap))?;
    fs::remove_dir_all(dir.path().join("spool"))?;
    let ((), log) = captured(|| (0..MANY).for_each(|_| handle_trap_datagram(&mut runtime, peer(HOST_A), V2C_COMMUNITY, NOW_MONOTONIC)));
    assert!(runtime.stats.spool_errors > 0);
    assert_eq!(runtime.stats.accepted + runtime.stats.spool_errors, MANY as u64);
    assert!(log.contains("cannot append a trap frame to the spool"), "{log}");
    assert!(!log.contains(COMMUNITY_TEXT), "{log}");
    Ok(())
}


#[test]
fn a_frame_round_trips_and_the_decode_is_strict() -> TestResult {
    let record = decode_trap_frame(&frame_bytes(&frame_value())?)?;
    assert_eq!(record.0, IpAddr::V4(Ipv4Addr::new(NET_FIRST, 0, NET_THIRD, HOST_NINE)));
    assert_eq!(record.1.uptime_ticks, UPTIME);
    let encoded = encode_trap_frame(&TrapFrame {
        version: 1,
        source: record.0,
        record: &record.1,
    })?;
    assert_eq!(decode_trap_frame(&encoded)?, record);
    assert!(matches!(
        decode_trap_frame(&vec![b' '; OVER_BOUND]),
        Err(TrapFrameError::TooLarge(OVER_BOUND))
    ));
    assert!(matches!(decode_trap_frame(b"[]"), Err(TrapFrameError::Json(_))));
    assert!(matches!(decode_trap_frame(&frame_without("v")?), Err(TrapFrameError::MissingVersion)));
    assert!(matches!(
        decode_trap_frame(&frame_with("v", json!("1"))?),
        Err(TrapFrameError::MissingVersion)
    ));
    assert!(matches!(
        decode_trap_frame(&frame_with("v", json!(UNKNOWN_FRAME_VERSION))?),
        Err(TrapFrameError::UnknownVersion(UNKNOWN_FRAME_VERSION))
    ));
    assert!(matches!(decode_trap_frame(&frame_without("source")?), Err(TrapFrameError::MissingSource)));
    assert!(matches!(
        decode_trap_frame(&frame_with("source", json!("x"))?),
        Err(TrapFrameError::Json(_))
    ));
    assert!(matches!(decode_trap_frame(&frame_without("record")?), Err(TrapFrameError::MissingRecord)));
    assert!(matches!(
        decode_trap_frame(&frame_with("tenant", json!("other"))?),
        Err(TrapFrameError::ExtraField)
    ));
    let unknown_field = with_key(record_value(), "community", json!("public"));
    assert!(matches!(
        decode_trap_frame(&frame_with("record", unknown_field)?),
        Err(TrapFrameError::Json(_))
    ));
    let crowded = with_key(
        record_value(),
        "varbinds",
        json!((0..TOO_MANY_VARBINDS).map(|_| json!({"oid": "1", "value": "1"})).collect::<Vec<_>>()),
    );
    assert!(matches!(
        decode_trap_frame(&frame_with("record", crowded)?),
        Err(TrapFrameError::TooManyVarbinds)
    ));
    Ok(())
}


#[test]
fn a_poison_frame_is_skipped_counted_and_passed_by_the_cursor() -> TestResult {
    let dir = TempDir::new()?;
    let mut runtime = runtime_with(dir.path(), settings(ListenerKind::SnmpTrap))?;
    append(&mut runtime.spool, Priority::Low, b"{bad")?;
    append(&mut runtime.spool, Priority::Low, &frame_with("v", json!(UNKNOWN_FRAME_VERSION))?)?;
    append(&mut runtime.spool, Priority::Low, &frame_bytes(&frame_value())?)?;
    let agent_spool = dir.path().join("agent.spool");
    let (outcome, log) = captured(|| forward(&mut runtime, &agent_spool));
    let report = outcome?;
    assert_eq!((report.forwarded, report.skipped_unparsable, report.skipped_unknown_version), (1, 1, 1));
    assert!(log.contains("the trap frame is not a strict trap record"), "{log}");
    assert_eq!(forward(&mut runtime, &agent_spool)?, ForwardReport::default());
    Ok(())
}


#[test]
fn trap_frame_errors_have_fixed_kinds_and_the_version_error_is_recognised() -> TestResult {
    let broken = event_line(&record_of_frame(0, b"{bad".to_vec()), ListenerKind::SnmpTrap, "epoch", now()?);
    let message = broken.as_ref().err().map(forward_error_kind).unwrap_or_else(|| "no error".to_owned());
    assert!(
        message.starts_with("the trap frame is not a strict trap record (Syntax, line 1, column"),
        "{message}"
    );
    let unknown = event_line(
        &record_of_frame(1, frame_with("v", json!(UNKNOWN_FRAME_VERSION))?),
        ListenerKind::SnmpTrap,
        "epoch",
        now()?,
    );
    assert!(unknown.as_ref().err().is_some_and(is_unknown_version));
    assert!(!broken.as_ref().err().is_some_and(is_unknown_version));
    let missing = event_line(
        &record_of_frame(SEQUENCE_TWO, frame_without("record")?),
        ListenerKind::SnmpTrap,
        "epoch",
        now()?,
    );
    assert_eq!(
        missing.as_ref().err().map(forward_error_kind).as_deref(),
        Some("the trap frame has no record")
    );
    assert!(matches!(missing, Err(ForwardError::TrapFrame(TrapFrameError::MissingRecord))));
    Ok(())
}
