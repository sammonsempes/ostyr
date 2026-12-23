use crate::types::TestResult;
use core_export::collector_line::{check_collector_line, CollectorKind};
use core_export::ecs::to_json;
use serde_json::Value;
use site_collector::error::{ForwardError, SyslogFrameError};
use site_collector::event::{flow_events, trap_event};
use site_collector::flow::parse_netflow_v5;
use site_collector::flow_model::FlowLimits;
use site_collector::forward::write_cursor;
use site_collector::forward::{build_event, event_line, forward_once};
use site_collector::forward_model::{ForwardLimits, ForwardReport};
use site_collector::listen::{handle_datagram, open_runtime};
use site_collector::listen_model::{
    ListenerKind, ListenerSettings, Runtime, DEFAULT_BURST, DEFAULT_FORWARD_BATCH_RECORDS, DEFAULT_MAX_SOURCES, DEFAULT_RATE_PER_SECOND,
    DEFAULT_SOURCE_SHARE_PERCENT,
};
use site_collector::model::{TrapKind, TrapRecord, TrapVersion, DEFAULT_UNKNOWN_SHARE_PERCENT, MAX_MESSAGE_BYTES};
use site_collector::spool::{append, open_spool, read_from, sync_range};
use site_collector::spool_model::{Priority, Record, SpoolConfig, MAX_FRAME_BYTES};
use site_collector::syslog_frame::{
    decode_syslog_frame, encode_syslog_frame, peer_bytes, SYSLOG_FRAME_HEADER_BYTES, SYSLOG_FRAME_MARK, SYSLOG_FRAME_MARK_V2,
    SYSLOG_FRAME_V2_HEADER_BYTES, SYSLOG_RECEIPT_BYTES,
};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use tempfile::TempDir;
use time::OffsetDateTime;


const YEAR: i32 = 2026;


const NOW_SECONDS: i64 = 1_800_000_000;


const PORT: u16 = 5140;


const FRAMES_IN_TOTAL: u64 = 3;


const MANY: usize = 100;


const ONE_MIB: u64 = 1 << 20;


const SHORT_FRAME: usize = 5;


const TWO: usize = 2;


const THREE: u64 = 3;


const HEADER_LEN: usize = 17;


const RECEIVED_MS: u64 = 1_800_000_000_123;


const FORWARD_LATER_SECONDS: i64 = 3600;


const MILLIS_PER_SECOND: u64 = 1000;


const YEAR_10000_MS: u64 = 253_402_300_800_000;


const LINE: &str = "<34>1 2026-11-10T10:00:00Z fw1 sshd - - - hello";


const NO_HOST_LINE: &str = "<34>1 2026-11-10T10:00:00Z - sshd - - - hello";


const OLD_LINE: &[u8] = b"<34>1 2026-11-10T10:00:00Z router1 sshd - - - hello";


const PEER_V4: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7));


const PEER_V6: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff));


const PEER_MAPPED: IpAddr = IpAddr::V6(Ipv4Addr::new(192, 0, 2, 7).to_ipv6_mapped());


struct Rig {
    _dir: TempDir,
    runtime: Runtime,
    agent_spool: PathBuf,
}


fn settings(kind: ListenerKind) -> ListenerSettings {
    ListenerSettings {
        listen: "127.0.0.1:0".to_owned(),
        kind,
        flow: FlowLimits::default(),
        tenant: "acme".to_owned(),
        rate_per_second: DEFAULT_RATE_PER_SECOND,
        burst: DEFAULT_BURST,
        source_share_percent: DEFAULT_SOURCE_SHARE_PERCENT,
        unknown_share_percent: DEFAULT_UNKNOWN_SHARE_PERCENT,
        max_sources: DEFAULT_MAX_SOURCES,
        forward_batch_records: DEFAULT_FORWARD_BATCH_RECORDS,
        drop_unknown: false,
        sources: Vec::new(),
        audit_file: None,
        spool_dir: None,
        agent_spool_file: None,
        heartbeat_file: None,
        bind_failed: Arc::default(),
    }
}


fn rig() -> Result<Rig, Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let spool_dir = dir.path().join("spool");
    fs::create_dir(&spool_dir)?;
    let spool = open_spool(
        &spool_dir,
        SpoolConfig {
            segment_max_bytes: MAX_FRAME_BYTES,
            total_max_bytes: MAX_FRAME_BYTES * FRAMES_IN_TOTAL,
        },
    )?;
    let runtime = open_runtime(Arc::new(settings(ListenerKind::Syslog)), spool)?;
    let agent_spool = dir.path().join("agent.spool");
    Ok(Rig {
        _dir: dir,
        runtime,
        agent_spool,
    })
}


fn now() -> Result<OffsetDateTime, time::error::ComponentRange> {
    OffsetDateTime::from_unix_timestamp(NOW_SECONDS)
}


fn limits() -> ForwardLimits {
    ForwardLimits {
        kind: ListenerKind::Syslog,
        max_records: MANY,
        agent_spool_max_bytes: ONE_MIB,
    }
}


fn send(rig: &mut Rig, peer: IpAddr, datagram: &[u8]) {
    handle_datagram(&mut rig.runtime, SocketAddr::new(peer, PORT), datagram, (0, Some(RECEIVED_MS)), YEAR);
}


fn forward(rig: &mut Rig) -> Result<(ForwardReport, Vec<Value>), Box<dyn std::error::Error>> {
    let report = forward_once(&mut rig.runtime.spool, &rig.agent_spool, &limits(), now()?, write_cursor, sync_range)?;
    let events = match fs::read_to_string(&rig.agent_spool) {
        Ok(text) => text.lines().map(serde_json::from_str).collect::<Result<Vec<Value>, _>>()?,
        Err(_) => Vec::new(),
    };
    Ok((report, events))
}


fn pointer<'a>(event: &'a Value, path: &str) -> Option<&'a Value> {
    event.pointer(path)
}


fn record(payload: Vec<u8>) -> Record {
    Record {
        priority: Priority::Low,
        sequence: 0,
        payload,
    }
}


#[test]
fn the_peer_is_stored_in_the_frame_and_reaches_host_ip_for_v4_v6_and_mapped() -> TestResult {
    let mut rig = rig()?;
    send(&mut rig, PEER_V4, LINE.as_bytes());
    send(&mut rig, PEER_V6, LINE.as_bytes());
    send(&mut rig, PEER_MAPPED, LINE.as_bytes());
    let (report, events) = forward(&mut rig)?;
    assert_eq!((report.forwarded, report.unframed, report.skipped_unparsable), (THREE, 0, 0));
    let texts = events
        .iter()
        .map(|event| pointer(event, "/host/ip/0").and_then(Value::as_str))
        .collect::<Vec<_>>();
    assert_eq!(
        texts,
        vec![Some("192.0.2.7"), Some("2001:db8:ffff:ffff:ffff:ffff:ffff:ffff"), Some("192.0.2.7")]
    );
    assert!(events
        .iter()
        .all(|event| pointer(event, "/host/ip").and_then(Value::as_array).map(Vec::len) == Some(1)));
    assert!(events
        .iter()
        .all(|event| pointer(event, "/host/name").and_then(Value::as_str) == Some("fw1")));
    Ok(())
}


#[test]
fn a_datagram_without_a_usable_host_still_gets_host_ip_and_the_golden_line_holds_an_array() -> TestResult {
    let mut rig = rig()?;
    send(&mut rig, PEER_V4, NO_HOST_LINE.as_bytes());
    send(&mut rig, PEER_V4, LINE.as_bytes());
    forward(&mut rig)?;
    let text = fs::read_to_string(&rig.agent_spool)?;
    let mut lines = text.lines();
    let first = lines.next().ok_or("no first line")?;
    let second = lines.next().ok_or("no second line")?;
    assert!(first.contains("\"host\":{\"ip\":[\"192.0.2.7\"]}"), "{first}");
    assert!(second.contains("\"host\":{\"name\":\"fw1\",\"ip\":[\"192.0.2.7\"]}"), "{second}");
    Ok(())
}


#[test]
fn the_spooled_bytes_grow_by_exactly_the_header_and_the_bound_is_on_the_datagram() -> TestResult {
    let mut rig = rig()?;
    let mut datagram = LINE.as_bytes().to_vec();
    datagram.resize(MAX_MESSAGE_BYTES, b'x');
    send(&mut rig, PEER_V4, &datagram);
    send(&mut rig, PEER_V4, LINE.as_bytes());
    let mut too_long = datagram.clone();
    too_long.push(b'x');
    send(&mut rig, PEER_V4, &too_long);
    let records = read_from(&rig.runtime.spool, 0, MANY)?;
    assert_eq!(records.len(), TWO);
    let sizes = records.iter().map(|stored| stored.payload.len()).collect::<Vec<_>>();
    assert_eq!(
        sizes,
        vec![
            MAX_MESSAGE_BYTES + SYSLOG_FRAME_V2_HEADER_BYTES,
            LINE.len() + SYSLOG_FRAME_V2_HEADER_BYTES
        ]
    );
    assert_eq!(rig.runtime.stats.dropped_too_long, 1);
    assert_eq!(
        (SYSLOG_FRAME_HEADER_BYTES, SYSLOG_FRAME_V2_HEADER_BYTES),
        (HEADER_LEN, HEADER_LEN + SYSLOG_RECEIPT_BYTES)
    );
    let (report, _events) = forward(&mut rig)?;
    assert_eq!(report.forwarded, TWO as u64);
    Ok(())
}


#[test]
fn an_old_unframed_record_is_forwarded_without_host_ip_and_counted() -> TestResult {
    let mut rig = rig()?;
    append(&mut rig.runtime.spool, Priority::Low, OLD_LINE)?;
    send(&mut rig, PEER_V4, LINE.as_bytes());
    let (report, events) = forward(&mut rig)?;
    assert_eq!((report.forwarded, report.unframed, report.skipped_unparsable), (TWO as u64, 1, 0));
    let old = events.first().ok_or("no old event")?;
    assert_eq!(pointer(old, "/host/name").and_then(Value::as_str), Some("router1"));
    assert!(pointer(old, "/host/ip").is_none());
    assert!(events.get(1).and_then(|event| pointer(event, "/host/ip")).is_some());
    Ok(())
}


#[test]
fn a_framed_record_cut_short_is_malformed_never_an_event() -> TestResult {
    let mut rig = rig()?;
    append(&mut rig.runtime.spool, Priority::Low, &[SYSLOG_FRAME_MARK; SHORT_FRAME])?;
    append(&mut rig.runtime.spool, Priority::Low, &[SYSLOG_FRAME_MARK; SYSLOG_FRAME_HEADER_BYTES - 1])?;
    append(&mut rig.runtime.spool, Priority::Low, &[SYSLOG_FRAME_MARK])?;
    let (report, events) = forward(&mut rig)?;
    assert_eq!((report.forwarded, report.skipped_unparsable), (0, THREE));
    assert!(events.is_empty());
    let short = event_line(&record(vec![SYSLOG_FRAME_MARK; SHORT_FRAME]), ListenerKind::Syslog, "ab", now()?);
    assert!(matches!(short, Err(ForwardError::SyslogFrame(SyslogFrameError::TooShort(SHORT_FRAME)))));
    Ok(())
}


#[test]
fn a_frame_whose_datagram_is_empty_is_malformed_through_the_parser() -> TestResult {
    let mut rig = rig()?;
    append(&mut rig.runtime.spool, Priority::Low, &encode_syslog_frame(PEER_V4, None, b""))?;
    let (report, events) = forward(&mut rig)?;
    assert_eq!((report.forwarded, report.skipped_unparsable), (0, 1));
    assert!(events.is_empty());
    assert!(matches!(
        event_line(&record(encode_syslog_frame(PEER_V4, None, b"")), ListenerKind::Syslog, "ab", now()?),
        Err(ForwardError::Parse(_))
    ));
    Ok(())
}


#[test]
fn frame_encoding_round_trips_and_reads_the_header_at_the_right_offset() -> TestResult {
    let frame = encode_syslog_frame(PEER_MAPPED, None, LINE.as_bytes());
    assert_eq!(frame.first(), Some(&SYSLOG_FRAME_MARK));
    assert_eq!(frame.get(1..SYSLOG_FRAME_HEADER_BYTES), Some(peer_bytes(PEER_V4).as_slice()));
    assert_eq!(frame.get(SYSLOG_FRAME_HEADER_BYTES..), Some(LINE.as_bytes()));
    assert_eq!(decode_syslog_frame(&frame)?, (Some(PEER_V4), None, LINE.as_bytes()));
    let v6 = encode_syslog_frame(PEER_V6, None, LINE.as_bytes());
    assert_eq!(decode_syslog_frame(&v6)?, (Some(PEER_V6), None, LINE.as_bytes()));
    assert_eq!(decode_syslog_frame(OLD_LINE)?, (None, None, OLD_LINE));
    assert_eq!(decode_syslog_frame(b"")?, (None, None, b"".as_slice()));
    let exact = vec![SYSLOG_FRAME_MARK; SYSLOG_FRAME_HEADER_BYTES];
    assert_eq!(decode_syslog_frame(&exact)?.2, b"".as_slice());
    Ok(())
}


#[test]
fn a_datagram_that_starts_with_the_mark_byte_is_dropped_before_the_spool() -> TestResult {
    let mut rig = rig()?;
    let mut forged = vec![SYSLOG_FRAME_MARK];
    forged.extend_from_slice(&peer_bytes(PEER_V6));
    forged.extend_from_slice(LINE.as_bytes());
    send(&mut rig, PEER_V4, &forged);
    assert_eq!(rig.runtime.stats.dropped_parse, 1);
    assert!(read_from(&rig.runtime.spool, 0, MANY)?.is_empty());
    Ok(())
}


#[test]
fn text_inside_the_datagram_and_a_hostname_never_choose_host_ip() -> TestResult {
    let mut rig = rig()?;
    let mut forged_prefix = LINE.as_bytes().to_vec();
    forged_prefix.push(SYSLOG_FRAME_MARK);
    forged_prefix.extend_from_slice(&peer_bytes(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    send(&mut rig, PEER_V4, &forged_prefix);
    send(&mut rig, PEER_V4, b"<34>1 2026-11-10T10:00:00Z 203.0.113.9 sshd - - - hello");
    let (report, events) = forward(&mut rig)?;
    assert_eq!(report.forwarded, TWO as u64);
    assert!(events
        .iter()
        .all(|event| pointer(event, "/host/ip/0").and_then(Value::as_str) == Some("192.0.2.7")));
    assert_eq!(
        events.get(1).and_then(|event| pointer(event, "/host/name")).and_then(Value::as_str),
        Some("203.0.113.9")
    );
    Ok(())
}


fn trap_record() -> TrapRecord {
    TrapRecord {
        version: TrapVersion::V2c,
        kind: TrapKind::TrapV2,
        uptime_ticks: 1,
        trap_oid: "1.3.6.1".to_owned(),
        agent_address: None,
        request_id: None,
        varbinds: Vec::new(),
        varbinds_omitted: 0,
    }
}


#[test]
fn a_trap_event_keeps_source_ip_and_gains_the_same_host_ip() -> TestResult {
    let event = trap_event(&trap_record(), PEER_V4, "ab", 0, now()?);
    let source = event.source.and_then(|endpoint| endpoint.ip);
    let host_ips = event.host.map(|host| host.ip);
    assert_eq!(source.as_deref(), Some("192.0.2.7"));
    assert_eq!(host_ips, Some(vec!["192.0.2.7".to_owned()]));
    let mapped = trap_event(&trap_record(), PEER_MAPPED, "ab", 0, now()?);
    assert_eq!(mapped.host.map(|peer_host| peer_host.ip), Some(vec!["192.0.2.7".to_owned()]));
    Ok(())
}


#[test]
fn a_flow_event_keeps_the_traffic_source_and_names_the_exporter_in_host_ip() -> TestResult {
    let datagram = fs::read(format!("{}/tests/fixtures/netflow/v5-softflowd.bin", env!("CARGO_MANIFEST_DIR")))?;
    let batch = parse_netflow_v5(&datagram, &FlowLimits::default())?;
    let events = flow_events(&batch, PEER_MAPPED, "ab", 0, now()?);
    let event = events.first().ok_or("no event")?;
    assert_eq!(event.source.as_ref().and_then(|endpoint| endpoint.ip.as_deref()), Some("127.0.0.1"));
    assert_eq!(event.host.as_ref().map(|host| host.ip.clone()), Some(vec!["192.0.2.7".to_owned()]));
    let direct = flow_events(&batch, PEER_V4, "ab", 0, now()?);
    let label = direct.first().and_then(|first| first.labels.get("netflow_exporter_ip"));
    assert_eq!(label.map(String::as_str), Some("192.0.2.7"));
    Ok(())
}


fn parsed(line: &str) -> Result<site_collector::model::SyslogRecord, Box<dyn std::error::Error>> {
    Ok(site_collector::parse::parse_syslog(line.as_bytes(), YEAR)?)
}


#[test]
fn a_version_2_frame_round_trips_and_older_forms_still_decode() -> TestResult {
    let frame = encode_syslog_frame(PEER_V4, Some(RECEIVED_MS), LINE.as_bytes());
    assert_eq!(frame.first(), Some(&SYSLOG_FRAME_MARK_V2));
    assert_eq!(frame.get(1..SYSLOG_FRAME_HEADER_BYTES), Some(peer_bytes(PEER_V4).as_slice()));
    assert_eq!(
        frame.get(SYSLOG_FRAME_HEADER_BYTES..SYSLOG_FRAME_V2_HEADER_BYTES),
        Some(RECEIVED_MS.to_be_bytes().as_slice())
    );
    assert_eq!(frame.get(SYSLOG_FRAME_V2_HEADER_BYTES..), Some(LINE.as_bytes()));
    assert_eq!(decode_syslog_frame(&frame)?, (Some(PEER_V4), Some(RECEIVED_MS), LINE.as_bytes()));
    let version_1 = encode_syslog_frame(PEER_V6, None, LINE.as_bytes());
    assert_eq!(version_1.first(), Some(&SYSLOG_FRAME_MARK));
    assert_eq!(decode_syslog_frame(&version_1)?, (Some(PEER_V6), None, LINE.as_bytes()));
    assert_eq!(decode_syslog_frame(OLD_LINE)?, (None, None, OLD_LINE));
    let exact = vec![SYSLOG_FRAME_MARK_V2; SYSLOG_FRAME_V2_HEADER_BYTES];
    assert_eq!(decode_syslog_frame(&exact)?.2, b"".as_slice());
    Ok(())
}


#[test]
fn a_version_2_frame_one_byte_short_is_too_short() -> TestResult {
    let cut_in_peer = vec![SYSLOG_FRAME_MARK_V2; SYSLOG_FRAME_HEADER_BYTES - 1];
    assert!(matches!(decode_syslog_frame(&cut_in_peer), Err(SyslogFrameError::TooShort(len)) if len == SYSLOG_FRAME_HEADER_BYTES - 1));
    let short = vec![SYSLOG_FRAME_MARK_V2; SYSLOG_FRAME_V2_HEADER_BYTES - 1];
    assert!(matches!(
        decode_syslog_frame(&short),
        Err(SyslogFrameError::TooShort(len)) if len == SYSLOG_FRAME_V2_HEADER_BYTES - 1
    ));
    let mut rig = rig()?;
    append(&mut rig.runtime.spool, Priority::Low, &short)?;
    let (report, events) = forward(&mut rig)?;
    assert_eq!((report.forwarded, report.skipped_unparsable), (0, 1));
    assert!(events.is_empty());
    Ok(())
}


#[test]
fn ingested_is_the_receipt_time_while_the_timestamp_follows_the_header_and_the_forward_clock_is_unused() -> TestResult {
    let mut rig = rig()?;
    send(&mut rig, PEER_V4, b"<34>1 2026-12-21T11:00:00Z fw1 sshd - - - ahead");
    send(&mut rig, PEER_V4, b"<34>1 2026-01-01T00:00:00Z fw1 sshd - - - behind");
    let forward_clock = OffsetDateTime::from_unix_timestamp(i64::try_from(RECEIVED_MS / MILLIS_PER_SECOND)? + FORWARD_LATER_SECONDS)?;
    let report = forward_once(
        &mut rig.runtime.spool,
        &rig.agent_spool,
        &limits(),
        forward_clock,
        write_cursor,
        sync_range,
    )?;
    assert_eq!((report.forwarded, report.no_receipt), (TWO as u64, 0));
    let text = fs::read_to_string(&rig.agent_spool)?;
    let events = text.lines().map(serde_json::from_str).collect::<Result<Vec<Value>, _>>()?;
    let ingested = events
        .iter()
        .map(|event| pointer(event, "/event/ingested").and_then(Value::as_str))
        .collect::<Vec<_>>();
    assert_eq!(ingested, vec![Some("2027-01-15T08:00:00.123Z"); TWO]);
    let stamps = events
        .iter()
        .map(|event| pointer(event, "/@timestamp").and_then(Value::as_str))
        .collect::<Vec<_>>();
    assert_eq!(stamps, vec![Some("2026-12-21T11:00:00Z"), Some("2026-01-01T00:00:00Z")]);
    Ok(())
}


#[test]
fn a_record_without_a_receipt_time_has_no_ingested_and_is_counted() -> TestResult {
    let mut rig = rig()?;
    append(
        &mut rig.runtime.spool,
        Priority::Low,
        &encode_syslog_frame(PEER_V4, None, LINE.as_bytes()),
    )?;
    append(&mut rig.runtime.spool, Priority::Low, OLD_LINE)?;
    send(&mut rig, PEER_V4, LINE.as_bytes());
    let (report, events) = forward(&mut rig)?;
    assert_eq!((report.forwarded, report.no_receipt, report.unframed), (THREE, TWO as u64, 1));
    let present = events.iter().map(|event| pointer(event, "/event/ingested").is_some()).collect::<Vec<_>>();
    assert_eq!(present, vec![false, false, true]);
    Ok(())
}


#[test]
fn an_unrepresentable_receipt_time_gives_no_ingested_and_no_panic() -> TestResult {
    let record = parsed(LINE)?;
    [i64::MAX as u64, u64::MAX, YEAR_10000_MS]
        .iter()
        .try_for_each(|milliseconds| -> TestResult {
            let event = build_event(1, "ab", &record, (Some(PEER_V4), Some(*milliseconds)), now()?);
            assert!(event.event.ingested.is_none(), "{milliseconds}");
            Ok(())
        })?;
    let last = build_event(1, "ab", &record, (Some(PEER_V4), Some(YEAR_10000_MS - 1)), now()?);
    assert!(last.event.ingested.is_some());
    let line = to_json(&build_event(1, "ab", &record, (Some(PEER_V4), Some(RECEIVED_MS)), now()?))?;
    check_collector_line(CollectorKind::Syslog, line.as_bytes())?;
    Ok(())
}


#[test]
fn a_datagram_naming_ingested_cannot_set_it() -> TestResult {
    let mut rig = rig()?;
    send(
        &mut rig,
        PEER_V4,
        b"<34>1 2026-12-21T11:00:00Z fw1 sshd - - [meta ingested=\"1999-01-01T00:00:00Z\"] event.ingested=1999-01-01T00:00:00Z",
    );
    let (_report, events) = forward(&mut rig)?;
    let event = events.first().ok_or("no event")?;
    assert_eq!(
        pointer(event, "/event/ingested").and_then(Value::as_str),
        Some("2027-01-15T08:00:00.123Z")
    );
    assert!(pointer(event, "/labels/ingested").is_none());
    Ok(())
}
