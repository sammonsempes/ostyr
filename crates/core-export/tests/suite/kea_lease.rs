use crate::types::TestResult;
use core_export::collector_line::{
    check_collector_line, dataset_allowed, CollectorEvent, CollectorKind, CollectorLineError, KEA_DATASET, MAX_COLLECTOR_LINE_BYTES,
};
use serde_json::{json, Value};
use std::error::Error;


const LONG_LABEL_CHARS: usize = 300;


const LONG_DUID_CHARS: usize = 2000;


const EXTRA_BYTES: usize = 1;


const SEVERITY: u32 = 4;


const PORT: u16 = 53;


const OTHER_KINDS: [CollectorKind; 3] = [CollectorKind::Syslog, CollectorKind::Netflow, CollectorKind::SnmpTrap];


fn kea_event() -> Value {
    json!({
        "@timestamp": "2026-11-11T20:00:00Z",
        "ecs": {"version": "8.11"},
        "event": {
            "kind": "event", "category": ["network"], "type": ["info"], "action": "lease-assigned", "dataset": KEA_DATASET, "module": "kea",
            "start": "2026-11-11T20:00:00Z", "end": "2026-11-11T21:00:00Z"
        },
        "host": {"hostname": "pc01"},
        "source": {"ip": "10.0.0.7", "mac": "aa:bb:cc:dd:ee:ff"},
        "labels": {"subnet_id": "1", "duid": "00:01", "kea_hostname_raw": "Weird Name"}
    })
}


fn check(kind: CollectorKind, value: &Value) -> Result<CollectorEvent, CollectorLineError> {
    check_collector_line(kind, value.to_string().as_bytes())
}


fn insert(mut event: Value, path: &[&str], key: &str, value: Value) -> Result<Value, Box<dyn Error>> {
    let target = path.iter().try_fold(&mut event, |node, name| node.get_mut(*name)).ok_or("missing path")?;
    target.as_object_mut().ok_or("not an object")?.insert(key.to_owned(), value);
    Ok(event)
}


fn syslog_event() -> Value {
    json!({
        "@timestamp": "2026-11-11T20:00:00Z",
        "ecs": {"version": "8.11"},
        "event": {"kind": "event", "dataset": "syslog.auth", "module": "syslog", "severity": SEVERITY},
        "message": "hello",
        "host": {"name": "web01"}
    })
}


fn netflow_event() -> Value {
    json!({
        "@timestamp": "2026-11-11T20:00:00Z",
        "ecs": {"version": "8.11"},
        "event": {"kind": "event", "category": ["network"], "type": ["connection"], "dataset": "collector.netflow", "module": "collector"},
        "source": {"ip": "10.0.0.1", "port": 0},
        "destination": {"ip": "10.0.0.2", "port": PORT}
    })
}


fn trap_event() -> Value {
    json!({
        "@timestamp": "2026-11-11T20:00:00Z",
        "ecs": {"version": "8.11"},
        "event": {"kind": "event", "code": "1.3.6.1", "dataset": "collector.snmp_trap", "module": "collector"},
        "source": {"ip": "10.0.0.1"}
    })
}


#[test]
fn a_kea_lease_line_is_accepted_and_round_trips() -> TestResult {
    let accepted = check(CollectorKind::KeaLease, &kea_event())?;
    assert_eq!(serde_json::to_value(&accepted)?, kea_event());
    let minimal = json!({
        "@timestamp": "2026-11-11T20:00:00Z",
        "ecs": {"version": "8.11"},
        "event": {"kind": "event", "dataset": KEA_DATASET, "module": "kea", "category": ["network"], "type": ["info"]}
    });
    check(CollectorKind::KeaLease, &minimal)?;
    Ok(())
}


#[test]
fn every_kea_field_on_another_kind_is_refused() -> TestResult {
    let syslog_mac = insert(syslog_event(), &[], "source", json!({"mac": "aa:bb:cc:dd:ee:ff"}))?;
    let syslog_hostname = insert(syslog_event(), &["host"], "hostname", json!("pc01"))?;
    let syslog_action = insert(syslog_event(), &["event"], "action", json!("lease-assigned"))?;
    let flow_mac = insert(netflow_event(), &["source"], "mac", json!("aa:bb:cc:dd:ee:ff"))?;
    let flow_destination_mac = insert(netflow_event(), &["destination"], "mac", json!("aa:bb:cc:dd:ee:ff"))?;
    let flow_hostname = insert(netflow_event(), &[], "host", json!({"hostname": "pc01"}))?;
    let flow_action = insert(netflow_event(), &["event"], "action", json!("x"))?;
    let trap_mac = insert(trap_event(), &["source"], "mac", json!("aa:bb:cc:dd:ee:ff"))?;
    let trap_hostname = insert(trap_event(), &[], "host", json!({"hostname": "pc01"}))?;
    let trap_action = insert(trap_event(), &["event"], "action", json!("x"))?;
    let cases = [
        (CollectorKind::Syslog, syslog_mac),
        (CollectorKind::Syslog, syslog_hostname),
        (CollectorKind::Syslog, syslog_action),
        (CollectorKind::Netflow, flow_mac),
        (CollectorKind::Netflow, flow_destination_mac),
        (CollectorKind::Netflow, flow_hostname),
        (CollectorKind::Netflow, flow_action),
        (CollectorKind::SnmpTrap, trap_mac),
        (CollectorKind::SnmpTrap, trap_hostname),
        (CollectorKind::SnmpTrap, trap_action),
    ];
    cases
        .iter()
        .for_each(|(kind, event)| assert_eq!(check(*kind, event).err(), Some(CollectorLineError::FieldNotAllowed), "{event}"));
    Ok(())
}


#[test]
fn a_kea_line_with_a_field_the_reader_never_writes_is_refused() -> TestResult {
    let cases = [
        insert(kea_event(), &[], "destination", json!({"ip": "10.0.0.1"}))?,
        insert(kea_event(), &[], "network", json!({"transport": "udp"}))?,
        insert(kea_event(), &[], "message", json!("m"))?,
        insert(kea_event(), &["event"], "category", json!(["network", "host"]))?,
        insert(kea_event(), &["event"], "code", json!("1"))?,
        insert(kea_event(), &["event"], "severity", json!(1))?,
        insert(kea_event(), &["event"], "module", json!("collector"))?,
        insert(kea_event(), &["event"], "type", json!(["connection"]))?,
        insert(kea_event(), &["host"], "name", json!("h"))?,
        insert(kea_event(), &["source"], "port", json!(1))?,
        insert(kea_event(), &["source"], "bytes", json!(1))?,
        insert(kea_event(), &["source"], "packets", json!(1))?,
    ];
    cases.iter().for_each(|event| {
        assert_eq!(
            check(CollectorKind::KeaLease, event).err(),
            Some(CollectorLineError::FieldNotAllowed),
            "{event}"
        )
    });
    let unknown = insert(kea_event(), &["source"], "domain", json!("x"))?;
    assert!(matches!(check(CollectorKind::KeaLease, &unknown), Err(CollectorLineError::Shape { .. })));
    let unknown_top = insert(kea_event(), &[], "process", json!({}))?;
    assert!(matches!(
        check(CollectorKind::KeaLease, &unknown_top),
        Err(CollectorLineError::Shape { .. })
    ));
    Ok(())
}


#[test]
fn an_extra_kea_label_follows_the_key_grammar_only() -> TestResult {
    let extra = insert(kea_event(), &["labels"], "extra_label", json!("x"))?;
    check(CollectorKind::KeaLease, &extra)?;
    let bad = insert(kea_event(), &["labels"], "Bad-Key", json!("x"))?;
    assert_eq!(check(CollectorKind::KeaLease, &bad).err(), Some(CollectorLineError::LabelKey));
    Ok(())
}


#[test]
fn the_worst_case_kea_line_passes() -> TestResult {
    let named = insert(
        insert(kea_event(), &["labels"], "kea_hostname_raw", json!("a".repeat(LONG_LABEL_CHARS)))?,
        &["host"],
        "hostname",
        json!("h".repeat(LONG_LABEL_CHARS)),
    )?;
    let event = insert(
        insert(named, &["labels"], "duid", json!("0".repeat(LONG_DUID_CHARS)))?,
        &["labels"],
        "subnet_id",
        json!(u32::MAX.to_string()),
    )?;
    let line = event.to_string();
    assert!(line.len() < MAX_COLLECTOR_LINE_BYTES);
    check_collector_line(CollectorKind::KeaLease, line.as_bytes())?;
    Ok(())
}


#[test]
fn an_oversized_kea_line_is_too_long() -> TestResult {
    let mut line = kea_event().to_string().into_bytes();
    line.resize(MAX_COLLECTOR_LINE_BYTES + EXTRA_BYTES, b' ');
    assert_eq!(
        check_collector_line(CollectorKind::KeaLease, &line).err(),
        Some(CollectorLineError::TooLong)
    );
    Ok(())
}


#[test]
fn an_escaped_key_on_a_kea_line_is_refused() -> TestResult {
    let line = kea_event().to_string().replace("\"mac\"", "\"m\\u0061c\"");
    assert_eq!(
        check_collector_line(CollectorKind::KeaLease, line.as_bytes()).err(),
        Some(CollectorLineError::KeyEscape)
    );
    Ok(())
}


#[test]
fn the_kea_dataset_belongs_to_the_kea_kind_alone() -> TestResult {
    assert!(dataset_allowed(CollectorKind::KeaLease, KEA_DATASET));
    OTHER_KINDS.iter().for_each(|kind| assert!(!dataset_allowed(*kind, KEA_DATASET)));
    assert!(!dataset_allowed(CollectorKind::KeaLease, "collector.netflow"));
    assert!(!dataset_allowed(CollectorKind::KeaLease, "collector.snmp_trap"));
    assert!(!dataset_allowed(CollectorKind::KeaLease, "syslog.auth"));
    OTHER_KINDS
        .iter()
        .for_each(|kind| assert_eq!(check(*kind, &kea_event()).err(), Some(CollectorLineError::DatasetNotAllowed)));
    [syslog_event(), netflow_event(), trap_event()]
        .iter()
        .for_each(|event| assert_eq!(check(CollectorKind::KeaLease, event).err(), Some(CollectorLineError::DatasetNotAllowed)));
    Ok(())
}
