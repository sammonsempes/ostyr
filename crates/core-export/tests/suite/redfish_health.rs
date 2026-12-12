use crate::types::TestResult;
use core_export::collector_line::{
    check_collector_line, dataset_allowed, CollectorEvent, CollectorKind, CollectorLineError, MAX_COLLECTOR_LABELS, REDFISH_HEALTH_DATASET,
};
use serde_json::{json, Value};
use std::error::Error;


const OTHER_KINDS: [CollectorKind; 4] = [
    CollectorKind::Syslog,
    CollectorKind::Netflow,
    CollectorKind::SnmpTrap,
    CollectorKind::KeaLease,
];


const SEVERITY: u32 = 4;


fn redfish_event() -> Value {
    json!({
        "@timestamp": "2026-12-12T10:00:00Z",
        "ecs": {"version": "8.11"},
        "event": {"kind": "event", "dataset": REDFISH_HEALTH_DATASET, "module": "collector"},
        "labels": {"redfish_health": "degraded", "redfish_device": "chassis_1"}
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


#[test]
fn a_redfish_line_of_the_allowed_shape_is_accepted_and_round_trips() -> TestResult {
    let accepted = check(CollectorKind::RedfishHealth, &redfish_event())?;
    assert_eq!(serde_json::to_value(&accepted)?, redfish_event());
    Ok(())
}


#[test]
fn every_forbidden_field_alone_is_refused() -> TestResult {
    let cases = [
        insert(redfish_event(), &[], "message", json!("m"))?,
        insert(redfish_event(), &[], "host", json!({"name": "h"}))?,
        insert(redfish_event(), &[], "host", json!({"hostname": "h"}))?,
        insert(redfish_event(), &[], "source", json!({"ip": "10.0.0.1"}))?,
        insert(redfish_event(), &[], "destination", json!({"ip": "10.0.0.1"}))?,
        insert(redfish_event(), &[], "network", json!({"transport": "udp"}))?,
        insert(redfish_event(), &["event"], "action", json!("x"))?,
        insert(redfish_event(), &["event"], "category", json!(["network"]))?,
        insert(redfish_event(), &["event"], "type", json!(["info"]))?,
        insert(redfish_event(), &["event"], "severity", json!(SEVERITY))?,
        insert(redfish_event(), &["event"], "start", json!("2026-12-12T10:00:00Z"))?,
        insert(redfish_event(), &["event"], "end", json!("2026-12-12T10:00:00Z"))?,
        insert(redfish_event(), &["event"], "code", json!("1"))?,
    ];
    cases.iter().for_each(|event| {
        assert_eq!(
            check(CollectorKind::RedfishHealth, event).err(),
            Some(CollectorLineError::FieldNotAllowed),
            "{event}"
        )
    });
    Ok(())
}


#[test]
fn another_event_kind_or_module_is_refused() -> TestResult {
    let alert = insert(redfish_event(), &["event"], "kind", json!("alert"))?;
    let state = insert(redfish_event(), &["event"], "kind", json!("state"))?;
    let module = insert(redfish_event(), &["event"], "module", json!("redfish"))?;
    [alert, state, module].iter().for_each(|event| {
        assert_eq!(
            check(CollectorKind::RedfishHealth, event).err(),
            Some(CollectorLineError::FieldNotAllowed),
            "{event}"
        )
    });
    Ok(())
}


#[test]
fn the_redfish_dataset_belongs_to_the_redfish_kind_alone() -> TestResult {
    assert!(dataset_allowed(CollectorKind::RedfishHealth, REDFISH_HEALTH_DATASET));
    OTHER_KINDS
        .iter()
        .for_each(|kind| assert!(!dataset_allowed(*kind, REDFISH_HEALTH_DATASET)));
    [
        "collector.netflow",
        "collector.snmp_trap",
        "kea.lease",
        "syslog.auth",
        "collector.",
        "collector.redfish_healthx",
    ]
    .iter()
    .for_each(|dataset| assert!(!dataset_allowed(CollectorKind::RedfishHealth, dataset), "{dataset}"));
    OTHER_KINDS
        .iter()
        .for_each(|kind| assert_eq!(check(*kind, &redfish_event()).err(), Some(CollectorLineError::DatasetNotAllowed)));
    let netflow = insert(redfish_event(), &["event"], "dataset", json!("collector.netflow"))?;
    let kea = insert(redfish_event(), &["event"], "dataset", json!("kea.lease"))?;
    [netflow, kea].iter().for_each(|event| {
        assert_eq!(
            check(CollectorKind::RedfishHealth, event).err(),
            Some(CollectorLineError::DatasetNotAllowed)
        )
    });
    Ok(())
}


#[test]
fn label_keys_follow_the_grammar_and_the_cap_and_the_producer_label_is_reserved() -> TestResult {
    let bad = insert(redfish_event(), &["labels"], "Bad-Key", json!("x"))?;
    assert_eq!(check(CollectorKind::RedfishHealth, &bad).err(), Some(CollectorLineError::LabelKey));
    let reserved = insert(redfish_event(), &["labels"], "ostyr_producer", json!("forged"))?;
    assert_eq!(
        check(CollectorKind::RedfishHealth, &reserved).err(),
        Some(CollectorLineError::ReservedLabel)
    );
    let labels: serde_json::Map<String, Value> = (0..=MAX_COLLECTOR_LABELS).map(|i| (format!("k{i}"), json!("v"))).collect();
    let many = insert(redfish_event(), &[], "labels", Value::Object(labels))?;
    assert_eq!(check(CollectorKind::RedfishHealth, &many).err(), Some(CollectorLineError::TooManyLabels));
    let value = insert(redfish_event(), &["labels"], "redfish_health", json!("anything_goes"))?;
    check(CollectorKind::RedfishHealth, &value)?;
    Ok(())
}
