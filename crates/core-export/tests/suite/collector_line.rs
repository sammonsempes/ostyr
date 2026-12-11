use crate::types::TestResult;
use core_export::collector_line::{
    category_name, check_collector_line, dataset_allowed, label_fault, CollectorEvent, CollectorKind, CollectorLineError, FACILITY_NAMES,
    MAX_COLLECTOR_ARRAY_ITEMS, MAX_COLLECTOR_DEPTH, MAX_COLLECTOR_LABELS, MAX_COLLECTOR_LINE_BYTES, MAX_LABEL_KEY_BYTES, NETFLOW_DATASET,
    SNMP_TRAP_DATASET,
};
use serde_json::error::Category;
use serde_json::{json, Map, Value};
use std::error::Error;


const MARKER: &str = "SECRETMARKER4242";


const BACKSLASH: char = '\\';


const SEVERITY: u32 = 3;


const SOURCE_PORT: u16 = 1234;


const DESTINATION_PORT: u16 = 53;


const BYTES: u64 = 400;


const PACKETS: u64 = 3;


const INVALID_FIRST: u8 = 0xff;


const INVALID_SECOND: u8 = 0xfe;


const OVERSIZED_EXTRA: usize = 10;


const BASE: &str = r#""@timestamp":"2026-11-11T20:31:54Z","ecs":{"version":"8.11"}"#;


fn full_event(dataset: &str) -> Value {
    json!({
        "@timestamp": "2026-11-11T20:31:54.274Z",
        "ecs": {"version": "8.11"},
        "event": {
            "kind": "event",
            "code": "1.3.6.1",
            "category": ["network"],
            "type": ["connection"],
            "dataset": dataset,
            "module": "collector",
            "severity": SEVERITY,
            "start": "2026-11-11T20:31:54.269Z",
            "end": "2026-11-11T20:31:54.274Z"
        },
        "message": "hello",
        "host": {"name": "web01"},
        "source": {"ip": "10.0.0.1", "port": SOURCE_PORT, "bytes": BYTES, "packets": PACKETS},
        "destination": {"ip": "10.0.0.2", "port": DESTINATION_PORT},
        "network": {"transport": "udp"},
        "labels": {"collector_epoch": "ab", "collector_sequence": "7"}
    })
}


fn check(kind: CollectorKind, value: &Value) -> Result<CollectorEvent, CollectorLineError> {
    check_collector_line(kind, value.to_string().as_bytes())
}


fn with_field(path: &[&str], key: &str, value: Value) -> Result<Value, Box<dyn Error>> {
    let mut event = full_event("syslog.auth");
    let target = path.iter().try_fold(&mut event, |node, name| node.get_mut(*name)).ok_or("missing path")?;
    target.as_object_mut().ok_or("not an object")?.insert(key.to_owned(), value);
    Ok(event)
}


fn refused(kind: CollectorKind, bytes: &[u8]) -> Result<CollectorLineError, Box<dyn Error>> {
    check_collector_line(kind, bytes).err().ok_or_else(|| "line was accepted".into())
}


fn labels_of(count: usize) -> Value {
    Value::Object(
        (0..count)
            .map(|index| (format!("k{index}"), Value::String("v".to_owned())))
            .collect::<Map<_, _>>(),
    )
}


#[test]
fn each_kind_accepts_its_own_dataset_and_round_trips() -> TestResult {
    let kinds = [
        (CollectorKind::Syslog, "syslog.auth"),
        (CollectorKind::Netflow, NETFLOW_DATASET),
        (CollectorKind::SnmpTrap, SNMP_TRAP_DATASET),
    ];
    kinds.iter().try_for_each(|(kind, dataset)| -> TestResult {
        let original = full_event(dataset);
        let decoded = check(*kind, &original)?;
        assert_eq!(serde_json::to_value(&decoded)?, original);
        Ok(())
    })
}


#[test]
fn a_minimal_event_is_accepted() -> TestResult {
    let minimal = json!({"@timestamp": "2026-11-11T20:31:54Z", "ecs": {"version": "8.11"}, "event": {"dataset": "collector.netflow"}});
    let decoded = check(CollectorKind::Netflow, &minimal)?;
    assert!(decoded.labels.is_empty());
    Ok(())
}


#[test]
fn every_facility_is_a_syslog_dataset_and_nothing_else_is() -> TestResult {
    assert!(FACILITY_NAMES
        .iter()
        .all(|name| dataset_allowed(CollectorKind::Syslog, &format!("syslog.{name}"))));
    assert!(!dataset_allowed(CollectorKind::Syslog, "syslog.unknown"));
    assert!(!dataset_allowed(CollectorKind::Syslog, "syslog"));
    assert!(!dataset_allowed(CollectorKind::Syslog, "syslog.auth.extra"));
    Ok(())
}


#[test]
fn unknown_field_is_refused_at_every_level() -> TestResult {
    let levels: &[&[&str]] = &[&[], &["ecs"], &["event"], &["host"], &["source"], &["destination"], &["network"]];
    levels.iter().try_for_each(|path| -> TestResult {
        let event = with_field(path, "surprise", json!("x"))?;
        assert!(matches!(check(CollectorKind::Syslog, &event), Err(CollectorLineError::Shape { .. })));
        Ok(())
    })
}


#[test]
fn agent_owned_shapes_are_refused() -> TestResult {
    let forged = [
        json!({"@timestamp": "2026-11-11T20:31:54Z", "ecs": {"version": "8.11"}, "event": {"dataset": "ostyr.agent.command"}, "ostyr": {"agent": {}}}),
        json!({"@timestamp": "2026-11-11T20:31:54Z", "ecs": {"version": "8.11"}, "event": {"dataset": "agent.fim"}, "file": {"path": "/etc/passwd"}}),
        with_field(&[], "process", json!({"pid": 1}))?,
        with_field(&[], "agent", json!({"id": "x"}))?,
        with_field(&[], "user", json!({"name": "root"}))?,
        with_field(&[], "rule", json!({"id": "r"}))?,
        with_field(&[], "sysmon", json!({"a": "b"}))?,
    ];
    forged
        .iter()
        .for_each(|event| assert!(matches!(check(CollectorKind::Syslog, event), Err(CollectorLineError::Shape { .. }))));
    let dataset_only = json!({"@timestamp": "2026-11-11T20:31:54Z", "ecs": {"version": "8.11"}, "event": {"dataset": "agent.fim"}});
    assert_eq!(
        check(CollectorKind::Syslog, &dataset_only).err(),
        Some(CollectorLineError::DatasetNotAllowed)
    );
    Ok(())
}


#[test]
fn foreign_and_cross_kind_datasets_are_refused() -> TestResult {
    let cases = [
        (CollectorKind::Syslog, "collector.netflow"),
        (CollectorKind::Netflow, "syslog.auth"),
        (CollectorKind::Netflow, "collector.snmp_trap"),
        (CollectorKind::SnmpTrap, "collector.netflow"),
        (CollectorKind::SnmpTrap, "ostyr.agent.command"),
    ];
    cases
        .iter()
        .for_each(|(kind, dataset)| assert_eq!(check(*kind, &full_event(dataset)).err(), Some(CollectorLineError::DatasetNotAllowed)));
    Ok(())
}


#[test]
fn a_missing_dataset_is_refused() -> TestResult {
    let event = json!({"@timestamp": "2026-11-11T20:31:54Z", "ecs": {"version": "8.11"}, "event": {}});
    assert_eq!(check(CollectorKind::Syslog, &event).err(), Some(CollectorLineError::DatasetNotAllowed));
    Ok(())
}


#[test]
fn label_keys_follow_the_grammar() -> TestResult {
    let long = "a".repeat(MAX_LABEL_KEY_BYTES + 1);
    let bad = ["", "Upper", "has-dash", "dot.ted", "sp ace", "ключ", long.as_str()];
    bad.iter().try_for_each(|key| -> TestResult {
        let event = with_field(&[], "labels", json!({ *key: "v" }))?;
        assert_eq!(check(CollectorKind::Syslog, &event).err(), Some(CollectorLineError::LabelKey));
        Ok(())
    })?;
    let longest = "a".repeat(MAX_LABEL_KEY_BYTES);
    let accepted = with_field(&[], "labels", json!({ longest: "v", "a_9": "v" }))?;
    assert!(check(CollectorKind::Syslog, &accepted).is_ok());
    assert_eq!(label_fault("fine_1"), None);
    Ok(())
}


#[test]
fn the_producer_label_is_refused_plain_and_escaped() -> TestResult {
    let event = with_field(&[], "labels", json!({"ostyr_producer": "site-collector/syslog"}))?;
    assert_eq!(check(CollectorKind::Syslog, &event).err(), Some(CollectorLineError::ReservedLabel));
    let key = format!("{BACKSLASH}u006fstyr_producer");
    let escaped = format!(r#"{{{BASE},"event":{{"dataset":"syslog.auth"}},"labels":{{"{key}":"x"}}}}"#);
    assert_eq!(refused(CollectorKind::Syslog, escaped.as_bytes())?, CollectorLineError::KeyEscape);
    Ok(())
}


#[test]
fn too_many_labels_are_refused_and_the_limit_fits() -> TestResult {
    let over = with_field(&[], "labels", labels_of(MAX_COLLECTOR_LABELS + 1))?;
    assert_eq!(check(CollectorKind::Syslog, &over).err(), Some(CollectorLineError::TooManyLabels));
    let fits = with_field(&[], "labels", labels_of(MAX_COLLECTOR_LABELS))?;
    assert!(check(CollectorKind::Syslog, &fits).is_ok());
    Ok(())
}


#[test]
fn many_empty_labels_of_a_small_line_are_counted_before_the_typed_decode() -> TestResult {
    let body = (0..=MAX_COLLECTOR_LABELS)
        .map(|index| format!("\"{index}\":\"\""))
        .collect::<Vec<_>>()
        .join(",");
    let line = format!(r#"{{"labels":{{{body}}}}}"#);
    assert_eq!(refused(CollectorKind::Syslog, line.as_bytes())?, CollectorLineError::TooManyLabels);
    Ok(())
}


#[test]
fn too_many_array_items_are_refused_and_the_limit_fits() -> TestResult {
    let over = with_field(&["event"], "category", Value::Array(vec![json!("x"); MAX_COLLECTOR_ARRAY_ITEMS + 1]))?;
    assert_eq!(check(CollectorKind::Syslog, &over).err(), Some(CollectorLineError::TooManyItems));
    let fits = with_field(&["event"], "category", Value::Array(vec![json!("x"); MAX_COLLECTOR_ARRAY_ITEMS]))?;
    assert!(check(CollectorKind::Syslog, &fits).is_ok());
    Ok(())
}


#[test]
fn nested_arrays_are_refused_by_depth() -> TestResult {
    let depth = MAX_COLLECTOR_DEPTH + 1;
    let line = format!("{}{}", "[".repeat(depth), "]".repeat(depth));
    assert_eq!(refused(CollectorKind::Syslog, line.as_bytes())?, CollectorLineError::TooDeep);
    Ok(())
}


#[test]
fn duplicate_keys_are_refused_at_any_level_but_siblings_may_share_a_name() -> TestResult {
    let top = r#"{"event":{"dataset":"syslog.auth"},"event":{"dataset":"syslog.auth"}}"#;
    assert_eq!(refused(CollectorKind::Syslog, top.as_bytes())?, CollectorLineError::DuplicateKey);
    let labels = r#"{"labels":{"a":"1","a":"2"}}"#;
    assert_eq!(refused(CollectorKind::Syslog, labels.as_bytes())?, CollectorLineError::DuplicateKey);
    let siblings =
        format!(r#"{{{BASE},"event":{{"dataset":"syslog.auth"}},"source":{{"ip":"1"}},"destination":{{"ip":"2"}},"labels":{{"ip":"3"}}}}"#);
    assert!(check_collector_line(CollectorKind::Syslog, siblings.as_bytes()).is_ok());
    Ok(())
}


#[test]
fn braces_commas_and_escapes_inside_strings_do_not_count() -> TestResult {
    let text = "{{{{{{{{[[[[[[ , , , , , , , , , \" \\ \\\" }}}}";
    let event = with_field(&[], "message", json!(text))?;
    let decoded = check(CollectorKind::Syslog, &event)?;
    assert_eq!(decoded.message.as_deref(), Some(text));
    Ok(())
}


#[test]
fn a_line_over_the_limit_is_too_long() -> TestResult {
    let event = with_field(&[], "message", json!("a".repeat(MAX_COLLECTOR_LINE_BYTES + OVERSIZED_EXTRA)))?;
    assert_eq!(check(CollectorKind::Syslog, &event).err(), Some(CollectorLineError::TooLong));
    Ok(())
}


#[test]
fn a_line_that_is_not_utf8_is_refused() -> TestResult {
    let bytes = [b'{', INVALID_FIRST, INVALID_SECOND, b'}'];
    assert_eq!(refused(CollectorKind::Syslog, &bytes)?, CollectorLineError::NotUtf8 { valid_up_to: 1 });
    Ok(())
}


#[test]
fn malformed_and_typed_errors_are_shape_errors() -> TestResult {
    let cases: &[&[u8]] = &[b"", b"not json", b"{", b"[]", b"{},", br#"{"@timestamp":5}"#, b"{} {}"];
    cases.iter().try_for_each(|bytes| -> TestResult {
        assert!(matches!(refused(CollectorKind::Syslog, bytes)?, CollectorLineError::Shape { .. }));
        Ok(())
    })
}


#[test]
fn category_names_are_fixed() -> TestResult {
    assert_eq!(
        [Category::Io, Category::Syntax, Category::Data, Category::Eof].map(category_name),
        ["io", "syntax", "data", "eof"]
    );
    Ok(())
}


#[test]
fn errors_never_carry_line_text_in_display_debug_or_source() -> TestResult {
    let lines = [
        format!(r#"{{"{MARKER}":1}}"#),
        format!(r#"{{"@timestamp":"{MARKER}"}}"#),
        format!(r#"{{"labels":{{"{MARKER}":"a","{MARKER}":"b"}}}}"#),
        format!(r#"{{"labels":{{"{MARKER}\n":"a"}}}}"#),
        format!(r#"{{{BASE},"event":{{"dataset":"{MARKER}"}}}}"#),
        format!(r#"{{{BASE},"event":{{"dataset":"syslog.auth"}},"labels":{{"{MARKER}-":"x"}}}}"#),
        format!("{MARKER}{MARKER}"),
    ];
    lines.iter().try_for_each(|line| -> TestResult {
        let error = refused(CollectorKind::Syslog, line.as_bytes())?;
        let rendered = format!("{error} {error:?}");
        assert!(!rendered.contains(MARKER), "{rendered}");
        assert!(error.source().is_none());
        Ok(())
    })
}
