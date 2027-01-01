use crate::types::TestResult;
use core_export::collector_line::{
    category_name, check_collector_line, dataset_allowed, label_fault, scan_shape, CollectorEvent, CollectorKind, CollectorLineError, FACILITY_NAMES,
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


fn kitchen_sink(dataset: &str) -> Value {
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


fn full_event(dataset: &str) -> Value {
    json!({
        "@timestamp": "2026-11-11T20:31:54.274Z",
        "ecs": {"version": "8.11"},
        "event": {"kind": "event", "dataset": dataset, "module": "syslog", "severity": SEVERITY},
        "message": "hello",
        "host": {"name": "web01"},
        "labels": {"collector_epoch": "ab", "collector_sequence": "7"}
    })
}


fn netflow_event() -> Value {
    json!({
        "@timestamp": "2026-11-11T20:31:54.274Z",
        "ecs": {"version": "8.11"},
        "event": {
            "kind": "event", "category": ["network"], "type": ["connection"], "dataset": NETFLOW_DATASET, "module": "collector",
            "start": "2026-11-11T20:31:54.269Z", "end": "2026-11-11T20:31:54.274Z"
        },
        "source": {"ip": "10.0.0.1", "port": SOURCE_PORT, "bytes": BYTES, "packets": PACKETS},
        "destination": {"ip": "10.0.0.2", "port": DESTINATION_PORT},
        "network": {"transport": "udp"},
        "labels": {"collector_epoch": "ab", "collector_sequence": "7"}
    })
}


fn trap_event() -> Value {
    json!({
        "@timestamp": "2026-11-11T20:31:54.274Z",
        "ecs": {"version": "8.11"},
        "event": {"kind": "event", "code": "1.3.6.1", "dataset": SNMP_TRAP_DATASET, "module": "collector"},
        "source": {"ip": "10.0.0.1"},
        "labels": {"collector_epoch": "ab", "collector_sequence": "7"}
    })
}


fn check(kind: CollectorKind, value: &Value) -> Result<CollectorEvent, CollectorLineError> {
    check_collector_line(kind, value.to_string().as_bytes())
}


fn with_field(path: &[&str], key: &str, value: Value) -> Result<Value, Box<dyn Error>> {
    with_field_in(full_event("syslog.auth"), path, key, value)
}


fn with_field_in(mut event: Value, path: &[&str], key: &str, value: Value) -> Result<Value, Box<dyn Error>> {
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
        (CollectorKind::Syslog, full_event("syslog.auth")),
        (CollectorKind::Netflow, netflow_event()),
        (CollectorKind::SnmpTrap, trap_event()),
    ];
    kinds.iter().try_for_each(|(kind, original)| -> TestResult {
        let decoded = check(*kind, original)?;
        assert_eq!(&serde_json::to_value(&decoded)?, original);
        Ok(())
    })
}


#[test]
fn a_minimal_event_is_accepted() -> TestResult {
    let minimal = json!({
        "@timestamp": "2026-11-11T20:31:54Z", "ecs": {"version": "8.11"},
        "event": {"kind": "event", "module": "collector", "dataset": "collector.netflow", "category": ["network"], "type": ["connection"]}
    });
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
        let event = with_field_in(kitchen_sink("syslog.auth"), path, "surprise", json!("x"))?;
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
        with_field(&[], "ostyr", json!({"agent": {}}))?,
        with_field(&[], "agent", json!({"id": "x"}))?,
        with_field(&[], "user", json!({"name": "root", "id": "0"}))?,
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
    assert_eq!(check(CollectorKind::Syslog, &fits).err(), Some(CollectorLineError::FieldNotAllowed));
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
    assert!(scan_shape(&siblings).is_ok());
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


const ESCAPED_QUOTES: [&str; 2] = [r#"\""#, r#"\\\""#];


const OVER_DEPTH_LABELS: usize = MAX_COLLECTOR_LABELS + 1;


const OVER_ITEMS: usize = MAX_COLLECTOR_ARRAY_ITEMS + 1;


const NOT_TEXT: u32 = SEVERITY;


const PREFIX: &str = r#"{"event":{"dataset":"syslog.auth"},"labels":{"#;


#[test]
fn an_escaped_quote_inside_a_value_does_not_end_the_string_before_real_structure() -> TestResult {
    ESCAPED_QUOTES.iter().try_for_each(|quoted| -> TestResult {
        let duplicate = format!(r#"{PREFIX}"a":"{quoted}","a":"y"}}}}"#);
        assert_eq!(refused(CollectorKind::Syslog, duplicate.as_bytes())?, CollectorLineError::DuplicateKey);
        let entries = (0..OVER_DEPTH_LABELS)
            .map(|index| format!(r#""k{index}":"{quoted}""#))
            .collect::<Vec<_>>()
            .join(",");
        let many = format!("{PREFIX}{entries}}}}}");
        assert_eq!(refused(CollectorKind::Syslog, many.as_bytes())?, CollectorLineError::TooManyLabels);
        let items = (0..OVER_ITEMS).map(|_| format!(r#""{quoted}""#)).collect::<Vec<_>>().join(",");
        let array = format!(r#"{{"event":{{"category":[{items}]}}}}"#);
        assert_eq!(refused(CollectorKind::Syslog, array.as_bytes())?, CollectorLineError::TooManyItems);
        let deep = format!(r#"{{"message":"{quoted}","a":{{"b":{{"c":{{"d":{{}}}}}}}}}}"#);
        assert_eq!(refused(CollectorKind::Syslog, deep.as_bytes())?, CollectorLineError::TooDeep);
        Ok(())
    })
}


#[test]
fn the_reviewer_divergence_line_is_refused() -> TestResult {
    let line = r#"{"@timestamp":"2027-01-15T08:00:00Z","ecs":{"version":".11.0"},"event":{"dataset":"syslog.kern"},"message":"x\"y\\","labels":{"a":"\"}","a":"\\\""}}"#;
    assert_eq!(refused(CollectorKind::Syslog, line.as_bytes())?, CollectorLineError::DuplicateKey);
    Ok(())
}


#[test]
fn times_out_of_range_in_utc_are_refused_with_fixed_text() -> TestResult {
    let bad = ["9999-12-31T23:00:00-02:00", "0000-01-01T00:00:00+23:59"];
    bad.iter().try_for_each(|text| -> TestResult {
        let stamp = with_field(&[], "@timestamp", json!(text))?;
        let start = with_field(&["event"], "start", json!(text))?;
        let end = with_field(&["event"], "end", json!(text))?;
        [stamp, start, end].iter().try_for_each(|event| -> TestResult {
            let error = refused(CollectorKind::Syslog, event.to_string().as_bytes())?;
            assert!(matches!(error, CollectorLineError::Shape { category: "data", .. }), "{error}");
            assert!(!format!("{error} {error:?}").contains(text));
            Ok(())
        })
    })
}


#[test]
fn the_in_range_time_edges_are_accepted_in_every_time_field() -> TestResult {
    let edges = ["0000-01-01T00:00:00Z", "9999-12-31T23:59:59Z"];
    edges.iter().try_for_each(|text| -> TestResult {
        let stamp = with_field(&[], "@timestamp", json!(text))?;
        assert!(check(CollectorKind::Syslog, &stamp).is_ok());
        let start = with_field_in(netflow_event(), &["event"], "start", json!(text))?;
        let end = with_field_in(start, &["event"], "end", json!(text))?;
        assert_eq!(
            check(CollectorKind::Netflow, &end)?.event.end,
            check(CollectorKind::Netflow, &end)?.event.start
        );
        Ok(())
    })
}


#[test]
fn a_time_that_is_not_text_or_not_rfc3339_is_refused() -> TestResult {
    let stamp = with_field_in(netflow_event(), &["event"], "start", json!("yesterday"))?;
    assert!(matches!(check(CollectorKind::Netflow, &stamp), Err(CollectorLineError::Shape { .. })));
    let number = with_field_in(netflow_event(), &["event"], "end", json!(NOT_TEXT))?;
    assert!(matches!(check(CollectorKind::Netflow, &number), Err(CollectorLineError::Shape { .. })));
    Ok(())
}


#[test]
fn a_field_the_kind_never_emits_is_refused() -> TestResult {
    let syslog_category = with_field(&["event"], "category", json!(["process"]))?;
    let syslog_source = with_field(&[], "source", json!({"ip": "1.2.3.4"}))?;
    let syslog_code = with_field(&["event"], "code", json!("1"))?;
    let trap_network = with_field_in(trap_event(), &[], "network", json!({"transport": "udp"}))?;
    let trap_port = with_field_in(trap_event(), &["source"], "port", json!(1))?;
    let trap_message = with_field_in(trap_event(), &[], "message", json!("m"))?;
    let flow_message = with_field_in(netflow_event(), &[], "message", json!("m"))?;
    let flow_host = with_field_in(netflow_event(), &[], "host", json!({"name": "h"}))?;
    let flow_severity = with_field_in(netflow_event(), &["event"], "severity", json!(1))?;
    let flow_destination_bytes = with_field_in(netflow_event(), &["destination"], "bytes", json!(1))?;
    let flow_category = with_field_in(netflow_event(), &["event"], "category", json!(["process"]))?;
    let flow_type = with_field_in(netflow_event(), &["event"], "type", json!(["start"]))?;
    let cases = [
        (CollectorKind::Syslog, syslog_category),
        (CollectorKind::Syslog, syslog_source),
        (CollectorKind::Syslog, syslog_code),
        (CollectorKind::SnmpTrap, trap_network),
        (CollectorKind::SnmpTrap, trap_port),
        (CollectorKind::SnmpTrap, trap_message),
        (CollectorKind::Netflow, flow_message),
        (CollectorKind::Netflow, flow_host),
        (CollectorKind::Netflow, flow_severity),
        (CollectorKind::Netflow, flow_destination_bytes),
        (CollectorKind::Netflow, flow_category),
        (CollectorKind::Netflow, flow_type),
    ];
    cases
        .iter()
        .for_each(|(kind, event)| assert_eq!(check(*kind, event).err(), Some(CollectorLineError::FieldNotAllowed), "{event}"));
    Ok(())
}


#[test]
fn the_event_kind_and_module_must_be_the_producers() -> TestResult {
    let cases = [
        (CollectorKind::Syslog, with_field(&["event"], "kind", json!("alert"))?),
        (CollectorKind::Syslog, with_field(&["event"], "module", json!("collector"))?),
        (
            CollectorKind::Netflow,
            with_field_in(netflow_event(), &["event"], "module", json!("syslog"))?,
        ),
        (CollectorKind::SnmpTrap, with_field_in(trap_event(), &["event"], "kind", json!("state"))?),
        (
            CollectorKind::SnmpTrap,
            with_field_in(trap_event(), &["event"], "module", json!("agent"))?,
        ),
    ];
    cases
        .iter()
        .for_each(|(kind, event)| assert_eq!(check(*kind, event).err(), Some(CollectorLineError::FieldNotAllowed), "{event}"));
    let no_kind = json!({"@timestamp": "2026-11-11T20:31:54Z", "ecs": {"version": "8.11"}, "event": {"module": "syslog", "dataset": "syslog.auth"}});
    assert_eq!(check(CollectorKind::Syslog, &no_kind).err(), Some(CollectorLineError::FieldNotAllowed));
    Ok(())
}


const NUMBER: u32 = 7;


const FULL_IPV6: &str = "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff";


fn kea_event() -> Value {
    json!({
        "@timestamp": "2026-11-11T20:31:54.274Z",
        "ecs": {"version": "8.11"},
        "event": {"kind": "event", "dataset": "kea.lease", "module": "kea", "action": "lease", "category": ["network"], "type": ["info"]},
        "host": {"hostname": "pc1"},
        "source": {"ip": "10.0.0.1", "mac": "aa:bb:cc:dd:ee:ff"},
        "labels": {"collector_epoch": "ab", "collector_sequence": "7"}
    })
}


#[test]
fn host_ip_is_accepted_on_syslog_netflow_and_trap_with_one_canonical_address() -> TestResult {
    let cases = [
        (CollectorKind::Syslog, with_field(&["host"], "ip", json!(["192.0.2.7"]))?),
        (CollectorKind::Syslog, with_field(&["host"], "ip", json!([FULL_IPV6]))?),
        (CollectorKind::Syslog, with_field(&["host"], "ip", json!(["::1"]))?),
        (
            CollectorKind::Netflow,
            with_field_in(netflow_event(), &[], "host", json!({"ip": ["10.9.9.9"]}))?,
        ),
        (
            CollectorKind::Netflow,
            with_field_in(netflow_event(), &[], "host", json!({"ip": [FULL_IPV6]}))?,
        ),
        (
            CollectorKind::SnmpTrap,
            with_field_in(trap_event(), &[], "host", json!({"ip": ["10.0.0.1"]}))?,
        ),
    ];
    cases.iter().try_for_each(|(kind, event)| check(*kind, event).map(|_| ()))?;
    Ok(())
}


#[test]
fn host_ip_that_is_not_exactly_one_canonical_address_is_refused() -> TestResult {
    let bad = [
        json!(["192.0.2.7", "192.0.2.8"]),
        json!(["::ffff:192.0.2.7"]),
        json!(["::ffff:c000:207"]),
        json!(["2001:DB8::1"]),
        json!(["2001:0db8::1"]),
        json!(["192.000.002.007"]),
        json!(["not an address"]),
        json!([""]),
    ];
    bad.iter().try_for_each(|ip| {
        let event = with_field(&["host"], "ip", ip.clone())?;
        assert_eq!(
            check(CollectorKind::Syslog, &event).err(),
            Some(CollectorLineError::FieldNotAllowed),
            "{ip}"
        );
        Ok::<(), Box<dyn Error>>(())
    })?;
    let non_text = with_field(&["host"], "ip", json!([NUMBER]))?;
    assert!(check(CollectorKind::Syslog, &non_text).is_err());
    let empty = with_field(&["host"], "ip", json!([]))?;
    assert!(check(CollectorKind::Syslog, &empty).is_ok());
    let two = with_field_in(netflow_event(), &[], "host", json!({"ip": ["10.0.0.1", "10.0.0.2"]}))?;
    assert_eq!(check(CollectorKind::Netflow, &two).err(), Some(CollectorLineError::FieldNotAllowed));
    Ok(())
}


#[test]
fn host_ip_stays_refused_on_kea_and_redfish_and_other_host_fields_stay_refused() -> TestResult {
    assert!(check(CollectorKind::KeaLease, &kea_event()).is_ok());
    let kea = with_field_in(kea_event(), &["host"], "ip", json!(["10.0.0.1"]))?;
    assert_eq!(check(CollectorKind::KeaLease, &kea).err(), Some(CollectorLineError::FieldNotAllowed));
    let redfish = json!({
        "@timestamp": "2026-11-11T20:31:54.274Z",
        "ecs": {"version": "8.11"},
        "event": {"kind": "event", "dataset": "collector.redfish_health", "module": "collector"},
        "host": {"ip": ["10.0.0.1"]},
        "labels": {"collector_epoch": "ab", "collector_sequence": "7"}
    });
    assert_eq!(
        check(CollectorKind::RedfishHealth, &redfish).err(),
        Some(CollectorLineError::FieldNotAllowed)
    );
    let named = with_field_in(netflow_event(), &[], "host", json!({"name": "h", "ip": ["10.0.0.1"]}))?;
    assert_eq!(check(CollectorKind::Netflow, &named).err(), Some(CollectorLineError::FieldNotAllowed));
    let trap_named = with_field_in(trap_event(), &[], "host", json!({"name": "h"}))?;
    assert_eq!(
        check(CollectorKind::SnmpTrap, &trap_named).err(),
        Some(CollectorLineError::FieldNotAllowed)
    );
    Ok(())
}


const INGESTED: &str = "2026-12-21T10:00:00Z";


#[test]
fn ingested_round_trips_on_syslog_and_is_kept() -> TestResult {
    let line = with_field(&["event"], "ingested", json!(INGESTED))?;
    let accepted = check(CollectorKind::Syslog, &line)?;
    assert!(accepted.event.ingested.is_some());
    assert_eq!(serde_json::to_value(&accepted)?, line);
    Ok(())
}


#[test]
fn ingested_is_refused_on_every_other_kind() -> TestResult {
    let redfish = json!({
        "@timestamp": "2026-11-11T20:31:54.274Z",
        "ecs": {"version": "8.11"},
        "event": {"kind": "event", "dataset": "collector.redfish_health", "module": "collector"},
        "labels": {"collector_epoch": "ab", "collector_sequence": "7"}
    });
    let cases = [
        (CollectorKind::Netflow, netflow_event()),
        (CollectorKind::SnmpTrap, trap_event()),
        (CollectorKind::KeaLease, kea_event()),
        (CollectorKind::RedfishHealth, redfish),
    ];
    cases.iter().try_for_each(|(kind, event)| -> TestResult {
        assert!(check(*kind, event).is_ok());
        let line = with_field_in(event.clone(), &["event"], "ingested", json!(INGESTED))?;
        assert_eq!(check(*kind, &line).err(), Some(CollectorLineError::FieldNotAllowed));
        Ok(())
    })
}


#[test]
fn a_bad_ingested_is_refused_with_fixed_text() -> TestResult {
    let bad = [
        json!(NOT_TEXT),
        json!("yesterday"),
        json!("10000-01-01T00:00:00Z"),
        json!("9999-12-31T23:00:00-02:00"),
        json!("2026-12-21T10:00:00+99:00"),
        json!("9999-12-31T23:59:59-23:59"),
    ];
    bad.iter().try_for_each(|value| -> TestResult {
        let line = with_field(&["event"], "ingested", value.clone())?;
        let error = refused(CollectorKind::Syslog, line.to_string().as_bytes())?;
        assert!(matches!(error, CollectorLineError::Shape { .. }), "{error}");
        Ok(())
    })?;
    let marked = with_field(&["event"], "ingested", json!(MARKER))?;
    let error = refused(CollectorKind::Syslog, marked.to_string().as_bytes())?;
    assert!(!format!("{error} {error:?}").contains(MARKER));
    Ok(())
}


#[test]
fn a_duplicate_ingested_key_is_refused() -> TestResult {
    let line = format!(r#"{{{BASE},"event":{{"dataset":"syslog.auth","ingested":"{INGESTED}","ingested":"{INGESTED}"}}}}"#);
    assert!(refused(CollectorKind::Syslog, line.as_bytes()).is_ok());
    Ok(())
}
