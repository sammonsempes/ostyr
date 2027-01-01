use crate::types::TestResult;
use core_export::collector_line::{
    check_collector_line, CollectorEvent, CollectorKind, CollectorLineError, CANARY_HIT_DATASET, CANARY_SUMMARY_DATASET, KEA_DATASET, LOGIN_ACTIONS,
    LOGIN_OUTCOMES, LOGIN_USER_MAX_CHARS, MAX_COLLECTOR_LABELS, MAX_COLLECTOR_LINE_BYTES, NETFLOW_DATASET, REDFISH_HEALTH_DATASET, SNMP_TRAP_DATASET,
};
use serde_json::{json, Map, Value};
use std::error::Error;


const MARKER: &str = "SECRETMARKER4242";


const PORT: u16 = 40_022;


const SEVERITY: u32 = 6;


const BYTES: u64 = 400;


const HIT_PORT: u16 = 22;


const OTHER_LINES: usize = 6;


fn plain() -> Value {
    json!({
        "@timestamp": "2026-12-25T10:00:00Z",
        "ecs": {"version": "8.11"},
        "event": {"kind": "event", "dataset": "syslog.auth", "module": "syslog", "severity": SEVERITY},
        "message": "Failed password for root from 192.0.2.7 port 40022 ssh2",
        "host": {"name": "nas", "ip": ["192.0.2.10"]},
        "labels": {"syslog_app": "sshd"}
    })
}


fn failure() -> Value {
    json!({
        "@timestamp": "2026-12-25T10:00:00Z",
        "ecs": {"version": "8.11"},
        "event": {
            "kind": "event", "dataset": "syslog.auth", "module": "syslog", "severity": SEVERITY,
            "category": ["authentication"], "type": ["info"], "action": "ssh_login_password", "outcome": "failure"
        },
        "message": "Failed password for root from 192.0.2.7 port 40022 ssh2",
        "host": {"name": "nas", "ip": ["192.0.2.10"]},
        "source": {"ip": "192.0.2.7", "port": PORT},
        "labels": {"syslog_app": "sshd"}
    })
}


fn success(name: &str) -> Result<Value, Box<dyn Error>> {
    let event = insert(failure(), &["event"], "outcome", json!("success"))?;
    insert(event, &[], "user", json!({ "name": name }))
}


fn check(kind: CollectorKind, value: &Value) -> Result<CollectorEvent, CollectorLineError> {
    check_collector_line(kind, value.to_string().as_bytes())
}


fn node<'a>(event: &'a mut Value, path: &[&str]) -> Result<&'a mut Map<String, Value>, Box<dyn Error>> {
    path.iter()
        .try_fold(event, |found, name| found.get_mut(*name))
        .and_then(Value::as_object_mut)
        .ok_or_else(|| "missing object".into())
}


fn insert(mut event: Value, path: &[&str], key: &str, value: Value) -> Result<Value, Box<dyn Error>> {
    node(&mut event, path)?.insert(key.to_owned(), value);
    Ok(event)
}


fn without(mut event: Value, path: &[&str], key: &str) -> Result<Value, Box<dyn Error>> {
    node(&mut event, path)?.remove(key).ok_or("the field is absent")?;
    Ok(event)
}


fn assert_round_trips(event: &Value) -> TestResult {
    let decoded = check(CollectorKind::Syslog, event).map_err(|error| format!("{error}: {event}"))?;
    assert_eq!(&serde_json::to_value(&decoded)?, event);
    Ok(())
}


fn assert_refused(events: &[Value]) {
    events.iter().for_each(|event| {
        assert_eq!(
            check(CollectorKind::Syslog, event).err(),
            Some(CollectorLineError::FieldNotAllowed),
            "{event}"
        );
    });
}


#[test]
fn a_line_without_a_login_gives_the_same_bytes_as_before() -> TestResult {
    let line = r#"{"@timestamp":"2026-12-25T10:00:00Z","ecs":{"version":"8.11"},"event":{"kind":"event","dataset":"syslog.auth","module":"syslog","severity":6},"message":"m","host":{"name":"nas","ip":["192.0.2.10"]},"labels":{"syslog_app":"sshd"}}"#;
    let decoded = check_collector_line(CollectorKind::Syslog, line.as_bytes())?;
    assert_eq!(serde_json::to_string(&decoded)?, line);
    Ok(())
}


#[test]
fn a_failure_and_a_success_are_admitted_and_kept_whole() -> TestResult {
    assert_round_trips(&failure())?;
    assert_round_trips(&success("root")?)?;
    assert_round_trips(&without(success("root")?, &[], "user")?)
}


#[test]
fn every_word_of_the_two_lists_is_admitted() -> TestResult {
    LOGIN_ACTIONS.iter().try_for_each(|action| -> TestResult {
        LOGIN_OUTCOMES.iter().try_for_each(|outcome| -> TestResult {
            let event = insert(failure(), &["event"], "action", json!(action))?;
            assert_round_trips(&insert(event, &["event"], "outcome", json!(outcome))?)
        })
    })
}


#[test]
fn a_login_without_one_of_its_four_event_fields_is_refused() -> TestResult {
    let cut = ["category", "type", "action", "outcome"]
        .iter()
        .map(|key| without(failure(), &["event"], key))
        .collect::<Result<Vec<_>, _>>()?;
    assert_refused(&cut);
    Ok(())
}


#[test]
fn a_login_field_without_the_category_is_refused() -> TestResult {
    assert_refused(&[
        insert(plain(), &["event"], "type", json!(["info"]))?,
        insert(plain(), &["event"], "action", json!("ssh_login_password"))?,
        insert(plain(), &["event"], "outcome", json!("failure"))?,
        insert(plain(), &[], "source", json!({"ip": "192.0.2.7", "port": PORT}))?,
        insert(plain(), &[], "source", json!({}))?,
        insert(plain(), &[], "user", json!({"name": "root"}))?,
        insert(plain(), &[], "user", json!({}))?,
        insert(plain(), &["event"], "category", json!(["authentication"]))?,
        insert(failure(), &["event"], "category", json!([]))?,
    ]);
    Ok(())
}


#[test]
fn a_foreign_word_in_the_event_block_is_refused() -> TestResult {
    let field = |key: &str, value: Value| insert(failure(), &["event"], key, value);
    assert_refused(&[
        field("category", json!(["authentication", "authentication"]))?,
        field("category", json!(["authentication", "network"]))?,
        field("category", json!(["network"]))?,
        field("category", json!([""]))?,
        field("type", json!(["connection"]))?,
        field("type", json!(["info", "info"]))?,
        field("action", json!("canary_hit"))?,
        field("action", json!("ssh_login_password "))?,
        field("action", json!(""))?,
        field("outcome", json!("unknown"))?,
        field("outcome", json!("Failure"))?,
        field("outcome", json!(""))?,
        field("code", json!("1"))?,
        field("start", json!("2026-12-25T10:00:00Z"))?,
        field("end", json!("2026-12-25T10:00:00Z"))?,
    ]);
    Ok(())
}


#[test]
fn a_user_is_admitted_on_a_success_only() -> TestResult {
    assert_refused(&[
        insert(failure(), &[], "user", json!({"name": "root"}))?,
        insert(failure(), &[], "user", json!({}))?,
        insert(success("root")?, &[], "user", json!({}))?,
        insert(success("root")?, &[], "user", json!({"name": null}))?,
    ]);
    Ok(())
}


#[test]
fn a_user_name_is_1_to_280_visible_characters() -> TestResult {
    let long = "é".repeat(LOGIN_USER_MAX_CHARS);
    ["r", "a b", " root", "DOM\\user", "say \"hi\"", "Zoë", "名前", "\u{FFFD}", long.as_str()]
        .iter()
        .try_for_each(|name| assert_round_trips(&success(name)?))?;
    let over = "a".repeat(LOGIN_USER_MAX_CHARS + 1);
    let bad = [
        "",
        " ",
        "root ",
        "ro\not",
        "ro\u{1b}[2Jot",
        "ro\u{7f}ot",
        "ro\u{0}ot",
        "ro\u{a0}ot",
        "root\u{3000}",
        "ro\u{202e}ot",
        "ro\u{200b}ot",
        "ro\u{2028}ot",
        "ro\u{3164}ot",
        "ro\u{fe0f}ot",
        "ro\u{e000}ot",
        over.as_str(),
    ];
    assert_refused(&bad.iter().map(|name| success(name)).collect::<Result<Vec<_>, _>>()?);
    Ok(())
}


#[test]
fn a_source_is_absent_or_a_canonical_address_with_an_optional_port() -> TestResult {
    let sources = [
        json!({"ip": "192.0.2.7"}),
        json!({"ip": "2001:db8::7", "port": 1}),
        json!({"ip": "192.0.2.7", "port": u16::MAX}),
    ];
    sources
        .iter()
        .try_for_each(|source| assert_round_trips(&insert(failure(), &[], "source", source.clone())?))?;
    assert_round_trips(&without(failure(), &[], "source")?)?;
    let bad = [
        json!({}),
        json!({"port": PORT}),
        json!({"ip": "192.0.2.7", "port": 0}),
        json!({"ip": "", "port": PORT}),
        json!({"ip": "192.0.2.007", "port": PORT}),
        json!({"ip": "2001:DB8::7", "port": PORT}),
        json!({"ip": "::ffff:192.0.2.7", "port": PORT}),
        json!({"ip": "fe80::1%eth0", "port": PORT}),
        json!({"ip": "nas.example", "port": PORT}),
        json!({"ip": "192.0.2.7\u{1b}[2J", "port": PORT}),
        json!({"ip": "192.0.2.7", "port": PORT, "mac": "02:00:00:00:00:01"}),
        json!({"ip": "192.0.2.7", "port": PORT, "bytes": BYTES}),
        json!({"ip": "192.0.2.7", "port": PORT, "packets": 1}),
    ];
    assert_refused(
        &bad.iter()
            .map(|source| insert(failure(), &[], "source", source.clone()))
            .collect::<Result<Vec<_>, _>>()?,
    );
    Ok(())
}


#[test]
fn a_login_keeps_every_other_refusal_of_a_syslog_line() -> TestResult {
    assert_refused(&[
        insert(failure(), &[], "destination", json!({"ip": "192.0.2.1", "port": PORT}))?,
        insert(failure(), &[], "network", json!({"transport": "tcp"}))?,
        insert(failure(), &["host"], "hostname", json!("nas"))?,
        insert(failure(), &["host"], "ip", json!(["192.0.2.10", "192.0.2.11"]))?,
        insert(failure(), &["event"], "module", json!("journald"))?,
        insert(failure(), &["event"], "kind", json!("alert"))?,
    ]);
    let journal = insert(failure(), &["event"], "dataset", json!("journald.syslog"))?;
    assert_eq!(check(CollectorKind::Syslog, &journal).err(), Some(CollectorLineError::DatasetNotAllowed));
    let shapes = [
        insert(success("root")?, &["user"], "id", json!("0"))?,
        insert(success("root")?, &["user"], "domain", json!("corp"))?,
        insert(failure(), &["source"], "domain", json!("corp"))?,
        insert(failure(), &["event"], "reason", json!("x"))?,
        insert(failure(), &["event"], "outcome", json!(["failure"]))?,
        insert(failure(), &[], "user", json!("root"))?,
    ];
    shapes.iter().for_each(|event| {
        assert!(
            matches!(check(CollectorKind::Syslog, event), Err(CollectorLineError::Shape { .. })),
            "{event}"
        )
    });
    Ok(())
}


fn other_kinds() -> [(CollectorKind, Value); OTHER_LINES] {
    let network = json!({"kind": "event", "module": "collector", "dataset": NETFLOW_DATASET, "category": ["network"], "type": ["connection"]});
    let trap = json!({"kind": "event", "module": "collector", "dataset": SNMP_TRAP_DATASET});
    let kea = json!({"kind": "event", "module": "kea", "dataset": KEA_DATASET, "category": ["network"], "type": ["info"]});
    let redfish = json!({"kind": "event", "module": "collector", "dataset": REDFISH_HEALTH_DATASET});
    let hit = json!({
        "kind": "event", "module": "collector", "dataset": CANARY_HIT_DATASET, "category": ["network"], "type": ["connection"], "action": "canary_hit"
    });
    let summary = json!({
        "kind": "event", "module": "collector", "dataset": CANARY_SUMMARY_DATASET, "category": ["network"], "type": ["info"], "action": "canary_summary"
    });
    let line = |event: Value| json!({"@timestamp": "2026-12-25T10:00:00Z", "ecs": {"version": "8.11"}, "event": event});
    [
        (CollectorKind::Netflow, line(network)),
        (CollectorKind::SnmpTrap, line(trap)),
        (CollectorKind::KeaLease, line(kea)),
        (CollectorKind::RedfishHealth, line(redfish)),
        (
            CollectorKind::Canary,
            canary(
                line(hit),
                json!({"canary_service": "ssh", "canary_logtype": "4000", "canary_repeats": "1"}),
            ),
        ),
        (
            CollectorKind::Canary,
            canary(
                line(summary),
                json!({"canary_suppressed": "0", "canary_skipped": "0", "canary_oversize": "0", "canary_capped": "0", "canary_missed": "0"}),
            ),
        ),
    ]
}


fn canary(mut line: Value, labels: Value) -> Value {
    let is_hit = labels.get("canary_service").is_some();
    if let Some(object) = line.as_object_mut() {
        object.insert("labels".to_owned(), labels);
        if is_hit {
            object.insert("source".to_owned(), json!({"ip": "192.0.2.7", "port": PORT}));
            object.insert("destination".to_owned(), json!({"ip": "192.0.2.1", "port": HIT_PORT}));
        } else {
            object.insert("destination".to_owned(), json!({"ip": "192.0.2.1"}));
        }
    }
    line
}


#[test]
fn no_other_kind_takes_an_outcome_or_a_user() -> TestResult {
    other_kinds().iter().try_for_each(|(kind, event)| -> TestResult {
        assert!(check(*kind, event).is_ok(), "{event}");
        [
            insert(event.clone(), &["event"], "outcome", json!("success"))?,
            insert(event.clone(), &[], "user", json!({"name": "root"}))?,
            insert(event.clone(), &[], "user", json!({}))?,
            insert(event.clone(), &["event"], "category", json!(["authentication"]))?,
        ]
        .iter()
        .for_each(|line| assert_eq!(check(*kind, line).err(), Some(CollectorLineError::FieldNotAllowed), "{line}"));
        Ok(())
    })
}


#[test]
fn a_syslog_line_never_carries_the_fields_of_a_canary() -> TestResult {
    other_kinds()
        .iter()
        .filter(|(kind, _)| *kind == CollectorKind::Canary)
        .try_for_each(|(_, event)| -> TestResult {
            let renamed = insert(event.clone(), &["event"], "dataset", json!("syslog.auth"))?;
            let syslog = insert(renamed, &["event"], "module", json!("syslog"))?;
            assert_refused(&[syslog]);
            Ok(())
        })
}


#[test]
fn a_repeated_login_key_is_refused() -> TestResult {
    let line = failure().to_string();
    let twice = line.replacen(r#""outcome":"failure""#, r#""outcome":"failure","outcome":"success""#, 1);
    let user = success("root")?
        .to_string()
        .replacen(r#""name":"root""#, r#""name":"root","name":"x""#, 1);
    [twice, user].iter().for_each(|text| {
        assert_eq!(
            check_collector_line(CollectorKind::Syslog, text.as_bytes()).err(),
            Some(CollectorLineError::DuplicateKey)
        )
    });
    Ok(())
}


#[test]
fn a_login_line_is_held_to_the_shared_limits_and_label_rules() -> TestResult {
    let labels = |count: usize| (0..count).map(|index| (format!("k{index}"), json!("v"))).collect::<Map<_, _>>();
    let widest = insert(success("root")?, &[], "labels", Value::Object(labels(MAX_COLLECTOR_LABELS)))?;
    let room = MAX_COLLECTOR_LINE_BYTES - insert(widest.clone(), &[], "message", json!(""))?.to_string().len();
    let full = insert(widest.clone(), &[], "message", json!("m".repeat(room)))?;
    assert_eq!(full.to_string().len(), MAX_COLLECTOR_LINE_BYTES);
    assert_round_trips(&full)?;
    let over = insert(widest, &[], "message", json!("m".repeat(room + 1)))?;
    assert_eq!(check(CollectorKind::Syslog, &over).err(), Some(CollectorLineError::TooLong));
    let many = insert(failure(), &[], "labels", Value::Object(labels(MAX_COLLECTOR_LABELS + 1)))?;
    assert_eq!(check(CollectorKind::Syslog, &many).err(), Some(CollectorLineError::TooManyLabels));
    let producer = insert(failure(), &["labels"], "ostyr_producer", json!("site-collector/syslog"))?;
    assert_eq!(check(CollectorKind::Syslog, &producer).err(), Some(CollectorLineError::ReservedLabel));
    Ok(())
}


#[test]
fn a_refused_login_never_repeats_its_text() -> TestResult {
    let lines = [
        success(&format!("{MARKER}\n"))?,
        insert(failure(), &["event"], "action", json!(MARKER))?,
        insert(failure(), &["event"], "outcome", json!(MARKER))?,
        insert(failure(), &["source"], "ip", json!(MARKER))?,
        insert(success("root")?, &["user"], MARKER, json!("x"))?,
        insert(success("root")?, &[], "user", json!(MARKER))?,
    ];
    lines.iter().try_for_each(|event| -> TestResult {
        let error = check(CollectorKind::Syslog, event).err().ok_or("the line was accepted")?;
        assert!(!format!("{error} {error:?}").contains(MARKER));
        assert!(error.source().is_none());
        Ok(())
    })
}
