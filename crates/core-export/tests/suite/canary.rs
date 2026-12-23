use crate::types::TestResult;
use core_export::collector_line::{check_collector_line, dataset_allowed, CollectorEvent, CollectorKind, CollectorLineError};
use serde_json::{json, Map, Value};
use std::error::Error;


const HIT: &str = "collector.canary_hit";


const SUMMARY: &str = "collector.canary_summary";


const OTHER_KINDS: [CollectorKind; 5] = [
    CollectorKind::Syslog,
    CollectorKind::Netflow,
    CollectorKind::SnmpTrap,
    CollectorKind::KeaLease,
    CollectorKind::RedfishHealth,
];


const SERVICES: [&str; 11] = ["ssh", "telnet", "http", "mysql", "mssql", "redis", "git", "snmp", "rdp", "vnc", "other"];


const FREE_LABELS: [&str; 3] = ["canary_username", "canary_credential", "canary_detail"];


const COUNTERS: [&str; 5] = ["canary_suppressed", "canary_skipped", "canary_oversize", "canary_capped", "canary_missed"];


const NUMBER: u32 = 7;


const SOURCE_PORT: u16 = 34_490;


const SSH_PORT: u16 = 22;


const LAST_PORT: u32 = 65_535;


const PAST_LAST_PORT: u32 = 65_536;


const LONGEST_VALUE: usize = 128;


const LONGEST_LINE: usize = 65_536;


const LONGEST_KEY: usize = 64;


const MOST_LABELS: usize = 128;


const MOST_ITEMS: usize = 8;


const ONE_KIB: usize = 1_024;


const ONE_MIB: usize = 1_048_576;


const INVALID_UTF8: u8 = 0xff;


fn hit() -> Value {
    json!({
        "@timestamp": "2026-12-22T10:00:00Z",
        "ecs": {"version": "8.11"},
        "event": {
            "kind": "event", "action": "canary_hit", "category": ["network"], "type": ["connection"], "dataset": HIT, "module": "collector"
        },
        "source": {"ip": "10.0.0.9", "port": SOURCE_PORT},
        "destination": {"ip": "10.0.0.5", "port": SSH_PORT},
        "labels": {
            "canary_service": "ssh", "canary_logtype": "4002", "canary_repeats": "0",
            "canary_username": "root", "canary_credential": "hunter2", "canary_detail": "SSH-2.0-x \\x1b"
        }
    })
}


fn summary() -> Value {
    json!({
        "@timestamp": "2026-12-22T10:00:00Z",
        "ecs": {"version": "8.11"},
        "event": {
            "kind": "event", "action": "canary_summary", "category": ["network"], "type": ["info"], "dataset": SUMMARY, "module": "collector"
        },
        "destination": {"ip": "10.0.0.5"},
        "labels": {
            "canary_suppressed": "3", "canary_skipped": "0", "canary_oversize": "18446744073709551615",
            "canary_capped": "0", "canary_missed": "0"
        }
    })
}


fn check(kind: CollectorKind, value: &Value) -> Result<CollectorEvent, CollectorLineError> {
    check_collector_line(kind, value.to_string().as_bytes())
}


fn node<'a>(event: &'a mut Value, path: &[&str]) -> Result<&'a mut Map<String, Value>, Box<dyn Error>> {
    path.iter()
        .try_fold(event, |held, name| held.get_mut(*name))
        .and_then(Value::as_object_mut)
        .ok_or_else(|| "missing object".into())
}


fn insert(mut event: Value, path: &[&str], key: &str, value: Value) -> Result<Value, Box<dyn Error>> {
    node(&mut event, path)?.insert(key.to_owned(), value);
    Ok(event)
}


fn without(mut event: Value, path: &[&str], key: &str) -> Result<Value, Box<dyn Error>> {
    node(&mut event, path)?.remove(key).ok_or("nothing to remove")?;
    Ok(event)
}


fn assert_all_refused(events: &[Value], error: &CollectorLineError) {
    events
        .iter()
        .for_each(|event| assert_eq!(check(CollectorKind::Canary, event).err().as_ref(), Some(error), "{event}"));
}


fn assert_field_refused(events: &[Value]) {
    assert_all_refused(events, &CollectorLineError::FieldNotAllowed);
}


#[test]
fn a_hit_and_a_summary_of_the_allowed_shape_are_accepted_and_round_trip() -> TestResult {
    [hit(), summary()].iter().try_for_each(|event| -> TestResult {
        assert_eq!(&serde_json::to_value(check(CollectorKind::Canary, event)?)?, event);
        Ok(())
    })
}


#[test]
fn a_hit_needs_none_of_the_three_free_labels() -> TestResult {
    let bare = FREE_LABELS.iter().try_fold(hit(), |event, key| without(event, &["labels"], key))?;
    check(CollectorKind::Canary, &bare)?;
    Ok(())
}


#[test]
fn every_forbidden_field_alone_is_refused_on_a_hit_and_on_a_summary() -> TestResult {
    [hit(), summary()].iter().try_for_each(|base| -> TestResult {
        assert_field_refused(&[
            insert(base.clone(), &[], "message", json!("m"))?,
            insert(base.clone(), &[], "network", json!({"transport": "tcp"}))?,
            insert(base.clone(), &[], "network", json!({}))?,
            insert(base.clone(), &[], "host", json!({"name": "h"}))?,
            insert(base.clone(), &[], "host", json!({"hostname": "h"}))?,
            insert(base.clone(), &[], "host", json!({"ip": ["10.0.0.5"]}))?,
            insert(base.clone(), &[], "host", json!({}))?,
            insert(base.clone(), &["event"], "severity", json!(NUMBER))?,
            insert(base.clone(), &["event"], "code", json!("1"))?,
            insert(base.clone(), &["event"], "start", json!("2026-12-22T10:00:00Z"))?,
            insert(base.clone(), &["event"], "end", json!("2026-12-22T10:00:00Z"))?,
            insert(base.clone(), &["destination"], "bytes", json!(NUMBER))?,
            insert(base.clone(), &["destination"], "packets", json!(NUMBER))?,
            insert(base.clone(), &["destination"], "mac", json!("aa:bb:cc:dd:ee:ff"))?,
        ]);
        let outcome = insert(base.clone(), &["event"], "outcome", json!("failure"))?;
        assert!(matches!(
            check(CollectorKind::Canary, &outcome),
            Err(CollectorLineError::Shape { category: "data", .. })
        ));
        Ok(())
    })?;
    assert_field_refused(&[
        insert(hit(), &["source"], "bytes", json!(NUMBER))?,
        insert(hit(), &["source"], "packets", json!(NUMBER))?,
        insert(hit(), &["source"], "mac", json!("aa:bb:cc:dd:ee:ff"))?,
        insert(summary(), &[], "source", json!({"ip": "10.0.0.9"}))?,
        insert(summary(), &[], "source", json!({}))?,
        insert(summary(), &["destination"], "port", json!(SSH_PORT))?,
    ]);
    Ok(())
}


#[test]
fn every_constant_of_the_event_block_is_required_and_exact() -> TestResult {
    [hit(), summary()].iter().try_for_each(|base| -> TestResult {
        assert_field_refused(&[
            insert(base.clone(), &["event"], "kind", json!("alert"))?,
            insert(base.clone(), &["event"], "kind", json!("state"))?,
            insert(base.clone(), &["event"], "module", json!("canary"))?,
            insert(base.clone(), &["event"], "category", json!(["intrusion_detection"]))?,
            insert(base.clone(), &["event"], "category", json!(["network", "network"]))?,
            insert(base.clone(), &["event"], "type", json!(["denied"]))?,
            insert(base.clone(), &["event"], "action", json!("other"))?,
            without(base.clone(), &["event"], "kind")?,
            without(base.clone(), &["event"], "module")?,
            without(base.clone(), &["event"], "category")?,
            without(base.clone(), &["event"], "type")?,
            without(base.clone(), &["event"], "action")?,
        ]);
        Ok(())
    })?;
    assert_field_refused(&[
        insert(hit(), &["event"], "action", json!("canary_summary"))?,
        insert(hit(), &["event"], "type", json!(["info"]))?,
        insert(summary(), &["event"], "action", json!("canary_hit"))?,
        insert(summary(), &["event"], "type", json!(["connection"]))?,
    ]);
    Ok(())
}


#[test]
fn a_hit_carries_both_addresses_and_both_ports() -> TestResult {
    assert_field_refused(&[
        without(hit(), &[], "source")?,
        without(hit(), &["source"], "ip")?,
        without(hit(), &["source"], "port")?,
        without(hit(), &[], "destination")?,
        without(hit(), &["destination"], "ip")?,
        without(hit(), &["destination"], "port")?,
    ]);
    Ok(())
}


#[test]
fn a_summary_carries_the_canary_address() -> TestResult {
    assert_field_refused(&[without(summary(), &[], "destination")?, insert(summary(), &[], "destination", json!({}))?]);
    Ok(())
}


#[test]
fn an_address_that_is_not_canonical_text_is_refused() -> TestResult {
    let bad = [
        "",
        "::ffff:10.0.0.1",
        "\u{1b}[2J",
        "10.0.0.1 ",
        " 10.0.0.1",
        "10.0.0.1\n",
        "10.0.0.01",
        "10.0.0",
        "10.0.0.1:22",
        "2001:DB8::1",
        "2001:db8:0::1",
        "fe80::1%eth0",
        "localhost",
    ];
    bad.iter().try_for_each(|text| -> TestResult {
        assert_field_refused(&[
            insert(hit(), &["source"], "ip", json!(text))?,
            insert(hit(), &["destination"], "ip", json!(text))?,
            insert(summary(), &["destination"], "ip", json!(text))?,
        ]);
        Ok(())
    })
}


#[test]
fn the_contract_judges_the_form_of_an_address_never_its_meaning() -> TestResult {
    [
        "10.0.0.5",
        "192.168.1.2",
        "127.0.0.1",
        "169.254.1.1",
        "8.8.8.8",
        "::1",
        "fe80::1",
        "2001:db8::7",
    ]
    .iter()
    .try_for_each(|text| -> TestResult {
        check(CollectorKind::Canary, &insert(hit(), &["source"], "ip", json!(text))?)?;
        Ok(())
    })
}


#[test]
fn port_zero_is_a_refused_field_and_a_port_outside_u16_a_shape_error() -> TestResult {
    assert_field_refused(&[
        insert(hit(), &["source"], "port", json!(0))?,
        insert(hit(), &["destination"], "port", json!(0))?,
    ]);
    ["source", "destination"].iter().try_for_each(|side| -> TestResult {
        [json!(-1), json!(PAST_LAST_PORT), json!("22")]
            .iter()
            .try_for_each(|port| -> TestResult {
                let event = insert(hit(), &[side], "port", port.clone())?;
                assert!(matches!(
                    check(CollectorKind::Canary, &event),
                    Err(CollectorLineError::Shape { category: "data", .. })
                ));
                Ok(())
            })?;
        [json!(1), json!(LAST_PORT)].iter().try_for_each(|port| -> TestResult {
            check(CollectorKind::Canary, &insert(hit(), &[side], "port", port.clone())?)?;
            Ok(())
        })
    })
}


#[test]
fn the_canary_datasets_belong_to_the_canary_kind_alone() -> TestResult {
    [HIT, SUMMARY].iter().for_each(|dataset| {
        assert!(dataset_allowed(CollectorKind::Canary, dataset));
        OTHER_KINDS.iter().for_each(|kind| assert!(!dataset_allowed(*kind, dataset), "{kind:?}"));
    });
    [
        "collector.redfish_health",
        "kea.lease",
        "collector.netflow",
        "collector.snmp_trap",
        "syslog.auth",
        "collector.",
        "collector.canary",
        "collector.canary_hitx",
        "collector.canary_summary ",
    ]
    .iter()
    .try_for_each(|dataset| -> TestResult {
        let error = CollectorLineError::DatasetNotAllowed;
        assert_all_refused(&[insert(hit(), &["event"], "dataset", json!(dataset))?], &error);
        assert_all_refused(&[insert(summary(), &["event"], "dataset", json!(dataset))?], &error);
        Ok(())
    })?;
    OTHER_KINDS.iter().for_each(|kind| {
        [hit(), summary()]
            .iter()
            .for_each(|event| assert_eq!(check(*kind, event).err(), Some(CollectorLineError::DatasetNotAllowed)));
    });
    Ok(())
}


#[test]
fn a_hit_and_a_summary_never_pass_under_the_other_dataset() -> TestResult {
    assert_field_refused(&[
        insert(hit(), &["event"], "dataset", json!(SUMMARY))?,
        insert(summary(), &["event"], "dataset", json!(HIT))?,
        insert(hit(), &[], "labels", json!({"canary_suppressed": "0"}))?,
        insert(
            summary(),
            &[],
            "labels",
            json!({"canary_service": "ssh", "canary_logtype": "4002", "canary_repeats": "0"}),
        )?,
    ]);
    Ok(())
}


#[test]
fn every_listed_service_is_accepted_and_no_other() -> TestResult {
    SERVICES.iter().try_for_each(|service| -> TestResult {
        check(CollectorKind::Canary, &insert(hit(), &["labels"], "canary_service", json!(service))?)?;
        Ok(())
    })?;
    ["", "SSH", "ftp", "ssh ", "ssh telnet"].iter().try_for_each(|service| -> TestResult {
        assert_field_refused(&[insert(hit(), &["labels"], "canary_service", json!(service))?]);
        Ok(())
    })
}


#[test]
fn the_logtype_is_a_canonical_decimal_of_at_most_six_digits() -> TestResult {
    ["0", "4002", "999999"].iter().try_for_each(|text| -> TestResult {
        check(CollectorKind::Canary, &insert(hit(), &["labels"], "canary_logtype", json!(text))?)?;
        Ok(())
    })?;
    ["", "01", "+1", "-1", "1234567", "1000000", "1.0", "1 ", "0x1", "٣"]
        .iter()
        .try_for_each(|text| -> TestResult {
            assert_field_refused(&[insert(hit(), &["labels"], "canary_logtype", json!(text))?]);
            Ok(())
        })
}


#[test]
fn every_count_is_a_canonical_decimal_that_fits_a_u64() -> TestResult {
    let labels: Vec<(Value, &str)> = std::iter::once((hit(), "canary_repeats"))
        .chain(COUNTERS.iter().map(|name| (summary(), *name)))
        .collect();
    labels.iter().try_for_each(|(base, key)| -> TestResult {
        ["0", "9", "18446744073709551615"].iter().try_for_each(|text| -> TestResult {
            check(CollectorKind::Canary, &insert(base.clone(), &["labels"], key, json!(text))?)?;
            Ok(())
        })?;
        ["", "00", "07", "+7", "-7", "7 ", "seven", "18446744073709551616"]
            .iter()
            .try_for_each(|text| -> TestResult {
                assert_field_refused(&[insert(base.clone(), &["labels"], key, json!(text))?]);
                Ok(())
            })
    })
}


#[test]
fn a_missing_required_label_or_an_extra_one_is_refused() -> TestResult {
    ["canary_service", "canary_logtype", "canary_repeats"]
        .iter()
        .try_for_each(|key| -> TestResult {
            assert_field_refused(&[without(hit(), &["labels"], key)?]);
            Ok(())
        })?;
    COUNTERS.iter().try_for_each(|key| -> TestResult {
        let short = without(summary(), &["labels"], key)?;
        assert_field_refused(&[insert(short.clone(), &["labels"], "canary_username", json!("0"))?, short]);
        Ok(())
    })?;
    assert_field_refused(&[
        without(hit(), &[], "labels")?,
        without(summary(), &[], "labels")?,
        insert(hit(), &["labels"], "canary_other", json!("x"))?,
        insert(hit(), &["labels"], "collector_sequence", json!("7"))?,
        insert(hit(), &["labels"], "canary_suppressed", json!("0"))?,
        insert(summary(), &["labels"], "canary_username", json!("root"))?,
        insert(summary(), &["labels"], "collector_epoch", json!("ab"))?,
    ]);
    Ok(())
}


#[test]
fn a_free_label_is_at_most_128_characters_of_printable_ascii() -> TestResult {
    let every_printable: String = (' '..='~').collect();
    let longest = "~".repeat(LONGEST_VALUE);
    let too_long = "a".repeat(LONGEST_VALUE + 1);
    let accepted = ["", " ", "\\x1b\\x0a", every_printable.as_str(), longest.as_str()];
    let refused = [
        too_long.as_str(),
        "a\u{1b}[2J",
        "a\nb",
        "a\rb",
        "a\tb",
        "a\0b",
        "a\u{1f}",
        "a\u{7f}",
        "a\u{80}",
        "é",
        "a\u{202e}b",
    ];
    FREE_LABELS.iter().try_for_each(|key| -> TestResult {
        accepted.iter().try_for_each(|text| -> TestResult {
            check(CollectorKind::Canary, &insert(hit(), &["labels"], key, json!(text))?)?;
            Ok(())
        })?;
        refused.iter().try_for_each(|text| -> TestResult {
            assert_field_refused(&[insert(hit(), &["labels"], key, json!(text))?]);
            Ok(())
        })
    })
}


#[test]
fn a_label_key_is_judged_before_the_canary_labels() -> TestResult {
    let key_error = CollectorLineError::LabelKey;
    let long = "a".repeat(LONGEST_KEY + 1);
    assert_all_refused(
        &[
            insert(hit(), &["labels"], "Canary_service", json!("ssh"))?,
            insert(hit(), &["labels"], &long, json!("x"))?,
            insert(summary(), &["labels"], &long, json!("0"))?,
        ],
        &key_error,
    );
    assert_field_refused(&[insert(hit(), &["labels"], &"a".repeat(LONGEST_KEY), json!("x"))?]);
    assert_all_refused(
        &[
            insert(hit(), &["labels"], "ostyr_producer", json!("site-collector/canary"))?,
            insert(summary(), &["labels"], "ostyr_producer", json!("site-collector/canary"))?,
        ],
        &CollectorLineError::ReservedLabel,
    );
    Ok(())
}


fn padded(event: &Value, length: usize) -> Vec<u8> {
    let mut line = event.to_string().into_bytes();
    line.resize(length, b' ');
    line
}


#[test]
fn a_canary_line_is_held_to_the_shared_size_and_count_limits() -> TestResult {
    check_collector_line(CollectorKind::Canary, &padded(&hit(), LONGEST_LINE))?;
    [LONGEST_LINE + 1, ONE_MIB].iter().for_each(|length| {
        assert_eq!(
            check_collector_line(CollectorKind::Canary, &padded(&hit(), *length)).err(),
            Some(CollectorLineError::TooLong)
        )
    });
    let labels = |count: usize| -> Value { (0..count).map(|i| (format!("k{i}"), json!("v"))).collect::<Map<_, _>>().into() };
    assert_field_refused(&[insert(hit(), &[], "labels", labels(MOST_LABELS))?]);
    assert_all_refused(
        &[insert(hit(), &[], "labels", labels(MOST_LABELS + 1))?],
        &CollectorLineError::TooManyLabels,
    );
    assert_field_refused(&[insert(hit(), &["event"], "type", json!(vec!["connection"; MOST_ITEMS]))?]);
    assert_all_refused(
        &[insert(hit(), &["event"], "type", json!(vec!["connection"; MOST_ITEMS + 1]))?],
        &CollectorLineError::TooManyItems,
    );
    assert_all_refused(
        &[insert(hit(), &["labels"], "canary_detail", json!([[[0]]]))?],
        &CollectorLineError::TooDeep,
    );
    let mut broken = hit().to_string().into_bytes();
    broken.push(INVALID_UTF8);
    assert!(matches!(
        check_collector_line(CollectorKind::Canary, &broken),
        Err(CollectorLineError::NotUtf8 { .. })
    ));
    Ok(())
}


#[test]
fn the_widest_hit_is_far_below_the_line_limit() -> TestResult {
    let widest = FREE_LABELS
        .iter()
        .try_fold(hit(), |event, key| insert(event, &["labels"], key, json!("a".repeat(LONGEST_VALUE))))?;
    check(CollectorKind::Canary, &widest)?;
    assert!(widest.to_string().len() < ONE_KIB, "{}", widest.to_string().len());
    Ok(())
}


#[test]
fn the_label_rules_of_the_canary_leave_every_other_kind_alone() -> TestResult {
    let redfish = json!({
        "@timestamp": "2026-12-22T10:00:00Z",
        "ecs": {"version": "8.11"},
        "event": {"kind": "event", "dataset": "collector.redfish_health", "module": "collector"},
        "labels": {"redfish_health": "é\u{1b}", "canary_service": "none"}
    });
    check(CollectorKind::RedfishHealth, &redfish)?;
    Ok(())
}


#[test]
fn a_refusal_never_carries_a_canary_value() -> TestResult {
    let marker = "SECRETMARKER4242\u{1b}";
    let error = check(CollectorKind::Canary, &insert(hit(), &["labels"], "canary_credential", json!(marker))?)
        .err()
        .ok_or("accepted")?;
    assert!(!format!("{error} {error:?}").contains("SECRETMARKER"));
    assert!(std::error::Error::source(&error).is_none());
    Ok(())
}
