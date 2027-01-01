#![cfg(unix)]

#[path = "first_rules/types.rs"]
mod types;


use core_config::parse::parse_document;
use detection::pg::severity_of;
use serde_json::{json, Value};
use sigma_sql::mapping::parse_mapping;
use std::collections::BTreeMap;
use stream_correlation::engine::step_received;
use stream_correlation::level::Level;
use stream_correlation::ruleset::{parse_ruleset, RuleSet};
use stream_correlation::types::RuleTexts;
use stream_correlation::window::{Alert, State};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use types::{Seen, TestError, TestResult};


const SHIPPED_MAPPING: &str = include_str!("../../../deploy/compose/config/detection-mapping.yaml");


const SHIPPED_RULES: &str = include_str!("../../../deploy/compose/config/detection-rules.yaml");


const SHIPPED_ONCALL: &str = include_str!("../../../deploy/compose/config/oncall.yaml");


const START_MS: i64 = 1_797_760_800_000;


const NANOS_PER_MS: i128 = 1_000_000;


const SECOND_MS: i64 = 1_000;


const MINUTE_MS: i64 = 60_000;


const HOUR_MS: i64 = 3_600_000;


const DAY_MS: i64 = 86_400_000;


const FORGED_LOGINS: i64 = 12_000;


const FIRST_FORGED_ADDRESS: u32 = 0x0B00_0000;


const PAIR: usize = 2;


const NINE: i64 = 9;


const TEN: i64 = 10;


const FIVE: i64 = 5;


const PROGRAM_PID: u32 = 11;


const PROGRAM_FAMILIES: usize = 4;


const FOUR: i64 = 4;


const WINDOWS_FAILURES: i64 = 20;


const LARGEST_OTHER_SEVERITY: u64 = 4_294_967_295;


fn rules() -> Result<RuleSet, TestError> {
    let texts = RuleTexts::from([("detection-rules.yaml".to_owned(), SHIPPED_RULES.to_owned())]);
    Ok(parse_ruleset(&texts, &parse_mapping(SHIPPED_MAPPING)?)?)
}


/// Every alert the shipped rules raise on the events, in order.
fn raised(events: &[Seen]) -> Result<Vec<Alert>, TestError> {
    let shipped = rules()?;
    let mut state = State::default();
    events.iter().enumerate().try_fold(Vec::new(), |mut alerts, (i, (after_ms, event))| {
        let at_ms = START_MS + after_ms;
        let mut dated = event.clone();
        let time = OffsetDateTime::from_unix_timestamp_nanos(i128::from(at_ms) * NANOS_PER_MS)?.format(&Rfc3339)?;
        dated.as_object_mut().ok_or("not an object")?.insert("@timestamp".to_owned(), json!(time));
        alerts.extend(step_received(&mut state, &shipped, &format!("e{i}"), Some(at_ms), &dated));
        Ok(alerts)
    })
}


/// The stored alerts as the store folds them: the rule and the number of hits, in the order they were opened.
fn told(events: &[Seen]) -> Result<Vec<(String, usize)>, TestError> {
    let mut open: BTreeMap<(String, String), (usize, i64)> = BTreeMap::new();
    Ok(raised(events)?.into_iter().fold(Vec::new(), |mut stored, alert| {
        let fold = alert
            .dedupe
            .map(|dedupe| ((alert.rule_id.clone(), dedupe.key), alert.last_ms + dedupe.window_ms));
        let found = fold
            .as_ref()
            .and_then(|(key, _)| open.get(key))
            .filter(|(_, until)| alert.last_ms < *until)
            .map(|(position, _)| *position);
        if let Some((_, hits)) = found.and_then(|position| stored.get_mut(position)) {
            *hits += 1;
        } else {
            if let Some((key, until)) = fold {
                open.insert(key, (stored.len(), until));
            }
            stored.push((alert.rule_id, 1));
        }
        stored
    }))
}


fn expected(rows: &[(&str, usize)]) -> Vec<(String, usize)> {
    rows.iter().map(|(rule, hits)| ((*rule).to_owned(), *hits)).collect()
}


/// The events one second apart.
fn each_second(events: impl IntoIterator<Item = Value>) -> Vec<Seen> {
    (0..).map(|i: i64| i * SECOND_MS).zip(events).collect()
}


fn ids(name: &str, severity: Value, category: Value) -> Value {
    let mut event = json!({
        "event": {"kind": "alert", "category": ["network"], "dataset": "suricata.alert", "severity": severity},
        "rule": {"name": name, "id": "2001", "category": category},
        "source": {"ip": "192.0.2.7"},
        "host": {"name": "h1"},
    });
    ["/event", "/rule"].into_iter().for_each(|part| {
        if let Some(fields) = event.pointer_mut(part).and_then(Value::as_object_mut) {
            fields.retain(|_, value| !value.is_null());
        }
    });
    event
}


fn program(host: &str, container: Option<&str>, name: &str, executable: Option<&str>) -> Value {
    let mut event = json!({
        "event": {"kind": "event", "category": ["process"], "type": ["start"], "dataset": "ostyr.exec"},
        "process": {"name": name, "pid": PROGRAM_PID},
        "host": {"name": host},
    });
    if let Some(fields) = event.as_object_mut() {
        if let Some(id) = container {
            fields.insert("container".to_owned(), json!({"id": id, "runtime": "docker"}));
        }
        if let Some(path) = executable {
            fields.insert("process".to_owned(), json!({"name": name, "pid": PROGRAM_PID, "executable": path}));
        }
    }
    event
}


fn boxed(container: &str, name: &str) -> Value {
    program("h1", Some(container), name, Some(&format!("/usr/bin/{name}")))
}


fn login(host: &str, address: &str, action: &str, outcome: &str) -> Value {
    json!({
        "event": {"kind": "event", "category": ["authentication"], "dataset": "journald.syslog", "action": action, "outcome": outcome},
        "source": {"ip": address},
        "host": {"name": host},
    })
}


fn password(outcome: &str) -> Value {
    login("h1", "192.0.2.7", "ssh_login_password", outcome)
}


fn refusals(count: i64) -> Vec<Value> {
    (0..count).map(|_| password("failure")).collect()
}


fn then(mut events: Vec<Value>, last: Value) -> Vec<Value> {
    events.push(last);
    events
}


/// What becomes of an alert of this rule by the shipped on-call settings: true when it is sent.
fn is_sent(rule: &str) -> Result<bool, TestError> {
    let shipped = rules()?;
    let level = shipped.correlations.iter().find(|found| found.id == rule).ok_or("no such rule")?.level;
    let settings: Value = parse_document(SHIPPED_ONCALL, "oncall.yaml")?;
    let severity = severity_of(level).to_string();
    let name = settings
        .pointer(&format!("/source/severity_map/{severity}"))
        .ok_or("the severity is not mapped")?;
    let sent = settings
        .pointer("/notify/send_names")
        .and_then(Value::as_array)
        .ok_or("no list of names")?;
    Ok(sent.contains(name))
}


#[test]
fn only_severity_one_is_a_serious_network_alert() -> TestResult {
    let class = json!("A Network Trojan was detected");
    assert_eq!(
        told(&each_second([ids("ET X", json!(1), class.clone())]))?,
        expected(&[("ids-alert-high-seen", 1)])
    );
    let others = [json!(PAIR), json!(PAIR + 1), json!(0), Value::Null, json!(LARGEST_OTHER_SEVERITY)];
    others.into_iter().try_for_each(|severity| {
        let events = each_second([ids("ET X", severity.clone(), class.clone())]);
        assert_eq!(told(&events)?, expected(&[("ids-alert-seen", 1)]), "{severity}");
        Ok(())
    })
}


#[test]
fn an_ordinary_class_of_severity_one_stays_on_the_page_and_a_near_miss_or_no_class_is_serious() -> TestResult {
    let class_of = |category: Value| told(&each_second([ids("ET X", json!(1), category)]));
    ["Potential Corporate Privacy Violation", "Web Application Attack"]
        .into_iter()
        .try_for_each(|class| -> TestResult {
            assert_eq!(class_of(json!(class))?, expected(&[("ids-alert-seen", 1)]), "{class}");
            let near = class.replacen('a', "e", 1);
            assert_eq!(class_of(json!(near))?, expected(&[("ids-alert-high-seen", 1)]), "{near}");
            Ok(())
        })?;
    assert_eq!(class_of(Value::Null)?, expected(&[("ids-alert-high-seen", 1)]));
    assert_eq!(
        class_of(json!("Attempted Administrator Privilege Gain"))?,
        expected(&[("ids-alert-high-seen", 1)])
    );
    Ok(())
}


#[test]
fn the_rules_that_leave_for_the_phone_are_these() -> TestResult {
    let shipped = rules()?;
    let sent = shipped
        .correlations
        .iter()
        .try_fold(Vec::new(), |mut names, rule| -> Result<Vec<&str>, TestError> {
            if is_sent(&rule.id)? {
                names.push(rule.id.as_str());
            }
            Ok(names)
        })?;
    assert_eq!(
        sent,
        [
            "tmp-process-seen",
            "decoy-file-opened-seen",
            "ids-alert-high-seen",
            "container-escape-tool-seen",
            "canary-hit-seen",
            "site-collector-failed-seen",
            "ssh-password-guessed",
            "setting-refused-seen",
            "file-changed-seen",
            "service-file-changed-seen",
            "file-changed-from-container-seen",
            "file-changed-by-user-seen",
            "file-watch-blind-seen",
            "suricata-rules-old-seen",
            "probe-blind-seen",
            "probe-loses-watched-seen",
            "start-up-file-written-seen",
            "container-wrote-start-up-file-seen",
            "tmp-process-resolved-seen",
            "web-user-ran-tool-seen",
            "watched-unit-stopped-seen",
            "watched-unit-unknown-seen",
            "agent-tamper-seen",
            "disk-failing-seen",
        ]
    );
    let refused = shipped
        .bases
        .iter()
        .find(|base| base.id.as_deref() == Some("ssh-password-refused"))
        .ok_or("no such base")?;
    assert_eq!(refused.level, Level::Medium);
    Ok(())
}


#[test]
fn one_signature_is_told_once_a_day_for_each_machine() -> TestResult {
    let alert = |name: &str| ids(name, json!(1), Value::Null);
    let mut elsewhere = alert("ET X");
    elsewhere
        .as_object_mut()
        .ok_or("not an object")?
        .insert("host".to_owned(), json!({"name": "h2"}));
    let events = [
        (0, alert("ET X")),
        (DAY_MS - SECOND_MS, alert("ET X")),
        (DAY_MS - SECOND_MS, alert("ET Y")),
        (DAY_MS - SECOND_MS, elsewhere),
        (DAY_MS + SECOND_MS, alert("ET X")),
    ];
    let row = |hits| ("ids-alert-high-seen", hits);
    assert_eq!(told(&events)?, expected(&[row(PAIR), row(1), row(1), row(1)]));
    Ok(())
}


#[test]
fn package_managers_are_told_once_for_each_container_and_never_sent() -> TestResult {
    let events = [
        boxed("c1", "apt"),
        boxed("c1", "dpkg"),
        boxed("c2", "apt"),
        program("h2", Some("c1"), "apt", None),
    ];
    let row = |hits| ("container-package-manager-seen", hits);
    assert_eq!(told(&each_second(events))?, expected(&[row(PAIR), row(1), row(1)]));
    let later = [(0, boxed("c1", "apt")), (HOUR_MS + SECOND_MS, boxed("c1", "apt"))];
    assert_eq!(told(&later)?, expected(&[row(1), row(1)]));
    assert_eq!(told(&each_second([program("h1", None, "apt", Some("/usr/bin/apt"))]))?, expected(&[]));
    Ok(())
}


#[test]
fn another_escape_tool_or_one_whose_path_was_not_read_is_told_beside_a_package_manager() -> TestResult {
    let row = |hits| ("container-escape-tool-seen", hits);
    let events = [
        boxed("c1", "nsenter"),
        boxed("c1", "chroot"),
        boxed("c1", "nsenter"),
        boxed("c2", "nsenter"),
    ];
    assert_eq!(told(&each_second(events))?, expected(&[row(PAIR), row(1), row(1)]));
    let unread = [boxed("c1", "apt"), program("h1", Some("c1"), "nsenter", None)];
    assert_eq!(told(&each_second(unread))?, expected(&[("container-package-manager-seen", 1), row(1)]));
    assert_eq!(told(&each_second([program("h1", None, "nsenter", None)]))?, expected(&[]));
    Ok(())
}


#[test]
fn each_program_of_a_rule_raises_it_and_its_near_miss_nothing() -> TestResult {
    let inside = Some("c1");
    let families: [(&str, Option<&str>, &[&str]); PROGRAM_FAMILIES] = [
        ("container-escape-tool-seen", inside, &["nsenter", "chroot", "unshare"]),
        (
            "container-package-manager-seen",
            inside,
            &["apt", "apt-get", "dpkg", "pip", "pip3", "apk", "dnf", "yum", "microdnf"],
        ),
        ("container-shell-seen", inside, &["sh", "bash", "ash", "dash", "zsh"]),
        (
            "account-change-seen",
            None,
            &[
                "useradd",
                "usermod",
                "adduser",
                "crontab",
                "at",
                "passwd",
                "chpasswd",
                "gpasswd",
                "groupadd",
                "systemd-run",
            ],
        ),
    ];
    families.into_iter().try_for_each(|(rule, container, names)| {
        names.iter().try_for_each(|name| -> TestResult {
            let one = |text: &str| told(&each_second([program("h1", container, text, None)]));
            assert_eq!(one(name)?, expected(&[(rule, 1)]), "{name}");
            assert_eq!(one(&format!("{name}x"))?, expected(&[]), "{name}x");
            Ok(())
        })
    })
}


#[test]
fn a_program_of_tmp_is_told_once_an_hour_for_each_path() -> TestResult {
    let run = |path: &str| program("h1", None, "x", Some(path));
    let events = [
        (0, run("/tmp/a")),
        (MINUTE_MS, run("/tmp/a")),
        (MINUTE_MS, run("/tmp/b")),
        (HOUR_MS + SECOND_MS, run("/tmp/a")),
        (HOUR_MS + SECOND_MS, run("./a")),
        (HOUR_MS + SECOND_MS, program("h1", None, "whoami", Some("/usr/bin/whoami"))),
    ];
    let row = |hits| ("tmp-process-seen", hits);
    assert_eq!(told(&events)?, expected(&[row(PAIR), row(1), row(1)]));
    Ok(())
}


#[test]
fn ten_refused_passwords_are_told_and_nine_are_not() -> TestResult {
    let refused = |count| told(&each_second(refusals(count)));
    assert_eq!(refused(NINE)?, expected(&[]));
    assert_eq!(refused(TEN)?, expected(&[("ssh-password-refused-seen", 1)]));
    Ok(())
}


#[test]
fn a_password_accepted_after_five_refusals_is_told_and_no_other_order_is() -> TestResult {
    let guessed = |events: Vec<Value>| told(&each_second(events));
    let accepted = password("success");
    assert_eq!(guessed(then(refusals(FOUR), accepted.clone()))?, expected(&[]));
    assert_eq!(guessed(then(refusals(FIVE), accepted.clone()))?, expected(&[("ssh-password-guessed", 1)]));
    let first: Vec<Value> = std::iter::once(accepted).chain(refusals(FIVE)).collect();
    assert_eq!(guessed(first)?, expected(&[]));
    let key = login("h1", "192.0.2.7", "ssh_login_key", "success");
    assert_eq!(guessed(then(refusals(FIVE), key))?, expected(&[("ssh-key-login-from-internet-seen", 1)]));
    let keys_refused = (0..TEN).map(|_| login("h1", "192.0.2.7", "ssh_login_key", "failure")).collect();
    assert_eq!(guessed(then(keys_refused, password("success")))?, expected(&[]));
    Ok(())
}


#[test]
fn each_condition_of_the_two_password_rules_is_needed() -> TestResult {
    let key = |outcome: &str| login("h1", "192.0.2.7", "ssh_login_key", outcome);
    let mut forged = password("success");
    *forged.pointer_mut("/event/dataset").ok_or("no dataset")? = json!("collector.syslog");
    let apart = |step_ms: i64, count: i64| -> Vec<Seen> { (0..count).map(|i| (i * step_ms, password("failure"))).collect() };
    let late_success = [(TEN * MINUTE_MS + MINUTE_MS, password("success"))];
    [
        ("keys refused", each_second((0..TEN).map(|_| key("failure")))),
        ("passwords accepted", each_second((0..TEN).map(|_| password("success")))),
        ("a sixth refusal", each_second(refusals(FIVE + 1))),
        ("a forged success", each_second(then(refusals(FIVE), forged))),
        ("ten refusals in eighteen minutes", apart(MINUTE_MS + MINUTE_MS, TEN)),
        (
            "a success after the window",
            apart(SECOND_MS, FIVE).into_iter().chain(late_success).collect(),
        ),
    ]
    .into_iter()
    .try_for_each(|(case, events)| -> TestResult {
        assert_eq!(told(&events)?, expected(&[]), "{case}");
        Ok(())
    })?;
    let by_key = told(&each_second(then(refusals(FIVE), key("success"))))?;
    assert_eq!(by_key, expected(&[("ssh-key-login-from-internet-seen", 1)]));
    Ok(())
}


#[test]
fn a_guess_over_two_addresses_or_two_machines_joins_nothing() -> TestResult {
    let other_machine = login("h2", "192.0.2.7", "ssh_login_password", "failure");
    let other_address = login("h1", "192.0.2.8", "ssh_login_password", "failure");
    [other_machine, other_address].into_iter().try_for_each(|other| -> TestResult {
        let mixed: Vec<Value> = (0..FOUR).flat_map(|_| [password("failure"), other.clone()]).collect();
        assert_eq!(told(&each_second(then(mixed, password("success"))))?, expected(&[]), "{other}");
        let spread: Vec<Value> = (0..FIVE + 1).flat_map(|_| [password("failure"), other.clone()]).collect();
        assert_eq!(told(&each_second(spread))?, expected(&[]), "{other}");
        Ok(())
    })
}


#[test]
fn refused_windows_logons_raise_nothing() -> TestResult {
    let logon = |outcome: &str| {
        json!({
            "event": {"kind": "event", "category": ["authentication"], "dataset": "windows.security", "code": "4625", "action": "logon-failed", "outcome": outcome},
            "source": {"ip": "192.0.2.7"},
            "host": {"name": "h1"},
        })
    };
    let events = then((0..WINDOWS_FAILURES).map(|_| logon("failure")).collect(), logon("success"));
    assert_eq!(told(&each_second(events))?, expected(&[]));
    Ok(())
}


#[test]
fn the_same_address_two_hours_later_is_a_second_alert() -> TestResult {
    let later = |hours: i64| -> Vec<Seen> {
        let rounds = then(refusals(TEN), password("success"));
        each_second(rounds)
            .into_iter()
            .map(|(after_ms, event)| (after_ms + hours * HOUR_MS, event))
            .collect()
    };
    let events: Vec<Seen> = later(0).into_iter().chain(later(PAIR as i64)).collect();
    let round = [("ssh-password-refused-seen", 1), ("ssh-password-guessed", 1)];
    assert_eq!(told(&events)?, expected(&[round, round].concat()));
    Ok(())
}


#[test]
fn a_slow_guess_is_told_through_twelve_thousand_forged_syslog_logins() -> TestResult {
    let forged = |i: i64| -> Result<Seen, TestError> {
        let address = std::net::Ipv4Addr::from(FIRST_FORGED_ADDRESS + u32::try_from(i)?);
        let mut event = login("h1", &address.to_string(), "ssh_login_password", "failure");
        *event.pointer_mut("/event/dataset").ok_or("no dataset")? = json!("collector.syslog");
        Ok((FIVE * MINUTE_MS + i, event))
    };
    let slow = (0..FIVE).map(|i| (i * MINUTE_MS, password("failure")));
    let flood = (0..FORGED_LOGINS).map(forged).collect::<Result<Vec<Seen>, _>>()?;
    let events: Vec<Seen> = slow.chain(flood).chain([((FIVE + 1) * MINUTE_MS, password("success"))]).collect();
    assert_eq!(told(&events)?, expected(&[("ssh-password-guessed", 1)]));
    Ok(())
}


#[test]
fn no_shipped_rule_names_the_old_demonstration() -> TestResult {
    let naming: Vec<&str> = SHIPPED_RULES
        .lines()
        .filter(|line| line.to_ascii_lowercase().contains("whoami"))
        .collect();
    assert_eq!(naming, ["      - whoami"]);
    Ok(())
}
