//! The rules compose ships, judged on raw lines of the journal and of Suricata through the parsers of the agent.

#[path = "shipped_raw_lines/types.rs"]
mod types;


use ecs_normalise::convert::Outcome;
use ecs_normalise::docker::{docker_event, DockerIdentity};
use ecs_normalise::journald::parse_journal;
use ecs_normalise::suricata::parse_eve;
use serde_json::{json, Value};
use sigma_sql::mapping::parse_mapping;
use std::collections::BTreeSet;
use stream_correlation::engine::step_received;
use stream_correlation::ruleset::{parse_ruleset, RuleSet};
use stream_correlation::types::RuleTexts;
use stream_correlation::window::{Alert, State};
use types::{TestError, TestResult};


const SHIPPED_MAPPING: &str = include_str!("../../../deploy/compose/config/detection-mapping.yaml");


const SHIPPED_RULES: &str = include_str!("../../../deploy/compose/config/detection-rules.yaml");


/// Lines of PID 1 taken from the lab, Ubuntu 22.04, 24.04 and 26.04, each with the results `exit-code`, `timeout` and `signal`.
const FAILED_UNITS: &str = include_str!("site_unit_failures.jsonl");


const SURICATA_ALERT: &str = include_str!("../../ecs-normalise/tests/fixtures/suricata_alert.json");


const FAILED_RULE: &str = "site-collector-failed-seen";


const HEALTH_UNIT: &str = "ostyr-site-collector-health@syslog.service";


const UNITS: [&str; 6] = [
    HEALTH_UNIT,
    "ostyr-site-collector-health@netflow.service",
    "ostyr-site-collector-health@snmp-trap.service",
    "ostyr-site-canary.service",
    "ostyr-site-opencanary.service",
    "ostyr-site-kea.service",
];


const DAY_MS: i64 = 86_400_000;


const QUIET_CHANGES: usize = 6;


fn rules() -> Result<RuleSet, TestError> {
    let texts = RuleTexts::from([("detection-rules.yaml".to_owned(), SHIPPED_RULES.to_owned())]);
    Ok(parse_ruleset(&texts, &parse_mapping(SHIPPED_MAPPING)?)?)
}


/// The alerts of the shipped rules on events already parsed.
fn raised(events: &[Value]) -> Result<Vec<Alert>, TestError> {
    let shipped = rules()?;
    let mut state = State::default();
    Ok(events
        .iter()
        .enumerate()
        .flat_map(|(i, event)| step_received(&mut state, &shipped, &format!("e{i}"), None, event))
        .collect())
}


fn rule_ids(alerts: &[Alert]) -> Vec<&str> {
    alerts.iter().map(|alert| alert.rule_id.as_str()).collect()
}


fn lines() -> Result<Vec<Value>, TestError> {
    FAILED_UNITS.lines().map(|line| Ok(serde_json::from_str(line)?)).collect()
}


/// The first line of the lab with some of its journal fields changed.
fn line_with(changes: &[(&str, &str)]) -> Result<Value, TestError> {
    let mut line = lines()?.into_iter().next().ok_or("no line")?;
    let fields = line.as_object_mut().ok_or("not an object")?;
    changes.iter().for_each(|(name, value)| {
        fields.insert((*name).to_owned(), json!(value));
    });
    Ok(line)
}


fn event_of(line: &Value) -> Result<Value, TestError> {
    match parse_journal(&line.to_string())? {
        Outcome::Event(event) => Ok(serde_json::to_value(event)?),
        Outcome::Unknown(kind) => Err(kind.into()),
    }
}


fn judged(line: &Value) -> Result<Vec<String>, TestError> {
    Ok(rule_ids(&raised(&[event_of(line)?])?).into_iter().map(str::to_owned).collect())
}


fn failure(unit: &str, result: &str) -> String {
    format!("{unit}: Failed with result '{result}'.")
}


#[test]
fn every_line_of_a_failed_unit_of_the_lab_is_told() -> TestResult {
    let all = lines()?;
    all.iter().try_for_each(|line| -> TestResult {
        assert_eq!(judged(line)?, [FAILED_RULE], "{line}");
        Ok(())
    })?;
    let messages: BTreeSet<&str> = all.iter().filter_map(|line| line.get("MESSAGE")?.as_str()).collect();
    ["exit-code", "timeout", "signal"].into_iter().try_for_each(|result| {
        let suffix = failure("", result);
        assert!(messages.iter().any(|message| message.ends_with(&suffix)), "{result}");
        Ok(())
    })
}


#[test]
fn each_watched_unit_is_told_whatever_its_result() -> TestResult {
    UNITS.into_iter().try_for_each(|unit| {
        ["exit-code", "timeout", "signal"].into_iter().try_for_each(|result| -> TestResult {
            let message = failure(unit, result);
            assert_eq!(judged(&line_with(&[("MESSAGE", &message)])?)?, [FAILED_RULE], "{message}");
            Ok(())
        })
    })
}


#[test]
fn the_text_from_another_program_another_way_in_another_unit_or_a_success_is_not_told() -> TestResult {
    let other_unit = failure("apt-daily.service", "exit-code");
    let near_unit = failure("ostyr-site-canary.service.d", "exit-code");
    let quoted = format!("logged: {}", failure(HEALTH_UNIT, "exit-code"));
    let passed = format!("{HEALTH_UNIT}: Deactivated successfully.");
    let quiet: [(&str, &str); QUIET_CHANGES] = [
        ("_PID", "4242"),
        ("_TRANSPORT", "syslog"),
        ("MESSAGE", &passed),
        ("MESSAGE", &other_unit),
        ("MESSAGE", &near_unit),
        ("MESSAGE", &quoted),
    ];
    quiet.into_iter().try_for_each(|change| -> TestResult {
        assert_eq!(judged(&line_with(&[change])?)?, Vec::<String>::new(), "{change:?}");
        Ok(())
    })?;
    Ok(())
}


/// Each kind and each machine has a fold of its own, and a second failure of one is a hit of the first for a day.
#[test]
fn two_kinds_or_two_machines_are_two_alerts_and_a_second_failure_is_a_count() -> TestResult {
    let netflow = failure("ostyr-site-collector-health@netflow.service", "exit-code");
    let syslog = failure(HEALTH_UNIT, "exit-code");
    let events = [
        line_with(&[("MESSAGE", &syslog), ("_HOSTNAME", "h1")])?,
        line_with(&[("MESSAGE", &netflow), ("_HOSTNAME", "h1")])?,
        line_with(&[("MESSAGE", &syslog), ("_HOSTNAME", "h2")])?,
        line_with(&[("MESSAGE", &syslog), ("_HOSTNAME", "h1")])?,
    ]
    .iter()
    .map(event_of)
    .collect::<Result<Vec<Value>, _>>()?;
    let alerts = raised(&events)?;
    assert_eq!(alerts.len(), events.len());
    let folds = alerts
        .iter()
        .map(|alert| alert.dedupe.as_ref().map(|dedupe| (dedupe.key.as_str(), dedupe.window_ms)))
        .collect::<Option<Vec<_>>>()
        .ok_or("an alert without a fold")?;
    assert_eq!(folds.first(), folds.last());
    assert_eq!(folds.iter().collect::<BTreeSet<_>>().len(), events.len() - 1);
    assert!(folds.iter().all(|(_, window_ms)| *window_ms == DAY_MS));
    Ok(())
}


#[test]
fn a_real_alert_of_suricata_is_serious_at_one_and_ordinary_when_its_severity_cannot_be_read() -> TestResult {
    let severity = |number: &str| -> Result<Vec<String>, TestError> {
        let line = SURICATA_ALERT.replace(r#""severity":3"#, &format!(r#""severity":{number}"#));
        assert!(line.contains(&format!(r#""severity":{number}"#)));
        match parse_eve(&line)? {
            Outcome::Event(event) => {
                let mut value = serde_json::to_value(event)?;
                value
                    .as_object_mut()
                    .ok_or("not an object")?
                    .insert("host".to_owned(), json!({"name": "h1"}));
                Ok(rule_ids(&raised(&[value])?).into_iter().map(str::to_owned).collect())
            }
            Outcome::Unknown(kind) => Err(kind.into()),
        }
    };
    assert_eq!(severity("1")?, ["ids-alert-high-seen"]);
    ["2", "3", "0", "4294967295", "18446744073709551616"].into_iter().try_for_each(|number| {
        assert_eq!(severity(number)?, ["ids-alert-seen"], "{number}");
        Ok(())
    })
}


const CONTAINER_ID: &str = "3801b059a9f43f7f4c6a05dcdd2364bd9f8a1395d7ced0af511d6490e0460041";


/// The rules raised by one line that a container wrote, through Docker's `json-file` record and the agent's parser; the agent adds the host.
fn judged_container(name: &str, line: &str) -> Result<Vec<String>, TestError> {
    let identity = DockerIdentity {
        container_id: CONTAINER_ID.to_owned(),
        container_name: Some(name.to_owned()),
        service_name: None,
        runtime: "docker",
    };
    let record = json!({"log": format!("{line}\n"), "stream": "stderr", "time": "2026-12-26T21:01:52.047884Z"}).to_string();
    let mut event = match docker_event(&record, &identity)? {
        Outcome::Event(found) => serde_json::to_value(found)?,
        Outcome::Unknown(kind) => Err(kind)?,
    };
    event
        .as_object_mut()
        .ok_or("not an object")?
        .insert("host".to_owned(), json!({"name": "h1"}));
    Ok(rule_ids(&raised(&[event])?).into_iter().map(str::to_owned).collect())
}


/// `relay` and `playbooks` print colours: the agent takes them out, else the target and the sentence never touch.
#[test]
fn a_refused_setting_is_told_from_the_coloured_line_of_the_relay() -> TestResult {
    let line = "\x1b[2m2026-12-26T21:01:52.047884Z\x1b[0m \x1b[31mERROR\x1b[0m \x1b[2mcore_config::reload\x1b[0m\x1b[2m:\x1b[0m configuration reload refused, old configuration kept \x1b[3mreason\x1b[0m\x1b[2m=\x1b[0m/etc/ostyr/relay/relay.yaml:3:1: at `.`: unknown field";
    assert_eq!(judged_container("ostyr-relay-1", line)?, ["setting-refused-seen"]);
    assert_eq!(judged_container("ostyr-playbooks-1", line)?, ["setting-refused-seen"]);
    assert_eq!(judged_container("ostyr-waf-1", line)?, Vec::<String>::new());
    Ok(())
}
