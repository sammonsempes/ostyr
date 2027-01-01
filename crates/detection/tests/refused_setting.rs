//! The rule that tells a refused settings file, as compose ships it, on lines as the store holds them.
#![cfg(unix)]

#[path = "first_rules/types.rs"]
mod types;


use serde_json::{json, Value};
use sigma_sql::mapping::parse_mapping;
use stream_correlation::engine::step_received;
use stream_correlation::level::Level;
use stream_correlation::ruleset::{parse_ruleset, RuleSet};
use stream_correlation::types::RuleTexts;
use stream_correlation::window::{Alert, State};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use types::{Seen, TestError, TestResult};


const SHIPPED_MAPPING: &str = include_str!("../../../deploy/compose/config/detection-mapping.yaml");


const SOURCE_MAPPING: &str = include_str!("../../sigma-sql/mappings/ecs.yaml");


const SHIPPED_RULES: &str = include_str!("../../../deploy/compose/config/detection-rules.yaml");


const RELOAD_SOURCE: &str = include_str!("../../core-config/src/reload.rs");


const SYNTHETIC_SOURCE: &str = include_str!("../../synthetic-checks/src/serve.rs");


const RULE: &str = "setting-refused-seen";


const START_MS: i64 = 1_797_760_800_000;


const NANOS_PER_MS: i128 = 1_000_000;


const SECOND_MS: i64 = 1_000;


const INSIDE_THE_FOLD_MS: i64 = 599_000;


const PAST_THE_FOLD_MS: i64 = 601_000;


const TEXT_CONTAINERS: [&str; 18] = [
    "ostyr-attackpaths-1",
    "ostyr-certs-1",
    "ostyr-detection-1",
    "ostyr-gateway-1",
    "ostyr-grc-1",
    "ostyr-hunt-1",
    "ostyr-intel-1",
    "ostyr-metricalerts-1",
    "ostyr-metrics-1",
    "ostyr-oncall-1",
    "ostyr-playbooks-1",
    "ostyr-relay-1",
    "ostyr-siem-1",
    "ostyr-sla-1",
    "ostyr-statuspage-1",
    "ostyr-synthetic-1",
    "ostyr-vuln-1",
    "ostyr-wafapply-1",
];


const JSON_CONTAINERS: [&str; 3] = ["ostyr-passkeyenrol-1", "ostyr-platform-1", "ostyr-web-1"];


const OTHER_CONTAINERS: [&str; 7] = [
    "ostyr-waf-1",
    "ostyr-zitadel-1",
    "ostyr-crowdsec-1",
    "photos-1",
    "ostyr-oncall-10",
    "ostyr-oncall-2",
    "xostyr-oncall-1",
];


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


/// The text between the quotes that follow `before` in a source file.
fn sentence_after(source: &'static str, before: &str) -> Result<&'static str, TestError> {
    let (_, rest) = source.split_once(before).ok_or("the line that prints the sentence has changed")?;
    let (sentence, _) = rest.split_once("\");").ok_or("no end of the sentence")?;
    Ok(sentence)
}


fn refused() -> Result<&'static str, TestError> {
    sentence_after(RELOAD_SOURCE, "error!(%reason, \"")
}


fn checks_refused() -> Result<&'static str, TestError> {
    sentence_after(SYNTHETIC_SOURCE, "warn!(reason, \"")
}


fn line_of(container: &str, message: &str) -> Value {
    json!({
        "event": {"kind": "event", "category": ["host"], "type": ["info"], "action": "stderr", "dataset": "docker.log", "module": "docker"},
        "container": {"id": "c0ffee", "name": container, "runtime": "docker"},
        "host": {"name": "h1"},
        "message": message,
    })
}


/// The line of `oncall`, as the lab stored it.
fn text_line(sentence: &str) -> String {
    format!(
        "2026-12-26T21:53:07.422182Z ERROR core_config::reload: {sentence} reason=/etc/ostyr/oncall.yaml:30:1: at `.`: unknown field, expected one of `pg_settings`, `label`"
    )
}


/// The line of `platform` and `passkeyenrol`, as the lab stored it.
fn json_line(sentence: &str) -> String {
    format!(
        r#"{{"timestamp":"2026-12-26T21:53:07.748178Z","level":"ERROR","message":"{sentence}","reason":"/etc/ostyr/module.yaml:27:1: at `.`: unknown field, expected one of `name`, `version`","target":"core_config::reload"}}"#
    )
}


/// The line of `web`, whose fields are one level down, as the lab stored it.
fn nested_json_line(sentence: &str) -> String {
    format!(
        r#"{{"timestamp":"2026-12-26T21:53:07.748178Z","level":"ERROR","fields":{{"message":"{sentence}","reason":"/etc/ostyr/web-ui.yaml:15:1: at `.`: unknown field"}},"target":"core_config::reload"}}"#
    )
}


fn checks_line(sentence: &str) -> String {
    format!("2026-12-26T21:01:52.047884Z  WARN synthetic_checks::serve: {sentence} reason=\"x\"")
}


/// The containers of the alerts of the rule; any alert of another rule is an error.
fn told(events: &[Seen]) -> Result<Vec<String>, TestError> {
    raised(events)?
        .into_iter()
        .map(|alert| {
            assert_eq!((alert.rule_id.as_str(), alert.level), (RULE, Level::High));
            let groups: Vec<(&str, &str)> = alert.group.iter().map(|(name, value)| (name.as_str(), value.as_str())).collect();
            assert!(groups.contains(&("host.name", "h1")), "{groups:?}");
            let container = groups
                .iter()
                .find(|(name, _)| *name == "container.name")
                .ok_or("no container in the group")?;
            Ok(container.1.to_owned())
        })
        .collect()
}


fn told_once(container: &str, message: &str) -> Result<Vec<String>, TestError> {
    told(&[(0, line_of(container, message))])
}


#[test]
fn each_service_that_prints_text_is_told_and_its_json_form_is_not() -> TestResult {
    let sentence = refused()?;
    TEXT_CONTAINERS.into_iter().try_for_each(|container| -> TestResult {
        assert_eq!(told_once(container, &text_line(sentence))?, [container]);
        assert_eq!(told_once(container, &json_line(sentence))?, Vec::<String>::new(), "{container}");
        Ok(())
    })
}


#[test]
fn each_service_that_prints_json_is_told_and_its_text_form_is_not() -> TestResult {
    let sentence = refused()?;
    JSON_CONTAINERS.into_iter().try_for_each(|container| -> TestResult {
        assert_eq!(told_once(container, &json_line(sentence))?, [container]);
        assert_eq!(told_once(container, &nested_json_line(sentence))?, [container]);
        assert_eq!(told_once(container, &text_line(sentence))?, Vec::<String>::new(), "{container}");
        Ok(())
    })
}


#[test]
fn the_checks_of_the_prober_are_told_from_its_own_container_only() -> TestResult {
    let line = checks_line(checks_refused()?);
    assert_eq!(told_once("ostyr-synthetic-1", &line)?, ["ostyr-synthetic-1"]);
    assert_eq!(told_once("ostyr-oncall-1", &line)?, Vec::<String>::new());
    assert_eq!(told_once("ostyr-platform-1", &line)?, Vec::<String>::new());
    Ok(())
}


#[test]
fn the_sentence_from_any_other_container_or_from_the_journal_is_not_told() -> TestResult {
    let sentence = refused()?;
    let lines = [text_line(sentence), json_line(sentence), checks_line(checks_refused()?)];
    lines.iter().try_for_each(|line| -> TestResult {
        OTHER_CONTAINERS.into_iter().try_for_each(|container| -> TestResult {
            assert_eq!(told_once(container, line)?, Vec::<String>::new(), "{container}: {line}");
            Ok(())
        })?;
        ["ostyr-oncall-1", "ostyr-platform-1", "ostyr-synthetic-1"]
            .into_iter()
            .try_for_each(|container| -> TestResult {
                let mut journal = line_of(container, line);
                *journal.pointer_mut("/event/dataset").ok_or("no dataset")? = json!("journald.journal");
                assert_eq!(told(&[(0, journal)])?, Vec::<String>::new(), "{container}: {line}");
                Ok(())
            })
    })
}


#[test]
fn a_sentence_inside_a_value_or_without_its_target_is_not_told() -> TestResult {
    let sentence = refused()?;
    let quoted = json!({"level": "WARN", "message": "sign-in refused", "name": json_line(sentence)}).to_string();
    assert!(quoted.contains(sentence));
    let typed = json!({"level": "WARN", "message": "sign-in refused", "name": text_line(sentence)}).to_string();
    JSON_CONTAINERS.into_iter().try_for_each(|container| -> TestResult {
        assert_eq!(told_once(container, &quoted)?, Vec::<String>::new());
        assert_eq!(told_once(container, &typed)?, Vec::<String>::new());
        Ok(())
    })?;
    assert_eq!(told_once("ostyr-gateway-1", &format!("INFO gateway: {sentence}"))?, Vec::<String>::new());
    Ok(())
}


#[test]
fn an_accepted_file_is_not_told() -> TestResult {
    let accepted = sentence_after(RELOAD_SOURCE, "info!(keys = keys.join(\",\"), \"")?;
    assert_eq!(accepted, "configuration reloaded");
    assert_eq!(told_once("ostyr-oncall-1", &text_line(accepted))?, Vec::<String>::new());
    assert_eq!(told_once("ostyr-platform-1", &json_line(accepted))?, Vec::<String>::new());
    Ok(())
}


/// The alerts that open a message: one that falls in the fold of an earlier one does not.
fn messages(events: &[Seen]) -> Result<Vec<String>, TestError> {
    let open = raised(events)?
        .into_iter()
        .try_fold(Vec::new(), |mut kept: Vec<(String, i64, String)>, alert| {
            let fold = alert.dedupe.ok_or("the rule does not fold")?;
            let folded = kept.iter().any(|(key, until, _)| *key == fold.key && alert.last_ms < *until);
            if !folded {
                let container = alert
                    .group
                    .iter()
                    .find(|(name, _)| name.as_str() == "container.name")
                    .ok_or("no container")?;
                kept.push((fold.key, alert.last_ms + fold.window_ms, container.1.clone()));
            }
            Ok::<_, TestError>(kept)
        })?;
    Ok(open.into_iter().map(|(_, _, container)| container).collect())
}


#[test]
fn two_services_are_two_messages_and_one_service_is_told_again_after_ten_minutes() -> TestResult {
    let line = text_line(refused()?);
    let from = |container: &str| line_of(container, &line);
    let two = [(0, from("ostyr-oncall-1")), (SECOND_MS, from("ostyr-detection-1"))];
    assert_eq!(messages(&two)?, ["ostyr-oncall-1", "ostyr-detection-1"]);
    let soon = [(0, from("ostyr-oncall-1")), (INSIDE_THE_FOLD_MS, from("ostyr-oncall-1"))];
    assert_eq!(messages(&soon)?, ["ostyr-oncall-1"]);
    let later = [(0, from("ostyr-oncall-1")), (PAST_THE_FOLD_MS, from("ostyr-oncall-1"))];
    assert_eq!(messages(&later)?, ["ostyr-oncall-1", "ostyr-oncall-1"]);
    Ok(())
}


#[test]
fn the_two_refusals_of_the_prober_are_one_message() -> TestResult {
    let events = [
        (0, line_of("ostyr-synthetic-1", &text_line(refused()?))),
        (SECOND_MS, line_of("ostyr-synthetic-1", &checks_line(checks_refused()?))),
    ];
    assert_eq!(messages(&events)?, ["ostyr-synthetic-1"]);
    Ok(())
}


#[test]
fn the_mapping_of_compose_is_the_source_byte_for_byte() -> TestResult {
    assert_eq!(SHIPPED_MAPPING, SOURCE_MAPPING);
    Ok(())
}
