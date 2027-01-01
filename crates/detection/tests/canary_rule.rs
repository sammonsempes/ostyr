#![cfg(unix)]

#[path = "rule_pack_support/types.rs"]
mod types;


use serde_json::Value;
use sigma_sql::mapping::parse_mapping;
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use stream_correlation::engine::step;
use stream_correlation::level::Level;
use stream_correlation::pack_reload::load_pack;
use stream_correlation::ruleset::{parse_ruleset, RuleSet};
use stream_correlation::types::RuleTexts;
use stream_correlation::window::{Alert, State};
use tempfile::{tempdir_in, TempDir};
use types::{TestError, TestResult};


const SHIPPED_MAPPING: &str = include_str!("../../../deploy/compose/config/detection-mapping.yaml");


const SHIPPED_RULES: &str = include_str!("../../../deploy/compose/config/detection-rules.yaml");


const HIT_RULE: &str = "canary-hit-seen";


const SUMMARY_RULE: &str = "canary-summary-seen";


const HIT: &str = "collector.canary_hit";


const SUMMARY: &str = "collector.canary_summary";


const FIRST_PEER: &str = "10.99.0.2";


const SECOND_PEER: &str = "10.99.0.3";


const TELNET_PORT: u16 = 23;


const SSH_PORT: u16 = 2222;


const ESCAPE_PEER: &str = "\\u001b[2J";


const SUMMARY_COUNTERS: [&str; 5] = ["canary_suppressed", "canary_skipped", "canary_oversize", "canary_capped", "canary_missed"];


const FLOOD_EVENTS: usize = 10_000;


const FLOOD_SOURCES: usize = 100;


const EVENTS_PER_SECOND: usize = 200;


/// One event of the network category; `rest` holds its other top-level blocks.
fn event(id: &str, second: usize, dataset: &str, rest: &str) -> String {
    format!(
        r#"{{"@timestamp":"2026-12-24T10:00:{second:02}Z","ecs":{{"version":"8.11"}},"event":{{"id":"{id}","kind":"event","category":["network"],"type":["connection"],"dataset":"{dataset}","module":"collector"}}{rest}}}"#
    )
}


fn hit(id: &str, second: usize, peer: &str, port: u16) -> String {
    let rest = format!(
        r#","source":{{"ip":"{peer}","port":40100}},"destination":{{"ip":"10.99.0.1","port":{port}}},"labels":{{"canary_service":"telnet","canary_logtype":"6001","canary_repeats":"0","canary_username":"root","canary_credential":"hunter2"}}"#
    );
    event(id, second, HIT, &rest)
}


/// A summary where only `raised` is above zero.
fn summary(id: &str, raised: &str) -> String {
    let labels: Vec<String> = SUMMARY_COUNTERS
        .iter()
        .map(|counter| format!(r#""{counter}":"{}""#, u8::from(*counter == raised)))
        .collect();
    event(
        id,
        0,
        SUMMARY,
        &format!(r#","destination":{{"ip":"10.99.0.1"}},"labels":{{{}}}"#, labels.join(",")),
    )
}


/// What must raise nothing: a flow, a syslog line, near names, the dataset text elsewhere, a hit without its source, a hit without its port.
fn quiet_events() -> Vec<String> {
    let peer = r#","source":{"ip":"10.99.0.2","port":40100},"destination":{"ip":"10.99.0.1","port":23}"#;
    vec![
        event("q1", 0, "collector.netflow", peer),
        event("q2", 0, "collector.syslog", peer),
        event("q3", 0, "collector.canary_hits", peer),
        event("q4", 0, "collector.canary", peer),
        event(
            "q5",
            0,
            "collector.netflow",
            &format!(r#"{peer},"labels":{{"dataset":"{HIT}","event.dataset":"{SUMMARY}"}}"#),
        ),
        event("q6", 0, "collector.netflow", &format!(r#"{peer},"host":{{"name":"{HIT}"}}"#)),
        event("q7", 0, HIT, r#","destination":{"ip":"10.99.0.1","port":23}"#),
        event(
            "q8",
            0,
            HIT,
            r#","source":{"ip":"10.99.0.2","port":40100},"destination":{"ip":"10.99.0.1"}"#,
        ),
    ]
}


fn scratch() -> Result<TempDir, std::io::Error> {
    tempdir_in(env!("CARGO_TARGET_TMPDIR"))
}


fn rules_of(rules: &str) -> Result<RuleSet, TestError> {
    let texts = RuleTexts::from([("detection-rules.yaml".to_owned(), rules.to_owned())]);
    Ok(parse_ruleset(&texts, &parse_mapping(SHIPPED_MAPPING)?)?)
}


fn alerts_of(rules: &RuleSet, state: &mut State, events: &[String]) -> Result<Vec<Alert>, TestError> {
    events.iter().enumerate().try_fold(Vec::new(), |mut alerts, (position, text)| {
        let parsed: Value = serde_json::from_str(text)?;
        alerts.extend(step(state, rules, &format!("e{position}"), &parsed));
        Ok(alerts)
    })
}


fn shipped_alerts(events: &[String]) -> Result<Vec<Alert>, TestError> {
    alerts_of(&rules_of(SHIPPED_RULES)?, &mut State::default(), events)
}


/// The canary rules alone, so that the corpus needs no event of another rule.
fn canary_rules() -> Result<&'static str, TestError> {
    let title = SHIPPED_RULES
        .find("title: Network canary contacted\n")
        .ok_or("the canary rules are missing")?;
    let end = SHIPPED_RULES
        .find("\n---\ntitle: A collector or canary service failed\n")
        .ok_or("the rule after the canary ones is missing")?;
    Ok(SHIPPED_RULES.get(title..end).ok_or("cut")?)
}


fn case(name: &str, hits: usize, summaries: usize) -> String {
    format!(
        "  - name: {name}\n    events: {name}.jsonl\n    expect:\n      - rule: {HIT_RULE}\n        count: {hits}\n      - rule: {SUMMARY_RULE}\n        count: {summaries}\n"
    )
}


fn loads(rules: &str, mapping: &str) -> Result<bool, TestError> {
    let dir = scratch()?;
    let pack = dir.path();
    let summaries = SUMMARY_COUNTERS.map(|counter| summary(counter, counter));
    let corpus = [
        ("hit", vec![hit("h1", 0, FIRST_PEER, TELNET_PORT)], 1, 0),
        ("summary", summaries.to_vec(), 0, SUMMARY_COUNTERS.len()),
        ("quiet", quiet_events(), 0, 0),
    ];
    let cases: String = corpus.iter().map(|(name, _, hits, summed)| case(name, *hits, *summed)).collect();
    put(pack, "pack.yaml", &format!("mapping: ecs.yaml\nrules:\n  - rules.yml\ncorpus:\n{cases}"))?;
    put(pack, "ecs.yaml", mapping)?;
    put(pack, "rules.yml", rules)?;
    corpus
        .iter()
        .try_for_each(|(name, events, ..)| put(pack, &format!("{name}.jsonl"), &format!("{}\n", events.join("\n"))))?;
    Ok(load_pack(pack).is_ok())
}


fn put(dir: &Path, name: &str, text: &str) -> TestResult {
    fs::write(dir.join(name), text)?;
    Ok(())
}


fn refused_after(from: &str, to: &str) -> TestResult {
    let rules = canary_rules()?;
    let mutant = rules.replace(from, to);
    assert_ne!(mutant, rules, "{from}");
    assert!(!loads(&mutant, SHIPPED_MAPPING)?, "{from} -> {to}");
    Ok(())
}


#[test]
fn a_hit_and_a_summary_each_raise_their_own_alert_and_nothing_else_does() -> TestResult {
    assert!(loads(canary_rules()?, SHIPPED_MAPPING)?);
    Ok(())
}


#[test]
fn a_changed_canary_rule_or_mapping_is_caught_by_the_corpus() -> TestResult {
    refused_after("collector.canary_hit\n", "collector.canary_hot\n")?;
    refused_after("collector.canary_summary\n", "collector.canary_summery\n")?;
    refused_after("category: network_connection", "category: file_event")?;
    refused_after("    - canary-hit\n", "    - canary-summary\n")?;
    refused_after("  group-by:\n    - source.ip\n    - destination.port\n", "")?;
    refused_after("    - source.ip\n    - destination.port\n", "    - source.ip\n")?;
    refused_after("    - source.ip\n    - destination.port\n", "    - destination.port\n")?;
    let mapping = SHIPPED_MAPPING.replace("Dataset: event.dataset", "Dataset: event.module");
    assert_ne!(mapping, SHIPPED_MAPPING);
    assert!(!loads(canary_rules()?, &mapping)?);
    Ok(())
}


#[test]
fn a_hit_alert_is_high_and_names_the_peer_and_the_port_without_a_host() -> TestResult {
    let alerts = shipped_alerts(&[hit("h1", 0, FIRST_PEER, SSH_PORT)])?;
    let shown: Vec<(&str, Level)> = alerts.iter().map(|alert| (alert.rule_id.as_str(), alert.level)).collect();
    let groups: Vec<(&str, &str)> = alerts
        .iter()
        .flat_map(|alert| &alert.group)
        .map(|(field, value)| (field.as_str(), value.as_str()))
        .collect();
    assert_eq!(shown, [(HIT_RULE, Level::High)]);
    assert_eq!(groups, [("destination.port", "2222"), ("source.ip", FIRST_PEER)]);
    Ok(())
}


#[test]
fn a_summary_alert_is_medium_and_says_that_a_device_may_be_hidden() -> TestResult {
    SUMMARY_COUNTERS.iter().try_for_each(|counter| -> TestResult {
        let alerts = shipped_alerts(&[summary("s1", counter)])?;
        let shown: Vec<(&str, Level, usize)> = alerts
            .iter()
            .map(|alert| (alert.rule_id.as_str(), alert.level, alert.group.len()))
            .collect();
        assert_eq!(shown, [(SUMMARY_RULE, Level::Medium, 0)], "{counter}");
        assert!(alerts
            .iter()
            .all(|alert| alert.rule_title.contains("a device may be hidden") && alert.rule_title.contains("the counts are a minimum")));
        Ok(())
    })
}


#[test]
fn a_hit_without_its_source_or_its_port_raises_nothing() -> TestResult {
    let without_source = event("n1", 0, HIT, r#","destination":{"ip":"10.99.0.1","port":23}"#);
    let without_port = event(
        "n2",
        0,
        HIT,
        r#","source":{"ip":"10.99.0.2","port":40100},"destination":{"ip":"10.99.0.1"}"#,
    );
    assert!(shipped_alerts(&[without_source])?.is_empty());
    assert!(shipped_alerts(&[without_port])?.is_empty());
    Ok(())
}


#[test]
fn every_hit_raises_its_own_alert_grouped_by_peer_and_port() -> TestResult {
    let alerts = shipped_alerts(&[
        hit("h1", 0, FIRST_PEER, TELNET_PORT),
        hit("h2", 1, FIRST_PEER, TELNET_PORT),
        hit("h3", 1, FIRST_PEER, SSH_PORT),
        hit("h4", 1, SECOND_PEER, TELNET_PORT),
    ])?;
    let groups: Vec<Vec<&str>> = alerts.iter().map(|alert| alert.group.values().map(String::as_str).collect()).collect();
    assert_eq!(
        groups,
        [["23", FIRST_PEER], ["23", FIRST_PEER], ["2222", FIRST_PEER], ["23", SECOND_PEER]]
    );
    assert!(alerts.iter().all(|alert| alert.dedupe.is_none()));
    Ok(())
}


#[test]
fn an_escape_sequence_as_peer_raises_the_alert_with_the_text_unchanged() -> TestResult {
    let alerts = shipped_alerts(&[hit("h1", 0, ESCAPE_PEER, TELNET_PORT)])?;
    let peers: Vec<Option<&str>> = alerts.iter().map(|alert| alert.group.get("source.ip").map(String::as_str)).collect();
    assert_eq!(peers, [Some("\u{1b}[2J")]);
    Ok(())
}


#[test]
fn a_flood_of_hits_loses_no_alert_and_no_group() -> TestResult {
    let events: Vec<String> = (0..FLOOD_EVENTS)
        .map(|i| {
            hit(
                &format!("f{i}"),
                i / EVENTS_PER_SECOND,
                &format!("10.99.1.{}", i % FLOOD_SOURCES),
                TELNET_PORT,
            )
        })
        .collect();
    let mut state = State::default();
    let alerts = alerts_of(&rules_of(canary_rules()?)?, &mut state, &events)?;
    let peers: BTreeSet<Option<&String>> = alerts.iter().map(|alert| alert.group.get("source.ip")).collect();
    assert_eq!((alerts.len(), peers.len()), (FLOOD_EVENTS, FLOOD_SOURCES));
    assert_eq!((state.counters.dropped_groups, state.counters.dropped_events), (0, 0));
    Ok(())
}
