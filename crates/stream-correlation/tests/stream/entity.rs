use crate::support::{bench, count_rule, failed_login, feed, replace_file, restart, ruleset, sizes, Bench, BRUTE_FORCE, LOGIN, SEC_2, SEC_3};
use crate::types::TestResult;
use core_config::reload::{reload, ReloadOutcome};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::error::Error;
use std::fs;
use stream_correlation::checkpoint::save_checkpoint;
use stream_correlation::engine::snapshot;
use stream_correlation::window::{agreed_value, entity_group, Alert, Hit, State};


const UNGROUPED: &str =
    "title: Global\nid: global\ncorrelation:\n  type: event_count\n  rules: [failed-login]\n  timespan: 5m\n  condition:\n    gte: 2\n";


const GROUPED_HITS: i64 = 3;


const LONG_NAME_CHARS: usize = 2_000;


const SENDER: &str = "192.0.2.66";


const OTHER_SENDER: &str = "192.0.2.67";


const PEER: &str = "203.0.113.9";


const BY_SENDER: &str = "[host.ip, source.ip]";


const OLD_CHECKPOINT: &str =
    "{\"watermark_ms\":1,\"counters\":{\"processed\":1,\"invalid\":0,\"late\":0,\"dropped_events\":0,\"dropped_groups\":0,\"alerts\":0},\
\"rules\":{\"global\":{\"fingerprint\":\"f\",\"groups\":{\"\":[{\"timestamp_ms\":1,\"event_id\":\"e\",\"rules\":[0],\"value\":null}]}}}}";


fn without_host(mut event: Value) -> Value {
    if let Some(object) = event.as_object_mut() {
        object.insert("host".to_string(), json!({"os": {"type": "linux"}}));
    }
    event
}


fn with_user(mut event: Value, user: &str) -> Value {
    if let Some(object) = event.as_object_mut() {
        object.insert("user".to_string(), json!({"name": user}));
    }
    event
}


fn fired(events: &[Value]) -> Result<Vec<std::collections::BTreeMap<String, String>>, Box<dyn std::error::Error>> {
    let bench = bench(&[LOGIN, UNGROUPED])?;
    Ok(events
        .iter()
        .flat_map(|event| feed(&bench.engine, event))
        .map(|alert| alert.group)
        .collect())
}


#[test]
fn one_host_is_named() -> TestResult {
    let groups = fired(&[failed_login(0, "a", "client"), failed_login(1, "b", "client")])?;
    assert_eq!(groups.len(), 1);
    assert_eq!(
        groups.first().and_then(|group| group.get("host.name")).map(String::as_str),
        Some("client")
    );
    Ok(())
}


#[test]
fn two_hosts_name_none() -> TestResult {
    let groups = fired(&[failed_login(0, "a", "client"), failed_login(1, "b", "server")])?;
    assert_eq!(groups.len(), 1);
    assert!(groups.first().is_some_and(|group| group.is_empty()), "{groups:?}");
    Ok(())
}


#[test]
fn a_hit_without_host_names_none_and_still_fires() -> TestResult {
    let groups = fired(&[failed_login(0, "a", "client"), without_host(failed_login(1, "b", "client"))])?;
    assert_eq!(groups.len(), 1);
    assert!(groups.first().is_some_and(|group| group.is_empty()), "{groups:?}");
    let first_missing = fired(&[without_host(failed_login(0, "a", "client")), failed_login(1, "b", "client")])?;
    assert!(first_missing.first().is_some_and(|group| group.is_empty()), "{first_missing:?}");
    Ok(())
}


#[test]
fn an_empty_host_names_none() -> TestResult {
    let groups = fired(&[failed_login(0, "a", ""), failed_login(1, "b", "")])?;
    assert!(groups.first().is_some_and(|group| group.is_empty()), "{groups:?}");
    Ok(())
}


#[test]
fn the_user_follows_the_same_rule() -> TestResult {
    let agree = fired(&[with_user(failed_login(0, "a", "h"), "root"), with_user(failed_login(1, "b", "h"), "root")])?;
    assert_eq!(agree.first().and_then(|group| group.get("user.name")).map(String::as_str), Some("root"));
    let differ = fired(&[with_user(failed_login(0, "a", "h"), "root"), with_user(failed_login(1, "b", "h"), "bob")])?;
    assert!(differ.first().is_some_and(|group| !group.contains_key("user.name")), "{differ:?}");
    Ok(())
}


#[test]
fn a_rule_grouped_by_host_is_unchanged() -> TestResult {
    let bench = bench(&[LOGIN, BRUTE_FORCE])?;
    let alerts: Vec<_> = (0..GROUPED_HITS)
        .flat_map(|i| feed(&bench.engine, &failed_login(i, &format!("e{i}"), "h1")))
        .collect();
    let group = &alerts.first().ok_or("no alert")?.group;
    assert_eq!(group.len(), 1);
    assert_eq!(group.get("host.name").map(String::as_str), Some("h1"));
    Ok(())
}


#[test]
fn an_old_checkpoint_without_the_fields_loads() -> TestResult {
    let state: State = serde_json::from_str(OLD_CHECKPOINT)?;
    let hit = state
        .rules
        .get("global")
        .and_then(|rule| rule.groups.values().next())
        .and_then(|hits| hits.first())
        .ok_or("no hit")?;
    assert_eq!((hit.host_name.clone(), hit.user_name.clone(), hit.received_ms), (None, None, None));
    assert!(state.rules.values().all(|rule| rule.late.is_empty()));
    assert_eq!((state.counters.ahead, state.counters.idle_groups, state.swept_ms), (0, 0, None));
    Ok(())
}


#[test]
fn agreement_needs_every_hit() -> TestResult {
    assert_eq!(agreed_value(&[], |hit| hit.host_name.as_deref()), None);
    Ok(())
}


fn three_guesses(group_by: &str) -> String {
    count_rule("guesses", GROUPED_HITS as usize, "5m", &format!("  group-by: {group_by}\n"))
}


fn sent_by(second: i64, id: &str, claimed: &str, address: Value) -> Value {
    let mut event = failed_login(second, id, claimed);
    if let Some(object) = event.as_object_mut() {
        object.insert("host".to_string(), json!({"name": claimed, "ip": address, "os": {"type": "linux"}}));
        object.insert("source".to_string(), json!({"ip": PEER}));
    }
    event
}


fn guess(second: i64, id: &str, claimed: &str) -> Value {
    sent_by(second, id, claimed, json!([SENDER]))
}


fn run(bench: &Bench, events: &[Value]) -> Vec<Alert> {
    events.iter().flat_map(|event| feed(&bench.engine, event)).collect()
}


fn groups_of(group_by: &str, events: &[Value]) -> Result<Vec<BTreeMap<String, String>>, Box<dyn Error>> {
    let bench = bench(&[LOGIN, &three_guesses(group_by)])?;
    Ok(run(&bench, events).into_iter().map(|alert| alert.group).collect())
}


fn three_claims(claimed: &str, user: &str) -> Vec<Value> {
    (0..GROUPED_HITS).map(|i| with_user(guess(i, &format!("e{i}"), claimed), user)).collect()
}


fn group(entries: &[(&str, &str)]) -> BTreeMap<String, String> {
    entries
        .iter()
        .map(|(field, value)| ((*field).to_string(), (*value).to_string()))
        .collect()
}


#[test]
fn a_rule_on_the_sender_address_names_no_claimed_machine() -> TestResult {
    let groups = groups_of(BY_SENDER, &three_claims("victim", ""))?;
    assert_eq!(groups, vec![group(&[("host.ip", SENDER), ("source.ip", PEER)])]);
    Ok(())
}


#[test]
fn a_rule_on_the_sender_address_keeps_the_agreed_user() -> TestResult {
    let groups = groups_of(BY_SENDER, &three_claims("victim", "root"))?;
    assert_eq!(groups, vec![group(&[("host.ip", SENDER), ("source.ip", PEER), ("user.name", "root")])]);
    Ok(())
}


#[test]
fn a_rule_without_the_sender_address_names_the_agreed_machine() -> TestResult {
    let groups = groups_of("[source.ip]", &three_claims("victim", ""))?;
    assert_eq!(groups, vec![group(&[("host.name", "victim"), ("source.ip", PEER)])]);
    Ok(())
}


#[test]
fn a_rule_that_asks_for_the_name_and_the_address_keeps_both() -> TestResult {
    let groups = groups_of("[host.name, host.ip]", &three_claims("victim", ""))?;
    assert_eq!(groups, vec![group(&[("host.name", "victim"), ("host.ip", SENDER)])]);
    Ok(())
}


#[test]
fn saved_hits_that_carry_a_name_accuse_no_machine() -> TestResult {
    let rules = ruleset(&[LOGIN, &three_guesses(BY_SENDER)])?;
    let rule = rules.correlations.first().ok_or("no rule")?;
    let hits: Vec<Hit> = (0..GROUPED_HITS)
        .map(|i| Hit {
            timestamp_ms: i,
            received_ms: None,
            event_id: format!("e{i}"),
            rules: vec![0],
            value: None,
            host_name: Some("victim".to_string()),
            user_name: Some("root".to_string()),
        })
        .collect();
    assert_eq!(entity_group(rule, &hits), group(&[("user.name", "root")]));
    Ok(())
}


#[test]
fn a_restart_on_a_checkpoint_that_holds_a_name_fires_without_it() -> TestResult {
    let bench = bench(&[LOGIN, &three_guesses(BY_SENDER)])?;
    assert!(run(&bench, &[guess(0, "a", "victim"), guess(1, "b", "victim")]).is_empty());
    save_checkpoint(&bench.checkpoint, &snapshot(&bench.engine))?;
    let saved = fs::read_to_string(&bench.checkpoint)?;
    let former = saved.replace("\"host_name\":null", "\"host_name\":\"victim\"");
    assert_eq!(former.matches("\"host_name\":\"victim\"").count(), SEC_2 as usize);
    fs::write(&bench.checkpoint, former)?;
    let engine = restart(&bench)?;
    let alerts = feed(&engine, &guess(SEC_2, "c", "victim"));
    let groups: Vec<_> = alerts.into_iter().map(|alert| alert.group).collect();
    assert_eq!(groups, vec![group(&[("host.ip", SENDER), ("source.ip", PEER)])]);
    Ok(())
}


#[test]
fn the_windows_of_a_rule_on_the_sender_address_keep_no_claimed_name() -> TestResult {
    let bench = bench(&[LOGIN, &three_guesses(BY_SENDER)])?;
    assert!(run(&bench, &[guess(0, "a", "victim"), guess(1, "b", "victim")]).is_empty());
    let state = snapshot(&bench.engine);
    assert_eq!(sizes(&state), vec![(1, 0)]);
    let saved = serde_json::to_string(&state)?;
    assert!(!saved.contains("victim"), "{saved}");
    Ok(())
}


#[test]
fn a_long_claimed_name_that_is_not_kept_is_not_counted_as_cut() -> TestResult {
    let bench = bench(&[LOGIN, &three_guesses(BY_SENDER)])?;
    assert!(run(&bench, &[guess(0, "a", &"v".repeat(LONG_NAME_CHARS))]).is_empty());
    assert_eq!(snapshot(&bench.engine).counters.cut_texts, 0);
    Ok(())
}


#[test]
fn two_senders_that_claim_one_name_are_two_groups() -> TestResult {
    let events: Vec<Value> = (0..GROUPED_HITS)
        .flat_map(|i| {
            [
                guess(i, &format!("a{i}"), "victim"),
                sent_by(i, &format!("b{i}"), "victim", json!([OTHER_SENDER])),
            ]
        })
        .collect();
    let groups = groups_of(BY_SENDER, &events)?;
    assert_eq!(
        groups,
        vec![
            group(&[("host.ip", SENDER), ("source.ip", PEER)]),
            group(&[("host.ip", OTHER_SENDER), ("source.ip", PEER)])
        ]
    );
    Ok(())
}


#[test]
fn a_sender_that_changes_its_claimed_name_is_one_group_without_a_name() -> TestResult {
    let events: Vec<Value> = ["one", "two\u{1f}victim", "three"]
        .iter()
        .zip(0..)
        .map(|(claimed, i)| guess(i, claimed, claimed))
        .collect();
    let bench = bench(&[LOGIN, &three_guesses(BY_SENDER)])?;
    assert!(run(&bench, events.get(..SEC_2 as usize).ok_or("too few")?).is_empty());
    let keys: Vec<String> = snapshot(&bench.engine)
        .rules
        .values()
        .flat_map(|windows| windows.groups.keys().cloned())
        .collect();
    assert_eq!(keys, vec![format!("{SENDER}\u{1f}{PEER}")]);
    let alerts = run(&bench, events.get(SEC_2 as usize..).ok_or("too few")?);
    let groups: Vec<_> = alerts.into_iter().map(|alert| alert.group).collect();
    assert_eq!(groups, vec![group(&[("host.ip", SENDER), ("source.ip", PEER)])]);
    Ok(())
}


#[test]
fn every_shape_of_the_sender_address_is_grouped_without_a_name() -> TestResult {
    let shapes = [
        (json!(SENDER), Some(SENDER.to_string())),
        (json!([SENDER, OTHER_SENDER]), Some(format!("{SENDER},{OTHER_SENDER}"))),
        (json!([]), Some(String::new())),
        (json!({"claimed": "victim"}), Some(String::new())),
        (Value::Null, None),
    ];
    shapes.iter().try_for_each(|(address, grouped)| -> TestResult {
        let events: Vec<Value> = (0..GROUPED_HITS)
            .map(|i| sent_by(i, &format!("e{i}"), "victim", address.clone()))
            .collect();
        let expected: Vec<_> = grouped.iter().map(|text| group(&[("host.ip", text), ("source.ip", PEER)])).collect();
        assert_eq!(groups_of(BY_SENDER, &events)?, expected, "{address}");
        Ok(())
    })
}


#[test]
fn a_reload_from_the_name_to_the_address_starts_an_empty_window() -> TestResult {
    let bench = bench(&[LOGIN, &three_guesses("[host.name]")])?;
    assert!(run(&bench, &[guess(0, "a", "victim"), guess(1, "b", "victim")]).is_empty());
    replace_file(&bench.rule_file, &[LOGIN, &three_guesses("[host.ip]")].join("\n---\n"))?;
    assert!(matches!(reload(&bench.engine.rules), ReloadOutcome::Applied { .. }));
    assert!(run(&bench, &[guess(SEC_2, "c", "victim")]).is_empty());
    let held: Vec<usize> = snapshot(&bench.engine)
        .rules
        .values()
        .flat_map(|windows| windows.groups.values().map(Vec::len))
        .collect();
    assert_eq!(held, vec![1]);
    let alerts = run(&bench, &[guess(SEC_3, "d", "victim"), guess(SEC_3, "e", "victim")]);
    let groups: Vec<_> = alerts.into_iter().map(|alert| alert.group).collect();
    assert_eq!(groups, vec![group(&[("host.ip", SENDER)])]);
    Ok(())
}
