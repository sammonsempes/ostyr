use crate::support::{bench, failed_login, feed, BRUTE_FORCE, LOGIN};
use crate::types::TestResult;
use serde_json::{json, Value};
use stream_correlation::window::{agreed_value, State};


const UNGROUPED: &str =
    "title: Global\nid: global\ncorrelation:\n  type: event_count\n  rules: [failed-login]\n  timespan: 5m\n  condition:\n    gte: 2\n";


const GROUPED_HITS: i64 = 3;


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
