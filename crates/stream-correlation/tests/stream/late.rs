use crate::support::{bench, restart, ruleset, sizes, BRUTE_FORCE, DOWNLOAD, LOGIN, TEST_PID};
use crate::types::TestResult;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use stream_correlation::checkpoint::save_checkpoint;
use stream_correlation::dedupe::dedupe_spec;
use stream_correlation::engine::{process_event, snapshot, step, step_received};
use stream_correlation::exceptions::parse_exceptions;
use stream_correlation::field::event_time_ms;
use stream_correlation::ruleset::RuleSet;
use stream_correlation::window::{Alert, State};


const NOW: &str = "2026-11-04T10:00:00.000Z";


const WEEK_AGO: &str = "2026-10-28T10:00:00.000Z";


const MONTH_AGO: &str = "2026-10-04T10:00:00.000Z";


const END_OF_TIME: &str = "9999-12-31T23:59:59Z";


const START_OF_TIME: &str = "0000-01-01T00:00:00Z";


const EDGE: &str = "2026-11-04T09:59:00.000Z";


const PAST_EDGE: &str = "2026-11-04T09:58:59.999Z";


const EDGE_MS: i64 = 60_000;


const TWO_HITS: usize = 2;


const DEDUPE_WINDOW_MS: i64 = 600_000;


const PAYLOAD: &str = "title: Payload argument
id: payload
logsource:
  category: process_creation
detection:
  selection:
    CommandLine|contains: login failed
  condition: selection
";


const TOGETHER: &str = "title: Together
id: together
correlation:
  type: temporal
  rules:
    - download
    - payload
  group-by:
    - host.name
  timespan: 2m
";


const IN_ORDER: &str = "title: In order
id: in-order
correlation:
  type: temporal_ordered
  rules:
    - download
    - payload
  group-by:
    - host.name
  timespan: 2m
";


fn count_rule(id: &str, condition: &str, extra: &str) -> String {
    format!(
        "title: {id}\nid: {id}\ncorrelation:\n  type: event_count\n  rules: [failed-login]\n  group-by: [host.name]\n  timespan: 5m\n  condition:\n    {condition}\n{extra}"
    )
}


fn once() -> String {
    count_rule("once", "gte: 1", "  dedupe:\n    key: [host.name]\n    window_seconds: 600\n")
}


fn value_rule(threshold: u64) -> String {
    format!(
        "title: values\nid: values\ncorrelation:\n  type: value_count\n  rules: [failed-login]\n  group-by: [host.name]\n  timespan: 5m\n  condition:\n    gte: {threshold}\n    field: process.executable\n"
    )
}


fn event_at(time: &str, host: &str, image: &str) -> Value {
    json!({
        "@timestamp": time,
        "event": {"category": ["process"], "type": ["start"]},
        "host": {"name": host, "os": {"type": "linux"}},
        "process": {"pid": TEST_PID, "executable": image, "command_line": "sshd: login failed"},
    })
}


fn login_at(time: &str, host: &str) -> Value {
    event_at(time, host, "/usr/sbin/sshd")
}


fn received_now(state: &mut State, rules: &RuleSet, id: &str, event: &Value) -> Result<Vec<Alert>, Box<dyn std::error::Error>> {
    let now = event_time_ms(&login_at(NOW, "clock"))?;
    Ok(step_received(state, rules, id, Some(now), event))
}


fn rule_ids(alerts: &[Alert]) -> Vec<&str> {
    alerts.iter().map(|alert| alert.rule_id.as_str()).collect()
}


#[test]
fn a_late_event_alone_raises_the_alert_of_a_rule_one_event_satisfies() -> TestResult {
    let rules = ruleset(&[LOGIN, &once()])?;
    let mut state = State::default();
    let event = login_at(WEEK_AGO, "web");
    let alerts = received_now(&mut state, &rules, "old", &event)?;
    assert_eq!(alerts.len(), 1);
    let alert = alerts.first().ok_or("no alert")?;
    let time = event_time_ms(&event)?;
    assert_eq!((alert.first_ms, alert.last_ms), (time, time));
    assert_eq!(
        (alert.rule_id.as_str(), alert.event_ids.as_slice()),
        ("once", ["old".to_string()].as_slice())
    );
    assert_eq!(alert.group, BTreeMap::from([("host.name".to_string(), "web".to_string())]));
    let dedupe = rules.correlations.first().and_then(|rule| rule.dedupe.as_ref()).ok_or("no dedupe")?;
    assert_eq!(alert.dedupe, Some(dedupe_spec(dedupe, &event)));
    assert_eq!(alert.dedupe.as_ref().map(|spec| spec.window_ms), Some(DEDUPE_WINDOW_MS));
    assert!(state.rules.values().all(|windows| windows.groups.is_empty() && windows.late.is_empty()));
    assert_eq!((state.counters.late, state.counters.alerts), (0, 1));
    Ok(())
}


#[test]
fn a_late_event_gives_the_alert_the_same_event_on_time_gives() -> TestResult {
    let rules = ruleset(&[LOGIN, &once()])?;
    let event = login_at(WEEK_AGO, "web");
    let on_time = step(&mut State::default(), &rules, "e", &event);
    assert_eq!(on_time.len(), 1);
    assert_eq!(received_now(&mut State::default(), &rules, "e", &event)?, on_time);
    Ok(())
}


#[test]
fn one_event_at_the_end_of_time_blinds_no_host_even_after_a_restart() -> TestResult {
    let bench = bench(&[LOGIN, &once(), BRUTE_FORCE])?;
    assert_eq!(rule_ids(&process_event(&bench.engine, "far", &login_at(END_OF_TIME, "liar"))), ["once"]);
    assert_eq!(rule_ids(&process_event(&bench.engine, "a", &login_at(NOW, "web"))), ["once"]);
    save_checkpoint(&bench.checkpoint, &snapshot(&bench.engine))?;
    let revived = restart(&bench)?;
    assert_eq!(rule_ids(&process_event(&revived, "a2", &login_at(NOW, "web"))), ["once"]);
    assert_eq!(rule_ids(&process_event(&revived, "a3", &login_at(NOW, "web"))), ["once", "brute-force"]);
    assert_eq!(rule_ids(&process_event(&revived, "b", &login_at(NOW, "db"))), ["once"]);
    assert_eq!(snapshot(&revived).counters.late, 0);
    Ok(())
}


#[test]
fn an_event_at_the_start_of_time_is_judged() -> TestResult {
    let rules = ruleset(&[LOGIN, &once()])?;
    let event = login_at(START_OF_TIME, "web");
    let alerts = received_now(&mut State::default(), &rules, "zero", &event)?;
    assert_eq!(alerts.first().map(|alert| alert.last_ms), Some(event_time_ms(&event)?));
    Ok(())
}


#[test]
fn a_hit_no_window_of_two_rules_keeps_counts_once_and_leaves_the_windows() -> TestResult {
    let second = count_rule("twice", "gte: 2", "");
    let rules = ruleset(&[LOGIN, BRUTE_FORCE, &second])?;
    let mut state = State::default();
    assert!(received_now(&mut state, &rules, "a", &login_at(NOW, "web"))?.is_empty());
    assert!(received_now(&mut state, &rules, "late", &login_at(WEEK_AGO, "web"))?.is_empty());
    assert_eq!(state.counters.late, 0);
    let before = state.clone();
    assert!(state.rules.values().all(|rule| rule.groups.len() == 1 && rule.late.len() == 1));
    assert!(received_now(&mut state, &rules, "older", &login_at(MONTH_AGO, "web"))?.is_empty());
    assert_eq!((state.counters.late, state.counters.alerts), (1, 0));
    assert_eq!(&state.rules, &before.rules);
    let alerts = received_now(&mut state, &rules, "b", &login_at(NOW, "web"))?;
    assert_eq!(rule_ids(&alerts), ["twice"]);
    assert_eq!(
        alerts.first().map(|alert| alert.event_ids.clone()),
        Some(vec!["a".to_string(), "b".to_string()])
    );
    Ok(())
}


#[test]
fn a_missed_hit_counts_when_one_rule_is_satisfied_and_another_is_not() -> TestResult {
    let rules = ruleset(&[LOGIN, &once(), BRUTE_FORCE])?;
    let mut state = State::default();
    let expected = [("now", NOW, 0u64), ("late", WEEK_AGO, 0), ("older", MONTH_AGO, 1)];
    expected.iter().try_for_each(|(id, time, late)| -> TestResult {
        assert_eq!(rule_ids(&received_now(&mut state, &rules, id, &login_at(time, "web"))?), ["once"]);
        assert_eq!(state.counters.late, *late, "{id}");
        Ok(())
    })?;
    assert_eq!(state.counters.alerts, expected.len() as u64);
    Ok(())
}


#[test]
fn every_condition_one_hit_satisfies_alerts_on_a_late_event() -> TestResult {
    let few = count_rule("few", "lt: 3", "");
    let exactly = count_rule("exactly", "eq: 1", "");
    let rules = ruleset(&[LOGIN, &few, &exactly, &value_rule(1)])?;
    let mut state = State::default();
    let alerts = received_now(&mut state, &rules, "late", &login_at(WEEK_AGO, "web"))?;
    assert_eq!(rule_ids(&alerts), ["few", "exactly", "values"]);
    assert_eq!((state.counters.late, state.counters.alerts), (0, alerts.len() as u64));
    let two_values = ruleset(&[LOGIN, &value_rule(TWO_HITS as u64)])?;
    let mut waiting = State::default();
    assert!(received_now(&mut waiting, &two_values, "late", &login_at(WEEK_AGO, "web"))?.is_empty());
    assert_eq!(waiting.counters.late, 0);
    assert!(received_now(&mut waiting, &two_values, "older", &login_at(MONTH_AGO, "web"))?.is_empty());
    assert_eq!(waiting.counters.late, 1);
    Ok(())
}


#[test]
fn a_temporal_rule_matched_whole_by_one_hit_no_window_keeps_alerts_alone() -> TestResult {
    let rules = ruleset(&[DOWNLOAD, PAYLOAD, TOGETHER, IN_ORDER])?;
    let mut state = State::default();
    assert!(received_now(&mut state, &rules, "open", &login_at(NOW, "web"))?.is_empty());
    assert!(received_now(&mut state, &rules, "open-late", &login_at(WEEK_AGO, "web"))?.is_empty());
    let before = state.clone();
    assert!(before.rules.values().all(|rule| rule.groups.len() == 1 && rule.late.len() == 1));
    let alerts = received_now(&mut state, &rules, "whole", &event_at(MONTH_AGO, "web", "/usr/bin/curl"))?;
    assert_eq!(rule_ids(&alerts), ["together"]);
    assert_eq!(alerts.first().map(|alert| alert.event_ids.clone()), Some(vec!["whole".to_string()]));
    assert_eq!(state.rules, before.rules);
    assert_eq!((state.counters.late, state.counters.alerts), (1, 1));
    let alone = ruleset(&[DOWNLOAD, PAYLOAD, TOGETHER])?;
    let mut quiet = State::default();
    assert!(received_now(&mut quiet, &alone, "open", &login_at(NOW, "web"))?.is_empty());
    assert!(received_now(&mut quiet, &alone, "open-late", &login_at(WEEK_AGO, "web"))?.is_empty());
    let judged = received_now(&mut quiet, &alone, "whole", &event_at(MONTH_AGO, "web", "/usr/bin/curl"))?;
    assert_eq!((judged.len(), quiet.counters.late), (1, 0));
    Ok(())
}


#[test]
fn an_exception_suppresses_a_late_event_and_counts_it_once() -> TestResult {
    let plain = ruleset(&[LOGIN, &once(), BRUTE_FORCE])?;
    let text = "exceptions:\n  - rule: failed-login\n    match:\n      - field: host.name\n        value: web\n";
    let exceptions = parse_exceptions(text, "exceptions.yml", &plain)?;
    let rules = RuleSet { exceptions, ..plain };
    let mut state = State::default();
    assert!(received_now(&mut state, &rules, "late", &login_at(WEEK_AGO, "web"))?.is_empty());
    assert_eq!(state.suppressed.values().copied().collect::<Vec<u64>>(), [1]);
    assert_eq!((state.counters.late, state.counters.alerts), (0, 0));
    assert_eq!(rule_ids(&received_now(&mut state, &rules, "other", &login_at(WEEK_AGO, "db"))?), ["once"]);
    Ok(())
}


#[test]
fn a_late_event_no_rule_can_use_is_not_counted() -> TestResult {
    let rules = ruleset(&[LOGIN, BRUTE_FORCE])?;
    let mut state = State::default();
    let unmatched = json!({"@timestamp": WEEK_AGO, "event": {"category": ["process"]}, "host": {"name": "web"}});
    assert!(received_now(&mut state, &rules, "unmatched", &unmatched)?.is_empty());
    let mut no_group = login_at(WEEK_AGO, "web");
    no_group
        .get_mut("host")
        .and_then(Value::as_object_mut)
        .and_then(|host| host.remove("name"))
        .ok_or("no host name")?;
    assert!(received_now(&mut state, &rules, "no-group", &no_group)?.is_empty());
    assert_eq!(state.counters.late, 0);
    assert!(state.rules.values().all(|rule| rule.groups.is_empty() && rule.late.is_empty()));
    Ok(())
}


#[test]
fn exactly_the_lateness_is_on_time_and_one_millisecond_more_enters_the_late_window_too() -> TestResult {
    let rules = ruleset(&[LOGIN, BRUTE_FORCE])?;
    let now = event_time_ms(&login_at(NOW, "web"))?;
    assert_eq!(now - event_time_ms(&login_at(EDGE, "web"))?, EDGE_MS);
    assert_eq!(now - event_time_ms(&login_at(PAST_EDGE, "web"))?, EDGE_MS + 1);
    let mut state = State::default();
    assert!(received_now(&mut state, &rules, "edge", &login_at(EDGE, "web"))?.is_empty());
    assert_eq!(sizes(&state), [(1, 0)]);
    assert!(received_now(&mut state, &rules, "past", &login_at(PAST_EDGE, "web"))?.is_empty());
    assert_eq!(sizes(&state), [(1, 1)]);
    let alerts = received_now(&mut state, &rules, "a", &login_at(NOW, "web"))?;
    assert_eq!(
        alerts.first().map(|alert| alert.event_ids.clone()),
        Some(vec!["past".to_string(), "edge".to_string(), "a".to_string()])
    );
    assert_eq!(state.counters.late, 0);
    Ok(())
}


#[test]
fn a_hit_the_live_window_missed_joins_its_late_window_before_it_is_judged_alone() -> TestResult {
    let rules = ruleset(&[DOWNLOAD, PAYLOAD, TOGETHER])?;
    let mut state = State::default();
    assert!(received_now(&mut state, &rules, "open", &login_at(NOW, "web"))?.is_empty());
    assert!(received_now(&mut state, &rules, "open-late", &login_at(WEEK_AGO, "web"))?.is_empty());
    let alerts = received_now(&mut state, &rules, "whole", &event_at(WEEK_AGO, "web", "/usr/bin/curl"))?;
    assert_eq!(
        alerts.iter().map(|alert| alert.event_ids.clone()).collect::<Vec<_>>(),
        [["open-late", "whole"].map(str::to_string)]
    );
    assert_eq!(sizes(&state), [(1, 0)]);
    Ok(())
}


#[test]
fn an_alert_of_a_hit_judged_alone_carries_its_dedupe() -> TestResult {
    let text = format!("{TOGETHER}  dedupe:\n    key: [host.name]\n    window_seconds: 600\n");
    let rules = ruleset(&[DOWNLOAD, PAYLOAD, &text])?;
    let dedupe = rules.correlations.first().and_then(|rule| rule.dedupe.as_ref()).ok_or("no dedupe")?;
    let mut state = State::default();
    assert!(received_now(&mut state, &rules, "open", &login_at(NOW, "web"))?.is_empty());
    assert!(received_now(&mut state, &rules, "open-late", &login_at(WEEK_AGO, "web"))?.is_empty());
    let whole = event_at(MONTH_AGO, "web", "/usr/bin/curl");
    let alerts = received_now(&mut state, &rules, "whole", &whole)?;
    assert_eq!(
        alerts.iter().map(|alert| alert.dedupe.clone()).collect::<Vec<_>>(),
        [Some(dedupe_spec(dedupe, &whole))]
    );
    assert_eq!(sizes(&state), [(1, 1)]);
    Ok(())
}
