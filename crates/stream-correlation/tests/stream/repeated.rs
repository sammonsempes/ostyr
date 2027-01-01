use crate::support::{ids, ruleset, send, sizes, BRUTE_FORCE, HOUR_MS, LOGIN, MINUTE_MS, NOW_MS, SEC_2};
use crate::types::TestResult;
use std::error::Error;
use stream_correlation::ruleset::RuleSet;
use stream_correlation::window::{Alert, State};


const SEVEN_MINUTES_MS: i64 = 420_000;


const JUST_LATE_MS: i64 = 70_000;


fn rules_of(threshold: &str) -> Result<RuleSet, Box<dyn Error>> {
    Ok(ruleset(&[LOGIN, &BRUTE_FORCE.replace("gte: 3", threshold)])?)
}


/// Each event as its id and its age at `NOW_MS`, when all are received.
fn send_all(state: &mut State, rules: &RuleSet, events: &[(&str, i64)]) -> Result<Vec<Alert>, Box<dyn Error>> {
    events.iter().try_fold(Vec::new(), |mut fired, (id, age_ms)| {
        fired.extend(send(state, rules, id, NOW_MS - age_ms, NOW_MS, "web")?);
        Ok(fired)
    })
}


#[test]
fn an_event_given_again_on_time_or_late_counts_once_in_each_window() -> TestResult {
    let rules = rules_of("gte: 3")?;
    [0, HOUR_MS].iter().try_for_each(|age_ms| -> TestResult {
        let mut state = State::default();
        let pair = [("a", *age_ms), ("b", *age_ms)];
        assert!(send_all(&mut state, &rules, &pair)?.is_empty());
        let before = state.clone();
        assert!(send_all(&mut state, &rules, &pair)?.is_empty());
        assert_eq!(state.rules, before.rules);
        assert_eq!((state.counters.repeated, state.counters.late), (SEC_2 as u64, 0));
        assert_eq!(ids(&send_all(&mut state, &rules, &[("c", *age_ms)])?), ["a b c"]);
        assert_eq!(state.counters.repeated, SEC_2 as u64);
        Ok(())
    })
}


#[test]
fn a_repeat_only_the_late_window_holds_is_not_a_missed_event() -> TestResult {
    let rules = rules_of("gte: 3")?;
    let mut state = State::default();
    assert!(send_all(&mut state, &rules, &[("new", 0), ("old", HOUR_MS)])?.is_empty());
    let before = state.clone();
    assert!(send_all(&mut state, &rules, &[("old", HOUR_MS)])?.is_empty());
    assert_eq!(state.rules, before.rules);
    assert_eq!((state.counters.repeated, state.counters.late), (1, 0));
    Ok(())
}


#[test]
fn a_repeat_only_the_live_window_holds_stays_a_repeat_when_the_late_one_refuses_it() -> TestResult {
    let rules = rules_of("gte: 3")?;
    let mut state = State::default();
    let fired = send_all(&mut state, &rules, &[("a", JUST_LATE_MS), ("b", JUST_LATE_MS), ("c", 0)])?;
    assert_eq!(ids(&fired), ["a b c"]);
    assert!(send_all(&mut state, &rules, &[("old", SEVEN_MINUTES_MS)])?.is_empty());
    let before = state.clone();
    assert_eq!((sizes(&state), state.counters.repeated), (vec![(1, 1)], 0));
    assert!(send_all(&mut state, &rules, &[("old", SEVEN_MINUTES_MS)])?.is_empty());
    assert_eq!(state.rules, before.rules);
    assert_eq!((state.counters.repeated, state.counters.late), (1, 0));
    Ok(())
}


#[test]
fn a_repeat_of_the_live_window_that_the_late_one_needs_fires_there() -> TestResult {
    let rules = rules_of("gte: 3")?;
    let mut state = State::default();
    let at = NOW_MS - MINUTE_MS;
    assert!(send(&mut state, &rules, "a", at, NOW_MS, "web")?.is_empty());
    assert!(send(&mut state, &rules, "b", at, NOW_MS, "web")?.is_empty());
    assert_eq!(sizes(&state), [(1, 0)]);
    let later = NOW_MS + 1;
    assert!(send(&mut state, &rules, "a", at, later, "web")?.is_empty());
    assert_eq!((sizes(&state), state.counters.repeated), (vec![(1, 1)], 0));
    assert!(send(&mut state, &rules, "a", at, later, "web")?.is_empty());
    assert_eq!(state.counters.repeated, 1);
    assert_eq!(ids(&send(&mut state, &rules, "c", at, later, "web")?), ["a b c"]);
    Ok(())
}


#[test]
fn a_repeat_dated_after_its_receipt_and_stored_again_later_counts_once() -> TestResult {
    let rules = rules_of("gte: 3")?;
    let mut state = State::default();
    let ahead = NOW_MS + HOUR_MS;
    assert!(send(&mut state, &rules, "a", ahead, NOW_MS, "web")?.is_empty());
    assert!(send(&mut state, &rules, "b", ahead, NOW_MS, "web")?.is_empty());
    let before = state.clone();
    assert!(send(&mut state, &rules, "a", ahead, NOW_MS + MINUTE_MS, "web")?.is_empty());
    assert_eq!((state.rules, state.counters.repeated), (before.rules, 1));
    Ok(())
}


#[test]
fn a_repeat_counts_once_whatever_the_number_of_rules_and_never_judges_a_window_again() -> TestResult {
    let other = BRUTE_FORCE.replace("brute-force", "second").replace("gte: 3", "gte: 5");
    let rules = ruleset(&[LOGIN, BRUTE_FORCE, &other])?;
    let mut state = State::default();
    assert!(send_all(&mut state, &rules, &[("a", 0), ("a", 0)])?.is_empty());
    assert_eq!(state.counters.repeated, 1);
    let mut held = state.clone();
    let looser = rules_of("gte: 1")?;
    let windows = held.rules.get_mut("brute-force").ok_or("no windows")?;
    windows.fingerprint.clone_from(&looser.correlations.first().ok_or("no rule")?.fingerprint);
    assert!(send_all(&mut held, &looser, &[("a", 0)])?.is_empty());
    assert_eq!((held.counters.repeated, held.counters.alerts), (SEC_2 as u64, 0));
    Ok(())
}


#[test]
fn the_events_of_a_window_that_fired_give_the_same_alert_when_they_come_back() -> TestResult {
    let rules = rules_of("gte: 3")?;
    let mut state = State::default();
    let batch = [("a", 0), ("b", 0), ("c", 0)];
    let first = send_all(&mut state, &rules, &batch)?;
    assert_eq!(ids(&first), ["a b c"]);
    assert_eq!(send_all(&mut state, &rules, &batch)?, first);
    assert_eq!(state.counters.repeated, 0);
    assert_eq!(state.counters.alerts, SEC_2 as u64);
    Ok(())
}
