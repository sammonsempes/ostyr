use crate::support::{
    bench, count_rule, failed_login, ids, login_at_ms, process, ruleset, send, sizes, BRUTE_FORCE, BY_HOST, DOWNLOAD, DROPPER, EXECUTE, FAR_MS,
    HOUR_MS, LOGIN, MINUTE_MS, NOW_MS, SECOND_MS, SEC_2, SEC_3, SEC_4, SEC_5,
};
use crate::types::TestResult;
use serde_json::json;
use std::fs;
use stream_correlation::checkpoint::{load_checkpoint, save_checkpoint};
use stream_correlation::dedupe::dedupe_spec;
use stream_correlation::engine::{step, step_received};
use stream_correlation::field::event_time_ms;
use stream_correlation::ruleset::RuleSet;
use stream_correlation::window::{insert_hit, lower_future_hits, Hit, Inserted, State, LATENESS_MS, MAX_EVENTS_PER_GROUP};


const FAST_MS: i64 = 600_000;


const FIVE_MINUTES_MS: i64 = 300_000;


const LATE_KEYS: usize = 1_000;


const LIVE_KEYS: usize = 10_000;


const OVER_CAP: usize = 5;


const NEVER: usize = 5_000;


const JUST_LATE_MS: i64 = 61_000;


const NEARLY_LATE_MS: i64 = 59_000;


/// A window one event of the year 9999 left behind, saved before hits carried their receipt.
const POISONED_CHECKPOINT: &str = r#"{"version":1,"state":{"watermark_ms":253402214400000,"counters":{"processed":2,"invalid":0,"late":0,"dropped_events":0,"dropped_groups":0,"alerts":0},"rules":{"brute-force":{"fingerprint":"FINGERPRINT","groups":{"web":[{"timestamp_ms":5,"event_id":"old","rules":[0],"value":null},{"timestamp_ms":253402214400000,"event_id":"far","rules":[0],"value":null}]}}}}}"#;


fn brute() -> Result<RuleSet, Box<dyn std::error::Error>> {
    Ok(ruleset(&[LOGIN, BRUTE_FORCE])?)
}


#[test]
fn a_backlog_behind_newer_lines_of_its_own_host_fires_once_with_its_own_events() -> TestResult {
    let rules = brute()?;
    let mut state = State::default();
    let old = NOW_MS - SEC_3 * HOUR_MS;
    let plan = [
        ("n1", NOW_MS, NOW_MS),
        ("a", old, NOW_MS + SECOND_MS),
        ("n2", NOW_MS + SEC_2 * SECOND_MS, NOW_MS + SEC_2 * SECOND_MS),
        ("b", old + MINUTE_MS, NOW_MS + SEC_3 * SECOND_MS),
        ("c", old + SEC_2 * MINUTE_MS, NOW_MS + SEC_5 * SECOND_MS),
    ];
    let alerts = plan
        .iter()
        .try_fold(Vec::new(), |mut all, (id, at, received)| -> Result<_, Box<dyn std::error::Error>> {
            all.extend(send(&mut state, &rules, id, *at, *received, "web")?);
            Ok(all)
        })?;
    assert_eq!(ids(&alerts), ["a b c"]);
    let alert = alerts.first().ok_or("no alert")?;
    assert_eq!((alert.first_ms, alert.last_ms), (old, old + SEC_2 * MINUTE_MS));
    assert_eq!((state.counters.late, state.counters.ahead, state.counters.alerts), (0, 0, 1));
    assert_eq!(sizes(&state), [(1, 0)]);
    Ok(())
}


#[test]
fn a_sequence_across_the_lateness_fires_once_from_the_live_window() -> TestResult {
    let rules = brute()?;
    let mut state = State::default();
    assert!(send(&mut state, &rules, "a", NOW_MS - JUST_LATE_MS, NOW_MS, "web")?.is_empty());
    assert!(send(&mut state, &rules, "b", NOW_MS - JUST_LATE_MS, NOW_MS, "web")?.is_empty());
    assert_eq!(sizes(&state), [(1, 1)]);
    assert_eq!(ids(&send(&mut state, &rules, "c", NOW_MS - NEARLY_LATE_MS, NOW_MS, "web")?), ["a b c"]);
    Ok(())
}


#[test]
fn a_hit_that_fired_the_live_window_never_enters_the_late_one() -> TestResult {
    let rules = brute()?;
    let mut state = State::default();
    let fired = ["a", "b", "c"]
        .iter()
        .try_fold(Vec::new(), |mut all, id| -> Result<_, Box<dyn std::error::Error>> {
            all.extend(send(&mut state, &rules, id, NOW_MS - HOUR_MS, NOW_MS, "web")?);
            Ok(all)
        })?;
    assert_eq!(ids(&fired), ["a b c"]);
    let windows = state.rules.get("brute-force").ok_or("no windows")?;
    assert!(windows.groups.is_empty());
    let late: Vec<&str> = windows.late.values().flatten().map(|hit| hit.event_id.as_str()).collect();
    assert_eq!(late, ["a", "b"]);
    assert!(send(&mut state, &rules, "older", NOW_MS - SEC_2 * HOUR_MS, NOW_MS, "web")?.is_empty());
    assert_eq!((sizes(&state), state.counters.late), (vec![(1, 1)], 0));
    Ok(())
}


#[test]
fn a_host_hours_behind_and_a_host_on_time_each_fire_on_their_own_events() -> TestResult {
    let rules = brute()?;
    let mut state = State::default();
    let mut fired = Vec::new();
    (0..SEC_3).try_for_each(|i| -> TestResult {
        let now = NOW_MS + i * SECOND_MS;
        fired.extend(send(&mut state, &rules, &format!("w{i}"), now, now, "web")?);
        fired.extend(send(&mut state, &rules, &format!("s{i}"), now - SEC_3 * HOUR_MS, now, "slow")?);
        Ok(())
    })?;
    assert_eq!(ids(&fired), ["w0 w1 w2", "s0 s1 s2"]);
    assert_eq!(state.counters.late, 0);
    Ok(())
}


#[test]
fn an_event_at_the_end_of_time_leaves_every_group_able_to_fire() -> TestResult {
    let rules = ruleset(&[LOGIN, BRUTE_FORCE, &count_rule("global", SEC_5 as usize, "5m", "")])?;
    let mut state = State::default();
    assert!(send(&mut state, &rules, "far", FAR_MS, NOW_MS, "liar")?.is_empty());
    assert_eq!(state.counters.ahead, 1);
    let mut fired = Vec::new();
    ["a", "b", "c"].iter().try_for_each(|id| -> TestResult {
        fired.extend(send(&mut state, &rules, id, NOW_MS, NOW_MS, "web")?);
        Ok(())
    })?;
    fired.extend(send(&mut state, &rules, "d", NOW_MS, NOW_MS, "web")?);
    assert_eq!(ids(&fired), ["a b c", "far a b c d"]);
    let global = fired.last().ok_or("no alert")?;
    assert_eq!((global.first_ms, global.last_ms), (NOW_MS, NOW_MS));
    assert_eq!((state.counters.ahead, state.counters.late), (1, 0));
    Ok(())
}


#[test]
fn ahead_counts_a_date_lowered_by_more_than_the_lateness_and_only_when_a_rule_had_a_hit() -> TestResult {
    let rules = ruleset(&[LOGIN, BRUTE_FORCE, &count_rule("global", NEVER, "5m", "")])?;
    let mut state = State::default();
    send(&mut state, &rules, "edge", NOW_MS + LATENESS_MS, NOW_MS, "web")?;
    assert_eq!(state.counters.ahead, 0);
    let unmatched = process(0, "x", "web", "/bin/ls", "ls");
    assert!(step_received(&mut state, &rules, "other", Some(0), &unmatched).is_empty());
    assert_eq!(state.counters.ahead, 0);
    send(&mut state, &rules, "past", NOW_MS + LATENESS_MS + 1, NOW_MS, "web")?;
    assert_eq!((state.counters.ahead, state.counters.late), (1, 0));
    assert!(step(&mut state, &rules, "no-receipt", &login_at_ms(FAR_MS, "web")?).is_empty());
    assert_eq!(state.counters.ahead, 1);
    Ok(())
}


#[test]
fn a_host_ten_minutes_fast_fires_by_arrival() -> TestResult {
    let rules = brute()?;
    let mut state = State::default();
    let spread = [0, SEC_2 * MINUTE_MS, SEC_2 * SEC_2 * MINUTE_MS];
    let mut fired = Vec::new();
    spread.iter().try_for_each(|offset| -> TestResult {
        fired.extend(send(
            &mut state,
            &rules,
            &format!("e{offset}"),
            NOW_MS + offset + FAST_MS,
            NOW_MS + offset,
            "fast",
        )?);
        Ok(())
    })?;
    let alert = fired.first().ok_or("no alert")?;
    assert_eq!((alert.first_ms, alert.last_ms), (NOW_MS, NOW_MS + SEC_2 * SEC_2 * MINUTE_MS));
    assert_eq!(state.counters.ahead, spread.len() as u64);
    assert_eq!(state.counters.late, 0);
    Ok(())
}


#[test]
fn equal_lowered_times_keep_the_arrival_order() -> TestResult {
    let rules = ruleset(&[DOWNLOAD, EXECUTE, DROPPER])?;
    let get = process(SEC_5, "get", "h1", "/usr/bin/curl", "curl");
    let run = process(SEC_2, "run", "h1", "/bin/payload", "run");
    let mut ordered = State::default();
    assert!(step_received(&mut ordered, &rules, "get", Some(NOW_MS), &get).is_empty());
    assert_eq!(ids(&step_received(&mut ordered, &rules, "run", Some(NOW_MS), &run)), ["get run"]);
    let mut reversed = State::default();
    assert!(step_received(&mut reversed, &rules, "run", Some(NOW_MS), &run).is_empty());
    assert!(step_received(&mut reversed, &rules, "get", Some(NOW_MS), &get).is_empty());
    Ok(())
}


#[test]
fn windows_left_in_the_future_by_a_bus_clock_set_back_do_not_blind_their_keys() -> TestResult {
    let rules = brute()?;
    let mut state = State::default();
    let ahead = NOW_MS + HOUR_MS;
    assert!(send(&mut state, &rules, "future", ahead, ahead, "web")?.is_empty());
    assert!(send(&mut state, &rules, "a", NOW_MS, NOW_MS, "web")?.is_empty());
    assert!(send(&mut state, &rules, "b", NOW_MS, NOW_MS, "web")?.is_empty());
    assert_eq!(ids(&send(&mut state, &rules, "c", NOW_MS, NOW_MS, "web")?), ["a b c"]);
    assert_eq!(state.counters.late, 0);
    Ok(())
}


#[test]
fn a_flood_of_late_keys_evicts_the_idlest_late_group_and_no_live_one() -> TestResult {
    let rules = ruleset(&[LOGIN, &count_rule("never", NEVER, "5m", BY_HOST)])?;
    let mut state = State::default();
    send(&mut state, &rules, "idle", NOW_MS - SEC_3 * HOUR_MS, NOW_MS, "idle")?;
    (1..LATE_KEYS).try_for_each(|i| send(&mut state, &rules, "e", NOW_MS - HOUR_MS, NOW_MS, &format!("h{i}")).map(drop))?;
    assert_eq!(state.counters.dropped_groups, 0);
    send(&mut state, &rules, "again", NOW_MS - HOUR_MS, NOW_MS, "h1")?;
    assert_eq!(state.counters.dropped_groups, 0);
    send(&mut state, &rules, "over", NOW_MS - HOUR_MS, NOW_MS, "one-more")?;
    assert_eq!((state.counters.dropped_groups, state.counters.idle_groups), (1, 0));
    assert_eq!(sizes(&state), [(LATE_KEYS + 1, LATE_KEYS)]);
    let windows = state.rules.get("never").ok_or("no windows")?;
    assert!(!windows.late.contains_key("idle") && windows.late.contains_key("one-more") && windows.groups.contains_key("idle"));
    Ok(())
}


#[test]
fn a_flood_of_live_keys_evicts_one_live_group_and_no_late_one() -> TestResult {
    let rules = ruleset(&[LOGIN, &count_rule("never", NEVER, "5m", BY_HOST)])?;
    let mut state = State::default();
    send(&mut state, &rules, "slow", NOW_MS - HOUR_MS, NOW_MS, "slow")?;
    (0..LIVE_KEYS).try_for_each(|i| send(&mut state, &rules, "e", NOW_MS, NOW_MS, &format!("h{i}")).map(drop))?;
    assert_eq!(state.counters.dropped_groups, 1);
    assert_eq!(sizes(&state), [(LIVE_KEYS, 1)]);
    let windows = state.rules.get("never").ok_or("no windows")?;
    assert!(!windows.groups.contains_key("slow") && windows.late.contains_key("slow"));
    Ok(())
}


#[test]
fn a_flood_of_late_hits_on_one_key_is_capped_in_both_windows() -> TestResult {
    let rules = ruleset(&[LOGIN, &count_rule("never", NEVER, "5m", BY_HOST)])?;
    let mut state = State::default();
    (0..MAX_EVENTS_PER_GROUP + OVER_CAP).try_for_each(|i| send(&mut state, &rules, &format!("e{i}"), NOW_MS - HOUR_MS, NOW_MS, "web").map(drop))?;
    let windows = state.rules.get("never").ok_or("no windows")?;
    let lengths: Vec<usize> = windows.groups.values().chain(windows.late.values()).map(Vec::len).collect();
    assert_eq!(lengths, [MAX_EVENTS_PER_GROUP, MAX_EVENTS_PER_GROUP]);
    assert_eq!(state.counters.dropped_events, (OVER_CAP + OVER_CAP) as u64);
    Ok(())
}


fn hit(at_ms: i64) -> Hit {
    Hit {
        timestamp_ms: at_ms,
        received_ms: None,
        event_id: at_ms.to_string(),
        rules: vec![0],
        value: None,
        host_name: None,
        user_name: None,
    }
}


#[test]
fn an_insert_says_whether_the_hit_stayed() -> TestResult {
    let mut hits = vec![hit(NOW_MS)];
    let kept = |capped: usize| Inserted { kept: true, capped };
    let missed = |capped: usize| Inserted { kept: false, capped };
    assert_eq!(insert_hit(&mut hits, hit(NOW_MS - FIVE_MINUTES_MS - 1), FIVE_MINUTES_MS), missed(0));
    assert_eq!(hits.len(), 1);
    assert_eq!(insert_hit(&mut hits, hit(NOW_MS - FIVE_MINUTES_MS), FIVE_MINUTES_MS), kept(0));
    assert_eq!(insert_hit(&mut hits, hit(NOW_MS + 1), FIVE_MINUTES_MS), kept(0));
    let mut full = vec![hit(NOW_MS); MAX_EVENTS_PER_GROUP];
    assert_eq!(insert_hit(&mut full, hit(NOW_MS - 1), FIVE_MINUTES_MS), missed(1));
    assert_eq!(insert_hit(&mut full, hit(NOW_MS), FIVE_MINUTES_MS), kept(1));
    assert_eq!(full.len(), MAX_EVENTS_PER_GROUP);
    let mut expired = vec![hit(0); MAX_EVENTS_PER_GROUP];
    assert_eq!(insert_hit(&mut expired, hit(NOW_MS), FIVE_MINUTES_MS), kept(0));
    assert_eq!(expired, vec![hit(NOW_MS)]);
    Ok(())
}


#[test]
fn a_replay_from_the_saved_state_gives_the_same_alerts_with_an_older_receipt_too() -> TestResult {
    let rules = brute()?;
    let mut state = State::default();
    let old = NOW_MS - HOUR_MS;
    send(&mut state, &rules, "n", NOW_MS, NOW_MS, "web")?;
    send(&mut state, &rules, "a", old, NOW_MS, "web")?;
    let saved = state.clone();
    let batch = |from: &State, received: i64| -> Result<_, Box<dyn std::error::Error>> {
        let mut replayed = from.clone();
        let mut fired = send(&mut replayed, &rules, "b", old + 1, received, "web")?;
        fired.extend(send(&mut replayed, &rules, "c", old + 1, received, "web")?);
        Ok((fired, replayed))
    };
    let (first, after) = batch(&saved, NOW_MS)?;
    assert_eq!(ids(&first), ["a b c"]);
    assert_eq!(batch(&saved, NOW_MS)?, (first.clone(), after));
    let (older, _) = batch(&saved, NOW_MS - MINUTE_MS)?;
    assert_eq!(older, first);
    Ok(())
}


#[test]
fn both_windows_and_the_receipts_survive_a_checkpoint() -> TestResult {
    let bench = bench(&[LOGIN, BRUTE_FORCE])?;
    let rules = brute()?;
    let mut state = State::default();
    send(&mut state, &rules, "n", NOW_MS, NOW_MS, "web")?;
    send(&mut state, &rules, "a", NOW_MS - HOUR_MS, NOW_MS + 1, "web")?;
    save_checkpoint(&bench.checkpoint, &state)?;
    let mut loaded = load_checkpoint(&bench.checkpoint)?.ok_or("no state")?;
    assert_eq!(loaded, state);
    assert_eq!(loaded.swept_ms, Some(NOW_MS));
    let receipts: Vec<Option<i64>> = loaded
        .rules
        .values()
        .flat_map(|windows| windows.groups.values().chain(windows.late.values()).flatten())
        .map(|hit| hit.received_ms)
        .collect();
    assert_eq!(receipts, [Some(NOW_MS), Some(NOW_MS + 1)]);
    send(&mut loaded, &rules, "b", NOW_MS - HOUR_MS, NOW_MS, "web")?;
    assert_eq!(ids(&send(&mut loaded, &rules, "c", NOW_MS - HOUR_MS, NOW_MS, "web")?), ["a b c"]);
    Ok(())
}


#[test]
fn lowering_the_future_hits_of_a_saved_group_heals_it() -> TestResult {
    let bench = bench(&[LOGIN, BRUTE_FORCE])?;
    let rules = brute()?;
    let fingerprint = &rules.correlations.first().ok_or("no rule")?.fingerprint;
    fs::write(&bench.checkpoint, POISONED_CHECKPOINT.replace("FINGERPRINT", fingerprint))?;
    let poisoned = load_checkpoint(&bench.checkpoint)?.ok_or("no state")?;
    let mut blind = poisoned.clone();
    send(&mut blind, &rules, "a", NOW_MS, NOW_MS, "web")?;
    assert_eq!(sizes(&blind), [(1, 1)]);
    let mut healed = poisoned;
    lower_future_hits(&mut healed, NOW_MS);
    let times: Vec<i64> = healed
        .rules
        .values()
        .flat_map(|windows| windows.groups.values().flatten())
        .map(|hit| hit.timestamp_ms)
        .collect();
    assert_eq!(times, [SEC_5, NOW_MS]);
    assert!(send(&mut healed, &rules, "a", NOW_MS, NOW_MS, "web")?.is_empty());
    assert_eq!(sizes(&healed), [(1, 0)]);
    assert_eq!(ids(&send(&mut healed, &rules, "b", NOW_MS, NOW_MS, "web")?), ["far a b"]);
    Ok(())
}


#[test]
fn lowering_reaches_the_late_windows_the_receipts_and_the_sweep_time() -> TestResult {
    let rules = brute()?;
    let mut state = State::default();
    send(&mut state, &rules, "n", FAR_MS, FAR_MS, "web")?;
    send(&mut state, &rules, "a", FAR_MS - HOUR_MS, FAR_MS, "web")?;
    assert_eq!((sizes(&state), state.swept_ms), (vec![(1, 1)], Some(FAR_MS)));
    lower_future_hits(&mut state, NOW_MS);
    assert_eq!(state.swept_ms, Some(NOW_MS));
    let hits: Vec<(i64, Option<i64>)> = state
        .rules
        .values()
        .flat_map(|windows| windows.groups.values().chain(windows.late.values()).flatten())
        .map(|hit| (hit.timestamp_ms, hit.received_ms))
        .collect();
    assert_eq!(hits, [(NOW_MS, Some(NOW_MS)), (NOW_MS, Some(NOW_MS))]);
    let mut past = state.clone();
    lower_future_hits(&mut past, FAR_MS);
    assert_eq!(past, state);
    Ok(())
}


#[test]
fn a_step_without_a_receipt_uses_the_stated_time_and_still_keeps_a_backlog() -> TestResult {
    let rules = brute()?;
    let mut state = State::default();
    let login = failed_login(0, "x", "web");
    let on_time = event_time_ms(&login)?;
    let old = login_at_ms(on_time - HOUR_MS, "web")?;
    let plan = [("n", &login), ("a", &old), ("b", &old), ("c", &old)];
    let fired: Vec<_> = plan.iter().flat_map(|(id, event)| step(&mut state, &rules, id, event)).collect();
    assert_eq!(ids(&fired), ["a b c"]);
    assert_eq!(fired.first().map(|alert| alert.last_ms), Some(on_time - HOUR_MS));
    assert_eq!(state.swept_ms, None);
    Ok(())
}


#[test]
fn an_event_without_a_usable_time_is_invalid_whatever_its_receipt() -> TestResult {
    let mut state = State::default();
    assert!(step_received(&mut state, &brute()?, "x", Some(NOW_MS), &json!({"@timestamp": "soon"})).is_empty());
    assert_eq!((state.counters.invalid, state.counters.processed), (1, 1));
    Ok(())
}


#[test]
fn an_alert_of_the_late_window_carries_the_dedupe_the_host_and_the_user() -> TestResult {
    let text = format!(
        "{}  dedupe:\n    key: [process.executable]\n    window_seconds: 600\n",
        count_rule("tool", SEC_3 as usize, "5m", "  group-by: [process.executable]\n")
    );
    let rules = ruleset(&[LOGIN, &text])?;
    let dedupe = rules.correlations.first().and_then(|rule| rule.dedupe.as_ref()).ok_or("no dedupe")?;
    let mut old = login_at_ms(NOW_MS - HOUR_MS, "web")?;
    old.as_object_mut()
        .ok_or("not an object")?
        .insert("user".to_string(), json!({"name": "alice"}));
    let mut state = State::default();
    assert!(send(&mut state, &rules, "n", NOW_MS, NOW_MS, "web")?.is_empty());
    let fired: Vec<_> = ["a", "b", "c"]
        .iter()
        .flat_map(|id| step_received(&mut state, &rules, id, Some(NOW_MS), &old))
        .collect();
    assert_eq!(ids(&fired), ["a b c"]);
    let alert = fired.first().ok_or("no alert")?;
    assert_eq!(alert.dedupe, Some(dedupe_spec(dedupe, &old)));
    let field = |name: &str| alert.group.get(name).map(String::as_str);
    assert_eq!((field("host.name"), field("user.name")), (Some("web"), Some("alice")));
    Ok(())
}


#[test]
fn the_group_evicted_is_the_one_whose_newest_hit_is_oldest_not_its_first() -> TestResult {
    let rules = ruleset(&[LOGIN, &count_rule("never", NEVER, "5m", BY_HOST)])?;
    let mut state = State::default();
    let newest = NOW_MS - HOUR_MS;
    send(&mut state, &rules, "b1", newest - SEC_4 * MINUTE_MS, NOW_MS, "busy")?;
    send(&mut state, &rules, "b2", newest, NOW_MS, "busy")?;
    send(&mut state, &rules, "i", newest - SEC_2 * MINUTE_MS, NOW_MS, "idle")?;
    (SEC_2 as usize..=LATE_KEYS).try_for_each(|i| send(&mut state, &rules, "e", newest, NOW_MS, &format!("h{i}")).map(drop))?;
    assert_eq!(state.counters.dropped_groups, 1);
    let late = &state.rules.get("never").ok_or("no windows")?.late;
    assert!(late.contains_key("busy") && !late.contains_key("idle"));
    Ok(())
}


#[test]
fn lowering_keeps_a_past_receipt_that_is_after_its_hit() -> TestResult {
    let rules = brute()?;
    let mut state = State::default();
    send(&mut state, &rules, "a", NOW_MS - HOUR_MS, NOW_MS, "web")?;
    let before = state.clone();
    lower_future_hits(&mut state, NOW_MS + 1);
    assert_eq!(state, before);
    let receipts: Vec<Option<i64>> = state
        .rules
        .values()
        .flat_map(|windows| windows.groups.values().chain(windows.late.values()).flatten())
        .map(|hit| hit.received_ms)
        .collect();
    assert_eq!(receipts, [Some(NOW_MS), Some(NOW_MS)]);
    Ok(())
}
