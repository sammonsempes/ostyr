use crate::support::{count_rule, ids, login_at_ms, ruleset, send, sizes, BY_HOST, FAR_MS, HOUR_MS, LOGIN, MINUTE_MS, NOW_MS, SECOND_MS, SEC_3};
use crate::types::TestResult;
use stream_correlation::engine::step;
use stream_correlation::ruleset::RuleSet;
use stream_correlation::window::State;


const DAY_MS: i64 = 86_400_000;


const NEVER: usize = 5_000;


const TWO: usize = 2;


const THREE: usize = 3;


const TWO_DAYS_MS: i64 = 172_800_000;


/// More than a day and less than two after the first hit.
const NEXT_DAY_HOUR: i64 = 26;


const SIX: i64 = 6;


const QUARTER_MINUTE_MS: i64 = 15_000;


fn rules(count: usize, timespan: &str) -> Result<RuleSet, Box<dyn std::error::Error>> {
    Ok(ruleset(&[LOGIN, &count_rule("quiet", count, timespan, BY_HOST)])?)
}


#[test]
fn a_group_leaves_both_maps_one_millisecond_after_a_day_without_arrivals() -> TestResult {
    let rules = rules(NEVER, "5m")?;
    let mut state = State::default();
    send(&mut state, &rules, "a", NOW_MS - HOUR_MS, NOW_MS, "web")?;
    assert_eq!(sizes(&state), [(1, 1)]);
    let mut stays = state.clone();
    send(&mut stays, &rules, "b", NOW_MS + DAY_MS, NOW_MS + DAY_MS, "other")?;
    assert_eq!((sizes(&stays), stays.counters.idle_groups), (vec![(TWO, 1)], 0));
    send(&mut state, &rules, "b", NOW_MS + DAY_MS + 1, NOW_MS + DAY_MS + 1, "other")?;
    assert_eq!(sizes(&state), [(1, 0)]);
    assert_eq!((state.counters.idle_groups, state.counters.dropped_groups), (TWO as u64, 0));
    Ok(())
}


#[test]
fn a_backlog_three_days_old_received_across_sweeps_fires() -> TestResult {
    let rules = rules(SIX as usize, "10m")?;
    let mut state = State::default();
    let old = NOW_MS - SEC_3 * DAY_MS;
    let mut fired = Vec::new();
    let mut swept = Vec::new();
    (0..SIX).try_for_each(|i| -> TestResult {
        let received = NOW_MS + i * QUARTER_MINUTE_MS;
        send(&mut state, &rules, "n", received, received, "clock")?;
        fired.extend(send(&mut state, &rules, &format!("e{i}"), old + i * MINUTE_MS, received, "web")?);
        swept.push(state.swept_ms);
        Ok(())
    })?;
    swept.dedup();
    assert_eq!(swept, [Some(NOW_MS), Some(NOW_MS + MINUTE_MS)]);
    assert!(ids(&fired).contains(&"e0 e1 e2 e3 e4 e5".to_string()), "{:?}", ids(&fired));
    assert_eq!(state.counters.idle_groups, 0);
    Ok(())
}


#[test]
fn a_rule_over_two_days_keeps_its_quiet_group_for_its_timespan() -> TestResult {
    let rules = rules(SEC_3 as usize, "2d")?;
    let mut state = State::default();
    let at = |hours: i64| NOW_MS + hours * HOUR_MS;
    assert!(send(&mut state, &rules, "a", at(0), at(0), "web")?.is_empty());
    assert!(send(&mut state, &rules, "b", at(1), at(1), "web")?.is_empty());
    assert_eq!(
        ids(&send(&mut state, &rules, "c", at(NEXT_DAY_HOUR), at(NEXT_DAY_HOUR), "web")?),
        ["a b c"]
    );
    send(&mut state, &rules, "d", at(NEXT_DAY_HOUR), at(NEXT_DAY_HOUR), "web")?;
    let end = at(NEXT_DAY_HOUR) + TWO_DAYS_MS;
    send(&mut state, &rules, "e", end, end, "other")?;
    assert_eq!((sizes(&state), state.counters.idle_groups), (vec![(TWO, 0)], 0));
    send(&mut state, &rules, "f", end + MINUTE_MS, end + MINUTE_MS, "other")?;
    assert_eq!((sizes(&state), state.counters.idle_groups), (vec![(1, 0)], 1));
    Ok(())
}


#[test]
fn a_sweep_runs_once_per_minute_of_receipt_time() -> TestResult {
    let rules = rules(NEVER, "5m")?;
    let mut state = State::default();
    send(&mut state, &rules, "a", NOW_MS, NOW_MS, "web")?;
    let first = NOW_MS + DAY_MS - SECOND_MS;
    send(&mut state, &rules, "b", first, first, "other")?;
    assert_eq!(state.swept_ms, Some(first));
    let soon = first + MINUTE_MS - 1;
    send(&mut state, &rules, "c", soon, soon, "other")?;
    assert_eq!((sizes(&state), state.swept_ms), (vec![(TWO, 0)], Some(first)));
    let due = first + MINUTE_MS;
    send(&mut state, &rules, "d", due, due, "other")?;
    assert_eq!((sizes(&state), state.swept_ms), (vec![(1, 0)], Some(due)));
    Ok(())
}


#[test]
fn only_the_receipt_time_empties_a_window() -> TestResult {
    let rules = rules(NEVER, "5m")?;
    let mut state = State::default();
    send(&mut state, &rules, "a", NOW_MS, NOW_MS, "web")?;
    let later = NOW_MS + HOUR_MS;
    send(&mut state, &rules, "far", FAR_MS, later, "liar")?;
    assert_eq!((sizes(&state), state.swept_ms), (vec![(TWO, 0)], Some(later)));
    assert!(step(&mut state, &rules, "no-receipt", &login_at_ms(FAR_MS, "third")?).is_empty());
    assert_eq!((sizes(&state), state.swept_ms), (vec![(THREE, 0)], Some(later)));
    send(&mut state, &rules, "back", NOW_MS, NOW_MS, "web")?;
    assert_eq!((state.swept_ms, state.counters.idle_groups), (Some(later), 0));
    Ok(())
}


#[test]
fn a_hit_saved_without_a_receipt_is_idle_by_its_own_time() -> TestResult {
    let rules = rules(NEVER, "5m")?;
    let mut state = State::default();
    assert!(step(&mut state, &rules, "a", &login_at_ms(NOW_MS, "web")?).is_empty());
    send(&mut state, &rules, "b", NOW_MS + DAY_MS + 1, NOW_MS + DAY_MS + 1, "other")?;
    assert_eq!((sizes(&state), state.counters.idle_groups), (vec![(1, 0)], 1));
    Ok(())
}
