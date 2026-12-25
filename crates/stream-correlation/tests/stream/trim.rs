use crate::types::TestResult;
use std::error::Error;
use std::mem::size_of;
use stream_correlation::trim::{hit_bytes, map_bytes, trim_groups, trim_state, WindowBudget, MAX_HALVINGS, WINDOW_BUDGET};
use stream_correlation::types::GroupMap;
use stream_correlation::window::{insert_hit, Counters, Hit, RuleState, State, MAX_GROUPS_PER_RULE, MAX_LATE_GROUPS_PER_RULE};


const TWO: usize = 2;


const THREE: usize = 3;


const FOUR: usize = 4;


const EIGHT: usize = 8;


const HUNDRED: usize = 100;


const ORDINARY_HITS: usize = 12;


const LIVE_FLOOR_BYTES: usize = 3_355;


const LATE_FLOOR_BYTES: usize = 4_194;


/// One hit without optional text whose id is one byte.
fn hit(at_ms: i64) -> Hit {
    Hit {
        timestamp_ms: at_ms,
        received_ms: Some(at_ms),
        event_id: "e".to_string(),
        rules: vec![0],
        value: None,
        host_name: None,
        user_name: None,
    }
}


fn hits(count: usize) -> Vec<Hit> {
    (0..count).map(|i| hit(i as i64)).collect()
}


fn unit() -> usize {
    hit_bytes(&hit(0))
}


fn times(groups: &GroupMap, key: &str) -> Vec<i64> {
    groups.get(key).into_iter().flatten().map(|kept| kept.timestamp_ms).collect()
}


fn trimmed(counters: &Counters) -> (u64, u64) {
    (counters.trimmed_groups, counters.trimmed_hits)
}


#[test]
fn a_hit_weighs_its_struct_its_texts_and_its_positions() -> TestResult {
    let full = Hit {
        rules: vec![0, 1],
        value: Some("four".to_string()),
        host_name: Some("host1".to_string()),
        user_name: Some("user12".to_string()),
        ..hit(0)
    };
    assert_eq!(unit(), size_of::<Hit>() + size_of::<usize>() + 1);
    assert_eq!(hit_bytes(&full), size_of::<Hit>() + TWO * size_of::<usize>() + "efourhost1user12".len());
    let groups = GroupMap::from([("key".to_string(), vec![full.clone(), hit(1)]), ("other".to_string(), hits(1))]);
    assert_eq!(map_bytes(&groups), "keyother".len() + hit_bytes(&full) + TWO * unit());
    Ok(())
}


#[test]
fn a_map_at_its_budget_is_left_and_one_byte_over_it_is_cut() -> TestResult {
    let groups = GroupMap::from([("a".to_string(), hits(EIGHT)), ("b".to_string(), hits(1))]);
    let budget = map_bytes(&groups);
    let mut counters = Counters::default();
    let mut left = groups.clone();
    trim_groups(&mut left, budget, &mut counters);
    assert_eq!((&left, trimmed(&counters)), (&groups, (0, 0)));
    trim_groups(&mut left, budget - 1, &mut counters);
    assert_eq!(times(&left, "b"), [0]);
    assert_eq!(times(&left, "a"), (FOUR as i64..EIGHT as i64).collect::<Vec<_>>());
    assert_eq!(trimmed(&counters), (0, FOUR as u64));
    Ok(())
}


#[test]
fn the_heaviest_groups_pay_with_their_oldest_hits_and_the_oldest_light_group_stays_whole() -> TestResult {
    let mut groups: GroupMap = (0..THREE)
        .map(|i| {
            let newer = (0..HUNDRED).map(|j| hit((HUNDRED + j) as i64)).collect();
            (format!("heavy{i}"), newer)
        })
        .collect();
    groups.insert("victim".to_string(), hits(ORDINARY_HITS));
    let budget = HUNDRED * unit();
    let mut counters = Counters::default();
    trim_groups(&mut groups, budget, &mut counters);
    assert!(map_bytes(&groups) <= budget);
    assert_eq!(groups.len(), THREE + 1);
    assert_eq!(times(&groups, "victim").len(), ORDINARY_HITS);
    let kept = times(&groups, "heavy0");
    assert!(!kept.is_empty() && kept.last() == Some(&((TWO * HUNDRED - 1) as i64)));
    assert!(kept.is_sorted() && kept.len() == groups.get("heavy2").map_or(0, Vec::len));
    assert_eq!(trimmed(&counters), (0, (THREE * (HUNDRED - kept.len())) as u64));
    Ok(())
}


#[test]
fn a_group_whose_newest_hit_does_not_fit_with_its_key_is_removed_and_one_that_just_fits_stays() -> TestResult {
    let allowance = TWO * unit();
    let key_that_fits = "k".repeat(allowance - unit());
    let key_too_long = "l".repeat(allowance - unit() + 1);
    let key_over_the_allowance = "m".repeat(allowance + 1);
    let mut groups: GroupMap = [&key_that_fits, &key_too_long, &key_over_the_allowance]
        .into_iter()
        .map(|key| (key.clone(), hits(1)))
        .collect();
    let mut counters = Counters::default();
    trim_groups(&mut groups, TWO * allowance, &mut counters);
    assert_eq!(groups.keys().collect::<Vec<_>>(), [&key_that_fits]);
    assert_eq!(trimmed(&counters), (TWO as u64, 0));
    Ok(())
}


/// Hits kept and room held, in hits, of one group.
fn room(groups: &GroupMap, key: &str) -> Option<(usize, usize)> {
    groups.get(key).map(|kept| (kept.len(), kept.capacity()))
}


#[test]
fn a_group_gives_back_the_room_of_its_expired_hits_and_of_those_the_budget_cut() -> TestResult {
    let mut expired = hits(HUNDRED);
    insert_hit(&mut expired, hit(TWO as i64 * HUNDRED as i64), 1);
    assert!(expired.len() == 1 && expired.capacity() >= HUNDRED);
    let mut groups = GroupMap::from([("expired".to_string(), expired)]);
    let mut counters = Counters::default();
    let budget = map_bytes(&groups);
    trim_groups(&mut groups, budget, &mut counters);
    assert_eq!((room(&groups, "expired"), trimmed(&counters)), (Some((1, 1)), (0, 0)));
    groups.insert("heavy".to_string(), hits(HUNDRED));
    trim_groups(&mut groups, EIGHT * unit(), &mut counters);
    let (kept, held) = room(&groups, "heavy").ok_or("no heavy group")?;
    assert!((1..HUNDRED).contains(&kept));
    assert_eq!((held, trimmed(&counters)), (kept, (0, (HUNDRED - kept) as u64)));
    Ok(())
}


#[test]
fn a_group_with_half_as_much_room_again_gives_it_back() -> TestResult {
    let mut roomy = Vec::with_capacity(HUNDRED + HUNDRED / TWO);
    roomy.extend(hits(HUNDRED));
    assert!((HUNDRED + 1..TWO * HUNDRED).contains(&roomy.capacity()));
    let mut groups = GroupMap::from([("roomy".to_string(), roomy)]);
    let budget = map_bytes(&groups);
    trim_groups(&mut groups, budget, &mut Counters::default());
    assert_eq!(room(&groups, "roomy"), Some((HUNDRED, HUNDRED)));
    Ok(())
}


#[test]
fn each_map_of_each_rule_has_its_own_budget() -> TestResult {
    let map = || GroupMap::from([("a".to_string(), hits(EIGHT))]);
    let weight = map_bytes(&map());
    let windows = || RuleState {
        groups: map(),
        late: map(),
        ..RuleState::default()
    };
    let state = State {
        rules: [("one".to_string(), windows()), ("two".to_string(), windows())].into(),
        ..State::default()
    };
    let lengths = |budget: WindowBudget| -> Result<Vec<usize>, Box<dyn Error>> {
        let mut cut = state.clone();
        trim_state(&mut cut, budget);
        let left: Vec<usize> = cut
            .rules
            .values()
            .flat_map(|rule| [&rule.groups, &rule.late])
            .map(|groups| groups.values().map(Vec::len).sum())
            .collect();
        let removed = TWO * TWO * EIGHT - left.iter().sum::<usize>();
        assert_eq!(cut.counters.trimmed_hits, removed as u64);
        Ok(left)
    };
    let budget = |live: usize, late: usize| WindowBudget { live, late };
    assert_eq!(lengths(budget(weight, weight))?, [EIGHT; TWO * TWO]);
    let live_cut = lengths(budget(weight - 1, weight))?;
    let late_cut = lengths(budget(weight, weight - 1))?;
    assert!(live_cut.iter().step_by(TWO).all(|count| *count < EIGHT) && live_cut.iter().skip(1).step_by(TWO).all(|count| *count == EIGHT));
    assert!(late_cut.iter().step_by(TWO).all(|count| *count == EIGHT) && late_cut.iter().skip(1).step_by(TWO).all(|count| *count < EIGHT));
    Ok(())
}


#[test]
fn the_halvings_stop_at_their_cap_and_the_production_floors_hold() -> TestResult {
    let smallest = 1usize << MAX_HALVINGS;
    assert!(smallest >= MAX_GROUPS_PER_RULE.max(MAX_LATE_GROUPS_PER_RULE));
    assert_eq!(WINDOW_BUDGET.live / (TWO * MAX_GROUPS_PER_RULE), LIVE_FLOOR_BYTES);
    assert_eq!(WINDOW_BUDGET.late / (TWO * MAX_LATE_GROUPS_PER_RULE), LATE_FLOOR_BYTES);
    assert!(WINDOW_BUDGET.live / smallest >= LIVE_FLOOR_BYTES);
    let mut groups: GroupMap = (0..=smallest).map(|i| (format!("{i:08}"), hits(1))).collect();
    let weight = EIGHT + unit();
    let mut counters = Counters::default();
    trim_groups(&mut groups, smallest * weight, &mut counters);
    assert_eq!((groups.len(), trimmed(&counters)), (smallest + 1, (0, 0)));
    Ok(())
}
