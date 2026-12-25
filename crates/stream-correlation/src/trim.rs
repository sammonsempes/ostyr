use crate::types::GroupMap;
use crate::window::{Counters, Hit, State};
use std::mem::size_of;


pub const MAX_LIVE_BYTES_PER_RULE: usize = 67_108_864;


pub const MAX_LATE_BYTES_PER_RULE: usize = 8_388_608;


/// Two to this power is over `MAX_GROUPS_PER_RULE`, so a full map fits its budget at the last halving.
pub const MAX_HALVINGS: u32 = 14;


const HALF: usize = 2;


/// What the windows of one rule may weigh, in bytes, in each map.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowBudget {
    pub live: usize,
    pub late: usize,
}


pub const WINDOW_BUDGET: WindowBudget = WindowBudget {
    live: MAX_LIVE_BYTES_PER_RULE,
    late: MAX_LATE_BYTES_PER_RULE,
};


pub fn hit_bytes(hit: &Hit) -> usize {
    let texts: usize = [&hit.value, &hit.host_name, &hit.user_name].into_iter().flatten().map(String::len).sum();
    size_of::<Hit>() + size_of::<usize>() * hit.rules.len() + hit.event_id.len() + texts
}


pub fn map_bytes(groups: &GroupMap) -> usize {
    groups
        .iter()
        .map(|(key, hits)| key.len() + hits.iter().map(hit_bytes).sum::<usize>())
        .sum()
}


/// How many of the newest hits fit in `room` bytes.
fn newest_that_fit(hits: &[Hit], room: usize) -> usize {
    hits.iter()
        .rev()
        .scan(0, |used, hit| {
            *used += hit_bytes(hit);
            Some(*used)
        })
        .take_while(|used| *used <= room)
        .count()
}


/// Each group keeps its newest hits that fit in `allowance` with its key; one whose newest hit does not fit is removed.
fn cut_groups(groups: &mut GroupMap, allowance: usize, counters: &mut Counters) {
    groups.retain(|key, hits| {
        let kept = newest_that_fit(hits, allowance.saturating_sub(key.len()));
        if kept == 0 {
            counters.trimmed_groups = counters.trimmed_groups.saturating_add(1);
        } else {
            let removed = hits.len() - kept;
            hits.drain(..removed);
            counters.trimmed_hits = counters.trimmed_hits.saturating_add(removed as u64);
        }
        kept > 0
    });
}


/// Halves the allowance of one group, from the budget, until the map fits: the heaviest pay, a group under budget / (2 x groups) never does. Every group then gives back the room its removed hits left, expired ones included.
pub fn trim_groups(groups: &mut GroupMap, budget: usize, counters: &mut Counters) {
    let mut allowance = budget;
    let mut halvings = 0;
    while halvings < MAX_HALVINGS && map_bytes(groups) > budget {
        allowance /= HALF;
        halvings += 1;
        cut_groups(groups, allowance, counters);
    }
    groups.values_mut().for_each(Vec::shrink_to_fit);
}


/// Brings both maps of every rule under their budget.
pub fn trim_state(state: &mut State, budget: WindowBudget) {
    let State { rules, counters, .. } = state;
    rules.values_mut().for_each(|windows| {
        trim_groups(&mut windows.groups, budget.live, counters);
        trim_groups(&mut windows.late, budget.late, counters);
    });
}
