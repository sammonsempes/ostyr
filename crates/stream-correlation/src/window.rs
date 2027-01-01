use crate::correlation::{Comparison, CorrelationRule, Kind, Threshold};
use crate::field::{GROUP_SEPARATOR, HOST_FIELD, HOST_IP_FIELD, USER_FIELD};
use crate::level::Level;
use crate::types::{GroupMap, HitPick};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};


pub const MAX_GROUPS_PER_RULE: usize = 10_000;


pub const MAX_LATE_GROUPS_PER_RULE: usize = 1_000;


pub const MAX_EVENTS_PER_GROUP: usize = 1_000;


pub const ENTITY_FIELDS: usize = 2;


pub const LATENESS_MS: i64 = 60_000;


/// A group that received nothing for this long (or for the rule's timespan when longer) leaves at the next sweep.
pub const GROUP_IDLE_MS: i64 = 86_400_000;


pub const SWEEP_EVERY_MS: i64 = 60_000;


/// One event kept in a window: `timestamp_ms` is the time used, never after `received_ms`; `rules` are the positions in the correlation rule's list that the event matched.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hit {
    pub timestamp_ms: i64,
    #[serde(default)]
    pub received_ms: Option<i64>,
    pub event_id: String,
    pub rules: Vec<usize>,
    pub value: Option<String>,
    #[serde(default)]
    pub host_name: Option<String>,
    #[serde(default)]
    pub user_name: Option<String>,
}


#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleState {
    pub fingerprint: String,
    pub groups: GroupMap,
    #[serde(default)]
    pub late: GroupMap,
}


#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counters {
    pub processed: u64,
    pub invalid: u64,
    pub late: u64,
    pub dropped_events: u64,
    pub dropped_groups: u64,
    pub alerts: u64,
    #[serde(default)]
    pub ahead: u64,
    #[serde(default)]
    pub idle_groups: u64,
    #[serde(default)]
    pub repeated: u64,
    #[serde(default)]
    pub cut_texts: u64,
    #[serde(default)]
    pub trimmed_groups: u64,
    #[serde(default)]
    pub trimmed_hits: u64,
}


#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct State {
    pub counters: Counters,
    pub rules: BTreeMap<String, RuleState>,
    #[serde(default)]
    pub suppressed: BTreeMap<String, u64>,
    #[serde(default)]
    pub swept_ms: Option<i64>,
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DedupeSpec {
    pub key: String,
    pub window_ms: i64,
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Alert {
    pub rule_id: String,
    pub rule_title: String,
    pub level: Level,
    pub group: BTreeMap<String, String>,
    pub first_ms: i64,
    pub last_ms: i64,
    pub event_ids: Vec<String>,
    #[serde(default)]
    pub dedupe: Option<DedupeSpec>,
}


/// What one hit did to a rule: it fired it, stays in a window, was in the window already, or was too old for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Fired(Alert),
    Kept,
    Repeated,
    Missed,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Inserted {
    pub kept: bool,
    pub capped: usize,
}


pub fn compare(threshold: &Threshold, count: u64) -> bool {
    match threshold.comparison {
        Comparison::Gt => count > threshold.value,
        Comparison::Gte => count >= threshold.value,
        Comparison::Lt => count < threshold.value,
        Comparison::Lte => count <= threshold.value,
        Comparison::Eq => count == threshold.value,
    }
}


fn ordered_progress(rule: &CorrelationRule, hits: &[Hit]) -> usize {
    hits.iter().fold(0, |progress, hit| {
        if progress < rule.rules.len() && hit.rules.contains(&progress) {
            progress + 1
        } else {
            progress
        }
    })
}


/// Whether the window of a group satisfies the rule: counts compare, `temporal` needs every rule seen, the ordered kind needs them in order.
pub fn holds(rule: &CorrelationRule, hits: &[Hit]) -> bool {
    match &rule.kind {
        Kind::EventCount(threshold) => compare(threshold, hits.len() as u64),
        Kind::ValueCount { threshold, .. } => {
            let distinct: BTreeSet<&str> = hits.iter().filter_map(|hit| hit.value.as_deref()).collect();
            compare(threshold, distinct.len() as u64)
        }
        Kind::Temporal => (0..rule.rules.len()).all(|position| hits.iter().any(|hit| hit.rules.contains(&position))),
        Kind::TemporalOrdered => ordered_progress(rule, hits) >= rule.rules.len(),
    }
}


/// Inserts in time order (after equal timestamps), drops hits older than the window ending at the newest hit, then enforces the cap.
pub fn insert_hit(hits: &mut Vec<Hit>, hit: Hit, timespan_ms: i64) -> Inserted {
    let position = hits.partition_point(|existing| existing.timestamp_ms <= hit.timestamp_ms);
    hits.insert(position, hit);
    let newest = hits.last().map_or(0, |last| last.timestamp_ms);
    let oldest_allowed = newest.saturating_sub(timespan_ms);
    let expired = hits.partition_point(|existing| existing.timestamp_ms < oldest_allowed);
    let capped = (hits.len() - expired).saturating_sub(MAX_EVENTS_PER_GROUP);
    let removed = expired + capped;
    hits.drain(..removed);
    Inserted {
        kept: position >= removed,
        capped,
    }
}


fn evict_oldest(groups: &mut GroupMap, counters: &mut Counters) {
    let oldest: Vec<String> = groups
        .iter()
        .min_by_key(|(_, hits)| hits.last().map_or(i64::MIN, |hit| hit.timestamp_ms))
        .map(|(key, _)| key.clone())
        .into_iter()
        .collect();
    oldest.iter().for_each(|key| {
        groups.remove(key);
        counters.dropped_groups = counters.dropped_groups.saturating_add(1);
    });
}


/// When the hit reached the bus; its own time for a hit saved or fed without a receipt.
pub fn arrival_ms(hit: &Hit) -> i64 {
    hit.received_ms.unwrap_or(hit.timestamp_ms)
}


/// Removes the groups that received nothing for `GROUP_IDLE_MS` or the rule's timespan, at most once per `SWEEP_EVERY_MS` of receipt time.
pub fn sweep_idle(state: &mut State, correlations: &[CorrelationRule], received_ms: i64) {
    if state.swept_ms.is_none_or(|last| received_ms.saturating_sub(last) >= SWEEP_EVERY_MS) {
        state.swept_ms = Some(received_ms);
        let State {
            rules: rule_states,
            counters,
            ..
        } = state;
        correlations.iter().for_each(|rule| {
            let oldest_allowed = received_ms.saturating_sub(rule.timespan_ms.max(GROUP_IDLE_MS));
            rule_states
                .get_mut(&rule.id)
                .into_iter()
                .flat_map(|windows| [&mut windows.groups, &mut windows.late])
                .for_each(|groups| {
                    let before = groups.len();
                    groups.retain(|_, hits| hits.iter().any(|hit| arrival_ms(hit) >= oldest_allowed));
                    counters.idle_groups = counters.idle_groups.saturating_add((before - groups.len()) as u64);
                });
        });
    }
}


/// Lowers every saved time after `now_ms` to it, so a window saved with a future date no longer refuses the hits of today; order is kept.
pub fn lower_future_hits(state: &mut State, now_ms: i64) {
    state.swept_ms = state.swept_ms.map(|swept| swept.min(now_ms));
    state
        .rules
        .values_mut()
        .flat_map(|windows| windows.groups.values_mut().chain(windows.late.values_mut()))
        .flatten()
        .for_each(|hit| {
            hit.timestamp_ms = hit.timestamp_ms.min(now_ms);
            hit.received_ms = hit.received_ms.map(|received| received.min(now_ms));
        });
}


/// The one non-empty value every hit carries; `None` when a hit lacks it or two hits differ.
pub fn agreed_value(hits: &[Hit], pick: HitPick) -> Option<&str> {
    let first = hits.first().and_then(pick).filter(|value| !value.is_empty());
    first.filter(|value| hits.iter().all(|hit| pick(hit) == Some(*value)))
}


/// Whether an alert takes `field` from its hits: not a grouped field, nor the claimed host name when the rule counts by sender address.
pub fn names_entity(rule: &CorrelationRule, field: &str) -> bool {
    let grouped = |name: &str| rule.group_by.iter().any(|entry| entry == name);
    !(grouped(field) || field == HOST_FIELD && grouped(HOST_IP_FIELD))
}


/// Agent-asserted, display only: names the host and the user of the hits when `names_entity` allows it and all hits agree.
pub fn entity_group(rule: &CorrelationRule, hits: &[Hit]) -> BTreeMap<String, String> {
    let picks: [(&str, HitPick); ENTITY_FIELDS] = [(HOST_FIELD, |hit| hit.host_name.as_deref()), (USER_FIELD, |hit| hit.user_name.as_deref())];
    picks
        .iter()
        .filter(|(field, _)| names_entity(rule, field))
        .filter_map(|(field, pick)| agreed_value(hits, *pick).map(|value| ((*field).to_string(), value.to_string())))
        .collect()
}


pub fn build_alert(rule: &CorrelationRule, key: &str, hits: &[Hit], dedupe: Option<DedupeSpec>) -> Alert {
    let mut group: BTreeMap<String, String> = entity_group(rule, hits);
    group.extend(rule.group_by.iter().cloned().zip(key.split(GROUP_SEPARATOR).map(str::to_string)));
    Alert {
        rule_id: rule.id.clone(),
        rule_title: rule.title.clone(),
        level: rule.level,
        group,
        first_ms: hits.first().map_or(0, |hit| hit.timestamp_ms),
        last_ms: hits.last().map_or(0, |hit| hit.timestamp_ms),
        event_ids: hits.iter().map(|hit| hit.event_id.clone()).collect(),
        dedupe,
    }
}


/// The bus delivers an event again under the same identity and receipt; without a receipt (corpus, command line) the id proves nothing.
pub fn is_repeated(hits: &[Hit], hit: &Hit) -> bool {
    hit.received_ms.is_some() && hits.iter().any(|kept| kept.event_id == hit.event_id)
}


fn insert_new(
    rule: &CorrelationRule,
    groups: &mut GroupMap,
    max_groups: usize,
    counters: &mut Counters,
    key: &str,
    hit: Hit,
    dedupe: Option<DedupeSpec>,
) -> Verdict {
    if !groups.contains_key(key) && groups.len() >= max_groups {
        evict_oldest(groups, counters);
    }
    let hits = groups.entry(key.to_string()).or_default();
    let inserted = insert_hit(hits, hit, rule.timespan_ms);
    counters.dropped_events = counters.dropped_events.saturating_add(inserted.capped as u64);
    if holds(rule, hits) {
        let alert = build_alert(rule, key, hits, dedupe);
        groups.remove(key);
        Verdict::Fired(alert)
    } else if inserted.kept {
        Verdict::Kept
    } else {
        Verdict::Missed
    }
}


/// Adds a hit to its group in one map of at most `max_groups`; a firing resets that group, a hit already there changes nothing.
pub fn observe(
    rule: &CorrelationRule,
    groups: &mut GroupMap,
    max_groups: usize,
    counters: &mut Counters,
    key: &str,
    hit: Hit,
    dedupe: Option<DedupeSpec>,
) -> Verdict {
    if groups.get(key).is_some_and(|hits| is_repeated(hits, &hit)) {
        Verdict::Repeated
    } else {
        insert_new(rule, groups, max_groups, counters, key, hit, dedupe)
    }
}
