use crate::base::base_matches;
use crate::correlation::{CorrelationRule, Kind};
use crate::dedupe::dedupe_spec;
use crate::exceptions::suppress;
use crate::field::{
    bounded_text, entity_text, event_time_ms, field_texts, group_values, is_over_bound, GROUP_SEPARATOR, HOST_FIELD, USER_FIELD, VALUE_SEPARATOR,
};
use crate::ruleset::RuleSet;
use crate::window::{
    build_alert, holds, observe, sweep_idle, Alert, Counters, DedupeSpec, Hit, RuleState, State, Verdict, LATENESS_MS, MAX_GROUPS_PER_RULE,
    MAX_LATE_GROUPS_PER_RULE,
};
use core_config::reload::{current_config, ReloadEngine};
use serde_json::Value;
use std::sync::{Arc, Mutex, PoisonError};
use tracing::warn;


/// The rule set swaps atomically through the reload engine; the windows live behind one mutex.
pub struct Engine {
    pub rules: Arc<ReloadEngine<RuleSet>>,
    pub state: Mutex<State>,
}


pub fn new_engine(rules: Arc<ReloadEngine<RuleSet>>, state: State) -> Engine {
    Engine {
        rules,
        state: Mutex::new(state),
    }
}


pub fn snapshot(engine: &Engine) -> State {
    engine.state.lock().unwrap_or_else(PoisonError::into_inner).clone()
}


/// Keeps the windows of rules whose id and fingerprint are unchanged, drops the others and starts empty windows for new rules.
pub fn sync_state(state: &mut State, rules: &RuleSet) {
    state.rules.retain(|id, kept| {
        rules
            .correlations
            .iter()
            .any(|rule| rule.id == *id && rule.fingerprint == kept.fingerprint)
    });
    state
        .suppressed
        .retain(|key, _| rules.exceptions.entries.iter().any(|exception| exception.digest == *key));
    rules.correlations.iter().for_each(|rule| {
        state.rules.entry(rule.id.clone()).or_insert_with(|| RuleState {
            fingerprint: rule.fingerprint.clone(),
            ..RuleState::default()
        });
    });
}


/// The time a window uses: the event's own, never after its receipt, so no agent dates a hit in the future.
pub fn time_used(stated_ms: i64, received_ms: Option<i64>) -> i64 {
    received_ms.map_or(stated_ms, |received| stated_ms.min(received))
}


/// More than `LATENESS_MS` from `earlier_ms` to `later_ms`.
pub fn is_far_behind(earlier_ms: i64, later_ms: i64) -> bool {
    later_ms.saturating_sub(earlier_ms) > LATENESS_MS
}


fn hit_value(rule: &CorrelationRule, event: &Value) -> Option<Option<String>> {
    match &rule.kind {
        Kind::ValueCount { field, .. } => field_texts(event, field).map(|texts| Some(bounded_text(texts.join(VALUE_SEPARATOR)))),
        _ => Some(None),
    }
}


/// The entity a hit carries for the alert; none when the rule groups by the field, whose value the key holds.
fn hit_entity(rule: &CorrelationRule, event: &Value, field: &str) -> Option<String> {
    if rule.group_by.iter().any(|grouped| grouped == field) {
        None
    } else {
        entity_text(event, field).map(bounded_text)
    }
}


pub struct Observation<'a> {
    pub event: &'a Value,
    pub event_id: &'a str,
    pub stated_ms: i64,
    pub received_ms: Option<i64>,
    pub matched: &'a [bool],
}


struct RuleHit {
    group: String,
    hit: Hit,
    dedupe: Option<DedupeSpec>,
    cut: bool,
}


/// What the event gives one correlation rule; `None` when no base rule matched or the event lacks a field the rule needs.
fn hit_of(rule: &CorrelationRule, observation: &Observation) -> Option<RuleHit> {
    let positions: Vec<usize> = rule
        .rules
        .iter()
        .enumerate()
        .filter(|(_, base)| observation.matched.get(**base).is_some_and(|flag| *flag))
        .map(|(position, _)| position)
        .collect();
    let grouped = if positions.is_empty() {
        None
    } else {
        group_values(observation.event, &rule.group_by)
    };
    let measured = hit_value(rule, observation.event);
    grouped.zip(measured).map(|(values, value)| {
        let host_name = hit_entity(rule, observation.event, HOST_FIELD);
        let user_name = hit_entity(rule, observation.event, USER_FIELD);
        let cut = values
            .iter()
            .chain(&value)
            .chain(&host_name)
            .chain(&user_name)
            .any(|text| is_over_bound(text));
        RuleHit {
            group: values.join(GROUP_SEPARATOR),
            hit: Hit {
                timestamp_ms: time_used(observation.stated_ms, observation.received_ms),
                received_ms: observation.received_ms,
                event_id: observation.event_id.to_string(),
                rules: positions,
                value,
                host_name,
                user_name,
            },
            dedupe: rule.dedupe.as_ref().map(|dedupe| dedupe_spec(dedupe, observation.event)),
            cut,
        }
    })
}


/// The hit as a window of its own, once no window keeps it.
fn judge_alone(rule: &CorrelationRule, found: RuleHit) -> Verdict {
    let hits = [found.hit];
    if holds(rule, &hits) {
        Verdict::Fired(build_alert(rule, &found.group, &hits, found.dedupe))
    } else {
        Verdict::Missed
    }
}


/// The live window, then the late one when the hit is late or the live one refused it, then the hit alone when neither kept it; the first that fires ends it.
fn judge_hit(rule: &CorrelationRule, windows: &mut RuleState, counters: &mut Counters, found: RuleHit) -> Verdict {
    let late = found
        .hit
        .received_ms
        .is_some_and(|received| is_far_behind(found.hit.timestamp_ms, received));
    let RuleHit { group, hit, dedupe, .. } = &found;
    let live = observe(
        rule,
        &mut windows.groups,
        MAX_GROUPS_PER_RULE,
        counters,
        group,
        hit.clone(),
        dedupe.clone(),
    );
    match live {
        settled @ (Verdict::Kept | Verdict::Repeated) if late => match observe_late(rule, windows, counters, &found) {
            Verdict::Missed => settled,
            other => other,
        },
        Verdict::Missed => match observe_late(rule, windows, counters, &found) {
            Verdict::Missed => judge_alone(rule, found),
            other => other,
        },
        settled => settled,
    }
}


fn observe_late(rule: &CorrelationRule, windows: &mut RuleState, counters: &mut Counters, found: &RuleHit) -> Verdict {
    let RuleHit { group, hit, dedupe, .. } = found;
    observe(
        rule,
        &mut windows.late,
        MAX_LATE_GROUPS_PER_RULE,
        counters,
        group,
        hit.clone(),
        dedupe.clone(),
    )
}


/// Judges the event under every rule it gives a hit; `late` counts it once when a rule could not use it, `ahead` once when its date was lowered, `repeated` once when a window already held it, `cut_texts` once when a text was cut.
fn judge_event(state: &mut State, rules: &RuleSet, observation: &Observation) -> Vec<Alert> {
    let State {
        rules: rule_states,
        counters,
        ..
    } = state;
    let found: Vec<(&CorrelationRule, RuleHit)> = rules
        .correlations
        .iter()
        .filter_map(|rule| hit_of(rule, observation).map(|hit| (rule, hit)))
        .collect();
    if found.iter().any(|(_, hit)| hit.cut) {
        counters.cut_texts = counters.cut_texts.saturating_add(1);
    }
    let verdicts: Vec<Verdict> = found
        .into_iter()
        .map(|(rule, hit)| judge_hit(rule, rule_states.entry(rule.id.clone()).or_default(), counters, hit))
        .collect();
    let used_ms = time_used(observation.stated_ms, observation.received_ms);
    if !verdicts.is_empty() && is_far_behind(used_ms, observation.stated_ms) {
        counters.ahead = counters.ahead.saturating_add(1);
    }
    if verdicts.contains(&Verdict::Missed) {
        counters.late = counters.late.saturating_add(1);
    }
    if verdicts.contains(&Verdict::Repeated) {
        counters.repeated = counters.repeated.saturating_add(1);
    }
    let alerts: Vec<Alert> = verdicts
        .into_iter()
        .filter_map(|verdict| match verdict {
            Verdict::Fired(alert) => Some(alert),
            Verdict::Kept | Verdict::Repeated | Verdict::Missed => None,
        })
        .collect();
    counters.alerts = counters.alerts.saturating_add(alerts.len() as u64);
    alerts
}


/// The one production step: syncs the windows with the rules, sweeps the idle ones by the server's receipt time, counts the event and feeds it to every correlation rule.
pub fn step_received(state: &mut State, rules: &RuleSet, event_id: &str, received_ms: Option<i64>, event: &Value) -> Vec<Alert> {
    sync_state(state, rules);
    received_ms
        .into_iter()
        .for_each(|received| sweep_idle(state, &rules.correlations, received));
    state.counters.processed = state.counters.processed.saturating_add(1);
    match event_time_ms(event) {
        Err(error) => {
            warn!(%error, event_id, "event ignored: no usable timestamp");
            state.counters.invalid = state.counters.invalid.saturating_add(1);
            Vec::new()
        }
        Ok(stated_ms) => {
            let mut matched: Vec<bool> = rules.bases.iter().map(|base| base_matches(base, event)).collect();
            suppress(&mut matched, &rules.exceptions, event, &mut state.suppressed);
            let observation = Observation {
                event,
                event_id,
                stated_ms,
                received_ms,
                matched: &matched,
            };
            judge_event(state, rules, &observation)
        }
    }
}


/// `step_received` for a source without a receipt time (corpus, command line): the event's own time is used and no window is swept.
pub fn step(state: &mut State, rules: &RuleSet, event_id: &str, event: &Value) -> Vec<Alert> {
    step_received(state, rules, event_id, None, event)
}


/// Feeds one ECS event to every correlation rule and returns the alerts it triggers; one without a usable `@timestamp` is counted and ignored.
pub fn process_event(engine: &Engine, event_id: &str, event: &Value) -> Vec<Alert> {
    let rules = current_config(&engine.rules);
    let mut state = engine.state.lock().unwrap_or_else(PoisonError::into_inner);
    step(&mut state, &rules, event_id, event)
}
