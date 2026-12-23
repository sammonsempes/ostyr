use crate::base::base_matches;
use crate::correlation::{CorrelationRule, Kind};
use crate::dedupe::dedupe_spec;
use crate::exceptions::suppress;
use crate::field::{entity_text, event_time_ms, field_texts, group_key, HOST_FIELD, USER_FIELD, VALUE_SEPARATOR};
use crate::ruleset::RuleSet;
use crate::window::{build_alert, holds, observe, Alert, Counters, DedupeSpec, Hit, RuleState, State, LATENESS_MS};
use core_config::reload::{current_config, ReloadEngine};
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};
use tracing::{debug, warn};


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
            groups: BTreeMap::new(),
        });
    });
}


pub fn is_late(state: &State, timestamp_ms: i64) -> bool {
    state
        .watermark_ms
        .is_some_and(|watermark| timestamp_ms < watermark.saturating_sub(LATENESS_MS))
}


fn hit_value(rule: &CorrelationRule, event: &Value) -> Option<Option<String>> {
    match &rule.kind {
        Kind::ValueCount { field, .. } => field_texts(event, field).map(|texts| Some(texts.join(VALUE_SEPARATOR))),
        _ => Some(None),
    }
}


pub struct Observation<'a> {
    pub event: &'a Value,
    pub event_id: &'a str,
    pub timestamp_ms: i64,
    pub matched: &'a [bool],
}


struct RuleHit {
    group: String,
    hit: Hit,
    dedupe: Option<DedupeSpec>,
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
    let key = if positions.is_empty() {
        None
    } else {
        group_key(observation.event, &rule.group_by)
    };
    let measured = hit_value(rule, observation.event);
    key.zip(measured).map(|(group, value)| RuleHit {
        group,
        hit: Hit {
            timestamp_ms: observation.timestamp_ms,
            event_id: observation.event_id.to_string(),
            rules: positions,
            value,
            host_name: entity_text(observation.event, HOST_FIELD),
            user_name: entity_text(observation.event, USER_FIELD),
        },
        dedupe: rule.dedupe.as_ref().map(|dedupe| dedupe_spec(dedupe, observation.event)),
    })
}


fn observe_rule(rule: &CorrelationRule, observation: &Observation, state: &mut RuleState, counters: &mut Counters) -> Option<Alert> {
    hit_of(rule, observation).and_then(|found| observe(rule, state, counters, &found.group, found.hit, found.dedupe))
}


/// One late event against one rule, no window read: `None` without a hit, `Some(None)` when this hit alone does not satisfy the rule.
fn judge_alone(rule: &CorrelationRule, observation: &Observation) -> Option<Option<Alert>> {
    hit_of(rule, observation).map(|found| {
        let hits = [found.hit];
        holds(rule, &hits).then(|| build_alert(rule, &found.group, &hits, found.dedupe))
    })
}


/// Judges a late event alone, windows and watermark untouched; it counts as `late` once when a rule that needs several events had a hit.
fn process_late(counters: &mut Counters, rules: &RuleSet, observation: &Observation) -> Vec<Alert> {
    let verdicts: Vec<Option<Alert>> = rules.correlations.iter().filter_map(|rule| judge_alone(rule, observation)).collect();
    if verdicts.iter().any(Option::is_none) {
        counters.late = counters.late.saturating_add(1);
    }
    let alerts: Vec<Alert> = verdicts.into_iter().flatten().collect();
    counters.alerts = counters.alerts.saturating_add(alerts.len() as u64);
    alerts
}


fn process_valid(state: &mut State, rules: &RuleSet, observation: &Observation) -> Vec<Alert> {
    state.watermark_ms = state.watermark_ms.max(Some(observation.timestamp_ms));
    let State {
        rules: rule_states,
        counters,
        ..
    } = state;
    rules
        .correlations
        .iter()
        .filter_map(|rule| observe_rule(rule, observation, rule_states.entry(rule.id.clone()).or_default(), counters))
        .collect()
}


/// The one production step: syncs the windows with the rules, counts the event and feeds it to every correlation rule, a late event outside the windows; the corpus replay runs it too.
pub fn step(state: &mut State, rules: &RuleSet, event_id: &str, event: &Value) -> Vec<Alert> {
    sync_state(state, rules);
    state.counters.processed = state.counters.processed.saturating_add(1);
    match event_time_ms(event) {
        Err(error) => {
            warn!(%error, event_id, "event ignored: no usable timestamp");
            state.counters.invalid = state.counters.invalid.saturating_add(1);
            Vec::new()
        }
        Ok(timestamp_ms) => {
            let mut matched: Vec<bool> = rules.bases.iter().map(|base| base_matches(base, event)).collect();
            suppress(&mut matched, &rules.exceptions, event, &mut state.suppressed);
            let observation = Observation {
                event,
                event_id,
                timestamp_ms,
                matched: &matched,
            };
            if is_late(state, timestamp_ms) {
                debug!(event_id, timestamp_ms, "late event, judged alone");
                process_late(&mut state.counters, rules, &observation)
            } else {
                process_valid(state, rules, &observation)
            }
        }
    }
}


/// Feeds one ECS event to every correlation rule and returns the alerts it triggers; one without a usable `@timestamp` is counted and ignored, a late one is judged alone.
pub fn process_event(engine: &Engine, event_id: &str, event: &Value) -> Vec<Alert> {
    let rules = current_config(&engine.rules);
    let mut state = engine.state.lock().unwrap_or_else(PoisonError::into_inner);
    step(&mut state, &rules, event_id, event)
}
