use crate::cli::event_id;
use crate::engine::step;
use crate::pack::{named, refused, shown_id, Case, Manifest, PackError, MANIFEST_NAME, MAX_CORPUS_EVENTS, MAX_EVENT_BYTES, MAX_PACK_EVENTS};
use crate::ruleset::RuleSet;
use crate::types::PackFiles;
use crate::window::State;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};


/// What one passing case did: its name, its event count and the alerts it raised.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaseReport {
    pub name: String,
    pub events: usize,
    pub alerts: u64,
}


const LINE_FEED: u8 = b'\n';


/// The event lines of a case: one final line feed is accepted, any other empty line is a (refused) line of its own.
pub fn event_lines(bytes: &[u8]) -> Vec<&[u8]> {
    if bytes.is_empty() {
        Vec::new()
    } else {
        bytes
            .strip_suffix(&[LINE_FEED])
            .unwrap_or(bytes)
            .split(|byte| *byte == LINE_FEED)
            .collect()
    }
}


/// Counts the lines of every case before any event is parsed.
pub fn check_event_counts(manifest: &Manifest, files: &PackFiles) -> Result<(), PackError> {
    manifest
        .corpus
        .iter()
        .try_fold(0usize, |total, case| {
            let count = files.get(&case.events).map_or(0, |bytes| event_lines(bytes).len());
            (count <= MAX_CORPUS_EVENTS)
                .then_some(())
                .ok_or_else(|| named(&case.events, &case.name, "too many events"))?;
            let sum = total.saturating_add(count);
            (sum <= MAX_PACK_EVENTS)
                .then_some(sum)
                .ok_or_else(|| named(MANIFEST_NAME, &case.name, "too many events in the pack"))
        })
        .map(drop)
}


fn corpus_error(case: &Case, line: usize, class: &'static str) -> PackError {
    PackError::Corpus {
        file: shown_id(&case.events),
        case: shown_id(&case.name),
        line,
        class,
    }
}


/// One line to an event object, each failure a fixed class with the case, the line and nothing from the line.
pub fn parse_event(case: &Case, number: usize, line: &[u8]) -> Result<Value, PackError> {
    (line.len() <= MAX_EVENT_BYTES)
        .then_some(())
        .ok_or_else(|| corpus_error(case, number, "line too long"))?;
    let event = serde_json::from_slice::<Value>(line).map_err(|error| PackError::NotJson {
        file: shown_id(&case.events),
        case: shown_id(&case.name),
        line: number,
        column: error.column(),
    })?;
    event
        .is_object()
        .then_some(event)
        .ok_or_else(|| corpus_error(case, number, "not an object"))
}


/// The alert count per rule id of one case, replayed through the production `step` on a fresh state; a line no live window can hold is refused as late.
pub fn replay_case(rules: &RuleSet, case: &Case, bytes: &[u8]) -> Result<BTreeMap<String, u64>, PackError> {
    event_lines(bytes)
        .into_iter()
        .enumerate()
        .try_fold((State::default(), BTreeMap::new()), |(mut state, mut counts), (index, line)| {
            let number = index.saturating_add(1);
            let event = parse_event(case, number, line)?;
            let alerts = step(&mut state, rules, &event_id(&event, number), &event);
            (state.counters.invalid == 0)
                .then_some(())
                .ok_or_else(|| corpus_error(case, number, "no usable timestamp"))?;
            state
                .rules
                .values()
                .all(|windows| windows.late.is_empty())
                .then_some(())
                .ok_or_else(|| corpus_error(case, number, "late event"))?;
            alerts.iter().for_each(|alert| *counts.entry(alert.rule_id.clone()).or_insert(0u64) += 1);
            Ok((state, counts))
        })
        .map(|(_, counts)| counts)
}


/// Every correlation rule's alert count equals `expect` (a rule absent from it must raise none).
pub fn check_counts(rules: &RuleSet, case: &Case, counts: &BTreeMap<String, u64>) -> Result<(), PackError> {
    rules.correlations.iter().try_for_each(|rule| {
        let expected = case.expect.iter().find(|item| item.rule == rule.id).map_or(0, |item| item.count);
        let got = counts.get(&rule.id).copied().unwrap_or(0);
        (expected == got).then_some(()).ok_or_else(|| PackError::Mismatch {
            file: shown_id(&case.events),
            case: shown_id(&case.name),
            rule: shown_id(&rule.id),
            expected,
            got,
        })
    })
}


/// Expectations name correlation rules of the pack, and every correlation rule is expected at least once somewhere.
pub fn check_coverage(manifest: &Manifest, rules: &RuleSet) -> Result<(), PackError> {
    let known: BTreeSet<&str> = rules.correlations.iter().map(|rule| rule.id.as_str()).collect();
    manifest
        .corpus
        .iter()
        .flat_map(|case| case.expect.iter().map(move |item| (case, item)))
        .find(|(_, item)| !known.contains(item.rule.as_str()))
        .map_or(Ok(()), |(case, item)| {
            Err(PackError::Named {
                file: MANIFEST_NAME.to_string(),
                name: format!("{} in case {}", shown_id(&item.rule), shown_id(&case.name)),
                reason: "an expectation names no correlation rule",
            })
        })?;
    (rules.correlations.is_empty() || !manifest.corpus.is_empty())
        .then_some(())
        .ok_or_else(|| refused(MANIFEST_NAME, "correlation rules and no corpus case"))?;
    rules.correlations.iter().try_for_each(|rule| {
        manifest
            .corpus
            .iter()
            .flat_map(|case| case.expect.iter())
            .any(|item| item.rule == rule.id && item.count >= 1)
            .then_some(())
            .ok_or_else(|| named(MANIFEST_NAME, &rule.id, "no case expects this rule to alert"))
    })
}


/// Replays every case and checks its counts; the first failure refuses the pack.
pub fn run_corpus(manifest: &Manifest, files: &PackFiles, rules: &RuleSet) -> Result<Vec<CaseReport>, PackError> {
    manifest
        .corpus
        .iter()
        .map(|case| {
            let bytes = files.get(&case.events).map_or(&[][..], Vec::as_slice);
            let counts = replay_case(rules, case, bytes)?;
            check_counts(rules, case, &counts)?;
            Ok(CaseReport {
                name: case.name.clone(),
                events: event_lines(bytes).len(),
                alerts: counts.values().sum(),
            })
        })
        .collect()
}
