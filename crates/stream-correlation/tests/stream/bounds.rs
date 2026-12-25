use crate::support::{failed_login, ids, ruleset, BEACON, LOGIN, NOW_MS};
use crate::types::TestResult;
use alerts::entity::MAX_ENTITY_SOURCE_CHARS;
use alerts::id::absorb;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::error::Error;
use std::path::Path;
use stream_correlation::checkpoint::load_checkpoint;
use stream_correlation::engine::step_received;
use stream_correlation::field::{bounded_text, is_over_bound, MAX_HIT_TEXT_CHARS};
use stream_correlation::ruleset::RuleSet;
use stream_correlation::window::{Alert, Hit, State};


const CUT_FORM_CHARS: usize = 1_101;


const TWO: usize = 2;


const ADDRESS: &str = "192.0.2.7";


/// Written by the version before the texts were bounded, two hits of a host of 1 024 characters.
const EARLIER_CHECKPOINT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/stream/earlier_checkpoint.json");


fn sshd_rule(id: &str, group_by: &str, extra: &str) -> String {
    format!("title: {id}\nid: {id}\ncorrelation:\n  type: event_count\n  rules: [failed-login]\n  group-by: {group_by}\n{extra}  timespan: 5m\n  condition:\n    gte: 3\n")
}


fn event(host: &str, user: &str, address: &str) -> Result<Value, Box<dyn Error>> {
    let mut event = failed_login(0, "x", host);
    let fields = event.as_object_mut().ok_or("not an object")?;
    fields.insert("user".to_string(), json!({"name": user}));
    fields.insert("source".to_string(), json!({"ip": address}));
    Ok(event)
}


fn feed(state: &mut State, rules: &RuleSet, id: &str, event: &Value) -> Vec<Alert> {
    step_received(state, rules, id, Some(NOW_MS), event)
}


fn keys(state: &State) -> Vec<String> {
    state.rules.values().flat_map(|windows| windows.groups.keys().cloned()).collect()
}


fn hits(state: &State) -> Vec<Hit> {
    state
        .rules
        .values()
        .flat_map(|windows| windows.groups.values().flatten().cloned())
        .collect()
}


#[test]
fn a_text_is_whole_up_to_the_bound_in_characters_and_cut_one_past_it() -> TestResult {
    assert_eq!(MAX_HIT_TEXT_CHARS, MAX_ENTITY_SOURCE_CHARS);
    ["h", "\u{e9}", "\u{1f600}"].iter().for_each(|unit| {
        let exact = unit.repeat(MAX_HIT_TEXT_CHARS);
        let over = unit.repeat(MAX_HIT_TEXT_CHARS + 1);
        assert!(!is_over_bound(&exact) && is_over_bound(&over));
        assert_eq!(bounded_text(exact.clone()), exact);
        let cut = bounded_text(over.clone());
        assert_eq!(cut, format!("{exact}[cut sha256:{:x}]", Sha256::digest(over.as_bytes())));
        assert_eq!(cut.chars().count(), CUT_FORM_CHARS);
    });
    assert_eq!(bounded_text(String::new()), "");
    Ok(())
}


#[test]
fn names_that_differ_at_their_end_or_copy_the_cut_form_of_another_stay_two_groups() -> TestResult {
    let rules = ruleset(&[LOGIN, &sshd_rule("by-host", "[host.name]", "")])?;
    let long = "h".repeat(MAX_HIT_TEXT_CHARS + TWO);
    let names = [format!("{long}a"), format!("{long}b"), bounded_text(format!("{long}a"))];
    let mut state = State::default();
    names.iter().enumerate().try_for_each(|(i, name)| -> TestResult {
        assert!(feed(&mut state, &rules, &format!("e{i}"), &event(name, "u", ADDRESS)?).is_empty());
        Ok(())
    })?;
    assert_eq!(keys(&state).len(), names.len());
    assert!(keys(&state).iter().all(|key| key.chars().count() == CUT_FORM_CHARS));
    assert_eq!(state.counters.cut_texts, names.len() as u64);
    Ok(())
}


#[test]
fn a_long_host_leaves_the_address_of_the_alert_whole() -> TestResult {
    let rules = ruleset(&[LOGIN, &sshd_rule("by-both", "[host.name, source.ip]", "")])?;
    let long = "h".repeat(MAX_HIT_TEXT_CHARS + 1);
    let mut state = State::default();
    let fired = ["a", "b", "c"]
        .iter()
        .try_fold(Vec::new(), |mut all, id| -> Result<Vec<Alert>, Box<dyn Error>> {
            all.extend(feed(&mut state, &rules, id, &event(&long, "u", ADDRESS)?));
            Ok(all)
        })?;
    assert_eq!(ids(&fired), ["a b c"]);
    let group = &fired.first().ok_or("no alert")?.group;
    assert_eq!(group.get("source.ip").map(String::as_str), Some(ADDRESS));
    assert_eq!(group.get("host.name"), Some(&bounded_text(long)));
    assert_eq!(group.get("user.name").map(String::as_str), Some("u"));
    Ok(())
}


#[test]
fn each_copied_text_is_bounded_and_its_event_counted_once() -> TestResult {
    let distinct = sshd_rule("distinct", "[source.ip]", "")
        .replace("event_count", "value_count")
        .replace("gte: 3", "gte: 3\n    field: process.command_line");
    let documents = [
        LOGIN,
        &sshd_rule("by-address", "[source.ip]", ""),
        &sshd_rule("by-host", "[host.name]", ""),
        &distinct,
    ];
    let rules = ruleset(&documents)?;
    let long = "login failed".repeat(MAX_HIT_TEXT_CHARS);
    let mut command = event("h", "u", ADDRESS)?;
    command.get_mut("process").ok_or("no process")?["command_line"] = json!(long);
    let long_in = [event(&long, "u", ADDRESS)?, event("h", &long, ADDRESS)?, event("h", "u", &long)?, command];
    long_in.iter().try_for_each(|sent| -> TestResult {
        let mut state = State::default();
        assert!(feed(&mut state, &rules, "e", sent).is_empty());
        assert_eq!(state.counters.cut_texts, 1);
        let kept = hits(&state);
        assert_eq!(kept.len(), documents.len() - 1);
        let texts: Vec<String> = kept
            .iter()
            .flat_map(|hit| [&hit.value, &hit.host_name, &hit.user_name])
            .flatten()
            .cloned()
            .chain(keys(&state))
            .collect();
        assert!(texts.contains(&bounded_text(long.clone())));
        assert!(texts.iter().all(|text| text.chars().count() <= CUT_FORM_CHARS));
        Ok(())
    })?;
    let mut short = State::default();
    assert!(feed(&mut short, &rules, "e", &event("h", "u", ADDRESS)?).is_empty());
    assert_eq!(short.counters.cut_texts, 0);
    let mut unmatched = State::default();
    let other = ruleset(&[BEACON, &sshd_rule("by-host", "[host.name]", "").replace("failed-login", "outbound")])?;
    assert!(feed(&mut unmatched, &other, "e", &event(&long, "u", ADDRESS)?).is_empty());
    assert_eq!(unmatched.counters.cut_texts, 0);
    Ok(())
}


#[test]
fn a_long_host_is_counted_as_cut_by_a_rule_that_does_not_group_by_it() -> TestResult {
    let rules = ruleset(&[LOGIN, &sshd_rule("by-address", "[source.ip]", "")])?;
    let long = "h".repeat(MAX_HIT_TEXT_CHARS + 1);
    let mut state = State::default();
    assert!(feed(&mut state, &rules, "e", &event(&long, "u", ADDRESS)?).is_empty());
    assert_eq!(hits(&state).pop().ok_or("no hit")?.host_name, Some(bounded_text(long)));
    assert_eq!(state.counters.cut_texts, 1);
    Ok(())
}


#[test]
fn a_hit_keeps_the_host_and_the_user_only_when_the_rule_does_not_group_by_them() -> TestResult {
    let rules_and_kept = [
        ("[source.ip]", (Some("h"), Some("u"))),
        ("[host.name]", (None, Some("u"))),
        ("[source.ip, user.name]", (Some("h"), None)),
    ];
    rules_and_kept.iter().try_for_each(|(group_by, kept)| -> TestResult {
        let rules = ruleset(&[LOGIN, &sshd_rule("rule", group_by, "")])?;
        let mut state = State::default();
        assert!(feed(&mut state, &rules, "e", &event("h", "u", ADDRESS)?).is_empty());
        let hit = hits(&state).pop().ok_or("no hit")?;
        assert_eq!((hit.host_name.as_deref(), hit.user_name.as_deref()), *kept);
        Ok(())
    })
}


#[test]
fn the_dedupe_key_is_the_digest_of_the_whole_name() -> TestResult {
    let dedupe = "  dedupe:\n    key: [host.name]\n    window_seconds: 600\n";
    let rules = ruleset(&[LOGIN, &sshd_rule("once", "[host.name]", dedupe).replace("gte: 3", "gte: 1")])?;
    let long = "h".repeat(MAX_HIT_TEXT_CHARS + 1);
    let fired = feed(&mut State::default(), &rules, "e", &event(&long, "u", ADDRESS)?);
    let mut hasher = Sha256::new();
    absorb(&mut hasher, &long);
    let spec = fired.first().and_then(|alert| alert.dedupe.clone()).ok_or("no dedupe")?;
    assert_eq!(spec.key, format!("{:x}", hasher.finalize()));
    Ok(())
}


#[test]
fn a_window_saved_before_the_bound_continues_under_the_same_key() -> TestResult {
    let rules = ruleset(&[LOGIN, &sshd_rule("by-both", "[host.name, source.ip]", "")])?;
    let mut state = load_checkpoint(Path::new(EARLIER_CHECKPOINT))?.ok_or("no checkpoint")?;
    let host = "\u{4e2d}".repeat(MAX_HIT_TEXT_CHARS);
    let fired = feed(&mut state, &rules, "c", &event(&host, "u", ADDRESS)?);
    assert_eq!(ids(&fired), ["a b c"]);
    let group = &fired.first().ok_or("no alert")?.group;
    assert_eq!(group.get("host.name"), Some(&host));
    assert_eq!(
        (state.counters.cut_texts, state.counters.trimmed_groups, state.counters.trimmed_hits),
        (0, 0, 0)
    );
    Ok(())
}
