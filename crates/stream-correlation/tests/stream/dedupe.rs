use crate::support::{failed_login, feed, ruleset, LOGIN, SEC_2, SEC_3};
use crate::types::TestResult;
use serde_json::{json, Value};
use stream_correlation::dedupe::{MAX_DEDUPE_KEY_FIELDS, MAX_DEDUPE_WINDOW_SECONDS};
use stream_correlation::error::CorrelationError;
use stream_correlation::field::MILLIS_PER_SECOND;
use stream_correlation::ruleset::RuleSet;
use stream_correlation::window::{Alert, DedupeSpec};


const DIGEST_LENGTH: usize = 64;


const WINDOW_MS: i64 = 600_000;


const DEDUPE_BLOCK: &str = "  dedupe:\n    key: [host.name]\n    window_seconds: 600\n";


fn rule(group_by: &str, dedupe: &str) -> String {
    format!(
        "title: Dedupe rule\nid: dedupe-rule\ncorrelation:\n  type: event_count\n  rules: [failed-login]\n  group-by: {group_by}\n  timespan: 5m\n  condition:\n    gte: 1\n{dedupe}"
    )
}


fn parsed(group_by: &str, dedupe: &str) -> Result<RuleSet, CorrelationError> {
    ruleset(&[LOGIN, &rule(group_by, dedupe)])
}


fn refusal(group_by: &str, dedupe: &str) -> Result<String, Box<dyn std::error::Error>> {
    match parsed(group_by, dedupe) {
        Ok(_) => Err(format!("accepted: {dedupe}").into()),
        Err(error) => Ok(error.to_string()),
    }
}


fn single_alert(alerts: Vec<Alert>) -> Result<Alert, Box<dyn std::error::Error>> {
    alerts.into_iter().next().ok_or_else(|| "no alert".into())
}


fn digest_of(spec: &Option<DedupeSpec>) -> Result<String, Box<dyn std::error::Error>> {
    Ok(spec.as_ref().ok_or("no dedupe")?.key.clone())
}


fn event_on(host: &str, executable: &str) -> Value {
    let mut event = failed_login(0, "e", host);
    if let Some(process) = event.get_mut("process") {
        process["executable"] = json!(executable);
    }
    event
}


fn engine_for(documents: &[&str]) -> Result<stream_correlation::engine::Engine, Box<dyn std::error::Error>> {
    Ok(crate::support::bench(documents)?.engine)
}


#[test]
fn a_valid_dedupe_is_carried_on_the_alert() -> TestResult {
    let rules = parsed("[host.name]", DEDUPE_BLOCK)?;
    let dedupe = rules.correlations.first().ok_or("no rule")?.dedupe.clone().ok_or("no dedupe")?;
    assert_eq!(dedupe.key, vec!["host.name".to_string()]);
    assert_eq!(dedupe.window_ms, WINDOW_MS);
    let text = rule("[host.name]", DEDUPE_BLOCK);
    let engine = engine_for(&[LOGIN, &text])?;
    let alert = single_alert(feed(&engine, &failed_login(1, "a", "web")))?;
    let spec = alert.dedupe.ok_or("no dedupe")?;
    assert_eq!(spec.window_ms, WINDOW_MS);
    assert_eq!(spec.key.len(), DIGEST_LENGTH);
    assert!(spec.key.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)));
    assert!(!spec.key.contains("web"));
    Ok(())
}


#[test]
fn a_rule_without_dedupe_gives_none() -> TestResult {
    let text = rule("[host.name]", "");
    let engine = engine_for(&[LOGIN, &text])?;
    let alert = single_alert(feed(&engine, &failed_login(1, "a", "web")))?;
    assert!(alert.dedupe.is_none());
    let null = parsed("[host.name]", "  dedupe: null\n")?;
    assert!(null.correlations.first().ok_or("no rule")?.dedupe.is_none());
    Ok(())
}


#[test]
fn two_events_of_the_same_group_still_fire_two_alerts() -> TestResult {
    let text = rule("[host.name]", DEDUPE_BLOCK);
    let engine = engine_for(&[LOGIN, &text])?;
    let first = single_alert(feed(&engine, &failed_login(1, "a", "web")))?;
    let second = single_alert(feed(&engine, &failed_login(SEC_2, "b", "web")))?;
    assert_ne!(first.event_ids, second.event_ids);
    assert_eq!(first.dedupe, second.dedupe);
    Ok(())
}


#[test]
fn every_refusal_names_the_rule_and_field() -> TestResult {
    let cases = [
        ("empty key", "  dedupe:\n    key: []\n    window_seconds: 60\n", "between 1 and"),
        (
            "five fields",
            "  dedupe:\n    key: [a, b, c, d, e]\n    window_seconds: 60\n",
            "dedupe.key",
        ),
        (
            "outside group-by",
            "  dedupe:\n    key: [user.name]\n    window_seconds: 60\n",
            "not in group-by",
        ),
        (
            "different case",
            "  dedupe:\n    key: [Host.Name]\n    window_seconds: 60\n",
            "not in group-by",
        ),
        (
            "duplicate",
            "  dedupe:\n    key: [host.name, host.name]\n    window_seconds: 60\n",
            "twice",
        ),
        (
            "window zero",
            "  dedupe:\n    key: [host.name]\n    window_seconds: 0\n",
            "dedupe.window_seconds",
        ),
        (
            "window negative",
            "  dedupe:\n    key: [host.name]\n    window_seconds: -1\n",
            "dedupe.window_seconds",
        ),
        (
            "window over",
            "  dedupe:\n    key: [host.name]\n    window_seconds: 86401\n",
            "dedupe.window_seconds",
        ),
        (
            "window max i64",
            "  dedupe:\n    key: [host.name]\n    window_seconds: 9223372036854775807\n",
            "dedupe.window_seconds",
        ),
    ];
    for (name, dedupe, expected) in cases {
        let text = refusal("[host.name]", dedupe)?;
        assert!(text.contains("Dedupe rule") && text.contains(expected), "{name}: {text}");
    }
    Ok(())
}


#[test]
fn the_bounds_themselves_are_accepted() -> TestResult {
    for window in [1, MAX_DEDUPE_WINDOW_SECONDS] {
        let block = format!("  dedupe:\n    key: [host.name]\n    window_seconds: {window}\n");
        let rules = parsed("[host.name]", &block)?;
        let dedupe = rules.correlations.first().ok_or("no rule")?.dedupe.as_ref().ok_or("none")?;
        assert_eq!(dedupe.window_ms, window * MILLIS_PER_SECOND);
    }
    let group = "[host.name, process.executable, user.name, process.pid]";
    let four = "  dedupe:\n    key: [host.name, process.executable, user.name, process.pid]\n    window_seconds: 60\n";
    let rules = parsed(group, four)?;
    assert_eq!(
        rules.correlations.first().ok_or("no rule")?.dedupe.as_ref().ok_or("none")?.key.len(),
        MAX_DEDUPE_KEY_FIELDS
    );
    Ok(())
}


#[test]
fn malformed_dedupe_blocks_are_schema_refusals() -> TestResult {
    let blocks = [
        "  dedupe:\n    key: [host.name]\n    window_seconds: 60\n    extra: 1\n",
        "  dedupe:\n    key: [host.name]\n    window_seconds: '60'\n",
        "  dedupe:\n    key: [host.name]\n    window_seconds: 1e9\n",
        "  dedupe:\n    key: [host.name]\n    window_seconds: 18446744073709551615\n",
        "  dedupe:\n    key: [host.name]\n",
        "  dedupe: 5\n",
    ];
    for block in blocks {
        let text = refusal("[host.name]", block)?;
        assert!(text.contains("invalid document") && !text.contains("extra"), "{block}: {text}");
    }
    Ok(())
}


#[test]
fn dedupe_outside_the_correlation_block_is_refused() -> TestResult {
    let text = String::from(
        "title: Dedupe rule\nid: dedupe-rule\ndedupe:\n  key: [host.name]\n  window_seconds: 60\ncorrelation:\n  type: event_count\n  rules: [failed-login]\n  group-by: [host.name]\n  timespan: 5m\n  condition:\n    gte: 1\n"
    );
    let error = ruleset(&[LOGIN, &text]).err().ok_or("accepted")?.to_string();
    assert!(error.contains("top-level key"), "{error}");
    let base = format!("{LOGIN}\ndedupe:\n  key: [host.name]\n  window_seconds: 60\n");
    assert!(ruleset(&[&base]).is_err());
    Ok(())
}


#[test]
fn the_fingerprint_follows_the_dedupe_text() -> TestResult {
    let first = parsed("[host.name]", DEDUPE_BLOCK)?;
    let longer = parsed("[host.name]", "  dedupe:\n    key: [host.name]\n    window_seconds: 601\n")?;
    let none = parsed("[host.name]", "")?;
    let fingerprint = |rules: &RuleSet| rules.correlations.first().map(|rule| rule.fingerprint.clone());
    assert_ne!(fingerprint(&first), fingerprint(&longer));
    assert_ne!(fingerprint(&first), fingerprint(&none));
    Ok(())
}


#[test]
fn the_key_order_follows_the_declaration() -> TestResult {
    let forward = "  dedupe:\n    key: [host.name, process.executable]\n    window_seconds: 60\n";
    let reverse = "  dedupe:\n    key: [process.executable, host.name]\n    window_seconds: 60\n";
    let group = "[host.name, process.executable]";
    let forward_text = rule(group, forward);
    let reverse_text = rule(group, reverse);
    let forward_engine = engine_for(&[LOGIN, &forward_text])?;
    let reverse_engine = engine_for(&[LOGIN, &reverse_text])?;
    let swapped = single_alert(feed(&forward_engine, &event_on("alpha", "beta")))?;
    let swapped_mirror = single_alert(feed(&forward_engine, &event_on("beta", "alpha")))?;
    assert_ne!(digest_of(&swapped.dedupe)?, digest_of(&swapped_mirror.dedupe)?);
    let reversed = single_alert(feed(&reverse_engine, &event_on("beta", "alpha")))?;
    assert_eq!(digest_of(&swapped.dedupe)?, digest_of(&reversed.dedupe)?);
    Ok(())
}


#[test]
fn a_key_subset_ignores_the_other_group_fields() -> TestResult {
    let subset = "  dedupe:\n    key: [host.name]\n    window_seconds: 60\n";
    let text = rule("[host.name, process.executable]", subset);
    let engine = engine_for(&[LOGIN, &text])?;
    let first = single_alert(feed(&engine, &event_on("alpha", "one")))?;
    let second = single_alert(feed(&engine, &event_on("alpha", "two")))?;
    assert_eq!(first.dedupe, second.dedupe);
    Ok(())
}


#[test]
fn a_separator_in_a_non_key_field_never_picks_the_key_digest() -> TestResult {
    let key = "  dedupe:\n    key: [host.name]\n    window_seconds: 60\n";
    let text = rule("[process.executable, host.name]", key);
    let engine = engine_for(&[LOGIN, &text])?;
    let victim = digest_of(&single_alert(feed(&engine, &event_on("dc01", "/usr/sbin/sshd")))?.dedupe)?;
    let attacker = digest_of(&single_alert(feed(&engine, &event_on("web01", "/tmp/x\u{1f}dc01")))?.dedupe)?;
    assert_ne!(victim, attacker);
    let single = rule("[host.name]", key);
    let alone = engine_for(&[LOGIN, &single])?;
    let plain = digest_of(&single_alert(feed(&alone, &failed_login(1, "a", "dc01")))?.dedupe)?;
    let tail = digest_of(&single_alert(feed(&alone, &failed_login(SEC_2, "b", "dc01\u{1f}x")))?.dedupe)?;
    assert_ne!(plain, tail);
    Ok(())
}


#[test]
fn separators_in_a_key_value_give_different_digests() -> TestResult {
    let text = rule("[host.name]", DEDUPE_BLOCK);
    let engine = engine_for(&[LOGIN, &text])?;
    let plain = digest_of(&single_alert(feed(&engine, &failed_login(1, "a", "ab")))?.dedupe)?;
    let unit = digest_of(&single_alert(feed(&engine, &failed_login(SEC_2, "b", "a\u{1f}b")))?.dedupe)?;
    let comma = digest_of(&single_alert(feed(&engine, &failed_login(SEC_3, "c", "a,b")))?.dedupe)?;
    assert_ne!(plain, unit);
    assert_ne!(plain, comma);
    assert_ne!(unit, comma);
    let two = "  dedupe:\n    key: [host.name, process.executable]\n    window_seconds: 60\n";
    let pair_text = rule("[host.name, process.executable]", two);
    let pair = engine_for(&[LOGIN, &pair_text])?;
    let split = digest_of(&single_alert(feed(&pair, &event_on("ab", "c")))?.dedupe)?;
    let shifted = digest_of(&single_alert(feed(&pair, &event_on("a", "bc")))?.dedupe)?;
    assert_ne!(split, shifted);
    Ok(())
}


#[test]
fn five_distinct_key_fields_in_group_by_are_refused_by_the_cap() -> TestResult {
    let group = "[host.name, process.executable, user.name, process.pid, process.name]";
    let five = "  dedupe:\n    key: [host.name, process.executable, user.name, process.pid, process.name]\n    window_seconds: 60\n";
    let text = refusal(group, five)?;
    assert!(text.contains("between 1 and"), "{text}");
    Ok(())
}


fn host_value(offset: i64, id: &str, host: Value) -> Value {
    let mut event = failed_login(offset, id, "placeholder");
    if let Some(object) = event.get_mut("host") {
        object["name"] = host;
    }
    event
}


#[test]
fn array_texts_join_with_a_comma_and_never_with_nothing() -> TestResult {
    let text = rule("[host.name]", DEDUPE_BLOCK);
    let engine = engine_for(&[LOGIN, &text])?;
    let array = digest_of(&single_alert(feed(&engine, &host_value(1, "a", json!(["a", "b"]))))?.dedupe)?;
    let comma = digest_of(&single_alert(feed(&engine, &host_value(SEC_2, "b", json!("a,b"))))?.dedupe)?;
    let glued = digest_of(&single_alert(feed(&engine, &host_value(SEC_3, "c", json!("ab"))))?.dedupe)?;
    assert_eq!(array, comma);
    assert_ne!(array, glued);
    Ok(())
}
