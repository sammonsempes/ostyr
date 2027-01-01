use crate::support::{failed_login, init_logging, ruleset, stamp, BEACON, BRUTE_FORCE, LOGIN};
use crate::types::TestResult;
use serde_json::{json, Value};
use serde_saphyr::granit_parser::Parser;
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use stream_correlation::checkpoint::{load_checkpoint, save_checkpoint};
use stream_correlation::engine::{step, sync_state};
use stream_correlation::exceptions::{
    count_bounds, count_step, entry_digest, exception_matches, parse_exceptions, read_exceptions, single_equals, suppress, valid_field,
    valid_reference, valid_value, Exception, ExceptionPair, Exceptions, COUNT_START, MAX_EXCEPTIONS, MAX_EXCEPTIONS_FILE_BYTES,
};
use stream_correlation::ruleset::RuleSet;
use stream_correlation::window::{Alert, State};


const FAILED_ANY: &str = "title: Any activity
id: any-activity
correlation:
  type: event_count
  rules:
    - failed-login
    - outbound
  group-by:
    - host.name
  timespan: 5m
  condition:
    gte: 1
";


const SEC_1: i64 = 1;


const SEC_2: i64 = 2;


const THREE: usize = 3;


const FOUR: usize = 4;


const THREE_HITS: u64 = 3;


const THREE_EVENTS: i64 = 3;


const SIX: usize = 6;


const FIVE: u64 = 5;


const BIG_NUMBER: u64 = 500;


const STRAY_POSITION: usize = 99;


const DIGEST_LENGTH: usize = 64;


const OWNER_ONLY: u32 = 0o600;


const WORLD_WRITABLE: u32 = 0o666;


const LONG_RULE: usize = 65;


const LONG_VALUE: usize = 257;


const NAME_OVER_THE_WINDOW_BOUND: usize = 1_025;


const MANY_ENTRIES: usize = 257;


const OVERSIZE_FILE: usize = 80_000;


const TEN_MEGABYTES: usize = 10_000_000;


const FIELD_SEGMENTS_OVER: usize = 9;


fn entry(rule: &str, pairs: &[(&str, &str)]) -> String {
    let body: String = pairs
        .iter()
        .map(|(field, value)| format!("      - field: {field}\n        value: {value}\n"))
        .collect();
    format!("  - rule: {rule}\n    match:\n{body}")
}


fn file(entries: &[String]) -> String {
    format!("exceptions:\n{}", entries.concat())
}


fn base_set() -> Result<RuleSet, Box<dyn std::error::Error>> {
    Ok(ruleset(&[LOGIN, BEACON, BRUTE_FORCE])?)
}


fn with_any(text: &str) -> Result<RuleSet, Box<dyn std::error::Error>> {
    let rules = ruleset(&[LOGIN, BEACON, FAILED_ANY])?;
    let exceptions = parse_exceptions(text, "exceptions.yml", &rules)?;
    Ok(RuleSet { exceptions, ..rules })
}


fn with(text: &str) -> Result<RuleSet, Box<dyn std::error::Error>> {
    let rules = base_set()?;
    let exceptions = parse_exceptions(text, "exceptions.yml", &rules)?;
    Ok(RuleSet { exceptions, ..rules })
}


fn refusal(text: &str) -> Result<String, Box<dyn std::error::Error>> {
    match parse_exceptions(text, "exceptions.yml", &base_set()?) {
        Ok(_) => Err(format!("accepted: {text}").into()),
        Err(error) => Ok(error.to_string()),
    }
}


fn refused_with(text: &str, expected: &str) -> TestResult {
    let message = refusal(text)?;
    assert!(message.contains(expected), "{message} lacks {expected}");
    assert!(message.contains("exceptions.yml"), "{message}");
    Ok(())
}


fn run(rules: &RuleSet, state: &mut State, event: &Value) -> Vec<Alert> {
    step(state, rules, "event", event)
}


fn total_suppressed(state: &State) -> u64 {
    state.suppressed.values().sum()
}


fn set_host(event: &mut Value, name: Value) {
    if let Some(slot) = event.pointer_mut("/host/name") {
        *slot = name;
    }
}


fn login_on(host: &str) -> Value {
    failed_login(0, "e", host)
}


fn host_exception() -> String {
    file(&[entry("failed-login", &[("host.name", "h1")])])
}


fn burst(rules: &RuleSet, event: &Value) -> usize {
    let mut state = State::default();
    let first = run(rules, &mut state, event).len();
    let second = run(rules, &mut state, event).len();
    let third = run(rules, &mut state, event).len();
    first + second + third
}


#[test]
fn an_exact_match_suppresses_and_counts() -> TestResult {
    init_logging();
    let rules = with(&host_exception())?;
    let mut state = State::default();
    let digest = rules.exceptions.entries.first().ok_or("no entry")?.digest.clone();
    [0, SEC_1, SEC_2].iter().for_each(|second| {
        assert!(run(&rules, &mut state, &failed_login(*second, "a", "h1")).is_empty());
    });
    assert_eq!(state.suppressed.get(&digest), Some(&THREE_HITS));
    assert_eq!(burst(&rules, &login_on("h1")), 0);
    assert_eq!(burst(&rules, &login_on("h2")), 1);
    Ok(())
}


#[test]
fn brute_force_fires_for_a_host_without_an_exception_and_not_for_the_excepted_one() -> TestResult {
    let rules = with(&host_exception())?;
    let plain = base_set()?;
    let count = |set: &RuleSet, host: &str| {
        let mut state = State::default();
        (0..THREE_EVENTS)
            .map(|second| run(set, &mut state, &failed_login(second, "x", host)).len())
            .sum::<usize>()
    };
    assert_eq!(count(&plain, "h1"), 1);
    assert_eq!(count(&rules, "h1"), 0);
    assert_eq!(count(&rules, "h2"), 1);
    Ok(())
}


#[test]
fn a_correlation_over_two_base_rules_still_fires_from_the_unexcepted_one() -> TestResult {
    let rules = with_any(&host_exception())?;
    let mut state = State::default();
    let login_alerts = run(&rules, &mut state, &failed_login(0, "a", "h1"));
    let beacon = json!({
        "@timestamp": stamp(1),
        "event": {"id": "b", "category": ["network"]},
        "host": {"name": "h1", "os": {"type": "linux"}},
        "process": {"executable": "/opt/beacon"},
    });
    let beacon_alerts = run(&rules, &mut state, &beacon);
    assert!(login_alerts.iter().all(|alert| alert.rule_id != "any-activity"));
    assert!(beacon_alerts.iter().any(|alert| alert.rule_id == "any-activity"));
    assert_eq!(total_suppressed(&state), 1);
    Ok(())
}


#[test]
fn near_misses_do_not_suppress() -> TestResult {
    let cases: [(&str, Value); SIX] = [
        ("h1", json!("H1")),
        ("h1", json!("h1x")),
        ("h1", json!("xh1")),
        ("h1", json!(["h1", "h2"])),
        ("h1", json!({"x": "h1"})),
        ("5", json!(BIG_NUMBER)),
    ];
    cases.iter().try_for_each(|(expected, found)| -> TestResult {
        let rules = with(&file(&[entry("failed-login", &[("host.name", expected)])]))?;
        let mut state = State::default();
        let mut event = login_on("zzz");
        set_host(&mut event, found.clone());
        run(&rules, &mut state, &event);
        assert_eq!(total_suppressed(&state), 0, "{found}");
        Ok(())
    })?;
    let rules = with(&host_exception())?;
    let mut state = State::default();
    let mut missing = login_on("h1");
    if let Some(host) = missing.get_mut("host") {
        *host = json!({"os": {"type": "linux"}});
    }
    run(&rules, &mut state, &missing);
    assert_eq!(total_suppressed(&state), 0);
    Ok(())
}


#[test]
fn single_scalars_compare_by_their_text() -> TestResult {
    let event = json!({"a": {"n": FIVE, "b": true, "list": ["x"], "none": null, "two": ["x", "y"], "empty": [], "obj": {}}, "flat.key": "z"});
    assert!(single_equals(&event, "a.n", "5"));
    assert!(!single_equals(&event, "a.n", "5.0"));
    assert!(single_equals(&event, "a.b", "true"));
    assert!(single_equals(&event, "a.list", "x"));
    assert!(!single_equals(&event, "a.list", "y"));
    assert!(!single_equals(&event, "a.none", "x"));
    assert!(!single_equals(&event, "a.two", "x"));
    assert!(!single_equals(&event, "a.empty", "x"));
    assert!(!single_equals(&event, "a.obj", "x"));
    assert!(!single_equals(&event, "a.missing", "x"));
    assert!(single_equals(&event, "flat.key", "z"));
    Ok(())
}


#[test]
fn an_and_entry_needs_every_pair() -> TestResult {
    let both = with(&file(&[entry(
        "failed-login",
        &[("host.name", "h1"), ("process.executable", "/usr/sbin/sshd")],
    )]))?;
    let one_wrong = with(&file(&[entry("failed-login", &[("host.name", "h1"), ("process.executable", "/bin/sh")])]))?;
    let mut state = State::default();
    run(&both, &mut state, &login_on("h1"));
    assert_eq!(total_suppressed(&state), 1);
    let mut other = State::default();
    run(&one_wrong, &mut other, &login_on("h1"));
    assert_eq!(total_suppressed(&other), 0);
    Ok(())
}


#[test]
fn a_look_alike_value_does_not_suppress() -> TestResult {
    let rules = with(&file(&[entry("failed-login", &[("host.name", "postgres")])]))?;
    let mut state = State::default();
    let mut event = login_on("x");
    set_host(&mut event, json!("p\u{43e}stgres"));
    run(&rules, &mut state, &event);
    assert_eq!(total_suppressed(&state), 0);
    Ok(())
}


#[test]
fn an_entry_without_pairs_never_matches_and_a_stray_position_is_ignored() -> TestResult {
    let empty = Exception {
        rule: 0,
        pairs: Vec::new(),
        digest: "d".to_owned(),
    };
    assert!(!exception_matches(&empty, &login_on("h1")));
    let stray = Exception {
        rule: STRAY_POSITION,
        pairs: vec![ExceptionPair {
            field: "host.name".to_owned(),
            value: "h1".to_owned(),
        }],
        digest: "s".to_owned(),
    };
    let mut matched = vec![true];
    let mut counts = BTreeMap::new();
    suppress(&mut matched, &Exceptions { entries: vec![stray] }, &login_on("h1"), &mut counts);
    assert_eq!(matched, vec![true]);
    assert!(counts.is_empty());
    let unmatched = Exception {
        rule: 0,
        pairs: Vec::new(),
        digest: "u".to_owned(),
    };
    let mut quiet = vec![false];
    suppress(&mut quiet, &Exceptions { entries: vec![unmatched] }, &login_on("h1"), &mut counts);
    assert!(counts.is_empty());
    Ok(())
}


#[test]
fn the_digest_is_stable_across_order_and_blind_to_position() -> TestResult {
    let ab = with(&file(&[entry("failed-login", &[("host.name", "h1"), ("process.pid", "7")])]))?;
    let ba = with(&file(&[entry("failed-login", &[("process.pid", "7"), ("host.name", "h1")])]))?;
    let shifted = with(&file(&[
        entry("outbound", &[("host.name", "z")]),
        entry("failed-login", &[("host.name", "h1"), ("process.pid", "7")]),
    ]))?;
    let digest = |rules: &RuleSet, index: usize| rules.exceptions.entries.get(index).map(|exception| exception.digest.clone());
    assert_eq!(digest(&ab, 0), digest(&ba, 0));
    assert_eq!(digest(&ab, 0), digest(&shifted, 1));
    assert_eq!(digest(&ab, 0).map(|text| text.len()), Some(DIGEST_LENGTH));
    let pairs = vec![ExceptionPair {
        field: "a".to_owned(),
        value: "b".to_owned(),
    }];
    assert_ne!(entry_digest("r", &pairs), entry_digest("r2", &pairs));
    Ok(())
}


#[test]
fn a_rule_may_be_named_by_id_or_name() -> TestResult {
    let by_name = with(&file(&[entry("failed_login", &[("host.name", "h1")])]))?;
    let mut state = State::default();
    run(&by_name, &mut state, &login_on("h1"));
    assert_eq!(total_suppressed(&state), 1);
    Ok(())
}


#[test]
fn stale_counters_are_pruned_on_sync() -> TestResult {
    let rules = with(&host_exception())?;
    let mut state = State::default();
    run(&rules, &mut state, &login_on("h1"));
    state.suppressed.insert("gone".to_owned(), FIVE);
    sync_state(&mut state, &rules);
    assert_eq!(state.suppressed.len(), 1);
    assert!(!state.suppressed.contains_key("gone"));
    let empty = base_set()?;
    sync_state(&mut state, &empty);
    assert!(state.suppressed.is_empty());
    Ok(())
}


#[test]
fn the_counter_survives_a_checkpoint_round_trip() -> TestResult {
    let rules = with(&host_exception())?;
    let mut state = State::default();
    run(&rules, &mut state, &login_on("h1"));
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("checkpoint.json");
    save_checkpoint(&path, &state)?;
    let loaded = load_checkpoint(&path)?.ok_or("no checkpoint")?;
    assert_eq!(loaded.suppressed, state.suppressed);
    assert_eq!(total_suppressed(&loaded), 1);
    Ok(())
}


#[test]
fn an_old_checkpoint_without_the_counter_loads() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("old.json");
    fs::write(
        &path,
        r#"{"version":1,"state":{"watermark_ms":null,"counters":{"processed":0,"invalid":0,"late":0,"dropped_events":0,"dropped_groups":0,"alerts":0},"rules":{}}}"#,
    )?;
    let loaded = load_checkpoint(&path)?.ok_or("no checkpoint")?;
    assert!(loaded.suppressed.is_empty());
    Ok(())
}


#[test]
fn a_well_formed_file_parses_with_every_value_character() -> TestResult {
    let text = file(&[
        entry("failed-login", &[("host.name", "\"a%b*c|d\"")]),
        entry("failed-login", &[("host.name", "\"a%b*c|d \"")]),
        entry("failed-login", &[("host.name", "\"a%b*c|d\""), ("process.pid", "1")]),
    ]);
    let rules = with(&text)?;
    assert_eq!(rules.exceptions.entries.len(), THREE);
    let mut state = State::default();
    run(&rules, &mut state, &login_on("a%b*c|d"));
    assert_eq!(total_suppressed(&state), 1);
    let mut wild = State::default();
    run(&rules, &mut wild, &login_on("aXb"));
    assert_eq!(total_suppressed(&wild), 0);
    Ok(())
}


#[test]
fn grammar_refusals_name_the_entry_and_never_the_value() -> TestResult {
    let secret = "s3cr3t-marker";
    let cases: Vec<(String, &str)> = vec![
        (
            file(&[entry("no-such-rule", &[("host.name", secret)])]),
            "exceptions[0]: unknown base rule",
        ),
        (
            file(&[entry("brute-force", &[("host.name", secret)])]),
            "exceptions[0]: unknown base rule",
        ),
        (
            file(&[
                entry("failed-login", &[("host.name", "a")]),
                entry("no-such-rule", &[("host.name", secret)]),
            ]),
            "exceptions[1]: unknown base rule",
        ),
        (
            file(&[entry("Failed-Login", &[("host.name", secret)])]),
            "exceptions[0]: invalid rule reference",
        ),
        (
            file(&[entry(&"a".repeat(LONG_RULE), &[("host.name", secret)])]),
            "exceptions[0]: invalid rule reference",
        ),
        (file(&[entry("failed-login", &[("host..name", secret)])]), "exceptions[0]: invalid field"),
        (file(&[entry("failed-login", &[("Host.name", secret)])]), "exceptions[0]: invalid field"),
        (file(&[entry("failed-login", &[("1host", secret)])]), "exceptions[0]: invalid field"),
        (
            file(&[entry("failed-login", &[(&["a"; FIELD_SEGMENTS_OVER].join("."), secret)])]),
            "exceptions[0]: invalid field",
        ),
        (
            file(&[entry("failed-login", &[("host.name", &"v".repeat(LONG_VALUE))])]),
            "exceptions[0]: invalid value",
        ),
        (file(&[entry("failed-login", &[("host.name", "\"\"")])]), "exceptions[0]: invalid value"),
        (
            file(&[entry("failed-login", &[("host.name", secret), ("host.name", "other")])]),
            "exceptions[0]: duplicate field",
        ),
        (
            file(&[
                entry("failed-login", &[("host.name", "a"), ("process.pid", "1")]),
                entry("failed-login", &[("process.pid", "1"), ("host.name", "a")]),
            ]),
            "exceptions[1]: duplicate entry",
        ),
        (
            file(&[entry("failed-login", &[("a", "1"), ("b", "2"), ("c", "3"), ("d", "4"), ("e", secret)])]),
            "exceptions[0]: too many match pairs",
        ),
        (
            file(&[
                entry("failed-login", &[("host.name", "a")]),
                entry("failed-login", &[("a", "1"), ("b", "2"), ("c", "3"), ("d", "4"), ("e", "5")]),
            ]),
            "exceptions[1]: too many match pairs",
        ),
        (
            format!("exceptions:\n  - rule: failed-login\n    extra: {secret}\n    match:\n      - field: host.name\n        value: a\n"),
            "not a valid exceptions file",
        ),
        (
            format!("exceptions:\n  - rule: failed-login\n    match:\n      - field: host.name\n        value: a\n        more: {secret}\n"),
            "not a valid exceptions file",
        ),
        (
            format!("exceptions:\n  - rule: failed-login\n    match: {secret}\n"),
            "not a valid exceptions file",
        ),
        (format!("other:\n  - {secret}\n"), "not a valid exceptions file"),
        (
            format!("exceptions:\n  - rule: failed-login\n    match:\n      - field: host.name\n        value:\n          deep: {secret}\n"),
            "nests too deeply",
        ),
        (format!("exceptions: [{secret}]\n"), "flow collections"),
        (
            format!("exceptions:\n  - rule: failed-login\n    match:\n      - {{field: host.name, value: {secret}}}\n"),
            "flow collections",
        ),
        (
            format!("exceptions:\n  - rule: !!str failed-login\n    match:\n      - field: host.name\n        value: {secret}\n"),
            "tags are not allowed",
        ),
        (
            format!("exceptions:\n  - rule: &r failed-login\n    match:\n      - field: host.name\n        value: {secret}\n"),
            "anchors, aliases",
        ),
        (
            "exceptions:\n  - rule: &r failed-login\n    match:\n      - field: host.name\n        value: *r\n".to_owned(),
            "anchors, aliases",
        ),
        (
            format!("exceptions:\n  - <<: failed-login\n    match:\n      - field: host.name\n        value: {secret}\n"),
            "anchors, aliases",
        ),
        (
            format!("exceptions:\n  - rule: failed-login\n    match:\n      - field: host.name\n        value: |\n          {secret}\n"),
            "block scalars",
        ),
        (
            format!("exceptions:\n  - rule: failed-login\n    match:\n      - field: host.name\n        value: \"a\\x41{secret}\"\n"),
            "escapes are not allowed",
        ),
        (
            format!("exceptions:\n  - rule: failed-login\n    match:\n      - field: host.name\n        value: caf\u{e9}{secret}\n"),
            "line 5: only printable ASCII",
        ),
        (
            format!("exceptions:\n  - rule: failed-login\n    match:\n      - field: host.name\n        value: a\tb{secret}\n"),
            "only printable ASCII",
        ),
        (
            format!("exceptions:\n  - rule: failed-login\n    match:\n      - field: host.name\n        value: a\u{0}b{secret}\n"),
            "only printable ASCII",
        ),
        (
            format!("exceptions:\n  - rule: failed-login\r    match: {secret}\n"),
            "only printable ASCII",
        ),
        (format!("exceptions: \"{secret}\n"), "not a valid exceptions file"),
        (
            format!("exceptions:\n  - rule: failed-login\n    match:\n      - a\n      - b\n      - c\n      - d\n      - {secret}\n"),
            "not a valid exceptions file",
        ),
        (String::new(), "not a valid exceptions file"),
    ];
    cases.iter().try_for_each(|(text, expected)| -> TestResult {
        let message = refusal(text)?;
        assert!(message.contains(expected), "{message} lacks {expected}");
        assert!(message.contains("exceptions.yml"), "{message}");
        assert!(!message.contains(secret), "{message}");
        Ok(())
    })
}


#[test]
fn more_than_the_entry_cap_is_refused_before_any_build() -> TestResult {
    let entries: Vec<String> = (0..MANY_ENTRIES)
        .map(|index| entry("failed-login", &[("host.name", &format!("h{index}"))]))
        .collect();
    let text = file(&entries);
    assert!(u64::try_from(text.len())? <= MAX_EXCEPTIONS_FILE_BYTES);
    refused_with(&text, "exceptions[256]: too many entries")?;
    let accepted = with(&file(&entries.iter().take(MAX_EXCEPTIONS).cloned().collect::<Vec<String>>()))?;
    assert_eq!(accepted.exceptions.entries.len(), MAX_EXCEPTIONS);
    Ok(())
}


#[test]
fn an_oversize_file_is_refused_before_parsing() -> TestResult {
    let text = format!("exceptions:\n{}", "#".repeat(OVERSIZE_FILE));
    refused_with(&text, "the file is too large")?;
    let exact = "#".repeat(usize::try_from(MAX_EXCEPTIONS_FILE_BYTES)?);
    let message = refusal(&exact)?;
    assert!(!message.contains("too large"), "{message}");
    Ok(())
}


#[test]
fn a_large_flat_file_is_refused_at_load() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("exceptions.yml");
    fs::write(&path, "x".repeat(OVERSIZE_FILE))?;
    fs::set_permissions(&path, fs::Permissions::from_mode(OWNER_ONLY))?;
    let message = read_exceptions(&path, "exceptions.yml", &base_set()?)
        .err()
        .ok_or("accepted")?
        .to_string();
    assert!(message.contains("cannot read: too_large"), "{message}");
    fs::write(&path, "x".repeat(TEN_MEGABYTES))?;
    let huge = read_exceptions(&path, "exceptions.yml", &base_set()?)
        .err()
        .ok_or("accepted")?
        .to_string();
    assert!(huge.contains("cannot read: too_large"), "{huge}");
    Ok(())
}


#[test]
fn the_trusted_reader_feeds_the_parser() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("exceptions.yml");
    fs::write(&path, host_exception())?;
    fs::set_permissions(&path, fs::Permissions::from_mode(OWNER_ONLY))?;
    let parsed = read_exceptions(&path, "exceptions.yml", &base_set()?)?;
    assert_eq!(parsed.entries.len(), 1);
    fs::set_permissions(&path, fs::Permissions::from_mode(WORLD_WRITABLE))?;
    let refused = read_exceptions(&path, "exceptions.yml", &base_set()?)
        .err()
        .ok_or("accepted")?
        .to_string();
    assert!(refused.contains("cannot read: mode"), "{refused}");
    let missing = read_exceptions(&directory.path().join("absent.yml"), "exceptions.yml", &base_set()?);
    assert!(missing.is_err());
    Ok(())
}


#[test]
fn duplicate_base_identifiers_are_refused() -> TestResult {
    let mut rules = base_set()?;
    let copy = rules.bases.first().ok_or("no base")?.clone();
    rules.bases.push(copy);
    let message = parse_exceptions(&host_exception(), "exceptions.yml", &rules)
        .err()
        .ok_or("accepted")?
        .to_string();
    assert!(message.contains("duplicate base rule identifier"), "{message}");
    Ok(())
}


#[test]
fn the_grammar_predicates_hold_their_edges() -> TestResult {
    assert!(valid_reference("a") && valid_reference("0.a_b-c") && valid_reference(&"a".repeat(LONG_RULE - 1)));
    assert!(
        !valid_reference("")
            && !valid_reference("-a")
            && !valid_reference("A")
            && !valid_reference("a b")
            && !valid_reference(&"a".repeat(LONG_RULE))
    );
    assert!(valid_field("a") && valid_field("a.b_1.c") && valid_field(&["a"; FIELD_SEGMENTS_OVER - 1].join(".")));
    assert!(!valid_field("") && !valid_field("a.") && !valid_field(".a") && !valid_field("a.B") && !valid_field("a.1") && !valid_field("a b"));
    assert!(!valid_field(&["a"; FIELD_SEGMENTS_OVER].join(".")));
    assert!(valid_value(" ") && valid_value("~") && valid_value(&"v".repeat(LONG_VALUE - 1)));
    assert!(
        !valid_value("")
            && !valid_value("\u{0}")
            && !valid_value("\u{7f}")
            && !valid_value("\n")
            && !valid_value("\u{e9}")
            && !valid_value(&"v".repeat(LONG_VALUE))
    );
    Ok(())
}


#[test]
fn the_count_walk_reports_scan_errors_in_fixed_text() -> TestResult {
    let failure = Parser::new_from_str("\"abc").find(Result::is_err).ok_or("no scan error")?;
    assert_eq!(
        count_step(COUNT_START, failure).err().as_deref(),
        Some("the document is not a valid exceptions file")
    );
    let direct = count_bounds("\"abc", "exceptions.yml").err().ok_or("accepted")?.to_string();
    assert!(direct.contains("not a valid exceptions file"), "{direct}");
    Ok(())
}


#[test]
fn four_pairs_are_accepted() -> TestResult {
    let rules = with(&file(&[entry("failed-login", &[("a", "1"), ("b", "2"), ("c", "3"), ("d", "4")])]))?;
    assert_eq!(rules.exceptions.entries.first().map(|exception| exception.pairs.len()), Some(FOUR));
    Ok(())
}


#[test]
fn a_match_written_as_null_is_a_named_refusal() -> TestResult {
    for written in ["", " null", " ~"] {
        let text = format!("exceptions:\n  - rule: failed-login\n    match:{written}\n");
        let rules = ruleset(&[LOGIN])?;
        let error = parse_exceptions(&text, "exceptions.yml", &rules).err().ok_or("accepted")?.to_string();
        assert!(
            error.contains("exceptions[0]") && (error.contains("no match pairs") || error.contains("not a valid")),
            "{written}: {error}"
        );
    }
    Ok(())
}


#[test]
fn an_exception_reads_the_whole_name_the_window_would_cut() -> TestResult {
    let long = login_on(&"h".repeat(NAME_OVER_THE_WINDOW_BOUND));
    let by_program = with(&file(&[entry("failed-login", &[("process.executable", "/usr/sbin/sshd")])]))?;
    let mut state = State::default();
    assert!(run(&by_program, &mut state, &long).is_empty());
    assert_eq!((total_suppressed(&state), state.counters.cut_texts), (1, 0));
    assert!(state.rules.values().all(|windows| windows.groups.is_empty()));
    let by_start = with(&file(&[entry("failed-login", &[("host.name", &"h".repeat(LONG_VALUE - 1))])]))?;
    let mut kept = State::default();
    assert!(run(&by_start, &mut kept, &long).is_empty());
    assert_eq!((total_suppressed(&kept), kept.counters.cut_texts), (0, 1));
    Ok(())
}
