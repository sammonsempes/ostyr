use crate::pack_support::{brute_events, error_chain, good_pack, lines, other_event, pack_with, put, refusal, refusal_text, GOOD_MANIFEST};
use crate::support::{failed_login, init_logging, BRUTE_FORCE, LOGIN, SEC_400};
use crate::types::TestResult;
use serde_json::json;
use sigma_sql::error::SigmaError;
use stream_correlation::corpus::{event_lines, CaseReport};
use stream_correlation::pack::{
    shown_id, sql_class, valid_case_name, valid_file_name, PackError, MAX_CORPUS_CASES, MAX_CORPUS_EVENTS, MAX_EVENT_BYTES, MAX_EXPECT_PER_CASE,
    MAX_PACK_EVENTS, MAX_PACK_FILES, MAX_PACK_RULES,
};
use stream_correlation::pack_reload::{build_pack, load_pack, parse_manifest};
use stream_correlation::reload::rules_state;


const EXPECTED_FILES: usize = 5;


const TWO_LINES: usize = 2;


const INVALID_UTF8: [u8; TWO_LINES] = [0xff, 0xfe];


const EVENTS_IN_CASE: usize = 3;


fn manifest_with_cases(count: usize) -> String {
    let cases: String = (0..count)
        .map(|index| format!("  - name: c{index}\n    events: e.jsonl\n    expect: []\n"))
        .collect();
    format!("mapping: ecs.yaml\nrules: []\ncorpus:\n{cases}")
}


fn replaced_manifest(from: &str, to: &str) -> String {
    GOOD_MANIFEST.replace(from, to)
}


#[test]
fn a_good_pack_loads_reports_every_case_and_records_digests() -> TestResult {
    init_logging();
    let dir = good_pack()?;
    let report = build_pack(dir.path())?;
    assert_eq!(
        report.cases,
        vec![CaseReport {
            name: "brute".to_string(),
            events: EVENTS_IN_CASE,
            alerts: 1,
        }]
    );
    assert_eq!(report.rules.correlations.len(), 1);
    assert_eq!(report.rules.evidence.len(), EXPECTED_FILES);
    let state = rules_state(&report.rules);
    ["corpus.brute", "pack.pack.yaml", "pack.rules.yml", "pack.ecs.yaml", "pack.brute.jsonl"]
        .iter()
        .for_each(|key| assert!(state.contains_key(*key), "{key}"));
    assert_eq!(load_pack(dir.path())?.correlations.len(), 1);
    Ok(())
}


#[test]
fn a_wrong_count_names_file_case_rule_and_both_counts_never_event_text() -> TestResult {
    let dir = pack_with(&replaced_manifest("count: 1", "count: 2"), &[])?;
    let text = refusal_text(dir.path())?;
    assert!(text.contains("brute.jsonl"), "{text}");
    assert!(text.contains("case brute"), "{text}");
    assert!(text.contains("rule brute-force"), "{text}");
    assert!(text.contains("expected 2, got 1"), "{text}");
    assert!(!text.contains("sshd") && !text.contains("login failed"), "{text}");
    Ok(())
}


#[test]
fn a_rule_absent_from_expect_must_raise_nothing() -> TestResult {
    let manifest = format!("{GOOD_MANIFEST}  - name: quiet\n    events: brute.jsonl\n    expect: []\n");
    let dir = pack_with(&manifest, &[])?;
    let text = refusal_text(dir.path())?;
    assert!(text.contains("case quiet") && text.contains("expected 0, got 1"), "{text}");
    Ok(())
}


#[test]
fn a_late_event_that_one_hit_rules_judged_alone_does_not_refuse_the_case() -> TestResult {
    let late = lines(&[failed_login(SEC_400, "a", "h1"), failed_login(0, "b", "h1")]);
    let dir = pack_with(&replaced_manifest("count: 1", "count: 2"), &[("brute.jsonl", &late)])?;
    put(dir.path(), "rules.yml", &[LOGIN, BRUTE_FORCE].join("\n---\n").replace("gte: 3", "gte: 1"))?;
    assert_eq!(build_pack(dir.path())?.cases.first().map(|case| case.alerts), Some(TWO_LINES as u64));
    Ok(())
}


#[test]
fn a_host_behind_another_one_does_not_refuse_the_case() -> TestResult {
    let events = format!("{}{}", lines(&[failed_login(SEC_400, "a", "h9")]), brute_events());
    let dir = pack_with(GOOD_MANIFEST, &[("brute.jsonl", &events)])?;
    assert_eq!(build_pack(dir.path())?.cases.first().map(|case| case.alerts), Some(1));
    Ok(())
}


#[test]
fn a_late_event_and_a_missing_timestamp_refuse_the_case_with_its_line() -> TestResult {
    let late = lines(&[failed_login(SEC_400, "a", "h1"), failed_login(0, "b", "h1")]);
    let dir = pack_with(GOOD_MANIFEST, &[("brute.jsonl", &late)])?;
    let text = refusal_text(dir.path())?;
    assert!(text.contains("line 2: late event"), "{text}");
    let missing = format!("{}{}\n", brute_events(), json!({"event": {"id": "x"}}));
    put(dir.path(), "brute.jsonl", &missing)?;
    let missing_text = refusal_text(dir.path())?;
    assert!(missing_text.contains("line 4: no usable timestamp"), "{missing_text}");
    Ok(())
}


#[test]
fn a_late_event_of_the_second_rule_alone_refuses_the_case() -> TestResult {
    let late = lines(&[failed_login(SEC_400, "a", "h1"), failed_login(0, "b", "h1")]);
    let first = BRUTE_FORCE.replace("id: brute-force", "id: a-first").replace("gte: 3", "gte: 1");
    let expect = "      - rule: brute-force\n        count: 1\n      - rule: a-first\n        count: 2\n";
    let manifest = replaced_manifest("      - rule: brute-force\n        count: 1\n", expect);
    let dir = pack_with(
        &manifest,
        &[("brute.jsonl", &late), ("rules.yml", &[LOGIN, BRUTE_FORCE, &first].join("\n---\n"))],
    )?;
    let text = refusal_text(dir.path())?;
    assert!(text.contains("line 2: late event"), "{text}");
    Ok(())
}


#[test]
fn a_hostile_timestamp_never_reaches_a_refusal() -> TestResult {
    let hostile = format!("{}\n", json!({"@timestamp": "\u{1b}[31mMARKERTS", "event": {"id": "x"}}));
    let dir = pack_with(GOOD_MANIFEST, &[("brute.jsonl", &hostile)])?;
    let error = refusal(dir.path())?;
    let chain = error_chain(&error);
    assert!(chain.contains("no usable timestamp"), "{chain}");
    assert!(!chain.contains("MARKERTS") && !chain.contains('\u{1b}'), "{chain}");
    Ok(())
}


#[test]
fn malformed_lines_are_refused_with_a_fixed_class() -> TestResult {
    let dir = good_pack()?;
    let cases = [
        ("{\n", "line 1: not JSON at column"),
        ("[1]\n", "line 1: not an object"),
        ("\n", "line 1: not JSON at column"),
        ("\u{feff}{}\n", "line 1: not JSON at column"),
    ];
    cases.iter().try_for_each(|(text, expected)| -> TestResult {
        put(dir.path(), "brute.jsonl", text)?;
        let message = refusal_text(dir.path())?;
        assert!(message.contains(expected), "{message}");
        Ok(())
    })?;
    put(
        dir.path(),
        "brute.jsonl",
        &format!("{}\n\n{}\n", failed_login(0, "a", "h1"), failed_login(1, "b", "h1")),
    )?;
    assert!(refusal_text(dir.path())?.contains("line 2: not JSON"));
    Ok(())
}


#[test]
fn a_line_without_a_final_newline_is_accepted() -> TestResult {
    let dir = good_pack()?;
    put(dir.path(), "brute.jsonl", brute_events().trim_end())?;
    assert_eq!(load_pack(dir.path())?.correlations.len(), 1);
    Ok(())
}


#[test]
fn a_line_over_the_byte_cap_is_refused_before_it_is_parsed() -> TestResult {
    let long = format!("{{\"a\": \"{}\"}}\n", "x".repeat(MAX_EVENT_BYTES));
    let dir = pack_with(GOOD_MANIFEST, &[("brute.jsonl", &long)])?;
    let text = refusal_text(dir.path())?;
    assert!(text.contains("line 1: line too long"), "{text}");
    Ok(())
}


#[test]
fn the_event_count_is_taken_before_any_line_is_parsed() -> TestResult {
    let garbage = "x\n".repeat(MAX_CORPUS_EVENTS + 1);
    let dir = pack_with(GOOD_MANIFEST, &[("brute.jsonl", &garbage)])?;
    let text = refusal_text(dir.path())?;
    assert!(text.contains("too many events") && !text.contains("not JSON"), "{text}");
    Ok(())
}


#[test]
fn the_events_of_all_cases_are_bounded_together() -> TestResult {
    let cases = MAX_PACK_EVENTS / MAX_CORPUS_EVENTS + 1;
    let dir = pack_with(&manifest_with_cases(cases), &[("e.jsonl", &"{}\n".repeat(MAX_CORPUS_EVENTS))])?;
    let text = refusal_text(dir.path())?;
    assert!(text.contains("too many events in the pack") && !text.contains("not JSON"), "{text}");
    let fits = pack_with(&manifest_with_cases(cases - 1), &[("e.jsonl", "")])?;
    assert!(load_pack(fits.path()).is_ok());
    Ok(())
}


#[test]
fn event_lines_accepts_one_final_newline_only() -> TestResult {
    assert_eq!(event_lines(b"").len(), 0);
    assert_eq!(event_lines(b"a").len(), 1);
    assert_eq!(event_lines(b"a\n").len(), 1);
    assert_eq!(event_lines(b"\n").len(), 1);
    assert_eq!(event_lines(b"a\n\n").len(), TWO_LINES);
    Ok(())
}


#[test]
fn coverage_rules_refuse_a_pack_that_proves_nothing() -> TestResult {
    let none = "mapping: ecs.yaml\nrules:\n  - rules.yml\ncorpus: []\n";
    let dir = pack_with(none, &[])?;
    assert!(refusal_text(dir.path())?.contains("no corpus case"));
    let zero = replaced_manifest("count: 1", "count: 0");
    put(dir.path(), "pack.yaml", &zero)?;
    let text = refusal_text(dir.path())?;
    assert!(
        text.contains("brute-force") && text.contains("no case expects this rule to alert"),
        "{text}"
    );
    let unknown = replaced_manifest("rule: brute-force", "rule: nothing");
    put(dir.path(), "pack.yaml", &unknown)?;
    let unknown_text = refusal_text(dir.path())?;
    assert!(
        unknown_text.contains("nothing in case brute") && unknown_text.contains("names no correlation rule"),
        "{unknown_text}"
    );
    let base_only = replaced_manifest("rule: brute-force", "rule: failed-login");
    put(dir.path(), "pack.yaml", &base_only)?;
    assert!(refusal_text(dir.path())?.contains("names no correlation rule"));
    Ok(())
}


#[test]
fn a_pack_without_correlation_rules_needs_no_case() -> TestResult {
    let dir = pack_with("mapping: ecs.yaml\nrules:\n  - rules.yml\ncorpus: []\n", &[("rules.yml", LOGIN)])?;
    assert_eq!(load_pack(dir.path())?.bases.len(), 1);
    Ok(())
}


#[test]
fn duplicates_and_bounds_of_the_manifest_are_refused() -> TestResult {
    let dir = good_pack()?;
    let twice = format!("{GOOD_MANIFEST}      - rule: brute-force\n        count: 1\n");
    put(dir.path(), "pack.yaml", &twice)?;
    assert!(refusal_text(dir.path())?.contains("a rule is expected twice"));
    let same_name = format!("{GOOD_MANIFEST}  - name: brute\n    events: brute.jsonl\n    expect: []\n");
    put(dir.path(), "pack.yaml", &same_name)?;
    assert!(refusal_text(dir.path())?.contains("a case name is used twice"));
    put(dir.path(), "pack.yaml", &manifest_with_cases(MAX_CORPUS_CASES + 1))?;
    assert!(refusal_text(dir.path())?.contains("too many cases"));
    let many_expect = "      - rule: brute-force\n        count: 1\n".repeat(MAX_EXPECT_PER_CASE + 1);
    let manifest = format!("mapping: ecs.yaml\nrules: []\ncorpus:\n  - name: a\n    events: e.jsonl\n    expect:\n{many_expect}");
    put(dir.path(), "pack.yaml", &manifest)?;
    assert!(refusal_text(dir.path())?.contains("too many expectations"));
    let files: String = (0..MAX_PACK_FILES).map(|index| format!("  - r{index}.yml\n")).collect();
    put(dir.path(), "pack.yaml", &format!("mapping: ecs.yaml\nrules:\n{files}corpus: []\n"))?;
    assert!(refusal_text(dir.path())?.contains("too many files"));
    Ok(())
}


#[test]
fn names_outside_the_grammar_are_refused_and_never_shown() -> TestResult {
    let dir = good_pack()?;
    ["../x", "a//b", "/etc/passwd", "a/b", "x y"].iter().try_for_each(|name| -> TestResult {
        let manifest = format!("mapping: ecs.yaml\nrules:\n  - '{name}'\ncorpus: []\n");
        put(dir.path(), "pack.yaml", &manifest)?;
        let text = refusal_text(dir.path())?;
        assert!(text.contains("not a plain name") && text.contains("#"), "{text}");
        assert!(!text.contains(name), "{text}");
        Ok(())
    })?;
    ["-x", ".hidden"].iter().try_for_each(|name| -> TestResult {
        put(dir.path(), "pack.yaml", &format!("mapping: ecs.yaml\nrules:\n  - '{name}'\ncorpus: []\n"))?;
        assert!(refusal_text(dir.path())?.contains("not a plain name"));
        Ok(())
    })?;
    let long = "a".repeat(stream_correlation::pack::MAX_NAME_CHARS + 1);
    put(dir.path(), "pack.yaml", &format!("mapping: ecs.yaml\nrules:\n  - {long}\ncorpus: []\n"))?;
    assert!(refusal_text(dir.path())?.contains("not a plain name"));
    let bad_case = replaced_manifest("name: brute", "name: Br%ute");
    put(dir.path(), "pack.yaml", &bad_case)?;
    let text = refusal_text(dir.path())?;
    assert!(text.contains("case name is not allowed") && !text.contains("Br%ute"), "{text}");
    assert!(valid_file_name("a.b-c_d") && !valid_file_name(".a") && !valid_file_name("-a") && !valid_file_name(""));
    assert!(valid_case_name("a_1") && !valid_case_name("A") && !valid_case_name("1a") && !valid_case_name(&"a".repeat(MAX_NAME_CASE_CHARS)));
    assert_eq!(shown_id("ok-1.2_x"), "ok-1.2_x");
    assert!(shown_id("x\u{1b}y").starts_with('#') && shown_id("x\u{1b}y").len() == 1 + stream_correlation::pack::ID_HASH_CHARS);
    Ok(())
}


const MAX_NAME_CASE_CHARS: usize = stream_correlation::pack::MAX_NAME_CHARS + 1;


#[test]
fn the_manifest_is_read_strictly() -> TestResult {
    let dir = good_pack()?;
    let hostile = [
        format!("{GOOD_MANIFEST}extra: 1\n"),
        replaced_manifest("mapping: ecs.yaml", "mapping: !!str ecs.yaml"),
        replaced_manifest("mapping: ecs.yaml", "mapping: &a ecs.yaml"),
        replaced_manifest("mapping: ecs.yaml", "mapping: \"ecs\\x2eyaml\""),
        replaced_manifest("mapping: ecs.yaml", "mapping: |\n  ecs.yaml"),
        replaced_manifest("mapping: ecs.yaml", "mapping: \u{e9}cs.yaml"),
        replaced_manifest("mapping: ecs.yaml", "<<: x\nmapping: ecs.yaml"),
        replaced_manifest("mapping: ecs.yaml", "mapping: ["),
        replaced_manifest("events: brute.jsonl", "events: brute.jsonl\n    nope: 1"),
    ];
    hostile.iter().try_for_each(|manifest| -> TestResult {
        put(dir.path(), "pack.yaml", manifest)?;
        let error = refusal(dir.path())?;
        assert!(matches!(error, PackError::Config(_)), "{error}");
        Ok(())
    })?;
    assert!(matches!(parse_manifest(&INVALID_UTF8), Err(PackError::Config(_))));
    Ok(())
}


#[test]
fn a_hostile_rule_id_and_logsource_are_never_shown() -> TestResult {
    let hidden = "title: Brute\nid: \"x MARKERID\"\ncorrelation:\n  type: event_count\n  rules:\n    - failed-login\n  group-by:\n    - host.name\n  timespan: 5m\n  condition:\n    gte: 3\n";
    let manifest = "mapping: ecs.yaml\nrules:\n  - rules.yml\ncorpus:\n  - name: brute\n    events: brute.jsonl\n    expect: []\n";
    let dir = pack_with(manifest, &[("rules.yml", &[LOGIN, hidden].join("\n---\n"))])?;
    let error = refusal(dir.path())?;
    let chain = error_chain(&error);
    assert!(chain.contains("no case expects this rule") && chain.contains('#'), "{chain}");
    assert!(!chain.contains("MARKERID"), "{chain}");
    let odd = LOGIN.replace("process_creation", "MARKERLOG");
    put(dir.path(), "rules.yml", &odd)?;
    let odd_error = refusal(dir.path())?;
    let odd_chain = error_chain(&odd_error);
    assert!(
        odd_chain.contains("unsupported construct") && !odd_chain.contains("MARKERLOG"),
        "{odd_chain}"
    );
    Ok(())
}


#[test]
fn rule_and_mapping_files_that_do_not_parse_refuse_the_pack() -> TestResult {
    let dir = good_pack()?;
    put(dir.path(), "ecs.yaml", "categories: [")?;
    assert!(matches!(refusal(dir.path())?, PackError::Rules { .. }));
    put(dir.path(), "ecs.yaml", crate::support::MAPPING)?;
    put(dir.path(), "rules.yml", "title: [")?;
    assert!(matches!(refusal(dir.path())?, PackError::Rules { .. }));
    Ok(())
}


#[test]
fn more_rules_than_the_cap_are_counted_before_any_is_compiled() -> TestResult {
    let dir = good_pack()?;
    put(dir.path(), "rules.yml", &"title: [\n---\n".repeat(MAX_PACK_RULES + 1))?;
    let text = refusal_text(dir.path())?;
    assert!(text.contains("too many rules"), "{text}");
    Ok(())
}


#[test]
fn a_cidr_the_evaluator_takes_and_sql_refuses_refuses_the_pack_whole() -> TestResult {
    let base = "title: Odd network\nlogsource:\n  category: process_creation\ndetection:\n  selection:\n    CommandLine|cidr: '010.0.0.1/8'\n  condition: selection\n";
    let rules = [LOGIN, base, BRUTE_FORCE].join("\n---\n");
    let dir = pack_with(GOOD_MANIFEST, &[("rules.yml", &rules)])?;
    let error = refusal(dir.path())?;
    let text = error.to_string();
    assert!(
        matches!(
            error,
            PackError::Sql {
                position: 1,
                class: "bad value",
                ..
            }
        ),
        "{text}"
    );
    assert!(text.contains(&shown_id("Odd network")) && !text.contains("010.0.0.1"), "{text}");
    Ok(())
}


#[test]
fn other_events_do_not_disturb_a_passing_case() -> TestResult {
    let dir = good_pack()?;
    put(dir.path(), "brute.jsonl", &format!("{}{}", brute_events(), other_event()))?;
    assert_eq!(build_pack(dir.path())?.cases.first().map(|case| case.events), Some(EVENTS_IN_CASE + 1));
    Ok(())
}


#[test]
fn every_sql_error_variant_has_a_fixed_class() -> TestResult {
    let named = |text: &str| text.to_string();
    let errors = [
        SigmaError::Yaml(<serde_saphyr::Error as serde::de::Error>::custom("MARKERYAML")),
        SigmaError::Unsupported {
            rule: named("r"),
            construct: named("MARKERC"),
        },
        SigmaError::UnknownModifier {
            rule: named("r"),
            field: named("f"),
            modifier: named("MARKERM"),
        },
        SigmaError::UnmappedField {
            rule: named("r"),
            field: named("MARKERF"),
            category: named("c"),
        },
        SigmaError::BadCondition {
            rule: named("r"),
            reason: named("MARKERR"),
        },
        SigmaError::MissingSelection {
            rule: named("r"),
            name: named("MARKERS"),
        },
        SigmaError::BadValue {
            rule: named("r"),
            field: named("f"),
            reason: named("MARKERV"),
        },
        SigmaError::BadIdentifier(named("MARKERI")),
        SigmaError::Read {
            path: named("p"),
            source: std::io::Error::other("MARKERIO"),
        },
        SigmaError::Output(std::io::Error::other("MARKERO")),
        SigmaError::Usage,
    ];
    let classes: Vec<&str> = errors.iter().map(sql_class).collect();
    assert_eq!(classes.len(), errors.len());
    assert_eq!(classes.iter().collect::<std::collections::BTreeSet<_>>().len(), errors.len());
    assert!(classes.iter().all(|class| !class.contains("MARKER")));
    Ok(())
}


#[test]
fn a_second_correlation_rule_nobody_expects_is_named() -> TestResult {
    let second = BRUTE_FORCE.replace("id: brute-force", "id: brute-two");
    let rules = [LOGIN, BRUTE_FORCE, &second].join("\n---\n");
    let dir = pack_with(GOOD_MANIFEST, &[("rules.yml", &rules)])?;
    let text = refusal_text(dir.path())?;
    assert!(
        text.contains("brute-two") && text.contains("no case expects this rule to alert"),
        "{text}"
    );
    Ok(())
}
