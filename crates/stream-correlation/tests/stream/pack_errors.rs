use crate::pack_support::{error_chain, good_pack, put, refusal};
use crate::support::{ruleset, BRUTE_FORCE, LOGIN};
use crate::types::TestResult;
use sigma_sql::error::SigmaError;
use stream_correlation::error::CorrelationError;
use stream_correlation::level::{check_title, MAX_MARKS_PER_BASE};
use stream_correlation::pack::{correlation_class, correlation_rule, rule_parser_refusal, NO_RULE};
use stream_correlation::pack_reload::pack_refusal;


const STACKED_MARKS: usize = 199;


const LONG_ID_CHARS: usize = 5000;


const HOSTILE_ID: &str = "x MARKERHOSTILE";


fn hostile_brute() -> String {
    BRUTE_FORCE.replace("id: brute-force", &format!("id: \"{HOSTILE_ID}\""))
}


fn hostile_untitled() -> String {
    hostile_brute().replace("title: Brute force\n", "")
}


fn hostile_rule(from: &str, to: &str) -> String {
    [LOGIN, &hostile_untitled().replace(from, to)].join("\n---\n")
}


fn assert_one_plain_line(text: &str) {
    assert!(!text.contains("MARKERHOSTILE"), "{text:?}");
    assert!(!text.contains(['\u{1b}', '\u{202e}', '\n', '\r']), "{text:?}");
}


fn assert_refusal_is_plain(rules: &str) -> TestResult {
    let dir = good_pack()?;
    put(dir.path(), "rules.yml", rules)?;
    let error = refusal(dir.path())?;
    let shown = error.to_string();
    assert_one_plain_line(&shown);
    assert_one_plain_line(&error_chain(&error));
    let audit_reason = pack_refusal(error).to_string();
    assert_one_plain_line(&audit_reason);
    Ok(())
}


#[test]
fn a_bad_level_never_shows_the_rule_id_raw() -> TestResult {
    assert_refusal_is_plain(&hostile_rule("correlation:", "level: bogus\ncorrelation:"))
}


#[test]
fn a_duplicate_id_never_shows_the_rule_id_raw() -> TestResult {
    let id = hostile_brute();
    assert_refusal_is_plain(&[LOGIN, &id, &id].join("\n---\n"))
}


#[test]
fn a_bad_timespan_never_shows_the_rule_id_raw() -> TestResult {
    assert_refusal_is_plain(&hostile_rule("timespan: 5m", "timespan: 5x"))
}


#[test]
fn an_unsupported_key_never_shows_the_rule_id_raw() -> TestResult {
    assert_refusal_is_plain(&hostile_rule("correlation:", "bogus: 1\ncorrelation:"))
}


#[test]
fn a_hostile_title_never_reaches_the_refusal() -> TestResult {
    let title = hostile_brute().replace("title: Brute force", "title: \"Brute\\u202e\\u001b[31m\\nMARKERHOSTILE\"");
    assert_refusal_is_plain(&[LOGIN, &title].join("\n---\n"))
}


#[test]
fn format_characters_are_refused_in_a_title() -> TestResult {
    assert!(check_title("r", "a\u{202e}b").is_err());
    assert!(check_title("r", "a\u{200b}b").is_err());
    ["\u{2028}", "\u{2029}", "\u{3164}", "\u{E000}", "\u{0378}", "\u{13441}"]
        .iter()
        .for_each(|character| assert!(check_title("r", &format!("a{character}b")).is_err(), "{character:?}"));
    check_title("r", "plain title")?;
    Ok(())
}


#[test]
fn variation_selectors_are_refused_in_a_title() -> TestResult {
    ["\u{FE0F}", "\u{E0100}", "\u{180B}"].iter().for_each(|selector| {
        assert!(check_title("r", selector).is_err(), "{selector:?} alone");
        assert!(check_title("r", &format!("a{selector}b")).is_err(), "{selector:?} inside");
    });
    Ok(())
}


#[test]
fn a_title_with_no_letter_or_number_is_refused() -> TestResult {
    ["\u{0300}", "\u{0E31}", "\u{20E3}", "-- !"]
        .iter()
        .for_each(|text| assert!(check_title("r", text).is_err(), "{text:?}"));
    Ok(())
}


#[test]
fn a_stack_of_marks_is_refused_and_a_short_run_is_kept() -> TestResult {
    let stacked = format!("a{}", "\u{0336}".repeat(STACKED_MARKS));
    assert!(check_title("r", &stacked).is_err());
    check_title("r", &format!("a{}", "\u{0301}".repeat(MAX_MARKS_PER_BASE)))?;
    assert!(check_title("r", &format!("a{}", "\u{0301}".repeat(MAX_MARKS_PER_BASE + 1))).is_err());
    Ok(())
}


const HOSTILE_FORMS: &[&str] = &["x\\u202e\\u001b[31m\\nMARKER", "x\\u2028y", "\\uFE0F", "\\u0300"];


fn untitled_with(key: &str, value: &str) -> String {
    let brute = BRUTE_FORCE
        .replace("title: Brute force\n", "")
        .replace("id: brute-force", &format!("{key}: \"{value}\""));
    [LOGIN, &brute].join("\n---\n")
}


fn assert_untitled_refused(rules: &str) -> TestResult {
    let documents: Vec<&str> = rules.split("\n---\n").collect();
    let error = ruleset(&documents).err().ok_or("the rule loaded")?;
    assert!(
        matches!(&error, CorrelationError::InFile { source, .. } if matches!(&**source, CorrelationError::Invalid { field, .. } if field == "title")),
        "{error:?}"
    );
    assert_one_plain_line(&error_chain(&error));
    assert_one_plain_line(&format!("{error:?}"));
    Ok(())
}


#[test]
fn an_untitled_rule_with_a_hostile_id_or_name_is_refused() -> TestResult {
    HOSTILE_FORMS.iter().try_for_each(|form| {
        assert_untitled_refused(&untitled_with("id", form))?;
        assert_untitled_refused(&untitled_with("name", form))
    })
}


#[test]
fn an_untitled_rule_with_a_stacked_or_long_id_is_refused() -> TestResult {
    let stacked = format!("a{}", "\\u0336".repeat(STACKED_MARKS));
    assert_untitled_refused(&untitled_with("id", &stacked))?;
    assert_untitled_refused(&untitled_with("id", &"i".repeat(LONG_ID_CHARS)))
}


#[test]
fn a_titled_rule_with_a_hostile_id_is_refused() -> TestResult {
    let brute = BRUTE_FORCE.replace("id: brute-force", "id: \"x\\u202ey\"");
    assert_untitled_refused(&[LOGIN, &brute].join("\n---\n"))
}


fn named() -> String {
    "MARKERHOSTILE\u{1b}".to_string()
}


#[test]
fn every_parser_error_has_a_fixed_class_and_a_shown_rule() -> TestResult {
    let cases = vec![
        CorrelationError::Sigma(SigmaError::Unsupported {
            rule: named(),
            construct: named(),
        }),
        CorrelationError::Sigma(SigmaError::UnknownModifier {
            rule: named(),
            field: named(),
            modifier: named(),
        }),
        CorrelationError::Sigma(SigmaError::UnmappedField {
            rule: named(),
            field: named(),
            category: named(),
        }),
        CorrelationError::Sigma(SigmaError::BadCondition {
            rule: named(),
            reason: named(),
        }),
        CorrelationError::Sigma(SigmaError::MissingSelection {
            rule: named(),
            name: named(),
        }),
        CorrelationError::Sigma(SigmaError::BadValue {
            rule: named(),
            field: named(),
            reason: named(),
        }),
        CorrelationError::Sigma(SigmaError::BadIdentifier(named())),
        CorrelationError::Unsupported {
            rule: named(),
            construct: named(),
        },
        CorrelationError::Invalid {
            rule: named(),
            field: named(),
            reason: named(),
        },
        CorrelationError::Schema {
            rule: named(),
            field_path: named(),
            class: named(),
        },
        CorrelationError::UnknownReference { rule: named() },
        CorrelationError::Duplicate(named()),
        CorrelationError::MissingTimestamp,
        CorrelationError::InFile {
            file: named(),
            source: Box::new(CorrelationError::Duplicate(named())),
        },
    ];
    cases
        .into_iter()
        .for_each(|error| assert_one_plain_line(&rule_parser_refusal(error).to_string()));
    assert_eq!(correlation_rule(&CorrelationError::MissingTimestamp), NO_RULE);
    assert_eq!(correlation_class(&CorrelationError::MissingTimestamp), "invalid rule");
    assert_eq!(correlation_class(&CorrelationError::Duplicate(named())), "duplicate rule identifier");
    Ok(())
}


fn base_with(replace_from: &str, replace_to: &str) -> String {
    LOGIN.replace(replace_from, replace_to)
}


fn assert_base_refused(base: &str) -> TestResult {
    let error = ruleset(&[base]).err().ok_or("the rule loaded")?;
    assert_one_plain_line(&error_chain(&error));
    assert_one_plain_line(&format!("{error:?}"));
    Ok(())
}


#[test]
fn a_base_rule_with_a_hostile_id_name_or_title_is_refused() -> TestResult {
    HOSTILE_FORMS.iter().try_for_each(|form| {
        assert_base_refused(&base_with("id: failed-login", &format!("id: \"{form}\"")))?;
        assert_base_refused(&base_with("name: failed_login", &format!("name: \"{form}\"")))?;
        assert_base_refused(&base_with("title: Failed login", &format!("title: \"{form}\"")))
    })
}


#[test]
fn a_hostile_base_id_that_passes_the_check_is_hashed_in_the_title_refusal() -> TestResult {
    let base = base_with("id: failed-login", "id: x MARKERHOSTILE").replace("title: Failed login", "title: \"\\u202e\"");
    assert_base_refused(&base)
}


#[test]
fn a_duplicate_base_id_is_shown_through_shown_id() -> TestResult {
    let one = base_with("id: failed-login", "id: x MARKERHOSTILE").replace("name: failed_login", "name: one");
    let two = base_with("id: failed-login", "id: x MARKERHOSTILE").replace("name: failed_login", "name: two");
    let error = ruleset(&[&one, &two]).err().ok_or("the rules loaded")?;
    assert_one_plain_line(&error.to_string());
    assert!(error.to_string().contains('#'), "{error}");
    Ok(())
}


#[test]
fn a_correlation_schema_error_never_shows_the_title_raw() -> TestResult {
    let broken = hostile_brute()
        .replace("title: Brute force", "title: Brute MARKERHOSTILE")
        .replace("timespan: 5m", "timespan: [1]");
    let error = ruleset(&[LOGIN, &broken]).err().ok_or("the rules loaded")?;
    assert_one_plain_line(&error_chain(&error));
    Ok(())
}


#[test]
fn a_parser_error_before_the_title_check_shows_the_title_through_shown_id() -> TestResult {
    let unsupported = base_with("title: Failed login", "title: Bad MARKERHOSTILE\nbogus: 1");
    assert_base_refused(&unsupported)?;
    let no_condition = base_with("title: Failed login", "title: Bad MARKERHOSTILE").replace("  condition: selection\n", "");
    assert_base_refused(&no_condition)
}
