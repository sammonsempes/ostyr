use crate::support::{TestResult, BASE_YAML, HUGE_SOFT};
use core_config::parse::parse_document;
use relay::error::SettingsError;
use relay::model::{RelaySettings, MAX_RELAY_NAME_BYTES};
use relay::settings::{check_allowlist, valid_relay_name, validate_reload, validate_settings};


const SAMPLING_YAML: &str = "spool_dir: /spool\nrelay_name: edge-1\n";


fn parse(yaml: &str) -> Result<RelaySettings, core_config::error::ConfigError> {
    parse_document(yaml, "relay.yaml")
}


fn with(extra: &str) -> String {
    format!("{BASE_YAML}{extra}")
}


#[test]
fn the_sampling_settings_parse_and_validate() -> TestResult {
    let settings = parse(&with(SAMPLING_YAML))?;
    validate_settings(&settings, HUGE_SOFT)?;
    assert_eq!(settings.spool_dir.as_deref(), Some(std::path::Path::new("/spool")));
    assert_eq!(settings.relay_name.as_deref(), Some("edge-1"));
    check_allowlist(with(SAMPLING_YAML).as_bytes(), "relay.yaml")?;
    Ok(())
}


#[test]
fn the_allowlist_admits_a_slash_and_still_refuses_a_comment_mark() -> TestResult {
    assert!(check_allowlist(b"path: /a/b\n", "relay.yaml").is_ok());
    assert!(check_allowlist(b"path: /a/b # c\n", "relay.yaml").is_err());
    Ok(())
}


#[test]
fn the_sampling_settings_refuse_bad_values() -> TestResult {
    let cases = [
        ("spool_dir: relative\nrelay_name: edge\n", "absolute"),
        ("spool_dir: /a\nrelay_name: -edge\n", "relay_name"),
        ("spool_dir: /a\n", "go together"),
        ("relay_name: edge\n", "go together"),
    ];
    cases.iter().try_for_each(|(extra, word)| -> TestResult {
        let refused = validate_settings(&parse(&with(extra))?, HUGE_SOFT);
        assert!(refused.err().is_some_and(|error| error.to_string().contains(word)), "{extra}");
        Ok(())
    })?;
    let named = format!("{BASE_YAML}relay_name: {}\n", "a".repeat(MAX_RELAY_NAME_BYTES + 1));
    assert!(validate_settings(&parse(&named)?, HUGE_SOFT).is_err());
    Ok(())
}


#[test]
fn relay_names_follow_their_grammar() -> TestResult {
    assert!(valid_relay_name("a"));
    assert!(valid_relay_name("edge-1"));
    assert!(valid_relay_name(&"a".repeat(MAX_RELAY_NAME_BYTES)));
    assert!(!valid_relay_name(""));
    assert!(!valid_relay_name("-a"));
    assert!(!valid_relay_name("A"));
    assert!(!valid_relay_name("a_b"));
    assert!(!valid_relay_name("a.b"));
    assert!(!valid_relay_name(&"a".repeat(MAX_RELAY_NAME_BYTES + 1)));
    Ok(())
}


#[test]
fn each_sampling_setting_is_start_only() -> TestResult {
    let started = parse(&with(SAMPLING_YAML))?;
    validate_reload(&parse(&with(SAMPLING_YAML))?, &started, HUGE_SOFT)?;
    let changed = ["spool_dir: /other\nrelay_name: edge-1\n", "spool_dir: /spool\nrelay_name: edge-2\n", ""];
    changed.iter().try_for_each(|extra| -> TestResult {
        let refused = validate_reload(&parse(&with(extra))?, &started, HUGE_SOFT);
        assert!(matches!(refused, Err(SettingsError::StartOnlyChanged)), "{extra}");
        Ok(())
    })
}
