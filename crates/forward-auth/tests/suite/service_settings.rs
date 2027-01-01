use crate::fixture::{service_text, world, LOGIN};
use crate::types::TestResult;
use core_audit::log::{append_declared, open_file_log};
use core_config::reload::{current_config, reload, RELOAD_DECLARED_KEYS};
use forward_auth::service_settings::{
    is_clean_path, is_login_url, key_files_of, load_service_settings, open_service_engine, parse_service_settings, service_state,
    validate_service_settings, ServiceSettings,
};
use std::error::Error;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;


const SIXTY: u64 = 60;


const HOUR: u64 = 3_600;


const TWO_MINUTES: u64 = 120;


const MAX_URL: usize = 512;


const ONE: &str =
    "rights_file: /etc/r.yaml\nlogin_url: https://auth.example.org/login\nsession_seconds: 60\ncurrent_key_id: cur\ncurrent_key_file: /etc/k1\n";


fn refusal(text: &str) -> Result<String, Box<dyn Error>> {
    Ok(parse_service_settings(text, "service.yaml")
        .err()
        .ok_or("the file was accepted")?
        .to_string())
}


#[test]
fn a_good_file_parses_with_or_without_a_previous_key() -> TestResult {
    let settings = parse_service_settings(ONE, "service.yaml")?;
    assert_eq!(settings.session_seconds, SIXTY);
    assert!(key_files_of(&settings).previous.is_none());
    let with_previous = format!("{ONE}previous_key_id: old\nprevious_key_file: /etc/k0\n");
    let both = parse_service_settings(&with_previous, "service.yaml")?;
    let files = key_files_of(&both);
    assert_eq!(
        files.previous.map(|key| (key.id, key.path)),
        Some(("old".to_owned(), PathBuf::from("/etc/k0")))
    );
    let state = service_state(&both);
    assert_eq!(state.get("previous_key_id").map(String::as_str), Some("old"));
    assert_eq!(service_state(&settings).get("previous_key_file").map(String::as_str), Some(""));
    Ok(())
}


#[test]
fn every_bad_field_is_refused_with_a_fixed_reason() -> TestResult {
    let cases = [
        (ONE.replace("/etc/r.yaml", "etc/r.yaml"), "clean absolute paths"),
        (ONE.replace("/etc/k1", "/etc/../k1"), "clean absolute paths"),
        (format!("{ONE}previous_key_id: old\n"), "go together"),
        (format!("{ONE}previous_key_file: /etc/k0\n"), "go together"),
        (ONE.replace("https://", "http://"), "login_url"),
        (ONE.replace("login\n", "login?x=1\n"), "login_url"),
        (ONE.replace("session_seconds: 60", "session_seconds: 0"), "session_seconds"),
        (ONE.replace("session_seconds: 60", "session_seconds: 86401"), "session_seconds"),
        (ONE.replace("cur\n", "Cur\n"), "key id"),
        (format!("{ONE}previous_key_id: BAD\nprevious_key_file: /etc/k0\n"), "key id"),
        (format!("{ONE}extra: 1\n"), "unknown field"),
    ];
    for (text, needle) in &cases {
        let reason = refusal(text).map_err(|error| format!("{error}: {text}"))?;
        assert!(reason.contains(needle), "{reason}");
    }
    Ok(())
}


#[test]
fn the_grammars_of_a_path_and_a_login_address() -> TestResult {
    assert!(is_clean_path(std::path::Path::new("/a/b")));
    assert!(!is_clean_path(std::path::Path::new("/a/b/")));
    assert!(!is_clean_path(std::path::Path::new("/a//b")));
    assert!(!is_clean_path(std::path::Path::new("/a b")));
    assert!(!is_clean_path(std::path::Path::new("/./b")));
    assert!(!is_clean_path(std::path::Path::new(&format!("/{}", "a".repeat(MAX_URL)))));
    assert!(is_login_url("https://a.example/login"));
    assert!(!is_login_url("https://"));
    assert!(!is_login_url("https://a.example/#x"));
    assert!(!is_login_url("https://a.example/ x"));
    assert!(!is_login_url(&format!("https://{}", "a".repeat(MAX_URL))));
    assert_eq!(LOGIN, "https://auth.example.org/login");
    Ok(())
}


#[test]
fn the_loader_reads_a_regular_file_and_refuses_a_missing_one() -> TestResult {
    let environment = world()?;
    assert_eq!(load_service_settings(&environment.service_file)?.session_seconds, HOUR);
    assert!(load_service_settings(&environment.dir.path().join("missing.yaml")).is_err());
    assert_eq!(service_text(environment.dir.path()), fs::read_to_string(&environment.service_file)?);
    Ok(())
}


fn engine_audit(dir: &std::path::Path) -> Result<Box<core_config::types::SharedAuditFn>, Box<dyn Error>> {
    let log = Arc::new(open_file_log(&dir.join("engine-audit.log"))?);
    Ok(Box::new(move |entry| append_declared(&log, entry, &RELOAD_DECLARED_KEYS)))
}


#[test]
fn a_reload_applies_a_live_change_and_refuses_a_changed_rights_file() -> TestResult {
    let environment = world()?;
    let baseline: ServiceSettings = load_service_settings(&environment.service_file)?;
    let engine = open_service_engine(environment.service_file.clone(), baseline, engine_audit(environment.dir.path())?)?;
    assert_eq!(current_config(&engine).session_seconds, HOUR);
    fs::write(&environment.service_file, service_text(environment.dir.path()).replace("3600", "120"))?;
    reload(&engine);
    assert_eq!(current_config(&engine).session_seconds, TWO_MINUTES);
    fs::write(
        &environment.service_file,
        service_text(environment.dir.path()).replace("rights.yaml", "other.yaml"),
    )?;
    reload(&engine);
    assert_eq!(current_config(&engine).session_seconds, TWO_MINUTES);
    assert!(current_config(&engine).rights_file.ends_with("rights.yaml"));
    let invalid = ServiceSettings {
        session_seconds: 0,
        ..(*current_config(&engine)).clone()
    };
    assert!(validate_service_settings(&invalid, "x").is_err());
    Ok(())
}


#[test]
fn the_login_files_go_together_and_are_clean_paths() -> TestResult {
    let all = format!("{ONE}oidc_file: /etc/o.yaml\noidc_secret_file: /etc/o.secret\nzitadel_file: /etc/z.yaml\noidc_ca_file: /etc/ca.pem\n");
    let settings = parse_service_settings(&all, "service.yaml")?;
    let state = service_state(&settings);
    assert_eq!(state.get("oidc_file").map(String::as_str), Some("/etc/o.yaml"));
    assert_eq!(state.get("oidc_ca_file").map(String::as_str), Some("/etc/ca.pem"));
    assert_eq!(
        service_state(&parse_service_settings(ONE, "service.yaml")?)
            .get("zitadel_file")
            .map(String::as_str),
        Some("")
    );
    for (text, needle) in [
        (format!("{ONE}oidc_file: /etc/o.yaml\n"), "go together"),
        (format!("{ONE}oidc_file: /etc/o.yaml\noidc_secret_file: /etc/o.secret\n"), "go together"),
        (format!("{ONE}oidc_ca_file: /etc/ca.pem\n"), "needs oidc_file"),
        (
            format!("{ONE}oidc_file: o.yaml\noidc_secret_file: /etc/o.secret\nzitadel_file: /etc/z.yaml\n"),
            "clean absolute paths",
        ),
    ] {
        let reason = refusal(&text)?;
        assert!(reason.contains(needle), "{reason}");
    }
    Ok(())
}
