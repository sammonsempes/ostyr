use agent_enrol::service_settings::{
    load_service_settings, open_service_engine, parse_service_settings, service_state, validate_service_settings, ServiceSettings,
};
use core_audit::log::{append_declared, open_file_log};
use core_config::reload::{reload, ReloadOutcome, RELOAD_DECLARED_KEYS};
use core_config::types::SharedAuditFn;
use std::error::Error;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use tempfile::tempdir;


const GOOD: &str =
    "pg_settings: /etc/e/pg.yaml\nca_file: /etc/e/platform.pem\ndevice_ca_file: /etc/e/ca.pem\ndevice_ca_key_file: /etc/e/ca.key\nvalidity_days: 365\nclaim_seconds: 60\n";


const MAX_BYTES: usize = 16_384;


const SETTING_COUNT: usize = 6;


const DAYS: u32 = 365;


const CLAIM: u64 = 60;


fn parsed(text: &str) -> Result<ServiceSettings, String> {
    parse_service_settings(text, "enrol.yaml").map_err(|error| error.to_string())
}


fn refusal_of(reload_outcome: ReloadOutcome) -> String {
    match reload_outcome {
        ReloadOutcome::Refused { reason } => reason,
        other => format!("not refused: {other:?}"),
    }
}


#[test]
fn the_shipped_shape_parses() -> Result<(), Box<dyn Error>> {
    let settings = parsed(GOOD)?;
    assert_eq!(settings.validity_days, DAYS);
    assert_eq!(settings.claim_seconds, CLAIM);
    assert_eq!(settings.device_ca_key_file, PathBuf::from("/etc/e/ca.key"));
    Ok(())
}


#[test]
fn each_bound_is_enforced_at_both_ends() -> Result<(), Box<dyn Error>> {
    [
        ("validity_days: 365", "validity_days: 826", "1 to 825"),
        ("validity_days: 365", "validity_days: 0", "1 to 825"),
        ("claim_seconds: 60", "claim_seconds: 9", "10 to 300"),
        ("claim_seconds: 60", "claim_seconds: 301", "10 to 300"),
        ("/etc/e/ca.key", "relative/ca.key", "clean absolute paths"),
        ("/etc/e/platform.pem", "relative/p.pem", "clean absolute paths"),
        ("/etc/e/ca.pem", "/etc/e/../ca.pem", "clean absolute paths"),
        ("/etc/e/pg.yaml", "/etc/e/pg.yaml/", "clean absolute paths"),
    ]
    .iter()
    .try_for_each(|(from, to, reason)| -> Result<(), Box<dyn Error>> {
        let error = parsed(&GOOD.replace(from, to)).err().ok_or("accepted")?;
        assert!(error.contains(reason), "{error}");
        Ok(())
    })?;
    [
        ("validity_days: 365", "validity_days: 825"),
        ("validity_days: 365", "validity_days: 1"),
        ("claim_seconds: 60", "claim_seconds: 10"),
        ("claim_seconds: 60", "claim_seconds: 300"),
    ]
    .iter()
    .try_for_each(|(from, to)| -> Result<(), Box<dyn Error>> {
        parsed(&GOOD.replace(from, to))?;
        Ok(())
    })
}


#[test]
fn hostile_syntax_and_unknown_keys_are_refused() -> Result<(), Box<dyn Error>> {
    [
        format!("{GOOD}extra: 1\n"),
        format!("{GOOD}k: !!str x\n"),
        format!("{GOOD}k: &a x\n"),
        GOOD.replace("365", "\"3\\x36\""),
        format!("{GOOD}k: |\n  x\n"),
        GOOD.replace("365\n", "365\r"),
    ]
    .iter()
    .for_each(|text| assert!(parsed(text).is_err(), "{text}"));
    Ok(())
}


#[test]
fn the_file_is_read_once_through_the_capped_regular_open() -> Result<(), Box<dyn Error>> {
    let dir = tempdir()?;
    let file = dir.path().join("enrol.yaml");
    fs::write(&file, GOOD)?;
    assert_eq!(load_service_settings(&file)?.validity_days, DAYS);
    fs::write(&file, format!("{GOOD}{}", "a".repeat(MAX_BYTES)))?;
    assert!(load_service_settings(&file).is_err());
    assert!(load_service_settings(dir.path()).is_err());
    let settings = parsed(GOOD)?;
    validate_service_settings(&settings, "x")?;
    assert_eq!(service_state(&settings).len(), SETTING_COUNT);
    Ok(())
}


#[test]
fn a_reload_applies_the_live_keys_and_refuses_each_start_only_key() -> Result<(), Box<dyn Error>> {
    let dir = tempdir()?;
    let file = dir.path().join("enrol.yaml");
    fs::write(&file, GOOD)?;
    let log = Arc::new(open_file_log(&dir.path().join("audit.log"))?);
    let audit: Box<SharedAuditFn> = Box::new(move |entry| append_declared(&log, entry, &RELOAD_DECLARED_KEYS));
    let engine = open_service_engine(file.clone(), load_service_settings(&file)?, audit)?;
    assert_eq!(reload(&engine), ReloadOutcome::Unchanged);
    fs::write(&file, GOOD.replace("claim_seconds: 60", "claim_seconds: 61"))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    ["/etc/e/pg.yaml", "/etc/e/platform.pem", "/etc/e/ca.pem", "/etc/e/ca.key"]
        .iter()
        .try_for_each(|path| -> Result<(), Box<dyn Error>> {
            fs::write(&file, GOOD.replace(path, "/etc/other/x"))?;
            let reason = refusal_of(reload(&engine));
            assert!(reason.contains("read at start only"), "{reason}");
            Ok(())
        })?;
    fs::write(&file, GOOD.replace("validity_days: 365", "validity_days: 826"))?;
    assert!(refusal_of(reload(&engine)).contains("1 to 825"));
    Ok(())
}
