use crate::engine;
use crate::types;
use agent_windows::settings::{
    mount_letters, parse_settings, settings_state, validate_mounts, validate_settings, MetricsSettings, OpenError, Settings, SettingsError,
    MAX_METRICS_INTERVAL_SECONDS, MAX_MOUNTS, MIN_METRICS_INTERVAL_SECONDS,
};
use agent_windows::types::SharedObserved;
use core_config::reload::{current_config, reload, ReloadOutcome};
use std::fs;
use std::sync::atomic::AtomicUsize;
use std::sync::Arc;
use types::TestResult;


const MINUTE: u64 = 60;


const HALF_MINUTE: u64 = 30;


const MINUTE_AND_HALF: u64 = 90;


const THIRD: usize = 2;


fn metrics(enabled: bool, interval: u64, mounts: &[&str]) -> Settings {
    Settings {
        metrics: MetricsSettings {
            enabled,
            interval_seconds: interval,
            mounts: mounts.iter().map(|mount| (*mount).to_owned()).collect(),
        },
        ..Settings::default()
    }
}


fn letters(count: usize) -> Vec<String> {
    ('a'..='z').cycle().take(count).map(String::from).collect()
}


#[test]
fn the_default_is_on_with_drive_c_every_minute() -> TestResult {
    let defaults = MetricsSettings::default();
    assert!(defaults.enabled);
    assert_eq!(defaults.interval_seconds, MINUTE);
    assert_eq!(defaults.mounts, vec!["c".to_owned()]);
    assert!(validate_settings(&Settings::default()).is_ok());
    Ok(())
}


#[test]
fn a_section_parses_and_unknown_keys_are_refused() -> TestResult {
    let parsed = parse_settings("metrics:\n  enabled: false\n  interval_seconds: 30\n  mounts: [c, D]\n", "settings.yaml")?;
    assert_eq!(parsed.metrics.interval_seconds, HALF_MINUTE);
    assert!(!parsed.metrics.enabled);
    assert_eq!(mount_letters(&parsed.metrics), vec!['c', 'd']);
    assert!(parse_settings("metrics:\n  path: c\n", "settings.yaml").is_err());
    Ok(())
}


#[test]
fn the_interval_is_bounded_at_both_ends() -> TestResult {
    for (value, ok) in [
        (MIN_METRICS_INTERVAL_SECONDS - 1, false),
        (MIN_METRICS_INTERVAL_SECONDS, true),
        (MAX_METRICS_INTERVAL_SECONDS, true),
        (MAX_METRICS_INTERVAL_SECONDS + 1, false),
    ] {
        assert_eq!(validate_settings(&metrics(true, value, &["c"])).is_ok(), ok, "{value}");
    }
    assert!(matches!(
        validate_settings(&metrics(true, 0, &["c"])),
        Err(SettingsError::Range {
            field: "metrics.interval_seconds"
        })
    ));
    Ok(())
}


#[test]
fn a_mount_is_one_ascii_letter_and_nothing_else() -> TestResult {
    for bad in ["", "cd", "c:", r"c:\", "1", "é", " c", "/", r"\\server\share", "c\n"] {
        assert!(
            matches!(validate_mounts(&[bad.to_owned()]), Err(SettingsError::BadMount { index: 0 })),
            "{bad:?}"
        );
    }
    assert!(matches!(
        validate_mounts(&["c".to_owned(), "x:".to_owned()]),
        Err(SettingsError::BadMount { index: 1 })
    ));
    Ok(())
}


#[test]
fn a_drive_listed_twice_is_refused_whatever_its_case() -> TestResult {
    assert!(matches!(
        validate_mounts(&["c".to_owned(), "d".to_owned(), "C".to_owned()]),
        Err(SettingsError::DuplicateMount { index: THIRD })
    ));
    assert!(validate_mounts(&["c".to_owned(), "d".to_owned()]).is_ok());
    Ok(())
}


#[test]
fn the_count_is_capped() -> TestResult {
    assert!(validate_mounts(&letters(MAX_MOUNTS)).is_ok());
    assert!(matches!(
        validate_mounts(&letters(MAX_MOUNTS + 1)),
        Err(SettingsError::Range { field: "metrics.mounts" })
    ));
    Ok(())
}


#[test]
fn the_state_carries_the_section_so_a_toggle_is_an_audited_reload() -> TestResult {
    let on = settings_state(&metrics(true, MINUTE, &["c"]));
    let off = settings_state(&metrics(false, MINUTE, &["c"]));
    let slower = settings_state(&metrics(true, MINUTE_AND_HALF, &["c"]));
    let wider = settings_state(&metrics(true, MINUTE, &["c", "d"]));
    assert_ne!(on, off);
    assert_ne!(on, slower);
    assert_ne!(on, wider);
    assert_eq!(on.get("metrics_mounts").map(String::as_str), Some("c"));
    assert_eq!(wider.get("metrics_mounts").map(String::as_str), Some("cd"));
    Ok(())
}


#[test]
fn a_live_toggle_is_applied_and_a_bad_drive_keeps_the_old_settings() -> TestResult {
    let directory = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let path = directory.path().join("settings.yaml");
    fs::write(&path, "audit_file: audit\n")?;
    let denied = Arc::new(AtomicUsize::new(0));
    let engine = engine::open_at(&path, Arc::clone(&denied), SharedObserved::default())?;
    assert!(current_config(&engine).metrics.enabled);
    fs::write(&path, "audit_file: audit\nmetrics:\n  enabled: false\n")?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    assert!(!current_config(&engine).metrics.enabled);
    fs::write(&path, "audit_file: audit\nmetrics:\n  mounts: [c, c]\n")?;
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { .. }));
    assert!(!current_config(&engine).metrics.enabled);
    fs::write(&path, "audit_file: audit\nmetrics:\n  interval_seconds: 0x10\n")?;
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { .. }));
    fs::write(&path, "audit_file: audit\nmetrics:\n  mounts: [1]\n")?;
    assert!(matches!(
        engine::open_at(&path, denied, SharedObserved::default()),
        Err(OpenError::Invalid(SettingsError::BadMount { index: 0 }))
    ));
    Ok(())
}
