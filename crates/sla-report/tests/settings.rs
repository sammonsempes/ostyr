mod common;


use common::types::TestResult;
use core_audit::log::open_file_log;
use core_config::error::ConfigError;
use core_config::reload::{current_config, reload, ReloadOutcome};
use metric_alerts::serve::boxed_reload_audit;
use sla_report::error::ScheduleError;
use sla_report::settings::{
    load_settings, open_reports, open_service_settings_from, reload_context, reports_error, reports_loader, reports_state, settings_state,
    start_only_changed, validate_settings, ServiceSettings, MODULE,
};
use sla_report::store::{DEFAULT_MAX_REPORTS, MAX_REPORTS_LIMIT};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use tempfile::tempdir;


const DRIVE_ROOT: &str = "C:";


fn rooted(unix_path: &str) -> PathBuf {
    match cfg!(windows) {
        true => PathBuf::from(format!("{DRIVE_ROOT}{}", unix_path.replace('/', "\\"))),
        false => PathBuf::from(unix_path),
    }
}


const ROUND: u64 = 60;


const FIELD_COUNT: usize = 11;


const GAP: i64 = 120;


const OTHER_ROUND: u64 = 90;


const TOO_SHORT: u64 = 59;


const TOO_LONG: u64 = 3601;


const GAP_TOO_LONG: i64 = 86_401;


const REPORTS: &str = "reports:\n  - id: weekly-web\n    tenant: acme\n    title: Weekly\n    services: [web]\n    cadence: weekly\n    utc_offset_minutes: 0\n    objective_ppm: 999000\n    formats: [csv]\n";


const MAX_REPORTS: u64 = 50;


fn settings() -> ServiceSettings {
    ServiceSettings {
        fetch_settings: rooted("/etc/sla/fetch.yaml"),
        reports_file: rooted("/etc/sla/reports.yaml"),
        output_dir: rooted("/var/sla/out"),
        state_file: rooted("/var/sla/state.yaml"),
        audit_file: rooted("/var/sla/audit.log"),
        pg_settings: rooted("/etc/sla/pg.yaml"),
        tenant: "acme".to_owned(),
        round_seconds: ROUND,
        max_gap_seconds: GAP,
        max_reports: MAX_REPORTS,
        heartbeat_file: None,
    }
}


fn text_of(settings: &ServiceSettings) -> String {
    format!(
        "fetch_settings: {}\nreports_file: {}\noutput_dir: {}\nstate_file: {}\naudit_file: {}\npg_settings: {}\ntenant: {}\nround_seconds: {}\nmax_gap_seconds: {}\nmax_reports: {}\n",
        settings.fetch_settings.display(),
        settings.reports_file.display(),
        settings.output_dir.display(),
        settings.state_file.display(),
        settings.audit_file.display(),
        settings.pg_settings.display(),
        settings.tenant,
        settings.round_seconds,
        settings.max_gap_seconds,
        settings.max_reports
    )
}


#[test]
fn a_valid_file_loads() -> TestResult {
    let directory = tempdir()?;
    let file = directory.path().join("service.yaml");
    fs::write(&file, text_of(&settings()))?;
    assert_eq!(load_settings(&file)?, settings());
    Ok(())
}


#[test]
fn max_reports_defaults_to_the_store_default() -> TestResult {
    let directory = tempdir()?;
    let file = directory.path().join("service.yaml");
    let text = text_of(&settings()).replace(&format!("max_reports: {MAX_REPORTS}\n"), "");
    fs::write(&file, text)?;
    assert_eq!(load_settings(&file)?.max_reports, DEFAULT_MAX_REPORTS);
    Ok(())
}


#[test]
fn an_unknown_field_is_refused() -> TestResult {
    let directory = tempdir()?;
    let file = directory.path().join("service.yaml");
    fs::write(&file, format!("{}extra: 1\n", text_of(&settings())))?;
    assert!(load_settings(&file).is_err());
    Ok(())
}


#[test]
fn every_bound_is_checked() -> TestResult {
    let short = ServiceSettings {
        round_seconds: TOO_SHORT,
        ..settings()
    };
    let long = ServiceSettings {
        round_seconds: TOO_LONG,
        ..settings()
    };
    let no_gap = ServiceSettings {
        max_gap_seconds: 0,
        ..settings()
    };
    let negative_gap = ServiceSettings {
        max_gap_seconds: -GAP,
        ..settings()
    };
    let long_gap = ServiceSettings {
        max_gap_seconds: GAP_TOO_LONG,
        ..settings()
    };
    let no_reports = ServiceSettings {
        max_reports: 0,
        ..settings()
    };
    let many_reports = ServiceSettings {
        max_reports: MAX_REPORTS_LIMIT + 1,
        ..settings()
    };
    assert!(validate_settings(&settings()).is_ok());
    [short, long, no_gap, negative_gap, long_gap, no_reports, many_reports]
        .iter()
        .for_each(|bad| assert!(validate_settings(bad).is_err()));
    Ok(())
}


#[test]
fn every_path_must_be_absolute() -> TestResult {
    let relative = PathBuf::from("relative");
    let bad = [
        ServiceSettings {
            reports_file: relative.clone(),
            ..settings()
        },
        ServiceSettings {
            output_dir: relative.clone(),
            ..settings()
        },
        ServiceSettings {
            state_file: relative.clone(),
            ..settings()
        },
        ServiceSettings {
            audit_file: relative.clone(),
            ..settings()
        },
        ServiceSettings {
            pg_settings: relative,
            ..settings()
        },
    ];
    bad.iter().for_each(|candidate| {
        let reason = validate_settings(candidate).map_err(|error| error.to_string());
        assert!(reason.is_err_and(|text| text.contains("absolute")));
    });
    Ok(())
}


#[test]
fn only_the_live_values_may_change() -> TestResult {
    let live = ServiceSettings {
        fetch_settings: rooted("/etc/sla/other.yaml"),
        round_seconds: OTHER_ROUND,
        max_gap_seconds: GAP + 1,
        max_reports: MAX_REPORTS + 1,
        ..settings()
    };
    assert!(!start_only_changed(&settings(), &live));
    let start_only = [
        ServiceSettings {
            reports_file: rooted("/other"),
            ..settings()
        },
        ServiceSettings {
            output_dir: rooted("/other"),
            ..settings()
        },
        ServiceSettings {
            state_file: rooted("/other"),
            ..settings()
        },
        ServiceSettings {
            audit_file: rooted("/other"),
            ..settings()
        },
        ServiceSettings {
            pg_settings: rooted("/other"),
            ..settings()
        },
        ServiceSettings {
            tenant: "other".to_owned(),
            ..settings()
        },
    ];
    start_only.iter().for_each(|changed| assert!(start_only_changed(&settings(), changed)));
    Ok(())
}


#[test]
fn the_state_lists_every_field() -> TestResult {
    let state = settings_state(&settings());
    assert_eq!(state.len(), FIELD_COUNT);
    assert_eq!(state.get("tenant").map(String::as_str), Some("acme"));
    assert_eq!(state.get("round_seconds").map(String::as_str), Some("60"));
    assert_eq!(state.get("max_gap_seconds").map(String::as_str), Some("120"));
    assert_eq!(state.get("max_reports").map(String::as_str), Some("50"));
    assert_eq!(state.get("pg_settings"), Some(&rooted("/etc/sla/pg.yaml").display().to_string()));
    Ok(())
}


#[test]
fn the_reload_context_names_the_module_and_the_audit_tenant() -> TestResult {
    let context = reload_context(&rooted("/etc/sla/service.yaml"), "settings");
    assert_eq!(context.module, MODULE);
    assert_eq!(context.actor_id, MODULE);
    assert_eq!(context.tenant, core_audit::tenant::AUDIT_TENANT);
    assert_eq!(context.target, rooted("/etc/sla/service.yaml").display().to_string());
    assert_eq!(context.request_id, "settings");
    Ok(())
}


#[test]
fn a_reload_applies_live_values_and_refuses_start_only_changes() -> TestResult {
    let directory = tempdir()?;
    let file = directory.path().join("service.yaml");
    let audit = Arc::new(open_file_log(&directory.path().join("audit.log"))?);
    fs::write(&file, text_of(&settings()))?;
    let engine = open_service_settings_from(&file, load_settings(&file)?, boxed_reload_audit(&audit))?;
    let live = ServiceSettings {
        round_seconds: OTHER_ROUND,
        ..settings()
    };
    fs::write(&file, text_of(&live))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    assert_eq!(current_config(&engine).round_seconds, OTHER_ROUND);
    let moved = ServiceSettings {
        tenant: "other".to_owned(),
        ..live
    };
    fs::write(&file, text_of(&moved))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { .. }));
    assert_eq!(current_config(&engine).tenant, "acme");
    Ok(())
}


#[test]
fn the_heartbeat_file_is_start_only_and_listed_in_the_state() -> TestResult {
    let moved = ServiceSettings {
        heartbeat_file: Some(rooted("/run/sla/beat")),
        ..settings()
    };
    assert!(start_only_changed(&settings(), &moved));
    assert_eq!(
        settings_state(&moved).get("heartbeat_file"),
        Some(&rooted("/run/sla/beat").display().to_string())
    );
    assert_eq!(settings_state(&settings()).get("heartbeat_file"), Some(&String::new()));
    Ok(())
}


#[test]
fn a_report_file_error_keeps_its_config_cause_or_names_the_file() -> TestResult {
    let file = rooted("/etc/sla/reports.yaml");
    let config = ConfigError::WatchedFile {
        file: "inner".to_owned(),
        reason: "why".to_owned(),
    };
    assert!(matches!(reports_error(&file, ScheduleError::Config(config)), ConfigError::WatchedFile { file: inner, .. } if inner == "inner"));
    let named = reports_error(&file, ScheduleError::OutOfRange);
    assert!(
        matches!(named, ConfigError::WatchedFile { file: named_file, .. } if named_file == rooted("/etc/sla/reports.yaml").display().to_string())
    );
    Ok(())
}


#[test]
fn the_report_loader_and_state_follow_the_file() -> TestResult {
    let directory = tempdir()?;
    let file = directory.path().join("reports.yaml");
    fs::write(&file, REPORTS)?;
    let loaded = reports_loader(file.clone())()?;
    let state = reports_state(&loaded);
    assert_eq!(state.keys().collect::<Vec<_>>(), ["report.weekly-web"]);
    fs::write(&file, "reports: nope\n")?;
    assert!(reports_loader(file)().is_err());
    Ok(())
}


#[test]
fn the_report_engine_keeps_the_old_definitions_when_the_new_file_is_invalid() -> TestResult {
    let directory = tempdir()?;
    let file = directory.path().join("reports.yaml");
    let audit = Arc::new(open_file_log(&directory.path().join("audit.log"))?);
    fs::write(&file, REPORTS)?;
    let engine = open_reports(&file, boxed_reload_audit(&audit))?;
    fs::write(&file, "reports: nope\n")?;
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { .. }));
    assert_eq!(current_config(&engine).reports.len(), 1);
    fs::write(&file, REPORTS.replace("weekly-web", "weekly-api"))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    assert_eq!(
        current_config(&engine)
            .reports
            .iter()
            .map(|report| report.id.as_str())
            .collect::<Vec<_>>(),
        ["weekly-api"]
    );
    Ok(())
}
