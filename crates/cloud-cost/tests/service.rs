#![cfg(unix)]


#[path = "common/logging.rs"]
mod logging;
#[path = "common/rig.rs"]
mod rig_support;
#[path = "common/types.rs"]
mod types;


use cloud_cost::serve::boxed_reload_audit;
use cloud_cost::service::{
    digest_of, live_state, load_service, open_live, read_live, setting_error, start_only_changed, validate_service, ServiceSettings,
    MAX_INTERVAL_SECONDS, MIN_INTERVAL_SECONDS, STATE_DIGEST_CHARS,
};
use core_audit::log::open_file_log;
use core_config::reload::{current_config, reload, ReloadOutcome};
use logging::captured;
use rig_support::{at, clickhouse_text, put, rig, service_text, settings_of, source_text, sources_text, Rig, BUDGET, SOURCE_ID, TENANT};
use std::error::Error;
use std::fs;
use std::sync::Arc;
use types::TestResult;


pub const OTHER_BUDGET: &str =
    "budgets:\n  - name: cloud\n    scope: all\n    monthly: 200\n    currency: USD\n    thresholds: [50]\n    daily_change: {factor: 2, min_amount: 0}\n";


const AUDITED_RELOADS: usize = 6;


const ENDPOINT: &str = "http://127.0.0.1:9";


const INTERVAL: u64 = 120;


const FOREIGN_ID: &str = "theirs";


fn fresh() -> Result<Rig, Box<dyn Error>> {
    rig(ENDPOINT, ENDPOINT, MIN_INTERVAL_SECONDS)
}


fn refusal_text(result: Result<impl std::fmt::Debug, core_config::error::ConfigError>) -> String {
    result.map_or_else(|error| error.to_string(), |value| format!("accepted {value:?}"))
}


#[test]
fn a_service_file_parses_and_its_bounds_are_checked() -> TestResult {
    logging::anchor();
    let rig = fresh()?;
    let loaded = load_service(&at(&rig, "service.yaml"))?;
    assert_eq!(loaded, settings_of(&rig, MIN_INTERVAL_SECONDS));
    let good = settings_of(&rig, MIN_INTERVAL_SECONDS);
    assert!(validate_service(&good).is_ok());
    let edits: Vec<(ServiceSettings, &str)> = vec![
        (
            ServiceSettings {
                pg_settings: "pg.yaml".into(),
                ..good.clone()
            },
            "pg_settings",
        ),
        (
            ServiceSettings {
                audit_file: "audit.log".into(),
                ..good.clone()
            },
            "audit_file",
        ),
        (
            ServiceSettings {
                sources_file: "s.yaml".into(),
                ..good.clone()
            },
            "sources_file",
        ),
        (
            ServiceSettings {
                budgets_file: "b.yaml".into(),
                ..good.clone()
            },
            "budgets_file",
        ),
        (
            ServiceSettings {
                clickhouse_settings: "c.yaml".into(),
                ..good.clone()
            },
            "clickhouse_settings",
        ),
        (
            ServiceSettings {
                tenant: "-bad".to_owned(),
                ..good.clone()
            },
            "tenant",
        ),
        (
            ServiceSettings {
                interval_seconds: MIN_INTERVAL_SECONDS - 1,
                ..good.clone()
            },
            "interval_seconds",
        ),
        (
            ServiceSettings {
                interval_seconds: MAX_INTERVAL_SECONDS + 1,
                ..good.clone()
            },
            "interval_seconds",
        ),
    ];
    edits.iter().try_for_each(|(settings, field)| match validate_service(settings) {
        Err(error) if error.to_string().contains(field) => Ok(()),
        other => Err(format!("{field}: {other:?}")),
    })?;
    let at_max = ServiceSettings {
        interval_seconds: MAX_INTERVAL_SECONDS,
        ..good
    };
    assert!(validate_service(&at_max).is_ok());
    put(&rig, "service.yaml", &format!("{}extra: 1\n", service_text(&at_max)))?;
    assert!(load_service(&at(&rig, "service.yaml")).is_err());
    put(
        &rig,
        "service.yaml",
        &service_text(&ServiceSettings {
            interval_seconds: 1,
            ..at_max
        }),
    )?;
    assert!(refusal_text(load_service(&at(&rig, "service.yaml"))).contains("interval_seconds"));
    Ok(())
}


#[test]
fn only_the_interval_is_live() -> TestResult {
    logging::anchor();
    let rig = fresh()?;
    let baseline = settings_of(&rig, MIN_INTERVAL_SECONDS);
    assert!(!start_only_changed(
        &baseline,
        &ServiceSettings {
            interval_seconds: INTERVAL,
            ..baseline.clone()
        }
    ));
    let changed = [
        ServiceSettings {
            tenant: "other".to_owned(),
            ..baseline.clone()
        },
        ServiceSettings {
            pg_settings: at(&rig, "other.yaml"),
            ..baseline.clone()
        },
        ServiceSettings {
            audit_file: at(&rig, "other.log"),
            ..baseline.clone()
        },
        ServiceSettings {
            sources_file: at(&rig, "other.yaml"),
            ..baseline.clone()
        },
        ServiceSettings {
            budgets_file: at(&rig, "other.yaml"),
            ..baseline.clone()
        },
        ServiceSettings {
            clickhouse_settings: at(&rig, "other.yaml"),
            ..baseline.clone()
        },
    ];
    assert!(changed.iter().all(|current| start_only_changed(&baseline, current)));
    Ok(())
}


#[test]
fn a_snapshot_holds_the_three_files_and_sets_foreign_sources_aside() -> TestResult {
    logging::anchor();
    let rig = fresh()?;
    let settings = settings_of(&rig, MIN_INTERVAL_SECONDS);
    let live = read_live(&settings)?;
    assert_eq!((live.fetch.sources.len(), live.foreign.len(), live.budgets.budgets.len()), (1, 0, 1));
    assert_eq!(live.load.tenant, TENANT);
    let two = [source_text(ENDPOINT, SOURCE_ID, TENANT), source_text(ENDPOINT, FOREIGN_ID, "globex")];
    put(&rig, "sources.yaml", &sources_text(&rig, &two, "secrets"))?;
    let mixed = read_live(&settings)?;
    assert_eq!(
        mixed.fetch.sources.iter().map(|source| source.id.as_str()).collect::<Vec<_>>(),
        vec![SOURCE_ID]
    );
    assert_eq!(mixed.foreign, vec![FOREIGN_ID.to_owned()]);
    Ok(())
}


#[test]
fn every_invalid_file_refuses_the_snapshot_by_its_own_name() -> TestResult {
    logging::anchor();
    let rig = fresh()?;
    let settings = settings_of(&rig, MIN_INTERVAL_SECONDS);
    put(&rig, "sources.yaml", "secrets_dir: relative\nsources: []\n")?;
    assert!(refusal_text(read_live(&settings)).contains("sources_file"));
    put(&rig, "sources.yaml", "not: [valid")?;
    assert!(read_live(&settings).is_err());
    put(
        &rig,
        "sources.yaml",
        &sources_text(&rig, &[source_text(ENDPOINT, SOURCE_ID, TENANT)], "secrets"),
    )?;
    put(&rig, "budgets.yaml", &format!("{BUDGET}{}", BUDGET.replace("budgets:\n", "")))?;
    assert!(refusal_text(read_live(&settings)).contains("budgets_file"));
    fs::remove_file(at(&rig, "budgets.yaml"))?;
    assert!(read_live(&settings).is_err());
    put(&rig, "budgets.yaml", BUDGET)?;
    put(&rig, "clickhouse.yaml", &clickhouse_text(&rig, "ftp://nowhere", TENANT))?;
    assert!(refusal_text(read_live(&settings)).contains("clickhouse_settings"));
    fs::remove_file(at(&rig, "clickhouse.yaml"))?;
    assert!(read_live(&settings).is_err());
    put(&rig, "clickhouse.yaml", &clickhouse_text(&rig, ENDPOINT, "globex"))?;
    assert!(refusal_text(read_live(&settings)).contains("the tenant must equal"));
    Ok(())
}


#[test]
fn the_state_changes_with_every_live_content_and_names_no_path() -> TestResult {
    logging::anchor();
    let rig = fresh()?;
    let settings = settings_of(&rig, MIN_INTERVAL_SECONDS);
    let base = live_state(&read_live(&settings)?);
    put(&rig, "budgets.yaml", OTHER_BUDGET)?;
    let edited = live_state(&read_live(&settings)?);
    assert_ne!(base.get("budgets_digest"), edited.get("budgets_digest"));
    assert_eq!(base.get("budgets"), edited.get("budgets"));
    let wider = source_text(ENDPOINT, "second", TENANT);
    put(
        &rig,
        "sources.yaml",
        &sources_text(&rig, &[source_text(ENDPOINT, SOURCE_ID, TENANT), wider], "secrets"),
    )?;
    let more = live_state(&read_live(&settings)?);
    assert_eq!(more.get("sources").map(String::as_str), Some("2"));
    assert_ne!(edited.get("sources_digest"), more.get("sources_digest"));
    put(
        &rig,
        "clickhouse.yaml",
        &clickhouse_text(&rig, ENDPOINT, TENANT).replace("table: cloud_cost_daily", "table: other"),
    )?;
    let changed = live_state(&read_live(&settings)?);
    assert_ne!(more.get("clickhouse_digest"), changed.get("clickhouse_digest"));
    let rendered = format!("{changed:?}");
    assert!(!rendered.contains(rig.dir.path().to_string_lossy().as_ref()));
    assert_eq!(digest_of(&"x").len(), STATE_DIGEST_CHARS);
    assert_ne!(digest_of(&"x"), digest_of(&"y"));
    assert!(setting_error("f", "r").to_string().contains("settings.f"));
    Ok(())
}


#[test]
fn the_engine_applies_live_edits_and_refuses_start_only_ones_with_an_audit() -> TestResult {
    logging::anchor();
    let rig = fresh()?;
    let settings = settings_of(&rig, MIN_INTERVAL_SECONDS);
    let service = at(&rig, "service.yaml");
    let log = Arc::new(open_file_log(&settings.audit_file)?);
    let opened = open_live(&service, settings.clone(), boxed_reload_audit(&log));
    let engine = opened?;
    assert!(matches!(reload(&engine), ReloadOutcome::Unchanged));
    put(&rig, "budgets.yaml", OTHER_BUDGET)?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    let monthly = current_config(&engine).budgets.budgets.first().map(|budget| budget.monthly.to_string());
    assert_eq!(monthly.as_deref(), Some("200"));
    put(
        &rig,
        "service.yaml",
        &service_text(&ServiceSettings {
            interval_seconds: INTERVAL,
            ..settings.clone()
        }),
    )?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    assert_eq!(current_config(&engine).settings.interval_seconds, INTERVAL);
    put(
        &rig,
        "service.yaml",
        &service_text(&ServiceSettings {
            tenant: "globex".to_owned(),
            ..settings.clone()
        }),
    )?;
    let refused = reload(&engine);
    assert!(matches!(&refused, ReloadOutcome::Refused { reason } if reason.contains("start-only")));
    put(
        &rig,
        "service.yaml",
        &service_text(&ServiceSettings {
            interval_seconds: INTERVAL,
            ..settings.clone()
        }),
    )?;
    fs::create_dir(at(&rig, "elsewhere"))?;
    put(
        &rig,
        "sources.yaml",
        &sources_text(&rig, &[source_text(ENDPOINT, SOURCE_ID, TENANT)], "elsewhere"),
    )?;
    let moved = reload(&engine);
    assert!(matches!(&moved, ReloadOutcome::Refused { reason } if reason.contains("secrets_dir")));
    put(
        &rig,
        "sources.yaml",
        &sources_text(
            &rig,
            &[source_text(ENDPOINT, SOURCE_ID, TENANT), source_text(ENDPOINT, FOREIGN_ID, "globex")],
            "secrets",
        ),
    )?;
    let (applied, warned) = captured(|| reload(&engine));
    assert!(matches!(applied, ReloadOutcome::Applied { .. }));
    assert!(warned.contains("foreign_sources") && warned.contains(FOREIGN_ID));
    put(&rig, "clickhouse.yaml", &clickhouse_text(&rig, ENDPOINT, "globex"))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { .. }));
    let audit = fs::read_to_string(&settings.audit_file)?;
    assert_eq!(audit.matches("config.reload").count(), AUDITED_RELOADS);
    assert!(audit.contains("denied") && audit.contains("applied"));
    Ok(())
}


#[test]
fn a_first_load_that_differs_from_the_start_read_is_refused() -> TestResult {
    logging::anchor();
    let rig = fresh()?;
    let settings = settings_of(&rig, MIN_INTERVAL_SECONDS);
    let log = Arc::new(open_file_log(&settings.audit_file)?);
    let baseline = ServiceSettings {
        tenant: "other".to_owned(),
        ..settings
    };
    let refused = open_live(&at(&rig, "service.yaml"), baseline, boxed_reload_audit(&log));
    assert!(refused.is_err());
    let missing = open_live(
        &at(&rig, "absent.yaml"),
        settings_of(&rig, MIN_INTERVAL_SECONDS),
        boxed_reload_audit(&log),
    );
    assert!(missing.is_err());
    Ok(())
}
