use crate::fixture::{body_json, call, config_in, login, module_text, seed_accounts, semaphores_of, ANALYST, PG_TEXT, READER};
use crate::types::TestResult;
use axum::body::Body;
use axum::http::StatusCode;
use core_api::routes::build_router;
use core_api::server::new_listener;
use core_api::state::build_state_from_files;
use core_api::types::SharedState;
use core_config::reload::{reload, ReloadContext, ReloadOutcome};
use core_config::types::SettingsMap;
use oncall::silence_file::{open_live_silences, snapshot_of};
use platform::merge::{module_parts, silences_file_of, start_only_keys, Runtimes, ACTOR, SETTING_SILENCES_FILE};
use platform::model::Module;
use serde_json::json;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tempfile::tempdir;


const SECONDS_PER_DAY: u64 = 86_400;


const SECONDS_PER_HOUR: u64 = 3_600;


const SECONDS_PER_MINUTE: u64 = 60;


const HOURS_PER_DAY: u64 = 24;


const EPOCH_TO_CIVIL_SHIFT: u64 = 719_468;


const DAYS_PER_ERA: u64 = 146_097;


const DAYS_PER_FOUR_YEARS: u64 = 1_460;


const DAYS_PER_CENTURY: u64 = 36_524;


const DAYS_PER_ERA_LESS_ONE: u64 = 146_096;


const DAYS_PER_YEAR: u64 = 365;


const YEARS_PER_ERA: u64 = 400;


const LEAP_CYCLE_YEARS: u64 = 4;


const CENTURY_YEARS: u64 = 100;


const MONTH_STEPS: u64 = 153;


const MONTH_STEP_BIAS: u64 = 2;


const MONTH_STEP_SCALE: u64 = 5;


const MARCH_BASED_YEAR_END: u64 = 10;


const MARCH: u64 = 3;


const JANUARY_BASED_SHIFT: u64 = 9;


const LAST_MARCH_BASED_MONTH_OF_YEAR: u64 = 2;


fn rfc3339_at(seconds: u64) -> String {
    let days = seconds / SECONDS_PER_DAY;
    let shifted = days + EPOCH_TO_CIVIL_SHIFT;
    let era = shifted / DAYS_PER_ERA;
    let day_of_era = shifted % DAYS_PER_ERA;
    let year_of_era =
        (day_of_era - day_of_era / DAYS_PER_FOUR_YEARS + day_of_era / DAYS_PER_CENTURY - day_of_era / DAYS_PER_ERA_LESS_ONE) / DAYS_PER_YEAR;
    let day_of_year = day_of_era - (DAYS_PER_YEAR * year_of_era + year_of_era / LEAP_CYCLE_YEARS - year_of_era / CENTURY_YEARS);
    let month_index = (MONTH_STEP_SCALE * day_of_year + MONTH_STEP_BIAS) / MONTH_STEPS;
    let day = day_of_year - (MONTH_STEPS * month_index + MONTH_STEP_BIAS) / MONTH_STEP_SCALE + 1;
    let month = if month_index < MARCH_BASED_YEAR_END {
        month_index + MARCH
    } else {
        month_index - JANUARY_BASED_SHIFT
    };
    let year = year_of_era + era * YEARS_PER_ERA + u64::from(month <= LAST_MARCH_BASED_MONTH_OF_YEAR);
    let in_day = seconds % SECONDS_PER_DAY;
    let hour = in_day / SECONDS_PER_HOUR % HOURS_PER_DAY;
    let minute = in_day / SECONDS_PER_MINUTE % SECONDS_PER_MINUTE;
    let second = in_day % SECONDS_PER_MINUTE;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}


fn live_silence_text() -> Result<String, std::time::SystemTimeError> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    Ok(format!(
        "silences:\n  - name: work\n    matchers: [{{ label: rule, kind: equal, value: web01 }}]\n    author: alice\n    reason: planned\n    \
         starts_at: {}\n    expires_at: {}\n",
        rfc3339_at(now - SECONDS_PER_HOUR),
        rfc3339_at(now + SECONDS_PER_HOUR)
    ))
}


#[test]
fn the_silence_index_is_read_only_with_oncall_and_only_when_set() -> TestResult {
    let mut settings = SettingsMap::new();
    assert_eq!(silences_file_of(&settings, &[Module::Oncall]), None);
    settings.insert(SETTING_SILENCES_FILE.to_owned(), "/etc/s.yaml".to_owned());
    assert_eq!(silences_file_of(&settings, &[Module::Oncall]), Some(PathBuf::from("/etc/s.yaml")));
    assert_eq!(silences_file_of(&settings, &[Module::Alerts]), None);
    Ok(())
}


#[tokio::test]
async fn the_merged_route_serves_the_live_reloaded_silences_of_the_caller_tenant_only() -> TestResult {
    let dir = tempdir()?;
    let config = config_in(&dir)?;
    seed_accounts(&config)?;
    let pg_file = dir.path().join("pg.yaml");
    fs::write(&pg_file, PG_TEXT)?;
    let module_file = dir.path().join("platform.yaml");
    fs::write(&module_file, module_text("oncall", &pg_file))?;
    let acme = dir.path().join("acme-silences.yaml");
    let globex = dir.path().join("globex-silences.yaml");
    let silence_text = live_silence_text()?;
    fs::write(&acme, &silence_text)?;
    fs::write(&globex, silence_text.replace("work", "foreign"))?;
    let index = dir.path().join("silences.yaml");
    fs::write(&index, format!("tenants:\n  acme: {}\n  globex: {}\n", acme.display(), globex.display()))?;
    let context = ReloadContext {
        actor_id: ACTOR.to_owned(),
        tenant: "acme".to_owned(),
        module: "platform".to_owned(),
        target: index.display().to_string(),
        request_id: "test".to_owned(),
    };
    let listener = new_listener();
    let live = Arc::new(open_live_silences(&index, "acme", alerts::settings::module_audit(listener.clone()), context)?.0);
    let (opened, _pg) = alerts::settings::open_pg_engine_as(&module_file, new_listener(), ACTOR)?;
    let (router, access, documents) = module_parts(
        &[Module::Oncall],
        &Arc::new(opened),
        &semaphores_of("oncall")?,
        Runtimes {
            silences: Some(&live),
            ..Runtimes::default()
        },
    )?;
    let state: SharedState = Arc::new(build_state_from_files(&config, access, documents)?);
    listener.state.get_or_init(|| state.clone());
    let app = build_router(state, router);
    let token = login(&app, ANALYST).await?;
    let first = body_json(call(&app, "GET", "/oncall/silences", Some(&token), Body::empty()).await?).await?;
    let version = snapshot_of(&live).silences.as_ref().map(|found| found.version.clone()).ok_or("none")?;
    assert_eq!(first.get("version"), Some(&json!(version)));
    let first_names: Vec<&str> = first
        .get("items")
        .and_then(|items| items.as_array())
        .ok_or("no items")?
        .iter()
        .filter_map(|item| item.get("name").and_then(|name| name.as_str()))
        .collect();
    assert_eq!(first_names, ["work"]);
    assert!(!first.to_string().contains("foreign"));
    assert_eq!(first.get("skipped"), Some(&json!(0)));
    fs::write(&globex, "silences: nope\n")?;
    assert_eq!(reload(&live), ReloadOutcome::Unchanged);
    fs::write(&acme, silence_text.replace("work", "renamed"))?;
    assert!(matches!(reload(&live), ReloadOutcome::Applied { .. }));
    let second = body_json(call(&app, "GET", "/oncall/silences", Some(&token), Body::empty()).await?).await?;
    assert_ne!(second.get("version"), first.get("version"));
    assert_eq!(
        second.get("version"),
        Some(&json!(snapshot_of(&live)
            .silences
            .as_ref()
            .map(|found| found.version.clone())
            .ok_or("none")?))
    );
    fs::write(&acme, "silences: nope\n")?;
    assert!(matches!(reload(&live), ReloadOutcome::Refused { .. }));
    let kept = body_json(call(&app, "GET", "/oncall/silences", Some(&token), Body::empty()).await?).await?;
    assert_eq!(kept, second);
    let reader = login(&app, READER).await?;
    assert_eq!(
        call(&app, "GET", "/oncall/silences", Some(&reader), Body::empty()).await?.status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(&app, "GET", "/oncall/silences", None, Body::empty()).await?.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(&app, "POST", "/oncall/silences", Some(&token), Body::from("{}")).await?.status(),
        StatusCode::FORBIDDEN
    );
    Ok(())
}


#[test]
fn the_tenant_is_start_only_while_the_silence_files_are_served() -> TestResult {
    assert!(start_only_keys(false, false, false, true).contains(&core_api::reload::TENANT_START_ONLY));
    assert!(!start_only_keys(false, false, false, false).contains(&core_api::reload::TENANT_START_ONLY));
    Ok(())
}
