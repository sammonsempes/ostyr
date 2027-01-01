use crate::fixture::{body_json, call, config_in, login, module_text, seed_accounts, semaphores_of, ANALYST, PG_TEXT, READER};
use crate::types::TestResult;
use axum::body::Body;
use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use core_api::routes::build_router;
use core_api::server::new_listener;
use core_api::state::build_state_from_files;
use core_api::types::SharedState;
use core_config::reload::{reload, ReloadContext, ReloadOutcome};
use core_config::types::SettingsMap;
use oncall::silence_file::{open_silence_engine, snapshot_of};
use platform::merge::{module_parts, silences_file_of, start_only_keys, Runtimes, Selected, ACTOR, SETTING_SILENCES_FILE};
use platform::model::Module;
use serde_json::json;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use tempfile::tempdir;


fn fixed_clock() -> DateTime<Utc> {
    DateTime::UNIX_EPOCH
}


const LIVE_SILENCE_TEXT: &str = "silences:\n  - name: work\n    matchers: [{ label: rule, kind: equal, value: web01 }]\n    author: alice\n    \
     reason: planned\n    starts_at: 1969-12-31T23:00:00Z\n    expires_at: 1970-01-01T01:00:00Z\n";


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
    let silence_text = LIVE_SILENCE_TEXT.to_owned();
    fs::write(&acme, &silence_text)?;
    fs::write(&globex, silence_text.replace("work", "foreign"))?;
    let index = dir.path().join("silences.yaml");
    fs::write(&index, format!("tenants:\n  acme: {}\n  globex: {}\n", acme.display(), globex.display()))?;
    let context = ReloadContext {
        actor_id: ACTOR.to_owned(),
        tenant: "acme".to_owned(),
        module: "platform".to_owned(),
        target: index.display().to_string(),
        origin: "test".to_owned(),
    };
    let listener = new_listener();
    let live = Arc::new(open_silence_engine(&index, "acme", fixed_clock, alerts::settings::module_audit(listener.clone()), context)?.0);
    let (opened, _pg) = alerts::settings::open_pg_engine_as(&module_file, new_listener(), ACTOR)?;
    let (router, access, documents) = module_parts(
        &[Module::Oncall],
        &Arc::new(opened),
        &semaphores_of("oncall")?,
        Runtimes {
            silences: Some(&live),
            clock: Some(fixed_clock),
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


const LIVE_WINDOW_TEXT: &str = "silences: []\nwindows:\n  - name: patch\n    assets: [srv-1, srv-2]\n    author: bob\n    reason: monthly\n    \
     starts_at: 1969-12-31T23:00:00Z\n    ends_at: 1970-01-01T01:00:00Z\n";


#[tokio::test]
async fn the_merged_route_serves_the_live_reloaded_windows_of_the_caller_tenant_only() -> TestResult {
    let dir = tempdir()?;
    let config = config_in(&dir)?;
    seed_accounts(&config)?;
    let pg_file = dir.path().join("pg.yaml");
    fs::write(&pg_file, PG_TEXT)?;
    let module_file = dir.path().join("platform.yaml");
    fs::write(&module_file, module_text("oncall", &pg_file))?;
    let acme = dir.path().join("acme-windows.yaml");
    fs::write(&acme, LIVE_WINDOW_TEXT)?;
    let index = dir.path().join("silences.yaml");
    fs::write(&index, format!("tenants:\n  acme: {}\n", acme.display()))?;
    let context = ReloadContext {
        actor_id: ACTOR.to_owned(),
        tenant: "acme".to_owned(),
        module: "platform".to_owned(),
        target: index.display().to_string(),
        origin: "test".to_owned(),
    };
    let listener = new_listener();
    let live = Arc::new(open_silence_engine(&index, "acme", fixed_clock, alerts::settings::module_audit(listener.clone()), context)?.0);
    let (opened, _pg) = alerts::settings::open_pg_engine_as(&module_file, new_listener(), ACTOR)?;
    let (router, access, documents) = module_parts(
        &[Module::Oncall],
        &Arc::new(opened),
        &semaphores_of("oncall")?,
        Runtimes {
            silences: Some(&live),
            clock: Some(fixed_clock),
            ..Runtimes::default()
        },
    )?;
    let state: SharedState = Arc::new(build_state_from_files(&config, access, documents)?);
    listener.state.get_or_init(|| state.clone());
    let app = build_router(state, router);
    let token = login(&app, ANALYST).await?;
    let first = body_json(call(&app, "GET", "/oncall/maintenance", Some(&token), Body::empty()).await?).await?;
    assert_eq!(first.pointer("/items/0/name"), Some(&json!("patch")));
    assert_eq!(first.pointer("/items/0/assets"), Some(&json!(["srv-1", "srv-2"])));
    assert_eq!(first.get("skipped"), Some(&json!(0)));
    fs::write(&acme, LIVE_WINDOW_TEXT.replace("[srv-1, srv-2]", "!!seq [srv-1]"))?;
    assert!(matches!(reload(&live), ReloadOutcome::Refused { .. }));
    let kept = body_json(call(&app, "GET", "/oncall/maintenance", Some(&token), Body::empty()).await?).await?;
    assert_eq!(kept, first);
    fs::write(&acme, LIVE_WINDOW_TEXT.replace("name: patch", "name: renamed"))?;
    assert!(matches!(reload(&live), ReloadOutcome::Applied { .. }));
    let second = body_json(call(&app, "GET", "/oncall/maintenance", Some(&token), Body::empty()).await?).await?;
    assert_eq!(second.pointer("/items/0/name"), Some(&json!("renamed")));
    assert_ne!(second.get("version"), first.get("version"));
    let reader = login(&app, READER).await?;
    assert_eq!(
        call(&app, "GET", "/oncall/maintenance", Some(&reader), Body::empty()).await?.status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(&app, "GET", "/oncall/maintenance", None, Body::empty()).await?.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(&app, "GET", "/oncall/maintenance?tenant=globex", Some(&token), Body::empty())
            .await?
            .status(),
        StatusCode::BAD_REQUEST
    );
    Ok(())
}


#[test]
fn the_tenant_is_start_only_while_the_silence_files_are_served() -> TestResult {
    assert!(start_only_keys(Selected {
        silences_selected: true,
        ..Selected::default()
    })
    .contains(&core_api::reload::TENANT_START_ONLY));
    assert!(!start_only_keys(Selected::default()).contains(&core_api::reload::TENANT_START_ONLY));
    Ok(())
}
