use crate::fixture::{body_json, call, config_in, login, seed_accounts, ANALYST, AUDITOR, PG_TEXT, READER, RESPONDER};
use crate::types::{TestError, TestResult};
use axum::body::Body;
use axum::http::StatusCode;
use axum::Router;
use core_api::routes::build_router;
use core_api::server::new_listener;
use core_api::state::build_state_from_files;
use core_api::types::SharedState;
use core_config::types::SettingsMap;
use platform::error::PlatformError;
use platform::merge::{module_document, module_of, module_parts, module_router, modules_of, start_only_keys, Runtimes, Selected, ACTOR};
use platform::model::Module;
use platform::permits::{module_cap, module_name, module_semaphores, pg_cap, refusal_status, NO_PG_CAP, SMALL_CAP};
use platform::software::{
    joined, open_software, permitted_backend, software_files_of, software_mounted, SoftwareRuntime, SETTING_ASSIGNMENT_FILE, SETTING_CATALOGUE_FILE,
    SETTING_INVENTORY_DIR,
};
use platform::types::ReadFn;
use software_catalog::limits::Limits;
use software_catalog::read::{read_plan, SoftwareFiles};
use software_catalog::read_error::ReadError;
use std::fs;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;
use tempfile::{tempdir, TempDir};
use tokio::sync::Semaphore;


const FINGERPRINT: &str = "A1B2C3D4E5F60718293A4B5C6D7E8F9012345678";


const ASSET: &str = "web01";


const TENANT: &str = "acme";


const SMALL_BYTES: usize = 16;


const LONG_ASSET: usize = 600;


const ACTION_COUNT: usize = 2;


const HANG_GUARD: Duration = Duration::from_secs(30);


const ENTERED: &str = "entered";


const GATE: &str = "gate";


fn catalogue_text() -> String {
    format!(
        "entries:\n  - name: jq\n    source:\n      apt: jq\n    version:\n      pinned: 1.7.1-3build1\n    publisher: {FINGERPRINT}\n  \
         - name: tree\n    source:\n      apt: tree\n    version:\n      pinned: 2.1.1-2\n    publisher: {FINGERPRINT}\n"
    )
}


struct Site {
    dir: TempDir,
    router: Router,
    files: SoftwareFiles,
    permits: Arc<Semaphore>,
}


fn small_read(files: &SoftwareFiles, asset: &str) -> Result<software_catalog::api_model::PlanView, ReadError> {
    read_plan(
        files,
        asset,
        &Limits {
            max_installed_bytes: SMALL_BYTES,
            ..Limits::default()
        },
    )
}


fn site(tenant: &str, read: Option<ReadFn>) -> Result<Site, TestError> {
    let dir = tempdir()?;
    let config = config_in(&dir)?;
    seed_accounts(&config)?;
    let inventory_dir = dir.path().join("inventory");
    fs::create_dir(&inventory_dir)?;
    fs::write(dir.path().join("catalogue.yaml"), catalogue_text())?;
    fs::write(dir.path().join("assignment.yaml"), "install:\n  - jq\n  - tree\n")?;
    fs::write(inventory_dir.join(format!("{ASSET}.dpkg")), "jq\t1.6-2\tii\nvim\t9.0\tii\n")?;
    fs::write(inventory_dir.join(format!("{ASSET}.apt-available")), "jq\ntree\n")?;
    let files = SoftwareFiles {
        catalogue_file: dir.path().join("catalogue.yaml"),
        assignment_file: dir.path().join("assignment.yaml"),
        inventory_dir,
    };
    let pg_file = dir.path().join("pg.yaml");
    fs::write(&pg_file, PG_TEXT)?;
    let module_file = dir.path().join("platform.yaml");
    fs::write(&module_file, crate::fixture::module_text("software", &pg_file))?;
    let loaded = core_config::load::load_module(&module_file)?;
    let selected = modules_of(&loaded.settings)?;
    let (opened, _pg) = alerts::settings::open_pg_engine_as(&module_file, new_listener(), ACTOR)?;
    let runtime = open_software(files.clone(), tenant);
    let permits = module_semaphores(&selected);
    let held = Arc::clone(&permits.iter().find(|(module, _)| *module == Module::Software).ok_or("no permits")?.1);
    let (parts, access, documents) = module_parts(
        &selected,
        &Arc::new(opened),
        &permits,
        Runtimes {
            software: Some(&runtime),
            ..Runtimes::default()
        },
    )?;
    let routes = read.map_or(parts, |injected| software_mounted(&runtime, &held, injected));
    let state: SharedState = Arc::new(build_state_from_files(&config, access, documents)?);
    Ok(Site {
        dir,
        router: build_router(state, routes),
        files,
        permits: held,
    })
}


async fn get_plan(router: &Router, token: &str, asset: &str) -> Result<(StatusCode, serde_json::Value, bool), TestError> {
    let response = call(router, "GET", &format!("/software/plan/{asset}"), Some(token), Body::empty()).await?;
    let status = response.status();
    let retry = response.headers().contains_key("retry-after");
    Ok((status, body_json(response).await?, retry))
}


fn code_of(body: &serde_json::Value) -> Option<&str> {
    body.get("error").and_then(|error| error.get("code")).and_then(serde_json::Value::as_str)
}


#[tokio::test]
async fn an_analyst_reads_the_plan_from_the_files_and_the_permit_is_released() -> TestResult {
    let fixed = site(TENANT, None)?;
    let token = login(&fixed.router, ANALYST).await?;
    let (status, body, _) = get_plan(&fixed.router, &token, ASSET).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.get("asset").and_then(|value| value.as_str()), Some(ASSET));
    assert_eq!(body.get("actions").and_then(|value| value.as_array()).map(Vec::len), Some(ACTION_COUNT));
    assert_eq!(body.get("not_in_catalogue").and_then(|value| value.as_u64()), Some(1));
    assert!(!body.to_string().contains("arguments"));
    assert_eq!(fixed.permits.available_permits(), SMALL_CAP);
    Ok(())
}


#[tokio::test]
async fn only_analyst_and_administrator_roles_reach_the_route() -> TestResult {
    let fixed = site(TENANT, None)?;
    let path = format!("/software/plan/{ASSET}");
    for user in [READER, RESPONDER, AUDITOR] {
        let token = login(&fixed.router, user).await?;
        assert_eq!(
            call(&fixed.router, "GET", &path, Some(&token), Body::empty()).await?.status(),
            StatusCode::FORBIDDEN,
            "{user}"
        );
    }
    assert_eq!(
        call(&fixed.router, "GET", &path, None, Body::empty()).await?.status(),
        StatusCode::UNAUTHORIZED
    );
    let token = login(&fixed.router, ANALYST).await?;
    assert_eq!(
        call(&fixed.router, "POST", &path, Some(&token), Body::empty()).await?.status(),
        StatusCode::FORBIDDEN
    );
    assert!(module_document(Module::Software).paths.paths.contains_key("/software/plan/{asset}"));
    Ok(())
}


#[tokio::test]
async fn hostile_assets_are_400_and_a_missing_inventory_is_404() -> TestResult {
    let fixed = site(TENANT, None)?;
    let token = login(&fixed.router, ANALYST).await?;
    let long = "a".repeat(LONG_ASSET);
    for asset in [
        "..",
        "..%2Fx",
        "x%2F..%2F..%2Fetc%2Fpasswd",
        "a%00b",
        "%E3%85%A4",
        "%FF",
        ".hidden",
        long.as_str(),
    ] {
        let (status, body, _) = get_plan(&fixed.router, &token, asset).await?;
        assert_eq!((status, code_of(&body)), (StatusCode::BAD_REQUEST, Some("bad_asset")), "{asset}");
    }
    let (status, body, _) = get_plan(&fixed.router, &token, "nobody").await?;
    assert_eq!((status, code_of(&body)), (StatusCode::NOT_FOUND, Some("no_inventory")));
    Ok(())
}


#[tokio::test]
async fn the_catalogue_is_read_again_by_each_request_and_an_invalid_one_is_503() -> TestResult {
    let fixed = site(TENANT, None)?;
    let token = login(&fixed.router, ANALYST).await?;
    fs::write(&fixed.files.assignment_file, "install:\n  - jq\n")?;
    let (_, body, _) = get_plan(&fixed.router, &token, ASSET).await?;
    assert_eq!(body.get("actions").and_then(|value| value.as_array()).map(Vec::len), Some(1));
    fs::write(&fixed.files.catalogue_file, "entries: [")?;
    let (status_invalid, body_invalid, _) = get_plan(&fixed.router, &token, ASSET).await?;
    assert_eq!(
        (status_invalid, code_of(&body_invalid)),
        (StatusCode::SERVICE_UNAVAILABLE, Some("catalogue_invalid"))
    );
    assert!(fixed.dir.path().exists());
    Ok(())
}


#[cfg(unix)]
#[tokio::test]
async fn a_symlink_inventory_file_is_a_gap_and_a_small_limit_is_a_gap_too() -> TestResult {
    let fixed = site(TENANT, None)?;
    let token = login(&fixed.router, ANALYST).await?;
    let link = fixed.files.inventory_dir.join(format!("{ASSET}.dpkg"));
    let outside = fixed.dir.path().join("outside");
    fs::write(&outside, "jq\t9\tii\n")?;
    fs::remove_file(&link)?;
    std::os::unix::fs::symlink(&outside, &link)?;
    let (status, body, _) = get_plan(&fixed.router, &token, ASSET).await?;
    assert_eq!((status, code_of(&body)), (StatusCode::CONFLICT, Some("inventory_gap")));
    let limited = site(TENANT, Some(small_read))?;
    let other = login(&limited.router, ANALYST).await?;
    let (status_limited, body_limited, _) = get_plan(&limited.router, &other, ASSET).await?;
    assert_eq!((status_limited, code_of(&body_limited)), (StatusCode::CONFLICT, Some("inventory_gap")));
    Ok(())
}


#[tokio::test]
async fn a_changed_tenant_is_409_and_a_full_pool_is_429_with_retry_after() -> TestResult {
    let changed = site("other", None)?;
    let token = login(&changed.router, ANALYST).await?;
    let (status, body, _) = get_plan(&changed.router, &token, ASSET).await?;
    assert_eq!((status, code_of(&body)), (StatusCode::CONFLICT, Some("tenant_changed")));
    let busy = site(TENANT, None)?;
    let busy_token = login(&busy.router, ANALYST).await?;
    let held = Arc::clone(&busy.permits).try_acquire_many_owned(u32::try_from(SMALL_CAP)?)?;
    let (status_busy, body_busy, retry) = get_plan(&busy.router, &busy_token, ASSET).await?;
    assert_eq!(
        (status_busy, code_of(&body_busy), retry),
        (StatusCode::TOO_MANY_REQUESTS, Some("busy"), true)
    );
    drop(held);
    assert_eq!(get_plan(&busy.router, &busy_token, ASSET).await?.0, StatusCode::OK);
    Ok(())
}


#[tokio::test]
async fn a_task_that_ended_without_a_result_is_the_fixed_internal_error() -> TestResult {
    let handle = tokio::spawn(std::future::pending::<Result<software_catalog::api_model::PlanView, ReadError>>());
    handle.abort();
    assert_eq!(joined(handle.await).err(), Some(ReadError::Internal));
    let files = Arc::new(SoftwareFiles {
        catalogue_file: PathBuf::from("/nonexistent/c"),
        assignment_file: PathBuf::from("/nonexistent/a"),
        inventory_dir: PathBuf::from("/nonexistent/i"),
    });
    let read = permitted_backend(Arc::new(Semaphore::new(1)), files, small_read);
    assert_eq!(read("web01".to_owned()).await.err(), Some(ReadError::CatalogueInvalid));
    Ok(())
}


#[test]
fn the_module_is_named_capped_and_holds_no_pg_connection() -> TestResult {
    assert_eq!(module_of("software"), Some(Module::Software));
    assert_eq!(module_name(Module::Software), "software");
    assert_eq!(module_cap(Module::Software), SMALL_CAP);
    assert_eq!(pg_cap(Module::Software), NO_PG_CAP);
    assert_eq!(refusal_status(Module::Software), StatusCode::TOO_MANY_REQUESTS);
    Ok(())
}


#[test]
fn the_three_paths_are_required_only_with_software_and_are_start_only() -> TestResult {
    let mut settings = SettingsMap::new();
    assert!(software_files_of(&settings, &[Module::Alerts])?.is_none());
    for (key, present) in [
        (SETTING_CATALOGUE_FILE, ["/c", "/a", "/i"]),
        (SETTING_ASSIGNMENT_FILE, ["/c", "/a", "/i"]),
        (SETTING_INVENTORY_DIR, ["/c", "/a", "/i"]),
    ] {
        let mut partial = SettingsMap::new();
        [SETTING_CATALOGUE_FILE, SETTING_ASSIGNMENT_FILE, SETTING_INVENTORY_DIR]
            .iter()
            .zip(present)
            .filter(|(name, _)| **name != key)
            .for_each(|(name, value)| {
                partial.insert((*name).to_owned(), value.to_owned());
            });
        let refused = software_files_of(&partial, &[Module::Software]).err();
        assert_eq!(refused, Some(PlatformError::MissingSoftwareSetting(key)));
        assert!(refused.map(|error| error.to_string().contains(key)).unwrap_or(false));
    }
    settings.insert(SETTING_CATALOGUE_FILE.to_owned(), "/c".to_owned());
    settings.insert(SETTING_ASSIGNMENT_FILE.to_owned(), "/a".to_owned());
    settings.insert(SETTING_INVENTORY_DIR.to_owned(), "/i".to_owned());
    let found = software_files_of(&settings, &[Module::Software])?.ok_or("no files")?;
    assert_eq!(found.inventory_dir, PathBuf::from("/i"));
    let runtime: SoftwareRuntime = open_software(found, TENANT);
    assert_eq!(runtime.tenant, TENANT);
    for key in [SETTING_CATALOGUE_FILE, SETTING_ASSIGNMENT_FILE, SETTING_INVENTORY_DIR] {
        assert!(start_only_keys(Selected::default()).contains(&key), "{key}");
    }
    assert!(start_only_keys(Selected {
        software_selected: true,
        ..Selected::default()
    })
    .contains(&core_api::reload::TENANT_START_ONLY));
    assert!(!start_only_keys(Selected::default()).contains(&core_api::reload::TENANT_START_ONLY));
    Ok(())
}


#[test]
fn a_selected_module_without_its_runtime_is_a_build_error() -> TestResult {
    let dir = tempdir()?;
    let pg_file = dir.path().join("pg.yaml");
    fs::write(&pg_file, PG_TEXT)?;
    let module_file = dir.path().join("platform.yaml");
    fs::write(&module_file, crate::fixture::module_text("software", &pg_file))?;
    let (opened, _pg) = alerts::settings::open_pg_engine_as(&module_file, new_listener(), ACTOR)?;
    let refused = module_router(Module::Software, &Arc::new(opened), &Arc::new(Semaphore::new(1)), Runtimes::default());
    assert_eq!(refused.err(), Some(PlatformError::MissingSoftwareRuntime));
    Ok(())
}


fn held_read(files: &SoftwareFiles, asset: &str) -> Result<software_catalog::api_model::PlanView, ReadError> {
    fs::OpenOptions::new()
        .write(true)
        .open(files.inventory_dir.join(ENTERED))
        .and_then(|mut entered| entered.write_all(&[1]))
        .map_err(|_| ReadError::Internal)?;
    let mut released = [u8::MIN; 1];
    fs::File::open(files.inventory_dir.join(GATE))
        .and_then(|mut gate| gate.read_exact(&mut released))
        .map_err(|_| ReadError::Internal)?;
    read_plan(files, asset, &Limits::default())
}


/// Both FIFOs of a held read, released on drop so that a failed test never waits for its blocking thread.
pub struct Release {
    pub entered: fs::File,
    pub gate: fs::File,
}


fn release_both(release: &mut Release) -> std::io::Result<()> {
    release.gate.write_all(&[1])?;
    release.entered.write_all(&[1])
}


impl Drop for Release {
    fn drop(&mut self) {
        if let Err(error) = release_both(self) {
            tracing::warn!("test release failed: {error}");
        }
    }
}


pub fn open_both(dir: &std::path::Path) -> Result<Release, TestError> {
    [ENTERED, GATE].iter().try_for_each(|name| {
        Command::new("mkfifo")
            .arg(dir.join(name))
            .status()
            .map(|status| assert!(status.success()))
    })?;
    let open = |name: &str| fs::OpenOptions::new().read(true).write(true).open(dir.join(name));
    Ok(Release {
        entered: open(ENTERED)?,
        gate: open(GATE)?,
    })
}


#[cfg(unix)]
#[tokio::test]
async fn a_request_held_inside_the_read_keeps_its_permit_until_the_read_ends() -> TestResult {
    let fixed = site(TENANT, Some(held_read))?;
    let token = login(&fixed.router, ANALYST).await?;
    let mut release = open_both(&fixed.files.inventory_dir)?;
    let spare = Arc::clone(&fixed.permits).try_acquire_many_owned(u32::try_from(SMALL_CAP - 1)?)?;
    let router = fixed.router.clone();
    let first_token = token.clone();
    let first = tokio::spawn(async move {
        get_plan(&router, &first_token, ASSET)
            .await
            .map(|(status, _, _)| status)
            .map_err(|error| error.to_string())
    });
    let mut entered_reader = release.entered.try_clone()?;
    let entered = tokio::time::timeout(
        HANG_GUARD,
        tokio::task::spawn_blocking(move || {
            let mut byte = [u8::MIN; 1];
            entered_reader.read_exact(&mut byte)
        }),
    )
    .await;
    assert!(entered.is_ok());
    let (status_busy, body_busy, retry) = tokio::time::timeout(HANG_GUARD, get_plan(&fixed.router, &token, ASSET)).await??;
    assert_eq!(
        (status_busy, code_of(&body_busy), retry),
        (StatusCode::TOO_MANY_REQUESTS, Some("busy"), true)
    );
    assert_eq!(fixed.permits.available_permits(), 0);
    release.gate.write_all(&[1])?;
    assert_eq!(tokio::time::timeout(HANG_GUARD, first).await???, StatusCode::OK);
    drop(spare);
    assert_eq!(fixed.permits.available_permits(), SMALL_CAP);
    Ok(())
}
