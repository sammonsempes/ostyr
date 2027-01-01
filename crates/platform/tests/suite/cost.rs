use crate::fixture::{body_json, call, config_in, login, seed_accounts, ANALYST, AUDITOR, PG_TEXT, READER, RESPONDER};
use crate::types::{CostReadStub, TestError, TestResult};
use axum::body::Body;
use axum::http::StatusCode;
use axum::Router;
use cloud_cost::api::MAX_COST_READS;
use cloud_cost::api_model::CostBackend;
use cloud_cost::read::{DailyCost, DailyQuery, ReadCaps, ReadError};
use cloud_cost::settings::CostLoadConfig;
use core_api::routes::build_router;
use core_api::server::new_listener;
use core_api::state::build_state_from_files;
use core_api::types::SharedState;
use core_config::error::ConfigError;
use core_config::load::load_file;
use core_config::parse::MAX_FILE_BYTES;
use core_config::types::SettingsMap;
use platform::cost::{cost_files_of, cost_mounted, open_cost, CostFiles, CostRuntime, SETTING_COST_LOADER_FILE, SETTING_COST_READER_FILE};
use platform::error::PlatformError;
use platform::merge::{module_document, module_of, module_parts, module_router, modules_of, start_only_keys, Runtimes, Selected, ACTOR};
use platform::model::Module;
use platform::permits::{module_cap, module_name, module_semaphores, pg_cap, refusal_status, NO_PG_CAP};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;
use tempfile::{tempdir, TempDir};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;


const TENANT: &str = "acme";


const READER_USER: &str = "reader_acme";


const LOADER_USER: &str = "loader_acme";


const HANG_GUARD: Duration = Duration::from_secs(30);


const ENTERED: &str = "entered";


const GATE: &str = "gate";


const PARALLEL_READS: usize = 12;


const OWNER_ONLY: u32 = 0o600;


const MARKER: &str = "marker-secret-text";


const QUERY: &str = "?from=2026-01-05&to=2026-01-07&dimension=total";


const TOO_SLOW_MS: u64 = 60_001;


fn settings_text(user: &str, tenant: &str) -> String {
    format!("url: http://127.0.0.1:8123\nuser: {user}\npassword_file: PASS\ndatabase: ostyr\ntable: cloud_cost_daily\ntenant: {tenant}\n")
}


struct Setup {
    dir: TempDir,
    files: CostFiles,
}


fn private(path: &Path) -> Result<(), TestError> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(OWNER_ONLY))?;
    Ok(())
}


fn setup_with(reader: &str, loader: &str) -> Result<Setup, TestError> {
    let dir = tempdir()?;
    let pass = dir.path().join("reader.pass");
    fs::write(&pass, "secret\n")?;
    private(&pass)?;
    let files = CostFiles {
        reader_file: dir.path().join("reader.yaml"),
        loader_file: dir.path().join("loader.yaml"),
    };
    fs::write(&files.reader_file, reader.replace("PASS", &pass.display().to_string()))?;
    fs::write(&files.loader_file, loader.replace("PASS", &pass.display().to_string()))?;
    Ok(Setup { dir, files })
}


fn setup() -> Result<Setup, TestError> {
    setup_with(&settings_text(READER_USER, TENANT), &settings_text(LOADER_USER, TENANT))
}


fn open(files: &CostFiles, tenant: &str) -> Result<CostRuntime, PlatformError> {
    open_cost(files, tenant, load_file, load_file)
}


fn echo_read(config: &CostLoadConfig, tenant: &str, query: &DailyQuery, _caps: ReadCaps) -> Result<Vec<DailyCost>, ReadError> {
    Ok(vec![DailyCost {
        day: query.from,
        account: format!("{tenant}-{}", config.user),
        source: "digest".to_owned(),
        dimension: "total".to_owned(),
        key1: String::new(),
        key2: String::new(),
        cost: "12.34".parse().map_err(|_| ReadError::MalformedReply)?,
        currency: "EUR".to_owned(),
    }])
}


fn held_read(config: &CostLoadConfig, tenant: &str, query: &DailyQuery, caps: ReadCaps) -> Result<Vec<DailyCost>, ReadError> {
    let dir = config.password_file.parent().ok_or(ReadError::MalformedReply)?;
    fs::OpenOptions::new()
        .write(true)
        .open(dir.join(ENTERED))
        .and_then(|mut entered| entered.write_all(&[1]))
        .map_err(|_| ReadError::MalformedReply)?;
    let mut released = [u8::MIN; 1];
    fs::File::open(dir.join(GATE))
        .and_then(|mut gate| gate.read_exact(&mut released))
        .map_err(|_| ReadError::MalformedReply)?;
    echo_read(config, tenant, query, caps)
}


struct Site {
    setup: Setup,
    router: Router,
    permits: Arc<Semaphore>,
}


fn site(module_tenant: &str, read: CostReadStub) -> Result<Site, TestError> {
    let setup = setup_with(&settings_text(READER_USER, module_tenant), &settings_text(LOADER_USER, module_tenant))?;
    let config = config_in(&setup.dir)?;
    seed_accounts(&config)?;
    let pg_file = setup.dir.path().join("pg.yaml");
    fs::write(&pg_file, PG_TEXT)?;
    let module_file = setup.dir.path().join("platform.yaml");
    fs::write(&module_file, crate::fixture::module_text("cost", &pg_file))?;
    let loaded = core_config::load::load_module(&module_file)?;
    let selected = modules_of(&loaded.settings)?;
    let (opened, _pg) = alerts::settings::open_pg_engine_as(&module_file, new_listener(), ACTOR)?;
    let opened_runtime = open(&setup.files, module_tenant)?;
    let runtime = CostRuntime {
        backend: CostBackend {
            read,
            ..opened_runtime.backend
        },
    };
    let permits = module_semaphores(&selected);
    let held = Arc::clone(&permits.iter().find(|(module, _)| *module == Module::Cost).ok_or("no permits")?.1);
    let (parts, access, documents) = module_parts(
        &selected,
        &Arc::new(opened),
        &permits,
        Runtimes {
            cost: Some(&runtime),
            ..Runtimes::default()
        },
    )?;
    let state: SharedState = Arc::new(build_state_from_files(&config, access, documents)?);
    Ok(Site {
        setup,
        router: build_router(state, parts),
        permits: held,
    })
}


async fn get_costs(router: &Router, token: &str, query: &str) -> Result<(StatusCode, serde_json::Value), TestError> {
    let response = call(router, "GET", &format!("/costs/daily{query}"), Some(token), Body::empty()).await?;
    let status = response.status();
    Ok((status, body_json(response).await?))
}


fn code_of(body: &serde_json::Value) -> Option<&str> {
    body.get("error").and_then(|error| error.get("code")).and_then(serde_json::Value::as_str)
}


#[tokio::test]
async fn an_analyst_reads_the_module_tenant_costs_and_the_permit_is_released() -> TestResult {
    let fixed = site(TENANT, echo_read)?;
    let token = login(&fixed.router, ANALYST).await?;
    let (status, body) = get_costs(&fixed.router, &token, QUERY).await?;
    assert_eq!(status, StatusCode::OK);
    let row = body.get("rows").and_then(|rows| rows.get(0)).ok_or("no row")?;
    assert_eq!(row.get("account").and_then(serde_json::Value::as_str), Some("acme-reader_acme"));
    assert_eq!(fixed.permits.available_permits(), MAX_COST_READS);
    assert!(fixed.setup.dir.path().exists());
    Ok(())
}


#[tokio::test]
async fn the_roles_without_metrics_read_and_anonymous_callers_never_reach_the_read() -> TestResult {
    let fixed = site(TENANT, held_read)?;
    let responder = login(&fixed.router, RESPONDER).await?;
    let (status, body) = get_costs(&fixed.router, &responder, QUERY).await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(body.get("rows").is_none());
    assert_eq!(
        call(&fixed.router, "GET", "/costs/daily", None, Body::empty()).await?.status(),
        StatusCode::UNAUTHORIZED
    );
    let analyst = login(&fixed.router, ANALYST).await?;
    assert_eq!(
        call(&fixed.router, "POST", "/costs/daily", Some(&analyst), Body::empty()).await?.status(),
        StatusCode::FORBIDDEN
    );
    for user in [READER, AUDITOR] {
        let token = login(&fixed.router, user).await?;
        assert_eq!(get_costs(&fixed.router, &token, "").await?.0, StatusCode::BAD_REQUEST, "{user}");
    }
    assert!(module_document(Module::Cost).paths.paths.contains_key("/costs/daily"));
    assert_eq!(fixed.permits.available_permits(), MAX_COST_READS);
    Ok(())
}


#[tokio::test]
async fn another_tenant_identity_is_404_without_a_read_and_a_query_tenant_is_a_400() -> TestResult {
    let fixed = site("globex", held_read)?;
    let token = login(&fixed.router, ANALYST).await?;
    let (status, body) = tokio::time::timeout(HANG_GUARD, get_costs(&fixed.router, &token, QUERY)).await??;
    assert_eq!((status, code_of(&body)), (StatusCode::NOT_FOUND, Some("cost_not_configured")));
    assert_eq!(fixed.permits.available_permits(), MAX_COST_READS);
    let own = site(TENANT, held_read)?;
    let own_token = login(&own.router, ANALYST).await?;
    let (status_query, body_query) = get_costs(&own.router, &own_token, &format!("{QUERY}&tenant=globex")).await?;
    assert_eq!((status_query, code_of(&body_query)), (StatusCode::BAD_REQUEST, Some("bad_request")));
    Ok(())
}


struct Release {
    entered: fs::File,
    gate: fs::File,
}


impl Drop for Release {
    fn drop(&mut self) {
        let bytes = [1; PARALLEL_READS];
        if let Err(error) = self.gate.write_all(&bytes).and_then(|()| self.entered.write_all(&bytes)) {
            tracing::warn!("test release failed: {error}");
        }
    }
}


fn open_both(dir: &Path) -> Result<Release, TestError> {
    [ENTERED, GATE].iter().try_for_each(|name| {
        Command::new("mkfifo")
            .arg(dir.join(name))
            .status()
            .map(|status| assert!(status.success()))
    })?;
    let open_fifo = |name: &str| fs::OpenOptions::new().read(true).write(true).open(dir.join(name));
    Ok(Release {
        entered: open_fifo(ENTERED)?,
        gate: open_fifo(GATE)?,
    })
}


#[tokio::test]
async fn parallel_reads_hold_the_module_pool_and_the_excess_is_a_429_busy_until_released() -> TestResult {
    let fixed = site(TENANT, held_read)?;
    let token = login(&fixed.router, ANALYST).await?;
    let mut release = open_both(fixed.setup.dir.path())?;
    let mut tasks = JoinSet::new();
    (0..PARALLEL_READS).for_each(|_| {
        let router = fixed.router.clone();
        let bearer = token.clone();
        tasks.spawn(async move {
            get_costs(&router, &bearer, QUERY)
                .await
                .map(|(status, body)| (status, code_of(&body).map(str::to_owned)))
                .map_err(|error| error.to_string())
        });
    });
    let mut entered_reader = release.entered.try_clone()?;
    let entered = tokio::time::timeout(
        HANG_GUARD,
        tokio::task::spawn_blocking(move || {
            let mut bytes = [u8::MIN; MAX_COST_READS];
            entered_reader.read_exact(&mut bytes)
        }),
    )
    .await;
    assert!(entered.is_ok());
    for _ in 0..PARALLEL_READS - MAX_COST_READS {
        let refused = tokio::time::timeout(HANG_GUARD, tasks.join_next()).await?.ok_or("no task")???;
        assert_eq!(refused, (StatusCode::TOO_MANY_REQUESTS, Some("cost_busy".to_owned())));
    }
    assert_eq!(fixed.permits.available_permits(), 0);
    release.gate.write_all(&[1; MAX_COST_READS])?;
    for _ in 0..MAX_COST_READS {
        let served = tokio::time::timeout(HANG_GUARD, tasks.join_next()).await?.ok_or("no task")???;
        assert_eq!(served, (StatusCode::OK, None));
    }
    assert_eq!(fixed.permits.available_permits(), MAX_COST_READS);
    Ok(())
}


#[test]
fn the_module_is_named_capped_by_the_read_limit_and_holds_no_pg_connection() -> TestResult {
    assert_eq!(module_of("cost"), Some(Module::Cost));
    assert_eq!(module_name(Module::Cost), "cost");
    assert_eq!(module_cap(Module::Cost), MAX_COST_READS);
    assert_eq!(pg_cap(Module::Cost), NO_PG_CAP);
    assert_eq!(refusal_status(Module::Cost), StatusCode::TOO_MANY_REQUESTS);
    Ok(())
}


#[test]
fn the_two_files_are_required_only_with_cost_and_are_start_only_with_the_tenant_pinned() -> TestResult {
    let mut settings = SettingsMap::new();
    assert!(cost_files_of(&settings, &[Module::Alerts])?.is_none());
    assert_eq!(
        cost_files_of(&settings, &[Module::Cost]).err(),
        Some(PlatformError::MissingCostSetting(SETTING_COST_READER_FILE))
    );
    settings.insert(SETTING_COST_READER_FILE.to_owned(), "/r".to_owned());
    let refused = cost_files_of(&settings, &[Module::Cost]).err();
    assert_eq!(refused, Some(PlatformError::MissingCostSetting(SETTING_COST_LOADER_FILE)));
    assert!(refused.map(|error| error.to_string().contains(SETTING_COST_LOADER_FILE)).unwrap_or(false));
    settings.insert(SETTING_COST_LOADER_FILE.to_owned(), "/l".to_owned());
    let found = cost_files_of(&settings, &[Module::Cost])?.ok_or("no files")?;
    assert_eq!((found.reader_file, found.loader_file), (PathBuf::from("/r"), PathBuf::from("/l")));
    for key in [SETTING_COST_READER_FILE, SETTING_COST_LOADER_FILE] {
        assert!(start_only_keys(Selected::default()).contains(&key), "{key}");
    }
    assert!(start_only_keys(Selected {
        cost_selected: true,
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
    fs::write(&module_file, crate::fixture::module_text("cost", &pg_file))?;
    let (opened, _pg) = alerts::settings::open_pg_engine_as(&module_file, new_listener(), ACTOR)?;
    let refused = module_router(Module::Cost, &Arc::new(opened), &Arc::new(Semaphore::new(1)), Runtimes::default());
    assert_eq!(refused.err(), Some(PlatformError::MissingCostRuntime));
    Ok(())
}


#[test]
fn the_backend_holds_the_reader_and_the_module_pool_replaces_its_own() -> TestResult {
    let prepared = setup()?;
    let runtime = open(&prepared.files, TENANT)?;
    assert_eq!(runtime.backend.config.user, READER_USER);
    assert_eq!(runtime.backend.config.tenant, TENANT);
    assert_eq!(runtime.backend.permits.available_permits(), MAX_COST_READS);
    let module_pool = Arc::new(Semaphore::new(1));
    let _router: axum::Router<SharedState> = cost_mounted(&runtime, &module_pool);
    Ok(())
}


fn count_file(path: &Path) -> PathBuf {
    path.with_extension("count")
}


fn counted_load(path: &Path) -> Result<CostLoadConfig, ConfigError> {
    fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(count_file(path))
        .and_then(|mut counter| counter.write_all(&[1]))
        .map_err(|error| ConfigError::WatchedFile {
            file: "counter".to_owned(),
            reason: error.to_string(),
        })?;
    load_file(path)
}


#[test]
fn each_file_is_read_exactly_once() -> TestResult {
    let prepared = setup()?;
    open_cost(&prepared.files, TENANT, counted_load, counted_load)?;
    assert_eq!(fs::read(count_file(&prepared.files.reader_file))?.len(), 1);
    assert_eq!(fs::read(count_file(&prepared.files.loader_file))?.len(), 1);
    Ok(())
}


fn refusal_of(reader: &str, loader: &str, tenant: &str) -> Result<Option<PlatformError>, TestError> {
    let prepared = setup_with(reader, loader)?;
    let refused = open(&prepared.files, tenant).err();
    refused.iter().for_each(|error| {
        let text = format!("{error} {error:?}");
        assert!(!text.contains(MARKER), "{text}");
        assert!(!text.contains(&prepared.dir.path().display().to_string()), "{text}");
    });
    Ok(refused)
}


#[test]
fn a_reader_sharing_the_loader_user_is_refused_by_name() -> TestResult {
    let refused = refusal_of(&settings_text(LOADER_USER, TENANT), &settings_text(LOADER_USER, TENANT), TENANT)?;
    assert_eq!(refused, Some(PlatformError::CostReader));
    Ok(())
}


#[test]
fn a_slow_reader_timeout_is_refused() -> TestResult {
    let slow = format!("{}timeout_ms: {TOO_SLOW_MS}\n", settings_text(READER_USER, TENANT));
    assert_eq!(
        refusal_of(&slow, &settings_text(LOADER_USER, TENANT), TENANT)?,
        Some(PlatformError::CostReader)
    );
    Ok(())
}


#[test]
fn a_loader_file_of_another_tenant_is_refused_byte_for_byte() -> TestResult {
    let reader = settings_text(READER_USER, TENANT);
    let other = refusal_of(&reader, &settings_text(LOADER_USER, "globex"), TENANT)?;
    assert_eq!(other, Some(PlatformError::CostLoaderTenantMismatch));
    let case = refusal_of(&reader, &settings_text(LOADER_USER, "Acme"), TENANT)?;
    assert_eq!(case, Some(PlatformError::CostLoaderTenantMismatch));
    Ok(())
}


#[test]
fn a_reader_file_of_another_tenant_is_refused_byte_for_byte() -> TestResult {
    let loader = settings_text(LOADER_USER, TENANT);
    let other = refusal_of(&settings_text(READER_USER, "globex"), &loader, TENANT)?;
    assert_eq!(other, Some(PlatformError::CostReaderTenantMismatch));
    let case = refusal_of(&settings_text(READER_USER, "Acme"), &loader, TENANT)?;
    assert_eq!(case, Some(PlatformError::CostReaderTenantMismatch));
    Ok(())
}


#[test]
fn an_unknown_key_in_either_file_is_an_invalid_file_and_names_no_text() -> TestResult {
    let reader = format!("{}{MARKER}: 1\n", settings_text(READER_USER, TENANT));
    assert_eq!(
        refusal_of(&reader, &settings_text(LOADER_USER, TENANT), TENANT)?,
        Some(PlatformError::CostFile {
            key: SETTING_COST_READER_FILE,
            reason: "is invalid"
        })
    );
    let loader = format!("{}{MARKER}: 1\n", settings_text(LOADER_USER, TENANT));
    assert_eq!(
        refusal_of(&settings_text(READER_USER, TENANT), &loader, TENANT)?,
        Some(PlatformError::CostFile {
            key: SETTING_COST_LOADER_FILE,
            reason: "is invalid"
        })
    );
    Ok(())
}


#[test]
fn a_missing_a_fifo_and_an_oversized_file_cannot_be_read() -> TestResult {
    let prepared = setup()?;
    fs::remove_file(&prepared.files.reader_file)?;
    let readable = PlatformError::CostFile {
        key: SETTING_COST_READER_FILE,
        reason: "cannot be read",
    };
    assert_eq!(open(&prepared.files, TENANT).err(), Some(readable));
    let fifo = Command::new("mkfifo").arg(&prepared.files.reader_file).status()?;
    assert!(fifo.success());
    assert!(matches!(
        open(&prepared.files, TENANT).err(),
        Some(PlatformError::CostFile {
            key: SETTING_COST_READER_FILE,
            ..
        })
    ));
    fs::remove_file(&prepared.files.reader_file)?;
    fs::File::create(&prepared.files.reader_file)?.set_len(MAX_FILE_BYTES + 1)?;
    assert_eq!(
        open(&prepared.files, TENANT).err(),
        Some(PlatformError::CostFile {
            key: SETTING_COST_READER_FILE,
            reason: "cannot be read"
        })
    );
    Ok(())
}


#[test]
fn a_fifo_loader_file_is_refused_by_its_key() -> TestResult {
    let prepared = setup()?;
    fs::remove_file(&prepared.files.loader_file)?;
    let fifo = Command::new("mkfifo").arg(&prepared.files.loader_file).status()?;
    assert!(fifo.success());
    assert!(matches!(
        open(&prepared.files, TENANT).err(),
        Some(PlatformError::CostFile {
            key: SETTING_COST_LOADER_FILE,
            ..
        })
    ));
    Ok(())
}


#[test]
fn a_missing_password_file_or_an_unusable_ca_is_refused_without_the_path() -> TestResult {
    let prepared = setup()?;
    let pass = prepared.dir.path().join("reader.pass");
    fs::remove_file(&pass)?;
    let refused = open(&prepared.files, TENANT).err();
    assert_eq!(refused, Some(PlatformError::CostSecrets));
    let text = refused.map(|error| format!("{error} {error:?}")).ok_or("no refusal")?;
    assert!(!text.contains("reader.pass"));
    fs::write(&pass, "secret\n")?;
    private(&pass)?;
    let with_ca = format!(
        "{}ca_file: {}\n",
        settings_text(READER_USER, TENANT).replace("PASS", &pass.display().to_string()),
        prepared.dir.path().join("missing.pem").display()
    );
    fs::write(&prepared.files.reader_file, with_ca)?;
    assert_eq!(open(&prepared.files, TENANT).err(), Some(PlatformError::CostSecrets));
    Ok(())
}


#[test]
fn a_fifo_ca_file_is_refused_without_blocking() -> TestResult {
    let prepared = setup()?;
    let pass = prepared.dir.path().join("reader.pass");
    let ca = prepared.dir.path().join("ca.pem");
    let fifo = Command::new("mkfifo").arg(&ca).status()?;
    assert!(fifo.success());
    let with_ca = format!(
        "{}ca_file: {}\n",
        settings_text(READER_USER, TENANT).replace("PASS", &pass.display().to_string()),
        ca.display()
    );
    fs::write(&prepared.files.reader_file, with_ca)?;
    assert_eq!(open(&prepared.files, TENANT).err(), Some(PlatformError::CostSecrets));
    Ok(())
}
