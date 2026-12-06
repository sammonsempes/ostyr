use crate::fixture::{body_json, call, config_in, login, seed_accounts, ANALYST, AUDITOR, PG_TEXT, READER, RESPONDER};
use crate::types::{TestError, TestResult};
use axum::body::Body;
use axum::http::StatusCode;
use axum::Router;
use core_api::routes::build_router;
use core_api::server::new_listener;
use core_api::state::build_state_from_files;
use core_api::types::SharedState;
use core_config::error::ConfigError;
use core_config::load::load_file;
use core_config::parse::MAX_FILE_BYTES;
use core_config::types::SettingsMap;
use intel_feeds::api::MAX_IOC_READS;
use intel_feeds::api_model::{IocBackend, IocItem, IocPage, IocRequest, IocSkips};
use intel_feeds::config::FeedsFile;
use intel_feeds::export_config::ExportReader;
use intel_feeds::model::IocType;
use intel_feeds::read::ReadError;
use platform::error::PlatformError;
use platform::intel::{
    intel_files_of, intel_mounted, open_intel, IntelFiles, IntelRuntime, SETTING_INTEL_LOADER_FEEDS_FILE, SETTING_INTEL_READER_FILE,
};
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
use time::OffsetDateTime;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;


const TENANT: &str = "acme";


const READER_USER: &str = "reader_acme";


const LOADER_USER: &str = "loader_acme";


const HANG_GUARD: Duration = Duration::from_secs(30);


const ENTERED: &str = "entered";


const GATE: &str = "gate";


const PARALLEL_READS: usize = 24;


const CONFIDENCE: u8 = 80;


const OWNER_ONLY: u32 = 0o600;


const MARKER: &str = "marker-secret-text";


fn reader_text(user: &str) -> String {
    format!("url: http://127.0.0.1:8123\nuser: {user}\npassword_file: PASS\ndatabase: ostyr\ntable: iocs\n",)
}


fn feeds_text(user: &str, tenant: &str) -> String {
    format!(
        "feeds: []\nclickhouse:\n  url: http://127.0.0.1:8123\n  user: {user}\n  password_file: LOADERPASS\n  database: ostyr\n  table: iocs\n  dictionary: iocs_dict\n  tenant: {tenant}\n",
    )
}


struct Setup {
    dir: TempDir,
    files: IntelFiles,
}


fn private(path: &Path) -> Result<(), TestError> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(OWNER_ONLY))?;
    Ok(())
}


fn setup_with(reader: &str, feeds: &str) -> Result<Setup, TestError> {
    let dir = tempdir()?;
    let pass = dir.path().join("reader.pass");
    fs::write(&pass, "secret\n")?;
    private(&pass)?;
    let files = IntelFiles {
        reader_file: dir.path().join("reader.yaml"),
        loader_feeds_file: dir.path().join("feeds.yaml"),
    };
    fs::write(&files.reader_file, reader.replace("PASS", &pass.display().to_string()))?;
    fs::write(&files.loader_feeds_file, feeds.replace("LOADERPASS", &pass.display().to_string()))?;
    Ok(Setup { dir, files })
}


fn setup() -> Result<Setup, TestError> {
    setup_with(&reader_text(READER_USER), &feeds_text(LOADER_USER, TENANT))
}


fn open(files: &IntelFiles, tenant: &str) -> Result<IntelRuntime, PlatformError> {
    open_intel(files, tenant, load_file, load_file)
}


fn echo_read(reader: &ExportReader, tenant: &str, _now: OffsetDateTime, request: &IocRequest) -> Result<IocPage, ReadError> {
    Ok(IocPage {
        items: vec![IocItem {
            ioc_type: request.kind.unwrap_or(IocType::Domain),
            value: format!("{tenant}.example"),
            tlp_rank: 0,
            confidence: CONFIDENCE,
            feed: Some(reader.user.clone()),
            first_seen: OffsetDateTime::UNIX_EPOCH,
            last_seen: OffsetDateTime::UNIX_EPOCH,
            expires_at: OffsetDateTime::UNIX_EPOCH,
        }],
        skipped: IocSkips::default(),
        next: None,
        more: false,
    })
}


fn held_read(reader: &ExportReader, tenant: &str, now: OffsetDateTime, request: &IocRequest) -> Result<IocPage, ReadError> {
    let dir = reader.password_file.parent().ok_or(ReadError::MalformedReply)?;
    fs::OpenOptions::new()
        .write(true)
        .open(dir.join(ENTERED))
        .and_then(|mut entered| entered.write_all(&[1]))
        .map_err(|_| ReadError::MalformedReply)?;
    let mut released = [u8::MIN; 1];
    fs::File::open(dir.join(GATE))
        .and_then(|mut gate| gate.read_exact(&mut released))
        .map_err(|_| ReadError::MalformedReply)?;
    echo_read(reader, tenant, now, request)
}


struct Site {
    setup: Setup,
    router: Router,
    permits: Arc<Semaphore>,
}


fn site(module_tenant: &str, read: fn(&ExportReader, &str, OffsetDateTime, &IocRequest) -> Result<IocPage, ReadError>) -> Result<Site, TestError> {
    let setup = setup_with(&reader_text(READER_USER), &feeds_text(LOADER_USER, module_tenant))?;
    let config = config_in(&setup.dir)?;
    seed_accounts(&config)?;
    let pg_file = setup.dir.path().join("pg.yaml");
    fs::write(&pg_file, PG_TEXT)?;
    let module_file = setup.dir.path().join("platform.yaml");
    fs::write(&module_file, crate::fixture::module_text("intel", &pg_file))?;
    let loaded = core_config::load::load_module(&module_file)?;
    let selected = modules_of(&loaded.settings)?;
    let (opened, _pg) = alerts::settings::open_pg_engine_as(&module_file, new_listener(), ACTOR)?;
    let opened_runtime = open(&setup.files, module_tenant)?;
    let runtime = IntelRuntime {
        backend: IocBackend {
            read,
            ..opened_runtime.backend
        },
    };
    let permits = module_semaphores(&selected);
    let held = Arc::clone(&permits.iter().find(|(module, _)| *module == Module::Intel).ok_or("no permits")?.1);
    let (parts, access, documents) = module_parts(
        &selected,
        &Arc::new(opened),
        &permits,
        Runtimes {
            intel: Some(&runtime),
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


async fn get_iocs(router: &Router, token: &str, query: &str) -> Result<(StatusCode, serde_json::Value), TestError> {
    let response = call(router, "GET", &format!("/intel/iocs{query}"), Some(token), Body::empty()).await?;
    let status = response.status();
    Ok((status, body_json(response).await?))
}


fn code_of(body: &serde_json::Value) -> Option<&str> {
    body.get("error").and_then(|error| error.get("code")).and_then(serde_json::Value::as_str)
}


#[tokio::test]
async fn an_analyst_reads_the_module_tenant_iocs_and_the_permit_is_released() -> TestResult {
    let fixed = site(TENANT, echo_read)?;
    let token = login(&fixed.router, ANALYST).await?;
    let (status, body) = get_iocs(&fixed.router, &token, "?limit=5&kind=url").await?;
    assert_eq!(status, StatusCode::OK);
    let item = body.get("items").and_then(|items| items.get(0)).ok_or("no item")?;
    assert_eq!(item.get("value").and_then(serde_json::Value::as_str), Some("acme.example"));
    assert_eq!(item.get("feed").and_then(serde_json::Value::as_str), Some(READER_USER));
    assert_eq!(item.get("type").and_then(serde_json::Value::as_str), Some("url"));
    assert_eq!(fixed.permits.available_permits(), MAX_IOC_READS);
    assert!(fixed.setup.dir.path().exists());
    Ok(())
}


#[tokio::test]
async fn the_roles_without_alerts_read_and_anonymous_callers_never_reach_the_read() -> TestResult {
    let fixed = site(TENANT, held_read)?;
    let held = Arc::clone(&fixed.permits).try_acquire_many_owned(u32::try_from(MAX_IOC_READS)?)?;
    drop(held);
    let reader_token = login(&fixed.router, READER).await?;
    let (status, body) = get_iocs(&fixed.router, &reader_token, "").await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(body.get("items").is_none());
    assert_eq!(
        call(&fixed.router, "GET", "/intel/iocs", None, Body::empty()).await?.status(),
        StatusCode::UNAUTHORIZED
    );
    let analyst = login(&fixed.router, ANALYST).await?;
    assert_eq!(
        call(&fixed.router, "POST", "/intel/iocs", Some(&analyst), Body::empty()).await?.status(),
        StatusCode::FORBIDDEN
    );
    for user in [AUDITOR, RESPONDER] {
        let token = login(&fixed.router, user).await?;
        assert_eq!(get_iocs(&fixed.router, &token, "?limit=0").await?.0, StatusCode::BAD_REQUEST, "{user}");
    }
    assert!(module_document(Module::Intel).paths.paths.contains_key("/intel/iocs"));
    Ok(())
}


#[tokio::test]
async fn another_tenant_identity_is_404_without_a_read_and_a_query_tenant_is_refused() -> TestResult {
    let fixed = site("globex", held_read)?;
    let token = login(&fixed.router, ANALYST).await?;
    let (status, body) = tokio::time::timeout(HANG_GUARD, get_iocs(&fixed.router, &token, "")).await??;
    assert_eq!((status, code_of(&body)), (StatusCode::NOT_FOUND, Some("intel_not_configured")));
    let (status_query, body_query) = get_iocs(&fixed.router, &token, "?tenant=globex").await?;
    assert_eq!((status_query, code_of(&body_query)), (StatusCode::BAD_REQUEST, Some("bad_request")));
    assert_eq!(fixed.permits.available_permits(), MAX_IOC_READS);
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
async fn twenty_four_parallel_reads_against_eight_permits_serve_eight_and_refuse_sixteen_as_busy() -> TestResult {
    let fixed = site(TENANT, held_read)?;
    let token = login(&fixed.router, ANALYST).await?;
    let mut release = open_both(fixed.setup.dir.path())?;
    let mut tasks = JoinSet::new();
    (0..PARALLEL_READS).for_each(|_| {
        let router = fixed.router.clone();
        let bearer = token.clone();
        tasks.spawn(async move {
            get_iocs(&router, &bearer, "")
                .await
                .map(|(status, body)| (status, code_of(&body).map(str::to_owned)))
                .map_err(|error| error.to_string())
        });
    });
    let mut entered_reader = release.entered.try_clone()?;
    let entered = tokio::time::timeout(
        HANG_GUARD,
        tokio::task::spawn_blocking(move || {
            let mut bytes = [u8::MIN; MAX_IOC_READS];
            entered_reader.read_exact(&mut bytes)
        }),
    )
    .await;
    assert!(entered.is_ok());
    for _ in 0..PARALLEL_READS - MAX_IOC_READS {
        let refused = tokio::time::timeout(HANG_GUARD, tasks.join_next()).await?.ok_or("no task")???;
        assert_eq!(refused, (StatusCode::SERVICE_UNAVAILABLE, Some("intel_busy".to_owned())));
    }
    assert_eq!(fixed.permits.available_permits(), 0);
    release.gate.write_all(&[1; MAX_IOC_READS])?;
    for _ in 0..MAX_IOC_READS {
        let served = tokio::time::timeout(HANG_GUARD, tasks.join_next()).await?.ok_or("no task")???;
        assert_eq!(served, (StatusCode::OK, None));
    }
    assert_eq!(fixed.permits.available_permits(), MAX_IOC_READS);
    Ok(())
}


#[test]
fn the_module_is_named_capped_by_the_read_limit_and_holds_no_pg_connection() -> TestResult {
    assert_eq!(module_of("intel"), Some(Module::Intel));
    assert_eq!(module_name(Module::Intel), "intel");
    assert_eq!(module_cap(Module::Intel), MAX_IOC_READS);
    assert_eq!(pg_cap(Module::Intel), NO_PG_CAP);
    assert_eq!(refusal_status(Module::Intel), StatusCode::SERVICE_UNAVAILABLE);
    Ok(())
}


#[test]
fn the_two_files_are_required_only_with_intel_and_are_start_only_with_the_tenant_pinned() -> TestResult {
    let mut settings = SettingsMap::new();
    assert!(intel_files_of(&settings, &[Module::Alerts])?.is_none());
    assert_eq!(
        intel_files_of(&settings, &[Module::Intel]).err(),
        Some(PlatformError::MissingIntelSetting(SETTING_INTEL_READER_FILE))
    );
    settings.insert(SETTING_INTEL_READER_FILE.to_owned(), "/r".to_owned());
    let refused = intel_files_of(&settings, &[Module::Intel]).err();
    assert_eq!(refused, Some(PlatformError::MissingIntelSetting(SETTING_INTEL_LOADER_FEEDS_FILE)));
    assert!(refused
        .map(|error| error.to_string().contains(SETTING_INTEL_LOADER_FEEDS_FILE))
        .unwrap_or(false));
    settings.insert(SETTING_INTEL_LOADER_FEEDS_FILE.to_owned(), "/f".to_owned());
    let found = intel_files_of(&settings, &[Module::Intel])?.ok_or("no files")?;
    assert_eq!((found.reader_file, found.loader_feeds_file), (PathBuf::from("/r"), PathBuf::from("/f")));
    for key in [SETTING_INTEL_READER_FILE, SETTING_INTEL_LOADER_FEEDS_FILE] {
        assert!(start_only_keys(Selected::default()).contains(&key), "{key}");
    }
    assert!(start_only_keys(Selected {
        intel_selected: true,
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
    fs::write(&module_file, crate::fixture::module_text("intel", &pg_file))?;
    let (opened, _pg) = alerts::settings::open_pg_engine_as(&module_file, new_listener(), ACTOR)?;
    let refused = module_router(Module::Intel, &Arc::new(opened), &Arc::new(Semaphore::new(1)), Runtimes::default());
    assert_eq!(refused.err(), Some(PlatformError::MissingIntelRuntime));
    Ok(())
}


#[test]
fn the_backend_holds_exactly_the_module_tenant_and_the_module_pool_replaces_its_own() -> TestResult {
    let prepared = setup()?;
    let runtime = open(&prepared.files, TENANT)?;
    assert_eq!(runtime.backend.readers.keys().map(String::as_str).collect::<Vec<_>>(), vec![TENANT]);
    assert_eq!(runtime.backend.readers.get(TENANT).map(|reader| reader.user.as_str()), Some(READER_USER));
    assert_eq!(runtime.backend.permits.available_permits(), MAX_IOC_READS);
    let module_pool = Arc::new(Semaphore::new(1));
    let _router: axum::Router<SharedState> = intel_mounted(&runtime, &module_pool);
    Ok(())
}


fn count_file(path: &Path) -> PathBuf {
    path.with_extension("count")
}


fn bump(path: &Path) -> Result<(), ConfigError> {
    fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(count_file(path))
        .and_then(|mut counter| counter.write_all(&[1]))
        .map_err(|error| ConfigError::WatchedFile {
            file: "counter".to_owned(),
            reason: error.to_string(),
        })
}


fn counted_reader(path: &Path) -> Result<ExportReader, ConfigError> {
    bump(path)?;
    load_file(path)
}


fn counted_feeds(path: &Path) -> Result<FeedsFile, ConfigError> {
    bump(path)?;
    load_file(path)
}


#[test]
fn each_file_is_read_exactly_once() -> TestResult {
    let prepared = setup()?;
    open_intel(&prepared.files, TENANT, counted_reader, counted_feeds)?;
    assert_eq!(fs::read(count_file(&prepared.files.reader_file))?.len(), 1);
    assert_eq!(fs::read(count_file(&prepared.files.loader_feeds_file))?.len(), 1);
    Ok(())
}


fn refusal_of(reader: &str, feeds: &str, tenant: &str) -> Result<Option<PlatformError>, TestError> {
    let prepared = setup_with(reader, feeds)?;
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
    let refused = refusal_of(&reader_text(LOADER_USER), &feeds_text(LOADER_USER, TENANT), TENANT)?;
    assert_eq!(refused, Some(PlatformError::IntelReader));
    Ok(())
}


#[test]
fn a_loader_file_of_another_tenant_or_without_a_clickhouse_section_is_refused() -> TestResult {
    let other = refusal_of(&reader_text(READER_USER), &feeds_text(LOADER_USER, "globex"), TENANT)?;
    assert_eq!(other, Some(PlatformError::IntelLoaderTenantMismatch));
    let case = refusal_of(&reader_text(READER_USER), &feeds_text(LOADER_USER, "Acme"), TENANT)?;
    assert_eq!(case, Some(PlatformError::IntelLoaderTenantMismatch));
    let none = refusal_of(&reader_text(READER_USER), "feeds: []\n", TENANT)?;
    assert_eq!(none, Some(PlatformError::IntelLoaderMissing));
    Ok(())
}


#[test]
fn an_unknown_key_in_either_file_is_an_invalid_file_and_names_no_text() -> TestResult {
    let reader = format!("{}{MARKER}: 1\n", reader_text(READER_USER));
    assert_eq!(
        refusal_of(&reader, &feeds_text(LOADER_USER, TENANT), TENANT)?,
        Some(PlatformError::IntelFile {
            key: SETTING_INTEL_READER_FILE,
            reason: "is invalid"
        })
    );
    let feeds = format!("{}{MARKER}: 1\n", feeds_text(LOADER_USER, TENANT));
    assert_eq!(
        refusal_of(&reader_text(READER_USER), &feeds, TENANT)?,
        Some(PlatformError::IntelFile {
            key: SETTING_INTEL_LOADER_FEEDS_FILE,
            reason: "is invalid"
        })
    );
    Ok(())
}


#[test]
fn a_missing_a_fifo_and_an_oversized_file_cannot_be_read() -> TestResult {
    let prepared = setup()?;
    fs::remove_file(&prepared.files.reader_file)?;
    let readable = PlatformError::IntelFile {
        key: SETTING_INTEL_READER_FILE,
        reason: "cannot be read",
    };
    assert_eq!(open(&prepared.files, TENANT).err(), Some(readable));
    let fifo = Command::new("mkfifo").arg(&prepared.files.reader_file).status()?;
    assert!(fifo.success());
    assert!(matches!(
        open(&prepared.files, TENANT).err(),
        Some(PlatformError::IntelFile {
            key: SETTING_INTEL_READER_FILE,
            ..
        })
    ));
    fs::remove_file(&prepared.files.reader_file)?;
    fs::File::create(&prepared.files.reader_file)?.set_len(MAX_FILE_BYTES + 1)?;
    assert_eq!(
        open(&prepared.files, TENANT).err(),
        Some(PlatformError::IntelFile {
            key: SETTING_INTEL_READER_FILE,
            reason: "cannot be read"
        })
    );
    Ok(())
}


#[test]
fn a_missing_password_file_or_an_unusable_ca_is_refused_without_the_path() -> TestResult {
    let prepared = setup()?;
    let pass = prepared.dir.path().join("reader.pass");
    fs::remove_file(&pass)?;
    let refused = open(&prepared.files, TENANT).err();
    assert_eq!(refused, Some(PlatformError::IntelSecrets));
    let text = refused.map(|error| format!("{error} {error:?}")).ok_or("no refusal")?;
    assert!(!text.contains("reader.pass"));
    fs::write(&pass, "secret\n")?;
    private(&pass)?;
    let with_ca = format!(
        "{}ca_file: {}\n",
        reader_text(READER_USER).replace("PASS", &pass.display().to_string()),
        prepared.dir.path().join("missing.pem").display()
    );
    fs::write(&prepared.files.reader_file, with_ca)?;
    assert_eq!(open(&prepared.files, TENANT).err(), Some(PlatformError::IntelSecrets));
    Ok(())
}
