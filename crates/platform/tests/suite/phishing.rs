use crate::fixture::config_in;
use crate::types::{TestError, TestResult};
use axum::body::{to_bytes, Body};
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use axum::Router;
use core_api::routes::{build_router, route_key};
use core_api::server::new_listener;
use core_api::state::build_state_from_files;
use core_api::types::SharedState;
use core_api::types::{SharedListener, StartupReloadFn};
use core_config::load::load_module;
use core_config::reload::ReloadEngine;
use core_config::reload::{current_config, reload, ReloadOutcome};
use phishing_report::error::TriageError;
use phishing_report::isolate::{Isolation, PRLIMIT_PROGRAM};
use phishing_report::settings::PhishingSettings;
use platform::error::PlatformError;
use platform::merge::{module_access, module_document, module_parts, modules_of, start_only_keys, Runtimes, Selected, ACTOR};
use platform::model::Module;
use platform::permits::{module_cap, module_name, module_semaphores, SMALL_CAP};
use platform::phishing::{
    child_requested, collector_loader, isolation_of, open_phishing_module, phishing_files_of, phishing_isolation, phishing_startup,
    require_collector, PhishingFiles, PhishingRuntime, SETTING_PHISHING_SETTINGS,
};
use platform::traces::{hand_over_under_gate, require_tls, senders_startup, SETTING_SENDERS_FILE};
use sha2::{Digest, Sha256};
use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tempfile::{tempdir, TempDir};
use tower::ServiceExt;
use traces_ingest::types::SenderTable;


const CHILD_PROGRAM: &str = env!("CARGO_BIN_EXE_ostyr-platform");


const COLLECTOR: &str = "mailbox";


const TRACE_SENDER: &str = "tracer";


const COLLECTOR_TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";


const ROTATED_TOKEN: &str = "2222222222222222222222222222222222222222222222222222222222222222";


const TRACE_TOKEN: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";


const SETTINGS_TEXT: &str = "collectors:\n  - mailbox\ninternal_domains:\n  - corp.test\ntrusted_authserv_ids:\n  - mx.corp.test\n";


const NO_COLLECTOR_TEXT: &str = "collectors:\ninternal_domains:\n  - corp.test\ntrusted_authserv_ids:\n  - mx.corp.test\n";


const REPORTS_PATH: &str = "/phishing/reports";


const READ_LIMIT: usize = 1_048_576;


const MAIL: &str = "From: alice@corp.test\nTo: soc@corp.test\nSubject: report\n\nsee http://evil.test/x\n";


struct Site {
    _dir: TempDir,
    router: Router,
    state: SharedState,
    runtime: PhishingRuntime,
    files: PhishingFiles,
}


fn digest_of(token: &str) -> String {
    format!("{:x}", Sha256::digest(token.as_bytes()))
}


fn senders_text() -> String {
    format!(
        "senders:\n  - name: {COLLECTOR}\n    token_sha256: {}\n  - name: {TRACE_SENDER}\n    token_sha256: {}\n",
        digest_of(COLLECTOR_TOKEN),
        digest_of(TRACE_TOKEN)
    )
}


fn files_in(dir: &Path, settings_text: &str) -> Result<PhishingFiles, TestError> {
    let files = PhishingFiles {
        settings: dir.join("phishing.yaml"),
        senders: dir.join("senders.yaml"),
    };
    fs::write(&files.settings, settings_text)?;
    fs::write(&files.senders, senders_text())?;
    Ok(files)
}


fn child_isolation() -> Isolation {
    Isolation {
        prlimit: PRLIMIT_PROGRAM.into(),
        program: CHILD_PROGRAM.into(),
    }
}


fn site(modules: &str, selected: &[Module]) -> Result<Site, TestError> {
    let dir = tempdir()?;
    let config = config_in(&dir)?;
    let files = files_in(dir.path(), SETTINGS_TEXT)?;
    let pg_file = dir.path().join("pg.yaml");
    fs::write(
        &pg_file,
        "host: 127.0.0.1\nport: 1\ndatabase: ostyr\nuser: ostyr\npassword_file: /run/pg.pass\nca_file: /run/ca.pem\n",
    )?;
    let module_file = dir.path().join("platform.yaml");
    fs::write(
        &module_file,
        format!(
            "name: platform\nversion: \"1\"\ntenant: acme\nsettings:\n  modules: \"{modules}\"\n  pg_settings: {}\n",
            pg_file.display()
        ),
    )?;
    let listener = new_listener();
    let (opened, _pg) = alerts::settings::open_pg_engine_as(&module_file, listener.clone(), ACTOR)?;
    let runtime = open_phishing_module(&files, "acme", "platform", &listener, child_isolation())?;
    let (extra, access, documents) = module_parts(
        selected,
        &Arc::new(opened),
        &module_semaphores(selected),
        Runtimes {
            phishing: Some(&runtime),
            ..Runtimes::default()
        },
    )?;
    let state: SharedState = Arc::new(build_state_from_files(&config, access, documents)?);
    listener.state.get_or_init(|| state.clone());
    assert!(matches!(phishing_startup(listener.clone(), runtime.clone())(), ReloadOutcome::Unchanged));
    Ok(Site {
        _dir: dir,
        state: state.clone(),
        router: build_router(state, extra),
        runtime,
        files,
    })
}


async fn post(router: &Router, token: &str, body: &str) -> Result<(StatusCode, String), TestError> {
    let mut request = Request::builder()
        .method("POST")
        .uri(REPORTS_PATH)
        .header("content-type", "message/rfc822")
        .header("authorization", format!("Bearer {token}"))
        .body(Body::from(body.to_owned()))?;
    let source: SocketAddr = "127.0.0.1:40003".parse()?;
    request.extensions_mut().insert(ConnectInfo(source));
    let response = router.clone().oneshot(request).await?;
    let status = response.status();
    let bytes = to_bytes(response.into_body(), READ_LIMIT).await?;
    Ok((status, String::from_utf8_lossy(&bytes).into_owned()))
}


#[tokio::test]
async fn a_collector_reaches_the_backend_and_the_failing_store_is_the_fixed_500() -> TestResult {
    let site = site("phishing", &[Module::Phishing])?;
    let (status, body) = post(&site.router, COLLECTOR_TOKEN, MAIL).await?;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert!(body.contains("internal_error"), "{body}");
    Ok(())
}


#[tokio::test]
async fn a_senders_reload_replaces_the_table_core_api_admits_from() -> TestResult {
    let site = site("phishing", &[Module::Phishing])?;
    let rotated = "1111111111111111111111111111111111111111111111111111111111111111";
    fs::write(
        &site.files.senders,
        format!("senders:\n  - name: {COLLECTOR}\n    token_sha256: {}\n", digest_of(rotated)),
    )?;
    assert!(matches!(reload(&site.runtime.senders), ReloadOutcome::Applied { .. }));
    let (old, _old_body) = post(&site.router, COLLECTOR_TOKEN, MAIL).await?;
    assert_eq!(old, StatusCode::UNAUTHORIZED);
    let (new, _new_body) = post(&site.router, rotated, MAIL).await?;
    assert_eq!(new, StatusCode::INTERNAL_SERVER_ERROR);
    Ok(())
}


#[tokio::test]
async fn a_trace_sender_of_the_shared_table_is_refused_by_the_collector_list() -> TestResult {
    let site = site("phishing", &[Module::Phishing])?;
    let (status, body) = post(&site.router, TRACE_TOKEN, MAIL).await?;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body.contains("sender_not_allowed"), "{body}");
    Ok(())
}


const BOTH_COLLECTORS_TEXT: &str =
    "collectors:\n  - mailbox\n  - tracer\ninternal_domains:\n  - corp.test\ntrusted_authserv_ids:\n  - mx.corp.test\n";


#[tokio::test]
async fn the_startup_push_and_each_reload_decide_which_sender_reaches_the_route() -> TestResult {
    let site = site("phishing", &[Module::Phishing])?;
    let (refused, body) = post(&site.router, TRACE_TOKEN, MAIL).await?;
    assert_eq!((refused, body.contains("sender_not_allowed")), (StatusCode::FORBIDDEN, true), "{body}");
    assert_eq!(site.state.sender_pool.permits.available_permits(), site.state.sender_pool.size as usize);
    assert!(site.state.sender_slots.lock().map_err(|_| "poisoned")?.values().all(|held| *held == 0));
    let (listed, _) = post(&site.router, COLLECTOR_TOKEN, MAIL).await?;
    assert_eq!(listed, StatusCode::INTERNAL_SERVER_ERROR);
    fs::write(&site.files.settings, BOTH_COLLECTORS_TEXT)?;
    assert!(matches!(reload(&site.runtime.settings), ReloadOutcome::Applied { .. }));
    let (added, _) = post(&site.router, TRACE_TOKEN, MAIL).await?;
    assert_eq!(added, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(admitted_names(&site)?, [COLLECTOR, TRACE_SENDER]);
    fs::write(&site.files.settings, SETTINGS_TEXT)?;
    assert!(matches!(reload(&site.runtime.settings), ReloadOutcome::Applied { .. }));
    assert_eq!(admitted_names(&site)?, [COLLECTOR]);
    let (removed, _) = post(&site.router, TRACE_TOKEN, MAIL).await?;
    assert_eq!(removed, StatusCode::FORBIDDEN);
    assert_eq!(site.state.sender_pool.permits.available_permits(), site.state.sender_pool.size as usize);
    fs::write(&site.files.settings, NO_COLLECTOR_TEXT)?;
    assert!(matches!(reload(&site.runtime.settings), ReloadOutcome::Refused { .. }));
    assert_eq!(admitted_names(&site)?, [COLLECTOR]);
    let (kept, _) = post(&site.router, COLLECTOR_TOKEN, MAIL).await?;
    assert_eq!(kept, StatusCode::INTERNAL_SERVER_ERROR);
    let (still, _) = post(&site.router, TRACE_TOKEN, MAIL).await?;
    assert_eq!(still, StatusCode::FORBIDDEN);
    Ok(())
}


fn admitted_names(site: &Site) -> Result<Vec<String>, TestError> {
    let table = site.state.mail_senders.load_full();
    let names = table.get(&route_key("POST", REPORTS_PATH)).ok_or("no list for the route")?;
    Ok(names.iter().cloned().collect())
}


#[test]
fn the_startup_hands_over_while_holding_the_reload_gate() -> TestResult {
    let dir = tempdir()?;
    let files = files_in(dir.path(), SETTINGS_TEXT)?;
    let runtime = open_phishing_module(&files, "acme", "platform", &new_listener(), child_isolation())?;
    let gate_was_free = std::sync::atomic::AtomicBool::new(true);
    hand_over_under_gate(&runtime.settings, &|_: &PhishingSettings| {
        gate_was_free.store(runtime.settings.gate.try_lock().is_ok(), std::sync::atomic::Ordering::SeqCst);
    });
    assert!(!gate_was_free.load(std::sync::atomic::Ordering::SeqCst));
    assert!(runtime.settings.gate.try_lock().is_ok());
    Ok(())
}


const WAIT_POLLS: u32 = 100;


const WAIT_STEP: Duration = Duration::from_millis(10);


/// Holds the engine gate, runs the startup closure beside it, then swaps the configuration in as a reload would: a startup that ignores the gate has already pushed the old one.
fn startup_waits_for_the_gate<Config: Send + Sync>(engine: &ReloadEngine<Config>, newer: Config, startup: &StartupReloadFn) -> TestResult {
    let serial = engine.gate.lock().map_err(|_| "gate poisoned")?;
    let outcome = std::thread::scope(|scope| {
        let handle = scope.spawn(startup);
        (0..WAIT_POLLS).find(|_| {
            std::thread::sleep(WAIT_STEP);
            handle.is_finished()
        });
        engine.current.store(Arc::new(newer));
        drop(serial);
        handle.join()
    });
    assert!(matches!(outcome.map_err(|_| "startup thread panicked")?, ReloadOutcome::Unchanged));
    Ok(())
}


fn newer_collectors(site: &Site) -> PhishingSettings {
    PhishingSettings {
        collectors: vec![COLLECTOR.to_owned(), TRACE_SENDER.to_owned()],
        ..(*current_config(&site.runtime.settings)).clone()
    }
}


fn listener_of(site: &Site) -> SharedListener {
    let listener = new_listener();
    listener.state.get_or_init(|| site.state.clone());
    listener
}


#[tokio::test]
async fn the_phishing_startup_closure_hands_the_collectors_over_under_the_gate() -> TestResult {
    let site = site("phishing", &[Module::Phishing])?;
    let startup = phishing_startup(listener_of(&site), site.runtime.clone());
    startup_waits_for_the_gate(&site.runtime.settings, newer_collectors(&site), &startup)?;
    assert_eq!(admitted_names(&site)?, [COLLECTOR, TRACE_SENDER]);
    Ok(())
}


#[tokio::test]
async fn the_phishing_startup_closure_hands_the_senders_over_under_the_gate() -> TestResult {
    let site = site("phishing", &[Module::Phishing])?;
    let startup = phishing_startup(listener_of(&site), site.runtime.clone());
    let newer: SenderTable = [(digest_of(ROTATED_TOKEN), COLLECTOR.to_owned())].into_iter().collect();
    startup_waits_for_the_gate(&site.runtime.senders, newer.clone(), &startup)?;
    assert_eq!(*site.state.senders.load_full(), newer);
    Ok(())
}


#[tokio::test]
async fn the_senders_startup_closure_hands_the_table_over_under_the_gate() -> TestResult {
    let site = site("phishing", &[Module::Phishing])?;
    let startup = senders_startup(listener_of(&site), Arc::clone(&site.runtime.senders));
    let newer: SenderTable = [(digest_of(ROTATED_TOKEN), COLLECTOR.to_owned())].into_iter().collect();
    startup_waits_for_the_gate(&site.runtime.senders, newer.clone(), &startup)?;
    assert_eq!(*site.state.senders.load_full(), newer);
    Ok(())
}


#[tokio::test]
async fn a_push_before_core_api_has_a_state_is_logged_and_hands_nothing_over() -> TestResult {
    let listener = new_listener();
    let dir = tempdir()?;
    let files = files_in(dir.path(), SETTINGS_TEXT)?;
    let runtime = open_phishing_module(&files, "acme", "platform", &listener, child_isolation())?;
    assert!(matches!(phishing_startup(listener, runtime)(), ReloadOutcome::Unchanged));
    Ok(())
}


#[tokio::test]
async fn a_module_left_out_does_not_mount_the_route() -> TestResult {
    let site = site("alerts", &[Module::Alerts])?;
    let (status, _body) = post(&site.router, COLLECTOR_TOKEN, MAIL).await?;
    assert!(
        status == StatusCode::FORBIDDEN || status == StatusCode::UNAUTHORIZED || status == StatusCode::NOT_FOUND,
        "{status}"
    );
    assert_ne!(status, StatusCode::INTERNAL_SERVER_ERROR);
    Ok(())
}


#[test]
fn the_access_table_and_the_document_name_the_one_route_once() -> TestResult {
    let access = module_access(Module::Phishing);
    assert_eq!(access.keys().map(String::as_str).collect::<Vec<_>>(), ["POST /phishing/reports"]);
    let document = module_document(Module::Phishing);
    assert_eq!(document.paths.paths.keys().map(String::as_str).collect::<Vec<_>>(), [REPORTS_PATH]);
    Ok(())
}


#[test]
fn the_module_has_a_small_cap_and_a_name_that_parses_back() -> TestResult {
    assert_eq!(module_cap(Module::Phishing), SMALL_CAP);
    assert_eq!(module_name(Module::Phishing), "phishing");
    assert_eq!(platform::merge::parse_modules("alerts, phishing")?, [Module::Alerts, Module::Phishing]);
    assert_eq!(
        platform::merge::parse_modules("phishing, phishing"),
        Err(PlatformError::DuplicateModule { index: 1 })
    );
    Ok(())
}


#[test]
fn the_migration_plan_lists_phishing_after_alerts() -> TestResult {
    let names = |modules: &[Module]| {
        platform::merge::migration_plan(modules)
            .iter()
            .map(|(namespace, _)| *namespace)
            .collect::<Vec<_>>()
    };
    assert_eq!(names(&[Module::Phishing, Module::Alerts]), ["alerts", "phishing"]);
    assert_eq!(names(&[Module::Phishing]), ["phishing"]);
    assert!(platform::merge::migration_plan(&[Module::Phishing])
        .iter()
        .all(|(_namespace, migrations)| !migrations.is_empty()));
    Ok(())
}


#[test]
fn the_module_without_a_runtime_is_refused_by_name() -> TestResult {
    let dir = tempdir()?;
    let pg_file = dir.path().join("pg.yaml");
    fs::write(
        &pg_file,
        "host: 127.0.0.1\nport: 1\ndatabase: ostyr\nuser: ostyr\npassword_file: /run/pg.pass\nca_file: /run/ca.pem\n",
    )?;
    let module_file = dir.path().join("platform.yaml");
    fs::write(
        &module_file,
        format!(
            "name: platform\nversion: \"1\"\ntenant: acme\nsettings:\n  modules: \"phishing\"\n  pg_settings: {}\n",
            pg_file.display()
        ),
    )?;
    let (opened, _pg) = alerts::settings::open_pg_engine_as(&module_file, new_listener(), ACTOR)?;
    let built = module_parts(
        &[Module::Phishing],
        &Arc::new(opened),
        &module_semaphores(&[Module::Phishing]),
        Runtimes::default(),
    );
    assert_eq!(built.err(), Some(PlatformError::MissingPhishingRuntime));
    Ok(())
}


fn settings_of(lines: &str, modules: &str) -> Result<core_config::types::SettingsMap, TestError> {
    let dir = tempdir()?;
    let module_file = dir.path().join("platform.yaml");
    fs::write(
        &module_file,
        format!("name: platform\nversion: \"1\"\ntenant: acme\nsettings:\n  modules: \"{modules}\"\n  pg_settings: /x\n{lines}"),
    )?;
    Ok(load_module(&module_file)?.settings)
}


#[test]
fn the_files_are_required_only_with_the_module_and_each_missing_key_is_named() -> TestResult {
    let both = format!("  {SETTING_PHISHING_SETTINGS}: /p.yaml\n  {SETTING_SENDERS_FILE}: /s.yaml\n");
    let only_settings = format!("  {SETTING_PHISHING_SETTINGS}: /p.yaml\n");
    let only_senders = format!("  {SETTING_SENDERS_FILE}: /s.yaml\n");
    let selected = [Module::Phishing];
    assert_eq!(phishing_files_of(&settings_of("", "alerts")?, &[Module::Alerts])?, None);
    assert_eq!(
        phishing_files_of(&settings_of(&both, "phishing")?, &selected)?,
        Some(PhishingFiles {
            settings: "/p.yaml".into(),
            senders: "/s.yaml".into()
        })
    );
    assert_eq!(
        phishing_files_of(&settings_of(&only_senders, "phishing")?, &selected),
        Err(PlatformError::MissingPhishingSettings)
    );
    assert_eq!(
        phishing_files_of(&settings_of(&only_settings, "phishing")?, &selected),
        Err(PlatformError::MissingSendersFile)
    );
    assert!(PlatformError::MissingPhishingSettings.to_string().contains(SETTING_PHISHING_SETTINGS));
    Ok(())
}


#[test]
fn start_without_a_collector_a_bad_file_or_a_missing_senders_file_is_refused() -> TestResult {
    let listener = new_listener();
    let dir = tempdir()?;
    let empty = files_in(dir.path(), NO_COLLECTOR_TEXT)?;
    let error = open_phishing_module(&empty, "acme", "platform", &listener, child_isolation())
        .err()
        .ok_or("opened")?;
    assert!(error.to_string().contains("at least one collector"), "{error}");
    let bad = files_in(dir.path(), "collectors: nope\n")?;
    assert!(open_phishing_module(&bad, "acme", "platform", &listener, child_isolation()).is_err());
    let good = files_in(dir.path(), SETTINGS_TEXT)?;
    fs::remove_file(&good.senders)?;
    assert!(open_phishing_module(&good, "acme", "platform", &listener, child_isolation()).is_err());
    let settings = phishing_report::settings::parse_settings(&mut std::io::Cursor::new(NO_COLLECTOR_TEXT), "x")?;
    assert!(require_collector(Path::new("x"), settings).is_err());
    assert!(collector_loader(dir.path().join("missing.yaml"))().is_err());
    Ok(())
}


#[test]
fn a_reload_without_a_collector_or_with_a_bad_file_keeps_the_old_settings() -> TestResult {
    let site = site("phishing", &[Module::Phishing])?;
    let before = current_config(&site.runtime.settings);
    fs::write(&site.files.settings, NO_COLLECTOR_TEXT)?;
    assert!(matches!(reload(&site.runtime.settings), ReloadOutcome::Refused { .. }));
    assert_eq!(current_config(&site.runtime.settings), before);
    fs::write(&site.files.settings, "collectors: nope\n")?;
    assert!(matches!(reload(&site.runtime.settings), ReloadOutcome::Refused { .. }));
    assert_eq!(current_config(&site.runtime.settings), before);
    let audit = fs::read_to_string(site._dir.path().join("audit.log"))?;
    assert!(audit.contains("config.reload"), "{audit}");
    Ok(())
}


#[test]
fn tls_and_the_settings_key_are_start_only_while_the_module_is_selected() -> TestResult {
    let plain = settings_of("", "phishing")?;
    assert_eq!(require_tls(&plain, &[Module::Phishing]), Err(PlatformError::TlsRequired));
    assert_eq!(require_tls(&plain, &[Module::Alerts]), Ok(()));
    let keys = start_only_keys(Selected::default());
    assert!(keys.contains(&SETTING_PHISHING_SETTINGS));
    Ok(())
}


#[test]
fn a_failed_executable_lookup_refuses_the_start_with_its_fixed_text() -> TestResult {
    let error = isolation_of(Err(TriageError::ChildProgram)).err().ok_or("accepted")?;
    assert_eq!(error, PlatformError::PhishingIsolation(TriageError::ChildProgram));
    assert!(error.to_string().contains("isolation program"));
    assert_eq!(
        isolation_of(Ok(child_isolation())).map(|isolation| isolation.prlimit),
        Ok(PRLIMIT_PROGRAM.into())
    );
    assert!(phishing_isolation().is_ok());
    Ok(())
}


#[test]
fn only_the_child_argument_first_asks_for_the_child() -> TestResult {
    let child = phishing_report::isolate::CHILD_ARGUMENT.to_owned();
    assert!(child_requested(std::slice::from_ref(&child)));
    assert!(!child_requested(&["module.yaml".to_owned(), child]));
    assert!(!child_requested(&[]));
    assert_eq!(modules_of(&settings_of("", "phishing")?)?, [Module::Phishing]);
    Ok(())
}
