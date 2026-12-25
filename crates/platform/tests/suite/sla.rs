use crate::commands_site::private_text;
use crate::fixture::{
    body_json, call, config_in, empty_permits, fixture, fixture_with_permits, login, module_text, seed_accounts, READER, RESPONDER,
};
use crate::types::{TestError, TestResult};
use alerts::error::StoreError as LeaseError;
use axum::body::{to_bytes, Body};
use axum::http::StatusCode;
use axum::Router;
use core_api::routes::build_router;
use core_api::server::new_listener;
use core_api::state::build_state_from_files;
use core_api::types::SharedState;
use core_pg::error::PgError;
use pg_fake::certs::{loopback, make_pki};
use pg_fake::fake::{self, Fake, Mode, Reply};
use platform::merge::{module_access, module_document, module_parts, modules_of, Runtimes, ACTOR};
use platform::model::Module;
use platform::permits::{module_cap, PLATFORM_PG_BUDGET};
use platform::sla::{pool_failure, BUSY_CLASS, BUSY_CODE};
use rcgen::SanType;
use serde_json::{json, Value};
use sla_report::read::{GET_SQL, LIST_SQL};
use std::fs;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tempfile::{tempdir, TempDir};
use tokio::sync::Semaphore;


const PG_PASSWORD: &str = "p";


const LIST_PATH: &str = "/sla/reports";


const REPORT_ID: &str = "weekly_20261001T000000Z";


const GET_PATH: &str = "/sla/reports/weekly_20261001T000000Z";


const CSV_PATH: &str = "/sla/reports/weekly_20261001T000000Z/csv";


const HANG_GUARD: Duration = Duration::from_secs(30);


const READ_BYTES: usize = 1_048_576;


const FAILURE_CODE: &str = "XX000";


const PERIOD_START: i64 = 1_792_368_000;


const PERIOD_END: i64 = 1_792_972_800;


const ALLOWED_SECONDS: i64 = 604;


const STATEMENTS_PER_REQUEST: usize = 3;


const BUDGET_WITH_DEPLOYMENTS: usize = 102;


const ROUTES: usize = 3;


const STORED_AT: i64 = 1_792_972_900;


struct Behaviour {
    gated: AtomicBool,
    failing: AtomicBool,
    entered: Mutex<Sender<()>>,
    release: Mutex<Receiver<()>>,
}


struct Site {
    router: Router,
    permits: Arc<Semaphore>,
    gate: Sender<()>,
    entered: Arc<Mutex<Receiver<()>>>,
    behaviour: Arc<Behaviour>,
    fake: Fake,
    _dir: TempDir,
}


fn locked<Value>(mutex: &Mutex<Value>) -> std::sync::MutexGuard<'_, Value> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}


fn body_text() -> String {
    json!({
        "tenant": "acme",
        "start": PERIOD_START,
        "end": PERIOD_END,
        "lines": [{
            "name": "web",
            "objective_percent": "99.9000",
            "availability_percent": "100.0000",
            "budget_used_seconds": 0,
            "budget_allowed_seconds": ALLOWED_SECONDS,
            "down_seconds": 0,
            "unknown_seconds": 0,
            "method": "fixture"
        }],
        "totals": {"services": 1, "budget_used_seconds": 0, "down_seconds": 0, "unknown_seconds": 0}
    })
    .to_string()
}


fn answer(behaviour: &Behaviour, sql: &str) -> Reply {
    if !sql.contains("sla_report") {
        Reply::Done
    } else if behaviour.failing.load(Ordering::SeqCst) {
        Reply::Error(FAILURE_CODE)
    } else {
        if behaviour.gated.load(Ordering::SeqCst) {
            if let Err(error) = locked(&behaviour.entered).send(()) {
                tracing::debug!(%error, "the test no longer waits for the read");
            }
            if let Err(error) = locked(&behaviour.release).recv_timeout(HANG_GUARD) {
                tracing::debug!(%error, "the read was not released");
            }
        }
        if sql.contains(LIST_SQL) {
            Reply::Rows(vec![vec![
                "1".to_owned(),
                REPORT_ID.to_owned(),
                "weekly".to_owned(),
                PERIOD_START.to_string(),
                PERIOD_END.to_string(),
                STORED_AT.to_string(),
                body_text().len().to_string(),
            ]])
        } else if sql.contains(GET_SQL) {
            Reply::Rows(vec![vec![body_text()]])
        } else {
            Reply::Done
        }
    }
}


async fn site(pool: usize) -> Result<Site, TestError> {
    let (entered_sender, entered) = channel();
    let (gate, release) = channel();
    let behaviour = Arc::new(Behaviour {
        gated: AtomicBool::new(false),
        failing: AtomicBool::new(false),
        entered: Mutex::new(entered_sender),
        release: Mutex::new(release),
    });
    let handler_behaviour = Arc::clone(&behaviour);
    let pki = make_pki(SanType::IpAddress(loopback()))?;
    let fake = fake::start(Mode::Tls(pki.server), PG_PASSWORD, Arc::new(move |sql| answer(&handler_behaviour, sql))).await?;
    let dir = tempdir()?;
    let config = config_in(&dir)?;
    seed_accounts(&config)?;
    private_text(&dir.path().join("pg.pass"), PG_PASSWORD)?;
    fs::write(dir.path().join("ca.pem"), &pki.ca_pem)?;
    fs::write(
        dir.path().join("pg.yaml"),
        format!(
            "host: 127.0.0.1\nport: {}\ndatabase: ostyr\nuser: ostyr\npassword_file: {}\nca_file: {}\n",
            fake.port,
            dir.path().join("pg.pass").display(),
            dir.path().join("ca.pem").display()
        ),
    )?;
    let module_file = dir.path().join("platform.yaml");
    fs::write(&module_file, module_text("sla", &dir.path().join("pg.yaml")))?;
    let selected = modules_of(&core_config::load::load_module(&module_file)?.settings)?;
    let (opened, _pg) = alerts::settings::open_pg_engine_as(&module_file, new_listener(), ACTOR)?;
    let permits = Arc::new(Semaphore::new(pool));
    let (extra, access, documents) = module_parts(
        &selected,
        &Arc::new(opened),
        &vec![(Module::Sla, Arc::clone(&permits))],
        Runtimes::default(),
    )?;
    let state: SharedState = Arc::new(build_state_from_files(&config, access, documents)?);
    let router = build_router(state, extra);
    Ok(Site {
        router,
        permits,
        gate,
        entered: Arc::new(Mutex::new(entered)),
        behaviour,
        fake,
        _dir: dir,
    })
}


async fn status_of(router: &Router, path: &str, token: Option<&str>) -> Result<StatusCode, TestError> {
    Ok(call(router, "GET", path, token, Body::empty()).await?.status())
}


fn statements_of(site: &mut Site) -> Vec<String> {
    std::iter::from_fn(|| site.fake.statements.try_recv().ok()).collect()
}


#[tokio::test]
async fn the_routes_need_metrics_read_and_run_no_statement_before_it() -> TestResult {
    let mut site = site(module_cap(Module::Sla)).await?;
    let responder = login(&site.router, RESPONDER).await?;
    for path in [LIST_PATH, GET_PATH, CSV_PATH] {
        assert_eq!(status_of(&site.router, path, None).await?, StatusCode::UNAUTHORIZED, "{path}");
        assert_eq!(status_of(&site.router, path, Some(&responder)).await?, StatusCode::FORBIDDEN, "{path}");
        for method in ["HEAD", "PUT", "POST", "DELETE"] {
            let code = call(&site.router, method, path, Some(&responder), Body::empty()).await?.status();
            assert!(code == StatusCode::UNAUTHORIZED || code == StatusCode::FORBIDDEN, "{path} {method}");
        }
    }
    assert_eq!(statements_of(&mut site), Vec::<String>::new());
    Ok(())
}


#[tokio::test]
async fn a_reader_lists_gets_and_exports_a_report_bound_to_its_own_tenant() -> TestResult {
    let mut site = site(module_cap(Module::Sla)).await?;
    let reader = login(&site.router, READER).await?;
    let listed = call(&site.router, "GET", LIST_PATH, Some(&reader), Body::empty()).await?;
    assert_eq!(listed.status(), StatusCode::OK);
    let list = body_json(listed).await?;
    assert_eq!(list.pointer("/items/0/report_id").and_then(Value::as_str), Some(REPORT_ID));
    let got = call(&site.router, "GET", GET_PATH, Some(&reader), Body::empty()).await?;
    assert_eq!(got.status(), StatusCode::OK);
    let report = body_json(got).await?;
    assert_eq!(report.get("tenant").and_then(Value::as_str), Some("acme"));
    let csv = call(&site.router, "GET", CSV_PATH, Some(&reader), Body::empty()).await?;
    assert_eq!(csv.status(), StatusCode::OK);
    let text = String::from_utf8(to_bytes(csv.into_body(), READ_BYTES).await?.to_vec())?;
    assert!(text.contains("web"), "{text}");
    let bound: Vec<String> = statements_of(&mut site).into_iter().filter(|line| line.starts_with("PARAMS ")).collect();
    assert_eq!(bound.len(), STATEMENTS_PER_REQUEST, "{bound:?}");
    assert!(bound.iter().all(|line| line.starts_with("PARAMS acme|")), "{bound:?}");
    Ok(())
}


#[tokio::test]
async fn a_tenant_in_the_query_is_refused_before_any_statement() -> TestResult {
    let mut site = site(module_cap(Module::Sla)).await?;
    let reader = login(&site.router, READER).await?;
    assert_eq!(
        status_of(&site.router, "/sla/reports?tenant=globex", Some(&reader)).await?,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(statements_of(&mut site), Vec::<String>::new());
    Ok(())
}


#[tokio::test]
async fn a_store_error_is_a_fixed_500_without_the_database_text() -> TestResult {
    let site = site(module_cap(Module::Sla)).await?;
    site.behaviour.failing.store(true, Ordering::SeqCst);
    let reader = login(&site.router, READER).await?;
    for path in [LIST_PATH, GET_PATH, CSV_PATH] {
        let reply = call(&site.router, "GET", path, Some(&reader), Body::empty()).await?;
        assert_eq!(reply.status(), StatusCode::INTERNAL_SERVER_ERROR, "{path}");
        let text = String::from_utf8(to_bytes(reply.into_body(), READ_BYTES).await?.to_vec())?;
        assert!(!text.contains(FAILURE_CODE) && !text.contains("sla_report"), "{text}");
    }
    Ok(())
}


#[tokio::test]
async fn an_unreachable_database_is_a_fixed_500() -> TestResult {
    let unreachable = fixture("sla")?;
    let reader = login(&unreachable.router, READER).await?;
    assert_eq!(
        status_of(&unreachable.router, LIST_PATH, Some(&reader)).await?,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    Ok(())
}


#[tokio::test]
async fn an_empty_pool_is_a_429_and_a_module_left_out_is_403() -> TestResult {
    let permits = empty_permits("sla")?;
    let limited = fixture_with_permits("sla", &permits)?;
    let reader = login(&limited.router, READER).await?;
    assert_eq!(status_of(&limited.router, LIST_PATH, Some(&reader)).await?, StatusCode::TOO_MANY_REQUESTS);
    let without = fixture("alerts")?;
    let other = login(&without.router, READER).await?;
    assert_eq!(status_of(&without.router, LIST_PATH, Some(&other)).await?, StatusCode::FORBIDDEN);
    assert_eq!(status_of(&without.router, LIST_PATH, None).await?, StatusCode::UNAUTHORIZED);
    Ok(())
}


#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_held_inside_the_read_keeps_the_module_permit_until_the_read_ends() -> TestResult {
    let site = site(1).await?;
    site.behaviour.gated.store(true, Ordering::SeqCst);
    let reader = login(&site.router, READER).await?;
    let held_router = site.router.clone();
    let held_token = reader.clone();
    let first = tokio::spawn(async move {
        call(&held_router, "GET", LIST_PATH, Some(&held_token), Body::empty())
            .await
            .map(|reply| reply.status())
            .map_err(|error| error.to_string())
    });
    let entered = Arc::clone(&site.entered);
    tokio::task::spawn_blocking(move || locked(&entered).recv_timeout(HANG_GUARD)).await??;
    assert_eq!(site.permits.available_permits(), 0);
    assert_eq!(status_of(&site.router, LIST_PATH, Some(&reader)).await?, StatusCode::TOO_MANY_REQUESTS);
    site.gate.send(())?;
    assert_eq!(tokio::time::timeout(HANG_GUARD, first).await???, StatusCode::OK);
    assert_eq!(site.permits.available_permits(), 1);
    assert_eq!(status_of(&site.router, LIST_PATH, Some(&reader)).await?, StatusCode::OK);
    Ok(())
}


#[test]
fn a_full_pool_and_a_connection_failure_map_to_fixed_pg_errors() -> TestResult {
    let busy = pool_failure(LeaseError::Busy);
    assert!(
        matches!(&busy, PgError::Server { code, class } if code == BUSY_CODE && *class == BUSY_CLASS),
        "{busy:?}"
    );
    assert!(matches!(pool_failure(LeaseError::Pg(PgError::InvalidTenant)), PgError::InvalidTenant));
    Ok(())
}


#[test]
fn the_budget_counts_the_sla_cap_and_the_tables_name_the_module() -> TestResult {
    assert_eq!(PLATFORM_PG_BUDGET, BUDGET_WITH_DEPLOYMENTS);
    assert_eq!(module_access(Module::Sla).len(), ROUTES);
    assert!(module_document(Module::Sla).paths.paths.contains_key(LIST_PATH));
    Ok(())
}
