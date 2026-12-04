#[path = "common/memory_db.rs"]
mod memory_db;
#[path = "common/types.rs"]
mod types;


use axum::body::{to_bytes, Body};
use axum::extract::{ConnectInfo, Query, State};
use axum::http::{Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Router};
use backup_monitor::api::{
    backup_access, backup_document, backup_router, finished, list_endpoint, parse_limit, scope_of, store_failure, DEFAULT_LIMIT, LIST_PATH,
};
use backup_monitor::api_model::{BackupBackend, ListQuery};
use backup_monitor::error::ReadError;
use backup_monitor::read::{list_restore_tests, MAX_LIST_LIMIT};
use core_api::config::DEFAULT_LOG_LEVEL;
use core_api::model::{ApiConfig, ApiError, ApiIdentity, ApiState, Limits, RequestId};
use core_api::routes::{build_router, route_key};
use core_api::state::{build_state_from_files, MAX_TRACKED_ATTEMPTS, MAX_TRACKED_SOURCES, RATE_WINDOW_SECONDS};
use core_api::types::SharedState;
use core_auth::model::Account;
use core_auth::password::hash_password;
use core_auth::random::os_random;
use core_auth::rbac::{builtin_catalog, is_allowed, PERMISSION_BACKUP_READ};
use core_auth::store::update_store_file;
use core_auth::types::RoleSet;
use core_pg::scope::tenant_of;
use memory_db::{executor, lock, malformed, put, row, Db};
use serde_json::{json, Value};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tempfile::{tempdir, TempDir};
use time::OffsetDateTime;
use tokio::sync::{Notify, Semaphore};
use tower::ServiceExt;
use types::{TestError, TestResult};


const PASSWORD: &str = "correct horse battery staple";


const READER: &str = "reader";


const ANALYST: &str = "analyst";


const AUDITOR: &str = "auditor";


const ADMINISTRATOR: &str = "administrator";


const RESPONDER: &str = "responder";


const TENANT: &str = "acme";


const OTHER_TENANT: &str = "globex";


const OTHER_REPOSITORY: &str = "globex-secret-repo";


const NOW: i64 = 1_800_000_000;


const OPEN_RATE: u32 = 100_000;


const OWNER_ONLY: u32 = 0o600;


const KEY_BYTES: usize = 32;


const KEY_FILL: u8 = 7;


const TEST_TIMEOUT: Duration = Duration::from_millis(300);


const TEST_MAX_CONNECTIONS: usize = 2;


const CLIENT_PORT: u16 = 40_000;


const BODY_READ_LIMIT: usize = 1_048_576;


const SPIN_CAP: usize = 100_000;


const TWO: usize = 2;


const THREE: usize = 3;


struct Fixture {
    _dir: TempDir,
    state: SharedState,
    router: Router,
    db: Arc<Db>,
    audit_path: PathBuf,
}


fn memory_backend(db: &Arc<Db>) -> BackupBackend {
    let held_db = Arc::clone(db);
    BackupBackend {
        list: Arc::new(move |scope, limit| {
            let held = Arc::clone(&held_db);
            Box::pin(async move { list_restore_tests(&executor(&held), &scope, limit).await })
        }),
    }
}


#[cfg(unix)]
fn set_mode(path: &std::path::Path, mode: u32) -> Result<(), TestError> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    Ok(())
}


#[cfg(not(unix))]
fn set_mode(_path: &std::path::Path, _mode: u32) -> Result<(), TestError> {
    Ok(())
}


fn private_file(path: &std::path::Path, content: &[u8]) -> Result<(), TestError> {
    std::fs::write(path, content)?;
    set_mode(path, OWNER_ONLY)
}


fn config_in(dir: &TempDir) -> Result<ApiConfig, TestError> {
    let key_file = dir.path().join("store.key");
    private_file(&key_file, &[KEY_FILL; KEY_BYTES])?;
    let compromised_list = dir.path().join("compromised.txt");
    std::fs::write(&compromised_list, "passwordpassword\n")?;
    Ok(ApiConfig {
        module: "backups".to_owned(),
        tenant: TENANT.to_owned(),
        address: "127.0.0.1:0".parse()?,
        tls: None,
        accounts_store: dir.path().join("accounts.json"),
        audit_log: dir.path().join("audit.log"),
        key_file: key_file.display().to_string(),
        compromised_list,
        header_read_timeout: TEST_TIMEOUT,
        limits: Limits {
            rate_max_requests: OPEN_RATE,
            rate_window_seconds: RATE_WINDOW_SECONDS,
            max_sources: MAX_TRACKED_SOURCES,
            max_attempts: MAX_TRACKED_ATTEMPTS,
            body_read_timeout: TEST_TIMEOUT,
            max_connections_per_source: TEST_MAX_CONNECTIONS,
        },
        log_level: DEFAULT_LOG_LEVEL,
        oidc: None,
    })
}


fn seed_accounts(config: &ApiConfig) -> Result<(), TestError> {
    [READER, ANALYST, AUDITOR, ADMINISTRATOR, RESPONDER]
        .into_iter()
        .try_for_each(|name| -> Result<(), TestError> {
            let account = Account {
                username: name.to_owned(),
                password_hash: hash_password(PASSWORD, os_random)?,
                roles: [name.to_owned()].into(),
                totp: None,
                sessions_valid_after: None,
            };
            update_store_file(&config.accounts_store, os_random, |accounts, _| {
                accounts.insert(name.to_owned(), account);
                Ok(())
            })?
            .saved?;
            Ok(())
        })
}


fn frozen_clock() -> OffsetDateTime {
    OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(NOW)
}


fn fixture_over(db: Arc<Db>, backend: impl FnOnce(&Arc<Db>) -> BackupBackend) -> Result<Fixture, TestError> {
    let dir = tempdir()?;
    let config = config_in(&dir)?;
    seed_accounts(&config)?;
    let built: ApiState = build_state_from_files(&config, backup_access(), vec![backup_document()])?;
    let state: SharedState = Arc::new(ApiState {
        clock: frozen_clock,
        ..built
    });
    let router = build_router(state.clone(), backup_router(backend(&db)));
    Ok(Fixture {
        audit_path: config.audit_log.clone(),
        _dir: dir,
        state,
        router,
        db,
    })
}


fn fixture() -> Result<Fixture, TestError> {
    fixture_over(Arc::default(), memory_backend)
}


async fn call(router: &Router, method: &str, path: &str, token: Option<&str>, body: Body) -> Result<Response, TestError> {
    let mut builder = Request::builder().method(method).uri(path).header("content-type", "application/json");
    if let Some(value) = token {
        builder = builder.header("authorization", format!("Bearer {value}"));
    }
    let mut request = builder.body(body)?;
    request
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), CLIENT_PORT)));
    Ok(router.clone().oneshot(request).await?)
}


async fn login(router: &Router, user: &str) -> Result<String, TestError> {
    let body = Body::from(json!({ "username": user, "password": PASSWORD }).to_string());
    let answer = call(router, "POST", "/auth/login", None, body).await?;
    let bytes = to_bytes(answer.into_body(), BODY_READ_LIMIT).await?;
    let parsed: Value = serde_json::from_slice(&bytes)?;
    Ok(parsed.get("token").and_then(Value::as_str).ok_or("no token")?.to_owned())
}


async fn read(fx: &Fixture, path: &str, token: Option<&str>) -> Result<(StatusCode, Vec<u8>), TestError> {
    let response = call(&fx.router, "GET", path, token, Body::empty()).await?;
    let status = response.status();
    Ok((status, to_bytes(response.into_body(), BODY_READ_LIMIT).await?.to_vec()))
}


async fn read_json(fx: &Fixture, path: &str, token: Option<&str>) -> Result<(StatusCode, Value), TestError> {
    let (status, bytes) = read(fx, path, token).await?;
    Ok((status, serde_json::from_slice(&bytes).unwrap_or(Value::Null)))
}


fn seeded() -> Result<Fixture, TestError> {
    let fx = fixture()?;
    put(&fx.db, TENANT, row("repo-b", "host-1", "restored"));
    put(&fx.db, TENANT, row("repo-a", "host-1", "failed"));
    put(&fx.db, TENANT, row("repo-a", "host-0", "timeout"));
    put(&fx.db, OTHER_TENANT, row(OTHER_REPOSITORY, "host-9", "restored"));
    Ok(fx)
}


fn audit(fx: &Fixture) -> Result<Vec<Value>, TestError> {
    Ok(std::fs::read_to_string(&fx.audit_path)?
        .lines()
        .map(serde_json::from_str::<Value>)
        .collect::<Result<Vec<Value>, _>>()?
        .into_iter()
        .filter(|record| record.get("action").and_then(Value::as_str) == Some("backup.read"))
        .collect())
}


fn identity(tenant: &str) -> ApiIdentity {
    ApiIdentity {
        module: "backups".to_owned(),
        tenant: tenant.to_owned(),
        generation: 0,
    }
}


#[tokio::test]
async fn the_list_is_the_callers_tenant_with_exact_fields_and_never_another_tenants_rows() -> TestResult {
    let fx = seeded()?;
    let token = login(&fx.router, ANALYST).await?;
    let (status, answer) = read_json(&fx, LIST_PATH, Some(&token)).await?;
    assert_eq!(status, StatusCode::OK);
    let wanted = |repository: &str, host: &str, outcome: &str| {
        json!({
            "repository": repository, "host": host, "path": "/srv/.ostyr-restore-canary", "outcome": outcome, "snapshot_id": null,
            "snapshot_at": null, "tested_at": "2026-12-01T00:00:00Z", "error_category": null,
        })
    };
    assert_eq!(
        answer,
        json!({ "items": [wanted("repo-a", "host-0", "timeout"), wanted("repo-a", "host-1", "failed"), wanted("repo-b", "host-1", "restored")], "truncated": false })
    );
    assert!(!answer.to_string().contains(OTHER_REPOSITORY));
    assert_eq!(lock(&fx.db.calls).clone(), [format!("{TENANT} {}", DEFAULT_LIMIT + 1)]);
    Ok(())
}


#[tokio::test]
async fn a_cut_list_says_so_and_the_limit_reaches_the_store_plus_one() -> TestResult {
    let fx = seeded()?;
    let token = login(&fx.router, ANALYST).await?;
    let (_cut_status, cut) = read_json(&fx, "/backups/restore-tests?limit=2", Some(&token)).await?;
    assert_eq!(cut.get("truncated"), Some(&json!(true)));
    assert_eq!(cut.get("items").and_then(Value::as_array).map(Vec::len), Some(TWO));
    let (_whole_status, whole) = read_json(&fx, "/backups/restore-tests?limit=3", Some(&token)).await?;
    assert_eq!(whole.get("truncated"), Some(&json!(false)));
    assert_eq!(whole.get("items").and_then(Value::as_array).map(Vec::len), Some(THREE));
    let (status, max) = read_json(&fx, &format!("/backups/restore-tests?limit={MAX_LIST_LIMIT}"), Some(&token)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(max.get("truncated"), Some(&json!(false)));
    assert_eq!(
        lock(&fx.db.calls).clone(),
        [format!("{TENANT} 3"), format!("{TENANT} 4"), format!("{TENANT} {}", MAX_LIST_LIMIT + 1)]
    );
    Ok(())
}


#[tokio::test]
async fn a_bad_query_is_a_400_before_any_store_call_and_a_tenant_parameter_is_never_read() -> TestResult {
    let fx = seeded()?;
    let token = login(&fx.router, ANALYST).await?;
    let above = MAX_LIST_LIMIT + 1;
    for query in [
        "tenant=globex".to_owned(),
        "limit=0".to_owned(),
        format!("limit={above}"),
        "limit=-1".to_owned(),
        "limit=abc".to_owned(),
        "limit=".to_owned(),
        "limit=1&limit=2".to_owned(),
        "limit=99999999999999999999999".to_owned(),
        "limit=%2B1".to_owned(),
        "other=1".to_owned(),
    ] {
        let (status, answer) = read_json(&fx, &format!("{LIST_PATH}?{query}"), Some(&token)).await?;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{query}");
        assert_eq!(answer.pointer("/error/code").and_then(Value::as_str), Some("bad_request"));
    }
    assert!(lock(&fx.db.calls).is_empty());
    Ok(())
}


#[tokio::test]
async fn only_analyst_auditor_and_administrator_may_read_and_a_refusal_never_reaches_the_store() -> TestResult {
    let fx = seeded()?;
    for (role, status) in [
        (ANALYST, StatusCode::OK),
        (AUDITOR, StatusCode::OK),
        (READER, StatusCode::FORBIDDEN),
        (RESPONDER, StatusCode::FORBIDDEN),
    ] {
        let token = login(&fx.router, role).await?;
        let (answered, bytes) = read(&fx, LIST_PATH, Some(&token)).await?;
        assert_eq!(answered, status, "{role}");
        if status != StatusCode::OK {
            assert!(!String::from_utf8_lossy(&bytes).contains("repo-a"));
        }
    }
    let (anonymous, _bytes) = read(&fx, LIST_PATH, None).await?;
    assert_eq!(anonymous, StatusCode::UNAUTHORIZED);
    assert_eq!(lock(&fx.db.calls).len(), TWO);
    let catalog = builtin_catalog();
    for (role, allowed) in [
        (ADMINISTRATOR, true),
        (ANALYST, true),
        (AUDITOR, true),
        (READER, false),
        (RESPONDER, false),
    ] {
        let roles: RoleSet = [role.to_owned()].into();
        assert_eq!(is_allowed(&catalog, &roles, PERMISSION_BACKUP_READ), allowed, "{role}");
    }
    Ok(())
}


#[test]
fn the_access_table_holds_the_one_route_and_its_permission() -> TestResult {
    let table = backup_access();
    assert_eq!(table.len(), 1);
    let rule = table.get(&route_key("GET", LIST_PATH)).ok_or("no rule")?;
    assert!(!rule.sensitive);
    assert!(format!("{:?}", rule.requirement).contains("backup.read"));
    assert!(backup_document().paths.paths.contains_key(LIST_PATH));
    Ok(())
}


#[tokio::test]
async fn every_read_is_audited_with_the_actor_and_the_target_and_no_row() -> TestResult {
    let fx = seeded()?;
    let token = login(&fx.router, AUDITOR).await?;
    read(&fx, LIST_PATH, Some(&token)).await?;
    read(&fx, "/backups/restore-tests?limit=0", Some(&token)).await?;
    let records = audit(&fx)?;
    let summary: Vec<(String, String, String, String)> = records
        .iter()
        .map(|record| {
            let text = |key: &str| record.get(key).and_then(Value::as_str).unwrap_or("").to_owned();
            (text("actor_id"), text("target"), text("outcome"), text("tenant"))
        })
        .collect();
    assert_eq!(
        summary,
        [
            (AUDITOR.to_owned(), "list".to_owned(), "success".to_owned(), TENANT.to_owned()),
            (AUDITOR.to_owned(), "list".to_owned(), "failure".to_owned(), TENANT.to_owned()),
        ]
    );
    let statuses: Vec<&str> = records
        .iter()
        .filter_map(|record| record.pointer("/parameters/status").and_then(Value::as_str))
        .collect();
    assert_eq!(statuses, ["200", "400"]);
    let raw = std::fs::read_to_string(&fx.audit_path)?;
    assert!(!raw.contains("repo-a") && !raw.contains("host-0") && !raw.contains(OTHER_REPOSITORY));
    Ok(())
}


#[tokio::test]
async fn a_failing_audit_log_drops_the_rows_and_answers_500() -> TestResult {
    let fx = seeded()?;
    let token = login(&fx.router, ANALYST).await?;
    fx.state.audit.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner).poisoned = true;
    let (status, bytes) = read(&fx, LIST_PATH, Some(&token)).await?;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(!String::from_utf8_lossy(&bytes).contains("repo-a"));
    Ok(())
}


#[tokio::test]
async fn a_store_failure_is_a_fixed_answer_and_a_full_pool_is_429() -> TestResult {
    for (failure, status) in [
        (ReadError::Busy, StatusCode::TOO_MANY_REQUESTS),
        (ReadError::Store(malformed()), StatusCode::INTERNAL_SERVER_ERROR),
        (ReadError::BadRow, StatusCode::INTERNAL_SERVER_ERROR),
        (ReadError::BadLimit { max: MAX_LIST_LIMIT }, StatusCode::INTERNAL_SERVER_ERROR),
    ] {
        let shared = Arc::new(std::sync::Mutex::new(Some(failure)));
        let failing = move |_db: &Arc<Db>| -> BackupBackend {
            BackupBackend {
                list: Arc::new(move |_scope, _limit| {
                    let taken = lock(&shared).take();
                    Box::pin(async move { Err(taken.unwrap_or(ReadError::BadRow)) })
                }),
            }
        };
        let fx = fixture_over(Arc::default(), failing)?;
        let token = login(&fx.router, ANALYST).await?;
        let (answered, bytes) = read(&fx, LIST_PATH, Some(&token)).await?;
        assert_eq!(answered, status);
        assert!(!String::from_utf8_lossy(&bytes).contains("22P02"));
    }
    assert!(matches!(store_failure(&ReadError::Busy), ApiError::TooManyRequests));
    assert!(matches!(store_failure(&ReadError::BadRow), ApiError::Internal));
    Ok(())
}


#[tokio::test]
async fn a_handler_reached_without_a_session_audits_an_unknown_actor_and_an_unusable_tenant_is_refused() -> TestResult {
    let fx = seeded()?;
    let backend = memory_backend(&fx.db);
    let answered = list_endpoint(
        State(fx.state.clone()),
        Extension(Arc::new(identity(TENANT))),
        Extension(RequestId("direct".to_owned())),
        Extension(backend.clone()),
        None,
        Ok(Query(ListQuery { limit: None })),
    )
    .await;
    assert_eq!(answered.status(), StatusCode::OK);
    assert_eq!(
        audit(&fx)?.last().and_then(|record| record.get("actor_id")).and_then(Value::as_str),
        Some("unknown")
    );
    let refused = list_endpoint(
        State(fx.state.clone()),
        Extension(Arc::new(identity("-x"))),
        Extension(RequestId("direct".to_owned())),
        Extension(backend),
        None,
        Ok(Query(ListQuery { limit: None })),
    )
    .await;
    assert_eq!(refused.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(matches!(scope_of(&identity("-x")), Err(ApiError::Internal)));
    assert_eq!(
        scope_of(&identity(TENANT)).map(|scope| tenant_of(&scope).to_owned()).ok().as_deref(),
        Some(TENANT)
    );
    assert_eq!(lock(&fx.db.calls).len(), 1);
    Ok(())
}


#[tokio::test]
async fn a_task_that_did_not_finish_is_a_fixed_500() -> TestResult {
    let handle = tokio::spawn(std::future::pending::<Response>());
    handle.abort();
    let answered = finished(handle.await);
    assert_eq!(answered.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(finished(Ok(StatusCode::OK.into_response())).status(), StatusCode::OK);
    Ok(())
}


#[test]
fn the_limit_grammar_is_digits_one_to_the_maximum() -> TestResult {
    assert!(matches!(parse_limit(None), Ok(DEFAULT_LIMIT)));
    assert!(matches!(parse_limit(Some("1")), Ok(1)));
    assert!(matches!(parse_limit(Some("1000")), Ok(MAX_LIST_LIMIT)));
    for bad in ["0", "1001", "", "-1", "+1", "1.0", " 1", "\u{661}", "99999999999999999999999999"] {
        assert!(matches!(parse_limit(Some(bad)), Err(ApiError::BadRequest)), "{bad:?}");
    }
    Ok(())
}


#[tokio::test]
async fn a_client_that_leaves_mid_read_still_gets_its_audit_record() -> TestResult {
    let gate_owner = Arc::new(Semaphore::new(0));
    let arrived_owner = Arc::new(Notify::new());
    let alive_owner = Arc::new(());
    let gated = {
        let gate = Arc::clone(&gate_owner);
        let arrived = Arc::clone(&arrived_owner);
        let alive = Arc::clone(&alive_owner);
        move |db: &Arc<Db>| -> BackupBackend {
            let real = memory_backend(db).list;
            BackupBackend {
                list: Arc::new(move |scope, limit| {
                    let call_gate = Arc::clone(&gate);
                    let call_arrived = Arc::clone(&arrived);
                    let marker = Arc::clone(&alive);
                    let next = real(scope, limit);
                    Box::pin(async move {
                        call_arrived.notify_one();
                        let permit = call_gate.acquire().await;
                        drop(permit);
                        let answer = next.await;
                        drop(marker);
                        answer
                    })
                }),
            }
        }
    };
    let fx = fixture_over(Arc::default(), gated)?;
    put(&fx.db, TENANT, row("repo-a", "host-1", "restored"));
    let token = login(&fx.router, ANALYST).await?;
    let baseline = Arc::strong_count(&alive_owner);
    let router = fx.router.clone();
    let reader = tokio::spawn(async move { call(&router, "GET", LIST_PATH, Some(&token), Body::empty()).await.is_ok() });
    arrived_owner.notified().await;
    assert!(Arc::strong_count(&alive_owner) > baseline);
    reader.abort();
    assert!(reader.await.err().is_some_and(|error| error.is_cancelled()));
    assert!(audit(&fx)?.is_empty());
    gate_owner.add_permits(1);
    let mut spins = 0;
    while Arc::strong_count(&alive_owner) > baseline && spins < SPIN_CAP {
        tokio::task::yield_now().await;
        spins += 1;
    }
    let mut waited = 0;
    while audit(&fx)?.is_empty() && waited < SPIN_CAP {
        tokio::task::yield_now().await;
        waited += 1;
    }
    let records = audit(&fx)?;
    assert_eq!(records.len(), 1);
    assert_eq!(
        records.first().and_then(|record| record.get("outcome")).and_then(Value::as_str),
        Some("success")
    );
    Ok(())
}
