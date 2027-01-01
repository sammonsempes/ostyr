#[path = "../../alerts/tests/api/http.rs"]
mod http;


mod fixture {
    pub const PASSWORD: &str = "correct horse battery staple";
}


#[path = "common/api/types.rs"]
mod types;


use axum::http::StatusCode;
use axum::Router;
use core_api::config::DEFAULT_LOG_LEVEL;
use core_api::model::{ApiConfig, Limits};
use core_api::routes::build_router;
use core_api::state::{build_state_from_files, MAX_TRACKED_ATTEMPTS, MAX_TRACKED_SOURCES, RATE_WINDOW_SECONDS};
use core_api::types::SharedState;
use core_auth::model::Account;
use core_auth::password::hash_password;
use core_auth::random::os_random;
use core_auth::store::update_store_file;
use fixture::PASSWORD;
use http::{body_json, get, login};
use intel_feeds::api::{intel_access, intel_router, ioc_backend, IOC_PATH};
use intel_feeds::api_model::{IocItem, IocPage, IocRequest};
use intel_feeds::export_config::ExportReader;
use intel_feeds::model::IocType;
use intel_feeds::read::ReadError;
use std::collections::BTreeMap;
use std::fs;
use std::time::Duration;
use tempfile::{tempdir, TempDir};
use time::macros::datetime;
use time::OffsetDateTime;
use types::{TestError, TestResult};


const ANALYST: &str = "analyst";


const READER: &str = "reader";


const TENANT: &str = "acme";


const MOMENT: OffsetDateTime = datetime!(2026-11-03 12:00:00 UTC);


const AMBER_RANK: u8 = 2;


const READER_TIMEOUT_MS: u64 = 1_000;


const KEY_BYTES: usize = 32;


const KEY_FILL: u8 = 7;


const TEST_TIMEOUT: Duration = Duration::from_millis(300);


const TEST_MAX_CONNECTIONS: usize = 2;


const OPEN_RATE: u32 = 100_000;


const PERMITS: usize = 2;


const CONFIDENCE: u8 = 90;


#[cfg(unix)]
const OWNER_ONLY: u32 = 0o600;


struct Stack {
    _dir: TempDir,
    router: Router,
}


fn read(_reader: &ExportReader, tenant: &str, _now: OffsetDateTime, _request: &IocRequest) -> Result<IocPage, ReadError> {
    Ok(IocPage {
        items: vec![IocItem {
            ioc_type: IocType::Domain,
            value: format!("{tenant}.example"),
            tlp_rank: AMBER_RANK,
            confidence: CONFIDENCE,
            feed: None,
            first_seen: MOMENT,
            last_seen: MOMENT,
            expires_at: MOMENT,
        }],
        ..IocPage::default()
    })
}


#[cfg(unix)]
fn private_file(path: &std::path::Path, content: &[u8]) -> Result<(), TestError> {
    use std::os::unix::fs::PermissionsExt;
    fs::write(path, content)?;
    fs::set_permissions(path, fs::Permissions::from_mode(OWNER_ONLY))?;
    Ok(())
}


#[cfg(not(unix))]
fn private_file(path: &std::path::Path, content: &[u8]) -> Result<(), TestError> {
    fs::write(path, content)?;
    Ok(())
}


fn config_in(dir: &TempDir) -> Result<ApiConfig, TestError> {
    let key_file = dir.path().join("store.key");
    private_file(&key_file, &[KEY_FILL; KEY_BYTES])?;
    let compromised_list = dir.path().join("compromised.txt");
    fs::write(&compromised_list, "passwordpassword\n")?;
    Ok(ApiConfig {
        module: "intel".to_owned(),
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
    [ANALYST, READER].into_iter().try_for_each(|name| -> Result<(), TestError> {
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


fn stack(tenants: &[&str]) -> Result<Stack, TestError> {
    let dir = tempdir()?;
    let config = config_in(&dir)?;
    seed_accounts(&config)?;
    let readers: BTreeMap<String, ExportReader> = tenants
        .iter()
        .map(|tenant| {
            (
                (*tenant).to_owned(),
                ExportReader {
                    url: "http://127.0.0.1:1".to_owned(),
                    user: format!("reader_{tenant}"),
                    password_file: "/nonexistent".into(),
                    ca_file: None,
                    database: "ostyr".to_owned(),
                    table: "iocs".to_owned(),
                    timeout_ms: READER_TIMEOUT_MS,
                },
            )
        })
        .collect();
    let backend = ioc_backend(readers, &[], read, PERMITS)?;
    let state: SharedState = std::sync::Arc::new(build_state_from_files(&config, intel_access(), Vec::new())?);
    Ok(Stack {
        _dir: dir,
        router: build_router(state, intel_router(backend)),
    })
}


#[tokio::test]
async fn the_route_needs_a_session_and_alerts_read() -> TestResult {
    let stack = stack(&[TENANT])?;
    assert_eq!(get(&stack.router, IOC_PATH, None).await?.status(), StatusCode::UNAUTHORIZED);
    let reader = login(&stack.router, READER).await?;
    assert_eq!(get(&stack.router, IOC_PATH, Some(&reader)).await?.status(), StatusCode::FORBIDDEN);
    let analyst = login(&stack.router, ANALYST).await?;
    let response = get(&stack.router, IOC_PATH, Some(&analyst)).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await?;
    assert_eq!(body.pointer("/items/0/value").and_then(serde_json::Value::as_str), Some("acme.example"));
    assert_eq!(body.pointer("/items/0/tlp").and_then(serde_json::Value::as_str), Some("amber"));
    assert!(body.get("next_cursor").is_some_and(serde_json::Value::is_null));
    Ok(())
}


#[tokio::test]
async fn the_session_tenant_is_the_only_tenant_and_a_query_tenant_is_refused() -> TestResult {
    let only_other = stack(&["globex"])?;
    let analyst = login(&only_other.router, ANALYST).await?;
    let missing = get(&only_other.router, IOC_PATH, Some(&analyst)).await?;
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    let forced = get(&only_other.router, &format!("{IOC_PATH}?tenant=globex"), Some(&analyst)).await?;
    assert_eq!(forced.status(), StatusCode::BAD_REQUEST);
    let both = stack(&[TENANT, "globex"])?;
    let token = login(&both.router, ANALYST).await?;
    let own = body_json(get(&both.router, &format!("{IOC_PATH}?limit=5&kind=domain"), Some(&token)).await?).await?;
    assert_eq!(own.pointer("/items/0/value").and_then(serde_json::Value::as_str), Some("acme.example"));
    let duplicated = get(&both.router, &format!("{IOC_PATH}?limit=5&limit=6"), Some(&token)).await?;
    assert_eq!(duplicated.status(), StatusCode::BAD_REQUEST);
    Ok(())
}
