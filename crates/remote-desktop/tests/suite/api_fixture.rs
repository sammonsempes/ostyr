use crate::api_fake::{api_execute, api_fake, ApiFake, StoredApproval, StoredRequest};
use crate::common::types::{OrderOutcome, Res};
use axum::body::{to_bytes, Body};
use axum::extract::ConnectInfo;
use axum::http::{Request, Response};
use axum::Router;
use command_issue::error::IssueError;
use command_issue::issue::{IssueAction, Issued};
use core_api::config::DEFAULT_LOG_LEVEL;
use core_api::mfa_step_up::{lock_tables, store_proof, StepUpProof};
use core_api::model::{ApiConfig, Limits, StateInputs};
use core_api::routes::build_router;
use core_api::state::{build_state, read_configured_key, read_configured_list, MAX_TRACKED_ATTEMPTS, MAX_TRACKED_SOURCES, RATE_WINDOW_SECONDS};
use core_api::types::SharedState;
use core_auth::model::Account;
use core_auth::password::hash_password;
use core_auth::random::os_random;
use core_auth::rbac::{add_custom_roles, builtin_catalog, CustomRole};
use core_auth::store::update_store_file;
use remote_desktop::api::{append_open, rd_access, rd_document, rd_router};
use remote_desktop::api_model::DesktopBackend;
use remote_shell::policy::ValidatedPolicy;
use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::{tempdir, TempDir};
use tower::ServiceExt;


pub const PASSWORD: &str = "correct horse battery staple";


pub const REQUESTER: &str = "requester";


pub const SECOND_REQUESTER: &str = "second-requester";


pub const APPROVER: &str = "approver";


pub const DUAL: &str = "dual";


pub const NOBODY: &str = "nobody";


pub const TENANT: &str = "acme";


pub const OTHER_TENANT: &str = "globex";


pub const OWNER_ONLY: u32 = 0o600;


pub const KEY_BYTES: usize = 32;


pub const KEY_FILL: u8 = 7;


pub const TEST_TIMEOUT: Duration = Duration::from_millis(300);


pub const TEST_MAX_CONNECTIONS: usize = 2;


pub const OPEN_RATE: u32 = 100_000;


pub const CLIENT_PORT: u16 = 40_000;


pub const BODY_READ_LIMIT: usize = 1_048_576;


pub const ORDER_LIFETIME: u64 = 60;


pub const DIGEST_BYTES: usize = 32;


pub const REQUEST_AGE: i64 = 20;


pub const PROOF_AGE: i64 = 10;


pub const APPROVAL_AGE: i64 = 5;


pub const OPEN_PATH: &str = "/remote-desktop/sessions";


pub struct OrderCall {
    pub tenant: String,
    pub agent: String,
    pub action: IssueAction,
    pub now: u64,
}


pub struct Knobs {
    pub fake: Arc<ApiFake>,
    pub orders: Arc<Mutex<Vec<OrderCall>>>,
    pub order_outcome: Arc<Mutex<OrderOutcome>>,
    pub peers: Arc<Mutex<BTreeMap<String, String>>>,
    pub shells: Arc<Mutex<BTreeMap<String, String>>>,
    pub criticality: Arc<Mutex<Option<cmdb::model::Criticality>>>,
    pub policy: Arc<Mutex<ValidatedPolicy>>,
}


pub struct Fixture {
    pub dir: TempDir,
    pub router: Router,
    pub state: SharedState,
    pub knobs: Knobs,
}


pub fn order_ok() -> Result<(), IssueError> {
    Ok(())
}


pub fn failing_append(_app: &SharedState, _entry: core_audit::model::NewEntry) -> Result<(), remote_shell::types::BoxedCause> {
    Err("audit down".into())
}


pub fn now_seconds() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}


pub fn id_of(number: usize) -> String {
    format!("{number:032x}")
}


pub fn asset_of(number: usize) -> String {
    format!("host-{number}")
}


pub fn agent_of(number: usize) -> String {
    format!("agent-{number}")
}


pub fn config_in(dir: &TempDir, tenant: &str) -> Res<ApiConfig> {
    let key_file = dir.path().join("store.key");
    private_file(&key_file, &[KEY_FILL; KEY_BYTES])?;
    let compromised_list = dir.path().join("compromised.txt");
    fs::write(&compromised_list, "passwordpassword\n")?;
    Ok(ApiConfig {
        module: "remote-desktop".to_owned(),
        tenant: tenant.to_owned(),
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


pub fn private_file(path: &std::path::Path, content: &[u8]) -> Res<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::write(path, content)?;
    fs::set_permissions(path, fs::Permissions::from_mode(OWNER_ONLY))?;
    Ok(())
}


pub fn role(name: &str, permissions: &[&str]) -> CustomRole {
    CustomRole {
        name: name.to_owned(),
        permissions: permissions.iter().map(|permission| (*permission).to_owned()).collect(),
    }
}


pub fn accounts() -> Vec<(&'static str, Vec<&'static str>)> {
    vec![
        (REQUESTER, vec!["desktop-requester"]),
        (SECOND_REQUESTER, vec!["desktop-requester"]),
        (APPROVER, vec!["desktop-approver"]),
        (DUAL, vec!["desktop-requester", "desktop-approver"]),
        (NOBODY, vec!["reader"]),
    ]
}


pub fn seed_accounts(config: &ApiConfig) -> Res<()> {
    accounts().into_iter().try_for_each(|(name, held)| -> Res<()> {
        let account = Account {
            username: name.to_owned(),
            password_hash: hash_password(PASSWORD, os_random)?,
            roles: held.into_iter().map(str::to_owned).collect(),
            totp: None,
            sessions_valid_after: None,
        };
        update_store_file(&config.accounts_store, os_random, |stored, _| {
            stored.insert(name.to_owned(), account);
            Ok(())
        })?
        .saved?;
        Ok(())
    })
}


pub fn backend_of(knobs: &Knobs, append: remote_shell::types::AppendFn) -> DesktopBackend {
    let store_fake = Arc::clone(&knobs.fake);
    let orders = Arc::clone(&knobs.orders);
    let outcome = Arc::clone(&knobs.order_outcome);
    let peers = Arc::clone(&knobs.peers);
    let shells = Arc::clone(&knobs.shells);
    let criticality = Arc::clone(&knobs.criticality);
    let policy = Arc::clone(&knobs.policy);
    DesktopBackend {
        store: Arc::new(move |scope, statement| Box::pin(api_execute(Arc::clone(&store_fake), scope, statement))),
        policy: Arc::new(move || policy.lock().map_or_else(|_poisoned| ValidatedPolicy::default(), |held| held.clone())),
        peer_agent: lookup(peers),
        shell_agent: lookup(shells),
        criticality: Arc::new(move |_tenant, _asset| criticality.lock().ok().and_then(|held| *held)),
        order: Arc::new(move |tenant, agent, action, now| {
            let result = outcome
                .lock()
                .map(|held| *held)
                .map_err(|_poisoned| IssueError::Range)
                .and_then(|make| make());
            if let Ok(mut held) = orders.lock() {
                held.push(OrderCall {
                    tenant: tenant.clone(),
                    agent: agent.clone(),
                    action: action.clone(),
                    now,
                });
            }
            let issued = result.map(|()| Issued {
                tenant,
                agent_id: agent,
                action,
                command_id: "ab".repeat(DIGEST_BYTES),
                sequence: 1,
                issued_at: now,
                expires_at: now + ORDER_LIFETIME,
            });
            Box::pin(std::future::ready(issued))
        }),
        append,
    }
}


pub fn lookup(map: Arc<Mutex<BTreeMap<String, String>>>) -> remote_desktop::types::AgentLookupFn {
    Arc::new(move |_tenant, asset| map.lock().ok().and_then(|held| held.get(asset).cloned()))
}


pub fn build_with(tenant: &str, knobs: Knobs, append: remote_shell::types::AppendFn) -> Res<Fixture> {
    let dir = tempdir()?;
    let config = config_in(&dir, tenant)?;
    seed_accounts(&config)?;
    let mut catalog = builtin_catalog();
    add_custom_roles(
        &mut catalog,
        vec![
            role("desktop-requester", &["remote_desktop.open"]),
            role("desktop-approver", &["remote_desktop.approve"]),
        ],
    )?;
    let inputs = StateInputs {
        key: Arc::new(read_configured_key(&config)?),
        compromised: Arc::new(read_configured_list(&config)?.0),
        catalog: Arc::new(catalog),
        oidc: None,
    };
    let state: SharedState = Arc::new(build_state(&config, &inputs, rd_access(), vec![rd_document()])?);
    let router = build_router(Arc::clone(&state), rd_router(backend_of(&knobs, append)));
    Ok(Fixture { dir, router, state, knobs })
}


pub fn knobs() -> Knobs {
    Knobs {
        fake: api_fake(),
        orders: Arc::new(Mutex::new(Vec::new())),
        order_outcome: Arc::new(Mutex::new(order_ok)),
        peers: Arc::new(Mutex::new(BTreeMap::new())),
        shells: Arc::new(Mutex::new(BTreeMap::new())),
        criticality: Arc::new(Mutex::new(Some(cmdb::model::Criticality::Low))),
        policy: Arc::new(Mutex::new(ValidatedPolicy::default())),
    }
}


pub fn fixture() -> Res<Fixture> {
    build_with(TENANT, knobs(), append_open)
}


pub fn fixture_appending(append: remote_shell::types::AppendFn) -> Res<Fixture> {
    build_with(TENANT, knobs(), append)
}


pub fn other_tenant(shared: &Fixture) -> Res<Fixture> {
    let copy = Knobs {
        fake: Arc::clone(&shared.knobs.fake),
        orders: Arc::clone(&shared.knobs.orders),
        order_outcome: Arc::clone(&shared.knobs.order_outcome),
        peers: Arc::clone(&shared.knobs.peers),
        shells: Arc::clone(&shared.knobs.shells),
        criticality: Arc::clone(&shared.knobs.criticality),
        policy: Arc::clone(&shared.knobs.policy),
    };
    build_with(OTHER_TENANT, copy, append_open)
}


pub fn map_asset(fixture: &Fixture, number: usize, peer_agent: &str, shell_agent: &str) -> Res<()> {
    fixture
        .knobs
        .peers
        .lock()
        .map_err(|_poisoned| "peers")?
        .insert(asset_of(number), peer_agent.to_owned());
    fixture
        .knobs
        .shells
        .lock()
        .map_err(|_poisoned| "shells")?
        .insert(asset_of(number), shell_agent.to_owned());
    Ok(())
}


/// A pending desktop request of `requester` for asset `number`, created `REQUEST_AGE` seconds ago, with its asset mapped to one agent in both files.
pub fn seed_request(fixture: &Fixture, number: usize, requester: &str) -> Res<String> {
    map_asset(fixture, number, &agent_of(number), &agent_of(number))?;
    let id = id_of(number);
    fixture.knobs.fake.requests.lock().map_err(|_poisoned| "requests")?.push(StoredRequest {
        tenant: TENANT.to_owned(),
        id: id.clone(),
        kind: "desktop".to_owned(),
        requester: requester.to_owned(),
        asset: asset_of(number),
        ticket: "INC-1".to_owned(),
        created_at: now_seconds() - REQUEST_AGE,
        state: "pending".to_owned(),
    });
    Ok(id)
}


pub fn seed_proof(fixture: &Fixture, user: &str, id: &str, age: i64) -> Res<()> {
    let now = now_seconds();
    let proof = StepUpProof {
        request_id: id.to_owned(),
        tenant: TENANT.to_owned(),
        subject: user.to_owned(),
        verified_at: now - age,
    };
    store_proof(
        &mut lock_tables(&fixture.state),
        (TENANT.to_owned(), user.to_owned(), id.to_owned()),
        proof,
        now,
    )?;
    Ok(())
}


pub fn seed_approval(fixture: &Fixture, id: &str, approver: &str, age: i64, kind: &str) -> Res<()> {
    fixture
        .knobs
        .fake
        .approvals
        .lock()
        .map_err(|_poisoned| "approvals")?
        .push(StoredApproval {
            tenant: TENANT.to_owned(),
            id: id.to_owned(),
            approver: approver.to_owned(),
            approved_at: now_seconds() - age,
            kind: kind.to_owned(),
        });
    Ok(())
}


/// A request, its proof and its mapping: one request ready to open.
pub fn ready_request(fixture: &Fixture, number: usize, user: &str) -> Res<String> {
    let id = seed_request(fixture, number, user)?;
    seed_proof(fixture, user, &id, PROOF_AGE)?;
    Ok(id)
}


pub fn source() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), CLIENT_PORT)
}


pub async fn call(router: &Router, method: &str, path: &str, token: Option<&str>, body: Body) -> Res<Response<Body>> {
    let mut builder = Request::builder().method(method).uri(path).header("content-type", "application/json");
    if let Some(value) = token {
        builder = builder.header("authorization", format!("Bearer {value}"));
    }
    let mut request = builder.body(body)?;
    request.extensions_mut().insert(ConnectInfo(source()));
    Ok(router.clone().oneshot(request).await?)
}


pub async fn body_text(response: Response<Body>) -> Res<String> {
    let bytes = to_bytes(response.into_body(), BODY_READ_LIMIT).await?;
    Ok(String::from_utf8(bytes.to_vec())?)
}


pub async fn login(router: &Router, user: &str) -> Res<String> {
    let body = Body::from(serde_json::json!({ "username": user, "password": PASSWORD }).to_string());
    let response = call(router, "POST", "/auth/login", None, body).await?;
    let json: serde_json::Value = serde_json::from_str(&body_text(response).await?)?;
    Ok(json.get("token").and_then(serde_json::Value::as_str).ok_or("no token")?.to_owned())
}
