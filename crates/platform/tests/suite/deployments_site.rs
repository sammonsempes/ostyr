use crate::commands_site::anchor;
use crate::fixture::{body_json, call, config_in};
use crate::types::{IssueOutcome, RequestCells, TestError, TestResult};
use axum::body::Body;
use axum::Router;
use command_issue::issue::{IssueAction, Issued};
use core_api::mfa_step_up::{lock_tables, store_proof, StepUpProof};
use core_api::model::{ApiState, OidcRuntime, StateInputs};
use core_api::routes::build_router;
use core_api::state::{build_state, lock_auth, read_configured_key, read_configured_list};
use core_api::types::SharedState;
use core_api::zitadel_login::{LoginMode, ZitadelConfig, ZitadelRuntime};
use core_auth::model::{Account, IdpBinding, Session};
use core_auth::oidc::{parse_oidc_config, EXTERNAL_PASSWORD_HASH};
use core_auth::random::os_random;
use core_auth::rbac::{add_custom_roles, builtin_catalog, CustomRole};
use core_auth::session::hash_token;
use core_auth::store::update_store_file;
use core_auth::types::PendingMap;
use core_pg::scope::tenant_of;
use patch_rollout::deploy_file::parse_deployments;
use patch_rollout::types::DeploymentFile;
use platform::deployments::{
    deployments_access, deployments_document, deployments_router, DeploymentsBackend, MAX_RUN_ROWS_PER_TENANT, MAX_UNCONFIRMED_DEPLOYMENTS_PER_AGENT,
};
use platform::deployments_advance::AdvanceTools;
use platform::deployments_store::{StartCaps, COUNTS_SQL, FAILED_SQL, INTERRUPT_SQL, ISSUED_SQL, RUN_SQL, START_SQL, UNCONFIRMED_SQL};
use remote_shell::deployment_request::{CONSUME_DEPLOYMENT_SQL, READ_DEPLOYMENT_SQL};
use remote_shell::error::StoreError;
use remote_shell::store_model::{Cell, Param, Statement};
use remote_shell::types::{Row, SharedStore};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tempfile::{tempdir, TempDir};
use time::OffsetDateTime;
use tokio::sync::Semaphore;


pub const NOW: i64 = 1_800_000_000;


pub const POOL: usize = 4;


pub const DEPLOYER: u32 = 9;


pub const READER: u32 = 10;


pub const ANALYST: u32 = 11;


pub const OTHER_DEPLOYER: u32 = 12;


pub const REQUEST: &str = "0123456789abcdef0123456789abcdef";


pub const SECOND_REQUEST: &str = "fedcba9876543210fedcba9876543210";


pub const NAME: &str = "nginx-security";


pub const ADVANCE: &str = "/deployments/nginx-security/advance";


pub const EXAMPLE: &str = "tenant: acme
deployments:
  - name: nginx-security
    manager: apt
    package: nginx
    version: 1.26.3-3+deb13u1
    service: nginx.service
    settle_seconds: 30
    stop_after_failures: 1
    waves:
      - devices:
          - pilot-1
          - pilot-2
        soak_seconds: 3600
      - devices:
          - srv-1
          - srv-2
          - srv-3
  - name: 7zip
    manager: winget
    package: 7zip.7zip
    version: \"24.09\"
    waves:
      - devices:
          - PC01
";


const TOKEN_WIDTH: usize = 64;


const FIRST_SEQUENCE: u64 = 101;


pub const ORDER_LIFETIME: u64 = 60;


const OIDC_TEXT: &str =
    "issuer: https://idp.example\nclient_id: test-client\nclient_secret: vault://kv/oidc\nredirect_url: https://ostyr.example/auth/oidc/callback\n\
    groups_claim: urn:zitadel:iam:org:project:roles\norganisation_id: \"123\"\nmfa_amr: [mfa]\nrole_map:\n  soc-analysts: [analyst]\n";


/// One row of the register double, in the words of the table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    pub tenant: String,
    pub deployment: String,
    pub digest: String,
    pub device: String,
    pub state: String,
    pub reason: Option<String>,
    pub sequence: Option<i64>,
    pub started_at: i64,
    pub issued_at: Option<i64>,
    pub expires_at: Option<i64>,
    pub finished_at: Option<i64>,
}


/// The register, the requests and the issuer of one site, and everything they were asked, in order.
pub struct World {
    pub file: Mutex<Arc<Option<DeploymentFile>>>,
    pub file_reads: Mutex<usize>,
    pub rows: Mutex<Vec<Held>>,
    pub requests: Mutex<Vec<RequestCells>>,
    pub log: Mutex<Vec<String>>,
    pub failing: Mutex<Option<&'static str>>,
    pub answers: Mutex<BTreeMap<&'static str, Vec<Row>>>,
    pub outcomes: Mutex<BTreeMap<String, IssueOutcome>>,
    pub actions: Mutex<Vec<IssueAction>>,
    pub caps: Mutex<StartCaps>,
    pub slow: Mutex<Option<Duration>>,
    pub gate: Mutex<Option<Arc<Semaphore>>>,
    pub entered: Semaphore,
    pub settled: Semaphore,
    pub pool: Arc<Semaphore>,
}


pub struct Site {
    pub dir: TempDir,
    pub router: Router,
    pub state: SharedState,
    pub world: Arc<World>,
    pub backend: DeploymentsBackend,
}


pub fn locked<Held>(mutex: &Mutex<Held>) -> MutexGuard<'_, Held> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}


pub fn parsed(text: &str) -> Result<DeploymentFile, TestError> {
    Ok(parse_deployments(text.as_bytes())?)
}


/// `EXAMPLE` with one text replaced; the text must be there.
pub fn example_with(from: &str, to: &str) -> Result<DeploymentFile, TestError> {
    if EXAMPLE.contains(from) {
        parsed(&EXAMPLE.replacen(from, to, 1))
    } else {
        Err("the example does not hold the replaced text".into())
    }
}


pub fn digest_in(file: &DeploymentFile, name: &str) -> Result<String, TestError> {
    Ok(file
        .deployments
        .iter()
        .find(|entry| entry.name == name)
        .ok_or("no such deployment")?
        .entry_digest
        .clone())
}


pub fn fixed_clock() -> OffsetDateTime {
    OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(NOW)
}


pub fn user_of(number: u32) -> String {
    format!("oidc:{number}")
}


pub fn token_of(number: u32) -> String {
    format!("{number:0>width$x}", width = TOKEN_WIDTH)
}


pub fn text_at(params: &[Param], index: usize) -> String {
    match params.get(index) {
        Some(Param::Text(text)) => text.clone(),
        other => format!("{other:?}"),
    }
}


pub fn int_at(params: &[Param], index: usize) -> i64 {
    match params.get(index) {
        Some(Param::Int(value)) => *value,
        _ => i64::MIN,
    }
}


fn text(value: &str) -> Cell {
    Cell::Text(value.to_owned())
}


fn optional(value: Option<i64>) -> Cell {
    value.map_or(Cell::Null, Cell::Int)
}


pub fn held(device: &str, state: &str, reason: Option<&str>, digest: &str) -> Held {
    let ordered = state == "issued" || state == "succeeded";
    Held {
        tenant: "acme".to_owned(),
        deployment: NAME.to_owned(),
        digest: digest.to_owned(),
        device: device.to_owned(),
        state: state.to_owned(),
        reason: reason.map(str::to_owned),
        sequence: ordered.then_some(1),
        started_at: NOW,
        issued_at: ordered.then_some(NOW),
        expires_at: ordered.then_some(NOW + i64::try_from(ORDER_LIFETIME).unwrap_or(0)),
        finished_at: (state == "succeeded").then_some(NOW),
    }
}


fn start_row(world: &World, tenant: &str, params: &[Param]) -> &'static str {
    const DEVICE: usize = 2;
    const STARTED: usize = 3;
    const ROWS: usize = 4;
    const PER_DEVICE: usize = 5;
    let (deployment, digest, device) = (text_at(params, 0), text_at(params, 1), text_at(params, DEVICE));
    let mut rows = locked(&world.rows);
    let of_tenant = rows.iter().filter(|row| row.tenant == tenant).count();
    let of_device = rows
        .iter()
        .filter(|row| row.tenant == tenant && row.device == device && row.finished_at.is_none())
        .count();
    if rows
        .iter()
        .any(|row| row.tenant == tenant && row.deployment == deployment && row.digest == digest && row.device == device)
    {
        "taken"
    } else if i64::try_from(of_tenant).unwrap_or(i64::MAX) >= int_at(params, ROWS) {
        "rows_full"
    } else if i64::try_from(of_device).unwrap_or(i64::MAX) >= int_at(params, PER_DEVICE) {
        "device_full"
    } else {
        rows.push(Held {
            tenant: tenant.to_owned(),
            started_at: int_at(params, STARTED),
            deployment,
            ..held(&device, "issuing", None, &digest)
        });
        "started"
    }
}


fn change(world: &World, tenant: &str, params: &[Param], edit: &dyn Fn(&mut Held)) -> Vec<Row> {
    const DEVICE: usize = 2;
    locked(&world.rows)
        .iter_mut()
        .filter(|row| {
            row.tenant == tenant
                && row.deployment == text_at(params, 0)
                && row.digest == text_at(params, 1)
                && row.device == text_at(params, DEVICE)
                && row.state == "issuing"
        })
        .map(|row| {
            edit(row);
            vec![text(&row.device)]
        })
        .collect()
}


fn run_rows(world: &World, tenant: &str, params: &[Param]) -> Vec<Row> {
    locked(&world.rows)
        .iter()
        .filter(|row| row.tenant == tenant && row.deployment == text_at(params, 0) && row.digest == text_at(params, 1))
        .map(|row| {
            vec![
                text(&row.device),
                text(&row.state),
                row.reason.as_deref().map_or(Cell::Null, text),
                optional(row.sequence),
                Cell::Int(row.started_at),
                optional(row.issued_at),
                optional(row.finished_at),
            ]
        })
        .collect()
}


fn count_rows(world: &World, tenant: &str, params: &[Param]) -> Vec<Row> {
    let mut groups: BTreeMap<(String, Option<String>), i64> = BTreeMap::new();
    for row in locked(&world.rows)
        .iter()
        .filter(|row| row.tenant == tenant && row.deployment == text_at(params, 0) && row.digest == text_at(params, 1))
    {
        *groups.entry((row.state.clone(), row.reason.clone())).or_default() += 1;
    }
    groups
        .into_iter()
        .map(|((state, reason), count)| vec![text(&state), reason.as_deref().map_or(Cell::Null, text), Cell::Int(count)])
        .collect()
}


fn interrupt(world: &World, tenant: &str, params: &[Param]) -> Vec<Row> {
    const BEFORE: usize = 2;
    locked(&world.rows)
        .iter_mut()
        .filter(|row| {
            row.tenant == tenant
                && row.deployment == text_at(params, 0)
                && row.digest == text_at(params, 1)
                && row.state == "issuing"
                && row.started_at < int_at(params, BEFORE)
        })
        .map(|row| {
            row.state = "failed".to_owned();
            row.reason = Some("interrupted_issue".to_owned());
            vec![text(&row.device)]
        })
        .collect()
}


fn request_row(cells: &RequestCells) -> Row {
    vec![
        text(&cells.id),
        text("deployment"),
        text(&cells.requester),
        text(&cells.deployment),
        text("deployment"),
        Cell::Int(cells.created_at),
        text(if cells.used { "used" } else { "pending" }),
        text(&cells.digest),
    ]
}


fn read_request(world: &World, tenant: &str, params: &[Param]) -> Vec<Row> {
    locked(&world.requests)
        .iter()
        .filter(|cells| cells.tenant == tenant && cells.id == text_at(params, 0))
        .map(request_row)
        .collect()
}


fn consume(world: &World, tenant: &str, params: &[Param]) -> Vec<Row> {
    const DEPLOYMENT: usize = 2;
    const DIGEST: usize = 3;
    locked(&world.requests)
        .iter_mut()
        .filter(|cells| {
            cells.tenant == tenant
                && cells.id == text_at(params, 0)
                && !cells.used
                && cells.requester == text_at(params, 1)
                && cells.deployment == text_at(params, DEPLOYMENT)
                && cells.digest == text_at(params, DIGEST)
        })
        .map(|cells| {
            cells.used = true;
            request_row(cells)
        })
        .collect()
}


const NAMES: [(&str, &str); 9] = [
    (START_SQL, "start"),
    (RUN_SQL, "run"),
    (COUNTS_SQL, "counts"),
    (ISSUED_SQL, "issued"),
    (FAILED_SQL, "failed"),
    (UNCONFIRMED_SQL, "unconfirmed"),
    (INTERRUPT_SQL, "interrupt"),
    (READ_DEPLOYMENT_SQL, "read"),
    (CONSUME_DEPLOYMENT_SQL, "consume"),
];


/// The store answers by the constant text of each statement; the SQL itself is proved on a real PostgreSQL by `tests/live-deployments.sh`.
pub fn answer(world: &World, tenant: &str, statement: &Statement) -> Result<Vec<Row>, StoreError> {
    const DEVICE: usize = 2;
    const SEQUENCE: usize = 3;
    const ISSUED_AT: usize = 4;
    const EXPIRES_AT: usize = 5;
    const REASON: usize = 3;
    const LATE_EXPIRES_AT: usize = 6;
    const LATE_SEQUENCE: usize = 4;
    const LATE_ISSUED_AT: usize = 5;
    let params = &statement.params;
    let name = NAMES
        .iter()
        .find(|(sql, _name)| *sql == statement.sql)
        .map_or("unknown", |(_sql, name)| *name);
    let line = if ["start", "issued", "failed", "unconfirmed"].contains(&name) {
        format!("{name} {}", text_at(params, DEVICE))
    } else {
        name.to_owned()
    };
    locked(&world.log).push(line);
    let planted = locked(&world.answers).get(name).cloned();
    if *locked(&world.failing) == Some(name) {
        Err(StoreError::OutOfRange { field: "test" })
    } else if let Some(rows) = planted {
        Ok(rows)
    } else {
        Ok(match name {
            "start" => vec![vec![text(start_row(world, tenant, params))]],
            "run" => run_rows(world, tenant, params),
            "counts" => count_rows(world, tenant, params),
            "issued" => {
                let moved = change(world, tenant, params, &|row| {
                    row.state = "issued".to_owned();
                    row.sequence = Some(int_at(params, SEQUENCE));
                    row.issued_at = Some(int_at(params, ISSUED_AT));
                    row.expires_at = Some(int_at(params, EXPIRES_AT));
                });
                world.settled.add_permits(1);
                moved
            }
            "failed" => change(world, tenant, params, &|row| {
                row.state = "failed".to_owned();
                row.reason = Some(text_at(params, REASON));
            }),
            "unconfirmed" => change(world, tenant, params, &|row| {
                row.state = "failed".to_owned();
                row.reason = Some(text_at(params, REASON));
                row.sequence = Some(int_at(params, LATE_SEQUENCE));
                row.issued_at = Some(int_at(params, LATE_ISSUED_AT));
                row.expires_at = Some(int_at(params, LATE_EXPIRES_AT));
            }),
            "interrupt" => interrupt(world, tenant, params),
            "read" => read_request(world, tenant, params),
            "consume" => consume(world, tenant, params),
            _ => Err(StoreError::BadCursor)?,
        })
    }
}


pub fn store_of(world: &Arc<World>) -> SharedStore {
    let shared = Arc::clone(world);
    Arc::new(move |scope, statement| {
        let own = Arc::clone(&shared);
        Box::pin(async move { answer(&own, tenant_of(&scope), &statement) })
    })
}


pub fn order_of(tenant: &str, device: &str, action: IssueAction, sequence: u64) -> Issued {
    let issued_at = NOW.unsigned_abs();
    Issued {
        tenant: tenant.to_owned(),
        agent_id: device.to_owned(),
        action,
        command_id: "c-1".to_owned(),
        sequence,
        issued_at,
        expires_at: issued_at + ORDER_LIFETIME,
    }
}


fn backend_of(world: &Arc<World>) -> DeploymentsBackend {
    let (files, reads, writes) = (Arc::clone(world), Arc::clone(world), Arc::clone(world));
    DeploymentsBackend {
        file: Arc::new(move || {
            *locked(&files.file_reads) += 1;
            Arc::clone(&locked(&files.file))
        }),
        read: Arc::new(move || {
            let store = store_of(&reads);
            Box::pin(async move { Ok(store) })
        }),
        advance: Arc::new(move || {
            let place = Arc::clone(&writes.pool).try_acquire_owned().ok()?;
            let issuer = Arc::clone(&writes);
            Some(AdvanceTools {
                store: store_of(&writes),
                issue: Arc::new(move |caller, device, action| {
                    let own = Arc::clone(&issuer);
                    Box::pin(async move {
                        locked(&own.log).push(format!("issue {device}"));
                        own.entered.add_permits(1);
                        let gate = locked(&own.gate).clone();
                        if let Some(held) = gate {
                            if let Ok(permit) = held.acquire().await {
                                permit.forget();
                            }
                        }
                        let slow = *locked(&own.slow);
                        if let Some(wait) = slow {
                            tokio::time::advance(wait).await;
                        }
                        let sequence = {
                            let mut actions = locked(&own.actions);
                            actions.push(action.clone());
                            FIRST_SEQUENCE + u64::try_from(actions.len()).unwrap_or(0) - 1
                        };
                        let order = order_of(&caller.identity.tenant, &device, action, sequence);
                        let outcome = locked(&own.outcomes).get(&device).copied();
                        outcome.map_or(Ok(order.clone()), |refuse| Err(refuse(order)))
                    })
                }),
                caps: *locked(&writes.caps),
                place,
            })
        }),
    }
}


fn passkey_runtime(dir: &TempDir, mode: LoginMode) -> Result<OidcRuntime, TestError> {
    let zitadel = ZitadelRuntime {
        config: ZitadelConfig {
            base_url: "https://idp.example".to_owned(),
            login_base_uri: "https://login.example/login".to_owned(),
            organisation_id: "123".to_owned(),
            tenant: "acme".to_owned(),
            login_domain: None,
            login_client_token_file: dir.path().join("none"),
            decoy_user: "decoy".to_owned(),
            ca_file: None,
            rp_id: Some("ostyr.example".to_owned()),
            rp_origin: Some("https://ostyr.example".to_owned()),
        },
        origin: "https://idp.example".to_owned(),
        login_prefix: "https://login.example/".to_owned(),
        http: Box::new(|_request, _limits| Err(io::Error::other("no provider"))),
        token: Box::new(|| Err(core_api::zitadel_login::ZitadelError::Unavailable)),
        delete_failures: AtomicU64::new(0),
        unknown_refusals: AtomicU64::new(0),
        fingerprint: "zitadel".to_owned(),
        rp_origin: Some("https://ostyr.example".to_owned()),
        mode,
    };
    Ok(OidcRuntime {
        zitadel: Some(zitadel),
        fingerprint: "zitadel".to_owned(),
        config: parse_oidc_config(OIDC_TEXT, "oidc.yaml", &builtin_catalog())?,
        http: Box::new(|_request| Err(io::Error::other("no provider"))),
        resolve: Box::new(|_reference| Err(io::Error::other("no secret"))),
        pending: Mutex::new(PendingMap::default()),
        generations: Default::default(),
        refresh: Default::default(),
    })
}


fn role(name: &str, permissions: &[&str]) -> CustomRole {
    CustomRole {
        name: name.to_owned(),
        permissions: permissions.iter().map(|permission| (*permission).to_owned()).collect(),
    }
}


pub fn set_roles(state: &SharedState, dir: &TempDir, number: u32, roles: &[&str]) -> TestResult {
    let user = user_of(number);
    let account = Account {
        username: user.clone(),
        password_hash: EXTERNAL_PASSWORD_HASH.to_owned(),
        roles: roles.iter().map(|name| (*name).to_owned()).collect(),
        totp: None,
        sessions_valid_after: None,
    };
    update_store_file(&dir.path().join("accounts.json"), os_random, |stored, _| {
        stored.insert(user.clone(), account.clone());
        Ok(())
    })?
    .saved?;
    lock_auth(state).accounts.insert(user, account);
    Ok(())
}


fn bind(state: &SharedState, number: u32) {
    let session = Session {
        user: user_of(number),
        created_at: fixed_clock(),
        last_seen: fixed_clock(),
        idp: Some(IdpBinding {
            session_id: format!("70{number}"),
            subject: number.to_string(),
            runtime_fingerprint: "zitadel".to_owned(),
            last_checked: fixed_clock(),
        }),
    };
    lock_auth(state).sessions.insert(hash_token(&token_of(number)), session);
}


pub fn site_in(mode: LoginMode) -> Result<Site, TestError> {
    anchor();
    let dir = tempdir()?;
    let config = config_in(&dir)?;
    fs::write(&config.accounts_store, "{}")?;
    fs::remove_file(&config.accounts_store)?;
    let mut catalog = builtin_catalog();
    add_custom_roles(
        &mut catalog,
        vec![
            role("deployer", &["deployment.run", "deployment.read"]),
            role("viewer", &["deployment.read"]),
        ],
    )?;
    let inputs = StateInputs {
        key: Arc::new(read_configured_key(&config)?),
        compromised: Arc::new(read_configured_list(&config)?.0),
        catalog: Arc::new(catalog),
        oidc: Some(Arc::new(passkey_runtime(&dir, mode)?)),
    };
    let built = build_state(&config, &inputs, deployments_access(), vec![deployments_document()])?;
    let state: SharedState = Arc::new(ApiState { clock: fixed_clock, ..built });
    for (number, held_role) in [
        (DEPLOYER, "deployer"),
        (OTHER_DEPLOYER, "deployer"),
        (READER, "viewer"),
        (ANALYST, "analyst"),
    ] {
        set_roles(&state, &dir, number, &[held_role])?;
        bind(&state, number);
    }
    let world = Arc::new(World {
        file: Mutex::new(Arc::new(Some(parsed(EXAMPLE)?))),
        file_reads: Mutex::new(0),
        rows: Mutex::new(Vec::new()),
        requests: Mutex::new(Vec::new()),
        log: Mutex::new(Vec::new()),
        failing: Mutex::new(None),
        answers: Mutex::new(BTreeMap::new()),
        outcomes: Mutex::new(BTreeMap::new()),
        actions: Mutex::new(Vec::new()),
        caps: Mutex::new(StartCaps {
            rows: MAX_RUN_ROWS_PER_TENANT,
            device: MAX_UNCONFIRMED_DEPLOYMENTS_PER_AGENT,
        }),
        slow: Mutex::new(None),
        gate: Mutex::new(None),
        entered: Semaphore::new(0),
        settled: Semaphore::new(0),
        pool: Arc::new(Semaphore::new(POOL)),
    });
    let backend = backend_of(&world);
    let router = build_router(Arc::clone(&state), deployments_router(backend.clone()));
    Ok(Site {
        dir,
        router,
        state,
        world,
        backend,
    })
}


pub fn site() -> Result<Site, TestError> {
    site_in(LoginMode::Passkey)
}


pub fn digest_now(site: &Site, name: &str) -> Result<String, TestError> {
    let file = Arc::clone(&locked(&site.world.file));
    digest_in(file.as_ref().as_ref().ok_or("no file")?, name)
}


pub fn set_file(site: &Site, file: Option<DeploymentFile>) {
    *locked(&site.world.file) = Arc::new(file);
}


/// A pending request of this user for this name and digest, made ten seconds ago, with its passkey proof five seconds old.
pub fn confirm(site: &Site, id: &str, number: u32, name: &str, digest: &str) -> TestResult {
    const REQUEST_AGE: i64 = 10;
    const PROOF_AGE: i64 = 5;
    locked(&site.world.requests).push(RequestCells {
        id: id.to_owned(),
        tenant: "acme".to_owned(),
        requester: user_of(number),
        deployment: name.to_owned(),
        digest: digest.to_owned(),
        created_at: NOW - REQUEST_AGE,
        used: false,
    });
    prove(site, id, number, NOW - PROOF_AGE)
}


pub fn prove(site: &Site, id: &str, number: u32, verified_at: i64) -> TestResult {
    let user = user_of(number);
    store_proof(
        &mut lock_tables(&site.state),
        ("acme".to_owned(), user.clone(), id.to_owned()),
        StepUpProof {
            request_id: id.to_owned(),
            tenant: "acme".to_owned(),
            subject: user,
            verified_at,
        },
        NOW,
    )?;
    Ok(())
}


pub fn advance_body(digest: &str, id: &str) -> String {
    json!({"digest": digest, "request_id": id}).to_string()
}


pub async fn send(site: &Site, method: &str, path: &str, number: Option<u32>, body: &str) -> Result<(u16, Value), TestError> {
    let token = number.map(token_of);
    let response = call(&site.router, method, path, token.as_deref(), Body::from(body.to_owned())).await?;
    let status = response.status().as_u16();
    Ok((status, body_json(response).await?))
}


/// Confirms as the deployer for the digest of the file now, then advances.
pub async fn confirmed_advance(site: &Site, id: &str) -> Result<(u16, Value), TestError> {
    let digest = digest_now(site, NAME)?;
    confirm(site, id, DEPLOYER, NAME, &digest)?;
    send(site, "POST", ADVANCE, Some(DEPLOYER), &advance_body(&digest, id)).await
}


pub fn code_of(body: &Value) -> &str {
    body.pointer("/error/code").and_then(Value::as_str).unwrap_or("")
}


pub fn log_of(site: &Site) -> Vec<String> {
    locked(&site.world.log).clone()
}


pub fn states_of(site: &Site) -> Vec<(String, String, Option<String>)> {
    locked(&site.world.rows)
        .iter()
        .map(|row| (row.device.clone(), row.state.clone(), row.reason.clone()))
        .collect()
}


pub fn used(site: &Site, id: &str) -> bool {
    locked(&site.world.requests).iter().any(|cells| cells.id == id && cells.used)
}


pub fn audit_lines(site: &Site, action: &str) -> Result<Vec<Value>, TestError> {
    Ok(fs::read_to_string(site.dir.path().join("audit.log"))?
        .lines()
        .map(serde_json::from_str::<Value>)
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .filter(|record| record.to_string().contains(&format!("\"{action}\"")))
        .collect())
}
