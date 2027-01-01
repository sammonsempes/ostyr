use crate::fake::{execute, fake, Fake, StoredApproval};
use crate::types::TestError;
use axum::Router;
use cmdb::model::Criticality;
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
use core_auth::types::Clock;
use remote_shell::agent_map::AgentMap;
use remote_shell::attach_ticket::production_table;
use remote_shell::attach_ticket_model::TicketTable;
use remote_shell::error::IssueFailure;
use remote_shell::open_api::{append_open, open_access, open_document, open_router};
use remote_shell::open_api_model::{Issuer, OpenBackend};
use remote_shell::policy::ValidatedPolicy;
use remote_shell::request_model::{RequestKind, RequestRow, RequestState};
use remote_shell::sign_model::{OrderRequest, Ordered};
use remote_shell::types::{AppendFn, IssueFuture, SharedIssue};
use std::collections::BTreeMap;
use std::fs;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::{tempdir, TempDir};


pub const PASSWORD: &str = "correct horse battery staple";


pub const ALICE: &str = "alice";


pub const BOB: &str = "bob";


pub const CAROL: &str = "carol";


pub const NOBODY: &str = "nobody";


pub const TENANT: &str = "acme";


pub const OTHER_TENANT: &str = "globex";


pub const ASSET: &str = "host-7";


pub const AGENT: &str = "agent-a";


pub const OPEN_PATH: &str = "/remote-shell/sessions";


pub const KEY_ID: &str = "shell-key";


pub const REQUEST_AGE: i64 = 20;


pub const PROOF_AGE: i64 = 10;


pub const OWNER_ONLY: u32 = 0o600;


pub const KEY_BYTES: usize = 32;


pub const KEY_FILL: u8 = 7;


pub const TEST_TIMEOUT: Duration = Duration::from_millis(300);


pub const TEST_MAX_CONNECTIONS: usize = 2;


pub const OPEN_RATE: u32 = 100_000;


#[derive(Clone, Copy)]
pub enum IssuePlan {
    Counter,
    Fixed(u64),
    Fail(IssueFailure),
}


pub struct Knobs {
    pub fake: Arc<Fake>,
    pub orders: Arc<Mutex<Vec<OrderRequest>>>,
    pub plan: Arc<Mutex<IssuePlan>>,
    pub agents: Arc<Mutex<Option<Arc<AgentMap>>>>,
    pub criticality: Arc<Mutex<Option<Criticality>>>,
    pub policy: Arc<Mutex<ValidatedPolicy>>,
    pub map_reads: Arc<Mutex<usize>>,
    pub issuer_reads: Arc<Mutex<usize>>,
    pub tickets: Arc<TicketTable>,
    pub clock: Clock,
    pub on_issue: fn(),
}


pub struct Fixture {
    pub dir: TempDir,
    pub router: Router,
    pub state: SharedState,
    pub knobs: Knobs,
}


pub fn now_seconds() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}


pub fn id_of(number: usize) -> String {
    format!("{number:032x}")
}


pub fn failing_append(_app: &SharedState, _entry: core_audit::model::NewEntry) -> Result<(), remote_shell::types::BoxedCause> {
    Err("audit down".into())
}


#[cfg(unix)]
pub fn set_mode(path: &std::path::Path, mode: u32) -> Result<(), TestError> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    Ok(())
}


#[cfg(not(unix))]
pub fn set_mode(_path: &std::path::Path, _mode: u32) -> Result<(), TestError> {
    Ok(())
}


pub fn private_file(path: &std::path::Path, content: &[u8]) -> Result<(), TestError> {
    fs::write(path, content)?;
    set_mode(path, OWNER_ONLY)
}


pub fn config_in(dir: &TempDir, tenant: &str) -> Result<ApiConfig, TestError> {
    let key_file = dir.path().join("store.key");
    private_file(&key_file, &[KEY_FILL; KEY_BYTES])?;
    let compromised_list = dir.path().join("compromised.txt");
    fs::write(&compromised_list, "passwordpassword\n")?;
    Ok(ApiConfig {
        module: "remote-shell".to_owned(),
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


pub fn role(name: &str, permissions: &[&str]) -> CustomRole {
    CustomRole {
        name: name.to_owned(),
        permissions: permissions.iter().map(|permission| (*permission).to_owned()).collect(),
    }
}


pub fn accounts() -> Vec<(&'static str, Vec<&'static str>)> {
    vec![
        (ALICE, vec!["shell-requester"]),
        (BOB, vec!["shell-requester"]),
        (CAROL, vec!["shell-approver"]),
        (NOBODY, vec!["reader"]),
    ]
}


pub fn seed_accounts(config: &ApiConfig) -> Result<(), TestError> {
    accounts().into_iter().try_for_each(|(name, held)| -> Result<(), TestError> {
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


pub fn map_of(tenant: &str, agent: &str) -> Arc<AgentMap> {
    Arc::new(AgentMap {
        tenant: tenant.to_owned(),
        agents: BTreeMap::from([(ASSET.to_owned(), agent.to_owned())]),
        criticality: BTreeMap::new(),
    })
}


pub fn classed(map: &Arc<AgentMap>, class: Option<Criticality>) -> Arc<AgentMap> {
    let mut copy = AgentMap::clone(map);
    copy.criticality = class
        .filter(|_known| copy.agents.contains_key(ASSET))
        .map(|known| (ASSET.to_owned(), known))
        .into_iter()
        .collect();
    Arc::new(copy)
}


pub fn backend_of(knobs: &Knobs, append: AppendFn) -> OpenBackend {
    let store_fake = Arc::clone(&knobs.fake);
    let issuer_reads = Arc::clone(&knobs.issuer_reads);
    let on_issue = knobs.on_issue;
    let (orders, plan, agents) = (Arc::clone(&knobs.orders), Arc::clone(&knobs.plan), Arc::clone(&knobs.agents));
    let (criticality, policy, reads) = (Arc::clone(&knobs.criticality), Arc::clone(&knobs.policy), Arc::clone(&knobs.map_reads));
    OpenBackend {
        store: Arc::new(move |scope, statement| Box::pin(execute(Arc::clone(&store_fake), scope, statement))),
        policy: Arc::new(move || policy.lock().map_or_else(|_poisoned| ValidatedPolicy::default(), |held| held.clone())),
        agents: Arc::new(move |_tenant| {
            if let Ok(mut count) = reads.lock() {
                *count += 1;
            }
            let class = criticality.lock().ok().and_then(|held| *held);
            agents.lock().ok().and_then(|held| held.clone()).map(|map| classed(&map, class))
        }),
        issuer: Arc::new(move || {
            if let Ok(mut count) = issuer_reads.lock() {
                *count += 1;
            }
            Issuer {
                key_id: Arc::from(KEY_ID),
                issue: issue_double(Arc::clone(&orders), Arc::clone(&plan), on_issue),
            }
        }),
        append,
        tickets: Arc::clone(&knobs.tickets),
    }
}


pub fn issue_double(orders: Arc<Mutex<Vec<OrderRequest>>>, plan: Arc<Mutex<IssuePlan>>, on_issue: fn()) -> SharedIssue {
    Arc::new(move |order: OrderRequest| -> IssueFuture {
        on_issue();
        let mut asked = orders.lock().map(|held| held.len()).unwrap_or(0);
        if let Ok(mut held) = orders.lock() {
            held.push(order);
        }
        asked += 1;
        let chosen = plan.lock().map_or(IssuePlan::Fail(IssueFailure::Failed), |held| *held);
        let outcome = match chosen {
            IssuePlan::Counter => Ok(Ordered {
                sequence: u64::try_from(asked).unwrap_or(u64::MAX),
            }),
            IssuePlan::Fixed(value) => Ok(Ordered { sequence: value }),
            IssuePlan::Fail(failure) => Err(failure),
        };
        Box::pin(std::future::ready(outcome))
    })
}


pub fn no_move() {}


pub fn knobs() -> Knobs {
    Knobs {
        fake: fake(),
        orders: Arc::new(Mutex::new(Vec::new())),
        plan: Arc::new(Mutex::new(IssuePlan::Counter)),
        agents: Arc::new(Mutex::new(Some(map_of(TENANT, AGENT)))),
        criticality: Arc::new(Mutex::new(Some(Criticality::Low))),
        policy: Arc::new(Mutex::new(ValidatedPolicy::default())),
        map_reads: Arc::new(Mutex::new(0)),
        issuer_reads: Arc::new(Mutex::new(0)),
        tickets: Arc::new(production_table()),
        clock: time::OffsetDateTime::now_utc,
        on_issue: no_move,
    }
}


pub fn build_with(tenant: &str, knobs: Knobs, append: AppendFn) -> Result<Fixture, TestError> {
    let dir = tempdir()?;
    let config = config_in(&dir, tenant)?;
    seed_accounts(&config)?;
    let mut catalog = builtin_catalog();
    add_custom_roles(
        &mut catalog,
        vec![
            role("shell-requester", &["remote_shell.open"]),
            role("shell-approver", &["remote_shell.approve"]),
        ],
    )?;
    let inputs = StateInputs {
        key: Arc::new(read_configured_key(&config)?),
        compromised: Arc::new(read_configured_list(&config)?.0),
        catalog: Arc::new(catalog),
        oidc: None,
    };
    let mut built = build_state(&config, &inputs, open_access(), vec![open_document()])?;
    built.clock = knobs.clock;
    let state: SharedState = Arc::new(built);
    let router = build_router(Arc::clone(&state), open_router(backend_of(&knobs, append)));
    Ok(Fixture { dir, router, state, knobs })
}


pub fn fixture() -> Result<Fixture, TestError> {
    build_with(TENANT, knobs(), append_open)
}


pub fn fixture_with_tickets(tickets: TicketTable) -> Result<Fixture, TestError> {
    let mut with = knobs();
    with.tickets = Arc::new(tickets);
    build_with(TENANT, with, append_open)
}


pub fn fixture_appending(append: AppendFn) -> Result<Fixture, TestError> {
    build_with(TENANT, knobs(), append)
}


pub fn other_tenant(shared: &Fixture) -> Result<Fixture, TestError> {
    let copy = Knobs {
        fake: Arc::clone(&shared.knobs.fake),
        orders: Arc::clone(&shared.knobs.orders),
        plan: Arc::clone(&shared.knobs.plan),
        agents: Arc::new(Mutex::new(Some(map_of(OTHER_TENANT, AGENT)))),
        criticality: Arc::clone(&shared.knobs.criticality),
        policy: Arc::clone(&shared.knobs.policy),
        map_reads: Arc::clone(&shared.knobs.map_reads),
        issuer_reads: Arc::clone(&shared.knobs.issuer_reads),
        tickets: Arc::clone(&shared.knobs.tickets),
        clock: shared.knobs.clock,
        on_issue: shared.knobs.on_issue,
    };
    build_with(OTHER_TENANT, copy, append_open)
}


pub fn request_row(number: usize, kind: RequestKind, requester: &str, age: i64) -> RequestRow {
    RequestRow {
        request_id: id_of(number),
        kind,
        requester: requester.to_owned(),
        asset: ASSET.to_owned(),
        ticket: "INC-1".to_owned(),
        created_at: now_seconds() - age,
        state: RequestState::Pending,
    }
}


/// A pending shell request of `requester` created `REQUEST_AGE` seconds ago, in the tenant of the fixture.
pub fn seed_request(fixture: &Fixture, number: usize, requester: &str) -> Result<String, TestError> {
    seed_row(fixture, TENANT, request_row(number, RequestKind::Shell, requester, REQUEST_AGE))
}


pub fn seed_row(fixture: &Fixture, tenant: &str, row: RequestRow) -> Result<String, TestError> {
    let id = row.request_id.clone();
    fixture
        .knobs
        .fake
        .db
        .lock()
        .map_err(|_poisoned| "db")?
        .requests
        .push((tenant.to_owned(), row));
    Ok(id)
}


pub fn seed_proof(fixture: &Fixture, user: &str, id: &str, age: i64) -> Result<(), TestError> {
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


pub fn seed_approval(fixture: &Fixture, id: &str, approver: &str, age: i64, kind: &str) -> Result<(), TestError> {
    fixture.knobs.fake.db.lock().map_err(|_poisoned| "db")?.approvals.push(StoredApproval {
        tenant: TENANT.to_owned(),
        id: id.to_owned(),
        approver: approver.to_owned(),
        approved_at: now_seconds() - age,
        kind: kind.to_owned(),
    });
    Ok(())
}


/// A request of `user` and its stored step-up proof: one request ready to open.
pub fn ready_request(fixture: &Fixture, number: usize, user: &str) -> Result<String, TestError> {
    let id = seed_request(fixture, number, user)?;
    seed_proof(fixture, user, &id, PROOF_AGE)?;
    Ok(id)
}
