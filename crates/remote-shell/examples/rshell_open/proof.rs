use arc_swap::ArcSwap;
use axum::body::{to_bytes, Body};
use axum::extract::ConnectInfo;
use axum::http::Request;
use command_issue::error::IssueError;
use command_issue::issue::{IssueAction, IssueRequest, Issued};
use command_issue::key::Pair;
use command_issue::limits::Limits;
use command_issue::order::{issue_order, Order, OrderIssuer, PublishRefusal, MAX_ORDER_BYTES};
use command_issue::types::HookFn;
use core_api::config::DEFAULT_LOG_LEVEL;
use core_api::mfa_step_up::{lock_tables, store_proof, StepUpProof};
use core_api::model::{ApiConfig, Limits as ApiLimits, StateInputs};
use core_api::routes::build_router;
use core_api::state::{build_state, read_configured_key, read_configured_list, MAX_TRACKED_ATTEMPTS, MAX_TRACKED_SOURCES, RATE_WINDOW_SECONDS};
use core_api::types::SharedState;
use core_auth::model::Account;
use core_auth::password::hash_password;
use core_auth::random::os_random;
use core_auth::rbac::{add_custom_roles, builtin_catalog, CustomRole};
use core_auth::store::update_store_file;
use core_pg::connect::connect;
use core_pg::migrate::migrate;
use core_pg::scope::{tenant_scope, TenantScope};
use core_pg::settings::load_settings;
use data_encoding::HEXLOWER;
use ed25519_dalek::SigningKey;
use remote_shell::agent_map::load_agent_map;
use remote_shell::attach_ticket::{production_table, ticket_redeem};
use remote_shell::attach_ticket_model::{TicketTable, TICKET_SECONDS};
use remote_shell::backend::pg_execute;
use remote_shell::error::{IssueFailure, StoreError};
use remote_shell::open_api::{append_open, open_access, open_document, open_router};
use remote_shell::open_api_model::{Issuer, OpenBackend};
use remote_shell::policy::ValidatedPolicy;
use remote_shell::request::create_request;
use remote_shell::request_model::{NewRequest, RequestKind};
use remote_shell::serve::get_session;
use remote_shell::sign_model::{OrderRequest, Ordered};
use remote_shell::store::{MIGRATIONS as SHELL_MIGRATIONS, MIGRATION_NAMESPACE as SHELL_NAMESPACE};
use remote_shell::store_model::Statement;
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt::Write as FormatWrite;
use std::io::{stderr, stdout, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::task::JoinSet;
use tokio_postgres::Client;
use tower::ServiceExt;


const TENANT: &str = "lab";


const AGENT: &str = "agent1";


const ASSET: &str = "host-1";


const USER: &str = "alice";


const OTHER_USER: &str = "bob";


const PASSWORD: &str = "correct horse battery staple";


const DEADLINE: Duration = Duration::from_secs(30);


const ONE_DAY: u64 = 86_400;


const ROUTINE_SEED: u8 = 9;


const SHELL_SEED: u8 = 31;


const SEED_LENGTH: usize = 32;


const KEY_FILL: u8 = 7;


const OWNER_ONLY: u32 = 0o600;


const OWNER_DIRECTORY: u32 = 0o700;


const OPEN_RATE: u32 = 100_000;


const TEST_TIMEOUT: Duration = Duration::from_millis(300);


const TEST_CONNECTIONS: usize = 2;


const CLIENT_PORT: u16 = 40_000;


const BODY_LIMIT: usize = 65_536;


const PROOF_AGE: i64 = 5;


const STALE_PROOF_AGE: i64 = 4_000;


const OTHER_TENANT: &str = "other";


const REQUEST_AGE: i64 = 20;


const RACERS: usize = 100;


const SEQUENCE_COLUMN: usize = 2;


const REQUEST_ID_LENGTH: usize = 32;


const HTTP_CREATED: u16 = 201;


const HTTP_CONFLICT: u16 = 409;


const POOL_PERMITS: usize = 8;


const OPEN_PATH: &str = "/remote-shell/sessions";


struct Held {
    client: Client,
    pairs: ArcSwap<Pair>,
    shell: ArcSwap<Pair>,
    keys: agent_command::model::TrustedKeys,
    sent: Arc<Mutex<Vec<Order>>>,
    refuse_publish: AtomicBool,
}


fn now_seconds() -> i64 {
    i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |elapsed| elapsed.as_secs())).unwrap_or(0)
}


fn pair_of(id: &str, seed: u8) -> Pair {
    let signing_key = SigningKey::from_bytes(&[seed; SEED_LENGTH]);
    Pair {
        key_id: id.to_owned(),
        public_key: signing_key.verifying_key(),
        signing_key,
    }
}


fn trusted(pair: &Pair, class: agent_command::model::KeyClass, action: &str) -> agent_command::model::TrustedKey {
    agent_command::model::TrustedKey {
        class,
        public_key: pair.public_key,
        not_before: 0,
        not_after: now_seconds().unsigned_abs() + ONE_DAY,
        revoked: false,
        actions: Some(BTreeSet::from([action.to_owned()])),
    }
}


fn keys_text(keys: &agent_command::model::TrustedKeys) -> Result<String, Box<dyn Error>> {
    let mut text = String::from("keys:\n");
    for (id, key) in &keys.keys {
        writeln!(text, "  - id: {id}")?;
        writeln!(text, "    class: {}", agent_command::keys::class_name(key.class))?;
        writeln!(text, "    public_key: {}", HEXLOWER.encode(&key.public_key.to_bytes()))?;
        writeln!(
            text,
            "    not_before: {}\n    not_after: {}\n    revoked: false\n    actions:",
            key.not_before, key.not_after
        )?;
        for name in key.actions.iter().flatten() {
            writeln!(text, "      - {name}")?;
        }
    }
    Ok(text)
}


fn key_material() -> (Pair, Pair, agent_command::model::TrustedKeys) {
    let routine = pair_of("routine-lab", ROUTINE_SEED);
    let shell = pair_of("shell-lab", SHELL_SEED);
    let keys = agent_command::model::TrustedKeys {
        keys: BTreeMap::from([
            (routine.key_id.clone(), trusted(&routine, agent_command::model::KeyClass::Routine, "ping")),
            (
                shell.key_id.clone(),
                trusted(&shell, agent_command::model::KeyClass::Sensitive, "open_shell"),
            ),
        ]),
    };
    (routine, shell, keys)
}


fn config_in(dir: &Path) -> Result<ApiConfig, Box<dyn Error>> {
    use std::os::unix::fs::PermissionsExt;
    let key_file = dir.join("store.key");
    std::fs::write(&key_file, [KEY_FILL; SEED_LENGTH])?;
    std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(OWNER_ONLY))?;
    let compromised_list = dir.join("compromised.txt");
    std::fs::write(&compromised_list, "passwordpassword\n")?;
    Ok(ApiConfig {
        module: "remote-shell".to_owned(),
        tenant: TENANT.to_owned(),
        address: "127.0.0.1:0".parse()?,
        tls: None,
        accounts_store: dir.join("accounts.json"),
        audit_log: dir.join("audit.log"),
        key_file: key_file.display().to_string(),
        compromised_list,
        header_read_timeout: TEST_TIMEOUT,
        limits: ApiLimits {
            rate_max_requests: OPEN_RATE,
            rate_window_seconds: RATE_WINDOW_SECONDS,
            max_sources: MAX_TRACKED_SOURCES,
            max_attempts: MAX_TRACKED_ATTEMPTS,
            body_read_timeout: TEST_TIMEOUT,
            max_connections_per_source: TEST_CONNECTIONS,
        },
        log_level: DEFAULT_LOG_LEVEL,
        oidc: None,
    })
}


fn seed_account(config: &ApiConfig, user: &str) -> Result<(), Box<dyn Error>> {
    let account = Account {
        username: user.to_owned(),
        password_hash: hash_password(PASSWORD, os_random)?,
        roles: ["shell-requester".to_owned()].into_iter().collect(),
        totp: None,
        sessions_valid_after: None,
    };
    update_store_file(&config.accounts_store, os_random, |stored, _| {
        stored.insert(user.to_owned(), account);
        Ok(())
    })?
    .saved?;
    Ok(())
}


/// What production's adapter does: the request becomes an `IssueAction::OpenShell` signed by the shell slot.
fn action_of(order: &OrderRequest) -> Result<IssueAction, IssueFailure> {
    match &order.action {
        agent_command::model::Action::OpenShell {
            session_id,
            asset,
            ticket,
            requester,
            approvers,
            max_seconds,
            idle_seconds,
        } => Ok(IssueAction::OpenShell {
            session_id: session_id.clone(),
            asset: asset.clone(),
            ticket: ticket.clone(),
            requester: requester.clone(),
            approvers: approvers.clone(),
            max_seconds: *max_seconds,
            idle_seconds: *idle_seconds,
        }),
        _other => Err(IssueFailure::Failed),
    }
}


fn failure_of(error: &IssueError) -> IssueFailure {
    match error {
        IssueError::NoKey | IssueError::KeyUnusable(_) => IssueFailure::NoKey,
        IssueError::SequenceGap => IssueFailure::SequenceGap,
        IssueError::Publish {
            refusal: PublishRefusal::Unconfirmed | PublishRefusal::TimedOut,
            ..
        } => IssueFailure::Unconfirmed,
        _other => IssueFailure::Failed,
    }
}


async fn issue(held: Arc<Held>, order: OrderRequest) -> Result<Ordered, IssueFailure> {
    let action = action_of(&order)?;
    let now = order.issued_at;
    let clock = move || now;
    let hook: &HookFn = &|_issued: &Issued| Ok(());
    let sent = Arc::clone(&held.sent);
    let refuse = held.refuse_publish.load(Ordering::SeqCst);
    let publish = move |recorded: Order| -> command_issue::types::PublishFuture {
        if refuse {
            Box::pin(async { Err(PublishRefusal::Unavailable) })
        } else {
            sent.lock().unwrap_or_else(PoisonError::into_inner).push(recorded);
            Box::pin(async { Ok(()) })
        }
    };
    let refusals = AtomicU64::new(0);
    let issuer = OrderIssuer {
        client: &held.client,
        keys: &held.keys,
        pairs: &held.pairs,
        release: None,
        policy: None,
        desktop: None,
        shell: Some(&held.shell),
        deploy: None,
        av_scan: None,
        limits: Limits::default(),
        max_order_bytes: MAX_ORDER_BYTES,
        deadline: DEADLINE,
        clock: &clock,
        before_publish: hook,
        publish: &publish,
        agent_limit_refusals: &refusals,
    };
    let issued = issue_order(
        &issuer,
        &IssueRequest {
            tenant: &order.tenant,
            agent_id: &order.agent_id,
            action,
        },
    )
    .await
    .map_err(|error| failure_of(&error))?;
    Ok(Ordered { sequence: issued.sequence })
}


async fn call(router: &axum::Router, path: &str, token: Option<&str>, body: String) -> Result<(u16, String), Box<dyn Error>> {
    let mut builder = Request::builder().method("POST").uri(path).header("content-type", "application/json");
    if let Some(value) = token {
        builder = builder.header("authorization", format!("Bearer {value}"));
    }
    let mut request = builder.body(Body::from(body))?;
    request
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), CLIENT_PORT)));
    let response = router.clone().oneshot(request).await?;
    let status = response.status().as_u16();
    let bytes = to_bytes(response.into_body(), BODY_LIMIT).await?;
    Ok((status, String::from_utf8(bytes.to_vec())?))
}


async fn login_as(router: &axum::Router, user: &str) -> Result<String, Box<dyn Error>> {
    let login = call(
        router,
        "/auth/login",
        None,
        serde_json::json!({ "username": user, "password": PASSWORD }).to_string(),
    )
    .await?;
    Ok(serde_json::from_str::<serde_json::Value>(&login.1)?
        .get("token")
        .and_then(serde_json::Value::as_str)
        .ok_or("no token")?
        .to_owned())
}


fn published(held: &Held) -> usize {
    held.sent.lock().unwrap_or_else(PoisonError::into_inner).len()
}


/// A pending request opened through the route; the answer body is returned.
async fn open_and_read(
    router: &axum::Router,
    token: &str,
    store: &Client,
    scope: &TenantScope,
    state: &SharedState,
    held: &Arc<Held>,
) -> Result<String, Box<dyn Error>> {
    let id = pending_request(store, scope, Some((state, PROOF_AGE))).await?;
    let opened = call(router, OPEN_PATH, Some(token), serde_json::json!({ "request_id": id }).to_string()).await?;
    let accepted = opened.0 == HTTP_CREATED && published(held) > 0;
    accepted.then_some(opened.1).ok_or_else(|| "the extra open was refused".into())
}


fn ticket_in(body: &str) -> Result<String, Box<dyn Error>> {
    let parsed: serde_json::Value = serde_json::from_str(body)?;
    Ok(parsed
        .get("attach_ticket")
        .and_then(serde_json::Value::as_str)
        .ok_or("no attach_ticket")?
        .to_owned())
}


fn tickets_live(table: &TicketTable) -> usize {
    remote_shell::attach_ticket::ticket_count(table)
}


fn redeemed(table: &TicketTable, ticket: &str, principal: Option<(&str, &str)>, age: i64) -> &'static str {
    let now = now_seconds() + age;
    ticket_redeem(table, ticket, principal, now).map_or("refused", |_binding| "accepted")
}


async fn pending_request(store: &Client, scope: &TenantScope, proof: Option<(&SharedState, i64)>) -> Result<String, Box<dyn Error>> {
    let mut exec = |bound: &TenantScope, statement: Statement| pg_execute(store, DEADLINE, bound.clone(), statement);
    let created = create_request(
        &mut exec,
        scope,
        &NewRequest {
            requester: USER,
            kind: RequestKind::Shell,
            asset: ASSET,
            ticket: "INC-1",
        },
        now_seconds() - REQUEST_AGE,
        os_random,
    )
    .await?;
    if let Some((state, age)) = proof {
        let stored = StepUpProof {
            request_id: created.request_id.clone(),
            tenant: TENANT.to_owned(),
            subject: USER.to_owned(),
            verified_at: now_seconds() - age,
        };
        store_proof(
            &mut lock_tables(state),
            (TENANT.to_owned(), USER.to_owned(), created.request_id.clone()),
            stored,
            now_seconds(),
        )?;
    }
    Ok(created.request_id)
}


/// The register row and the order record read back from PostgreSQL, never from what the route answered.
async fn register_line(store: &Client, scope: &TenantScope, id: &str) -> Result<String, Box<dyn Error>> {
    let mut exec = |bound: &TenantScope, statement: Statement| pg_execute(store, DEADLINE, bound.clone(), statement);
    let row = get_session(&mut exec, scope, id).await?;
    let request_state: String = store
        .query_one(
            "SELECT state FROM remote_shell_requests WHERE tenant = $1 AND request_id = $2",
            &[&TENANT, &id],
        )
        .await?
        .get(0);
    let signed = store
        .query_opt(
            "SELECT agent_id, key_id, sequence FROM remote_shell_signed WHERE tenant = $1 AND session_id = $2",
            &[&TENANT, &id],
        )
        .await?
        .map(|found| {
            (
                found.get::<_, String>(0),
                found.get::<_, String>(1),
                found.get::<_, Option<i64>>(SEQUENCE_COLUMN),
            )
        });
    Ok(match row {
        Some(stored) => format!(
            "register id={id} requester={} asset={} ticket={} closed={} reason={:?} request_state={request_state} signed={signed:?}",
            stored.requester,
            stored.asset,
            stored.ticket,
            stored.closed_at.is_some(),
            stored.close_reason
        ),
        None => format!("register id={id} rows=0 request_state={request_state} signed={signed:?}"),
    })
}


fn code_of(body: &str) -> String {
    serde_json::from_str::<serde_json::Value>(body).map_or_else(
        |error| format!("unparsed: {error}"),
        |json| {
            json.get("error")
                .and_then(|detail| detail.get("code"))
                .and_then(serde_json::Value::as_str)
                .map_or_else(|| "no_code".to_owned(), str::to_owned)
        },
    )
}


async fn race(router: &axum::Router, token: &str, id: &str) -> Result<Vec<(u16, String)>, Box<dyn Error>> {
    let mut racers = JoinSet::new();
    for _racer in 0..RACERS {
        let (racer_router, racer_token, body) = (router.clone(), token.to_owned(), serde_json::json!({ "request_id": id }).to_string());
        racers.spawn(async move {
            call(&racer_router, OPEN_PATH, Some(&racer_token), body)
                .await
                .map(|answer| (answer.0, code_of(&answer.1)))
                .map_err(|error| error.to_string())
        });
    }
    racers
        .join_all()
        .await
        .into_iter()
        .map(|answer| answer.map_err(Box::<dyn Error>::from))
        .collect()
}


async fn scenario(settings_file: &Path, out_dir: &Path) -> Result<(), Box<dyn Error>> {
    let (routine, shell, keys) = key_material();
    let settings = load_settings(settings_file)?;
    let store = Arc::new(connect(&settings).await?);
    migrate(&store, SHELL_NAMESPACE, &SHELL_MIGRATIONS, DEADLINE).await?;
    migrate(
        &store,
        command_issue::sequence::MIGRATION_NAMESPACE,
        &command_issue::sequence::MIGRATIONS,
        DEADLINE,
    )
    .await?;
    let held = Arc::new(Held {
        client: connect(&settings).await?,
        pairs: ArcSwap::from_pointee(routine),
        shell: ArcSwap::from_pointee(shell),
        keys,
        sent: Arc::new(Mutex::new(Vec::new())),
        refuse_publish: AtomicBool::new(false),
    });
    let dir = tempfile::Builder::new()
        .permissions(std::os::unix::fs::PermissionsExt::from_mode(OWNER_DIRECTORY))
        .tempdir_in(out_dir)?;
    let config = config_in(dir.path())?;
    seed_account(&config, USER)?;
    seed_account(&config, OTHER_USER)?;
    let mut catalog = builtin_catalog();
    add_custom_roles(
        &mut catalog,
        vec![CustomRole {
            name: "shell-requester".to_owned(),
            permissions: ["remote_shell.open".to_owned()].into_iter().collect(),
        }],
    )?;
    let inputs = StateInputs {
        key: Arc::new(read_configured_key(&config)?),
        compromised: Arc::new(read_configured_list(&config)?.0),
        catalog: Arc::new(catalog),
        oidc: None,
    };
    let state: SharedState = Arc::new(build_state(&config, &inputs, open_access(), vec![open_document()])?);
    let backend_settings = Arc::new(settings.clone());
    let permits = Arc::new(tokio::sync::Semaphore::new(POOL_PERMITS));
    let order_held = Arc::clone(&held);
    let agents_file = out_dir.join("agents.yaml");
    let agents_text = |class: &str| format!("tenant: {TENANT}\nagents:\n  - agent_id: {AGENT}\n    asset: {ASSET}\n    criticality: {class}\n");
    std::fs::write(&agents_file, agents_text("high"))?;
    let map = Arc::new(Mutex::new(Arc::new(load_agent_map(&agents_file, TENANT)?)));
    let served_map = Arc::clone(&map);
    let tickets = Arc::new(production_table());
    let backend = OpenBackend {
        store: Arc::new(move |scope, statement| {
            let (statement_settings, statement_permits) = (Arc::clone(&backend_settings), Arc::clone(&permits));
            Box::pin(async move {
                let _held = statement_permits
                    .acquire()
                    .await
                    .map_err(|_closed| StoreError::Lease(alerts::error::StoreError::Busy))?;
                let client = connect(&statement_settings)
                    .await
                    .map_err(|error| StoreError::Lease(alerts::error::StoreError::Pg(error)))?;
                pg_execute(&client, DEADLINE, scope, statement).await
            })
        }),
        policy: Arc::new(ValidatedPolicy::default),
        agents: Arc::new(move |_tenant| served_map.lock().ok().map(|current| Arc::clone(&current))),
        issuer: Arc::new(move || {
            let per_open = Arc::clone(&order_held);
            Issuer {
                key_id: Arc::from("shell-lab"),
                issue: Arc::new(move |order| Box::pin(issue(Arc::clone(&per_open), order))),
            }
        }),
        append: append_open,
        tickets: Arc::clone(&tickets),
    };
    let router = build_router(Arc::clone(&state), open_router(backend));
    let token = login_as(&router, USER).await?;
    let other_token = login_as(&router, OTHER_USER).await?;
    let scope = tenant_scope(TENANT)?;
    let mut report = stdout();
    let refused_id = pending_request(&store, &scope, None).await?;
    let before = published(&held);
    let refused = call(
        &router,
        OPEN_PATH,
        Some(&token),
        serde_json::json!({ "request_id": refused_id }).to_string(),
    )
    .await?;
    writeln!(
        report,
        "refused status={} code={} published_before={before} published_after={}",
        refused.0,
        code_of(&refused.1),
        published(&held)
    )?;
    writeln!(report, "{}", register_line(&store, &scope, &refused_id).await?)?;
    let open_id = pending_request(&store, &scope, Some((&state, PROOF_AGE))).await?;
    let foreign = call(
        &router,
        OPEN_PATH,
        Some(&other_token),
        serde_json::json!({ "request_id": open_id }).to_string(),
    )
    .await?;
    writeln!(
        report,
        "other_user status={} code={} published_after={}",
        foreign.0,
        code_of(&foreign.1),
        published(&held)
    )?;
    let opened = call(&router, OPEN_PATH, Some(&token), serde_json::json!({ "request_id": open_id }).to_string()).await?;
    let first_ticket = ticket_in(&opened.1)?;
    writeln!(
        report,
        "opened status={} body={} published_after={}",
        opened.0,
        opened.1.replace(&first_ticket, "<ticket>"),
        published(&held)
    )?;
    writeln!(report, "{}", register_line(&store, &scope, &open_id).await?)?;
    writeln!(report, "ticket_chars={} live={}", first_ticket.len(), tickets_live(&tickets))?;
    writeln!(report, "ticket_first={}", redeemed(&tickets, &first_ticket, Some((TENANT, USER)), 0))?;
    writeln!(report, "ticket_second={}", redeemed(&tickets, &first_ticket, Some((TENANT, USER)), 0))?;
    let again = call(&router, OPEN_PATH, Some(&token), serde_json::json!({ "request_id": open_id }).to_string()).await?;
    writeln!(
        report,
        "again status={} code={} published_after={}",
        again.0,
        code_of(&again.1),
        published(&held)
    )?;
    let critical_id = pending_request(&store, &scope, Some((&state, PROOF_AGE))).await?;
    std::fs::write(&agents_file, agents_text("critical"))?;
    *map.lock().map_err(|_poisoned| "map")? = Arc::new(load_agent_map(&agents_file, TENANT)?);
    let critical = call(
        &router,
        OPEN_PATH,
        Some(&token),
        serde_json::json!({ "request_id": critical_id }).to_string(),
    )
    .await?;
    writeln!(
        report,
        "critical status={} code={} published_after={}",
        critical.0,
        code_of(&critical.1),
        published(&held)
    )?;
    std::fs::write(&agents_file, agents_text("high"))?;
    *map.lock().map_err(|_poisoned| "map")? = Arc::new(load_agent_map(&agents_file, TENANT)?);
    let absent = call(
        &router,
        OPEN_PATH,
        Some(&token),
        serde_json::json!({ "request_id": "0".repeat(REQUEST_ID_LENGTH) }).to_string(),
    )
    .await?;
    writeln!(report, "absent status={} code={}", absent.0, code_of(&absent.1))?;
    let stale_id = pending_request(&store, &scope, Some((&state, STALE_PROOF_AGE))).await?;
    let stale = call(
        &router,
        OPEN_PATH,
        Some(&token),
        serde_json::json!({ "request_id": stale_id }).to_string(),
    )
    .await?;
    writeln!(
        report,
        "stale_step_up status={} code={} published_after={}",
        stale.0,
        code_of(&stale.1),
        published(&held)
    )?;
    writeln!(report, "{}", register_line(&store, &scope, &stale_id).await?)?;
    let other_scope = tenant_scope(OTHER_TENANT)?;
    let foreign_id = pending_request(&store, &other_scope, Some((&state, PROOF_AGE))).await?;
    let foreign_tenant = call(
        &router,
        OPEN_PATH,
        Some(&token),
        serde_json::json!({ "request_id": foreign_id }).to_string(),
    )
    .await?;
    let foreign_state: String = store
        .query_one(
            "SELECT state FROM remote_shell_requests WHERE tenant = $1 AND request_id = $2",
            &[&OTHER_TENANT, &foreign_id],
        )
        .await?
        .get(0);
    writeln!(
        report,
        "other_tenant status={} code={} request_state={foreign_state} published_after={}",
        foreign_tenant.0,
        code_of(&foreign_tenant.1),
        published(&held)
    )?;
    let race_id = pending_request(&store, &scope, Some((&state, PROOF_AGE))).await?;
    let before_race = published(&held);
    let statuses = race(&router, &token, &race_id).await?;
    writeln!(
        report,
        "race n={RACERS} created={} conflict={} others={:?} published={}",
        statuses.iter().filter(|status| status.0 == HTTP_CREATED).count(),
        statuses.iter().filter(|status| status.0 == HTTP_CONFLICT).count(),
        statuses
            .iter()
            .filter(|status| status.0 != HTTP_CREATED && status.0 != HTTP_CONFLICT)
            .map(|status| status.1.as_str())
            .collect::<BTreeSet<_>>(),
        published(&held) - before_race
    )?;
    writeln!(report, "{}", register_line(&store, &scope, &race_id).await?)?;
    held.refuse_publish.store(true, Ordering::SeqCst);
    let failing_id = pending_request(&store, &scope, Some((&state, PROOF_AGE))).await?;
    let failed = call(
        &router,
        OPEN_PATH,
        Some(&token),
        serde_json::json!({ "request_id": failing_id }).to_string(),
    )
    .await?;
    writeln!(report, "issue_failed status={} code={}", failed.0, code_of(&failed.1))?;
    writeln!(report, "{}", register_line(&store, &scope, &failing_id).await?)?;
    let lines: Vec<String> = held
        .sent
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .map(|order| HEXLOWER.encode(&order.payload))
        .collect();
    std::fs::write(out_dir.join("orders.hex"), lines.join("\n") + "\n")?;
    std::fs::write(out_dir.join("keys.yaml"), keys_text(&held.keys)?)?;
    held.refuse_publish.store(false, Ordering::SeqCst);
    let other_user_ticket = ticket_in(&open_and_read(&router, &token, &store, &scope, &state, &held).await?)?;
    writeln!(
        report,
        "ticket_other_user={}",
        redeemed(&tickets, &other_user_ticket, Some((TENANT, OTHER_USER)), 0)
    )?;
    writeln!(
        report,
        "ticket_owner_after_burn={}",
        redeemed(&tickets, &other_user_ticket, Some((TENANT, USER)), 0)
    )?;
    let no_principal_ticket = ticket_in(&open_and_read(&router, &token, &store, &scope, &state, &held).await?)?;
    writeln!(report, "ticket_no_principal={}", redeemed(&tickets, &no_principal_ticket, None, 0))?;
    let unbound_ticket = ticket_in(&open_and_read(&router, &token, &store, &scope, &state, &held).await?)?;
    writeln!(
        report,
        "ticket_{}s_old={}",
        TICKET_SECONDS + 1,
        redeemed(&tickets, &unbound_ticket, Some((TENANT, USER)), TICKET_SECONDS + 1)
    )?;
    writeln!(report, "session_id={open_id}")?;
    Ok(())
}


pub fn main_exit() -> std::io::Result<ExitCode> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.as_slice() {
        [_settings, out_dir, mode] if mode == "keys-only" => {
            keys_text(&key_material().2).and_then(|text| Ok(std::fs::write(Path::new(out_dir).join("keys.yaml"), text)?))
        }
        [settings, out_dir] => tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(Box::<dyn Error>::from)
            .and_then(|runtime| runtime.block_on(scenario(Path::new(settings), Path::new(out_dir)))),
        _ => Err("usage: rshell_open <pg.yaml> <out-dir>".into()),
    };
    match result {
        Ok(()) => Ok(ExitCode::SUCCESS),
        Err(error) => writeln!(stderr(), "{error}").map(|()| ExitCode::FAILURE),
    }
}
