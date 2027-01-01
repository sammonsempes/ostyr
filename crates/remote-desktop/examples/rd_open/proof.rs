use arc_swap::ArcSwap;
use axum::body::{to_bytes, Body};
use axum::extract::ConnectInfo;
use axum::http::Request;
use command_issue::issue::{IssueRequest, Issued};
use command_issue::key::Pair;
use command_issue::limits::Limits;
use command_issue::order::{issue_order, Order, OrderIssuer, MAX_ORDER_BYTES};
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
use remote_desktop::api::{append_open, rd_access, rd_document, rd_router};
use remote_desktop::api_credentials::{rd_credentials_access, rd_credentials_document, rd_credentials_router};
use remote_desktop::api_model::{new_read_counts, CredentialsBackend, DesktopBackend};
use remote_desktop::claim_model::{ClaimRequest, Pair as ClaimedPair};
use remote_desktop::claim_responder::claim_statement;
use remote_desktop::credentials::{new_credentials, put, wipe_at};
use remote_desktop::register::{MIGRATIONS as DESKTOP_MIGRATIONS, MIGRATION_NAMESPACE as DESKTOP_NAMESPACE};
use remote_shell::backend::pg_execute;
use remote_shell::policy::ValidatedPolicy;
use remote_shell::request::create_request;
use remote_shell::request_model::{NewRequest, RequestKind};
use remote_shell::store::{MIGRATIONS as SHELL_MIGRATIONS, MIGRATION_NAMESPACE as SHELL_NAMESPACE};
use remote_shell::store_model::Statement;
use std::error::Error;
use std::fmt::Write as FormatWrite;
use std::io::{stderr, stdout, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::process::ExitCode;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio_postgres::Client;
use tower::ServiceExt;
use zeroize::Zeroizing;


const TENANT: &str = "lab";


const AGENT: &str = "agent1";


const ASSET: &str = "host-1";


const USER: &str = "alice";


const OTHER_USER: &str = "bob";


const PAIR_LIFE: u64 = 60;


const ID_DIGITS: usize = 32;


const PEER: &str = "labpeer1";


const LIVE_PASSWORD: &str = "0123456789abcdef0123456789abcdef";


const PASSWORD: &str = "correct horse battery staple";


const DEADLINE: Duration = Duration::from_secs(30);


const ONE_DAY: u64 = 86_400;


const ROUTINE_SEED: u8 = 9;


const DESKTOP_SEED: u8 = 23;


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


const REQUEST_AGE: i64 = 20;


const OPEN_PATH: &str = "/remote-desktop/sessions";


struct Held {
    client: Client,
    pairs: ArcSwap<Pair>,
    desktop: ArcSwap<Pair>,
    keys: agent_command::model::TrustedKeys,
    sent: Arc<Mutex<Vec<Order>>>,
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
        actions: Some(std::collections::BTreeSet::from([action.to_owned()])),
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


fn config_in(dir: &Path) -> Result<ApiConfig, Box<dyn Error>> {
    use std::os::unix::fs::PermissionsExt;
    let key_file = dir.join("store.key");
    std::fs::write(&key_file, [KEY_FILL; SEED_LENGTH])?;
    std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(OWNER_ONLY))?;
    let compromised_list = dir.join("compromised.txt");
    std::fs::write(&compromised_list, "passwordpassword\n")?;
    Ok(ApiConfig {
        module: "remote-desktop".to_owned(),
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
        roles: ["desktop-requester".to_owned()].into_iter().collect(),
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


async fn issue(
    held: Arc<Held>,
    tenant: String,
    agent: String,
    action: command_issue::issue::IssueAction,
    now: u64,
) -> Result<Issued, command_issue::error::IssueError> {
    let clock = move || now;
    let hook: &HookFn = &|_issued: &Issued| Ok(());
    let sent = Arc::clone(&held.sent);
    let publish = move |order: Order| -> command_issue::types::PublishFuture {
        sent.lock().unwrap_or_else(PoisonError::into_inner).push(order);
        Box::pin(async { Ok(()) })
    };
    let refusals = AtomicU64::new(0);
    let issuer = OrderIssuer {
        client: &held.client,
        keys: &held.keys,
        pairs: &held.pairs,
        release: None,
        policy: None,
        desktop: Some(&held.desktop),
        shell: None,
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
    issue_order(
        &issuer,
        &IssueRequest {
            tenant: &tenant,
            agent_id: &agent,
            action,
        },
    )
    .await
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


async fn read_credentials(router: &axum::Router, session: &str, token: &str) -> Result<(u16, String, String), Box<dyn Error>> {
    let mut request = Request::builder()
        .method("GET")
        .uri(format!("/remote-desktop/sessions/{session}/credentials"))
        .header("authorization", format!("Bearer {token}"))
        .body(Body::empty())?;
    request
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), CLIENT_PORT)));
    let response = router.clone().oneshot(request).await?;
    let status = response.status().as_u16();
    let headers: Vec<String> = response
        .headers()
        .iter()
        .filter(|(name, _value)| ["cache-control", "pragma", "content-type", "etag", "set-cookie"].contains(&name.as_str()))
        .map(|(name, value)| format!("{name}: {}", value.to_str().unwrap_or("?")))
        .collect();
    let bytes = to_bytes(response.into_body(), BODY_LIMIT).await?;
    Ok((status, headers.join(" | "), String::from_utf8(bytes.to_vec())?))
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


fn published(held: &Held) -> usize {
    held.sent.lock().unwrap_or_else(PoisonError::into_inner).len()
}


async fn pending_request(store: Arc<Client>, scope: &TenantScope, with_proof: Option<&SharedState>) -> Result<String, Box<dyn Error>> {
    let mut exec = |bound: &TenantScope, statement: Statement| pg_execute(&store, DEADLINE, bound.clone(), statement);
    let created = create_request(
        &mut exec,
        scope,
        &NewRequest {
            requester: USER,
            kind: RequestKind::Desktop,
            asset: ASSET,
            ticket: "INC-1",
        },
        now_seconds() - REQUEST_AGE,
        os_random,
    )
    .await?;
    if let Some(state) = with_proof {
        let proof = StepUpProof {
            request_id: created.request_id.clone(),
            tenant: TENANT.to_owned(),
            subject: USER.to_owned(),
            verified_at: now_seconds() - PROOF_AGE,
        };
        store_proof(
            &mut lock_tables(state),
            (TENANT.to_owned(), USER.to_owned(), created.request_id.clone()),
            proof,
            now_seconds(),
        )?;
    }
    Ok(created.request_id)
}


fn key_material() -> (Pair, Pair, agent_command::model::TrustedKeys) {
    let routine = pair_of("routine-lab", ROUTINE_SEED);
    let desktop = pair_of("desktop-lab", DESKTOP_SEED);
    let keys = agent_command::model::TrustedKeys {
        keys: std::collections::BTreeMap::from([
            (routine.key_id.clone(), trusted(&routine, agent_command::model::KeyClass::Routine, "ping")),
            (
                desktop.key_id.clone(),
                trusted(&desktop, agent_command::model::KeyClass::Sensitive, "open_desktop"),
            ),
        ]),
    };
    (routine, desktop, keys)
}


async fn scenario(settings_file: &Path, out_dir: &Path) -> Result<(), Box<dyn Error>> {
    let (routine, desktop, keys) = key_material();
    let settings = load_settings(settings_file)?;
    let store = Arc::new(connect(&settings).await?);
    migrate(&store, SHELL_NAMESPACE, &SHELL_MIGRATIONS, DEADLINE).await?;
    migrate(&store, DESKTOP_NAMESPACE, &DESKTOP_MIGRATIONS, DEADLINE).await?;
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
        desktop: ArcSwap::from_pointee(desktop),
        keys,
        sent: Arc::new(Mutex::new(Vec::new())),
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
            name: "desktop-requester".to_owned(),
            permissions: ["remote_desktop.open".to_owned()].into_iter().collect(),
        }],
    )?;
    let inputs = StateInputs {
        key: Arc::new(read_configured_key(&config)?),
        compromised: Arc::new(read_configured_list(&config)?.0),
        catalog: Arc::new(catalog),
        oidc: None,
    };
    let state: SharedState = Arc::new(build_state(
        &config,
        &inputs,
        rd_access().into_iter().chain(rd_credentials_access()).collect(),
        vec![rd_document(), rd_credentials_document()],
    )?);
    let backend_store = Arc::clone(&store);
    let order_held = Arc::clone(&held);
    let backend = DesktopBackend {
        store: Arc::new(move |scope, statement| {
            let client = Arc::clone(&backend_store);
            Box::pin(async move { pg_execute(&client, DEADLINE, scope, statement).await })
        }),
        policy: Arc::new(ValidatedPolicy::default),
        peer_agent: Arc::new(|_tenant, _asset| Some(AGENT.to_owned())),
        shell_agent: Arc::new(|_tenant, _asset| Some(AGENT.to_owned())),
        criticality: Arc::new(|_tenant, _asset| Some(cmdb::model::Criticality::Low)),
        order: Arc::new(move |tenant, agent, action, now| Box::pin(issue(Arc::clone(&order_held), tenant, agent, action, now))),
        append: append_open,
    };
    let credentials = Arc::new(new_credentials());
    let reads_store = Arc::clone(&store);
    let credentials_backend = CredentialsBackend {
        store: Arc::new(move |scope, statement| {
            let client = Arc::clone(&reads_store);
            Box::pin(async move { pg_execute(&client, DEADLINE, scope, statement).await })
        }),
        credentials: Arc::clone(&credentials),
        reads: Arc::new(new_read_counts()),
        peer_of: Arc::new(|_tenant, _asset| Some(PEER.to_owned())),
        append: append_open,
    };
    let router = build_router(Arc::clone(&state), rd_router(backend).merge(rd_credentials_router(credentials_backend)));
    let token = login_as(&router, USER).await?;
    let other_token = login_as(&router, OTHER_USER).await?;
    let scope = tenant_scope(TENANT)?;
    let mut report = stdout();
    let refused_id = pending_request(Arc::clone(&store), &scope, None).await?;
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
        "refused status={} body={} published_before={before} published_after={}",
        refused.0,
        refused.1,
        published(&held)
    )?;
    let open_id = pending_request(Arc::clone(&store), &scope, Some(&state)).await?;
    let opened = call(&router, OPEN_PATH, Some(&token), serde_json::json!({ "request_id": open_id }).to_string()).await?;
    writeln!(
        report,
        "opened status={} body={} published_after={}",
        opened.0,
        opened.1,
        published(&held)
    )?;
    let again = call(&router, OPEN_PATH, Some(&token), serde_json::json!({ "request_id": open_id }).to_string()).await?;
    writeln!(report, "again status={} published_after={}", again.0, published(&held))?;
    let claimed = {
        let mut exec = |bound: &TenantScope, statement: Statement| pg_execute(&store, DEADLINE, bound.clone(), statement);
        let request = ClaimRequest {
            session_id: &open_id,
            consent: remote_desktop::register_model::ConsentWord::Accepted,
            now: now_seconds().unsigned_abs(),
            agent: AGENT,
        };
        claim_statement(&mut exec, &scope, &request).await
    };
    writeln!(report, "claim issued={}", claimed.is_ok())?;
    let grant = agent_command::desktop_claim::Grant {
        device_token: Zeroizing::new("device-token-never-returned".to_owned()),
        password: Zeroizing::new(LIVE_PASSWORD.to_owned()),
    };
    let now = now_seconds().unsigned_abs();
    put(
        &credentials,
        TENANT,
        &open_id,
        ClaimedPair {
            grant,
            wipe_at: wipe_at(now + PAIR_LIFE),
        },
        now,
    )?;
    let absent_id = "0".repeat(ID_DIGITS);
    for (label, who, session) in [
        ("other_user", &other_token, &open_id),
        ("absent", &token, &absent_id),
        ("first_read", &token, &open_id),
        ("second_read", &token, &open_id),
    ] {
        let answer = read_credentials(&router, session, who).await?;
        writeln!(report, "{label} status={} headers=[{}] body={}", answer.0, answer.1, answer.2)?;
    }
    let lines: Vec<String> = held
        .sent
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .map(|order| HEXLOWER.encode(&order.payload))
        .collect();
    std::fs::write(out_dir.join("orders.hex"), lines.join("\n") + "\n")?;
    std::fs::write(out_dir.join("keys.yaml"), keys_text(&held.keys)?)?;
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
        _ => Err("usage: rd_open <pg.yaml> <out-dir>".into()),
    };
    match result {
        Ok(()) => Ok(ExitCode::SUCCESS),
        Err(error) => writeln!(stderr(), "{error}").map(|()| ExitCode::FAILURE),
    }
}
