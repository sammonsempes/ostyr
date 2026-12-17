//! Usage: `rd_list <pg.yaml> <out-dir>`; the live proof of `GET /remote-desktop/sessions` over real PostgreSQL and the real core-api router.
#[cfg(unix)]
mod proof {
    use axum::body::{to_bytes, Body};
    use axum::extract::ConnectInfo;
    use axum::http::Request;
    use core_api::config::DEFAULT_LOG_LEVEL;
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
    use core_pg::scope::tenant_scope;
    use core_pg::settings::load_settings;
    use remote_desktop::api::{append_open, rd_access, rd_document, rd_router};
    use remote_desktop::api_model::DesktopBackend;
    use remote_desktop::register::{mark_refused, open_session, MIGRATIONS, MIGRATION_NAMESPACE};
    use remote_desktop::register_model::{ConsentRule, OpenRow, RefusalReason};
    use remote_shell::backend::pg_execute;
    use remote_shell::policy::ValidatedPolicy;
    use remote_shell::store_model::Statement;
    use std::error::Error;
    use std::io::{stderr, stdout, Write};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::path::Path;
    use std::process::ExitCode;
    use std::sync::Arc;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    use tower::ServiceExt;


    const TENANT: &str = "lab";


    const OTHER_TENANT: &str = "labother";


    const USERS: [&str; 2] = ["alice", "bob"];


    const ROWS_PER_USER: u32 = 3;


    const PASSWORD: &str = "correct horse battery staple";


    const DEADLINE: Duration = Duration::from_secs(30);


    const SEED_LENGTH: usize = 32;


    const KEY_FILL: u8 = 7;


    const OWNER_ONLY: u32 = 0o600;


    const OWNER_DIRECTORY: u32 = 0o700;


    const OPEN_RATE: u32 = 100_000;


    const TEST_TIMEOUT: Duration = Duration::from_millis(300);


    const TEST_CONNECTIONS: usize = 2;


    const CLIENT_PORT: u16 = 40_000;


    const BODY_LIMIT: usize = 262_144;


    const ORDER_LIFE: u64 = 60;


    const MAX_SECONDS: u32 = 3_600;


    const SESSION_STRIDE: u32 = 100;


    const OTHER_TENANT_OWNER: u32 = 2;


    const PATH: &str = "/remote-desktop/sessions";


    fn session_of(owner: u32, row: u32) -> String {
        format!("{:032x}", (owner + 1) * SESSION_STRIDE + row)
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


    fn seed_account(config: &ApiConfig, user: &str, roles: &[&str]) -> Result<(), Box<dyn Error>> {
        let account = Account {
            username: user.to_owned(),
            password_hash: hash_password(PASSWORD, os_random)?,
            roles: roles.iter().map(|role| (*role).to_owned()).collect(),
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


    async fn send(router: &axum::Router, method: &str, path: &str, token: Option<&str>, body: String) -> Result<(u16, String), Box<dyn Error>> {
        let mut builder = Request::builder().method(method).uri(path).header("content-type", "application/json");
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
        let body = serde_json::json!({ "username": user, "password": PASSWORD }).to_string();
        let login = send(router, "POST", "/auth/login", None, body).await?;
        Ok(serde_json::from_str::<serde_json::Value>(&login.1)?
            .get("token")
            .and_then(serde_json::Value::as_str)
            .ok_or("no token")?
            .to_owned())
    }


    fn field_of(text: &str, key: &str) -> Result<Vec<String>, Box<dyn Error>> {
        let json: serde_json::Value = serde_json::from_str(text)?;
        Ok(json
            .get("rows")
            .and_then(serde_json::Value::as_array)
            .ok_or("no rows")?
            .iter()
            .filter_map(|row| row.get(key).and_then(serde_json::Value::as_str).map(str::to_owned))
            .collect())
    }


    fn next_of(text: &str) -> Result<Option<String>, Box<dyn Error>> {
        let json: serde_json::Value = serde_json::from_str(text)?;
        Ok(json.get("next_cursor").and_then(serde_json::Value::as_str).map(str::to_owned))
    }


    async fn scenario(settings_file: &Path, out_dir: &Path) -> Result<(), Box<dyn Error>> {
        let settings = load_settings(settings_file)?;
        let store = Arc::new(core_pg::connect::connect(&settings).await?);
        let applied = migrate(&connect(&settings).await?, MIGRATION_NAMESPACE, &MIGRATIONS, DEADLINE).await?;
        let mut report = stdout();
        writeln!(report, "migrations applied={}", applied.len())?;
        let dir = tempfile::Builder::new()
            .permissions(std::os::unix::fs::PermissionsExt::from_mode(OWNER_DIRECTORY))
            .tempdir_in(out_dir)?;
        let config = config_in(dir.path())?;
        USERS.iter().try_for_each(|user| seed_account(&config, user, &["desktop-requester"]))?;
        seed_account(&config, "nobody", &["reader"])?;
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
        let state: SharedState = Arc::new(build_state(&config, &inputs, rd_access(), vec![rd_document()])?);
        let backend_store = Arc::clone(&store);
        let backend = DesktopBackend {
            store: Arc::new(move |scope, statement: Statement| {
                let client = Arc::clone(&backend_store);
                Box::pin(async move { pg_execute(&client, DEADLINE, scope, statement).await })
            }),
            policy: Arc::new(ValidatedPolicy::default),
            peer_agent: Arc::new(|_tenant, _asset| None),
            shell_agent: Arc::new(|_tenant, _asset| None),
            criticality: Arc::new(|_tenant, _asset| None),
            order: Arc::new(|_tenant, _agent, _action, _now| Box::pin(std::future::ready(Err(command_issue::error::IssueError::Range)))),
            append: append_open,
        };
        let router = build_router(Arc::clone(&state), rd_router(backend));
        let now = i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())?;
        let mut exec = |scope: &core_pg::scope::TenantScope, statement: Statement| {
            let client = Arc::clone(&store);
            let owned = scope.clone();
            async move { pg_execute(&client, DEADLINE, owned, statement).await }
        };
        for (index, tenant, owner) in [(0, TENANT, 0), (1, TENANT, 1), (0, OTHER_TENANT, OTHER_TENANT_OWNER)] {
            let scope = tenant_scope(tenant)?;
            for row in 0..ROWS_PER_USER {
                let opened = now + i64::from(row);
                let open = OpenRow {
                    session_id: session_of(owner, row),
                    requester: USERS.get(index).ok_or("user")?.to_string(),
                    asset: format!("host-{row}"),
                    agent_id: format!("agent-{index}-{row}"),
                    max_seconds: MAX_SECONDS,
                    consent_rule: ConsentRule::Required,
                    opened_at: opened,
                    order_expires_at: (opened.unsigned_abs()).saturating_add(ORDER_LIFE),
                };
                open_session(&mut exec, &scope, &open, opened).await?;
                mark_refused(&mut exec, &scope, &open.session_id, RefusalReason::Rejected, None).await?;
            }
        }
        for (owner, user) in (0..).zip(USERS) {
            let token = login_as(&router, user).await?;
            let listed = send(&router, "GET", PATH, Some(&token), String::new()).await?;
            let ids = field_of(&listed.1, "session_id")?;
            let own: Vec<String> = (0..ROWS_PER_USER).rev().map(|row| session_of(owner, row)).collect();
            writeln!(report, "list user={user} status={} rows={} own={}", listed.0, ids.len(), ids == own)?;
            std::fs::write(out_dir.join(format!("{user}.json")), &listed.1)?;
            let forged = send(&router, "GET", &format!("{PATH}?requester=alice"), Some(&token), String::new()).await?;
            writeln!(report, "forged user={user} status={} body={}", forged.0, forged.1)?;
        }
        let token = login_as(&router, USERS.first().ok_or("user")?).await?;
        let mut seen: Vec<String> = Vec::new();
        let mut query = "?limit=1".to_owned();
        for page in 0..ROWS_PER_USER {
            let answer = send(&router, "GET", &format!("{PATH}{query}"), Some(&token), String::new()).await?;
            seen.extend(field_of(&answer.1, "session_id")?);
            let next = next_of(&answer.1)?;
            writeln!(report, "page={page} status={} cursor={}", answer.0, next.as_deref().unwrap_or(""))?;
            query = format!("?limit=1&cursor={}", next.as_deref().unwrap_or(""));
        }
        writeln!(
            report,
            "paged_rows={} distinct={}",
            seen.len(),
            seen.iter().collect::<std::collections::BTreeSet<_>>().len()
        )?;
        let foreign = format!("?cursor={}.{}", now + i64::from(ROWS_PER_USER), session_of(1, 0));
        let positioned = send(&router, "GET", &format!("{PATH}{foreign}"), Some(&token), String::new()).await?;
        writeln!(
            report,
            "foreign_cursor status={} requesters={:?}",
            positioned.0,
            field_of(&positioned.1, "requester")?
        )?;
        let denied = login_as(&router, "nobody").await?;
        let refused = send(&router, "GET", PATH, Some(&denied), String::new()).await?;
        writeln!(report, "no_permission status={}", refused.0)?;
        Ok(())
    }


    pub fn main_exit() -> std::io::Result<ExitCode> {
        let args: Vec<String> = std::env::args().skip(1).collect();
        let result = match args.as_slice() {
            [settings, out_dir] => tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .map_err(Box::<dyn Error>::from)
                .and_then(|runtime| runtime.block_on(scenario(Path::new(settings), Path::new(out_dir)))),
            _ => Err("usage: rd_list <pg.yaml> <out-dir>".into()),
        };
        match result {
            Ok(()) => Ok(ExitCode::SUCCESS),
            Err(error) => writeln!(stderr(), "{error}").map(|()| ExitCode::FAILURE),
        }
    }
}


#[cfg(unix)]
fn main() -> std::io::Result<std::process::ExitCode> {
    proof::main_exit()
}


#[cfg(not(unix))]
fn main() {}
