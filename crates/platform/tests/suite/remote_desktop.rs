use crate::binary::{accepting, fake_with, refused_with, run_to_end, serve_then_interrupt, write_site, CLOSED_PORT};
use crate::commands::{audit_text, desktop_of, published, site_with_desktop, Site, DESKTOP_MODULES};
use crate::commands_site::{
    commands_lines, private_text, public_hex, seed_hex, ROUTINE_ACTIONS, ROUTINE_KEY_ID, ROUTINE_SEED_BYTE, STATUS_BAD_REQUEST, STATUS_FORBIDDEN,
    STATUS_UNAUTHORIZED,
};
use crate::fixture::{call, APPROVER};
use crate::nats_stub::lock;
use crate::types::{Statements, TestError, TestResult};
use axum::body::Body;
use command_issue::error::IssueError;
use command_issue::issue::IssueAction;
use command_issue::limits::Limits;
use command_issue::sequence::COUNT_SQL;
use core_api::state::lock_auth;
use core_auth::model::Session;
use core_auth::session::hash_token;
use core_config::reload::{reload, ReloadOutcome};
use core_pg::scope::tenant_scope;
use platform::error::PlatformError;
use platform::merge::{merge_access, migration_plan, module_access, module_document, start_only_keys, Runtimes, Selected, BASE_START_ONLY};
use platform::model::Module;
use platform::permits::module_cap;
use platform::remote_desktop::{
    caller_of, desktop_backend, remote_desktop_files_of, subject_of, DesktopFiles, AUDIT_CLOSED, SETTING_AGENTS_FILE, SETTING_DESKTOP_KEY_ID,
    SETTING_DESKTOP_SEED_FILE, SETTING_PEER_MAP_FILE, SETTING_POLICY_FILE,
};
use remote_shell::store_model::{Param, Statement};
use serde_json::json;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use time::OffsetDateTime;


const STORE_STATUS: u64 = 503;


const STORE_CODE: u64 = 10_077;


const STORE_STATUS_CODE: u16 = 503;


const STATUS_OK: u16 = 200;


const STATUS_NOT_ALLOWED: u16 = 405;


const STATUS_NOT_FOUND: u16 = 404;


pub const DESKTOP_KEY_ID: &str = "desktop-1";


pub const DESKTOP_SEED_BYTE: u8 = 21;


const FAR_FUTURE: u64 = 4_000_000_000;


pub const POOL: usize = 4;


const OPEN_PATH: &str = "/remote-desktop/sessions";


const SESSION_ID: &str = "0123456789abcdef0123456789abcdef";


const NOW: u64 = 1_800_000_000;


const MAX_SECONDS: u32 = 600;


fn keys_text() -> String {
    let entry = |id: &str, class: &str, byte: u8, actions: &str| {
        format!(
            "  - id: {id}\n    class: {class}\n    public_key: {}\n    not_before: 0\n    not_after: {FAR_FUTURE}\n    actions: {actions}\n",
            public_hex(byte)
        )
    };
    format!(
        "keys:\n{}{}",
        entry(ROUTINE_KEY_ID, "routine", ROUTINE_SEED_BYTE, ROUTINE_ACTIONS),
        entry(DESKTOP_KEY_ID, "sensitive", DESKTOP_SEED_BYTE, "[open_desktop]")
    )
}


/// The five settings of the module, and the files they name, written under `dir`.
pub fn desktop_lines(dir: &Path) -> Result<String, TestError> {
    fs::write(dir.join("routine-keys.yaml"), keys_text())?;
    private_text(&dir.join("desktop.seed"), &format!("{}\n", seed_hex(DESKTOP_SEED_BYTE)))?;
    fs::write(
        dir.join("peers.yaml"),
        "tenant: acme\nentries:\n  - asset: web01\n    agent_id: agent1\n    peer: peerone01\n    consent: required\n",
    )?;
    fs::write(dir.join("desktop-policy.yaml"), "dual_approval_from: critical\n")?;
    Ok(format!(
        "  {SETTING_PEER_MAP_FILE}: {}\n  {SETTING_POLICY_FILE}: {}\n  {SETTING_AGENTS_FILE}: {}\n  {SETTING_DESKTOP_SEED_FILE}: {}\n  {SETTING_DESKTOP_KEY_ID}: {DESKTOP_KEY_ID}\n{}",
        dir.join("peers.yaml").display(),
        dir.join("desktop-policy.yaml").display(),
        dir.join("agents.yaml").display(),
        dir.join("desktop.seed").display(),
        crate::desktop_claim::claim_lines(dir)?,
    ))
}


pub async fn desk() -> Result<Site, TestError> {
    site_with_desktop(Limits::default(), POOL, &desktop_lines).await
}


fn open_action() -> IssueAction {
    IssueAction::OpenDesktop {
        session_id: SESSION_ID.to_owned(),
        requester: "alice".to_owned(),
        max_seconds: MAX_SECONDS,
    }
}


pub fn plant(site: &Site, user: &str) -> Result<String, TestError> {
    let state = site.listener.state.get().ok_or("no state")?;
    let token = format!("planted-{user}");
    let now = OffsetDateTime::now_utc();
    lock_auth(state).sessions.insert(
        hash_token(&token),
        Session {
            user: user.to_owned(),
            created_at: now,
            last_seen: now,
            idp: None,
        },
    );
    let mut catalog = (*state.catalog.load_full()).clone();
    catalog.insert(APPROVER.to_owned(), core_auth::rbac::permission_set(&["remote_desktop.open"]));
    state.catalog.store(Arc::new(catalog));
    Ok(token)
}


pub async fn order(site: &Site, now: u64) -> Result<Result<command_issue::issue::Issued, IssueError>, TestError> {
    let backend = desktop_backend(desktop_of(site)?, &site.engine, &Arc::new(tokio::sync::Semaphore::new(POOL)));
    Ok((backend.order)("acme".to_owned(), "agent1".to_owned(), open_action(), now).await)
}


fn scope() -> Result<core_pg::scope::TenantScope, TestError> {
    Ok(tenant_scope("acme")?)
}


#[tokio::test]
async fn an_order_is_signed_with_the_desktop_key_published_once_and_audited_before_the_publish() -> TestResult {
    let site = desk().await?;
    let issued = order(&site, NOW).await??;
    assert_eq!(issued.agent_id, "agent1");
    let sent = published(&site);
    assert_eq!(sent.len(), 1);
    assert!(sent
        .iter()
        .all(|(subject, headers, _)| subject == "orders.acme.agent1" && headers.contains("acme:agent1:sensitive:1")));
    let audit = audit_text(&site)?;
    assert_eq!(audit.matches("\"command.issue\"").count(), 1, "{audit}");
    assert!(
        audit.contains("open_desktop") && audit.contains("\"success\"") && audit.contains("\"alice\""),
        "{audit}"
    );
    assert!(!audit.contains(&seed_hex(DESKTOP_SEED_BYTE)));
    Ok(())
}


#[tokio::test]
async fn a_failed_audit_append_publishes_nothing() -> TestResult {
    let site = desk().await?;
    let mut runtime = desktop_of(&site)?.clone();
    runtime.listener = core_api::server::new_listener();
    let backend = desktop_backend(&runtime, &site.engine, &Arc::new(tokio::sync::Semaphore::new(POOL)));
    let refused = (backend.order)("acme".to_owned(), "agent1".to_owned(), open_action(), NOW).await;
    assert!(matches!(refused, Err(IssueError::Hook(_))), "{refused:?}");
    assert!(refused
        .err()
        .is_some_and(|error| std::error::Error::source(&error).is_some_and(|cause| cause.to_string() == AUDIT_CLOSED)));
    assert!(published(&site).is_empty());
    assert!(caller_of(&runtime, &open_action()).is_none());
    assert!(caller_of(desktop_of(&site)?, &open_action()).is_some());
    Ok(())
}


#[tokio::test]
async fn a_publish_the_stream_refuses_is_audited_as_a_publish_failure_after_the_issue_record() -> TestResult {
    let site = desk().await?;
    lock(&site.nats.hub).publish_body =
        Some(json!({"error": {"code": STORE_STATUS, "err_code": STORE_CODE, "description": "maximum messages per subject exceeded"}}));
    let refused = order(&site, NOW).await?;
    assert!(matches!(refused, Err(IssueError::Publish { .. })), "{refused:?}");
    let audit = audit_text(&site)?;
    assert_eq!(audit.matches("\"command.issue\"").count(), 1, "{audit}");
    assert_eq!(audit.matches("\"command.publish_failed\"").count(), 1, "{audit}");
    Ok(())
}


#[tokio::test]
async fn an_order_with_no_free_permit_never_reaches_the_database_or_the_stream() -> TestResult {
    let site = desk().await?;
    let backend = desktop_backend(desktop_of(&site)?, &site.engine, &Arc::new(tokio::sync::Semaphore::new(0)));
    let refused = (backend.order)("acme".to_owned(), "agent1".to_owned(), open_action(), NOW).await;
    assert!(matches!(refused, Err(IssueError::Hook(_))), "{refused:?}");
    assert!(published(&site).is_empty());
    Ok(())
}


#[tokio::test]
async fn the_order_and_the_statements_release_their_permit_when_they_end() -> TestResult {
    let site = desk().await?;
    let permits = Arc::new(tokio::sync::Semaphore::new(1));
    let backend = desktop_backend(desktop_of(&site)?, &site.engine, &permits);
    (backend.order)("acme".to_owned(), "agent1".to_owned(), open_action(), NOW).await?;
    assert_eq!(permits.available_permits(), 1);
    let statement = Statement {
        sql: COUNT_SQL,
        params: vec![Param::Text("agent1".to_owned())],
    };
    let rows = (backend.store)(scope()?, statement).await?;
    assert_eq!(rows.len(), 1);
    assert_eq!(permits.available_permits(), 1);
    let none = desktop_backend(desktop_of(&site)?, &site.engine, &Arc::new(tokio::sync::Semaphore::new(0)));
    let busy = (none.store)(
        scope()?,
        Statement {
            sql: COUNT_SQL,
            params: vec![Param::Text("agent1".to_owned())],
        },
    )
    .await;
    assert!(busy.is_err());
    Ok(())
}


#[tokio::test]
async fn the_backend_reads_the_live_files_per_call_and_declares_no_criticality() -> TestResult {
    let site = desk().await?;
    let runtime = desktop_of(&site)?;
    let backend = desktop_backend(runtime, &site.engine, &Arc::new(tokio::sync::Semaphore::new(POOL)));
    assert_eq!((backend.peer_agent)("acme", "web01"), Some("agent1".to_owned()));
    assert_eq!((backend.shell_agent)("acme", "web01"), Some("agent1".to_owned()));
    assert_eq!((backend.peer_agent)("other", "web01"), None);
    assert_eq!((backend.shell_agent)("other", "web01"), None);
    assert_eq!((backend.peer_agent)("acme", "web99"), None);
    assert_eq!((backend.criticality)("acme", "web01"), None);
    let policy = (backend.policy)();
    assert_eq!(policy, remote_shell::policy::load_policy(&site.dir.path().join("desktop-policy.yaml"))?);
    fs::write(
        site.dir.path().join("peers.yaml"),
        "tenant: acme\nentries:\n  - asset: web01\n    agent_id: agent2\n    peer: peerone01\n    consent: required\n",
    )?;
    assert!(matches!(reload(&runtime.peers), ReloadOutcome::Applied { .. }));
    assert_eq!((backend.peer_agent)("acme", "web01"), Some("agent2".to_owned()));
    Ok(())
}


#[tokio::test]
async fn the_route_is_denied_by_default_and_only_post_with_the_permission_reaches_the_register() -> TestResult {
    let site = desk().await?;
    let body = || Body::from(json!({"request_id": SESSION_ID}).to_string());
    assert_eq!(
        call(&site.router, "POST", OPEN_PATH, None, body()).await?.status().as_u16(),
        STATUS_UNAUTHORIZED
    );
    for user in [crate::fixture::ANALYST, crate::fixture::READER, crate::fixture::AUDITOR] {
        let token = plant(&site, user)?;
        assert_eq!(
            call(&site.router, "POST", OPEN_PATH, Some(&token), body()).await?.status().as_u16(),
            STATUS_FORBIDDEN,
            "{user}"
        );
    }
    let holder = plant(&site, APPROVER)?;
    for method in ["HEAD", "PUT", "DELETE"] {
        let status = call(&site.router, method, OPEN_PATH, Some(&holder), Body::empty())
            .await?
            .status()
            .as_u16();
        assert!(status == STATUS_NOT_ALLOWED || status == STATUS_FORBIDDEN, "{method} {status}");
    }
    let bad = call(&site.router, "POST", OPEN_PATH, Some(&holder), Body::from("{}")).await?;
    assert_eq!(bad.status().as_u16(), STATUS_BAD_REQUEST);
    let missing = call(&site.router, "POST", OPEN_PATH, Some(&holder), body()).await?;
    assert_eq!(missing.status().as_u16(), STATUS_NOT_FOUND);
    assert!(published(&site).is_empty());
    Ok(())
}


#[tokio::test]
async fn the_list_route_is_mounted_denied_by_default_and_reads_only_the_callers_rows() -> TestResult {
    let site = desk().await?;
    assert_eq!(
        call(&site.router, "GET", OPEN_PATH, None, Body::empty()).await?.status().as_u16(),
        STATUS_UNAUTHORIZED
    );
    for user in [crate::fixture::ANALYST, crate::fixture::READER, crate::fixture::AUDITOR] {
        let token = plant(&site, user)?;
        assert_eq!(
            call(&site.router, "GET", OPEN_PATH, Some(&token), Body::empty()).await?.status().as_u16(),
            STATUS_FORBIDDEN,
            "{user}"
        );
    }
    let holder = plant(&site, APPROVER)?;
    let listed = call(&site.router, "GET", OPEN_PATH, Some(&holder), Body::empty()).await?;
    assert_eq!(listed.status().as_u16(), STORE_STATUS_CODE);
    let forged = call(&site.router, "GET", &format!("{OPEN_PATH}?requester=alice"), Some(&holder), Body::empty()).await?;
    assert_eq!(forged.status().as_u16(), STATUS_BAD_REQUEST);
    Ok(())
}


#[tokio::test]
async fn the_list_statement_carries_the_session_user_and_the_snapshot_tenant_only() -> TestResult {
    let site = desk().await?;
    let seen: Statements = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut backend = desktop_backend(desktop_of(&site)?, &site.engine, &Arc::new(tokio::sync::Semaphore::new(POOL)));
    let recorder = Arc::clone(&seen);
    backend.store = Arc::new(move |scope, statement| {
        let tenant = core_pg::scope::tenant_of(&scope).to_owned();
        recorder
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push((tenant, statement.sql, statement.params));
        Box::pin(async move { Ok(Vec::new()) })
    });
    let state = site.listener.state.get().ok_or("no state")?.clone();
    let holder = plant(&site, APPROVER)?;
    let router = core_api::routes::build_router(state, remote_desktop::api::rd_router(backend));
    let path = format!("{OPEN_PATH}?asset=web01");
    let listed = call(&router, "GET", &path, Some(&holder), Body::empty()).await?;
    assert_eq!(listed.status().as_u16(), STATUS_OK);
    let json = crate::fixture::body_json(listed).await?;
    assert_eq!(json.get("rows"), Some(&json!([])));
    let recorded = seen.lock().map_err(|_poisoned| "seen")?;
    let (tenant, sql, params) = recorded.first().ok_or("no statement")?;
    assert_eq!((tenant.as_str(), *sql), ("acme", remote_desktop::register::LIST_OWN_SQL));
    assert_eq!(params.first(), Some(&remote_shell::store_model::Param::Text("web01".to_owned())));
    assert_eq!(params.get(1), Some(&remote_shell::store_model::Param::Text(APPROVER.to_owned())));
    assert_eq!(recorded.len(), 1);
    Ok(())
}


pub fn request_row(requester: &str) -> Vec<remote_shell::store_model::Cell> {
    use remote_shell::store_model::Cell;
    vec![
        Cell::Text(SESSION_ID.to_owned()),
        Cell::Text("desktop".to_owned()),
        Cell::Text(requester.to_owned()),
        Cell::Text("web01".to_owned()),
        Cell::Text("INC-1".to_owned()),
        Cell::Int(i64::try_from(platform::commands::now_seconds()).unwrap_or(0)),
        Cell::Text("pending".to_owned()),
    ]
}


pub struct Planted {
    pub resolved: Arc<std::sync::atomic::AtomicUsize>,
    pub asked: Arc<std::sync::Mutex<Vec<String>>>,
}


/// The open route over a store that holds the one request of tenant `owner`: a statement answers it only for that tenant's scope.
pub async fn open_over_planted_row(site: &Site, owner: &'static str) -> Result<(u16, Planted), TestError> {
    let planted = Planted {
        resolved: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        asked: Arc::new(std::sync::Mutex::new(Vec::new())),
    };
    let mut backend = desktop_backend(desktop_of(site)?, &site.engine, &Arc::new(tokio::sync::Semaphore::new(POOL)));
    let (peer_count, shell_count) = (Arc::clone(&planted.resolved), Arc::clone(&planted.resolved));
    backend.peer_agent = Arc::new(move |_tenant, _asset| {
        peer_count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        None
    });
    backend.shell_agent = Arc::new(move |_tenant, _asset| {
        shell_count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        None
    });
    let asked = Arc::clone(&planted.asked);
    backend.store = Arc::new(move |scope, statement| {
        let tenant = core_pg::scope::tenant_of(&scope).to_owned();
        asked.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push(tenant.clone());
        let rows = if statement.sql == remote_shell::request::READ_SQL && tenant == owner {
            vec![request_row(APPROVER)]
        } else {
            Vec::new()
        };
        Box::pin(async move { Ok(rows) })
    });
    let state = site.listener.state.get().ok_or("no state")?.clone();
    let holder = plant(site, APPROVER)?;
    let answered = call(
        &core_api::routes::build_router(state, remote_desktop::api::rd_router(backend)),
        "POST",
        OPEN_PATH,
        Some(&holder),
        Body::from(json!({"request_id": SESSION_ID}).to_string()),
    )
    .await?;
    Ok((answered.status().as_u16(), planted))
}


#[tokio::test]
async fn another_tenants_request_is_the_one_404_and_no_agent_is_resolved() -> TestResult {
    let site = desk().await?;
    let (status, foreign) = open_over_planted_row(&site, "other").await?;
    assert_eq!(status, STATUS_NOT_FOUND);
    assert_eq!(foreign.resolved.load(std::sync::atomic::Ordering::SeqCst), 0);
    let asked = foreign.asked.lock().map_err(|_poisoned| "poisoned")?.clone();
    assert!(!asked.is_empty() && asked.iter().all(|tenant| tenant == "acme"), "{asked:?}");
    let (own_status, _own) = open_over_planted_row(&site, "acme").await?;
    assert_eq!(own_status, STATUS_FORBIDDEN);
    Ok(())
}


#[test]
fn the_audit_subject_is_the_requester_and_the_session() -> TestResult {
    assert_eq!(subject_of(&open_action()), ("alice".to_owned(), SESSION_ID.to_owned()));
    assert_eq!(subject_of(&IssueAction::Ping), ("-".to_owned(), "-".to_owned()));
    Ok(())
}


#[test]
fn each_missing_setting_the_shell_and_the_commands_module_are_named() -> TestResult {
    let all = [Module::RemoteShell, Module::Commands, Module::RemoteDesktop];
    let mut settings = core_config::types::SettingsMap::new();
    assert_eq!(remote_desktop_files_of(&settings, &[Module::Alerts])?, None);
    assert_eq!(
        remote_desktop_files_of(&settings, &[Module::Commands, Module::RemoteDesktop]),
        Err(PlatformError::RemoteDesktopNeedsShell)
    );
    assert_eq!(
        remote_desktop_files_of(&settings, &[Module::RemoteShell, Module::RemoteDesktop]),
        Err(PlatformError::RemoteDesktopNeedsCommands)
    );
    let keys = [
        SETTING_PEER_MAP_FILE,
        SETTING_POLICY_FILE,
        SETTING_AGENTS_FILE,
        SETTING_DESKTOP_SEED_FILE,
        SETTING_DESKTOP_KEY_ID,
        platform::merge::SETTING_AGENT_CA_FILE,
        platform::merge::SETTING_REVOCATION_FILE,
        platform::merge::SETTING_RELAY_SEED_FILE,
        platform::merge::SETTING_RELAY_KEY_ID,
        platform::merge::SETTING_RELAY_KEYS_FILE,
    ];
    for key in keys {
        assert_eq!(
            remote_desktop_files_of(&settings, &all),
            Err(PlatformError::MissingRemoteDesktopSetting(key))
        );
        assert!(PlatformError::MissingRemoteDesktopSetting(key).to_string().contains(key));
        settings.insert(key.to_owned(), format!("/x/{key}"));
    }
    let files: DesktopFiles = remote_desktop_files_of(&settings, &all)?.ok_or("no files")?;
    assert_eq!(files.key_id, format!("/x/{SETTING_DESKTOP_KEY_ID}"));
    assert_eq!(SETTING_DESKTOP_SEED_FILE, command_issue::key::Role::Desktop.to_string());
    assert_eq!(
        platform::commands::key_id_setting(command_issue::key::Role::Desktop),
        SETTING_DESKTOP_KEY_ID
    );
    Ok(())
}


#[test]
fn the_five_keys_are_start_only_and_the_tenant_is_pinned_while_the_module_is_served() -> TestResult {
    for key in [
        SETTING_PEER_MAP_FILE,
        SETTING_POLICY_FILE,
        SETTING_AGENTS_FILE,
        SETTING_DESKTOP_SEED_FILE,
        SETTING_DESKTOP_KEY_ID,
    ] {
        assert!(BASE_START_ONLY.contains(&key), "{key}");
    }
    let served = start_only_keys(Selected {
        remote_desktop_selected: true,
        ..Selected::default()
    });
    assert!(served.contains(&core_api::reload::TENANT_START_ONLY));
    assert!(!start_only_keys(Selected::default()).contains(&core_api::reload::TENANT_START_ONLY));
    Ok(())
}


#[test]
fn the_module_has_its_cap_its_route_its_document_and_its_migration_rows() -> TestResult {
    assert_eq!(module_cap(Module::RemoteDesktop), platform::permits::SMALL_CAP);
    assert_eq!(
        module_access(Module::RemoteDesktop).keys().collect::<Vec<_>>(),
        [
            "GET /remote-desktop/sessions",
            "GET /remote-desktop/sessions/{id}/credentials",
            "POST /remote-desktop/sessions"
        ]
    );
    assert!(module_document(Module::RemoteDesktop).paths.paths.contains_key(OPEN_PATH));
    let names = |modules: &[Module]| migration_plan(modules).into_iter().map(|(name, _plan)| name).collect::<Vec<_>>();
    assert_eq!(names(&[Module::RemoteDesktop]), ["remote_shell", "command_issue", "remote_desktop"]);
    assert_eq!(
        names(&[Module::RemoteShell, Module::RemoteDesktop]),
        ["remote_shell", "command_issue", "remote_desktop"]
    );
    assert!(!names(&[Module::Alerts]).contains(&"remote_desktop"));
    Ok(())
}


#[test]
fn a_module_selected_without_its_runtime_is_a_named_error_and_the_routes_do_not_collide() -> TestResult {
    let merged = merge_access(vec![
        module_access(Module::RemoteShell),
        module_access(Module::Commands),
        module_access(Module::RemoteDesktop),
    ])?;
    assert!(merged.contains_key("POST /remote-desktop/sessions"));
    let refused = crate::fixture::unweighted_parts("remote_desktop")?;
    assert!(matches!(refused, Err(PlatformError::MissingRemoteDesktopRuntime)), "{:?}", refused.err());
    assert!(Runtimes::default().remote_desktop.is_none());
    Ok(())
}


#[test]
fn every_start_refusal_names_its_cause() -> TestResult {
    let dir = tempfile::tempdir()?;
    let lines = format!("{}{}", commands_lines(dir.path())?, desktop_lines(dir.path())?);
    let site = |modules: &str, extra: &str| write_site(dir.path(), CLOSED_PORT, "", modules, extra);
    refused_with(
        &run_to_end(&[&site("commands, remote_desktop", &lines)?])?,
        "needs the remote_shell module",
    )?;
    refused_with(
        &run_to_end(&[&site("remote_shell, remote_desktop", &lines)?])?,
        "needs the commands module",
    )?;
    for key in [
        SETTING_PEER_MAP_FILE,
        SETTING_POLICY_FILE,
        SETTING_AGENTS_FILE,
        SETTING_DESKTOP_SEED_FILE,
        SETTING_DESKTOP_KEY_ID,
        platform::merge::SETTING_AGENT_CA_FILE,
        platform::merge::SETTING_REVOCATION_FILE,
        platform::merge::SETTING_RELAY_SEED_FILE,
        platform::merge::SETTING_RELAY_KEY_ID,
        platform::merge::SETTING_RELAY_KEYS_FILE,
    ] {
        let without: String = lines.lines().filter(|line| !line.contains(key)).map(|line| format!("{line}\n")).collect();
        refused_with(&run_to_end(&[&site(DESKTOP_MODULES, &without)?])?, key)?;
    }
    Ok(())
}


#[test]
fn a_bad_peer_map_agents_file_or_desktop_seed_refuses_the_start() -> TestResult {
    let dir = tempfile::tempdir()?;
    let lines = format!("{}{}", commands_lines(dir.path())?, desktop_lines(dir.path())?);
    let module_file = write_site(dir.path(), CLOSED_PORT, "", DESKTOP_MODULES, &lines)?;
    fs::write(dir.path().join("peers.yaml"), "tenant: acme\nentries: [\n")?;
    assert!(!run_to_end(&[&module_file])?.status.success());
    desktop_lines(dir.path())?;
    fs::write(dir.path().join("desktop-policy.yaml"), "nonsense: 1\n")?;
    assert!(!run_to_end(&[&module_file])?.status.success());
    desktop_lines(dir.path())?;
    fs::write(dir.path().join("agents.yaml"), "tenant: acme\nagents: [\n")?;
    assert!(!run_to_end(&[&module_file])?.status.success());
    commands_lines(dir.path())?;
    desktop_lines(dir.path())?;
    private_text(&dir.path().join("desktop.seed"), &format!("{}\n", seed_hex(1)))?;
    assert!(!run_to_end(&[&module_file])?.status.success());
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn the_binary_serves_the_module_and_exits_cleanly_on_the_interrupt() -> TestResult {
    let dir = tempfile::tempdir()?;
    let (fake, ca_pem) = fake_with(accepting()).await?;
    let lines = format!("{}{}", commands_lines(dir.path())?, desktop_lines(dir.path())?);
    let module_file = write_site(dir.path(), fake.port, &ca_pem, DESKTOP_MODULES, &lines)?;
    tokio::task::block_in_place(|| serve_then_interrupt(&module_file))
}
