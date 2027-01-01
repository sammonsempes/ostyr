use crate::binary::{accepting, act_then_interrupt, edit_then_reload, fake_with, refused_with, run_to_end, write_site, CLOSED_PORT};
use crate::commands::{audit_text, published, site_with_shell, Site, HANG_GUARD, SHELL_MODULES};
use crate::commands_site::{
    commands_lines, commands_lines_for, private_text, public_hex, seed_hex, ROUTINE_ACTIONS, ROUTINE_KEY_ID, ROUTINE_SEED_BYTE, STATUS_BAD_REQUEST,
    STATUS_CREATED, STATUS_FORBIDDEN, STATUS_UNAUTHORIZED,
};
use crate::fixture::{call, config_in, seed_accounts, APPROVER, PASSWORD};
use crate::nats_stub::lock;
use crate::types::{PolicyField, TestError, TestResult};
use agent_command::model::Action;
use axum::body::Body;
use command_issue::error::{IssueError, KeyRefusal};
use command_issue::issue::{IssueAction, Issued};
use command_issue::limits::Limits;
use command_issue::order::PublishRefusal;
use core_api::model::Requirement;
use core_api::routes::route_key;
use core_api::state::lock_auth;
use core_auth::model::Session;
use core_auth::random::os_random;
use core_auth::rbac::{ROLE_ADMINISTRATOR, ROLE_ANALYST, ROLE_AUDITOR, ROLE_READER, ROLE_RESPONDER};
use core_auth::session::hash_token;
use core_auth::store::update_store_file;
use core_config::reload::{current_config, reload, ReloadOutcome};
use core_config::types::SettingsMap;
use platform::error::PlatformError;
use platform::merge::{
    migration_plan, module_access, module_parts, start_only_keys, Runtimes, Selected, BASE_START_ONLY, SETTING_SHELL_AGENTS_FILE,
    SETTING_SHELL_AGENT_CA_FILE, SETTING_SHELL_KEY_ID, SETTING_SHELL_POLICY_FILE, SETTING_SHELL_RECORDINGS_DIR, SETTING_SHELL_REVOCATION_FILE,
    SETTING_SHELL_SEED_FILE,
};
use platform::model::Module;
use platform::shell_open::{
    failure_of, fate_of, open_shell_open, shell_action_of, shell_issuer, shell_open_backend, shell_open_files_of, subject_of, ShellOpenFiles,
    ShellPath,
};
use platform::terminal_bridge::{OrderFate, ROW_UNSETTLED};
use remote_shell::access_api::{DEPLOYMENT_PATH, SHELL_APPROVE_PATH, SHELL_PATH, SHELL_PENDING_PATH};
use remote_shell::error::IssueFailure;
use remote_shell::policy::policy_of;
use remote_shell::sign_model::{OrderRequest, Ordered};
use remote_shell::step_up_api::{SHELL_STEP_UP_BEGIN_PATH, SHELL_STEP_UP_COMPLETE_PATH};
use serde_json::json;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::Path;
use std::sync::Arc;
use time::OffsetDateTime;
use tokio::sync::Semaphore;


pub const SHELL_KEY_ID: &str = "shell-1";


const STATUS_NOT_FOUND: u16 = 404;


const SECOND_KEY_ID: &str = "shell-2";


pub const SHELL_SEED_BYTE: u8 = 31;


const SECOND_SEED_BYTE: u8 = 32;


pub const FAR_FUTURE: u64 = 4_000_000_000;


const NOW: u64 = 1_800_000_000;


const DURATIONS: usize = 4;


const OTHER_SECONDS: u64 = 77;


pub const POOL: usize = 4;


const OPEN_PATH: &str = "/remote-shell/sessions";


pub const SESSION_ID: &str = "0123456789abcdef0123456789abcdef";


const MAX_SECONDS: u32 = 600;


const IDLE_SECONDS: u32 = 300;


const HTTP_BUFFER: usize = 8_192;


const STATUS_OK: u16 = 200;


const STORE_STATUS: u64 = 503;


const STORE_CODE: u64 = 10_077;


const HTTP_SECONDS: u64 = 10;


fn keys_text() -> String {
    let entry = |id: &str, class: &str, byte: u8, actions: &str| {
        format!(
            "  - id: {id}\n    class: {class}\n    public_key: {}\n    not_before: 0\n    not_after: {FAR_FUTURE}\n    actions: {actions}\n",
            public_hex(byte)
        )
    };
    format!(
        "keys:\n{}{}{}",
        entry(ROUTINE_KEY_ID, "routine", ROUTINE_SEED_BYTE, ROUTINE_ACTIONS),
        entry(SHELL_KEY_ID, "sensitive", SHELL_SEED_BYTE, "[open_shell]"),
        entry(SECOND_KEY_ID, "sensitive", SECOND_SEED_BYTE, "[open_shell]")
    )
}


const PRIVATE_DIR: u32 = 0o700;


const GROUP_WRITABLE: u32 = 0o770;


/// The shell settings, the files they name and the recordings directory, written under `dir`.
pub fn shell_lines(dir: &Path) -> Result<String, TestError> {
    fs::write(dir.join("routine-keys.yaml"), keys_text())?;
    private_text(&dir.join("shell.seed"), &format!("{}\n", seed_hex(SHELL_SEED_BYTE)))?;
    private_text(&dir.join("shell2.seed"), &format!("{}\n", seed_hex(SECOND_SEED_BYTE)))?;
    fs::write(
        dir.join("shell-agents.yaml"),
        "tenant: acme\nagents:\n  - agent_id: agent1\n    asset: web01\n",
    )?;
    fs::write(dir.join("shell-policy.yaml"), "dual_approval_from: critical\n")?;
    fs::write(dir.join("shell-agent-ca.pem"), &crate::desktop_claim::authority()?.pem)?;
    fs::write(dir.join("shell-revoked.yaml"), "revoked_serials: []\n")?;
    let recordings = dir.join("recordings");
    fs::create_dir_all(&recordings)?;
    fs::set_permissions(&recordings, fs::Permissions::from_mode(PRIVATE_DIR))?;
    Ok(format!(
        "  {SETTING_SHELL_SEED_FILE}: {}\n  {SETTING_SHELL_KEY_ID}: {SHELL_KEY_ID}\n  {SETTING_SHELL_AGENTS_FILE}: {}\n  {SETTING_SHELL_POLICY_FILE}: {}\n  \
         {SETTING_SHELL_AGENT_CA_FILE}: {}\n  {SETTING_SHELL_REVOCATION_FILE}: {}\n  {SETTING_SHELL_RECORDINGS_DIR}: {}\n",
        dir.join("shell.seed").display(),
        dir.join("shell-agents.yaml").display(),
        dir.join("shell-policy.yaml").display(),
        dir.join("shell-agent-ca.pem").display(),
        dir.join("shell-revoked.yaml").display(),
        recordings.display(),
    ))
}


pub async fn shell_site() -> Result<Site, TestError> {
    site_with_shell(Limits::default(), POOL, &shell_lines, &|runtime| runtime).await
}


pub fn runtime_of(site: &Site) -> Result<&platform::shell_open::ShellOpenRuntime, TestError> {
    Ok(site.shell.as_ref().ok_or("no shell runtime")?)
}


pub fn path_of(site: &Site, permits: usize) -> Result<Arc<ShellPath>, TestError> {
    Ok(Arc::new(ShellPath {
        runtime: runtime_of(site)?.clone(),
        engine: Arc::clone(&site.engine),
        permits: Arc::new(Semaphore::new(permits)),
    }))
}


/// The connect deadline a bridge test writes: longer than any local connect needs, and not the publish one.
const BRIDGE_CONNECT_MS: u64 = 20_000;


/// The publish timeout, so the probe deadline, of a test whose probe comes back: never reached.
pub const ANSWERED_PROBE_MS: u64 = 25_000;


/// The probe deadline of a test whose probe never comes back.
pub const SILENT_PROBE_MS: u64 = 200;


/// Rewrites the NATS file of a site and reloads it live.
pub fn point_nats_at(site: &Site, port: u16, publish_ms: u64) -> TestResult {
    fs::write(
        site.dir.path().join("nats.yaml"),
        format!("url: nats://127.0.0.1:{port}\nconnect_timeout_ms: {BRIDGE_CONNECT_MS}\npublish_timeout_ms: {publish_ms}\n"),
    )?;
    assert!(matches!(reload(&site.runtime.publisher.settings), ReloadOutcome::Applied { .. }));
    Ok(())
}


/// The path of a runtime exactly as `open_shell_open` builds it for `main`: nothing overridden.
pub fn production_path_of(site: &Site) -> Result<Arc<ShellPath>, TestError> {
    let settings = core_config::load::load_module(&site.module_file)?.settings;
    let files = shell_open_files_of(&settings, &[Module::RemoteShell, Module::Commands])?.ok_or("no files")?;
    let runtime = open_shell_open(&files, &site.runtime, "acme", "platform", &site.listener).map_err(|error| error.to_string())?;
    Ok(Arc::new(ShellPath {
        runtime,
        engine: Arc::clone(&site.engine),
        permits: Arc::new(Semaphore::new(POOL)),
    }))
}


/// What `open_shell_open` says of a recordings directory.
fn refusal_of_dir(site: &Site, recordings: &Path) -> Result<String, TestError> {
    let settings = core_config::load::load_module(&site.module_file)?.settings;
    let files = shell_open_files_of(&settings, &[Module::RemoteShell, Module::Commands])?.ok_or("no files")?;
    let judged = ShellOpenFiles {
        recordings: recordings.to_owned(),
        ..files
    };
    match open_shell_open(&judged, &site.runtime, "acme", "platform", &site.listener) {
        Ok(_runtime) => Ok("opened".to_owned()),
        Err(error) => Ok(error.to_string()),
    }
}


#[tokio::test]
async fn a_symlinked_or_group_writable_dir_refuses_the_start() -> TestResult {
    let site = shell_site().await?;
    let good = site.dir.path().join("recordings");
    assert_eq!(refusal_of_dir(&site, &good)?, "opened");
    let link = site.dir.path().join("linked");
    symlink(&good, &link)?;
    let open_to_group = site.dir.path().join("group");
    fs::create_dir(&open_to_group)?;
    fs::set_permissions(&open_to_group, fs::Permissions::from_mode(GROUP_WRITABLE))?;
    let absent = site.dir.path().join("absent");
    for refused in [&link, &open_to_group, &absent, &site.module_file] {
        let text = refusal_of_dir(&site, refused)?;
        assert!(
            text.starts_with(&format!("settings.{SETTING_SHELL_RECORDINGS_DIR}: recordings directory refused")),
            "{text}"
        );
    }
    Ok(())
}


/// Each duration alone, changed in the file, is the one the next session gets: the engine opened by the start sees every field.
#[tokio::test]
async fn every_field_of_the_policy_reloads_live() -> TestResult {
    let site = shell_site().await?;
    let path = production_path_of(&site)?;
    let file = site.dir.path().join("shell-policy.yaml");
    let fields: [(&str, PolicyField); DURATIONS] = [
        ("idle_timeout_seconds", |policy| policy.idle_timeout_seconds),
        ("max_duration_seconds", |policy| policy.max_duration_seconds),
        ("mfa_max_age_seconds", |policy| policy.mfa_max_age_seconds),
        ("approval_max_age_seconds", |policy| policy.approval_max_age_seconds),
    ];
    let mut lines = String::new();
    for (name, read) in fields {
        lines.push_str(&format!("{name}: {OTHER_SECONDS}\n"));
        fs::write(&file, &lines)?;
        let outcome = reload(&path.runtime.policy);
        assert!(matches!(outcome, ReloadOutcome::Applied { .. }), "{name}: {outcome:?}");
        assert_eq!(read(policy_of(&current_config(&path.runtime.policy))), OTHER_SECONDS, "{name}");
    }
    fs::write(&file, format!("{lines}dual_approval_from: high\n"))?;
    assert!(matches!(reload(&path.runtime.policy), ReloadOutcome::Applied { .. }));
    assert!(matches!(reload(&path.runtime.policy), ReloadOutcome::Unchanged));
    Ok(())
}


#[test]
fn the_recordings_dir_is_required_and_start_only() -> TestResult {
    let dir = tempfile::tempdir()?;
    let lines = format!("{}{}", commands_lines(dir.path())?, shell_lines(dir.path())?);
    let module_file = write_site(dir.path(), CLOSED_PORT, "", SHELL_MODULES, &lines)?;
    fs::set_permissions(dir.path().join("recordings"), fs::Permissions::from_mode(GROUP_WRITABLE))?;
    refused_with(&run_to_end(&[&module_file])?, SETTING_SHELL_RECORDINGS_DIR)?;
    assert_eq!(SETTING_SHELL_RECORDINGS_DIR, "remote_shell.recordings_dir");
    assert!(BASE_START_ONLY.contains(&SETTING_SHELL_RECORDINGS_DIR));
    Ok(())
}


pub fn open_order(now: u64) -> OrderRequest {
    OrderRequest {
        tenant: "acme".to_owned(),
        agent_id: "agent1".to_owned(),
        action: Action::OpenShell {
            session_id: SESSION_ID.to_owned(),
            asset: "web01".to_owned(),
            ticket: "INC-1".to_owned(),
            requester: "alice".to_owned(),
            approvers: vec!["bob".to_owned()],
            max_seconds: MAX_SECONDS,
            idle_seconds: IDLE_SECONDS,
        },
        issued_at: now,
    }
}


const POLLS: u32 = 2_000;


const POLL: std::time::Duration = std::time::Duration::from_millis(5);


const SCHEDULER_TURNS: usize = 16;


const EIGHT: usize = 8;


const SIXTY_FOUR: usize = 64;


const OTHER_SESSION: &str = "fedcba9876543210fedcba9876543210";


fn with_session(mut order: OrderRequest, session: &str) -> OrderRequest {
    if let Action::OpenShell { session_id, .. } = &mut order.action {
        *session_id = session.to_owned();
    }
    order
}


fn contains(haystack: &[u8], needle: &str) -> bool {
    haystack.windows(needle.len()).any(|window| window == needle.as_bytes())
}


pub fn plant(site: &Site, user: &str, permissions: &[&str]) -> Result<String, TestError> {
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
    catalog.insert(APPROVER.to_owned(), core_auth::rbac::permission_set(permissions));
    state.catalog.store(Arc::new(catalog));
    Ok(token)
}


#[tokio::test]
async fn an_order_is_signed_with_the_shell_key_published_once_and_audited_before_the_publish() -> TestResult {
    let site = shell_site().await?;
    let issuer = shell_issuer(&path_of(&site, POOL)?);
    assert_eq!(&*issuer.key_id, SHELL_KEY_ID);
    let ordered = (issuer.issue)(open_order(NOW)).await?;
    assert_eq!(ordered, Ordered { sequence: 1 });
    let sent = published(&site);
    assert_eq!(sent.len(), 1);
    assert!(sent.iter().all(|(subject, headers, payload)| subject == "orders.acme.agent1"
        && headers.contains("acme:agent1:sensitive:1")
        && contains(payload, SHELL_KEY_ID)));
    assert!(sent.iter().all(|(_subject, _headers, payload)| !contains(payload, ROUTINE_KEY_ID)));
    let audit = audit_text(&site)?;
    assert_eq!(audit.matches("\"command.issue\"").count(), 1, "{audit}");
    for expected in ["open_shell", "\"success\"", "\"alice\"", "agent1", "web01", "bob", SESSION_ID] {
        assert!(audit.contains(expected), "{expected} {audit}");
    }
    assert!(!audit.contains(&seed_hex(SHELL_SEED_BYTE)));
    Ok(())
}


#[tokio::test]
async fn the_order_clock_is_the_issue_time_of_the_signed_order() -> TestResult {
    let site = shell_site().await?;
    let issuer = shell_issuer(&path_of(&site, POOL)?);
    (issuer.issue)(open_order(NOW)).await?;
    let audit = audit_text(&site)?;
    let later = NOW + command_issue::limits::ISSUE_LIFETIME_SECONDS;
    assert!(audit.contains(&later.to_string()), "{later} {audit}");
    Ok(())
}


#[tokio::test]
async fn any_other_action_is_refused_before_a_lease_or_a_publish() -> TestResult {
    let site = shell_site().await?;
    let issuer = shell_issuer(&path_of(&site, 0)?);
    let mut order = open_order(NOW);
    order.action = Action::Ping;
    assert_eq!((issuer.issue)(order).await, Err(IssueFailure::Failed));
    assert!(published(&site).is_empty());
    assert!(shell_action_of(&Action::Ping).is_none());
    let mapped = shell_action_of(&open_order(NOW).action);
    assert!(
        matches!(mapped, Some(IssueAction::OpenShell { ref approvers, max_seconds: MAX_SECONDS, idle_seconds: IDLE_SECONDS, .. }) if approvers == &["bob".to_owned()])
    );
    Ok(())
}


#[tokio::test]
async fn no_free_permit_or_a_closed_audit_log_publishes_nothing() -> TestResult {
    let site = shell_site().await?;
    let busy = shell_issuer(&path_of(&site, 0)?);
    assert_eq!((busy.issue)(open_order(NOW)).await, Err(IssueFailure::Failed));
    let mut closed = runtime_of(&site)?.clone();
    closed.listener = core_api::server::new_listener();
    let path = Arc::new(ShellPath {
        runtime: closed,
        engine: Arc::clone(&site.engine),
        permits: Arc::new(Semaphore::new(POOL)),
    });
    assert_eq!((shell_issuer(&path).issue)(open_order(NOW)).await, Err(IssueFailure::Failed));
    assert!(published(&site).is_empty());
    Ok(())
}


#[tokio::test]
async fn the_permit_is_released_when_the_order_ends() -> TestResult {
    let site = shell_site().await?;
    let path = path_of(&site, 1)?;
    (shell_issuer(&path).issue)(open_order(NOW)).await?;
    assert_eq!(path.permits.available_permits(), 1);
    Ok(())
}


#[tokio::test]
async fn a_publish_the_stream_refuses_is_failed_and_audited_after_the_issue_record() -> TestResult {
    let site = shell_site().await?;
    lock(&site.nats.hub).publish_body =
        Some(json!({"error": {"code": STORE_STATUS, "err_code": STORE_CODE, "description": "maximum messages per subject exceeded"}}));
    let refused = (shell_issuer(&path_of(&site, POOL)?).issue)(open_order(NOW)).await;
    assert_eq!(refused, Err(IssueFailure::Failed));
    let audit = audit_text(&site)?;
    assert_eq!(audit.matches("\"command.issue\"").count(), 1, "{audit}");
    assert_eq!(audit.matches("\"command.publish_failed\"").count(), 1, "{audit}");
    Ok(())
}


fn issued() -> Issued {
    Issued {
        tenant: "acme".to_owned(),
        agent_id: "agent1".to_owned(),
        action: IssueAction::Ping,
        command_id: "id".to_owned(),
        sequence: 1,
        issued_at: NOW,
        expires_at: NOW,
    }
}


#[test]
fn each_issue_error_has_its_failure_and_an_unconfirmed_publish_is_never_failed() -> TestResult {
    let publish = |refusal| IssueError::Publish {
        issued: Box::new(issued()),
        refusal,
    };
    assert_eq!(failure_of(&IssueError::NoKey), IssueFailure::NoKey);
    assert_eq!(failure_of(&IssueError::KeyUnusable(KeyRefusal::Revoked)), IssueFailure::NoKey);
    assert_eq!(failure_of(&IssueError::SequenceGap), IssueFailure::SequenceGap);
    assert_eq!(failure_of(&publish(PublishRefusal::Unconfirmed)), IssueFailure::Unconfirmed);
    assert_eq!(failure_of(&publish(PublishRefusal::TimedOut)), IssueFailure::Unconfirmed);
    for refusal in [PublishRefusal::Full, PublishRefusal::Unavailable, PublishRefusal::Duplicate] {
        assert_eq!(failure_of(&publish(refusal)), IssueFailure::Failed);
    }
    assert_eq!(failure_of(&IssueError::AgentLimit), IssueFailure::Failed);
    Ok(())
}


#[tokio::test]
async fn one_pair_snapshot_serves_the_key_id_and_the_signature_across_a_rotation() -> TestResult {
    let site = shell_site().await?;
    let runtime = runtime_of(&site)?;
    let path = path_of(&site, POOL)?;
    let before = shell_issuer(&path);
    let text = fs::read_to_string(&site.module_file)?
        .replace(
            &format!("{SETTING_SHELL_KEY_ID}: {SHELL_KEY_ID}"),
            &format!("{SETTING_SHELL_KEY_ID}: {SECOND_KEY_ID}"),
        )
        .replace("shell.seed", "shell2.seed");
    fs::write(&site.module_file, text)?;
    assert!(matches!(reload(&runtime.shell), ReloadOutcome::Applied { .. }));
    let after = shell_issuer(&path);
    assert_eq!((&*before.key_id, &*after.key_id), (SHELL_KEY_ID, SECOND_KEY_ID));
    (before.issue)(open_order(NOW)).await?;
    (after.issue)(with_session(open_order(NOW), OTHER_SESSION)).await?;
    let sent = published(&site);
    let ids: Vec<(bool, bool)> = sent
        .iter()
        .map(|(_subject, _headers, payload)| (contains(payload, SHELL_KEY_ID), contains(payload, SECOND_KEY_ID)))
        .collect();
    assert_eq!(ids, [(true, false), (false, true)]);
    Ok(())
}


#[tokio::test]
async fn a_bad_reload_of_the_seed_keeps_the_old_pair() -> TestResult {
    let site = shell_site().await?;
    let runtime = runtime_of(&site)?;
    private_text(&site.dir.path().join("shell.seed"), &format!("{}\n", seed_hex(1)))?;
    assert!(matches!(reload(&runtime.shell), ReloadOutcome::Refused { .. }));
    let issuer = shell_issuer(&path_of(&site, POOL)?);
    assert_eq!(&*issuer.key_id, SHELL_KEY_ID);
    (issuer.issue)(open_order(NOW)).await?;
    assert_eq!(published(&site).len(), 1);
    Ok(())
}


#[tokio::test]
async fn the_routine_pair_in_the_shell_slot_or_a_routine_seed_refuses_the_start() -> TestResult {
    let routine_seed = |dir: &Path| -> Result<String, TestError> {
        let lines = shell_lines(dir)?;
        Ok(lines.replace("shell.seed", "routine.seed").replace(SHELL_KEY_ID, ROUTINE_KEY_ID))
    };
    let refused = site_with_shell(Limits::default(), POOL, &routine_seed, &|runtime| runtime).await;
    assert!(refused.is_err());
    Ok(())
}


#[tokio::test]
async fn the_backend_reads_the_live_agent_map_per_call_and_carries_its_class_from_the_map() -> TestResult {
    let site = shell_site().await?;
    let runtime = runtime_of(&site)?;
    let backend = shell_open_backend(runtime, &site.engine, &Arc::new(Semaphore::new(POOL)));
    let found = (backend.agents)("acme").map(|map| map.agents.clone());
    assert_eq!(found.and_then(|agents| agents.get("web01").cloned()), Some("agent1".to_owned()));
    assert!((backend.agents)("other").is_none());
    assert_eq!((backend.agents)("acme").map(|map| map.criticality.len()), Some(0));
    assert_eq!(
        (backend.policy)(),
        remote_shell::policy::load_policy(&site.dir.path().join("shell-policy.yaml"))?
    );
    fs::write(
        site.dir.path().join("shell-agents.yaml"),
        "tenant: acme\nagents:\n  - agent_id: agent2\n    asset: web01\n",
    )?;
    assert!(matches!(reload(&runtime.agents), ReloadOutcome::Applied { .. }));
    let moved = (backend.agents)("acme").map(|map| map.agents.clone());
    assert_eq!(moved.and_then(|agents| agents.get("web01").cloned()), Some("agent2".to_owned()));
    fs::write(
        site.dir.path().join("shell-agents.yaml"),
        "tenant: acme\nagents:\n  - agent_id: agent2\n    asset: web01\n    criticality: high\n",
    )?;
    assert!(matches!(reload(&runtime.agents), ReloadOutcome::Applied { .. }));
    let classed = (backend.agents)("acme").and_then(|map| map.criticality.get("web01").copied());
    assert_eq!(classed, Some(cmdb::model::Criticality::High));
    fs::write(site.dir.path().join("shell-agents.yaml"), "tenant: acme\nagents: [\n")?;
    assert!(matches!(reload(&runtime.agents), ReloadOutcome::Refused { .. }));
    assert!((backend.agents)("acme").is_some());
    Ok(())
}


#[tokio::test]
async fn the_route_is_denied_by_default_and_only_post_with_the_permission_reaches_the_register() -> TestResult {
    let site = shell_site().await?;
    let body = || Body::from(json!({"request_id": SESSION_ID}).to_string());
    assert_eq!(
        call(&site.router, "POST", OPEN_PATH, None, body()).await?.status().as_u16(),
        STATUS_UNAUTHORIZED
    );
    for user in [crate::fixture::ANALYST, crate::fixture::READER, crate::fixture::AUDITOR] {
        let token = plant(&site, user, &["remote_shell.approve"])?;
        assert_eq!(
            call(&site.router, "POST", OPEN_PATH, Some(&token), body()).await?.status().as_u16(),
            STATUS_FORBIDDEN,
            "{user}"
        );
    }
    let holder = plant(&site, APPROVER, &["remote_shell.open"])?;
    let bad = call(&site.router, "POST", OPEN_PATH, Some(&holder), Body::from("{}")).await?;
    assert_eq!(bad.status().as_u16(), STATUS_BAD_REQUEST);
    Ok(())
}


/// Gives the seeded account `user` this one built-in role, in the store and in the running state, and opens its session.
fn sign_in_as(site: &Site, user: &str, role: &str) -> Result<String, TestError> {
    let state = site.listener.state.get().ok_or("no state")?;
    update_store_file(&site.dir.path().join("accounts.json"), os_random, |stored, _| {
        if let Some(account) = stored.get_mut(user) {
            account.roles = [role.to_owned()].into();
        }
        Ok(())
    })?
    .saved?;
    lock_auth(state).accounts.get_mut(user).ok_or("no account")?.roles = [role.to_owned()].into();
    let token = format!("planted-{role}");
    let now = OffsetDateTime::now_utc();
    let session = Session {
        user: user.to_owned(),
        created_at: now,
        last_seen: now,
        idp: None,
    };
    lock_auth(state).sessions.insert(hash_token(&token), session);
    Ok(token)
}


#[tokio::test]
async fn with_the_built_in_roles_alone_the_administrator_asks_for_a_shell_and_nobody_approves_one() -> TestResult {
    let site = shell_site().await?;
    let state = site.listener.state.get().ok_or("no state")?;
    state.catalog.store(Arc::new(core_auth::rbac::builtin_catalog()));
    let create = json!({"asset": "web01", "ticket": "CHG-1"}).to_string();
    let admitted = [
        (SHELL_PATH, create.as_str(), STATUS_CREATED),
        (SHELL_STEP_UP_BEGIN_PATH, "{}", STATUS_BAD_REQUEST),
        (SHELL_STEP_UP_COMPLETE_PATH, "{}", STATUS_NOT_FOUND),
        (OPEN_PATH, "{}", STATUS_BAD_REQUEST),
        (DEPLOYMENT_PATH, "{}", STATUS_BAD_REQUEST),
    ];
    let administrator = sign_in_as(&site, APPROVER, ROLE_ADMINISTRATOR)?;
    for (path, body, expected) in admitted {
        let reply = call(
            &site.router,
            "POST",
            &path.replace("{id}", SESSION_ID),
            Some(&administrator),
            Body::from(body.to_owned()),
        )
        .await?;
        assert_eq!(reply.status().as_u16(), expected, "{path}");
    }
    for (method, path) in [("POST", SHELL_APPROVE_PATH), ("GET", SHELL_PENDING_PATH)] {
        let reply = call(
            &site.router,
            method,
            &path.replace("{id}", SESSION_ID),
            Some(&administrator),
            Body::empty(),
        )
        .await?;
        assert_eq!(reply.status().as_u16(), STATUS_FORBIDDEN, "{path}");
    }
    for role in [ROLE_READER, ROLE_ANALYST, ROLE_RESPONDER, ROLE_AUDITOR] {
        let token = sign_in_as(&site, role, role)?;
        for (path, body, _expected) in admitted {
            let reply = call(
                &site.router,
                "POST",
                &path.replace("{id}", SESSION_ID),
                Some(&token),
                Body::from(body.to_owned()),
            )
            .await?;
            assert_eq!(reply.status().as_u16(), STATUS_FORBIDDEN, "{role} {path}");
        }
    }
    Ok(())
}


#[tokio::test]
async fn the_open_route_shares_the_module_semaphore() -> TestResult {
    let site = shell_site().await?;
    let drained = Arc::new(Semaphore::new(0));
    let backend = shell_open_backend(runtime_of(&site)?, &site.engine, &drained);
    let busy = (backend.store)(
        core_pg::scope::tenant_scope("acme")?,
        remote_shell::store_model::Statement {
            sql: command_issue::sequence::COUNT_SQL,
            params: vec![remote_shell::store_model::Param::Text("agent1".to_owned())],
        },
    )
    .await;
    assert!(busy.is_err());
    Ok(())
}


#[tokio::test]
async fn the_access_entry_exists_only_with_the_runtime_and_is_sensitive_and_permissioned() -> TestResult {
    let site = shell_site().await?;
    let permits = vec![(Module::RemoteShell, Arc::new(Semaphore::new(POOL)))];
    let key = route_key("POST", OPEN_PATH);
    let (_bare_router, without, _bare_documents) = module_parts(&[Module::RemoteShell], &site.engine, &permits, Runtimes::default())?;
    assert!(!without.contains_key(&key));
    assert!(!module_access(Module::RemoteShell).contains_key(&key));
    let runtime = runtime_of(&site)?;
    let (_router, with, documents) = module_parts(
        &[Module::RemoteShell],
        &site.engine,
        &permits,
        Runtimes {
            shell_open: Some(runtime),
            ..Runtimes::default()
        },
    )?;
    let rule = with.get(&key).ok_or("no open rule")?;
    assert!(rule.sensitive);
    assert_eq!(rule.requirement, Requirement::Permission("remote_shell.open".to_owned()));
    assert!(documents
        .iter()
        .any(|document| document.paths.paths.get(OPEN_PATH).is_some_and(|item| item.post.is_some())));
    Ok(())
}


#[test]
fn each_start_rule_names_its_cause() -> TestResult {
    let all = [Module::RemoteShell, Module::Commands];
    let mut settings = SettingsMap::new();
    assert_eq!(shell_open_files_of(&settings, &all)?, None);
    settings.insert(SETTING_SHELL_SEED_FILE.to_owned(), "/x/seed".to_owned());
    assert_eq!(
        shell_open_files_of(&settings, &all),
        Err(PlatformError::ShellPairIncomplete(SETTING_SHELL_KEY_ID))
    );
    settings.remove(SETTING_SHELL_SEED_FILE);
    settings.insert(SETTING_SHELL_KEY_ID.to_owned(), "k".to_owned());
    assert_eq!(
        shell_open_files_of(&settings, &all),
        Err(PlatformError::ShellPairIncomplete(SETTING_SHELL_SEED_FILE))
    );
    settings.insert(SETTING_SHELL_SEED_FILE.to_owned(), "/x/seed".to_owned());
    assert_eq!(
        shell_open_files_of(&settings, &[Module::RemoteShell]),
        Err(PlatformError::ShellNeedsCommands)
    );
    assert_eq!(shell_open_files_of(&settings, &[Module::Commands])?, None);
    for key in [
        SETTING_SHELL_AGENTS_FILE,
        SETTING_SHELL_POLICY_FILE,
        SETTING_SHELL_AGENT_CA_FILE,
        SETTING_SHELL_REVOCATION_FILE,
        SETTING_SHELL_RECORDINGS_DIR,
    ] {
        assert_eq!(shell_open_files_of(&settings, &all), Err(PlatformError::MissingShellSetting(key)));
        assert!(PlatformError::MissingShellSetting(key).to_string().contains(key));
        settings.insert(key.to_owned(), format!("/x/{key}"));
    }
    let files = shell_open_files_of(&settings, &all)?.ok_or("no files")?;
    assert_eq!(files.agents.to_string_lossy(), format!("/x/{SETTING_SHELL_AGENTS_FILE}"));
    assert_eq!(files.claims.agent_ca.to_string_lossy(), format!("/x/{SETTING_SHELL_AGENT_CA_FILE}"));
    assert_eq!(files.claims.revocations.to_string_lossy(), format!("/x/{SETTING_SHELL_REVOCATION_FILE}"));
    assert_eq!(files.recordings.to_string_lossy(), format!("/x/{SETTING_SHELL_RECORDINGS_DIR}"));
    assert_eq!(SETTING_SHELL_SEED_FILE, command_issue::key::Role::Shell.to_string());
    assert_eq!(platform::commands::key_id_setting(command_issue::key::Role::Shell), SETTING_SHELL_KEY_ID);
    Ok(())
}


#[test]
fn the_seven_keys_are_start_only_and_the_open_route_needs_its_migrations() -> TestResult {
    for key in [
        SETTING_SHELL_SEED_FILE,
        SETTING_SHELL_KEY_ID,
        SETTING_SHELL_AGENTS_FILE,
        SETTING_SHELL_POLICY_FILE,
        SETTING_SHELL_AGENT_CA_FILE,
        SETTING_SHELL_REVOCATION_FILE,
        SETTING_SHELL_RECORDINGS_DIR,
    ] {
        assert!(BASE_START_ONLY.contains(&key), "{key}");
        assert!(start_only_keys(Selected::default()).contains(&key));
    }
    let names = migration_plan(&[Module::RemoteShell])
        .into_iter()
        .map(|(name, _plan)| name)
        .collect::<Vec<_>>();
    assert_eq!(names, ["remote_shell", "command_issue"]);
    Ok(())
}


pub fn http(address: SocketAddr, method: &str, path: &str, token: Option<&str>, body: &str) -> Result<(u16, String), TestError> {
    let mut stream = TcpStream::connect(address)?;
    stream.set_read_timeout(Some(std::time::Duration::from_secs(HTTP_SECONDS)))?;
    let bearer = token.map_or_else(String::new, |value| format!("authorization: Bearer {value}\r\n"));
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\n{bearer}content-type: application/json\r\ncontent-length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes())?;
    let mut reply = Vec::with_capacity(HTTP_BUFFER);
    stream.read_to_end(&mut reply)?;
    let text = String::from_utf8_lossy(&reply).into_owned();
    let status = text.split_whitespace().nth(1).ok_or("no status")?.parse()?;
    let payload = text.split("\r\n\r\n").nth(1).unwrap_or("").to_owned();
    Ok((status, payload))
}


#[test]
fn every_start_refusal_names_its_cause() -> TestResult {
    let dir = tempfile::tempdir()?;
    let lines = format!("{}{}", commands_lines(dir.path())?, shell_lines(dir.path())?);
    let site = |modules: &str, extra: &str| write_site(dir.path(), CLOSED_PORT, "", modules, extra);
    for key in [
        SETTING_SHELL_SEED_FILE,
        SETTING_SHELL_KEY_ID,
        SETTING_SHELL_AGENTS_FILE,
        SETTING_SHELL_POLICY_FILE,
        SETTING_SHELL_AGENT_CA_FILE,
        SETTING_SHELL_REVOCATION_FILE,
        SETTING_SHELL_RECORDINGS_DIR,
    ] {
        let without: String = lines.lines().filter(|line| !line.contains(key)).map(|line| format!("{line}\n")).collect();
        refused_with(&run_to_end(&[&site(SHELL_MODULES, &without)?])?, key)?;
    }
    refused_with(&run_to_end(&[&site("remote_shell", &lines)?])?, "needs the commands module")?;
    Ok(())
}


#[test]
fn a_bad_agents_file_or_policy_file_refuses_the_start() -> TestResult {
    let dir = tempfile::tempdir()?;
    let lines = format!("{}{}", commands_lines(dir.path())?, shell_lines(dir.path())?);
    let module_file = write_site(dir.path(), CLOSED_PORT, "", SHELL_MODULES, &lines)?;
    fs::write(dir.path().join("shell-agents.yaml"), "tenant: acme\nagents: [\n")?;
    assert!(!run_to_end(&[&module_file])?.status.success());
    shell_lines(dir.path())?;
    fs::write(dir.path().join("shell-policy.yaml"), "nonsense: 1\n")?;
    assert!(!run_to_end(&[&module_file])?.status.success());
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn the_served_binary_mounts_the_open_route_with_its_permission_only_when_the_shell_pair_is_set() -> TestResult {
    let (fake, ca_pem) = fake_with(accepting()).await?;
    let nats = crate::nats_stub::start_stub(None, |_| {})?;
    tokio::task::block_in_place(|| -> TestResult {
        for with_pair in [true, false] {
            let dir = tempfile::tempdir()?;
            let base = commands_lines_for(dir.path(), nats.port)?;
            let pair = if with_pair { shell_lines(dir.path())? } else { String::new() };
            let lines = format!("{base}{pair}");
            let roles = dir.path().join("roles.json");
            fs::write(&roles, r#"[{"name":"approver","permissions":["remote_shell.open"]}]"#)?;
            let extra = format!("{lines}  roles_file: {}\n", roles.display());
            let module_file = write_site(dir.path(), fake.port, &ca_pem, SHELL_MODULES, &extra)?;
            let config = config_in(&dir)?;
            seed_accounts(&config)?;
            act_then_interrupt(&module_file, &|address| {
                let login = json!({"username": APPROVER, "password": PASSWORD}).to_string();
                let (status, payload) = http(address, "POST", "/auth/login", None, &login)?;
                assert_eq!(status, STATUS_OK, "{payload}");
                let token = serde_json::from_str::<serde_json::Value>(&payload)?
                    .get("token")
                    .and_then(serde_json::Value::as_str)
                    .ok_or("no token")?
                    .to_owned();
                let (open, _payload) = http(address, "POST", OPEN_PATH, Some(&token), "{}")?;
                assert_eq!(open, if with_pair { STATUS_BAD_REQUEST } else { STATUS_FORBIDDEN }, "{with_pair}");
                Ok(())
            })?;
        }
        Ok(())
    })
}


fn refuse_all(_app: &core_api::types::SharedState, _entry: core_audit::model::NewEntry) -> Result<(), agent_command::types::BoxError> {
    Err(Box::new(std::io::Error::other("the audit log refuses")))
}


#[tokio::test]
async fn a_refused_audit_append_publishes_nothing_and_fails_the_order() -> TestResult {
    let site = site_with_shell(Limits::default(), POOL, &shell_lines, &|runtime| platform::commands::CommandsRuntime {
        append: refuse_all,
        ..runtime
    })
    .await?;
    let refused = (shell_issuer(&path_of(&site, POOL)?).issue)(open_order(NOW)).await;
    assert_eq!(refused, Err(IssueFailure::Failed));
    assert!(published(&site).is_empty());
    Ok(())
}


#[tokio::test]
async fn the_backend_issuer_and_the_audit_subject_are_wired() -> TestResult {
    let site = shell_site().await?;
    let backend = shell_open_backend(runtime_of(&site)?, &site.engine, &Arc::new(Semaphore::new(POOL)));
    assert_eq!(&*(backend.issuer)().key_id, SHELL_KEY_ID);
    assert!(Arc::ptr_eq(&backend.tickets, &runtime_of(&site)?.tickets));
    assert_eq!(
        runtime_of(&site)?.tickets.limits,
        remote_shell::attach_ticket_model::TicketLimits::default()
    );
    assert_eq!(remote_shell::attach_ticket::ticket_count(&runtime_of(&site)?.tickets), 0);
    assert_eq!(subject_of(&IssueAction::Ping), ("-".to_owned(), "-".to_owned()));
    let mut bare = site.runtime.clone();
    bare.shell = None;
    let files = shell_open_files_of(
        &core_config::load::load_module(&site.module_file)?.settings,
        &[Module::RemoteShell, Module::Commands],
    )?
    .ok_or("no files")?;
    let refused = open_shell_open(&files, &bare, "acme", "platform", &site.listener);
    assert!(refused.is_err_and(|error| error.to_string().contains(SETTING_SHELL_SEED_FILE)));
    Ok(())
}


pub fn live_site(dir: &Path, port: u16, ca_pem: &str, nats_port: u16) -> Result<std::path::PathBuf, TestError> {
    let lines = format!("{}{}", commands_lines_for(dir, nats_port)?, shell_lines(dir)?);
    write_site(dir, port, ca_pem, SHELL_MODULES, &lines)
}


fn served_edit_is_audited(edit: &dyn Fn(&Path) -> TestResult, marker: &str) -> Result<String, TestError> {
    let (fake, ca_pem) = tokio::runtime::Handle::current().block_on(fake_with(accepting()))?;
    let nats = crate::nats_stub::start_stub(None, |_| {})?;
    let dir = tempfile::tempdir()?;
    let module_file = live_site(dir.path(), fake.port, &ca_pem, nats.port)?;
    let place = dir.path().to_path_buf();
    edit_then_reload(&module_file, &|| edit(&place), marker)
}


fn applied_live(edit: &dyn Fn(&Path) -> TestResult, marker: &str, expected: &[&str]) -> TestResult {
    let audit = tokio::task::block_in_place(|| served_edit_is_audited(edit, marker))?;
    assert!(audit.contains("config.reload") && audit.contains("success"), "{audit}");
    for text in expected {
        assert!(audit.contains(text), "{text}: {audit}");
    }
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn the_served_binary_reloads_the_shell_pair_on_sighup_without_a_restart() -> TestResult {
    let edit = |dir: &Path| -> TestResult {
        let module_file = dir.join("platform.yaml");
        let text = fs::read_to_string(&module_file)?
            .replace(
                &format!("{SETTING_SHELL_KEY_ID}: {SHELL_KEY_ID}"),
                &format!("{SETTING_SHELL_KEY_ID}: {SECOND_KEY_ID}"),
            )
            .replace("shell.seed", "shell2.seed");
        Ok(fs::write(&module_file, text)?)
    };
    applied_live(&edit, "commands.public_key", &[SECOND_KEY_ID, &public_hex(SECOND_SEED_BYTE)])
}


#[tokio::test(flavor = "multi_thread")]
async fn the_served_binary_reloads_the_agent_map_on_sighup_without_a_restart() -> TestResult {
    let edit = |dir: &Path| -> TestResult {
        Ok(fs::write(
            dir.join("shell-agents.yaml"),
            "tenant: acme\nagents:\n  - agent_id: agent9\n    asset: web01\n",
        )?)
    };
    applied_live(&edit, "agents.web01", &["agent9"])
}


#[tokio::test(flavor = "multi_thread")]
async fn the_served_binary_reloads_the_approval_policy_on_sighup_without_a_restart() -> TestResult {
    let edit = |dir: &Path| -> TestResult { Ok(fs::write(dir.join("shell-policy.yaml"), "dual_approval_from: high\n")?) };
    applied_live(&edit, "approval.dual_approval_from", &["high"])
}


/// The place of the one log line that holds `word`.
fn line_of(log: &str, word: &str) -> Result<usize, TestError> {
    let places: Vec<usize> = log
        .lines()
        .enumerate()
        .filter_map(|(place, line)| line.contains(word).then_some(place))
        .collect();
    assert_eq!(places.len(), 1, "{word}: {log}");
    Ok(places.into_iter().next().ok_or("no line")?)
}


/// SIGTERM is what `docker stop` and a service manager send: the terminals are stopped by it, then drained, and the exit is clean.
#[tokio::test(flavor = "multi_thread")]
async fn the_served_binary_stops_on_sigterm() -> TestResult {
    let (fake, ca_pem) = fake_with(accepting()).await?;
    let nats = crate::nats_stub::start_stub(None, |_| {})?;
    let dir = tempfile::tempdir()?;
    let module_file = live_site(dir.path(), fake.port, &ca_pem, nats.port)?;
    let log = tokio::task::block_in_place(|| crate::binary::serve_then_terminate(&module_file))?;
    assert!(line_of(&log, "platform_stopping")? < line_of(&log, "terminal_drain")?, "{log}");
    assert!(log.contains("\"left\":0") && !log.contains("server_ended"), "{log}");
    Ok(())
}


fn wire_subjects(site: &Site) -> Vec<String> {
    crate::nats_stub::lock(&site.nats.hub).subscribed.clone()
}


async fn live_bridges(site: &Site) -> Result<usize, TestError> {
    Ok(platform::terminal_caps::live_count(&runtime_of(site)?.terminal))
}


async fn until_bridges(site: &Site, wanted: usize) -> TestResult {
    let mut reached = false;
    for _poll in 0..POLLS {
        reached = reached || live_bridges(site).await? == wanted;
        if !reached {
            tokio::time::sleep(POLL).await;
        }
    }
    if reached {
        Ok(())
    } else {
        Err("the bridge count was not reached".into())
    }
}


#[tokio::test]
async fn an_order_that_is_not_a_shell_open_opens_no_bridge() -> TestResult {
    let site = shell_site().await?;
    let path = path_of(&site, POOL)?;
    let pair = core_config::reload::current_config(&runtime_of(&site)?.shell);
    let issued = platform::shell_open::issue_with_pair(path, pair, open_order(NOW), command_issue::issue::IssueAction::Ping).await;
    assert!(issued.is_ok());
    assert_eq!(live_bridges(&site).await?, 0);
    assert!(wire_subjects(&site).iter().all(|subject| !subject.starts_with("shell.out.")));
    Ok(())
}


#[tokio::test]
async fn a_published_order_keeps_its_bridge_subscribed_before_the_publish() -> TestResult {
    let site = shell_site().await?;
    let issuer = shell_issuer(&path_of(&site, POOL)?);
    (issuer.issue)(open_order(NOW)).await?;
    let subject = format!("shell.out.acme.agent1.{SESSION_ID}");
    assert!(wire_subjects(&site).contains(&subject), "{:?}", wire_subjects(&site));
    assert_eq!(live_bridges(&site).await?, 1);
    Ok(())
}


#[tokio::test]
async fn the_subscription_is_on_the_server_when_the_order_reaches_it() -> TestResult {
    let site = shell_site().await?;
    crate::nats_stub::lock(&site.nats.hub).silent_publish = true;
    let issuer = shell_issuer(&path_of(&site, POOL)?);
    let running = tokio::spawn((issuer.issue)(open_order(NOW)));
    let mut seen = false;
    for _poll in 0..POLLS {
        seen = seen
            || crate::nats_stub::lock(&site.nats.hub)
                .requests
                .iter()
                .any(|subject| subject.starts_with("orders."));
        if !seen {
            tokio::time::sleep(POLL).await;
        }
    }
    assert!(seen);
    assert!(wire_subjects(&site).contains(&format!("shell.out.acme.agent1.{SESSION_ID}")));
    assert_eq!(live_bridges(&site).await?, 1);
    assert_eq!(running.await?, Err(IssueFailure::Unconfirmed));
    aborted_at_once(&site).await
}


/// The aborted task is dropped on the next turns of this single-threaded runtime: no timer of the bridge can run in between, so it did not end by itself.
async fn aborted_at_once(site: &Site) -> TestResult {
    for _turn in 0..SCHEDULER_TURNS {
        tokio::task::yield_now().await;
    }
    assert_eq!(live_bridges(site).await?, 0);
    Ok(())
}


#[tokio::test]
async fn an_unconfirmed_order_drops_its_bridge_at_once() -> TestResult {
    let (_guard, buffer) = crate::commands_site::capture();
    let site = shell_site().await?;
    lock(&site.nats.hub).publish_body = Some(json!("not an acknowledgement"));
    let issuer = shell_issuer(&path_of(&site, POOL)?);
    assert_eq!((issuer.issue)(open_order(NOW)).await, Err(IssueFailure::Unconfirmed));
    assert_eq!(published(&site).len(), 1);
    assert!(wire_subjects(&site).contains(&format!("shell.out.acme.agent1.{SESSION_ID}")));
    aborted_at_once(&site).await?;
    assert_eq!(crate::commands_site::logged(&buffer).matches(ROW_UNSETTLED).count(), 1);
    Ok(())
}


#[test]
fn only_an_unconfirmed_order_leaves_a_row_nobody_closes() -> TestResult {
    let refused = |refusal: PublishRefusal| -> Result<Issued, IssueError> {
        Err(IssueError::Publish {
            issued: Box::new(issued()),
            refusal,
        })
    };
    assert_eq!(fate_of(&Ok(issued())), OrderFate::Published);
    assert_eq!(fate_of(&refused(PublishRefusal::Unconfirmed)), OrderFate::Unconfirmed);
    assert_eq!(fate_of(&refused(PublishRefusal::TimedOut)), OrderFate::Unconfirmed);
    assert_eq!(fate_of(&Err(IssueError::NoKey)), OrderFate::Refused);
    Ok(())
}


#[tokio::test]
async fn the_production_open_publishes_no_order_while_the_probe_is_silent() -> TestResult {
    let site = shell_site().await?;
    point_nats_at(&site, site.nats.port, SILENT_PROBE_MS)?;
    let path = production_path_of(&site)?;
    let silent = tokio::time::timeout(HANG_GUARD, (shell_issuer(&path).issue)(open_order(NOW))).await?;
    assert_eq!(silent, Err(IssueFailure::Failed));
    let subject = format!("shell.out.acme.agent1.{SESSION_ID}");
    crate::nats_stub::wait_until(&site.nats, |state| state.subscribed.contains(&subject)).map_err(|error| error.to_string())?;
    assert!(published(&site).is_empty());
    assert_eq!(platform::terminal_caps::live_count(&path.runtime.terminal), 0);
    Ok(())
}


#[tokio::test]
async fn a_refused_order_tears_its_bridge_down_and_frees_the_slot() -> TestResult {
    let (_guard, buffer) = crate::commands_site::capture();
    let site = shell_site().await?;
    crate::nats_stub::lock(&site.nats.hub).fail_publish = true;
    let issuer = shell_issuer(&path_of(&site, POOL)?);
    assert_eq!((issuer.issue)(open_order(NOW)).await, Err(IssueFailure::Failed));
    until_bridges(&site, 0).await?;
    assert!(!crate::commands_site::logged(&buffer).contains(ROW_UNSETTLED));
    crate::nats_stub::lock(&site.nats.hub).fail_publish = false;
    assert!((issuer.issue)(with_session(open_order(NOW), OTHER_SESSION)).await.is_ok());
    assert_eq!(live_bridges(&site).await?, 1);
    Ok(())
}


#[tokio::test]
async fn a_cap_hit_publishes_nothing_and_is_a_failed_order_before_any_connection() -> TestResult {
    crate::terminal_bridge::anchored();
    let site = shell_site().await?;
    let limits = platform::terminal_caps::CapLimits {
        per_subject: 1,
        per_tenant: EIGHT,
        global: SIXTY_FOUR,
    };
    let runtime = platform::shell_open::ShellOpenRuntime {
        terminal: platform::terminal_caps::new_table(limits),
        ..runtime_of(&site)?.clone()
    };
    let path = Arc::new(ShellPath {
        runtime,
        engine: Arc::clone(&site.engine),
        permits: Arc::new(Semaphore::new(POOL)),
    });
    let issuer = shell_issuer(&path);
    (issuer.issue)(open_order(NOW)).await?;
    let connections = crate::nats_stub::lock(&site.nats.hub).connections;
    let second = with_session(open_order(NOW), OTHER_SESSION);
    assert_eq!((issuer.issue)(second).await, Err(IssueFailure::Failed));
    assert_eq!(published(&site).len(), 1);
    assert_eq!(crate::nats_stub::lock(&site.nats.hub).connections, connections);
    let duplicate = (issuer.issue)(open_order(NOW)).await;
    assert_eq!(duplicate, Err(IssueFailure::Failed));
    assert_eq!(published(&site).len(), 1);
    Ok(())
}


#[tokio::test]
async fn a_subscription_that_cannot_be_confirmed_fails_the_order_and_keeps_no_slot() -> TestResult {
    let site = shell_site().await?;
    let runtime = platform::shell_open::ShellOpenRuntime {
        confirm: |_client, _subject, _limit| {
            Box::pin(async {
                Err(platform::terminal_bridge::BridgeError::Cap(
                    platform::terminal_caps::CapRefusal::GlobalFull,
                ))
            })
        },
        ..runtime_of(&site)?.clone()
    };
    let path = Arc::new(ShellPath {
        runtime,
        engine: Arc::clone(&site.engine),
        permits: Arc::new(Semaphore::new(POOL)),
    });
    let issuer = shell_issuer(&path);
    assert_eq!((issuer.issue)(open_order(NOW)).await, Err(IssueFailure::Failed));
    assert_eq!(published(&site).len(), 0);
    until_bridges(&site, 0).await
}
