use crate::fake::{memory_backend, Fake};
use crate::types::TestError;
use axum::Router;
use core_api::config::DEFAULT_LOG_LEVEL;
use core_api::model::{ApiConfig, Limits, StateInputs};
use core_api::routes::build_router;
use core_api::state::{build_state, read_configured_key, read_configured_list, MAX_TRACKED_ATTEMPTS, MAX_TRACKED_SOURCES, RATE_WINDOW_SECONDS};
use core_api::types::SharedState;
use core_auth::model::{Account, TotpEnrolment};
use core_auth::password::hash_password;
use core_auth::random::os_random;
use core_auth::rbac::{add_custom_roles, builtin_catalog, CustomRole};
use core_auth::secretbox::seal_secret;
use core_auth::store::update_store_file;
use remote_shell::access_api::{access_requests_access, access_requests_document, access_router};
use remote_shell::access_api_model::AccessBackend;
use std::fs;
use std::sync::Arc;
use std::time::Duration;
use tempfile::{tempdir, TempDir};


pub const PASSWORD: &str = "correct horse battery staple";


pub const REQUESTER: &str = "requester";


pub const SECOND_REQUESTER: &str = "second-requester";


pub const APPROVER: &str = "approver";


pub const SECOND_APPROVER: &str = "second-approver";


pub const DUAL: &str = "dual";


pub const COMMAND_REQUESTER_ONLY: &str = "command-requester-only";


pub const COMMAND_APPROVER: &str = "command-approver";


pub const SECOND_COMMAND_APPROVER: &str = "second-command-approver";


pub const DEPLOYMENT_RUNNER: &str = "deployment-runner";


pub const SECOND_DEPLOYMENT_RUNNER: &str = "second-deployment-runner";


pub const DEPLOYMENT_READER: &str = "deployment-reader";


pub const ANALYST: &str = "analyst-only";


pub const TOTP_SECRET_FILL: u8 = 9;


pub const TOTP_SECRET_BYTES: usize = 20;


pub const NOBODY: &str = "nobody";


pub const SHELL_ONLY: &str = "shell-only";


pub const TENANT: &str = "acme";


pub const OTHER_TENANT: &str = "globex";


pub const OWNER_ONLY: u32 = 0o600;


pub const KEY_BYTES: usize = 32;


pub const KEY_FILL: u8 = 7;


pub const TEST_TIMEOUT: Duration = Duration::from_millis(300);


pub const TEST_MAX_CONNECTIONS: usize = 2;


pub const OPEN_RATE: u32 = 100_000;


pub struct Fixture {
    pub dir: TempDir,
    pub router: Router,
    pub state: SharedState,
    pub fake: Arc<Fake>,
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


pub fn roles() -> Vec<CustomRole> {
    vec![
        role("shell-requester", &["remote_shell.open"]),
        role("shell-approver", &["remote_shell.approve"]),
        role("desktop-requester", &["remote_desktop.open"]),
        role("desktop-approver", &["remote_desktop.approve"]),
        role("command-requester", &["command.request"]),
        role("command-approver", &["command.approve"]),
        role("deployment-runner", &["deployment.run"]),
        role("deployment-reader", &["deployment.read"]),
    ]
}


pub fn accounts() -> Vec<(&'static str, Vec<&'static str>)> {
    vec![
        (REQUESTER, vec!["shell-requester", "desktop-requester"]),
        (SECOND_REQUESTER, vec!["shell-requester", "desktop-requester"]),
        (APPROVER, vec!["shell-approver", "desktop-approver"]),
        (SECOND_APPROVER, vec!["shell-approver", "desktop-approver"]),
        (COMMAND_REQUESTER_ONLY, vec!["command-requester"]),
        (COMMAND_APPROVER, vec!["command-approver"]),
        (SECOND_COMMAND_APPROVER, vec!["command-approver"]),
        (DUAL, vec!["shell-requester", "shell-approver", "desktop-requester", "desktop-approver"]),
        (SHELL_ONLY, vec!["shell-requester", "shell-approver"]),
        (NOBODY, vec!["reader"]),
        (DEPLOYMENT_RUNNER, vec!["deployment-runner", "shell-requester"]),
        (SECOND_DEPLOYMENT_RUNNER, vec!["deployment-runner"]),
        (DEPLOYMENT_READER, vec!["deployment-reader"]),
        (ANALYST, vec!["analyst"]),
    ]
}


/// Holders of a privileged permission: a local account of theirs logs in with a second factor.
pub fn totp_for(config: &ApiConfig, name: &str) -> Result<Option<TotpEnrolment>, TestError> {
    if name.ends_with("command-approver") || name.ends_with("deployment-runner") {
        let key = read_configured_key(config)?;
        Ok(Some(TotpEnrolment {
            encrypted_secret: seal_secret(&key, name, &[TOTP_SECRET_FILL; TOTP_SECRET_BYTES], os_random)?,
            last_step: 0,
            backup_code_hashes: Vec::new(),
        }))
    } else {
        Ok(None)
    }
}


pub fn seed_accounts(config: &ApiConfig) -> Result<(), TestError> {
    accounts().into_iter().try_for_each(|(name, held)| -> Result<(), TestError> {
        let account = Account {
            username: name.to_owned(),
            password_hash: hash_password(PASSWORD, os_random)?,
            roles: held.into_iter().map(str::to_owned).collect(),
            totp: totp_for(config, name)?,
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


pub fn build(tenant: &str, backend: impl FnOnce(&Arc<Fake>) -> AccessBackend, fake: Arc<Fake>) -> Result<Fixture, TestError> {
    let dir = tempdir()?;
    let config = config_in(&dir, tenant)?;
    seed_accounts(&config)?;
    let mut catalog = builtin_catalog();
    add_custom_roles(&mut catalog, roles())?;
    let inputs = StateInputs {
        key: Arc::new(read_configured_key(&config)?),
        compromised: Arc::new(read_configured_list(&config)?.0),
        catalog: Arc::new(catalog),
        oidc: None,
    };
    let state: SharedState = Arc::new(build_state(&config, &inputs, access_requests_access(), vec![access_requests_document()])?);
    let router = build_router(Arc::clone(&state), access_router(backend(&fake)));
    Ok(Fixture { dir, router, state, fake })
}


pub fn fixture() -> Result<Fixture, TestError> {
    build(TENANT, memory_backend, Arc::new(Fake::default()))
}


pub fn fixture_with(backend: impl FnOnce(&Arc<Fake>) -> AccessBackend) -> Result<Fixture, TestError> {
    build(TENANT, backend, Arc::new(Fake::default()))
}


pub fn other_tenant(shared: &Arc<Fake>) -> Result<Fixture, TestError> {
    build(OTHER_TENANT, memory_backend, Arc::clone(shared))
}
