use crate::rows::{memory_backend, Fake};
use crate::types::TestError;
use crate::zit::{stand_in, Zit, ORGANISATION, RP_ID, RP_ORIGIN};
use axum::Router;
use core_api::config::DEFAULT_LOG_LEVEL;
use core_api::model::{ApiConfig, ApiState, Limits, OidcRuntime, StateInputs};
use core_api::routes::build_router;
use core_api::state::{
    build_state, lock_auth, read_configured_key, read_configured_list, MAX_TRACKED_ATTEMPTS, MAX_TRACKED_SOURCES, RATE_WINDOW_SECONDS,
};
use core_api::types::SharedState;
use core_api::zitadel_login::{read_token, CallLimits, LoginMode, ZitadelConfig, ZitadelRuntime};
use core_auth::model::{Account, IdpBinding, Session};
use core_auth::oidc::{parse_oidc_config, EXTERNAL_PASSWORD_HASH};
use core_auth::random::os_random;
use core_auth::rbac::{add_custom_roles, builtin_catalog, CustomRole};
use core_auth::session::hash_token;
use core_auth::store::update_store_file;
use core_auth::types::PendingMap;
use remote_shell::access_api::{access_requests_access, access_requests_document, access_router};
use remote_shell::access_api_model::AccessBackend;
use std::fs;
use std::io;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::{tempdir, TempDir};
use time::OffsetDateTime;


pub const TENANT: &str = "acme";


pub const OTHER_TENANT: &str = "globex";


pub const NOW: i64 = 1_800_000_000;


pub const KEY_BYTES: usize = 32;


pub const KEY_FILL: u8 = 7;


pub const TEST_TIMEOUT: Duration = Duration::from_millis(300);


pub const TEST_MAX_CONNECTIONS: usize = 2;


pub const OPEN_RATE: u32 = 100_000;


pub const FINGERPRINT: &str = "zitadel";


pub const TOKEN_WIDTH: usize = 64;


pub const REQUESTER_NUMBER: u32 = 9;


pub const SECOND_NUMBER: u32 = 10;


pub const APPROVER_NUMBER: u32 = 11;


pub const LOCAL_NUMBER: u32 = 12;


pub const UPDATER_NUMBER: u32 = 13;


pub const POLICY_NUMBER: u32 = 14;


pub const COMMAND_APPROVER_NUMBER: u32 = 15;


pub const ANALYST_NUMBER: u32 = 16;


/// A local account: its session carries no Zitadel binding.
pub const LOCAL_USER: &str = "local-runner";


pub const CONFIG_TEXT: &str =
    "issuer: https://idp.example\nclient_id: test-client\nclient_secret: vault://kv/oidc\nredirect_url: https://ostyr.example/auth/oidc/callback\n\
    groups_claim: urn:zitadel:iam:org:project:roles\norganisation_id: \"123\"\nmfa_amr: [mfa]\nrole_map:\n  soc-analysts: [analyst]\n";


pub struct Fixture {
    pub dir: TempDir,
    pub router: Router,
    pub state: SharedState,
    pub fake: Arc<Fake>,
    pub zit: Arc<Zit>,
}


pub struct Options {
    pub tenant: &'static str,
    pub mode: LoginMode,
    pub with_party: bool,
}


pub fn default_options() -> Options {
    Options {
        tenant: TENANT,
        mode: LoginMode::Passkey,
        with_party: true,
    }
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


pub fn zitadel_config(dir: &TempDir, with_party: bool) -> Result<ZitadelConfig, TestError> {
    let token_file = dir.path().join("login-client.token");
    fs::write(&token_file, "LOGINCLIENTTOKEN")?;
    set_mode(&token_file)?;
    Ok(ZitadelConfig {
        base_url: "https://idp.example".to_owned(),
        login_base_uri: "https://login.example/login".to_owned(),
        organisation_id: ORGANISATION.to_owned(),
        tenant: TENANT.to_owned(),
        login_domain: Some("acme.example".to_owned()),
        login_client_token_file: token_file,
        decoy_user: "decoy".to_owned(),
        ca_file: None,
        rp_id: with_party.then(|| RP_ID.to_owned()),
        rp_origin: with_party.then(|| RP_ORIGIN.to_owned()),
        roles_project: None,
    })
}


pub fn runtime_for(zit: &Arc<Zit>, dir: &TempDir, options: &Options, fingerprint: &str) -> Result<OidcRuntime, TestError> {
    let calls = Arc::clone(zit);
    let config = zitadel_config(dir, options.with_party)?;
    let token_file = config.login_client_token_file.clone();
    let zitadel = ZitadelRuntime {
        config,
        origin: "https://idp.example".to_owned(),
        login_prefix: "https://login.example/login/login?authRequest=".to_owned(),
        http: Box::new(move |request, _limits: CallLimits| stand_in(&calls, request)),
        token: Box::new(move || read_token(&token_file)),
        delete_failures: AtomicU64::new(0),
        unknown_refusals: AtomicU64::new(0),
        fingerprint: fingerprint.to_owned(),
        rp_origin: Some(RP_ORIGIN.to_owned()),
        mode: options.mode,
    };
    Ok(OidcRuntime {
        zitadel: Some(zitadel),
        fingerprint: fingerprint.to_owned(),
        config: parse_oidc_config(CONFIG_TEXT, "oidc.yaml", &builtin_catalog())?,
        http: Box::new(|_request| Err(io::Error::other("no provider"))),
        resolve: Box::new(|_reference| Err(io::Error::other("no secret"))),
        pending: Mutex::new(PendingMap::default()),
        generations: Default::default(),
        refresh: Default::default(),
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
        role("deployment-runner", &["deployment.run"]),
        role("deployment-reader", &["deployment.read"]),
        role("updater", &["command.update"]),
        role("policy-changer", &["command.change_policy"]),
        role("command-approver", &["command.approve", "command.request"]),
    ]
}


pub fn accounts() -> Vec<(String, Vec<&'static str>)> {
    vec![
        (
            user_of(REQUESTER_NUMBER),
            vec!["shell-requester", "desktop-requester", "deployment-runner", "updater", "policy-changer"],
        ),
        (user_of(SECOND_NUMBER), vec!["shell-requester", "desktop-requester"]),
        (user_of(APPROVER_NUMBER), vec!["shell-approver", "desktop-approver", "deployment-reader"]),
        (user_of(UPDATER_NUMBER), vec!["updater"]),
        (user_of(POLICY_NUMBER), vec!["policy-changer"]),
        (user_of(COMMAND_APPROVER_NUMBER), vec!["command-approver"]),
        (user_of(ANALYST_NUMBER), vec!["analyst"]),
        (LOCAL_USER.to_owned(), vec!["deployment-runner"]),
    ]
}


pub fn seed_accounts(config: &ApiConfig) -> Result<(), TestError> {
    accounts().into_iter().try_for_each(|(name, held)| -> Result<(), TestError> {
        let account = Account {
            username: name.clone(),
            password_hash: EXTERNAL_PASSWORD_HASH.to_owned(),
            roles: held.into_iter().map(str::to_owned).collect(),
            totp: None,
            sessions_valid_after: None,
        };
        update_store_file(&config.accounts_store, os_random, |stored, _| {
            stored.insert(name.clone(), account);
            Ok(())
        })?
        .saved?;
        Ok(())
    })
}


pub fn config_in(dir: &TempDir, tenant: &str) -> Result<ApiConfig, TestError> {
    let key_file = dir.path().join("store.key");
    fs::write(&key_file, [KEY_FILL; KEY_BYTES])?;
    set_mode(&key_file)?;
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


#[cfg(unix)]
pub fn set_mode(path: &std::path::Path) -> Result<(), TestError> {
    use std::os::unix::fs::PermissionsExt;
    const OWNER_ONLY: u32 = 0o600;
    fs::set_permissions(path, fs::Permissions::from_mode(OWNER_ONLY))?;
    Ok(())
}


#[cfg(not(unix))]
pub fn set_mode(_path: &std::path::Path) -> Result<(), TestError> {
    Ok(())
}


pub fn bind(state: &SharedState, number: u32, fingerprint: &str) {
    let session = Session {
        user: user_of(number),
        created_at: fixed_clock(),
        last_seen: fixed_clock(),
        idp: Some(IdpBinding {
            session_id: format!("70{number}"),
            subject: number.to_string(),
            runtime_fingerprint: fingerprint.to_owned(),
            last_checked: fixed_clock(),
        }),
    };
    lock_auth(state).sessions.insert(hash_token(&token_of(number)), session);
}


pub fn bind_local(state: &SharedState) {
    let session = Session {
        user: LOCAL_USER.to_owned(),
        created_at: fixed_clock(),
        last_seen: fixed_clock(),
        idp: None,
    };
    lock_auth(state).sessions.insert(hash_token(&token_of(LOCAL_NUMBER)), session);
}


pub fn build(options: &Options, backend: impl FnOnce(&Arc<Fake>) -> AccessBackend, fake: Arc<Fake>) -> Result<Fixture, TestError> {
    let dir = tempdir()?;
    let config = config_in(&dir, options.tenant)?;
    seed_accounts(&config)?;
    let zit = Arc::new(crate::zit::new_zit());
    let mut catalog = builtin_catalog();
    add_custom_roles(&mut catalog, roles())?;
    let inputs = StateInputs {
        key: Arc::new(read_configured_key(&config)?),
        compromised: Arc::new(read_configured_list(&config)?.0),
        catalog: Arc::new(catalog),
        oidc: Some(Arc::new(runtime_for(&zit, &dir, options, FINGERPRINT)?)),
    };
    let built: ApiState = build_state(&config, &inputs, access_requests_access(), vec![access_requests_document()])?;
    let state: SharedState = Arc::new(ApiState { clock: fixed_clock, ..built });
    [
        REQUESTER_NUMBER,
        SECOND_NUMBER,
        APPROVER_NUMBER,
        UPDATER_NUMBER,
        POLICY_NUMBER,
        COMMAND_APPROVER_NUMBER,
        ANALYST_NUMBER,
    ]
    .into_iter()
    .for_each(|number| bind(&state, number, FINGERPRINT));
    bind_local(&state);
    let router = build_router(Arc::clone(&state), access_router(backend(&fake)));
    Ok(Fixture {
        dir,
        router,
        state,
        fake,
        zit,
    })
}


pub fn fixture() -> Result<Fixture, TestError> {
    build(&default_options(), memory_backend, Arc::new(Fake::default()))
}


pub fn fixture_with(backend: impl FnOnce(&Arc<Fake>) -> AccessBackend) -> Result<Fixture, TestError> {
    build(&default_options(), backend, Arc::new(Fake::default()))
}


pub fn fixture_options(options: &Options) -> Result<Fixture, TestError> {
    build(options, memory_backend, Arc::new(Fake::default()))
}


pub fn other_tenant(shared: &Arc<Fake>) -> Result<Fixture, TestError> {
    build(
        &Options {
            tenant: OTHER_TENANT,
            ..default_options()
        },
        memory_backend,
        Arc::clone(shared),
    )
}
