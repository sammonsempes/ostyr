use crate::fixture::{file_audit, runtime_of, secret, world, World};
use crate::login_zit::{lock, new_zit, query_value, respond, Zit, CLIENT_SECRET, CONFIG_TEXT, ISSUER, LOGIN_PREFIX, ORGANISATION, RP_ID, RP_ORIGIN};
use axum::body::Body;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderValue, Method};
use axum::response::Response;
use axum::Extension;
use core_api::config::DEFAULT_LOG_LEVEL;
use core_api::model::{ApiConfig, ApiState, DetachedPool, Limits, OidcRuntime, RequestId};
use core_api::state::{build_state_from_files, MAX_TRACKED_ATTEMPTS, MAX_TRACKED_SOURCES, RATE_MAX_REQUESTS, RATE_WINDOW_SECONDS};
use core_api::types::SharedState;
use core_api::zitadel_login::{CallLimits, LoginMode, ZitadelConfig, ZitadelRuntime};
use core_audit::log::genesis_log;
use core_auth::rbac::builtin_catalog;
use core_auth::types::{PendingMap, RandomFn};
use core_config::reload::ReloadEngine;
use core_config::strict::refuse;
use forward_auth::endpoint::Runtime;
use forward_auth::keyfile::{keys_state, unloaded_keys};
use forward_auth::login::LoginRuntime;
use forward_auth::login_config::{login_state, unloaded_login, LoginConfig};
use forward_auth::serve::{engine_context, engine_or_pending};
use forward_auth::types::{SessionKey, SessionKeys};
use secrecy::SecretSlice;
use secrecy::SecretString;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tempfile::{tempdir, TempDir};
use tokio::sync::Semaphore;


pub const CLIENT_A: u8 = 203;


pub const CLIENT_B: u8 = 0;


pub const CLIENT_C: u8 = 113;


pub const CLIENT_D: u8 = 9;


pub const FORWARDER: &str = "127.0.0.1";


pub const PORT: u16 = 4_000;


pub const AUTH_HOST: &str = "auth.example.org";


pub const AUTH_ORIGIN: &str = "https://auth.example.org";


pub const KEY_FILL: u8 = 7;


pub const FLOOR_BYTES: u64 = 1_024;


pub const KEY_BYTES: usize = 32;


pub const TIMEOUT_MILLIS: u64 = 300;


pub const CONNECTIONS: usize = 2;


pub const BODY_LIMIT: usize = 1_048_576;


pub const FLOOR_SECONDS: u64 = 5;


pub struct Lab {
    pub world: World,
    pub api_dir: TempDir,
    pub app: SharedState,
    pub runtime: Arc<Runtime>,
    pub login: Arc<LoginRuntime>,
    pub zit: Arc<Zit>,
    pub cell: Arc<Mutex<Arc<OidcRuntime>>>,
}


pub fn zitadel_config() -> ZitadelConfig {
    ZitadelConfig {
        base_url: ISSUER.to_owned(),
        login_base_uri: "https://login.example/login".to_owned(),
        organisation_id: ORGANISATION.to_owned(),
        tenant: "acme".to_owned(),
        login_domain: Some("acme.example".to_owned()),
        login_client_token_file: "/nonexistent".into(),
        decoy_user: "decoy".to_owned(),
        ca_file: None,
        rp_id: Some(RP_ID.to_owned()),
        rp_origin: Some(RP_ORIGIN.to_owned()),
        roles_project: None,
    }
}


pub fn oidc_runtime(zit: &Arc<Zit>) -> Result<OidcRuntime, Box<dyn std::error::Error>> {
    let (calls, tokens, provider) = (zit.clone(), zit.clone(), zit.clone());
    Ok(OidcRuntime {
        zitadel: Some(ZitadelRuntime {
            config: zitadel_config(),
            origin: ISSUER.to_owned(),
            login_prefix: LOGIN_PREFIX.to_owned(),
            http: Box::new(move |request, _limits: CallLimits| crate::login_zit::stand_in(&calls, request)),
            token: Box::new(move || {
                if lock(&tokens.flags).token_fails {
                    Err(core_api::zitadel_login::ZitadelError::TokenFile)
                } else {
                    Ok(SecretString::from("LOGINCLIENTTOKEN"))
                }
            }),
            delete_failures: AtomicU64::new(0),
            unknown_refusals: AtomicU64::new(0),
            fingerprint: "zitadel".to_owned(),
            rp_origin: Some(RP_ORIGIN.to_owned()),
            mode: LoginMode::Passkey,
        }),
        fingerprint: "test".to_owned(),
        config: core_auth::oidc::parse_oidc_config(CONFIG_TEXT, "oidc.yaml", &builtin_catalog())?,
        http: Box::new(move |request| {
            let _serial = lock(&provider.token_lock);
            let body = String::from_utf8_lossy(request.body()).into_owned();
            let id = query_value(&body, "code").trim_start_matches("CODE_").to_owned();
            let jwt = lock(&provider.issued).get(&id).map(|(_, jwt)| jwt.clone());
            respond(&provider, jwt, request)
        }),
        resolve: Box::new(|_| Ok(SecretString::from(CLIENT_SECRET))),
        pending: Mutex::new(PendingMap::default()),
        generations: Default::default(),
        refresh: Default::default(),
    })
}


pub fn floor_limits() -> CallLimits {
    CallLimits {
        max_bytes: FLOOR_BYTES,
        deadline: Duration::from_secs(FLOOR_SECONDS),
    }
}


pub fn recording_floor(runtime: &OidcRuntime, _started: Instant) {
    let request = openidconnect::http::Request::builder()
        .uri(format!("{ISSUER}/floor"))
        .body(Vec::new())
        .map_err(|error| tracing::warn!(%error, "floor request"))
        .ok();
    request.zip(runtime.zitadel.as_ref()).iter().for_each(|(built, zitadel)| {
        let reached = (zitadel.http)(built.clone(), floor_limits());
        tracing::debug!(ok = reached.is_ok(), "floor call");
    });
}


pub fn api_config(dir: &TempDir) -> Result<ApiConfig, Box<dyn std::error::Error>> {
    let key_file = dir.path().join("store.key");
    secret(&key_file, &[KEY_FILL; KEY_BYTES])?;
    let compromised_list = dir.path().join("compromised.txt");
    fs::write(&compromised_list, "passwordpassword\n")?;
    Ok(ApiConfig {
        module: "example".to_owned(),
        tenant: "acme".to_owned(),
        address: "127.0.0.1:0".parse()?,
        tls: None,
        accounts_store: dir.path().join("accounts.json"),
        audit_log: dir.path().join("audit.log"),
        key_file: key_file.display().to_string(),
        compromised_list,
        header_read_timeout: Duration::from_millis(TIMEOUT_MILLIS),
        limits: Limits {
            rate_max_requests: RATE_MAX_REQUESTS,
            rate_window_seconds: RATE_WINDOW_SECONDS,
            max_sources: MAX_TRACKED_SOURCES,
            max_attempts: MAX_TRACKED_ATTEMPTS,
            body_read_timeout: Duration::from_millis(TIMEOUT_MILLIS),
            max_connections_per_source: CONNECTIONS,
        },
        log_level: DEFAULT_LOG_LEVEL,
        oidc: None,
    })
}


pub fn rights_text(groups: &[&str]) -> String {
    crate::common::file(&[crate::common::service("wiki", &["wiki.example.org"], &[], groups)])
}


pub fn lab_with(groups: &[&str]) -> Result<Lab, Box<dyn std::error::Error>> {
    lab_over(&rights_text(groups))
}


pub fn lab_over(rights: &str) -> Result<Lab, Box<dyn std::error::Error>> {
    build_lab(options(rights))
}


pub const SB: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";


pub struct Options {
    pub rights: String,
    pub random: Option<RandomFn>,
    pub pool: Option<usize>,
    pub broken_keys: bool,
    pub login_loads: bool,
    pub rights_engine: bool,
    pub full_audit: bool,
}


pub fn options(rights: &str) -> Options {
    Options {
        rights: rights.to_owned(),
        random: None,
        pool: None,
        broken_keys: false,
        login_loads: true,
        rights_engine: true,
        full_audit: false,
    }
}


pub fn failing_random(_bytes: &mut [u8]) -> Result<(), getrandom::Error> {
    Err(getrandom::Error::UNSUPPORTED)
}


pub fn broken_keys_engine(world: &World) -> Result<Arc<ReloadEngine<SessionKeys>>, Box<dyn std::error::Error>> {
    Ok(engine_or_pending(
        Box::new(|| {
            Ok(SessionKeys {
                current: SessionKey {
                    id: "cur".to_owned(),
                    key: SecretSlice::from(Vec::new()),
                    identity: String::new(),
                },
                previous: None,
            })
        }),
        keys_state,
        file_audit(world.dir.path(), "broken-keys-audit.log")?,
        engine_context(&world.service_file, "keys"),
        unloaded_keys,
    ))
}


pub fn lab_with_pool(pool: usize) -> Result<Lab, Box<dyn std::error::Error>> {
    build_lab(Options {
        pool: Some(pool),
        ..options(&rights_text(&["soc-analysts"]))
    })
}


pub fn lab_with_random(random: RandomFn) -> Result<Lab, Box<dyn std::error::Error>> {
    build_lab(Options {
        random: Some(random),
        ..options(&rights_text(&["soc-analysts"]))
    })
}


pub fn lab_with_broken_keys() -> Result<Lab, Box<dyn std::error::Error>> {
    build_lab(Options {
        broken_keys: true,
        ..options(&rights_text(&["soc-analysts"]))
    })
}


pub fn lab_unloaded() -> Result<Lab, Box<dyn std::error::Error>> {
    build_lab(Options {
        login_loads: false,
        ..options(&rights_text(&["soc-analysts"]))
    })
}


pub fn lab_without_engines() -> Result<Lab, Box<dyn std::error::Error>> {
    build_lab(Options {
        rights_engine: false,
        ..options(&rights_text(&["soc-analysts"]))
    })
}


pub fn build_lab(options: Options) -> Result<Lab, Box<dyn std::error::Error>> {
    let zit = new_zit();
    let world = world()?;
    fs::write(&world.rights_file, &options.rights)?;
    let base = runtime_of(&world)?;
    let runtime = Arc::new(Runtime {
        keys: if options.broken_keys {
            Some(broken_keys_engine(&world)?)
        } else {
            base.keys
        },
        rights: if options.rights_engine { base.rights } else { None },
        service: base.service,
        admission: base.admission,
        counts: base.counts,
        clock: base.clock,
        random: base.random,
        codes: base.codes,
    });
    let api_dir = tempdir()?;
    let config = api_config(&api_dir)?;
    let built = build_state_from_files(&config, forward_auth::serve::login_access(), Vec::new())?;
    let pool = options.pool.map(|size| DetachedPool {
        permits: Arc::new(Semaphore::new(size)),
        size: u32::try_from(size).unwrap_or(1),
    });
    let app: SharedState = Arc::new(ApiState {
        passkey_floor: recording_floor,
        random: options.random.unwrap_or(built.random),
        zitadel_pool: pool.unwrap_or_else(|| built.zitadel_pool.clone()),
        audit: if options.full_audit {
            genesis_log(fs::File::open(api_dir.path().join("compromised.txt"))?)
        } else {
            built.audit
        },
        ..built
    });
    let cell = Arc::new(Mutex::new(Arc::new(oidc_runtime(&zit)?)));
    let loaded = cell.clone();
    let loads = options.login_loads;
    let engine = engine_or_pending(
        Box::new(move || {
            if loads {
                Ok(LoginConfig {
                    runtime: Some(lock(&loaded).clone()),
                    auth_host: AUTH_HOST.to_owned(),
                })
            } else {
                Err(refuse("login", "not loaded".to_owned()))
            }
        }),
        login_state,
        file_audit(world.dir.path(), "login-audit.log")?,
        engine_context(&world.service_file, "login"),
        unloaded_login,
    );
    let login = Arc::new(LoginRuntime {
        config: engine,
        contexts: Mutex::new(BTreeMap::new()),
        ceremonies: Mutex::new(BTreeMap::new()),
    });
    Ok(Lab {
        world,
        api_dir,
        app,
        runtime,
        login,
        zit,
        cell,
    })
}


pub fn lab() -> Result<Lab, Box<dyn std::error::Error>> {
    lab_with(&["soc-analysts"])
}


pub fn engine_of(lab: &Lab) -> &Arc<ReloadEngine<LoginConfig>> {
    &lab.login.config
}


pub struct Call {
    pub method: Method,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub source: IpAddr,
    pub trusted: bool,
}


pub fn call(method: Method, path: &str) -> Call {
    Call {
        method,
        path: path.to_owned(),
        headers: vec![("x-forwarded-host".to_owned(), AUTH_HOST.to_owned())],
        body: Vec::new(),
        source: IpAddr::V4(std::net::Ipv4Addr::new(CLIENT_A, CLIENT_B, CLIENT_C, CLIENT_D)),
        trusted: true,
    }
}


pub fn with_header(mut asked: Call, name: &str, value: &str) -> Call {
    asked.headers.push((name.to_owned(), value.to_owned()));
    asked
}


pub fn without_header(mut asked: Call, name: &str) -> Call {
    asked.headers.retain(|(found, _)| found != name);
    asked
}


pub fn post_json(path: &str, body: &Value) -> Call {
    let mut asked = call(Method::POST, path);
    asked.body = body.to_string().into_bytes();
    with_header(with_header(asked, "origin", AUTH_ORIGIN), "content-type", "application/json")
}


pub fn build(asked: Call) -> Result<Request, Box<dyn std::error::Error>> {
    let mut builder = Request::builder().method(asked.method).uri(&asked.path);
    for (name, value) in &asked.headers {
        builder = builder.header(name.as_str(), HeaderValue::from_str(value)?);
    }
    builder = builder
        .extension(ConnectInfo(SocketAddr::new(asked.source, PORT)))
        .extension(RequestId("req-1".to_owned()));
    if asked.trusted {
        builder = builder.extension(core_api::model::ForwardedBy(FORWARDER.parse()?));
    }
    Ok(builder.body(Body::from(asked.body))?)
}


pub async fn send(lab: &Lab, endpoint: Endpoint, asked: Call) -> Result<Response, Box<dyn std::error::Error>> {
    let request = build(asked)?;
    let (state, runtime, login) = (State(lab.app.clone()), Extension(lab.runtime.clone()), Extension(lab.login.clone()));
    let work = async move {
        match endpoint {
            Endpoint::Login => forward_auth::login::login_endpoint(state, runtime, login, request).await,
            Endpoint::Index => forward_auth::login::index_endpoint(runtime, login, request).await,
            Endpoint::Script => forward_auth::login::script_endpoint(runtime, login, request).await,
            Endpoint::Logout => forward_auth::login::logout_endpoint(runtime, login, request).await,
            Endpoint::Start => forward_auth::login_flow::start_endpoint(state, runtime, login, request).await,
            Endpoint::Finish => forward_auth::login_flow::finish_endpoint(state, runtime, login, request).await,
        }
    };
    Ok(tokio::time::timeout(crate::login_zit::HANG_GUARD, work)
        .await
        .map_err(|_| "hang guard: the call did not finish")?)
}


#[derive(Debug, Clone, Copy)]
pub enum Endpoint {
    Login,
    Index,
    Script,
    Logout,
    Start,
    Finish,
}


pub async fn body_of(response: Response) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    Ok(axum::body::to_bytes(response.into_body(), BODY_LIMIT).await?.to_vec())
}


pub async fn json_of(response: Response) -> Result<Value, Box<dyn std::error::Error>> {
    Ok(serde_json::from_slice(&body_of(response).await?)?)
}


pub fn header_of(response: &Response, name: &str) -> Option<String> {
    response.headers().get(name).and_then(|value| value.to_str().ok()).map(str::to_owned)
}


pub fn set_cookies(response: &Response) -> Vec<String> {
    response
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| value.to_str().ok().map(str::to_owned))
        .collect()
}


pub fn cookie_value(response: &Response, name: &str) -> Option<String> {
    set_cookies(response).iter().find_map(|text| {
        text.strip_prefix(&format!("{name}="))
            .and_then(|rest| rest.split(';').next())
            .map(str::to_owned)
    })
}


pub fn audit_text(lab: &Lab) -> Result<String, Box<dyn std::error::Error>> {
    Ok(fs::read_to_string(lab.api_dir.path().join("audit.log"))?)
}


pub fn lab_with_full_audit() -> Result<Lab, Box<dyn std::error::Error>> {
    build_lab(Options {
        full_audit: true,
        ..options(&rights_text(&["soc-analysts"]))
    })
}
