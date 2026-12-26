#[path = "support/fixture.rs"]
mod fixture;
#[path = "support/logging.rs"]
mod logging;
#[path = "support/types.rs"]
mod types;


use axum::body::{to_bytes, Body};
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use core_api::config::{
    api_config, limits, log_level, DEFAULT_LOG_LEVEL, MAX_CONNECTIONS_CAP, MAX_CONNECTIONS_PER_SOURCE, MAX_RATE_REQUESTS, MAX_TABLE_ENTRIES,
    MAX_TIMEOUT_SECONDS, MAX_WINDOW_SECONDS,
};
use core_api::error::StartupError;
use core_api::logging::reloadable_dispatch;
use core_api::middleware::admit_source;
use core_api::model::{ApiConfig, ApiState, Bound, ListenerSetup, OidcFiles, PreparedAudit, Rewatch, StateInputs, Watching};
use core_api::model::{ApiError, ApiIdentity, ApiSettings, StoreCache};
use core_api::oidc::{fingerprint_salt, oidc_fingerprint, settle, store_pending, take_login, SALT_BYTES};
use core_api::passkey::load_webauthn;
#[cfg(unix)]
use core_api::previous::{check_previous_slot, read_previous_key};
use core_api::previous::{
    record_entry, remove_synced, retire_previous, retire_previous_with, write_previous_key, PREVIOUS_KEY_REMOVAL_FAILED, PREVIOUS_KEY_REMOVED,
    PREVIOUS_KEY_SAVED, ROTATION_RESUMED,
};
use core_api::reload::{
    accept, build_settings, check_store, content_digest, first_then_file, follow_files, load_settings, open_reload, orphaned_roles, prepare_key,
    read_store_handle, replace_identity, reseal_accounts, rewatch, settings_state, store_sealed_under, switch_audit, switch_authorisation,
    switch_identity, switch_key, switch_store, unknown_roles_text, watched_files, FINGERPRINT_COMPROMISED, FINGERPRINT_KEY, FINGERPRINT_OIDC,
    FINGERPRINT_ROLES, FINGERPRINT_TLS_CERTIFICATE, FINGERPRINT_TLS_KEY, MAX_REPORTED_ROLES, TENANT_START_ONLY,
};
use core_api::routes::build_router;
use core_api::server::{
    bind_socket, current_handle, finish, listening_address, load_tls, new_listener, retire_socket, run_module, start_first, stop_listener,
    wait_finished,
};
use core_api::state::{
    build_state, lock_auth, previous_key_path, read_compromised_digested, uses_compromised_list, uses_key_file, MAX_TRACKED_ATTEMPTS,
    MAX_TRACKED_SOURCES, PLACEHOLDER_KEY_BYTES, RATE_MAX_REQUESTS, RATE_WINDOW_SECONDS,
};
use core_api::types::{LogLevelHandle, SharedListener, SharedState};
use core_audit::log::{genesis_log, LogState};
use core_audit::model::{Outcome, GENESIS_HASH};
use core_audit::verify::verify;
use core_auth::model::{Account, Session, TotpEnrolment};
use core_auth::oidc::{Callback, Identity};
use core_auth::password::hash_password;
use core_auth::random::os_random;
use core_auth::secretbox::{open_secret, seal_secret};
use core_auth::session::hash_token;
use core_auth::store::{load_store_file, lock_path, save_store_file, update_store_file};
use core_auth::totp::{code_for_step, unix_seconds, TOTP_STEP_SECONDS};
use core_auth::types::{AccountMap, CredentialMap, StoreKey};
use core_config::error::ConfigError;
use core_config::load::load_module;
use core_config::model::ModuleConfig;
use core_config::reload::{reload, reload_entry, ReloadContext, ReloadEngine, ReloadOutcome};
use fixture::{extra_access, extra_router, fixture, private_file, set_mode};
use rcgen::generate_simple_self_signed;
use rustls::crypto::ring::default_provider;
use rustls::version::TLS13;
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::{CertificateDer, ServerName};
use secrecy::{ExposeSecret, SecretSlice};
use std::fs;
use std::future::Future;
use std::io::BufReader;
use std::net::{IpAddr, SocketAddr};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::{tempdir, TempDir};
use time::OffsetDateTime;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;
use tower::ServiceExt;
use tracing::level_filters::LevelFilter;
use types::{TestError, TestResult};


const LOCALHOST_NAME: &str = "localhost";


const LOOPBACK: &str = "127.0.0.1:0";


const HEALTH_REQUEST: &str = "GET /openapi.json HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";


const LOW_LIMIT: u32 = 2;


const ALT_REQUESTS: u32 = 7;


const ALT_WINDOW: i64 = 9;


const ALT_SOURCES: usize = 11;


const ALT_ATTEMPTS: usize = 13;


const ALT_CONNECTIONS: usize = 15;


const PLAIN_FILES: usize = 3;


const WITHOUT_CA_FILES: usize = 7;


const WITH_CA_FILES: usize = 8;


const TWO_RECORDS: usize = 2;


const REFUSED_ROLES_RELOADS: usize = 3;


const LISTED_FORWARDERS: usize = 2;


const FOUR_RECORDS: usize = 4;


const HIGH_LIMIT: u32 = 1000;


const SOURCES: usize = 3;


const POLLS: usize = 100;


const POLL_PAUSE: Duration = Duration::from_millis(100);


const QUIET_POLLS: usize = 8;


const MOVE_ATTEMPTS: usize = 5;


const HANG_POLLS: usize = 3000;


const SALT_OUTPUT: &str = "CORE_API_SALT_OUTPUT";


const SALT_POLL: Duration = Duration::from_millis(100);


const HANG_GUARD: Duration = Duration::from_secs(300);


const BODY_SECONDS: u64 = 3;


const WORLD_READABLE: u32 = 0o644;


const OWNER_ONLY: u32 = 0o600;


#[cfg(unix)]
const PERMISSION_BITS: u32 = 0o777;


const OIDC_TEXT: &str = "issuer: https://idp.example\nclient_id: test-client\nclient_secret: vault://kv/oidc\nredirect_url: https://ostyr.example/auth/oidc/callback\nrole_map:\n  soc-analysts: [analyst]\n";


const OTHER_OIDC_TEXT: &str = "issuer: https://other.example\nclient_id: test-client\nclient_secret: vault://kv/oidc\nredirect_url: https://ostyr.example/auth/oidc/callback\nrole_map:\n  soc-analysts: [analyst]\n";


struct Pki {
    certificate: String,
    key: String,
    der: CertificateDer<'static>,
}


struct Live {
    dir: TempDir,
    module_file: PathBuf,
    state: SharedState,
    engine: Arc<ReloadEngine<ApiSettings>>,
    tls: Option<axum_server::tls_rustls::RustlsConfig>,
    _runtime: tokio::runtime::Runtime,
    listener: SharedListener,
    setup: ListenerSetup,
}


fn pki() -> Result<Pki, TestError> {
    let generated = generate_simple_self_signed(vec![LOCALHOST_NAME.to_owned()])?;
    Ok(Pki {
        certificate: generated.cert.pem(),
        key: generated.signing_key.serialize_pem(),
        der: generated.cert.der().clone(),
    })
}


fn write_pki(dir: &Path, material: &Pki) -> Result<(), TestError> {
    private_file(&dir.join("server.key"), material.key.as_bytes())?;
    fs::write(dir.join("server.pem"), &material.certificate)?;
    Ok(())
}


fn tls_extra(dir: &Path) -> String {
    format!(
        "  tls_certificate: {}\n  tls_key: {}\n",
        dir.join("server.pem").display(),
        dir.join("server.key").display()
    )
}


fn module_text(dir: &Path, name: &str, listen: &str, extra: &str) -> Result<String, TestError> {
    let key_file = dir.join("store.key");
    private_file(&key_file, &[fixture::KEY_FILL; fixture::KEY_BYTES])?;
    let compromised = dir.join("compromised.txt");
    if !compromised.exists() {
        fs::write(&compromised, "passwordpassword\n")?;
    }
    Ok(format!(
        "name: {name}\nversion: 1.0.0\nlisten: \"{listen}\"\nsettings:\n  accounts_store: {}\n  audit_log: {}\n  key_file: {}\n  compromised_list: {}\n{extra}",
        dir.join("accounts.json").display(),
        dir.join("audit.log").display(),
        key_file.display(),
        compromised.display(),
    ))
}


fn write_module(dir: &Path, extra: &str) -> Result<PathBuf, TestError> {
    let path = dir.join("module.yaml");
    fs::write(&path, module_text(dir, "example", LOOPBACK, extra)?)?;
    Ok(path)
}


fn module_in(dir: &Path, extra: &str) -> Result<ModuleConfig, TestError> {
    Ok(load_module(&write_module(dir, extra)?)?)
}


fn live_with(dir: TempDir, extra: &str, log: Option<LogLevelHandle>) -> Result<Live, TestError> {
    live_starting(dir, extra, log, &[])
}


fn module_text_without_local(dir: &Path, extra: &str) -> String {
    format!(
        "name: example\nversion: 1.0.0\nlisten: \"{LOOPBACK}\"\nsettings:\n  accounts_store: {}\n  audit_log: {}\n{extra}",
        dir.join("accounts.json").display(),
        dir.join("audit.log").display(),
    )
}


fn live_starting(dir: TempDir, extra: &str, log: Option<LogLevelHandle>, start_only: &[&'static str]) -> Result<Live, TestError> {
    let module_file = write_module(dir.path(), extra)?;
    live_from_file(dir, module_file, log, start_only)
}


fn live_from_file(dir: TempDir, module_file: PathBuf, log: Option<LogLevelHandle>, start_only: &[&'static str]) -> Result<Live, TestError> {
    let settings = build_settings(load_module(&module_file)?)?;
    let inputs = StateInputs {
        key: settings.key.clone(),
        compromised: settings.compromised.clone(),
        catalog: settings.catalog.clone(),
        oidc: settings.oidc.clone(),
    };
    let state: SharedState = Arc::new(build_state(&settings.config, &inputs, extra_access(), Vec::new())?);
    let tls = settings.tls.clone().map(axum_server::tls_rustls::RustlsConfig::from_config);
    let runtime = tokio::runtime::Runtime::new()?;
    let listener = new_listener();
    let setup = ListenerSetup {
        listener: listener.clone(),
        router: build_router(state.clone(), extra_router()),
        limits: state.limits.clone(),
        runtime: runtime.handle().clone(),
        rewatch: Arc::new(Rewatch::default()),
    };
    let config = settings.config.clone();
    let engine = open_reload(&state, settings, &module_file, setup.clone(), log, start_only)?;
    *setup.rewatch.watching.lock().map_err(|_| "poisoned")? = Some(Watching {
        files: watched_files(&module_file, &config, None),
        guard: Box::new(()),
    });
    start_first(&setup, &config, tls.clone())?;
    Ok(Live {
        dir,
        module_file,
        state,
        engine,
        tls,
        _runtime: runtime,
        listener,
        setup,
    })
}


fn live(extra: &str) -> Result<Live, TestError> {
    live_with(tempdir()?, extra, None)
}


fn rewrite(live: &Live, extra: &str) -> Result<(), TestError> {
    fs::write(&live.module_file, module_text(live.dir.path(), "example", LOOPBACK, extra)?)?;
    Ok(())
}


fn reload_records(dir: &Path) -> Result<Vec<String>, TestError> {
    Ok(fs::read_to_string(dir.join("audit.log"))?
        .lines()
        .filter(|line| line.contains("config.reload"))
        .map(str::to_owned)
        .collect())
}


fn peer() -> Result<IpAddr, TestError> {
    Ok("10.0.0.1".parse()?)
}


#[test]
fn limits_default_to_the_constants_and_read_the_settings() -> TestResult {
    let dir = tempdir()?;
    let defaults = limits(&module_in(dir.path(), "")?)?;
    assert_eq!(defaults.rate_max_requests, RATE_MAX_REQUESTS);
    assert_eq!(defaults.rate_window_seconds, RATE_WINDOW_SECONDS);
    assert_eq!(defaults.max_sources, MAX_TRACKED_SOURCES);
    assert_eq!(defaults.max_attempts, MAX_TRACKED_ATTEMPTS);
    assert_eq!(defaults.max_connections_per_source, MAX_CONNECTIONS_PER_SOURCE);
    assert_eq!(log_level(&module_in(dir.path(), "")?)?, DEFAULT_LOG_LEVEL);
    let extra = "  rate_max_requests: 7\n  rate_window_seconds: 9\n  max_sources: 11\n  max_attempts: 13\n  max_connections_per_source: 15\n  body_read_timeout_seconds: 3\n  log_level: debug\n";
    let module = module_in(dir.path(), extra)?;
    let changed = limits(&module)?;
    assert_eq!((changed.rate_max_requests, changed.rate_window_seconds), (ALT_REQUESTS, ALT_WINDOW));
    assert_eq!(
        (changed.max_sources, changed.max_attempts, changed.max_connections_per_source),
        (ALT_SOURCES, ALT_ATTEMPTS, ALT_CONNECTIONS)
    );
    assert_eq!(changed.body_read_timeout, Duration::from_secs(BODY_SECONDS));
    assert_eq!(log_level(&module)?, LevelFilter::DEBUG);
    Ok(())
}


#[test]
fn bad_numbers_zero_and_unknown_levels_are_refused() -> TestResult {
    let dir = tempdir()?;
    let invalid = limits(&module_in(dir.path(), "  rate_max_requests: many\n")?);
    assert!(matches!(
        invalid,
        Err(StartupError::InvalidSetting {
            name: "rate_max_requests",
            ..
        })
    ));
    assert!(invalid.is_err_and(|error| error.to_string().contains("many")));
    let zero = limits(&module_in(dir.path(), "  max_sources: 0\n")?);
    assert!(matches!(zero, Err(StartupError::OutOfRange { name: "max_sources", .. })));
    let level = log_level(&module_in(dir.path(), "  log_level: loud\n")?);
    assert!(matches!(level, Err(StartupError::InvalidSetting { name: "log_level", .. })));
    Ok(())
}


#[test]
fn every_numeric_setting_has_a_valid_range() -> TestResult {
    let dir = tempdir()?;
    let over_requests = MAX_RATE_REQUESTS + 1;
    let over_window = MAX_WINDOW_SECONDS + 1;
    let over_entries = MAX_TABLE_ENTRIES + 1;
    let over_connections = MAX_CONNECTIONS_CAP + 1;
    let over_timeout = MAX_TIMEOUT_SECONDS + 1;
    let bad = [
        ("rate_max_requests", over_requests.to_string()),
        ("rate_window_seconds", over_window.to_string()),
        ("rate_window_seconds", "-5".to_owned()),
        ("rate_window_seconds", "0".to_owned()),
        ("max_sources", over_entries.to_string()),
        ("max_sources", "-1".to_owned()),
        ("max_attempts", over_entries.to_string()),
        ("max_attempts", "0".to_owned()),
        ("max_attempts", "-1".to_owned()),
        ("max_connections_per_source", over_connections.to_string()),
        ("max_connections_per_source", "0".to_owned()),
        ("body_read_timeout_seconds", over_timeout.to_string()),
        ("body_read_timeout_seconds", "0".to_owned()),
        ("header_read_timeout_seconds", over_timeout.to_string()),
        ("header_read_timeout_seconds", "0".to_owned()),
        ("rate_max_requests", "0".to_owned()),
        ("rate_max_requests", "-3".to_owned()),
    ];
    bad.iter().try_for_each(|(name, value)| -> TestResult {
        let module = module_in(dir.path(), &format!("  {name}: {value}\n"))?;
        assert!(api_config(&module).is_err(), "{name}: {value}");
        Ok(())
    })?;
    let negative = module_in(dir.path(), "  rate_window_seconds: -5\n")?;
    assert!(matches!(
        api_config(&negative),
        Err(StartupError::OutOfRange {
            name: "rate_window_seconds",
            ..
        })
    ));
    let edge = format!(
        "  rate_max_requests: {MAX_RATE_REQUESTS}\n  rate_window_seconds: {MAX_WINDOW_SECONDS}\n  max_sources: {MAX_TABLE_ENTRIES}\n  max_attempts: 1\n  max_connections_per_source: {MAX_CONNECTIONS_CAP}\n  body_read_timeout_seconds: {MAX_TIMEOUT_SECONDS}\n  header_read_timeout_seconds: 1\n"
    );
    assert!(api_config(&module_in(dir.path(), &edge)?).is_ok());
    Ok(())
}


#[test]
fn a_reload_with_a_negative_window_is_refused_and_the_old_limit_kept() -> TestResult {
    let running = live("")?;
    rewrite(&running, "  rate_window_seconds: -5\n")?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Refused { .. }));
    assert_eq!(running.state.limits.load().rate_window_seconds, RATE_WINDOW_SECONDS);
    Ok(())
}


#[test]
fn digests_come_from_the_bytes_that_were_parsed() -> TestResult {
    let dir = tempdir()?;
    let list = dir.path().join("list.txt");
    fs::write(&list, "hunter2\n")?;
    let (first_set, first_digest) = read_compromised_digested(&list)?;
    assert!(first_set.contains("hunter2"));
    assert_eq!(first_digest, content_digest(b"hunter2\n"));
    fs::write(&list, "swordfish\n")?;
    let (second_set, second_digest) = read_compromised_digested(&list)?;
    assert!(second_set.contains("swordfish") && !second_set.contains("hunter2"));
    assert_eq!(second_digest, content_digest(b"swordfish\n"));
    assert!(read_compromised_digested(&dir.path().join("missing")).is_err());
    Ok(())
}


#[test]
fn a_tls_pair_is_read_once_and_digested_as_read() -> TestResult {
    let dir = tempdir()?;
    let material = pki()?;
    write_pki(dir.path(), &material)?;
    let module = module_in(dir.path(), &tls_extra(dir.path()))?;
    let files = api_config(&module)?.tls.ok_or("no tls")?;
    let loaded = load_tls(&files)?;
    assert_eq!(loaded.certificate_digest, content_digest(&fs::read(&files.certificate)?));
    assert_eq!(loaded.key_digest, content_digest(&fs::read(&files.key)?));
    Ok(())
}


#[test]
fn the_oidc_fingerprint_is_keyed_and_follows_every_input() -> TestResult {
    let files = OidcFiles {
        zitadel_login: None,
        config: PathBuf::from("oidc.yaml"),
        ca_file: Some(PathBuf::from("ca.pem")),
        secret_file: PathBuf::from("oidc.secret"),
    };
    let base = oidc_fingerprint(b"salt", &files, b"yaml", Some(b"ca"), b"secret");
    assert_eq!(base, oidc_fingerprint(b"salt", &files, b"yaml", Some(b"ca"), b"secret"));
    assert_ne!(base, oidc_fingerprint(b"other", &files, b"yaml", Some(b"ca"), b"secret"));
    assert_ne!(base, oidc_fingerprint(b"salt", &files, b"yaml", Some(b"ca"), b"rotated"));
    assert_ne!(base, oidc_fingerprint(b"salt", &files, b"yaml", None, b"secret"));
    assert_eq!(fingerprint_salt()?, fingerprint_salt()?);
    Ok(())
}


struct Reaped(std::process::Child);


impl Drop for Reaped {
    fn drop(&mut self) {
        self.0
            .kill()
            .and_then(|()| self.0.wait().map(|_| ()))
            .unwrap_or_else(|error| tracing::warn!(%error, "cannot reap the salt child"));
    }
}


fn salt_digest_of_a_new_process(out: &Path) -> Result<String, TestError> {
    let mut child = Reaped(
        std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", "the_oidc_salt_differs_between_two_processes"])
            .env(SALT_OUTPUT, out)
            .stdout(std::process::Stdio::null())
            .spawn()?,
    );
    let status = (0..HANG_POLLS)
        .find_map(|_| {
            child.0.try_wait().transpose().or_else(|| {
                std::thread::sleep(SALT_POLL);
                None
            })
        })
        .ok_or("the salt child hangs")??;
    assert!(status.success(), "{status}");
    Ok(fs::read_to_string(out)?)
}


#[test]
fn the_oidc_salt_differs_between_two_processes() -> TestResult {
    match std::env::var_os(SALT_OUTPUT) {
        Some(out) => fs::write(out, content_digest(fingerprint_salt()?))?,
        None => {
            let dir = tempdir()?;
            let first = salt_digest_of_a_new_process(&dir.path().join("first"))?;
            let second = salt_digest_of_a_new_process(&dir.path().join("second"))?;
            assert_ne!(first, second);
        }
    }
    Ok(())
}


#[test]
fn the_audit_log_holds_nothing_recomputable_from_the_oidc_secret() -> TestResult {
    let guesses = ["hunter2", "password", "secret", "swordfish", "rotated"];
    let dir = tempdir()?;
    let yaml = dir.path().join("oidc.yaml");
    fs::write(&yaml, OIDC_TEXT)?;
    let secret_file = dir.path().join("guessed.secret");
    private_file(&secret_file, b"hunter2")?;
    let settings = format!("  oidc: {}\n  oidc_secret_file: {}\n", yaml.display(), secret_file.display());
    let running = live_with(dir, &settings, None)?;
    let first = running.state.oidc.load_full().ok_or("no oidc")?;
    private_file(&secret_file, b"swordfish")?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Applied { .. }));
    let rotated = running.state.oidc.load_full().ok_or("no oidc")?;
    assert!(!Arc::ptr_eq(&first, &rotated));
    let files = OidcFiles {
        zitadel_login: None,
        config: yaml,
        ca_file: None,
        secret_file,
    };
    let log = fs::read_to_string(running.dir.path().join("audit.log"))?;
    assert!(log.contains("config.reload"));
    guesses.iter().try_for_each(|guess| -> TestResult {
        let unsalted = oidc_fingerprint(&[], &files, OIDC_TEXT.as_bytes(), None, guess.as_bytes());
        let fixed_salts = (0..=u8::MAX).map(|byte| oidc_fingerprint(&[byte; SALT_BYTES], &files, OIDC_TEXT.as_bytes(), None, guess.as_bytes()));
        let candidates: Vec<String> = [
            content_digest(guess.as_bytes()),
            unsalted,
            content_digest(format!("{guess}\n").as_bytes()),
        ]
        .into_iter()
        .chain(fixed_salts)
        .collect();
        candidates
            .iter()
            .for_each(|candidate| assert!(!log.contains(candidate.as_str()), "{guess}"));
        assert!(!log.contains(guess));
        Ok(())
    })?;
    assert!(!settings_state_text(&running)?.contains("hunter2"));
    Ok(())
}


fn settings_state_text(running: &Live) -> Result<String, TestError> {
    let settings = build_settings(load_module(&running.module_file)?)?;
    Ok(format!("{:?}", settings_state(&settings)))
}


#[test]
fn settings_are_checked_and_fingerprinted_before_they_exist() -> TestResult {
    let dir = tempdir()?;
    let plain = build_settings(module_in(dir.path(), "")?)?;
    assert!(plain.tls.is_none() && plain.oidc.is_none());
    assert_eq!(plain.fingerprints.keys().collect::<Vec<_>>(), [FINGERPRINT_COMPROMISED, FINGERPRINT_KEY]);
    write_pki(dir.path(), &pki()?)?;
    let secured = build_settings(module_in(dir.path(), &tls_extra(dir.path()))?)?;
    assert!(secured.tls.is_some());
    assert!(secured.fingerprints.contains_key(FINGERPRINT_TLS_CERTIFICATE) && secured.fingerprints.contains_key(FINGERPRINT_TLS_KEY));
    let state = settings_state(&secured);
    assert!(state.contains_key(FINGERPRINT_TLS_KEY) && state.contains_key("name"));
    assert!(!state.values().any(|value| value.contains("PRIVATE KEY")));
    Ok(())
}


#[test]
fn settings_refuse_what_cannot_run() -> TestResult {
    let dir = tempdir()?;
    let exposed_file = dir.path().join("exposed.yaml");
    fs::write(&exposed_file, module_text(dir.path(), "example", "0.0.0.0:0", "")?)?;
    assert!(matches!(
        build_settings(load_module(&exposed_file)?),
        Err(StartupError::PlainHttpRefused(_))
    ));
    let absent = module_in(dir.path(), "")?;
    fs::remove_file(dir.path().join("compromised.txt"))?;
    assert!(matches!(build_settings(absent), Err(StartupError::Io(_))));
    let pair = pki()?;
    write_pki(dir.path(), &pair)?;
    fs::write(dir.path().join("server.key"), pki()?.key)?;
    set_mode(&dir.path().join("server.key"), fixture::OWNER_ONLY)?;
    assert!(matches!(
        build_settings(module_in(dir.path(), &tls_extra(dir.path()))?),
        Err(StartupError::Tls(_))
    ));
    Ok(())
}


#[test]
fn the_loader_names_the_file_and_keeps_the_cause() -> TestResult {
    let dir = tempdir()?;
    assert!(matches!(load_settings(&dir.path().join("none.yaml")), Err(ConfigError::Io { .. })));
    let path = write_module(dir.path(), "  rate_max_requests: 0\n")?;
    let refused = load_settings(&path);
    assert!(refused.is_err_and(|error| error.to_string().contains("must be between 1 and")));
    Ok(())
}


#[test]
fn the_first_load_is_handed_over_then_the_file_is_read() -> TestResult {
    let dir = tempdir()?;
    let path = write_module(dir.path(), "")?;
    let loader = first_then_file(build_settings(load_module(&path)?)?, path.clone());
    fs::write(&path, module_text(dir.path(), "example", LOOPBACK, "  rate_max_requests: 7\n")?)?;
    assert_eq!(loader()?.config.limits.rate_max_requests, RATE_MAX_REQUESTS);
    assert_eq!(loader()?.config.limits.rate_max_requests, ALT_REQUESTS);
    fs::remove_file(&path)?;
    assert!(loader().is_err());
    Ok(())
}


#[test]
fn every_file_the_module_points_at_is_watched() -> TestResult {
    let dir = tempdir()?;
    let plain = build_settings(module_in(dir.path(), "")?)?;
    assert_eq!(watched_files(&dir.path().join("module.yaml"), &plain.config, None).len(), PLAIN_FILES);
    write_pki(dir.path(), &pki()?)?;
    let oidc_yaml = dir.path().join("oidc.yaml");
    fs::write(&oidc_yaml, OIDC_TEXT)?;
    private_file(&dir.path().join("oidc.secret"), b"secret")?;
    let base = format!(
        "{}  oidc: {}\n  oidc_secret_file: {}\n",
        tls_extra(dir.path()),
        oidc_yaml.display(),
        dir.path().join("oidc.secret").display()
    );
    let without_ca = build_settings(module_in(dir.path(), &base)?)?;
    assert_eq!(
        watched_files(&dir.path().join("module.yaml"), &without_ca.config, None).len(),
        WITHOUT_CA_FILES
    );
    fs::write(dir.path().join("ca.pem"), pki()?.certificate)?;
    let with_ca = build_settings(module_in(
        dir.path(),
        &format!("{base}  oidc_ca_file: {}\n", dir.path().join("ca.pem").display()),
    )?)?;
    assert_eq!(watched_files(&dir.path().join("module.yaml"), &with_ca.config, None).len(), WITH_CA_FILES);
    assert!(with_ca.fingerprints.contains_key(FINGERPRINT_OIDC));
    Ok(())
}


#[test]
fn a_listen_address_that_cannot_be_bound_refuses_the_reload_and_nothing_else_applies() -> TestResult {
    let running = live("")?;
    let taken = std::net::TcpListener::bind(LOOPBACK)?;
    let both = module_text(
        running.dir.path(),
        "example",
        &taken.local_addr()?.to_string(),
        "  rate_max_requests: 2\n",
    )?;
    fs::write(&running.module_file, both)?;
    let outcome = reload(&running.engine);
    assert!(matches!(outcome, ReloadOutcome::Refused { ref reason } if reason.contains("`listener`")));
    assert_eq!(running.state.limits.load().rate_max_requests, RATE_MAX_REQUESTS);
    let records = reload_records(running.dir.path())?;
    assert_eq!(records.len(), 1);
    assert!(records.iter().all(|line| line.contains("refused")));
    let current = running.listener.current.lock().map_err(|_| "poisoned")?;
    assert_eq!(current.bound.as_ref().map(|bound| bound.generation), Some(0));
    Ok(())
}


#[test]
fn a_valid_change_applies_and_an_invalid_one_keeps_the_old_value() -> TestResult {
    let running = live("")?;
    rewrite(
        &running,
        "  rate_max_requests: 2\n  max_attempts: 13\n  max_connections_per_source: 15\n  body_read_timeout_seconds: 3\n",
    )?;
    assert_eq!(
        reload(&running.engine),
        ReloadOutcome::Applied {
            keys: vec![
                "settings.body_read_timeout_seconds".to_owned(),
                "settings.max_attempts".to_owned(),
                "settings.max_connections_per_source".to_owned(),
                "settings.rate_max_requests".to_owned()
            ]
        }
    );
    let applied = running.state.limits.load_full();
    assert_eq!(
        (applied.rate_max_requests, applied.max_attempts, applied.max_connections_per_source),
        (LOW_LIMIT, ALT_ATTEMPTS, ALT_CONNECTIONS)
    );
    assert_eq!(applied.body_read_timeout, Duration::from_secs(BODY_SECONDS));
    rewrite(&running, "  rate_max_requests: 0\n")?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Refused { .. }));
    assert_eq!(running.state.limits.load().rate_max_requests, LOW_LIMIT);
    let records = reload_records(running.dir.path())?;
    assert_eq!(records.len(), TWO_RECORDS);
    assert!(records.iter().any(|line| line.contains("applied")) && records.iter().any(|line| line.contains("refused")));
    Ok(())
}


#[test]
fn a_changed_forwarder_list_applies_and_is_audited_and_a_bad_one_keeps_the_old_list() -> TestResult {
    let running = live("")?;
    assert!(running.state.forwarders.load().is_empty());
    rewrite(&running, "  trusted_forwarders: \"10.0.0.0/16, 192.0.2.1\"\n")?;
    assert_eq!(
        reload(&running.engine),
        ReloadOutcome::Applied {
            keys: vec!["settings.trusted_forwarders".to_owned()]
        }
    );
    let applied: Vec<String> = running.state.forwarders.load().iter().map(ToString::to_string).collect();
    assert_eq!(applied, ["10.0.0.0/16".to_owned(), "192.0.2.1/32".to_owned()]);
    assert!(reload_records(running.dir.path())?.iter().any(|line| line.contains("trusted_forwarders")));
    rewrite(&running, "  trusted_forwarders: \"10.0.0.0/16, bogus\"\n")?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Refused { ref reason } if reason.contains("bogus")));
    assert_eq!(running.state.forwarders.load().len(), LISTED_FORWARDERS);
    assert!(reload_records(running.dir.path())?.iter().any(|line| line.contains("refused")));
    Ok(())
}


fn takes(state: &ApiState, source: IpAddr) -> bool {
    admit_source(&state.limiter, &state.limits.load_full(), (state.clock)(), source)
}


#[test]
fn a_lowered_rate_limit_applies_to_the_next_request() -> TestResult {
    let running = live("")?;
    let source = peer()?;
    assert!(takes(&running.state, source));
    rewrite(&running, &format!("  rate_max_requests: {LOW_LIMIT}\n"))?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Applied { .. }));
    assert!(takes(&running.state, source));
    assert!(!takes(&running.state, source));
    rewrite(&running, &format!("  rate_max_requests: {HIGH_LIMIT}\n"))?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Applied { .. }));
    assert!(takes(&running.state, source));
    Ok(())
}


async fn anonymous_statuses(router: &axum::Router, count: u32) -> Result<Vec<StatusCode>, TestError> {
    let mut found = Vec::new();
    for _ in 0..count {
        let mut request = Request::builder().uri("/openapi.json").body(Body::empty())?;
        request.extensions_mut().insert(ConnectInfo(SocketAddr::new(peer()?, 1)));
        found.push(router.clone().oneshot(request).await?.status());
    }
    Ok(found)
}


#[test]
fn the_anonymous_limit_follows_each_reload_and_a_bad_one_keeps_the_old() -> TestResult {
    let wide = format!("  rate_max_requests: {HIGH_LIMIT}\n  rate_window_seconds: {MAX_WINDOW_SECONDS}\n");
    let running = live(&wide)?;
    let runtime = tokio::runtime::Runtime::new()?;
    let ask = |count: u32| runtime.block_on(anonymous_statuses(&running.setup.router, count));
    let open = ask(ALT_REQUESTS)?;
    assert!(open.iter().all(|status| *status == StatusCode::UNAUTHORIZED));
    rewrite(&running, &format!("{wide}  rate_max_anonymous_requests: {LOW_LIMIT}\n"))?;
    assert_eq!(
        reload(&running.engine),
        ReloadOutcome::Applied {
            keys: vec!["settings.rate_max_anonymous_requests".to_owned()]
        }
    );
    let expected = [StatusCode::UNAUTHORIZED, StatusCode::UNAUTHORIZED, StatusCode::TOO_MANY_REQUESTS];
    assert_eq!(ask(LOW_LIMIT + 1)?, expected);
    rewrite(&running, &format!("{wide}  rate_max_anonymous_requests: 0\n"))?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Refused { ref reason } if reason.contains("rate_max_anonymous_requests")));
    assert_eq!(ask(1)?, [StatusCode::TOO_MANY_REQUESTS]);
    rewrite(&running, &format!("{wide}  rate_max_anonymous_requests: {ALT_REQUESTS}\n"))?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Applied { .. }));
    assert_eq!(ask(1)?, [StatusCode::UNAUTHORIZED]);
    rewrite(&running, &wide)?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Applied { .. }));
    assert!(ask(ALT_REQUESTS)?.iter().all(|status| *status == StatusCode::UNAUTHORIZED));
    Ok(())
}


#[test]
fn a_lowered_max_sources_refuses_only_new_keys() -> TestResult {
    let running = live("")?;
    let sources: Vec<IpAddr> = (1..=SOURCES).map(|index| format!("10.0.0.{index}").parse()).collect::<Result<_, _>>()?;
    assert!(sources.iter().all(|source| takes(&running.state, *source)));
    rewrite(&running, "  max_sources: 1\n")?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Applied { .. }));
    assert!(sources.iter().all(|source| takes(&running.state, *source)));
    assert_eq!(running.state.limiter.lock().map_err(|_| "poisoned")?.len(), SOURCES);
    assert!(!takes(&running.state, "10.9.9.9".parse()?));
    assert_eq!(running.state.limiter.lock().map_err(|_| "poisoned")?.len(), SOURCES);
    Ok(())
}


#[test]
fn a_new_compromised_list_applies_and_a_missing_one_is_refused() -> TestResult {
    let running = live("")?;
    assert!(running.state.compromised.load().contains("passwordpassword"));
    fs::write(running.dir.path().join("compromised.txt"), "differentpassword\n")?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Applied { .. }));
    assert!(running.state.compromised.load().contains("differentpassword"));
    assert!(!running.state.compromised.load().contains("passwordpassword"));
    fs::remove_file(running.dir.path().join("compromised.txt"))?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Refused { .. }));
    assert!(running.state.compromised.load().contains("differentpassword"));
    Ok(())
}


const BREAKGLASS_ROLES: &str = r#"[{"name":"breakglass","permissions":["policy.webauthn_required","events.read"]}]"#;


const VIEWER_ROLES: &str = r#"[{"name":"viewer","permissions":["events.read"]}]"#;


#[test]
fn a_roles_file_is_swapped_live_and_a_bad_one_keeps_the_old_catalog() -> TestResult {
    let dir = tempdir()?;
    let roles = dir.path().join("roles.json");
    fs::write(&roles, BREAKGLASS_ROLES)?;
    let running = live_with(dir, &format!("  roles_file: {}\n", roles.display()), None)?;
    assert!(running.state.catalog.load().contains_key("breakglass"));
    assert!(running.state.catalog.load().contains_key("administrator"));
    fs::write(&roles, VIEWER_ROLES)?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Applied { .. }));
    assert!(running.state.catalog.load().contains_key("viewer"));
    assert!(!running.state.catalog.load().contains_key("breakglass"));
    fs::write(&roles, "not json")?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Refused { .. }));
    fs::write(&roles, r#"[{"name":"reader","permissions":[]}]"#)?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Refused { .. }));
    fs::remove_file(&roles)?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Refused { .. }));
    assert!(running.state.catalog.load().contains_key("viewer"));
    let denied = audit_records(running.dir.path())?
        .iter()
        .filter(|record| field(record, "outcome") == "denied")
        .count();
    assert_eq!(denied, REFUSED_ROLES_RELOADS);
    Ok(())
}


#[test]
fn dropping_the_roles_setting_returns_to_the_built_in_catalog_and_the_file_is_watched() -> TestResult {
    let dir = tempdir()?;
    let roles = dir.path().join("roles.json");
    fs::write(&roles, BREAKGLASS_ROLES)?;
    let extra = format!("  roles_file: {}\n", roles.display());
    let settings = build_settings(module_in(dir.path(), &extra)?)?;
    assert!(settings.fingerprints.contains_key(FINGERPRINT_ROLES));
    assert_eq!(FINGERPRINT_ROLES, "file.roles");
    assert!(watched_files(&dir.path().join("module.yaml"), &settings.config, Some(roles.clone())).contains(&roles));
    let running = live_with(tempdir()?, "", None)?;
    assert!(!running.state.catalog.load().contains_key("breakglass"));
    let other = tempdir()?;
    let plain = build_settings(module_in(other.path(), "")?)?;
    assert!(!plain.fingerprints.contains_key(FINGERPRINT_ROLES));
    Ok(())
}


const MAX_ROLES_PROBE: usize = 65;


const LABEL_CHARS: usize = 80;


const GIANT_ROLES_BYTES: usize = 16_777_216;


fn refused_roles_text(text: &str) -> Result<bool, TestError> {
    let dir = tempdir()?;
    let roles = dir.path().join("roles.json");
    fs::write(&roles, VIEWER_ROLES)?;
    let running = live_with(dir, &format!("  roles_file: {}\n", roles.display()), None)?;
    fs::write(&roles, text)?;
    let refused = matches!(reload(&running.engine), ReloadOutcome::Refused { .. });
    Ok(refused && running.state.catalog.load().contains_key("viewer"))
}


#[test]
fn a_roles_file_over_the_caps_or_the_grammar_is_refused_and_the_old_catalog_kept() -> TestResult {
    let many = format!(
        "[{}]",
        (0..MAX_ROLES_PROBE)
            .map(|index| format!(r#"{{"name":"r{index}","permissions":[]}}"#))
            .collect::<Vec<_>>()
            .join(",")
    );
    let huge = format!("[{}]", " ".repeat(usize::try_from(core_auth::rbac::MAX_ROLES_FILE_BYTES)? + 1));
    let giant = format!("[{}]", " ".repeat(GIANT_ROLES_BYTES));
    [
        r#"[{"name":"strict","permissions":["policy.webauthn_requried"]}]"#,
        r#"[{"name":"ops","permissions":[]},{"name":"ops","permissions":[]}]"#,
        r#"[{"name":"-x","permissions":[]}]"#,
        r#"[{"name":"","permissions":[]}]"#,
        "[{\"name\":\"admin\u{200b}istrator\",\"permissions\":[]}]",
        r#"[{"name":"admin\u200bistrator","permissions":[]}]"#,
        r#"[{"name":"ops","permissions":["events\u002eread"]}]"#,
        many.as_str(),
        huge.as_str(),
        giant.as_str(),
    ]
    .iter()
    .try_for_each(|text| {
        assert!(refused_roles_text(text)?, "{}", text.chars().take(LABEL_CHARS).collect::<String>());
        Ok::<(), TestError>(())
    })?;
    Ok(())
}


fn open_session(running: &Live, user: &str, roles: &[&str]) -> TestResult {
    let mut auth = running.state.auth.lock().map_err(|_| "poisoned")?;
    auth.accounts.insert(
        user.to_owned(),
        core_auth::model::Account {
            username: user.to_owned(),
            password_hash: "!external".to_owned(),
            roles: roles.iter().map(|role| (*role).to_owned()).collect(),
            totp: None,
            sessions_valid_after: None,
        },
    );
    core_auth::session::create_session(&mut auth.sessions, user, time::OffsetDateTime::now_utc(), core_auth::random::os_random)?;
    Ok(())
}


fn open_sessions(running: &Live) -> Result<Vec<String>, TestError> {
    let auth = running.state.auth.lock().map_err(|_| "poisoned")?;
    Ok(auth.sessions.values().map(|session| session.user.clone()).collect())
}


#[test]
fn a_roles_reload_revokes_the_sessions_whose_grants_changed_and_audits_it() -> TestResult {
    let dir = tempdir()?;
    let roles = dir.path().join("roles.json");
    fs::write(&roles, VIEWER_ROLES)?;
    let running = live_with(dir, &format!("  roles_file: {}\n", roles.display()), None)?;
    open_session(&running, "vera", &["viewer"])?;
    open_session(&running, "bob", &["reader"])?;
    open_session(&running, "dave", &["viewer", "reader"])?;
    fs::write(
        &roles,
        r#"[{"name":"viewer","permissions":["events.read"]},{"name":"extra","permissions":[]}]"#,
    )?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Applied { .. }));
    let mut kept = open_sessions(&running)?;
    kept.sort();
    assert_eq!(kept, ["bob", "dave", "vera"]);
    fs::write(
        &roles,
        r#"[{"name":"viewer","permissions":["events.read","alerts.read","policy.webauthn_required"]}]"#,
    )?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Applied { .. }));
    assert_eq!(open_sessions(&running)?, ["bob"]);
    let recorded: Vec<String> = audit_records(running.dir.path())?
        .iter()
        .map(|record| diff_of(record).to_owned())
        .collect();
    assert_eq!(
        recorded
            .iter()
            .filter(|diff| diff.contains("roles_reloaded") && diff.contains("2 account"))
            .count(),
        1
    );
    Ok(())
}


#[test]
fn a_roles_reload_revokes_sessions_of_a_dropped_role_and_of_an_unknown_account() -> TestResult {
    let dir = tempdir()?;
    let roles = dir.path().join("roles.json");
    fs::write(&roles, VIEWER_ROLES)?;
    let running = live_with(dir, &format!("  roles_file: {}\n", roles.display()), None)?;
    open_session(&running, "vera", &["viewer"])?;
    open_session(&running, "bob", &["reader"])?;
    running.state.auth.lock().map_err(|_| "poisoned")?.accounts.remove("bob");
    fs::write(&roles, "[]")?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Applied { .. }));
    assert!(open_sessions(&running)?.is_empty());
    Ok(())
}


#[test]
fn a_revocation_with_a_failing_audit_still_revokes_and_is_only_logged() -> TestResult {
    let dir = tempdir()?;
    let roles = dir.path().join("roles.json");
    fs::write(&roles, VIEWER_ROLES)?;
    let running = live_with(dir, &format!("  roles_file: {}\n", roles.display()), None)?;
    open_session(&running, "vera", &["viewer"])?;
    fs::write(&roles, "[]")?;
    let settings = build_settings(load_module(&running.module_file)?)?;
    running.state.audit.state.lock().map_err(|_| "poisoned")?.poisoned = true;
    switch_authorisation(&running.state, &test_context(), &settings);
    assert!(open_sessions(&running)?.is_empty());
    assert!(!running.state.catalog.load().contains_key("viewer"));
    Ok(())
}


#[test]
fn a_reload_that_leaves_the_roles_alone_revokes_nothing_and_swaps_the_catalog_with_the_oidc_runtime() -> TestResult {
    let dir = tempdir()?;
    let roles = dir.path().join("roles.json");
    fs::write(&roles, VIEWER_ROLES)?;
    let running = live_with(dir, &format!("  roles_file: {}\n", roles.display()), None)?;
    open_session(&running, "vera", &["viewer"])?;
    rewrite(&running, &format!("  roles_file: {}\n  log_level: warn\n", roles.display()))?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Applied { .. }));
    assert_eq!(open_sessions(&running)?, ["vera"]);
    assert!(running.state.catalog.load().contains_key("viewer"));
    assert!(audit_records(running.dir.path())?
        .iter()
        .all(|record| !diff_of(record).contains("roles_reloaded")));
    Ok(())
}


#[test]
fn the_log_level_follows_the_file_and_a_gone_handle_is_only_logged() -> TestResult {
    let (dispatch, handle) = reloadable_dispatch(tracing_subscriber::fmt::writer::BoxMakeWriter::new(std::io::sink), DEFAULT_LOG_LEVEL);
    let probe = handle.clone();
    let running = live_with(tempdir()?, "", Some(handle))?;
    rewrite(&running, "  log_level: debug\n")?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Applied { .. }));
    assert_eq!(probe.with_current(|level| *level)?, LevelFilter::DEBUG);
    drop(dispatch);
    rewrite(&running, "  log_level: warn\n")?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Applied { .. }));
    rewrite(&running, "  log_level: shout\n")?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Refused { .. }));
    Ok(())
}


#[test]
fn the_oidc_runtime_is_swapped_only_when_its_files_change() -> TestResult {
    let dir = tempdir()?;
    let oidc_yaml = dir.path().join("oidc.yaml");
    fs::write(&oidc_yaml, OIDC_TEXT)?;
    private_file(&dir.path().join("oidc.secret"), b"secret")?;
    let oidc = format!(
        "  oidc: {}\n  oidc_secret_file: {}\n",
        oidc_yaml.display(),
        dir.path().join("oidc.secret").display()
    );
    let running = live_with(dir, &oidc, None)?;
    let first = running.state.oidc.load_full().ok_or("no oidc")?;
    rewrite(&running, &format!("{oidc}  rate_max_requests: 9\n"))?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Applied { .. }));
    assert!(Arc::ptr_eq(&first, &running.state.oidc.load_full().ok_or("no oidc")?));
    fs::write(&oidc_yaml, OTHER_OIDC_TEXT)?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Applied { .. }));
    let swapped = running.state.oidc.load_full().ok_or("no oidc")?;
    assert!(!Arc::ptr_eq(&first, &swapped));
    assert_eq!(swapped.config.issuer, "https://other.example");
    fs::write(&oidc_yaml, "issuer: http://insecure.example\n")?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Refused { .. }));
    assert!(Arc::ptr_eq(&swapped, &running.state.oidc.load_full().ok_or("no oidc")?));
    rewrite(&running, "")?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Applied { .. }));
    assert!(running.state.oidc.load().is_none());
    rewrite(&running, &oidc)?;
    fs::write(&oidc_yaml, OIDC_TEXT)?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Applied { .. }));
    assert!(running.state.oidc.load().is_some());
    Ok(())
}


fn oidc_settings(dir: &Path, secret: &str) -> Result<String, TestError> {
    let oidc_yaml = dir.join("oidc.yaml");
    if !oidc_yaml.exists() {
        fs::write(&oidc_yaml, OIDC_TEXT)?;
    }
    let secret_file = dir.join(secret);
    if !secret_file.exists() {
        private_file(&secret_file, b"secret")?;
    }
    Ok(format!(
        "  oidc: {}\n  oidc_secret_file: {}\n",
        oidc_yaml.display(),
        secret_file.display()
    ))
}


#[test]
fn a_changed_oidc_secret_path_or_content_swaps_the_runtime() -> TestResult {
    let dir = tempdir()?;
    let first_settings = oidc_settings(dir.path(), "first.secret")?;
    let second_settings = oidc_settings(dir.path(), "second.secret")?;
    let running = live_with(dir, &first_settings, None)?;
    let first = running.state.oidc.load_full().ok_or("no oidc")?;
    rewrite(&running, &second_settings)?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Applied { .. }));
    let moved = running.state.oidc.load_full().ok_or("no oidc")?;
    assert!(!Arc::ptr_eq(&first, &moved));
    assert_ne!(first.fingerprint, moved.fingerprint);
    private_file(&running.dir.path().join("second.secret"), b"rotated")?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Applied { .. }));
    let rotated = running.state.oidc.load_full().ok_or("no oidc")?;
    assert!(!Arc::ptr_eq(&moved, &rotated));
    assert_ne!(moved.fingerprint, rotated.fingerprint);
    let secret = (rotated.resolve)(&rotated.config.client_secret)?;
    assert_eq!(secrecy::ExposeSecret::expose_secret(&secret), "rotated");
    assert!(matches!(reload(&running.engine), ReloadOutcome::Unchanged));
    Ok(())
}


#[test]
fn a_group_readable_oidc_secret_refuses_the_reload_and_names_the_file() -> TestResult {
    let dir = tempdir()?;
    let first_settings = oidc_settings(dir.path(), "first.secret")?;
    let loose_settings = oidc_settings(dir.path(), "loose.secret")?;
    set_mode(&dir.path().join("loose.secret"), WORLD_READABLE)?;
    let running = live_with(dir, &first_settings, None)?;
    let first = running.state.oidc.load_full().ok_or("no oidc")?;
    rewrite(&running, &loose_settings)?;
    let outcome = reload(&running.engine);
    if cfg!(unix) {
        assert!(matches!(outcome, ReloadOutcome::Refused { ref reason } if reason.contains("loose.secret")));
        assert!(Arc::ptr_eq(&first, &running.state.oidc.load_full().ok_or("no oidc")?));
    }
    Ok(())
}


#[test]
fn a_group_readable_tls_key_is_refused_by_name() -> TestResult {
    let dir = tempdir()?;
    write_pki(dir.path(), &pki()?)?;
    set_mode(&dir.path().join("server.key"), WORLD_READABLE)?;
    let refused = build_settings(module_in(dir.path(), &tls_extra(dir.path()))?);
    if cfg!(unix) {
        let message = refused.err().ok_or("accepted")?.to_string();
        assert!(message.contains("server.key") && !message.contains("audit log"), "{message}");
    }
    Ok(())
}


#[test]
fn a_new_certificate_pair_is_swapped_and_a_bad_one_is_refused() -> TestResult {
    let dir_again = tempdir()?;
    write_pki(dir_again.path(), &pki()?)?;
    let extra = tls_extra(dir_again.path());
    let running_again = live_with(dir_again, &extra, None)?;
    let live_tls = running_again.tls.clone().ok_or("no tls")?;
    let before = live_tls.get_inner();
    write_pki(running_again.dir.path(), &pki()?)?;
    assert!(matches!(reload(&running_again.engine), ReloadOutcome::Applied { .. }));
    let after = live_tls.get_inner();
    assert!(!Arc::ptr_eq(&before, &after));
    fs::write(running_again.dir.path().join("server.key"), pki()?.key)?;
    set_mode(&running_again.dir.path().join("server.key"), fixture::OWNER_ONLY)?;
    assert!(matches!(reload(&running_again.engine), ReloadOutcome::Refused { .. }));
    assert!(Arc::ptr_eq(&after, &live_tls.get_inner()));
    write_pki(running_again.dir.path(), &pki()?)?;
    set_mode(&running_again.dir.path().join("server.key"), WORLD_READABLE)?;
    let outcome = reload(&running_again.engine);
    assert_eq!(matches!(outcome, ReloadOutcome::Refused { .. }), cfg!(unix));
    assert_eq!(Arc::ptr_eq(&after, &live_tls.get_inner()), cfg!(unix));
    Ok(())
}


#[test]
fn state_built_from_a_fixture_still_reads_default_limits() -> TestResult {
    let fx = fixture()?;
    assert_eq!(
        fx.state.limits.load().max_connections_per_source,
        fx.config.limits.max_connections_per_source
    );
    assert!(fx.dir.path().is_dir());
    drop(fx.router.clone());
    Ok(())
}


async fn eventually<Check, Pending>(mut check: Check) -> Result<bool, TestError>
where
    Check: FnMut() -> Pending,
    Pending: Future<Output = Result<bool, TestError>>,
{
    let mut done = false;
    let mut attempts = 0;
    while !done && attempts < POLLS {
        done = check().await?;
        attempts += 1;
        if !done {
            tokio::time::sleep(POLL_PAUSE).await;
        }
    }
    Ok(done)
}


async fn guarded<Output>(step: &'static str, work: impl Future<Output = Output>) -> Result<Output, TestError> {
    tokio::time::timeout(HANG_GUARD, work)
        .await
        .map_err(|_| format!("hang guard: {step} did not finish").into())
}


async fn status_of(address: SocketAddr) -> Result<String, TestError> {
    let mut stream = guarded("connect", TcpStream::connect(address)).await??;
    stream.write_all(HEALTH_REQUEST.as_bytes()).await?;
    let mut bytes = Vec::new();
    guarded("status read", stream.read_to_end(&mut bytes)).await??;
    Ok(String::from_utf8_lossy(&bytes).lines().next().map_or_else(String::new, str::to_owned))
}


fn start_module(path: &Path) -> (SharedListener, tokio::task::JoinHandle<Result<(), StartupError>>) {
    let listener = new_listener();
    let running = listener.clone();
    let arguments = vec![path.display().to_string()];
    (
        listener,
        tokio::spawn(async move { run_module(&arguments, extra_router(), extra_access(), vec![], &[], running, None).await }),
    )
}


async fn listening(listener: &SharedListener) -> Result<SocketAddr, TestError> {
    Ok(guarded("listening", listening_address(listener)).await?.ok_or("server did not start")?)
}


#[tokio::test]
async fn editing_the_module_file_changes_the_running_server() -> TestResult {
    let dir = tempdir()?;
    let path = write_module(dir.path(), &format!("  rate_max_requests: {HIGH_LIMIT}\n"))?;
    let (listener, task) = start_module(&path);
    let address = listening(&listener).await?;
    assert!(status_of(address).await?.contains("401"));
    let taken = std::net::TcpListener::bind(LOOPBACK)?;
    fs::write(
        &path,
        module_text(
            dir.path(),
            "example",
            &taken.local_addr()?.to_string(),
            &format!("  rate_max_requests: {LOW_LIMIT}\n"),
        )?,
    )?;
    let directory = dir.path();
    let refused = eventually(|| async move { Ok(reload_records(directory)?.iter().any(|line| line.contains("refused"))) }).await?;
    assert!(refused);
    assert!(status_of(address).await?.contains("401"));
    assert!(status_of(address).await?.contains("401"));
    assert!(status_of(address).await?.contains("401"));
    fs::write(
        &path,
        module_text(dir.path(), "example", LOOPBACK, &format!("  rate_max_requests: {LOW_LIMIT}\n"))?,
    )?;
    let limited = eventually(|| async move { Ok(status_of(address).await?.contains("429")) }).await?;
    assert!(limited);
    stop_listener(&listener, None);
    assert!(guarded("server task", task).await??.is_ok());
    Ok(())
}


#[tokio::test]
async fn a_forwarder_listed_at_startup_must_name_the_client() -> TestResult {
    let dir = tempdir()?;
    let path = write_module(dir.path(), "  trusted_forwarders: \"127.0.0.1\"\n")?;
    let (listener, task) = start_module(&path);
    let address = listening(&listener).await?;
    assert!(status_of(address).await?.contains("400"));
    stop_listener(&listener, None);
    assert!(guarded("server task", task).await??.is_ok());
    Ok(())
}


#[cfg(unix)]
#[tokio::test]
async fn sighup_reloads_the_module_file() -> TestResult {
    let dir = tempdir()?;
    let path = write_module(dir.path(), &format!("  rate_max_requests: {HIGH_LIMIT}\n"))?;
    let (listener, task) = start_module(&path);
    let address = listening(&listener).await?;
    assert!(status_of(address).await?.contains("401"));
    fs::write(
        &path,
        module_text(dir.path(), "example", LOOPBACK, &format!("  rate_max_requests: {LOW_LIMIT}\n"))?,
    )?;
    signal_hook::low_level::raise(signal_hook::consts::SIGHUP)?;
    let limited = eventually(|| async move { Ok(status_of(address).await?.contains("429")) }).await?;
    assert!(limited);
    stop_listener(&listener, None);
    assert!(guarded("server task", task).await??.is_ok());
    Ok(())
}


async fn presented_certificate(address: SocketAddr, trusted: &[&Pki]) -> Result<(TlsStream<TcpStream>, CertificateDer<'static>), TestError> {
    let mut roots = RootCertStore::empty();
    trusted.iter().try_for_each(|material| roots.add(material.der.clone()))?;
    let mut config = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_protocol_versions(&[&TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let stream = TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from(LOCALHOST_NAME)?, TcpStream::connect(address).await?)
        .await?;
    let certificate = stream
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|chain| chain.first())
        .ok_or("no certificate")?
        .clone();
    Ok((stream, certificate))
}


#[tokio::test]
async fn a_replaced_certificate_serves_new_handshakes_and_spares_open_connections() -> TestResult {
    let dir = tempdir()?;
    let (first, second) = (pki()?, pki()?);
    write_pki(dir.path(), &first)?;
    let path = write_module(dir.path(), &tls_extra(dir.path()))?;
    let (listener, task) = start_module(&path);
    let address = listening(&listener).await?;
    let (mut open, seen) = presented_certificate(address, &[&first, &second]).await?;
    assert_eq!(seen, first.der);
    write_pki(dir.path(), &second)?;
    let (first_ref, second_ref) = (&first, &second);
    let swapped = eventually(|| async move { Ok(presented_certificate(address, &[first_ref, second_ref]).await?.1 == second_ref.der) }).await?;
    assert!(swapped);
    open.write_all(HEALTH_REQUEST.as_bytes()).await?;
    let mut bytes = Vec::new();
    guarded("open read", open.read_to_end(&mut bytes)).await??;
    assert!(String::from_utf8_lossy(&bytes).starts_with("HTTP/1.1 401"));
    let directory = dir.path();
    let before = reload_records(directory)?.iter().filter(|line| line.contains("refused")).count();
    fs::write(directory.join("server.key"), first.key.as_bytes())?;
    let refused =
        eventually(|| async move { Ok(reload_records(directory)?.iter().filter(|line| line.contains("refused")).count() > before) }).await?;
    assert!(refused);
    assert_eq!(presented_certificate(address, &[&first, &second]).await?.1, second.der);
    stop_listener(&listener, None);
    assert!(guarded("server task", task).await??.is_ok());
    Ok(())
}


const PLAIN_AGAIN: u64 = 2;


const RETIRED: u64 = 2;


const NEWEST: u64 = 3;


const SLOW_LOGIN: &str =
    "POST /auth/login HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n";


const PARTIAL_HEADERS: &str = "GET /health HTTP/1.1\r\nHost: localhost\r\n";


const PATIENT: &str = "  header_read_timeout_seconds: 3600\n  body_read_timeout_seconds: 3600\n";


const SHORT_HEADER_TIMEOUT: &str = "  header_read_timeout_seconds: 1\n";


const PROBE_PAUSE: Duration = Duration::from_secs(5);


const SECOND_LOOPBACK: &str = "127.0.0.2";


fn held_address() -> Result<(std::net::TcpListener, String), TestError> {
    let holder = std::net::TcpListener::bind(LOOPBACK)?;
    let address = format!("{SECOND_LOOPBACK}:{}", holder.local_addr()?.port());
    Ok((holder, address))
}


fn generation_of(listener: &SharedListener) -> Result<Option<u64>, TestError> {
    let current = listener.current.lock().map_err(|_| "poisoned")?;
    Ok(current.bound.as_ref().map(|bound| bound.generation))
}


async fn landed(listener: &SharedListener, old: SocketAddr) -> Result<SocketAddr, TestError> {
    let new = listening(listener).await?;
    assert_ne!(new, old);
    Ok(new)
}


fn refusals(dir: &Path) -> Result<usize, TestError> {
    Ok(reload_records(dir)?.iter().filter(|line| line.contains("refused")).count())
}


async fn refused_after(dir: &Path, before: usize) -> Result<bool, TestError> {
    let mut seen = false;
    let mut attempts = 0;
    while !seen && attempts < HANG_POLLS {
        seen = refusals(dir)? > before;
        attempts += 1;
        if !seen {
            tokio::time::sleep(POLL_PAUSE).await;
        }
    }
    Ok(seen)
}


async fn move_listen(listener: &SharedListener, dir: &Path, path: &Path, extra: &str, old: SocketAddr) -> Result<SocketAddr, TestError> {
    let mut moved = None;
    let mut holders = Vec::new();
    let mut attempts = 0;
    while moved.is_none() && attempts < MOVE_ATTEMPTS {
        let before = refusals(dir)?;
        let (holder, address) = held_address()?;
        holders.push(holder);
        fs::write(path, module_text(dir, "example", &address, extra)?)?;
        let switched = tokio::select! {
            () = listener.switched.notified() => true,
            seen = refused_after(dir, before) => !seen?,
        };
        moved = if switched { Some(landed(listener, old).await?) } else { None };
        attempts += 1;
    }
    Ok(moved.ok_or("every attempted address was refused")?)
}


async fn at_generation(listener: &SharedListener, wanted: u64) -> Result<(), TestError> {
    let watched = listener;
    let reached = eventually(|| async move { Ok(generation_of(watched)? == Some(wanted)) }).await?;
    assert!(reached);
    Ok(())
}


#[tokio::test]
async fn a_moved_listen_serves_on_the_new_port_and_frees_the_old_one() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("module.yaml");
    fs::write(&path, module_text(dir.path(), "example", LOOPBACK, "")?)?;
    let (listener, task) = start_module(&path);
    let old = listening(&listener).await?;
    assert!(status_of(old).await?.contains("401"));
    let new = move_listen(&listener, dir.path(), &path, "", old).await?;
    assert!(status_of(new).await?.contains("401"));
    assert!(TcpStream::connect(old).await.is_err());
    assert_eq!(generation_of(&listener)?, Some(1));
    stop_listener(&listener, None);
    assert!(guarded("server task", task).await??.is_ok());
    Ok(())
}


#[tokio::test]
async fn a_request_in_flight_finishes_on_the_old_listener() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("module.yaml");
    fs::write(&path, module_text(dir.path(), "example", LOOPBACK, PATIENT)?)?;
    let (listener, task) = start_module(&path);
    let old = listening(&listener).await?;
    let mut open = TcpStream::connect(old).await?;
    open.write_all(SLOW_LOGIN.as_bytes()).await?;
    let held = current_handle(&listener);
    let held_ref = &held;
    let accepted = eventually(|| async move { Ok(held_ref.connection_count() == 1) }).await?;
    assert!(accepted);
    let new = move_listen(&listener, dir.path(), &path, PATIENT, old).await?;
    assert!(status_of(new).await?.contains("401"));
    assert!(TcpStream::connect(old).await.is_err());
    open.write_all(b"{}").await?;
    let mut bytes = Vec::new();
    guarded("held response", open.read_to_end(&mut bytes)).await??;
    assert!(String::from_utf8_lossy(&bytes).starts_with("HTTP/1.1 4"));
    stop_listener(&listener, None);
    assert!(guarded("server task", task).await??.is_ok());
    Ok(())
}


async fn closes_a_partial_request(address: SocketAddr) -> Result<bool, TestError> {
    let mut stream = TcpStream::connect(address).await?;
    stream.write_all(PARTIAL_HEADERS.as_bytes()).await?;
    let mut bytes = Vec::new();
    Ok(tokio::time::timeout(PROBE_PAUSE, stream.read_to_end(&mut bytes)).await.is_ok())
}


#[tokio::test]
async fn a_changed_header_timeout_applies_to_new_connections_on_the_same_address() -> TestResult {
    let dir = tempdir()?;
    let path = write_module(dir.path(), PATIENT)?;
    let (listener, task) = start_module(&path);
    let address = listening(&listener).await?;
    fs::write(&path, module_text(dir.path(), "example", LOOPBACK, SHORT_HEADER_TIMEOUT)?)?;
    at_generation(&listener, 1).await?;
    let closed = eventually(|| async move { closes_a_partial_request(address).await }).await?;
    assert!(closed);
    assert!(status_of(address).await?.contains("401"));
    stop_listener(&listener, None);
    assert!(guarded("server task", task).await??.is_ok());
    Ok(())
}


#[tokio::test]
async fn tls_turned_on_then_off_changes_what_new_connections_get() -> TestResult {
    let dir = tempdir()?;
    let pair = pki()?;
    write_pki(dir.path(), &pair)?;
    let path = write_module(dir.path(), "")?;
    let (listener, task) = start_module(&path);
    let address = listening(&listener).await?;
    assert!(status_of(address).await?.contains("401"));
    fs::write(&path, module_text(dir.path(), "example", LOOPBACK, &tls_extra(dir.path()))?)?;
    let pair_ref = &pair;
    let secured = eventually(|| async move {
        Ok(presented_certificate(address, &[pair_ref])
            .await
            .is_ok_and(|(_, seen)| seen == pair_ref.der))
    })
    .await?;
    assert!(secured);
    fs::write(&path, module_text(dir.path(), "example", LOOPBACK, "")?)?;
    let plain = eventually(|| async move { Ok(status_of(address).await.is_ok_and(|line| line.contains("401"))) }).await?;
    assert!(plain);
    assert_eq!(generation_of(&listener)?, Some(PLAIN_AGAIN));
    stop_listener(&listener, None);
    assert!(guarded("server task", task).await??.is_ok());
    Ok(())
}


#[tokio::test]
async fn a_moved_watched_file_is_watched_from_the_next_reload_on() -> TestResult {
    let dir = tempdir()?;
    let lists = dir.path().join("lists");
    fs::create_dir(&lists)?;
    fs::write(lists.join("moved.txt"), "passwordpassword\n")?;
    let path = write_module(dir.path(), "")?;
    let (listener, task) = start_module(&path);
    listening(&listener).await?;
    let text = module_text(dir.path(), "example", LOOPBACK, "")?.replace("compromised.txt", "lists/moved.txt");
    fs::write(&path, text)?;
    let directory = dir.path();
    let moved = eventually(|| async move { Ok(reload_records(directory)?.iter().any(|line| line.contains("applied"))) }).await?;
    assert!(moved);
    let moved_list = lists.join("moved.txt");
    let mut attempt = usize::MIN;
    let followed = eventually(|| {
        attempt += 1;
        let (file, entry) = (moved_list.clone(), format!("another-password-entry-{attempt}\n"));
        async move {
            if attempt % QUIET_POLLS == 1 {
                fs::write(&file, entry)?;
            }
            Ok(reload_records(directory)?.iter().filter(|line| line.contains("applied")).count() > 1)
        }
    })
    .await?;
    assert!(followed);
    stop_listener(&listener, None);
    assert!(guarded("server task", task).await??.is_ok());
    Ok(())
}


#[test]
fn the_file_watch_needs_its_engine_and_reports_unwatchable_directories() -> TestResult {
    let empty = Rewatch::default();
    assert!(matches!(rewatch(&empty, vec![PathBuf::from("x")]), Err(StartupError::EngineGone)));
    let running = live("")?;
    let missing = vec![running.dir.path().join("absent").join("file.txt")];
    assert!(matches!(rewatch(&running.setup.rewatch, missing), Err(StartupError::Watch(_))));
    let settings = build_settings(load_module(&running.module_file)?)?;
    follow_files(&empty, &running.module_file, &settings);
    assert!(rewatch(&running.setup.rewatch, watched_files(&running.module_file, &settings.config, None)).is_ok());
    Ok(())
}


#[test]
fn a_moved_accounts_store_is_checked_first_and_a_bad_one_is_refused() -> TestResult {
    let running = live("")?;
    let directory = running.dir.path();
    let original = running.state.store_path.load_full();
    private_file(&directory.join("bad.json"), b"not json")?;
    let plain = module_text(directory, "example", LOOPBACK, "")?;
    fs::write(&running.module_file, plain.replace("accounts.json", "bad.json"))?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Refused { ref reason } if reason.contains("`accounts_store`")));
    assert_eq!(running.state.store_path.load_full(), original);
    fs::write(&running.module_file, plain.replace("accounts.json", "absent.json"))?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Refused { ref reason } if reason.contains("`accounts_store`")));
    assert!(!directory.join("absent.json").exists() && !directory.join("absent.json.lock").exists());
    assert_eq!(running.state.store_path.load_full(), original);
    save_store_file(&directory.join("moved.json"), &AccountMap::new(), &CredentialMap::new(), os_random)?;
    set_mode(&directory.join("moved.json"), OWNER_ONLY)?;
    fs::write(&running.module_file, plain.replace("accounts.json", "moved.json"))?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Applied { .. }));
    assert_eq!(*running.state.store_path.load_full(), directory.join("moved.json"));
    assert_eq!(reload_records(directory)?.len(), FOUR_RECORDS);
    Ok(())
}


#[test]
fn a_moved_audit_log_is_recorded_in_both_files_and_a_bad_one_is_refused() -> TestResult {
    let running = live("")?;
    let directory = running.dir.path();
    private_file(&directory.join("bad.log"), b"not a record\n")?;
    let plain = module_text(directory, "example", LOOPBACK, "")?;
    fs::write(&running.module_file, plain.replace("audit.log", "bad.log"))?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Refused { ref reason } if reason.contains("`audit_log`")));
    fs::write(&running.module_file, plain.replace("audit.log", "moved.log"))?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Applied { .. }));
    let old_log = fs::read_to_string(directory.join("audit.log"))?;
    assert!(old_log.contains("refused") && old_log.contains("applied") && !old_log.contains("audit_log moved"));
    let new_log = fs::read_to_string(directory.join("moved.log"))?;
    assert!(new_log.contains("audit_log moved from") && new_log.contains("moved.log"));
    fs::write(&running.module_file, plain.replace("audit.log", "moved.log") + "  rate_max_requests: 2\n")?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Applied { .. }));
    assert_eq!(fs::read_to_string(directory.join("audit.log"))?, old_log);
    assert_eq!(fs::read_to_string(directory.join("moved.log"))?.lines().count(), TWO_RECORDS);
    assert!(verify(BufReader::new(fs::File::open(directory.join("moved.log"))?), None).is_ok());
    Ok(())
}


#[test]
fn a_switch_without_a_matching_prepared_log_changes_nothing_and_a_failing_new_log_is_only_logged() -> TestResult {
    let running = live("")?;
    let directory = running.dir.path();
    let settings = build_settings(load_module(&running.module_file)?)?;
    let context = ReloadContext {
        actor_id: "test".to_owned(),
        tenant: "default".to_owned(),
        module: "example".to_owned(),
        target: "module.yaml".to_owned(),
        origin: "test".to_owned(),
    };
    let current = Mutex::new(directory.join("audit.log"));
    switch_audit(&running.state, &context, &current, &Mutex::new(None), &settings);
    assert_eq!(*current.lock().map_err(|_| "poisoned")?, directory.join("audit.log"));
    let read_only = PreparedAudit {
        path: settings.config.audit_log.clone(),
        state: LogState {
            writer: fs::File::open(directory.join("compromised.txt"))?,
            head: GENESIS_HASH.to_owned(),
            poisoned: false,
        },
    };
    switch_audit(&running.state, &context, &current, &Mutex::new(Some(read_only)), &settings);
    assert_eq!(*current.lock().map_err(|_| "poisoned")?, settings.config.audit_log);
    Ok(())
}


async fn audit_health(router: &axum::Router) -> Result<StatusCode, TestError> {
    let mut request = Request::builder().uri("/health/audit").body(Body::empty())?;
    request.extensions_mut().insert(ConnectInfo(SocketAddr::new(peer()?, 1)));
    Ok(router.clone().oneshot(request).await?.status())
}


async fn refused_request(router: &axum::Router) -> Result<StatusCode, TestError> {
    anonymous_statuses(router, 1).await?.pop().ok_or_else(|| "no status".into())
}


fn prepared_log(settings: &ApiSettings, writer: fs::File) -> Mutex<Option<PreparedAudit>> {
    Mutex::new(Some(PreparedAudit {
        path: settings.config.audit_log.clone(),
        state: LogState {
            writer,
            head: GENESIS_HASH.to_owned(),
            poisoned: false,
        },
    }))
}


#[test]
fn the_audit_health_follows_the_log_in_use_across_switches() -> TestResult {
    let running = live("")?;
    let (directory, router) = (running.dir.path(), &running.setup.router);
    let runtime = tokio::runtime::Runtime::new()?;
    let settings = build_settings(load_module(&running.module_file)?)?;
    let context = ReloadContext {
        actor_id: "test".to_owned(),
        tenant: "default".to_owned(),
        module: "example".to_owned(),
        target: "module.yaml".to_owned(),
        origin: "test".to_owned(),
    };
    assert_eq!(runtime.block_on(audit_health(router))?, StatusCode::OK);
    running.state.audit.state.lock().map_err(|_| "poisoned")?.writer = fs::File::open(directory.join("compromised.txt"))?;
    assert_eq!(runtime.block_on(refused_request(router))?, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(runtime.block_on(audit_health(router))?, StatusCode::SERVICE_UNAVAILABLE);
    let current = Mutex::new(directory.join("audit.log"));
    let sound = prepared_log(&settings, fs::File::create(directory.join("sound.log"))?);
    switch_audit(&running.state, &context, &current, &sound, &settings);
    assert_eq!(runtime.block_on(audit_health(router))?, StatusCode::OK);
    assert_eq!(runtime.block_on(refused_request(router))?, StatusCode::UNAUTHORIZED);
    let failing = prepared_log(&settings, fs::File::open(directory.join("compromised.txt"))?);
    switch_audit(&running.state, &context, &current, &failing, &settings);
    assert_eq!(runtime.block_on(audit_health(router))?, StatusCode::SERVICE_UNAVAILABLE);
    Ok(())
}


#[test]
fn a_reload_cannot_leave_a_log_that_refuses_its_own_record_so_the_health_stays_503() -> TestResult {
    let running = live("")?;
    let (directory, router) = (running.dir.path(), &running.setup.router);
    let runtime = tokio::runtime::Runtime::new()?;
    running.state.audit.state.lock().map_err(|_| "poisoned")?.writer = fs::File::open(directory.join("compromised.txt"))?;
    assert_eq!(runtime.block_on(refused_request(router))?, StatusCode::INTERNAL_SERVER_ERROR);
    let text = fs::read_to_string(&running.module_file)?;
    fs::write(&running.module_file, text.replace("audit.log", "sound.log"))?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Refused { .. }));
    assert_eq!(runtime.block_on(audit_health(router))?, StatusCode::SERVICE_UNAVAILABLE);
    Ok(())
}


#[test]
fn a_writer_panic_then_a_reload_swap_leaves_a_log_that_appends() -> TestResult {
    let running = live("")?;
    let directory = running.dir.path();
    let settings = build_settings(load_module(&running.module_file)?)?;
    let context = ReloadContext {
        actor_id: "test".to_owned(),
        tenant: "default".to_owned(),
        module: "example".to_owned(),
        target: "module.yaml".to_owned(),
        origin: "test".to_owned(),
    };
    std::thread::scope(|scope| {
        let _panicked = scope
            .spawn(|| {
                let _guard = running.state.audit.state.lock();
                assert!(running.state.audit.state.is_poisoned(), "poison the writer lock");
            })
            .join();
    });
    assert!(running.state.audit.state.is_poisoned());
    let swapped = directory.join("swapped.log");
    let fresh = PreparedAudit {
        path: settings.config.audit_log.clone(),
        state: LogState {
            writer: fs::OpenOptions::new().create(true).append(true).open(&swapped)?,
            head: GENESIS_HASH.to_owned(),
            poisoned: false,
        },
    };
    let current = Mutex::new(directory.join("audit.log"));
    switch_audit(&running.state, &context, &current, &Mutex::new(Some(fresh)), &settings);
    assert!(!running.state.audit.state.is_poisoned());
    assert_eq!(verify(std::io::BufReader::new(fs::File::open(&swapped)?), None)?.records, 1);
    Ok(())
}


#[test]
fn the_first_server_refuses_a_plain_public_address_and_an_address_in_use() -> TestResult {
    let running = live("")?;
    let fx = fixture()?;
    let exposed = ApiConfig {
        address: "0.0.0.0:0".parse()?,
        ..fx.config.clone()
    };
    assert!(matches!(
        start_first(&running.setup, &exposed, None),
        Err(StartupError::PlainHttpRefused(_))
    ));
    let taken = std::net::TcpListener::bind(LOOPBACK)?;
    let busy = ApiConfig {
        address: taken.local_addr()?,
        ..fx.config
    };
    assert!(matches!(start_first(&running.setup, &busy, None), Err(StartupError::Io(_))));
    Ok(())
}


#[tokio::test]
async fn only_the_newest_generation_ends_the_run() -> TestResult {
    let listener = new_listener();
    finish(&listener, 0, Err(StartupError::Usage("before any server".to_owned())));
    listener.current.lock().map_err(|_| "poisoned")?.bound = Some(Bound {
        socket: bind_socket(LOOPBACK.parse()?)?,
        tls: None,
        address: LOOPBACK.parse()?,
        header_read_timeout: Duration::from_secs(1),
        generation: NEWEST,
    });
    finish(&listener, RETIRED, Err(StartupError::Usage("retired".to_owned())));
    finish(&listener, NEWEST, Err(StartupError::Usage("newest".to_owned())));
    assert!(matches!(wait_finished(&listener).await, Err(StartupError::Usage(ref text)) if text == "newest"));
    finish(&listener, NEWEST, Ok(()));
    assert!(wait_finished(&listener).await.is_ok());
    Ok(())
}


#[test]
fn a_listening_socket_that_cannot_be_shut_down_is_only_logged() -> TestResult {
    let socket = bind_socket(LOOPBACK.parse()?)?;
    retire_socket(&socket);
    let log_dir = tempdir()?;
    let log_path = log_dir.path().join("platform.log");
    let dispatch = logging::capture_dispatch(tracing_subscriber::fmt::writer::BoxMakeWriter::new(Mutex::new(fs::File::create(
        &log_path,
    )?)));
    tracing::dispatcher::with_default(&dispatch, || retire_socket(&socket));
    let text = fs::read_to_string(&log_path)?;
    assert_eq!(text.matches("cannot close the old listening socket").count(), 1, "{text}");
    Ok(())
}


fn audit_chain_is_intact(path: &Path) -> Result<bool, TestError> {
    Ok(verify(BufReader::new(fs::File::open(path)?), None).is_ok())
}


fn reload_with_audit_path(running: &Live, audit_path: &Path) -> Result<(), TestError> {
    let plain = module_text(running.dir.path(), "example", LOOPBACK, "")?;
    let original = running.dir.path().join("audit.log").display().to_string();
    fs::write(&running.module_file, plain.replace(&original, &audit_path.display().to_string()))?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Applied { .. }));
    Ok(())
}


#[test]
fn the_same_audit_file_through_dot_dot_is_not_a_move_and_keeps_the_chain() -> TestResult {
    let running = live("")?;
    let directory = running.dir.path();
    fs::create_dir(directory.join("sub"))?;
    reload_with_audit_path(&running, &directory.join("sub").join("..").join("audit.log"))?;
    let log = fs::read_to_string(directory.join("audit.log"))?;
    assert!(!log.contains("audit_log moved"));
    assert!(audit_chain_is_intact(&directory.join("audit.log"))?);
    Ok(())
}


#[cfg(unix)]
#[test]
fn a_symlink_as_the_audit_log_is_refused_and_the_old_log_is_kept() -> TestResult {
    let running = live("")?;
    let directory = running.dir.path();
    std::os::unix::fs::symlink(directory.join("audit.log"), directory.join("link.log"))?;
    let plain = module_text(directory, "example", LOOPBACK, "")?;
    fs::write(&running.module_file, plain.replace("audit.log", "link.log"))?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Refused { ref reason } if reason.contains("`audit_log`")));
    assert!(fs::read_to_string(directory.join("audit.log"))?.contains("refused"));
    assert!(audit_chain_is_intact(&directory.join("audit.log"))?);
    Ok(())
}


#[test]
fn a_moved_accounts_store_revokes_the_sessions_and_audits_it_once() -> TestResult {
    let running = live("")?;
    let directory = running.dir.path();
    let context = ReloadContext {
        actor_id: "test".to_owned(),
        tenant: "default".to_owned(),
        module: "example".to_owned(),
        target: "module.yaml".to_owned(),
        origin: "test".to_owned(),
    };
    running
        .state
        .callback_accounts
        .lock()
        .map_err(|_| "poisoned")?
        .insert("oidc:someone".to_owned());
    *running.state.store_cache.lock().map_err(|_| "poisoned")? = Some(StoreCache {
        digest: "stale".to_owned(),
        accounts: AccountMap::new(),
        credentials: CredentialMap::new(),
    });
    add_session(&running, "someone")?;
    assert_eq!(lock_auth(&running.state).sessions.len(), 1);
    let plain = module_text(directory, "example", LOOPBACK, "")?;
    save_store_file(&directory.join("moved.json"), &AccountMap::new(), &CredentialMap::new(), os_random)?;
    set_mode(&directory.join("moved.json"), OWNER_ONLY)?;
    fs::write(&running.module_file, plain.replace("accounts.json", "moved.json"))?;
    let settings = build_settings(load_module(&running.module_file)?)?;
    switch_store(&running.state, &context, &settings);
    assert!(running.state.callback_accounts.lock().map_err(|_| "poisoned")?.is_empty());
    assert!(running.state.store_cache.lock().map_err(|_| "poisoned")?.is_none());
    assert!(lock_auth(&running.state).sessions.is_empty());
    switch_store(&running.state, &context, &settings);
    let log = fs::read_to_string(directory.join("audit.log"))?;
    assert_eq!(log.matches("every session revoked").count(), 1);
    running.state.audit.state.lock().map_err(|_| "poisoned")?.poisoned = true;
    fs::write(&running.module_file, plain)?;
    let back = build_settings(load_module(&running.module_file)?)?;
    switch_store(&running.state, &context, &back);
    assert_eq!(*running.state.store_path.load_full(), back.config.accounts_store);
    Ok(())
}


#[test]
fn a_reload_after_a_stop_starts_no_new_generation() -> TestResult {
    let running = live("")?;
    stop_listener(&running.listener, None);
    let (holder, address) = held_address()?;
    fs::write(&running.module_file, module_text(running.dir.path(), "example", &address, "")?)?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Applied { .. }));
    drop(holder);
    assert_eq!(generation_of(&running.listener)?, Some(0));
    Ok(())
}


const CLIENT_PORT: u16 = 40_000;


const BODY_READ_LIMIT: usize = 1_048_576;


const NEW_TENANT: &str = "elsewhere";


const NEW_NAME: &str = "renamed";


const TOTP_USER: &str = "totp-user";


const SECOND_TOTP_USER: &str = "second-totp-user";


const OLD_KEY_FILL: u8 = fixture::KEY_FILL;


const NEW_KEY_FILL: u8 = 9;


const THIRD_KEY_FILL: u8 = 11;


#[cfg(unix)]
const FOREIGN_UID: u32 = 12345;


const FIXED_RANDOM_BYTE: u8 = 0xab;


const SHORT_KEY_BYTES: usize = 16;


const TOTP_SECRET_FILL: u8 = 5;


const TOTP_SECRET_BYTES: usize = 20;


fn store_key(fill: u8) -> StoreKey {
    SecretSlice::from(vec![fill; fixture::KEY_BYTES])
}


fn password_account(name: &str, totp: Option<TotpEnrolment>) -> Result<Account, TestError> {
    Ok(Account {
        username: name.to_owned(),
        password_hash: hash_password(fixture::PASSWORD, os_random)?,
        roles: ["reader".to_owned()].into(),
        totp,
        sessions_valid_after: None,
    })
}


fn totp_enrolment(fill: u8) -> Result<TotpEnrolment, TestError> {
    totp_enrolment_for(TOTP_USER, fill)
}


fn totp_enrolment_for(name: &str, fill: u8) -> Result<TotpEnrolment, TestError> {
    Ok(TotpEnrolment {
        encrypted_secret: seal_secret(&store_key(fill), name, &[TOTP_SECRET_FILL; TOTP_SECRET_BYTES], os_random)?,
        last_step: 0,
        backup_code_hashes: Vec::new(),
    })
}


fn seed(running: &Live, accounts: Vec<Account>) -> TestResult {
    update_store_file(&running.state.store_path.load(), os_random, |stored, _| {
        accounts.into_iter().for_each(|account| {
            stored.insert(account.username.clone(), account);
        });
        Ok(())
    })?
    .saved?;
    Ok(())
}


fn add_session(running: &Live, user: &str) -> TestResult {
    let now = OffsetDateTime::now_utc();
    lock_auth(&running.state).sessions.insert(
        hash_token("planted"),
        Session {
            user: user.to_owned(),
            created_at: now,
            last_seen: now,
            idp: None,
        },
    );
    Ok(())
}


fn current_totp_code() -> Result<String, TestError> {
    Ok(code_for_step(
        &[TOTP_SECRET_FILL; TOTP_SECRET_BYTES],
        unix_seconds(OffsetDateTime::now_utc())? / TOTP_STEP_SECONDS,
    ))
}


async fn send(router: &axum::Router, mut request: Request<Body>) -> Result<axum::http::Response<Body>, TestError> {
    request.extensions_mut().insert(ConnectInfo(SocketAddr::new(peer()?, CLIENT_PORT)));
    Ok(router.clone().oneshot(request).await?)
}


async fn get(router: &axum::Router, path: &str, token: Option<&str>) -> Result<axum::http::Response<Body>, TestError> {
    let base = Request::builder().method("GET").uri(path);
    let request = token.map_or(base, |value| {
        Request::builder()
            .method("GET")
            .uri(path)
            .header("authorization", format!("Bearer {value}"))
    });
    send(router, request.body(Body::empty())?).await
}


async fn body_json(response: axum::http::Response<Body>) -> Result<serde_json::Value, TestError> {
    Ok(serde_json::from_slice(&to_bytes(response.into_body(), BODY_READ_LIMIT).await?)?)
}


async fn login(running: &Live, user: &str, totp: Option<String>) -> Result<(StatusCode, serde_json::Value), TestError> {
    login_router(&running.setup.router, user, totp).await
}


async fn login_router(router: &axum::Router, user: &str, totp: Option<String>) -> Result<(StatusCode, serde_json::Value), TestError> {
    let body = serde_json::json!({ "username": user, "password": fixture::PASSWORD, "totp_code": totp }).to_string();
    let response = send(router, Request::builder().method("POST").uri("/auth/login").body(Body::from(body))?).await?;
    let status = response.status();
    Ok((status, body_json(response).await?))
}


async fn token_status(running: &Live, token: &str) -> Result<StatusCode, TestError> {
    Ok(get(&running.setup.router, "/auth/me", Some(token)).await?.status())
}


fn token_of(reply: &serde_json::Value) -> Result<String, TestError> {
    Ok(reply.get("token").and_then(serde_json::Value::as_str).ok_or("no token")?.to_owned())
}


fn audit_records(dir: &Path) -> Result<Vec<serde_json::Value>, TestError> {
    fs::read_to_string(dir.join("audit.log"))?
        .lines()
        .map(|line| Ok(serde_json::from_str(line)?))
        .collect()
}


fn field<'a>(record: &'a serde_json::Value, name: &str) -> &'a str {
    record.get(name).and_then(serde_json::Value::as_str).map_or("", |text| text)
}


fn diff_of(record: &serde_json::Value) -> &str {
    record
        .get("parameters")
        .and_then(|parameters| parameters.get("diff"))
        .and_then(serde_json::Value::as_str)
        .map_or("", |text| text)
}


fn identity_records(dir: &Path) -> Result<Vec<serde_json::Value>, TestError> {
    Ok(audit_records(dir)?
        .into_iter()
        .filter(|record| diff_of(record).contains("every session revoked"))
        .collect())
}


fn module_with_key(dir: &Path, key_path: &Path) -> Result<String, TestError> {
    Ok(module_text(dir, "example", LOOPBACK, "")?.replace(&dir.join("store.key").display().to_string(), &key_path.display().to_string()))
}


fn stored_secret(running: &Live) -> Result<String, TestError> {
    let (accounts, _) = load_store_file(&running.state.store_path.load())?;
    Ok(accounts
        .get(TOTP_USER)
        .and_then(|account| account.totp.as_ref())
        .ok_or("no totp account")?
        .encrypted_secret
        .clone())
}


fn test_context() -> ReloadContext {
    ReloadContext {
        actor_id: "test".to_owned(),
        tenant: "default".to_owned(),
        module: "example".to_owned(),
        target: "module.yaml".to_owned(),
        origin: "test".to_owned(),
    }
}


#[test]
fn a_changed_tenant_drops_the_pending_oidc_logins() -> TestResult {
    let dir = tempdir()?;
    let oidc = oidc_settings(dir.path(), "oidc.secret")?;
    let running = live_with(dir, &oidc, None)?;
    let runtime = running.state.oidc.load_full().ok_or("no oidc")?;
    runtime.pending.lock().map_err(|_| "poisoned")?.insert(
        "state".to_owned(),
        core_auth::model::PendingLogin {
            nonce: "nonce".to_owned(),
            verifier: secrecy::SecretString::from("verifier"),
            created_at: time::OffsetDateTime::now_utc(),
            source: "10.0.0.1".to_owned(),
        },
    );
    fs::write(
        &running.module_file,
        format!("tenant: {NEW_TENANT}\n{}", module_text(running.dir.path(), "example", LOOPBACK, &oidc)?),
    )?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Applied { .. }));
    assert!(runtime.pending.lock().map_err(|_| "poisoned")?.is_empty());
    assert!(identity_records(running.dir.path())?
        .iter()
        .any(|record| diff_of(record).contains("pending OIDC logins dropped")));
    Ok(())
}


#[test]
fn a_changed_tenant_is_audited_before_the_swap_and_carried_after_it() -> TestResult {
    let running = live("")?;
    let directory = running.dir.path();
    seed(&running, vec![password_account(fixture::READER, None)?])?;
    let (status, reply) = running._runtime.block_on(login(&running, fixture::READER, None))?;
    let old_token = token_of(&reply)?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(running._runtime.block_on(token_status(&running, &old_token))?, StatusCode::OK);
    fs::write(
        &running.module_file,
        format!("tenant: {NEW_TENANT}\n{}", module_text(directory, "example", LOOPBACK, "")?),
    )?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Applied { .. }));
    let records = audit_records(directory)?;
    let engine_record = records
        .iter()
        .find(|record| field(record, "action") == "config.reload" && diff_of(record).contains(NEW_TENANT))
        .ok_or("no engine record")?;
    assert_eq!(field(engine_record, "tenant"), "default");
    assert_eq!(identity_records(directory)?.len(), 1);
    assert!(identity_records(directory)?.iter().all(|record| field(record, "tenant") == NEW_TENANT));
    assert_eq!(running._runtime.block_on(token_status(&running, &old_token))?, StatusCode::UNAUTHORIZED);
    let (new_status, new_reply) = running._runtime.block_on(login(&running, fixture::READER, None))?;
    assert_eq!(new_status, StatusCode::OK);
    assert_eq!(running._runtime.block_on(token_status(&running, &token_of(&new_reply)?))?, StatusCode::OK);
    let after: Vec<serde_json::Value> = audit_records(directory)?.into_iter().skip(records.len()).collect();
    assert!(!after.is_empty() && after.iter().all(|record| field(record, "tenant") == NEW_TENANT));
    Ok(())
}


#[test]
fn a_changed_name_is_carried_by_the_records_the_document_and_ends_the_sessions() -> TestResult {
    let running = live("")?;
    let directory = running.dir.path();
    seed(&running, vec![password_account(fixture::READER, None)?])?;
    let (_, reply) = running._runtime.block_on(login(&running, fixture::READER, None))?;
    let old_token = token_of(&reply)?;
    fs::write(&running.module_file, module_text(directory, NEW_NAME, LOOPBACK, "")?)?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Applied { .. }));
    assert_eq!(running._runtime.block_on(token_status(&running, &old_token))?, StatusCode::UNAUTHORIZED);
    let (status, fresh) = running._runtime.block_on(login(&running, fixture::READER, None))?;
    assert_eq!(status, StatusCode::OK);
    let records = audit_records(directory)?;
    let revoked = identity_records(directory)?;
    assert_eq!(revoked.len(), 1);
    assert!(revoked.iter().all(|record| field(record, "module") == NEW_NAME));
    assert!(records
        .iter()
        .any(|record| field(record, "action") == "api.request" && field(record, "module") == NEW_NAME));
    let session = token_of(&fresh)?;
    let document = running
        ._runtime
        .block_on(async { body_json(get(&running.setup.router, "/openapi.json", Some(&session)).await?).await })?;
    assert_eq!(document.pointer("/info/title").and_then(serde_json::Value::as_str), Some("renamed API"));
    Ok(())
}


#[test]
fn an_unchanged_identity_revokes_nothing() -> TestResult {
    let running = live("")?;
    add_session(&running, fixture::READER)?;
    let settings = build_settings(load_module(&running.module_file)?)?;
    assert!(accept(&settings).is_ok());
    switch_identity(&running.state, &test_context(), &settings);
    assert_eq!(lock_auth(&running.state).sessions.len(), 1);
    assert!(identity_records(running.dir.path())?.is_empty());
    Ok(())
}


#[test]
fn an_identity_change_with_a_failing_audit_still_swaps_and_is_only_logged() -> TestResult {
    let running = live("")?;
    add_session(&running, fixture::READER)?;
    fs::write(&running.module_file, module_text(running.dir.path(), NEW_NAME, LOOPBACK, "")?)?;
    let settings = build_settings(load_module(&running.module_file)?)?;
    running.state.audit.state.lock().map_err(|_| "poisoned")?.poisoned = true;
    switch_identity(&running.state, &test_context(), &settings);
    assert_eq!(running.state.identity.load().module, NEW_NAME);
    assert!(lock_auth(&running.state).sessions.is_empty());
    Ok(())
}


#[test]
fn a_rotated_key_reencrypts_the_store_and_totp_logins_keep_working() -> TestResult {
    let running = live("")?;
    let directory = running.dir.path();
    seed(
        &running,
        vec![
            password_account(fixture::READER, None)?,
            password_account(TOTP_USER, Some(totp_enrolment(OLD_KEY_FILL)?))?,
        ],
    )?;
    let before = stored_secret(&running)?;
    let new_key_file = directory.join("new.key");
    private_file(&new_key_file, &[NEW_KEY_FILL; fixture::KEY_BYTES])?;
    fs::write(&running.module_file, module_with_key(directory, &new_key_file)?)?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Applied { .. }));
    let after = stored_secret(&running)?;
    assert_ne!(before, after);
    assert!(open_secret(&store_key(OLD_KEY_FILL), TOTP_USER, &after).is_err());
    assert_eq!(
        open_secret(&store_key(NEW_KEY_FILL), TOTP_USER, &after)?,
        vec![TOTP_SECRET_FILL; TOTP_SECRET_BYTES]
    );
    assert_eq!(running.state.key.load().expose_secret(), store_key(NEW_KEY_FILL).expose_secret());
    let (status, _) = running._runtime.block_on(login(&running, TOTP_USER, Some(current_totp_code()?)))?;
    assert_eq!(status, StatusCode::OK);
    let log = fs::read_to_string(directory.join("audit.log"))?;
    assert!(log.contains("1 stored secrets re-encrypted"));
    assert!(!log.contains(&after) && !log.contains(&before));
    Ok(())
}


#[test]
fn a_key_rewritten_in_place_is_rotated_and_the_same_bytes_are_not() -> TestResult {
    let running = live("")?;
    let directory = running.dir.path();
    seed(&running, vec![password_account(TOTP_USER, Some(totp_enrolment(OLD_KEY_FILL)?))?])?;
    let key_file = directory.join("store.key");
    private_file(&key_file, &[OLD_KEY_FILL; fixture::KEY_BYTES])?;
    let unchanged = stored_secret(&running)?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Unchanged));
    assert_eq!(stored_secret(&running)?, unchanged);
    private_file(&key_file, &[NEW_KEY_FILL; fixture::KEY_BYTES])?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Applied { .. }));
    let after = stored_secret(&running)?;
    assert!(open_secret(&store_key(OLD_KEY_FILL), TOTP_USER, &after).is_err());
    assert_eq!(
        open_secret(&store_key(NEW_KEY_FILL), TOTP_USER, &after)?,
        vec![TOTP_SECRET_FILL; TOTP_SECRET_BYTES]
    );
    assert_eq!(running.state.key.load().expose_secret(), store_key(NEW_KEY_FILL).expose_secret());
    let (status, _) = running._runtime.block_on(login(&running, TOTP_USER, Some(current_totp_code()?)))?;
    assert_eq!(status, StatusCode::OK);
    assert!(matches!(reload(&running.engine), ReloadOutcome::Unchanged));
    let log = fs::read_to_string(directory.join("audit.log"))?;
    assert!(log.contains("1 stored secrets re-encrypted") && log.contains(FINGERPRINT_KEY));
    assert!(!log.contains(&after) && !log.contains(&unchanged));
    Ok(())
}


#[test]
fn the_key_file_is_watched() -> TestResult {
    let running = live("")?;
    let settings = build_settings(load_module(&running.module_file)?)?;
    assert!(watched_files(&running.module_file, &settings.config, None).contains(&running.dir.path().join("store.key")));
    Ok(())
}


#[test]
fn a_bad_new_key_refuses_the_reload_and_keeps_the_old_key_and_store() -> TestResult {
    let running = live("")?;
    let directory = running.dir.path();
    seed(&running, vec![password_account(TOTP_USER, Some(totp_enrolment(OLD_KEY_FILL)?))?])?;
    let stored = fs::read(directory.join("accounts.json"))?;
    let short = directory.join("short.key");
    private_file(&short, &[NEW_KEY_FILL; SHORT_KEY_BYTES])?;
    let loose = directory.join("loose.key");
    private_file(&loose, &[NEW_KEY_FILL; fixture::KEY_BYTES])?;
    set_mode(&loose, WORLD_READABLE)?;
    let candidates = if cfg!(unix) {
        vec![short, directory.join("absent.key"), loose]
    } else {
        vec![short, directory.join("absent.key")]
    };
    candidates.iter().try_for_each(|path| -> TestResult {
        fs::write(&running.module_file, module_with_key(directory, path)?)?;
        assert!(matches!(reload(&running.engine), ReloadOutcome::Refused { .. }));
        assert_eq!(running.state.key.load().expose_secret(), store_key(OLD_KEY_FILL).expose_secret());
        assert_eq!(fs::read(directory.join("accounts.json"))?, stored);
        Ok(())
    })?;
    let refusals = reload_records(directory)?.iter().filter(|line| line.contains("refused")).count();
    assert_eq!(refusals, candidates.len());
    Ok(())
}


#[test]
fn a_secret_that_does_not_decrypt_refuses_the_rotation_and_changes_nothing() -> TestResult {
    let running = live("")?;
    let directory = running.dir.path();
    seed(&running, vec![password_account(TOTP_USER, Some(totp_enrolment(THIRD_KEY_FILL)?))?])?;
    let stored = fs::read(directory.join("accounts.json"))?;
    let new_key_file = directory.join("new.key");
    private_file(&new_key_file, &[NEW_KEY_FILL; fixture::KEY_BYTES])?;
    fs::write(&running.module_file, module_with_key(directory, &new_key_file)?)?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Refused { ref reason } if reason.contains("could not be decrypted")));
    assert_eq!(fs::read(directory.join("accounts.json"))?, stored);
    assert_eq!(running.state.key.load().expose_secret(), store_key(OLD_KEY_FILL).expose_secret());
    assert!(reload_records(directory)?.iter().any(|line| line.contains("refused")));
    Ok(())
}


fn block_store_lock(live: &Live) -> Result<PathBuf, TestError> {
    let lock = lock_path(&live.state.store_path.load());
    fs::remove_file(&lock)?;
    fs::create_dir(&lock)?;
    Ok(lock)
}


fn unblock_store_lock(lock: &Path) -> TestResult {
    fs::remove_dir(lock)?;
    Ok(())
}


#[test]
fn a_rotation_that_fails_after_validation_keeps_the_old_key_and_is_audited() -> TestResult {
    let running = live("")?;
    let directory = running.dir.path();
    seed(&running, vec![password_account(TOTP_USER, Some(totp_enrolment(OLD_KEY_FILL)?))?])?;
    let new_key_file = directory.join("new.key");
    private_file(&new_key_file, &[NEW_KEY_FILL; fixture::KEY_BYTES])?;
    fs::write(&running.module_file, module_with_key(directory, &new_key_file)?)?;
    let settings = build_settings(load_module(&running.module_file)?)?;
    let prepared = Arc::new(Mutex::new(None));
    switch_key(&running.state, &test_context(), &prepared, &settings);
    assert!(reload_records(directory)?.is_empty());
    prepare_key(&running.state, &prepared, &settings).map_err(|error| error.to_string())?;
    assert!(prepared.lock().map_err(|_| "poisoned")?.is_some());
    let stored = fs::read(directory.join("accounts.json"))?;
    block_store_lock(&running)?;
    switch_key(&running.state, &test_context(), &prepared, &settings);
    assert_eq!(fs::read(directory.join("accounts.json"))?, stored);
    assert_eq!(running.state.key.load().expose_secret(), store_key(OLD_KEY_FILL).expose_secret());
    assert!(reload_records(directory)?.iter().any(|line| line.contains("key_rotation_failed")));
    Ok(())
}


#[test]
fn a_failed_rotation_is_retried_by_the_next_reload_with_the_same_bytes() -> TestResult {
    let running = live("")?;
    let directory = running.dir.path();
    seed(&running, vec![password_account(TOTP_USER, Some(totp_enrolment(OLD_KEY_FILL)?))?])?;
    let new_key_file = directory.join("new.key");
    private_file(&new_key_file, &[NEW_KEY_FILL; fixture::KEY_BYTES])?;
    fs::write(&running.module_file, module_with_key(directory, &new_key_file)?)?;
    let lock = block_store_lock(&running)?;
    let failed = reload(&running.engine);
    unblock_store_lock(&lock)?;
    assert!(matches!(failed, ReloadOutcome::Applied { .. }));
    assert_eq!(running.state.key.load().expose_secret(), store_key(OLD_KEY_FILL).expose_secret());
    let failures = |records: Vec<String>| records.iter().filter(|line| line.contains("key_rotation_failed")).count();
    assert_eq!(failures(reload_records(directory)?), 1);
    assert!(matches!(reload(&running.engine), ReloadOutcome::Applied { .. }));
    assert_eq!(running.state.key.load().expose_secret(), store_key(NEW_KEY_FILL).expose_secret());
    assert_eq!(failures(reload_records(directory)?), 1);
    assert_eq!(reload(&running.engine), ReloadOutcome::Unchanged);
    Ok(())
}


#[test]
fn a_rotation_that_keeps_failing_is_retried_and_audited_each_time() -> TestResult {
    let running = live("")?;
    let directory = running.dir.path();
    seed(&running, vec![password_account(TOTP_USER, Some(totp_enrolment(OLD_KEY_FILL)?))?])?;
    let new_key_file = directory.join("new.key");
    private_file(&new_key_file, &[NEW_KEY_FILL; fixture::KEY_BYTES])?;
    fs::write(&running.module_file, module_with_key(directory, &new_key_file)?)?;
    block_store_lock(&running)?;
    let outcomes = [reload(&running.engine), reload(&running.engine)];
    assert!(outcomes.iter().all(|outcome| matches!(outcome, ReloadOutcome::Applied { .. })));
    let failures = reload_records(directory)?
        .iter()
        .filter(|line| line.contains("key_rotation_failed"))
        .count();
    assert_eq!(failures, outcomes.len());
    Ok(())
}


#[test]
fn a_store_with_one_unreadable_secret_among_readable_ones_is_refused_at_startup_with_the_count() -> TestResult {
    let running = live("")?;
    seed(
        &running,
        vec![
            password_account(TOTP_USER, Some(totp_enrolment(OLD_KEY_FILL)?))?,
            password_account(SECOND_TOTP_USER, Some(totp_enrolment_for(SECOND_TOTP_USER, THIRD_KEY_FILL)?))?,
        ],
    )?;
    let settings = build_settings(load_module(&running.module_file)?)?;
    let inputs = StateInputs {
        key: settings.key.clone(),
        compromised: settings.compromised.clone(),
        catalog: settings.catalog.clone(),
        oidc: settings.oidc.clone(),
    };
    let refused = build_state(&settings.config, &inputs, extra_access(), Vec::new())
        .err()
        .ok_or("started")?;
    let message = refused.to_string();
    assert!(
        message.contains("1 of 2 stored TOTP secrets") && !message.contains(SECOND_TOTP_USER),
        "{message}"
    );
    Ok(())
}


#[test]
fn a_key_that_does_not_decrypt_the_store_is_refused_at_startup_naming_the_previous_key_path() -> TestResult {
    let running = live("")?;
    seed(&running, vec![password_account(TOTP_USER, Some(totp_enrolment(THIRD_KEY_FILL)?))?])?;
    let settings = build_settings(load_module(&running.module_file)?)?;
    let inputs = StateInputs {
        key: settings.key.clone(),
        compromised: settings.compromised.clone(),
        catalog: settings.catalog.clone(),
        oidc: settings.oidc.clone(),
    };
    let refused = build_state(&settings.config, &inputs, extra_access(), Vec::new())
        .err()
        .ok_or("started")?;
    let message = refused.to_string();
    assert!(
        message.contains("store.key.previous") && message.contains("does not decrypt"),
        "{message}"
    );
    Ok(())
}


#[test]
fn a_key_rotation_with_a_failing_audit_still_swaps_and_is_only_logged() -> TestResult {
    let running = live("")?;
    let directory = running.dir.path();
    let new_key_file = directory.join("new.key");
    private_file(&new_key_file, &[NEW_KEY_FILL; fixture::KEY_BYTES])?;
    fs::write(&running.module_file, module_with_key(directory, &new_key_file)?)?;
    let settings = build_settings(load_module(&running.module_file)?)?;
    let prepared = Arc::new(Mutex::new(None));
    prepare_key(&running.state, &prepared, &settings).map_err(|error| error.to_string())?;
    running.state.audit.state.lock().map_err(|_| "poisoned")?.poisoned = true;
    switch_key(&running.state, &test_context(), &prepared, &settings);
    assert_eq!(running.state.key.load().expose_secret(), store_key(NEW_KEY_FILL).expose_secret());
    Ok(())
}


#[test]
fn resealing_counts_the_secrets_and_a_bad_account_fails_the_whole_change() -> TestResult {
    let mut accounts = AccountMap::new();
    accounts.insert(TOTP_USER.to_owned(), password_account(TOTP_USER, Some(totp_enrolment(OLD_KEY_FILL)?))?);
    accounts.insert(fixture::READER.to_owned(), password_account(fixture::READER, None)?);
    assert_eq!(
        reseal_accounts(&mut accounts, &store_key(OLD_KEY_FILL), &store_key(NEW_KEY_FILL), os_random)?,
        1
    );
    assert!(reseal_accounts(&mut accounts, &store_key(OLD_KEY_FILL), &store_key(NEW_KEY_FILL), os_random).is_err());
    Ok(())
}


#[test]
fn a_group_readable_moved_store_is_refused_through_the_handle_that_is_parsed() -> TestResult {
    let dir = tempdir()?;
    let loose = dir.path().join("loose.json");
    save_store_file(&loose, &AccountMap::new(), &CredentialMap::new(), os_random)?;
    set_mode(&loose, WORLD_READABLE)?;
    assert_eq!(read_store_handle(&loose).is_err(), cfg!(unix));
    set_mode(&loose, OWNER_ONLY)?;
    assert!(read_store_handle(&loose).is_ok());
    assert!(read_store_handle(&dir.path().join("absent.json")).is_err());
    Ok(())
}


#[cfg(unix)]
#[test]
fn a_symlinked_or_fifo_moved_store_is_refused_and_a_private_one_loads() -> TestResult {
    let dir = tempdir()?;
    let real = dir.path().join("real.json");
    save_store_file(&real, &AccountMap::new(), &CredentialMap::new(), os_random)?;
    let link = dir.path().join("link.json");
    std::os::unix::fs::symlink(&real, &link)?;
    assert!(read_store_handle(&link).is_err_and(|error| error.to_string().contains("symlink")));
    let fifo = dir.path().join("store.fifo");
    assert!(std::process::Command::new("mkfifo").arg(&fifo).status()?.success());
    assert!(read_store_handle(&fifo).is_err_and(|error| error.to_string().contains("not a regular file")));
    assert!(read_store_handle(&real).is_ok());
    Ok(())
}


fn failing_random(_buffer: &mut [u8]) -> Result<(), getrandom::Error> {
    Err(getrandom::Error::UNSUPPORTED)
}


#[test]
fn a_failing_random_source_fails_the_resealing() -> TestResult {
    let mut accounts = AccountMap::new();
    accounts.insert(TOTP_USER.to_owned(), password_account(TOTP_USER, Some(totp_enrolment(OLD_KEY_FILL)?))?);
    assert!(reseal_accounts(&mut accounts, &store_key(OLD_KEY_FILL), &store_key(NEW_KEY_FILL), failing_random).is_err());
    Ok(())
}


#[cfg(unix)]
#[test]
fn an_unreadable_store_refuses_the_key_rotation_and_a_secret_that_stops_opening_fails_the_apply() -> TestResult {
    let running = live("")?;
    let directory = running.dir.path();
    seed(&running, vec![password_account(TOTP_USER, Some(totp_enrolment(OLD_KEY_FILL)?))?])?;
    let new_key_file = directory.join("new.key");
    private_file(&new_key_file, &[NEW_KEY_FILL; fixture::KEY_BYTES])?;
    fs::write(&running.module_file, module_with_key(directory, &new_key_file)?)?;
    let settings = build_settings(load_module(&running.module_file)?)?;
    let prepared = Arc::new(Mutex::new(None));
    set_mode(&directory.join("accounts.json"), WORLD_READABLE)?;
    assert!(prepare_key(&running.state, &prepared, &settings).is_err());
    set_mode(&directory.join("accounts.json"), OWNER_ONLY)?;
    prepare_key(&running.state, &prepared, &settings).map_err(|error| error.to_string())?;
    seed(&running, vec![password_account(TOTP_USER, Some(totp_enrolment(THIRD_KEY_FILL)?))?])?;
    switch_key(&running.state, &test_context(), &prepared, &settings);
    assert_eq!(running.state.key.load().expose_secret(), store_key(OLD_KEY_FILL).expose_secret());
    assert!(reload_records(directory)?.iter().any(|line| line.contains("could not be decrypted")));
    Ok(())
}


fn pending_login(source: &str) -> core_auth::model::PendingLogin {
    core_auth::model::PendingLogin {
        nonce: "nonce".to_owned(),
        verifier: secrecy::SecretString::from("verifier"),
        created_at: time::OffsetDateTime::now_utc(),
        source: source.to_owned(),
    }
}


fn callback_for(state: &str) -> Callback {
    Callback {
        state: state.to_owned(),
        code: secrecy::SecretString::from("code"),
        source: "10.0.0.1".to_owned(),
    }
}


fn bare_identity() -> Identity {
    Identity {
        subject: "subject".to_owned(),
        groups: Default::default(),
        amr: Default::default(),
        grants: Default::default(),
        organisation: None,
        acr: None,
    }
}


fn renamed_settings(running: &Live, oidc: &str) -> Result<ApiSettings, TestError> {
    fs::write(
        &running.module_file,
        format!("tenant: {NEW_TENANT}\n{}", module_text(running.dir.path(), "example", LOOPBACK, oidc)?),
    )?;
    Ok(build_settings(load_module(&running.module_file)?)?)
}


#[test]
fn a_login_taken_while_the_identity_switch_waits_is_refused_at_settle() -> TestResult {
    let dir = tempdir()?;
    let oidc = oidc_settings(dir.path(), "oidc.secret")?;
    let running = live_with(dir, &oidc, None)?;
    let runtime = running.state.oidc.load_full().ok_or("no oidc")?;
    let before = running.state.identity.load().generation;
    runtime
        .pending
        .lock()
        .map_err(|_| "poisoned")?
        .insert(hash_token("state"), pending_login("10.0.0.1"));
    runtime.generations.lock().map_err(|_| "poisoned")?.insert(hash_token("state"), before);
    let current = running.state.identity.load_full();
    replace_identity(
        &running.state,
        &ApiIdentity {
            tenant: NEW_TENANT.to_owned(),
            generation: before + 1,
            ..(*current).clone()
        },
    );
    let (_, started) = take_login(&running.state, &runtime, "test", &callback_for("state")).map_err(|_| "login not taken")?;
    assert_eq!(started, before);
    let refused = settle(
        &running.state,
        &runtime,
        "test",
        &bare_identity(),
        &callback_for("state"),
        (started, None),
    );
    assert!(matches!(refused, Err(ApiError::InvalidCredentials)));
    assert!(lock_auth(&running.state).sessions.is_empty());
    assert!(runtime.pending.lock().map_err(|_| "poisoned")?.is_empty());
    assert!(runtime.generations.lock().map_err(|_| "poisoned")?.is_empty());
    Ok(())
}


#[test]
fn a_login_stored_after_the_identity_switch_is_refused() -> TestResult {
    let dir = tempdir()?;
    let oidc = oidc_settings(dir.path(), "oidc.secret")?;
    let running = live_with(dir, &oidc, None)?;
    let runtime = running.state.oidc.load_full().ok_or("no oidc")?;
    let started = running.state.identity.load().generation;
    let settings = renamed_settings(&running, &oidc)?;
    switch_identity(&running.state, &test_context(), &settings);
    let fresh = core_auth::types::PendingMap::from([("late".to_owned(), pending_login("10.0.0.1"))]);
    let refused = store_pending(&running.state, &runtime, "test", "10.0.0.1", started, fresh);
    assert!(matches!(refused, Err(ApiError::InvalidCredentials)));
    assert!(runtime.pending.lock().map_err(|_| "poisoned")?.is_empty());
    let current = running.state.identity.load().generation;
    let kept = core_auth::types::PendingMap::from([("kept".to_owned(), pending_login("10.0.0.1"))]);
    assert!(store_pending(&running.state, &runtime, "test", "10.0.0.1", current, kept).is_ok());
    assert_eq!(runtime.generations.lock().map_err(|_| "poisoned")?.get("kept"), Some(&current));
    Ok(())
}


#[test]
fn a_login_without_a_recorded_generation_is_refused_at_settle() -> TestResult {
    let dir = tempdir()?;
    let oidc = oidc_settings(dir.path(), "oidc.secret")?;
    let running = live_with(dir, &oidc, None)?;
    let runtime = running.state.oidc.load_full().ok_or("no oidc")?;
    runtime
        .pending
        .lock()
        .map_err(|_| "poisoned")?
        .insert(hash_token("bare"), pending_login("10.0.0.1"));
    let (_, started) = take_login(&running.state, &runtime, "test", &callback_for("bare")).map_err(|_| "login not taken")?;
    let refused = settle(&running.state, &runtime, "test", &bare_identity(), &callback_for("bare"), (started, None));
    assert!(matches!(refused, Err(ApiError::InvalidCredentials)));
    Ok(())
}


const YIELDS_WHILE_HELD: u32 = 2_000;


#[test]
fn a_reload_oidc_swap_waits_while_the_auth_lock_is_held() -> TestResult {
    let dir = tempdir()?;
    let oidc = oidc_settings(dir.path(), "oidc.secret")?;
    let running = live_with(dir, &oidc, None)?;
    let first = running.state.oidc.load_full().ok_or("no oidc")?;
    fs::write(running.dir.path().join("oidc.yaml"), OTHER_OIDC_TEXT)?;
    let settings = Arc::new(build_settings(load_module(&running.module_file)?)?);
    let (entered_sender, entered) = std::sync::mpsc::channel();
    let (done_sender, done) = std::sync::mpsc::channel();
    let held = lock_auth(&running.state);
    let worker = {
        let state = running.state.clone();
        let worker_settings = Arc::clone(&settings);
        std::thread::spawn(move || {
            let signalled = entered_sender.send(());
            switch_authorisation(&state, &test_context(), &worker_settings);
            (signalled, done_sender.send(()))
        })
    };
    entered.recv_timeout(HANG_GUARD)?;
    (0..YIELDS_WHILE_HELD).for_each(|_| std::thread::yield_now());
    assert!(Arc::ptr_eq(&first, &running.state.oidc.load_full().ok_or("no oidc")?));
    assert!(done.try_recv().is_err());
    drop(held);
    done.recv_timeout(HANG_GUARD)?;
    let (signalled, finished) = worker.join().map_err(|_| "worker panicked")?;
    signalled?;
    finished?;
    assert!(!Arc::ptr_eq(&first, &running.state.oidc.load_full().ok_or("no oidc")?));
    Ok(())
}


#[test]
fn a_callback_that_took_a_runtime_swapped_out_since_is_refused_as_reloaded() -> TestResult {
    let dir = tempdir()?;
    let oidc = oidc_settings(dir.path(), "oidc.secret")?;
    let running = live_with(dir, &oidc, None)?;
    fs::write(running.dir.path().join("oidc.yaml"), OTHER_OIDC_TEXT)?;
    let settings = build_settings(load_module(&running.module_file)?)?;
    let stale = running.state.oidc.load_full().ok_or("no oidc")?;
    switch_authorisation(&running.state, &test_context(), &settings);
    let started = running.state.identity.load().generation;
    let refused = settle(&running.state, &stale, "test", &bare_identity(), &callback_for("state"), (started, None));
    assert!(matches!(refused, Err(ApiError::InvalidCredentials)));
    assert!(lock_auth(&running.state).sessions.is_empty());
    assert!(fs::read_to_string(running.dir.path().join("audit.log"))?.contains("reloaded"));
    Ok(())
}


fn previous_of(running: &Live) -> PathBuf {
    previous_key_path(&running.dir.path().join("store.key"))
}


fn restarted(running: &Live) -> Result<ApiState, StartupError> {
    let settings = build_settings(load_module(&running.module_file)?)?;
    let inputs = StateInputs {
        key: settings.key.clone(),
        compromised: settings.compromised.clone(),
        catalog: settings.catalog.clone(),
        oidc: settings.oidc.clone(),
    };
    build_state(&settings.config, &inputs, extra_access(), Vec::new())
}


fn audit_text(running: &Live) -> Result<Vec<u8>, TestError> {
    Ok(fs::read(running.dir.path().join("audit.log"))?)
}


#[cfg(unix)]
fn assert_private(path: &Path) -> TestResult {
    assert_eq!(fs::metadata(path)?.permissions().mode() & PERMISSION_BITS, OWNER_ONLY);
    Ok(())
}


#[cfg(not(unix))]
fn assert_private(_path: &Path) -> TestResult {
    Ok(())
}


fn holds_key(bytes: &[u8], fill: u8) -> bool {
    bytes.windows(fixture::KEY_BYTES).any(|window| window.iter().all(|byte| *byte == fill))
}


fn fail_rotation_in_place(running: &Live) -> TestResult {
    seed(running, vec![password_account(TOTP_USER, Some(totp_enrolment(OLD_KEY_FILL)?))?])?;
    private_file(&running.dir.path().join("store.key"), &[NEW_KEY_FILL; fixture::KEY_BYTES])?;
    let lock = block_store_lock(running)?;
    let failed = reload(&running.engine);
    unblock_store_lock(&lock)?;
    assert!(matches!(failed, ReloadOutcome::Applied { .. }));
    Ok(())
}


#[test]
fn a_failed_rotation_keeps_the_previous_key_and_a_restart_finishes_it() -> TestResult {
    let running = live("")?;
    fail_rotation_in_place(&running)?;
    let previous = previous_of(&running);
    assert_eq!(fs::read(&previous)?, vec![OLD_KEY_FILL; fixture::KEY_BYTES]);
    assert_private(&previous)?;
    assert_eq!(running.state.key.load().expose_secret(), store_key(OLD_KEY_FILL).expose_secret());
    let state = Arc::new(restarted(&running)?);
    assert!(!previous.exists());
    let (accounts, _) = load_store_file(&running.state.store_path.load())?;
    let stored = &accounts
        .get(TOTP_USER)
        .and_then(|account| account.totp.as_ref())
        .ok_or("no totp")?
        .encrypted_secret;
    assert_eq!(
        open_secret(&store_key(NEW_KEY_FILL), TOTP_USER, stored)?,
        vec![TOTP_SECRET_FILL; TOTP_SECRET_BYTES]
    );
    let router = build_router(state, extra_router());
    let (status, _) = running._runtime.block_on(login_router(&router, TOTP_USER, Some(current_totp_code()?)))?;
    assert_eq!(status, StatusCode::OK);
    let audit = audit_text(&running)?;
    let text = String::from_utf8(audit.clone())?;
    assert!(text.contains(PREVIOUS_KEY_SAVED) && text.contains(ROTATION_RESUMED) && text.contains(PREVIOUS_KEY_REMOVED));
    assert!(!holds_key(&audit, OLD_KEY_FILL) && !holds_key(&audit, NEW_KEY_FILL));
    Ok(())
}


#[test]
fn a_successful_rotation_saves_then_removes_the_previous_key_and_audits_both() -> TestResult {
    let running = live("")?;
    seed(&running, vec![password_account(TOTP_USER, Some(totp_enrolment(OLD_KEY_FILL)?))?])?;
    private_file(&running.dir.path().join("store.key"), &[NEW_KEY_FILL; fixture::KEY_BYTES])?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Applied { .. }));
    assert!(!previous_of(&running).exists());
    let text = String::from_utf8(audit_text(&running)?)?;
    assert!(text.contains(PREVIOUS_KEY_SAVED) && text.contains(PREVIOUS_KEY_REMOVED));
    assert!(!holds_key(text.as_bytes(), OLD_KEY_FILL) && !holds_key(text.as_bytes(), NEW_KEY_FILL));
    Ok(())
}


#[cfg(unix)]
#[test]
fn a_symlinked_or_foreign_previous_key_is_refused_for_writing_and_for_reading() -> TestResult {
    let running = live("")?;
    seed(&running, vec![password_account(TOTP_USER, Some(totp_enrolment(OLD_KEY_FILL)?))?])?;
    let directory = running.dir.path();
    let decoy = directory.join("decoy.key");
    private_file(&decoy, &[OLD_KEY_FILL; fixture::KEY_BYTES])?;
    let previous = previous_of(&running);
    std::os::unix::fs::symlink(&decoy, &previous)?;
    private_file(&directory.join("store.key"), &[NEW_KEY_FILL; fixture::KEY_BYTES])?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Applied { .. }));
    assert_eq!(running.state.key.load().expose_secret(), store_key(OLD_KEY_FILL).expose_secret());
    assert!(fs::symlink_metadata(&previous)?.file_type().is_symlink());
    assert!(matches!(restarted(&running), Err(StartupError::PreviousKey { .. })));
    fs::remove_file(&previous)?;
    private_file(&previous, &[OLD_KEY_FILL; fixture::KEY_BYTES])?;
    match std::os::unix::fs::chown(&previous, Some(FOREIGN_UID), None) {
        Ok(()) => {
            assert!(matches!(restarted(&running), Err(StartupError::PreviousKey { .. })));
            assert!(write_previous_key(&directory.join("store.key"), &store_key(OLD_KEY_FILL), os_random).is_err());
            assert_eq!(std::os::unix::fs::MetadataExt::uid(&fs::metadata(&previous)?), FOREIGN_UID);
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => Ok(()),
        Err(error) => Err(error.into()),
    }
}


#[cfg(unix)]
#[test]
fn a_previous_key_that_is_loose_short_or_a_directory_is_refused() -> TestResult {
    let running = live("")?;
    seed(&running, vec![password_account(TOTP_USER, Some(totp_enrolment(OLD_KEY_FILL)?))?])?;
    private_file(&running.dir.path().join("store.key"), &[NEW_KEY_FILL; fixture::KEY_BYTES])?;
    let previous = previous_of(&running);
    private_file(&previous, &[OLD_KEY_FILL; fixture::KEY_BYTES])?;
    set_mode(&previous, WORLD_READABLE)?;
    assert!(matches!(restarted(&running), Err(StartupError::PreviousKey { .. })));
    private_file(&previous, &[OLD_KEY_FILL; SHORT_KEY_BYTES])?;
    assert!(matches!(restarted(&running), Err(StartupError::PreviousKey { .. })));
    fs::remove_file(&previous)?;
    fs::create_dir(&previous)?;
    assert!(matches!(restarted(&running), Err(StartupError::PreviousKey { .. })));
    assert!(write_previous_key(&running.dir.path().join("store.key"), &store_key(OLD_KEY_FILL), os_random).is_err());
    let blocked = running.dir.path().join("store.key");
    assert!(check_previous_slot(&blocked.join("below")).is_err());
    assert!(read_previous_key(&blocked.join("below")).is_err());
    Ok(())
}


#[test]
fn a_store_that_neither_key_opens_stays_refused_and_untouched() -> TestResult {
    let running = live("")?;
    seed(&running, vec![password_account(TOTP_USER, Some(totp_enrolment(THIRD_KEY_FILL)?))?])?;
    private_file(&running.dir.path().join("store.key"), &[NEW_KEY_FILL; fixture::KEY_BYTES])?;
    private_file(&previous_of(&running), &[OLD_KEY_FILL; fixture::KEY_BYTES])?;
    let stored = fs::read(running.dir.path().join("accounts.json"))?;
    assert!(matches!(restarted(&running), Err(StartupError::StoreKeyMismatch { .. })));
    assert_eq!(fs::read(running.dir.path().join("accounts.json"))?, stored);
    assert!(previous_of(&running).exists());
    Ok(())
}


#[test]
fn a_store_sealed_under_the_new_key_while_the_live_key_is_old_is_adopted() -> TestResult {
    let running = live("")?;
    seed(&running, vec![password_account(TOTP_USER, Some(totp_enrolment(OLD_KEY_FILL)?))?])?;
    private_file(&running.dir.path().join("store.key"), &[NEW_KEY_FILL; fixture::KEY_BYTES])?;
    let settings = build_settings(load_module(&running.module_file)?)?;
    let prepared = Arc::new(Mutex::new(None));
    prepare_key(&running.state, &prepared, &settings).map_err(|error| error.to_string())?;
    update_store_file(&running.state.store_path.load(), os_random, |accounts, _| {
        reseal_accounts(accounts, &store_key(OLD_KEY_FILL), &store_key(NEW_KEY_FILL), os_random)
    })?
    .saved?;
    switch_key(&running.state, &test_context(), &prepared, &settings);
    assert_eq!(running.state.key.load().expose_secret(), store_key(NEW_KEY_FILL).expose_secret());
    assert!(!previous_of(&running).exists());
    let again = Arc::new(Mutex::new(None));
    prepare_key(&running.state, &again, &settings).map_err(|error| error.to_string())?;
    assert!(again.lock().map_err(|_| "poisoned")?.is_none());
    Ok(())
}


#[test]
fn a_reload_that_already_finds_the_store_sealed_under_the_new_key_is_accepted() -> TestResult {
    let running = live("")?;
    seed(&running, vec![password_account(TOTP_USER, Some(totp_enrolment(OLD_KEY_FILL)?))?])?;
    update_store_file(&running.state.store_path.load(), os_random, |accounts, _| {
        reseal_accounts(accounts, &store_key(OLD_KEY_FILL), &store_key(NEW_KEY_FILL), os_random)
    })?
    .saved?;
    private_file(&running.dir.path().join("store.key"), &[NEW_KEY_FILL; fixture::KEY_BYTES])?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Applied { .. }));
    assert_eq!(running.state.key.load().expose_secret(), store_key(NEW_KEY_FILL).expose_secret());
    let (status, _) = running._runtime.block_on(login(&running, TOTP_USER, Some(current_totp_code()?)))?;
    assert_eq!(status, StatusCode::OK);
    Ok(())
}


fn write_moved_store(directory: &Path, fill: u8) -> TestResult {
    let mut accounts = AccountMap::new();
    accounts.insert(TOTP_USER.to_owned(), password_account(TOTP_USER, Some(totp_enrolment(fill)?))?);
    let path = directory.join("moved.json");
    save_store_file(&path, &accounts, &CredentialMap::new(), os_random)?;
    set_mode(&path, OWNER_ONLY)
}


#[test]
fn a_moved_store_must_open_under_the_live_or_the_new_key() -> TestResult {
    let running = live("")?;
    let directory = running.dir.path();
    let plain = module_text(directory, "example", LOOPBACK, "")?;
    write_moved_store(directory, THIRD_KEY_FILL)?;
    fs::write(&running.module_file, plain.replace("accounts.json", "moved.json"))?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Refused { ref reason } if reason.contains("does not decrypt")));
    write_moved_store(directory, OLD_KEY_FILL)?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Applied { .. }));
    Ok(())
}


#[test]
fn a_moved_store_sealed_under_the_new_key_is_accepted_with_the_new_key() -> TestResult {
    let running = live("")?;
    let directory = running.dir.path();
    let plain = module_text(directory, "example", LOOPBACK, "")?;
    write_moved_store(directory, NEW_KEY_FILL)?;
    fs::write(&running.module_file, plain.replace("accounts.json", "moved.json"))?;
    private_file(&directory.join("store.key"), &[NEW_KEY_FILL; fixture::KEY_BYTES])?;
    let settings = build_settings(load_module(&running.module_file)?)?;
    assert!(check_store(&running.state, &settings).is_ok());
    Ok(())
}


fn failing_remove(_path: &Path) -> std::io::Result<()> {
    Err(std::io::Error::other("injected"))
}


fn fixed_random(buffer: &mut [u8]) -> Result<(), getrandom::Error> {
    buffer.fill(FIXED_RANDOM_BYTE);
    Ok(())
}


#[test]
fn a_previous_key_that_cannot_be_removed_is_logged_and_audited() -> TestResult {
    let running = live("")?;
    let key_file = running.dir.path().join("store.key");
    retire_previous_with(&running.state.audit, &test_context(), &key_file, failing_remove);
    let text = String::from_utf8(audit_text(&running)?)?;
    assert!(text.contains(PREVIOUS_KEY_REMOVAL_FAILED) && text.contains("injected"));
    assert!(remove_synced(&previous_of(&running)).is_err());
    retire_previous(&running.state.audit, &test_context(), &key_file);
    assert_eq!(
        String::from_utf8(audit_text(&running)?)?.matches(PREVIOUS_KEY_REMOVAL_FAILED).count(),
        TWO_RECORDS
    );
    Ok(())
}


#[test]
fn a_failed_temporary_write_is_cleaned_up_or_logged_and_a_failing_random_is_refused() -> TestResult {
    let running = live("")?;
    let key_file = running.dir.path().join("store.key");
    let temporary = running.dir.path().join("store.key.previous.abababababababab.tmp");
    fs::write(&temporary, b"stale")?;
    assert!(write_previous_key(&key_file, &store_key(OLD_KEY_FILL), fixed_random).is_err());
    assert!(!temporary.exists());
    fs::create_dir(&temporary)?;
    assert!(write_previous_key(&key_file, &store_key(OLD_KEY_FILL), fixed_random).is_err());
    assert!(temporary.is_dir());
    assert!(write_previous_key(&key_file, &store_key(OLD_KEY_FILL), failing_random).is_err());
    assert!(!previous_of(&running).exists());
    Ok(())
}


#[test]
fn a_stale_previous_key_is_removed_at_startup_and_audited() -> TestResult {
    let running = live("")?;
    seed(&running, vec![password_account(TOTP_USER, Some(totp_enrolment(OLD_KEY_FILL)?))?])?;
    let previous = previous_of(&running);
    private_file(&previous, &[NEW_KEY_FILL; fixture::KEY_BYTES])?;
    restarted(&running)?;
    assert!(!previous.exists());
    let audit = audit_text(&running)?;
    assert!(String::from_utf8(audit.clone())?.contains(PREVIOUS_KEY_REMOVED));
    assert!(!holds_key(&audit, OLD_KEY_FILL) && !holds_key(&audit, NEW_KEY_FILL));
    restarted(&running)?;
    Ok(())
}


#[cfg(unix)]
#[test]
fn a_stale_previous_that_is_not_a_regular_file_is_left_and_the_start_goes_on() -> TestResult {
    let running = live("")?;
    let previous = previous_of(&running);
    fs::create_dir(&previous)?;
    restarted(&running)?;
    assert!(previous.is_dir());
    fs::remove_dir(&previous)?;
    let decoy = running.dir.path().join("decoy.key");
    private_file(&decoy, &[OLD_KEY_FILL; fixture::KEY_BYTES])?;
    std::os::unix::fs::symlink(&decoy, &previous)?;
    restarted(&running)?;
    assert!(previous.symlink_metadata().is_ok() && decoy.exists());
    assert!(!String::from_utf8(audit_text(&running)?)?.contains(PREVIOUS_KEY_REMOVED));
    Ok(())
}


#[test]
fn a_moved_store_sealed_under_the_new_key_is_adopted_even_when_the_previous_cannot_be_written() -> TestResult {
    let running = live("")?;
    let directory = running.dir.path();
    write_moved_store(directory, NEW_KEY_FILL)?;
    fs::create_dir(previous_of(&running))?;
    let plain = module_text(directory, "example", LOOPBACK, "")?;
    private_file(&directory.join("store.key"), &[NEW_KEY_FILL; fixture::KEY_BYTES])?;
    fs::write(&running.module_file, plain.replace("accounts.json", "moved.json"))?;
    let outcome = reload(&running.engine);
    assert!(matches!(outcome, ReloadOutcome::Applied { .. }), "{outcome:?}");
    assert_eq!(*running.state.store_path.load_full(), directory.join("moved.json"));
    assert_eq!(running.state.key.load().expose_secret(), store_key(NEW_KEY_FILL).expose_secret());
    assert!(!reload_records(directory)?.iter().any(|line| line.contains("key_rotation_failed")));
    Ok(())
}


#[test]
fn an_unreadable_live_store_is_not_taken_for_one_sealed_under_the_new_key() -> TestResult {
    let running = live("")?;
    running.state.store_path.store(Arc::new(running.dir.path().to_path_buf()));
    assert!(!store_sealed_under(&running.state, &store_key(NEW_KEY_FILL)));
    Ok(())
}


#[test]
fn undeclared_reload_parameters_are_redacted_and_declared_ones_kept() -> TestResult {
    let context = ReloadContext {
        actor_id: "system".to_owned(),
        tenant: "t".to_owned(),
        module: "m".to_owned(),
        target: "x".to_owned(),
        origin: "r".to_owned(),
    };
    let mut entry = reload_entry(&context, Outcome::Success, [("result", "applied".to_owned()), ("diff", "d".to_owned())]);
    entry.parameters.insert("token".to_owned(), "hunter2".to_owned());
    let log = genesis_log(Vec::new());
    record_entry(&log, entry);
    let state = log.state.lock().map_err(|_| "poisoned")?;
    let text = String::from_utf8(state.writer.clone())?;
    assert!(text.contains("\"token\":\"[REDACTED]\""));
    assert!(text.contains("\"result\":\"applied\""));
    assert!(!text.contains("hunter2"));
    Ok(())
}


const START_ONLY_KEYS: [&str; 2] = ["pg_settings", "marker"];


#[test]
fn a_change_of_a_start_only_setting_is_refused_and_audited_denied_only() -> TestResult {
    let running = live_starting(tempdir()?, "  pg_settings: /etc/one.yaml\n", None, &START_ONLY_KEYS)?;
    rewrite(&running, "  pg_settings: /etc/two.yaml\n")?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Refused { .. }));
    let records = reload_records(running.dir.path())?;
    assert_eq!(records.len(), 1);
    assert!(records
        .iter()
        .all(|line| line.contains("\"denied\"") && line.contains("read at start only")));
    assert!(records.iter().all(|line| !line.contains("applied")));
    Ok(())
}


#[test]
fn a_start_only_setting_added_later_is_refused() -> TestResult {
    let running = live_starting(tempdir()?, "", None, &START_ONLY_KEYS)?;
    rewrite(&running, "  marker: late\n")?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Refused { .. }));
    Ok(())
}


#[test]
fn an_unchanged_start_only_setting_lets_other_changes_through() -> TestResult {
    let running = live_starting(tempdir()?, "  pg_settings: /etc/one.yaml\n", None, &START_ONLY_KEYS)?;
    rewrite(&running, "  pg_settings: /etc/one.yaml\n  log_level: debug\n")?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Applied { .. }));
    Ok(())
}


const TENANT_ONLY: [&str; 1] = [TENANT_START_ONLY];


#[test]
fn a_change_of_the_pinned_tenant_is_refused_by_name_and_audited_denied_only() -> TestResult {
    let running = live_starting(tempdir()?, "tenant: tenant-a\n", None, &TENANT_ONLY)?;
    rewrite(&running, "tenant: tenant-b\n")?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Refused { .. }));
    let records = reload_records(running.dir.path())?;
    assert_eq!(records.len(), 1);
    assert!(records
        .iter()
        .all(|line| line.contains("\"denied\"") && line.contains("tenant is read at start only") && !line.contains("settings.tenant")));
    assert!(records.iter().all(|line| !line.contains("tenant-b")));
    Ok(())
}


#[test]
fn a_tenant_added_later_is_refused_and_another_key_still_applies_when_the_tenant_is_unchanged() -> TestResult {
    let running = live_starting(tempdir()?, "tenant: tenant-a\n", None, &TENANT_ONLY)?;
    rewrite(&running, "  log_level: debug\ntenant: tenant-a\n")?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Applied { .. }));
    rewrite(&running, "")?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Refused { .. }));
    Ok(())
}


#[cfg(unix)]
const NOT_REGULAR_KINDS: usize = 4;


#[cfg(unix)]
const KIND_DIRECTORY: usize = 2;


#[cfg(unix)]
fn remove_any(path: &Path) -> Result<(), TestError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() => fs::remove_dir(path)?,
        Ok(_) => fs::remove_file(path)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
        Err(error) => Err(error)?,
    }
    Ok(())
}


#[cfg(unix)]
fn make_not_regular(path: &Path, kind: usize) -> Result<(), TestError> {
    let scratch = path.with_extension("scratch");
    remove_any(path)?;
    remove_any(&scratch)?;
    match kind {
        0 => assert!(std::process::Command::new("mkfifo").arg(path).status()?.success()),
        1 => {
            assert!(std::process::Command::new("mkfifo").arg(&scratch).status()?.success());
            std::os::unix::fs::symlink(&scratch, path)?;
        }
        KIND_DIRECTORY => fs::create_dir(path)?,
        _ => std::os::unix::fs::symlink("/dev/zero", path)?,
    }
    Ok(())
}


#[cfg(unix)]
fn files_extra(dir: &Path, material: &Pki) -> Result<String, TestError> {
    write_pki(dir, material)?;
    fs::write(dir.join("ca.pem"), &material.certificate)?;
    Ok(format!(
        "{}{}  oidc_ca_file: {}\n",
        tls_extra(dir),
        oidc_settings(dir, "first.secret")?,
        dir.join("ca.pem").display()
    ))
}


#[cfg(unix)]
#[test]
fn a_non_regular_file_at_any_reloaded_path_is_refused_at_start_and_on_reload() -> TestResult {
    let material = pki()?;
    let names = ["compromised.txt", "server.pem", "oidc.yaml", "ca.pem"];
    names.iter().try_for_each(|name| -> TestResult {
        (0..NOT_REGULAR_KINDS).try_for_each(|kind| -> TestResult {
            let dir = tempdir()?;
            let extra = files_extra(dir.path(), &material)?;
            let running = live_with(dir, &extra, None)?;
            let target = running.dir.path().join(name);
            let original = fs::read(&target)?;
            let oidc_before = running.state.oidc.load_full().ok_or("no oidc")?;
            make_not_regular(&target, kind)?;
            assert!(matches!(reload(&running.engine), ReloadOutcome::Refused { .. }), "{name} kind {kind}");
            assert!(running.state.compromised.load().contains("passwordpassword"));
            assert!(Arc::ptr_eq(&oidc_before, &running.state.oidc.load_full().ok_or("no oidc")?));
            assert!(build_settings(load_module(&running.module_file)?).is_err(), "{name} kind {kind}");
            remove_any(&target)?;
            fs::write(&target, &original)?;
            assert!(!matches!(reload(&running.engine), ReloadOutcome::Refused { .. }));
            Ok(())
        })
    })
}


#[test]
fn a_file_over_the_public_cap_is_refused_by_the_checked_reader() -> TestResult {
    let dir = tempdir()?;
    let big = dir.path().join("big");
    fs::File::create(&big)?.set_len(core_api::server::MAX_PUBLIC_FILE_BYTES + 1)?;
    assert!(matches!(
        core_api::server::read_public(&big),
        Err(StartupError::Config(ConfigError::TooLarge { .. }))
    ));
    Ok(())
}


#[test]
fn a_fifo_at_a_new_audit_log_is_refused_audited_in_the_old_log_and_a_later_reload_applies() -> TestResult {
    let running = live("")?;
    let directory = running.dir.path();
    let fifo = directory.join("fifo.log");
    assert!(std::process::Command::new("mkfifo").arg("-m").arg("600").arg(&fifo).status()?.success());
    let plain = module_text(directory, "example", LOOPBACK, "")?;
    fs::write(&running.module_file, plain.replace("audit.log", "fifo.log"))?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Refused { ref reason } if reason.contains("`audit_log`")));
    let old_log = fs::read_to_string(directory.join("audit.log"))?;
    assert!(old_log.contains("refused"));
    fs::write(&running.module_file, plain.clone() + "  rate_max_requests: 2\n")?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Applied { .. }));
    Ok(())
}


#[test]
fn a_roles_reload_that_orphans_accounts_warns_and_audits_the_role_names() -> TestResult {
    let dir = tempdir()?;
    let roles = dir.path().join("roles.json");
    fs::write(&roles, VIEWER_ROLES)?;
    let running = live_with(dir, &format!("  roles_file: {}\n", roles.display()), None)?;
    open_session(&running, "vera", &["viewer"])?;
    open_session(&running, "dave", &["viewer", "reader"])?;
    open_session(&running, "bob", &["reader"])?;
    fs::write(&roles, r#"[{"name":"vieweer","permissions":["events.read"]}]"#)?;
    let log_dir = tempdir()?;
    let log_path = log_dir.path().join("platform.log");
    let dispatch = logging::capture_dispatch(tracing_subscriber::fmt::writer::BoxMakeWriter::new(Mutex::new(fs::File::create(
        &log_path,
    )?)));
    let outcome = tracing::dispatcher::with_default(&dispatch, || reload(&running.engine));
    assert!(matches!(outcome, ReloadOutcome::Applied { .. }));
    let text = fs::read_to_string(&log_path)?;
    assert!(text.contains("roles reload leaves unknown roles") && text.contains("viewer") && text.contains("\"accounts\":2"));
    let recorded: Vec<String> = audit_records(running.dir.path())?
        .iter()
        .map(|record| diff_of(record).to_owned())
        .collect();
    assert_eq!(
        recorded
            .iter()
            .filter(|diff| diff.contains("roles_unknown: 2 account(s)") && diff.contains(": viewer (and 0 more)") && diff.contains("roles_reloaded"))
            .count(),
        1
    );
    Ok(())
}


#[test]
fn the_unknown_role_report_is_grammar_checked_and_cut_visibly() -> TestResult {
    let names: std::collections::BTreeSet<String> = (0..=MAX_REPORTED_ROLES)
        .map(|index| format!("r{index:02}"))
        .chain(["Bad Name\n".to_owned(), "x\u{1b}[31m".to_owned()])
        .collect();
    let text = unknown_roles_text(&names, 1);
    assert!(text.contains("(and 3 more)") && !text.contains('\n') && !text.contains('\u{1b}') && !text.contains("Bad"));
    assert_eq!(text.matches(",r").count(), MAX_REPORTED_ROLES - 1);
    let (found, holders) = orphaned_roles(&AccountMap::new(), &core_auth::rbac::builtin_catalog());
    assert!(found.is_empty() && holders == 0);
    Ok(())
}


const WEBAUTHN_TEXT: &str = "rp_id: ostyr.example\nrp_origin: https://ostyr.example\nrp_name: Ostyr\n";


const OTHER_WEBAUTHN_TEXT: &str = "rp_id: other.example\nrp_origin: https://other.example\nrp_name: Other\n";


fn runtime_fingerprint(running: &Live) -> Result<String, TestError> {
    Ok(running.state.webauthn.load_full().ok_or("no relying party")?.fingerprint.clone())
}


#[test]
fn a_webauthn_file_is_swapped_live_and_a_bad_one_keeps_the_old_runtime_and_is_audited() -> TestResult {
    let dir = tempdir()?;
    let file = dir.path().join("webauthn.yaml");
    fs::write(&file, WEBAUTHN_TEXT)?;
    let running = live_with(dir, &format!("  webauthn: {}\n", file.display()), None)?;
    running.state.webauthn.store(Some(Arc::new(load_webauthn(&file)?)));
    let first = runtime_fingerprint(&running)?;
    assert_eq!(first, content_digest(WEBAUTHN_TEXT.as_bytes()));
    fs::write(&file, OTHER_WEBAUTHN_TEXT)?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Applied { .. }));
    let second = runtime_fingerprint(&running)?;
    assert_eq!(second, content_digest(OTHER_WEBAUTHN_TEXT.as_bytes()));
    ["rp_id: x\nrp_origin: &a y\nrp_name: z\n", "rp_id: x\nrp_origin: http://x\nrp_name: z\n"]
        .iter()
        .try_for_each(|bad| {
            fs::write(&file, bad)?;
            assert!(matches!(reload(&running.engine), ReloadOutcome::Refused { .. }));
            assert_eq!(runtime_fingerprint(&running)?, second);
            Ok::<(), TestError>(())
        })?;
    let refused = audit_records(running.dir.path())?
        .iter()
        .filter(|record| field(record, "action") == "config.reload" && field(record, "outcome") == "denied")
        .count();
    assert_eq!(refused, TWO_RECORDS);
    assert!(audit_records(running.dir.path())?
        .iter()
        .any(|record| diff_of(record).contains("webauthn relying party changed, 0 pending passkey challenges dropped")));
    fs::remove_file(&file)?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Refused { .. }));
    assert_eq!(runtime_fingerprint(&running)?, second);
    Ok(())
}


#[cfg(unix)]
#[test]
fn a_webauthn_file_that_is_a_fifo_or_oversize_refuses_the_reload() -> TestResult {
    let dir = tempdir()?;
    let file = dir.path().join("webauthn.yaml");
    fs::write(&file, WEBAUTHN_TEXT)?;
    let running = live_with(dir, &format!("  webauthn: {}\n", file.display()), None)?;
    running.state.webauthn.store(Some(Arc::new(load_webauthn(&file)?)));
    fs::remove_file(&file)?;
    assert!(std::process::Command::new("mkfifo").arg(&file).status()?.success());
    assert!(matches!(reload(&running.engine), ReloadOutcome::Refused { .. }));
    fs::remove_file(&file)?;
    fs::write(&file, vec![b'a'; WEBAUTHN_OVERSIZE])?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Refused { .. }));
    assert_eq!(runtime_fingerprint(&running)?, content_digest(WEBAUTHN_TEXT.as_bytes()));
    Ok(())
}


#[cfg(unix)]
const WEBAUTHN_OVERSIZE: usize = 4_097;


const ZITADEL_STORE_VERSION: u32 = 2;


#[test]
fn a_zitadel_module_refuses_a_store_that_holds_a_local_credential_at_start_and_reload() -> TestResult {
    let dir = tempdir()?;
    let oidc_yaml = dir.path().join("oidc.yaml");
    fs::write(&oidc_yaml, format!("{OIDC_TEXT}organisation_id: \"123\"\nmfa_amr: [pwd, otp]\n"))?;
    private_file(&dir.path().join("oidc.secret"), b"secret")?;
    fs::write(
        dir.path().join("zitadel.yaml"),
        "base_url: https://idp.example\nlogin_base_uri: https://login.example/login\norganisation_id: \"123\"\ntenant: acme\nlogin_client_token_file: /run/token\ndecoy_user: decoy\n",
    )?;
    let extra = format!(
        "  oidc: {}\n  oidc_secret_file: {}\n  zitadel_login: {}\n",
        oidc_yaml.display(),
        dir.path().join("oidc.secret").display(),
        dir.path().join("zitadel.yaml").display()
    );
    let module = module_in(dir.path(), &extra)?;
    let stub = serde_json::json!({"username": "oidc:u1", "password_hash": "!external", "roles": [], "totp": null});
    let store =
        |accounts: serde_json::Value| serde_json::json!({"version": ZITADEL_STORE_VERSION, "accounts": accounts, "credentials": []}).to_string();
    private_file(&dir.path().join("accounts.json"), store(serde_json::json!([stub])).as_bytes())?;
    assert!(build_settings(module.clone()).is_ok());
    let local = serde_json::json!({"username": "reader", "password_hash": "$argon2id$x", "roles": ["reader"], "totp": null});
    private_file(&dir.path().join("accounts.json"), store(serde_json::json!([stub, local])).as_bytes())?;
    assert!(matches!(build_settings(module), Err(StartupError::ZitadelStoreCredentials(1))));
    Ok(())
}


fn zitadel_extra(dir: &Path) -> Result<String, TestError> {
    let oidc_yaml = dir.join("oidc.yaml");
    fs::write(&oidc_yaml, format!("{OIDC_TEXT}organisation_id: \"123\"\nmfa_amr: [pwd, otp]\n"))?;
    private_file(&dir.join("oidc.secret"), b"secret")?;
    fs::write(
        dir.join("zitadel.yaml"),
        "base_url: https://idp.example\nlogin_base_uri: https://login.example/login\norganisation_id: \"123\"\ntenant: acme\nlogin_client_token_file: /run/token\ndecoy_user: decoy\n",
    )?;
    let empty_store = serde_json::json!({"version": ZITADEL_STORE_VERSION, "accounts": [], "credentials": []}).to_string();
    private_file(&dir.join("accounts.json"), empty_store.as_bytes())?;
    Ok(format!(
        "  oidc: {}\n  oidc_secret_file: {}\n  zitadel_login: {}\n",
        oidc_yaml.display(),
        dir.join("oidc.secret").display(),
        dir.join("zitadel.yaml").display()
    ))
}


fn load_module_text(dir: &Path, text: &str) -> Result<ModuleConfig, TestError> {
    let file = dir.join("module-text.yaml");
    fs::write(&file, text)?;
    Ok(load_module(&file)?)
}


const RATE_LIMIT_AFTER_RELOAD: u32 = 77;


#[test]
fn a_zitadel_module_without_key_file_and_list_starts_and_reloads() -> TestResult {
    let dir = tempdir()?;
    let extra = zitadel_extra(dir.path())?;
    let module_file = dir.path().join("module.yaml");
    fs::write(&module_file, module_text_without_local(dir.path(), &extra))?;
    let settings = build_settings(load_module(&module_file)?)?;
    assert!(!settings.fingerprints.contains_key(FINGERPRINT_KEY));
    assert!(!settings.fingerprints.contains_key(FINGERPRINT_COMPROMISED));
    assert!(settings.compromised.is_empty());
    assert_eq!(settings.key.expose_secret(), &[0; PLACEHOLDER_KEY_BYTES]);
    assert!(!uses_key_file(&settings.config) && !uses_compromised_list(&settings.config));
    let running = live_from_file(dir, module_file.clone(), None, &[])?;
    let changed = module_text_without_local(running.dir.path(), &format!("{extra}  rate_max_requests: {RATE_LIMIT_AFTER_RELOAD}\n"));
    fs::write(&module_file, changed)?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Applied { .. }));
    assert_eq!(running.state.limits.load().rate_max_requests, RATE_LIMIT_AFTER_RELOAD);
    assert_eq!(running.state.key.load().expose_secret(), &[0; PLACEHOLDER_KEY_BYTES]);
    assert!(!previous_key_path(&running.dir.path().join("store.key")).exists());
    Ok(())
}


#[test]
fn dropping_key_file_and_list_on_the_zitadel_path_keeps_the_live_key() -> TestResult {
    let dir = tempdir()?;
    let extra = zitadel_extra(dir.path())?;
    let running = live_with(dir, &extra, None)?;
    let live_key = running.state.key.load_full();
    assert_eq!(live_key.expose_secret(), &[fixture::KEY_FILL; fixture::KEY_BYTES]);
    fs::write(&running.module_file, module_text_without_local(running.dir.path(), &extra))?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Applied { .. }));
    assert_eq!(running.state.key.load().expose_secret(), live_key.expose_secret());
    assert!(!audit_records(running.dir.path())?
        .iter()
        .any(|record| diff_of(record).contains("key_file changed")));
    let config = build_settings(load_module(&running.module_file)?)?.config;
    let watched = watched_files(&running.module_file, &config, None);
    assert!(!watched.contains(&running.dir.path().join("store.key")));
    assert!(!watched.contains(&running.dir.path().join("compromised.txt")));
    Ok(())
}


#[test]
fn either_file_alone_is_enough_on_the_zitadel_path() -> TestResult {
    let dir = tempdir()?;
    let extra = zitadel_extra(dir.path())?;
    let key_file = dir.path().join("store.key");
    private_file(&key_file, &[fixture::KEY_FILL; fixture::KEY_BYTES])?;
    let list = dir.path().join("compromised.txt");
    fs::write(&list, "passwordpassword\n")?;
    let with_key = format!("{extra}  key_file: {}\n", key_file.display());
    let only_key = build_settings(load_module_text(dir.path(), &module_text_without_local(dir.path(), &with_key))?)?;
    assert!(only_key.fingerprints.contains_key(FINGERPRINT_KEY));
    assert!(!only_key.fingerprints.contains_key(FINGERPRINT_COMPROMISED));
    let with_list = format!("{extra}  compromised_list: {}\n", list.display());
    let only_list = build_settings(load_module_text(dir.path(), &module_text_without_local(dir.path(), &with_list))?)?;
    assert!(only_list.fingerprints.contains_key(FINGERPRINT_COMPROMISED));
    assert!(!only_list.fingerprints.contains_key(FINGERPRINT_KEY));
    Ok(())
}


#[test]
fn without_zitadel_a_missing_key_file_or_list_refuses_start_and_reload() -> TestResult {
    let dir = tempdir()?;
    let module = load_module_text(dir.path(), &module_text_without_local(dir.path(), ""))?;
    assert!(matches!(build_settings(module), Err(StartupError::MissingSetting("key_file"))));
    let key_file = dir.path().join("store.key");
    private_file(&key_file, &[fixture::KEY_FILL; fixture::KEY_BYTES])?;
    let key_only = module_text_without_local(dir.path(), &format!("  key_file: {}\n", key_file.display()));
    assert!(matches!(
        build_settings(load_module_text(dir.path(), &key_only)?),
        Err(StartupError::MissingSetting("compromised_list"))
    ));
    let running = live_with(tempdir()?, "", None)?;
    fs::write(&running.module_file, module_text_without_local(running.dir.path(), ""))?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Refused { .. }));
    let mut config = fixture::config_in(&tempdir()?)?;
    config.key_file = String::new();
    config.compromised_list = PathBuf::new();
    assert!(uses_key_file(&config) && uses_compromised_list(&config));
    Ok(())
}
