//! The login runtime: the OIDC and Zitadel files named by `service.yaml`, built as core-api builds them, replaced whole when their digest changes.

use crate::login_rd::HTTPS;
use crate::service_settings::{load_service_settings, ServiceSettings};
use core_api::model::{OidcFiles, OidcRuntime};
use core_api::oidc::load_oidc;
use core_api::zitadel_login::LoginMode;
use core_auth::rbac::builtin_catalog;
use core_config::error::ConfigError;
use core_config::strict::refuse;
use core_config::types::{ConfigState, LoaderFn};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use url::Url;


pub const LOGIN_FILE: &str = "forward-auth-login";


pub const NOT_CONFIGURED: &str = "the login files are not configured";


pub const FILES_REFUSED: &str = "the OIDC or Zitadel files are refused";


pub const NOT_PASSKEY: &str = "the Zitadel file must be in passkey mode with an organisation";


pub const ORIGINS_DIFFER: &str = "redirect_url, the passkey rp_origin and login_url must share one origin";


pub const BAD_LOGIN_URL: &str = "login_url must name a host with no port";


/// What the login routes read per request: the live OIDC runtime (none until a good file loads) and the auth host.
pub struct LoginConfig {
    pub runtime: Option<Arc<OidcRuntime>>,
    pub auth_host: String,
}


/// The placeholder of an engine whose first load failed: every login route answers 503.
pub fn unloaded_login() -> LoginConfig {
    LoginConfig {
        runtime: None,
        auth_host: String::new(),
    }
}


pub fn login_loaded(config: &LoginConfig) -> bool {
    config.runtime.is_some()
}


/// The lowercased host of an https `login_url` with no port.
pub fn auth_host_of(login_url: &str) -> Option<String> {
    Url::parse(login_url)
        .ok()
        .filter(|url| url.scheme() == HTTPS && url.port().is_none())
        .and_then(|url| url.host_str().map(str::to_ascii_lowercase))
}


pub fn origin_of(text: &str) -> Option<String> {
    Url::parse(text).ok().map(|url| url.origin().ascii_serialization())
}


/// The three origins are one, so the login cookie set at `/login` reaches the finish and the callback lands here.
pub fn one_origin(login_url: &str, runtime: &OidcRuntime) -> bool {
    let rp = runtime
        .zitadel
        .as_ref()
        .and_then(|zitadel| zitadel.rp_origin.as_deref())
        .and_then(origin_of);
    let login = origin_of(login_url);
    login.is_some() && login == origin_of(&runtime.config.redirect_url) && login == rp
}


pub fn passkey_with_organisation(runtime: &OidcRuntime) -> bool {
    runtime.config.organisation_id.is_some() && runtime.zitadel.as_ref().is_some_and(|zitadel| zitadel.mode == LoginMode::Passkey)
}


/// The files of a settings snapshot, all three required.
pub fn files_of(settings: &ServiceSettings) -> Result<OidcFiles, ConfigError> {
    match (&settings.oidc_file, &settings.oidc_secret_file, &settings.zitadel_file) {
        (Some(config), Some(secret_file), Some(zitadel)) => Ok(OidcFiles {
            config: config.clone(),
            ca_file: settings.oidc_ca_file.clone(),
            secret_file: secret_file.clone(),
            zitadel_login: Some(zitadel.clone()),
        }),
        _ => Err(refuse(LOGIN_FILE, NOT_CONFIGURED.to_owned())),
    }
}


/// A fresh runtime from the files of a settings snapshot; every refusal is a fixed reason, never a path or a parser text.
pub fn build_login(settings: &ServiceSettings) -> Result<LoginConfig, ConfigError> {
    let files = files_of(settings)?;
    let auth_host = auth_host_of(&settings.login_url).ok_or_else(|| refuse(LOGIN_FILE, BAD_LOGIN_URL.to_owned()))?;
    let runtime = load_oidc(&files, &builtin_catalog()).map_err(|error| {
        tracing::warn!(%error, "the login files are refused");
        refuse(LOGIN_FILE, FILES_REFUSED.to_owned())
    })?;
    if !passkey_with_organisation(&runtime) {
        Err(refuse(LOGIN_FILE, NOT_PASSKEY.to_owned()))
    } else if !one_origin(&settings.login_url, &runtime) {
        Err(refuse(LOGIN_FILE, ORIGINS_DIFFER.to_owned()))
    } else {
        Ok(LoginConfig {
            runtime: Some(Arc::new(runtime)),
            auth_host,
        })
    }
}


/// The previous runtime is kept when the new one has the same salted digest, so a login in flight survives a reload that changed nothing.
pub fn keep_previous(held: &mut Option<Arc<OidcRuntime>>, built: LoginConfig) -> LoginConfig {
    let reused = built
        .runtime
        .as_ref()
        .and_then(|fresh| held.as_ref().filter(|old| old.fingerprint == fresh.fingerprint).cloned());
    let runtime = reused.or(built.runtime);
    held.clone_from(&runtime);
    LoginConfig {
        runtime,
        auth_host: built.auth_host,
    }
}


/// The loader asks `service.yaml` for the files on every reload.
pub fn login_loader(service_file: PathBuf) -> Box<LoaderFn<LoginConfig>> {
    let held: Mutex<Option<Arc<OidcRuntime>>> = Mutex::new(None);
    Box::new(move || {
        let built = load_service_settings(&service_file).and_then(|settings| build_login(&settings))?;
        let mut previous = held.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(keep_previous(&mut previous, built))
    })
}


/// The audited reload state: the auth host and the salted digest of the files, never a secret.
pub fn login_state(config: &LoginConfig) -> ConfigState {
    [
        ("auth_host", config.auth_host.clone()),
        (
            "oidc_fingerprint",
            config.runtime.as_ref().map_or_else(String::new, |runtime| runtime.fingerprint.clone()),
        ),
    ]
    .into_iter()
    .map(|(key, value)| (key.to_owned(), value))
    .collect()
}
