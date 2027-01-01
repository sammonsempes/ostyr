//! Zitadel session API client, server side (T1097): authorize, one session with user, password and TOTP checks, callback, delete.

use crate::error::StartupError;
use crate::idp_check::IDP_CHECK_DEADLINE_SECONDS;
use crate::idp_roles::valid_project;
use crate::oidc::provider_agent;
use crate::passkey::{forbidden_line, valid_origin, valid_rp_id};
use crate::server::{public_refusal, read_private, read_public};
use crate::types::{TokenFn, ZitadelHttpFn};
use crate::zitadel_flow::{valid_domain, valid_username};
use core_auth::error::{AuthError, OidcDenial};
use core_auth::oidc::{start_login, Callback, OidcConfig, OidcContext};
use core_auth::session::{IDP_CHECK_INTERVAL_SECONDS, SESSION_ABSOLUTE_SECONDS};
use core_auth::types::{PendingMap, RandomFn};
use core_config::parse::{parse_document, read_bytes_capped};
use core_pg::scope::tenant_scope;
use openidconnect::http::{header, HeaderName, HeaderValue, Method, Request, Response, StatusCode};
use openidconnect::url::Url;
use openidconnect::{HttpRequest, HttpResponse};
use secrecy::{ExposeSecret, SecretString};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::json;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use thiserror::Error;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use ureq::Agent;


pub const ZITADEL_FILE_MAX_BYTES: u64 = 4_096;


pub const BODY_SMALL_BYTES: u64 = 16_384;


pub const BODY_SESSION_BYTES: u64 = 65_536;


/// Above Zitadel's longest failed-check delay (10 s) with room; the delay is switched off by the deployment (T1082 F7).
pub const CALL_DEADLINE_SECONDS: u64 = 30;


/// A session that no flow deletes still ends by itself after this many seconds (C5, F15).
pub const SESSION_LIFETIME_SECONDS: u64 = 60;


/// A real login's Zitadel session outlives the longest Ostyr session by one check interval, so the Ostyr expiry always wins.
pub const LOGIN_SESSION_LIFETIME_SECONDS: u64 = SESSION_ABSOLUTE_SECONDS.unsigned_abs() + IDP_CHECK_INTERVAL_SECONDS.unsigned_abs();


pub const ID_MAX_DIGITS: usize = 32;


/// Zitadel's own error ids of a refused session check, read from the `details` of a 400 reply (live, v4.20.6).
pub const PASSWORD_WRONG_ID: &str = "COMMAND-3M0fs";


pub const USER_INACTIVE_ID: &str = "SESSION-Gj4ko";


pub const USER_UNKNOWN_ID: &str = "QUERY-Dfbg2";


pub const MACHINE_USER_ID: &str = "COMMAND-3n77z";


pub const NO_PASSWORD_ID: &str = "COMMAND-3nJ4t";


pub const SECOND_FACTOR_IDS: [&str; 3] = ["EVENT-8isk2", "COMMAND-3Mif9s", "TOTP-Auw0a"];


/// The code a locked account and the balance lookup send: a TOTP value like any other, refused after the same password hash.
pub const REFUSED_CODE: &str = "000000";


/// The ids of refusals that run no password hash, measured live on v4.20.6: unknown user, inactive user, machine user, user with no password.
pub const KNOWN_REFUSAL_IDS: [&str; 4] = [USER_UNKNOWN_ID, USER_INACTIVE_ID, MACHINE_USER_ID, NO_PASSWORD_ID];


pub const ERROR_ID_PART_MAX: usize = 16;


pub const REQUIRED_AMR: [&str; 2] = ["pwd", "otp"];


/// The only `amr` of a passkey deployment: Zitadel's ID token after a passkey login has `["user", "mfa"]`, and the check demands every listed method.
pub const PASSKEY_AMR: [&str; 1] = ["mfa"];


pub const SECRET_TEXT_MAX: usize = 4_096;


pub const TENANT_MAX_BYTES: usize = 63;


pub const AUTH_REQUEST_PREFIX: &str = "V2_";


pub const HTTPS_PREFIX: &str = "https://";


pub const ORG_SCOPE_PREFIX: &str = "urn:zitadel:iam:org:id:";


pub const LOGIN_PATH: &str = "/login?authRequest=";


pub const JSON_TYPE: &str = "application/json";


pub const VISIBLE_ASCII: std::ops::RangeInclusive<u8> = 0x21..=0x7E;


pub const TRANSPORT_FAILED: &str = "identity provider transport failed";


pub const REPLY_TOO_LARGE: &str = "identity provider reply is too large";


pub const REQUEST_REFUSED: &str = "identity provider request cannot be built";


/// One call's reply cap and deadline, named per call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallLimits {
    pub max_bytes: u64,
    pub deadline: Duration,
}


pub const AUTHORIZE_LIMITS: CallLimits = CallLimits {
    max_bytes: BODY_SMALL_BYTES,
    deadline: Duration::from_secs(CALL_DEADLINE_SECONDS),
};


pub const SESSION_CREATE_LIMITS: CallLimits = CallLimits {
    max_bytes: BODY_SMALL_BYTES,
    deadline: Duration::from_secs(CALL_DEADLINE_SECONDS),
};


pub const SESSION_READ_LIMITS: CallLimits = CallLimits {
    max_bytes: BODY_SESSION_BYTES,
    deadline: Duration::from_secs(CALL_DEADLINE_SECONDS),
};


pub const CALLBACK_LIMITS: CallLimits = CallLimits {
    max_bytes: BODY_SMALL_BYTES,
    deadline: Duration::from_secs(CALL_DEADLINE_SECONDS),
};


pub const SESSION_DELETE_LIMITS: CallLimits = CallLimits {
    max_bytes: BODY_SMALL_BYTES,
    deadline: Duration::from_secs(IDP_CHECK_DEADLINE_SECONDS),
};


/// Every refusal is one fixed variant: no provider text, header or byte reaches `Display`, `Debug` or a source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ZitadelError {
    #[error("the identity provider is unavailable")]
    Unavailable,
    #[error("the identity provider refused the request")]
    Refused,
    #[error("the identity provider does not know an active user of that name")]
    UnknownUser,
    #[error("the identity provider refused the password")]
    PasswordWrong,
    #[error("the identity provider verified the password and refused the second factor")]
    SecondFactorWrong,
    #[error("the identity provider refused the login client")]
    ClientRejected,
    #[error("the login client token file is unusable")]
    TokenFile,
    #[error("the identity provider reply is malformed")]
    BadReply,
    #[error("the authorization redirect is not the configured login page")]
    BadLocation,
    #[error("the session does not carry the required verified factors")]
    FactorMissing,
    #[error("the session user belongs to another organisation")]
    WrongOrganisation,
    #[error("the callback URL is not the one this login expects")]
    BadCallback,
    #[error("the login could not be started: {0}")]
    Start(OidcDenial),
    #[error("the identity provider request could not be built")]
    Internal,
    #[error("the identity provider has no usable passkey user of that name")]
    NoUsableUser,
    #[error("the passkey assertion was refused")]
    AssertionRefused,
}


/// Strict YAML of the `zitadel_login` setting; `tenant` maps the organisation to the tenant name.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZitadelConfig {
    pub base_url: String,
    pub login_base_uri: String,
    pub organisation_id: String,
    pub tenant: String,
    pub login_domain: Option<String>,
    pub decoy_user: String,
    pub login_client_token_file: PathBuf,
    pub ca_file: Option<PathBuf>,
    #[serde(default)]
    pub rp_id: Option<String>,
    #[serde(default)]
    pub rp_origin: Option<String>,
    #[serde(default)]
    pub roles_project: Option<String>,
}


/// What the one `oidc.mfa_amr` of the deployment says about the first factor: a password with a TOTP code, or a passkey alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginMode {
    Password,
    Passkey,
}


/// One login's snapshot of the provider settings: swapped whole with its `OidcRuntime`, never mixed.
pub struct ZitadelRuntime {
    pub config: ZitadelConfig,
    pub origin: String,
    pub login_prefix: String,
    pub http: ZitadelHttpFn,
    pub token: TokenFn,
    pub delete_failures: AtomicU64,
    pub unknown_refusals: AtomicU64,
    pub fingerprint: String,
    pub rp_origin: Option<String>,
    pub mode: LoginMode,
}


pub struct Credentials<'a> {
    pub username: &'a str,
    pub password: &'a SecretString,
    pub code: &'a SecretString,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthRequest {
    pub id: String,
    pub state: String,
}


#[derive(Debug)]
pub struct OpenSession {
    pub id: String,
    pub token: SecretString,
}


pub struct Call<'a> {
    pub method: Method,
    pub url: String,
    pub token: Option<&'a SecretString>,
    pub body: Vec<u8>,
}


#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionCreated {
    pub session_id: String,
    pub session_token: String,
}


#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CallbackCreated {
    pub callback_url: String,
}


#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Factor {
    pub verified_at: Option<String>,
    pub organization_id: Option<String>,
}


#[derive(Debug, Default, Deserialize)]
pub struct Factors {
    pub user: Option<Factor>,
    pub password: Option<Factor>,
    pub totp: Option<Factor>,
    #[serde(rename = "webAuthN")]
    pub web_authn: Option<WebAuthnFactor>,
}


#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WebAuthnFactor {
    pub verified_at: Option<String>,
    pub user_verified: Option<bool>,
}


#[derive(Debug, Default, Deserialize)]
pub struct SessionBody {
    #[serde(default)]
    pub factors: Factors,
}


#[derive(Debug, Deserialize)]
pub struct SessionRead {
    pub session: SessionBody,
}


#[derive(Debug, Default, Deserialize)]
pub struct ErrorDetail {
    pub id: Option<String>,
}


#[derive(Debug, Default, Deserialize)]
pub struct ErrorReply {
    #[serde(default)]
    pub details: Vec<ErrorDetail>,
}


pub fn is_digits(text: &str, max: usize) -> bool {
    (1..=max).contains(&text.len()) && text.bytes().all(|byte| byte.is_ascii_digit())
}


pub fn is_visible_text(text: &str, max: usize) -> bool {
    (1..=max).contains(&text.len()) && text.bytes().all(|byte| VISIBLE_ASCII.contains(&byte))
}


pub fn is_tenant_name(text: &str) -> bool {
    (1..=TENANT_MAX_BYTES).contains(&text.len())
        && !text.starts_with('-')
        && text
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-' || byte == b'_')
}


/// The origin of an `https` URL that is nothing but an origin (no userinfo, path, query or fragment).
pub fn bare_https_origin(text: &str) -> Option<String> {
    let url = Url::parse(text).ok()?;
    let origin = url.origin().ascii_serialization();
    (origin.starts_with(HTTPS_PREFIX) && url.as_str() == format!("{origin}/")).then_some(origin)
}


/// The login page prefix: an `https` URL with an optional path and no userinfo, query or fragment.
pub fn login_prefix(text: &str) -> Option<String> {
    let url = Url::parse(text).ok()?;
    let origin = url.origin().ascii_serialization();
    let rebuilt = format!("{origin}{}", url.path());
    (origin.starts_with(HTTPS_PREFIX) && url.as_str() == rebuilt).then(|| format!("{}{LOGIN_PATH}", rebuilt.trim_end_matches('/')))
}


/// The `oidc` file the Zitadel path runs under: its organisation is the tenant's, and `mfa_amr` is `pwd` and `otp` (password mode) or exactly `[mfa]` (passkey mode).
pub fn check_oidc_policy(config: &ZitadelConfig, oidc: &OidcConfig) -> Result<LoginMode, &'static str> {
    if oidc.organisation_id.as_deref() != Some(config.organisation_id.as_str()) {
        Err("the oidc file must set organisation_id to the zitadel_login organisation_id")
    } else if oidc.mfa_amr == PASSKEY_AMR {
        Ok(LoginMode::Passkey)
    } else if REQUIRED_AMR.iter().all(|method| oidc.mfa_amr.iter().any(|listed| listed == method)) {
        Ok(LoginMode::Password)
    } else {
        Err("the oidc file mfa_amr must list pwd and otp, or be exactly [mfa]")
    }
}


/// The origin and the login prefix of a configuration, refused unless the provider origin is the OIDC issuer's.
pub fn check_config(config: &ZitadelConfig, issuer: &str) -> Result<(String, String), &'static str> {
    let origin = bare_https_origin(&config.base_url).ok_or("base_url must be a bare https origin")?;
    let prefix = login_prefix(&config.login_base_uri).ok_or("login_base_uri must be an https URL without userinfo, query or fragment")?;
    let issuer_origin = Url::parse(issuer).map(|url| url.origin().ascii_serialization());
    if issuer_origin.as_deref() != Ok(origin.as_str()) {
        Err("base_url must have the origin of the oidc issuer")
    } else if !is_digits(&config.organisation_id, ID_MAX_DIGITS) {
        Err("organisation_id must be digits")
    } else if !is_tenant_name(&config.tenant) || tenant_scope(&config.tenant).is_err() {
        Err("tenant is not a valid tenant name")
    } else if config.login_domain.as_deref().is_some_and(|domain| !valid_domain(domain)) {
        Err("login_domain is not a valid host name")
    } else if !valid_username(&config.decoy_user) {
        Err("decoy_user is not a valid user name")
    } else {
        Ok((origin, prefix))
    }
}


/// The relying party pair of a passkey login: both or neither, and the origin as a browser serialises it (computed once, never the raw text).
pub fn check_passkey_party(config: &ZitadelConfig) -> Result<Option<String>, &'static str> {
    match (config.rp_id.as_deref(), config.rp_origin.as_deref()) {
        (None, None) => Ok(None),
        (Some(rp_id), Some(rp_origin)) => {
            let url = Url::parse(rp_origin).map_err(|_| "rp_origin is not a URL")?;
            if valid_rp_id(rp_id) && valid_origin(&url, rp_id) {
                Ok(Some(url.origin().ascii_serialization()))
            } else {
                Err("rp_id or rp_origin is not an https relying party")
            }
        }
        _ => Err("rp_id and rp_origin must be set together"),
    }
}


pub fn zitadel_file_error(reason: &'static str) -> StartupError {
    StartupError::ZitadelLoginFile(reason)
}


/// The login client token, read per use through the checked private open: no symlink, 0600, capped, printable ASCII without whitespace.
pub fn read_token(path: &Path) -> Result<SecretString, ZitadelError> {
    let bytes = read_private(path).map_err(|error| {
        tracing::warn!(%error, "login client token file refused");
        ZitadelError::TokenFile
    })?;
    let text = String::from_utf8(bytes).map_err(|_| ZitadelError::TokenFile)?;
    let trimmed = text.trim_end();
    if is_visible_text(trimmed, SECRET_TEXT_MAX) {
        Ok(SecretString::from(trimmed.to_owned()))
    } else {
        Err(ZitadelError::TokenFile)
    }
}


/// A reply header value; ureq passes only text `http` accepts, so a refusal here is a transport fault.
pub fn header_value(text: &str) -> Result<HeaderValue, io::Error> {
    HeaderValue::from_str(text).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, REQUEST_REFUSED))
}


/// The production transport: no redirect followed, 4xx and 5xx kept as replies, headers `Content-Type` and `Location` only, body cut at the cap.
pub fn zitadel_call(agent: &Agent, request: HttpRequest, limits: CallLimits) -> Result<HttpResponse, io::Error> {
    let target = agent
        .request(request.method().as_str(), &request.uri().to_string())
        .timeout(limits.deadline);
    let prepared = request
        .headers()
        .iter()
        .try_fold(target, |built, (name, value)| value.to_str().map(|text| built.set(name.as_str(), text)))
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, REQUEST_REFUSED))?;
    let response = match prepared.send_bytes(request.body()) {
        Ok(response) | Err(ureq::Error::Status(_, response)) => Ok(response),
        Err(ureq::Error::Transport(_)) => Err(io::Error::new(io::ErrorKind::ConnectionAborted, TRANSPORT_FAILED)),
    }?;
    let status = StatusCode::from_u16(response.status()).unwrap_or(StatusCode::BAD_GATEWAY);
    let kept: Vec<(HeaderName, String)> = [header::CONTENT_TYPE, header::LOCATION]
        .into_iter()
        .filter_map(|name| response.header(name.as_str()).map(|value| (name.clone(), value.to_owned())))
        .collect();
    let mut body = Vec::new();
    response
        .into_reader()
        .take(limits.max_bytes + 1)
        .read_to_end(&mut body)
        .map_err(|error| io::Error::from(error.kind()))?;
    if body.len() as u64 > limits.max_bytes {
        Err(io::Error::new(io::ErrorKind::InvalidData, REPLY_TOO_LARGE))
    } else {
        let mut reply = Response::new(body);
        *reply.status_mut() = status;
        for (name, value) in kept {
            reply.headers_mut().insert(name, header_value(&value)?);
        }
        Ok(reply)
    }
}


/// Reads and checks the `zitadel_login` file against the OIDC configuration it belongs to, and builds the runtime.
pub fn load_zitadel(path: &Path, oidc: &OidcConfig) -> Result<ZitadelRuntime, StartupError> {
    let bytes = read_bytes_capped(path, ZITADEL_FILE_MAX_BYTES).map_err(public_refusal)?;
    forbidden_line(&bytes).map_or(Ok(()), |line| Err(StartupError::ZitadelLoginForbiddenByte { line }))?;
    let text = String::from_utf8_lossy(&bytes);
    let config: ZitadelConfig = parse_document(&text, &path.display().to_string())?;
    let (origin, login_prefix) = check_config(&config, &oidc.issuer).map_err(zitadel_file_error)?;
    let mode = check_oidc_policy(&config, oidc).map_err(zitadel_file_error)?;
    let rp_origin = check_passkey_party(&config).map_err(zitadel_file_error)?;
    if mode == LoginMode::Password || rp_origin.is_none() {
        tracing::warn!("zitadel passkey login routes are unavailable: they need mfa_amr [mfa], rp_id and rp_origin");
    }
    match config.roles_project.as_deref() {
        None => tracing::warn!("roles_project is not set: a role removed at the identity provider lasts until the next login"),
        Some(project) if valid_project(project, &oidc.additional_audiences) => {}
        Some(_) => Err(zitadel_file_error(
            "roles_project must be digits and one of the oidc additional_audiences",
        ))?,
    }
    let ca_pem = config.ca_file.as_deref().map(read_public).transpose()?;
    let agent = provider_agent(ca_pem.as_deref())?;
    let token_file = config.login_client_token_file.clone();
    let fingerprint = crate::reload::content_digest(&[bytes.as_slice(), ca_pem.as_deref().unwrap_or(&[])].concat());
    Ok(ZitadelRuntime {
        config,
        origin,
        login_prefix,
        http: Box::new(move |request, limits| zitadel_call(&agent, request, limits)),
        token: Box::new(move || read_token(&token_file)),
        delete_failures: AtomicU64::new(0),
        unknown_refusals: AtomicU64::new(0),
        fingerprint,
        rp_origin,
        mode,
    })
}


pub fn classify(status: StatusCode) -> ZitadelError {
    match status {
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => ZitadelError::ClientRejected,
        refused if refused.is_client_error() => ZitadelError::Refused,
        _ => ZitadelError::Unavailable,
    }
}


/// `^[A-Z]{1,16}-[A-Za-z0-9]{1,16}$`: the only form of a provider error id that may reach a log line.
pub fn is_error_id(text: &str) -> bool {
    text.split_once('-').is_some_and(|(prefix, suffix)| {
        (1..=ERROR_ID_PART_MAX).contains(&prefix.len())
            && prefix.bytes().all(|byte| byte.is_ascii_uppercase())
            && (1..=ERROR_ID_PART_MAX).contains(&suffix.len())
            && suffix.bytes().all(|byte| byte.is_ascii_alphanumeric())
    })
}


/// A decoyed refusal with an id outside the known list is counted and warned at powers of two: an upgrade that renames an id shows up here.
pub fn note_unknown_refusal(runtime: &ZitadelRuntime, ids: &[String], known: &[&str]) {
    if !ids.iter().any(|id| known.contains(&id.as_str())) {
        let count = runtime.unknown_refusals.fetch_add(1, Ordering::Relaxed).saturating_add(1);
        let shown = ids.iter().find(|id| is_error_id(id)).map_or("unrecognised", String::as_str);
        if count.is_power_of_two() {
            tracing::warn!(count, id = shown, "identity provider refusal id is not a known one");
        }
    }
}


/// A refused session check by status and error id only: just a 400 naming a password or second factor id ran a hash, every other 4xx takes the decoy.
pub fn session_refusal(runtime: &ZitadelRuntime, reply: &HttpResponse) -> ZitadelError {
    let status = reply.status();
    let ids: Vec<String> = serde_json::from_slice::<ErrorReply>(reply.body()).map_or_else(
        |error| {
            let category = error.classify();
            tracing::debug!(?category, "identity provider refusal has no details");
            Vec::new()
        },
        |parsed| parsed.details.into_iter().filter_map(|detail| detail.id).collect(),
    );
    let has = |wanted: &str| ids.iter().any(|id| id == wanted);
    let bad_request = status == StatusCode::BAD_REQUEST;
    if matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) {
        ZitadelError::ClientRejected
    } else if status == StatusCode::TOO_MANY_REQUESTS || !status.is_client_error() {
        ZitadelError::Unavailable
    } else if bad_request && has(PASSWORD_WRONG_ID) {
        ZitadelError::PasswordWrong
    } else if bad_request && SECOND_FACTOR_IDS.iter().any(|wanted| has(wanted)) {
        ZitadelError::SecondFactorWrong
    } else {
        note_unknown_refusal(runtime, &ids, &KNOWN_REFUSAL_IDS);
        ZitadelError::UnknownUser
    }
}


pub fn require_success(reply: HttpResponse) -> Result<HttpResponse, ZitadelError> {
    if reply.status().is_success() {
        Ok(reply)
    } else {
        Err(classify(reply.status()))
    }
}


pub fn send(runtime: &ZitadelRuntime, limits: CallLimits, call: Call) -> Result<HttpResponse, ZitadelError> {
    let builder = Request::builder()
        .method(call.method)
        .uri(call.url)
        .header(header::CONTENT_TYPE, JSON_TYPE);
    let authorised = call.token.iter().fold(builder, |built, token| {
        built.header(header::AUTHORIZATION, format!("Bearer {}", token.expose_secret()))
    });
    let request = authorised.body(call.body).map_err(|_| ZitadelError::Internal)?;
    (runtime.http)(request, limits).map_err(|error| {
        let kind = error.kind();
        tracing::warn!(?kind, "identity provider call failed");
        ZitadelError::Unavailable
    })
}


pub fn parse_reply<Reply: DeserializeOwned>(reply: &HttpResponse) -> Result<Reply, ZitadelError> {
    serde_json::from_slice(reply.body()).map_err(|error| {
        let category = error.classify();
        tracing::warn!(?category, "identity provider reply is malformed");
        ZitadelError::BadReply
    })
}


pub fn start_error(error: AuthError) -> ZitadelError {
    match error {
        AuthError::Oidc(denial) => ZitadelError::Start(denial),
        other => {
            tracing::warn!(%other, "login start failed");
            ZitadelError::Start(OidcDenial::Provider)
        }
    }
}


pub fn state_of(url: &Url) -> Option<String> {
    url.query_pairs().find(|(name, _)| name == "state").map(|(_, value)| value.into_owned())
}


/// The id of an authorize redirect: exactly the configured login page and `V2_` plus digits.
pub fn auth_request_id(runtime: &ZitadelRuntime, location: Option<&HeaderValue>) -> Result<String, ZitadelError> {
    location
        .and_then(|value| value.to_str().ok())
        .and_then(|text| text.strip_prefix(runtime.login_prefix.as_str()))
        .filter(|id| {
            id.strip_prefix(AUTH_REQUEST_PREFIX)
                .is_some_and(|digits| is_digits(digits, ID_MAX_DIGITS))
        })
        .map(str::to_owned)
        .ok_or(ZitadelError::BadLocation)
}


/// Step 1: the authorize request (PKCE, nonce and state by `start_login`, scoped to the tenant organisation), no redirect followed.
pub fn open_auth_request(
    runtime: &ZitadelRuntime,
    oidc: &OidcContext,
    pending: &mut PendingMap,
    now: OffsetDateTime,
    (random, source): (RandomFn, &str),
) -> Result<AuthRequest, ZitadelError> {
    let mut scoped = oidc.config.clone();
    scoped.scopes.push(format!("{ORG_SCOPE_PREFIX}{}", runtime.config.organisation_id));
    let context = OidcContext {
        config: &scoped,
        http: oidc.http,
        resolve: oidc.resolve,
        refresh: oidc.refresh,
    };
    let location = start_login(&context, pending, now, (random, source)).map_err(start_error)?;
    let url = Url::parse(&location).map_err(|_| ZitadelError::BadLocation)?;
    let state = state_of(&url).ok_or(ZitadelError::BadLocation)?;
    if url.origin().ascii_serialization() == runtime.origin {
        let call = Call {
            method: Method::GET,
            url: location,
            token: None,
            body: Vec::new(),
        };
        let reply = send(runtime, AUTHORIZE_LIMITS, call)?;
        if reply.status().is_redirection() {
            auth_request_id(runtime, reply.headers().get(header::LOCATION)).map(|id| AuthRequest { id, state })
        } else {
            Err(classify(reply.status()))
        }
    } else {
        Err(ZitadelError::BadLocation)
    }
}


/// Step 2: one `POST /v2/sessions` with the three checks and a short lifetime; a failed check leaves no session.
pub fn create_session(
    runtime: &ZitadelRuntime,
    token: &SecretString,
    credentials: &Credentials,
    lifetime_seconds: u64,
) -> Result<OpenSession, ZitadelError> {
    let body = json!({
        "checks": {
            "user": {"loginName": credentials.username},
            "password": {"password": credentials.password.expose_secret()},
            "totp": {"code": credentials.code.expose_secret()},
        },
        "lifetime": format!("{lifetime_seconds}s"),
    });
    let call = Call {
        method: Method::POST,
        url: format!("{}/v2/sessions", runtime.origin),
        token: Some(token),
        body: body.to_string().into_bytes(),
    };
    let reply = send(runtime, SESSION_CREATE_LIMITS, call)?;
    let accepted = if reply.status().is_success() {
        Ok(reply)
    } else {
        Err(session_refusal(runtime, &reply))
    }?;
    let created: SessionCreated = parse_reply(&accepted)?;
    if is_digits(&created.session_id, ID_MAX_DIGITS) && is_visible_text(&created.session_token, SECRET_TEXT_MAX) {
        Ok(OpenSession {
            id: created.session_id,
            token: SecretString::from(created.session_token),
        })
    } else {
        Err(ZitadelError::BadReply)
    }
}


/// The check of an unknown or inactive user, run against the decoy so that the reply costs one password hash like any other; its session, if any, is deleted.
pub fn decoy_check(runtime: &ZitadelRuntime, decoy_login: &str, credentials: &Credentials) -> ZitadelError {
    let decoy = Credentials {
        username: decoy_login,
        password: credentials.password,
        code: credentials.code,
    };
    (runtime.token)()
        .and_then(|token| {
            create_session(runtime, &token, &decoy, SESSION_LIFETIME_SECONDS).map(|session| {
                delete_counted(runtime, &token, &session.id);
                ZitadelError::Internal
            })
        })
        .unwrap_or_else(|error| error)
}


pub fn verified_since(factor: Option<&Factor>, started: OffsetDateTime) -> Result<(), ZitadelError> {
    let stamp = factor.and_then(|found| found.verified_at.as_deref()).ok_or(ZitadelError::FactorMissing)?;
    let verified = OffsetDateTime::parse(stamp, &Rfc3339).map_err(|_| ZitadelError::BadReply)?;
    if verified >= started {
        Ok(())
    } else {
        Err(ZitadelError::FactorMissing)
    }
}


/// Step 3: the session must show a password and a TOTP verified in this flow and a user of the tenant organisation.
pub fn check_session(runtime: &ZitadelRuntime, token: &SecretString, session_id: &str, started: OffsetDateTime) -> Result<(), ZitadelError> {
    let call = Call {
        method: Method::GET,
        url: format!("{}/v2/sessions/{session_id}", runtime.origin),
        token: Some(token),
        body: Vec::new(),
    };
    let read: SessionRead = parse_reply(&require_success(send(runtime, SESSION_READ_LIMITS, call)?)?)?;
    let factors = read.session.factors;
    verified_since(factors.password.as_ref(), started)?;
    verified_since(factors.totp.as_ref(), started)?;
    let organisation = factors.user.and_then(|user| user.organization_id);
    if organisation.as_deref() == Some(runtime.config.organisation_id.as_str()) {
        Ok(())
    } else {
        Err(ZitadelError::WrongOrganisation)
    }
}


/// The callback URL must be the configured redirect URL, with exactly one `code` and exactly one `state`, equal to the one sent.
pub fn read_callback(callback_url: &str, redirect_url: &str, state: &str, source: &str) -> Result<Callback, ZitadelError> {
    let url = Url::parse(callback_url).map_err(|_| ZitadelError::BadCallback)?;
    let redirect = Url::parse(redirect_url).map_err(|_| ZitadelError::BadCallback)?;
    let values = |name: &str| -> Vec<String> {
        url.query_pairs()
            .filter(|(key, _)| key == name)
            .map(|(_, value)| value.into_owned())
            .collect()
    };
    let same_target = url.origin() == redirect.origin() && url.path() == redirect.path();
    match (same_target, values("code").as_slice(), values("state").as_slice()) {
        (true, [code], [received]) if received == state && is_visible_text(code, SECRET_TEXT_MAX) => Ok(Callback {
            state: received.clone(),
            code: SecretString::from(code.clone()),
            source: source.to_owned(),
        }),
        _ => Err(ZitadelError::BadCallback),
    }
}


/// Step 4: `POST /v2/oidc/auth_requests/{id}` with the session; returns the `code` and `state` of the callback URL.
pub fn create_callback(
    runtime: &ZitadelRuntime,
    token: &SecretString,
    config: &OidcConfig,
    (request, session): (&AuthRequest, &OpenSession),
    source: &str,
) -> Result<Callback, ZitadelError> {
    let body = json!({"session": {"sessionId": session.id, "sessionToken": session.token.expose_secret()}});
    let call = Call {
        method: Method::POST,
        url: format!("{}/v2/oidc/auth_requests/{}", runtime.origin, request.id),
        token: Some(token),
        body: body.to_string().into_bytes(),
    };
    let created: CallbackCreated = parse_reply(&require_success(send(runtime, CALLBACK_LIMITS, call)?)?)?;
    read_callback(&created.callback_url, &config.redirect_url, &request.state, source)
}


pub fn delete_session(runtime: &ZitadelRuntime, token: &SecretString, session_id: &str) -> Result<(), ZitadelError> {
    let call = Call {
        method: Method::DELETE,
        url: format!("{}/v2/sessions/{session_id}", runtime.origin),
        token: Some(token),
        body: b"{}".to_vec(),
    };
    require_success(send(runtime, SESSION_DELETE_LIMITS, call)?).map(|_| ())
}


/// A failed delete is counted and logged, never swallowed; the session still ends at its lifetime.
pub fn delete_counted(runtime: &ZitadelRuntime, token: &SecretString, session_id: &str) {
    if let Err(error) = delete_session(runtime, token, session_id) {
        let failures = runtime.delete_failures.fetch_add(1, Ordering::SeqCst) + 1;
        tracing::warn!(%error, failures, "identity provider session delete failed");
    }
}


/// An open session, deleted when this guard drops: after the code exchange on success (Zitadel refuses the exchange of a code whose session is gone), at once on any refusal.
pub struct SessionGuard<'a> {
    pub runtime: &'a ZitadelRuntime,
    pub token: SecretString,
    pub id: String,
    pub keep: bool,
}


impl Drop for SessionGuard<'_> {
    fn drop(&mut self) {
        if !self.keep {
            delete_counted(self.runtime, &self.token, &self.id);
        }
    }
}


/// The callback to exchange and the session that must outlive the exchange.
pub struct Granted<'a> {
    pub callback: Callback,
    pub session: SessionGuard<'a>,
}


/// Steps 2 to 4 on an open auth request; no session outlives the returned guard, and a refusal deletes it before returning.
pub fn zitadel_login<'a>(
    runtime: &'a ZitadelRuntime,
    config: &OidcConfig,
    request: &AuthRequest,
    credentials: &Credentials,
    (started, source): (OffsetDateTime, &str),
) -> Result<Granted<'a>, ZitadelError> {
    let token = (runtime.token)()?;
    let session = create_session(runtime, &token, credentials, LOGIN_SESSION_LIFETIME_SECONDS)?;
    let guard = SessionGuard {
        runtime,
        token: token.clone(),
        id: session.id.clone(),
        keep: false,
    };
    check_session(runtime, &token, &session.id, started)
        .and_then(|()| create_callback(runtime, &token, config, (request, &session), source))
        .map(|callback| Granted { callback, session: guard })
}
