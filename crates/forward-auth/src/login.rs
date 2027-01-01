//! The login routes of the auth host: the checks every route shares, and the pages (`GET /`, `GET /login`, the script, `POST /logout`).

use crate::codes::{exchange_url, host_groups, mint_code, refusal_word, CodeRefusal, NewCode};
use crate::endpoint::{Runtime, NO_STORE};
use crate::keyfile::keys_loaded;
use crate::limits::LOGIN_BINDING_BYTES;
use crate::load::rights_loaded;
use crate::login_config::{login_loaded, LoginConfig};
use crate::login_page::{LOGIN_PAGE, LOGIN_SCRIPT, SIGNED_IN_PAGE, SIGNED_OUT_PAGE};
use crate::login_rd::{check_rd, rd_from_query};
use crate::login_state::{insert_context, login_cookie_text, login_cookie_value, refusal_reason};
use crate::service_settings::ServiceSettings;
use crate::session::{clear_cookie_text, cookie_from_fields, verify_cookie};
use crate::types::{Claims, LoginContext, LoginContexts, RdTarget, Rights, SessionKeys, SessionSettings};
use crate::verify::{forwarded_host, single};
use axum::extract::{ConnectInfo, Request, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, COOKIE, LOCATION, ORIGIN, REFERRER_POLICY, SET_COOKIE};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Extension;
use core_api::failure::reply;
use core_api::middleware::{rate_key, PAGE_CSP};
use core_api::model::{ApiError, ApiState, ForwardedBy, OidcRuntime, RequestId};
use core_api::oidc::refusal;
use core_api::types::Ceremonies;
use core_api::types::SharedState;
use core_api::zitadel_passkey_flow::end_in_background;
use core_audit::model::Outcome;
use core_auth::random::random_array;
use core_auth::session::hash_token;
use core_config::reload::{current_config, ReloadEngine};
use data_encoding::BASE64URL_NOPAD;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use url::Url;


pub const SEC_FETCH_SITE: HeaderName = HeaderName::from_static("sec-fetch-site");


pub const SAME_ORIGIN: &str = "same-origin";


pub const JSON_TYPE: &str = "application/json";


pub const SCRIPT_TYPE: &str = "text/javascript; charset=utf-8";


pub const HTML_TYPE: &str = "text/html; charset=utf-8";


pub const WORD_NO_CONTEXT: &str = "no_context";


pub const WORD_BAD_ORIGIN: &str = "bad_origin";


pub const WORD_NO_GROUP: &str = "no_group";


pub const NO_REFERRER: &str = "no-referrer";


/// What the login routes share: the live login engine, the contexts and the ceremonies of this service (never core-api's own map).
pub struct LoginRuntime {
    pub config: Arc<ReloadEngine<LoginConfig>>,
    pub contexts: LoginContexts,
    pub ceremonies: Ceremonies,
}


/// What a login route reads once its checks passed: one snapshot of every engine and the folded source.
pub struct Gated {
    pub login: Arc<LoginConfig>,
    pub runtime: Arc<OidcRuntime>,
    pub rights: Arc<Rights>,
    pub keys: Arc<SessionKeys>,
    pub settings: Arc<ServiceSettings>,
    pub peer: IpAddr,
    pub request_id: String,
}


/// An answer with a status and no body, no text.
pub fn fixed(status: StatusCode) -> Response {
    status.into_response()
}


/// The folded client address core-api put on the request.
pub fn peer_of(parts: &Parts) -> Option<IpAddr> {
    parts.extensions.get::<ConnectInfo<SocketAddr>>().map(|found| found.0.ip())
}


pub fn request_id_of(parts: &Parts) -> String {
    parts.extensions.get::<RequestId>().map_or_else(String::new, |found| found.0.clone())
}


/// Every engine must hold a good file, else 503; an auth host that the rights file also names is a loop and answers 503 too.
pub fn snapshot(runtime: &Runtime, login: &LoginRuntime, parts: &Parts) -> Result<Gated, StatusCode> {
    let peer = peer_of(parts).ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let config = current_config(&login.config);
    let oidc = config
        .runtime
        .clone()
        .filter(|_| login_loaded(&config))
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let rights = runtime
        .rights
        .as_ref()
        .map(|engine| current_config(engine))
        .filter(|loaded| rights_loaded(loaded))
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let keys = runtime
        .keys
        .as_ref()
        .map(|engine| current_config(engine))
        .filter(|loaded| keys_loaded(loaded))
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let settings = runtime
        .service
        .as_ref()
        .map(|engine| current_config(engine))
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    Ok(Gated {
        login: config,
        runtime: oidc,
        rights,
        keys,
        settings,
        peer,
        request_id: request_id_of(parts),
    })
}


/// The trusted forwarder first (no work for any other source), then the snapshot, then the host: only the auth host reaches a handler.
pub fn gate(runtime: &Runtime, login: &LoginRuntime, parts: &Parts) -> Result<Gated, StatusCode> {
    if parts.extensions.get::<ForwardedBy>().is_none() {
        Err(StatusCode::FORBIDDEN)
    } else {
        let gated = snapshot(runtime, login, parts)?;
        let host = forwarded_host(&parts.headers).ok();
        if host.as_deref() != Some(gated.login.auth_host.as_str()) {
            Err(StatusCode::NOT_FOUND)
        } else if gated.rights.hosts.contains_key(&gated.login.auth_host) {
            Err(StatusCode::SERVICE_UNAVAILABLE)
        } else {
            Ok(gated)
        }
    }
}


/// The page policy is exactly `PAGE_CSP`: the one a handler may keep.
pub fn html(body: &'static str, cookie: Option<&str>) -> Result<Response, ApiError> {
    let mut response = (
        StatusCode::OK,
        [
            (CONTENT_TYPE, HeaderValue::from_static(HTML_TYPE)),
            (CONTENT_SECURITY_POLICY, HeaderValue::from_static(PAGE_CSP)),
        ],
        body,
    )
        .into_response();
    let set = cookie.map(HeaderValue::from_str).transpose().map_err(|_| ApiError::Internal)?;
    set.into_iter().for_each(|value| {
        response.headers_mut().insert(SET_COOKIE, value);
    });
    Ok(response)
}


/// `Origin` must be the auth origin, and nothing else is read.
pub fn origin_is_auth(headers: &HeaderMap, auth_host: &str) -> bool {
    single(headers, &ORIGIN) == Some(format!("https://{auth_host}").as_str())
}


/// The same origin by `Origin`, else by `Sec-Fetch-Site`; neither is a refusal.
pub fn same_site_call(headers: &HeaderMap, auth_host: &str) -> bool {
    match single(headers, &ORIGIN) {
        Some(origin) => origin == format!("https://{auth_host}"),
        None => single(headers, &SEC_FETCH_SITE) == Some(SAME_ORIGIN),
    }
}


/// A JSON body: exactly one `Content-Type`, `application/json` with at most a parameter.
pub fn is_json(headers: &HeaderMap) -> bool {
    single(headers, &CONTENT_TYPE)
        .and_then(|value| value.split(';').next())
        .is_some_and(|kind| kind.trim().eq_ignore_ascii_case(JSON_TYPE))
}


/// Ends the ceremonies of the named challenge ids, off the request.
pub fn end_challenges(login: &LoginRuntime, ids: &[String]) {
    let taken = {
        let mut map = login.ceremonies.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        ids.iter().filter_map(|id| map.remove(id)).collect::<Vec<_>>()
    };
    end_in_background(taken);
}


/// The login page and its context; the browser's old context (if its cookie was valid) goes first.
pub fn login_page(app: &SharedState, login: &LoginRuntime, gated: &Gated, parts: &Parts, rd: Option<RdTarget>) -> Result<Response, ApiError> {
    let source = rate_key(gated.peer).to_string();
    let binding = BASE64URL_NOPAD.encode(&random_array::<LOGIN_BINDING_BYTES>(app.random).map_err(|_| ApiError::Internal)?);
    let now = (app.clock)();
    let context = LoginContext {
        rd,
        source: source.clone(),
        created: now,
        challenge_id: None,
    };
    let old = login_cookie_value(&parts.headers).map(hash_token);
    let ended = insert_context(&login.contexts, now, (hash_token(&binding), context), old.as_deref()).map_err(|full| {
        let reason = refusal_reason(full);
        refusal(app, &gated.request_id, &source, reason, Outcome::Denied, ApiError::TooManyRequests)
    })?;
    end_challenges(login, &ended);
    html(LOGIN_PAGE, Some(&login_cookie_text(&binding)))
}


/// The `rd` and `sb` of the query, `rd` checked against the rights snapshot: a bad one is a 400.
pub fn checked_rd(gated: &Gated, query: Option<&str>) -> Result<Option<RdTarget>, ApiError> {
    rd_from_query(query)
        .and_then(|found| {
            found
                .map(|(raw, sb)| check_rd(&raw, &gated.rights).map(|url| rd_target(&url, sb)))
                .transpose()
        })
        .map_err(|_| ApiError::BadRequest)
}


/// The host and the path with its query of a checked `rd`: the only parts the exchange ever uses.
pub fn rd_target(url: &Url, sb: String) -> RdTarget {
    RdTarget {
        host: url.host_str().map_or_else(String::new, str::to_owned),
        target: format!("{}{}", url.path(), url.query().map_or_else(String::new, |query| format!("?{query}"))),
        sb,
    }
}


/// 503 for a table or random failure, 429 for the per-source cap, 401 for a sign-in that has ended: named and audited, before any cookie.
pub fn code_refusal(app: &ApiState, who: (&str, &str), failure: CodeRefusal) -> ApiError {
    let error = match failure {
        CodeRefusal::TableFull => ApiError::Busy,
        CodeRefusal::SourceFull => ApiError::TooManyRequests,
        CodeRefusal::Random => ApiError::Internal,
        CodeRefusal::SessionEnded => ApiError::Unauthorized,
    };
    refusal(app, who.0, who.1, refusal_word(failure), Outcome::Denied, error)
}


/// A code for the rd host: the groups are filtered by that host's rules, none left is a 403, and the answer is the exchange address.
pub fn issue_code(
    app: &ApiState,
    runtime: &Runtime,
    rights: &Rights,
    who: (&str, &str),
    grant: (&RdTarget, &str, &[String], u64),
) -> Result<String, ApiError> {
    let (rd, subject, held, session_end) = grant;
    let groups = host_groups(rights, &rd.host, held);
    if groups.is_empty() {
        Err(refusal(app, who.0, who.1, WORD_NO_GROUP, Outcome::Denied, ApiError::Forbidden))
    } else {
        let new = NewCode {
            host: &rd.host,
            subject,
            groups: &groups,
            binding: &rd.sb,
            target: &rd.target,
            source: who.1,
            session_end,
        };
        mint_code(&runtime.codes, app.random, (runtime.clock)(), &new)
            .map(|code| exchange_url(&rd.host, &code))
            .map_err(|failure| code_refusal(app, who, failure))
    }
}


/// The redirect of a code: never cached, never leaked in a `Referer`.
pub fn code_redirect(location: &str) -> Response {
    (
        StatusCode::FOUND,
        [(LOCATION, location), (CACHE_CONTROL, NO_STORE), (REFERRER_POLICY, NO_REFERRER)],
    )
        .into_response()
}


/// A valid auth-host session and a valid `rd` need no passkey: a code for the target host that carries that session's end, or a 403 when no group reaches it.
pub fn sso_redirect(app: &SharedState, runtime: &Runtime, gated: &Gated, rd: &RdTarget, claims: &Claims) -> Result<Response, ApiError> {
    let source = rate_key(gated.peer).to_string();
    let grant = (rd, claims.subject.as_str(), claims.groups.as_slice(), claims.expires_at);
    issue_code(app, runtime, &gated.rights, (&gated.request_id, &source), grant).map(|location| code_redirect(&location))
}


/// A fresh context and its cookie, or the code redirect when the browser already holds a session.
pub fn open_login(app: &SharedState, runtime: &Runtime, login: &LoginRuntime, gated: &Gated, parts: &Parts) -> Result<Response, ApiError> {
    let rd = checked_rd(gated, parts.uri.query())?;
    match (rd, auth_claims(runtime, gated, &parts.headers)) {
        (Some(target), Some(claims)) => sso_redirect(app, runtime, gated, &target, &claims),
        (other, _) => login_page(app, login, gated, parts, other),
    }
}


/// `GET /login?rd=&sb=`: a fixed page and a context cookie, or a code redirect; no network call.
pub async fn login_endpoint(
    State(app): State<SharedState>,
    Extension(runtime): Extension<Arc<Runtime>>,
    Extension(login): Extension<Arc<LoginRuntime>>,
    request: Request,
) -> Response {
    let (parts, _) = request.into_parts();
    match gate(&runtime, &login, &parts) {
        Err(status) => fixed(status),
        Ok(gated) => reply(open_login(&app, &runtime, &login, &gated, &parts)),
    }
}


/// `GET /`: signed in (a valid session for the auth host) or a link to `/login`.
pub async fn index_endpoint(
    Extension(runtime): Extension<Arc<Runtime>>,
    Extension(login): Extension<Arc<LoginRuntime>>,
    request: Request,
) -> Response {
    let (parts, _) = request.into_parts();
    match gate(&runtime, &login, &parts) {
        Err(status) => fixed(status),
        Ok(gated) => {
            let signed_in = signed_in(&runtime, &gated, &parts.headers);
            reply(html(if signed_in { SIGNED_IN_PAGE } else { SIGNED_OUT_PAGE }, None))
        }
    }
}


/// The claims of the valid auth-host session the request carries, if any.
pub fn auth_claims(runtime: &Runtime, gated: &Gated, headers: &HeaderMap) -> Option<Claims> {
    let fields: Option<Vec<&str>> = headers.get_all(COOKIE).iter().map(|value| value.to_str().ok()).collect();
    let session = SessionSettings {
        session_seconds: gated.settings.session_seconds,
    };
    fields
        .and_then(|found| cookie_from_fields(&found).ok().map(str::to_owned))
        .and_then(|text| verify_cookie(&gated.keys, &session, &gated.login.auth_host, &text, &runtime.clock).ok())
}


pub fn signed_in(runtime: &Runtime, gated: &Gated, headers: &HeaderMap) -> bool {
    auth_claims(runtime, gated, headers).is_some()
}


/// `GET /login/login.js`: one static file.
pub async fn script_endpoint(
    Extension(runtime): Extension<Arc<Runtime>>,
    Extension(login): Extension<Arc<LoginRuntime>>,
    request: Request,
) -> Response {
    let (parts, _) = request.into_parts();
    match gate(&runtime, &login, &parts) {
        Err(status) => fixed(status),
        Ok(_) => (StatusCode::OK, [(CONTENT_TYPE, SCRIPT_TYPE)], LOGIN_SCRIPT).into_response(),
    }
}


/// `POST /logout`: same-origin only; clears the auth host's cookie and nothing else.
pub async fn logout_endpoint(
    Extension(runtime): Extension<Arc<Runtime>>,
    Extension(login): Extension<Arc<LoginRuntime>>,
    request: Request,
) -> Response {
    let (parts, _) = request.into_parts();
    match gate(&runtime, &login, &parts) {
        Err(status) => fixed(status),
        Ok(gated) if same_site_call(&parts.headers, &gated.login.auth_host) => {
            (StatusCode::NO_CONTENT, [(SET_COOKIE, clear_cookie_text())]).into_response()
        }
        Ok(_) => fixed(StatusCode::FORBIDDEN),
    }
}
