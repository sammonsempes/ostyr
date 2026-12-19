//! `GET /verify`: the checks before any work (trusted forwarder, caps, no body), one snapshot, the decision, and the answer with `Cache-Control: no-store`.

use crate::admission::{admit, note_word, Admission, Busy, WORD_BUSY_GLOBAL, WORD_BUSY_SOURCE};
use crate::keyfile::keys_loaded;
use crate::load::rights_loaded;
use crate::service_settings::ServiceSettings;
use crate::types::{ClockFn, Context, Counts, Rights, SessionKeys, SessionSettings, Verdict};
use crate::verify::verdict;
use axum::body::Body;
use axum::extract::{ConnectInfo, Request};
use axum::http::header::{CACHE_CONTROL, CONTENT_LENGTH, LOCATION, TRANSFER_ENCODING};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Extension;
use core_api::model::ForwardedBy;
use core_config::reload::{current_config, ReloadEngine};
use std::net::SocketAddr;
use std::sync::Arc;


pub const REMOTE_USER: HeaderName = HeaderName::from_static("remote-user");


pub const REMOTE_GROUPS: HeaderName = HeaderName::from_static("remote-groups");


pub const AUTH_LOGIN: HeaderName = HeaderName::from_static("x-auth-login");


pub const NO_STORE: &str = "no-store";


pub const WORD_UNTRUSTED: &str = "untrusted_source";


pub const WORD_BODY: &str = "body_refused";


pub const WORD_UNAVAILABLE: &str = "unavailable";


pub const WORD_NO_SESSION: &str = "no_session";


pub const ZERO_LENGTH: &[u8] = b"0";


/// What the handler shares: the live engines (a settings engine that never loaded is `None`; a rights or keys engine holds an unloaded placeholder; both answer 503), the caps, the counters and the clock.
pub struct Runtime {
    pub service: Option<Arc<ReloadEngine<ServiceSettings>>>,
    pub rights: Option<Arc<ReloadEngine<Rights>>>,
    pub keys: Option<Arc<ReloadEngine<SessionKeys>>>,
    pub admission: Admission,
    pub counts: Counts,
    pub clock: ClockFn,
}


/// Only a request that core-api folded from a trusted forwarder carries `ForwardedBy`: any other source gets no work.
pub fn trusted(request: &Request) -> Result<(), Verdict> {
    request
        .extensions()
        .get::<ForwardedBy>()
        .map(|_| ())
        .ok_or(Verdict::Forbidden(WORD_UNTRUSTED))
}


/// A body (a length above zero, any `Transfer-Encoding`) is refused; this handler never reads it.
pub fn unread_body(headers: &HeaderMap) -> Result<(), Verdict> {
    if headers.contains_key(TRANSFER_ENCODING) || headers.get_all(CONTENT_LENGTH).iter().any(|value| value.as_bytes() != ZERO_LENGTH) {
        Err(Verdict::BadRequest(WORD_BODY))
    } else {
        Ok(())
    }
}


pub fn busy_verdict(busy: Busy) -> Verdict {
    match busy {
        Busy::Source => Verdict::TooMany(WORD_BUSY_SOURCE),
        Busy::Global => Verdict::TooMany(WORD_BUSY_GLOBAL),
    }
}


/// The folded client address core-api put on the request (the `Forwarded: for=` address of a trusted forwarder).
pub fn client_address(request: &Request) -> Result<std::net::IpAddr, Verdict> {
    request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|found| found.0.ip())
        .ok_or(Verdict::Unavailable)
}


/// The checks, the one snapshot and the decision; an error is the answer already.
pub fn guarded(runtime: &Runtime, request: &Request) -> Result<Verdict, Verdict> {
    trusted(request)?;
    let _slot = admit(&runtime.admission, client_address(request)?).map_err(busy_verdict)?;
    unread_body(request.headers())?;
    let rights = runtime
        .rights
        .as_ref()
        .map(|engine| current_config(engine))
        .filter(|loaded| rights_loaded(loaded))
        .ok_or(Verdict::Unavailable)?;
    let keys = runtime
        .keys
        .as_ref()
        .map(|engine| current_config(engine))
        .filter(|loaded| keys_loaded(loaded))
        .ok_or(Verdict::Unavailable)?;
    let settings = runtime
        .service
        .as_ref()
        .map(|engine| current_config(engine))
        .ok_or(Verdict::Unavailable)?;
    let session = SessionSettings {
        session_seconds: settings.session_seconds,
    };
    let context = Context {
        rights: &rights,
        keys: &keys,
        session: &session,
        login: &settings.login_url,
        clock: &runtime.clock,
    };
    Ok(verdict(&context, request.headers()))
}


/// The fixed word an answer is counted under; an allow is not counted.
pub fn word_of(answer: &Verdict) -> Option<&'static str> {
    match answer {
        Verdict::Allow { .. } => None,
        Verdict::Login(_) | Verdict::Unauthorized(_) => Some(WORD_NO_SESSION),
        Verdict::Forbidden(word) | Verdict::BadRequest(word) | Verdict::TooMany(word) => Some(word),
        Verdict::Unavailable => Some(WORD_UNAVAILABLE),
    }
}


/// The status and the headers of an answer.
pub fn parts_of(answer: &Verdict) -> (StatusCode, Vec<(HeaderName, &str)>) {
    match answer {
        Verdict::Allow { user, groups } => (StatusCode::OK, vec![(REMOTE_USER, user), (REMOTE_GROUPS, groups)]),
        Verdict::Login(location) => (StatusCode::FOUND, vec![(LOCATION, location)]),
        Verdict::Unauthorized(login) => (StatusCode::UNAUTHORIZED, vec![(AUTH_LOGIN, login)]),
        Verdict::Forbidden(_) => (StatusCode::FORBIDDEN, Vec::new()),
        Verdict::BadRequest(_) => (StatusCode::BAD_REQUEST, Vec::new()),
        Verdict::TooMany(_) => (StatusCode::TOO_MANY_REQUESTS, Vec::new()),
        Verdict::Unavailable => (StatusCode::SERVICE_UNAVAILABLE, Vec::new()),
    }
}


/// Every answer carries `no-store` and no body; a header value that cannot be built is a 503, never a partial answer.
pub fn build_response(status: StatusCode, extra: &[(HeaderName, &str)]) -> Response {
    let built = extra
        .iter()
        .map(|(name, text)| HeaderValue::from_str(text).map(|value| (name.clone(), value)))
        .collect::<Result<Vec<_>, _>>();
    match built {
        Ok(pairs) => {
            let mut headers: HeaderMap = pairs.into_iter().collect();
            headers.insert(CACHE_CONTROL, HeaderValue::from_static(NO_STORE));
            (status, headers, Body::empty()).into_response()
        }
        Err(error) => {
            tracing::warn!(%error, "a forward-auth header value cannot be built");
            (StatusCode::SERVICE_UNAVAILABLE, [(CACHE_CONTROL, NO_STORE)], Body::empty()).into_response()
        }
    }
}


/// The reply to a request: counted by its word, then built.
pub fn respond(runtime: &Runtime, answer: &Verdict) -> Response {
    word_of(answer).iter().for_each(|word| {
        note_word(&runtime.counts, word);
    });
    let (status, extra) = parts_of(answer);
    build_response(status, &extra)
}


/// The route `GET /verify` (and `HEAD`).
pub async fn verify_endpoint(Extension(runtime): Extension<Arc<Runtime>>, request: Request) -> Response {
    let answer = guarded(&runtime, &request).unwrap_or_else(|refusal| refusal);
    respond(&runtime, &answer)
}
