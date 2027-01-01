//! `GET <SSO_EXCHANGE_PATH>?code=` on a target host: redeems a single-use code and sets that host's own session cookie.

use crate::admission::admit;
use crate::codes::{clear_start_cookie_text, digest_text, host_groups, take_code, START_COOKIE};
use crate::decide::reason_word;
use crate::endpoint::{busy_verdict, client_address, respond, snapshot_of, trusted, unread_body, Runtime};
use crate::limits::{CODE_ENCODED, MAX_EXCHANGE_QUERY_BYTES};
use crate::login_rd::is_unsafe_byte;
use crate::login_state::encoded_cookie;
use crate::session::{mint_cookie, set_cookie_text};
use crate::session_error::SessionError;
use crate::types::{CodeEntry, MintRequest, Rights, SessionKeys, SessionSettings, Verdict};
use crate::verify::forwarded_host;
use axum::extract::Request;
use axum::http::header::{REFERRER_POLICY, X_CONTENT_TYPE_OPTIONS};
use axum::http::{HeaderValue, Method};
use axum::response::Response;
use axum::Extension;
use core_api::zitadel_passkey::is_encoded;
use std::sync::Arc;


pub const WORD_BAD_CODE: &str = "bad_code";


pub const WORD_BAD_HOST: &str = "bad_host";


pub const WORD_BAD_BINDING: &str = "bad_binding";


pub const WORD_NO_GROUP: &str = "no_group";


pub const WORD_BAD_TARGET: &str = "bad_target";


pub const WORD_BAD_QUERY: &str = "bad_query";


pub const WORD_METHOD: &str = "method_refused";


pub const WORD_MINT: &str = "mint_failed";


pub const CODE_PREFIX: &str = "code=";


pub const NO_REFERRER: &str = "no-referrer";


pub const NOSNIFF: &str = "nosniff";


/// The one `code` of the query: `code=` and 43 base64url characters, nothing else; the size is checked first.
pub fn code_of(query: Option<&str>) -> Result<&str, Verdict> {
    query
        .filter(|text| text.len() <= MAX_EXCHANGE_QUERY_BYTES)
        .and_then(|text| text.strip_prefix(CODE_PREFIX))
        .filter(|code| is_encoded(code, CODE_ENCODED, CODE_ENCODED))
        .ok_or(Verdict::BadRequest(WORD_BAD_QUERY))
}


/// A path and query that starts with exactly one `/` and holds nothing a parser would reread: checked again at the last line.
pub fn safe_target(target: &str) -> bool {
    target.starts_with('/') && !target.starts_with("//") && !target.bytes().any(is_unsafe_byte)
}


/// The binding: the start cookie of this browser, hashed, must be the digest the code was minted for.
pub fn bound(headers: &axum::http::HeaderMap, entry: &CodeEntry) -> bool {
    encoded_cookie(headers, START_COOKIE).is_some_and(|value| digest_text(value) == entry.binding)
}


/// The checks after the removal: host, binding, target.
pub fn checked(entry: &CodeEntry, host: &str, headers: &axum::http::HeaderMap) -> Result<(), Verdict> {
    if entry.host != host {
        Err(Verdict::Forbidden(WORD_BAD_HOST))
    } else if !bound(headers, entry) {
        Err(Verdict::Forbidden(WORD_BAD_BINDING))
    } else if safe_target(&entry.target) {
        Ok(())
    } else {
        Err(Verdict::Forbidden(WORD_BAD_TARGET))
    }
}


/// A crypto or random failure of ours is a 503; any other refusal (a subject outside the grammar) is the fixed 403.
pub fn exchange_mint_refusal(error: &SessionError) -> Verdict {
    if matches!(error, SessionError::Crypto | SessionError::Random) {
        Verdict::Unavailable
    } else {
        Verdict::Forbidden(WORD_MINT)
    }
}


/// The groups filtered again against the current rights, then the host's own cookie, never beyond the sign-in's end, and the cleared start cookie.
pub fn redeemed_session(runtime: &Runtime, parts: (&Rights, &SessionKeys, &SessionSettings), entry: CodeEntry) -> Result<Verdict, Verdict> {
    let (rights, keys, settings) = parts;
    let groups = host_groups(rights, &entry.host, &entry.groups);
    if groups.is_empty() {
        Err(Verdict::Forbidden(WORD_NO_GROUP))
    } else {
        let request = MintRequest {
            subject: &entry.subject,
            groups: &groups,
            host: &entry.host,
            sign_in_end: Some(entry.session_end),
        };
        let minted = mint_cookie(keys, settings, &request, &runtime.clock, runtime.random).map_err(|error| exchange_mint_refusal(&error))?;
        Ok(Verdict::Redeemed {
            location: entry.target,
            cookies: [set_cookie_text(&minted), clear_start_cookie_text()],
        })
    }
}


/// The checks before any work, then the one removal and the checks after it; an error is the answer already.
pub fn redeem_request(runtime: &Runtime, request: &Request) -> Result<Verdict, Verdict> {
    trusted(request)?;
    let _slot = admit(&runtime.admission, client_address(request)?).map_err(busy_verdict)?;
    if request.method() != Method::GET {
        Err(Verdict::NotAllowed(WORD_METHOD))?;
    }
    unread_body(request.headers())?;
    let snapshot = snapshot_of(runtime)?;
    let host = forwarded_host(request.headers()).map_err(|reason| Verdict::Forbidden(reason_word(reason)))?;
    if !snapshot.rights.hosts.contains_key(&host) {
        Err(Verdict::Forbidden(WORD_BAD_HOST))?;
    }
    let code = code_of(request.uri().query())?;
    let entry = take_code(&runtime.codes, code, (runtime.clock)()).ok_or(Verdict::Forbidden(WORD_BAD_CODE))?;
    checked(&entry, &host, request.headers())?;
    let session = SessionSettings {
        session_seconds: snapshot.settings.session_seconds,
    };
    redeemed_session(runtime, (&snapshot.rights, &snapshot.keys, &session), entry)
}


/// The headers every answer of the exchange carries besides `no-store`.
pub fn hardened(mut response: Response) -> Response {
    response.headers_mut().insert(REFERRER_POLICY, HeaderValue::from_static(NO_REFERRER));
    response.headers_mut().insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static(NOSNIFF));
    response
}


/// The route `GET <SSO_EXCHANGE_PATH>`.
pub async fn exchange_endpoint(Extension(runtime): Extension<Arc<Runtime>>, request: Request) -> Response {
    let answer = redeem_request(&runtime, &request).unwrap_or_else(|refusal| refusal);
    hardened(respond(&runtime, &answer))
}
