//! The verify decision on the forwarded headers and the session cookie: pure, no I/O, one snapshot in.

use crate::codes::{digest_text, new_start_value, start_cookie_text, START_COOKIE};
use crate::decide::{decide, reason_word};
use crate::limits::{HTTPS_PORT_SUFFIX, MAX_HOST_HEADER_BYTES, MAX_URI_HEADER_BYTES};
use crate::login_state::encoded_cookie;
use crate::session::{cookie_from_fields, valid_subject, verify_cookie};
use crate::session_error::SessionError;
use crate::types::{Claims, Context, Decision, Reason, Rights, Target, Verdict};
use axum::http::header::COOKIE;
use axum::http::{HeaderMap, HeaderName};
use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use waf::validate::check_host;


pub const FORWARDED_HOST: HeaderName = HeaderName::from_static("x-forwarded-host");


pub const FORWARDED_URI: HeaderName = HeaderName::from_static("x-forwarded-uri");


pub const FORWARDED_METHOD: HeaderName = HeaderName::from_static("x-forwarded-method");


pub const NAVIGATION_METHODS: [&str; 2] = ["GET", "HEAD"];


pub const WORD_BAD_SUBJECT: &str = "bad_subject";


pub const ENCODED_SEPARATORS: [&str; 2] = ["%2f", "%5c"];


/// The value of a header present exactly once and made of visible ASCII; none, two or an odd byte give `None`.
pub fn single<'a>(headers: &'a HeaderMap, name: &HeaderName) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    match (values.next(), values.next()) {
        (Some(value), None) => value.to_str().ok(),
        _ => None,
    }
}


/// One `X-Forwarded-Host`, at most 253 bytes, a `:443` suffix stripped and nothing else: any other port is refused by `check_host`.
pub fn forwarded_host(headers: &HeaderMap) -> Result<String, Reason> {
    let text = single(headers, &FORWARDED_HOST)
        .filter(|value| value.len() <= MAX_HOST_HEADER_BYTES)
        .ok_or(Reason::BadHost)?;
    check_host(text.strip_suffix(HTTPS_PORT_SUFFIX).unwrap_or(text)).map_err(|_| Reason::BadHost)
}


/// True when the path holds an encoded `/` or `\`, which a backend may read as one segment.
pub fn encoded_separator(path: &str) -> bool {
    let lowered = path.to_ascii_lowercase();
    ENCODED_SEPARATORS.iter().any(|separator| lowered.contains(separator))
}


/// One `X-Forwarded-Uri` of at most 2 048 bytes that starts with a single `/`: the path before the first `?` and the whole value.
pub fn forwarded_uri(headers: &HeaderMap) -> Result<(String, String), Reason> {
    let uri = single(headers, &FORWARDED_URI)
        .filter(|value| value.len() <= MAX_URI_HEADER_BYTES && value.starts_with('/') && !value.starts_with("//"))
        .ok_or(Reason::BadPath)?;
    let path = uri.split_once('?').map_or(uri, |(before, _)| before);
    if encoded_separator(path) {
        Err(Reason::BadPath)
    } else {
        Ok((path.to_owned(), uri.to_owned()))
    }
}


/// The one host and path the decision, the cookie and the login redirect all use.
pub fn target_of(headers: &HeaderMap) -> Result<Target, Reason> {
    let host = forwarded_host(headers)?;
    let (path, uri) = forwarded_uri(headers)?;
    Ok(Target { host, path, uri })
}


/// True when the original method was GET or HEAD (read from `X-Forwarded-Method`), the only ones that get a redirect to the login.
pub fn navigates(headers: &HeaderMap) -> bool {
    single(headers, &FORWARDED_METHOD).is_some_and(|method| NAVIGATION_METHODS.contains(&method))
}


/// The reason of a denial; an allow (never given for an empty group list) reads as `NoGroup`.
pub fn denied_reason(decision: &Decision) -> Reason {
    match decision {
        Decision::Deny(reason) => *reason,
        Decision::Allow { .. } => Reason::NoGroup,
    }
}


/// The login address with `rd` naming the checked host and the raw URI, percent-encoded, and `sb` the digest of the start cookie.
pub fn login_location(login: &str, target: &Target, binding: &str) -> String {
    let back = format!("https://{}{}", target.host, target.uri);
    format!("{login}?rd={}&sb={binding}", utf8_percent_encode(&back, NON_ALPHANUMERIC))
}


/// Every `Cookie` field is read; a field with a byte outside visible ASCII is a bad cookie.
pub fn session_claims(context: &Context<'_>, headers: &HeaderMap, host: &str) -> Result<Claims, SessionError> {
    let fields = headers
        .get_all(COOKIE)
        .iter()
        .map(|value| value.to_str().map_err(|_| SessionError::BadFormat))
        .collect::<Result<Vec<&str>, SessionError>>()?;
    let cookie = cookie_from_fields(&fields)?;
    verify_cookie(context.keys, context.session, host, cookie, context.clock)
}


/// The cookie groups the deciding service lists, comma separated: never the other groups.
pub fn granted_groups(rights: &Rights, service: &str, claims: &Claims) -> String {
    rights
        .services
        .iter()
        .filter(|candidate| candidate.name == service)
        .flat_map(|candidate| claims.groups.iter().filter(|group| candidate.groups.contains(*group)))
        .map(String::as_str)
        .collect::<Vec<&str>>()
        .join(",")
}


/// An allow only for a subject in the one shared grammar; anything else is a 403.
pub fn identity(rights: &Rights, service: &str, claims: &Claims) -> Verdict {
    if valid_subject(&claims.subject) {
        Verdict::Allow {
            user: claims.subject.clone(),
            groups: granted_groups(rights, service, claims),
        }
    } else {
        Verdict::Forbidden(WORD_BAD_SUBJECT)
    }
}


/// A valid session: the rights decide with its groups.
pub fn granted(context: &Context<'_>, target: &Target, claims: &Claims) -> Verdict {
    match decide(context.rights, &target.host, &target.path, &claims.groups) {
        Decision::Allow { service } => identity(context.rights, &service, claims),
        Decision::Deny(reason) => Verdict::Forbidden(reason_word(reason)),
    }
}


/// The start cookie the request already holds, else a fresh one: none if the random source fails.
pub fn start_value(context: &Context<'_>, headers: &HeaderMap) -> Option<String> {
    encoded_cookie(headers, START_COOKIE)
        .map(str::to_owned)
        .or_else(|| new_start_value(context.random))
}


/// No usable session: a redirect with the start cookie for a navigation, a 401 for anything else.
pub fn unauthenticated(context: &Context<'_>, headers: &HeaderMap, target: &Target) -> Verdict {
    if navigates(headers) {
        start_value(context, headers).map_or(Verdict::Unavailable, |value| Verdict::Login {
            location: login_location(context.login, target, &digest_text(&value)),
            cookie: start_cookie_text(&value),
        })
    } else {
        Verdict::Unauthorized(context.login.to_owned())
    }
}


/// A crypto or random failure is ours and answers 503; every other cookie refusal is "no session".
pub fn with_session(context: &Context<'_>, headers: &HeaderMap, target: &Target) -> Verdict {
    match session_claims(context, headers, &target.host) {
        Ok(claims) => granted(context, target, &claims),
        Err(SessionError::Crypto | SessionError::Random) => Verdict::Unavailable,
        Err(_) => unauthenticated(context, headers, target),
    }
}


/// Host and path first: a host or path the rights do not cover is a 403 before any cookie or redirect, so `rd` only ever names a rights host.
pub fn verdict(context: &Context<'_>, headers: &HeaderMap) -> Verdict {
    match target_of(headers) {
        Err(reason) => Verdict::Forbidden(reason_word(reason)),
        Ok(target) => match denied_reason(&decide(context.rights, &target.host, &target.path, &[])) {
            Reason::NoGroup => with_session(context, headers, &target),
            other => Verdict::Forbidden(reason_word(other)),
        },
    }
}
