//! The login contexts: one per browser, created at `GET /login`, keyed by the SHA-256 of the `__Host-ostyr-login` cookie, removed on first use.

use crate::limits::{LOGIN_BINDING_ENCODED, LOGIN_CONTEXTS_MAX, LOGIN_CONTEXTS_PER_SOURCE};
use crate::types::{LoginContext, LoginContexts};
use axum::http::header::COOKIE;
use axum::http::HeaderMap;
use core_api::zitadel_passkey::is_encoded;
use core_auth::oidc::PENDING_TTL_SECONDS;
use std::collections::BTreeMap;
use std::sync::{MutexGuard, PoisonError};
use time::{Duration, OffsetDateTime};


pub const LOGIN_COOKIE: &str = "__Host-ostyr-login";


pub const REASON_SOURCE_FULL: &str = "login_source_full";


pub const REASON_TABLE_FULL: &str = "login_table_full";


/// Which bound refused a new context.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContextRefusal {
    Source,
    Table,
}


pub fn lock_contexts(contexts: &LoginContexts) -> MutexGuard<'_, BTreeMap<String, LoginContext>> {
    contexts.lock().unwrap_or_else(PoisonError::into_inner)
}


pub fn is_live(context: &LoginContext, now: OffsetDateTime) -> bool {
    now - context.created < Duration::seconds(PENDING_TTL_SECONDS)
}


pub fn refusal_reason(refusal: ContextRefusal) -> &'static str {
    match refusal {
        ContextRefusal::Source => REASON_SOURCE_FULL,
        ContextRefusal::Table => REASON_TABLE_FULL,
    }
}


/// The cookie header value of a new context.
pub fn login_cookie_text(value: &str) -> String {
    format!("{LOGIN_COOKIE}={value}; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age={PENDING_TTL_SECONDS}")
}


pub fn clear_login_cookie_text() -> String {
    format!("{LOGIN_COOKIE}=; Max-Age=0; Path=/; Secure; HttpOnly; SameSite=Lax")
}


/// The one `__Host-ostyr-login` value over every `Cookie` field, of the shape this service mints; none, two or a bad shape give `None`.
pub fn login_cookie_value(headers: &HeaderMap) -> Option<&str> {
    let fields = headers
        .get_all(COOKIE)
        .iter()
        .map(|value| value.to_str().ok())
        .collect::<Option<Vec<&str>>>()?;
    let mut found = fields
        .into_iter()
        .flat_map(|field| field.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .filter(|(name, _)| name.trim_end() == LOGIN_COOKIE)
        .map(|(_, value)| value);
    match (found.next(), found.next()) {
        (Some(value), None) if is_encoded(value, LOGIN_BINDING_ENCODED, LOGIN_BINDING_ENCODED) => Some(value),
        _ => None,
    }
}


/// The challenge ids of the contexts that expired, removed; their ceremonies are ended by the caller.
pub fn prune_contexts(map: &mut BTreeMap<String, LoginContext>, now: OffsetDateTime) -> Vec<String> {
    let dead: Vec<String> = map
        .iter()
        .filter(|(_, context)| !is_live(context, now))
        .map(|(key, _)| key.clone())
        .collect();
    dead.iter()
        .filter_map(|key| map.remove(key))
        .filter_map(|context| context.challenge_id)
        .collect()
}


/// Inserts a context after pruning the expired ones and the one `replaced` (the browser's old cookie); returns the ceremonies to end, or the bound that refused.
pub fn insert_context(
    contexts: &LoginContexts,
    now: OffsetDateTime,
    (key, context): (String, LoginContext),
    replaced: Option<&str>,
) -> Result<Vec<String>, ContextRefusal> {
    let mut map = lock_contexts(contexts);
    let mut ended = prune_contexts(&mut map, now);
    ended.extend(replaced.and_then(|old| map.remove(old)).and_then(|old_context| old_context.challenge_id));
    let from_source = map.values().filter(|held| held.source == context.source).count();
    if map.len() >= LOGIN_CONTEXTS_MAX {
        Err(ContextRefusal::Table)
    } else if from_source >= LOGIN_CONTEXTS_PER_SOURCE {
        Err(ContextRefusal::Source)
    } else {
        map.insert(key, context);
        Ok(ended)
    }
}


/// True when the key names a live context; nothing is removed.
pub fn has_context(contexts: &LoginContexts, key: &str, now: OffsetDateTime) -> bool {
    lock_contexts(contexts).get(key).is_some_and(|context| is_live(context, now))
}


/// Single use: the context is removed whatever its age; only a live one is returned.
pub fn take_context(contexts: &LoginContexts, key: &str, now: OffsetDateTime) -> Option<LoginContext> {
    lock_contexts(contexts).remove(key).filter(|context| is_live(context, now))
}


/// Records the challenge id of a started ceremony; the previous id (if any) is returned, `None` when the context is gone.
pub fn attach_challenge(contexts: &LoginContexts, key: &str, now: OffsetDateTime, id: &str) -> Option<Option<String>> {
    lock_contexts(contexts)
        .get_mut(key)
        .filter(|context| is_live(context, now))
        .map(|context| context.challenge_id.replace(id.to_owned()))
}
