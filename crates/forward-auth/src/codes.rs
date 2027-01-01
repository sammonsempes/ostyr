//! The single-use sign-on codes: minted for one host, one user and one browser, redeemed once on that host, held in memory for 60 seconds.

use crate::limits::{CODES_MAX, CODES_PER_SOURCE_MAX, CODE_BYTES, CODE_SECONDS};
use crate::types::{CodeEntry, Codes, Rights};
use core_auth::oidc::PENDING_TTL_SECONDS;
use core_auth::random::random_array;
use core_auth::types::RandomFn;
use data_encoding::BASE64URL_NOPAD;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::{MutexGuard, PoisonError};
use waf::limits::SSO_EXCHANGE_PATH;


pub const START_COOKIE: &str = "__Host-ostyr-sso-start";


pub const WORD_CODES_FULL: &str = "codes_full";


pub const WORD_CODES_SOURCE_FULL: &str = "codes_source_full";


pub const WORD_RANDOM: &str = "random_failed";


pub const WORD_SESSION_ENDED: &str = "session_ended";


/// Why a code was not minted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CodeRefusal {
    #[error("the code table is full")]
    TableFull,
    #[error("the source holds its share of codes")]
    SourceFull,
    #[error("the random source failed")]
    Random,
    #[error("the sign-in session has ended")]
    SessionEnded,
}


/// What a code is minted for.
#[derive(Debug)]
pub struct NewCode<'a> {
    pub host: &'a str,
    pub subject: &'a str,
    pub groups: &'a [String],
    pub binding: &'a str,
    pub target: &'a str,
    pub source: &'a str,
    pub session_end: u64,
}


/// The base64url SHA-256 (43 characters) of a value: the code table key and the `sb` binding.
pub fn digest_text(value: &str) -> String {
    BASE64URL_NOPAD.encode(&Sha256::digest(value.as_bytes()))
}


/// The cookie header value of a start cookie.
pub fn start_cookie_text(value: &str) -> String {
    format!("{START_COOKIE}={value}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={PENDING_TTL_SECONDS}")
}


pub fn clear_start_cookie_text() -> String {
    format!("{START_COOKIE}=; Max-Age=0; Path=/; Secure; HttpOnly; SameSite=Lax")
}


/// A fresh start cookie value: 32 random bytes, base64url.
pub fn new_start_value(random: RandomFn) -> Option<String> {
    random_array::<CODE_BYTES>(random)
        .inspect_err(|error| tracing::error!(%error, "start cookie random failed"))
        .ok()
        .map(|bytes| BASE64URL_NOPAD.encode(&bytes))
}


/// The address the browser is sent to on the target host: built from the checked host and the constant path only.
pub fn exchange_url(host: &str, code: &str) -> String {
    format!("https://{host}{SSO_EXCHANGE_PATH}?code={code}")
}


/// The cookie groups that some rule of the host lists, in cookie order.
pub fn host_groups(rights: &Rights, host: &str, groups: &[String]) -> Vec<String> {
    let rules = rights.hosts.get(host).map(Vec::as_slice).unwrap_or(&[]);
    groups
        .iter()
        .filter(|group| rules.iter().any(|rule| rule.service.groups.contains(*group)))
        .cloned()
        .collect()
}


pub fn lock_codes(codes: &Codes) -> MutexGuard<'_, BTreeMap<String, CodeEntry>> {
    codes.lock().unwrap_or_else(PoisonError::into_inner)
}


/// A code lives while `now < expires` and the sign-in it comes from has not ended.
pub fn is_live(entry: &CodeEntry, now: u64) -> bool {
    now < entry.expires && now < entry.session_end
}


/// Mints a code under the table's own lock: expired entries go first, then the sign-in's end and both caps are checked at the insert.
pub fn mint_code(codes: &Codes, random: RandomFn, now: u64, new: &NewCode<'_>) -> Result<String, CodeRefusal> {
    let code = random_array::<CODE_BYTES>(random)
        .inspect_err(|error| tracing::error!(%error, "code random failed"))
        .map(|bytes| BASE64URL_NOPAD.encode(&bytes))
        .map_err(|_| CodeRefusal::Random)?;
    let mut map = lock_codes(codes);
    map.retain(|_, held| is_live(held, now));
    let from_source = map.values().filter(|held| held.source == new.source).count();
    if now >= new.session_end {
        Err(CodeRefusal::SessionEnded)
    } else if map.len() >= CODES_MAX {
        Err(CodeRefusal::TableFull)
    } else if from_source >= CODES_PER_SOURCE_MAX {
        Err(CodeRefusal::SourceFull)
    } else {
        map.insert(
            digest_text(&code),
            CodeEntry {
                host: new.host.to_owned(),
                subject: new.subject.to_owned(),
                groups: new.groups.to_vec(),
                binding: new.binding.to_owned(),
                target: new.target.to_owned(),
                source: new.source.to_owned(),
                expires: now.saturating_add(CODE_SECONDS),
                session_end: new.session_end,
            },
        );
        Ok(code)
    }
}


/// Single use: the entry is removed whatever its age and every check comes after; only a live one is returned.
pub fn take_code(codes: &Codes, code: &str, now: u64) -> Option<CodeEntry> {
    lock_codes(codes).remove(&digest_text(code)).filter(|entry| is_live(entry, now))
}


pub fn refusal_word(refusal: CodeRefusal) -> &'static str {
    match refusal {
        CodeRefusal::TableFull => WORD_CODES_FULL,
        CodeRefusal::SourceFull => WORD_CODES_SOURCE_FULL,
        CodeRefusal::Random => WORD_RANDOM,
        CodeRefusal::SessionEnded => WORD_SESSION_ENDED,
    }
}
