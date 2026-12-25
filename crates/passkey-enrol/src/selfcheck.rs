//! The service's own check of its Zitadel credentials: the verdict from three replies, the three calls and the gate a start passes.

use crate::limits::{LIST_ENTRIES_MAX, MICROS_PER_SECOND, NANOS_PER_MICRO, SELFCHECK_CALLS, SELFCHECK_SECONDS};
use crate::recorded::read_recorded;
use crate::settings::EnrolSettings;
use crate::zitadel::{bearer, exchange, Call, ZitadelTarget};
use core_api::zitadel_login::CALL_DEADLINE_SECONDS;
use core_config::rfc3339::{parse_rfc3339, Rfc3339Refusals};
use openidconnect::http::{Method, StatusCode};
use secrecy::SecretString;
use serde::Deserialize;
use serde_json::json;
use serde_json::value::RawValue;
use std::io::ErrorKind;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::{Mutex, MutexGuard, PoisonError};
use time::OffsetDateTime;


/// A start is refused once its verdict is older than three checks and three call deadlines.
pub const VERDICT_MAX_AGE_MICROS: u64 = (SELFCHECK_CALLS * SELFCHECK_SECONDS + SELFCHECK_CALLS * CALL_DEADLINE_SECONDS) * MICROS_PER_SECOND;


/// The ids `zitadelinit` recorded for the enrolment machine user and its token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recorded {
    pub user_id: String,
    pub pat_id: String,
}


/// Why the credentials are not known to be the recorded ones: no answer, a refused one, an unreadable file of this service, then the changes in the order they are tested.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    Unavailable,
    Refused,
    FilesUnreadable,
    UserMismatch,
    SecretPresent,
    KeyPresent,
    ExtraToken,
    TokenMissing,
    TokenExpired,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Healthy,
    Drift(Reason),
}


/// What one check was computed under: the recorded ids (none when the file gave none), the Zitadel origin and the token file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub recorded: Option<Recorded>,
    pub origin: String,
    pub token_file: PathBuf,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checked {
    pub verdict: Verdict,
    pub identity: Identity,
    pub at_micros: u64,
}


/// One alert still to store for one tenant: the reason it reports and the first check that gave it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingAlert {
    pub tenant: String,
    pub reason: Reason,
    pub since_micros: u64,
    pub user_id: Option<String>,
}


/// The checks in a row that gave one same reason, and the time of the first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Run {
    pub reason: Reason,
    pub checks: u32,
    pub since_micros: u64,
}


/// `told` holds each reason told since the last healthy check once, so at most as many as `Reason` has.
#[derive(Debug, Default)]
pub struct CheckState {
    pub last: Option<Checked>,
    pub pending: Vec<PendingAlert>,
    pub run: Option<Run>,
    pub told: Vec<Reason>,
}


/// The verdict, the alerts waiting for the store and the counters of the checks; `clock` is injected.
pub struct SelfCheck {
    pub state: Mutex<CheckState>,
    pub clock: fn() -> OffsetDateTime,
    pub running: AtomicBool,
    pub skipped: AtomicU64,
    pub store_failures: AtomicU64,
}


/// The raw bodies of the three replies, or why there is none.
#[derive(Debug)]
pub struct Replies {
    pub pats: Result<Vec<u8>, Reason>,
    pub keys: Result<Vec<u8>, Reason>,
    pub user: Result<Vec<u8>, Reason>,
}


#[derive(Deserialize)]
pub struct Listing {
    #[serde(default)]
    pub result: Vec<Box<RawValue>>,
}


#[derive(Debug, Deserialize)]
pub struct Entry {
    pub id: String,
    #[serde(rename = "userId")]
    pub user_id: String,
    #[serde(rename = "expirationDate", default)]
    pub expiration_date: Option<String>,
}


/// A list of more than `LIST_ENTRIES_MAX` entries is `Over` and nothing of it is parsed.
#[derive(Debug)]
pub enum Listed {
    Over,
    Entries(Vec<Entry>),
}


#[derive(Deserialize)]
pub struct UserBody {
    pub user: Box<RawValue>,
}


#[derive(Deserialize)]
pub struct UserFields {
    #[serde(rename = "userId")]
    pub user_id: String,
    #[serde(default)]
    pub machine: Option<Box<RawValue>>,
}


#[derive(Deserialize)]
pub struct Machine {
    #[serde(rename = "hasSecret", default)]
    pub has_secret: Option<bool>,
}


#[derive(Debug, PartialEq, Eq)]
pub struct UserFacts {
    pub user_id: String,
    pub is_machine: bool,
    pub has_secret: bool,
}


pub fn new_selfcheck(clock: fn() -> OffsetDateTime) -> SelfCheck {
    SelfCheck {
        state: Mutex::new(CheckState::default()),
        clock,
        running: AtomicBool::new(false),
        skipped: AtomicU64::new(0),
        store_failures: AtomicU64::new(0),
    }
}


pub fn locked<Value>(mutex: &Mutex<Value>) -> MutexGuard<'_, Value> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}


/// The fixed word of a reason, the only text of a reply that reaches an alert, the audit or a log.
pub fn reason_word(reason: Reason) -> &'static str {
    match reason {
        Reason::Unavailable => "unavailable",
        Reason::Refused => "refused",
        Reason::FilesUnreadable => "files_unreadable",
        Reason::UserMismatch => "user_mismatch",
        Reason::SecretPresent => "secret_present",
        Reason::KeyPresent => "key_present",
        Reason::ExtraToken => "extra_token",
        Reason::TokenMissing => "token_missing",
        Reason::TokenExpired => "token_expired",
    }
}


/// Microseconds since the epoch; a clock before 1970 reads 0.
pub fn micros_of(now: OffsetDateTime) -> u64 {
    u64::try_from(now.unix_timestamp_nanos() / NANOS_PER_MICRO).unwrap_or(0)
}


fn shape_refused(error: serde_json::Error) {
    let category = error.classify();
    tracing::warn!(?category, "enrolment credential check reply refused");
}


/// A JSON object into its typed form: serde would also read an array as the struct's fields in order, which no Zitadel reply is.
pub fn parse_object<Typed: serde::de::DeserializeOwned>(text: &str) -> Option<Typed> {
    if text.trim_start().starts_with('{') {
        serde_json::from_str(text).map_err(shape_refused).ok()
    } else {
        tracing::warn!("enrolment credential check reply is not a JSON object");
        None
    }
}


pub fn parse_body<Typed: serde::de::DeserializeOwned>(body: &[u8]) -> Option<Typed> {
    std::str::from_utf8(body)
        .map_err(|_| tracing::warn!("enrolment credential check reply is not UTF-8"))
        .ok()
        .and_then(parse_object)
}


/// The count of the list first: over `LIST_ENTRIES_MAX` is `Over`, otherwise each entry is parsed typed.
pub fn parse_listing(body: &[u8]) -> Option<Listed> {
    let listing: Listing = parse_body(body)?;
    if listing.result.len() > LIST_ENTRIES_MAX {
        Some(Listed::Over)
    } else {
        listing
            .result
            .iter()
            .map(|raw| parse_object::<Entry>(raw.get()))
            .collect::<Option<Vec<Entry>>>()
            .map(Listed::Entries)
    }
}


/// The user and whether `machine` is an object, and whether it says `hasSecret: true`; an absent `hasSecret` is false.
pub fn parse_user(body: &[u8]) -> Option<UserFacts> {
    let parsed: UserBody = parse_body(body)?;
    let fields: UserFields = parse_object(parsed.user.get())?;
    let machine = fields.machine.as_deref().filter(|raw| raw.get().starts_with('{'));
    let has_secret = match machine {
        Some(raw) => parse_object::<Machine>(raw.get()).map(|parsed_machine| parsed_machine.has_secret == Some(true)),
        None => Some(false),
    }?;
    Some(UserFacts {
        user_id: fields.user_id,
        is_machine: machine.is_some(),
        has_secret,
    })
}


/// The expiry is a valid RFC 3339 time strictly after `now_seconds`; anything else, an absent one included, is not.
pub fn is_future(expiry: Option<&str>, now_seconds: i64) -> bool {
    let refusals = Rfc3339Refusals::default();
    expiry
        .and_then(|text| parse_rfc3339(text, &refusals).ok())
        .is_some_and(|parsed| parsed.unix_timestamp() > now_seconds)
}


pub fn is_foreign(listed: &Listed, user_id: &str) -> bool {
    match listed {
        Listed::Over => false,
        Listed::Entries(entries) => entries.iter().any(|entry| entry.user_id != user_id),
    }
}


pub fn has_entries(listed: &Listed) -> bool {
    match listed {
        Listed::Over => true,
        Listed::Entries(entries) => !entries.is_empty(),
    }
}


pub fn has_extra(listed: &Listed) -> bool {
    match listed {
        Listed::Over => true,
        Listed::Entries(entries) => entries.len() > 1,
    }
}


/// The recorded token is the only entry and unexpired.
pub fn token_verdict(pats: &Listed, recorded: &Recorded, now_seconds: i64) -> Verdict {
    match pats {
        Listed::Over => Verdict::Drift(Reason::ExtraToken),
        Listed::Entries(entries) => match entries.as_slice() {
            [] => Verdict::Drift(Reason::TokenMissing),
            [only] if only.id != recorded.pat_id => Verdict::Drift(Reason::TokenMissing),
            [only] if is_future(only.expiration_date.as_deref(), now_seconds) => Verdict::Healthy,
            [_only] => Verdict::Drift(Reason::TokenExpired),
            [_first, _second, ..] => Verdict::Drift(Reason::ExtraToken),
        },
    }
}


/// The reasons in their fixed order: the user, a secret, a key, an extra token, a missing token, an expired token.
pub fn judge(lists: (&Listed, &Listed), user: &UserFacts, recorded: &Recorded, now_seconds: i64) -> Verdict {
    let (pats, keys) = lists;
    if user.user_id != recorded.user_id || !user.is_machine || is_foreign(pats, &recorded.user_id) || is_foreign(keys, &recorded.user_id) {
        Verdict::Drift(Reason::UserMismatch)
    } else if user.has_secret {
        Verdict::Drift(Reason::SecretPresent)
    } else if has_entries(keys) {
        Verdict::Drift(Reason::KeyPresent)
    } else {
        token_verdict(pats, recorded, now_seconds)
    }
}


/// What a reply says; a reply that is not the expected shape is `Refused`, never an outage.
pub fn facts_of<Facts>(reply: &Result<Vec<u8>, Reason>, parse: fn(&[u8]) -> Option<Facts>) -> Result<Facts, Reason> {
    reply
        .as_deref()
        .map_err(|reason| *reason)
        .and_then(|body| parse(body).ok_or(Reason::Refused))
}


/// A secret, a key or an extra token that a reply shows although another reply is missing, in the order of `judge`.
pub fn seen_in_part(pats: Option<&Listed>, keys: Option<&Listed>, user: Option<&UserFacts>) -> Option<Reason> {
    if user.is_some_and(|facts| facts.has_secret) {
        Some(Reason::SecretPresent)
    } else if keys.is_some_and(has_entries) {
        Some(Reason::KeyPresent)
    } else if pats.is_some_and(has_extra) {
        Some(Reason::ExtraToken)
    } else {
        None
    }
}


/// The verdict of three replies; with one missing: what the others show, else a refusal, else `Drift(Unavailable)`.
pub fn verdict_of(replies: &Replies, recorded: &Recorded, now_seconds: i64) -> Verdict {
    let pats = facts_of(&replies.pats, parse_listing);
    let keys = facts_of(&replies.keys, parse_listing);
    let user = facts_of(&replies.user, parse_user);
    match (pats, keys, user) {
        (Ok(pat_list), Ok(key_list), Ok(facts)) => judge((&pat_list, &key_list), &facts, recorded, now_seconds),
        (some_pats, some_keys, some_user) => {
            let shown = seen_in_part(some_pats.as_ref().ok(), some_keys.as_ref().ok(), some_user.as_ref().ok());
            let missing = [some_pats.err(), some_keys.err(), some_user.err()];
            let loudest = missing.into_iter().flatten().find(|reason| *reason != Reason::Unavailable);
            Verdict::Drift(shown.or(loudest).unwrap_or(Reason::Unavailable))
        }
    }
}


/// `POST /v2/users/{kind}/search` filtered on the user itself (`userIdFilter.id`; a misspelt filter matches nothing and so never reads healthy).
pub fn search_call(origin: &str, kind: &str, user_id: &str) -> Call {
    Call {
        method: Method::POST,
        url: format!("{origin}/v2/users/{kind}/search"),
        body: json!({"filters": [{"userIdFilter": {"id": user_id}}]}).to_string().into_bytes(),
    }
}


pub fn user_call(origin: &str, user_id: &str) -> Call {
    Call {
        method: Method::GET,
        url: format!("{origin}/v2/users/{user_id}"),
        body: Vec::new(),
    }
}


/// 429 and 5xx are what a stopped or starting Zitadel gives; any other status is a refusal.
pub fn status_reason(status: StatusCode) -> Reason {
    if status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error() {
        Reason::Unavailable
    } else {
        Reason::Refused
    }
}


/// No connection or no answer in time is an outage; a body that is cut or over the cap, and anything unknown, is a refusal.
pub fn transport_reason(kind: ErrorKind) -> Reason {
    match kind {
        ErrorKind::ConnectionAborted | ErrorKind::ConnectionRefused | ErrorKind::ConnectionReset | ErrorKind::TimedOut => Reason::Unavailable,
        _ => Reason::Refused,
    }
}


/// One call; only a 200-class answer under the reply cap gives its body, anything else its reason and one fixed log line.
pub fn read_call(target: &ZitadelTarget, token: &SecretString, call: Call) -> Result<Vec<u8>, Reason> {
    let reply = exchange(target, token, call).map_err(|error| transport_reason(error.kind()))?;
    if reply.status().is_success() {
        Ok(reply.body().clone())
    } else {
        let status = reply.status().as_u16();
        tracing::warn!(status, "enrolment credential check call refused");
        Err(status_reason(reply.status()))
    }
}


/// The three calls with the enrolment token itself; without a token no call is made.
pub fn fetch_replies(target: &ZitadelTarget, recorded: &Recorded) -> Replies {
    match bearer(target) {
        Ok(token) => Replies {
            pats: read_call(target, &token, search_call(target.origin, "pats", &recorded.user_id)),
            keys: read_call(target, &token, search_call(target.origin, "keys", &recorded.user_id)),
            user: read_call(target, &token, user_call(target.origin, &recorded.user_id)),
        },
        Err(_fault) => Replies {
            pats: Err(Reason::FilesUnreadable),
            keys: Err(Reason::FilesUnreadable),
            user: Err(Reason::FilesUnreadable),
        },
    }
}


/// The identity one check or one start is judged under: one read of the recorded ids file, the origin and the token file of the same snapshot.
pub fn identity_of(settings: &EnrolSettings, origin: &str) -> Identity {
    let recorded = read_recorded(&settings.recorded_ids_file)
        .map_err(|error| tracing::warn!(%error, "recorded enrolment ids unreadable"))
        .ok();
    Identity {
        recorded,
        origin: origin.to_owned(),
        token_file: settings.credential_token_file.clone(),
    }
}


/// A start passes only on a `Healthy` verdict of this very identity, not older than `VERDICT_MAX_AGE_MICROS` and not from the future.
pub fn enrolment_open(selfcheck: &SelfCheck, identity: &Identity) -> bool {
    let now = micros_of((selfcheck.clock)());
    let state = locked(&selfcheck.state);
    state.last.as_ref().is_some_and(|checked| {
        checked.verdict == Verdict::Healthy
            && checked.identity == *identity
            && now.checked_sub(checked.at_micros).is_some_and(|age| age <= VERDICT_MAX_AGE_MICROS)
    })
}
