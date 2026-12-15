use axum::http::{Request, Response};
use core_api::mfa_step_up::MAX_CEREMONIES_PER_SUBJECT;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};


pub const CHALLENGE: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ";


pub const CREDENTIAL_ID: &str = "CREDENTIALIDOFTHEUSER";


pub const RP_ID: &str = "ostyr.example";


pub const RP_ORIGIN: &str = "https://ostyr.example";


pub const ORGANISATION: &str = "123";


pub const FUTURE: &str = "2999-01-01T00:00:00Z";


pub const SESSION_BASE: u64 = 1_000;


pub const TIMEOUT_MS: u32 = 300_000;


pub const STATUS_OK: u16 = 200;


pub const STATUS_CREATED: u16 = 201;


pub const STATUS_BAD_REQUEST: u16 = 400;


pub const STATUS_NOT_FOUND: u16 = 404;


pub const STATUS_ERROR: u16 = 500;


pub const INVALID_ARGUMENT: u8 = 3;


pub const CEREMONY_CAP: usize = MAX_CEREMONIES_PER_SUBJECT;


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Patch {
    Good,
    Refused,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Read {
    Good,
    OtherUser,
}


pub struct Flags {
    pub patch: Patch,
    pub read: Read,
}


pub struct Zit {
    pub calls: Mutex<Vec<String>>,
    pub flags: Mutex<Flags>,
    pub sessions: AtomicU64,
    pub users: Mutex<BTreeMap<String, String>>,
    pub signatures: Mutex<Vec<String>>,
}


pub fn lock<Value>(mutex: &Mutex<Value>) -> MutexGuard<'_, Value> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}


pub fn new_zit() -> Zit {
    Zit {
        calls: Mutex::new(Vec::new()),
        flags: Mutex::new(Flags {
            patch: Patch::Good,
            read: Read::Good,
        }),
        sessions: AtomicU64::new(SESSION_BASE),
        users: Mutex::new(BTreeMap::new()),
        signatures: Mutex::new(Vec::new()),
    }
}


pub fn calls_of(zit: &Zit) -> Vec<String> {
    lock(&zit.calls).clone()
}


pub fn count_of(zit: &Zit, prefix: &str) -> usize {
    lock(&zit.calls).iter().filter(|call| call.starts_with(prefix)).count()
}


pub fn answer(status: u16, body: &Value) -> Result<Response<Vec<u8>>, io::Error> {
    Response::builder()
        .status(status)
        .body(body.to_string().into_bytes())
        .map_err(io::Error::other)
}


pub fn refusal(status: u16, id: &str) -> Result<Response<Vec<u8>>, io::Error> {
    answer(
        status,
        &json!({"code": INVALID_ARGUMENT, "message": "PEERTEXTMARKER", "details": [{"id": id, "message": "PEERDETAILMARKER"}]}),
    )
}


pub fn create_session(zit: &Zit, request: &Request<Vec<u8>>) -> Result<Response<Vec<u8>>, io::Error> {
    let body: Value = serde_json::from_slice(request.body()).unwrap_or(Value::Null);
    let user = body
        .pointer("/checks/user/userId")
        .and_then(Value::as_str)
        .map_or_else(String::new, str::to_owned);
    let id = zit.sessions.fetch_add(1, Ordering::SeqCst).to_string();
    lock(&zit.users).insert(id.clone(), user);
    answer(
        STATUS_CREATED,
        &json!({"sessionId": id, "sessionToken": "SESSIONTOKENMARKER", "challenges": {"webAuthN": {
            "publicKeyCredentialRequestOptions": {"publicKey": {
                "challenge": CHALLENGE, "rpId": RP_ID, "timeout": TIMEOUT_MS, "userVerification": "required",
                "allowCredentials": [{"type": "public-key", "id": CREDENTIAL_ID}],
            }}
        }}}),
    )
}


pub fn patch_session(zit: &Zit, request: &Request<Vec<u8>>) -> Result<Response<Vec<u8>>, io::Error> {
    let body: Value = serde_json::from_slice(request.body()).unwrap_or(Value::Null);
    let signature = body
        .pointer("/checks/webAuthN/credentialAssertionData/response/signature")
        .and_then(Value::as_str)
        .map_or_else(String::new, str::to_owned);
    let fresh = !lock(&zit.signatures).contains(&signature);
    lock(&zit.signatures).push(signature);
    let patch = lock(&zit.flags).patch;
    match (patch, fresh) {
        (Patch::Good, true) => answer(STATUS_OK, &json!({"sessionToken": "NEWTOKEN", "details": {}})),
        (Patch::Good, false) => refusal(STATUS_BAD_REQUEST, "COMMAND-Ioqu5"),
        (Patch::Refused, _) => refusal(STATUS_ERROR, "WEBAU-3M9si"),
    }
}


pub fn read_session(zit: &Zit, id: &str) -> Result<Response<Vec<u8>>, io::Error> {
    let read = lock(&zit.flags).read;
    let asked = lock(&zit.users).get(id).cloned().unwrap_or_else(String::new);
    let user = if read == Read::OtherUser { "55".to_owned() } else { asked };
    answer(
        STATUS_OK,
        &json!({"session": {"id": id, "factors": {
            "user": {"verifiedAt": FUTURE, "id": user, "organizationId": ORGANISATION},
            "webAuthN": {"verifiedAt": FUTURE, "userVerified": true},
        }}}),
    )
}


pub fn stand_in(zit: &Zit, request: Request<Vec<u8>>) -> Result<Response<Vec<u8>>, io::Error> {
    let path = request.uri().path().to_owned();
    let method = request.method().as_str().to_owned();
    lock(&zit.calls).push(format!("{method} {path}"));
    match (method.as_str(), path.as_str()) {
        ("POST", "/v2/sessions") => create_session(zit, &request),
        ("PATCH", _) => patch_session(zit, &request),
        ("GET", session) => read_session(zit, session.trim_start_matches("/v2/sessions/")),
        ("DELETE", _) => answer(STATUS_OK, &json!({})),
        _ => answer(STATUS_NOT_FOUND, &json!({})),
    }
}
