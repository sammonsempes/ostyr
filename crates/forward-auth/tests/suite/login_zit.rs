use data_encoding::{BASE64, BASE64URL_NOPAD};
use openidconnect::core::{CoreJwsSigningAlgorithm, CoreRsaPrivateSigningKey};
use openidconnect::http::{header, Response};
use openidconnect::{HttpRequest, HttpResponse, JsonWebKeyId, JsonWebKeySet, PrivateSigningKey};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use time::OffsetDateTime;


pub const ISSUER: &str = "https://idp.example";


pub const CLIENT_ID: &str = "test-client";


pub const CLIENT_SECRET: &str = "test-secret";


pub const KEY_ID: &str = "key-1";


pub const GOOD_KEY: &str = include_str!("../fixtures/good_key.pem");


pub const LOGIN_PREFIX: &str = "https://login.example/login/login?authRequest=";


pub const CHALLENGE: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ";


pub const CREDENTIAL_ID: &str = "CREDENTIALIDOFTHEUSER";


pub const RP_ID: &str = "auth.example.org";


pub const RP_ORIGIN: &str = "https://auth.example.org";


pub const ORGANISATION: &str = "123";


pub const FUTURE: &str = "2999-01-01T00:00:00Z";


pub const PAST: &str = "2000-01-01T00:00:00Z";


pub const HANG_GUARD: Duration = Duration::from_secs(60);


pub const FIRST_SESSION: u64 = 1_000;


pub const TOKEN_TTL: i64 = 3_600;


pub const INVALID_ARGUMENT: u8 = 3;


pub const STATUS_OK: u16 = 200;


pub const STATUS_CREATED: u16 = 201;


pub const STATUS_FOUND: u16 = 302;


pub const STATUS_BAD_REQUEST: u16 = 400;


pub const STATUS_NOT_FOUND: u16 = 404;


pub const STATUS_ERROR: u16 = 500;


pub const MARKER: &str = "MARKER-7f3a9c";


pub const CONFIG_TEXT: &str = "issuer: https://idp.example\nclient_id: test-client\nclient_secret: vault://kv/oidc\n\
redirect_url: https://auth.example.org/login/callback\ngroups_claim: urn:zitadel:iam:org:project:roles\norganisation_id: \"123\"\n\
mfa_amr: [mfa]\nrole_map: {}\n";


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Patch {
    Good,
    Refused,
    Down,
    Panics,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Read {
    Good,
    OtherOrganisation,
    NoUserVerification,
    NoWebauthn,
    Stale,
}


pub struct Flags {
    pub patch: Patch,
    pub read: Read,
    pub decoy_missing: bool,
    pub token_fails: bool,
    pub roles: Vec<(String, String)>,
    pub owner: String,
    pub token_error: bool,
    pub down: bool,
    pub subject: String,
    pub panic_start: bool,
}


pub struct Zit {
    pub calls: Mutex<Vec<String>>,
    pub flags: Mutex<Flags>,
    pub sessions: AtomicU64,
    pub issued: Mutex<BTreeMap<String, (String, String)>>,
    pub deletes: Mutex<Vec<String>>,
    pub deleted: Condvar,
    pub token_lock: Mutex<()>,
    pub hold: Mutex<bool>,
    pub held: Condvar,
    pub floors: Mutex<Vec<usize>>,
}


pub fn lock<Value>(mutex: &Mutex<Value>) -> MutexGuard<'_, Value> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}


pub fn reply(status: u16, body: &Value) -> Result<HttpResponse, io::Error> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .body(body.to_string().into_bytes())
        .map_err(io::Error::other)
}


pub fn signing_key() -> Result<CoreRsaPrivateSigningKey, Box<dyn std::error::Error>> {
    Ok(CoreRsaPrivateSigningKey::from_pem(GOOD_KEY, Some(JsonWebKeyId::new(KEY_ID.to_owned())))?)
}


pub fn make_jwt(claims: &Value) -> Result<String, Box<dyn std::error::Error>> {
    let header_part = BASE64URL_NOPAD.encode(json!({"alg": "RS256", "typ": "JWT", "kid": KEY_ID}).to_string().as_bytes());
    let payload_part = BASE64URL_NOPAD.encode(claims.to_string().as_bytes());
    let message = format!("{header_part}.{payload_part}");
    let signature = signing_key()?.sign(&CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256, message.as_bytes())?;
    Ok(format!("{message}.{}", BASE64URL_NOPAD.encode(&signature)))
}


pub fn jwks() -> Result<Value, Box<dyn std::error::Error>> {
    Ok(serde_json::to_value(JsonWebKeySet::new(vec![signing_key()?.as_verification_key()]))?)
}


pub fn metadata() -> Value {
    json!({
        "issuer": ISSUER,
        "authorization_endpoint": format!("{ISSUER}/authorize"),
        "token_endpoint": format!("{ISSUER}/token"),
        "jwks_uri": format!("{ISSUER}/jwks"),
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
    })
}


pub fn token_authorised(request: &HttpRequest) -> bool {
    let expected = format!("Basic {}", BASE64.encode(format!("{CLIENT_ID}:{CLIENT_SECRET}").as_bytes()));
    request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value == expected)
}


pub fn respond(zit: &Zit, id_token: Option<String>, request: HttpRequest) -> Result<HttpResponse, io::Error> {
    match request.uri().path() {
        "/.well-known/openid-configuration" => reply(STATUS_OK, &metadata()),
        "/jwks" => reply(STATUS_OK, &jwks().map_err(|error| io::Error::other(error.to_string()))?),
        "/token" if lock(&zit.flags).token_error => reply(STATUS_BAD_REQUEST, &json!({"error": "invalid_grant", "error_description": MARKER})),
        "/token" if !token_authorised(&request) => reply(STATUS_BAD_REQUEST, &json!({"error": "invalid_grant"})),
        "/token" => reply(
            STATUS_OK,
            &json!({"access_token": "access", "token_type": "bearer", "id_token": id_token}),
        ),
        _ => reply(STATUS_ERROR, &json!({})),
    }
}


pub fn answer(status: u16, body: &Value, location: Option<&str>) -> Result<HttpResponse, io::Error> {
    let builder = Response::builder().status(status);
    let located = location.iter().fold(builder, |built, value| built.header("location", *value));
    located.body(body.to_string().into_bytes()).map_err(io::Error::other)
}


pub fn refusal(status: u16, id: &str) -> Result<HttpResponse, io::Error> {
    answer(
        status,
        &json!({"code": INVALID_ARGUMENT, "message": MARKER, "details": [{"id": id, "message": MARKER}]}),
        None,
    )
}


pub fn query_value(query: &str, name: &str) -> String {
    query
        .split('&')
        .find_map(|pair| pair.strip_prefix(&format!("{name}=")))
        .unwrap_or("")
        .to_owned()
}


pub fn token_for(zit: &Zit, nonce: &str) -> Result<String, Box<dyn std::error::Error>> {
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let (roles, owner, subject) = {
        let flags = lock(&zit.flags);
        (flags.roles.clone(), flags.owner.clone(), flags.subject.clone())
    };
    let granted: serde_json::Map<String, Value> = roles.iter().map(|(role, org)| (role.clone(), json!({ org: "acme.example" }))).collect();
    let claims = json!({
        "iss": ISSUER,
        "aud": [CLIENT_ID],
        "sub": subject,
        "exp": now + TOKEN_TTL,
        "iat": now,
        "nonce": nonce,
        "amr": ["user", "mfa"],
        "urn:zitadel:iam:user:resourceowner:id": owner,
        "urn:zitadel:iam:org:project:roles": granted,
    });
    make_jwt(&claims)
}


pub fn user_of(request: &HttpRequest) -> String {
    let body: Value = serde_json::from_slice(request.body()).unwrap_or(Value::Null);
    body.pointer("/checks/user/loginName")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim_end_matches("@acme.example")
        .to_owned()
}


pub fn session_reply(zit: &Zit) -> Result<HttpResponse, io::Error> {
    let id = zit.sessions.fetch_add(1, Ordering::SeqCst);
    answer(
        STATUS_CREATED,
        &json!({"sessionId": id.to_string(), "sessionToken": "SESSIONTOKEN", "challenges": {"webAuthN": {
            "publicKeyCredentialRequestOptions": {"publicKey": {
                "challenge": CHALLENGE,
                "rpId": RP_ID,
                "timeout": FIRST_SESSION,
                "userVerification": "required",
                "allowCredentials": [{"type": "public-key", "id": CREDENTIAL_ID}],
            }}
        }}}),
        None,
    )
}


pub fn create_session(zit: &Zit, request: &HttpRequest) -> Result<HttpResponse, io::Error> {
    let name = user_of(request);
    lock(&zit.calls).push(format!("POST /v2/sessions {name}"));
    let missing = lock(&zit.flags).decoy_missing;
    match name.as_str() {
        "decoy" if missing => refusal(STATUS_ERROR, "WEBAU-4G8sw"),
        "alice" | "decoy" => session_reply(zit),
        _ => refusal(STATUS_NOT_FOUND, "QUERY-Dfbg2"),
    }
}


pub fn patch_session(zit: &Zit) -> Result<HttpResponse, io::Error> {
    let patch = lock(&zit.flags).patch;
    match patch {
        Patch::Good => answer(STATUS_OK, &json!({"sessionToken": "NEWTOKEN", "details": {}}), None),
        Patch::Refused => refusal(STATUS_ERROR, "WEBAU-3M9si"),
        Patch::Down => Err(io::Error::from(io::ErrorKind::ConnectionRefused)),
        Patch::Panics => {
            let zero = std::hint::black_box(u16::MIN);
            answer(STATUS_OK / zero, &json!({}), None)
        }
    }
}


pub fn read_session(zit: &Zit, id: &str) -> Result<HttpResponse, io::Error> {
    let read = lock(&zit.flags).read;
    let organisation = if read == Read::OtherOrganisation { "999" } else { ORGANISATION };
    let verified = if read == Read::Stale { PAST } else { FUTURE };
    let web_authn = if read == Read::NoWebauthn {
        Value::Null
    } else {
        json!({"verifiedAt": verified, "userVerified": read != Read::NoUserVerification})
    };
    answer(
        STATUS_OK,
        &json!({"session": {"id": id, "factors": {
            "user": {"verifiedAt": FUTURE, "id": "9", "organizationId": organisation},
            "webAuthN": web_authn,
        }}}),
        None,
    )
}


pub fn authorize(zit: &Zit, query: &str) -> Result<HttpResponse, io::Error> {
    let zero = if lock(&zit.flags).panic_start {
        std::hint::black_box(u16::MIN)
    } else {
        1
    };
    let _checked = 1 / zero;
    let jwt = token_for(zit, &query_value(query, "nonce")).map_err(|error| io::Error::other(error.to_string()))?;
    let mut issued = lock(&zit.issued);
    let id = format!("V2_{}", issued.len() + 1);
    issued.insert(id.clone(), (query_value(query, "state"), jwt));
    answer(STATUS_FOUND, &json!({}), Some(&format!("{LOGIN_PREFIX}{id}")))
}


pub fn wait_while_held(zit: &Zit) {
    let guard = lock(&zit.hold);
    drop(
        zit.held
            .wait_timeout_while(guard, HANG_GUARD, |held| *held)
            .unwrap_or_else(PoisonError::into_inner),
    );
}


pub fn stand_in(zit: &Zit, request: HttpRequest) -> Result<HttpResponse, io::Error> {
    let path = request.uri().path().to_owned();
    let query = request.uri().query().unwrap_or("").to_owned();
    let method = request.method().as_str().to_owned();
    if path == "/floor" {
        let reached = lock(&zit.calls).len();
        lock(&zit.floors).push(reached);
        answer(STATUS_OK, &json!({}), None)
    } else if lock(&zit.flags).down {
        Err(io::Error::from(io::ErrorKind::ConnectionRefused))
    } else {
        if path != "/v2/sessions" || method != "POST" {
            lock(&zit.calls).push(format!("{method} {path}"));
        }
        match (method.as_str(), path.as_str()) {
            ("GET", "/authorize") => {
                wait_while_held(zit);
                authorize(zit, &query)
            }
            ("POST", "/v2/sessions") => create_session(zit, &request),
            ("PATCH", _) => patch_session(zit),
            ("GET", session) => read_session(zit, session.trim_start_matches("/v2/sessions/")),
            ("POST", callback) if callback.starts_with("/v2/oidc/auth_requests/") => {
                let id = callback.trim_start_matches("/v2/oidc/auth_requests/");
                let state = lock(&zit.issued).get(id).map_or_else(String::new, |(state, _)| state.clone());
                let url = format!("https://auth.example.org/login/callback?code=CODE_{id}&state={state}");
                answer(STATUS_OK, &json!({"callbackUrl": url}), None)
            }
            ("DELETE", session) => {
                lock(&zit.deletes).push(session.trim_start_matches("/v2/sessions/").to_owned());
                zit.deleted.notify_all();
                answer(STATUS_OK, &json!({}), None)
            }
            _ => answer(STATUS_NOT_FOUND, &json!({}), None),
        }
    }
}


pub fn new_zit() -> Arc<Zit> {
    Arc::new(Zit {
        calls: Mutex::new(Vec::new()),
        flags: Mutex::new(Flags {
            patch: Patch::Good,
            read: Read::Good,
            decoy_missing: false,
            token_fails: false,
            roles: vec![("soc-analysts".to_owned(), ORGANISATION.to_owned())],
            owner: ORGANISATION.to_owned(),
            token_error: false,
            down: false,
            subject: "user-1".to_owned(),
            panic_start: false,
        }),
        sessions: AtomicU64::new(FIRST_SESSION),
        issued: Mutex::new(BTreeMap::new()),
        deletes: Mutex::new(Vec::new()),
        deleted: Condvar::new(),
        token_lock: Mutex::new(()),
        hold: Mutex::new(false),
        held: Condvar::new(),
        floors: Mutex::new(Vec::new()),
    })
}


pub fn calls_of(zit: &Zit) -> Vec<String> {
    lock(&zit.calls).clone()
}


pub fn wait_deletes(zit: &Zit, count: usize) -> Vec<String> {
    let guard = lock(&zit.deletes);
    let (done, _) = zit
        .deleted
        .wait_timeout_while(guard, HANG_GUARD, |found| found.len() < count)
        .unwrap_or_else(PoisonError::into_inner);
    let mut found = done.clone();
    found.sort();
    found
}


pub fn hold_authorize(zit: &Zit, held: bool) {
    *lock(&zit.hold) = held;
    zit.held.notify_all();
}
