#[path = "support/lean.rs"]
mod lean;
#[path = "support/logging.rs"]
mod logging;
#[path = "support/types.rs"]
mod types;


use arc_swap::ArcSwapOption;
use core_api::mfa_step_up::{
    alive, begin_step_up, check_row, complete_step_up, count_attempt, end_ceremonies, join_failure, lock_tables, mfa_proof_of, proof_at, run_begin,
    run_complete, store_ceremony, store_proof, take_ceremony, target_of, valid_request_id, zitadel_of, PendingRequest, StepUpCaller, StepUpCeremony,
    StepUpError, StepUpOrigin, StepUpProof, StepUpTables, StepUpTarget, MAX_CEREMONIES_PER_SUBJECT, MAX_PROOFS, MAX_PROOFS_PER_SUBJECT,
    MAX_STEP_UP_ATTEMPTS, MAX_STEP_UP_CEREMONIES, MAX_TRACKED_REQUESTS, REQUEST_LIFETIME_SECONDS, STEP_UP_PROOF_SECONDS,
};
use core_api::middleware::admit_step_up;
use core_api::model::{ApiState, OidcRuntime};
use core_api::state::{MAX_STEP_UPS, MAX_ZITADEL_LOGINS};
use core_api::types::SharedState;
use core_api::zitadel_flow::admit_zitadel;
use core_api::zitadel_login::{CallLimits, LoginMode, ZitadelConfig, ZitadelError, ZitadelRuntime};
use core_api::zitadel_passkey::{start_passkey_session_by_id, PasskeyChallenge};
use core_auth::limiter::SOURCE_MAX_FAILURES;
use core_auth::model::IdpBinding;
use core_auth::oidc::parse_oidc_config;
use core_auth::rbac::builtin_catalog;
use core_auth::types::PendingMap;
use data_encoding::BASE64URL_NOPAD;
use lean::{audit_lines, lean_with, Lean};
use logging::capture_dispatch;
use openidconnect::http::Response;
use openidconnect::{HttpRequest, HttpResponse};
use secrecy::SecretString;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::error::Error;
use std::fs::{self, File};
use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, LazyLock, Mutex, PoisonError};
use std::time::Duration as StdDuration;
use time::{Duration, OffsetDateTime};
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use tracing::dispatcher::with_default;
use tracing_subscriber::fmt::writer::BoxMakeWriter;
use types::{TestError, TestResult};


const HANG_GUARD: StdDuration = StdDuration::from_secs(30);


const POLL_MILLIS: u64 = 100;


const POLL_ATTEMPTS: u64 = 300;


const BEGIN_GUARD: StdDuration = StdDuration::from_secs(10);


const CONFIG_TEXT: &str =
    "issuer: https://idp.example\nclient_id: test-client\nclient_secret: vault://kv/oidc\nredirect_url: https://ostyr.example/auth/oidc/callback\n\
    groups_claim: urn:zitadel:iam:org:project:roles\norganisation_id: \"123\"\nmfa_amr: [mfa]\nrole_map:\n  soc-analysts: [analyst]\n";


const ISSUER: &str = "https://idp.example";


const CHALLENGE: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ";


const CREDENTIAL_ID: &str = "CREDENTIALIDOFTHEUSER";


const RP_ID: &str = "ostyr.example";


const RP_ORIGIN: &str = "https://ostyr.example";


const ORGANISATION: &str = "123";


const FUTURE: &str = "2999-01-01T00:00:00Z";


const SUBJECT: &str = "9";


const USER: &str = "oidc:9";


const STRANGER: &str = "oidc:77";


const SESSION_BASE: u64 = 1_000;


const TIMEOUT_MS: u32 = 300_000;


const VERIFIED_AT: i64 = 1_000;


const TWICE: i64 = 2;


const TWO_ATTEMPTS: u32 = 2;


/// Ceremonies replaced by the five begins of one request: their deletes run detached.
const REPLACED_CEREMONIES: usize = 4;


const USER_VERIFICATION_OFF: u8 = 0x01;


const HEX_ID_LENGTH: usize = 32;


const EXPECTED_FAILURES: usize = 4;


const FLAGS_GOOD: u8 = 0x05;


const COUNTER: [u8; 4] = [0, 0, 0, 1];


const STATUS_OK: u16 = 200;


const STATUS_CREATED: u16 = 201;


const STATUS_BAD_REQUEST: u16 = 400;


const STATUS_NOT_FOUND: u16 = 404;


const STATUS_ERROR: u16 = 500;


const INVALID_ARGUMENT: u8 = 3;


const REQ_GOOD: &str = "00000000000000000000000000000001";


const REQ_OTHER: &str = "00000000000000000000000000000002";


const REQ_USED: &str = "00000000000000000000000000000003";


const REQ_OLD: &str = "00000000000000000000000000000004";


const REQ_FAIL: &str = "00000000000000000000000000000005";


const PREFIX_OWN: &str = "1111";


const PREFIX_STRANGER: &str = "2222";


const SUBJECT_STRANGER: &str = "77";


const RACERS: usize = 16;


const READS_AFTER_COMPLETE: u64 = 3;


const REQ_RACE: &str = "00000000000000000000000000000006";


const REQ_GONE: &str = "00000000000000000000000000000007";


const REQ_SECOND: &str = "00000000000000000000000000000008";


const ROW_AGE: i64 = 10;


const FILLER_BASE: usize = 100;


const MEGABYTE: usize = 1_048_576;


const SOURCE: &str = "198.51.100.7";


const PEER: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));


const LATER: i64 = 1;


const POOL: u32 = 4;


const ACCOUNTS: usize = 4;


const ACCOUNT_BASE: usize = 500;


const SERVED_ACCOUNTS: u64 = 2;


const REFUSED_BEGINS: usize = 1;


const POOL_FULL_TEXT: &str = "keyed pool full";


const OTHER_PEER: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));


const FIRST_AUDIT_RECORD: usize = 0;


static LOGGING: LazyLock<()> = LazyLock::new(|| {
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::DEBUG)
        .with_writer(std::io::sink)
        .finish();
    tracing::subscriber::set_global_default(subscriber)
        .inspect_err(|error| tracing::warn!(%error, "a subscriber was already set"))
        .ok();
});


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Start {
    Good,
    NoPasskey,
    Unknown,
    Marker,
    Down,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Patch {
    Good,
    Refused,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Read {
    Good,
    OtherUser,
    OtherOrganisation,
    NoUserVerification,
    NoFactor,
    Down,
    Gone,
    Garbage,
}


struct Flags {
    consume_on_patch: bool,
    start: Start,
    patch: Patch,
    read: Read,
    token_fails: bool,
}


struct Zit {
    calls: Mutex<Vec<String>>,
    starts: Mutex<Vec<String>>,
    flags: Mutex<Flags>,
    sessions: AtomicU64,
    deletes: Mutex<Vec<String>>,
    returned_deletes: AtomicU64,
    deleted: Condvar,
    held: Mutex<bool>,
    released: Condvar,
    signatures: Mutex<BTreeSet<String>>,
}


fn lock<Value>(mutex: &Mutex<Value>) -> std::sync::MutexGuard<'_, Value> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}


fn wait_released(zit: &Zit) {
    drop(
        zit.released
            .wait_timeout_while(lock(&zit.held), HANG_GUARD, |held| *held)
            .unwrap_or_else(PoisonError::into_inner),
    );
}


fn set_held(zit: &Zit, held: bool) {
    *lock(&zit.held) = held;
    zit.released.notify_all();
}


fn deletes_after(zit: &Zit, count: usize) -> Vec<String> {
    let seen = lock(&zit.deletes);
    zit.deleted
        .wait_timeout_while(seen, HANG_GUARD, |deleted| deleted.len() < count)
        .unwrap_or_else(PoisonError::into_inner)
        .0
        .clone()
}


fn answer(status: u16, body: &Value) -> Result<HttpResponse, io::Error> {
    Response::builder()
        .status(status)
        .body(body.to_string().into_bytes())
        .map_err(io::Error::other)
}


fn refusal(status: u16, id: &str) -> Result<HttpResponse, io::Error> {
    answer(
        status,
        &json!({"code": INVALID_ARGUMENT, "message": "PEERTEXTMARKER", "details": [{"id": id, "message": "PEERDETAILMARKER"}]}),
    )
}


fn create_session(zit: &Zit, request: &HttpRequest) -> Result<HttpResponse, io::Error> {
    lock(&zit.starts).push(String::from_utf8_lossy(request.body()).into_owned());
    let start = lock(&zit.flags).start;
    match start {
        Start::Good => {
            let id = zit.sessions.fetch_add(1, Ordering::SeqCst);
            answer(
                STATUS_CREATED,
                &json!({"sessionId": id.to_string(), "sessionToken": "SESSIONTOKENMARKER", "challenges": {"webAuthN": {
                    "publicKeyCredentialRequestOptions": {"publicKey": {
                        "challenge": CHALLENGE, "rpId": RP_ID, "timeout": TIMEOUT_MS, "userVerification": "required",
                        "allowCredentials": [{"type": "public-key", "id": CREDENTIAL_ID}],
                    }}
                }}}),
            )
        }
        Start::NoPasskey => refusal(STATUS_ERROR, "WEBAU-4G8sw"),
        Start::Unknown => refusal(STATUS_NOT_FOUND, "QUERY-Dfbg2"),
        Start::Marker => refusal(STATUS_BAD_REQUEST, "PEERIDMARKER-x1"),
        Start::Down => Err(io::Error::from(io::ErrorKind::ConnectionRefused)),
    }
}


fn consumed_marker(request_id: &str) -> PathBuf {
    std::env::temp_dir().join(format!("mfa-step-up-{}-{request_id}", std::process::id()))
}


fn patch_session(zit: &Zit, request: &HttpRequest) -> Result<HttpResponse, io::Error> {
    if lock(&zit.flags).consume_on_patch {
        fs::write(consumed_marker(REQ_RACE), b"")?;
    }
    let body: Value = serde_json::from_slice(request.body()).unwrap_or(Value::Null);
    let signature = body
        .pointer("/checks/webAuthN/credentialAssertionData/response/signature")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let fresh = lock(&zit.signatures).insert(signature);
    match (lock(&zit.flags).patch, fresh) {
        (Patch::Good, true) => answer(STATUS_OK, &json!({"sessionToken": "NEWTOKEN", "details": {}})),
        (Patch::Good, false) => refusal(STATUS_BAD_REQUEST, "COMMAND-Ioqu5"),
        (Patch::Refused, _) => refusal(STATUS_ERROR, "WEBAU-3M9si"),
    }
}


fn read_session(zit: &Zit, id: &str) -> Result<HttpResponse, io::Error> {
    let read = lock(&zit.flags).read;
    match read {
        Read::Down => Err(io::Error::from(io::ErrorKind::ConnectionRefused)),
        Read::Gone => refusal(STATUS_NOT_FOUND, "QUERY-SFeaa"),
        Read::Garbage => Response::builder().status(STATUS_OK).body(b"not json".to_vec()).map_err(io::Error::other),
        _ => full_session(read, id),
    }
}


fn full_session(read: Read, id: &str) -> Result<HttpResponse, io::Error> {
    let user = if read == Read::OtherUser { "55" } else { SUBJECT };
    let organisation = if read == Read::OtherOrganisation { "999" } else { ORGANISATION };
    let web_authn = match read {
        Read::NoFactor => Value::Null,
        other => json!({"verifiedAt": FUTURE, "userVerified": other != Read::NoUserVerification}),
    };
    answer(
        STATUS_OK,
        &json!({"session": {"id": id, "factors": {
            "user": {"verifiedAt": FUTURE, "id": user, "organizationId": organisation},
            "webAuthN": web_authn,
        }}}),
    )
}


fn stand_in(zit: &Zit, request: HttpRequest) -> Result<HttpResponse, io::Error> {
    let path = request.uri().path().to_owned();
    let method = request.method().as_str().to_owned();
    lock(&zit.calls).push(format!("{method} {path}"));
    match (method.as_str(), path.as_str()) {
        ("POST", "/v2/sessions") => create_session(zit, &request),
        ("PATCH", _) => patch_session(zit, &request),
        ("GET", session) => read_session(zit, session.trim_start_matches("/v2/sessions/")),
        ("DELETE", session) => {
            lock(&zit.deletes).push(session.trim_start_matches("/v2/sessions/").to_owned());
            zit.deleted.notify_all();
            wait_released(zit);
            zit.returned_deletes.fetch_add(1, Ordering::SeqCst);
            answer(STATUS_OK, &json!({}))
        }
        _ => answer(STATUS_NOT_FOUND, &json!({})),
    }
}


fn new_zit() -> Arc<Zit> {
    Arc::new(Zit {
        calls: Mutex::new(Vec::new()),
        starts: Mutex::new(Vec::new()),
        flags: Mutex::new(Flags {
            start: Start::Good,
            patch: Patch::Good,
            read: Read::Good,
            token_fails: false,
            consume_on_patch: false,
        }),
        sessions: AtomicU64::new(SESSION_BASE),
        deletes: Mutex::new(Vec::new()),
        returned_deletes: AtomicU64::new(0),
        deleted: Condvar::new(),
        held: Mutex::new(false),
        released: Condvar::new(),
        signatures: Mutex::new(BTreeSet::new()),
    })
}


fn zitadel_config() -> ZitadelConfig {
    ZitadelConfig {
        base_url: ISSUER.to_owned(),
        login_base_uri: "https://login.example/login".to_owned(),
        organisation_id: ORGANISATION.to_owned(),
        tenant: "acme".to_owned(),
        login_domain: Some("acme.example".to_owned()),
        login_client_token_file: "/nonexistent".into(),
        decoy_user: "decoy".to_owned(),
        ca_file: None,
        rp_id: Some(RP_ID.to_owned()),
        rp_origin: Some(RP_ORIGIN.to_owned()),
        roles_project: None,
    }
}


fn runtime_for(zit: &Arc<Zit>, mode: LoginMode, with_zitadel: bool) -> Result<OidcRuntime, TestError> {
    let (calls, tokens) = (zit.clone(), zit.clone());
    let zitadel = ZitadelRuntime {
        config: zitadel_config(),
        origin: ISSUER.to_owned(),
        login_prefix: "https://login.example/login/login?authRequest=".to_owned(),
        http: Box::new(move |request, _limits: CallLimits| stand_in(&calls, request)),
        token: Box::new(move || {
            if lock(&tokens.flags).token_fails {
                Err(ZitadelError::TokenFile)
            } else {
                Ok(SecretString::from("LOGINCLIENTTOKEN"))
            }
        }),
        delete_failures: AtomicU64::new(0),
        unknown_refusals: AtomicU64::new(0),
        fingerprint: "zitadel".to_owned(),
        rp_origin: Some(RP_ORIGIN.to_owned()),
        mode,
    };
    Ok(OidcRuntime {
        zitadel: with_zitadel.then_some(zitadel),
        fingerprint: "test".to_owned(),
        config: parse_oidc_config(CONFIG_TEXT, "oidc.yaml", &builtin_catalog())?,
        http: Box::new(|_request| Err(io::Error::other("no provider"))),
        resolve: Box::new(|_| Ok(SecretString::from("secret"))),
        pending: Mutex::new(PendingMap::default()),
        generations: Default::default(),
        refresh: Default::default(),
    })
}


fn row(requester: &str, age: i64, pending: bool) -> PendingRequest {
    PendingRequest {
        requester: requester.to_owned(),
        created_at: OffsetDateTime::now_utc().unix_timestamp() - age,
        pending,
    }
}


fn rows(_tenant: &str, request_id: &str) -> Result<Option<PendingRequest>, StepUpError> {
    match request_id {
        id if id.starts_with(PREFIX_OWN) => Ok(Some(row(USER, ROW_AGE, true))),
        id if id.starts_with(PREFIX_STRANGER) => Ok(Some(row(STRANGER, ROW_AGE, true))),
        REQ_GOOD | REQ_SECOND => Ok(Some(row(USER, ROW_AGE, true))),
        REQ_OTHER => Ok(Some(row(STRANGER, ROW_AGE, true))),
        REQ_USED => Ok(Some(row(USER, ROW_AGE, false))),
        REQ_OLD => Ok(Some(row(USER, REQUEST_LIFETIME_SECONDS + 1, true))),
        REQ_FAIL => Err(StepUpError::ProviderUnavailable),
        REQ_RACE => Ok(Some(row(USER, ROW_AGE, !consumed_marker(REQ_RACE).exists()))),
        _ => Ok(None),
    }
}


struct Env {
    fx: Lean,
    zit: Arc<Zit>,
    caller: StepUpCaller,
    origin: StepUpOrigin,
}


fn fingerprint_binding() -> IdpBinding {
    IdpBinding {
        session_id: "700".to_owned(),
        subject: SUBJECT.to_owned(),
        runtime_fingerprint: "zitadel".to_owned(),
        last_checked: OffsetDateTime::now_utc(),
    }
}


fn env_with(mode: LoginMode, with_zitadel: bool) -> Result<Env, TestError> {
    LazyLock::force(&LOGGING);
    let zit = new_zit();
    let runtime = runtime_for(&zit, mode, with_zitadel)?;
    let fx = lean_with(move |state| {
        Ok(ApiState {
            oidc: ArcSwapOption::from_pointee(runtime),
            ..state
        })
    })?;
    let tenant = fx.state.identity.load().tenant.clone();
    Ok(Env {
        fx,
        zit,
        caller: StepUpCaller {
            tenant,
            user: USER.to_owned(),
            binding: Some(fingerprint_binding()),
        },
        origin: StepUpOrigin {
            request_id: "http-request-1".to_owned(),
            peer: PEER,
            source: SOURCE.to_owned(),
        },
    })
}


fn env() -> Result<Env, TestError> {
    env_with(LoginMode::Passkey, true)
}


fn target(request_id: &str) -> StepUpTarget {
    StepUpTarget {
        request_id: request_id.to_owned(),
        pending: Arc::new(rows),
    }
}


fn assertion_with(challenge: &str, origin: &str, flags: u8) -> Vec<u8> {
    let mut authenticator = Sha256::digest(RP_ID.as_bytes()).to_vec();
    authenticator.push(flags);
    authenticator.extend_from_slice(&COUNTER);
    let client_data = json!({"type": "webauthn.get", "challenge": challenge, "origin": origin, "crossOrigin": false});
    json!({"id": CREDENTIAL_ID, "rawId": CREDENTIAL_ID, "type": "public-key", "response": {
        "authenticatorData": BASE64URL_NOPAD.encode(&authenticator),
        "clientDataJSON": BASE64URL_NOPAD.encode(client_data.to_string().as_bytes()),
        "signature": BASE64URL_NOPAD.encode(b"signature-bytes"),
        "userHandle": "dXNlcg",
    }})
    .to_string()
    .into_bytes()
}


fn good_assertion() -> Vec<u8> {
    assertion_with(CHALLENGE, RP_ORIGIN, FLAGS_GOOD)
}


async fn begin(env: &Env, request_id: &str) -> Result<core_api::mfa_step_up::StepUpChallenge, StepUpError> {
    begin_step_up(&env.fx.state, (&env.caller, &env.origin), &target(request_id)).await
}


async fn complete(env: &Env, request_id: &str, body: Vec<u8>) -> Result<StepUpProof, StepUpError> {
    complete_step_up(&env.fx.state, (&env.caller, &env.origin), &target(request_id), body).await
}


fn calls_of(zit: &Zit) -> Vec<String> {
    lock(&zit.calls).clone()
}


fn deletes_of(zit: &Zit) -> Vec<String> {
    lock(&zit.deletes).clone()
}


fn set_flags(zit: &Zit, adjust: impl FnOnce(&mut Flags)) {
    adjust(&mut lock(&zit.flags));
}


fn now_seconds() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}


fn reasons(env: &Env) -> Result<Vec<String>, TestError> {
    Ok(audit_lines(&env.fx)?
        .iter()
        .filter(|line| line.get("action") == Some(&json!("auth.step_up")))
        .filter_map(|line| line.pointer("/parameters/reason").and_then(Value::as_str).map(str::to_owned))
        .collect())
}


fn live_runtime(env: &Env) -> Result<Arc<OidcRuntime>, TestError> {
    env.fx.state.oidc.load_full().ok_or_else(|| TestError::from("no runtime"))
}


fn proof_key(tenant: &str, subject: &str, request_id: &str) -> (String, String, String) {
    (tenant.to_owned(), subject.to_owned(), request_id.to_owned())
}


fn proof_of(tenant: &str, subject: &str, request_id: &str, verified_at: i64) -> StepUpProof {
    StepUpProof {
        request_id: request_id.to_owned(),
        tenant: tenant.to_owned(),
        subject: subject.to_owned(),
        verified_at,
    }
}


fn ceremony_of(env: &Env, expires: OffsetDateTime) -> Result<StepUpCeremony, TestError> {
    Ok(StepUpCeremony {
        runtime: live_runtime(env)?,
        challenge: PasskeyChallenge {
            session: core_api::zitadel_login::OpenSession {
                id: "4242".to_owned(),
                token: SecretString::from("T"),
            },
            challenge: CHALLENGE.to_owned(),
        },
        started: OffsetDateTime::now_utc(),
        expires,
    })
}


#[tokio::test]
async fn a_good_step_up_stores_one_proof_bound_to_the_request_and_deletes_its_session() -> TestResult {
    let env = env()?;
    let before = now_seconds();
    let challenge = begin(&env, REQ_GOOD).await?;
    assert_eq!((challenge.challenge.as_str(), challenge.rp_id.as_str()), (CHALLENGE, RP_ID));
    assert_eq!(challenge.request_id, REQ_GOOD);
    assert_eq!(mfa_proof_of(&env.fx.state, &env.caller, REQ_GOOD), None);
    let proof = complete(&env, REQ_GOOD, good_assertion()).await?;
    assert_eq!(
        (proof.request_id.as_str(), proof.tenant.as_str(), proof.subject.as_str()),
        (REQ_GOOD, env.caller.tenant.as_str(), USER)
    );
    assert!(proof.verified_at >= before);
    assert_eq!(mfa_proof_of(&env.fx.state, &env.caller, REQ_GOOD), Some(proof.clone()));
    assert_eq!(mfa_proof_of(&env.fx.state, &env.caller, REQ_GOOD), Some(proof));
    assert_eq!(
        calls_of(&env.zit),
        [
            "POST /v2/sessions",
            "PATCH /v2/sessions/1000",
            "GET /v2/sessions/1000",
            "DELETE /v2/sessions/1000"
        ]
    );
    let started = lock(&env.zit.starts).clone();
    let start: Value = serde_json::from_str(started.first().ok_or("no start")?)?;
    assert_eq!(start.pointer("/checks/user/userId"), Some(&json!(SUBJECT)));
    assert_eq!(start.pointer("/checks/user/loginName"), None);
    assert_eq!(reasons(&env)?, ["begun", "verified"]);
    let lines = audit_lines(&env.fx)?;
    let record = lines
        .iter()
        .find(|line| line.get("action") == Some(&json!("auth.step_up")))
        .ok_or("no record")?;
    assert_eq!(record.get("target"), Some(&json!(format!("step_up:{REQ_GOOD}"))));
    assert_eq!(record.get("actor_id"), Some(&json!(USER)));
    let text = serde_json::to_string(&lines)?;
    assert!(!text.contains(CHALLENGE) && !text.contains("signature") && !text.contains("SESSIONTOKENMARKER"));
    assert_eq!(FIRST_AUDIT_RECORD, 0);
    Ok(())
}


#[tokio::test]
async fn the_login_time_mfa_alone_is_never_a_proof() -> TestResult {
    let env = env()?;
    assert_eq!(mfa_proof_of(&env.fx.state, &env.caller, REQ_GOOD), None);
    begin(&env, REQ_GOOD).await?;
    assert_eq!(mfa_proof_of(&env.fx.state, &env.caller, REQ_GOOD), None);
    Ok(())
}


#[tokio::test]
async fn another_users_request_id_is_refused_before_any_call_and_burns_no_attempt() -> TestResult {
    let env = env()?;
    assert_eq!(begin(&env, REQ_OTHER).await.err(), Some(StepUpError::NoPendingRequest));
    assert_eq!(
        complete(&env, REQ_OTHER, good_assertion()).await.err(),
        Some(StepUpError::NoPendingRequest)
    );
    assert!(calls_of(&env.zit).is_empty());
    assert!(lock_tables(&env.fx.state).attempts.is_empty());
    assert_eq!(reasons(&env)?, ["no_pending_request", "no_pending_request"]);
    Ok(())
}


#[tokio::test]
async fn a_missing_a_used_an_expired_and_a_failing_row_are_each_refused_before_any_call() -> TestResult {
    let env = env()?;
    assert_eq!(begin(&env, REQ_GONE).await.err(), Some(StepUpError::NoPendingRequest));
    assert_eq!(begin(&env, REQ_USED).await.err(), Some(StepUpError::NoPendingRequest));
    assert_eq!(begin(&env, REQ_OLD).await.err(), Some(StepUpError::RequestExpired));
    assert_eq!(begin(&env, REQ_FAIL).await.err(), Some(StepUpError::ProviderUnavailable));
    assert!(calls_of(&env.zit).is_empty());
    assert!(check_row(&target(REQ_GOOD), &env.caller, OffsetDateTime::now_utc()).is_ok());
    Ok(())
}


#[tokio::test]
async fn another_tenants_or_subjects_proof_is_never_returned() -> TestResult {
    let env = env()?;
    begin(&env, REQ_GOOD).await?;
    complete(&env, REQ_GOOD, good_assertion()).await?;
    let other_tenant = StepUpCaller {
        tenant: "other".to_owned(),
        ..env.caller.clone()
    };
    let other_user = StepUpCaller {
        user: STRANGER.to_owned(),
        ..env.caller.clone()
    };
    assert_eq!(mfa_proof_of(&env.fx.state, &other_tenant, REQ_GOOD), None);
    assert_eq!(mfa_proof_of(&env.fx.state, &other_user, REQ_GOOD), None);
    assert_eq!(mfa_proof_of(&env.fx.state, &env.caller, REQ_SECOND), None);
    assert_eq!(
        begin_step_up(&env.fx.state, (&other_tenant, &env.origin), &target(REQ_GOOD)).await.err(),
        Some(StepUpError::OtherTenant)
    );
    Ok(())
}


#[tokio::test]
async fn a_different_zitadel_user_is_refused_whether_zitadel_or_the_session_read_says_so() -> TestResult {
    let cases = [
        (Patch::Refused, Read::Good, StepUpError::AssertionRefused),
        (Patch::Good, Read::OtherUser, StepUpError::OtherSubject),
        (Patch::Good, Read::OtherOrganisation, StepUpError::OtherSubject),
    ];
    for (patch, read, expected) in cases {
        let env = env()?;
        set_flags(&env.zit, |flags| {
            flags.patch = patch;
            flags.read = read;
        });
        begin(&env, REQ_GOOD).await?;
        assert_eq!(complete(&env, REQ_GOOD, good_assertion()).await.err(), Some(expected));
        assert_eq!(mfa_proof_of(&env.fx.state, &env.caller, REQ_GOOD), None);
        assert_eq!(deletes_of(&env.zit).len(), 1);
    }
    Ok(())
}


#[tokio::test]
async fn a_replayed_assertion_is_refused_by_the_consumed_ceremony_and_by_zitadel() -> TestResult {
    let env = env()?;
    begin(&env, REQ_GOOD).await?;
    complete(&env, REQ_GOOD, good_assertion()).await?;
    let before = calls_of(&env.zit).len();
    assert_eq!(complete(&env, REQ_GOOD, good_assertion()).await.err(), Some(StepUpError::CeremonyMissing));
    assert_eq!(calls_of(&env.zit).len(), before);
    begin(&env, REQ_GOOD).await?;
    assert_eq!(
        complete(&env, REQ_GOOD, good_assertion()).await.err(),
        Some(StepUpError::AssertionRefused)
    );
    Ok(())
}


#[tokio::test]
async fn a_complete_with_no_begin_is_refused_and_counts_a_source_failure() -> TestResult {
    let env = env()?;
    assert_eq!(complete(&env, REQ_GOOD, good_assertion()).await.err(), Some(StepUpError::CeremonyMissing));
    assert!(calls_of(&env.zit).is_empty());
    let keys: Vec<String> = core_api::state::lock_auth(&env.fx.state).attempts.keys().cloned().collect();
    assert!(keys.iter().any(|key| key.starts_with("source:")));
    Ok(())
}


#[tokio::test]
async fn an_outage_counts_no_source_failure_and_a_refused_assertion_counts_one() -> TestResult {
    let env = env()?;
    set_flags(&env.zit, |flags| flags.start = Start::Down);
    assert_eq!(begin(&env, REQ_GOOD).await.err(), Some(StepUpError::ProviderUnavailable));
    set_flags(&env.zit, |flags| flags.start = Start::Good);
    begin(&env, REQ_GOOD).await?;
    assert_eq!(complete(&env, REQ_GOOD, b"{}".to_vec()).await.err(), Some(StepUpError::AssertionRefused));
    let keys: Vec<String> = core_api::state::lock_auth(&env.fx.state).attempts.keys().cloned().collect();
    assert_eq!(keys.iter().filter(|key| key.starts_with("source:")).count(), 1);
    Ok(())
}


#[test]
fn a_proof_is_dropped_on_read_once_expired_and_never_before() -> TestResult {
    let mut tables = StepUpTables::default();
    let key = proof_key("acme", USER, REQ_GOOD);
    store_proof(&mut tables, key.clone(), proof_of("acme", USER, REQ_GOOD, VERIFIED_AT), VERIFIED_AT)?;
    assert!(proof_at(&mut tables, &key, VERIFIED_AT + STEP_UP_PROOF_SECONDS).is_some());
    assert_eq!(proof_at(&mut tables, &key, VERIFIED_AT + STEP_UP_PROOF_SECONDS + LATER), None);
    assert!(tables.proofs.is_empty());
    assert!(alive(&proof_of("acme", USER, REQ_GOOD, 0), STEP_UP_PROOF_SECONDS));
    assert!(!alive(&proof_of("acme", USER, REQ_GOOD, i64::MIN), 0));
    Ok(())
}


#[test]
fn a_flood_by_one_subject_never_evicts_another_subjects_live_proof() -> TestResult {
    let mut tables = StepUpTables::default();
    let victim = proof_key("acme", USER, REQ_GOOD);
    store_proof(&mut tables, victim.clone(), proof_of("acme", USER, REQ_GOOD, VERIFIED_AT), VERIFIED_AT)?;
    let ids: Vec<String> = (0..MAX_PROOFS_PER_SUBJECT).map(|index| format!("{index:032x}")).collect();
    ids.iter()
        .take(MAX_PROOFS_PER_SUBJECT)
        .map(|id| {
            store_proof(
                &mut tables,
                proof_key("acme", STRANGER, id),
                proof_of("acme", STRANGER, id, VERIFIED_AT),
                VERIFIED_AT,
            )
        })
        .collect::<Result<Vec<_>, _>>()?;
    let extra = format!("{:032x}", MAX_PROOFS_PER_SUBJECT);
    assert_eq!(
        store_proof(
            &mut tables,
            proof_key("acme", STRANGER, &extra),
            proof_of("acme", STRANGER, &extra, VERIFIED_AT),
            VERIFIED_AT
        )
        .err(),
        Some(StepUpError::ProofsFull)
    );
    assert!(proof_at(&mut tables, &victim, VERIFIED_AT).is_some());
    let first = ids.first().ok_or("no id")?;
    store_proof(
        &mut tables,
        proof_key("acme", STRANGER, first),
        proof_of("acme", STRANGER, first, VERIFIED_AT + LATER),
        VERIFIED_AT + LATER,
    )?;
    assert_eq!(tables.proofs.len(), MAX_PROOFS_PER_SUBJECT + 1);
    let same_subject_other_tenant = store_proof(
        &mut tables,
        proof_key("zeta", STRANGER, &extra),
        proof_of("zeta", STRANGER, &extra, VERIFIED_AT),
        VERIFIED_AT,
    );
    assert!(same_subject_other_tenant.is_ok());
    Ok(())
}


#[test]
fn the_global_proof_cap_refuses_new_keys_and_evicts_nothing() -> TestResult {
    let mut tables = StepUpTables::default();
    (0..MAX_PROOFS)
        .map(|index| {
            let subject = format!("oidc:{index}");
            store_proof(
                &mut tables,
                proof_key("acme", &subject, REQ_GOOD),
                proof_of("acme", &subject, REQ_GOOD, VERIFIED_AT),
                VERIFIED_AT,
            )
        })
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(
        store_proof(
            &mut tables,
            proof_key("acme", "oidc:new", REQ_GOOD),
            proof_of("acme", "oidc:new", REQ_GOOD, VERIFIED_AT),
            VERIFIED_AT
        )
        .err(),
        Some(StepUpError::ProofsFull)
    );
    assert_eq!(tables.proofs.len(), MAX_PROOFS);
    store_proof(
        &mut tables,
        proof_key("acme", "oidc:0", REQ_GOOD),
        proof_of("acme", "oidc:0", REQ_GOOD, VERIFIED_AT + TWICE),
        VERIFIED_AT + TWICE,
    )?;
    assert_eq!(tables.proofs.len(), MAX_PROOFS);
    store_proof(
        &mut tables,
        proof_key("acme", "oidc:new", REQ_GOOD),
        proof_of("acme", "oidc:new", REQ_GOOD, VERIFIED_AT),
        VERIFIED_AT + STEP_UP_PROOF_SECONDS + TWICE,
    )?;
    Ok(())
}


#[tokio::test]
async fn the_sixth_attempt_on_a_request_is_refused_before_any_zitadel_call() -> TestResult {
    let env = env()?;
    for _ in 0..MAX_STEP_UP_ATTEMPTS {
        begin(&env, REQ_GOOD).await?;
    }
    assert_eq!(deletes_after(&env.zit, REPLACED_CEREMONIES).len(), REPLACED_CEREMONIES);
    let before = calls_of(&env.zit).len();
    assert_eq!(begin(&env, REQ_GOOD).await.err(), Some(StepUpError::TooManyAttempts));
    assert_eq!(complete(&env, REQ_GOOD, good_assertion()).await.err(), Some(StepUpError::TooManyAttempts));
    assert_eq!(calls_of(&env.zit).len(), before);
    begin(&env, REQ_SECOND).await?;
    Ok(())
}


#[tokio::test]
async fn a_complete_counts_as_an_attempt_too() -> TestResult {
    let env = env()?;
    begin(&env, REQ_GOOD).await?;
    complete(&env, REQ_GOOD, good_assertion()).await?;
    for _ in 0..(MAX_STEP_UP_ATTEMPTS - TWO_ATTEMPTS) {
        begin(&env, REQ_GOOD).await?;
    }
    assert_eq!(begin(&env, REQ_GOOD).await.err(), Some(StepUpError::TooManyAttempts));
    Ok(())
}


#[test]
fn the_attempt_table_forgets_old_windows_and_refuses_only_new_requests_when_full() -> TestResult {
    let mut tables = StepUpTables::default();
    let start = OffsetDateTime::now_utc();
    let key = ("acme".to_owned(), REQ_GOOD.to_owned());
    (0..MAX_STEP_UP_ATTEMPTS).try_for_each(|_| count_attempt(&mut tables, &key, start))?;
    assert_eq!(count_attempt(&mut tables, &key, start).err(), Some(StepUpError::TooManyAttempts));
    count_attempt(&mut tables, &key, start + Duration::seconds(REQUEST_LIFETIME_SECONDS))?;
    (0..MAX_TRACKED_REQUESTS).try_for_each(|index| count_attempt(&mut tables, &("acme".to_owned(), format!("{index:032x}")), start))?;
    assert_eq!(
        count_attempt(&mut tables, &("acme".to_owned(), "f".repeat(HEX_ID_LENGTH)), start).err(),
        Some(StepUpError::Busy)
    );
    count_attempt(&mut tables, &("acme".to_owned(), format!("{:032x}", 0)), start)?;
    Ok(())
}


#[tokio::test]
async fn a_one_megabyte_assertion_is_refused_before_any_decode_and_burns_the_ceremony() -> TestResult {
    let env = env()?;
    begin(&env, REQ_GOOD).await?;
    let huge = vec![b'a'; MEGABYTE];
    assert_eq!(complete(&env, REQ_GOOD, huge).await.err(), Some(StepUpError::AssertionRefused));
    assert_eq!(calls_of(&env.zit), ["POST /v2/sessions", "DELETE /v2/sessions/1000"]);
    assert_eq!(complete(&env, REQ_GOOD, good_assertion()).await.err(), Some(StepUpError::CeremonyMissing));
    Ok(())
}


#[tokio::test]
async fn a_wrong_challenge_origin_or_user_verification_sends_no_assertion_to_zitadel() -> TestResult {
    let bodies = [
        assertion_with("otherchallengeotherchallengeotherchallenge", RP_ORIGIN, FLAGS_GOOD),
        assertion_with(CHALLENGE, "https://evil.example", FLAGS_GOOD),
        assertion_with(CHALLENGE, RP_ORIGIN, USER_VERIFICATION_OFF),
    ];
    for body in bodies {
        let env = env()?;
        begin(&env, REQ_GOOD).await?;
        assert_eq!(complete(&env, REQ_GOOD, body).await.err(), Some(StepUpError::AssertionRefused));
        assert!(calls_of(&env.zit).iter().all(|call| !call.starts_with("PATCH")));
        assert_eq!(deletes_of(&env.zit).len(), 1);
    }
    Ok(())
}


#[tokio::test]
async fn a_session_without_user_verification_or_without_a_factor_is_not_a_proof() -> TestResult {
    let env = env()?;
    for read in [Read::NoUserVerification, Read::NoFactor] {
        set_flags(&env.zit, |flags| flags.read = read);
        lock(&env.zit.signatures).clear();
        begin(&env, REQ_GOOD).await?;
        assert_eq!(
            complete(&env, REQ_GOOD, good_assertion()).await.err(),
            Some(StepUpError::AssertionRefused)
        );
    }
    assert_eq!(mfa_proof_of(&env.fx.state, &env.caller, REQ_GOOD), None);
    Ok(())
}


#[tokio::test]
async fn a_session_read_that_fails_or_is_malformed_gives_no_proof() -> TestResult {
    for read in [Read::Down, Read::Gone, Read::Garbage] {
        let env = env()?;
        set_flags(&env.zit, |flags| flags.read = read);
        begin(&env, REQ_GOOD).await?;
        assert_eq!(
            complete(&env, REQ_GOOD, good_assertion()).await.err(),
            Some(StepUpError::ProviderUnavailable)
        );
        assert_eq!(mfa_proof_of(&env.fx.state, &env.caller, REQ_GOOD), None);
        assert_eq!(deletes_of(&env.zit).len(), 1);
    }
    Ok(())
}


#[tokio::test]
async fn a_token_that_fails_at_the_complete_and_a_full_proof_table_are_refused() -> TestResult {
    let env = env()?;
    begin(&env, REQ_GOOD).await?;
    set_flags(&env.zit, |flags| flags.token_fails = true);
    assert_eq!(
        complete(&env, REQ_GOOD, good_assertion()).await.err(),
        Some(StepUpError::ProviderUnavailable)
    );
    set_flags(&env.zit, |flags| flags.token_fails = false);
    let now = now_seconds();
    (0..MAX_PROOFS_PER_SUBJECT).try_for_each(|index| {
        let id = format!("{:032x}", index + FILLER_BASE);
        store_proof(
            &mut lock_tables(&env.fx.state),
            proof_key(&env.caller.tenant, USER, &id),
            proof_of(&env.caller.tenant, USER, &id, now),
            now,
        )
    })?;
    begin(&env, REQ_GOOD).await?;
    assert_eq!(complete(&env, REQ_GOOD, good_assertion()).await.err(), Some(StepUpError::ProofsFull));
    assert_eq!(mfa_proof_of(&env.fx.state, &env.caller, REQ_GOOD), None);
    assert_eq!(deletes_of(&env.zit).len(), 1);
    Ok(())
}


#[tokio::test]
async fn an_expired_ceremony_of_another_key_is_pruned_and_deleted_at_the_next_begin() -> TestResult {
    let env = env()?;
    let key = proof_key(&env.caller.tenant, "someone", REQ_SECOND);
    lock_tables(&env.fx.state)
        .ceremonies
        .insert(key, ceremony_of(&env, OffsetDateTime::UNIX_EPOCH)?);
    begin(&env, REQ_GOOD).await?;
    assert_eq!(lock_tables(&env.fx.state).ceremonies.len(), 1);
    assert_eq!(deletes_after(&env.zit, 1), ["4242"]);
    Ok(())
}


#[tokio::test]
async fn a_request_consumed_or_expired_while_the_ceremony_ran_gives_no_proof() -> TestResult {
    let env = env()?;
    set_flags(&env.zit, |flags| flags.consume_on_patch = true);
    let reads = Arc::new(AtomicU64::new(0));
    let counted = reads.clone();
    let counting = StepUpTarget {
        request_id: REQ_RACE.to_owned(),
        pending: Arc::new(move |tenant: &str, request_id: &str| {
            counted.fetch_add(1, Ordering::SeqCst);
            rows(tenant, request_id)
        }),
    };
    begin_step_up(&env.fx.state, (&env.caller, &env.origin), &counting).await?;
    assert_eq!(reads.load(Ordering::SeqCst), 1);
    assert_eq!(
        complete_step_up(&env.fx.state, (&env.caller, &env.origin), &counting, good_assertion())
            .await
            .err(),
        Some(StepUpError::NoPendingRequest)
    );
    assert_eq!(reads.load(Ordering::SeqCst), READS_AFTER_COMPLETE);
    fs::remove_file(consumed_marker(REQ_RACE))?;
    assert_eq!(mfa_proof_of(&env.fx.state, &env.caller, REQ_RACE), None);
    assert_eq!(deletes_of(&env.zit).len(), 1);
    Ok(())
}


#[tokio::test]
async fn an_unbound_a_reloaded_and_a_mismatched_session_are_refused_before_any_call() -> TestResult {
    let env = env()?;
    let unbound = StepUpCaller {
        binding: None,
        ..env.caller.clone()
    };
    let foreign = StepUpCaller {
        binding: Some(IdpBinding {
            runtime_fingerprint: "older".to_owned(),
            ..fingerprint_binding()
        }),
        ..env.caller.clone()
    };
    let odd_subject = StepUpCaller {
        binding: Some(IdpBinding {
            subject: "user-9".to_owned(),
            ..fingerprint_binding()
        }),
        ..env.caller.clone()
    };
    let other_user = StepUpCaller {
        user: STRANGER.to_owned(),
        ..env.caller.clone()
    };
    let cases = [
        (unbound, StepUpError::IdpUnbound),
        (foreign, StepUpError::Reloaded),
        (odd_subject, StepUpError::IdpUnbound),
        (other_user, StepUpError::OtherSubject),
    ];
    for (caller, expected) in cases {
        assert_eq!(
            begin_step_up(&env.fx.state, (&caller, &env.origin), &target(REQ_GOOD)).await.err(),
            Some(expected)
        );
        assert_eq!(
            complete_step_up(&env.fx.state, (&caller, &env.origin), &target(REQ_GOOD), good_assertion())
                .await
                .err(),
            Some(expected)
        );
    }
    assert_eq!(begin(&env, "not-an-id").await.err(), Some(StepUpError::BadRequestId));
    assert!(calls_of(&env.zit).is_empty());
    assert!(reasons(&env)?.contains(&"idp_unbound".to_owned()));
    let lines = audit_lines(&env.fx)?;
    assert!(lines.iter().any(|line| line.get("target") == Some(&json!("step_up:invalid"))));
    Ok(())
}


#[tokio::test]
async fn password_mode_and_a_missing_zitadel_have_no_step_up() -> TestResult {
    let password = env_with(LoginMode::Password, true)?;
    assert_eq!(begin(&password, REQ_GOOD).await.err(), Some(StepUpError::StepUpUnavailable));
    let none = env_with(LoginMode::Passkey, false)?;
    assert_eq!(begin(&none, REQ_GOOD).await.err(), Some(StepUpError::StepUpUnavailable));
    assert!(calls_of(&password.zit).is_empty());
    let cleared = env()?;
    cleared.fx.state.oidc.store(None);
    assert_eq!(begin(&cleared, REQ_GOOD).await.err(), Some(StepUpError::StepUpUnavailable));
    Ok(())
}


#[tokio::test]
async fn a_user_without_a_passkey_or_unknown_to_zitadel_has_no_step_up() -> TestResult {
    let env = env()?;
    for start in [Start::NoPasskey, Start::Unknown] {
        set_flags(&env.zit, |flags| flags.start = start);
        assert_eq!(begin(&env, REQ_GOOD).await.err(), Some(StepUpError::StepUpUnavailable));
    }
    set_flags(&env.zit, |flags| flags.token_fails = true);
    assert_eq!(begin(&env, REQ_SECOND).await.err(), Some(StepUpError::ProviderUnavailable));
    assert!(lock_tables(&env.fx.state).ceremonies.is_empty());
    Ok(())
}


#[tokio::test]
async fn a_full_step_up_pool_refuses_with_busy_and_no_call() -> TestResult {
    let env = env()?;
    let held = env.fx.state.step_up_pool.permits.clone().try_acquire_many_owned(POOL)?;
    assert_eq!(begin(&env, REQ_GOOD).await.err(), Some(StepUpError::Busy));
    assert_eq!(complete(&env, REQ_GOOD, good_assertion()).await.err(), Some(StepUpError::Busy));
    assert!(calls_of(&env.zit).is_empty());
    drop(held);
    begin(&env, REQ_GOOD).await?;
    Ok(())
}


#[tokio::test]
async fn a_new_begin_replaces_the_old_ceremony_and_deletes_its_session() -> TestResult {
    let env = env()?;
    begin(&env, REQ_GOOD).await?;
    begin(&env, REQ_GOOD).await?;
    assert_eq!(deletes_after(&env.zit, 1), ["1000"]);
    assert_eq!(lock_tables(&env.fx.state).ceremonies.len(), 1);
    Ok(())
}


#[tokio::test]
async fn a_reload_between_begin_and_complete_is_refused_and_deletes_the_session() -> TestResult {
    let env = env()?;
    begin(&env, REQ_GOOD).await?;
    env.fx.state.oidc.store(Some(Arc::new(runtime_for(&env.zit, LoginMode::Passkey, true)?)));
    assert_eq!(complete(&env, REQ_GOOD, good_assertion()).await.err(), Some(StepUpError::Reloaded));
    assert_eq!(deletes_after(&env.zit, 1), ["1000"]);
    Ok(())
}


#[tokio::test]
async fn an_expired_ceremony_is_refused_and_deleted() -> TestResult {
    let env = env()?;
    begin(&env, REQ_GOOD).await?;
    lock_tables(&env.fx.state)
        .ceremonies
        .values_mut()
        .for_each(|held| held.expires = OffsetDateTime::UNIX_EPOCH);
    assert_eq!(complete(&env, REQ_GOOD, good_assertion()).await.err(), Some(StepUpError::CeremonyExpired));
    assert_eq!(deletes_after(&env.zit, 1), ["1000"]);
    Ok(())
}


#[tokio::test]
async fn a_begin_flood_never_evicts_and_refuses_new_ceremonies_at_the_cap() -> TestResult {
    let env = env()?;
    let later = OffsetDateTime::now_utc() + Duration::hours(1);
    (0..MAX_STEP_UP_CEREMONIES).try_for_each(|index| {
        let key = proof_key(&env.caller.tenant, &format!("flood:{index}"), REQ_GOOD);
        let (stored, ended) = store_ceremony(
            &mut lock_tables(&env.fx.state),
            (key, ceremony_of(&env, later)?),
            Some(&live_runtime(&env)?),
            OffsetDateTime::now_utc(),
        );
        assert!(ended.is_empty());
        Ok::<_, TestError>(stored?)
    })?;
    assert_eq!(begin(&env, REQ_GOOD).await.err(), Some(StepUpError::Busy));
    assert_eq!(deletes_after(&env.zit, 1), ["1000"]);
    assert_eq!(lock_tables(&env.fx.state).ceremonies.len(), MAX_STEP_UP_CEREMONIES);
    let replaced = proof_key(&env.caller.tenant, "flood:0", REQ_GOOD);
    let (stored, ended) = store_ceremony(
        &mut lock_tables(&env.fx.state),
        (replaced, ceremony_of(&env, later)?),
        Some(&live_runtime(&env)?),
        OffsetDateTime::now_utc(),
    );
    stored?;
    assert_eq!(ended.len(), 1);
    Ok(())
}


#[tokio::test]
async fn stale_ceremonies_of_an_older_runtime_are_dropped_at_the_next_begin() -> TestResult {
    let env = env()?;
    begin(&env, REQ_SECOND).await?;
    env.fx.state.oidc.store(Some(Arc::new(runtime_for(&env.zit, LoginMode::Passkey, true)?)));
    begin(&env, REQ_GOOD).await?;
    assert_eq!(lock_tables(&env.fx.state).ceremonies.len(), 1);
    assert_eq!(deletes_after(&env.zit, 1), ["1000"]);
    Ok(())
}


#[test]
fn taking_a_ceremony_removes_it_first_and_classifies_it() -> TestResult {
    let env = env()?;
    let live = live_runtime(&env)?;
    let now = OffsetDateTime::now_utc();
    let key = proof_key("acme", USER, REQ_GOOD);
    let mut tables = StepUpTables::default();
    let (missing, ended) = take_ceremony(&mut tables, &key, Some(&live), now);
    assert_eq!((missing.err(), ended.len()), (Some(StepUpError::CeremonyMissing), 0));
    tables.ceremonies.insert(key.clone(), ceremony_of(&env, now + Duration::hours(1))?);
    let (found, found_ended) = take_ceremony(&mut tables, &key, Some(&live), now);
    assert!(found.is_ok() && found_ended.is_empty() && tables.ceremonies.is_empty());
    tables.ceremonies.insert(key.clone(), ceremony_of(&env, now + Duration::hours(1))?);
    let (without_runtime, refused_ended) = take_ceremony(&mut tables, &key, None, now);
    assert_eq!((without_runtime.err(), refused_ended.len()), (Some(StepUpError::Reloaded), 1));
    Ok(())
}


#[test]
fn the_workers_refuse_a_runtime_without_a_passkey_zitadel() -> TestResult {
    let env = env()?;
    let bare = Arc::new(runtime_for(&env.zit, LoginMode::Passkey, false)?);
    let wanted = target(REQ_GOOD);
    assert_eq!(
        run_begin(&env.fx.state, (bare.clone(), fingerprint_binding()), (&env.caller, &wanted)).err(),
        Some(StepUpError::StepUpUnavailable)
    );
    assert_eq!(
        run_complete(&env.fx.state, (bare, fingerprint_binding()), (&env.caller, &wanted), b"{}").err(),
        Some(StepUpError::StepUpUnavailable)
    );
    assert!(zitadel_of(&runtime_for(&env.zit, LoginMode::Password, true)?).is_err());
    assert!(zitadel_of(&runtime_for(&env.zit, LoginMode::Passkey, true)?).is_ok());
    Ok(())
}


#[test]
fn a_user_id_that_is_not_digits_never_reaches_zitadel_and_a_missing_relying_party_is_internal() -> TestResult {
    let zit = new_zit();
    let runtime = runtime_for(&zit, LoginMode::Passkey, true)?;
    let zitadel = runtime.zitadel.as_ref().ok_or("no zitadel")?;
    let token = SecretString::from("T");
    assert_eq!(
        start_passkey_session_by_id(zitadel, &token, "9\",\"x\":\"").err(),
        Some(ZitadelError::NoUsableUser)
    );
    assert!(lock(&zit.calls).is_empty());
    let mut config = zitadel_config();
    config.rp_id = None;
    let without = ZitadelRuntime {
        config,
        ..runtime_for(&zit, LoginMode::Passkey, true)?.zitadel.ok_or("no zitadel")?
    };
    assert_eq!(start_passkey_session_by_id(&without, &token, SUBJECT).err(), Some(ZitadelError::Internal));
    Ok(())
}


#[test]
fn the_request_id_grammar_and_the_audit_target_are_closed() -> TestResult {
    assert!(valid_request_id(REQ_GOOD));
    assert!(!valid_request_id(&REQ_GOOD.to_uppercase().replace('0', "A")));
    assert!(!valid_request_id("0"));
    assert_eq!(target_of(REQ_GOOD), format!("step_up:{REQ_GOOD}"));
    assert_eq!(target_of("x\ny"), "step_up:invalid");
    Ok(())
}


#[tokio::test]
async fn a_panicked_worker_is_a_fixed_internal_refusal() -> TestResult {
    LazyLock::force(&LOGGING);
    let handle = tokio::spawn(std::future::pending::<()>());
    handle.abort();
    let failure = handle.await.err().ok_or("the task was not cancelled")?;
    let error = join_failure(failure);
    assert_eq!(error, StepUpError::Internal);
    assert!(!format!("{error} {error:?}").contains("cancel"));
    Ok(())
}


#[tokio::test]
async fn an_audit_log_that_cannot_write_refuses_a_success_and_keeps_a_refusal_reason() -> TestResult {
    LazyLock::force(&LOGGING);
    let zit = new_zit();
    let runtime = runtime_for(&zit, LoginMode::Passkey, true)?;
    let fx = lean_with(move |state| {
        Ok(ApiState {
            oidc: ArcSwapOption::from_pointee(runtime),
            audit: core_audit::log::new_log(File::open("/dev/null")?, core_audit::model::GENESIS_HASH, core_audit::log::sync_file),
            ..state
        })
    })?;
    let tenant = fx.state.identity.load().tenant.clone();
    let broken = Env {
        fx,
        zit,
        caller: StepUpCaller {
            tenant,
            user: USER.to_owned(),
            binding: Some(fingerprint_binding()),
        },
        origin: StepUpOrigin {
            request_id: "http-request-1".to_owned(),
            peer: PEER,
            source: SOURCE.to_owned(),
        },
    };
    assert_eq!(begin(&broken, REQ_GOOD).await.err(), Some(StepUpError::Internal));
    assert_eq!(complete(&broken, REQ_GOOD, good_assertion()).await.err(), Some(StepUpError::Internal));
    assert_eq!(mfa_proof_of(&broken.fx.state, &broken.caller, REQ_GOOD), None);
    assert_eq!(begin(&broken, REQ_GONE).await.err(), Some(StepUpError::NoPendingRequest));
    Ok(())
}


struct Sink(Arc<Mutex<Vec<u8>>>);


impl Write for Sink {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        lock(&self.0).extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


fn captured<Output>(action: impl FnOnce() -> Output) -> (Output, String) {
    let buffer = Arc::new(Mutex::new(Vec::new()));
    let writer = buffer.clone();
    let dispatch = capture_dispatch(BoxMakeWriter::new(move || Sink(writer.clone())));
    let output = with_default(&dispatch, action);
    let text = String::from_utf8_lossy(&lock(&buffer)).into_owned();
    (output, text)
}


#[test]
fn zitadel_text_assertion_bytes_and_tokens_reach_no_error_log_or_source() -> TestResult {
    let env = env()?;
    let wanted = target(REQ_GOOD);
    let live = live_runtime(&env)?;
    let markers = [
        "PEERTEXTMARKER",
        "PEERDETAILMARKER",
        "PEERIDMARKER",
        "SESSIONTOKENMARKER",
        "LOGINCLIENTTOKEN",
        "NEWTOKEN",
        CHALLENGE,
        "signature-bytes",
    ];
    let started = |zit: &Zit, flag: Start| set_flags(zit, |flags| flags.start = flag);
    let mut errors = Vec::new();
    let mut texts = String::new();
    for flag in [Start::Marker, Start::NoPasskey, Start::Down, Start::Good] {
        started(&env.zit, flag);
        let (outcome, text) = captured(|| run_begin(&env.fx.state, (live.clone(), fingerprint_binding()), (&env.caller, &wanted)));
        texts.push_str(&text);
        if let Err(error) = outcome {
            errors.push(error);
        }
    }
    set_flags(&env.zit, |flags| flags.patch = Patch::Refused);
    let (outcome, text) = captured(|| {
        run_complete(
            &env.fx.state,
            (live.clone(), fingerprint_binding()),
            (&env.caller, &wanted),
            &good_assertion(),
        )
    });
    texts.push_str(&text);
    errors.extend(outcome.err());
    assert_eq!(errors.len(), EXPECTED_FAILURES);
    errors.iter().for_each(|error| {
        let shown = format!("{error} {error:?}");
        assert!(markers.iter().all(|marker| !shown.contains(marker)));
        assert!(Error::source(error).is_none());
    });
    assert!(markers
        .iter()
        .filter(|marker| **marker != "PEERIDMARKER")
        .all(|marker| !texts.contains(marker)));
    Ok(())
}


fn numbered(prefix: &str, index: usize) -> String {
    format!("{prefix}{index:028}")
}


fn stranger_of(env: &Env) -> StepUpCaller {
    let mut binding = fingerprint_binding();
    binding.subject = SUBJECT_STRANGER.to_owned();
    StepUpCaller {
        tenant: env.caller.tenant.clone(),
        user: STRANGER.to_owned(),
        binding: Some(binding),
    }
}


async fn begin_as(env: &Env, caller: &StepUpCaller, request_id: &str) -> Result<core_api::mfa_step_up::StepUpChallenge, StepUpError> {
    begin_step_up(&env.fx.state, (caller, &env.origin), &target(request_id)).await
}


async fn fill_own(env: &Env) -> TestResult {
    for index in 0..MAX_CEREMONIES_PER_SUBJECT {
        begin(env, &numbered(PREFIX_OWN, index)).await?;
    }
    Ok(())
}


fn tallies(env: &Env) -> (usize, usize, usize) {
    (calls_of(&env.zit).len(), lock(&env.zit.starts).len(), deletes_of(&env.zit).len())
}


#[tokio::test]
async fn a_fifth_ceremony_of_one_subject_is_refused_before_any_zitadel_call() -> TestResult {
    let env = env()?;
    fill_own(&env).await?;
    let before = tallies(&env);
    assert_eq!(
        begin(&env, &numbered(PREFIX_OWN, MAX_CEREMONIES_PER_SUBJECT)).await.err(),
        Some(StepUpError::TooManyCeremonies)
    );
    assert_eq!(tallies(&env), before);
    let refused = (env.caller.tenant.clone(), numbered(PREFIX_OWN, MAX_CEREMONIES_PER_SUBJECT));
    assert!(!lock_tables(&env.fx.state).attempts.contains_key(&refused));
    assert_eq!(lock_tables(&env.fx.state).ceremonies.len(), MAX_CEREMONIES_PER_SUBJECT);
    assert!(reasons(&env)?.contains(&"too_many_ceremonies".to_owned()));
    Ok(())
}


#[tokio::test]
async fn another_subject_and_a_replacing_begin_are_still_accepted_at_the_subject_cap() -> TestResult {
    let env = env()?;
    fill_own(&env).await?;
    begin_as(&env, &stranger_of(&env), &numbered(PREFIX_STRANGER, 0)).await?;
    begin(&env, &numbered(PREFIX_OWN, 0)).await?;
    assert_eq!(lock_tables(&env.fx.state).ceremonies.len(), MAX_CEREMONIES_PER_SUBJECT + 1);
    Ok(())
}


#[tokio::test]
async fn an_expired_or_completed_ceremony_frees_its_slot() -> TestResult {
    let env = env()?;
    fill_own(&env).await?;
    lock_tables(&env.fx.state)
        .ceremonies
        .values_mut()
        .for_each(|held| held.expires = OffsetDateTime::UNIX_EPOCH);
    begin(&env, &numbered(PREFIX_OWN, MAX_CEREMONIES_PER_SUBJECT)).await?;
    assert_eq!(lock_tables(&env.fx.state).ceremonies.len(), 1);
    for index in 1..MAX_CEREMONIES_PER_SUBJECT {
        begin(&env, &numbered(PREFIX_OWN, index)).await?;
    }
    assert_eq!(
        begin(&env, &numbered(PREFIX_OWN, MAX_CEREMONIES_PER_SUBJECT + 1)).await.err(),
        Some(StepUpError::TooManyCeremonies)
    );
    assert!(complete(&env, &numbered(PREFIX_OWN, 1), Vec::new()).await.is_err());
    begin(&env, &numbered(PREFIX_OWN, MAX_CEREMONIES_PER_SUBJECT + 1)).await?;
    Ok(())
}


#[test]
fn racing_stores_of_one_subject_end_with_exactly_the_cap() -> TestResult {
    let env = env()?;
    let tables = Mutex::new(StepUpTables::default());
    let live = live_runtime(&env)?;
    let now = OffsetDateTime::now_utc();
    let later = now + Duration::hours(1);
    let jobs = (0..RACERS)
        .map(|index| {
            Ok((
                proof_key(&env.caller.tenant, USER, &numbered(PREFIX_OWN, index)),
                ceremony_of(&env, later)?,
            ))
        })
        .collect::<Result<Vec<_>, TestError>>()?;
    let results: Vec<(Result<(), StepUpError>, Vec<StepUpCeremony>)> = std::thread::scope(|scope| {
        let handles: Vec<_> = jobs
            .into_iter()
            .map(|job| scope.spawn(|| store_ceremony(&mut lock(&tables), job, Some(&live), now)))
            .collect();
        handles.into_iter().filter_map(|handle| handle.join().ok()).collect()
    });
    let (outcomes, ended_lists): (Vec<_>, Vec<_>) = results.into_iter().unzip();
    assert_eq!(outcomes.len(), RACERS);
    let ended: Vec<StepUpCeremony> = ended_lists.into_iter().flatten().collect();
    assert_eq!(ended.len(), RACERS - MAX_CEREMONIES_PER_SUBJECT);
    end_ceremonies(ended);
    assert_eq!(deletes_of(&env.zit).len(), RACERS - MAX_CEREMONIES_PER_SUBJECT);
    assert_eq!(outcomes.iter().filter(|outcome| outcome.is_ok()).count(), MAX_CEREMONIES_PER_SUBJECT);
    assert!(outcomes
        .iter()
        .filter_map(|outcome| outcome.err())
        .all(|error| error == StepUpError::TooManyCeremonies));
    assert_eq!(lock(&tables).ceremonies.len(), MAX_CEREMONIES_PER_SUBJECT);
    Ok(())
}


#[test]
fn the_same_subject_name_in_another_tenant_has_its_own_slots() -> TestResult {
    let env = env()?;
    let live = live_runtime(&env)?;
    let now = OffsetDateTime::now_utc();
    let later = now + Duration::hours(1);
    let mut tables = StepUpTables::default();
    (0..MAX_CEREMONIES_PER_SUBJECT).try_for_each(|index| {
        let key = proof_key("other-tenant", USER, &numbered(PREFIX_OWN, index));
        store_ceremony(&mut tables, (key, ceremony_of(&env, later)?), Some(&live), now).0?;
        Ok::<_, TestError>(())
    })?;
    let key = proof_key(&env.caller.tenant, USER, &numbered(PREFIX_OWN, 0));
    store_ceremony(&mut tables, (key, ceremony_of(&env, later)?), Some(&live), now).0?;
    assert_eq!(tables.ceremonies.len(), MAX_CEREMONIES_PER_SUBJECT + 1);
    Ok(())
}


#[tokio::test]
async fn ceremony_ends_leave_the_request_and_hold_no_step_up_slot() -> TestResult {
    let env = env()?;
    begin(&env, REQ_GOOD).await?;
    set_held(&env.zit, true);
    let replaced = tokio::time::timeout(BEGIN_GUARD, begin(&env, REQ_GOOD)).await;
    let returned_after_replace = env.zit.returned_deletes.load(Ordering::SeqCst);
    let served = tokio::time::timeout(BEGIN_GUARD, begin(&env, REQ_SECOND)).await;
    let held = deletes_after(&env.zit, 1);
    let returned_while_held = env.zit.returned_deletes.load(Ordering::SeqCst);
    set_held(&env.zit, false);
    let released = (0..POLL_ATTEMPTS).find_map(|_| {
        std::thread::sleep(StdDuration::from_millis(POLL_MILLIS));
        (env.zit.returned_deletes.load(Ordering::SeqCst) == 1).then_some(())
    });
    assert!(replaced.is_ok_and(|result| result.is_ok()));
    assert!(served.is_ok_and(|result| result.is_ok()));
    assert_eq!(returned_after_replace, 0);
    assert_eq!(returned_while_held, 0);
    assert!(released.is_some());
    assert_eq!(held, ["1000"]);
    Ok(())
}


/// Holds the row reads of step-ups: `entered` gains a permit at each read, which then waits until `open`.
struct Gate {
    entered: Semaphore,
    reads: AtomicU64,
    open: Mutex<bool>,
    opened: Condvar,
}


/// Opens its gate when dropped, so a failed assertion leaves no blocked worker.
struct Opener(Arc<Gate>);


impl Drop for Opener {
    fn drop(&mut self) {
        open_gate(&self.0);
    }
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Part {
    Begin,
    Complete,
}


fn new_gate() -> (Arc<Gate>, Opener) {
    let gate = Arc::new(Gate {
        entered: Semaphore::new(0),
        reads: AtomicU64::new(0),
        open: Mutex::new(false),
        opened: Condvar::new(),
    });
    (gate.clone(), Opener(gate))
}


fn open_gate(gate: &Gate) {
    *lock(&gate.open) = true;
    gate.opened.notify_all();
}


async fn wait_entered(gate: &Gate, count: u32) -> TestResult {
    tokio::time::timeout(HANG_GUARD, gate.entered.acquire_many(count)).await??.forget();
    Ok(())
}


/// The request of `user`, whose row read waits at the gate.
fn gated(gate: &Arc<Gate>, user: &str, request_id: &str) -> StepUpTarget {
    let (held, requester) = (gate.clone(), user.to_owned());
    StepUpTarget {
        request_id: request_id.to_owned(),
        pending: Arc::new(move |_tenant: &str, _request_id: &str| {
            held.reads.fetch_add(1, Ordering::SeqCst);
            held.entered.add_permits(1);
            drop(
                held.opened
                    .wait_timeout_while(lock(&held.open), HANG_GUARD, |open| !*open)
                    .unwrap_or_else(PoisonError::into_inner),
            );
            Ok(Some(row(&requester, ROW_AGE, true)))
        }),
    }
}


fn account(env: &Env, index: usize) -> StepUpCaller {
    let subject = (ACCOUNT_BASE + index).to_string();
    StepUpCaller {
        tenant: env.caller.tenant.clone(),
        user: format!("oidc:{subject}"),
        binding: Some(IdpBinding {
            subject,
            ..fingerprint_binding()
        }),
    }
}


fn from_other_address(env: &Env) -> StepUpOrigin {
    StepUpOrigin {
        peer: OTHER_PEER,
        source: OTHER_PEER.to_string(),
        ..env.origin.clone()
    }
}


async fn step(state: &SharedState, part: Part, (caller, origin): (&StepUpCaller, &StepUpOrigin), wanted: &StepUpTarget) -> Result<(), StepUpError> {
    match part {
        Part::Begin => begin_step_up(state, (caller, origin), wanted).await.map(|_| ()),
        Part::Complete => complete_step_up(state, (caller, origin), wanted, good_assertion()).await.map(|_| ()),
    }
}


/// Runs a step-up of `caller` on its own task and returns once its row read waits at the gate.
async fn hold(env: &Env, gate: &Arc<Gate>, part: Part, caller: &StepUpCaller) -> Result<JoinHandle<Result<(), StepUpError>>, TestError> {
    let (state, owner, origin) = (env.fx.state.clone(), caller.clone(), env.origin.clone());
    let wanted = gated(gate, &caller.user, REQ_GOOD);
    let task = tokio::spawn(async move { step(&state, part, (&owner, &origin), &wanted).await });
    wait_entered(gate, 1).await?;
    Ok(task)
}


/// Waits until every step-up permit is back; a slot is freed before its permit.
async fn all_step_ups_ended(env: &Env) -> TestResult {
    let pool = env.fx.state.step_up_pool.permits.clone();
    drop(tokio::time::timeout(HANG_GUARD, pool.acquire_many_owned(POOL)).await??);
    assert!(lock(&env.fx.state.step_up_slots).is_empty());
    Ok(())
}


async fn held_step_ups_take_no_login_slot(part: Part) -> TestResult {
    let env = env()?;
    let (gate, _opener) = new_gate();
    let mut tasks = Vec::new();
    for index in 0..ACCOUNTS {
        tasks.push(hold(&env, &gate, part, &account(&env, index)).await?);
    }
    let state = &env.fx.state;
    assert_eq!(state.step_up_pool.permits.available_permits(), 0);
    assert_eq!(state.zitadel_pool.permits.available_permits(), usize::from(MAX_ZITADEL_LOGINS));
    assert!(lock(&state.zitadel_sources).is_empty());
    assert!(admit_zitadel(state, "login", PEER, SOURCE).is_ok());
    open_gate(&gate);
    for task in tasks {
        assert_ne!(tokio::time::timeout(HANG_GUARD, task).await??, Err(StepUpError::Busy));
    }
    all_step_ups_ended(&env).await
}


#[tokio::test]
async fn held_begins_of_four_accounts_leave_every_login_slot_free() -> TestResult {
    held_step_ups_take_no_login_slot(Part::Begin).await
}


#[tokio::test]
async fn held_completes_of_four_accounts_leave_every_login_slot_free() -> TestResult {
    held_step_ups_take_no_login_slot(Part::Complete).await
}


#[tokio::test]
async fn a_full_login_pool_refuses_no_step_up() -> TestResult {
    let env = env()?;
    let state = &env.fx.state;
    let _login = admit_zitadel(state, "login", PEER, SOURCE).map_err(|_| "the login was refused")?;
    let rest = u32::try_from(state.zitadel_pool.permits.available_permits())?;
    let _logins = state.zitadel_pool.permits.clone().try_acquire_many_owned(rest)?;
    begin(&env, REQ_GOOD).await?;
    complete(&env, REQ_GOOD, good_assertion()).await?;
    Ok(())
}


#[tokio::test]
async fn a_fifth_account_is_busy_while_four_are_held_and_served_once_a_permit_is_free() -> TestResult {
    let env = env()?;
    let (gate, _opener) = new_gate();
    let mut tasks = Vec::new();
    for index in 0..ACCOUNTS {
        tasks.push(hold(&env, &gate, Part::Begin, &account(&env, index)).await?);
    }
    let fifth = account(&env, ACCOUNTS);
    let (open, _open_opener) = new_gate();
    open_gate(&open);
    let wanted = gated(&open, &fifth.user, REQ_SECOND);
    for part in [Part::Begin, Part::Complete] {
        assert_eq!(step(&env.fx.state, part, (&fifth, &env.origin), &wanted).await, Err(StepUpError::Busy));
    }
    assert_eq!(open.reads.load(Ordering::SeqCst), 0);
    assert!(calls_of(&env.zit).is_empty());
    assert_eq!(lock(&env.fx.state.step_up_slots).len(), ACCOUNTS);
    open_gate(&gate);
    all_step_ups_ended(&env).await?;
    step(&env.fx.state, Part::Begin, (&fifth, &env.origin), &wanted).await?;
    Ok(())
}


#[tokio::test]
async fn a_second_step_up_of_a_held_account_is_busy_from_any_address_with_no_read_and_no_call() -> TestResult {
    for first in [Part::Begin, Part::Complete] {
        let env = env()?;
        let (gate, _opener) = new_gate();
        let task = hold(&env, &gate, first, &env.caller).await?;
        let wanted = gated(&gate, USER, REQ_SECOND);
        for second in [Part::Begin, Part::Complete] {
            for origin in [&env.origin, &from_other_address(&env)] {
                let refused = tokio::time::timeout(HANG_GUARD, step(&env.fx.state, second, (&env.caller, origin), &wanted)).await?;
                assert_eq!(refused, Err(StepUpError::Busy), "{first:?} then {second:?}");
            }
        }
        assert_eq!(gate.reads.load(Ordering::SeqCst), 1);
        assert!(calls_of(&env.zit).is_empty());
        open_gate(&gate);
        assert_ne!(tokio::time::timeout(HANG_GUARD, task).await??, Err(StepUpError::Busy));
    }
    Ok(())
}


#[tokio::test]
async fn two_accounts_of_one_address_are_both_served() -> TestResult {
    let env = env()?;
    let (gate, _opener) = new_gate();
    let first = hold(&env, &gate, Part::Begin, &account(&env, 0)).await?;
    let second = hold(&env, &gate, Part::Begin, &account(&env, 1)).await?;
    assert_eq!(gate.reads.load(Ordering::SeqCst), SERVED_ACCOUNTS);
    open_gate(&gate);
    for task in [first, second] {
        assert_eq!(tokio::time::timeout(HANG_GUARD, task).await??, Ok(()));
    }
    Ok(())
}


async fn an_abandoned_step_up_keeps_its_slot(part: Part) -> TestResult {
    let env = env()?;
    let (gate, _opener) = new_gate();
    let task = hold(&env, &gate, part, &env.caller).await?;
    task.abort();
    assert!(tokio::time::timeout(HANG_GUARD, task).await?.is_err_and(|error| error.is_cancelled()));
    assert_eq!(env.fx.state.step_up_pool.permits.available_permits(), usize::from(MAX_STEP_UPS) - 1);
    assert_eq!(begin(&env, REQ_SECOND).await.err(), Some(StepUpError::Busy));
    open_gate(&gate);
    all_step_ups_ended(&env).await?;
    begin(&env, REQ_SECOND).await?;
    Ok(())
}


#[tokio::test]
async fn an_abandoned_begin_keeps_its_slot_until_its_work_ends() -> TestResult {
    an_abandoned_step_up_keeps_its_slot(Part::Begin).await
}


#[tokio::test]
async fn an_abandoned_complete_keeps_its_slot_until_its_work_ends() -> TestResult {
    an_abandoned_step_up_keeps_its_slot(Part::Complete).await
}


#[tokio::test]
async fn a_refused_step_up_writes_one_step_up_record_and_nothing_about_logins() -> TestResult {
    let env = env()?;
    let _held = admit_step_up(&env.fx.state, USER).ok_or("the slot was taken")?;
    assert_eq!(begin(&env, REQ_GOOD).await.err(), Some(StepUpError::Busy));
    for _ in 0..SOURCE_MAX_FAILURES {
        assert_eq!(complete(&env, REQ_GOOD, good_assertion()).await.err(), Some(StepUpError::Busy));
    }
    assert!(core_api::state::lock_auth(&env.fx.state).attempts.is_empty());
    let lines = audit_lines(&env.fx)?;
    assert_eq!(lines.len(), REFUSED_BEGINS + SOURCE_MAX_FAILURES);
    assert!(lines.iter().all(|line| line.get("action") == Some(&json!("auth.step_up"))));
    assert_eq!(reasons(&env)?, vec!["busy"; REFUSED_BEGINS + SOURCE_MAX_FAILURES]);
    assert_eq!(env.fx.state.zitadel_refused.load(Ordering::SeqCst), 0);
    Ok(())
}


#[tokio::test]
async fn a_session_with_no_binding_is_unbound_not_busy_while_its_slot_is_held() -> TestResult {
    let env = env()?;
    let _held = admit_step_up(&env.fx.state, USER).ok_or("the slot was taken")?;
    let unbound = StepUpCaller {
        binding: None,
        ..env.caller.clone()
    };
    for part in [Part::Begin, Part::Complete] {
        assert_eq!(
            step(&env.fx.state, part, (&unbound, &env.origin), &target(REQ_GOOD)).await,
            Err(StepUpError::IdpUnbound),
            "{part:?}"
        );
    }
    Ok(())
}


#[tokio::test]
async fn the_slot_is_free_after_a_success_a_refusal_and_a_panic() -> TestResult {
    let env = env()?;
    let broken = StepUpTarget {
        request_id: REQ_SECOND.to_owned(),
        pending: Arc::new(|_tenant: &str, _request_id: &str| std::panic::resume_unwind(Box::new("the row read broke"))),
    };
    begin(&env, REQ_GOOD).await?;
    all_step_ups_ended(&env).await?;
    complete(&env, REQ_GOOD, good_assertion()).await?;
    all_step_ups_ended(&env).await?;
    assert_eq!(begin(&env, REQ_OTHER).await.err(), Some(StepUpError::NoPendingRequest));
    all_step_ups_ended(&env).await?;
    for part in [Part::Begin, Part::Complete] {
        assert_eq!(
            step(&env.fx.state, part, (&env.caller, &env.origin), &broken).await,
            Err(StepUpError::Internal)
        );
        all_step_ups_ended(&env).await?;
    }
    begin(&env, REQ_GOOD).await?;
    Ok(())
}


#[test]
fn a_held_account_is_refused_before_the_pool_is_asked() -> TestResult {
    let env = env()?;
    let _slot = admit_step_up(&env.fx.state, USER).ok_or("the slot was taken")?;
    let rest = u32::try_from(env.fx.state.step_up_pool.permits.available_permits())?;
    let _permits = env.fx.state.step_up_pool.permits.clone().try_acquire_many_owned(rest)?;
    let buffer = Arc::new(Mutex::new(Vec::new()));
    let writer = buffer.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::DEBUG)
        .with_writer(move || Sink(writer.clone()))
        .finish();
    let asked = || String::from_utf8_lossy(&lock(&buffer)).contains(POOL_FULL_TEXT);
    with_default(&tracing::Dispatch::new(subscriber), || {
        assert!(admit_step_up(&env.fx.state, USER).is_none());
        assert!(!asked());
        assert!(admit_step_up(&env.fx.state, STRANGER).is_none());
        assert!(asked());
    });
    Ok(())
}
