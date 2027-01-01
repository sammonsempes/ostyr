use crate::support::{capture, logged};
use crate::types::{Answer, Log, Seen};
use core_api::types::{TokenFn, ZitadelHttpFn};
use core_api::zitadel_login::ZitadelError;
use openidconnect::http::{Request, Response, StatusCode};
use openidconnect::HttpResponse;
use passkey_enrol::ceremony::{creation_options, parse_credential, CreateCredential};
use passkey_enrol::error::ZitadelFault;
use passkey_enrol::limits::DIGEST_BYTES;
use passkey_enrol::store::Claim;
use passkey_enrol::zitadel::{
    get_user, is_unavailable, is_usable_user, passkey_name, refusal_id, register, start_passkey, verify, verify_body, VerifyOutcome, ZitadelTarget,
    PASSKEY_AUTHENTICATOR, UNRECOGNISED_ID,
};
use secrecy::{SecretBox, SecretString};
use serde_json::{json, Value};
use std::error::Error;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};


const ORIGIN: &str = "https://zitadel.lab.test";


const ORGANISATION: &str = "402129559555670019";


const OTHER_ORGANISATION: &str = "402129610508075011";


const USER: &str = "402129610659069955";


const PASSKEY: &str = "402129744725151747";


const RP_ID: &str = "enrol.example.test";


const TOKEN: &str = "enrol-token-marker";


const CHALLENGE: &str = "39pcNAcE9ys3D7tYcyd4doGKRuUDBNOEKIoWSYCROVQ";


const TOO_LONG_USER: usize = 33;


const ES256: i32 = -7;


const TIMEOUT_MILLIS: u64 = 300_000;


const GRPC_NOT_FOUND: u8 = 5;


pub fn locked<Held>(mutex: &Mutex<Held>) -> MutexGuard<'_, Held> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}


fn reply(status: StatusCode, body: &Value) -> Result<HttpResponse, io::Error> {
    let mut response = Response::new(body.to_string().into_bytes());
    *response.status_mut() = status;
    Ok(response)
}


fn transport() -> Result<HttpResponse, io::Error> {
    Err(io::Error::from(io::ErrorKind::ConnectionAborted))
}


pub fn http_of(answer: Answer, log: &Log) -> ZitadelHttpFn {
    let seen = Arc::clone(log);
    Box::new(move |request: Request<Vec<u8>>, _limits| {
        locked(&seen).push(Seen {
            method: request.method().to_string(),
            uri: request.uri().to_string(),
            authorization: request
                .headers()
                .get("authorization")
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned),
            body: request.body().clone(),
        });
        answer()
    })
}


fn good_token() -> TokenFn {
    Box::new(|| Ok(SecretString::from(TOKEN)))
}


fn bad_token() -> TokenFn {
    Box::new(|| Err(ZitadelError::TokenFile))
}


pub fn claim_of(user: &str) -> Claim {
    Claim {
        tenant: "acme".to_owned(),
        user_id: user.to_owned(),
        digest: SecretBox::new(Box::new([0; DIGEST_BYTES])),
        generation: 1,
    }
}


fn user_body(user: &str, organisation: &str, state: &str, kind: &str) -> Value {
    json!({
        "details": {"resourceOwner": organisation},
        "user": {
            "userId": user,
            "details": {"resourceOwner": organisation},
            "state": state,
            "username": "alice",
            kind: {"profile": {"displayName": "Alice"}},
        },
    })
}


fn active_human() -> Value {
    user_body(USER, ORGANISATION, "USER_STATE_ACTIVE", "human")
}


fn registration() -> Value {
    json!({
        "details": {"resourceOwner": ORGANISATION},
        "passkeyId": PASSKEY,
        "publicKeyCredentialCreationOptions": {"publicKey": {
            "attestation": "none",
            "authenticatorSelection": {"userVerification": "required"},
            "challenge": CHALLENGE,
            "pubKeyCredParams": [{"alg": ES256, "type": "public-key"}],
            "rp": {"id": RP_ID, "name": "ZITADEL"},
            "timeout": TIMEOUT_MILLIS,
            "user": {"displayName": "T alice", "id": "NDAyMTEyNzQ0NDkwMjcwNzIz", "name": "alice"},
        }},
    })
}


fn error_reply(id: &str) -> Value {
    json!({"code": GRPC_NOT_FOUND, "message": "x", "details": [{"id": id, "message": "x"}]})
}


struct Setup {
    log: Log,
    http: ZitadelHttpFn,
    token: TokenFn,
}


fn setup(answer: Answer) -> Setup {
    let log: Log = Arc::default();
    let http = http_of(answer, &log);
    Setup {
        log,
        http,
        token: good_token(),
    }
}


fn answering(status: StatusCode, body: Value) -> Answer {
    Box::new(move || reply(status, &body))
}


fn run_get(setup: &Setup, origin: &str, organisation: &str, user: &str) -> Result<(), ZitadelFault> {
    let target = ZitadelTarget {
        origin,
        organisation_id: organisation,
        http: &setup.http,
        token: &setup.token,
    };
    get_user(&target, &claim_of(user))
}


fn get(answer: Answer) -> Result<Result<(), ZitadelFault>, Box<dyn Error>> {
    let prepared = setup(answer);
    Ok(run_get(&prepared, ORIGIN, ORGANISATION, USER))
}


fn count(prepared: &Setup) -> usize {
    locked(&prepared.log).len()
}


#[test]
fn the_user_of_the_tenant_organisation_is_accepted_with_a_bearer_get() -> Result<(), Box<dyn Error>> {
    let prepared = setup(answering(StatusCode::OK, active_human()));
    assert_eq!(run_get(&prepared, ORIGIN, ORGANISATION, USER), Ok(()));
    let seen = locked(&prepared.log);
    let first = seen.first().ok_or("no request")?;
    assert_eq!(first.method, "GET");
    assert_eq!(first.uri, format!("{ORIGIN}/v2/users/{USER}"));
    assert_eq!(first.authorization.as_deref(), Some(format!("Bearer {TOKEN}").as_str()));
    assert!(first.body.is_empty());
    Ok(())
}


#[test]
fn a_user_of_another_organisation_is_refused() -> Result<(), Box<dyn Error>> {
    let other = user_body(USER, OTHER_ORGANISATION, "USER_STATE_ACTIVE", "human");
    assert_eq!(get(answering(StatusCode::OK, other))?, Err(ZitadelFault::NotUsable));
    Ok(())
}


#[test]
fn an_inactive_locked_or_unknown_state_is_refused() -> Result<(), Box<dyn Error>> {
    for state in [
        "USER_STATE_INACTIVE",
        "USER_STATE_LOCKED",
        "USER_STATE_DELETED",
        "USER_STATE_INITIAL",
        "user_state_active",
        "",
    ] {
        let body = user_body(USER, ORGANISATION, state, "human");
        assert_eq!(get(answering(StatusCode::OK, body))?, Err(ZitadelFault::NotUsable), "{state}");
    }
    Ok(())
}


#[test]
fn a_machine_user_or_another_user_id_is_refused() -> Result<(), Box<dyn Error>> {
    let machine = user_body(USER, ORGANISATION, "USER_STATE_ACTIVE", "machine");
    assert_eq!(get(answering(StatusCode::OK, machine))?, Err(ZitadelFault::NotUsable));
    let other = user_body("402129610692624387", ORGANISATION, "USER_STATE_ACTIVE", "human");
    assert_eq!(get(answering(StatusCode::OK, other))?, Err(ZitadelFault::NotUsable));
    Ok(())
}


#[test]
fn a_malformed_user_reply_is_refused() -> Result<(), Box<dyn Error>> {
    assert_eq!(get(answering(StatusCode::OK, json!({"user": {}})))?, Err(ZitadelFault::NotUsable));
    assert_eq!(get(answering(StatusCode::OK, json!([])))?, Err(ZitadelFault::NotUsable));
    assert!(!is_usable_user(b"not json", USER, ORGANISATION));
    assert!(is_usable_user(active_human().to_string().as_bytes(), USER, ORGANISATION));
    Ok(())
}


#[test]
fn unknown_and_foreign_users_answer_the_one_refusal() -> Result<(), Box<dyn Error>> {
    assert_eq!(
        get(answering(StatusCode::NOT_FOUND, error_reply("AUTHZ-cdgFk")))?,
        Err(ZitadelFault::NotUsable)
    );
    assert_eq!(
        get(answering(StatusCode::NOT_FOUND, error_reply("QUERY-Dfbg2")))?,
        Err(ZitadelFault::NotUsable)
    );
    assert_eq!(get(answering(StatusCode::BAD_REQUEST, json!("text")))?, Err(ZitadelFault::NotUsable));
    Ok(())
}


#[test]
fn an_unavailable_provider_is_never_the_users_refusal() -> Result<(), Box<dyn Error>> {
    for status in [
        StatusCode::UNAUTHORIZED,
        StatusCode::FORBIDDEN,
        StatusCode::TOO_MANY_REQUESTS,
        StatusCode::INTERNAL_SERVER_ERROR,
        StatusCode::BAD_GATEWAY,
        StatusCode::SERVICE_UNAVAILABLE,
        StatusCode::FOUND,
    ] {
        assert_eq!(get(answering(status, json!({})))?, Err(ZitadelFault::Unavailable), "{status}");
    }
    assert_eq!(get(Box::new(transport))?, Err(ZitadelFault::Unavailable));
    Ok(())
}


#[test]
fn a_failing_token_sends_nothing() -> Result<(), Box<dyn Error>> {
    let mut prepared = setup(answering(StatusCode::OK, active_human()));
    prepared.token = bad_token();
    assert_eq!(run_get(&prepared, ORIGIN, ORGANISATION, USER), Err(ZitadelFault::Unavailable));
    assert_eq!(count(&prepared), 0);
    Ok(())
}


#[test]
fn a_claim_user_id_that_is_not_digits_never_reaches_a_path() -> Result<(), Box<dyn Error>> {
    let long = "1".repeat(TOO_LONG_USER);
    for user in ["", "1/../2", "12 3", "1?x=1", long.as_str(), "\u{661}"] {
        let prepared = setup(answering(StatusCode::OK, active_human()));
        assert_eq!(run_get(&prepared, ORIGIN, ORGANISATION, user), Err(ZitadelFault::NotUsable), "{user}");
        let registered = {
            let target = ZitadelTarget {
                origin: ORIGIN,
                organisation_id: ORGANISATION,
                http: &prepared.http,
                token: &prepared.token,
            };
            register(&target, &claim_of(user), RP_ID).err()
        };
        assert_eq!(registered, Some(ZitadelFault::NotUsable), "{user}");
        assert_eq!(count(&prepared), 0, "{user}");
    }
    Ok(())
}


#[test]
fn an_organisation_that_is_not_digits_is_refused_before_any_call() -> Result<(), Box<dyn Error>> {
    let prepared = setup(answering(StatusCode::OK, active_human()));
    assert_eq!(run_get(&prepared, ORIGIN, "org/../x", USER), Err(ZitadelFault::NotUsable));
    assert_eq!(run_get(&prepared, ORIGIN, "", USER), Err(ZitadelFault::NotUsable));
    assert_eq!(count(&prepared), 0);
    Ok(())
}


#[test]
fn an_origin_that_is_not_a_uri_is_one_fault() -> Result<(), Box<dyn Error>> {
    let prepared = setup(answering(StatusCode::OK, active_human()));
    assert_eq!(run_get(&prepared, "not a uri", ORGANISATION, USER), Err(ZitadelFault::Unavailable));
    assert_eq!(count(&prepared), 0);
    Ok(())
}


fn run_register(prepared: &Setup) -> Result<passkey_enrol::zitadel::StartedPasskey, ZitadelFault> {
    let target = ZitadelTarget {
        origin: ORIGIN,
        organisation_id: ORGANISATION,
        http: &prepared.http,
        token: &prepared.token,
    };
    register(&target, &claim_of(USER), RP_ID)
}


#[test]
fn the_registration_keeps_the_passkey_id_and_the_kept_options_only() -> Result<(), Box<dyn Error>> {
    let prepared = setup(answering(StatusCode::OK, registration()));
    let started = run_register(&prepared).map_err(|_| "register")?;
    assert_eq!(started.passkey_id, PASSKEY);
    assert_eq!(started.options.challenge, CHALLENGE);
    assert_eq!(started.options.user_name, "alice");
    let seen = locked(&prepared.log);
    let first = seen.first().ok_or("no request")?;
    assert_eq!(first.method, "POST");
    assert_eq!(first.uri, format!("{ORIGIN}/v2/users/{USER}/passkeys"));
    assert_eq!(first.authorization.as_deref(), Some(format!("Bearer {TOKEN}").as_str()));
    let sent: Value = serde_json::from_slice(&first.body)?;
    assert_eq!(sent, json!({"authenticator": PASSKEY_AUTHENTICATOR, "domain": RP_ID}));
    Ok(())
}


#[test]
fn registration_options_that_are_not_ours_are_refused() -> Result<(), Box<dyn Error>> {
    let mut foreign = registration();
    *foreign
        .pointer_mut("/publicKeyCredentialCreationOptions/publicKey/rp/id")
        .ok_or("pointer")? = json!("evil.example.test");
    assert_eq!(
        run_register(&setup(answering(StatusCode::OK, foreign))).err(),
        Some(ZitadelFault::Options)
    );
    let mut named = registration();
    *named
        .pointer_mut("/publicKeyCredentialCreationOptions/publicKey/user/name")
        .ok_or("pointer")? = json!("a\u{202e}b");
    assert_eq!(run_register(&setup(answering(StatusCode::OK, named))).err(), Some(ZitadelFault::Options));
    Ok(())
}


#[test]
fn a_malformed_registration_reply_is_unavailable() -> Result<(), Box<dyn Error>> {
    let mut letters = registration();
    *letters.pointer_mut("/passkeyId").ok_or("pointer")? = json!("12/../3");
    assert_eq!(
        run_register(&setup(answering(StatusCode::OK, letters))).err(),
        Some(ZitadelFault::Unavailable)
    );
    assert_eq!(
        run_register(&setup(answering(StatusCode::OK, json!({"passkeyId": PASSKEY})))).err(),
        Some(ZitadelFault::Unavailable)
    );
    assert_eq!(
        run_register(&setup(answering(StatusCode::OK, json!([])))).err(),
        Some(ZitadelFault::Unavailable)
    );
    Ok(())
}


#[test]
fn registration_refusals_follow_the_status() -> Result<(), Box<dyn Error>> {
    assert_eq!(
        run_register(&setup(answering(StatusCode::NOT_FOUND, error_reply("QUERY-Dfbg2")))).err(),
        Some(ZitadelFault::NotUsable)
    );
    for status in [
        StatusCode::UNAUTHORIZED,
        StatusCode::FORBIDDEN,
        StatusCode::TOO_MANY_REQUESTS,
        StatusCode::INTERNAL_SERVER_ERROR,
        StatusCode::SERVICE_UNAVAILABLE,
    ] {
        assert_eq!(
            run_register(&setup(answering(status, json!({})))).err(),
            Some(ZitadelFault::Unavailable),
            "{status}"
        );
    }
    assert_eq!(run_register(&setup(Box::new(transport))).err(), Some(ZitadelFault::Unavailable));
    let mut prepared = setup(answering(StatusCode::OK, registration()));
    prepared.token = bad_token();
    assert_eq!(run_register(&prepared).err(), Some(ZitadelFault::Unavailable));
    assert_eq!(count(&prepared), 0);
    Ok(())
}


#[test]
fn a_start_registers_only_after_the_user_check_passes() -> Result<(), Box<dyn Error>> {
    let calls = Arc::new(Mutex::new(0usize));
    let counter = Arc::clone(&calls);
    let foreign = user_body(USER, OTHER_ORGANISATION, "USER_STATE_ACTIVE", "human");
    let first: Answer = Box::new(move || {
        *locked(&counter) += 1;
        reply(StatusCode::OK, &foreign)
    });
    let prepared = setup(first);
    let target = ZitadelTarget {
        origin: ORIGIN,
        organisation_id: ORGANISATION,
        http: &prepared.http,
        token: &prepared.token,
    };
    assert_eq!(start_passkey(&target, &claim_of(USER), RP_ID).err(), Some(ZitadelFault::NotUsable));
    assert_eq!(count(&prepared), 1);
    let state = Arc::new(Mutex::new(0usize));
    let step = Arc::clone(&state);
    let sequence: Answer = Box::new(move || {
        let mut index = locked(&step);
        *index += 1;
        if *index == 1 {
            reply(StatusCode::OK, &active_human())
        } else {
            reply(StatusCode::OK, &registration())
        }
    });
    let second = setup(sequence);
    let both = ZitadelTarget {
        origin: ORIGIN,
        organisation_id: ORGANISATION,
        http: &second.http,
        token: &second.token,
    };
    let started = start_passkey(&both, &claim_of(USER), RP_ID).map_err(|_| "start")?;
    assert_eq!(started.passkey_id, PASSKEY);
    assert_eq!(count(&second), 1 + 1);
    assert_eq!(*locked(&calls), 1);
    Ok(())
}


fn credential() -> Result<CreateCredential, Box<dyn Error>> {
    let body = json!({
        "id": "AAAA",
        "rawId": "AAAA",
        "type": "public-key",
        "authenticatorAttachment": "platform",
        "clientExtensionResults": {},
        "response": {"clientDataJSON": "e30", "attestationObject": "o2M", "transports": ["internal"]},
    });
    parse_credential(body.to_string().as_bytes()).map_err(|_| "credential".into())
}


fn run_verify(prepared: &Setup, user: &str, passkey: &str) -> Result<VerifyOutcome, Box<dyn Error>> {
    let target = ZitadelTarget {
        origin: ORIGIN,
        organisation_id: ORGANISATION,
        http: &prepared.http,
        token: &prepared.token,
    };
    let held = credential()?;
    Ok(verify(&target, (&claim_of(user), passkey), (&held, &passkey_name("2026-12-02"))))
}


fn verified_with(answer: Answer) -> Result<VerifyOutcome, Box<dyn Error>> {
    run_verify(&setup(answer), USER, PASSKEY)
}


#[test]
fn a_verify_sends_the_typed_fields_only() -> Result<(), Box<dyn Error>> {
    let prepared = setup(answering(StatusCode::OK, json!({"details": {}})));
    assert_eq!(run_verify(&prepared, USER, PASSKEY)?, VerifyOutcome::Verified);
    let seen = locked(&prepared.log);
    let first = seen.first().ok_or("no request")?;
    assert_eq!(first.method, "POST");
    assert_eq!(first.uri, format!("{ORIGIN}/v2/users/{USER}/passkeys/{PASSKEY}"));
    assert_eq!(first.authorization.as_deref(), Some(format!("Bearer {TOKEN}").as_str()));
    let sent: Value = serde_json::from_slice(&first.body)?;
    assert_eq!(
        sent,
        json!({
            "publicKeyCredential": {
                "id": "AAAA", "rawId": "AAAA", "type": "public-key",
                "response": {"clientDataJSON": "e30", "attestationObject": "o2M"},
            },
            "passkeyName": "Ostyr enrolment 2026-12-02",
        })
    );
    assert_eq!(verify_body(&credential()?, "n").get("passkeyName"), Some(&json!("n")));
    Ok(())
}


#[test]
fn a_server_failure_after_the_spend_is_unknown_never_refused() -> Result<(), Box<dyn Error>> {
    for status in [
        StatusCode::INTERNAL_SERVER_ERROR,
        StatusCode::BAD_GATEWAY,
        StatusCode::SERVICE_UNAVAILABLE,
        StatusCode::TOO_MANY_REQUESTS,
        StatusCode::FOUND,
    ] {
        assert_eq!(
            verified_with(answering(status, error_reply("WEBAU-5M9so")))?,
            VerifyOutcome::Unknown,
            "{status}"
        );
    }
    assert_eq!(verified_with(Box::new(transport))?, VerifyOutcome::Unknown);
    let bad_origin = {
        let mut prepared = setup(answering(StatusCode::OK, json!({})));
        prepared.token = good_token();
        let target = ZitadelTarget {
            origin: "not a uri",
            organisation_id: ORGANISATION,
            http: &prepared.http,
            token: &prepared.token,
        };
        verify(&target, (&claim_of(USER), PASSKEY), (&credential()?, "n"))
    };
    assert_eq!(bad_origin, VerifyOutcome::Unknown);
    Ok(())
}


#[test]
fn a_refusal_of_the_verify_call_is_refused() -> Result<(), Box<dyn Error>> {
    for status in [
        StatusCode::BAD_REQUEST,
        StatusCode::NOT_FOUND,
        StatusCode::CONFLICT,
        StatusCode::UNAUTHORIZED,
        StatusCode::FORBIDDEN,
    ] {
        assert_eq!(
            verified_with(answering(status, error_reply("WEBAU-3M9si")))?,
            VerifyOutcome::Refused,
            "{status}"
        );
    }
    assert_eq!(verified_with(answering(StatusCode::BAD_REQUEST, json!("text")))?, VerifyOutcome::Refused);
    Ok(())
}


#[test]
fn a_verify_that_cannot_be_built_sends_nothing() -> Result<(), Box<dyn Error>> {
    for (user, passkey) in [("1/../2", PASSKEY), (USER, "1/../2"), (USER, ""), ("", PASSKEY)] {
        let prepared = setup(answering(StatusCode::OK, json!({})));
        assert_eq!(run_verify(&prepared, user, passkey)?, VerifyOutcome::Refused, "{user} {passkey}");
        assert_eq!(count(&prepared), 0);
    }
    let mut prepared = setup(answering(StatusCode::OK, json!({})));
    prepared.token = bad_token();
    assert_eq!(run_verify(&prepared, USER, PASSKEY)?, VerifyOutcome::Refused);
    assert_eq!(count(&prepared), 0);
    Ok(())
}


#[test]
fn only_the_providers_own_error_ids_are_read() -> Result<(), Box<dyn Error>> {
    let reply_of = |body: &str| -> Result<HttpResponse, Box<dyn Error>> { Ok(Response::new(body.as_bytes().to_vec())) };
    assert_eq!(refusal_id(&reply_of(&error_reply("QUERY-Dfbg2").to_string())?), "QUERY-Dfbg2");
    assert_eq!(refusal_id(&reply_of(&error_reply("evil id\u{1b}[31m").to_string())?), UNRECOGNISED_ID);
    assert_eq!(refusal_id(&reply_of("not json")?), UNRECOGNISED_ID);
    assert_eq!(refusal_id(&reply_of("{}")?), UNRECOGNISED_ID);
    assert_eq!(refusal_id(&reply_of(r#"{"details":[{}]}"#)?), UNRECOGNISED_ID);
    Ok(())
}


#[test]
fn the_passkey_name_is_a_fixed_text_and_a_checked_date() -> Result<(), Box<dyn Error>> {
    assert_eq!(passkey_name("2026-12-02"), "Ostyr enrolment 2026-12-02");
    assert_eq!(passkey_name(""), "Ostyr enrolment");
    assert_eq!(passkey_name("2026-12-02x"), "Ostyr enrolment");
    assert_eq!(passkey_name("a\"b"), "Ostyr enrolment");
    assert_eq!(passkey_name("2026-12-021"), "Ostyr enrolment");
    Ok(())
}


#[test]
fn only_a_plain_client_error_is_the_users() -> Result<(), Box<dyn Error>> {
    assert!(!is_unavailable(StatusCode::NOT_FOUND));
    assert!(!is_unavailable(StatusCode::BAD_REQUEST));
    assert!(is_unavailable(StatusCode::FORBIDDEN));
    assert!(is_unavailable(StatusCode::UNAUTHORIZED));
    assert!(is_unavailable(StatusCode::TOO_MANY_REQUESTS));
    assert!(is_unavailable(StatusCode::INTERNAL_SERVER_ERROR));
    assert!(is_unavailable(StatusCode::FOUND));
    Ok(())
}


/// Replies of Zitadel v4.20.6 to the registration of one user with 0, 1 and 2 passkeys, byte for byte.
const MEASURED: [(&str, &str, &[&str]); 3] = [
    (
        include_str!("fixtures/registration-0-passkeys.json"),
        "_t8A3kc5JdbVyHlmSTd9us670OX5Jb7S4SYipyOof_I",
        &[],
    ),
    (
        include_str!("fixtures/registration-1-passkeys.json"),
        "mvXJUPJhEO1BaGtsJwprdLFf-Th8TN4vVAGKLbFZC10",
        &["xrGX1kzHluvRQGFI-Jp9-7o-NDJSnN3dt4yIN9s-77I"],
    ),
    (
        include_str!("fixtures/registration-2-passkeys.json"),
        "gWc0SJzk3U10uCqjWszMCghUDynNK5F5a15EGXnx1Eo",
        &[
            "xrGX1kzHluvRQGFI-Jp9-7o-NDJSnN3dt4yIN9s-77I",
            "Y2FHBGRJzw4Ixq33XJPkV3QbatiPZTcbkH5uSgn4i5U",
        ],
    ),
];


const MEASURED_RP_ID: &str = "lab.example";


const RS256: i32 = -257;


const CEREMONY_SECONDS: u64 = 300;


const PLANTED: &str = "planted-marker";


/// One registration answered with these bytes: the reply the browser gets and what was logged.
fn registered_reply(body: &'static str, rp_id: &str) -> Result<(Value, String), Box<dyn Error>> {
    let prepared = setup(Box::new(move || Ok(Response::new(body.as_bytes().to_vec()))));
    let target = ZitadelTarget {
        origin: ORIGIN,
        organisation_id: ORGANISATION,
        http: &prepared.http,
        token: &prepared.token,
    };
    let (dispatch, buffer) = capture();
    let started = {
        let _guard = tracing::dispatcher::set_default(&dispatch);
        register(&target, &claim_of(USER), rp_id)?
    };
    Ok((creation_options(&started.options, (rp_id, "Ostyr"), CEREMONY_SECONDS), logged(&buffer)))
}


#[test]
fn the_measured_replies_give_the_exact_options_with_the_passkeys_of_the_user() -> Result<(), Box<dyn Error>> {
    for (body, challenge, ids) in MEASURED {
        let (reply, log) = registered_reply(body, MEASURED_RP_ID)?;
        let mut expected = json!({
            "rp": {"id": MEASURED_RP_ID, "name": "Ostyr"},
            "user": {"id": "NDA1NjAyNjU4NDAxOTI3Njgy", "name": "lab-analyst", "displayName": "Lab lab-analyst"},
            "challenge": challenge,
            "pubKeyCredParams": [{"type": "public-key", "alg": ES256}, {"type": "public-key", "alg": RS256}],
            "authenticatorSelection": {"residentKey": "required", "requireResidentKey": true, "userVerification": "required"},
            "attestation": "none",
            "timeout": TIMEOUT_MILLIS,
        });
        if !ids.is_empty() {
            let list = ids.iter().map(|id| json!({"type": "public-key", "id": id})).collect();
            expected.as_object_mut().ok_or("not a map")?.insert("excludeCredentials".to_owned(), list);
        }
        assert_eq!(reply, expected);
        assert_eq!(log, "", "nothing was left out");
    }
    Ok(())
}


#[test]
fn the_text_of_a_refused_entry_is_in_no_log_and_only_the_count_is() -> Result<(), Box<dyn Error>> {
    let list = json!([
        {"id": format!("{PLANTED}!"), "type": "public-key"},
        {"id": "AAAA", "type": PLANTED},
        {"id": "AAAAA", "type": "public-key", "extra": PLANTED},
        PLANTED,
    ]);
    let mut body = registration();
    body.pointer_mut("/publicKeyCredentialCreationOptions/publicKey")
        .and_then(Value::as_object_mut)
        .ok_or("no options")?
        .insert("excludeCredentials".to_owned(), list);
    let (reply, log) = registered_reply(body.to_string().leak(), RP_ID)?;
    assert!(!reply.to_string().contains(PLANTED));
    assert!(!log.contains(PLANTED), "{log}");
    assert!(log.contains("left_out=4"), "{log}");
    Ok(())
}
