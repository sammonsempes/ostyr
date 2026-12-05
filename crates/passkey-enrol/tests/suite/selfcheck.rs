use crate::settings::shipped_in;
use crate::support::{fixed_clock, CLOCK_SECONDS, ENROL_PAT, ENROL_USER};
use crate::types::{Answerer, Log, Seen};
use crate::zitadel::locked;
use core_api::types::{TokenFn, ZitadelHttpFn};
use core_api::zitadel_login::ZitadelError;
use openidconnect::http::{Request, Response, StatusCode};
use passkey_enrol::selfcheck::{
    enrolment_open, fetch_replies, identity_of, micros_of, new_selfcheck, parse_listing, parse_user, reason_word, search_call, user_call, verdict_of,
    Checked, Identity, Listed, Reason, Recorded, Replies, Verdict, VERDICT_MAX_AGE_MICROS,
};
use passkey_enrol::settings::load_enrol_settings;
use passkey_enrol::zitadel::{ZitadelTarget, USER_STATE_ACTIVE};
use secrecy::SecretString;
use serde_json::{json, Value};
use std::error::Error;
use std::fs;
use std::io;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tempfile::tempdir;


const FUTURE: &str = "2099-01-01T00:00:00Z";


const PAST: &str = "2001-01-01T00:00:00Z";


const NOW_TEXT: &str = "2027-01-15T08:00:00Z";


const CHECK_REPLIES: usize = 3;


const JUNK_BODIES: usize = 4;


const NOT_UTF8: &[u8] = &[0xff, 0xfe];


const OTHER_USER: &str = "400000000000000009";


const OTHER_PAT: &str = "400000000000000008";


const ORIGIN: &str = "https://zitadel.example.test";


const LIST_CAP: usize = 16;


const TOKEN_TEXT: &str = "self-check-token-marker";


const MICROS: u64 = 1_000_000;


const NEGATIVE_SECONDS: i64 = -5;


const ONE_DAY: i64 = 86_400;


fn recorded() -> Recorded {
    Recorded {
        user_id: ENROL_USER.to_owned(),
        pat_id: ENROL_PAT.to_owned(),
    }
}


fn entry(id: &str, user: &str, expiry: Option<&str>) -> Value {
    match expiry {
        Some(text) => json!({"id": id, "userId": user, "expirationDate": text}),
        None => json!({"id": id, "userId": user}),
    }
}


fn list(entries: &[Value]) -> Vec<u8> {
    json!({"pagination": {"appliedLimit": "100"}, "result": entries}).to_string().into_bytes()
}


fn user(machine: &Value) -> Vec<u8> {
    json!({"user": {"userId": ENROL_USER, "state": USER_STATE_ACTIVE, "machine": machine}})
        .to_string()
        .into_bytes()
}


fn good_pats() -> Vec<u8> {
    list(&[entry(ENROL_PAT, ENROL_USER, Some(FUTURE))])
}


fn good_keys() -> Vec<u8> {
    list(&[])
}


fn good_user() -> Vec<u8> {
    user(&json!({"name": "enrol-client"}))
}


fn replies(pats: Vec<u8>, keys: Vec<u8>, user_body: Vec<u8>) -> Replies {
    Replies {
        pats: Some(pats),
        keys: Some(keys),
        user: Some(user_body),
    }
}


fn verdict(pats: Vec<u8>, keys: Vec<u8>, user_body: Vec<u8>) -> Verdict {
    verdict_of(&replies(pats, keys, user_body), &recorded(), CLOCK_SECONDS)
}


#[test]
fn the_recorded_token_alone_with_no_key_and_no_secret_is_healthy() -> Result<(), Box<dyn Error>> {
    assert_eq!(verdict(good_pats(), good_keys(), good_user()), Verdict::Healthy);
    let with_false = user(&json!({"hasSecret": false}));
    assert_eq!(verdict(good_pats(), good_keys(), with_false), Verdict::Healthy);
    Ok(())
}


#[test]
fn the_count_is_the_result_array_and_never_total_result() -> Result<(), Box<dyn Error>> {
    let many_total = json!({"pagination": {"totalResult": "9"}, "result": [entry(ENROL_PAT, ENROL_USER, Some(FUTURE))]});
    assert_eq!(verdict(many_total.to_string().into_bytes(), good_keys(), good_user()), Verdict::Healthy);
    let empty_with_total = json!({"pagination": {"totalResult": "1"}, "result": []});
    assert_eq!(
        verdict(empty_with_total.to_string().into_bytes(), good_keys(), good_user()),
        Verdict::Drift(Reason::TokenMissing)
    );
    let keys_total = json!({"pagination": {"totalResult": "3"}});
    assert_eq!(verdict(good_pats(), keys_total.to_string().into_bytes(), good_user()), Verdict::Healthy);
    Ok(())
}


#[test]
fn every_reason_has_its_own_fixed_word() -> Result<(), Box<dyn Error>> {
    let words: Vec<&str> = [
        Reason::Unavailable,
        Reason::UserMismatch,
        Reason::SecretPresent,
        Reason::KeyPresent,
        Reason::ExtraToken,
        Reason::TokenMissing,
        Reason::TokenExpired,
    ]
    .into_iter()
    .map(reason_word)
    .collect();
    assert_eq!(
        words,
        [
            "unavailable",
            "user_mismatch",
            "secret_present",
            "key_present",
            "extra_token",
            "token_missing",
            "token_expired"
        ]
    );
    Ok(())
}


#[test]
fn a_missing_or_wrong_token_is_token_missing_and_an_extra_one_is_extra_token() -> Result<(), Box<dyn Error>> {
    assert_eq!(verdict(list(&[]), good_keys(), good_user()), Verdict::Drift(Reason::TokenMissing));
    let other = list(&[entry(OTHER_PAT, ENROL_USER, Some(FUTURE))]);
    assert_eq!(verdict(other, good_keys(), good_user()), Verdict::Drift(Reason::TokenMissing));
    let two = list(&[entry(ENROL_PAT, ENROL_USER, Some(FUTURE)), entry(OTHER_PAT, ENROL_USER, Some(FUTURE))]);
    assert_eq!(verdict(two, good_keys(), good_user()), Verdict::Drift(Reason::ExtraToken));
    let two_foreign = list(&[entry(OTHER_PAT, ENROL_USER, Some(FUTURE)), entry(ENROL_PAT, ENROL_USER, Some(FUTURE))]);
    assert_eq!(verdict(two_foreign, good_keys(), good_user()), Verdict::Drift(Reason::ExtraToken));
    Ok(())
}


#[test]
fn the_expiry_must_parse_and_lie_strictly_in_the_future() -> Result<(), Box<dyn Error>> {
    let cases = [
        (Some(PAST), Verdict::Drift(Reason::TokenExpired)),
        (Some("not a time"), Verdict::Drift(Reason::TokenExpired)),
        (None, Verdict::Drift(Reason::TokenExpired)),
        (Some("1970-01-01T00:00:00Z"), Verdict::Drift(Reason::TokenExpired)),
        (Some(NOW_TEXT), Verdict::Drift(Reason::TokenExpired)),
        (Some("2099-01-01T00:00:00.5+01:00"), Verdict::Healthy),
    ];
    for (expiry, expected) in cases {
        let pats = list(&[entry(ENROL_PAT, ENROL_USER, expiry)]);
        assert_eq!(verdict(pats, good_keys(), good_user()), expected, "{expiry:?}");
    }
    let at_now = list(&[entry(ENROL_PAT, ENROL_USER, Some(NOW_TEXT))]);
    assert_eq!(
        verdict_of(&replies(at_now.clone(), good_keys(), good_user()), &recorded(), CLOCK_SECONDS),
        Verdict::Drift(Reason::TokenExpired)
    );
    assert_eq!(
        verdict_of(&replies(at_now, good_keys(), good_user()), &recorded(), CLOCK_SECONDS - 1),
        Verdict::Healthy
    );
    Ok(())
}


#[test]
fn a_key_a_secret_or_a_foreign_user_outranks_the_token_reasons_in_the_fixed_order() -> Result<(), Box<dyn Error>> {
    let key = list(&[entry("500", ENROL_USER, Some(FUTURE))]);
    let two = list(&[entry(ENROL_PAT, ENROL_USER, Some(PAST)), entry(OTHER_PAT, ENROL_USER, Some(PAST))]);
    assert_eq!(verdict(two.clone(), key.clone(), good_user()), Verdict::Drift(Reason::KeyPresent));
    assert_eq!(verdict(two.clone(), good_keys(), good_user()), Verdict::Drift(Reason::ExtraToken));
    let secret = user(&json!({"hasSecret": true}));
    assert_eq!(verdict(two.clone(), key.clone(), secret.clone()), Verdict::Drift(Reason::SecretPresent));
    let mismatch = json!({"user": {"userId": OTHER_USER, "machine": {"hasSecret": true}}})
        .to_string()
        .into_bytes();
    assert_eq!(verdict(two, key, mismatch), Verdict::Drift(Reason::UserMismatch));
    assert_eq!(verdict(good_pats(), good_keys(), secret), Verdict::Drift(Reason::SecretPresent));
    Ok(())
}


#[test]
fn a_user_that_is_not_the_recorded_machine_user_is_a_mismatch() -> Result<(), Box<dyn Error>> {
    let other = json!({"user": {"userId": OTHER_USER, "machine": {}}}).to_string().into_bytes();
    assert_eq!(verdict(good_pats(), good_keys(), other), Verdict::Drift(Reason::UserMismatch));
    for machine in [json!(null), json!([]), json!("machine"), json!(1)] {
        assert_eq!(
            verdict(good_pats(), good_keys(), user(&machine)),
            Verdict::Drift(Reason::UserMismatch),
            "{machine}"
        );
    }
    let human = json!({"user": {"userId": ENROL_USER, "human": {}}}).to_string().into_bytes();
    assert_eq!(verdict(good_pats(), good_keys(), human), Verdict::Drift(Reason::UserMismatch));
    let foreign_pat = list(&[entry(ENROL_PAT, OTHER_USER, Some(FUTURE))]);
    assert_eq!(verdict(foreign_pat, good_keys(), good_user()), Verdict::Drift(Reason::UserMismatch));
    let foreign_key = list(&[entry("500", OTHER_USER, Some(FUTURE))]);
    assert_eq!(verdict(good_pats(), foreign_key, good_user()), Verdict::Drift(Reason::UserMismatch));
    Ok(())
}


#[test]
fn a_reply_that_is_absent_or_not_the_expected_shape_is_unavailable() -> Result<(), Box<dyn Error>> {
    let unavailable = Verdict::Drift(Reason::Unavailable);
    assert_eq!(verdict_of(&Replies::default(), &recorded(), CLOCK_SECONDS), unavailable);
    for missing in 0..CHECK_REPLIES {
        let mut some = replies(good_pats(), good_keys(), good_user());
        match missing {
            0 => some.pats = None,
            1 => some.keys = None,
            _ => some.user = None,
        }
        assert_eq!(verdict_of(&some, &recorded(), CLOCK_SECONDS), unavailable, "{missing}");
    }
    for array in [b"[]".to_vec(), br#"{"result": [[1]]}"#.to_vec()] {
        assert_eq!(verdict(array, good_keys(), good_user()), Verdict::Drift(Reason::Unavailable));
    }
    let junk: [&[u8]; JUNK_BODIES] = [b"not json", NOT_UTF8, br#"{"result": 5}"#, br#"{"result": [{"id": "1"}]}"#];
    for body in junk {
        assert_eq!(verdict(body.to_vec(), good_keys(), good_user()), unavailable, "{body:?}");
        assert_eq!(verdict(good_pats(), body.to_vec(), good_user()), unavailable, "{body:?}");
    }
    let bad_users: [&[u8]; JUNK_BODIES] = [
        b"{}",
        b"not json",
        br#"{"user": {"machine": {}}}"#,
        br#"{"user": {"userId": "1", "machine": {"hasSecret": "yes"}}}"#,
    ];
    for body in bad_users {
        assert_eq!(verdict(good_pats(), good_keys(), body.to_vec()), unavailable, "{body:?}");
    }
    Ok(())
}


#[test]
fn a_list_over_the_cap_is_never_parsed_further() -> Result<(), Box<dyn Error>> {
    let junk: Vec<Value> = (0..=LIST_CAP).map(|_| json!({})).collect();
    assert_eq!(verdict(list(&junk), good_keys(), good_user()), Verdict::Drift(Reason::ExtraToken));
    assert_eq!(verdict(good_pats(), list(&junk), good_user()), Verdict::Drift(Reason::KeyPresent));
    assert!(matches!(parse_listing(&list(&junk)), Some(Listed::Over)));
    let at_cap: Vec<Value> = (0..LIST_CAP).map(|_| json!({})).collect();
    assert!(parse_listing(&list(&at_cap)).is_none());
    let valid: Vec<Value> = (0..LIST_CAP).map(|_| entry(ENROL_PAT, ENROL_USER, Some(FUTURE))).collect();
    assert!(matches!(parse_listing(&list(&valid)), Some(Listed::Entries(entries)) if entries.len() == LIST_CAP));
    assert_eq!(verdict(list(&valid), good_keys(), good_user()), Verdict::Drift(Reason::ExtraToken));
    Ok(())
}


#[test]
fn the_user_facts_say_machine_and_secret_exactly() -> Result<(), Box<dyn Error>> {
    let facts = parse_user(&good_user()).ok_or("no facts");
    assert!(matches!(facts, Ok(ref parsed) if parsed.is_machine && !parsed.has_secret && parsed.user_id == ENROL_USER));
    let secret = parse_user(&user(&json!({"hasSecret": true}))).ok_or("no facts");
    assert!(matches!(secret, Ok(ref parsed) if parsed.has_secret));
    let none = parse_user(&user(&json!(null))).ok_or("no facts");
    assert!(matches!(none, Ok(ref parsed) if !parsed.is_machine && !parsed.has_secret));
    Ok(())
}


#[test]
fn the_calls_are_the_two_searches_filtered_on_the_user_and_the_user_read() -> Result<(), Box<dyn Error>> {
    let pats = search_call(ORIGIN, "pats", ENROL_USER);
    assert_eq!(pats.method.as_str(), "POST");
    assert_eq!(pats.url, format!("{ORIGIN}/v2/users/pats/search"));
    let body: Value = serde_json::from_slice(&pats.body)?;
    assert_eq!(body, json!({"filters": [{"userIdFilter": {"id": ENROL_USER}}]}));
    assert_eq!(search_call(ORIGIN, "keys", ENROL_USER).url, format!("{ORIGIN}/v2/users/keys/search"));
    let read = user_call(ORIGIN, ENROL_USER);
    assert_eq!(read.method.as_str(), "GET");
    assert_eq!(read.url, format!("{ORIGIN}/v2/users/{ENROL_USER}"));
    assert!(read.body.is_empty());
    Ok(())
}


fn answering(log: &Log, answer: Answerer) -> ZitadelHttpFn {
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
        answer(request.method().as_str(), request.uri().path()).map(|(status, body)| {
            let mut response = Response::new(body);
            *response.status_mut() = status;
            response
        })
    })
}


fn healthy_answer(method: &str, path: &str) -> Result<(StatusCode, Vec<u8>), io::Error> {
    match (method, path) {
        ("POST", "/v2/users/pats/search") => Ok((StatusCode::OK, good_pats())),
        ("POST", "/v2/users/keys/search") => Ok((StatusCode::OK, good_keys())),
        _ => Ok((StatusCode::OK, good_user())),
    }
}


fn refusing_answer(_method: &str, path: &str) -> Result<(StatusCode, Vec<u8>), io::Error> {
    if path.ends_with("/keys/search") {
        Ok((StatusCode::INTERNAL_SERVER_ERROR, b"{}".to_vec()))
    } else if path.ends_with("/pats/search") {
        Err(io::Error::from(io::ErrorKind::ConnectionAborted))
    } else {
        Ok((StatusCode::FORBIDDEN, good_user()))
    }
}


fn token() -> TokenFn {
    Box::new(|| Ok(SecretString::from(TOKEN_TEXT)))
}


fn no_token() -> TokenFn {
    Box::new(|| Err(ZitadelError::TokenFile))
}


#[test]
fn the_three_calls_carry_the_enrolment_token_and_a_failure_of_one_leaves_only_that_reply_absent() -> Result<(), Box<dyn Error>> {
    let log: Log = Arc::new(Mutex::new(Vec::new()));
    let http = answering(&log, healthy_answer);
    let token_fn = token();
    let target = ZitadelTarget {
        origin: ORIGIN,
        organisation_id: "",
        http: &http,
        token: &token_fn,
    };
    let healthy = fetch_replies(&target, &recorded());
    assert_eq!(verdict_of(&healthy, &recorded(), CLOCK_SECONDS), Verdict::Healthy);
    let calls = locked(&log);
    let uris: Vec<&str> = calls.iter().map(|call| call.uri.as_str()).collect();
    assert_eq!(
        uris,
        [
            format!("{ORIGIN}/v2/users/pats/search"),
            format!("{ORIGIN}/v2/users/keys/search"),
            format!("{ORIGIN}/v2/users/{ENROL_USER}"),
        ]
    );
    assert!(calls
        .iter()
        .all(|call| call.authorization.as_deref() == Some(&format!("Bearer {TOKEN_TEXT}"))));
    drop(calls);
    let broken_log: Log = Arc::new(Mutex::new(Vec::new()));
    let broken_http = answering(&broken_log, refusing_answer);
    let broken_target = ZitadelTarget {
        origin: ORIGIN,
        organisation_id: "",
        http: &broken_http,
        token: &token_fn,
    };
    let broken = fetch_replies(&broken_target, &recorded());
    assert!(broken.pats.is_none() && broken.keys.is_none() && broken.user.is_none());
    assert_eq!(verdict_of(&broken, &recorded(), CLOCK_SECONDS), Verdict::Drift(Reason::Unavailable));
    Ok(())
}


#[test]
fn no_token_means_no_call_and_three_absent_replies() -> Result<(), Box<dyn Error>> {
    let log: Log = Arc::new(Mutex::new(Vec::new()));
    let http = answering(&log, healthy_answer);
    let missing = no_token();
    let target = ZitadelTarget {
        origin: ORIGIN,
        organisation_id: "",
        http: &http,
        token: &missing,
    };
    let none = fetch_replies(&target, &recorded());
    assert!(none.pats.is_none() && none.keys.is_none() && none.user.is_none());
    assert!(locked(&log).is_empty());
    Ok(())
}


#[test]
fn the_identity_is_one_read_of_the_recorded_file_with_the_origin_and_token_file_of_the_settings() -> Result<(), Box<dyn Error>> {
    let dir = tempdir()?;
    let file = dir.path().join("enrol.yaml");
    fs::write(&file, shipped_in(dir.path())?)?;
    let settings = load_enrol_settings(&file)?;
    let identity = identity_of(&settings, ORIGIN);
    assert_eq!(identity.recorded, Some(recorded()));
    assert_eq!(identity.origin, ORIGIN);
    assert_eq!(identity.token_file, settings.credential_token_file);
    fs::remove_file(&settings.recorded_ids_file)?;
    assert_eq!(identity_of(&settings, ORIGIN).recorded, None);
    Ok(())
}


fn identity() -> Identity {
    Identity {
        recorded: Some(recorded()),
        origin: ORIGIN.to_owned(),
        token_file: PathBuf::from("/run/secrets/token"),
    }
}


fn checked(verdict: Verdict, identity: Identity, at_micros: u64) -> Checked {
    Checked {
        verdict,
        identity,
        at_micros,
    }
}


fn open_with(last: Option<Checked>, wanted: &Identity) -> bool {
    let selfcheck = new_selfcheck(fixed_clock);
    locked(&selfcheck.state).last = last;
    enrolment_open(&selfcheck, wanted)
}


#[test]
fn a_start_passes_only_on_a_fresh_healthy_verdict_of_the_same_identity() -> Result<(), Box<dyn Error>> {
    let now = micros_of(fixed_clock());
    assert_eq!(now, u64::try_from(CLOCK_SECONDS).unwrap_or(0) * MICROS);
    assert!(open_with(Some(checked(Verdict::Healthy, identity(), now)), &identity()));
    assert!(open_with(
        Some(checked(Verdict::Healthy, identity(), now - VERDICT_MAX_AGE_MICROS)),
        &identity()
    ));
    assert!(!open_with(
        Some(checked(Verdict::Healthy, identity(), now - VERDICT_MAX_AGE_MICROS - 1)),
        &identity()
    ));
    assert!(!open_with(Some(checked(Verdict::Healthy, identity(), now + 1)), &identity()));
    assert!(!open_with(None, &identity()));
    assert!(!open_with(
        Some(checked(Verdict::Drift(Reason::KeyPresent), identity(), now)),
        &identity()
    ));
    let mut moved = identity();
    moved.recorded = Some(Recorded {
        user_id: ENROL_USER.to_owned(),
        pat_id: OTHER_PAT.to_owned(),
    });
    assert!(!open_with(Some(checked(Verdict::Healthy, identity(), now)), &moved));
    let mut elsewhere = identity();
    elsewhere.origin = "https://other.example.test".to_owned();
    assert!(!open_with(Some(checked(Verdict::Healthy, identity(), now)), &elsewhere));
    let mut other_file = identity();
    other_file.token_file = PathBuf::from("/run/secrets/other");
    assert!(!open_with(Some(checked(Verdict::Healthy, identity(), now)), &other_file));
    Ok(())
}


#[test]
fn the_clock_reads_microseconds_and_a_time_before_the_epoch_reads_zero() -> Result<(), Box<dyn Error>> {
    assert_eq!(
        micros_of(fixed_clock() + time::Duration::seconds(ONE_DAY)),
        u64::try_from(CLOCK_SECONDS + ONE_DAY).unwrap_or(0) * MICROS
    );
    assert_eq!(micros_of(time::OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(NEGATIVE_SECONDS)), 0);
    Ok(())
}
