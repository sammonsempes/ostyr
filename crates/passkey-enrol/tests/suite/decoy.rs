use crate::serve::{env, TOKEN_TEXT};
use crate::support::{capture, fill_failing, fill_pattern, fixed_clock, hex_of, logged, ENROL_USER, FILL_BYTE};
use core_api::zitadel_login::CallLimits;
use core_audit::log::append_declared;
use core_audit::model::{NewEntry, Record};
use core_audit::verify::verify;
use data_encoding::BASE64URL_NOPAD;
use openidconnect::http::{Request, Response, StatusCode};
use openidconnect::HttpResponse;
use passkey_enrol::ceremony::{check_credential, parse_credential};
use passkey_enrol::cli::{is_command, open_audit_file, parse_arguments, run_command, CommandKind, Deps};
use passkey_enrol::decoy::{
    attestation_object, auth_data, build_credential, coordinates, cose_key, decoy_name, generate_point, DECOY_ACTION, REASON_FAILED, REASON_PRESENT,
    REASON_REGISTERED, REASON_UNKNOWN,
};
use passkey_enrol::error::{CliError, ServeError};
use passkey_enrol::limits::{DECOY_CREDENTIAL_BYTES, FLAGS_INDEX, LIST_ENTRIES_MAX, POINT_BYTES};
use passkey_enrol::settings::EnrolSettings;
use passkey_enrol::zitadel::{parse_presence, Presence, PASSKEY_METHOD_RAW};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::error::Error;
use std::fs::{self, File};
use std::io::{self, BufReader};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tempfile::{tempdir, TempDir};
use tokio::runtime::Builder;


const RP_ID: &str = "ostyr.example.test";


const RP_ORIGIN: &str = "https://ostyr.example.test";


const ORG_ACME: &str = "280000000000000001";


const ORG_OTHER: &str = "280000000000000099";


const DECOY: &str = "280000000000000010";


const DECOY_OTHER_ORG: &str = "280000000000000011";


const DECOY_INACTIVE: &str = "280000000000000012";


const DECOY_MACHINE: &str = "280000000000000013";


const DECOY_MISSING: &str = "280000000000000014";


const FIRST_PASSKEY: u64 = 500_000_000_000_000_001;


const NOT_READY: &str = "AUTH_FACTOR_STATE_NOT_READY";


const PASSKEY_READY: &str = "AUTH_FACTOR_STATE_READY";


const PASSKEY_TYPE: &str = "AUTHENTICATION_METHOD_TYPE_PASSKEY";


const PASSWORD_TYPE: &str = "AUTHENTICATION_METHOD_TYPE_PASSWORD";


const FLAGS_BYTE: u8 = 0x45;


const POINT_X: u8 = 0x11;


const POINT_Y: u8 = 0x22;


const POINT_TAG: u8 = 4;


const BAD_TAG: u8 = 5;


const PARALLEL_RUNS: usize = 3;


const PARALLEL_ATTEMPTS: u32 = 5_000;


const TEST_LOCK_ATTEMPTS: u32 = 2;


const OVER_BOUND: usize = LIST_ENTRIES_MAX + 1;


const CHALLENGE_TEXT: &str = "challenge-text-0123456789";


const COSE_BYTES: usize = 77;


const TWO: usize = 2;


const FOUR: usize = 4;


const STATUS_OK: u16 = 200;


const STATUS_BAD: u16 = 400;


const STATUS_FORBIDDEN: u16 = 403;


const STATUS_NOT_FOUND: u16 = 404;


const STATUS_SERVER: u16 = 500;


const GOLDEN: [&str; 4] = [
    "a363666d74646e6f6e656761747453746d74a068617574684461746158a4488a455fd2961d4389f35f9792ca92834a69235f7bfcacd09e513d155e20",
    "d9f845000000000000000000000000000000000000000000200707070707070707070707070707070707070707070707070707070707070707a50102",
    "032620012158201111111111111111111111111111111111111111111111111111111111111111225820222222222222222222222222222222222222",
    "2222222222222222222222222222",
];


pub fn fixed_point() -> Result<[u8; POINT_BYTES], CliError> {
    let mut point = [POINT_X; POINT_BYTES];
    point.iter_mut().skip(1 + DECOY_CREDENTIAL_BYTES).for_each(|byte| *byte = POINT_Y);
    point.iter_mut().take(1).for_each(|byte| *byte = POINT_TAG);
    Ok(point)
}


pub fn bad_point() -> Result<[u8; POINT_BYTES], CliError> {
    Ok([BAD_TAG; POINT_BYTES])
}


pub fn failing_point() -> Result<[u8; POINT_BYTES], CliError> {
    Err(CliError::Key)
}


#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct World {
    passkeys: Vec<Value>,
    challenges: BTreeMap<String, String>,
    calls: Vec<String>,
    counter: u64,
}


#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct Mode {
    list_status: Option<u16>,
    list_body: Option<String>,
    register_status: Option<u16>,
    verify_status: Option<u16>,
}


fn read_json<Shape: Default + for<'de> Deserialize<'de>>(path: &Path) -> Result<Shape, io::Error> {
    match fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(io::Error::other),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Shape::default()),
        Err(error) => Err(error),
    }
}


fn reply(status: u16, body: &Value) -> Result<HttpResponse, io::Error> {
    let mut response = Response::new(body.to_string().into_bytes());
    *response.status_mut() = StatusCode::from_u16(status).map_err(io::Error::other)?;
    Ok(response)
}


fn user_body(user: &str, organisation: &str, state: &str, kind: &str) -> Value {
    json!({"user": {"userId": user, "state": state, "details": {"resourceOwner": organisation}, kind: {}}})
}


pub fn challenge_for(passkey_id: &str) -> String {
    BASE64URL_NOPAD.encode(&Sha256::digest(passkey_id.as_bytes()))
}


fn user_reply(user: &str) -> Result<HttpResponse, io::Error> {
    match user {
        DECOY_OTHER_ORG => reply(STATUS_OK, &user_body(user, ORG_OTHER, "USER_STATE_ACTIVE", "human")),
        DECOY_INACTIVE => reply(STATUS_OK, &user_body(user, ORG_ACME, "USER_STATE_INACTIVE", "human")),
        DECOY_MACHINE => reply(STATUS_OK, &user_body(user, ORG_ACME, "USER_STATE_ACTIVE", "machine")),
        DECOY_MISSING => reply(STATUS_NOT_FOUND, &json!({})),
        other => reply(STATUS_OK, &user_body(other, ORG_ACME, "USER_STATE_ACTIVE", "human")),
    }
}


fn methods_reply(world: &World, mode: &Mode) -> Result<HttpResponse, io::Error> {
    match (&mode.list_body, mode.list_status) {
        (_, Some(status)) if status != STATUS_OK => reply(status, &json!({})),
        (Some(text), _) => {
            let mut response = Response::new(text.clone().into_bytes());
            *response.status_mut() = StatusCode::OK;
            Ok(response)
        }
        _ => {
            let ready = world
                .passkeys
                .iter()
                .any(|entry| entry.get("state").and_then(Value::as_str) == Some(PASSKEY_READY));
            let types: Vec<&str> = if ready { vec![PASSWORD_TYPE, PASSKEY_TYPE] } else { Vec::new() };
            reply(
                STATUS_OK,
                &json!({"details": {"totalResult": types.len().to_string()}, "authMethodTypes": types}),
            )
        }
    }
}


fn register_reply(world: &mut World, mode: &Mode) -> Result<HttpResponse, io::Error> {
    match mode.register_status {
        Some(status) if status != STATUS_OK => reply(status, &json!({})),
        _ => {
            world.counter += 1;
            let passkey_id = (FIRST_PASSKEY + world.counter).to_string();
            let challenge = challenge_for(&passkey_id);
            world.challenges.insert(passkey_id.clone(), challenge.clone());
            reply(
                STATUS_OK,
                &json!({"passkeyId": passkey_id, "publicKeyCredentialCreationOptions": {"publicKey": {
                    "challenge": challenge,
                    "rp": {"id": RP_ID, "name": "Ostyr"},
                    "user": {"id": "ZGVjb3k", "name": "decoy", "displayName": "Decoy"},
                }}}),
            )
        }
    }
}


fn verify_reply(world: &mut World, mode: &Mode, passkey_id: &str, body: &[u8]) -> Result<HttpResponse, io::Error> {
    let parsed: Value = serde_json::from_slice(body).map_err(io::Error::other)?;
    let credential = parsed.get("publicKeyCredential").map_or_else(String::new, Value::to_string);
    let name = parsed
        .get("passkeyName")
        .and_then(Value::as_str)
        .map_or_else(String::new, |text| text.to_owned());
    let checked = world.challenges.get(passkey_id).is_some_and(|challenge| {
        parse_credential(credential.as_bytes())
            .is_ok_and(|parsed_credential| check_credential(&parsed_credential, challenge, (RP_ID, RP_ORIGIN)).is_ok())
    });
    match mode.verify_status {
        Some(status) if status != STATUS_OK => reply(status, &json!({})),
        _ if !checked || name.is_empty() => reply(STATUS_BAD, &json!({"message": "refused"})),
        _ => {
            world.passkeys.push(json!({"id": passkey_id, "state": PASSKEY_READY, "name": name}));
            reply(STATUS_OK, &json!({"details": {}}))
        }
    }
}


fn route(world: &mut World, mode: &Mode, request: &Request<Vec<u8>>) -> Result<HttpResponse, io::Error> {
    let path = request.uri().path().to_owned();
    let parts: Vec<&str> = path.split('/').collect();
    match (request.method().as_str(), parts.as_slice()) {
        ("GET", ["", "v2", "users", user]) => user_reply(user),
        ("GET", ["", "v2", "users", _user, "authentication_methods"]) => methods_reply(world, mode),
        ("POST", ["", "v2", "users", _user, "passkeys"]) => register_reply(world, mode),
        ("POST", ["", "v2", "users", _user, "passkeys", passkey_id]) => verify_reply(world, mode, passkey_id, request.body()),
        _ => reply(STATUS_NOT_FOUND, &json!({})),
    }
}


fn answer(dir: &Path, request: Request<Vec<u8>>, _limits: CallLimits) -> Result<HttpResponse, io::Error> {
    let lock = File::create(dir.join("world.lock"))?;
    lock.lock()?;
    let mut world: World = read_json(&dir.join("world.json"))?;
    let mode: Mode = read_json(&dir.join("mode.json"))?;
    world.calls.push(format!("{} {}", request.method(), request.uri().path()));
    let bearer = request
        .headers()
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value == format!("Bearer {TOKEN_TEXT}"));
    let response = if bearer {
        route(&mut world, &mode, &request)
    } else {
        reply(StatusCode::UNAUTHORIZED.as_u16(), &json!({}))
    };
    fs::write(dir.join("world.json"), serde_json::to_vec(&world)?)?;
    response
}


pub fn builder(settings: &EnrolSettings) -> Result<core_api::types::ZitadelHttpFn, ServeError> {
    let dir: PathBuf = settings.pg_settings.parent().map(Path::to_path_buf).ok_or(ServeError::Usage)?;
    Ok(Box::new(move |request, limits| answer(&dir, request, limits)))
}


pub fn append_failing(_log: &core_audit::log::AuditLog<File>, _entry: NewEntry, _declared: &[&str]) -> Result<Record, core_audit::error::AuditError> {
    Err(core_audit::error::AuditError::LogPoisoned)
}


pub fn deps() -> Deps {
    Deps {
        build_http: builder,
        append: append_declared::<File>,
        open: open_audit_file,
        clock: fixed_clock,
        fill: fill_pattern,
        generate_key: fixed_point,
        lock_attempts: PARALLEL_ATTEMPTS,
        lock_pause: Duration::from_millis(1),
    }
}


struct Rig {
    dir: TempDir,
    arguments: Vec<String>,
    _fake: pg_fake::fake::Fake,
}


async fn rig() -> Result<Rig, Box<dyn Error>> {
    let dir = tempdir()?;
    let made = env(dir.path()).await?;
    let recorded = dir.path().join("recorded.yaml");
    fs::write(
        &recorded,
        format!("enrol_user_id: {ENROL_USER}\nenrol_pat_id: 400000000000000002\ndecoy_user_id: {DECOY}\n"),
    )?;
    Ok(Rig {
        dir,
        arguments: made.arguments,
        _fake: made.fake,
    })
}


fn set_recorded(rig: &Rig, text: &str) -> Result<(), Box<dyn Error>> {
    Ok(fs::write(rig.dir.path().join("recorded.yaml"), text)?)
}


fn set_decoy(rig: &Rig, id: &str) -> Result<(), Box<dyn Error>> {
    set_recorded(
        rig,
        &format!("enrol_user_id: {ENROL_USER}\nenrol_pat_id: 400000000000000002\ndecoy_user_id: {id}\n"),
    )
}


fn set_mode(rig: &Rig, mode: &Mode) -> Result<(), Box<dyn Error>> {
    Ok(fs::write(rig.dir.path().join("mode.json"), serde_json::to_vec(mode)?)?)
}


fn command(rig: &Rig, extra: &[&str]) -> Vec<String> {
    let mut arguments = vec!["decoy".to_owned()];
    arguments.extend(rig.arguments.iter().cloned());
    arguments.push("acme".to_owned());
    arguments.extend(extra.iter().map(|text| (*text).to_owned()));
    arguments
}


struct Ran {
    code: u8,
    out: String,
    err: String,
}


async fn ran(arguments: &[String], parts: &Deps) -> Result<Ran, Box<dyn Error>> {
    let mut out: Vec<u8> = Vec::new();
    let mut err: Vec<u8> = Vec::new();
    let code = run_command(arguments, parts, (&mut out, &mut err)).await?;
    Ok(Ran {
        code,
        out: String::from_utf8(out)?,
        err: String::from_utf8(err)?,
    })
}


fn world(rig: &Rig) -> Result<World, Box<dyn Error>> {
    Ok(read_json(&rig.dir.path().join("world.json"))?)
}


fn calls(rig: &Rig) -> Result<Vec<String>, Box<dyn Error>> {
    Ok(world(rig)?.calls)
}


fn writes(rig: &Rig) -> Result<usize, Box<dyn Error>> {
    Ok(calls(rig)?
        .iter()
        .filter(|call| call.ends_with("/passkeys") || call.contains("/passkeys/"))
        .count())
}


fn ready_count(rig: &Rig) -> Result<usize, Box<dyn Error>> {
    Ok(world(rig)?.passkeys.len())
}


fn cli_log(rig: &Rig) -> PathBuf {
    rig.dir.path().join("audit-cli.log")
}


fn records(rig: &Rig) -> Result<Vec<Value>, Box<dyn Error>> {
    let text = fs::read_to_string(cli_log(rig)).or_else(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            Ok(String::new())
        } else {
            Err(error)
        }
    })?;
    text.lines().map(|line| Ok(serde_json::from_str(line)?)).collect()
}


fn reasons(rig: &Rig) -> Result<Vec<String>, Box<dyn Error>> {
    Ok(records(rig)?
        .iter()
        .filter_map(|record| record.pointer("/parameters/reason").and_then(Value::as_str).map(str::to_owned))
        .collect())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_run_registers_one_ready_passkey_and_a_rerun_writes_nothing() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    let first = ran(&command(&rig, &[]), &deps()).await?;
    assert_eq!((first.code, first.out.as_str(), first.err.as_str()), (0, "", ""));
    let name = decoy_name(RP_ID);
    let listed = world(&rig)?.passkeys;
    assert_eq!(listed.len(), 1);
    assert_eq!(
        listed.first().and_then(|entry| entry.get("name")).and_then(Value::as_str),
        Some(name.as_str())
    );
    assert_eq!(
        listed.first().and_then(|entry| entry.get("state")).and_then(Value::as_str),
        Some(PASSKEY_READY)
    );
    assert_eq!(
        calls(&rig)?,
        vec![
            format!("GET /v2/users/{DECOY}"),
            format!("GET /v2/users/{DECOY}/authentication_methods"),
            format!("POST /v2/users/{DECOY}/passkeys"),
            format!("POST /v2/users/{DECOY}/passkeys/{}", FIRST_PASSKEY + 1),
        ]
    );
    let second = ran(&command(&rig, &[]), &deps()).await?;
    assert_eq!((second.code, second.out.as_str(), second.err.as_str()), (0, "", ""));
    assert_eq!(writes(&rig)?, TWO);
    assert_eq!(ready_count(&rig)?, 1);
    assert_eq!(reasons(&rig)?, vec![REASON_REGISTERED.to_owned(), REASON_PRESENT.to_owned()]);
    let first_record = records(&rig)?.into_iter().next().ok_or("no record")?;
    assert_eq!(first_record.get("action").and_then(Value::as_str), Some(DECOY_ACTION));
    assert_eq!(first_record.get("target").and_then(Value::as_str), Some(DECOY));
    assert_eq!(first_record.get("tenant").and_then(Value::as_str), Some("acme"));
    let keys: Vec<&String> = first_record
        .get("parameters")
        .and_then(Value::as_object)
        .ok_or("no parameters")?
        .keys()
        .collect();
    assert_eq!(keys, vec!["reason", "tenant"]);
    let report = verify(BufReader::new(File::open(cli_log(&rig))?), None)?;
    assert_eq!(report.records, TWO);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn any_ready_passkey_counts_as_present_and_a_not_ready_one_is_not_listed() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    let pending = json!({"id": "2", "state": NOT_READY, "name": decoy_name(RP_ID)});
    fs::write(rig.dir.path().join("world.json"), serde_json::to_vec(&json!({"passkeys": [pending]}))?)?;
    assert_eq!(ran(&command(&rig, &[]), &deps()).await?.code, 0);
    assert_eq!(writes(&rig)?, TWO);
    assert_eq!(ready_count(&rig)?, TWO);
    let other = json!({"id": "1", "state": PASSKEY_READY, "name": "another name"});
    fs::write(rig.dir.path().join("world.json"), serde_json::to_vec(&json!({"passkeys": [other]}))?)?;
    assert_eq!(ran(&command(&rig, &[]), &deps()).await?.code, 0);
    assert_eq!(writes(&rig)?, 0);
    assert_eq!(reasons(&rig)?, vec![REASON_REGISTERED.to_owned(), REASON_PRESENT.to_owned()]);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn sixteen_types_with_the_passkey_are_present_and_seventeen_is_refused_unread() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    let mut sixteen: Vec<&str> = std::iter::repeat_n(PASSWORD_TYPE, LIST_ENTRIES_MAX - 1).collect();
    sixteen.push(PASSKEY_TYPE);
    set_mode(
        &rig,
        &Mode {
            list_body: Some(json!({"details": {}, "authMethodTypes": sixteen}).to_string()),
            ..Mode::default()
        },
    )?;
    assert_eq!(ran(&command(&rig, &[]), &deps()).await?.code, 0);
    assert_eq!(writes(&rig)?, 0);
    let numbers: Vec<Value> = std::iter::repeat_n(json!(1), OVER_BOUND).collect();
    set_mode(
        &rig,
        &Mode {
            list_body: Some(json!({"details": {}, "authMethodTypes": numbers}).to_string()),
            ..Mode::default()
        },
    )?;
    let over = ran(&command(&rig, &[]), &deps()).await?;
    assert_eq!((over.code, over.out.as_str()), (1, ""));
    assert!(over.err.contains("decoy list over bound"), "{}", over.err);
    assert_eq!(writes(&rig)?, 0);
    assert_eq!(reasons(&rig)?, vec![REASON_PRESENT.to_owned(), REASON_FAILED.to_owned()]);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_details_object_without_the_passkey_type_is_absent_and_registers() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    for (body, expected) in [
        (json!({"details": {}}), 1),
        (json!({"details": {"totalResult": "1"}, "authMethodTypes": [PASSWORD_TYPE]}), TWO),
    ] {
        set_mode(
            &rig,
            &Mode {
                list_body: Some(body.to_string()),
                ..Mode::default()
            },
        )?;
        assert_eq!(ran(&command(&rig, &[]), &deps()).await?.code, 0);
        assert_eq!(ready_count(&rig)?, expected, "{body}");
    }
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_list_that_is_not_the_expected_shape_is_unavailable_and_writes_nothing() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    for body in [
        "[]",
        "{}",
        "{\"authMethodTypes\": [\"x\"]}",
        "{\"details\": [], \"authMethodTypes\": []}",
        "{\"details\": \"x\"}",
        "{\"details\": {}, \"authMethodTypes\": {}}",
        "{\"details\": {}, \"authMethodTypes\": \"x\"}",
        "{\"details\": {}, \"authMethodTypes\": null}",
        "not json",
    ] {
        set_mode(
            &rig,
            &Mode {
                list_body: Some(body.to_owned()),
                ..Mode::default()
            },
        )?;
        let result = ran(&command(&rig, &[]), &deps()).await?;
        assert_eq!(result.code, 1, "{body}");
        assert!(result.err.contains("the identity provider is unavailable"), "{body}: {}", result.err);
    }
    assert_eq!(writes(&rig)?, 0);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_refused_list_register_or_verify_is_a_named_failure_audited_once() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    set_mode(
        &rig,
        &Mode {
            list_status: Some(STATUS_FORBIDDEN),
            ..Mode::default()
        },
    )?;
    let unavailable = ran(&command(&rig, &[]), &deps()).await?;
    assert!(unavailable.err.contains("the identity provider is unavailable"));
    for status in [STATUS_NOT_FOUND, STATUS_SERVER] {
        set_mode(
            &rig,
            &Mode {
                list_status: Some(status),
                ..Mode::default()
            },
        )?;
        let refused = ran(&command(&rig, &[]), &deps()).await?;
        assert!(refused.err.contains("the identity provider is unavailable"), "{status}: {}", refused.err);
    }
    assert_eq!(writes(&rig)?, 0);
    set_mode(
        &rig,
        &Mode {
            register_status: Some(STATUS_SERVER),
            ..Mode::default()
        },
    )?;
    let register = ran(&command(&rig, &[]), &deps()).await?;
    assert!(register.err.contains("the identity provider is unavailable"));
    set_mode(
        &rig,
        &Mode {
            verify_status: Some(STATUS_BAD),
            ..Mode::default()
        },
    )?;
    let refused = ran(&command(&rig, &[]), &deps()).await?;
    assert_eq!((refused.code, refused.out.as_str()), (1, ""));
    assert!(refused.err.contains("refused the decoy passkey"));
    set_mode(
        &rig,
        &Mode {
            verify_status: Some(STATUS_SERVER),
            ..Mode::default()
        },
    )?;
    let unknown = ran(&command(&rig, &[]), &deps()).await?;
    assert!(unknown.err.contains("may or may not be registered"));
    assert_eq!(ready_count(&rig)?, 0);
    assert_eq!(
        reasons(&rig)?,
        vec![REASON_FAILED, REASON_FAILED, REASON_FAILED, REASON_FAILED, REASON_FAILED, REASON_UNKNOWN]
    );
    set_mode(&rig, &Mode::default())?;
    assert_eq!(ran(&command(&rig, &[]), &deps()).await?.code, 0);
    assert_eq!(ready_count(&rig)?, 1);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_decoy_that_is_not_an_active_human_of_the_organisation_is_refused_before_any_list_or_write() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    for user in [DECOY_OTHER_ORG, DECOY_INACTIVE, DECOY_MACHINE, DECOY_MISSING] {
        set_decoy(&rig, user)?;
        let result = ran(&command(&rig, &[]), &deps()).await?;
        assert_eq!((result.code, result.out.as_str()), (1, ""), "{user}");
        assert!(result.err.contains("not an active human"), "{user}: {}", result.err);
    }
    assert_eq!(calls(&rig)?.len(), FOUR);
    assert!(calls(&rig)?.iter().all(|call| call.starts_with("GET ")));
    assert!(!cli_log(&rig).exists());
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn the_recorded_decoy_is_the_only_id_and_a_missing_or_bad_one_refuses_before_any_call() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    set_recorded(&rig, &format!("enrol_user_id: {ENROL_USER}\nenrol_pat_id: 400000000000000002\n"))?;
    let none = ran(&command(&rig, &[]), &deps()).await?;
    assert_eq!((none.code, none.out.as_str()), (1, ""));
    assert!(none.err.contains("no decoy recorded"));
    set_recorded(&rig, &format!("enrol_user_id: {ENROL_USER}\ndecoy_user_id: {ENROL_USER}\n"))?;
    assert!(ran(&command(&rig, &[]), &deps())
        .await?
        .err
        .contains("the recorded decoy is the enrolment user"));
    set_recorded(
        &rig,
        &format!("enrol_user_id: {ENROL_USER}\ndecoy_user_id: {DECOY}\ndecoy_user_id: {DECOY}\n"),
    )?;
    assert_eq!(ran(&command(&rig, &[]), &deps()).await?.code, 1);
    set_recorded(&rig, &format!("enrol_user_id: {ENROL_USER}\ndecoy_user_id: ../x\n"))?;
    assert_eq!(ran(&command(&rig, &[]), &deps()).await?.code, 1);
    fs::remove_file(rig.dir.path().join("recorded.yaml"))?;
    let unreadable = ran(&command(&rig, &[]), &deps()).await?;
    assert!(unreadable.err.contains("cannot read the recorded ids file"));
    assert!(calls(&rig)?.is_empty());
    assert!(!cli_log(&rig).exists());
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn no_user_id_can_come_from_the_command_line() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    let extra = ran(&command(&rig, &[DECOY_OTHER_ORG]), &deps()).await?;
    assert_eq!((extra.code, extra.out.as_str()), (1, ""));
    assert!(extra.err.starts_with("usage: "));
    let flag = ran(&command(&rig, &["--ttl-minutes", "60"]), &deps()).await?;
    assert!(flag.err.starts_with("usage: "));
    let dash = ran(&command(&rig, &["-x"]), &deps()).await?;
    assert!(dash.err.starts_with("usage: "));
    assert!(calls(&rig)?.is_empty());
    let owned: Vec<String> = ["decoy", "-m", "e", "acme"].iter().map(|text| (*text).to_owned()).collect();
    assert!(matches!(parse_arguments(&owned), Err(CliError::Argument)));
    let tenant: Vec<String> = ["decoy", "m", "e", "-acme"].iter().map(|text| (*text).to_owned()).collect();
    assert!(matches!(parse_arguments(&tenant), Err(CliError::Argument)));
    let dotted: Vec<String> = ["decoy", "m", "e", "a.b"].iter().map(|text| (*text).to_owned()).collect();
    assert!(matches!(parse_arguments(&dotted), Err(CliError::InvalidTenant)));
    let plain: Vec<String> = ["decoy", "m", "e", "acme"].iter().map(|text| (*text).to_owned()).collect();
    let request = parse_arguments(&plain)?;
    assert_eq!((request.kind, request.user_id.as_str()), (CommandKind::Decoy, ""));
    assert!(is_command(&plain));
    let mut elsewhere = command(&rig, &[]);
    elsewhere.pop();
    elsewhere.push("initech".to_owned());
    let unknown = ran(&elsewhere, &deps()).await?;
    assert!(unknown.err.contains("not in the enrolment settings"));
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_held_audit_lock_refuses_before_the_list_so_nothing_can_be_written_unserialised() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    let first = ran(&command(&rig, &[]), &deps()).await?;
    assert_eq!(first.code, 0);
    fs::remove_file(rig.dir.path().join("world.json"))?;
    let held = File::open(cli_log(&rig))?;
    held.lock()?;
    let parts = Deps {
        lock_attempts: TEST_LOCK_ATTEMPTS,
        lock_pause: Duration::ZERO,
        ..deps()
    };
    let busy = ran(&command(&rig, &[]), &parts).await?;
    assert_eq!((busy.code, busy.out.as_str()), (1, ""));
    assert!(busy.err.contains("cli audit log busy"));
    assert_eq!(calls(&rig)?, vec![format!("GET /v2/users/{DECOY}")]);
    Ok(())
}


fn parallel_run(arguments: Vec<String>) -> Result<u8, Box<dyn Error + Send + Sync>> {
    let runtime = Builder::new_current_thread().enable_all().build()?;
    let mut out: Vec<u8> = Vec::new();
    let mut err: Vec<u8> = Vec::new();
    let code = runtime.block_on(run_command(&arguments, &deps(), (&mut out, &mut err)))?;
    if code == 0 {
        Ok(code)
    } else {
        Err(String::from_utf8_lossy(&err).into_owned().into())
    }
}


#[tokio::test(flavor = "multi_thread")]
async fn parallel_runs_leave_exactly_one_ready_passkey() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    let arguments = command(&rig, &[]);
    let codes: Vec<Result<u8, Box<dyn Error + Send + Sync>>> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..PARALLEL_RUNS).map(|_run| scope.spawn(|| parallel_run(arguments.clone()))).collect();
        handles
            .into_iter()
            .map(|handle| handle.join().unwrap_or_else(|_panic| Err("a run panicked".into())))
            .collect()
    });
    for code in codes {
        assert_eq!(code.map_err(|error| error.to_string())?, 0);
    }
    assert_eq!(ready_count(&rig)?, 1);
    assert_eq!(writes(&rig)?, TWO);
    let mut found = reasons(&rig)?;
    found.sort();
    assert_eq!(found, vec![REASON_PRESENT, REASON_PRESENT, REASON_REGISTERED]);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_failing_key_random_source_or_audit_is_named_and_a_failure_keeps_its_own_error() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    let no_key = ran(
        &command(&rig, &[]),
        &Deps {
            generate_key: failing_point,
            ..deps()
        },
    )
    .await?;
    assert!(no_key.err.contains("cannot generate the decoy key"));
    let bad_key = ran(
        &command(&rig, &[]),
        &Deps {
            generate_key: bad_point,
            ..deps()
        },
    )
    .await?;
    assert!(bad_key.err.contains("cannot generate the decoy key"));
    let no_random = ran(
        &command(&rig, &[]),
        &Deps {
            fill: fill_failing,
            ..deps()
        },
    )
    .await?;
    assert!(no_random.err.contains("cannot draw random bytes"));
    assert_eq!(ready_count(&rig)?, 0);
    assert_eq!(reasons(&rig)?, vec![REASON_FAILED, REASON_FAILED, REASON_FAILED]);
    let unaudited = ran(
        &command(&rig, &[]),
        &Deps {
            append: append_failing,
            ..deps()
        },
    )
    .await?;
    assert_eq!(unaudited.code, 1);
    assert!(unaudited.err.contains("the CLI audit log"));
    assert_eq!(ready_count(&rig)?, 1);
    set_mode(
        &rig,
        &Mode {
            list_status: Some(STATUS_FORBIDDEN),
            ..Mode::default()
        },
    )?;
    let failed = ran(
        &command(&rig, &[]),
        &Deps {
            append: append_failing,
            ..deps()
        },
    )
    .await?;
    assert!(failed.err.contains("the identity provider is unavailable"));
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn no_challenge_credential_id_or_key_reaches_stderr_the_audit_or_the_log() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    let (dispatch, buffer) = capture();
    let _guard = tracing::dispatcher::set_default(&dispatch);
    let result = ran(&command(&rig, &[]), &deps()).await?;
    assert_eq!(result.code, 0);
    let failing = ran(
        &command(&rig, &[]),
        &Deps {
            append: append_failing,
            ..deps()
        },
    )
    .await?;
    assert_eq!(failing.code, 1);
    set_mode(
        &rig,
        &Mode {
            verify_status: Some(STATUS_SERVER),
            ..Mode::default()
        },
    )?;
    fs::remove_file(rig.dir.path().join("world.json"))?;
    let unknown = ran(&command(&rig, &[]), &deps()).await?;
    assert_eq!(unknown.code, 1);
    let challenge = challenge_for(&(FIRST_PASSKEY + 1).to_string());
    let point = fixed_point()?;
    let credential_id = [FILL_BYTE; DECOY_CREDENTIAL_BYTES];
    let x_bytes = point.get(1..=DECOY_CREDENTIAL_BYTES).ok_or("x")?;
    let y_bytes = point.get(1 + DECOY_CREDENTIAL_BYTES..).ok_or("y")?;
    let needles = [
        challenge,
        BASE64URL_NOPAD.encode(&credential_id),
        hex_of(&credential_id),
        bare_debug(&credential_id),
        BASE64URL_NOPAD.encode(x_bytes),
        hex_of(x_bytes),
        bare_debug(x_bytes),
        BASE64URL_NOPAD.encode(y_bytes),
        hex_of(y_bytes),
        bare_debug(y_bytes),
        BASE64URL_NOPAD.encode(&point),
        hex_of(&point),
        format!("{point:?}"),
    ];
    let haystack = format!(
        "{}\n{}\n{}\n{}\n{}",
        logged(&buffer),
        result.err,
        unknown.err,
        failing.err,
        fs::read_to_string(cli_log(&rig))?
    );
    assert!(haystack.contains("decoy done"));
    for needle in needles {
        assert!(!haystack.contains(&needle), "{needle}");
    }
    Ok(())
}


fn bare_debug(bytes: &[u8]) -> String {
    format!("{bytes:?}").trim_matches(['[', ']']).to_owned()
}


#[test]
fn the_attestation_object_is_the_golden_bytes_with_byte_string_fields() -> Result<(), Box<dyn Error>> {
    let credential_id = [FILL_BYTE; DECOY_CREDENTIAL_BYTES];
    let point = fixed_point()?;
    let attestation = attestation_object(auth_data(RP_ID, &credential_id, &point)?)?;
    assert_eq!(hex_of(&attestation), GOLDEN.concat());
    assert_eq!(cose_key(&point)?.len(), COSE_BYTES);
    Ok(())
}


#[test]
fn the_built_credential_passes_the_crates_own_registration_checks() -> Result<(), Box<dyn Error>> {
    let credential_id = [FILL_BYTE; DECOY_CREDENTIAL_BYTES];
    let point = fixed_point()?;
    let credential = build_credential((RP_ID, RP_ORIGIN), CHALLENGE_TEXT, (&credential_id, &point))?;
    check_credential(&credential, CHALLENGE_TEXT, (RP_ID, RP_ORIGIN))?;
    assert!(check_credential(&credential, "another", (RP_ID, RP_ORIGIN)).is_err());
    assert!(check_credential(&credential, CHALLENGE_TEXT, ("other.example.test", RP_ORIGIN)).is_err());
    let data: Value = serde_json::from_slice(&BASE64URL_NOPAD.decode(credential.response.client_data_json.as_bytes())?)?;
    assert_eq!(
        data,
        json!({"type": "webauthn.create", "challenge": CHALLENGE_TEXT, "origin": RP_ORIGIN, "crossOrigin": false})
    );
    assert_eq!(
        (credential.id.as_str(), credential.raw_id.as_str()),
        (credential.raw_id.as_str(), credential.id.as_str())
    );
    assert!(build_credential((RP_ID, "data:text/plain,x"), CHALLENGE_TEXT, (&credential_id, &point)).is_err());
    let flags = auth_data(RP_ID, &credential_id, &point)?;
    assert_eq!(flags.get(FLAGS_INDEX), Some(&FLAGS_BYTE));
    Ok(())
}


#[test]
fn a_point_of_another_shape_has_no_coordinates_and_no_key() -> Result<(), Box<dyn Error>> {
    let point = fixed_point()?;
    assert_eq!(
        coordinates(&point).map(|(x_bytes, y_bytes)| (x_bytes.len(), y_bytes.len())),
        Some((DECOY_CREDENTIAL_BYTES, DECOY_CREDENTIAL_BYTES))
    );
    let bad = bad_point()?;
    assert!(coordinates(&bad).is_none());
    assert!(matches!(cose_key(&bad), Err(CliError::Key)));
    let credential_id = [u8::MIN; DECOY_CREDENTIAL_BYTES];
    assert!(matches!(auth_data(RP_ID, &credential_id, &bad), Err(CliError::Key)));
    assert!(matches!(
        build_credential((RP_ID, RP_ORIGIN), CHALLENGE_TEXT, (&credential_id, &bad)),
        Err(CliError::Key)
    ));
    Ok(())
}


#[test]
fn the_production_key_is_a_fresh_uncompressed_point() -> Result<(), Box<dyn Error>> {
    let first = generate_point()?;
    let second = generate_point()?;
    assert_eq!(first.first(), Some(&POINT_TAG));
    assert_ne!(first, second);
    assert!(coordinates(&first).is_some());
    Ok(())
}


#[test]
fn a_list_is_counted_before_it_is_read_and_only_the_exact_passkey_type_counts() -> Result<(), Box<dyn Error>> {
    assert_eq!(parse_presence(b"{\"details\":{}}"), Some(Presence::Absent));
    assert_eq!(parse_presence(b"[]"), None);
    assert_eq!(parse_presence(&[u8::MAX]), None);
    let types = |count: usize, last: &str| {
        let mut list: Vec<Value> = std::iter::repeat_n(json!(1), count - 1).collect();
        list.push(json!(last));
        json!({"details": {}, "authMethodTypes": list}).to_string()
    };
    assert_eq!(parse_presence(types(LIST_ENTRIES_MAX, PASSKEY_TYPE).as_bytes()), Some(Presence::Passkey));
    assert_eq!(parse_presence(types(OVER_BOUND, PASSKEY_TYPE).as_bytes()), Some(Presence::Over));
    assert_eq!(parse_presence(types(1, PASSWORD_TYPE).as_bytes()), Some(Presence::Absent));
    assert_eq!(
        parse_presence(types(1, "AUTHENTICATION_METHOD_TYPE_PASSKEYS").as_bytes()),
        Some(Presence::Absent)
    );
    assert_eq!(PASSKEY_METHOD_RAW, format!("\"{PASSKEY_TYPE}\""));
    Ok(())
}
