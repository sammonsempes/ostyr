use crate::live::recording_audit;
use crate::serve::{applied_marked, env_with, send, send_with, start_with, stop};
use crate::settings::shipped_in;
use crate::support::{
    answer, capture, count_of, drain, fill_failing, fill_pattern, healthy_for, hex_of, logged, new_script, pg_file, row_under, signed_row, store_key,
    write_secret, Script, ENROL_PAT, ENROL_USER, FAR_EXPIRES, GENERATION, KEY_BYTES, KEY_FILL, OTHER_KEY_FILL,
};
use crate::types::{Built, Log, Seen};
use crate::zitadel::locked;
use core_api::types::{TokenFn, ZitadelHttpFn};
use core_api::zitadel_login::CallLimits;
use core_audit::model::{NewEntry, Outcome};
use core_config::reload::{current_config, reload, ReloadOutcome};
use core_pg::settings::open_settings;
use openidconnect::http::{Request, Response, StatusCode};
use openidconnect::HttpResponse;
use passkey_enrol::code::digest_of;
use passkey_enrol::error::{EnrolError, ServeError, ZitadelFault};
use passkey_enrol::limits::{CODE_CHARS, ENROL_DB_PERMITS, ENROL_PENDING_PER_TENANT, ENROL_STARTS_PER_SOURCE};
use passkey_enrol::registry::{admit_claim, new_admission, pending, Registry};
use passkey_enrol::seal::{ClaimedRow, REASON_EXPIRED, REASON_NOT_OURS, REASON_UNSIGNED};
use passkey_enrol::selfcheck::{Reason, Verdict, VERDICT_MAX_AGE_MICROS};
use passkey_enrol::serve::{pg_context, Runtime, START_PATH, UNAVAILABLE_BODY};
use passkey_enrol::settings::{load_enrol_settings, open_enrol_engine, EnrolSettings};
use passkey_enrol::start::{
    audit_refused, new_ceremony_id, organisation_of, parse_start, plain, refusal_response, refused_after_claim, refused_claim, run_start, AuditNote,
    Refused, StartRefusal, NOT_USABLE_BODY, REASON_OPTIONS, REASON_UNAVAILABLE, REASON_USER, REJECTED_LOG,
};
use passkey_enrol::store::{Claim, CLAIM_SQL, UNREADABLE_USER};
use pg_fake::certs::{loopback, make_pki};
use pg_fake::fake::{self, Fake, Mode};
use rcgen::SanType;
use secrecy::SecretSlice;
use serde_json::{json, Value};
use std::error::Error;
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpListener};
use std::path::Path;
use std::sync::mpsc::Receiver;
use std::sync::Arc;
use std::time::Instant;
use tempfile::{tempdir, TempDir};


const ORG_ACME: &str = "280000000000000001";


const ORG_OTHER: &str = "280000000000000099";


const USER_OK: &str = "300000000000000001";


const USER_OTHER_ORG: &str = "300000000000000002";


const USER_INACTIVE: &str = "300000000000000003";


const USER_GET_FAILS: &str = "300000000000000004";


const USER_REGISTER_REFUSED: &str = "300000000000000005";


const USER_BAD_OPTIONS: &str = "300000000000000006";


const USER_REGISTER_DOWN: &str = "300000000000000007";


const USER_GLOBEX: &str = "300000000000000008";


const ORG_GLOBEX: &str = "280000000000000002";


const PASSKEY_ID: &str = "300000000000000099";


const CHALLENGE: &str = "39pcNAcE9ys3D7tYcyd4doGKRuUDBNOEKIoWSYCROVQ";


const RP_ID: &str = "ostyr.example.test";


const RP_ORIGIN: &str = "https://ostyr.example.test";


const CEREMONY_ID_CHARS: usize = 43;


const MARKER_CODE: &str = "Zm9yLXRlc3Qtb25seS1ub3QtYS1yZWFsLWNvZGUtMDA";


const OTHER_SOURCES: usize = 4;


const TWO: usize = 2;


const TWO_U16: u16 = 2;


const DOC_PREFIX: u16 = 0x2001;


const DOC_NET: u16 = 0xdb8;


const USER_PATH_PARTS: usize = 4;


const PASSKEY_PATH_PARTS: usize = 5;


const USER_PART: usize = 3;


const BASE: u32 = 0x0a00_0000;


const STATUS_OK: u16 = 200;


const STATUS_BAD: u16 = 400;


const STATUS_UNAVAILABLE: u16 = 503;


const STATUS_INTERNAL: u16 = 500;


const MARKER_PEER_SOURCES: usize = 5;


const LONG_USER: usize = 33;


fn ip(last: usize) -> IpAddr {
    IpAddr::V4(Ipv4Addr::from(u32::try_from(last).map_or(BASE, |offset| BASE + offset)))
}


fn json_reply(status: StatusCode, body: &Value) -> Result<HttpResponse, io::Error> {
    let mut response = Response::new(body.to_string().into_bytes());
    *response.status_mut() = status;
    Ok(response)
}


fn user_reply(user: &str, organisation: &str, state: &str) -> Result<HttpResponse, io::Error> {
    json_reply(
        StatusCode::OK,
        &json!({"user": {"userId": user, "state": state, "details": {"resourceOwner": organisation}, "human": {}}}),
    )
}


fn registration(rp_id: &str) -> Value {
    json!({
        "details": {"resourceOwner": ORG_ACME},
        "passkeyId": PASSKEY_ID,
        "publicKeyCredentialCreationOptions": {"publicKey": {
            "attestation": "none",
            "challenge": CHALLENGE,
            "rp": {"id": rp_id, "name": "ZITADEL"},
            "user": {"displayName": "T alice", "id": "NDAyMTEyNzQ0NDkwMjcwNzIz", "name": "alice"},
        }},
    })
}


pub const FAR_EXPIRY: &str = "2099-01-01T00:00:00Z";


fn healthy_entry(kind: &str) -> Value {
    json!({"result": [{"id": ENROL_PAT, "userId": ENROL_USER, "expirationDate": FAR_EXPIRY}], "kind": kind})
}


/// The three self-check calls answered as a healthy enrolment machine user: its one recorded token, no key, no secret.
pub fn healthy_self_check(method: &str, path: &str) -> Option<Result<HttpResponse, io::Error>> {
    match (method, path) {
        ("POST", "/v2/users/pats/search") => Some(json_reply(StatusCode::OK, &healthy_entry("pats"))),
        ("POST", "/v2/users/keys/search") => Some(json_reply(StatusCode::OK, &json!({}))),
        ("GET", user) if user.ends_with(ENROL_USER) => Some(json_reply(
            StatusCode::OK,
            &json!({"user": {"userId": ENROL_USER, "machine": {"name": "enrol-client"}}}),
        )),
        _ => None,
    }
}


/// A stateless Zitadel stand-in: the user id in the path picks the answer.
pub fn stand_in(request: Request<Vec<u8>>, limits: CallLimits) -> Result<HttpResponse, io::Error> {
    match healthy_self_check(request.method().as_str(), request.uri().path()) {
        Some(answer) => answer,
        None => per_user_stand_in(request, limits),
    }
}


pub fn per_user_stand_in(request: Request<Vec<u8>>, _limits: CallLimits) -> Result<HttpResponse, io::Error> {
    let path = request.uri().path().to_owned();
    let parts: Vec<&str> = path.split('/').collect();
    let user = parts.get(USER_PART).copied().unwrap_or("");
    match (request.method().as_str(), parts.len(), user) {
        ("GET", USER_PATH_PARTS, USER_OTHER_ORG) => user_reply(user, ORG_OTHER, "USER_STATE_ACTIVE"),
        ("GET", USER_PATH_PARTS, USER_GLOBEX) => user_reply(user, ORG_GLOBEX, "USER_STATE_ACTIVE"),
        ("GET", USER_PATH_PARTS, USER_INACTIVE) => user_reply(user, ORG_ACME, "USER_STATE_INACTIVE"),
        ("GET", USER_PATH_PARTS, USER_GET_FAILS) => json_reply(StatusCode::INTERNAL_SERVER_ERROR, &json!({})),
        ("GET", USER_PATH_PARTS, _) => user_reply(user, ORG_ACME, "USER_STATE_ACTIVE"),
        ("POST", PASSKEY_PATH_PARTS, USER_REGISTER_REFUSED) => json_reply(StatusCode::NOT_FOUND, &json!({})),
        ("POST", PASSKEY_PATH_PARTS, USER_REGISTER_DOWN) => json_reply(StatusCode::SERVICE_UNAVAILABLE, &json!({})),
        ("POST", PASSKEY_PATH_PARTS, USER_BAD_OPTIONS) => json_reply(StatusCode::OK, &registration("evil.example.test")),
        ("POST", PASSKEY_PATH_PARTS, _) => json_reply(StatusCode::OK, &registration(RP_ID)),
        _ => json_reply(StatusCode::NOT_FOUND, &json!({})),
    }
}


pub fn stand_in_builder(_settings: &EnrolSettings) -> Result<ZitadelHttpFn, ServeError> {
    Ok(Box::new(stand_in))
}


fn logging_stand_in(log: &Log) -> ZitadelHttpFn {
    let seen = Arc::clone(log);
    Box::new(move |request: Request<Vec<u8>>, limits| {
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
        stand_in(request, limits)
    })
}


pub struct Kit {
    pub runtime: Arc<Runtime>,
    pub script: Arc<Script>,
    pub fake: Fake,
    pub log: Log,
    pub dir: TempDir,
    pub _entries: Vec<Receiver<NewEntry>>,
}


pub async fn kit_with(tweak: fn(&mut EnrolSettings)) -> Result<Kit, Box<dyn Error>> {
    let script = new_script();
    let handler_script = Arc::clone(&script);
    let pki = make_pki(SanType::IpAddress(loopback()))?;
    let fake = fake::start(Mode::Tls(pki.server), "p", Arc::new(move |sql| answer(&handler_script, sql))).await?;
    let dir = tempdir()?;
    let pg = pg_file(dir.path(), fake.port, &pki.ca_pem)?;
    let log: Log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let (runtime, entries) = runtime_on(dir.path(), &pg, tweak, &log)?;
    Ok(Kit {
        runtime,
        script,
        fake,
        log,
        dir,
        _entries: entries,
    })
}


pub fn runtime_on(dir: &Path, pg: &Path, tweak: fn(&mut EnrolSettings), log: &Log) -> Result<Built, Box<dyn Error>> {
    let enrol_file = dir.join("enrol.yaml");
    fs::write(
        &enrol_file,
        shipped_in(dir)?.replace("/etc/ostyr-passkey-enrol/pg.yaml", &pg.display().to_string()),
    )?;
    let mut baseline = load_enrol_settings(&enrol_file)?;
    tweak(&mut baseline);
    let (enrol_audit, enrol_entries) = recording_audit(dir, "enrol-audit")?;
    let (pg_audit, pg_entries) = recording_audit(dir, "pg-audit")?;
    let selfcheck = healthy_for(&baseline);
    let runtime = Arc::new(Runtime {
        enrol: Arc::new(open_enrol_engine(enrol_file, baseline, enrol_audit)?),
        pg: Arc::new(open_settings(pg.to_path_buf(), pg_audit, pg_context(pg))?),
        http: logging_stand_in(log),
        registry: Registry::default(),
        admission: new_admission(ENROL_DB_PERMITS),
        finish: passkey_enrol::registry::new_finish_admission(passkey_enrol::limits::ENROL_FINISH_MAX),
        selfcheck,
    });
    Ok((runtime, vec![enrol_entries, pg_entries]))
}


async fn kit() -> Result<Kit, Box<dyn Error>> {
    kit_with(|_settings| {}).await
}


fn claim_in(kit: &Kit, tenant: &str, user: &str) -> Result<(), Box<dyn Error>> {
    *locked(&kit.script.claim_row) = signed_row(tenant, user, &code())?;
    Ok(())
}


fn claim_for(kit: &Kit, user: &str) -> Result<(), Box<dyn Error>> {
    claim_in(kit, "acme", user)
}


fn live_key() -> Arc<SecretSlice<u8>> {
    Arc::new(store_key(KEY_FILL))
}


fn body_of(tenant: &str, code: &str) -> String {
    json!({"tenant": tenant, "code": code}).to_string()
}


fn code() -> String {
    "a".repeat(CODE_CHARS)
}


async fn start_as(kit: &Kit, source: IpAddr, body: &str) -> Result<Value, Refused> {
    run_start(&kit.runtime, source, body.as_bytes(), fill_pattern, &live_key).await
}


fn claims_sent(kit: &mut Kit) -> usize {
    count_of(&drain(&mut kit.fake.statements), CLAIM_SQL)
}


fn calls_made(kit: &Kit) -> usize {
    locked(&kit.log).len()
}


#[test]
fn a_start_body_is_two_strings_and_nothing_else() -> Result<(), Box<dyn Error>> {
    let (scope, parsed) = parse_start(body_of("acme", &code()).as_bytes()).map_err(|refusal| format!("{refusal:?}"))?;
    assert_eq!(passkey_enrol::start::parse_start(b"{}").err(), Some(StartRefusal::NotUsable));
    assert_eq!(parsed, code());
    assert_eq!(core_pg::scope::tenant_of(&scope), "acme");
    let refused = [
        String::new(),
        "[]".to_owned(),
        "{\"tenant\":\"acme\"}".to_owned(),
        format!("{{\"tenant\":\"acme\",\"code\":\"{}\",\"extra\":1}}", code()),
        format!("{{\"tenant\":\"acme\",\"tenant\":\"acme\",\"code\":\"{}\"}}", code()),
        format!("{{\"tenant\":1,\"code\":\"{}\"}}", code()),
        body_of("-x", &code()),
        body_of("acme", &"a".repeat(CODE_CHARS - 1)),
        body_of("acme", &format!("{}=", "a".repeat(CODE_CHARS - 1))),
        body_of("acme", ""),
    ];
    for body in refused {
        assert_eq!(parse_start(body.as_bytes()).err(), Some(StartRefusal::NotUsable), "{body}");
    }
    Ok(())
}


#[test]
fn a_ceremony_id_is_32_random_bytes_in_base64url_and_a_failing_source_is_an_error() -> Result<(), Box<dyn Error>> {
    let id = new_ceremony_id(fill_pattern)?;
    assert_eq!(id.len(), CEREMONY_ID_CHARS);
    assert_eq!(
        id,
        data_encoding::BASE64URL_NOPAD.encode(&[crate::support::FILL_BYTE; passkey_enrol::limits::CEREMONY_ID_BYTES])
    );
    assert!(new_ceremony_id(fill_failing).is_err());
    Ok(())
}


#[test]
fn a_zitadel_refusal_after_the_claim_is_audited_with_its_reason_and_never_the_code() -> Result<(), Box<dyn Error>> {
    let claim = Claim {
        tenant: "acme".to_owned(),
        user_id: USER_OK.to_owned(),
        digest: secrecy::SecretBox::new(Box::new([0; passkey_enrol::limits::DIGEST_BYTES])),
        generation: GENERATION,
    };
    let expected = [
        (ZitadelFault::NotUsable, StartRefusal::NotUsable, REASON_USER),
        (ZitadelFault::Unavailable, StartRefusal::Unavailable, REASON_UNAVAILABLE),
        (ZitadelFault::Options, StartRefusal::Unavailable, REASON_OPTIONS),
    ];
    for (fault, refusal, reason) in expected {
        let refused = refused_after_claim(fault, "acme", &claim);
        assert_eq!(refused.refusal, refusal);
        assert_eq!(
            refused.audited,
            Some(AuditNote {
                tenant: "acme".to_owned(),
                user_id: USER_OK.to_owned(),
                reason
            })
        );
    }
    assert_eq!(plain(StartRefusal::NotUsable).audited, None);
    Ok(())
}


#[test]
fn the_two_refusals_have_fixed_bodies_and_statuses() -> Result<(), Box<dyn Error>> {
    let bad = refusal_response(StartRefusal::NotUsable);
    let down = refusal_response(StartRefusal::Unavailable);
    assert_eq!(bad.status(), StatusCode::BAD_REQUEST);
    assert_eq!(down.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        bad.headers().get("content-type").map(|value| value.as_bytes()),
        Some(b"application/json".as_slice())
    );
    assert!(NOT_USABLE_BODY.contains("enrolment_not_usable"));
    assert!(UNAVAILABLE_BODY.contains("enrolment_unavailable"));
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_valid_start_claims_registers_and_keeps_the_ceremony_under_its_snapshot() -> Result<(), Box<dyn Error>> {
    let mut kit = kit().await?;
    claim_for(&kit, USER_OK)?;
    let reply = start_as(&kit, ip(1), &body_of("acme", &code()))
        .await
        .map_err(|refused| format!("{refused:?}"))?;
    let ceremony_id = reply.pointer("/ceremony_id").and_then(Value::as_str).ok_or("no ceremony id")?.to_owned();
    assert_eq!(ceremony_id.len(), CEREMONY_ID_CHARS);
    assert_eq!(reply.pointer("/options/rp/id"), Some(&json!(RP_ID)));
    assert_eq!(reply.pointer("/options/rp/name"), Some(&json!("Ostyr")));
    assert_eq!(reply.pointer("/options/challenge"), Some(&json!(CHALLENGE)));
    assert_eq!(
        reply.pointer("/options/authenticatorSelection/userVerification"),
        Some(&json!("required"))
    );
    assert_eq!(claims_sent(&mut kit), 1);
    let calls = locked(&kit.log);
    let seen: Vec<(String, String)> = calls.iter().map(|call| (call.method.clone(), call.uri.clone())).collect();
    assert_eq!(
        seen,
        vec![
            ("GET".to_owned(), format!("https://zitadel.example.test/v2/users/{USER_OK}")),
            ("POST".to_owned(), format!("https://zitadel.example.test/v2/users/{USER_OK}/passkeys")),
        ]
    );
    assert!(calls.iter().all(|call| call.authorization.as_deref() == Some("Bearer enrol-token")));
    drop(calls);
    let state = locked(&kit.runtime.registry.state);
    let entry = state.entries.first().ok_or("no entry")?;
    let kept = entry.ceremony.as_ref().ok_or("no ceremony kept")?;
    assert_eq!(state.entries.len(), 1);
    assert_eq!(entry.tenant, "acme");
    assert_eq!(kept.ceremony_id, ceremony_id);
    assert_eq!(kept.claim.user_id, USER_OK);
    assert_eq!(kept.passkey_id, PASSKEY_ID);
    assert_eq!(kept.challenge, CHALLENGE);
    assert_eq!(kept.rp_id, current_config(&kit.runtime.enrol).rp_id);
    assert_eq!(kept.rp_origin, RP_ORIGIN);
    assert_eq!(kept.organisation_id, ORG_ACME);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_request_refused_before_the_claim_sends_no_statement_and_no_zitadel_call() -> Result<(), Box<dyn Error>> {
    let mut kit = kit().await?;
    claim_for(&kit, USER_OK)?;
    let refused = [
        String::new(),
        "{\"tenant\":\"acme\"}".to_owned(),
        body_of("acme", "short"),
        body_of("-acme", &code()),
        body_of("unlisted", &code()),
    ];
    for body in refused {
        assert_eq!(start_as(&kit, ip(1), &body).await.err(), Some(plain(StartRefusal::NotUsable)), "{body}");
    }
    assert_eq!(claims_sent(&mut kit), 0);
    assert_eq!(calls_made(&kit), 0);
    assert_eq!(pending(&kit.runtime.registry, Instant::now()), 0);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_random_source_that_fails_refuses_before_any_statement() -> Result<(), Box<dyn Error>> {
    let mut kit = kit().await?;
    claim_for(&kit, USER_OK)?;
    let refused = run_start(&kit.runtime, ip(1), body_of("acme", &code()).as_bytes(), fill_failing, &live_key).await;
    assert_eq!(refused.err(), Some(plain(StartRefusal::Unavailable)));
    assert_eq!(claims_sent(&mut kit), 0);
    assert_eq!(calls_made(&kit), 0);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn an_unknown_or_spent_code_and_a_failing_claim_are_refused_without_a_zitadel_call() -> Result<(), Box<dyn Error>> {
    let mut kit = kit().await?;
    assert_eq!(
        start_as(&kit, ip(1), &body_of("acme", &code())).await.err(),
        Some(plain(StartRefusal::NotUsable))
    );
    locked(&kit.script.failing).push((CLAIM_SQL, "XX000"));
    claim_for(&kit, USER_OK)?;
    assert_eq!(
        start_as(&kit, ip(1), &body_of("acme", &code())).await.err(),
        Some(plain(StartRefusal::Unavailable))
    );
    assert_eq!(claims_sent(&mut kit), TWO);
    assert_eq!(calls_made(&kit), 0);
    assert_eq!(pending(&kit.runtime.registry, Instant::now()), 0);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn each_zitadel_refusal_after_the_claim_names_its_reason_and_releases_the_slot() -> Result<(), Box<dyn Error>> {
    let kit = kit().await?;
    let cases = [
        (USER_OTHER_ORG, StartRefusal::NotUsable, REASON_USER, 1),
        (USER_INACTIVE, StartRefusal::NotUsable, REASON_USER, 1),
        (USER_GET_FAILS, StartRefusal::Unavailable, REASON_UNAVAILABLE, 1),
        (USER_REGISTER_REFUSED, StartRefusal::NotUsable, REASON_USER, TWO),
        (USER_REGISTER_DOWN, StartRefusal::Unavailable, REASON_UNAVAILABLE, TWO),
        (USER_BAD_OPTIONS, StartRefusal::Unavailable, REASON_OPTIONS, TWO),
    ];
    for (user, refusal, reason, calls) in cases {
        claim_for(&kit, user)?;
        locked(&kit.log).clear();
        let refused = start_as(&kit, ip(1), &body_of("acme", &code())).await.err().ok_or("accepted")?;
        assert_eq!(refused.refusal, refusal, "{user}");
        let note = refused.audited.ok_or("no audit note")?;
        assert_eq!(
            (note.reason, note.user_id.as_str(), note.tenant.as_str()),
            (reason, user, "acme"),
            "{user}"
        );
        assert_eq!(calls_made(&kit), calls, "{user}");
        assert_eq!(pending(&kit.runtime.registry, Instant::now()), 0, "{user}");
    }
    claim_for(&kit, USER_OK)?;
    let wrong_tenant = start_as(&kit, ip(1), &body_of("globex", &code())).await.err().ok_or("accepted")?;
    assert_eq!(wrong_tenant.refusal, StartRefusal::NotUsable);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn the_per_source_cap_refuses_the_fifth_start_before_any_statement() -> Result<(), Box<dyn Error>> {
    let mut kit = kit().await?;
    claim_for(&kit, USER_OK)?;
    for _ in 0..ENROL_STARTS_PER_SOURCE {
        assert!(start_as(&kit, ip(1), &body_of("acme", &code())).await.is_ok());
    }
    assert_eq!(claims_sent(&mut kit), ENROL_STARTS_PER_SOURCE);
    let calls = calls_made(&kit);
    assert_eq!(
        start_as(&kit, ip(1), &body_of("acme", &code())).await.err(),
        Some(plain(StartRefusal::Unavailable))
    );
    assert_eq!(claims_sent(&mut kit), 0);
    assert_eq!(calls_made(&kit), calls);
    let v6 = |last: u16| IpAddr::V6(Ipv6Addr::new(DOC_PREFIX, DOC_NET, 0, 1, 0, 0, 0, last));
    for _ in 0..ENROL_STARTS_PER_SOURCE {
        assert!(start_as(&kit, v6(1), &body_of("acme", &code())).await.is_ok());
    }
    assert!(start_as(&kit, v6(TWO_U16), &body_of("acme", &code())).await.is_err());
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn the_per_tenant_cap_refuses_a_new_source_before_any_statement() -> Result<(), Box<dyn Error>> {
    let mut kit = kit().await?;
    claim_for(&kit, USER_OK)?;
    let sources = ENROL_PENDING_PER_TENANT / ENROL_STARTS_PER_SOURCE;
    for source in 1..=sources {
        for _ in 0..ENROL_STARTS_PER_SOURCE {
            assert!(start_as(&kit, ip(source), &body_of("acme", &code())).await.is_ok());
        }
    }
    assert_eq!(claims_sent(&mut kit), ENROL_PENDING_PER_TENANT);
    let refused = start_as(&kit, ip(sources + 1), &body_of("acme", &code())).await;
    assert_eq!(refused.err(), Some(plain(StartRefusal::Unavailable)));
    assert_eq!(claims_sent(&mut kit), 0);
    claim_in(&kit, "globex", USER_GLOBEX)?;
    assert!(start_as(&kit, ip(sources + 1), &body_of("globex", &code())).await.is_ok());
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_busy_source_or_database_refuses_before_the_claim_statement() -> Result<(), Box<dyn Error>> {
    let mut kit = kit().await?;
    claim_for(&kit, USER_OK)?;
    let held = admit_claim(&kit.runtime.admission, ip(1)).map_err(|busy| format!("{busy:?}"))?;
    assert_eq!(
        start_as(&kit, ip(1), &body_of("acme", &code())).await.err(),
        Some(plain(StartRefusal::Unavailable))
    );
    drop(held);
    let slots: Vec<_> = (0..ENROL_DB_PERMITS)
        .filter_map(|i| admit_claim(&kit.runtime.admission, ip(i + OTHER_SOURCES)).ok())
        .collect();
    assert_eq!(slots.len(), ENROL_DB_PERMITS);
    assert_eq!(
        start_as(&kit, ip(1), &body_of("acme", &code())).await.err(),
        Some(plain(StartRefusal::Unavailable))
    );
    assert_eq!(claims_sent(&mut kit), 0);
    drop(slots);
    assert!(start_as(&kit, ip(1), &body_of("acme", &code())).await.is_ok());
    assert_eq!(claims_sent(&mut kit), 1);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_database_that_cannot_be_reached_is_unavailable_and_a_bad_origin_is_unavailable() -> Result<(), Box<dyn Error>> {
    let dir = tempdir()?;
    let held = TcpListener::bind("127.0.0.1:0")?;
    let pki = make_pki(SanType::IpAddress(loopback()))?;
    let pg = pg_file(dir.path(), held.local_addr()?.port(), &pki.ca_pem)?;
    let log: Log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let (runtime, _entries) = runtime_on(dir.path(), &pg, |_settings| {}, &log)?;
    let refused = run_start(&runtime, ip(1), body_of("acme", &code()).as_bytes(), fill_pattern, &live_key).await;
    assert_eq!(refused.err(), Some(plain(StartRefusal::Unavailable)));
    assert_eq!(pending(&runtime.registry, Instant::now()), 0);
    let other = tempdir()?;
    let (broken, _other_entries) = runtime_on(
        other.path(),
        &pg,
        |settings| settings.zitadel_base_url = "http://insecure.example.test".to_owned(),
        &log,
    )?;
    let broken_refused = run_start(&broken, ip(1), body_of("acme", &code()).as_bytes(), fill_pattern, &live_key).await;
    assert_eq!(broken_refused.err(), Some(plain(StartRefusal::Unavailable)));
    drop(held);
    Ok(())
}


#[test]
fn the_organisation_comes_from_the_snapshot_tenant_list_only() -> Result<(), Box<dyn Error>> {
    let dir = tempdir()?;
    let enrol_file = dir.path().join("enrol.yaml");
    fs::write(&enrol_file, shipped_in(dir.path())?)?;
    let settings = Arc::new(load_enrol_settings(&enrol_file)?);
    let snapshot = passkey_enrol::serve::Snapshot {
        settings,
        origin: "https://zitadel.example.test".to_owned(),
        token: token_fn(),
    };
    assert_eq!(organisation_of(&snapshot, "acme"), Some(ORG_ACME.to_owned()));
    assert_eq!(organisation_of(&snapshot, "globex"), Some("280000000000000002".to_owned()));
    assert_eq!(organisation_of(&snapshot, "other"), None);
    Ok(())
}


fn token_fn() -> TokenFn {
    Box::new(|| Ok(secrecy::SecretString::from("t")))
}


#[tokio::test(flavor = "multi_thread")]
async fn a_settings_reload_between_two_starts_leaves_the_first_ceremony_on_its_snapshot() -> Result<(), Box<dyn Error>> {
    let kit = kit().await?;
    claim_for(&kit, USER_OK)?;
    assert!(start_as(&kit, ip(1), &body_of("acme", &code())).await.is_ok());
    let file = kit.dir.path().join("enrol.yaml");
    fs::write(
        &file,
        fs::read_to_string(&file)?.replace("rp_origin: https://ostyr.example.test", "rp_origin: https://ostyr.example.test:8443"),
    )?;
    assert!(matches!(reload(&kit.runtime.enrol), ReloadOutcome::Applied { .. }));
    assert!(start_as(&kit, ip(TWO), &body_of("acme", &code())).await.is_ok());
    let state = locked(&kit.runtime.registry.state);
    let origins: Vec<&str> = state
        .entries
        .iter()
        .filter_map(|entry| entry.ceremony.as_ref())
        .map(|kept| kept.rp_origin.as_str())
        .collect();
    assert_eq!(origins, vec!["https://ostyr.example.test", "https://ostyr.example.test:8443"]);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_reload_during_the_start_leaves_the_ceremony_and_the_registration_on_the_snapshot() -> Result<(), Box<dyn Error>> {
    let kit = kit().await?;
    claim_for(&kit, USER_OK)?;
    let file = kit.dir.path().join("enrol.yaml");
    let original = fs::read_to_string(&file)?;
    let edited = original
        .replace("rp_id: ostyr.example.test", "rp_id: moved.example.test")
        .replace("rp_origin: https://ostyr.example.test", "rp_origin: https://moved.example.test")
        .replace(ORG_ACME, "280000000000000077");
    assert_ne!(edited, original);
    let engine = Arc::clone(&kit.runtime.enrol);
    let log: Log = Arc::clone(&kit.log);
    let reloading: ZitadelHttpFn = Box::new(move |request: Request<Vec<u8>>, limits| {
        locked(&log).push(Seen {
            method: request.method().to_string(),
            uri: request.uri().to_string(),
            authorization: None,
            body: request.body().clone(),
        });
        if request.method().as_str() == "GET" {
            fs::write(&file, &edited)?;
            assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
        }
        stand_in(request, limits)
    });
    let selfcheck = healthy_for(&current_config(&kit.runtime.enrol));
    let runtime = Arc::new(Runtime {
        enrol: Arc::clone(&kit.runtime.enrol),
        pg: Arc::clone(&kit.runtime.pg),
        http: reloading,
        registry: Registry::default(),
        admission: new_admission(ENROL_DB_PERMITS),
        finish: passkey_enrol::registry::new_finish_admission(passkey_enrol::limits::ENROL_FINISH_MAX),
        selfcheck,
    });
    let reply = run_start(&runtime, ip(1), body_of("acme", &code()).as_bytes(), fill_pattern, &live_key)
        .await
        .map_err(|refused| format!("{refused:?}"))?;
    assert_eq!(current_config(&runtime.enrol).rp_id, "moved.example.test");
    assert_eq!(reply.pointer("/options/rp/id"), Some(&json!(RP_ID)));
    let calls = locked(&kit.log);
    let registered = calls.iter().find(|call| call.method == "POST").ok_or("no registration")?;
    let sent: Value = serde_json::from_slice(&registered.body)?;
    assert_eq!(sent.pointer("/domain"), Some(&json!(RP_ID)));
    drop(calls);
    let state = locked(&runtime.registry.state);
    let kept = state
        .entries
        .first()
        .and_then(|entry| entry.ceremony.as_ref())
        .ok_or("no ceremony kept")?;
    assert_eq!(kept.rp_id, RP_ID);
    assert_eq!(kept.rp_origin, RP_ORIGIN);
    assert_eq!(kept.organisation_id, ORG_ACME);
    Ok(())
}


struct Served {
    running: crate::serve::Running,
    fake: Fake,
    script: Arc<Script>,
    dir: TempDir,
}


async fn serve_start() -> Result<Served, Box<dyn Error>> {
    let script = new_script();
    let handler_script = Arc::clone(&script);
    let dir = tempdir()?;
    let environment = env_with(dir.path(), Arc::new(move |sql| answer(&handler_script, sql))).await?;
    let running = start_with(environment.arguments.clone(), stand_in_builder).await?;
    Ok(Served {
        running,
        fake: environment.fake,
        script,
        dir,
    })
}


fn audit_text(served: &Served) -> Result<String, Box<dyn Error>> {
    Ok(fs::read_to_string(served.dir.path().join("audit.log"))?)
}


#[tokio::test(flavor = "multi_thread")]
async fn the_route_answers_a_valid_start_and_refuses_every_probe_with_the_same_bytes() -> Result<(), Box<dyn Error>> {
    let mut served = serve_start().await?;
    let address = served.running.address;
    *locked(&served.script.claim_row) = signed_row("acme", USER_OK, MARKER_CODE)?;
    let started = send(address, "POST", START_PATH, &body_of("acme", MARKER_CODE)).await?;
    assert_eq!(started.status, STATUS_OK);
    assert_eq!(
        started.headers.get("content-type").map(Vec::as_slice),
        Some(["application/json".to_owned()].as_slice())
    );
    let parsed: Value = serde_json::from_str(&started.body)?;
    assert_eq!(parsed.pointer("/options/rp/id"), Some(&json!(RP_ID)));
    assert!(!started.body.contains(MARKER_CODE));
    *locked(&served.script.claim_row) = None;
    let probes = [
        body_of("acme", MARKER_CODE),
        body_of("unlisted", MARKER_CODE),
        "not json".to_owned(),
        "{\"tenant\":\"acme\",\"code\":\"x\",\"more\":1}".to_owned(),
    ];
    for body in probes {
        let reply = send(address, "POST", START_PATH, &body).await?;
        assert_eq!((reply.status, reply.body.as_str()), (STATUS_BAD, NOT_USABLE_BODY), "{body}");
    }
    let statements = drain(&mut served.fake.statements);
    assert_eq!(count_of(&statements, CLAIM_SQL), TWO);
    stop_served(served).await
}


async fn stop_served(served: Served) -> Result<(), Box<dyn Error>> {
    stop(served.running).await
}


#[tokio::test(flavor = "multi_thread")]
async fn the_code_is_read_from_the_body_only_never_from_a_query_string() -> Result<(), Box<dyn Error>> {
    let mut served = serve_start().await?;
    let address = served.running.address;
    *locked(&served.script.claim_row) = signed_row("acme", USER_OK, MARKER_CODE)?;
    let path = format!("{START_PATH}?code={MARKER_CODE}&tenant=acme");
    let queried = send(address, "POST", &path, "{}").await?;
    assert_eq!((queried.status, queried.body.as_str()), (STATUS_BAD, NOT_USABLE_BODY));
    let split = send(address, "POST", &path, "{\"tenant\":\"acme\"}").await?;
    assert_eq!(split.status, STATUS_BAD);
    assert_eq!(count_of(&drain(&mut served.fake.statements), CLAIM_SQL), 0);
    let with_body = send(address, "POST", &path, &body_of("acme", MARKER_CODE)).await?;
    assert_eq!(with_body.status, STATUS_OK);
    assert_eq!(count_of(&drain(&mut served.fake.statements), CLAIM_SQL), 1);
    stop_served(served).await
}


#[tokio::test(flavor = "multi_thread")]
async fn a_forwarding_header_from_an_untrusted_peer_never_changes_the_source() -> Result<(), Box<dyn Error>> {
    let mut served = serve_start().await?;
    let address = served.running.address;
    *locked(&served.script.claim_row) = signed_row("acme", USER_OK, MARKER_CODE)?;
    let mut statuses = Vec::new();
    for source in 0..MARKER_PEER_SOURCES {
        let header = format!(
            "X-Forwarded-For: 203.0.113.{}\r\nForwarded: for=198.51.100.{}\r\n",
            source + 1,
            source + 1
        );
        let reply = send_with(address, ("POST", START_PATH), &header, &body_of("acme", MARKER_CODE)).await?;
        statuses.push(reply.status);
    }
    assert_eq!(statuses, vec![STATUS_OK, STATUS_OK, STATUS_OK, STATUS_OK, STATUS_UNAVAILABLE]);
    assert_eq!(count_of(&drain(&mut served.fake.statements), CLAIM_SQL), ENROL_STARTS_PER_SOURCE);
    let refused = send(address, "POST", START_PATH, &body_of("acme", MARKER_CODE)).await?;
    assert_eq!((refused.status, refused.body.as_str()), (STATUS_UNAVAILABLE, UNAVAILABLE_BODY));
    stop_served(served).await
}


#[tokio::test(flavor = "multi_thread")]
async fn a_refusal_after_the_claim_is_one_audit_record_and_a_refusal_before_it_is_none() -> Result<(), Box<dyn Error>> {
    let served = serve_start().await?;
    let address = served.running.address;
    let before = send(address, "POST", START_PATH, &body_of("acme", MARKER_CODE)).await?;
    assert_eq!(before.status, STATUS_BAD);
    assert!(!audit_text(&served)?.contains("enrol.passkey"));
    *locked(&served.script.claim_row) = signed_row("acme", USER_OTHER_ORG, MARKER_CODE)?;
    let reply = send(address, "POST", START_PATH, &body_of("acme", MARKER_CODE)).await?;
    assert_eq!((reply.status, reply.body.as_str()), (STATUS_BAD, NOT_USABLE_BODY));
    *locked(&served.script.claim_row) = signed_row("acme", USER_GET_FAILS, MARKER_CODE)?;
    let down = send(address, "POST", START_PATH, &body_of("acme", MARKER_CODE)).await?;
    assert_eq!((down.status, down.body.as_str()), (STATUS_UNAVAILABLE, UNAVAILABLE_BODY));
    let text = audit_text(&served)?;
    let records: Vec<&str> = text.lines().filter(|line| line.contains("enrol.passkey")).collect();
    assert_eq!(records.len(), TWO, "{text}");
    let first = records.first().ok_or("no record")?;
    assert!(
        first.contains(USER_OTHER_ORG) && first.contains(REASON_USER) && first.contains("\"acme\"") && first.contains("failure"),
        "{first}"
    );
    let second = records.get(1).ok_or("no second record")?;
    assert!(second.contains(USER_GET_FAILS) && second.contains(REASON_UNAVAILABLE), "{second}");
    assert!(!text.contains(MARKER_CODE));
    stop_served(served).await
}


struct Forged {
    row: ClaimedRow,
    reason: &'static str,
    target: &'static str,
}


fn forged_rows() -> Result<Vec<Forged>, Box<dyn Error>> {
    let good = || row_under(KEY_FILL, ("acme", USER_OK, MARKER_CODE), FAR_EXPIRES);
    let unsigned = ClaimedRow {
        expires: None,
        mac: None,
        ..good()?
    };
    let long_user = ClaimedRow {
        user_id: "9".repeat(LONG_USER),
        expires: None,
        mac: None,
        ..good()?
    };
    let renamed = ClaimedRow {
        user_id: USER_INACTIVE.to_owned(),
        ..good()?
    };
    let elsewhere = row_under(OTHER_KEY_FILL, ("acme", USER_OK, MARKER_CODE), FAR_EXPIRES)?;
    let ended = row_under(KEY_FILL, ("acme", USER_OK, MARKER_CODE), 1)?;
    let rows = [
        (unsigned, REASON_UNSIGNED, USER_OK),
        (long_user, REASON_UNSIGNED, UNREADABLE_USER),
        (renamed, REASON_NOT_OURS, USER_INACTIVE),
        (elsewhere, REASON_NOT_OURS, USER_OK),
        (ended, REASON_EXPIRED, USER_OK),
    ];
    Ok(rows.into_iter().map(|(row, reason, target)| Forged { row, reason, target }).collect())
}


fn without_id(reply: &crate::serve::Reply) -> (u16, Vec<(String, Vec<String>)>, String) {
    let headers = reply
        .headers
        .iter()
        .filter(|(name, _)| !["x-request-id", "date"].contains(&name.as_str()))
        .map(|(name, values)| (name.clone(), values.clone()))
        .collect();
    (reply.status, headers, reply.body.clone())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_row_this_service_did_not_sign_is_answered_like_an_unknown_code_and_audited_as_denied() -> Result<(), Box<dyn Error>> {
    let served = serve_start().await?;
    let address = served.running.address;
    let unknown = send(address, "POST", START_PATH, &body_of("acme", MARKER_CODE)).await?;
    assert_eq!((unknown.status, unknown.body.as_str()), (STATUS_BAD, NOT_USABLE_BODY));
    let mac_text = hex_of(&forged_rows()?.pop().and_then(|forged| forged.row.mac).ok_or("no signature")?);
    for (index, Forged { row, reason, target }) in forged_rows()?.into_iter().enumerate() {
        *locked(&served.script.claim_row) = Some(row);
        let refused = send(address, "POST", START_PATH, &body_of("acme", MARKER_CODE)).await?;
        assert_eq!(without_id(&refused), without_id(&unknown), "{reason}");
        let text = audit_text(&served)?;
        let records: Vec<&str> = text.lines().filter(|line| line.contains("enrol.passkey")).collect();
        assert_eq!(records.len(), index + 1, "{text}");
        let record: Value = serde_json::from_str(records.last().ok_or("no record")?)?;
        let field = |path: &str| record.pointer(path).and_then(Value::as_str).unwrap_or("absent").to_owned();
        assert_eq!(field("/outcome"), "denied");
        assert_eq!(field("/target"), target);
        assert_eq!(field("/parameters/reason"), reason);
        assert_eq!(field("/parameters/tenant"), "acme");
        assert_eq!(
            record.pointer("/parameters").and_then(Value::as_object).map(serde_json::Map::len),
            Some(TWO)
        );
    }
    let text = audit_text(&served)?;
    let digest = hex_of(&digest_of(MARKER_CODE));
    assert!(
        !text.contains(MARKER_CODE) && !text.contains(&digest) && !text.contains(&mac_text),
        "{text}"
    );
    *locked(&served.script.claim_row) = signed_row("acme", USER_OK, MARKER_CODE)?;
    assert_eq!(send(address, "POST", START_PATH, &body_of("acme", MARKER_CODE)).await?.status, STATUS_OK);
    stop_served(served).await
}


#[test]
fn a_refused_row_leaves_one_error_line_with_its_reason_and_nothing_else_of_it() -> Result<(), Box<dyn Error>> {
    let (dispatch, buffer) = capture();
    let _guard = tracing::dispatcher::set_default(&dispatch);
    let refused = refused_claim(
        EnrolError::Rejected {
            reason: REASON_NOT_OURS,
            user_id: USER_OK.to_owned(),
        },
        "acme",
    );
    assert_eq!((refused.refusal, refused.outcome), (StartRefusal::NotUsable, Outcome::Denied));
    let text = logged(&buffer);
    assert_eq!(text.lines().count(), 1, "{text}");
    assert!(
        text.contains("ERROR") && text.contains(REJECTED_LOG) && text.contains(REASON_NOT_OURS),
        "{text}"
    );
    assert!(!text.contains(USER_OK), "{text}");
    let quiet = refused_claim(EnrolError::NotUsable, "acme");
    assert_eq!(quiet, plain(StartRefusal::NotUsable));
    assert_eq!(logged(&buffer).lines().count(), 1);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_service_without_a_key_of_its_own_accepts_no_code() -> Result<(), Box<dyn Error>> {
    let mut kit = kit().await?;
    claim_for(&kit, USER_OK)?;
    let body = body_of("acme", &code());
    let refused = run_start(&kit.runtime, ip(1), body.as_bytes(), fill_pattern, &|| Arc::new(store_key(0))).await;
    assert_eq!(refused.err(), Some(plain(StartRefusal::Unavailable)));
    assert_eq!(claims_sent(&mut kit), 0);
    assert_eq!(calls_made(&kit), 0);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_new_key_file_ends_the_old_codes_and_serves_the_new_ones_without_a_restart() -> Result<(), Box<dyn Error>> {
    let served = serve_start().await?;
    let address = served.running.address;
    let body = body_of("acme", MARKER_CODE);
    let old = || row_under(KEY_FILL, ("acme", USER_OK, MARKER_CODE), FAR_EXPIRES);
    let new = || row_under(OTHER_KEY_FILL, ("acme", USER_OK, MARKER_CODE), FAR_EXPIRES);
    *locked(&served.script.claim_row) = Some(old()?);
    assert_eq!(send(address, "POST", START_PATH, &body).await?.status, STATUS_OK);
    let next = served.dir.path().join("next.key");
    write_secret(&next, &[OTHER_KEY_FILL; KEY_BYTES])?;
    fs::rename(&next, served.dir.path().join("store.key"))?;
    let applied = applied_marked(&served.dir.path().join("audit.log"), "module.yaml", "key_file changed").await?;
    assert_eq!(applied.len(), 1, "{applied:?}");
    *locked(&served.script.claim_row) = Some(old()?);
    let refused = send(address, "POST", START_PATH, &body).await?;
    assert_eq!((refused.status, refused.body.as_str()), (STATUS_BAD, NOT_USABLE_BODY));
    assert!(audit_text(&served)?.contains(REASON_NOT_OURS));
    *locked(&served.script.claim_row) = Some(new()?);
    assert_eq!(send(address, "POST", START_PATH, &body).await?.status, STATUS_OK);
    stop_served(served).await
}


#[tokio::test(flavor = "multi_thread")]
async fn a_failing_audit_log_turns_a_refused_start_into_a_500() -> Result<(), Box<dyn Error>> {
    let served = serve_start().await?;
    let address = served.running.address;
    *locked(&served.script.claim_row) = signed_row("acme", USER_OTHER_ORG, MARKER_CODE)?;
    let state = served.running.listener.state.get().ok_or("no state")?;
    state.audit.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner).poisoned = true;
    let reply = send(address, "POST", START_PATH, &body_of("acme", MARKER_CODE)).await?;
    assert_eq!(reply.status, STATUS_INTERNAL);
    let direct = audit_refused(state, "request", &plain(StartRefusal::NotUsable));
    assert!(direct.is_ok());
    stop_served(served).await
}


fn set_last(kit: &Kit, change: impl FnMut(&mut passkey_enrol::selfcheck::Checked)) {
    locked(&kit.runtime.selfcheck.state).last.iter_mut().for_each(change);
}


fn drop_verdict(kit: &Kit) {
    locked(&kit.runtime.selfcheck.state).last = None;
}


async fn refused_before_any_io(kit: &mut Kit) -> Result<(), Box<dyn Error>> {
    let refused = start_as(kit, ip(1), &body_of("acme", &code())).await;
    assert_eq!(refused.err(), Some(plain(StartRefusal::Unavailable)));
    assert_eq!(claims_sent(kit), 0);
    assert_eq!(calls_made(kit), 0);
    assert_eq!(pending(&kit.runtime.registry, Instant::now()), 0);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_start_is_refused_before_any_claim_without_a_verdict_or_on_a_drift_or_a_stale_one() -> Result<(), Box<dyn Error>> {
    let mut kit = kit().await?;
    claim_for(&kit, USER_OK)?;
    let healthy = locked(&kit.runtime.selfcheck.state).last.clone().ok_or("no verdict")?;
    drop_verdict(&kit);
    refused_before_any_io(&mut kit).await?;
    locked(&kit.runtime.selfcheck.state).last = Some(healthy);
    set_last(&kit, |last| last.verdict = Verdict::Drift(Reason::KeyPresent));
    refused_before_any_io(&mut kit).await?;
    set_last(&kit, |last| last.verdict = Verdict::Healthy);
    set_last(&kit, |last| last.at_micros -= VERDICT_MAX_AGE_MICROS + 1);
    refused_before_any_io(&mut kit).await?;
    set_last(&kit, |last| last.at_micros += VERDICT_MAX_AGE_MICROS + 1);
    assert!(start_as(&kit, ip(1), &body_of("acme", &code())).await.is_ok());
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_verdict_is_not_reused_after_the_recorded_ids_change_and_serves_again_when_they_return() -> Result<(), Box<dyn Error>> {
    let mut kit = kit().await?;
    claim_for(&kit, USER_OK)?;
    let settings = current_config(&kit.runtime.enrol);
    let original = fs::read_to_string(&settings.recorded_ids_file)?;
    fs::write(&settings.recorded_ids_file, original.replace(ENROL_PAT, "400000000000000077"))?;
    refused_before_any_io(&mut kit).await?;
    fs::write(&settings.recorded_ids_file, "enrol_user_id: nope\n")?;
    refused_before_any_io(&mut kit).await?;
    fs::write(&settings.recorded_ids_file, original)?;
    assert!(start_as(&kit, ip(1), &body_of("acme", &code())).await.is_ok());
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn an_unknown_tenant_is_still_the_one_refusal_whatever_the_verdict() -> Result<(), Box<dyn Error>> {
    let kit = kit().await?;
    drop_verdict(&kit);
    let refused = start_as(&kit, ip(1), &body_of("nobody", &code())).await;
    assert_eq!(refused.err(), Some(plain(StartRefusal::NotUsable)));
    Ok(())
}
