use crate::serve::{applied_marked, env_with, send, start_with, stop, HANG_GUARD};
use crate::start::{kit_with, runtime_on, stand_in};
use crate::support::{answer, count_of, drain, new_script, pg_file, signed_row, Script, GENERATION};
use crate::zitadel::locked;
use core_api::types::ZitadelHttpFn;
use core_api::zitadel_login::CallLimits;
use core_config::error::ConfigError;
use data_encoding::BASE64URL_NOPAD;
use openidconnect::http::{Request, Response, StatusCode};
use openidconnect::HttpResponse;
use passkey_enrol::error::ServeError;
use passkey_enrol::finish::{
    answer_response, run_finish, spend_then_verify_with, task_outcome, verify_joined, Answer, ENROLLED_BODY, REASON_CLAIM_LOST, REASON_CREDENTIAL,
    REASON_ENROLLED, REASON_SETTINGS, REASON_SPEND, REASON_ZITADEL_REFUSED, REASON_ZITADEL_UNKNOWN,
};
use passkey_enrol::limits::{DIGEST_BYTES, ENROL_FINISH_MAX};
use passkey_enrol::registry::{attach, confirm, reserve, Ceremony};
use passkey_enrol::serve::{Runtime, Snapshot};
use passkey_enrol::serve::{FINISH_PATH, START_PATH, UNAVAILABLE_BODY};
use passkey_enrol::settings::EnrolSettings;
use passkey_enrol::start::{AuditNote, StartRefusal, NOT_USABLE_BODY};
use passkey_enrol::store::Claim;
use passkey_enrol::store::SPEND_SQL;
use passkey_enrol::zitadel::VerifyOutcome;
use pg_fake::certs::{loopback, make_pki};
use rcgen::SanType;
use serde::Serialize;
use serde_bytes::ByteBuf;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::error::Error;
use std::fs;
use std::io;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::net::{Ipv4Addr, TcpListener};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tempfile::{tempdir, TempDir};
use tokio::io::AsyncReadExt;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpSocket, TcpStream};


const RP_ID: &str = "ostyr.example.test";


const ORIGIN: &str = "https://ostyr.example.test";


const CODE: &str = "Zm9yLXRlc3Qtb25seS1ub3QtYS1yZWFsLWNvZGUtMDA";


const USER_OK: &str = "300000000000000001";


const USER_VERIFY_REFUSED: &str = "300000000000000011";


const USER_VERIFY_DOWN: &str = "300000000000000012";


const HOLD_KIND: char = '4';


const FORBIDDEN_KIND: char = '5';


const PORT_END: usize = 6;


const USER_TAIL: &str = "000000000000";


const SEVEN_RECORDS: usize = 7;


const THREE_RECORDS: usize = 3;


const STATUS_OK: u16 = 200;


const STATUS_BAD: u16 = 400;


const STATUS_INTERNAL: u16 = 500;


const HOLD_SECONDS: u64 = 300;


const STATUS_UNAVAILABLE: u16 = 503;


const FLAGS_ALL: u8 = 0x45;


const SIGN_COUNT_BYTES: usize = 4;


const AAGUID_BYTES: usize = 16;


const ID_BYTE: u8 = 9;


const KEY: [u8; 4] = [1, 2, 3, 4];


const ID_BYTES: usize = 16;


const POLLS: u32 = 6000;


const POLL: Duration = Duration::from_millis(10);


const VERIFY_PATH_PARTS: usize = 6;


const USER_PART: usize = 3;


const TWO: usize = 2;


const SOURCE_BASE: u32 = 0x7f00_0002;


const STRANGER: Ipv4Addr = Ipv4Addr::new(127, 0, 1, 1);


const CHANGED_ORGANISATION: &str = "280000000000000077";


const RELOAD_FROM: &str = "rp_name: Ostyr";


const RELOAD_MARKER: &str = "Marked";


const RELOAD_TO: &str = "rp_name: Marked";


const RELOAD_SETTLED: &str = "rp_name: Settled";


const SETTLED_MARKER: &str = "Settled";


const ACME_ENTRY: &str = "  - tenant: acme\n    organisation_id: \"280000000000000001\"\n";


fn reply(status: StatusCode) -> Result<HttpResponse, io::Error> {
    let mut response = Response::new(b"{}".to_vec());
    *response.status_mut() = status;
    Ok(response)
}


fn beacon_port(user: &str) -> Result<u16, io::Error> {
    user.get(1..PORT_END)
        .and_then(|digits| digits.parse().ok())
        .ok_or_else(|| io::Error::other("no beacon port in the user id"))
}


fn hold_at(user: &str) -> Result<(), io::Error> {
    let mut stream = std::net::TcpStream::connect((Ipv4Addr::LOCALHOST, beacon_port(user)?))?;
    stream.set_read_timeout(Some(HANG_GUARD))?;
    stream.read_exact(&mut [0; 1])
}


fn touch(user: &str) -> Result<(), io::Error> {
    std::net::TcpStream::connect((Ipv4Addr::LOCALHOST, beacon_port(user)?)).map(|_stream| ())
}


pub fn finish_stand_in(request: Request<Vec<u8>>, limits: CallLimits) -> Result<HttpResponse, io::Error> {
    let path = request.uri().path().to_owned();
    let parts: Vec<&str> = path.split('/').collect();
    let user = parts.get(USER_PART).copied().unwrap_or("");
    if request.method().as_str() == "POST" && parts.len() == VERIFY_PATH_PARTS {
        match (user, user.chars().next()) {
            (USER_VERIFY_REFUSED, _) => reply(StatusCode::BAD_REQUEST),
            (USER_VERIFY_DOWN, _) => reply(StatusCode::INTERNAL_SERVER_ERROR),
            (_, Some(HOLD_KIND)) => hold_at(user).and_then(|()| reply(StatusCode::OK)),
            (_, Some(FORBIDDEN_KIND)) => touch(user).and_then(|()| reply(StatusCode::IM_A_TEAPOT)),
            _ => reply(StatusCode::OK),
        }
    } else {
        stand_in(request, limits)
    }
}


pub fn finish_builder(_settings: &EnrolSettings) -> Result<ZitadelHttpFn, ServeError> {
    Ok(Box::new(finish_stand_in))
}


#[derive(Serialize)]
struct Attestation {
    fmt: &'static str,
    #[serde(rename = "attStmt")]
    statement: BTreeMap<String, String>,
    #[serde(rename = "authData")]
    auth_data: ByteBuf,
}


fn auth_data(rp_id: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut bytes = Sha256::digest(rp_id.as_bytes()).to_vec();
    bytes.push(FLAGS_ALL);
    bytes.extend_from_slice(&[0; SIGN_COUNT_BYTES]);
    bytes.extend_from_slice(&[0; AAGUID_BYTES]);
    bytes.extend_from_slice(&u16::try_from(ID_BYTES)?.to_be_bytes());
    bytes.extend_from_slice(&[ID_BYTE; ID_BYTES]);
    bytes.extend_from_slice(&KEY);
    Ok(bytes)
}


pub struct Flaw {
    pub kind: &'static str,
    pub challenge: Option<String>,
    pub origin: &'static str,
    pub cross_origin: bool,
    pub rp_id: &'static str,
}


pub const fn sound() -> Flaw {
    Flaw {
        kind: "webauthn.create",
        challenge: None,
        origin: ORIGIN,
        cross_origin: false,
        rp_id: RP_ID,
    }
}


fn credential(challenge: &str, flaw: &Flaw) -> Result<Value, Box<dyn Error>> {
    let wanted = flaw.challenge.as_deref().unwrap_or(challenge);
    let client = json!({"type": flaw.kind, "challenge": wanted, "origin": flaw.origin, "crossOrigin": flaw.cross_origin}).to_string();
    let attestation = serde_cbor_2::to_vec(&Attestation {
        fmt: "none",
        statement: BTreeMap::new(),
        auth_data: ByteBuf::from(auth_data(flaw.rp_id)?),
    })?;
    let id = BASE64URL_NOPAD.encode(&[ID_BYTE; ID_BYTES]);
    Ok(json!({
        "id": id,
        "rawId": id,
        "type": "public-key",
        "response": {
            "clientDataJSON": BASE64URL_NOPAD.encode(client.as_bytes()),
            "attestationObject": BASE64URL_NOPAD.encode(&attestation),
        },
    }))
}


pub struct Served {
    pub running: crate::serve::Running,
    pub fake: pg_fake::fake::Fake,
    pub script: Arc<Script>,
    pub dir: TempDir,
}


async fn serve() -> Result<Served, Box<dyn Error>> {
    let script = new_script();
    let handler_script = Arc::clone(&script);
    let dir = tempdir()?;
    let environment = env_with(dir.path(), Arc::new(move |sql| answer(&handler_script, sql))).await?;
    let running = start_with(environment.arguments.clone(), finish_builder).await?;
    *locked(&script.claim_row) = signed_row("acme", USER_OK, CODE)?;
    script.spend_row.store(true, Ordering::SeqCst);
    Ok(Served {
        running,
        fake: environment.fake,
        script,
        dir,
    })
}


pub struct Started {
    pub ceremony_id: String,
    pub challenge: String,
}


async fn begin(served: &Served, user: &str) -> Result<Started, Box<dyn Error>> {
    *locked(&served.script.claim_row) = signed_row("acme", user, CODE)?;
    let reply = send(
        served.running.address,
        "POST",
        START_PATH,
        &json!({"tenant": "acme", "code": CODE}).to_string(),
    )
    .await?;
    assert_eq!(reply.status, STATUS_OK, "{}", reply.body);
    let parsed: Value = serde_json::from_str(&reply.body)?;
    Ok(Started {
        ceremony_id: parsed.get("ceremony_id").and_then(Value::as_str).ok_or("no ceremony id")?.to_owned(),
        challenge: parsed
            .pointer("/options/challenge")
            .and_then(Value::as_str)
            .ok_or("no challenge")?
            .to_owned(),
    })
}


fn finish_body(started: &Started, flaw: &Flaw) -> Result<String, Box<dyn Error>> {
    Ok(json!({"ceremony_id": started.ceremony_id, "credential": credential(&started.challenge, flaw)?}).to_string())
}


async fn finish(served: &Served, body: &str) -> Result<(u16, String), Box<dyn Error>> {
    let reply = send(served.running.address, "POST", FINISH_PATH, body).await?;
    Ok((reply.status, reply.body))
}


fn records(served: &Served) -> Result<Vec<String>, Box<dyn Error>> {
    let text = fs::read_to_string(served.dir.path().join("audit.log"))?;
    Ok(text.lines().filter(|line| line.contains("enrol.passkey")).map(str::to_owned).collect())
}


fn spends(served: &mut Served) -> usize {
    count_of(&drain(&mut served.fake.statements), SPEND_SQL)
}


#[tokio::test(flavor = "multi_thread")]
async fn a_finish_enrols_once_and_a_replay_is_refused_with_no_second_record() -> Result<(), Box<dyn Error>> {
    let mut served = serve().await?;
    let started = begin(&served, USER_OK).await?;
    let body = finish_body(&started, &sound())?;
    assert_eq!(finish(&served, &body).await?, (STATUS_OK, ENROLLED_BODY.to_owned()));
    assert_eq!(finish(&served, &body).await?, (STATUS_BAD, NOT_USABLE_BODY.to_owned()));
    let lines = records(&served)?;
    assert_eq!(lines.len(), 1, "{lines:?}");
    let line = lines.first().ok_or("no record")?;
    assert!(
        line.contains(USER_OK) && line.contains(REASON_ENROLLED) && line.contains("success") && line.contains("\"acme\""),
        "{line}"
    );
    assert!(!line.contains(CODE) && !line.contains(&started.ceremony_id), "{line}");
    assert_eq!(spends(&mut served), 1);
    stop(served.running).await
}


#[tokio::test(flavor = "multi_thread")]
async fn every_refused_credential_consumes_the_ceremony_and_spends_nothing() -> Result<(), Box<dyn Error>> {
    let mut served = serve().await?;
    let flaws = [
        Flaw {
            challenge: Some("AAAAAAAAAAAAAAAAAAAAAA".to_owned()),
            ..sound()
        },
        Flaw {
            kind: "webauthn.get",
            ..sound()
        },
        Flaw {
            cross_origin: true,
            ..sound()
        },
        Flaw {
            origin: "https://evil.example.test",
            ..sound()
        },
        Flaw {
            origin: "https://ostyr.example.test/",
            ..sound()
        },
        Flaw {
            rp_id: "evil.example.test",
            ..sound()
        },
    ];
    for flaw in flaws {
        let started = begin(&served, USER_OK).await?;
        let refused = finish(&served, &finish_body(&started, &flaw)?).await?;
        assert_eq!(refused, (STATUS_BAD, NOT_USABLE_BODY.to_owned()), "{}", flaw.kind);
        let again = finish(&served, &finish_body(&started, &sound())?).await?;
        assert_eq!(again, (STATUS_BAD, NOT_USABLE_BODY.to_owned()));
    }
    let started = begin(&served, USER_OK).await?;
    let malformed = json!({"ceremony_id": started.ceremony_id, "credential": {"id": "x"}}).to_string();
    assert_eq!(finish(&served, &malformed).await?.0, STATUS_BAD);
    assert_eq!(finish(&served, &finish_body(&started, &sound())?).await?.0, STATUS_BAD);
    let lines = records(&served)?;
    assert_eq!(lines.len(), SEVEN_RECORDS, "{lines:?}");
    assert!(
        lines.iter().all(|line| line.contains(REASON_CREDENTIAL) && line.contains("failure")),
        "{lines:?}"
    );
    assert_eq!(spends(&mut served), 0);
    stop(served.running).await
}


#[tokio::test(flavor = "multi_thread")]
async fn an_unknown_id_a_bad_body_and_a_query_string_id_take_nothing_and_write_no_record() -> Result<(), Box<dyn Error>> {
    let mut served = serve().await?;
    let started = begin(&served, USER_OK).await?;
    let address = served.running.address;
    let bodies = [
        json!({"ceremony_id": "unknown", "credential": {}}).to_string(),
        json!({"ceremony_id": started.ceremony_id}).to_string(),
        json!({"ceremony_id": started.ceremony_id, "credential": {}, "extra": 1}).to_string(),
        "not json".to_owned(),
        "{}".to_owned(),
    ];
    for body in bodies {
        assert_eq!(finish(&served, &body).await?, (STATUS_BAD, NOT_USABLE_BODY.to_owned()), "{body}");
    }
    let path = format!("{FINISH_PATH}?ceremony_id={}", started.ceremony_id);
    let queried = send(
        address,
        "POST",
        &path,
        &json!({"credential": credential(&started.challenge, &sound())?}).to_string(),
    )
    .await?;
    assert_eq!((queried.status, queried.body.as_str()), (STATUS_BAD, NOT_USABLE_BODY));
    assert!(records(&served)?.is_empty());
    assert_eq!(spends(&mut served), 0);
    assert_eq!(finish(&served, &finish_body(&started, &sound())?).await?.0, STATUS_OK);
    stop(served.running).await
}


#[tokio::test(flavor = "multi_thread")]
async fn a_lost_claim_is_refused_and_nothing_reaches_zitadel() -> Result<(), Box<dyn Error>> {
    let served = serve().await?;
    let watch = beacon()?;
    let started = begin(&served, &user_of(FORBIDDEN_KIND, &watch)).await?;
    served.script.spend_row.store(false, Ordering::SeqCst);
    assert_eq!(
        finish(&served, &finish_body(&started, &sound())?).await?,
        (STATUS_BAD, NOT_USABLE_BODY.to_owned())
    );
    let lines = records(&served)?;
    assert_eq!(lines.len(), 1);
    assert!(
        lines
            .first()
            .is_some_and(|line| line.contains(REASON_CLAIM_LOST) && !line.contains(REASON_ZITADEL_REFUSED)),
        "{lines:?}"
    );
    assert!(!was_reached(&watch));
    stop(served.running).await
}


#[tokio::test(flavor = "multi_thread")]
async fn a_failing_spend_is_unavailable_and_never_reaches_zitadel() -> Result<(), Box<dyn Error>> {
    let served = serve().await?;
    let watch = beacon()?;
    let started = begin(&served, &user_of(FORBIDDEN_KIND, &watch)).await?;
    locked(&served.script.failing).push((SPEND_SQL, "XX000"));
    assert_eq!(
        finish(&served, &finish_body(&started, &sound())?).await?,
        (STATUS_UNAVAILABLE, UNAVAILABLE_BODY.to_owned())
    );
    let lines = records(&served)?;
    assert!(
        lines.first().is_some_and(|line| line.contains(passkey_enrol::finish::REASON_SPEND)),
        "{lines:?}"
    );
    assert!(!was_reached(&watch));
    stop(served.running).await
}


#[tokio::test(flavor = "multi_thread")]
async fn a_zitadel_refusal_after_the_spend_burns_the_code_and_a_failure_is_unknown() -> Result<(), Box<dyn Error>> {
    let mut served = serve().await?;
    let refused = begin(&served, USER_VERIFY_REFUSED).await?;
    assert_eq!(
        finish(&served, &finish_body(&refused, &sound())?).await?,
        (STATUS_BAD, NOT_USABLE_BODY.to_owned())
    );
    let down = begin(&served, USER_VERIFY_DOWN).await?;
    assert_eq!(
        finish(&served, &finish_body(&down, &sound())?).await?,
        (STATUS_UNAVAILABLE, UNAVAILABLE_BODY.to_owned())
    );
    let lines = records(&served)?;
    assert_eq!(lines.len(), TWO, "{lines:?}");
    let first = lines.first().ok_or("no record")?;
    let second = lines.get(1).ok_or("no second record")?;
    assert!(
        first.contains(REASON_ZITADEL_REFUSED) && first.contains(USER_VERIFY_REFUSED) && first.contains("failure"),
        "{first}"
    );
    assert!(second.contains(REASON_ZITADEL_UNKNOWN) && second.contains(USER_VERIFY_DOWN), "{second}");
    assert_eq!(spends(&mut served), TWO);
    stop(served.running).await
}


#[tokio::test(flavor = "multi_thread")]
async fn a_reload_after_the_start_leaves_the_checks_on_the_ceremony_snapshot() -> Result<(), Box<dyn Error>> {
    let served = serve().await?;
    let started = begin(&served, USER_OK).await?;
    reload_enrol(&served, |text| text.replace("ostyr.example.test", "other.example.test")).await?;
    let audit = served.dir.path().join("audit.log");
    let applied = applied_marked(&audit, "enrol.yaml", "other.example.test").await?;
    assert!(!applied.is_empty(), "the reload never named the new origin");
    assert_eq!(
        finish(&served, &finish_body(&started, &sound())?).await?,
        (STATUS_OK, ENROLLED_BODY.to_owned())
    );
    stop(served.running).await
}


pub struct Beacon {
    pub listener: TcpListener,
    pub port: u16,
}


fn beacon() -> Result<Beacon, Box<dyn Error>> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    listener.set_nonblocking(true)?;
    let port = listener.local_addr()?.port();
    Ok(Beacon { listener, port })
}


fn user_of(kind: char, beacon: &Beacon) -> String {
    format!("{kind}{:05}{USER_TAIL}", beacon.port)
}


async fn gather(beacon: &Beacon, wanted: usize) -> Result<Vec<std::net::TcpStream>, Box<dyn Error>> {
    let mut streams = Vec::new();
    for _ in 0..POLLS {
        if streams.len() < wanted {
            match beacon.listener.accept() {
                Ok((stream, _peer)) => streams.push(stream),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => tokio::time::sleep(POLL).await,
                Err(error) => Err(error)?,
            }
        }
    }
    (streams.len() >= wanted)
        .then_some(streams)
        .ok_or_else(|| "the stand-in was never reached".into())
}


fn release(streams: Vec<std::net::TcpStream>) -> Result<(), Box<dyn Error>> {
    streams.into_iter().try_for_each(|mut stream| stream.write_all(&[1]))?;
    Ok(())
}


fn was_reached(beacon: &Beacon) -> bool {
    beacon.listener.accept().is_ok()
}


async fn until(check: impl Fn() -> bool) -> Result<(), Box<dyn Error>> {
    for _ in 0..POLLS {
        if !check() {
            tokio::time::sleep(POLL).await;
        }
    }
    check().then_some(()).ok_or_else(|| "timed out".into())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_client_that_drops_during_the_zitadel_call_still_gets_one_audit_record() -> Result<(), Box<dyn Error>> {
    let served = serve().await?;
    let gate = beacon()?;
    let drop_user = user_of(HOLD_KIND, &gate);
    let started = begin(&served, &drop_user).await?;
    let body = finish_body(&started, &sound())?;
    let mut stream = TcpStream::connect(served.running.address).await?;
    let request = format!(
        "POST {FINISH_PATH} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).await?;
    let held = gather(&gate, 1).await?;
    drop(stream);
    tokio::time::sleep(POLL).await;
    release(held)?;
    until(|| records(&served).is_ok_and(|found| !found.is_empty())).await?;
    let lines = records(&served)?;
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(
        lines
            .first()
            .is_some_and(|line| line.contains(REASON_ENROLLED) && line.contains(&drop_user)),
        "{lines:?}"
    );
    stop(served.running).await
}


async fn post_in_background(address: SocketAddr, body: String) -> tokio::task::JoinHandle<Result<(u16, String), String>> {
    tokio::spawn(async move {
        let reply = send(address, "POST", FINISH_PATH, &body).await.map_err(|error| error.to_string())?;
        Ok((reply.status, reply.body))
    })
}


#[tokio::test(flavor = "multi_thread")]
async fn two_finishes_in_flight_from_one_source_refuse_the_third_before_its_ceremony_is_taken() -> Result<(), Box<dyn Error>> {
    let served = serve().await?;
    let address = served.running.address;
    let gate = beacon()?;
    let held_user = user_of(HOLD_KIND, &gate);
    let first = begin(&served, &held_user).await?;
    let second = begin(&served, &held_user).await?;
    let third = begin(&served, USER_OK).await?;
    let running = [
        post_in_background(address, finish_body(&first, &sound())?).await,
        post_in_background(address, finish_body(&second, &sound())?).await,
    ];
    let held = gather(&gate, TWO).await?;
    let busy = finish(&served, &finish_body(&third, &sound())?).await?;
    assert_eq!(busy, (STATUS_UNAVAILABLE, UNAVAILABLE_BODY.to_owned()));
    release(held)?;
    for handle in running {
        let result = tokio::time::timeout(HANG_GUARD, handle).await??;
        assert_eq!(result, Ok((STATUS_OK, ENROLLED_BODY.to_owned())));
    }
    assert_eq!(
        finish(&served, &finish_body(&third, &sound())?).await?,
        (STATUS_OK, ENROLLED_BODY.to_owned())
    );
    assert_eq!(records(&served)?.len(), THREE_RECORDS);
    stop(served.running).await
}


async fn reload_enrol(served: &Served, change: impl Fn(String) -> String) -> Result<(), Box<dyn Error>> {
    let enrol = served.dir.path().join("enrol.yaml");
    let next = served.dir.path().join("enrol.next");
    let text = change(fs::read_to_string(&enrol)?);
    assert!(text.contains(RELOAD_FROM), "{RELOAD_FROM}");
    fs::write(&next, text.replace(RELOAD_FROM, RELOAD_TO))?;
    fs::rename(&next, &enrol)?;
    let audit = served.dir.path().join("audit.log");
    let applied = applied_marked(&audit, "enrol.yaml", RELOAD_MARKER).await?;
    assert!(!applied.is_empty(), "the reload was never applied");
    fs::write(&next, text.replace(RELOAD_FROM, RELOAD_SETTLED))?;
    fs::rename(&next, &enrol)?;
    let settled = applied_marked(&audit, "enrol.yaml", SETTLED_MARKER).await?;
    assert!(!settled.is_empty(), "the second reload was never applied");
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_reload_that_changes_the_organisation_of_the_tenant_leaves_the_ceremony_finishing() -> Result<(), Box<dyn Error>> {
    let served = serve().await?;
    let started = begin(&served, USER_OK).await?;
    reload_enrol(&served, |text| text.replace("280000000000000001", CHANGED_ORGANISATION)).await?;
    assert_eq!(
        finish(&served, &finish_body(&started, &sound())?).await?,
        (STATUS_OK, ENROLLED_BODY.to_owned())
    );
    let lines = records(&served)?;
    assert!(
        lines
            .first()
            .is_some_and(|line| line.contains(REASON_ENROLLED) && line.contains("\"acme\"")),
        "{lines:?}"
    );
    stop(served.running).await
}


#[tokio::test(flavor = "multi_thread")]
async fn a_reload_that_removes_the_tenant_leaves_the_ceremony_finishing_on_its_own_organisation() -> Result<(), Box<dyn Error>> {
    let served = serve().await?;
    let started = begin(&served, USER_OK).await?;
    reload_enrol(&served, |text| text.replace(ACME_ENTRY, "")).await?;
    let refused = send(
        served.running.address,
        "POST",
        START_PATH,
        &json!({"tenant": "acme", "code": CODE}).to_string(),
    )
    .await?;
    assert_ne!(refused.status, STATUS_OK, "{}", refused.body);
    assert_eq!(
        finish(&served, &finish_body(&started, &sound())?).await?,
        (STATUS_OK, ENROLLED_BODY.to_owned())
    );
    let lines = records(&served)?;
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(
        lines
            .first()
            .is_some_and(|line| line.contains(REASON_ENROLLED) && line.contains("\"acme\"")),
        "{lines:?}"
    );
    stop(served.running).await
}


async fn exchange(address: SocketAddr, source: Ipv4Addr, body: String) -> Result<(u16, String), Box<dyn Error>> {
    let socket = TcpSocket::new_v4()?;
    socket.bind(SocketAddr::new(IpAddr::V4(source), 0))?;
    let mut stream = socket.connect(address).await?;
    let request = format!(
        "POST {FINISH_PATH} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).await?;
    let mut bytes = Vec::new();
    tokio::time::timeout(HANG_GUARD, stream.read_to_end(&mut bytes)).await??;
    let text = String::from_utf8(bytes)?;
    let (head, rest) = text.split_once("\r\n\r\n").ok_or("no header end")?;
    let status = head
        .lines()
        .next()
        .ok_or("no status line")?
        .split(' ')
        .nth(1)
        .ok_or("no status")?
        .parse()?;
    Ok((status, rest.to_owned()))
}


fn post_from(address: SocketAddr, source: Ipv4Addr, body: String) -> tokio::task::JoinHandle<Result<(u16, String), String>> {
    tokio::spawn(async move { exchange(address, source, body).await.map_err(|error| error.to_string()) })
}


#[tokio::test(flavor = "multi_thread")]
async fn the_served_finish_admission_refuses_the_seventeenth_concurrent_finish_from_distinct_sources() -> Result<(), Box<dyn Error>> {
    let served = serve().await?;
    let address = served.running.address;
    let gate = beacon()?;
    let held_user = user_of(HOLD_KIND, &gate);
    let mut running = Vec::new();
    for offset in 0..ENROL_FINISH_MAX {
        let started = begin(&served, &held_user).await?;
        let source = Ipv4Addr::from(SOURCE_BASE + u32::try_from(offset)?);
        running.push(post_from(address, source, finish_body(&started, &sound())?));
    }
    let held = gather(&gate, ENROL_FINISH_MAX).await?;
    let unknown = Started {
        ceremony_id: "unknown".to_owned(),
        challenge: String::new(),
    };
    let busy = exchange(address, STRANGER, finish_body(&unknown, &sound())?).await?;
    assert_eq!(busy, (STATUS_UNAVAILABLE, UNAVAILABLE_BODY.to_owned()));
    release(held)?;
    for handle in running {
        let result = tokio::time::timeout(HANG_GUARD, handle).await??;
        assert_eq!(result, Ok((STATUS_OK, ENROLLED_BODY.to_owned())));
    }
    assert_eq!(
        exchange(address, STRANGER, finish_body(&unknown, &sound())?).await?,
        (STATUS_BAD, NOT_USABLE_BODY.to_owned())
    );
    stop(served.running).await
}


async fn aborted<Value: Send + 'static>() -> Result<Value, tokio::task::JoinError> {
    let handle = tokio::spawn(std::future::pending::<Value>());
    handle.abort();
    handle.await
}


#[tokio::test(flavor = "multi_thread")]
async fn a_task_that_failed_is_a_500_and_a_verify_thread_that_failed_is_unknown() -> Result<(), Box<dyn Error>> {
    assert_eq!(task_outcome(aborted().await).status().as_u16(), STATUS_INTERNAL);
    assert_eq!(task_outcome(Ok(answer_response(Answer::Enrolled))).status().as_u16(), STATUS_OK);
    assert_eq!(verify_joined(aborted().await), VerifyOutcome::Unknown);
    assert_eq!(verify_joined(Ok(VerifyOutcome::Verified)), VerifyOutcome::Verified);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_failing_audit_log_turns_a_finished_run_into_a_500() -> Result<(), Box<dyn Error>> {
    let served = serve().await?;
    let started = begin(&served, USER_OK).await?;
    let state = served.running.listener.state.get().ok_or("no state")?;
    state.audit.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner).poisoned = true;
    let reply = finish(&served, &finish_body(&started, &sound())?).await?;
    assert_eq!(reply.0, STATUS_INTERNAL);
    stop(served.running).await
}


#[tokio::test(flavor = "multi_thread")]
async fn a_database_that_cannot_be_reached_at_the_spend_is_unavailable_and_sends_nothing() -> Result<(), Box<dyn Error>> {
    let dir = tempdir()?;
    let held = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let pki = make_pki(SanType::IpAddress(loopback()))?;
    let pg = pg_file(dir.path(), held.local_addr()?.port(), &pki.ca_pem)?;
    let log: crate::types::Log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let (runtime, _entries) = runtime_on(dir.path(), &pg, |_settings| {}, &log)?;
    let challenge = "Y2hhbGxlbmdlLWNoYWxsZW5nZQ";
    let reservation = reserve(
        &runtime.registry,
        Instant::now(),
        Ipv4Addr::LOCALHOST.into(),
        "acme",
        Duration::from_secs(HOLD_SECONDS),
    )
    .map_err(|refusal| format!("{refusal:?}"))?;
    attach(
        &reservation,
        Ceremony {
            ceremony_id: "ceremony".to_owned(),
            claim: Claim {
                tenant: "acme".to_owned(),
                user_id: USER_OK.to_owned(),
                digest: secrecy::SecretBox::new(Box::new([0; DIGEST_BYTES])),
                generation: GENERATION,
            },
            passkey_id: "2".to_owned(),
            challenge: challenge.to_owned(),
            rp_id: RP_ID.to_owned(),
            rp_origin: ORIGIN.to_owned(),
            organisation_id: "3".to_owned(),
        },
    );
    confirm(reservation);
    let body = json!({"ceremony_id": "ceremony", "credential": credential(challenge, &sound())?}).to_string();
    let finished = run_finish(&runtime, "2026-12-04", body.as_bytes()).await;
    assert_eq!(finished.answer, Answer::Refused(StartRefusal::Unavailable));
    assert_eq!(
        finished.note,
        Some(AuditNote {
            tenant: "acme".to_owned(),
            user_id: USER_OK.to_owned(),
            reason: REASON_SPEND
        })
    );
    assert!(locked(&log).is_empty());
    drop(held);
    Ok(())
}


const SETTINGS_MARKER: &str = "settings-marker-path";


fn no_settings(_runtime: &Runtime) -> Result<Snapshot, ConfigError> {
    Err(ConfigError::Io {
        file: SETTINGS_MARKER.to_owned(),
        source: io::Error::other(SETTINGS_MARKER),
    })
}


fn credential_for_verify() -> Result<passkey_enrol::ceremony::CreateCredential, Box<dyn Error>> {
    let value = credential("Y2hhbGxlbmdlLWNoYWxsZW5nZQ", &sound())?;
    Ok(passkey_enrol::ceremony::parse_credential(value.to_string().as_bytes())?)
}


#[tokio::test(flavor = "multi_thread")]
async fn a_settings_failure_after_the_spend_is_audited_by_its_own_reason_and_sends_nothing() -> Result<(), Box<dyn Error>> {
    let mut kit = kit_with(|_settings| {}).await?;
    kit.script.spend_row.store(true, Ordering::SeqCst);
    let ceremony = Ceremony {
        ceremony_id: "ceremony".to_owned(),
        claim: Claim {
            tenant: "acme".to_owned(),
            user_id: USER_OK.to_owned(),
            digest: secrecy::SecretBox::new(Box::new([0; DIGEST_BYTES])),
            generation: GENERATION,
        },
        passkey_id: "2".to_owned(),
        challenge: "Y2hhbGxlbmdlLWNoYWxsZW5nZQ".to_owned(),
        rp_id: RP_ID.to_owned(),
        rp_origin: ORIGIN.to_owned(),
        organisation_id: "3".to_owned(),
    };
    let finished = spend_then_verify_with(&kit.runtime, no_settings, "2026-12-05", ceremony, credential_for_verify()?).await;
    assert_eq!(finished.answer, Answer::Refused(StartRefusal::Unavailable));
    let note = AuditNote {
        tenant: "acme".to_owned(),
        user_id: USER_OK.to_owned(),
        reason: REASON_SETTINGS,
    };
    assert_eq!(finished.note, Some(note));
    assert_ne!(REASON_SETTINGS, REASON_ZITADEL_UNKNOWN);
    assert_eq!(count_of(&drain(&mut kit.fake.statements), SPEND_SQL), 1);
    assert!(locked(&kit.log).is_empty());
    assert!(!format!("{:?}", finished.note).contains(SETTINGS_MARKER));
    Ok(())
}
