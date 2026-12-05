use crate::support::{answer, der_of, locked, new_script, pg_text, restrict, Script, CODE, GENERATION, HOSTILE_CSR, PLAIN_CSR};
use agent_enrol::admission::{admit_claim, new_admission};
use agent_enrol::enrol::{
    answer as answer_reply, audit_refused, enrolled_body, parse_body, plain, refusal_response, refused_after_claim, run_enrol, source_text, Refusal,
    Refused, AUDIT_KEYS, NOT_USABLE_BODY, REASON_CSR, REASON_SIGN, UNAVAILABLE_BODY,
};
use agent_enrol::error::ServeError;
use agent_enrol::issuer::load_issuer;
use agent_enrol::limits::{ENROL_DB_PERMITS, MAX_BODY_BYTES};
use agent_enrol::serve::{enrol_access, enrol_router, is_serve, module_audit, pg_context, serve_enrol, stop_on, Runtime, DEVICE_PATH, NOT_OPEN};
use agent_enrol::service_settings::{load_service_settings, open_service_engine};
use core_api::model::Requirement;
use core_api::server::{listening_address, new_listener, stop_listener};
use core_api::types::SharedListener;
use core_audit::log::{append_declared, open_file_log};
use core_audit::model::{Actor, ActorKind, NewEntry, Outcome};
use core_config::reload::{current_config, RELOAD_DECLARED_KEYS};
use core_config::types::{InterruptWait, SharedAuditFn};
use core_pg::settings::open_settings;
use pg_fake::certs::{loopback, make_pki};
use pg_fake::fake::{self, Fake, Mode};
use rcgen::{BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair, KeyUsagePurpose, SanType};
use std::error::Error;
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tempfile::{tempdir, TempDir};
use time::OffsetDateTime;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;
use x509_parser::extensions::GeneralName;
use x509_parser::parse_x509_certificate;


const SHIPPED_MODULE: &str = include_str!("../../examples/module.yaml");


const SHIPPED_SERVICE: &str = include_str!("../../examples/service.yaml");


const HANG_GUARD: Duration = Duration::from_secs(60);


const KEY_FILL: u8 = 5;


const KEY_BYTES: usize = 32;


const STATUS_OK: u16 = 200;


const STATUS_BAD: u16 = 400;


const STATUS_UNAUTHORIZED: u16 = 401;


const STATUS_INTERNAL: u16 = 500;


const STATUS_UNAVAILABLE: u16 = 503;


const FAILURE: &str = "XX000";


const FAR_DAYS: i64 = 2_900_000;


const OVERSIZE: usize = 20_000;


const PEER: &str = "203.0.113.9";


const TENANT: &str = "acme";


const NINE: u8 = 9;


const LETTER_CODE: &str = "abcdefabcdefabcdefabcdefabcdefab";


const CLAIM_SECONDS: u64 = 60;


const CLAIM_SECONDS_NEXT: u64 = 61;


const FIRST_HOST: usize = 10;


const RECORD_COUNT: usize = 2;


const RELOAD_POLLS: u32 = 3000;


const RELOAD_POLL: Duration = Duration::from_millis(10);


const KEY_COUNT: usize = 5;


pub struct World {
    pub dir: TempDir,
    pub fake: Fake,
    pub script: Arc<Script>,
    pub arguments: Vec<String>,
    pub service_file: PathBuf,
    pub pg_file: PathBuf,
    pub device_ca_pem: String,
    pub platform_ca_pem: String,
}


pub struct Reply {
    pub status: u16,
    pub body: String,
}


fn ca_pair(name: &str) -> Result<(String, KeyPair), Box<dyn Error>> {
    let key = KeyPair::generate()?;
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let mut distinguished = DistinguishedName::new();
    distinguished.push(DnType::CommonName, name);
    params.distinguished_name = distinguished;
    Ok((params.self_signed(&key)?.pem(), key))
}


fn module_file(dir: &Path) -> Result<String, Box<dyn Error>> {
    let key = dir.join("store.key");
    fs::write(&key, [KEY_FILL; KEY_BYTES])?;
    restrict(&key)?;
    fs::write(dir.join("compromised.txt"), "passwordpassword\n")?;
    let kept: Vec<&str> = SHIPPED_MODULE.lines().filter(|line| !line.contains("tls_")).collect();
    let text = kept
        .join("\n")
        .replace("0.0.0.0:8444", "127.0.0.1:0")
        .replace("/var/lib/ostyr-agent-enrol", &dir.display().to_string())
        .replace("/run/secrets/agent_enrol_store_key", &key.display().to_string())
        .replace("/etc/ostyr-agent-enrol", &dir.display().to_string());
    let path = dir.join("module.yaml");
    fs::write(&path, format!("{text}\n"))?;
    Ok(path.display().to_string())
}


pub async fn world_with(script: Arc<Script>) -> Result<World, Box<dyn Error>> {
    let handler_script = Arc::clone(&script);
    let pki = make_pki(SanType::IpAddress(loopback()))?;
    let fake = fake::start(Mode::Tls(pki.server), "p", Arc::new(move |sql| answer(&handler_script, sql))).await?;
    let dir = tempdir()?;
    let (device_ca_pem, device_key) = ca_pair("device_ca")?;
    let (platform_ca_pem, _platform_key) = ca_pair("platform")?;
    fs::write(dir.path().join("device_ca.pem"), &device_ca_pem)?;
    fs::write(dir.path().join("ca.pem"), &platform_ca_pem)?;
    let key_file = dir.path().join("device_ca.key");
    fs::write(&key_file, device_key.serialize_pem())?;
    restrict(&key_file)?;
    let pg_file = dir.path().join("pg.yaml");
    fs::write(&pg_file, pg_text(dir.path(), fake.port, &pki.ca_pem)?)?;
    let service_file = dir.path().join("service.yaml");
    let service = SHIPPED_SERVICE
        .replace("/etc/ostyr-agent-enrol/pg.yaml", &pg_file.display().to_string())
        .replace("/etc/ostyr-agent-enrol/ca.pem", &dir.path().join("ca.pem").display().to_string())
        .replace(
            "/etc/ostyr-agent-enrol/device_ca.pem",
            &dir.path().join("device_ca.pem").display().to_string(),
        )
        .replace("/run/secrets/device_ca_key", &key_file.display().to_string());
    fs::write(&service_file, service)?;
    let arguments = vec!["serve".to_owned(), module_file(dir.path())?, service_file.display().to_string()];
    Ok(World {
        dir,
        fake,
        script,
        arguments,
        service_file,
        pg_file,
        device_ca_pem,
        platform_ca_pem,
    })
}


pub async fn world() -> Result<World, Box<dyn Error>> {
    let script = new_script();
    *locked(&script.claim_row) = Some(GENERATION);
    script.spend_row.store(true, std::sync::atomic::Ordering::SeqCst);
    world_with(script).await
}


pub fn file_audit(dir: &Path, name: &str) -> Result<Box<SharedAuditFn>, Box<dyn Error>> {
    let log = Arc::new(open_file_log(&dir.join(name))?);
    Ok(Box::new(move |entry| append_declared(&log, entry, &RELOAD_DECLARED_KEYS)))
}


pub fn runtime_of(world: &World) -> Result<Runtime, Box<dyn Error>> {
    let baseline = load_service_settings(&world.service_file)?;
    let issuer = load_issuer(&baseline.device_ca_file, &baseline.device_ca_key_file)?;
    let platform_ca = agent_enrol::issuer::load_platform_ca(&baseline.ca_file)?;
    Ok(Runtime {
        service: Arc::new(open_service_engine(
            world.service_file.clone(),
            baseline,
            file_audit(world.dir.path(), "service-audit.log")?,
        )?),
        pg: Arc::new(open_settings(
            world.pg_file.clone(),
            file_audit(world.dir.path(), "pg-audit.log")?,
            pg_context(&world.pg_file),
        )?),
        issuer,
        platform_ca,
        admission: new_admission(ENROL_DB_PERMITS),
    })
}


pub fn body_of(tenant: &str, code: &str, csr: &str) -> String {
    serde_json::json!({"tenant": tenant, "code": code, "csr": csr}).to_string()
}


pub fn peer() -> Result<IpAddr, Box<dyn Error>> {
    Ok(PEER.parse()?)
}


fn fill_nine(bytes: &mut [u8]) -> Result<(), getrandom::Error> {
    bytes.fill(NINE);
    Ok(())
}


fn short_code() -> String {
    CODE.chars().skip(1).collect()
}


fn far_future() -> OffsetDateTime {
    OffsetDateTime::UNIX_EPOCH + time::Duration::days(FAR_DAYS)
}


async fn enrol_now(runtime: &Runtime, body: &str) -> Result<agent_enrol::enrol::Enrolled, Refused> {
    run_enrol(
        runtime,
        peer().map_err(|_| plain(Refusal::Unavailable))?,
        body.as_bytes(),
        (fill_nine, OffsetDateTime::now_utc),
    )
    .await
}


fn statements(world: &mut World) -> Vec<String> {
    crate::support::drain(&mut world.fake.statements)
}


pub struct StopOnDrop(pub SharedListener);


impl Drop for StopOnDrop {
    fn drop(&mut self) {
        stop_listener(&self.0, None);
    }
}


pub struct Running {
    pub _stopper: StopOnDrop,
    pub listener: SharedListener,
    pub task: JoinHandle<Result<(), ServeError>>,
    pub address: SocketAddr,
}


pub async fn start(arguments: Vec<String>) -> Result<Running, Box<dyn Error>> {
    let listener = new_listener();
    let running = listener.clone();
    let task = tokio::spawn(async move { serve_enrol(&arguments, running, None).await });
    let address = tokio::time::timeout(HANG_GUARD, listening_address(&listener))
        .await?
        .ok_or("the server did not start")?;
    Ok(Running {
        _stopper: StopOnDrop(listener.clone()),
        listener,
        task,
        address,
    })
}


pub async fn stop(running: Running) -> Result<(), Box<dyn Error>> {
    stop_listener(&running.listener, None);
    tokio::time::timeout(HANG_GUARD, running.task).await???;
    Ok(())
}


pub async fn send(address: SocketAddr, path: &str, body: &str) -> Result<Reply, Box<dyn Error>> {
    let mut stream = TcpStream::connect(address).await?;
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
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
    Ok(Reply {
        status,
        body: rest.to_owned(),
    })
}


fn audit_text(world: &World) -> Result<String, Box<dyn Error>> {
    Ok(fs::read_to_string(world.dir.path().join("audit.log"))?)
}


fn uris_of(pem: &str) -> Result<Vec<String>, Box<dyn Error>> {
    let der = der_of(pem)?;
    let (_, certificate) = parse_x509_certificate(&der)?;
    let alt = certificate.subject_alternative_name()?.ok_or("no SAN")?;
    Ok(alt
        .value
        .general_names
        .iter()
        .filter_map(|name| match name {
            GeneralName::URI(uri) => Some((*uri).to_owned()),
            _other => None,
        })
        .collect())
}


#[test]
fn the_access_table_holds_exactly_the_one_public_route() -> Result<(), Box<dyn Error>> {
    let table = enrol_access();
    assert_eq!(table.keys().cloned().collect::<Vec<_>>(), vec![format!("POST {DEVICE_PATH}")]);
    assert!(table.values().all(|rule| rule.requirement == Requirement::Public && !rule.sensitive));
    let _router = enrol_router();
    Ok(())
}


#[test]
fn the_serve_command_is_the_first_word_only() -> Result<(), Box<dyn Error>> {
    let words = |list: &[&str]| list.iter().map(|word| (*word).to_owned()).collect::<Vec<String>>();
    assert!(is_serve(&words(&["serve", "a", "b"])));
    assert!(!is_serve(&words(&["issue-code", "acme"])));
    assert!(!is_serve(&words(&[])));
    assert!(!is_serve(&words(&["--settings", "serve"])));
    Ok(())
}


#[test]
fn the_body_grammar_is_checked_before_anything_else() -> Result<(), Box<dyn Error>> {
    let good = body_of(TENANT, CODE, PLAIN_CSR);
    let (scope, code, csr) = parse_body(good.as_bytes()).map_err(|_| "good body refused")?;
    assert_eq!(
        (core_pg::scope::tenant_of(&scope), code.as_str(), csr.as_str()),
        (TENANT, CODE, PLAIN_CSR)
    );
    let refused = [
        body_of("a.b", CODE, PLAIN_CSR),
        body_of("-x", CODE, PLAIN_CSR),
        body_of(TENANT, "-0000000000000000000000000000000", PLAIN_CSR),
        body_of(TENANT, &LETTER_CODE.to_uppercase(), PLAIN_CSR),
        body_of(TENANT, &short_code(), PLAIN_CSR),
        body_of(TENANT, CODE, &"a".repeat(OVERSIZE)),
        "{}".to_owned(),
        "not json".to_owned(),
        format!("{{\"tenant\":\"{TENANT}\",\"code\":\"{CODE}\",\"csr\":\"x\",\"extra\":1}}"),
        format!("{{\"tenant\":\"{TENANT}\",\"tenant\":\"{TENANT}\",\"code\":\"{CODE}\",\"csr\":\"x\"}}"),
    ];
    refused
        .iter()
        .for_each(|body| assert_eq!(parse_body(body.as_bytes()).err(), Some(Refusal::NotUsable), "{body}"));
    let exact = format!("{good}{}", " ".repeat(MAX_BODY_BYTES - good.len()));
    assert!(parse_body(exact.as_bytes()).is_ok());
    let over = format!("{good}{}", " ".repeat(MAX_BODY_BYTES - good.len() + 1));
    assert_eq!(parse_body(over.as_bytes()).err(), Some(Refusal::NotUsable));
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_good_enrolment_signs_for_the_claimed_tenant_and_spends_before_it_replies() -> Result<(), Box<dyn Error>> {
    let mut world = world().await?;
    let runtime = runtime_of(&world)?;
    let enrolled = enrol_now(&runtime, &body_of(TENANT, CODE, HOSTILE_CSR))
        .await
        .map_err(|refused| format!("{refused:?}"))?;
    assert_eq!(
        uris_of(&enrolled.certificate)?,
        vec![format!("urn:ostyr:agent:{TENANT}:{}", enrolled.agent_id)]
    );
    assert_eq!(enrolled.platform_ca, world.platform_ca_pem);
    let sent = statements(&mut world);
    let claim_at = sent
        .iter()
        .position(|sql| sql.starts_with("UPDATE") && sql.contains("claimed_until = now()"))
        .ok_or("no claim")?;
    let spend_at = sent.iter().position(|sql| sql.contains("SET spent_at")).ok_or("no spend")?;
    assert!(claim_at < spend_at);
    assert!(sent.iter().all(|sql| !sql.contains(CODE)));
    let body = enrolled_body(&enrolled).to_string();
    assert!(body.contains("\"certificate\"") && body.contains("\"ca\"") && body.contains(&enrolled.agent_id));
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_lost_spend_replies_with_no_certificate() -> Result<(), Box<dyn Error>> {
    let world = world().await?;
    world.script.spend_row.store(false, std::sync::atomic::Ordering::SeqCst);
    let runtime = runtime_of(&world)?;
    let refused = enrol_now(&runtime, &body_of(TENANT, CODE, PLAIN_CSR)).await;
    assert_eq!(refused.err(), Some(plain(Refusal::NotUsable)));
    locked(&world.script.failing).push(("SET spent_at", FAILURE));
    let failed = enrol_now(&runtime, &body_of(TENANT, CODE, PLAIN_CSR)).await;
    assert_eq!(failed.err(), Some(plain(Refusal::Unavailable)));
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_source_with_a_claim_in_flight_is_refused_before_any_statement() -> Result<(), Box<dyn Error>> {
    let mut world = world().await?;
    let runtime = runtime_of(&world)?;
    let slot = admit_claim(&runtime.admission, peer()?).map_err(|_| "no slot")?;
    let refused = enrol_now(&runtime, &body_of(TENANT, CODE, PLAIN_CSR)).await;
    assert_eq!(refused.err(), Some(plain(Refusal::Unavailable)));
    assert!(statements(&mut world).is_empty());
    drop(slot);
    assert!(enrol_now(&runtime, &body_of(TENANT, CODE, PLAIN_CSR)).await.is_ok());
    statements(&mut world);
    let all: Vec<_> = (0..ENROL_DB_PERMITS)
        .map(|index| {
            format!("203.0.113.{}", index + FIRST_HOST)
                .parse::<IpAddr>()
                .map(|source| admit_claim(&runtime.admission, source))
        })
        .collect::<Result<Vec<_>, _>>()?;
    assert!(all.iter().all(Result::is_ok));
    let ninth = run_enrol(
        &runtime,
        peer()?,
        body_of(TENANT, CODE, PLAIN_CSR).as_bytes(),
        (fill_nine, OffsetDateTime::now_utc),
    )
    .await;
    assert_eq!(ninth.err(), Some(plain(Refusal::Unavailable)));
    assert!(statements(&mut world).is_empty());
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_malformed_body_never_reaches_the_database() -> Result<(), Box<dyn Error>> {
    let mut world = world().await?;
    let runtime = runtime_of(&world)?;
    for body in [body_of(TENANT, &short_code(), PLAIN_CSR), body_of("a.b", CODE, PLAIN_CSR), "{".to_owned()] {
        assert_eq!(enrol_now(&runtime, &body).await.err(), Some(plain(Refusal::NotUsable)));
    }
    assert!(statements(&mut world).is_empty());
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn an_unusable_code_is_the_one_refusal_and_a_failing_claim_is_unavailable() -> Result<(), Box<dyn Error>> {
    let world = world().await?;
    *locked(&world.script.claim_row) = None;
    let runtime = runtime_of(&world)?;
    assert_eq!(
        enrol_now(&runtime, &body_of(TENANT, CODE, PLAIN_CSR)).await.err(),
        Some(plain(Refusal::NotUsable))
    );
    locked(&world.script.failing).push(("claimed_until = now()", FAILURE));
    assert_eq!(
        enrol_now(&runtime, &body_of(TENANT, CODE, PLAIN_CSR)).await.err(),
        Some(plain(Refusal::Unavailable))
    );
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_request_with_a_bad_key_is_audited_and_signs_nothing() -> Result<(), Box<dyn Error>> {
    let mut world = world().await?;
    let runtime = runtime_of(&world)?;
    let refused = enrol_now(
        &runtime,
        &body_of(
            TENANT,
            CODE,
            "-----BEGIN CERTIFICATE REQUEST-----\nAAAA\n-----END CERTIFICATE REQUEST-----\n",
        ),
    )
    .await;
    assert_eq!(refused.err(), Some(refused_after_claim(TENANT, REASON_CSR)));
    assert!(!statements(&mut world).iter().any(|sql| sql.contains("SET spent_at")));
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn an_authority_that_has_ended_signs_nothing_and_spends_nothing() -> Result<(), Box<dyn Error>> {
    let mut world = world().await?;
    let runtime = runtime_of(&world)?;
    let ended = run_enrol(&runtime, peer()?, body_of(TENANT, CODE, PLAIN_CSR).as_bytes(), (fill_nine, far_future)).await;
    assert_eq!(ended.err(), Some(refused_after_claim(TENANT, REASON_SIGN)));
    assert!(!statements(&mut world).iter().any(|sql| sql.contains("SET spent_at")));
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn an_unreachable_database_is_unavailable() -> Result<(), Box<dyn Error>> {
    let world = world().await?;
    let runtime = runtime_of(&world)?;
    let dead = std::net::TcpListener::bind("127.0.0.1:0")?;
    let port = dead.local_addr()?.port();
    let text = fs::read_to_string(&world.pg_file)?.replace(&format!("port: {}", world.fake.port), &format!("port: {port}"));
    fs::write(&world.pg_file, text)?;
    let reloaded = core_config::reload::reload(&runtime.pg);
    assert!(matches!(reloaded, core_config::reload::ReloadOutcome::Applied { .. }), "{reloaded:?}");
    assert_eq!(
        enrol_now(&runtime, &body_of(TENANT, CODE, PLAIN_CSR)).await.err(),
        Some(plain(Refusal::Unavailable))
    );
    drop(dead);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn the_route_answers_and_audits_without_the_code() -> Result<(), Box<dyn Error>> {
    let world = world().await?;
    let running = start(world.arguments.clone()).await?;
    let good = send(running.address, DEVICE_PATH, &body_of(TENANT, CODE, PLAIN_CSR)).await?;
    assert_eq!(good.status, STATUS_OK, "{}", good.body);
    assert!(good.body.contains("BEGIN CERTIFICATE") && good.body.contains("\"ca\":\"-----BEGIN CERTIFICATE"));
    let bad = send(running.address, DEVICE_PATH, &body_of(TENANT, &short_code(), PLAIN_CSR)).await?;
    assert_eq!((bad.status, bad.body.as_str()), (STATUS_BAD, NOT_USABLE_BODY));
    let bad_csr = send(running.address, DEVICE_PATH, &body_of(TENANT, CODE, "nope")).await?;
    assert_eq!((bad_csr.status, bad_csr.body.as_str()), (STATUS_BAD, NOT_USABLE_BODY));
    let other = send(running.address, "/enrol/other", "{}").await?;
    assert_eq!(other.status, STATUS_UNAUTHORIZED);
    let text = audit_text(&world)?;
    let records: Vec<&str> = text.lines().filter(|line| line.contains("enrol.device")).collect();
    assert_eq!(records.len(), RECORD_COUNT, "{text}");
    assert!(records.first().ok_or("none")?.contains("success") && records.first().ok_or("none")?.contains("android-"));
    assert!(records.get(1).ok_or("none")?.contains(REASON_CSR) && records.get(1).ok_or("none")?.contains("failure"));
    assert!(!text.contains(CODE) && !text.contains("BEGIN CERTIFICATE REQUEST"));
    stop(running).await
}


#[tokio::test(flavor = "multi_thread")]
async fn a_failing_audit_log_sends_a_500_and_no_certificate() -> Result<(), Box<dyn Error>> {
    let world = world().await?;
    let running = start(world.arguments.clone()).await?;
    let state = running.listener.state.get().ok_or("no state")?;
    state.audit.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner).poisoned = true;
    let reply = send(running.address, DEVICE_PATH, &body_of(TENANT, CODE, PLAIN_CSR)).await?;
    assert_eq!(reply.status, STATUS_INTERNAL);
    assert!(!reply.body.contains("BEGIN CERTIFICATE"));
    let direct = audit_refused(state, "request", &plain(Refusal::NotUsable), peer()?);
    assert!(direct.is_ok());
    let response = answer_reply(state, "request", peer()?, Err(plain(Refusal::Unavailable)));
    assert_eq!(response.status().as_u16(), STATUS_UNAVAILABLE);
    stop(running).await
}


#[test]
fn the_refusal_bodies_are_fixed_and_the_source_is_folded() -> Result<(), Box<dyn Error>> {
    assert_eq!(refusal_response(Refusal::NotUsable).status().as_u16(), STATUS_BAD);
    assert_eq!(refusal_response(Refusal::Unavailable).status().as_u16(), STATUS_UNAVAILABLE);
    assert!(NOT_USABLE_BODY.contains("enrolment_not_usable") && UNAVAILABLE_BODY.contains("enrolment_unavailable"));
    assert_eq!(source_text("2001:db8:1:2::9".parse()?), source_text("2001:db8:1:2:ffff::1".parse()?));
    assert_eq!(source_text("::ffff:203.0.113.1".parse()?), "203.0.113.1");
    assert_eq!(AUDIT_KEYS.len(), KEY_COUNT);
    Ok(())
}


#[test]
fn the_module_audit_is_an_error_until_the_log_is_open() -> Result<(), Box<dyn Error>> {
    let listener = new_listener();
    let audit = module_audit(listener);
    let entry = NewEntry {
        timestamp: OffsetDateTime::now_utc(),
        actor: Actor {
            kind: ActorKind::System,
            id: "x".to_owned(),
        },
        tenant: "default".to_owned(),
        module: "x".to_owned(),
        action: "config.reload".to_owned(),
        target: "t".to_owned(),
        outcome: Outcome::Success,
        request_id: "r".to_owned(),
        justification: None,
        parameters: std::collections::BTreeMap::new(),
    };
    let error = audit(entry).err().ok_or("accepted")?;
    assert!(error.to_string().contains(NOT_OPEN), "{error}");
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn the_service_refuses_a_wrong_usage_and_a_bad_authority() -> Result<(), Box<dyn Error>> {
    let world = world().await?;
    for arguments in [Vec::new(), vec!["serve".to_owned()], vec!["x".to_owned(), "a".to_owned(), "b".to_owned()]] {
        let listener = new_listener();
        let refused = serve_enrol(&arguments, listener, None).await;
        assert!(matches!(refused, Err(ServeError::Usage)));
    }
    let arguments = world.arguments.clone();
    fs::write(
        world.dir.path().join("ca.pem"),
        format!("{}{}", world.platform_ca_pem, world.device_ca_pem),
    )?;
    let two_certificates = serve_enrol(&arguments, new_listener(), None).await;
    assert!(matches!(two_certificates, Err(ServeError::Enrol(_))), "{two_certificates:?}");
    let missing = vec![
        "serve".to_owned(),
        "/nonexistent/module.yaml".to_owned(),
        "/nonexistent/service.yaml".to_owned(),
    ];
    assert!(matches!(serve_enrol(&missing, new_listener(), None).await, Err(ServeError::Settings(_))));
    Ok(())
}


#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn a_signing_key_open_to_others_stops_the_service_at_start() -> Result<(), Box<dyn Error>> {
    const OPEN_MODE: u32 = 0o644;
    let world = world().await?;
    let key_file = world.dir.path().join("device_ca.key");
    fs::set_permissions(&key_file, std::os::unix::fs::PermissionsExt::from_mode(OPEN_MODE))?;
    let loose_key = serve_enrol(&world.arguments, new_listener(), None).await;
    assert!(matches!(loose_key, Err(ServeError::Enrol(_))), "{loose_key:?}");
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn stop_on_stops_the_listener_when_the_wait_ends() -> Result<(), Box<dyn Error>> {
    let listener = new_listener();
    let stopped: InterruptWait = Box::pin(async {});
    tokio::time::timeout(HANG_GUARD, stop_on(listener, stopped)).await?;
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn the_live_settings_reload_into_the_handlers_snapshot() -> Result<(), Box<dyn Error>> {
    let world = world().await?;
    let runtime = runtime_of(&world)?;
    assert_eq!(current_config(&runtime.service).claim_seconds, CLAIM_SECONDS);
    fs::write(
        &world.service_file,
        fs::read_to_string(&world.service_file)?.replace("claim_seconds: 60", "claim_seconds: 61"),
    )?;
    let outcome = core_config::reload::reload(&runtime.service);
    assert!(matches!(outcome, core_config::reload::ReloadOutcome::Applied { .. }), "{outcome:?}");
    assert_eq!(current_config(&runtime.service).claim_seconds, CLAIM_SECONDS_NEXT);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_live_edit_of_the_service_file_is_audited_in_the_module_log() -> Result<(), Box<dyn Error>> {
    let world = world().await?;
    let running = start(world.arguments.clone()).await?;
    let before = audit_text(&world)?.matches("config.reload").count();
    fs::write(
        &world.service_file,
        fs::read_to_string(&world.service_file)?.replace("claim_seconds: 60", "claim_seconds: 61"),
    )?;
    let mut seen = before;
    let mut polls = 0;
    while seen <= before && polls < RELOAD_POLLS {
        tokio::time::sleep(RELOAD_POLL).await;
        seen = audit_text(&world)?.matches("config.reload").count();
        polls += 1;
    }
    assert!(seen > before, "no reload record");
    stop(running).await
}
