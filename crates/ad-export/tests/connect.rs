#![cfg(target_os = "linux")]
#[path = "common/ldap_server.rs"]
mod ldap_server;
#[path = "common/types.rs"]
mod types;


use ad_export::directory::{
    bind_failure, bind_request, bind_text, child_outcome, connect_and_bind, connect_failure, connect_kind, decode_ca, end_session, judge_bind,
    open_session, reply_outcome, target_of, Deadlines, Session,
};
use ad_export::error::ChildError;
use ad_export::isolate::{default_isolation, spawn_child, Isolation, CHILD_ARGUMENT, PRLIMIT_PROGRAM};
use ad_export::outcome::{outcome_from_label, ConnectOutcome, OK_LABEL, OUTCOMES};
use ad_export::request::{encode_bind_frame, BindRequest, Reply};
use ad_export::settings::TenantEntry;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use core_config::secret::SecretRef;
use ldap3::result::LdapError;
use ldap_server::{bind_response, loopback_pki, make_pki, nested_sequence, start, Behaviour, Pki, Server};
use rcgen::SanType;
use rustls::ServerConfig;
use secrecy::SecretString;
use std::error::Error;
use std::fs;
use std::io;
use std::io::Write;
use std::net::Ipv4Addr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;
use tempfile::TempDir;
use tracing::{Dispatch, Level};
use types::TestResult;


const PASSWORD: &str = "marker-password-7f3a";


const DIAGNOSTIC: &str = "marker-diagnostic-9c1e";


const BIND_DN: &str = "CN=ostyr-ro,CN=Users,DC=lab,DC=test";


const LOOPBACK: &str = "127.0.0.1";


const GENEROUS_SECONDS: u64 = 60;


const SHORT_MILLIS: u64 = 300;


const TOTAL_MILLIS: u64 = 600;


const TOO_LONG_DIAGNOSTIC: usize = 300;


const MAX_PASSWORD: usize = 1_024;


const DENIED: u8 = 49;


const UNWILLING: u8 = 53;


const EMPTY_SEQUENCE: [u8; 2] = [0x30, 0x00];


const OTHER_NAME: &str = "other.test";


const UNRESOLVABLE: &str = "nonexistent.invalid";


pub fn generous() -> Deadlines {
    let long = Duration::from_secs(GENEROUS_SECONDS);
    Deadlines {
        connect: long,
        tls: long,
        bind: long,
        total: long,
    }
}


pub fn short(tls_millis: u64, bind_millis: u64, total_millis: u64) -> Deadlines {
    Deadlines {
        connect: Duration::from_secs(GENEROUS_SECONDS),
        tls: Duration::from_millis(tls_millis),
        bind: Duration::from_millis(bind_millis),
        total: Duration::from_millis(total_millis),
    }
}


pub fn request_for(host: &str, port: u16, ca: &[Vec<u8>], deadlines: Deadlines) -> BindRequest {
    BindRequest {
        url: format!("ldaps://{host}:{port}"),
        dn: BIND_DN.to_owned(),
        ca: ca.iter().map(|der| STANDARD.encode(der)).collect(),
        deadlines,
    }
}


pub fn password() -> SecretString {
    SecretString::from(PASSWORD)
}


pub struct Case {
    pub host: &'static str,
    pub server_pki: Pki,
    pub trusted: Vec<Vec<u8>>,
    pub behaviour: fn() -> Behaviour,
    pub deadlines: Deadlines,
}


pub fn accepting() -> Behaviour {
    Behaviour::Bind(0, String::new())
}


pub fn denying() -> Behaviour {
    Behaviour::Bind(DENIED, DIAGNOSTIC.to_owned())
}


pub fn unwilling() -> Behaviour {
    Behaviour::Bind(UNWILLING, DIAGNOSTIC.to_owned())
}


pub fn closing() -> Behaviour {
    Behaviour::CloseAfterHandshake
}


pub fn mute() -> Behaviour {
    Behaviour::Silent
}


pub fn mute_after_handshake() -> Behaviour {
    Behaviour::HandshakeThenSilent
}


pub fn dripping() -> Behaviour {
    Behaviour::Drip
}


pub fn empty_sequence() -> Behaviour {
    Behaviour::Raw(EMPTY_SEQUENCE.to_vec())
}


pub fn trusting(pki: &Pki) -> Vec<Vec<u8>> {
    vec![pki.ca_der.clone()]
}


pub fn good_case(behaviour: fn() -> Behaviour) -> Result<Case, Box<dyn Error>> {
    let pki = loopback_pki()?;
    let trusted = trusting(&pki);
    Ok(Case {
        host: LOOPBACK,
        server_pki: pki,
        trusted,
        behaviour,
        deadlines: generous(),
    })
}


pub async fn dial_case(case: Case) -> Result<(Result<(), ConnectOutcome>, Server), Box<dyn Error>> {
    let tls: Option<Arc<ServerConfig>> = Some(case.server_pki.server.clone());
    let server = start(tls, case.behaviour).await?;
    let request = request_for(case.host, server.port, &case.trusted, case.deadlines);
    let guarded = tokio::time::timeout(Duration::from_secs(HANG_GUARD_SECONDS), open_session(&request, password())).await?;
    let outcome = guarded.map(|_session| ());
    Ok((outcome, server))
}


pub async fn outcome_of(case: Case) -> Result<Result<(), ConnectOutcome>, Box<dyn Error>> {
    Ok(dial_case(case).await?.0)
}


#[tokio::test(flavor = "current_thread")]
async fn a_good_server_and_bind_gives_a_session_and_the_password_reaches_it() -> TestResult {
    let (outcome, mut server) = dial_case(good_case(accepting)?).await?;
    assert_eq!(outcome, Ok(()));
    let request = server.seen.recv().await.ok_or("no request seen")?;
    assert!(request.windows(PASSWORD.len()).any(|window| window == PASSWORD.as_bytes()));
    Ok(())
}


#[tokio::test(flavor = "current_thread")]
async fn bind_text_is_ok_for_a_good_bind_and_the_label_for_a_refusal() -> TestResult {
    let good = good_case(accepting)?;
    let server = start(Some(good.server_pki.server.clone()), accepting).await?;
    let request = request_for(LOOPBACK, server.port, &good.trusted, generous());
    assert_eq!(bind_text(&request, password()).await, OK_LABEL);
    let refusing = good_case(denying)?;
    let denied = start(Some(refusing.server_pki.server.clone()), denying).await?;
    let denied_request = request_for(LOOPBACK, denied.port, &refusing.trusted, generous());
    assert_eq!(bind_text(&denied_request, password()).await, "bind_denied");
    Ok(())
}


#[tokio::test(flavor = "current_thread")]
async fn a_credential_refusal_is_bind_denied_and_another_refusal_is_bind_other() -> TestResult {
    assert_eq!(outcome_of(good_case(denying)?).await?, Err(ConnectOutcome::BindDenied));
    assert_eq!(outcome_of(good_case(unwilling)?).await?, Err(ConnectOutcome::BindOther));
    Ok(())
}


#[tokio::test(flavor = "current_thread")]
async fn an_unknown_ca_is_tls_untrusted() -> TestResult {
    let mut case = good_case(accepting)?;
    case.trusted = trusting(&loopback_pki()?);
    assert_eq!(outcome_of(case).await?, Err(ConnectOutcome::TlsUntrusted));
    Ok(())
}


#[tokio::test(flavor = "current_thread")]
async fn an_expired_certificate_is_tls_untrusted() -> TestResult {
    let pki = make_pki(vec![SanType::IpAddress(Ipv4Addr::LOCALHOST.into())], true)?;
    let mut case = good_case(accepting)?;
    case.trusted = trusting(&pki);
    case.server_pki = pki;
    assert_eq!(outcome_of(case).await?, Err(ConnectOutcome::TlsUntrusted));
    Ok(())
}


#[tokio::test(flavor = "current_thread")]
async fn a_wrong_host_name_is_tls_untrusted() -> TestResult {
    let pki = make_pki(vec![SanType::DnsName(OTHER_NAME.try_into()?)], false)?;
    let mut case = good_case(accepting)?;
    case.trusted = trusting(&pki);
    case.server_pki = pki;
    assert_eq!(outcome_of(case).await?, Err(ConnectOutcome::TlsUntrusted));
    Ok(())
}


#[tokio::test(flavor = "current_thread")]
async fn an_ip_san_does_not_serve_a_name_url_and_a_matching_name_does() -> TestResult {
    let mut by_name = good_case(accepting)?;
    by_name.host = "localhost";
    assert_eq!(outcome_of(by_name).await?, Err(ConnectOutcome::TlsUntrusted));
    let pki = make_pki(vec![SanType::DnsName("localhost".try_into()?)], false)?;
    let mut matching = good_case(accepting)?;
    matching.host = "localhost";
    matching.trusted = trusting(&pki);
    matching.server_pki = pki;
    assert_eq!(outcome_of(matching).await?, Ok(()));
    Ok(())
}


#[tokio::test(flavor = "current_thread")]
async fn an_ip_url_needs_an_ip_san_not_a_dns_name_spelled_as_an_address() -> TestResult {
    let pki = make_pki(vec![SanType::DnsName(LOOPBACK.try_into()?)], false)?;
    let mut case = good_case(accepting)?;
    case.trusted = trusting(&pki);
    case.server_pki = pki;
    assert_eq!(outcome_of(case).await?, Err(ConnectOutcome::TlsUntrusted));
    Ok(())
}


#[tokio::test(flavor = "current_thread")]
async fn a_server_that_closes_after_the_handshake_is_a_protocol_outcome() -> TestResult {
    assert_eq!(outcome_of(good_case(closing)?).await?, Err(ConnectOutcome::Protocol));
    Ok(())
}


#[tokio::test(flavor = "current_thread")]
async fn a_server_that_sends_nothing_after_tcp_is_a_timeout_in_the_tls_phase() -> TestResult {
    let mut case = good_case(mute)?;
    case.deadlines = short(SHORT_MILLIS, GENEROUS_MILLIS, GENEROUS_MILLIS);
    assert_eq!(outcome_of(case).await?, Err(ConnectOutcome::Timeout));
    Ok(())
}


#[tokio::test(flavor = "current_thread")]
async fn a_server_that_stops_after_the_handshake_is_a_timeout_in_the_bind_phase() -> TestResult {
    let mut case = good_case(mute_after_handshake)?;
    case.deadlines = short(GENEROUS_MILLIS, SHORT_MILLIS, GENEROUS_MILLIS);
    assert_eq!(outcome_of(case).await?, Err(ConnectOutcome::Timeout));
    Ok(())
}


#[tokio::test(flavor = "current_thread")]
async fn the_total_deadline_wins_over_a_slow_drip() -> TestResult {
    let good = good_case(dripping)?;
    let drip = start(Some(good.server_pki.server.clone()), dripping).await?;
    let request = request_for(LOOPBACK, drip.port, &good.trusted, short(GENEROUS_MILLIS, LONG_BIND_MILLIS, TOTAL_MILLIS));
    let guarded = tokio::time::timeout(Duration::from_secs(HANG_GUARD_SECONDS), bind_text(&request, password())).await?;
    assert_eq!(guarded, "timeout");
    Ok(())
}


#[tokio::test(flavor = "current_thread")]
async fn a_malformed_answer_is_a_protocol_outcome_or_a_dead_task_never_a_session() -> TestResult {
    let outcome = outcome_of(good_case(empty_sequence)?).await?;
    assert_eq!(outcome, Err(ConnectOutcome::Protocol));
    Ok(())
}


#[tokio::test(flavor = "current_thread")]
async fn a_plain_tcp_server_on_the_ldaps_port_is_tls_failed_and_sees_no_bind() -> TestResult {
    let mut server = start(None, accepting).await?;
    let good = good_case(accepting)?;
    let request = request_for(LOOPBACK, server.port, &good.trusted, generous());
    let outcome = open_session(&request, password()).await.map(|_session| ());
    assert_eq!(outcome, Err(ConnectOutcome::TlsFailed));
    let seen = server.seen.recv().await.ok_or("nothing seen")?;
    assert!(!seen.windows(PASSWORD.len()).any(|window| window == PASSWORD.as_bytes()));
    assert!(!seen.is_empty());
    Ok(())
}


#[tokio::test(flavor = "current_thread")]
async fn a_refusal_unreachable_and_connect_timeout_are_told_apart() -> TestResult {
    let good = good_case(accepting)?;
    let holder = rustix::net::socket(rustix::net::AddressFamily::INET, rustix::net::SocketType::STREAM, None)?;
    rustix::net::bind(&holder, &std::net::SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))?;
    let port = std::net::SocketAddr::try_from(rustix::net::getsockname(&holder)?)?.port();
    let request = request_for(LOOPBACK, port, &good.trusted, generous());
    let refused = open_session(&request, password()).await.map(|_session| ());
    assert_eq!(refused, Err(ConnectOutcome::Refused));
    let nameless = request_for(UNRESOLVABLE, port, &good.trusted, generous());
    let unreachable = open_session(&nameless, password()).await.map(|_session| ());
    assert_eq!(unreachable, Err(ConnectOutcome::Unreachable));
    drop(holder);
    Ok(())
}


#[tokio::test(flavor = "current_thread")]
async fn a_connect_that_never_completes_is_a_timeout() -> TestResult {
    let good = good_case(accepting)?;
    let full = rustix::net::socket(rustix::net::AddressFamily::INET, rustix::net::SocketType::STREAM, None)?;
    rustix::net::bind(&full, &std::net::SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))?;
    rustix::net::listen(&full, 0)?;
    let address = std::net::SocketAddr::try_from(rustix::net::getsockname(&full)?)?;
    let held: Vec<_> = (0..FILLERS)
        .map(|_| std::net::TcpStream::connect_timeout(&address, Duration::from_millis(FILLER_MILLIS)))
        .collect();
    let mut request = request_for(LOOPBACK, address.port(), &good.trusted, generous());
    request.deadlines.connect = Duration::from_millis(SHORT_MILLIS);
    let outcome = open_session(&request, password()).await.map(|_session| ());
    assert_eq!(outcome, Err(ConnectOutcome::Timeout));
    drop(held);
    Ok(())
}


#[tokio::test(flavor = "current_thread")]
async fn a_bad_url_credential_or_ca_is_refused_before_any_io() -> TestResult {
    let good = good_case(accepting)?;
    let port = 1;
    [
        "ldap://127.0.0.1:1",
        "ldaps://[::1]:1",
        "ldaps://127.0.0.1:1/x",
        "http://127.0.0.1",
        "ldaps://",
        "ldaps://127.0.0.1:0",
    ]
    .iter()
    .try_for_each(|url| -> TestResult {
        let mut request = request_for(LOOPBACK, port, &good.trusted, generous());
        request.url = (*url).to_owned();
        let outcome = io_free(open_session(&request, password()));
        assert_eq!(outcome?, Err(ConnectOutcome::BadUrl), "{url}");
        Ok(())
    })?;
    let mut no_dn = request_for(LOOPBACK, port, &good.trusted, generous());
    no_dn.dn = String::new();
    assert_eq!(io_free(open_session(&no_dn, password()))?, Err(ConnectOutcome::BadCredential));
    let request = request_for(LOOPBACK, port, &good.trusted, generous());
    assert_eq!(
        io_free(open_session(&request, SecretString::from(String::new())))?,
        Err(ConnectOutcome::BadCredential)
    );
    let mut bad_base64 = request_for(LOOPBACK, port, &good.trusted, generous());
    bad_base64.ca = vec!["not base64!".to_owned()];
    assert_eq!(io_free(open_session(&bad_base64, password()))?, Err(ConnectOutcome::CaRefused));
    let mut not_a_certificate = request_for(LOOPBACK, port, &good.trusted, generous());
    not_a_certificate.ca = vec![STANDARD.encode(b"not a certificate")];
    assert_eq!(io_free(open_session(&not_a_certificate, password()))?, Err(ConnectOutcome::CaRefused));
    Ok(())
}


pub fn io_free(work: impl std::future::Future<Output = Result<Session, ConnectOutcome>>) -> Result<Result<(), ConnectOutcome>, Box<dyn Error>> {
    let waker = std::task::Waker::noop();
    let mut context = std::task::Context::from_waker(waker);
    let mut pinned = Box::pin(work);
    match pinned.as_mut().poll(&mut context) {
        std::task::Poll::Ready(outcome) => Ok(outcome.map(|_session| ())),
        std::task::Poll::Pending => Err("the call waited on I/O".into()),
    }
}


#[tokio::test(flavor = "current_thread")]
async fn dropping_a_session_aborts_its_drive_task_and_ending_it_unbinds() -> TestResult {
    let good = good_case(accepting)?;
    let server = start(Some(good.server_pki.server.clone()), accepting).await?;
    let request = request_for(LOOPBACK, server.port, &good.trusted, generous());
    let session = open_session(&request, password()).await?;
    let handle = session.drive.abort_handle();
    drop(session);
    tokio::task::yield_now().await;
    tokio::task::yield_now().await;
    assert!(handle.is_finished());
    let again = open_session(&request, password()).await?;
    end_session(again, Duration::from_secs(GENEROUS_SECONDS)).await;
    Ok(())
}


pub fn tls_alert_error() -> LdapError {
    LdapError::Rustls {
        source: rustls::Error::HandshakeNotComplete,
    }
}


#[test]
fn error_shapes_map_to_fixed_outcomes() -> TestResult {
    let elapsed = io::Error::from(io::ErrorKind::TimedOut);
    assert_eq!(connect_failure(&LdapError::Io { source: elapsed }), ConnectOutcome::TlsFailed);
    let certificate = io::Error::new(
        io::ErrorKind::InvalidData,
        rustls::Error::InvalidCertificate(rustls::CertificateError::Expired),
    );
    assert_eq!(connect_failure(&LdapError::Io { source: certificate }), ConnectOutcome::TlsUntrusted);
    let other = io::Error::new(io::ErrorKind::InvalidData, rustls::Error::HandshakeNotComplete);
    assert_eq!(connect_failure(&LdapError::Io { source: other }), ConnectOutcome::TlsFailed);
    let foreign = io::Error::new(io::ErrorKind::InvalidData, "text");
    assert_eq!(connect_failure(&LdapError::Io { source: foreign }), ConnectOutcome::TlsFailed);
    assert_eq!(connect_failure(&tls_alert_error()), ConnectOutcome::TlsFailed);
    let name = rustls::pki_types::ServerName::try_from("bad name").err().ok_or("accepted")?;
    assert_eq!(connect_failure(&LdapError::DNSName { source: name }), ConnectOutcome::TlsFailed);
    assert_eq!(connect_failure(&LdapError::EndOfStream), ConnectOutcome::Protocol);
    assert_eq!(bind_failure(&LdapError::EndOfStream), ConnectOutcome::Protocol);
    Ok(())
}


#[tokio::test(flavor = "current_thread")]
async fn a_timeout_error_is_a_timeout_outcome() -> TestResult {
    let elapsed = tokio::time::timeout(Duration::ZERO, std::future::pending::<()>())
        .await
        .err()
        .ok_or("no timeout")?;
    assert_eq!(bind_failure(&LdapError::Timeout { elapsed }), ConnectOutcome::Timeout);
    let second = tokio::time::timeout(Duration::ZERO, std::future::pending::<()>())
        .await
        .err()
        .ok_or("no timeout")?;
    assert_eq!(connect_failure(&LdapError::Timeout { elapsed: second }), ConnectOutcome::Timeout);
    Ok(())
}


#[test]
fn result_codes_connect_kinds_and_replies_map_to_fixed_outcomes() -> TestResult {
    assert_eq!(judge_bind(0), Ok(()));
    assert_eq!(judge_bind(DENIED.into()), Err(ConnectOutcome::BindDenied));
    assert_eq!(judge_bind(UNWILLING.into()), Err(ConnectOutcome::BindOther));
    assert_eq!(judge_bind(1), Err(ConnectOutcome::BindOther));
    assert_eq!(connect_kind(io::ErrorKind::ConnectionRefused), ConnectOutcome::Refused);
    [
        io::ErrorKind::HostUnreachable,
        io::ErrorKind::NetworkUnreachable,
        io::ErrorKind::AddrNotAvailable,
        io::ErrorKind::TimedOut,
    ]
    .into_iter()
    .for_each(|kind| assert_eq!(connect_kind(kind), ConnectOutcome::Unreachable));
    assert_eq!(child_outcome(ChildError::Failed), ConnectOutcome::ChildFailed);
    assert_eq!(child_outcome(ChildError::Timeout), ConnectOutcome::Timeout);
    assert_eq!(child_outcome(ChildError::Program), ConnectOutcome::ProgramRefused);
    assert_eq!(child_outcome(ChildError::Unwaitable), ConnectOutcome::ChildUnwaitable);
    assert_eq!(reply_outcome(&Reply { text: OK_LABEL.to_owned() }), Ok(()));
    OUTCOMES.iter().for_each(|outcome| {
        let text = outcome.to_string();
        assert_eq!(reply_outcome(&Reply { text: text.clone() }), Err(*outcome));
        assert_eq!(outcome_from_label(&text), Some(*outcome));
    });
    assert_eq!(
        reply_outcome(&Reply {
            text: "invalidCredentials".to_owned()
        }),
        Err(ConnectOutcome::ChildFailed)
    );
    assert_eq!(outcome_from_label("ok"), None);
    Ok(())
}


#[test]
fn target_parsing_follows_the_settings_grammar() -> TestResult {
    assert_eq!(target_of("ldaps://dc.lab.test"), Ok(("dc.lab.test".to_owned(), DEFAULT_PORT)));
    assert_eq!(target_of("ldaps://10.0.0.5:3636"), Ok(("10.0.0.5".to_owned(), CUSTOM_PORT)));
    assert_eq!(target_of("ldaps://[::1]"), Err(ConnectOutcome::BadUrl));
    assert_eq!(target_of("ldaps://a:99999"), Err(ConnectOutcome::BadUrl));
    assert_eq!(decode_ca(&["!".to_owned()]), Err(ConnectOutcome::CaRefused));
    assert_eq!(decode_ca(&[]), Ok(Vec::new()));
    Ok(())
}


#[test]
fn the_bind_response_builder_writes_a_well_formed_message() -> TestResult {
    let bytes = bind_response(1, 0, "")?;
    assert_eq!(bytes.len(), usize::from(ldap_server::ENVELOPE_FIXED_BYTES) + ENVELOPE_HEADER_BYTES);
    assert!(bind_response(1, 0, &"x".repeat(TOO_LONG_DIAGNOSTIC)).is_err());
    Ok(())
}


const READABLE_MODE: u32 = 0o644;


const GENEROUS_MILLIS: u64 = 60_000;


const DOUBLE_TOTAL_MILLIS: u64 = 1_200;


const DEFAULT_PORT: u16 = 636;


const CUSTOM_PORT: u16 = 3_636;


const ENVELOPE_HEADER_BYTES: usize = 2;


const PRIVATE_MODE: u32 = 0o700;


const NESTING_DEPTH: usize = 20_000;


const HANG_GUARD_SECONDS: u64 = 120;


const PROC_POLLS: usize = 400;


const PROC_POLL_MILLIS: u64 = 25;


const MANY_CERTIFICATES: usize = 17;


const MAX_CERTIFICATES: usize = 16;


const PEM_LINE_BYTES: usize = 64;


const FILLERS: usize = 4;


const FILLER_MILLIS: u64 = 200;


const TENANT: &str = "lab";


pub fn nesting() -> Behaviour {
    Behaviour::Raw(nested_sequence(NESTING_DEPTH))
}


pub fn work_dir() -> Result<TempDir, Box<dyn Error>> {
    let exe = PathBuf::from(env!("CARGO_BIN_EXE_ad_export"));
    let parent = exe.parent().ok_or("no parent")?;
    Ok(tempfile::Builder::new()
        .permissions(PermissionsExt::from_mode(PRIVATE_MODE))
        .tempdir_in(parent)?)
}


pub fn real_isolation() -> Isolation {
    Isolation {
        prlimit: PathBuf::from(PRLIMIT_PROGRAM),
        program: PathBuf::from(env!("CARGO_BIN_EXE_ad_export")),
    }
}


pub fn entry_for(url: &str, ca_file: &Path) -> TenantEntry {
    TenantEntry {
        name: TENANT.to_owned(),
        snapshot_file: "/var/lib/ostyr/lab.json".to_owned(),
        ldaps_url: url.to_owned(),
        bind_dn: BIND_DN.to_owned(),
        base_dn: "DC=lab,DC=test".to_owned(),
        ca_file: ca_file.display().to_string(),
        bind_password: SecretRef("sops:lab.yaml#bind".to_owned()),
    }
}


pub fn pem_of(der: &[u8]) -> Result<String, Box<dyn Error>> {
    let lines = STANDARD
        .encode(der)
        .as_bytes()
        .chunks(PEM_LINE_BYTES)
        .map(|chunk| String::from_utf8(chunk.to_vec()))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n", lines.join("\n")))
}


pub fn write_ca(dir: &Path, name: &str, pem: &str) -> Result<PathBuf, Box<dyn Error>> {
    let path = dir.join(name);
    fs::write(&path, pem)?;
    fs::set_permissions(&path, PermissionsExt::from_mode(READABLE_MODE))?;
    Ok(path)
}


pub async fn isolated(case: Case, deadlines: Deadlines) -> Result<(Result<(), ConnectOutcome>, Server), Box<dyn Error>> {
    let dir = work_dir()?;
    let ca_file = write_ca(dir.path(), "ca.pem", &pem_of(case.trusted.first().ok_or("no CA")?)?)?;
    let server = start(Some(case.server_pki.server.clone()), case.behaviour).await?;
    let entry = entry_for(&format!("ldaps://{}:{}", case.host, server.port), &ca_file);
    let held = tokio::task::spawn_blocking(move || connect_and_bind(&real_isolation(), &entry, &password(), &deadlines));
    let outcome = tokio::time::timeout(Duration::from_secs(HANG_GUARD_SECONDS), held).await??;
    Ok((outcome, server))
}


#[tokio::test(flavor = "current_thread")]
async fn a_real_child_binds_and_reports_ok() -> TestResult {
    let (outcome, mut server) = isolated(good_case(accepting)?, generous()).await?;
    assert_eq!(outcome, Ok(()));
    assert!(server.seen.recv().await.is_some());
    Ok(())
}


#[tokio::test(flavor = "current_thread")]
async fn a_real_child_reports_each_refusal_by_label() -> TestResult {
    assert_eq!(isolated(good_case(denying)?, generous()).await?.0, Err(ConnectOutcome::BindDenied));
    assert_eq!(isolated(good_case(unwilling)?, generous()).await?.0, Err(ConnectOutcome::BindOther));
    let mut wrong_ca = good_case(accepting)?;
    wrong_ca.server_pki = loopback_pki()?;
    assert_eq!(isolated(wrong_ca, generous()).await?.0, Err(ConnectOutcome::TlsUntrusted));
    let mut slow = good_case(mute)?;
    slow.deadlines = generous();
    assert_eq!(
        isolated(slow, short(SHORT_MILLIS, GENEROUS_MILLIS, GENEROUS_MILLIS)).await?.0,
        Err(ConnectOutcome::Timeout)
    );
    Ok(())
}


#[tokio::test(flavor = "current_thread")]
async fn hostile_answers_kill_only_the_child_and_the_next_round_goes_on() -> TestResult {
    let nested_outcome = isolated(good_case(nesting)?, generous()).await?.0;
    assert!(
        matches!(nested_outcome, Err(ConnectOutcome::ChildFailed | ConnectOutcome::Protocol)),
        "{nested_outcome:?}"
    );
    let empty_outcome = isolated(good_case(empty_sequence)?, generous()).await?.0;
    assert!(
        matches!(empty_outcome, Err(ConnectOutcome::ChildFailed | ConnectOutcome::Protocol)),
        "{empty_outcome:?}"
    );
    assert_eq!(isolated(good_case(accepting)?, generous()).await?.0, Ok(()));
    Ok(())
}


#[tokio::test(flavor = "current_thread")]
async fn a_huge_length_header_followed_by_a_drip_ends_at_the_limit_or_the_deadline() -> TestResult {
    let outcome = isolated(good_case(dripping)?, short(GENEROUS_MILLIS, GENEROUS_MILLIS, DOUBLE_TOTAL_MILLIS))
        .await?
        .0;
    assert!(
        matches!(outcome, Err(ConnectOutcome::Timeout | ConnectOutcome::ChildFailed)),
        "{outcome:?}"
    );
    Ok(())
}


#[tokio::test(flavor = "current_thread")]
async fn nothing_is_spawned_for_a_refused_url_credential_or_ca() -> TestResult {
    let dir = work_dir()?;
    let pki = loopback_pki()?;
    let good_ca = write_ca(dir.path(), "good.pem", &pki.ca_pem)?;
    let nowhere = Isolation {
        prlimit: PathBuf::from("/nonexistent/prlimit"),
        program: PathBuf::from("/nonexistent/program"),
    };
    let ask = |entry: &TenantEntry, secret: &str| connect_and_bind(&nowhere, entry, &SecretString::from(secret), &generous());
    assert_eq!(ask(&entry_for("ldap://127.0.0.1:1", &good_ca), PASSWORD), Err(ConnectOutcome::BadUrl));
    assert_eq!(ask(&entry_for("ldaps://127.0.0.1:1", &good_ca), ""), Err(ConnectOutcome::BadCredential));
    assert_eq!(
        ask(&entry_for("ldaps://127.0.0.1:1", &good_ca), &"x".repeat(MAX_PASSWORD + 1)),
        Err(ConnectOutcome::BadCredential)
    );
    let mut no_dn = entry_for("ldaps://127.0.0.1:1", &good_ca);
    no_dn.bind_dn = String::new();
    assert_eq!(ask(&no_dn, PASSWORD), Err(ConnectOutcome::BadCredential));
    let many = write_ca(dir.path(), "many.pem", &pki.ca_pem.repeat(MANY_CERTIFICATES))?;
    assert_eq!(ask(&entry_for("ldaps://127.0.0.1:1", &many), PASSWORD), Err(ConnectOutcome::CaRefused));
    let sixteen = write_ca(dir.path(), "sixteen.pem", &pki.ca_pem.repeat(MAX_CERTIFICATES))?;
    assert_eq!(
        ask(&entry_for("ldaps://127.0.0.1:1", &sixteen), PASSWORD),
        Err(ConnectOutcome::ProgramRefused)
    );
    assert_eq!(
        ask(&entry_for("ldaps://127.0.0.1:1", &dir.path().join("absent.pem")), PASSWORD),
        Err(ConnectOutcome::CaRefused)
    );
    let request = bind_request(&entry_for("ldaps://127.0.0.1:1", &good_ca), &password(), &generous())?;
    assert_eq!(request.ca.len(), 1);
    Ok(())
}


#[tokio::test(flavor = "current_thread")]
async fn the_password_is_in_no_command_line_or_environment_of_a_running_bind_child() -> TestResult {
    let good = good_case(mute)?;
    let server = start(Some(good.server_pki.server.clone()), mute).await?;
    let request = request_for(LOOPBACK, server.port, &good.trusted, generous());
    let frame = encode_bind_frame(&request, PASSWORD, serde_json::to_vec)?;
    let (guard, _stdout) = spawn_child(&real_isolation(), &frame)?;
    let pid = guard.child.id();
    let started = (0..PROC_POLLS).any(|_| {
        std::thread::sleep(Duration::from_millis(PROC_POLL_MILLIS));
        fs::read(format!("/proc/{pid}/cmdline"))
            .is_ok_and(|bytes| bytes.windows(CHILD_ARGUMENT.len()).any(|window| window == CHILD_ARGUMENT.as_bytes()))
    });
    assert!(started);
    let cmdline = fs::read(format!("/proc/{pid}/cmdline"))?;
    let environ = fs::read(format!("/proc/{pid}/environ"))?;
    assert!(!cmdline.windows(PASSWORD.len()).any(|window| window == PASSWORD.as_bytes()));
    assert!(!environ.windows(PASSWORD.len()).any(|window| window == PASSWORD.as_bytes()));
    drop(guard);
    Ok(())
}


#[test]
fn the_default_isolation_names_prlimit_and_the_running_program() -> TestResult {
    assert_eq!(default_isolation()?.prlimit, PathBuf::from(PRLIMIT_PROGRAM));
    Ok(())
}


const LONG_BIND_MILLIS: u64 = 3_600_000;


const LABEL_LIMIT: usize = 100;


const SAN_COUNT: usize = 1_000;


const SAN_MARKER: &str = "marker-san-";


const REFERRAL: u8 = 10;


pub static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(tracing_subscriber::fmt().with_writer(std::io::sink).finish()));


#[derive(Clone)]
pub struct Capture(pub Arc<Mutex<Vec<u8>>>);


impl Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().map_err(|_| io::Error::other("poisoned"))?.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


pub fn marker_names() -> Result<Vec<SanType>, Box<dyn Error>> {
    (0..SAN_COUNT)
        .map(|index| Ok(SanType::DnsName(format!("{SAN_MARKER}{index}.example").try_into()?)))
        .collect()
}


pub fn no_certificate_config() -> Result<Arc<ServerConfig>, Box<dyn Error>> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    Ok(Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(rustls::server::ResolvesServerCertUsingSni::new())),
    ))
}


pub fn referral() -> Behaviour {
    Behaviour::Bind(REFERRAL, "ldap://evil.example/".to_owned())
}


pub fn plain_text_of(outcome: &ConnectOutcome) -> String {
    let source = std::error::Error::source(outcome).map_or(String::new(), |inner| inner.to_string());
    format!("{outcome} {outcome:?} {source}")
}


pub fn alert_case() -> Result<Case, Box<dyn Error>> {
    let fallback = good_case(accepting)?;
    let pki = loopback_pki()?;
    Ok(Case {
        server_pki: Pki {
            server: no_certificate_config()?,
            ..pki
        },
        ..fallback
    })
}


#[tokio::test(flavor = "current_thread")]
async fn no_marker_reaches_an_outcome_or_a_log_line_on_any_failure_path() -> TestResult {
    LazyLock::force(&ANCHOR);
    let captured = Capture(Arc::new(Mutex::new(Vec::new())));
    let sink = captured.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || sink.clone())
        .with_max_level(Level::TRACE)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    let many_names = make_pki(marker_names()?, false)?;
    let mut wrong_name = good_case(accepting)?;
    wrong_name.trusted = trusting(&many_names);
    wrong_name.server_pki = many_names;
    let cases = vec![
        good_case(denying)?,
        good_case(unwilling)?,
        good_case(referral)?,
        wrong_name,
        alert_case()?,
        good_case(empty_sequence)?,
    ];
    let mut texts = Vec::new();
    for case in cases {
        let outcome = outcome_of(case).await?;
        texts.push(outcome.err().map(|failure| plain_text_of(&failure)).ok_or("a refusal bound")?);
    }
    let plain = start(None, accepting).await?;
    let good = good_case(accepting)?;
    let request = request_for(LOOPBACK, plain.port, &good.trusted, generous());
    texts.push(
        open_session(&request, password())
            .await
            .err()
            .map(|failure| plain_text_of(&failure))
            .ok_or("plaintext bound")?,
    );
    assert!(texts.iter().all(|text| text.len() < LABEL_LIMIT));
    texts.push(String::from_utf8(captured.0.lock().map_err(|_| "poisoned")?.clone())?);
    texts.iter().for_each(|text| {
        [PASSWORD, DIAGNOSTIC, SAN_MARKER, "evil.example"]
            .iter()
            .for_each(|marker| assert!(!text.contains(marker), "{marker} in {text}"));
    });
    Ok(())
}


#[tokio::test(flavor = "current_thread")]
async fn a_server_alert_and_a_referral_have_their_own_fixed_outcomes() -> TestResult {
    assert_eq!(outcome_of(alert_case()?).await?, Err(ConnectOutcome::TlsFailed));
    assert_eq!(outcome_of(good_case(referral)?).await?, Err(ConnectOutcome::BindOther));
    Ok(())
}
