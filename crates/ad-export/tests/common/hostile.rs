use crate::search_server::{
    done_paged, entry_message, loopback_pki, message, octets, paged_control, reference_message, serve, tlv, Pki, Query, Step, TAG_DONE,
    TAG_ENUMERATED, TAG_SEQUENCE,
};
use crate::search_types::{Attributes, Handler};
use crate::types::TestResult;
use ad_export::collect::{search_domain_with, Collected};
use ad_export::directory::Deadlines;
use ad_export::frames::{decode_end, parse_frames, split_frame, END_FRAME_BYTES};
use ad_export::isolate::{Isolation, CHILD_AS_BYTES, PRLIMIT_PROGRAM};
use ad_export::outcome::{ConnectOutcome, SearchOutcome};
use ad_export::request::{limits_of, wire_limits, BindRequest, SearchRequest};
use ad_export::search::{default_caps, search_in_child};
use ad_export::settings::TenantEntry;
use ad_posture::limits::Limits;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use core_config::secret::SecretRef;
use rustix::net::sockopt::set_socket_linger;
use secrecy::SecretString;
use std::error::Error;
use std::fs;
use std::io::{self, Write};
use std::net::Ipv4Addr;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;
use tokio::net::TcpListener;
use tracing::{Dispatch, Level};


const BASE_DN: &str = "DC=lab,DC=test";


const BIND_DN: &str = "CN=ostyr-ro,CN=Users,DC=lab,DC=test";


const PASSWORD: &str = "marker-password-7f3a";


const GENEROUS_SECONDS: u64 = 60;


const HANG_GUARD_SECONDS: u64 = 120;


const SHORT_MILLIS: u64 = 700;


const PAGE_MILLIS: u64 = 2_100;


const GENEROUS_MILLIS: u64 = 60_000;


const LONG_PAGE_MILLIS: u64 = 7_000;


const VALUES_PAGE_MILLIS: u64 = 21_000;


const TAG_NULL: u8 = 0x05;


const TAG_PRIMITIVE_CONTEXT_ZERO: u8 = 0x80;


const INDEFINITE_LENGTH: u8 = 0x80;


const NINE_LENGTH_BYTES_FORM: u8 = 0x89;


const NINE_LENGTH_ZEROS: usize = 8;


const SECOND_MESSAGE_ID: u64 = 2;


const REFERRAL_CODE: u8 = 10;


const TWO_ENTRIES: usize = 2;


const FOREVER_SECONDS: u64 = 3_600;


const KIB: u64 = 1_024;


const PRIVATE_MODE: u32 = 0o700;


const READABLE_MODE: u32 = 0o644;


const PEM_LINE_BYTES: usize = 64;


const HUGE_STREAM_BYTES: usize = 400 * 1_024 * 1_024;


const FLOOD_MESSAGES: usize = 200_000;


const UNKNOWN_ID_OFFSET: u64 = 100;


const HONEST_VALUES: usize = 1_000_000;


const KILLING_VALUES: usize = 2_000_000;


const RESULT_CODES: [u8; 10] = [1, 3, 4, 10, 11, 50, 51, 52, 53, 80];


const MARKER: &str = "marker-hostile-5d2b";


const TAG_REFERRAL: u8 = 0xa3;


const TAG_EXTENDED: u8 = 0x78;


const TAG_NOTICE_NAME: u8 = 0x8a;


const NOTICE_CODE: u8 = 52;


const NOTICE_OID: &str = "1.3.6.1.4.1.1466.20036";


const PEAK_FILE_VARIABLE: &str = "HOSTILE_PEAKS_FILE";


const HOSTILE_HEADER: [u8; 6] = [0x30, 0x84, 0x7f, 0xff, 0xff, 0xff];


pub static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(tracing_subscriber::fmt().with_writer(io::sink).finish()));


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


fn text(value: &str) -> Vec<u8> {
    value.as_bytes().to_vec()
}


fn domain_entry(id: u64) -> Vec<u8> {
    entry_message(id, BASE_DN.as_bytes(), &[(text("objectClass"), vec![text("domainDNS")])])
}


fn deadlines(total: Duration) -> Deadlines {
    let long = Duration::from_secs(GENEROUS_SECONDS);
    Deadlines {
        connect: long,
        tls: long,
        bind: long,
        total,
    }
}


fn request_for(port: u16, pki: &Pki) -> SearchRequest {
    SearchRequest {
        bind: BindRequest {
            url: format!("ldaps://127.0.0.1:{port}"),
            dn: BIND_DN.to_owned(),
            ca: vec![STANDARD.encode(&pki.ca_der)],
            deadlines: deadlines(Duration::from_secs(GENEROUS_SECONDS)),
        },
        base_dn: BASE_DN.to_owned(),
        page_deadline: Duration::from_secs(GENEROUS_SECONDS),
        limits: wire_limits(&Limits::default()),
        caps: default_caps(),
    }
}


fn pem_of(der: &[u8]) -> Result<String, Box<dyn Error>> {
    let lines = STANDARD
        .encode(der)
        .as_bytes()
        .chunks(PEM_LINE_BYTES)
        .map(|chunk| String::from_utf8(chunk.to_vec()))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n", lines.join("\n")))
}


fn record_peak(case: &str, peak: u64) -> Result<(), Box<dyn Error>> {
    if let Some(path) = std::env::var_os(PEAK_FILE_VARIABLE) {
        let mut file = fs::OpenOptions::new().create(true).append(true).open(path)?;
        writeln!(file, "{case} child_peak_kib={peak}")?;
    }
    Ok(())
}


/// The real child through `search_domain_with` with the child's peak sampled: the parent's verdict and the peak in KiB.
async fn real(case: &str, handler: Handler, page_millis: u64, limits: Limits) -> Result<(Result<Collected, SearchOutcome>, u64), Box<dyn Error>> {
    let pki = loopback_pki()?;
    let directory = serve(pki.server.clone(), handler).await?;
    let exe = PathBuf::from(env!("CARGO_BIN_EXE_ad_export"));
    let dir = tempfile::Builder::new()
        .permissions(PermissionsExt::from_mode(PRIVATE_MODE))
        .tempdir_in(exe.parent().ok_or("no parent")?)?;
    let ca_file = dir.path().join("ca.pem");
    fs::write(&ca_file, pem_of(&pki.ca_der)?)?;
    fs::set_permissions(&ca_file, PermissionsExt::from_mode(READABLE_MODE))?;
    let entry = TenantEntry {
        name: "lab".to_owned(),
        snapshot_file: "/var/lib/ostyr/lab.json".to_owned(),
        ldaps_url: format!("ldaps://127.0.0.1:{}", directory.port),
        bind_dn: BIND_DN.to_owned(),
        base_dn: BASE_DN.to_owned(),
        ca_file: ca_file.display().to_string(),
        bind_password: SecretRef("sops:lab.yaml#bind".to_owned()),
    };
    let isolation = Isolation {
        prlimit: PathBuf::from(PRLIMIT_PROGRAM),
        program: exe,
    };
    let watcher = crate::peak::watch();
    let held = tokio::task::spawn_blocking(move || {
        search_domain_with(
            &isolation,
            &entry,
            &SecretString::from(PASSWORD),
            (
                &deadlines(Duration::from_secs(GENEROUS_SECONDS)),
                &limits,
                default_caps(),
                Duration::from_millis(page_millis),
            ),
        )
    });
    let verdict = tokio::time::timeout(Duration::from_secs(HANG_GUARD_SECONDS), held).await;
    let peak = crate::peak::finish(watcher)?;
    record_peak(case, peak)?;
    Ok((verdict??, peak))
}


fn timeout() -> SearchOutcome {
    SearchOutcome::Connect(ConnectOutcome::Timeout)
}


fn child_failed() -> SearchOutcome {
    SearchOutcome::Connect(ConnectOutcome::ChildFailed)
}


fn protocol() -> SearchOutcome {
    SearchOutcome::Connect(ConnectOutcome::Protocol)
}


fn forever() -> Step {
    Step::Sleep(Duration::from_secs(FOREVER_SECONDS))
}


fn verdict_of(outcome: &Result<Collected, SearchOutcome>) -> Result<SearchOutcome, Box<dyn Error>> {
    outcome.as_ref().err().copied().ok_or_else(|| "a snapshot was collected".into())
}


fn bounded(peak: u64) {
    assert!(peak <= CHILD_AS_BYTES / KIB, "child VmHWM {peak} KiB over the address-space limit");
}


#[tokio::test(flavor = "current_thread")]
async fn a_two_gib_length_then_a_stall_is_a_timeout_never_a_preallocation_abort() -> TestResult {
    let handler: Handler = Arc::new(|_query: &Query| vec![Step::Send(HOSTILE_HEADER.to_vec()), forever()]);
    let (outcome, peak) = real("a_header_then_stall", handler, SHORT_MILLIS, Limits::default()).await?;
    assert_eq!(verdict_of(&outcome)?, timeout());
    bounded(peak);
    Ok(())
}


#[tokio::test(flavor = "current_thread")]
async fn a_two_gib_length_then_streaming_bytes_ends_in_the_child_or_the_deadline() -> TestResult {
    let handler: Handler = Arc::new(|_query: &Query| vec![Step::Send(HOSTILE_HEADER.to_vec()), Step::Stream(HUGE_STREAM_BYTES), forever()]);
    let (outcome, peak) = real("a_header_then_stream", handler, LONG_PAGE_MILLIS, Limits::default()).await?;
    let verdict = verdict_of(&outcome)?;
    assert!(verdict == child_failed() || verdict == timeout(), "{verdict:?}");
    bounded(peak);
    Ok(())
}


#[tokio::test(flavor = "current_thread")]
async fn entries_under_an_unknown_message_id_flooding_end_at_the_page_deadline() -> TestResult {
    let handler: Handler = Arc::new(|query: &Query| {
        let one = entry_message(query.id + UNKNOWN_ID_OFFSET, b"CN=a", &[(text("objectClass"), vec![text("user")])]);
        let mut steps: Vec<Step> = (0..FLOOD_MESSAGES).map(|_| Step::Send(one.clone())).collect();
        steps.push(forever());
        steps
    });
    let (outcome, peak) = real("unknown_id_flood", handler, PAGE_MILLIS, Limits::default()).await?;
    assert_eq!(verdict_of(&outcome)?, timeout());
    bounded(peak);
    Ok(())
}


fn notice_of_disconnection() -> Vec<u8> {
    let body = [
        tlv(TAG_ENUMERATED, &[NOTICE_CODE]),
        octets(b""),
        octets(b""),
        tlv(TAG_NOTICE_NAME, NOTICE_OID.as_bytes()),
    ]
    .concat();
    message(0, &tlv(TAG_EXTENDED, &body), &[])
}


#[tokio::test(flavor = "current_thread")]
async fn a_notice_of_disconnection_is_dropped_by_the_library_so_only_the_close_or_the_deadline_ends_the_page() -> TestResult {
    let held: Handler = Arc::new(|query: &Query| vec![Step::Send(domain_entry(query.id)), Step::Send(notice_of_disconnection()), forever()]);
    let (outcome, _) = real("notice_then_stall", held, PAGE_MILLIS, Limits::default()).await?;
    assert_eq!(verdict_of(&outcome)?, timeout());
    let closed: Handler = Arc::new(|query: &Query| vec![Step::Send(domain_entry(query.id)), Step::Send(notice_of_disconnection()), Step::Close]);
    let (after_close, _) = real("notice_then_close", closed, GENEROUS_MILLIS, Limits::default()).await?;
    assert_eq!(verdict_of(&after_close)?, protocol());
    Ok(())
}


#[tokio::test(flavor = "current_thread")]
async fn a_fin_without_close_notify_and_a_reset_mid_page_are_protocol_failures() -> TestResult {
    let fin: Handler = Arc::new(|query: &Query| vec![Step::Send(domain_entry(query.id)), Step::Close]);
    let (by_fin, _) = real("fin_mid_page", fin, GENEROUS_MILLIS, Limits::default()).await?;
    assert_eq!(verdict_of(&by_fin)?, protocol());
    let reset: Handler = Arc::new(|query: &Query| vec![Step::Send(domain_entry(query.id)), Step::Reset]);
    let (by_reset, _) = real("rst_mid_page", reset, GENEROUS_MILLIS, Limits::default()).await?;
    assert_eq!(verdict_of(&by_reset)?, protocol());
    Ok(())
}


#[tokio::test(flavor = "current_thread")]
async fn a_reset_during_the_tls_handshake_is_tls_failed() -> TestResult {
    let pki = loopback_pki()?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let port = listener.local_addr()?.port();
    let acceptor = tokio::spawn(async move {
        if let Ok((stream, _)) = listener.accept().await {
            if let Err(error) = set_socket_linger(&stream, Some(Duration::ZERO)) {
                tracing::debug!(error = ?error, "the test listener could not set linger");
            }
        }
    });
    let request = request_for(port, &pki);
    let mut out = Vec::new();
    let held = search_in_child(&request, SecretString::from(PASSWORD), &mut out);
    tokio::time::timeout(Duration::from_secs(HANG_GUARD_SECONDS), held).await??;
    acceptor.await?;
    assert_eq!(
        parse_frames(&out, &limits_of(&request.limits)).map(|parsed| parsed.entries.len()),
        Err(SearchOutcome::Connect(ConnectOutcome::TlsFailed))
    );
    Ok(())
}


fn malformed_messages() -> Vec<(&'static str, Vec<u8>)> {
    let nine_length_bytes = [vec![TAG_SEQUENCE, NINE_LENGTH_BYTES_FORM], vec![0; NINE_LENGTH_ZEROS], vec![1]].concat();
    let done_with_primitive_controls = {
        let body = tlv(TAG_DONE, &[tlv(TAG_ENUMERATED, &[0]), octets(b""), octets(b"")].concat());
        tlv(
            TAG_SEQUENCE,
            &[
                crate::search_server::integer(SECOND_MESSAGE_ID),
                body,
                tlv(TAG_PRIMITIVE_CONTEXT_ZERO, &[]),
            ]
            .concat(),
        )
    };
    vec![
        ("empty_sequence", tlv(TAG_SEQUENCE, &[])),
        ("one_element", tlv(TAG_SEQUENCE, &crate::search_server::integer(1))),
        ("text_message_id", tlv(TAG_SEQUENCE, &[octets(b"A"), tlv(TAG_NULL, &[])].concat())),
        ("primitive_controls", done_with_primitive_controls),
        ("indefinite_length", vec![TAG_SEQUENCE, INDEFINITE_LENGTH]),
        ("nine_length_bytes", nine_length_bytes),
    ]
}


#[tokio::test(flavor = "current_thread")]
async fn malformed_ber_ends_as_protocol_or_the_deadline_never_a_hang() -> TestResult {
    let mut seen = Vec::new();
    for (name, bytes) in malformed_messages() {
        let handler: Handler = Arc::new(move |_query: &Query| vec![Step::Send(bytes.clone()), forever()]);
        let page_millis = if name == "nine_length_bytes" { PAGE_MILLIS } else { GENEROUS_MILLIS };
        let (outcome, peak) = real(name, handler, page_millis, Limits::default()).await?;
        bounded(peak);
        seen.push((name, verdict_of(&outcome)?));
    }
    let expected = vec![
        ("empty_sequence", protocol()),
        ("one_element", protocol()),
        ("text_message_id", protocol()),
        ("primitive_controls", protocol()),
        ("indefinite_length", protocol()),
        ("nine_length_bytes", timeout()),
    ];
    assert_eq!(seen, expected);
    Ok(())
}


fn many_values(count: usize) -> Handler {
    Arc::new(move |query: &Query| {
        let values: Vec<Vec<u8>> = (0..count).map(|_| vec![b'x']).collect();
        let attributes: Attributes = vec![(text("memberOf"), values)];
        vec![
            Step::Send(domain_entry(query.id)),
            Step::Send(entry_message(query.id, b"CN=big,DC=lab,DC=test", &attributes)),
            Step::Send(done_paged(query.id, 0, b"")),
        ]
    })
}


#[tokio::test(flavor = "current_thread")]
async fn one_entry_of_a_million_minimal_values_passes_and_two_million_kills_the_child() -> TestResult {
    let (honest, honest_peak) = real("values_1000000", many_values(HONEST_VALUES), VALUES_PAGE_MILLIS, Limits::default()).await?;
    bounded(honest_peak);
    assert_eq!(honest.map(|found| found.entries.len())?, TWO_ENTRIES);
    let (killed, killed_peak) = real("values_2000000", many_values(KILLING_VALUES), VALUES_PAGE_MILLIS, Limits::default()).await?;
    bounded(killed_peak);
    assert_eq!(verdict_of(&killed)?, child_failed());
    Ok(())
}


fn failing_page(code: u8, marker: &str) -> Handler {
    let held = marker.to_owned();
    Arc::new(move |query: &Query| match query.cookie.as_deref() {
        Some(cookie) if !cookie.is_empty() => {
            let body = [
                tlv(TAG_ENUMERATED, &[code]),
                octets(held.as_bytes()),
                octets(held.as_bytes()),
                tlv(TAG_REFERRAL, &octets(format!("ldap://{held}.test/DC=x").as_bytes())),
            ]
            .concat();
            vec![
                Step::Send(entry_message(
                    query.id,
                    format!("CN={held},{BASE_DN}").as_bytes(),
                    &[(text("objectClass"), vec![text("user")])],
                )),
                Step::Send(reference_message(query.id, &format!("ldap://{held}.test/DC=y"))),
                Step::Send(message(query.id, &tlv(TAG_DONE, &body), &paged_control(0, b""))),
            ]
        }
        _ => vec![Step::Send(domain_entry(query.id)), Step::Send(done_paged(query.id, 0, b"\x01"))],
    })
}


async fn in_process(handler: Handler) -> Result<(Vec<u8>, Limits), Box<dyn Error>> {
    let pki = loopback_pki()?;
    let directory = serve(pki.server.clone(), handler).await?;
    let request = request_for(directory.port, &pki);
    let mut out = Vec::new();
    let held = search_in_child(&request, SecretString::from(PASSWORD), &mut out);
    tokio::time::timeout(Duration::from_secs(HANG_GUARD_SECONDS), held).await??;
    Ok((out, limits_of(&request.limits)))
}


fn end_tally(out: &[u8]) -> Result<(u8, ad_export::frames::Tally), Box<dyn Error>> {
    let tail = out.get(out.len().checked_sub(END_FRAME_BYTES).ok_or("short")?..).ok_or("no tail")?;
    let (_, payload, _) = split_frame(tail).ok_or("no end frame")?;
    Ok(decode_end(payload).ok_or("bad end")?)
}


#[tokio::test(flavor = "current_thread")]
async fn each_page_result_code_fails_on_page_two_and_round_trips_in_the_end_frame() -> TestResult {
    for code in RESULT_CODES {
        let (out, limits) = in_process(failing_page(code, MARKER)).await?;
        assert_eq!(
            parse_frames(&out, &limits).map(|parsed| parsed.entries.len()),
            Err(SearchOutcome::ResultFailed),
            "rc {code}"
        );
        let (frame_code, tally) = end_tally(&out)?;
        assert_ne!(frame_code, 0);
        assert_eq!(tally.result_code, u64::from(code));
        assert_eq!(tally.references, 1);
    }
    Ok(())
}


#[tokio::test(flavor = "current_thread")]
async fn a_good_search_carries_result_code_zero() -> TestResult {
    let handler: Handler = Arc::new(|query: &Query| vec![Step::Send(domain_entry(query.id)), Step::Send(done_paged(query.id, 0, b""))]);
    let (out, _) = in_process(handler).await?;
    assert_eq!(end_tally(&out)?.1.result_code, 0);
    Ok(())
}


#[tokio::test(flavor = "current_thread")]
async fn no_marker_reaches_an_outcome_a_log_line_or_the_end_frame() -> TestResult {
    LazyLock::force(&ANCHOR);
    let captured = Capture(Arc::new(Mutex::new(Vec::new())));
    let sink = captured.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || sink.clone())
        .with_ansi(false)
        .with_max_level(Level::TRACE)
        .finish();
    let guard = tracing::subscriber::set_default(subscriber);
    let (out, limits) = in_process(failing_page(REFERRAL_CODE, MARKER)).await?;
    let outcome = parse_frames(&out, &limits).map(|parsed| parsed.entries.len());
    drop(guard);
    let failure = outcome.err().ok_or("no failure")?;
    let chain: &dyn Error = &failure;
    let shown: String = std::iter::successors(Some(chain), |&cause| cause.source())
        .map(|cause| format!("{cause} {cause:?}"))
        .collect::<Vec<_>>()
        .join(" ");
    let logged = String::from_utf8(captured.0.lock().map_err(|_| "poisoned")?.clone())?;
    let tail = out.get(out.len().checked_sub(END_FRAME_BYTES).ok_or("short")?..).ok_or("no tail")?;
    assert!(!shown.contains(MARKER) && !logged.contains(MARKER));
    assert!(!tail.windows(MARKER.len()).any(|window| window == MARKER.as_bytes()));
    assert!(logged.contains(&format!("result_code={REFERRAL_CODE}")), "{logged}");
    Ok(())
}
