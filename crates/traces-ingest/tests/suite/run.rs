use crate::common::types::TestResult;
use crate::stub::serve;
use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
use opentelemetry_proto::tonic::common::v1::{any_value::Value as AnyKind, AnyValue, KeyValue};
use opentelemetry_proto::tonic::trace::v1::{ResourceSpans, ScopeSpans, Span};
use prost::Message;
use siem_ingest::error::InsertClass;
use socket2::{Domain, Socket, Type};
use std::fs;
use std::io::{self, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tempfile::{tempdir, TempDir};
use traces_ingest::budget::{admit, Context, SpanBudget};
use traces_ingest::insert::RefusedSpan;
use traces_ingest::insert_cli::{insert_error_text, run_insert_cli, InsertCliError, INSERT_USAGE};
use traces_ingest::model::Limits;
use traces_ingest::model::{DropReason, Refusal};
use traces_ingest::run::{run_insert, run_insert_with, write_report, RunError, RunReport};
use traces_ingest::sampling::Sampling;
use traces_ingest::settings::load_traces_settings;


const NOW: u64 = 1_700_000_000_000_000_000;


const NANOS_PER_SECOND: u64 = 1_000_000_000;


const YEAR_SECONDS: u64 = 31_536_000;


const PASSWORD: &str = "TRACEPW-7c1d9a40";


const OK: &str = "200 OK";


const SERVER_ERROR: &str = "500 Internal Server Error";


const GATEWAY_TIMEOUT: &str = "504 Gateway Timeout";


const SERVICE_UNAVAILABLE: &str = "503 Service Unavailable";


const NOT_FOUND: &str = "404 Not Found";


const BAD_REQUEST: &str = "400 Bad Request";


const FORBIDDEN: &str = "403 Forbidden";


const PARSE_FAILURE: &str = "400 Bad Request\r\nX-ClickHouse-Exception-Code: 6";


const UNAUTHORIZED: &str = "401 Unauthorized";


const LATER_SECONDS: u64 = 100;


const LONG_TIMEOUT_MS: u64 = 300_000;


const SPAN_ID_BYTES: usize = 8;


const TRACE_ID_BYTES: usize = 16;


const SERVER_KIND: i32 = 2;


const SECOND: u8 = 2;


const REPORT_WRITES: usize = 64;


const SPANS: usize = 2;


const FIVE_SPANS: u8 = 5;


const SENT_BEFORE_FAILURE: usize = 2;


const NOT_UTF8: [u8; 2] = [0xff, 0xfe];


struct Rig {
    dir: TempDir,
    listener: TcpListener,
    settings: PathBuf,
}


fn rig() -> Result<Rig, Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    write_secret(dir.path().join("password"), format!("{PASSWORD}\n"))?;
    let settings = dir.path().join("settings.yaml");
    fs::write(
        &settings,
        format!(
            "url: http://127.0.0.1:{port}\nuser: ostyr\npassword_file: {}\ndatabase: ostyr\ntable: trace_spans\ntimeout_ms: {LONG_TIMEOUT_MS}\n",
            dir.path().join("password").display()
        ),
    )?;
    Ok(Rig { dir, listener, settings })
}


fn text(key: &str, value: &str) -> KeyValue {
    KeyValue {
        key: key.to_string(),
        value: Some(AnyValue {
            value: Some(AnyKind::StringValue(value.to_string())),
        }),
        ..Default::default()
    }
}


fn span(seed: u8, start: u64, trace_len: usize) -> Span {
    Span {
        trace_id: vec![seed; trace_len],
        span_id: vec![seed; SPAN_ID_BYTES],
        name: "op".to_string(),
        kind: SERVER_KIND,
        start_time_unix_nano: start,
        end_time_unix_nano: start + 1,
        attributes: vec![text("tenant", "evil")],
        ..Default::default()
    }
}


fn request(spans: Vec<Span>) -> Vec<u8> {
    ExportTraceServiceRequest {
        resource_spans: vec![ResourceSpans {
            scope_spans: vec![ScopeSpans { spans, ..Default::default() }],
            ..Default::default()
        }],
    }
    .encode_to_vec()
}


fn good() -> Vec<u8> {
    request(vec![span(1, NOW, TRACE_ID_BYTES), span(SECOND, NOW, TRACE_ID_BYTES)])
}


fn go(rig: &Rig, bytes: &[u8], tenant: &str) -> Result<RunReport, RunError> {
    run_insert(&rig.settings, bytes, tenant, &Sampling::default(), NOW, &|| Duration::ZERO)
}


fn untouched(listener: &TcpListener) -> Result<bool, Box<dyn std::error::Error>> {
    listener.set_nonblocking(true)?;
    Ok(listener.accept().is_err_and(|error| error.kind() == io::ErrorKind::WouldBlock))
}


fn joined<Output>(handle: std::thread::JoinHandle<io::Result<Output>>) -> Result<Output, Box<dyn std::error::Error>> {
    Ok(handle.join().map_err(|_| "server thread panicked")??)
}


struct FailAfter {
    left: usize,
}


struct Broken;


impl Write for Broken {
    fn write(&mut self, _bytes: &[u8]) -> io::Result<usize> {
        Err(io::Error::other("closed"))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


impl Write for FailAfter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.left == 0 {
            Err(io::Error::other("closed"))
        } else {
            self.left -= 1;
            Ok(bytes.len())
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


fn args(rig: &Rig, request_file: &str, sampling_file: &str, tenant: &str) -> Vec<String> {
    vec![
        rig.settings.display().to_string(),
        rig.dir.path().join(request_file).display().to_string(),
        rig.dir.path().join(sampling_file).display().to_string(),
        tenant.to_string(),
    ]
}


fn files(rig: &Rig, sampling: &[u8]) -> TestResult {
    fs::write(rig.dir.path().join("request.pb"), good())?;
    fs::write(rig.dir.path().join("sampling.yaml"), sampling)?;
    Ok(())
}


#[test]
fn one_batch_goes_with_the_key_in_a_header_only_and_the_tenant_from_the_argument() -> TestResult {
    let rig = rig()?;
    let server = serve(rig.listener.try_clone()?, vec![OK]);
    let report = go(&rig, &good(), "acme")?;
    assert_eq!(
        (report.rows, report.batches_planned, report.batches_sent, report.failed_batch),
        (SPANS, 1, 1, None)
    );
    let seen = joined(server)?;
    let one = seen.first().ok_or("no request")?;
    let head = one.lines().next().ok_or("no head")?;
    assert!(head.starts_with("POST /?query=INSERT"), "{head}");
    assert!(head.contains("%60ostyr%60.%60trace_spans%60"), "{head}");
    assert!(head.contains("input("), "{head}");
    assert!(!head.contains(PASSWORD));
    assert!(one.to_lowercase().contains(&format!("x-clickhouse-key: {}", PASSWORD.to_lowercase())));
    let body = one.split("\r\n\r\n").nth(1).ok_or("no body")?;
    assert_eq!(body.lines().count(), SPANS);
    assert!(body
        .lines()
        .all(|line| line.contains("\"tenant\":\"acme\"") && line.contains("\"attributes\":{\"tenant\":\"evil\"}")));
    Ok(())
}


#[test]
fn a_server_error_is_a_failed_first_batch() -> TestResult {
    let rig = rig()?;
    let server = serve(rig.listener.try_clone()?, vec![SERVER_ERROR]);
    let report = go(&rig, &good(), "acme")?;
    assert_eq!((report.batches_planned, report.batches_sent, report.failed_batch), (1, 0, Some(0)));
    joined(server)?;
    Ok(())
}


#[test]
fn a_refused_tenant_touches_nothing() -> TestResult {
    let rig = rig()?;
    let report = go(&rig, &good(), "-x")?;
    assert!(matches!(report.refusal, Some(Refusal::InvalidTenant(_))));
    assert_eq!((report.rows, report.batches_planned, report.batches_sent), (0, 0, 0));
    assert!(untouched(&rig.listener)?);
    Ok(())
}


#[test]
fn rows_out_of_the_time_window_send_nothing() -> TestResult {
    let rig = rig()?;
    let old = NOW - YEAR_SECONDS * NANOS_PER_SECOND;
    let bytes = request(vec![span(1, old, TRACE_ID_BYTES)]);
    let report = go(&rig, &bytes, "acme")?;
    assert_eq!(report.refused.get(&RefusedSpan::TimestampOutOfRange), Some(&1));
    assert_eq!(
        (report.rows, report.batches_planned, report.batches_sent, report.failed_batch),
        (1, 0, 0, None)
    );
    assert!(untouched(&rig.listener)?);
    Ok(())
}


#[test]
fn a_missing_password_file_is_a_sender_error_before_any_connection() -> TestResult {
    let rig = rig()?;
    fs::remove_file(rig.dir.path().join("password"))?;
    assert!(matches!(go(&rig, &good(), "acme"), Err(RunError::Send(_))));
    assert!(untouched(&rig.listener)?);
    Ok(())
}


#[test]
fn a_bad_settings_file_is_a_settings_error() -> TestResult {
    let rig = rig()?;
    fs::write(&rig.settings, "url: nope\n")?;
    assert!(matches!(go(&rig, &good(), "acme"), Err(RunError::Settings(_))));
    Ok(())
}


#[test]
fn the_report_lists_counts_only() -> TestResult {
    let rig = rig()?;
    let bytes = request(vec![span(1, NOW, TRACE_ID_BYTES), span(SECOND, NOW, 1)]);
    let server = serve(rig.listener.try_clone()?, vec![SERVER_ERROR]);
    let report = go(&rig, &bytes, "acme")?;
    joined(server)?;
    let mut out = Vec::new();
    write_report(&report, &mut out)?;
    let printed = String::from_utf8(out)?;
    assert!(printed.contains("tenant acme\nrows 1\nsampled_out 0\n"), "{printed}");
    assert!(printed.contains("dropped bad_id 1\n"), "{printed}");
    assert!(
        printed.contains("rate_limited 0\nbatches planned 1\nbatches sent 0\nfailed batch 0\n"),
        "{printed}"
    );
    let refused = go(&rig, &bytes, "-x")?;
    let mut again = Vec::new();
    write_report(&refused, &mut again)?;
    assert!(String::from_utf8(again)?.contains("request refused InvalidTenant"));
    let old = request(vec![span(1, NOW - YEAR_SECONDS * NANOS_PER_SECOND, TRACE_ID_BYTES)]);
    let mut third = Vec::new();
    write_report(&go(&rig, &old, "acme")?, &mut third)?;
    assert!(String::from_utf8(third)?.contains("refused timestamp_out_of_range 1\n"));
    assert!(write_report(&report, &mut Broken).is_err());
    Ok(())
}


#[test]
fn the_cli_inserts_and_reports() -> TestResult {
    let rig = rig()?;
    files(&rig, b"default_ratio: 1.0\n")?;
    let server = serve(rig.listener.try_clone()?, vec![OK]);
    let mut out = Vec::new();
    run_insert_cli(&args(&rig, "request.pb", "sampling.yaml", "acme"), NOW, &|| Duration::ZERO, &mut out)?;
    joined(server)?;
    assert!(String::from_utf8(out)?.contains("batches sent 1"));
    Ok(())
}


#[test]
fn the_cli_fails_after_the_report_when_a_batch_fails() -> TestResult {
    let rig = rig()?;
    files(&rig, b"default_ratio: 1.0\n")?;
    let server = serve(rig.listener.try_clone()?, vec![SERVER_ERROR]);
    let mut out = Vec::new();
    let error = run_insert_cli(&args(&rig, "request.pb", "sampling.yaml", "acme"), NOW, &|| Duration::ZERO, &mut out)
        .err()
        .ok_or("no error")?;
    joined(server)?;
    assert!(matches!(error, InsertCliError::BatchFailed(0)));
    assert!(String::from_utf8(out)?.contains("failed batch 0"));
    assert_eq!(insert_error_text(&error), "batch 0 failed, see the report");
    Ok(())
}


#[test]
fn the_cli_fails_after_the_report_when_the_request_is_refused() -> TestResult {
    let rig = rig()?;
    files(&rig, b"default_ratio: 1.0\n")?;
    let mut out = Vec::new();
    let error = run_insert_cli(&args(&rig, "request.pb", "sampling.yaml", "-x"), NOW, &|| Duration::ZERO, &mut out)
        .err()
        .ok_or("no error")?;
    assert!(matches!(error, InsertCliError::RequestRefused));
    assert!(String::from_utf8(out)?.contains("request refused InvalidTenant"));
    assert_eq!(insert_error_text(&error), "the request was refused, see the report");
    Ok(())
}


#[test]
fn the_cli_refuses_bad_input_with_fixed_texts() -> TestResult {
    let rig = rig()?;
    files(&rig, b"default_ratio: 1.0\n")?;
    let run = |arguments: &[String]| run_insert_cli(arguments, NOW, &|| Duration::ZERO, &mut Vec::new()).err();
    let usage = run(&[]).ok_or("no usage error")?;
    assert_eq!(insert_error_text(&usage), INSERT_USAGE);
    let missing_request = run(&args(&rig, "absent.pb", "sampling.yaml", "acme")).ok_or("no error")?;
    assert!(matches!(missing_request, InsertCliError::Request(_)));
    assert_eq!(insert_error_text(&missing_request), "the request file could not be read");
    let missing_sampling = run(&args(&rig, "request.pb", "absent.yaml", "acme")).ok_or("no error")?;
    assert!(matches!(missing_sampling, InsertCliError::SamplingFile(_)));
    assert_eq!(insert_error_text(&missing_sampling), "the sampling file is refused");
    fs::write(rig.dir.path().join("binary.yaml"), NOT_UTF8)?;
    let binary = run(&args(&rig, "request.pb", "binary.yaml", "acme")).ok_or("no error")?;
    assert!(matches!(binary, InsertCliError::SamplingText(_)));
    fs::write(rig.dir.path().join("wide.yaml"), "default_ratio: 2.0\n")?;
    let wide = run(&args(&rig, "request.pb", "wide.yaml", "acme")).ok_or("no error")?;
    assert!(matches!(wide, InsertCliError::Sampling(_)));
    assert_eq!(insert_error_text(&wide), "the sampling file is refused");
    fs::write(&rig.settings, "url: nope\n")?;
    let settings = run(&args(&rig, "request.pb", "sampling.yaml", "acme")).ok_or("no error")?;
    assert!(matches!(settings, InsertCliError::Run(_)));
    assert_eq!(insert_error_text(&settings), "the settings or the sender are refused");
    Ok(())
}


#[test]
fn the_cli_reports_a_broken_output() -> TestResult {
    let rig = rig()?;
    files(&rig, b"default_ratio: 1.0\n")?;
    let server = serve(rig.listener.try_clone()?, vec![OK]);
    let error = run_insert_cli(&args(&rig, "request.pb", "sampling.yaml", "acme"), NOW, &|| Duration::ZERO, &mut Broken)
        .err()
        .ok_or("no error")?;
    joined(server)?;
    assert!(matches!(error, InsertCliError::Output(_)));
    assert_eq!(insert_error_text(&error), "the report could not be written");
    Ok(())
}


#[test]
fn every_write_of_the_report_can_fail() -> TestResult {
    let report = RunReport {
        tenant: "acme".to_string(),
        rows: 1,
        dropped: [(DropReason::BadId, 1)].into_iter().collect(),
        sampled_out: 0,
        refusal: Some(Refusal::TooLarge { bytes: 1 }),
        refused: [(RefusedSpan::RowTooLarge, 1)].into_iter().collect(),
        batches_planned: 1,
        batches_sent: 0,
        failed_batch: Some(0),
        unsent_rows: 1,
        unknown_rows: 1,
        give_back_expired: 1,
        rate_limited: 1,
        failure: None,
        revoked: false,
    };
    let failures = (0..REPORT_WRITES)
        .filter(|left| write_report(&report, &mut FailAfter { left: *left }).is_err())
        .count();
    assert!(failures > 1 && failures < REPORT_WRITES);
    assert!(write_report(&report, &mut FailAfter { left: REPORT_WRITES }).is_ok());
    Ok(())
}


const LOWERED_SPANS: usize = 10;


fn shared(settings_file: &Path, budget: &SpanBudget, bytes: &[u8]) -> Result<RunReport, Box<dyn std::error::Error>> {
    let settings = load_traces_settings(settings_file)?;
    let sampling = Sampling::default();
    let context = Context {
        sampling: &sampling,
        budget,
        now_nanos: NOW,
        monotonic: &|| Duration::ZERO,
    };
    Ok(run_insert_with(&settings, bytes, "acme", &context, &|| Duration::ZERO, &|| true)?)
}


fn used(budget: &SpanBudget) -> Result<u64, Box<dyn std::error::Error>> {
    Ok(budget.state.lock().map_err(|_| "poisoned")?.used)
}


fn stays_charged(status: &'static str) -> TestResult {
    let rig = rig()?;
    let budget = SpanBudget::default();
    let server = serve(rig.listener.try_clone()?, vec![status]);
    let report = shared(&rig.settings, &budget, &good())?;
    joined(server)?;
    assert_eq!((report.unsent_rows, report.unknown_rows, report.give_back_expired), (SPANS, SPANS, 0));
    assert_eq!(used(&budget)?, SPANS as u64);
    Ok(())
}


#[test]
fn a_503_a_500_and_a_504_stay_charged() -> TestResult {
    stays_charged(SERVICE_UNAVAILABLE)?;
    stays_charged(SERVER_ERROR)?;
    stays_charged(GATEWAY_TIMEOUT)
}


#[test]
fn a_400_a_403_and_a_404_after_the_send_stay_charged() -> TestResult {
    stays_charged(BAD_REQUEST)?;
    stays_charged(PARSE_FAILURE)?;
    stays_charged(UNAUTHORIZED)?;
    stays_charged(FORBIDDEN)?;
    stays_charged(NOT_FOUND)
}


#[test]
fn a_reset_after_the_whole_body_was_read_stays_charged() -> TestResult {
    let rig = rig()?;
    let budget = SpanBudget::default();
    let listener = rig.listener.try_clone()?;
    let server = std::thread::spawn(move || -> io::Result<String> {
        let (mut stream, _) = listener.accept()?;
        crate::stub::read_request(&mut stream)
    });
    let report = shared(&rig.settings, &budget, &good())?;
    let received = server.join().map_err(|_| "server thread panicked")??;
    assert!(received.contains("INSERT"), "the body was received");
    assert_eq!(
        (report.unsent_rows, report.unknown_rows, report.failure),
        (SPANS, SPANS, Some(InsertClass::Unavailable))
    );
    assert_eq!(used(&budget)?, SPANS as u64);
    Ok(())
}


#[test]
fn a_refused_connection_is_given_back_and_a_retry_in_the_same_window_stores_everything() -> TestResult {
    let rig = rig()?;
    let budget = SpanBudget::default();
    let closed = Socket::new(Domain::IPV4, Type::STREAM, None)?;
    closed.bind(&SocketAddr::from((Ipv4Addr::LOCALHOST, 0)).into())?;
    let port = closed.local_addr()?.as_socket().ok_or("not an inet address")?.port();
    let refused_settings = format!(
        "url: http://127.0.0.1:{port}\nuser: ostyr\npassword_file: {}\ndatabase: ostyr\ntable: trace_spans\ntimeout_ms: {LONG_TIMEOUT_MS}\n",
        rig.dir.path().join("password").display()
    );
    let refused_settings_file = rig.dir.path().join("refused.yaml");
    fs::write(&refused_settings_file, refused_settings)?;
    let first = shared(&refused_settings_file, &budget, &good())?;
    assert_eq!(
        (first.unsent_rows, first.unknown_rows, first.failure),
        (SPANS, 0, Some(InsertClass::Unavailable))
    );
    assert_eq!(used(&budget)?, 0);
    let server = serve(rig.listener.try_clone()?, vec![OK]);
    let second = shared(&rig.settings, &budget, &good())?;
    joined(server)?;
    assert_eq!((second.batches_sent, second.unsent_rows, second.unknown_rows), (1, 0, 0));
    assert_eq!(used(&budget)?, SPANS as u64);
    Ok(())
}


#[test]
fn batches_never_sent_after_a_revocation_are_given_back() -> TestResult {
    let rig = rig()?;
    let budget = SpanBudget::default();
    let settings = load_traces_settings(&rig.settings)?;
    let sampling = Sampling::default();
    let context = Context {
        sampling: &sampling,
        budget: &budget,
        now_nanos: NOW,
        monotonic: &|| Duration::ZERO,
    };
    let report = run_insert_with(&settings, &good(), "acme", &context, &|| Duration::ZERO, &|| false)?;
    assert_eq!((report.revoked, report.unsent_rows, report.unknown_rows), (true, SPANS, 0));
    assert_eq!(used(&budget)?, 0);
    assert!(untouched(&rig.listener)?);
    Ok(())
}


#[test]
fn refused_rows_are_given_back() -> TestResult {
    let rig = rig()?;
    let budget = SpanBudget::default();
    let old = NOW - YEAR_SECONDS * NANOS_PER_SECOND;
    let report = shared(&rig.settings, &budget, &request(vec![span(1, old, TRACE_ID_BYTES)]))?;
    assert_eq!(report.refused.get(&RefusedSpan::TimestampOutOfRange), Some(&1));
    assert_eq!(used(&budget)?, 0);
    Ok(())
}


#[test]
fn an_encode_error_gives_every_charged_row_back() -> TestResult {
    let rig = rig()?;
    let budget = SpanBudget::default();
    let mut settings = load_traces_settings(&rig.settings)?;
    settings.limits.max_batch_rows = 0;
    let sampling = Sampling::default();
    let context = Context {
        sampling: &sampling,
        budget: &budget,
        now_nanos: NOW,
        monotonic: &|| Duration::ZERO,
    };
    let outcome = run_insert_with(&settings, &good(), "acme", &context, &|| Duration::ZERO, &|| true);
    assert!(outcome.is_err());
    assert_eq!(used(&budget)?, 0);
    Ok(())
}


fn with_limits(rig: &Rig, section: &str) -> TestResult {
    let mut text = fs::read_to_string(&rig.settings)?;
    text.push_str(section);
    fs::write(&rig.settings, text)?;
    Ok(())
}


#[test]
fn a_lowered_span_limit_from_the_settings_file_refuses_a_larger_request() -> TestResult {
    let rig = rig()?;
    with_limits(&rig, &format!("limits:\n  max_spans: {LOWERED_SPANS}\n"))?;
    let seeds = (1..).take(LOWERED_SPANS + 1).map(|seed: u8| span(seed, NOW, TRACE_ID_BYTES)).collect();
    let report = go(&rig, &request(seeds), "acme")?;
    assert!(matches!(report.refusal, Some(Refusal::TooManySpans { .. })));
    assert_eq!((report.rows, report.batches_sent), (0, 0));
    assert!(untouched(&rig.listener)?);
    Ok(())
}


#[test]
fn an_out_of_range_limit_is_a_settings_error_before_any_work() -> TestResult {
    let rig = rig()?;
    with_limits(&rig, "limits:\n  max_spans: 0\n")?;
    assert!(matches!(go(&rig, &good(), "acme"), Err(RunError::Settings(_))));
    assert!(untouched(&rig.listener)?);
    Ok(())
}


const OLD_SECONDS: u64 = 10;


#[test]
fn a_lowered_batch_row_limit_from_the_settings_file_splits_the_batches() -> TestResult {
    let rig = rig()?;
    with_limits(&rig, "limits:\n  max_batch_rows: 1\n")?;
    let server = serve(rig.listener.try_clone()?, vec![OK, OK]);
    let report = go(&rig, &good(), "acme")?;
    assert_eq!((report.rows, report.batches_planned, report.batches_sent), (SPANS, SPANS, SPANS));
    joined(server)?;
    Ok(())
}


#[test]
fn a_failed_third_batch_stops_the_sends_and_keeps_the_counts() -> TestResult {
    let rig = rig()?;
    with_limits(&rig, "limits:\n  max_batch_rows: 1\n")?;
    let server = serve(rig.listener.try_clone()?, vec![OK, OK, SERVER_ERROR]);
    let spans = (1..=FIVE_SPANS).map(|seed| span(seed, NOW, TRACE_ID_BYTES)).collect();
    let report = go(&rig, &request(spans), "acme")?;
    assert_eq!(
        (report.rows, report.batches_planned, report.batches_sent, report.failed_batch),
        (
            usize::from(FIVE_SPANS),
            usize::from(FIVE_SPANS),
            SENT_BEFORE_FAILURE,
            Some(SENT_BEFORE_FAILURE)
        )
    );
    assert_eq!(joined(server)?.len(), SENT_BEFORE_FAILURE + 1);
    Ok(())
}


#[test]
fn a_lowered_retention_from_the_settings_file_refuses_older_spans() -> TestResult {
    let rig = rig()?;
    with_limits(&rig, "limits:\n  retention_seconds: 1\n")?;
    let old = request(vec![span(1, NOW - OLD_SECONDS * NANOS_PER_SECOND, TRACE_ID_BYTES)]);
    let report = go(&rig, &old, "acme")?;
    assert_eq!(report.refused.get(&RefusedSpan::TimestampOutOfRange), Some(&1));
    assert_eq!((report.batches_planned, report.batches_sent), (0, 0));
    assert!(untouched(&rig.listener)?);
    Ok(())
}


#[test]
fn the_cli_names_the_refused_limit_and_never_the_password() -> TestResult {
    let rig = rig()?;
    files(&rig, b"default_ratio: 1.0\n")?;
    with_limits(&rig, "limits:\n  max_batch_rows: 0\n")?;
    let error = run_insert_cli(
        &args(&rig, "request.pb", "sampling.yaml", "acme"),
        NOW,
        &|| Duration::ZERO,
        &mut Vec::new(),
    )
    .err()
    .ok_or("no error")?;
    let text = insert_error_text(&error);
    assert_eq!(text, "limits.max_batch_rows must be within 1..=25000");
    assert!(!text.contains(PASSWORD) && !text.contains("password"));
    assert!(untouched(&rig.listener)?);
    Ok(())
}


#[cfg(unix)]
const SECRET_MODE: u32 = 0o600;


#[cfg(unix)]
fn write_secret(path: impl AsRef<std::path::Path>, content: impl AsRef<[u8]>) -> std::io::Result<()> {
    std::fs::write(path.as_ref(), content)?;
    std::fs::set_permissions(path.as_ref(), std::os::unix::fs::PermissionsExt::from_mode(SECRET_MODE))
}


#[cfg(not(unix))]
fn write_secret(path: impl AsRef<std::path::Path>, content: impl AsRef<[u8]>) -> std::io::Result<()> {
    std::fs::write(path.as_ref(), content)
}


#[test]
fn a_timed_out_batch_stays_charged_and_is_named_in_the_report() -> TestResult {
    let rig = rig()?;
    let budget = SpanBudget::default();
    let server = serve(rig.listener.try_clone()?, vec![GATEWAY_TIMEOUT]);
    let report = shared(&rig.settings, &budget, &good())?;
    joined(server)?;
    assert_eq!((report.unsent_rows, report.unknown_rows, report.give_back_expired), (SPANS, SPANS, 0));
    assert_eq!(used(&budget)?, SPANS as u64);
    let mut text = Vec::new();
    write_report(&report, &mut text)?;
    assert!(String::from_utf8(text)?.contains(&format!("outcome_unknown {SPANS}")));
    Ok(())
}


#[test]
fn a_give_back_after_the_window_ended_is_dropped_and_reported() -> TestResult {
    let rig = rig()?;
    let budget = SpanBudget::default();
    let settings = load_traces_settings(&rig.settings)?;
    let sampling = Sampling::default();
    let context = Context {
        sampling: &sampling,
        budget: &budget,
        now_nanos: NOW,
        monotonic: &|| Duration::ZERO,
    };
    let roll = || {
        admit(&budget, &Limits::default(), &|| Duration::from_secs(LATER_SECONDS), 0);
        false
    };
    let report = run_insert_with(&settings, &good(), "acme", &context, &|| Duration::ZERO, &roll)?;
    assert_eq!((report.unsent_rows, report.give_back_expired), (SPANS, SPANS as u64));
    assert_eq!(used(&budget)?, 0);
    Ok(())
}


const STRAY_BODY: &str = "abcdef";


const STRAY_BODY_SPLIT: usize = 3;


const STRAY_CAP: usize = 64;


const STRAY_HANG_GUARD_SECONDS: u64 = 20;


#[test]
fn a_stray_connection_closed_early_does_not_use_up_the_scripted_answer() -> TestResult {
    let rig = rig()?;
    let stray = std::net::TcpStream::connect(rig.listener.local_addr()?)?;
    drop(stray);
    let server = serve(rig.listener.try_clone()?, vec![OK]);
    let mut client = std::net::TcpStream::connect(rig.listener.local_addr()?)?;
    let head = format!("POST / HTTP/1.1\r\nContent-Length: {}\r\n\r\n", STRAY_BODY.len());
    client.write_all(head.as_bytes())?;
    client.write_all(STRAY_BODY.get(..STRAY_BODY_SPLIT).ok_or("split")?.as_bytes())?;
    client.write_all(STRAY_BODY.get(STRAY_BODY_SPLIT..).ok_or("split")?.as_bytes())?;
    client.set_read_timeout(Some(Duration::from_secs(STRAY_HANG_GUARD_SECONDS)))?;
    let mut answer = String::new();
    let outcome = std::io::Read::read_to_string(&mut client, &mut answer);
    assert!(outcome.is_ok(), "the stub never answered: {outcome:?}");
    let seen = joined(server)?;
    assert!(answer.starts_with("HTTP/1.1 200"), "answer was {answer:?}");
    assert_eq!(seen.len(), 1);
    assert!(seen.iter().all(|request| request.ends_with(STRAY_BODY)));
    Ok(())
}


#[test]
fn a_request_cut_before_its_whole_body_is_reported_incomplete() -> TestResult {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let mut client = std::net::TcpStream::connect(listener.local_addr()?)?;
    let head = format!("POST / HTTP/1.1\r\nContent-Length: {}\r\n\r\n", STRAY_BODY.len());
    client.write_all(head.as_bytes())?;
    client.write_all(STRAY_BODY.get(..STRAY_BODY_SPLIT).ok_or("split")?.as_bytes())?;
    drop(client);
    let (mut stream, _) = listener.accept()?;
    let (request, complete) = crate::stub::read_checked(&mut stream)?;
    assert!(!complete);
    assert!(request.ends_with("abc"));
    Ok(())
}


#[test]
fn only_strays_exhaust_the_accept_cap_with_an_error() -> TestResult {
    let rig = rig()?;
    let strays = (0..STRAY_CAP)
        .map(|_| std::net::TcpStream::connect(rig.listener.local_addr()?))
        .collect::<Result<Vec<_>, io::Error>>()?;
    drop(strays);
    let server = serve(rig.listener.try_clone()?, vec![OK]);
    assert!(server.join().map_err(|_| "panicked")?.is_err());
    Ok(())
}
