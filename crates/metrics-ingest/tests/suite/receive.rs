#![cfg(unix)]


use crate::common::types::TestResult;
use crate::stub::serve;
use metrics_ingest::cardinality::CardinalityState;
use metrics_ingest::insert::EncodeError;
use metrics_ingest::model::Limits;
use metrics_ingest::receive::{
    class_of, decoded_points, error_reply, error_text, receive_export, run_insert_with, Exported, ReceiveError, STATUS_BAD_REQUEST, STATUS_INTERNAL,
    STATUS_OK, STATUS_TOO_LARGE, STATUS_UNAUTHORIZED, STATUS_UNAVAILABLE,
};
use metrics_ingest::send::{before_send, failure_of, failure_reason, was_sent, SendError, CREDENTIALS_CODE, GRANT_CODE};
use metrics_ingest::settings::{load_settings, MetricsSettings, SettingsError};
use opentelemetry_proto::tonic::collector::metrics::v1::{ExportMetricsServiceRequest, ExportMetricsServiceResponse};
use opentelemetry_proto::tonic::metrics::v1::{
    metric::Data, number_data_point::Value as NumberKind, AggregationTemporality, Gauge, Metric, NumberDataPoint, ResourceMetrics, ScopeMetrics, Sum,
};
use prost::Message;
use siem_ingest::error::InsertClass;
use std::cell::Cell;
use std::fs;
use std::io;
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread::spawn;
use std::time::Duration;
use tempfile::{tempdir, TempDir};


const NOW: u64 = 1_700_000_000_000_000_000;


const LONG_TIMEOUT_MS: u64 = 300_000;


const SECRET_MODE: u32 = 0o600;


const OK: &str = "200 OK";


const SERVER_ERROR: &str = "500 Internal Server Error";


const GATEWAY_TIMEOUT: &str = "504 Gateway Timeout";


const NOT_FOUND: &str = "404 Not Found";


const FORBIDDEN: &str = "403 Forbidden";


const VIEW_DENIED: &str = "403 Forbidden\r\nX-ClickHouse-Exception-Code: 497";


const BAD_PASSWORD: &str = "403 Forbidden\r\nX-ClickHouse-Exception-Code: 516";


const MARKER: &str = "METRICPW-marker-7731";


const WIDE_BATCH: usize = 100;


const ONE_PER_BATCH: usize = 1;


const PAIR: u8 = 2;


const THREE: u8 = 3;


const UNSENT_PAIR: u64 = 2;


const SIX: u8 = 6;


const LOWERED_REQUEST_BYTES: usize = 8;


const NOT_PROTOBUF: [u8; 3] = [u8::MAX; 3];


const YEAR_NANOS: u64 = 31_536_000_000_000_000;


struct Rig {
    _dir: TempDir,
    listener: TcpListener,
    settings: MetricsSettings,
    password: PathBuf,
}


fn rig(batch_rows: usize) -> Result<Rig, Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let password = dir.path().join("password");
    fs::write(&password, format!("{MARKER}\n"))?;
    fs::set_permissions(&password, std::os::unix::fs::PermissionsExt::from_mode(SECRET_MODE))?;
    let file = dir.path().join("settings.yaml");
    fs::write(
        &file,
        format!(
            "url: http://127.0.0.1:{port}\nuser: ostyr\npassword_file: {}\ndatabase: ostyr\ntable: metric_samples\ntimeout_ms: {LONG_TIMEOUT_MS}\nlimits:\n  \
             max_batch_rows: {batch_rows}\n",
            password.display()
        ),
    )?;
    let settings = load_settings(&file)?;
    Ok(Rig {
        _dir: dir,
        listener,
        settings,
        password,
    })
}


fn gauge(name: &str, seed: u8, stamp: u64) -> Metric {
    Metric {
        name: name.to_string(),
        data: Some(Data::Gauge(Gauge {
            data_points: vec![NumberDataPoint {
                time_unix_nano: stamp,
                value: Some(NumberKind::AsDouble(f64::from(seed))),
                ..Default::default()
            }],
        })),
        ..Default::default()
    }
}


fn delta_sum() -> Metric {
    Metric {
        name: "requests".to_string(),
        data: Some(Data::Sum(Sum {
            data_points: vec![NumberDataPoint {
                time_unix_nano: NOW,
                value: Some(NumberKind::AsInt(1)),
                ..Default::default()
            }],
            aggregation_temporality: AggregationTemporality::Delta as i32,
            is_monotonic: true,
        })),
        ..Default::default()
    }
}


fn request(metrics: Vec<Metric>) -> Vec<u8> {
    ExportMetricsServiceRequest {
        resource_metrics: vec![ResourceMetrics {
            scope_metrics: vec![ScopeMetrics {
                metrics,
                ..Default::default()
            }],
            ..Default::default()
        }],
    }
    .encode_to_vec()
}


fn gauges(count: u8) -> Vec<u8> {
    request((1..=count).map(|seed| gauge(&format!("m{seed}"), seed, NOW)).collect())
}


fn exchange(settings: &MetricsSettings, bytes: &[u8], admitted: &dyn Fn() -> bool) -> Exported {
    receive_export(
        settings,
        bytes,
        "acme",
        &Mutex::new(CardinalityState::default()),
        NOW,
        &|| Duration::ZERO,
        admitted,
    )
}


fn go(rig: &Rig, bytes: &[u8], admitted: &dyn Fn() -> bool) -> Exported {
    exchange(&rig.settings, bytes, admitted)
}


fn partial(exported: &Exported) -> Result<(i64, String), Box<dyn std::error::Error>> {
    let decoded = ExportMetricsServiceResponse::decode(exported.reply.body.as_slice())?;
    let found = decoded.partial_success.ok_or("no partial success")?;
    Ok((found.rejected_data_points, found.error_message))
}


fn untouched(listener: &TcpListener) -> Result<bool, Box<dyn std::error::Error>> {
    listener.set_nonblocking(true)?;
    Ok(listener.accept().is_err_and(|error| error.kind() == io::ErrorKind::WouldBlock))
}


fn joined<Output>(handle: std::thread::JoinHandle<io::Result<Output>>) -> Result<Output, Box<dyn std::error::Error>> {
    Ok(handle.join().map_err(|_| "server thread panicked")??)
}


#[test]
fn a_stored_export_is_200_with_no_partial_success_and_its_counts() -> TestResult {
    let rig = rig(WIDE_BATCH)?;
    let server = serve(rig.listener.try_clone()?, vec![OK]);
    let exported = go(&rig, &gauges(PAIR), &|| true);
    let seen = joined(server)?;
    assert_eq!((exported.reply.status, exported.reply.retry_after), (STATUS_OK, false));
    assert_eq!(exported.reply.content_type, "application/x-protobuf");
    assert_eq!(
        ExportMetricsServiceResponse::decode(exported.reply.body.as_slice())?.partial_success,
        None
    );
    assert_eq!((exported.counts.stored, exported.counts.rejected), (u64::from(PAIR), 0));
    assert!(seen.iter().all(|body| body.contains("\"tenant\":\"acme\"")));
    Ok(())
}


#[test]
fn reserved_and_delta_metrics_are_rejected_by_name_and_never_sent() -> TestResult {
    let rig = rig(WIDE_BATCH)?;
    let server = serve(rig.listener.try_clone()?, vec![OK]);
    let mixed = request(vec![
        gauge("kept", 1, NOW),
        gauge("ostyr.synthetic.check.up", 1, NOW),
        gauge("OSTYR.x", 1, NOW),
        delta_sum(),
    ]);
    let exported = go(&rig, &mixed, &|| true);
    let seen = joined(server)?;
    let (rejected, message) = partial(&exported)?;
    assert_eq!(rejected, i64::from(THREE));
    assert!(
        message.contains("reserved_name 2") && message.contains("delta_temporality 1"),
        "{message}"
    );
    assert_eq!(seen.iter().map(|body| body.matches("\"metric\"").count()).sum::<usize>(), 1);
    assert!(seen.iter().all(|body| !body.contains("ostyr.synthetic") && !body.contains("OSTYR")));
    Ok(())
}


#[test]
fn a_failure_after_a_stored_batch_is_200_with_the_unsent_rows_counted() -> TestResult {
    let rig = rig(ONE_PER_BATCH)?;
    let server = serve(rig.listener.try_clone()?, vec![OK, SERVER_ERROR]);
    let exported = go(&rig, &gauges(SIX), &|| true);
    joined(server)?;
    assert_eq!(exported.reply.status, STATUS_OK);
    let (rejected, message) = partial(&exported)?;
    assert_eq!(rejected, i64::from(SIX) - 1);
    assert!(message.contains("not confirmed 5"), "{message}");
    assert!(!message.contains(MARKER));
    assert_eq!(
        (exported.counts.stored, exported.counts.rejected, exported.counts.unknown),
        (1, u64::from(SIX) - UNSENT_PAIR, 1)
    );
    Ok(())
}


#[test]
fn nothing_stored_is_503_with_retry_after_for_an_unavailable_store_and_500_for_a_refusal() -> TestResult {
    let rig = rig(ONE_PER_BATCH)?;
    let down = serve(rig.listener.try_clone()?, vec![SERVER_ERROR]);
    let first = go(&rig, &gauges(PAIR), &|| true);
    joined(down)?;
    assert_eq!((first.reply.status, first.reply.retry_after), (STATUS_UNAVAILABLE, true));
    assert_eq!((first.counts.stored, first.counts.rejected, first.counts.unknown), (0, 1, 1));
    let timing_out = serve(rig.listener.try_clone()?, vec![GATEWAY_TIMEOUT]);
    let slow = go(&rig, &gauges(PAIR), &|| true);
    joined(timing_out)?;
    assert_eq!((slow.reply.status, slow.reply.retry_after), (STATUS_UNAVAILABLE, true));
    let missing = serve(rig.listener.try_clone()?, vec![NOT_FOUND]);
    let rejected = go(&rig, &gauges(PAIR), &|| true);
    joined(missing)?;
    assert_eq!(rejected.reply.status, STATUS_INTERNAL);
    assert_eq!((rejected.counts.stored, rejected.counts.rejected, rejected.counts.unknown), (0, 1, 1));
    let bad_rows = serve(rig.listener.try_clone()?, vec!["400 Bad Request\r\nX-ClickHouse-Exception-Code: 27"]);
    let refused = go(&rig, &gauges(PAIR), &|| true);
    joined(bad_rows)?;
    assert_eq!((refused.reply.status, refused.reply.retry_after), (STATUS_INTERNAL, false));
    assert_eq!((refused.counts.stored, refused.counts.rejected, refused.counts.unknown), (0, 1, 1));
    assert!(!String::from_utf8_lossy(&refused.reply.body).contains(MARKER));
    Ok(())
}


#[test]
fn a_500_with_code_252_and_nothing_stored_is_503_with_retry_after() -> TestResult {
    let rig = rig(ONE_PER_BATCH)?;
    let server = serve(
        rig.listener.try_clone()?,
        vec!["500 Internal Server Error\r\nX-ClickHouse-Exception-Code: 252"],
    );
    let run = go(&rig, &gauges(PAIR), &|| true);
    joined(server)?;
    assert_eq!((run.reply.status, run.reply.retry_after), (STATUS_UNAVAILABLE, true));
    assert_eq!(run.counts.stored, 0);
    Ok(())
}


#[test]
fn every_failure_after_the_send_counts_the_attempted_batch_unknown_and_the_unsent_rows_rejected() -> TestResult {
    let rig = rig(ONE_PER_BATCH)?;
    let statuses = [
        "400 Bad Request\r\nX-ClickHouse-Exception-Code: 6",
        NOT_FOUND,
        VIEW_DENIED,
        BAD_PASSWORD,
        SERVER_ERROR,
        "400 Bad Request",
    ];
    statuses.iter().try_for_each(|status| -> TestResult {
        let server = serve(rig.listener.try_clone()?, vec![status]);
        let run = go(&rig, &gauges(THREE), &|| true);
        joined(server)?;
        assert_eq!(
            (run.counts.stored, run.counts.rejected, run.counts.unknown),
            (0, UNSENT_PAIR, 1),
            "{status}"
        );
        Ok(())
    })?;
    Ok(())
}


#[test]
fn a_view_failure_after_the_raw_rows_are_written_is_a_retryable_503_with_the_rows_unknown() -> TestResult {
    let rig = rig(ONE_PER_BATCH)?;
    let server = serve(rig.listener.try_clone()?, vec![VIEW_DENIED]);
    let first = go(&rig, &gauges(PAIR), &|| true);
    joined(server)?;
    assert_eq!((first.reply.status, first.reply.retry_after), (STATUS_UNAVAILABLE, true));
    assert_eq!((first.counts.stored, first.counts.unknown), (0, 1));
    assert!(!String::from_utf8_lossy(&first.reply.body).contains(MARKER));
    let plain = serve(rig.listener.try_clone()?, vec![FORBIDDEN]);
    let second = go(&rig, &gauges(PAIR), &|| true);
    joined(plain)?;
    assert_eq!((second.reply.status, second.counts.unknown), (STATUS_UNAVAILABLE, 1));
    let later = serve(rig.listener.try_clone()?, vec![OK, VIEW_DENIED]);
    let partial_run = go(&rig, &gauges(PAIR), &|| true);
    joined(later)?;
    assert_eq!(
        (partial_run.reply.status, partial_run.counts.stored, partial_run.counts.unknown),
        (STATUS_OK, 1, 1)
    );
    Ok(())
}


#[test]
fn a_refused_credential_is_a_retryable_503_with_the_rows_unknown() -> TestResult {
    let rig = rig(ONE_PER_BATCH)?;
    let server = serve(rig.listener.try_clone()?, vec![BAD_PASSWORD]);
    let refused = go(&rig, &gauges(PAIR), &|| true);
    joined(server)?;
    assert_eq!((refused.reply.status, refused.reply.retry_after), (STATUS_UNAVAILABLE, true));
    assert_eq!((refused.counts.stored, refused.counts.unknown), (0, 1));
    assert_eq!(
        failure_of(InsertClass::Unauthorized, Some(CREDENTIALS_CODE)).to_string(),
        "batch refused: the server refused the credentials, or a credentialed source behind a view"
    );
    assert_eq!(failure_reason(&SendError::Grant), Some("the server denied a grant"));
    assert_eq!(
        failure_reason(&SendError::Credentials),
        Some("the server refused the credentials, or a credentialed source behind a view")
    );
    assert_eq!(failure_reason(&SendError::Settings(SettingsError::User)), None);
    assert!(matches!(failure_of(InsertClass::Unauthorized, Some(GRANT_CODE)), SendError::Grant));
    assert!(matches!(
        failure_of(InsertClass::Unauthorized, Some(1)),
        SendError::Failed(InsertClass::Unauthorized)
    ));
    assert!(matches!(
        failure_of(InsertClass::Unauthorized, None),
        SendError::Failed(InsertClass::Unauthorized)
    ));
    assert!(matches!(
        failure_of(InsertClass::Rejected, Some(CREDENTIALS_CODE)),
        SendError::Failed(InsertClass::Rejected)
    ));
    assert_eq!(class_of(&SendError::Credentials), Some(InsertClass::Unauthorized));
    assert_eq!(class_of(&SendError::Grant), Some(InsertClass::Unauthorized));
    Ok(())
}


#[test]
fn a_sender_removed_before_the_first_batch_is_401_and_nothing_is_sent() -> TestResult {
    let rig = rig(ONE_PER_BATCH)?;
    let exported = go(&rig, &gauges(PAIR), &|| false);
    assert_eq!(exported.reply.status, STATUS_UNAUTHORIZED);
    assert!(untouched(&rig.listener)?);
    Ok(())
}


#[test]
fn a_sender_removed_between_batches_stops_the_sends_and_counts_the_rest() -> TestResult {
    let rig = rig(ONE_PER_BATCH)?;
    let server = serve(rig.listener.try_clone()?, vec![OK]);
    let asked = Cell::new(u8::MIN);
    let admitted = || {
        asked.set(asked.get() + 1);
        asked.get() == 1
    };
    let decoded = metrics_ingest::decode::decode_request(&gauges(SIX), "acme", &rig.settings.limits, &mut CardinalityState::default());
    let report = run_insert_with(&rig.settings, decoded, NOW, &|| Duration::ZERO, &admitted)?;
    joined(server)?;
    assert!(report.revoked);
    assert_eq!((report.batches_sent, report.unsent_rows), (1, usize::from(SIX) - 1));
    Ok(())
}


#[test]
fn a_sender_removed_after_a_stored_batch_still_gets_a_partial_200() -> TestResult {
    let rig = rig(ONE_PER_BATCH)?;
    let server = serve(rig.listener.try_clone()?, vec![OK]);
    let asked = Cell::new(u8::MIN);
    let admitted = || {
        asked.set(asked.get() + 1);
        asked.get() == 1
    };
    let exported = go(&rig, &gauges(SIX), &admitted);
    joined(server)?;
    assert_eq!(exported.reply.status, STATUS_OK);
    assert_eq!((exported.counts.stored, exported.counts.rejected), (1, u64::from(SIX) - 1));
    Ok(())
}


#[test]
fn refusals_are_400_and_a_request_over_the_snapshot_limit_is_413() -> TestResult {
    let rig = rig(WIDE_BATCH)?;
    let garbage = go(&rig, NOT_PROTOBUF.as_slice(), &|| true);
    assert_eq!(garbage.reply.status, STATUS_BAD_REQUEST);
    let lowered = MetricsSettings {
        limits: Limits {
            max_request_bytes: LOWERED_REQUEST_BYTES,
            ..Limits::default()
        },
        ..rig.settings.clone()
    };
    let big = exchange(&lowered, &gauges(PAIR), &|| true);
    assert_eq!(big.reply.status, STATUS_TOO_LARGE);
    assert!(untouched(&rig.listener)?);
    Ok(())
}


#[test]
fn unreadable_settings_or_password_is_a_fixed_503_that_names_no_secret() -> TestResult {
    let rig = rig(WIDE_BATCH)?;
    fs::remove_file(&rig.password)?;
    let missing = go(&rig, &gauges(PAIR), &|| true);
    assert_eq!((missing.reply.status, missing.reply.retry_after), (STATUS_UNAVAILABLE, true));
    let body = String::from_utf8(missing.reply.body)?;
    assert!(!body.contains(MARKER) && !body.contains("password"), "{body}");
    let bad_table = MetricsSettings {
        table: "a b".to_string(),
        ..rig.settings.clone()
    };
    let statement = exchange(&bad_table, &gauges(PAIR), &|| true);
    assert_eq!(statement.reply.status, STATUS_UNAVAILABLE);
    Ok(())
}


#[test]
fn a_point_older_than_the_retention_window_is_rejected_by_name() -> TestResult {
    let rig = rig(WIDE_BATCH)?;
    let server = serve(rig.listener.try_clone()?, vec![OK]);
    let mixed = request(vec![gauge("old", 1, NOW - YEAR_NANOS), gauge("new", PAIR, NOW)]);
    let exported = go(&rig, &mixed, &|| true);
    joined(server)?;
    let (rejected, message) = partial(&exported)?;
    assert_eq!(rejected, 1);
    assert!(message.contains("timestamp_out_of_range 1"), "{message}");
    Ok(())
}


#[test]
fn the_error_texts_and_replies_are_fixed_for_every_variant() -> TestResult {
    let encode = ReceiveError::Encode(EncodeError::ZeroBatchRows);
    assert_eq!(error_text(&encode), "the batch limits are refused");
    assert_eq!(error_reply(&encode).status, STATUS_INTERNAL);
    let statement = ReceiveError::Statement(SettingsError::Timeout);
    assert_eq!(error_text(&statement), "the settings are refused");
    assert_eq!(error_reply(&statement).status, STATUS_UNAVAILABLE);
    let send = ReceiveError::Send(SendError::Failed(InsertClass::Timeout));
    assert!(error_text(&send).contains("deadline"));
    assert_eq!(class_of(&SendError::Failed(InsertClass::Timeout)), Some(InsertClass::Timeout));
    assert_eq!(class_of(&SendError::Settings(SettingsError::User)), None);
    Ok(())
}


#[test]
fn a_poisoned_state_lock_is_recovered_and_the_decode_still_runs() -> TestResult {
    let rig = rig(WIDE_BATCH)?;
    let state = Arc::new(Mutex::new(CardinalityState::default()));
    let holder = Arc::clone(&state);
    let poisoner = spawn(move || {
        let _held = holder.lock();
        std::panic::resume_unwind(Box::new(MARKER))
    });
    assert!(poisoner.join().is_err());
    assert!(state.is_poisoned());
    let server = serve(rig.listener.try_clone()?, vec![OK]);
    let exported = receive_export(&rig.settings, &gauges(PAIR), "acme", &state, NOW, &|| Duration::ZERO, &|| true);
    joined(server)?;
    assert_eq!(exported.reply.status, STATUS_OK);
    Ok(())
}


#[test]
fn the_state_lock_is_free_while_the_batches_are_stored() -> TestResult {
    let rig = rig(ONE_PER_BATCH)?;
    let state = Mutex::new(CardinalityState::default());
    let server = serve(rig.listener.try_clone()?, vec![OK, OK]);
    let free = Cell::new(true);
    let admitted = || {
        free.set(free.get() && state.try_lock().is_ok());
        true
    };
    let exported = receive_export(&rig.settings, &gauges(PAIR), "acme", &state, NOW, &|| Duration::ZERO, &admitted);
    joined(server)?;
    assert_eq!(exported.reply.status, STATUS_OK);
    assert!(free.get());
    Ok(())
}


fn balanced(exported: &Exported, decoded: u64, expected: (u64, u64, u64)) {
    let counts = exported.counts;
    assert_eq!((counts.stored, counts.rejected, counts.unknown), expected);
    assert_eq!(counts.stored + counts.rejected + counts.unknown, decoded);
}


fn decoded_of(rig: &Rig, bytes: &[u8]) -> u64 {
    decoded_points(&metrics_ingest::decode::decode_request(
        bytes,
        "acme",
        &rig.settings.limits,
        &mut CardinalityState::default(),
    ))
}


#[test]
fn stored_rejected_and_unknown_add_up_to_the_decoded_points_on_every_outcome() -> TestResult {
    let rig = rig(ONE_PER_BATCH)?;
    let six = gauges(SIX);
    let all = u64::from(SIX);
    assert_eq!(decoded_of(&rig, &six), all);
    let served = |statuses: Vec<&'static str>| -> Result<Exported, Box<dyn std::error::Error>> {
        let server = serve(rig.listener.try_clone()?, statuses);
        let run = go(&rig, &six, &|| true);
        joined(server)?;
        Ok(run)
    };
    balanced(&served(vec![OK; usize::from(SIX)])?, all, (all, 0, 0));
    balanced(&served(vec![OK, SERVER_ERROR])?, all, (1, all - UNSENT_PAIR, 1));
    balanced(&served(vec![NOT_FOUND])?, all, (0, all - 1, 1));
    balanced(&served(vec!["400 Bad Request\r\nX-ClickHouse-Exception-Code: 6"])?, all, (0, all - 1, 1));
    balanced(&served(vec![OK, OK, VIEW_DENIED])?, all, (UNSENT_PAIR, all - u64::from(THREE), 1));
    balanced(&go(&rig, &six, &|| false), all, (0, all, 0));
    let spent = receive_export(
        &rig.settings,
        &six,
        "acme",
        &Mutex::new(CardinalityState::default()),
        NOW,
        &|| Duration::from_millis(LONG_TIMEOUT_MS),
        &|| true,
    );
    assert_eq!((spent.reply.status, spent.reply.retry_after), (STATUS_UNAVAILABLE, true));
    balanced(&spent, all, (0, all, 0));
    assert!(untouched(&rig.listener)?);
    fs::remove_file(&rig.password)?;
    balanced(&go(&rig, &six, &|| true), all, (0, all, 0));
    let bad_table = MetricsSettings {
        table: "a b".to_string(),
        ..rig.settings.clone()
    };
    balanced(&exchange(&bad_table, &six, &|| true), all, (0, all, 0));
    Ok(())
}


#[test]
fn a_refused_connection_is_never_sent_so_every_point_is_rejected() -> TestResult {
    let rig = rig(ONE_PER_BATCH)?;
    let six = gauges(SIX);
    let refused = MetricsSettings {
        url: "http://127.0.0.1:0".to_string(),
        ..rig.settings.clone()
    };
    let run = exchange(&refused, &six, &|| true);
    assert_eq!((run.reply.status, run.reply.retry_after), (STATUS_UNAVAILABLE, true));
    balanced(&run, u64::from(SIX), (0, u64::from(SIX), 0));
    balanced(&go(&rig, NOT_PROTOBUF.as_slice(), &|| true), 0, (0, 0, 0));
    Ok(())
}


#[test]
fn dropped_and_refused_points_are_rejected_and_never_stored() -> TestResult {
    let rig = rig(WIDE_BATCH)?;
    let mixed = request(vec![
        gauge("old", 1, NOW - YEAR_NANOS),
        gauge("ostyr.synthetic.check.up", 1, NOW),
        gauge("new", PAIR, NOW),
    ]);
    let decoded = decoded_of(&rig, &mixed);
    assert_eq!(decoded, u64::from(THREE));
    let server = serve(rig.listener.try_clone()?, vec![OK]);
    balanced(&go(&rig, &mixed, &|| true), decoded, (1, UNSENT_PAIR, 0));
    joined(server)?;
    let down = serve(rig.listener.try_clone()?, vec![SERVER_ERROR]);
    balanced(&go(&rig, &mixed, &|| true), decoded, (0, UNSENT_PAIR, 1));
    joined(down)?;
    Ok(())
}


#[test]
fn only_a_failure_before_the_request_leaves_is_not_sent() -> TestResult {
    let refused = io::Error::from(io::ErrorKind::ConnectionRefused);
    let reset = io::Error::from(io::ErrorKind::ConnectionReset);
    assert!(before_send(&ureq::Error::HostNotFound));
    assert!(before_send(&ureq::Error::ConnectionFailed));
    assert!(before_send(&ureq::Error::Io(refused)));
    assert!(!before_send(&ureq::Error::Io(reset)));
    assert!(!before_send(&ureq::Error::Timeout(ureq::Timeout::Global)));
    assert!(was_sent(&SendError::Failed(InsertClass::Unavailable)));
    assert!(!was_sent(&SendError::NotSent(InsertClass::Unavailable)));
    assert_eq!(class_of(&SendError::NotSent(InsertClass::Timeout)), Some(InsertClass::Timeout));
    assert_eq!(failure_reason(&SendError::NotSent(InsertClass::Timeout)), Some("the deadline passed"));
    assert!(SendError::NotSent(InsertClass::Unavailable).to_string().starts_with("batch not sent"));
    Ok(())
}
