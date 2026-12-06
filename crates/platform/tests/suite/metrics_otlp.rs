use crate::fixture::config_in;
use crate::types::{Captured, TestError, TestResult};
use axum::body::{to_bytes, Body};
use axum::extract::ConnectInfo;
use axum::http::{Request, Response, StatusCode};
use axum::Router;
use core_api::model::{AdmittedSender, ApiIdentity, Requirement, SenderSlot};
use core_api::routes::build_router;
use core_api::server::new_listener;
use core_api::state::build_state_from_files;
use core_api::types::{SharedListener, SharedState};
use core_audit::model::{NewEntry, Outcome};
use core_config::reload::{current_config, reload, ReloadOutcome};
use metrics_ingest::receive::{fixed, Counts, Exported, Reply, STATUS_OK, STATUS_UNAUTHORIZED, STATUS_UNAVAILABLE};
use metrics_ingest::settings::MetricsSettings;
use opentelemetry_proto::tonic::collector::metrics::v1::{ExportMetricsServiceRequest, ExportMetricsServiceResponse};
use opentelemetry_proto::tonic::metrics::v1::{
    metric::Data, number_data_point::Value as NumberKind, Gauge, Metric, NumberDataPoint, ResourceMetrics, ScopeMetrics,
};
use platform::error::PlatformError;
use platform::merge::{module_of, module_parts, module_router, start_only_keys, Runtimes, Selected, ACTOR};
use platform::metrics_otlp::{
    audited, export_entry, export_outcome, joined, metrics_otlp_access, metrics_otlp_document, metrics_otlp_files_of, open_metrics_otlp, process,
    response_of, settings_state, MetricsOtlpFiles, MetricsOtlpRuntime, METRICS_PATH, SETTING_METRICS_OTLP_SETTINGS,
};
use platform::model::Module;
use platform::permits::{module_name, module_semaphores, pg_cap};
use platform::traces::{now_nanos, push_senders, require_tls, SETTING_SENDERS_FILE};
use prost::Message;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, LazyLock, Mutex};
use std::thread::{spawn, JoinHandle};
use std::time::Duration;
use tempfile::{tempdir, TempDir};
use tokio::sync::Semaphore;
use tower::ServiceExt;
use traces_ingest::types::SenderTable;
use tracing::Dispatch;
use tracing_subscriber::fmt::writer::BoxMakeWriter;


const SENDER: &str = "collector";


const OTHER_SENDER: &str = "second";


const TOKEN: &str = "abababababababababababababababababababababababababababababababab";


const OTHER_TOKEN: &str = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";


const PASSWORD: &str = "METRICPW-platform-marker";


const OK: &str = "200 OK";


const SERVER_ERROR: &str = "500 Internal Server Error";


const VIEW_DENIED: &str = "403 Forbidden\r\nX-ClickHouse-Exception-Code: 497";


const VIEW_NOT_FOUND: &str = "404 Not Found\r\nX-ClickHouse-Exception-Code: 60";


const VIEW_PARSE: &str = "400 Bad Request\r\nX-ClickHouse-Exception-Code: 6";


const NESTED_CREDENTIALS: &str = "403 Forbidden\r\nX-ClickHouse-Exception-Code: 516";


const PROTOBUF: &str = "application/x-protobuf";


const CLIENT_PORT: u16 = 40_002;


const HANG_GUARD: Duration = Duration::from_secs(60);


const OWNER_ONLY: u32 = 0o600;


const BODY_LIMIT: usize = 1_048_576;


const HEADER_END: &str = "\r\n\r\n";


const CHUNK: usize = 4096;


const MAX_READS: usize = 10_000;


const TWO: u8 = 2;


const POOL_SIZE: u32 = 16;


const STORED_ROWS: u64 = 3;


const UNKNOWN_ROWS: u64 = 2;


const CORE_CEILING: usize = 41_943_040;


struct Stub {
    listener: TcpListener,
    port: u16,
    requests: Receiver<String>,
    release: Sender<()>,
    handle: JoinHandle<io::Result<()>>,
}


struct Site {
    _dir: TempDir,
    dir_path: std::path::PathBuf,
    router: Router,
    state: SharedState,
    runtime: MetricsOtlpRuntime,
    listener: SharedListener,
    files: MetricsOtlpFiles,
    stub: Stub,
}


fn read_request(stream: &mut TcpStream) -> io::Result<String> {
    let mut received = Vec::new();
    let mut chunk = [u8::MIN; CHUNK];
    let mut expected = usize::MAX;
    let mut reads = 0;
    while received.len() < expected && reads < MAX_READS {
        reads += 1;
        let count = stream.read(&mut chunk)?;
        received.extend_from_slice(chunk.get(..count).unwrap_or(&[]));
        let text = String::from_utf8_lossy(&received).to_lowercase();
        expected = text.find(HEADER_END).map_or(usize::MAX, |end| {
            let length = text
                .lines()
                .find_map(|line| line.strip_prefix("content-length: "))
                .and_then(|value| value.trim().parse::<usize>().ok())
                .unwrap_or(0);
            end + HEADER_END.len() + length
        });
        if count == 0 {
            expected = 0;
        }
    }
    Ok(String::from_utf8_lossy(&received).into_owned())
}


fn stub(statuses: Vec<&'static str>, gated: bool) -> Result<Stub, TestError> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let serving = listener.try_clone()?;
    let (seen, requests) = channel();
    let (release, gate) = channel::<()>();
    let handle = spawn(move || {
        statuses.into_iter().try_for_each(|status| {
            let (mut stream, _) = serving.accept()?;
            let request = read_request(&mut stream)?;
            seen.send(request).map_err(io::Error::other)?;
            if gated {
                gate.recv().map_err(io::Error::other)?;
            }
            stream.write_all(format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes())
        })
    });
    Ok(Stub {
        listener,
        port,
        requests,
        release,
        handle,
    })
}


fn digest_of(token: &str) -> String {
    format!("{:x}", Sha256::digest(token.as_bytes()))
}


fn senders_text(entries: &[(&str, &str)]) -> String {
    let body: String = entries
        .iter()
        .map(|(name, token)| format!("  - name: {name}\n    token_sha256: {}\n", digest_of(token)))
        .collect();
    format!("senders:\n{body}")
}


fn write_files(dir: &TempDir, port: u16) -> Result<MetricsOtlpFiles, TestError> {
    let password = dir.path().join("ch.pass");
    fs::write(&password, format!("{PASSWORD}\n"))?;
    fs::set_permissions(&password, fs::Permissions::from_mode(OWNER_ONLY))?;
    let files = MetricsOtlpFiles {
        settings: dir.path().join("metrics.yaml"),
        senders: dir.path().join("senders.yaml"),
    };
    fs::write(
        &files.settings,
        format!(
            "url: http://127.0.0.1:{port}\nuser: ostyr\npassword_file: {}\ndatabase: ostyr\ntable: metric_samples\ntimeout_ms: 30000\nlimits:\n  max_batch_rows: 1\n",
            password.display()
        ),
    )?;
    fs::write(&files.senders, senders_text(&[(SENDER, TOKEN)]))?;
    Ok(files)
}


fn site_with(statuses: Vec<&'static str>, gated: bool, append: platform::types::AppendFn) -> Result<Site, TestError> {
    let dir = tempdir()?;
    let config = config_in(&dir)?;
    let started = stub(statuses, gated)?;
    let files = write_files(&dir, started.port)?;
    let pg_file = dir.path().join("pg.yaml");
    fs::write(
        &pg_file,
        "host: 127.0.0.1\nport: 1\ndatabase: ostyr\nuser: ostyr\npassword_file: /run/pg.pass\nca_file: /run/ca.pem\n",
    )?;
    let module_file = dir.path().join("platform.yaml");
    fs::write(
        &module_file,
        format!(
            "name: platform\nversion: \"1\"\ntenant: acme\nsettings:\n  modules: \"metrics_otlp\"\n  pg_settings: {}\n",
            pg_file.display()
        ),
    )?;
    let listener = new_listener();
    let (opened, _pg) = alerts::settings::open_pg_engine_as(&module_file, listener.clone(), ACTOR)?;
    let runtime = open_metrics_otlp(&files, "acme", "platform", &listener, append)?;
    let (extra, access, documents) = module_parts(
        &[Module::MetricsOtlp],
        &Arc::new(opened),
        &module_semaphores(&[Module::MetricsOtlp]),
        Runtimes {
            metrics_otlp: Some(&runtime),
            ..Runtimes::default()
        },
    )?;
    let state: SharedState = Arc::new(build_state_from_files(&config, access, documents)?);
    listener.state.get_or_init(|| state.clone());
    push_senders(&listener, &current_config(&runtime.senders));
    let router = build_router(state.clone(), extra);
    let dir_path = dir.path().to_path_buf();
    Ok(Site {
        _dir: dir,
        dir_path,
        router,
        state,
        runtime,
        listener,
        files,
        stub: started,
    })
}


fn site(statuses: Vec<&'static str>, gated: bool) -> Result<Site, TestError> {
    site_with(statuses, gated, platform::metrics_otlp::append_record)
}


fn gauge(name: &str, seed: u8, stamp: u64) -> Metric {
    Metric {
        name: name.to_string(),
        data: Some(Data::Gauge(Gauge {
            data_points: vec![NumberDataPoint {
                time_unix_nano: stamp,
                value: Some(NumberKind::AsDouble(f64::from(seed))),
                attributes: vec![opentelemetry_proto::tonic::common::v1::KeyValue {
                    key: "tenant".to_string(),
                    value: Some(opentelemetry_proto::tonic::common::v1::AnyValue {
                        value: Some(opentelemetry_proto::tonic::common::v1::any_value::Value::StringValue("evil".to_string())),
                    }),
                    ..Default::default()
                }],
                ..Default::default()
            }],
        })),
        ..Default::default()
    }
}


fn export_body(metrics: Vec<Metric>) -> Vec<u8> {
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
    let start = now_nanos();
    export_body((1..=count).map(|seed| gauge(&format!("m{seed}"), seed, start)).collect())
}


async fn send(router: &Router, token: Option<&str>, content_type: &str, encoding: Option<&str>, body: Vec<u8>) -> Result<Response<Body>, TestError> {
    let mut builder = Request::builder().method("POST").uri(METRICS_PATH).header("content-type", content_type);
    if let Some(value) = token {
        builder = builder.header("authorization", format!("Bearer {value}"));
    }
    if let Some(value) = encoding {
        builder = builder.header("content-encoding", value);
    }
    let mut request = builder.body(Body::from(body))?;
    request
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), CLIENT_PORT)));
    Ok(router.clone().oneshot(request).await?)
}


async fn export(site: &Site, token: &str, body: Vec<u8>) -> Result<Response<Body>, TestError> {
    send(&site.router, Some(token), PROTOBUF, None, body).await
}


fn untouched(listener: &TcpListener) -> Result<bool, TestError> {
    listener.set_nonblocking(true)?;
    Ok(listener.accept().is_err_and(|error| error.kind() == io::ErrorKind::WouldBlock))
}


async fn read_body(response: Response<Body>) -> Result<Vec<u8>, TestError> {
    Ok(to_bytes(response.into_body(), BODY_LIMIT).await?.to_vec())
}


fn finished(stub: Stub) -> TestResult {
    stub.handle.join().map_err(|_| "stub thread panicked")??;
    Ok(())
}


fn failing_append(_app: &SharedState, _entry: NewEntry) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    Err("audit unavailable".into())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_valid_token_stores_under_the_process_tenant_and_leaves_one_export_record() -> TestResult {
    let site = site(vec![OK, OK], false)?;
    let response = export(&site, TOKEN, gauges(TWO)).await?;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        ExportMetricsServiceResponse::decode(read_body(response).await?.as_slice())?.partial_success,
        None
    );
    for _ in 0..TWO {
        let request = site.stub.requests.recv_timeout(HANG_GUARD)?;
        let body = request.split(HEADER_END).nth(1).ok_or("no body")?.to_owned();
        assert!(body.contains("\"tenant\":\"acme\""), "{body}");
        assert!(body.contains("\"labels\":{\"tenant\":\"evil\"}"), "{body}");
        assert!(!request.contains(&digest_of(TOKEN)) && !request.contains(TOKEN));
    }
    let audit = fs::read_to_string(site.dir_path.join("audit.log"))?;
    assert_eq!(audit.matches("metrics.export").count(), 1, "{audit}");
    assert!(audit.contains(SENDER) && audit.contains("\"stored\":\"2\""), "{audit}");
    assert!(audit.contains("\"unknown\":\"0\""), "{audit}");
    assert!(
        !audit.contains(TOKEN) && !audit.contains(&digest_of(TOKEN)) && !audit.contains(PASSWORD),
        "{audit}"
    );
    finished(site.stub)
}


#[tokio::test(flavor = "multi_thread")]
async fn reserved_names_are_dropped_and_counted_in_the_partial_success() -> TestResult {
    let site = site(vec![OK], false)?;
    let start = now_nanos();
    let body = export_body(vec![
        gauge("ok", 1, start),
        gauge("ostyr.synthetic.check.up", 1, start),
        gauge("OSTYR.x", 1, start),
    ]);
    let response = export(&site, TOKEN, body).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let partial = ExportMetricsServiceResponse::decode(read_body(response).await?.as_slice())?
        .partial_success
        .ok_or("no partial success")?;
    assert_eq!(partial.rejected_data_points, i64::from(TWO));
    assert!(partial.error_message.contains("reserved_name 2"), "{}", partial.error_message);
    let sent = site.stub.requests.recv_timeout(HANG_GUARD)?;
    assert!(!sent.contains("ostyr.synthetic") && !sent.contains("OSTYR"));
    finished(site.stub)
}


#[tokio::test(flavor = "multi_thread")]
async fn an_unknown_token_or_no_token_is_401_before_the_store_is_touched() -> TestResult {
    let site = site(Vec::new(), false)?;
    for token in [Some(OTHER_TOKEN), None] {
        let response = send(&site.router, token, PROTOBUF, None, gauges(1)).await?;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
    assert!(untouched(&site.stub.listener)?);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn json_and_a_content_encoding_are_415() -> TestResult {
    let site = site(Vec::new(), false)?;
    let json = send(&site.router, Some(TOKEN), "application/json", None, b"{}".to_vec()).await?;
    assert_eq!(json.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    let gzip = send(&site.router, Some(TOKEN), PROTOBUF, Some("gzip"), gauges(1)).await?;
    assert_eq!(gzip.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert!(untouched(&site.stub.listener)?);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_view_grant_failure_is_503_and_the_record_names_the_unknown_rows() -> TestResult {
    let site = site(vec![VIEW_DENIED], false)?;
    let response = export(&site, TOKEN, gauges(1)).await?;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let audit = fs::read_to_string(site.dir_path.join("audit.log"))?;
    assert!(audit.contains("\"unknown\":\"1\"") && audit.contains("\"stored\":\"0\""), "{audit}");
    finished(site.stub)
}


#[tokio::test(flavor = "multi_thread")]
async fn a_4xx_after_the_send_is_a_500_and_the_record_names_the_unknown_and_rejected_rows() -> TestResult {
    for status in [VIEW_NOT_FOUND, VIEW_PARSE] {
        let site = site(vec![status], false)?;
        let response = export(&site, TOKEN, gauges(TWO)).await?;
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let audit = fs::read_to_string(site.dir_path.join("audit.log"))?;
        assert!(
            audit.contains("\"unknown\":\"1\"") && audit.contains("\"rejected\":\"1\"") && audit.contains("\"stored\":\"0\""),
            "{audit}"
        );
        finished(site.stub)?;
    }
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_credential_failure_code_is_503_too_and_the_record_names_the_unknown_rows() -> TestResult {
    let site = site(vec![NESTED_CREDENTIALS], false)?;
    let response = export(&site, TOKEN, gauges(1)).await?;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let audit = fs::read_to_string(site.dir_path.join("audit.log"))?;
    assert!(audit.contains("\"unknown\":\"1\"") && audit.contains("\"stored\":\"0\""), "{audit}");
    finished(site.stub)
}


#[tokio::test(flavor = "multi_thread")]
async fn an_unavailable_store_is_503_and_a_lowered_snapshot_limit_is_413() -> TestResult {
    let site = site(vec![SERVER_ERROR], false)?;
    let down = export(&site, TOKEN, gauges(1)).await?;
    assert_eq!(down.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(down.headers().get("retry-after").map(|value| value.as_bytes()), Some(b"1".as_slice()));
    assert!(!String::from_utf8(read_body(down).await?)?.contains(PASSWORD));
    fs::write(
        &site.files.settings,
        fs::read_to_string(&site.files.settings)?.replace("max_batch_rows: 1", "max_request_bytes: 8"),
    )?;
    assert!(matches!(reload(&site.runtime.settings), ReloadOutcome::Applied { .. }));
    assert_eq!(export(&site, TOKEN, gauges(1)).await?.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let audit = fs::read_to_string(site.dir_path.join("audit.log"))?;
    assert!(audit.matches("metrics.export").count() >= TWO as usize, "{audit}");
    finished(site.stub)
}


#[tokio::test(flavor = "multi_thread")]
async fn a_failed_audit_append_after_the_store_is_a_fixed_500() -> TestResult {
    let site = site_with(vec![OK], false, failing_append)?;
    let response = export(&site, TOKEN, gauges(1)).await?;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(!String::from_utf8(read_body(response).await?)?.contains("unavailable"));
    finished(site.stub)
}


#[tokio::test(flavor = "multi_thread")]
async fn a_reload_that_removes_a_sender_makes_it_401_and_an_invalid_file_keeps_the_old_table() -> TestResult {
    let site = site(vec![OK], false)?;
    assert_eq!(export(&site, TOKEN, gauges(1)).await?.status(), StatusCode::OK);
    fs::write(&site.files.senders, "senders:\n  - name: x\n")?;
    assert!(matches!(reload(&site.runtime.senders), ReloadOutcome::Refused { .. }));
    assert!(current_config(&site.runtime.senders).contains_key(&digest_of(TOKEN)));
    fs::write(&site.files.senders, senders_text(&[(OTHER_SENDER, OTHER_TOKEN)]))?;
    assert!(matches!(reload(&site.runtime.senders), ReloadOutcome::Applied { .. }));
    assert_eq!(export(&site, TOKEN, gauges(1)).await?.status(), StatusCode::UNAUTHORIZED);
    finished(site.stub)
}


#[tokio::test(flavor = "multi_thread")]
async fn a_client_that_leaves_keeps_its_slots_until_the_blocking_task_ends() -> TestResult {
    let site = site(vec![OK], true)?;
    let router = site.router.clone();
    let body = gauges(1);
    let pending = tokio::spawn(async move {
        send(&router, Some(TOKEN), PROTOBUF, None, body)
            .await
            .map(|response| response.status())
            .map_err(|error| error.to_string())
    });
    let held = tokio::task::block_in_place(|| site.stub.requests.recv_timeout(HANG_GUARD))?;
    assert!(held.starts_with("POST /"));
    pending.abort();
    assert!(pending.await.is_err());
    assert_eq!(site.state.sender_slots.lock().map_err(|_| "poisoned")?.get(SENDER).copied(), Some(1));
    assert_eq!(site.state.sender_pool.permits.available_permits(), usize::try_from(POOL_SIZE)? - 1);
    site.stub.release.send(())?;
    let all = tokio::time::timeout(HANG_GUARD, site.state.sender_pool.permits.clone().acquire_many_owned(POOL_SIZE)).await??;
    assert!(site.state.sender_slots.lock().map_err(|_| "poisoned")?.is_empty());
    drop(all);
    finished(site.stub)
}


#[tokio::test(flavor = "multi_thread")]
async fn a_token_rotated_under_the_same_name_stops_the_request_in_flight() -> TestResult {
    let site = site(vec![OK], true)?;
    let router = site.router.clone();
    let body = gauges(TWO);
    let pending = tokio::spawn(async move {
        let response = send(&router, Some(TOKEN), PROTOBUF, None, body)
            .await
            .map_err(|error| error.to_string())?;
        let status = response.status();
        let bytes = read_body(response).await.map_err(|error| error.to_string())?;
        Ok::<_, String>((status, bytes))
    });
    let first = tokio::task::block_in_place(|| site.stub.requests.recv_timeout(HANG_GUARD))?;
    assert!(first.starts_with("POST /"));
    fs::write(&site.files.senders, senders_text(&[(SENDER, OTHER_TOKEN)]))?;
    assert!(matches!(reload(&site.runtime.senders), ReloadOutcome::Applied { .. }));
    site.stub.release.send(())?;
    let (status, bytes) = pending.await??;
    assert_eq!(status, StatusCode::OK);
    let partial = ExportMetricsServiceResponse::decode(bytes.as_slice())?
        .partial_success
        .ok_or("no partial success")?;
    assert_eq!(partial.rejected_data_points, 1);
    assert!(partial.error_message.contains("not confirmed 1"), "{}", partial.error_message);
    assert!(untouched(&site.stub.listener)?);
    finished(site.stub)
}


fn admitted_collector() -> Result<AdmittedSender, TestError> {
    let permit = Arc::new(Semaphore::new(1)).try_acquire_owned()?;
    let slot = SenderSlot {
        table: Arc::new(Mutex::new(BTreeMap::new())),
        name: SENDER.to_owned(),
    };
    Ok(AdmittedSender {
        name: SENDER.to_owned(),
        digest: digest_of(TOKEN).into(),
        permit: Arc::new((slot, permit)),
    })
}


#[tokio::test(flavor = "multi_thread")]
async fn the_cardinality_state_is_shared_by_every_request_of_the_process() -> TestResult {
    let site = site(vec![OK], false)?;
    let sender = admitted_collector()?;
    let first = process(&site.runtime, "acme", &sender, &gauges(1), now_nanos());
    assert_eq!(first.reply.status, StatusCode::OK.as_u16());
    assert_eq!(
        site.runtime
            .state
            .lock()
            .map_err(|_| "poisoned")?
            .tenants
            .get("acme")
            .map(|entry| entry.series.len()),
        Some(1)
    );
    finished(site.stub)
}


#[tokio::test(flavor = "multi_thread")]
async fn the_route_is_documented_and_its_ceiling_is_the_core_api_ceiling() -> TestResult {
    let access = metrics_otlp_access();
    let rule = access.get("POST /v1/metrics").ok_or("no rule")?;
    assert!(matches!(rule.requirement, Requirement::Sender(ceiling) if ceiling == CORE_CEILING));
    assert!(!rule.sensitive);
    assert!(metrics_otlp_document().paths.paths.contains_key(METRICS_PATH));
    Ok(())
}


#[test]
fn the_module_needs_its_two_files_and_tls_and_holds_no_pg_connection() -> TestResult {
    let all: BTreeMap<String, String> = [SETTING_METRICS_OTLP_SETTINGS, SETTING_SENDERS_FILE]
        .into_iter()
        .map(|key| (key.to_owned(), format!("/etc/{key}")))
        .collect();
    assert_eq!(metrics_otlp_files_of(&all, &[Module::Alerts])?, None);
    let found = metrics_otlp_files_of(&all, &[Module::MetricsOtlp])?.ok_or("no files")?;
    assert_eq!(found.senders.display().to_string(), "/etc/otlp.senders_file");
    let expectations = [
        (SETTING_METRICS_OTLP_SETTINGS, PlatformError::MissingMetricsOtlpSettings),
        (SETTING_SENDERS_FILE, PlatformError::MissingSendersFile),
    ];
    for (key, expected) in expectations {
        let mut partial = all.clone();
        partial.remove(key);
        assert_eq!(metrics_otlp_files_of(&partial, &[Module::MetricsOtlp]).err(), Some(expected));
    }
    let mut tls = BTreeMap::new();
    assert_eq!(require_tls(&tls, &[Module::MetricsOtlp]), Err(PlatformError::TlsRequired));
    tls.insert("tls_certificate".to_owned(), "c".to_owned());
    tls.insert("tls_key".to_owned(), "k".to_owned());
    assert_eq!(require_tls(&tls, &[Module::MetricsOtlp]), Ok(()));
    assert_eq!(pg_cap(Module::MetricsOtlp), 0);
    assert_eq!(module_name(Module::MetricsOtlp), "metrics_otlp");
    assert_eq!(module_of("metrics_otlp"), Some(Module::MetricsOtlp));
    assert!(start_only_keys(Selected {
        traces_selected: true,
        ..Selected::default()
    })
    .contains(&"tls_key"));
    assert!(start_only_keys(Selected::default()).contains(&SETTING_METRICS_OTLP_SETTINGS));
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_router_without_its_runtime_and_a_bad_first_file_are_named() -> TestResult {
    let site = site(Vec::new(), false)?;
    let permits = module_semaphores(&[Module::MetricsOtlp]);
    let (_, held) = permits.first().ok_or("no permit")?.clone();
    let dir = tempdir()?;
    let pg_file = dir.path().join("pg.yaml");
    fs::write(
        &pg_file,
        "host: 127.0.0.1\nport: 1\ndatabase: ostyr\nuser: ostyr\npassword_file: /run/pg.pass\nca_file: /run/ca.pem\n",
    )?;
    let module_file = dir.path().join("platform.yaml");
    fs::write(
        &module_file,
        format!(
            "name: platform\nversion: \"1\"\nsettings:\n  modules: \"metrics_otlp\"\n  pg_settings: {}\n",
            pg_file.display()
        ),
    )?;
    let (opened, _pg) = alerts::settings::open_pg_engine_as(&module_file, new_listener(), ACTOR)?;
    let refused = module_router(Module::MetricsOtlp, &Arc::new(opened), &held, Runtimes::default());
    assert_eq!(refused.err(), Some(PlatformError::MissingMetricsOtlpRuntime));
    fs::write(&site.files.settings, "url: x\n")?;
    assert!(open_metrics_otlp(&site.files, "acme", "platform", &site.listener, platform::metrics_otlp::append_record).is_err());
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn the_helpers_are_exact() -> TestResult {
    let site = site(Vec::new(), false)?;
    assert_eq!(export_outcome(STATUS_OK), Outcome::Success);
    assert_eq!(export_outcome(STATUS_UNAUTHORIZED), Outcome::Denied);
    assert_eq!(export_outcome(STATUS_UNAVAILABLE), Outcome::Failure);
    let identity = ApiIdentity {
        module: "platform".to_owned(),
        tenant: "acme".to_owned(),
        generation: 0,
    };
    let exported = Exported {
        reply: fixed(STATUS_OK, "x", false),
        counts: Counts {
            stored: STORED_ROWS,
            rejected: 1,
            unknown: UNKNOWN_ROWS,
        },
    };
    let entry = export_entry(&site.state, &identity, "req-1", SENDER, STATUS_OK, &exported);
    assert_eq!(entry.parameters.get("stored").map(String::as_str), Some("3"));
    assert_eq!(entry.parameters.get("rejected").map(String::as_str), Some("1"));
    assert_eq!(entry.parameters.get("unknown").map(String::as_str), Some("2"));
    assert_eq!(entry.actor.id, SENDER);
    let reply: Reply = audited(&site.runtime, &site.state, &identity, "req-2", SENDER, exported);
    assert_eq!(reply.status, STATUS_OK);
    let ended = tokio::spawn(std::future::pending::<Reply>());
    ended.abort();
    assert_eq!(joined(ended.await).status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        response_of(fixed(STATUS_OK, "x", true))
            .headers()
            .get("retry-after")
            .map(|value| value.as_bytes()),
        Some(b"1".as_slice())
    );
    let mut with_ca = MetricsSettings::clone(&current_config(&site.runtime.settings));
    assert_eq!(settings_state(&with_ca).get("ca_file").map(String::as_str), Some(""));
    with_ca.ca_file = Some(PathBuf::from("/etc/ca.pem"));
    assert_eq!(settings_state(&with_ca).get("ca_file").map(String::as_str), Some("/etc/ca.pem"));
    assert!(settings_state(&with_ca).contains_key("limits"));
    let table: SenderTable = SenderTable::new();
    push_senders(&site.listener, &table);
    assert!(site.state.senders.load().is_empty());
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_reload_to_an_unusable_secret_is_audited_denied_and_kept_then_a_written_secret_applies() -> TestResult {
    let site = site(Vec::new(), false)?;
    let good = std::fs::read_to_string(&site.files.settings)?;
    let late = site.dir_path.join("late.pass");
    std::fs::write(&site.files.settings, good.replace("ch.pass", "late.pass"))?;
    assert!(matches!(reload(&site.runtime.settings), ReloadOutcome::Refused { .. }));
    assert!(current_config(&site.runtime.settings).password_file.ends_with("ch.pass"));
    let audit = std::fs::read_to_string(site.dir_path.join("audit.log"))?;
    assert!(audit.contains("denied") && !audit.contains(PASSWORD), "{audit}");
    std::fs::write(&late, format!("{PASSWORD}\n"))?;
    std::fs::set_permissions(&late, std::fs::Permissions::from_mode(OWNER_ONLY))?;
    assert!(matches!(reload(&site.runtime.settings), ReloadOutcome::Applied { .. }));
    assert_eq!(current_config(&site.runtime.settings).password_file, late);
    Ok(())
}


const LOG_MARKER: &str = "SECRETMARK-4c1d";


static LOG_ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(tracing_subscriber::fmt().with_writer(io::sink).finish()));


#[derive(Debug)]
struct MarkedError {
    _field: &'static str,
}


impl std::fmt::Display for MarkedError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("audit unavailable")
    }
}


impl std::error::Error for MarkedError {}


struct LogSink(Captured);


impl Write for LogSink {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().map_err(|_poisoned| io::Error::other("poisoned"))?.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


fn marked_append(_app: &SharedState, _entry: NewEntry) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    Err(Box::new(MarkedError { _field: LOG_MARKER }))
}


#[tokio::test(flavor = "multi_thread")]
async fn the_logged_reasons_of_a_failed_append_and_an_ended_task_are_display_text_only() -> TestResult {
    LazyLock::force(&LOG_ANCHOR);
    let site = site_with(Vec::new(), false, marked_append)?;
    let identity = ApiIdentity {
        module: "platform".to_owned(),
        tenant: "acme".to_owned(),
        generation: 0,
    };
    let exported = Exported {
        reply: fixed(STATUS_OK, "x", false),
        counts: Counts {
            stored: 1,
            rejected: 0,
            unknown: 0,
        },
    };
    let buffer: Captured = Arc::new(Mutex::new(Vec::new()));
    let writer = Arc::clone(&buffer);
    let dispatch = Dispatch::new(
        tracing_subscriber::fmt()
            .json()
            .with_writer(BoxMakeWriter::new(move || LogSink(Arc::clone(&writer))))
            .finish(),
    );
    let guard = tracing::dispatcher::set_default(&dispatch);
    let reply = audited(&site.runtime, &site.state, &identity, "req-3", SENDER, exported);
    let ended = tokio::spawn(std::future::pending::<Reply>());
    ended.abort();
    let joined_status = joined(ended.await).status();
    drop(guard);
    let text = String::from_utf8(buffer.lock().map_err(|_poisoned| "poisoned")?.clone())?;
    assert_ne!(reply.status, STATUS_OK);
    assert_eq!(joined_status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(text.contains("audit unavailable"), "{text}");
    assert!(text.contains("was cancelled"), "{text}");
    assert!(!text.contains(LOG_MARKER), "{text}");
    assert!(!text.contains("MarkedError") && !text.contains("JoinError"), "{text}");
    finished(site.stub)
}
