use crate::fixture::{body_json, call, config_in, login, seed_accounts, ANALYST, AUDITOR, PG_TEXT, PINGER, READER};
use crate::markers::leaks_in_chain;
use crate::types::{StandHandle, TestError, TestResult};
use axum::body::Body;
use axum::http::StatusCode;
use axum::Router;
use core_api::routes::build_router;
use core_api::server::new_listener;
use core_api::state::build_state_from_files;
use core_api::types::SharedState;
use core_config::reload::{current_config, reload, ReloadOutcome};
use core_config::types::SettingsMap;
use metric_alerts::fetch::FetchSettings;
use metric_alerts::query::MetricQuery;
use metric_alerts::series::{NonFiniteBucket, NonFiniteKind, SeriesData, SeriesError};
use platform::error::PlatformError;
use platform::merge::{module_of, module_parts, start_only_keys, Runtimes, Selected, ACTOR};
use platform::metrics::{
    error_category, joined, metrics_file_of, non_finite_kind, now_seconds, open_metrics, series_failure, settings_loader, settings_refusal,
    MetricsRuntime, METRICS_READS, SETTING_METRICS_FETCH_SETTINGS,
};
use platform::model::Module;
use platform::permits::{module_cap, module_name, module_semaphores, pg_cap, refusal_status, NO_PG_CAP, SMALL_CAP};
use std::fs;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError};
use std::sync::Arc;
use std::thread::{sleep, spawn};
use std::time::Duration;
use tempfile::{tempdir, TempDir};
use tokio::sync::Semaphore;


const NO_TIMEOUT: f64 = 0.0;


const TWO_MINUTES: u64 = 2;


const THREE_MINUTES: u64 = 3;


const BASE_TIMEOUT: f64 = 15_000.0;


const NEW_TIMEOUT: f64 = 16_000.0;


const BASE_TIMEOUT_MS: u64 = 15_000;


const FIXED_NOW: u64 = 1_800_000_000;


const HOUR: u64 = 3_600;


const HEADER_END: &str = "\r\n\r\n";


const CHUNK: usize = 4096;


const ZERO_BYTE: u8 = 0;


const MAX_READS: usize = 1_000;


const ACCEPT_POLL: Duration = Duration::from_millis(20);


const MAX_ACCEPT_POLLS: usize = 1_000;


const GATE_WAIT: Duration = Duration::from_secs(20);


const PASSWORD: &str = "METRICSPW-platform-marker";


const SECOND_PASSWORD: &str = "SECONDPW-platform-marker";


const OWNER_ONLY: u32 = 0o600;


const EARLIEST_NOW: u64 = 1_000_000_000;


const POINT_ONE: f64 = 1.5;


const POINT_TWO: f64 = 2.5;


const MINUTE: u64 = 60;


const POINTS_SERVED: usize = 2;


const READ_POOL: usize = 2;


const OLD_DAYS: u64 = 10;


const DAY: u64 = 86_400;


const GOOD: &str = "metric=cpu&from=1799996400&to=1800000000&step=60&agg=avg";


const CLEAN_NAMES: [&str; 19] = [
    "readonly",
    "max_result_rows",
    "timeout_overflow_mode",
    "timeout_overflow_mode_leaf",
    "read_overflow_mode",
    "read_overflow_mode_leaf",
    "group_by_overflow_mode",
    "result_overflow_mode",
    "sort_overflow_mode",
    "set_overflow_mode",
    "distinct_overflow_mode",
    "join_overflow_mode",
    "transfer_overflow_mode",
    "limit",
    "offset",
    "additional_result_filter",
    "filter",
    "additional_table_filters",
    "date_time_output_format",
];


fn fixed_now() -> u64 {
    FIXED_NOW
}


fn points(points: Vec<(u64, f64)>) -> SeriesData {
    SeriesData {
        points,
        non_finite: Vec::new(),
    }
}


fn bucket(minutes: u64, kind: NonFiniteKind) -> NonFiniteBucket {
    NonFiniteBucket {
        ts: FIXED_NOW - HOUR + minutes * MINUTE,
        kind,
    }
}


fn read_by_metric(settings: &FetchSettings, query: &MetricQuery) -> Result<SeriesData, SeriesError> {
    let metric = query
        .params
        .iter()
        .find(|(name, _)| name == "metric")
        .map(|(_, value)| value.as_str())
        .unwrap_or("");
    match metric {
        "refused" => Err(SeriesError::Refused),
        "bound" => Err(SeriesError::BoundReached),
        "unavailable" => Err(SeriesError::Unavailable),
        "malformed" => Err(SeriesError::Malformed),
        "profile" => Err(SeriesError::ProfileChanged),
        "setup" => Err(SeriesError::Setup),
        "echo" => Ok(points(vec![(
            FIXED_NOW - HOUR,
            u32::try_from(settings.timeout_ms).map_or(NO_TIMEOUT, f64::from),
        )])),
        "overflow" => Ok(SeriesData {
            points: vec![(FIXED_NOW - HOUR, POINT_ONE)],
            non_finite: vec![
                bucket(1, NonFiniteKind::PositiveOverflow),
                bucket(TWO_MINUTES, NonFiniteKind::NegativeOverflow),
                bucket(THREE_MINUTES, NonFiniteKind::Undefined),
            ],
        }),
        _ => Ok(points(vec![(FIXED_NOW - HOUR, POINT_ONE), (FIXED_NOW - HOUR + MINUTE, POINT_TWO)])),
    }
}


fn accept_guarded(listener: &TcpListener) -> io::Result<TcpStream> {
    listener.set_nonblocking(true)?;
    let accepted = (0..MAX_ACCEPT_POLLS).find_map(|_| match listener.accept() {
        Ok((stream, _)) => Some(Ok(stream)),
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
            sleep(ACCEPT_POLL);
            None
        }
        Err(error) => Some(Err(error)),
    });
    let stream = accepted.unwrap_or_else(|| Err(io::Error::new(io::ErrorKind::TimedOut, "the client never connected")))?;
    stream.set_nonblocking(false)?;
    Ok(stream)
}


fn read_request(stream: &mut TcpStream) -> io::Result<String> {
    let mut received = Vec::new();
    let mut chunk = [ZERO_BYTE; CHUNK];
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


fn respond(stream: &mut TcpStream, body: &[u8]) -> io::Result<()> {
    let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
    stream.write_all(head.as_bytes())?;
    stream.write_all(body)?;
    Ok(())
}


struct Stand {
    handle: StandHandle,
    read_seen: Receiver<()>,
}


fn stand_in(listener: TcpListener, gate: Option<Receiver<()>>) -> Stand {
    let (announce, read_seen) = channel();
    let handle = spawn(move || {
        let mut first = accept_guarded(&listener)?;
        let check = read_request(&mut first)?;
        respond(&mut first, format!("{}\n", CLEAN_NAMES.join("\n")).as_bytes())?;
        let mut stream = accept_guarded(&listener)?;
        let seen = read_request(&mut stream)?;
        announce.send(()).map_err(io::Error::other)?;
        if let Some(held) = gate {
            held.recv_timeout(GATE_WAIT).map_err(io::Error::other)?;
        }
        respond(&mut stream, b"1799996400\t1.5\n1799996460\t2.5\n")?;
        Ok(vec![check, seen])
    });
    Stand { handle, read_seen }
}


fn seen_blocking(read_seen: &Receiver<()>, handle: StandHandle) -> Result<StandHandle, String> {
    match read_seen.recv_timeout(GATE_WAIT) {
        Ok(()) => Ok(handle),
        Err(RecvTimeoutError::Timeout) => Err("the stand-in never saw the second request".to_owned()),
        Err(RecvTimeoutError::Disconnected) => Err(match handle.join() {
            Ok(Ok(_)) => "the stand-in ended without announcing the second request".to_owned(),
            Ok(Err(error)) => format!("the stand-in failed: {} ({:?})", error, error.kind()),
            Err(_) => "stand-in panicked".to_owned(),
        }),
    }
}


async fn stand_in_seen(read_seen: Receiver<()>, handle: StandHandle) -> Result<StandHandle, TestError> {
    let outcome = tokio::task::spawn_blocking(move || seen_blocking(&read_seen, handle)).await?;
    Ok(outcome?)
}


fn private_file(path: &Path, content: &str) -> Result<(), TestError> {
    fs::write(path, content)?;
    fs::set_permissions(path, fs::Permissions::from_mode(OWNER_ONLY))?;
    Ok(())
}


fn settings_text(dir: &Path, port: u16) -> String {
    format!(
        "url: http://127.0.0.1:{port}\nuser: metrics\npassword_file: {}\ntimeout_ms: 15000\n",
        dir.join("metrics.pass").display()
    )
}


fn write_settings(dir: &Path, port: u16) -> Result<PathBuf, TestError> {
    private_file(&dir.join("metrics.pass"), PASSWORD)?;
    let file = dir.join("metrics-fetch.yaml");
    fs::write(&file, settings_text(dir, port))?;
    Ok(file)
}


struct Site {
    dir: TempDir,
    router: Router,
    runtime: MetricsRuntime,
    module: Arc<Semaphore>,
}


fn site(modules: &str, port: u16, injected: bool) -> Result<Site, TestError> {
    let dir = tempdir()?;
    let config = config_in(&dir)?;
    seed_accounts(&config)?;
    let file = write_settings(dir.path(), port)?;
    let pg_file = dir.path().join("pg.yaml");
    fs::write(&pg_file, PG_TEXT)?;
    let module_file = dir.path().join("platform.yaml");
    fs::write(&module_file, crate::fixture::module_text(modules, &pg_file))?;
    let selected = platform::merge::parse_modules(modules)?;
    let (opened, _pg) = alerts::settings::open_pg_engine_as(&module_file, new_listener(), ACTOR)?;
    let listener = new_listener();
    let opened_runtime = open_metrics(&file, "acme", "platform", &listener)?;
    let runtime = MetricsRuntime {
        now: fixed_now,
        read: if injected { read_by_metric } else { opened_runtime.read },
        ..opened_runtime
    };
    let permits = module_semaphores(&selected);
    let module = Arc::clone(&permits.iter().find(|(held, _)| *held == Module::Metrics).ok_or("no permits")?.1);
    let (extra, access, documents) = module_parts(
        &selected,
        &Arc::new(opened),
        &permits,
        Runtimes {
            metrics: Some(&runtime),
            ..Runtimes::default()
        },
    )?;
    let built = build_state_from_files(&config, access, documents)?;
    let mut catalog = (*built.catalog.load_full()).clone();
    catalog.entry(PINGER.to_owned()).or_default();
    built.catalog.store(Arc::new(catalog));
    let state: SharedState = Arc::new(built);
    listener.state.get_or_init(|| state.clone());
    Ok(Site {
        dir,
        router: build_router(state, extra),
        runtime,
        module,
    })
}


fn bound_port() -> Result<(TcpListener, u16), TestError> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    Ok((listener, port))
}


async fn status_of(router: &Router, path: &str, token: Option<&str>) -> Result<StatusCode, TestError> {
    Ok(call(router, "GET", path, token, Body::empty()).await?.status())
}


async fn code_of(router: &Router, path: &str, token: &str) -> Result<(StatusCode, String), TestError> {
    let response = call(router, "GET", path, Some(token), Body::empty()).await?;
    let status = response.status();
    let json = body_json(response).await?;
    let code = json
        .get("error")
        .and_then(|error| error.get("code"))
        .and_then(|code| code.as_str())
        .unwrap_or("")
        .to_owned();
    Ok((status, code))
}


#[test]
fn the_module_is_named_capped_and_holds_no_pg_connection() -> TestResult {
    assert_eq!(module_of("metrics"), Some(Module::Metrics));
    assert_eq!(module_name(Module::Metrics), "metrics");
    assert_eq!(module_cap(Module::Metrics), SMALL_CAP);
    assert_eq!(pg_cap(Module::Metrics), NO_PG_CAP);
    assert_eq!(refusal_status(Module::Metrics), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(METRICS_READS, READ_POOL);
    assert!(now_seconds() > EARLIEST_NOW);
    Ok(())
}


#[test]
fn the_settings_key_is_required_only_with_metrics_and_is_start_only() -> TestResult {
    let mut settings = SettingsMap::new();
    assert_eq!(metrics_file_of(&settings, &[Module::Alerts])?, None);
    assert_eq!(metrics_file_of(&settings, &[Module::Metrics]), Err(PlatformError::MissingMetricsSettings));
    assert!(PlatformError::MissingMetricsSettings.to_string().contains(SETTING_METRICS_FETCH_SETTINGS));
    settings.insert(SETTING_METRICS_FETCH_SETTINGS.to_owned(), "/etc/m.yaml".to_owned());
    assert_eq!(metrics_file_of(&settings, &[Module::Metrics])?, Some(PathBuf::from("/etc/m.yaml")));
    assert!(start_only_keys(Selected::default()).contains(&SETTING_METRICS_FETCH_SETTINGS));
    Ok(())
}


#[test]
fn a_bad_first_file_fails_the_start_and_the_runtime_pools_are_sized() -> TestResult {
    let dir = tempdir()?;
    let file = write_settings(dir.path(), 1)?;
    let runtime = open_metrics(&file, "acme", "platform", &new_listener())?;
    assert_eq!(runtime.reads.available_permits(), METRICS_READS);
    assert_eq!(current_config(&runtime.settings).user, "metrics");
    fs::write(&file, "url: [\n")?;
    assert_eq!(
        open_metrics(&file, "acme", "platform", &new_listener()).err(),
        Some(PlatformError::MetricsSettings)
    );
    Ok(())
}


#[test]
fn a_selected_module_without_its_runtime_is_a_build_error() -> TestResult {
    let dir = tempdir()?;
    let pg_file = dir.path().join("pg.yaml");
    fs::write(&pg_file, PG_TEXT)?;
    let module_file = dir.path().join("platform.yaml");
    fs::write(&module_file, crate::fixture::module_text("metrics", &pg_file))?;
    let (opened, _pg) = alerts::settings::open_pg_engine_as(&module_file, new_listener(), ACTOR)?;
    let built = module_parts(
        &[Module::Metrics],
        &Arc::new(opened),
        &module_semaphores(&[Module::Metrics]),
        Runtimes::default(),
    );
    assert_eq!(built.err().ok_or("built")?, PlatformError::MissingMetricsRuntime);
    Ok(())
}


#[test]
fn every_error_has_its_status_code_and_category() -> TestResult {
    let table = [
        (SeriesError::BadRequest, StatusCode::BAD_REQUEST, "request"),
        (SeriesError::StepNotAligned, StatusCode::BAD_REQUEST, "step_not_aligned"),
        (SeriesError::NoTable, StatusCode::BAD_REQUEST, "no_table_for_range"),
        (SeriesError::Tenant, StatusCode::INTERNAL_SERVER_ERROR, "tenant"),
        (SeriesError::Setup, StatusCode::INTERNAL_SERVER_ERROR, "setup"),
        (SeriesError::Join, StatusCode::INTERNAL_SERVER_ERROR, "task"),
        (SeriesError::ProfileChanged, StatusCode::SERVICE_UNAVAILABLE, "reader_profile_changed"),
        (SeriesError::BoundReached, StatusCode::SERVICE_UNAVAILABLE, "metrics_bound_reached"),
        (SeriesError::Unavailable, StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
        (SeriesError::Malformed, StatusCode::BAD_GATEWAY, "malformed_reply"),
        (SeriesError::Refused, StatusCode::BAD_GATEWAY, "refused"),
        (SeriesError::Busy, StatusCode::TOO_MANY_REQUESTS, "busy"),
    ];
    table.iter().for_each(|(error, status, category)| {
        assert_eq!(series_failure(*error).status(), *status, "{error:?}");
        assert_eq!(error_category(*error), *category);
    });
    Ok(())
}


#[tokio::test]
async fn a_task_that_ended_without_a_result_is_the_fixed_join_error() -> TestResult {
    let handle = tokio::spawn(std::future::pending::<Result<SeriesData, SeriesError>>());
    handle.abort();
    assert_eq!(joined(handle.await).err(), Some(SeriesError::Join));
    assert_eq!(joined(Ok(Ok(points(vec![(1, POINT_TWO)])))), Ok(points(vec![(1, POINT_TWO)])));
    Ok(())
}


#[tokio::test]
async fn the_route_serves_readers_and_analysts_and_refuses_the_rest() -> TestResult {
    let fixed = site("metrics", 1, true)?;
    let token = login(&fixed.router, READER).await?;
    let path = format!("/metrics/series?{GOOD}");
    let response = call(&fixed.router, "GET", &path, Some(&token), Body::empty()).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let json = body_json(response).await?;
    assert_eq!(json.get("metric").and_then(|value| value.as_str()), Some("cpu"));
    assert_eq!(json.get("aggregate").and_then(|value| value.as_str()), Some("avg"));
    assert_eq!(json.get("points").and_then(|points| points.as_array()).map(Vec::len), Some(POINTS_SERVED));
    assert_eq!(fixed.module.available_permits(), SMALL_CAP);
    assert_eq!(fixed.runtime.reads.available_permits(), METRICS_READS);
    let analyst = login(&fixed.router, ANALYST).await?;
    assert_eq!(status_of(&fixed.router, &path, Some(&analyst)).await?, StatusCode::OK);
    let auditor = login(&fixed.router, AUDITOR).await?;
    assert_eq!(status_of(&fixed.router, &path, Some(&auditor)).await?, StatusCode::OK);
    let pinger = login(&fixed.router, PINGER).await?;
    assert_eq!(status_of(&fixed.router, &path, Some(&pinger)).await?, StatusCode::FORBIDDEN);
    assert_eq!(status_of(&fixed.router, &path, None).await?, StatusCode::UNAUTHORIZED);
    for method in ["HEAD", "POST", "PUT", "DELETE"] {
        assert_eq!(
            call(&fixed.router, method, &path, Some(&analyst), Body::empty()).await?.status(),
            StatusCode::FORBIDDEN,
            "{method}"
        );
    }
    assert!(fixed.dir.path().exists());
    Ok(())
}


#[tokio::test]
async fn a_forged_query_is_a_400_before_any_permit_or_read() -> TestResult {
    let fixed = site("metrics", 1, true)?;
    let token = login(&fixed.router, READER).await?;
    let held = Arc::clone(&fixed.runtime.reads).try_acquire_many_owned(u32::try_from(METRICS_READS)?)?;
    let forged = [
        format!("{GOOD}&tenant=b"),
        format!("{GOOD}&metric=b"),
        format!("{GOOD}&label=x%27%20OR%201%3D1--%3Dv"),
        format!("{GOOD}&label=check%3Da%0Ab"),
        "metric=cpu&from=0&to=4000000000&step=1&agg=avg".to_owned(),
        "metric=cpu&from=1799996400&to=1800000000&step=60&agg=quantile(0.5)".to_owned(),
        "metric=cpu&from=1799996400&to=18446744073709551615&step=60&agg=avg".to_owned(),
        String::new(),
    ];
    for query in forged {
        let path = format!("/metrics/series?{query}");
        assert_eq!(status_of(&fixed.router, &path, Some(&token)).await?, StatusCode::BAD_REQUEST, "{query}");
    }
    assert_eq!(status_of(&fixed.router, "/metrics/series", Some(&token)).await?, StatusCode::BAD_REQUEST);
    drop(held);
    Ok(())
}


#[tokio::test]
async fn a_step_off_the_table_and_a_range_beyond_every_table_are_named() -> TestResult {
    let fixed = site("metrics", 1, true)?;
    let token = login(&fixed.router, READER).await?;
    let old_from = FIXED_NOW - OLD_DAYS * DAY;
    let aligned = format!("/metrics/series?metric=cpu&from={old_from}&to={}&step=90&agg=avg", old_from + HOUR);
    assert_eq!(
        code_of(&fixed.router, &aligned, &token).await?,
        (StatusCode::BAD_REQUEST, "step_not_aligned".to_owned())
    );
    let none = format!("/metrics/series?metric=cpu&from={old_from}&to={}&step=10&agg=avg", old_from + HOUR);
    assert_eq!(
        code_of(&fixed.router, &none, &token).await?,
        (StatusCode::BAD_REQUEST, "no_table_for_range".to_owned())
    );
    Ok(())
}


#[tokio::test]
async fn each_read_failure_has_its_fixed_status_and_code() -> TestResult {
    let fixed = site("metrics", 1, true)?;
    let token = login(&fixed.router, READER).await?;
    let table = [
        ("refused", StatusCode::BAD_GATEWAY, "reader_refused"),
        ("bound", StatusCode::SERVICE_UNAVAILABLE, "metrics_bound_reached"),
        ("unavailable", StatusCode::SERVICE_UNAVAILABLE, "reader_unavailable"),
        ("malformed", StatusCode::BAD_GATEWAY, "malformed_reply"),
        ("profile", StatusCode::SERVICE_UNAVAILABLE, "reader_profile_changed"),
    ];
    for (metric, status, code) in table {
        let path = format!("/metrics/series?metric={metric}&from=1799996400&to=1800000000&step=60&agg=max");
        assert_eq!(code_of(&fixed.router, &path, &token).await?, (status, code.to_owned()), "{metric}");
    }
    let setup = "/metrics/series?metric=setup&from=1799996400&to=1800000000&step=60&agg=max";
    assert_eq!(status_of(&fixed.router, setup, Some(&token)).await?, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(fixed.module.available_permits(), SMALL_CAP);
    assert_eq!(fixed.runtime.reads.available_permits(), METRICS_READS);
    Ok(())
}


#[tokio::test]
async fn a_full_pool_is_a_429_before_any_read_and_gives_back_what_it_took() -> TestResult {
    let fixed = site("metrics", 1, true)?;
    let token = login(&fixed.router, READER).await?;
    let path = "/metrics/series?metric=refused&from=1799996400&to=1800000000&step=60&agg=avg";
    let module_held = Arc::clone(&fixed.module).try_acquire_many_owned(u32::try_from(SMALL_CAP)?)?;
    assert_eq!(
        code_of(&fixed.router, path, &token).await?,
        (StatusCode::TOO_MANY_REQUESTS, "busy".to_owned())
    );
    assert_eq!(fixed.runtime.reads.available_permits(), METRICS_READS);
    drop(module_held);
    let reads_held = Arc::clone(&fixed.runtime.reads).try_acquire_many_owned(u32::try_from(METRICS_READS)?)?;
    assert_eq!(
        code_of(&fixed.router, path, &token).await?,
        (StatusCode::TOO_MANY_REQUESTS, "busy".to_owned())
    );
    assert_eq!(fixed.module.available_permits(), SMALL_CAP);
    drop(reads_held);
    assert_eq!(code_of(&fixed.router, path, &token).await?.0, StatusCode::BAD_GATEWAY);
    Ok(())
}


#[tokio::test]
async fn the_real_read_sends_the_tenant_and_holds_both_permits_until_it_ends() -> TestResult {
    let (listener, port) = bound_port()?;
    let fixed = site("metrics", port, false)?;
    let (release, held) = channel();
    let Stand { handle, read_seen } = stand_in(listener, Some(held));
    let token = login(&fixed.router, READER).await?;
    let path = format!("/metrics/series?{GOOD}&label=host%3Dweb-01");
    let router = fixed.router.clone();
    let first = tokio::spawn(async move {
        call(&router, "GET", &path, Some(&token), Body::empty())
            .await
            .map(|response| response.status())
            .map_err(|error| error.to_string())
    });
    let running = stand_in_seen(read_seen, handle).await?;
    assert_eq!(fixed.module.available_permits(), SMALL_CAP - 1);
    assert_eq!(fixed.runtime.reads.available_permits(), METRICS_READS - 1);
    release.send(())?;
    assert_eq!(first.await??, StatusCode::OK);
    assert_eq!(fixed.module.available_permits(), SMALL_CAP);
    assert_eq!(fixed.runtime.reads.available_permits(), METRICS_READS);
    let seen = running.join().map_err(|_| "stand-in panicked")??;
    let read = seen.get(1).ok_or("no read")?;
    assert!(read.contains("param_tenant=acme"), "{read}");
    assert!(read.contains("param_label_value_0=web-01"), "{read}");
    assert!(read.contains("max_result_rows = 2001"), "{read}");
    assert!(seen.iter().all(|text| !text.lines().next().unwrap_or("").contains(PASSWORD)));
    assert!(read.to_lowercase().contains(&format!("x-clickhouse-key: {}", PASSWORD.to_lowercase())));
    Ok(())
}


#[tokio::test]
async fn a_platform_without_the_module_denies_the_path_and_hides_it_from_the_documents() -> TestResult {
    let fixture = crate::fixture::fixture("alerts")?;
    let token = login(&fixture.router, READER).await?;
    assert_eq!(status_of(&fixture.router, "/metrics/series", Some(&token)).await?, StatusCode::FORBIDDEN);
    assert_eq!(status_of(&fixture.router, "/metrics/series", None).await?, StatusCode::UNAUTHORIZED);
    let document = body_json(call(&fixture.router, "GET", "/openapi.json", Some(&token), Body::empty()).await?).await?;
    assert!(document.get("paths").and_then(|paths| paths.get("/metrics/series")).is_none());
    let served = site("metrics", 1, true)?;
    let served_token = login(&served.router, READER).await?;
    let served_document = body_json(call(&served.router, "GET", "/openapi.json", Some(&served_token), Body::empty()).await?).await?;
    assert!(served_document.get("paths").and_then(|paths| paths.get("/metrics/series")).is_some());
    Ok(())
}


#[test]
fn the_tenant_is_start_only_with_metrics() -> TestResult {
    assert!(start_only_keys(Selected {
        metrics_selected: true,
        ..Selected::default()
    })
    .contains(&core_api::reload::TENANT_START_ONLY));
    assert!(!start_only_keys(Selected::default()).contains(&core_api::reload::TENANT_START_ONLY));
    Ok(())
}


#[test]
fn a_bad_file_keeps_its_fixed_text() -> TestResult {
    let dir = tempdir()?;
    let file = write_settings(dir.path(), 1)?;
    fs::write(&file, settings_text(dir.path(), 1).replace("timeout_ms: 15000", "timeout_ms: 0"))?;
    let refusal = settings_loader(file.clone())().err().ok_or("loaded")?;
    assert!(refusal.to_string().contains("timeout_ms must be"), "{refusal}");
    fs::write(&file, "url: [\n")?;
    let parse = settings_loader(file.clone())().err().ok_or("loaded")?;
    assert!(parse.to_string().contains("metrics-fetch.yaml"), "{parse}");
    let again = metric_alerts::fetch::load_fetch_settings(&file).err().ok_or("loaded")?;
    assert!(settings_refusal(&file, again).to_string().contains("metrics-fetch.yaml"));
    Ok(())
}


async fn echoed(router: &Router, token: &str) -> Result<f64, TestError> {
    let path = format!("/metrics/series?{}", GOOD.replace("metric=cpu", "metric=echo"));
    let response = call(router, "GET", &path, Some(token), Body::empty()).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let json = body_json(response).await?;
    Ok(json
        .get("points")
        .and_then(|points| points.get(0))
        .and_then(|point| point.get("value"))
        .and_then(|value| value.as_f64())
        .ok_or("no value")?)
}


#[tokio::test]
async fn an_invalid_edit_keeps_serving_the_old_settings() -> TestResult {
    let fixed = site("metrics", 1, true)?;
    let file = fixed.dir.path().join("metrics-fetch.yaml");
    let token = login(&fixed.router, READER).await?;
    assert_eq!(echoed(&fixed.router, &token).await?, BASE_TIMEOUT);
    fs::write(
        &file,
        settings_text(fixed.dir.path(), 1).replace("timeout_ms: 15000", "timeout_ms: 16000"),
    )?;
    assert!(matches!(reload(&fixed.runtime.settings), ReloadOutcome::Applied { .. }));
    assert_eq!(echoed(&fixed.router, &token).await?, NEW_TIMEOUT);
    fs::write(&file, "url: [\n")?;
    assert_eq!(echoed(&fixed.router, &token).await?, NEW_TIMEOUT);
    fs::write(&file, settings_text(fixed.dir.path(), 1).replace("user: metrics", "user: "))?;
    assert_eq!(echoed(&fixed.router, &token).await?, NEW_TIMEOUT);
    assert!(matches!(reload(&fixed.runtime.settings), ReloadOutcome::Refused { .. }));
    assert_eq!(echoed(&fixed.router, &token).await?, NEW_TIMEOUT);
    let fifo = fixed.dir.path().join("fifo.yaml");
    assert!(std::process::Command::new("mkfifo").arg(&fifo).status()?.success());
    fs::remove_file(&file)?;
    std::os::unix::fs::symlink(&fifo, &file)?;
    assert!(matches!(reload(&fixed.runtime.settings), ReloadOutcome::Refused { .. }));
    fs::remove_file(&file)?;
    assert!(matches!(reload(&fixed.runtime.settings), ReloadOutcome::Refused { .. }));
    assert_eq!(echoed(&fixed.router, &token).await?, NEW_TIMEOUT);
    Ok(())
}


#[tokio::test]
async fn an_invalid_reload_is_audited_denied_and_kept() -> TestResult {
    let fixed = site("metrics", 1, true)?;
    let file = fixed.dir.path().join("metrics-fetch.yaml");
    fs::write(&file, settings_text(fixed.dir.path(), 1).replace("timeout_ms: 15000", "timeout_ms: 0"))?;
    assert!(matches!(reload(&fixed.runtime.settings), ReloadOutcome::Refused { .. }));
    assert_eq!(current_config(&fixed.runtime.settings).timeout_ms, BASE_TIMEOUT_MS);
    fs::write(
        &file,
        settings_text(fixed.dir.path(), 1).replace("timeout_ms: 15000", "timeout_ms: 16000"),
    )?;
    assert!(matches!(reload(&fixed.runtime.settings), ReloadOutcome::Applied { .. }));
    let audit = fs::read_to_string(fixed.dir.path().join("audit.log"))?;
    assert!(
        audit.contains("config.reload") && audit.contains("denied") && audit.contains("success"),
        "{audit}"
    );
    Ok(())
}


#[tokio::test]
async fn the_reload_audit_holds_no_password_marker() -> TestResult {
    let fixed = site("metrics", 1, true)?;
    let file = fixed.dir.path().join("metrics-fetch.yaml");
    private_file(&fixed.dir.path().join("second.pass"), SECOND_PASSWORD)?;
    let text = settings_text(fixed.dir.path(), 1).replace("metrics.pass", "second.pass");
    fs::write(&file, text)?;
    assert!(matches!(reload(&fixed.runtime.settings), ReloadOutcome::Applied { .. }));
    let audit = fs::read_to_string(fixed.dir.path().join("audit.log"))?;
    assert!(audit.contains("password_file") && audit.contains("second.pass"), "{audit}");
    assert!(!audit.contains(PASSWORD) && !audit.contains(SECOND_PASSWORD), "{audit}");
    Ok(())
}


#[tokio::test]
async fn a_rotated_password_applies_without_a_reload_and_a_swap_mid_read_finishes_on_the_old_snapshot() -> TestResult {
    let (listener, port) = bound_port()?;
    let fixed = site("metrics", port, false)?;
    let (release, held) = channel();
    let Stand { handle, read_seen } = stand_in(listener, Some(held));
    private_file(&fixed.dir.path().join("metrics.pass"), "ROTATED-marker")?;
    let token = login(&fixed.router, READER).await?;
    let path = format!("/metrics/series?{GOOD}");
    let router = fixed.router.clone();
    let first = tokio::spawn(async move {
        call(&router, "GET", &path, Some(&token), Body::empty())
            .await
            .map(|response| response.status())
            .map_err(|error| error.to_string())
    });
    let running = stand_in_seen(read_seen, handle).await?;
    let file = fixed.dir.path().join("metrics-fetch.yaml");
    fs::write(&file, settings_text(fixed.dir.path(), 1))?;
    assert!(matches!(reload(&fixed.runtime.settings), ReloadOutcome::Applied { .. }));
    release.send(())?;
    assert_eq!(first.await??, StatusCode::OK);
    let seen = running.join().map_err(|_| "stand-in panicked")??;
    let read = seen.get(1).ok_or("no read")?;
    assert!(read.to_lowercase().contains("x-clickhouse-key: rotated-marker"), "{read}");
    assert!(!read.contains(PASSWORD));
    Ok(())
}


#[tokio::test]
async fn a_non_finite_bucket_is_named_and_the_rest_served() -> TestResult {
    let fixed = site("metrics", 1, true)?;
    let token = login(&fixed.router, READER).await?;
    let path = format!("/metrics/series?{}", GOOD.replace("metric=cpu", "metric=overflow"));
    let response = call(&fixed.router, "GET", &path, Some(&token), Body::empty()).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let json = body_json(response).await?;
    assert_eq!(json.get("points").and_then(|points| points.as_array()).map(Vec::len), Some(1));
    let named = json.get("non_finite").and_then(|list| list.as_array()).ok_or("no non_finite")?;
    let kinds: Vec<&str> = named
        .iter()
        .filter_map(|entry| entry.get("kind").and_then(|kind| kind.as_str()))
        .collect();
    assert_eq!(kinds, vec!["positive_overflow", "negative_overflow", "undefined"]);
    let first = named.first().and_then(|entry| entry.get("ts")).and_then(|ts| ts.as_u64());
    assert_eq!(first, Some(FIXED_NOW - HOUR + MINUTE));
    let plain = format!("/metrics/series?{GOOD}");
    let empty = body_json(call(&fixed.router, "GET", &plain, Some(&token), Body::empty()).await?).await?;
    assert_eq!(empty.get("non_finite").and_then(|list| list.as_array()).map(Vec::len), Some(0));
    Ok(())
}


const MARKER: &str = "SECRETMARK-9f3a";


const OVERSIZE_PASSWORD: usize = 2_048;


fn password_edits(dir: &Path) -> Result<Vec<(&'static str, PathBuf)>, TestError> {
    let missing = dir.join("absent.pass");
    let long = dir.join("long.pass");
    private_file(&long, &"p".repeat(OVERSIZE_PASSWORD))?;
    let empty = dir.join("empty.pass");
    private_file(&empty, "")?;
    let newline = dir.join("newline.pass");
    private_file(&newline, "\n")?;
    let binary = dir.join("binary.pass");
    fs::write(&binary, NOT_UTF8)?;
    fs::set_permissions(&binary, fs::Permissions::from_mode(OWNER_ONLY))?;
    let loose = dir.join("loose.pass");
    fs::write(&loose, MARKER)?;
    fs::set_permissions(&loose, fs::Permissions::from_mode(LOOSE_MODE))?;
    let link = dir.join("link.pass");
    std::os::unix::fs::symlink(dir.join("metrics.pass"), &link)?;
    let fifo = dir.join("fifo.pass");
    assert!(std::process::Command::new("mkfifo").arg(&fifo).status()?.success());
    Ok(vec![
        ("missing", missing),
        ("long", long),
        ("empty", empty),
        ("newline", newline),
        ("binary", binary),
        ("loose", loose),
        ("link", link),
        ("fifo", fifo),
    ])
}


const LOOSE_MODE: u32 = 0o644;


const NOT_UTF8: [u8; 3] = [0xff, 0xfe, 0xfd];


#[tokio::test]
async fn a_password_file_that_every_read_would_refuse_is_refused_at_reload_and_the_old_file_kept() -> TestResult {
    let fixed = site("metrics", 1, true)?;
    let file = fixed.dir.path().join("metrics-fetch.yaml");
    let cases = password_edits(fixed.dir.path())?;
    let results = cases
        .iter()
        .map(|(name, path)| {
            fs::write(
                &file,
                settings_text(fixed.dir.path(), 1).replace(&fixed.dir.path().join("metrics.pass").display().to_string(), &path.display().to_string()),
            )?;
            let outcome = reload(&fixed.runtime.settings);
            Ok::<_, TestError>((*name, matches!(outcome, ReloadOutcome::Refused { .. })))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let accepted: Vec<_> = results.iter().filter(|(_, refused)| !refused).collect();
    assert!(accepted.is_empty(), "{accepted:?}");
    assert_eq!(
        current_config(&fixed.runtime.settings).password_file,
        fixed.dir.path().join("metrics.pass")
    );
    let audit = fs::read_to_string(fixed.dir.path().join("audit.log"))?;
    assert!(audit.contains("denied"), "{audit}");
    assert!(!audit.contains(MARKER) && !audit.contains(PASSWORD), "{audit}");
    Ok(())
}


#[tokio::test]
async fn a_ca_file_that_every_read_would_refuse_is_refused_at_reload_and_the_old_file_kept() -> TestResult {
    let fixed = site("metrics", 1, true)?;
    let file = fixed.dir.path().join("metrics-fetch.yaml");
    let base = settings_text(fixed.dir.path(), 1);
    let junk = fixed.dir.path().join("junk.pem");
    fs::write(&junk, MARKER)?;
    let missing = fixed.dir.path().join("absent.pem");
    let cases = [junk, missing, PathBuf::from("/dev/null")];
    let refused = cases
        .iter()
        .map(|path| {
            fs::write(&file, format!("{base}ca_file: {}\n", path.display()))?;
            Ok::<_, TestError>(matches!(reload(&fixed.runtime.settings), ReloadOutcome::Refused { .. }))
        })
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(refused, vec![true; cases.len()]);
    assert!(current_config(&fixed.runtime.settings).ca_file.is_none());
    let audit = fs::read_to_string(fixed.dir.path().join("audit.log"))?;
    assert!(audit.contains("denied") && !audit.contains(MARKER), "{audit}");
    Ok(())
}


const BEGIN_WITHOUT_END: &str = "-----BEGIN SECRETMARK-9f3a-----\nAAAA\n";


#[test]
fn a_refusal_for_a_secret_keeps_no_marker_and_no_source() -> TestResult {
    let dir = tempdir()?;
    let file = write_settings(dir.path(), 1)?;
    let ca = dir.path().join("unterminated.pem");
    fs::write(&ca, BEGIN_WITHOUT_END)?;
    fs::write(&file, format!("{}ca_file: {}\n", settings_text(dir.path(), 1), ca.display()))?;
    let refusal = settings_loader(file.clone())().err().ok_or("loaded")?;
    let leaked = leaks_in_chain(&refusal, MARKER);
    assert!(leaked.is_empty(), "{leaked:?}");
    fs::write(dir.path().join("metrics.pass"), [MARKER.as_bytes(), &NOT_UTF8].concat())?;
    fs::set_permissions(dir.path().join("metrics.pass"), fs::Permissions::from_mode(OWNER_ONLY))?;
    fs::write(&file, settings_text(dir.path(), 1))?;
    let loose = settings_loader(file)().err().ok_or("loaded")?;
    let loose_leaked = leaks_in_chain(&loose, MARKER);
    assert!(loose_leaked.is_empty(), "{loose_leaked:?}");
    Ok(())
}


#[test]
fn the_first_file_is_refused_when_its_password_is_missing() -> TestResult {
    let dir = tempdir()?;
    let file = write_settings(dir.path(), 1)?;
    fs::remove_file(dir.path().join("metrics.pass"))?;
    assert!(open_metrics(&file, "acme", "platform", &new_listener()).is_err());
    Ok(())
}


#[tokio::test]
async fn a_secret_written_after_the_settings_is_denied_until_the_next_reload() -> TestResult {
    let fixed = site("metrics", 1, true)?;
    let file = fixed.dir.path().join("metrics-fetch.yaml");
    let late = fixed.dir.path().join("late.pass");
    fs::write(&file, settings_text(fixed.dir.path(), 1).replace("metrics.pass", "late.pass"))?;
    assert!(matches!(reload(&fixed.runtime.settings), ReloadOutcome::Refused { .. }));
    private_file(&late, SECOND_PASSWORD)?;
    assert!(matches!(reload(&fixed.runtime.settings), ReloadOutcome::Applied { .. }));
    assert_eq!(current_config(&fixed.runtime.settings).password_file, late);
    Ok(())
}


#[tokio::test]
async fn the_non_finite_kinds_are_pinned_in_the_document_from_the_one_enum() -> TestResult {
    let served = site("metrics", 1, true)?;
    let token = login(&served.router, READER).await?;
    let document = body_json(call(&served.router, "GET", "/openapi.json", Some(&token), Body::empty()).await?).await?;
    let kinds = document
        .pointer("/components/schemas/SeriesNonFiniteKind/enum")
        .and_then(|values| values.as_array())
        .ok_or("no enum")?;
    assert_eq!(kinds, &["positive_overflow", "negative_overflow", "undefined"]);
    let wire: Vec<_> = [NonFiniteKind::PositiveOverflow, NonFiniteKind::NegativeOverflow, NonFiniteKind::Undefined]
        .into_iter()
        .map(|kind| serde_json::to_value(non_finite_kind(kind)))
        .collect::<Result<_, _>>()?;
    assert_eq!(wire, kinds.clone());
    Ok(())
}


#[tokio::test]
async fn a_stand_in_that_failed_before_announcing_is_named_not_disconnected() -> TestResult {
    let (announce, read_seen) = channel::<()>();
    let handle = spawn(move || {
        drop(announce);
        Err(io::Error::new(io::ErrorKind::TimedOut, "the client never connected"))
    });
    let named = stand_in_seen(read_seen, handle).await.err().ok_or("no error")?.to_string();
    assert!(
        named.contains("the stand-in failed") && named.contains("the client never connected") && named.contains("TimedOut"),
        "{named}"
    );
    assert!(!named.contains("Disconnected"), "{named}");
    Ok(())
}


#[tokio::test]
async fn a_stand_in_that_panicked_or_ended_silently_is_named() -> TestResult {
    let (announce, read_seen) = channel::<()>();
    let panicking: StandHandle = spawn(move || {
        drop(announce);
        std::panic::resume_unwind(Box::new("boom"))
    });
    let named = stand_in_seen(read_seen, panicking).await.err().ok_or("no error")?.to_string();
    assert_eq!(named, "stand-in panicked");
    let (quiet, quiet_seen) = channel::<()>();
    let ended: StandHandle = spawn(move || {
        drop(quiet);
        Ok(Vec::new())
    });
    let named_end = stand_in_seen(quiet_seen, ended).await.err().ok_or("no error")?.to_string();
    assert!(named_end.contains("ended without announcing"), "{named_end}");
    let (announced, announced_seen) = channel::<()>();
    announced.send(())?;
    let kept: StandHandle = spawn(|| Ok(vec!["kept".to_owned()]));
    let returned = stand_in_seen(announced_seen, kept).await?;
    assert_eq!(returned.join().map_err(|_| "panicked")??, vec!["kept".to_owned()]);
    Ok(())
}
