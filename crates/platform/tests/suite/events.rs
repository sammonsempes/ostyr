use crate::fixture::{body_json, call, config_in, login, seed_accounts, ANALYST, PG_TEXT, PINGER, READER};
use crate::markers::leaks_in_chain;
use crate::types::{TestError, TestResult};
use axum::body::Body;
use axum::http::StatusCode;
use axum::Router;
use core_api::routes::build_router;
use core_api::server::new_listener;
use core_api::state::build_state_from_files;
use core_api::types::SharedState;
use core_config::reload::{current_config, reload, ReloadOutcome};
use core_config::types::SettingsMap;
use core_pg::scope::tenant_scope;
use hunt_packs::events::{Cursor, EventsError, EventsRequest, FetchSettings, Filter};
use platform::error::PlatformError;
use platform::events::{
    events_file_of, now_ms, open_events, permitted_backend, settings_loader, settings_refusal, settings_state, EventsRuntime, SETTING_EVENTS_SETTINGS,
};
use platform::merge::{module_of, module_parts, modules_of, start_only_keys, Runtimes, Selected, ACTOR};
use platform::model::Module;
use platform::permits::{module_cap, module_name, module_semaphores, pg_cap, refusal_status, NO_PG_CAP, SMALL_CAP};
use std::fs;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;
use std::thread::{sleep, spawn, JoinHandle};
use std::time::Duration;
use tempfile::{tempdir, TempDir};
use tokio::sync::Semaphore;


pub const FIXED_NOW: i64 = 1_800_000_000_000;


const ROW_TIME: i64 = 1_799_999_999_000;


const HOUR_MS: i64 = 3_600_000;


const HEADER_END: &str = "\r\n\r\n";


const CHUNK: usize = 4096;


const ZERO_BYTE: u8 = 0;


const RELOADED_TIMEOUT_MS: u64 = 16_000;


const EARLIEST_NOW_MS: i64 = 1_000_000_000_000;


const MAX_READS: usize = 1_000;


const ACCEPT_POLL: Duration = Duration::from_millis(20);


const MAX_ACCEPT_POLLS: usize = 1_000;


pub const GATE_WAIT: Duration = Duration::from_secs(20);


pub const PASSWORD: &str = "EVENTSPW-platform-marker";


const OWNER_ONLY: u32 = 0o600;


pub const CLEAN_NAMES: [&str; 19] = [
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


pub fn accept_guarded(listener: &TcpListener) -> io::Result<TcpStream> {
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


pub fn read_request(stream: &mut TcpStream) -> io::Result<String> {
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


pub fn respond(stream: &mut TcpStream, body: &[u8]) -> io::Result<()> {
    let mut reply = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).into_bytes();
    reply.extend_from_slice(body);
    stream.write_all(&reply)
}


fn row(time: i64) -> String {
    serde_json::json!({
        "out_time": time.to_string(), "out_host": "web-01", "out_host_omitted": "0", "out_kind": "event", "out_kind_omitted": "0",
        "out_category": ["process"], "out_category_omitted": "0", "out_category_cut": "0", "out_action": "start", "out_action_omitted": "0",
        "out_outcome": "success", "out_outcome_omitted": "0", "out_dataset": "linux.exec", "out_dataset_omitted": "0",
        "out_user": "root", "out_user_omitted": "0", "out_source_ip": "10.0.0.1", "out_source_ip_omitted": "0",
        "out_destination_ip": "10.0.0.2", "out_destination_ip_omitted": "0", "out_destination_port": "0",
        "out_process": "curl", "out_process_omitted": "0", "out_ingested": "0",
        "out_message": "LINE-MARKER-41ae", "out_message_omitted": "0"
    })
    .to_string()
}


struct Stand {
    handle: JoinHandle<io::Result<Vec<String>>>,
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
        respond(&mut stream, format!("{}\n", row(ROW_TIME)).as_bytes())?;
        Ok(vec![check, seen])
    });
    Stand { handle, read_seen }
}


fn private_file(path: &Path, content: &str) -> Result<(), TestError> {
    fs::write(path, content)?;
    fs::set_permissions(path, fs::Permissions::from_mode(OWNER_ONLY))?;
    Ok(())
}


const DEFAULT_TIMEOUT_MS: u64 = 15_000;


pub const PATIENT_TIMEOUT_MS: u64 = 120_000;


fn settings_text(dir: &Path, port: u16) -> String {
    format!(
        "url: http://127.0.0.1:{port}\nuser: events\npassword_file: {}\ndatabase: ostyr\ntimeout_ms: 15000\n",
        dir.join("events.pass").display()
    )
}


pub fn write_settings(dir: &Path, port: u16) -> Result<PathBuf, TestError> {
    write_settings_timed(dir, port, DEFAULT_TIMEOUT_MS)
}


pub fn write_settings_timed(dir: &Path, port: u16, timeout_ms: u64) -> Result<PathBuf, TestError> {
    private_file(&dir.join("events.pass"), PASSWORD)?;
    let file = dir.join("events-fetch.yaml");
    fs::write(
        &file,
        settings_text(dir, port).replace("timeout_ms: 15000", &format!("timeout_ms: {timeout_ms}")),
    )?;
    Ok(file)
}


pub struct Site {
    pub dir: TempDir,
    pub router: Router,
    pub runtime: EventsRuntime,
    pub file: PathBuf,
    pub permits: Arc<Semaphore>,
}


pub fn site(modules: &str, port: u16) -> Result<Site, TestError> {
    site_timed(modules, port, DEFAULT_TIMEOUT_MS)
}


pub fn site_timed(modules: &str, port: u16, timeout_ms: u64) -> Result<Site, TestError> {
    let dir = tempdir()?;
    let config = config_in(&dir)?;
    seed_accounts(&config)?;
    let file = write_settings_timed(dir.path(), port, timeout_ms)?;
    let pg_file = dir.path().join("pg.yaml");
    fs::write(&pg_file, PG_TEXT)?;
    let module_file = dir.path().join("platform.yaml");
    fs::write(
        &module_file,
        format!(
            "name: platform\nversion: \"1\"\ntenant: acme\nsettings:\n  modules: \"{modules}\"\n  pg_settings: {}\n  {SETTING_EVENTS_SETTINGS}: {}\n",
            pg_file.display(),
            file.display()
        ),
    )?;
    let loaded = core_config::load::load_module(&module_file)?;
    let selected = modules_of(&loaded.settings)?;
    let (opened, _pg) = alerts::settings::open_pg_engine_as(&module_file, new_listener(), ACTOR)?;
    let listener = new_listener();
    let opened_events = open_events(&file, "acme", "platform", &listener)?;
    let runtime = EventsRuntime {
        settings: opened_events.settings,
        now_ms: Arc::new(|| FIXED_NOW),
    };
    let permits = module_semaphores(&selected);
    let events_permits = Arc::clone(&permits.iter().find(|(module, _)| *module == Module::Events).ok_or("no permits")?.1);
    let (extra, access, documents) = module_parts(
        &selected,
        &Arc::new(opened),
        &permits,
        Runtimes {
            events: Some(&runtime),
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
        file,
        permits: events_permits,
    })
}


pub fn bound_port() -> Result<(TcpListener, u16), TestError> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    Ok((listener, port))
}


pub async fn status_of(router: &Router, method: &str, path: &str, token: Option<&str>) -> Result<StatusCode, TestError> {
    Ok(call(router, method, path, token, Body::empty()).await?.status())
}


fn request() -> EventsRequest {
    EventsRequest {
        cursor: Cursor {
            from_ms: FIXED_NOW - HOUR_MS,
            before_ms: FIXED_NOW,
            skip: 0,
        },
        filter: Filter::default(),
    }
}


#[test]
fn the_module_is_named_capped_and_holds_no_pg_connection() -> TestResult {
    assert_eq!(module_of("events"), Some(Module::Events));
    assert_eq!(module_name(Module::Events), "events");
    assert_eq!(module_cap(Module::Events), SMALL_CAP);
    assert_eq!(pg_cap(Module::Events), NO_PG_CAP);
    assert_eq!(refusal_status(Module::Events), StatusCode::SERVICE_UNAVAILABLE);
    Ok(())
}


#[test]
fn the_settings_key_is_required_only_with_events_and_is_start_only() -> TestResult {
    let mut settings = SettingsMap::new();
    assert_eq!(events_file_of(&settings, &[Module::Alerts])?, None);
    assert_eq!(events_file_of(&settings, &[Module::Events]), Err(PlatformError::MissingEventsSettings));
    assert!(PlatformError::MissingEventsSettings.to_string().contains(SETTING_EVENTS_SETTINGS));
    settings.insert(SETTING_EVENTS_SETTINGS.to_owned(), "/etc/e.yaml".to_owned());
    assert_eq!(events_file_of(&settings, &[Module::Events])?, Some(PathBuf::from("/etc/e.yaml")));
    assert!(start_only_keys(Selected::default()).contains(&SETTING_EVENTS_SETTINGS));
    assert!(start_only_keys(Selected {
        events_selected: true,
        ..Selected::default()
    })
    .contains(&core_api::reload::TENANT_START_ONLY));
    assert!(!start_only_keys(Selected::default()).contains(&core_api::reload::TENANT_START_ONLY));
    Ok(())
}


#[test]
fn a_selected_module_without_its_runtime_is_a_build_error() -> TestResult {
    let dir = tempdir()?;
    let pg_file = dir.path().join("pg.yaml");
    fs::write(&pg_file, PG_TEXT)?;
    let module_file = dir.path().join("platform.yaml");
    fs::write(&module_file, crate::fixture::module_text("events", &pg_file))?;
    let (opened, _pg) = alerts::settings::open_pg_engine_as(&module_file, new_listener(), ACTOR)?;
    let built = module_parts(
        &[Module::Events],
        &Arc::new(opened),
        &module_semaphores(&[Module::Events]),
        Runtimes::default(),
    );
    assert_eq!(built.err().ok_or("built")?, PlatformError::MissingEventsRuntime);
    Ok(())
}


#[test]
fn the_clock_is_the_wall_clock_in_milliseconds() -> TestResult {
    assert!(now_ms() > EARLIEST_NOW_MS);
    Ok(())
}


#[test]
fn the_audited_state_names_paths_and_numbers_and_never_the_password() -> TestResult {
    let dir = tempdir()?;
    let file = write_settings(dir.path(), 1)?;
    let mut settings = hunt_packs::events::load_events_settings(&file)?;
    let state = settings_state(&settings);
    assert_eq!(state.get("database").map(String::as_str), Some("ostyr"));
    assert_eq!(state.get("timeout_ms").map(String::as_str), Some("15000"));
    assert_eq!(state.get("ca_file").map(String::as_str), Some(""));
    assert!(!format!("{state:?}").contains(PASSWORD));
    settings.database = None;
    settings.ca_file = Some(PathBuf::from("/ca.pem"));
    let bare = settings_state(&settings);
    assert_eq!(bare.get("database").map(String::as_str), Some(""));
    assert_eq!(bare.get("ca_file").map(String::as_str), Some("/ca.pem"));
    Ok(())
}


#[test]
fn a_bad_file_keeps_its_fixed_text_and_a_bad_first_file_fails_the_start() -> TestResult {
    let dir = tempdir()?;
    let file = write_settings(dir.path(), 1)?;
    fs::write(&file, settings_text(dir.path(), 1).replace("database: ostyr", "database: other"))?;
    let refusal = settings_loader(file.clone())().err().ok_or("loaded")?;
    assert!(refusal.to_string().contains("database must be"), "{refusal}");
    fs::write(&file, "url: [\n")?;
    let parse = settings_loader(file.clone())().err().ok_or("loaded")?;
    assert!(parse.to_string().contains("events-fetch.yaml"), "{parse}");
    assert!(open_events(&file, "acme", "platform", &new_listener()).is_err());
    let parse_again = hunt_packs::events::load_events_settings(&file).err().ok_or("loaded")?;
    assert!(settings_refusal(&file, parse_again).to_string().contains("events-fetch.yaml"));
    Ok(())
}


#[test]
fn a_bad_reload_is_refused_and_a_good_one_applied_without_restart_both_audited() -> TestResult {
    let fixed = site("events", 1)?;
    let dir = fixed.dir.path();
    fs::write(&fixed.file, settings_text(dir, 1).replace("database: ostyr", "database: other"))?;
    assert!(matches!(reload(&fixed.runtime.settings), ReloadOutcome::Refused { .. }));
    assert_eq!(current_config(&fixed.runtime.settings).database.as_deref(), Some("ostyr"));
    fs::write(&fixed.file, settings_text(dir, 1).replace("timeout_ms: 15000", "timeout_ms: 16000"))?;
    let outcome = reload(&fixed.runtime.settings);
    assert!(matches!(outcome, ReloadOutcome::Applied { .. }), "{outcome:?}");
    assert_eq!(current_config(&fixed.runtime.settings).timeout_ms, RELOADED_TIMEOUT_MS);
    let audit = fs::read_to_string(dir.join("audit.log"))?;
    assert!(audit.contains("config.reload"), "{audit}");
    assert!(audit.contains("denied") && audit.contains("success"), "{audit}");
    assert!(!audit.contains(PASSWORD));
    Ok(())
}


#[tokio::test]
async fn the_route_serves_readers_and_analysts_and_refuses_the_rest() -> TestResult {
    let (listener, port) = bound_port()?;
    let fixed = site("events", port)?;
    let stand = stand_in(listener, None);
    let token = login(&fixed.router, READER).await?;
    let response = call(&fixed.router, "GET", "/events/search?window=15m&host=web-01", Some(&token), Body::empty()).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let json = body_json(response).await?;
    assert_eq!(json.get("items").and_then(|items| items.as_array()).map(Vec::len), Some(1));
    assert_eq!(json.get("before_ms"), Some(&serde_json::Value::from(FIXED_NOW)));
    let seen = stand.handle.join().map_err(|_| "stand-in panicked")??;
    let read = seen.get(1).ok_or("no read")?;
    assert!(read.contains("param_tenant=acme"), "{read}");
    assert_eq!(fixed.permits.available_permits(), SMALL_CAP);
    let pinger = login(&fixed.router, PINGER).await?;
    assert_eq!(
        status_of(&fixed.router, "GET", "/events/search", Some(&pinger)).await?,
        StatusCode::FORBIDDEN
    );
    assert_eq!(status_of(&fixed.router, "GET", "/events/search", None).await?, StatusCode::UNAUTHORIZED);
    let analyst = login(&fixed.router, ANALYST).await?;
    for method in ["HEAD", "PUT", "DELETE"] {
        assert_eq!(
            status_of(&fixed.router, method, "/events/search", Some(&analyst)).await?,
            StatusCode::FORBIDDEN,
            "{method}"
        );
    }
    assert!(fixed.file.starts_with(fixed.dir.path()));
    assert_eq!(current_config(&fixed.runtime.settings).user, "events");
    Ok(())
}


#[tokio::test]
async fn a_posted_search_is_served_to_an_analyst_and_leaves_no_text_in_the_audit() -> TestResult {
    let (listener, port) = bound_port()?;
    let fixed = site("events", port)?;
    let stand = stand_in(listener, None);
    let search = || Body::from(r#"{"window":"15m","dataset":"linux.exec","text":"SEARCHED-MARKER-6b0d"}"#);
    assert_eq!(
        call(&fixed.router, "POST", "/events/search", None, search()).await?.status(),
        StatusCode::UNAUTHORIZED
    );
    let pinger = login(&fixed.router, PINGER).await?;
    assert_eq!(
        call(&fixed.router, "POST", "/events/search", Some(&pinger), search()).await?.status(),
        StatusCode::FORBIDDEN
    );
    let analyst = login(&fixed.router, ANALYST).await?;
    let response = call(&fixed.router, "POST", "/events/search", Some(&analyst), search()).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let json = body_json(response).await?;
    assert_eq!(json.get("items").and_then(|items| items.as_array()).map(Vec::len), Some(1));
    let seen = stand.handle.join().map_err(|_| "stand-in panicked")??;
    let read = seen.get(1).ok_or("no read")?;
    assert!(
        read.contains("param_tenant=acme") && read.contains("param_text=SEARCHED-MARKER-6b0d"),
        "{read}"
    );
    let audit = fs::read_to_string(fixed.dir.path().join("audit.log"))?;
    assert!(
        audit.contains("POST /events/search") && !audit.contains("SEARCHED-MARKER-6b0d"),
        "{audit}"
    );
    Ok(())
}


#[tokio::test]
async fn a_forged_query_is_a_400_before_any_connection() -> TestResult {
    let (listener, port) = bound_port()?;
    let fixed = site("events", port)?;
    let token = login(&fixed.router, READER).await?;
    for query in ["tenant=b", "limit=999", "host=a&host=b", "window=2h", "host=-x"] {
        let path = format!("/events/search?{query}");
        assert_eq!(
            status_of(&fixed.router, "GET", &path, Some(&token)).await?,
            StatusCode::BAD_REQUEST,
            "{query}"
        );
    }
    listener.set_nonblocking(true)?;
    assert_eq!(listener.accept().err().map(|error| error.kind()), Some(io::ErrorKind::WouldBlock));
    Ok(())
}


#[tokio::test]
async fn a_platform_without_the_module_denies_the_path_and_hides_it_from_the_documents() -> TestResult {
    let fixture = crate::fixture::fixture("alerts")?;
    let token = login(&fixture.router, READER).await?;
    assert_eq!(
        status_of(&fixture.router, "GET", "/events/search", Some(&token)).await?,
        StatusCode::FORBIDDEN
    );
    assert_eq!(status_of(&fixture.router, "GET", "/events/search", None).await?, StatusCode::UNAUTHORIZED);
    let document = body_json(call(&fixture.router, "GET", "/openapi.json", Some(&token), Body::empty()).await?).await?;
    assert!(document.get("paths").and_then(|paths| paths.get("/events/search")).is_none());
    let served = site("events", 1)?;
    let served_token = login(&served.router, READER).await?;
    let served_document = body_json(call(&served.router, "GET", "/openapi.json", Some(&served_token), Body::empty()).await?).await?;
    assert!(served_document.get("paths").and_then(|paths| paths.get("/events/search")).is_some());
    Ok(())
}


#[tokio::test]
async fn the_permit_is_taken_before_the_read_and_held_until_the_blocking_call_ends() -> TestResult {
    let (listener, port) = bound_port()?;
    let dir = tempdir()?;
    let file = write_settings(dir.path(), port)?;
    let settings = hunt_packs::events::load_events_settings(&file)?;
    let (release, held): (Sender<()>, Receiver<()>) = channel();
    let Stand { handle, read_seen } = stand_in(listener, Some(held));
    let permits = Arc::new(Semaphore::new(1));
    let read = permitted_backend(Arc::clone(&permits), Arc::new(move || FetchSettings::clone(&settings)));
    let first = tokio::spawn(read(tenant_scope("acme")?, request()));
    tokio::task::spawn_blocking(move || read_seen.recv_timeout(GATE_WAIT)).await??;
    assert_eq!(permits.available_permits(), 0);
    assert_eq!(read(tenant_scope("acme")?, request()).await.err(), Some(EventsError::Unavailable));
    assert_eq!(permits.available_permits(), 0);
    release.send(())?;
    assert_eq!(first.await?.map(|rows| rows.len()), Ok(1));
    assert_eq!(permits.available_permits(), 1);
    handle.join().map_err(|_| "stand-in panicked")??;
    Ok(())
}


#[tokio::test]
async fn one_read_leaves_one_api_request_record_with_actor_and_route_only() -> TestResult {
    let (listener, port) = bound_port()?;
    let fixed = site("events", port)?;
    let stand = stand_in(listener, None);
    let token = login(&fixed.router, READER).await?;
    let response = call(
        &fixed.router,
        "GET",
        "/events/search?window=15m&host=secret-host",
        Some(&token),
        Body::empty(),
    )
    .await?;
    assert_eq!(response.status(), StatusCode::OK);
    stand.handle.join().map_err(|_| "stand-in panicked")??;
    let audit = fs::read_to_string(fixed.dir.path().join("audit.log"))?;
    let records: Vec<&str> = audit
        .lines()
        .filter(|line| line.contains("api.request") && line.contains("GET /events/search"))
        .collect();
    assert_eq!(records.len(), 1, "{audit}");
    let record = records.first().ok_or("no record")?;
    assert!(record.contains("/events/search"), "{record}");
    assert!(!record.contains("secret-host") && !record.contains("window"), "{record}");
    assert!(!audit.contains("LINE-MARKER-41ae"), "{audit}");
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
    std::os::unix::fs::symlink(dir.join("events.pass"), &link)?;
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
    let fixed = site("events", 1)?;
    let file = fixed.file.clone();
    let cases = password_edits(fixed.dir.path())?;
    let results = cases
        .iter()
        .map(|(name, path)| {
            fs::write(
                &file,
                settings_text(fixed.dir.path(), 1).replace(&fixed.dir.path().join("events.pass").display().to_string(), &path.display().to_string()),
            )?;
            let outcome = reload(&fixed.runtime.settings);
            Ok::<_, TestError>((*name, matches!(outcome, ReloadOutcome::Refused { .. })))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let accepted: Vec<_> = results.iter().filter(|(_, refused)| !refused).collect();
    assert!(accepted.is_empty(), "{accepted:?}");
    assert_eq!(
        current_config(&fixed.runtime.settings).password_file,
        fixed.dir.path().join("events.pass")
    );
    let audit = fs::read_to_string(fixed.dir.path().join("audit.log"))?;
    assert!(audit.contains("denied"), "{audit}");
    assert!(!audit.contains(MARKER) && !audit.contains(PASSWORD), "{audit}");
    Ok(())
}


#[tokio::test]
async fn a_ca_file_that_every_read_would_refuse_is_refused_at_reload_and_the_old_file_kept() -> TestResult {
    let fixed = site("events", 1)?;
    let file = fixed.file.clone();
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
    fs::write(dir.path().join("events.pass"), [MARKER.as_bytes(), &NOT_UTF8].concat())?;
    fs::set_permissions(dir.path().join("events.pass"), fs::Permissions::from_mode(OWNER_ONLY))?;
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
    fs::remove_file(dir.path().join("events.pass"))?;
    assert!(open_events(&file, "acme", "platform", &new_listener()).is_err());
    Ok(())
}


#[tokio::test]
async fn a_secret_written_after_the_settings_is_denied_until_the_next_reload() -> TestResult {
    let fixed = site("events", 1)?;
    let file = fixed.file.clone();
    let late = fixed.dir.path().join("late.pass");
    fs::write(&file, settings_text(fixed.dir.path(), 1).replace("events.pass", "late.pass"))?;
    assert!(matches!(reload(&fixed.runtime.settings), ReloadOutcome::Refused { .. }));
    private_file(&late, "SECOND-pw-marker")?;
    assert!(matches!(reload(&fixed.runtime.settings), ReloadOutcome::Applied { .. }));
    assert_eq!(current_config(&fixed.runtime.settings).password_file, late);
    Ok(())
}


#[tokio::test]
async fn a_rotated_password_applies_without_a_reload() -> TestResult {
    let (listener, port) = bound_port()?;
    let fixed = site("events", port)?;
    let Stand { handle, read_seen } = stand_in(listener, None);
    private_file(&fixed.dir.path().join("events.pass"), "ROTATED-marker")?;
    let runtime = fixed.runtime.clone();
    let read = permitted_backend(
        Arc::clone(&fixed.permits),
        Arc::new(move || FetchSettings::clone(&current_config(&runtime.settings))),
    );
    assert_eq!(read(tenant_scope("acme")?, request()).await.map(|rows| rows.len()), Ok(1));
    tokio::task::spawn_blocking(move || read_seen.recv_timeout(GATE_WAIT)).await??;
    let seen = handle.join().map_err(|_| "stand-in panicked")??;
    let read_text = seen.get(1).ok_or("no read")?;
    assert!(read_text.to_lowercase().contains("x-clickhouse-key: rotated-marker"), "{read_text}");
    assert!(!read_text.contains(PASSWORD));
    Ok(())
}
