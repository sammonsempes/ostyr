use crate::harness::{fire, get, get_with, location_of, menu, sign_in, Harness, API_TIMEOUT, CONNECTIONS, LIMITS, WALL_NOW};
use crate::logging;
use crate::stub::{asset, start_stub, Mode, TOKEN};
use crate::types::{TestError, TestResult};
use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get as route_get, post};
use axum::{Json, Router};
use core_auth::random::os_random;
use serde_json::{json, Value};
use siem_ingest::identity::{is_agent_id, MAX_AGENT_ID_BYTES};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use tokio::net::TcpListener;
use tokio::time::Instant;
use url::form_urlencoded;
use web_ui::api::{
    cpu_cell, failure_word, host_of_asset, newest_point, pair_cell, percent_of, series_path, series_points, used_cell, SeriesOutcome, CPU_READ,
    DISK_LIMIT_READ, HOSTS_DEADLINE, HOSTS_MAX_POINTS,
};
use web_ui::client::build_client;
use web_ui::error::ApiFailure;
use web_ui::model::{ApiSection, HostCell, HostRow, HostSeen, HostVersion, HostsView, Language, LastMetric, SeriesPointView};
use web_ui::pages::{host_cell_text, host_seen_text, hosts_page, seen_time};
use web_ui::routes::build_router;
use web_ui::server::new_state;


const ZERO_F: f64 = 0.0;


const ONE_F: f64 = 1.0;


const TWO_F: f64 = 2.0;


const HALF: f64 = 0.5;


const TWO: usize = 2;


const THREE: usize = 3;


const WINDOW: u64 = 900;


const SERIES_FROM: u64 = 5;


const SERIES_TO: u64 = 6;


const SERIES_STEP: u64 = 7;


const EARLY_TS: u64 = 5;


const INSIDE_TS: u64 = 50;


const LOWER_TS: u64 = 10;


const UPPER_TS: u64 = 100;


const REFUSE_MARKER: &str = "refused";


const NO_METRIC: &str = "none";


const NO_QUERY: &str = "";


const QUARTER_OF_THOUSAND: f64 = 250.0;


const ONE_HUNDRED: f64 = 100.0;


const NOW: u64 = WALL_NOW as u64;


const NEW_TS: u64 = 1_699_999_920;


const OLD_TS: u64 = 1_699_999_740;


const MID_TS: u64 = 1_699_999_800;


const EMPTY_NEWER_TS: u64 = 1_699_999_980;


const OUTSIDE_TS: u64 = 1_600_000_000;


/// The last heartbeat of every machine of the double, one minute before the clock of its reply.
pub const SEEN_TEXT: &str = "1 minute ago";


/// How far back the platform looks (`WINDOW_HOURS`).
pub const WINDOW_HOURS: u64 = 24;


pub const VERSION: &str = "0.4.1";


pub const NOT_HEARD: &str = "not seen for 24 hours";


const NA: &str = "n/a";


const FULL_CALLS: usize = 5;


const FIRST_READ: usize = 1;


const ONE_THOUSAND: f64 = 1000.0;


const TWO_THOUSAND: f64 = 2000.0;


const FOUR_HUNDRED: f64 = 400.0;


const HUGE_TS: u64 = u64::MAX;


const NEARLY_ALL: f64 = 0.999;


const CPU_AVERAGE_A: (f64, f64, f64) = (0.2, 0.4, 0.3);


const CPU_B: f64 = 0.05;


const DECOY: f64 = 999_999.0;


const OUT_OF_RANGE: f64 = 5.0;


const DISK_PATTERN_CALLS: usize = 5;


const FRENCH_NA: &str = "n/d";


pub struct Ask {
    pub metric: String,
    pub host: Option<String>,
    pub mount: bool,
    pub windows: bool,
}


pub enum Behaviour {
    Points(Vec<(u64, f64)>),
    Newer(Vec<(u64, f64)>, u64),
    Raw(String),
    Status(StatusCode),
    Hold,
}


pub struct Doubles {
    pub assets: Vec<String>,
    pub calls: Mutex<Vec<String>>,
    pub rule: fn(&Ask) -> Behaviour,
    pub os_rule: fn(&str) -> Behaviour,
    pub vuln_rule: fn(&str) -> Behaviour,
    pub more: bool,
}


pub struct Rules {
    pub os: fn(&str) -> Behaviour,
    pub vulns: fn(&str) -> Behaviour,
    pub more: bool,
}


pub fn not_found(_id: &str) -> Behaviour {
    Behaviour::Status(StatusCode::NOT_FOUND)
}


pub fn plain_rules() -> Rules {
    Rules {
        os: not_found,
        vulns: not_found,
        more: false,
    }
}


pub struct Rig {
    pub harness: Harness,
    pub doubles: Arc<Doubles>,
}


pub fn full(ask: &Ask) -> Behaviour {
    let host = ask.host.as_deref().unwrap_or("");
    let is_a = host == "aaa";
    match (ask.metric.as_str(), ask.mount) {
        ("system.cpu.utilization", false) if is_a => Behaviour::Newer(
            vec![(OLD_TS, CPU_AVERAGE_A.0), (NEW_TS, CPU_AVERAGE_A.1), (MID_TS, CPU_AVERAGE_A.2)],
            EMPTY_NEWER_TS,
        ),
        ("system.cpu.utilization", false) => Behaviour::Points(vec![(NEW_TS, CPU_B)]),
        ("system.memory.limit", false) if is_a => Behaviour::Points(vec![(NEW_TS, ONE_THOUSAND)]),
        ("system.memory.available", false) if is_a => Behaviour::Points(vec![(NEW_TS, QUARTER_OF_THOUSAND)]),
        ("system.memory.limit", false) => Behaviour::Points(vec![(NEW_TS, TWO_THOUSAND)]),
        ("system.memory.available", false) => Behaviour::Points(vec![(NEW_TS, ONE_THOUSAND)]),
        ("system.filesystem.limit", true) if is_a => Behaviour::Points(vec![(NEW_TS, ONE_THOUSAND)]),
        ("system.filesystem.free", true) if is_a => Behaviour::Points(vec![(NEW_TS, ONE_THOUSAND * NEARLY_ALL)]),
        ("system.filesystem.limit", true) => Behaviour::Points(vec![(NEW_TS, FOUR_HUNDRED)]),
        ("system.filesystem.free", true) => Behaviour::Points(vec![(NEW_TS, ONE_HUNDRED)]),
        _ => Behaviour::Points(vec![(NEW_TS, DECOY)]),
    }
}


pub fn series_body(points: &[(u64, f64)], empty: &[u64]) -> Value {
    json!({
        "metric": "m", "aggregate": "avg", "from": SERIES_FROM, "to": SERIES_TO, "step": SERIES_STEP,
        "points": points.iter().map(|(ts, value)| json!({"ts": ts, "value": value})).collect::<Vec<_>>(),
        "non_finite": empty.iter().map(|ts| json!({"ts": ts, "kind": "undefined"})).collect::<Vec<_>>()
    })
}


pub fn ask_of(raw: &str) -> Ask {
    let pairs: Vec<(String, String)> = form_urlencoded::parse(raw.as_bytes()).into_owned().collect();
    let find = |name: &str| pairs.iter().find(|(key, _)| key == name).map(|(_, value)| value.clone());
    let labels: Vec<String> = pairs.iter().filter(|(key, _)| key == "label").map(|(_, value)| value.clone()).collect();
    Ask {
        metric: find("metric").unwrap_or_else(|| NO_METRIC.to_owned()),
        host: labels.iter().find_map(|label| label.strip_prefix("host.id=")).map(str::to_owned),
        mount: labels.iter().any(|label| label == "mountpoint=/"),
        windows: labels.iter().any(|label| label == "mountpoint=C:\\"),
    }
}


pub async fn series_handler(State(doubles): State<Arc<Doubles>>, RawQuery(raw): RawQuery) -> Response {
    let text = raw.unwrap_or_else(|| NO_QUERY.to_owned());
    doubles.calls.lock().unwrap_or_else(PoisonError::into_inner).push(text.clone());
    answer((doubles.rule)(&ask_of(&text))).await
}


pub async fn os_handler(State(doubles): State<Arc<Doubles>>, Path(id): Path<String>) -> Response {
    doubles.calls.lock().unwrap_or_else(PoisonError::into_inner).push(format!("os:{id}"));
    answer((doubles.os_rule)(&id)).await
}


pub async fn vuln_handler(State(doubles): State<Arc<Doubles>>, Path(asset): Path<String>) -> Response {
    doubles.calls.lock().unwrap_or_else(PoisonError::into_inner).push(format!("vuln:{asset}"));
    answer((doubles.vuln_rule)(&asset)).await
}


pub async fn answer(behaviour: Behaviour) -> Response {
    match behaviour {
        Behaviour::Points(points) => Json(series_body(&points, &[])).into_response(),
        Behaviour::Newer(points, empty) => Json(series_body(&points, &[empty])).into_response(),
        Behaviour::Raw(body) => body.into_response(),
        Behaviour::Status(status) => (status, Json(json!({"error": {"code": "x", "message": "m"}}))).into_response(),
        Behaviour::Hold => std::future::pending::<Response>().await,
    }
}


pub async fn assets_handler(State(doubles): State<Arc<Doubles>>, headers: HeaderMap) -> Response {
    let refused = doubles.assets.iter().any(|id| id == REFUSE_MARKER);
    let known = headers
        .get("authorization")
        .is_some_and(|value| value.as_bytes().starts_with(b"Bearer tok-"));
    if refused {
        StatusCode::FORBIDDEN.into_response()
    } else if known {
        let items: Vec<Value> = doubles.assets.iter().map(|id| asset(id, "server")).collect();
        Json(json!({"items": items, "next_cursor": doubles.more.then_some("c")})).into_response()
    } else {
        StatusCode::UNAUTHORIZED.into_response()
    }
}


pub async fn login_handler() -> Response {
    Json(json!({"token": TOKEN, "token_type": "bearer"})).into_response()
}


/// The reply of `GET /agents`, as the platform writes it: a machine whose id is not one is never in it.
pub fn beats_body(agents: &[(&str, &str, &str)], now: &str) -> String {
    let listed: Vec<Value> = agents
        .iter()
        .map(|(agent, seen, version)| json!({"agent": agent, "last_seen": seen, "version": version}))
        .collect();
    json!({"agents": listed, "now": now, "window_hours": WINDOW_HOURS}).to_string()
}


pub async fn agents_handler(State(doubles): State<Arc<Doubles>>) -> Response {
    let heard: Vec<(&str, &str, &str)> = doubles
        .assets
        .iter()
        .filter_map(|id| host_of_asset(id))
        .filter(|host| is_agent_id(host, MAX_AGENT_ID_BYTES))
        .map(|host| (host, "2023-11-14T22:12:20Z", VERSION))
        .collect();
    beats_body(&heard, "2023-11-14T22:13:20Z").into_response()
}


pub fn api_router(doubles: Arc<Doubles>) -> Router {
    Router::new()
        .route("/auth/login", post(login_handler))
        .route("/agents", route_get(agents_handler))
        .route("/assets", route_get(assets_handler))
        .route("/assets/{id}", route_get(os_handler))
        .route("/vulnerabilities/assets/{asset}", route_get(vuln_handler))
        .route("/metrics/series", route_get(series_handler))
        .with_state(doubles)
}


pub fn doubles_of(assets: &[&str], rule: fn(&Ask) -> Behaviour, rules: &Rules) -> Arc<Doubles> {
    Arc::new(Doubles {
        assets: assets.iter().map(|id| (*id).to_owned()).collect(),
        calls: Mutex::new(Vec::new()),
        rule,
        os_rule: rules.os,
        vuln_rule: rules.vulns,
        more: rules.more,
    })
}


pub async fn rig(assets: &[&str], rule: fn(&Ask) -> Behaviour) -> Result<Rig, TestError> {
    rig_with(assets, rule, &plain_rules()).await
}


pub async fn rig_with(assets: &[&str], rule: fn(&Ask) -> Behaviour, rules: &Rules) -> Result<Rig, TestError> {
    LazyLock::force(&logging::ANCHOR);
    let doubles = doubles_of(assets, rule, rules);
    let harness = harness_over(api_router(doubles.clone())).await?;
    Ok(Rig { harness, doubles })
}


pub async fn harness_over(router: Router) -> Result<Harness, TestError> {
    harness_at(router, WALL_NOW).await
}


pub async fn harness_at(router: Router, now: i64) -> Result<Harness, TestError> {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    let address: SocketAddr = listener.local_addr()?;
    tokio::spawn(async move { axum::serve(listener, router).await });
    let client = build_client(&ApiSection {
        base_url: format!("http://{address}/"),
        ca: None,
        timeout_seconds: API_TIMEOUT,
        max_connections: CONNECTIONS,
    })?;
    let clock = Arc::new(AtomicU64::new(0));
    let ticking = clock.clone();
    let state = Arc::new(new_state(
        client,
        LIMITS,
        Box::new(move || ticking.load(Ordering::SeqCst)),
        Box::new(move || now),
        os_random,
    ));
    state.sessions_max.store(TWO, Ordering::SeqCst);
    Ok(Harness {
        router: build_router(state.clone()),
        state,
        stub: start_stub(Mode::Normal).await?,
        clock,
    })
}


pub fn recorded(rig: &Rig) -> Vec<String> {
    rig.doubles.calls.lock().unwrap_or_else(PoisonError::into_inner).clone()
}


pub async fn hosts_body(rig: &Rig) -> Result<String, TestError> {
    let session = sign_in(&rig.harness).await?;
    let reply = fire(&rig.harness, get_with("/hosts", &session)).await?;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    Ok(reply.body)
}


/// The cells of one row; a machine that was not heard has no version.
pub fn cells(seen: &str, cpu: &str, memory: &str, disk: &str) -> String {
    let version = if seen == SEEN_TEXT { VERSION } else { NA };
    format!("<td>{seen}</td><td>{version}</td><td>{cpu}</td><td>{memory}</td><td>{disk}</td>")
}


#[tokio::test]
async fn two_hosts_with_full_data_show_the_exact_cells() -> TestResult {
    let rig = rig(&["name:agent:aaa", "name:agent:bbb"], full).await?;
    let body = hosts_body(&rig).await?;
    assert!(body.contains("action=\"/hosts\""), "{body}");
    assert!(body.contains("action=\"/assets/name%3Aagent%3Aaaa\""), "{body}");
    assert!(body.contains(&cells(SEEN_TEXT, "30%", "75%", "0%")), "{body}");
    assert!(body.contains(&cells(SEEN_TEXT, "5%", "50%", "75%")), "{body}");
    assert!(body.contains("<th>Last seen</th>"), "{body}");
    let calls = recorded(&rig);
    assert_eq!(calls.len(), FULL_CALLS * TWO);
    let first = calls.first().ok_or("no call")?;
    assert!(
        first.contains("metric=system.cpu.utilization") && first.contains("step=60") && first.contains("agg=avg"),
        "{first}"
    );
    assert!(
        first.contains(&format!("to={NOW}")) && first.contains(&format!("from={}", NOW - WINDOW)),
        "{first}"
    );
    assert!(first.contains("label=host.id%3Daaa") && !first.contains("mountpoint"), "{first}");
    let disk = calls.get(FULL_CALLS - 1).ok_or("no disk call")?;
    assert!(
        disk.contains("step=900") && disk.contains("label=host.id%3Daaa") && disk.contains("label=mountpoint%3D%2F"),
        "{disk}"
    );
    let anonymous = fire(&rig.harness, get("/hosts")).await?;
    assert_eq!(location_of(&anonymous).as_deref(), Some("/login"));
    assert_eq!(recorded(&rig).len(), FULL_CALLS * TWO);
    Ok(())
}


pub fn missing_memory(ask: &Ask) -> Behaviour {
    match ask.metric.as_str() {
        "system.memory.limit" => Behaviour::Points(vec![]),
        _ => full(ask),
    }
}


#[tokio::test]
async fn a_missing_metric_is_n_a_in_its_cell_only() -> TestResult {
    let rig = rig(&["name:agent:aaa"], missing_memory).await?;
    let body = hosts_body(&rig).await?;
    assert!(body.contains(&cells(SEEN_TEXT, "30%", "n/a", "0%")), "{body}");
    Ok(())
}


pub fn busy_on_second(ask: &Ask) -> Behaviour {
    match ask.host.as_deref() {
        Some("bbb") => Behaviour::Status(StatusCode::TOO_MANY_REQUESTS),
        _ => full(ask),
    }
}


#[tokio::test]
async fn a_429_stops_every_further_read_and_marks_the_rest_busy() -> TestResult {
    let rig = rig(&["name:agent:aaa", "name:agent:bbb", "name:agent:ccc"], busy_on_second).await?;
    let body = hosts_body(&rig).await?;
    assert!(body.contains(&cells(SEEN_TEXT, "30%", "75%", "0%")), "{body}");
    let busy = cells(SEEN_TEXT, "n/a (busy)", "n/a (busy)", "n/a (busy)");
    assert_eq!(body.matches(&busy).count(), TWO, "{body}");
    assert_eq!(recorded(&rig).len(), FULL_CALLS + FIRST_READ);
    Ok(())
}


pub fn forbidden(_ask: &Ask) -> Behaviour {
    Behaviour::Status(StatusCode::FORBIDDEN)
}


#[tokio::test]
async fn a_403_stops_the_reads_and_names_forbidden() -> TestResult {
    let rig = rig(&["name:agent:aaa", "name:agent:bbb"], forbidden).await?;
    let body = hosts_body(&rig).await?;
    let word = cells(SEEN_TEXT, "n/a (access denied)", "n/a (access denied)", "n/a (access denied)");
    assert_eq!(body.matches(&word).count(), TWO, "{body}");
    assert_eq!(recorded(&rig).len(), FIRST_READ);
    Ok(())
}


pub fn unauthorised(_ask: &Ask) -> Behaviour {
    Behaviour::Status(StatusCode::UNAUTHORIZED)
}


#[tokio::test]
async fn a_401_on_a_series_read_ends_the_session() -> TestResult {
    let rig = rig(&["name:agent:aaa"], unauthorised).await?;
    let session = sign_in(&rig.harness).await?;
    let reply = fire(&rig.harness, get_with("/hosts", &session)).await?;
    assert_eq!(location_of(&reply).as_deref(), Some("/login"));
    let again = fire(&rig.harness, get_with("/hosts", &session)).await?;
    assert_eq!(location_of(&again).as_deref(), Some("/login"));
    assert_eq!(recorded(&rig).len(), FIRST_READ);
    Ok(())
}


pub fn zero_limits(ask: &Ask) -> Behaviour {
    match ask.metric.as_str() {
        "system.memory.limit" | "system.memory.available" | "system.filesystem.limit" | "system.filesystem.free" => {
            Behaviour::Points(vec![(NEW_TS, ZERO_F)])
        }
        _ => full(ask),
    }
}


#[tokio::test]
async fn a_zero_limit_is_n_a_and_never_a_division() -> TestResult {
    let rig = rig(&["name:agent:aaa"], zero_limits).await?;
    let body = hosts_body(&rig).await?;
    assert!(body.contains(&cells(SEEN_TEXT, "30%", "n/a", "n/a")), "{body}");
    Ok(())
}


pub fn held_on_second(ask: &Ask) -> Behaviour {
    match ask.host.as_deref() {
        Some("bbb") => Behaviour::Hold,
        _ => full(ask),
    }
}


#[tokio::test(start_paused = true)]
async fn the_page_answers_with_the_hosts_read_before_the_deadline() -> TestResult {
    let rig = rig(&["name:agent:aaa", "name:agent:bbb", "name:agent:ccc"], held_on_second).await?;
    let session = sign_in(&rig.harness).await?;
    let started = Instant::now();
    let reply = fire(&rig.harness, get_with("/hosts", &session)).await?;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(started.elapsed(), HOSTS_DEADLINE);
    assert!(reply.body.contains(&cells(SEEN_TEXT, "30%", "75%", "0%")), "{}", reply.body);
    let late = cells(SEEN_TEXT, "n/a (too slow)", "n/a (too slow)", "n/a (too slow)");
    assert_eq!(reply.body.matches(&late).count(), TWO, "{}", reply.body);
    assert_eq!(recorded(&rig).len(), FULL_CALLS + FIRST_READ);
    Ok(())
}


pub fn all_empty_cpu(ask: &Ask) -> Behaviour {
    match ask.metric.as_str() {
        "system.cpu.utilization" => Behaviour::Newer(vec![], EMPTY_NEWER_TS),
        _ => full(ask),
    }
}


#[tokio::test]
async fn a_cpu_series_without_a_bucket_is_n_a() -> TestResult {
    let rig = rig(&["name:agent:aaa"], all_empty_cpu).await?;
    let body = hosts_body(&rig).await?;
    assert!(body.contains(&cells(SEEN_TEXT, "n/a", "75%", "0%")), "{body}");
    Ok(())
}


#[tokio::test]
async fn no_time_of_a_bucket_is_shown() -> TestResult {
    let rig = rig(&["name:agent:aaa"], full).await?;
    let body = hosts_body(&rig).await?;
    assert!(body.contains(&format!("<td>{SEEN_TEXT}</td>")) && !body.contains("2023-11-14"), "{body}");
    Ok(())
}


#[tokio::test]
async fn an_asset_that_is_not_an_agent_host_makes_no_read() -> TestResult {
    let rig = rig(&["serial:abc", "name:agent:", "name:other", "name:agent:<script>"], full).await?;
    let body = hosts_body(&rig).await?;
    let none = cells("n/a", "n/a", "n/a", "n/a");
    assert_eq!(body.matches(&none).count(), THREE, "{body}");
    assert_eq!(body.matches("<td></td>").count(), TWO * (THREE + 1), "{body}");
    let calls = recorded(&rig);
    assert_eq!(calls.len(), FULL_CALLS + 1);
    assert_eq!(calls.last().map(String::as_str), Some("os:name:agent:<script>"));
    let series = calls.iter().filter(|call| call.contains("host.id%3D%3Cscript%3E")).count();
    assert_eq!(series, FULL_CALLS, "{calls:?}");
    assert!(!body.contains("<script>"), "{body}");
    Ok(())
}


pub fn hostile_replies(ask: &Ask) -> Behaviour {
    match ask.metric.as_str() {
        "system.cpu.utilization" => Behaviour::Raw("not json".to_owned()),
        "system.memory.limit" => Behaviour::Points((0..=HOSTS_MAX_POINTS as u64).map(|offset| (NEW_TS - offset, ONE_F)).collect()),
        "system.memory.available" => Behaviour::Points(vec![(OUTSIDE_TS, ONE_F)]),
        "system.filesystem.limit" => Behaviour::Status(StatusCode::INTERNAL_SERVER_ERROR),
        _ => Behaviour::Points(vec![(NEW_TS, ONE_F)]),
    }
}


#[tokio::test]
async fn a_hostile_or_failed_read_degrades_its_cell_with_a_fixed_word() -> TestResult {
    let rig = rig(&["name:agent:aaa"], hostile_replies).await?;
    let body = hosts_body(&rig).await?;
    assert!(
        body.contains(&cells(SEEN_TEXT, "n/a (too much data)", "n/a (too much data)", "n/a (unavailable)")),
        "{body}"
    );
    Ok(())
}


#[tokio::test]
async fn the_nav_links_the_page_and_the_french_page_has_its_words() -> TestResult {
    let rig = rig(&["name:agent:aaa"], full).await?;
    let session = sign_in(&rig.harness).await?;
    let assets = fire(&rig.harness, get_with("/assets", &session)).await?;
    assert!(
        assets.body.contains("action=\"/hosts\"") && assets.body.contains("Hosts"),
        "{}",
        assets.body
    );
    let mut request = get_with("/hosts", &session);
    request.language = Some("fr".to_owned());
    let reply = fire(&rig.harness, request).await?;
    assert!(
        reply.body.contains("Hôtes") && reply.body.contains("Dernière observation"),
        "{}",
        reply.body
    );
    Ok(())
}


#[test]
fn the_pure_rules_decide_each_cell() -> TestResult {
    assert_eq!(host_of_asset("name:agent:aaa"), Some("aaa"));
    assert_eq!(host_of_asset("name:agent:"), None);
    assert_eq!(host_of_asset("agent:aaa"), None);
    assert_eq!(host_of_asset("name:agent:\u{202e}"), None);
    assert_eq!(percent_of(NEARLY_ALL), percent_of(ONE_F));
    assert_eq!(used_cell(ZERO_F, ZERO_F), HostCell::Missing);
    assert_eq!(used_cell(ONE_F, TWO_F), HostCell::Missing);
    assert_eq!(used_cell(ONE_F, -ONE_F), HostCell::Missing);
    assert_eq!(used_cell(ONE_F, HALF), HostCell::Percent(percent_of(HALF)));
    assert_eq!(cpu_cell(&[]), HostCell::Missing);
    assert_eq!(
        cpu_cell(&[SeriesPointView {
            ts: NEW_TS,
            value: OUT_OF_RANGE
        }]),
        HostCell::Missing
    );
    assert_eq!(newest_point(&[]), None);
    let none = SeriesOutcome::Points(vec![]);
    let some = SeriesOutcome::Points(vec![SeriesPointView { ts: NEW_TS, value: ONE_F }]);
    let failed = SeriesOutcome::Failed("busy");
    assert_eq!(pair_cell(&none, &some), HostCell::Missing);
    assert_eq!(pair_cell(&some, &failed), HostCell::Failed("busy"));
    assert_eq!(pair_cell(&failed, &some), HostCell::Failed("busy"));
    assert_eq!(pair_cell(&some, &some), HostCell::Percent(0));
    assert_eq!(failure_word(&ApiFailure::Throttled), "busy");
    assert_eq!(failure_word(&ApiFailure::Forbidden), "forbidden");
    assert_eq!(failure_word(&ApiFailure::TooLarge), "bound");
    assert_eq!(failure_word(&ApiFailure::Status(StatusCode::SERVICE_UNAVAILABLE.as_u16())), "unavailable");
    assert!(series_path(&DISK_LIMIT_READ, "a b", NOW).contains("label=host.id%3Da+b&label=mountpoint%3D%2F"));
    assert!(series_path(&CPU_READ, "a", NOW).ends_with("label=host.id%3Da"));
    let body = json!({"points": [{"ts": EARLY_TS, "value": ONE_F}, {"ts": INSIDE_TS, "value": TWO_F}]}).to_string();
    let points = series_points(body.as_bytes(), LOWER_TS, UPPER_TS)?;
    assert_eq!(points, vec![SeriesPointView { ts: INSIDE_TS, value: TWO_F }]);
    assert!(series_points(b"{}", 0, 1).is_err());
    Ok(())
}


#[test]
fn the_page_text_covers_every_cell_kind() -> TestResult {
    assert_eq!(seen_time(NEW_TS).as_deref(), Some("2023-11-14 22:12"));
    assert_eq!(seen_time(HUGE_TS), None);
    let undated = HostSeen::NotHeard(LastMetric::At(HUGE_TS));
    assert_eq!(host_seen_text(Language::English, &undated), NOT_HEARD);
    assert_eq!(host_seen_text(Language::French, &HostSeen::Missing), FRENCH_NA);
    assert_eq!(host_seen_text(Language::English, &HostSeen::Failed("busy")), "n/a (busy)");
    assert_eq!(host_cell_text(Language::English, &HostCell::Percent(DISK_PATTERN_CALLS as u8)), "5%");
    let view = |rows: Vec<HostRow>| HostsView {
        rows,
        more: false,
        silent: false,
    };
    let empty = hosts_page(Language::English, menu("tok"), &view(vec![])).into_string();
    assert!(empty.contains("No asset."), "{empty}");
    let unreadable = HostRow {
        id: "a\u{202e}b".to_owned(),
        seen: HostSeen::Missing,
        version: HostVersion::Missing,
        cpu: HostCell::Missing,
        memory: HostCell::Missing,
        disk: HostCell::Missing,
    };
    let page = hosts_page(Language::English, menu("tok"), &view(vec![unreadable])).into_string();
    assert!(page.contains("Unreadable asset.") && !page.contains("a\u{202e}b"), "{page}");
    Ok(())
}


#[tokio::test]
async fn a_refused_asset_list_is_the_forbidden_page_with_no_series_read() -> TestResult {
    let rig = rig(&[REFUSE_MARKER], full).await?;
    let session = sign_in(&rig.harness).await?;
    let reply = fire(&rig.harness, get_with("/hosts", &session)).await?;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    assert!(recorded(&rig).is_empty());
    Ok(())
}
