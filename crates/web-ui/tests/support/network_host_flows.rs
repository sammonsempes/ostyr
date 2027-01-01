use super::host_flows::{answer, harness_at, login_handler, series_body, Behaviour};
use super::network_flows::{asset_page, cells, count_of, detail_by_name, device, devices, events_by_address, held, value_of, RECENT_TEXT};
use crate::harness::{fire, get, get_with, location_of, sign_in, without_tokens, Harness, Reply, WALL_NOW};
use crate::stub::asset;
use crate::types::{TestError, TestResult};
use axum::extract::{Path, RawQuery, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get as route_get, post};
use axum::{Json, Router};
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::time::Instant;
use web_ui::api::{
    interfaces_cell, series_path, traffic_cell, SeriesOutcome, SeriesRead, CPU_READ, DISK_FREE_READ, DISK_LIMIT_READ, MEMORY_FREE_READ,
    MEMORY_LIMIT_READ, WINDOWS_DISK_FREE_READ, WINDOWS_DISK_LIMIT_READ,
};
use web_ui::model::{InterfacesCell, SeriesPointView, TrafficCell};
use web_ui::pages::rate_text;


const NOW: u64 = WALL_NOW as u64;


/// The start of the quarter of an hour that holds `NOW`: 800 seconds of it have passed.
const FILLING: u64 = 1_699_999_200;


const QUARTER: u64 = 900;


const LAST: u64 = FILLING - QUARTER;


const PREVIOUS: u64 = LAST - QUARTER;


const MINUTE: u64 = 60;


const HALF_MINUTE: i64 = 30;


/// The start of the minute that holds `NOW`.
const THIS_MINUTE: u64 = 1_699_999_980;


const TEN_MINUTES: u64 = 600;


const FIVE_SECONDS: u64 = 5;


const FIFTEEN_SECONDS: u64 = 15;


const BASE: f64 = 5_000.0;


const EARLY: f64 = 1_000.0;


const ONE_KIB_RATE: f64 = 921_600.0;


const THREE_MIB_RATE: f64 = 2_831_155_200.0;


const LATER: f64 = 9_000_000_000.0;


const ZERO: f64 = 0.0;


const ONE: f64 = 1.0;


const TWO: f64 = 2.0;


const HALF: f64 = 0.5;


const HOST_CAP: usize = 50;


const FULL_PAGE: usize = 100;


const READS: usize = 4;


const PAIR: usize = 2;


const TEN_SECONDS: Duration = Duration::from_secs(10);


const ASSET_PAGES: usize = 5;


const OVERSIZE_REPLY: usize = 5_242_880;


const KIB: u64 = 1_024;


const MIB: u64 = 1_048_576;


const NO_QUERY: &str = "";


const UP: &str = "system.network.interfaces_up";


const DOWN: &str = "system.network.interfaces_down";


const RECEIVE: &str = "system.network.receive_bytes";


const TRANSMIT: &str = "system.network.transmit_bytes";


pub enum Stored {
    Samples(Vec<(u64, f64)>),
    Answer(Behaviour),
}


pub struct HostRules {
    pub pages: fn(&str) -> Behaviour,
    pub detail: fn(&str) -> Behaviour,
    pub series: fn(&str, &str) -> Stored,
}


pub struct HostDoubles {
    pub rules: HostRules,
    pub calls: Mutex<Vec<String>>,
}


pub struct HostRig {
    pub harness: Harness,
    pub doubles: Arc<HostDoubles>,
}


fn note(doubles: &HostDoubles, call: String) {
    doubles.calls.lock().unwrap_or_else(PoisonError::into_inner).push(call);
}


fn aggregate(name: &str, values: &[f64]) -> Option<f64> {
    match name {
        "min" => values.iter().copied().reduce(f64::min),
        "max" => values.iter().copied().reduce(f64::max),
        "avg" => u32::try_from(values.len())
            .ok()
            .map(|count| values.iter().sum::<f64>() / f64::from(count)),
        _ => None,
    }
}


/// The buckets the metric store serves: aligned on the epoch, the start of the range rounded down, both ends included.
fn buckets(query: &str, samples: &[(u64, f64)]) -> Result<Vec<(u64, f64)>, TestError> {
    let from: u64 = value_of(query, "from").parse()?;
    let to: u64 = value_of(query, "to").parse()?;
    let step: u64 = value_of(query, "step").parse()?;
    let start = from - from % step;
    let mut grouped: BTreeMap<u64, Vec<f64>> = BTreeMap::new();
    samples
        .iter()
        .filter(|(ts, _)| (start..=to).contains(ts))
        .for_each(|(ts, value)| grouped.entry(ts - ts % step).or_default().push(*value));
    Ok(grouped
        .iter()
        .filter_map(|(ts, values)| aggregate(&value_of(query, "agg"), values).map(|value| (*ts, value)))
        .collect())
}


async fn pages_handler(State(doubles): State<Arc<HostDoubles>>, RawQuery(raw): RawQuery) -> Response {
    let query = raw.unwrap_or_else(|| NO_QUERY.to_owned());
    note(&doubles, format!("assets?{query}"));
    answer((doubles.rules.pages)(&value_of(&query, "cursor"))).await
}


async fn detail_handler(State(doubles): State<Arc<HostDoubles>>, Path(id): Path<String>) -> Response {
    note(&doubles, format!("asset:{id}"));
    answer((doubles.rules.detail)(&id)).await
}


async fn events_handler(State(doubles): State<Arc<HostDoubles>>, RawQuery(raw): RawQuery) -> Response {
    note(&doubles, "events".to_owned());
    answer(events_by_address(&value_of(&raw.unwrap_or_else(|| NO_QUERY.to_owned()), "ip"))).await
}


async fn series_handler(State(doubles): State<Arc<HostDoubles>>, RawQuery(raw): RawQuery) -> Response {
    let query = raw.unwrap_or_else(|| NO_QUERY.to_owned());
    note(&doubles, format!("series:{query}"));
    let label = value_of(&query, "label");
    match (doubles.rules.series)(label.strip_prefix("host.id=").unwrap_or(NO_QUERY), &value_of(&query, "metric")) {
        Stored::Samples(samples) => buckets(&query, &samples).map_or_else(
            |_failure| StatusCode::BAD_REQUEST.into_response(),
            |points| Json(series_body(&points, &[])).into_response(),
        ),
        Stored::Answer(behaviour) => answer(behaviour).await,
    }
}


async fn rig_at(rules: HostRules, now: i64) -> Result<HostRig, TestError> {
    let doubles = Arc::new(HostDoubles {
        rules,
        calls: Mutex::new(Vec::new()),
    });
    let router = Router::new()
        .route("/auth/login", post(login_handler))
        .route("/assets", route_get(pages_handler))
        .route("/assets/{id}", route_get(detail_handler))
        .route("/events/search", route_get(events_handler))
        .route("/metrics/series", route_get(series_handler))
        .with_state(doubles.clone());
    Ok(HostRig {
        harness: harness_at(router, now).await?,
        doubles,
    })
}


async fn host_rig(pages: fn(&str) -> Behaviour, series: fn(&str, &str) -> Stored) -> Result<HostRig, TestError> {
    let rules = HostRules {
        pages,
        detail: detail_by_name,
        series,
    };
    rig_at(rules, WALL_NOW).await
}


fn calls_of(rig: &HostRig) -> Vec<String> {
    rig.doubles.calls.lock().unwrap_or_else(PoisonError::into_inner).clone()
}


async fn network_reply(rig: &HostRig) -> Result<Reply, TestError> {
    let session = sign_in(&rig.harness).await?;
    fire(&rig.harness, get_with("/network", &session)).await
}


async fn network_body(rig: &HostRig) -> Result<String, TestError> {
    let reply = network_reply(rig).await?;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    Ok(without_tokens(&reply.body))
}


fn agent(name: &str) -> Value {
    asset(&format!("name:agent:{name}"), "server")
}


fn agents(names: &[&str]) -> Behaviour {
    asset_page(names.iter().map(|name| agent(name)).collect(), None)
}


fn one_host(_cursor: &str) -> Behaviour {
    agents(&["aaa"])
}


fn two_hosts(_cursor: &str) -> Behaviour {
    agents(&["aaa", "bbb"])
}


/// Two complete quarters whose highest values are `BASE` and `BASE + gained`, then a much higher value in the quarter still filling.
fn counter(gained: f64) -> Stored {
    Stored::Samples(vec![
        (PREVIOUS, EARLY),
        (LAST - MINUTE, BASE),
        (LAST, BASE),
        (FILLING - MINUTE, BASE + gained),
        (FILLING, LATER),
        (NOW - MINUTE, LATER),
    ])
}


fn gauge(value: f64) -> Stored {
    Stored::Samples(vec![(NOW - TEN_MINUTES, value), (NOW - MINUTE, value)])
}


fn full(host: &str, metric: &str) -> Stored {
    match (host, metric) {
        ("bbb", UP | DOWN) => gauge(ONE),
        (_, UP) => gauge(TWO),
        (_, DOWN) => gauge(ZERO),
        ("aaa", RECEIVE) => counter(ONE_KIB_RATE),
        ("aaa", TRANSMIT) => counter(THREE_MIB_RATE),
        (_, RECEIVE) => counter(BASE),
        _ => counter(ZERO),
    }
}


fn host_cells(interfaces: &str, state: &str, receive: &str, transmit: &str) -> String {
    format!("<td>{interfaces}</td><td>{state}</td><td>{receive}</td><td>{transmit}</td>")
}


fn full_cells() -> String {
    host_cells("up 2 / down 0", "none down", "1 KiB/s", "3 MiB/s")
}


fn held_host(word: &str) -> String {
    let text = format!("n/a {word}");
    host_cells(&text, &text, &text, &text)
}


#[tokio::test]
async fn two_hosts_show_their_interfaces_and_both_rates() -> TestResult {
    let rig = host_rig(two_hosts, full).await?;
    let body = network_body(&rig).await?;
    assert!(body.contains(&full_cells()), "{body}");
    assert!(body.contains(&host_cells("up 1 / down 1", "down", "5 B/s", "0 B/s")), "{body}");
    assert!(body.contains("action=\"/assets/name%3Aagent%3Aaaa\""), "{body}");
    assert!(
        body.contains("which interface is down is not shown") && body.contains("last complete 15 minutes"),
        "{body}"
    );
    assert!(body.contains("a bridge or a bond is seen through its members"), "{body}");
    assert!(!body.contains("class=\"notice\"") && !body.contains("not collected yet"), "{body}");
    assert_eq!(
        calls_of(&rig).get(..=READS).ok_or("too few calls")?,
        [
            "assets?limit=100",
            "series:metric=system.network.interfaces_up&from=1699999100&to=1700000000&step=60&agg=min&label=host.id%3Daaa",
            "series:metric=system.network.interfaces_down&from=1699999100&to=1700000000&step=60&agg=max&label=host.id%3Daaa",
            "series:metric=system.network.receive_bytes&from=1699998200&to=1700000000&step=900&agg=max&label=host.id%3Daaa",
            "series:metric=system.network.transmit_bytes&from=1699998200&to=1700000000&step=900&agg=max&label=host.id%3Daaa",
        ]
    );
    assert_eq!(calls_of(&rig).len(), READS + READS + 1);
    Ok(())
}


#[tokio::test]
async fn a_page_opened_early_in_a_quarter_shows_the_last_complete_one() -> TestResult {
    let opened = [FILLING as i64, FILLING as i64 + HALF_MINUTE];
    for now in opened {
        let rules = HostRules {
            pages: one_host,
            detail: detail_by_name,
            series: full,
        };
        let rig = rig_at(rules, now).await?;
        let body = network_body(&rig).await?;
        assert!(body.contains("<td>1 KiB/s</td><td>3 MiB/s</td>"), "{now}: {body}");
    }
    Ok(())
}


fn broken_counters(host: &str, metric: &str) -> Stored {
    match (host, metric) {
        ("reset", RECEIVE) => Stored::Samples(vec![(LAST - MINUTE, BASE), (LAST + MINUTE, BASE - ONE), (FILLING, LATER)]),
        ("reset", TRANSMIT) => counter(ZERO),
        ("point", RECEIVE) => Stored::Samples(vec![(LAST, BASE)]),
        ("point", TRANSMIT) => Stored::Samples(vec![(PREVIOUS, BASE)]),
        ("middle", RECEIVE | TRANSMIT) => Stored::Samples(vec![(PREVIOUS, BASE), (FILLING, LATER)]),
        _ => Stored::Samples(vec![]),
    }
}


#[tokio::test]
async fn a_reset_is_named_and_a_missing_bucket_or_metric_is_n_a() -> TestResult {
    let rig = host_rig(|_| agents(&["reset", "point", "middle", "absent"]), broken_counters).await?;
    let body = network_body(&rig).await?;
    assert_eq!(body.matches(&host_cells("n/a", "n/a", "n/a counter reset", "0 B/s")).count(), 1, "{body}");
    assert_eq!(body.matches(&host_cells("n/a", "n/a", "n/a", "n/a")).count(), READS - 1, "{body}");
    assert!(!body.contains("Incomplete list"), "{body}");
    Ok(())
}


fn changing_links(host: &str, metric: &str) -> Stored {
    let first = THIS_MINUTE + FIVE_SECONDS;
    let second = THIS_MINUTE + FIFTEEN_SECONDS;
    match (host, metric) {
        ("recovered", UP) => Stored::Samples(vec![(NOW - TEN_MINUTES, ONE), (NOW - MINUTE, TWO)]),
        ("recovered", DOWN) => Stored::Samples(vec![(NOW - TEN_MINUTES, ONE), (NOW - MINUTE, ZERO)]),
        ("lost", UP) => Stored::Samples(vec![(first, TWO), (second, ONE)]),
        ("lost", DOWN) => Stored::Samples(vec![(first, ZERO), (second, ONE)]),
        _ => Stored::Samples(vec![]),
    }
}


#[tokio::test]
async fn a_recovered_link_is_up_again_within_the_window() -> TestResult {
    let rig = host_rig(|_| agents(&["recovered"]), changing_links).await?;
    let body = network_body(&rig).await?;
    assert!(body.contains(&host_cells("up 2 / down 0", "none down", "n/a", "n/a")), "{body}");
    Ok(())
}


#[tokio::test]
async fn gauges_that_change_in_one_bucket_never_count_more_interfaces_than_exist() -> TestResult {
    let rig = host_rig(|_| agents(&["lost"]), changing_links).await?;
    let body = network_body(&rig).await?;
    assert!(body.contains(&host_cells("up 1 / down 1", "down", "n/a", "n/a")), "{body}");
    Ok(())
}


fn busy_on_second(host: &str, metric: &str) -> Stored {
    if host == "bbb" {
        Stored::Answer(Behaviour::Status(StatusCode::TOO_MANY_REQUESTS))
    } else {
        full(host, metric)
    }
}


#[tokio::test]
async fn a_429_on_the_second_host_stops_every_later_read_and_says_so() -> TestResult {
    let rig = host_rig(|_| agents(&["aaa", "bbb", "ccc"]), busy_on_second).await?;
    let body = network_body(&rig).await?;
    assert!(body.contains(&full_cells()), "{body}");
    assert_eq!(body.matches(&held_host("busy")).count(), PAIR, "{body}");
    assert!(body.contains("Incomplete list: 2 of 3 machines could not be checked (busy)."), "{body}");
    assert!(!body.contains("devices could not be checked"), "{body}");
    assert_eq!(calls_of(&rig).len(), READS + 1 + 1, "{:?}", calls_of(&rig));
    Ok(())
}


fn forbidden_traffic(host: &str, metric: &str) -> Stored {
    match metric {
        TRANSMIT => Stored::Answer(Behaviour::Status(StatusCode::FORBIDDEN)),
        _ => full(host, metric),
    }
}


fn forbidden_receive(host: &str, metric: &str) -> Stored {
    match metric {
        RECEIVE => Stored::Answer(Behaviour::Status(StatusCode::FORBIDDEN)),
        _ => full(host, metric),
    }
}


#[tokio::test]
async fn a_host_stopped_half_way_keeps_its_cells_and_counts_as_not_read() -> TestResult {
    let late = host_rig(one_host, forbidden_traffic).await?;
    let late_body = network_body(&late).await?;
    assert!(
        late_body.contains(&host_cells("up 2 / down 0", "none down", "1 KiB/s", "n/a access denied")),
        "{late_body}"
    );
    assert!(
        late_body.contains("Incomplete list: 1 of 1 machines could not be checked (access denied)."),
        "{late_body}"
    );
    let early = host_rig(one_host, forbidden_receive).await?;
    let early_body = network_body(&early).await?;
    assert!(
        early_body.contains(&host_cells("up 2 / down 0", "none down", "n/a access denied", "n/a access denied")),
        "{early_body}"
    );
    assert_eq!(count_of(&calls_of(&early), "series:"), READS - 1);
    Ok(())
}


#[tokio::test]
async fn a_stop_among_the_devices_leaves_every_host_unread() -> TestResult {
    let rules = HostRules {
        pages: |_| asset_page(vec![agent("aaa"), device("recent"), agent("bbb")], None),
        detail: |_| Behaviour::Status(StatusCode::TOO_MANY_REQUESTS),
        series: full,
    };
    let rig = rig_at(rules, WALL_NOW).await?;
    let body = network_body(&rig).await?;
    assert!(body.contains(&held("busy")), "{body}");
    assert_eq!(body.matches(&held_host("busy")).count(), PAIR, "{body}");
    assert!(body.contains("Incomplete list: 1 of 1 devices could not be checked (busy)."), "{body}");
    assert!(body.contains("Incomplete list: 2 of 2 machines could not be checked (busy)."), "{body}");
    assert_eq!(calls_of(&rig), ["assets?limit=100", "asset:name:netdev:recent"]);
    Ok(())
}


fn held_on_second(host: &str, metric: &str) -> Stored {
    if host == "bbb" {
        Stored::Answer(Behaviour::Hold)
    } else {
        full(host, metric)
    }
}


#[tokio::test(start_paused = true)]
async fn the_deadline_answers_with_the_hosts_read_so_far() -> TestResult {
    let rig = host_rig(two_hosts, held_on_second).await?;
    let session = sign_in(&rig.harness).await?;
    let started = Instant::now();
    let reply = fire(&rig.harness, get_with("/network", &session)).await?;
    assert_eq!(started.elapsed(), TEN_SECONDS);
    assert_eq!(reply.status, StatusCode::OK);
    assert!(reply.body.contains(&full_cells()), "{}", reply.body);
    assert!(reply.body.contains(&held_host("too slow")), "{}", reply.body);
    assert!(
        reply.body.contains("Incomplete list: 1 of 2 machines could not be checked (too slow)."),
        "{}",
        reply.body
    );
    assert_eq!(calls_of(&rig).len(), READS + 1 + 1, "{:?}", calls_of(&rig));
    Ok(())
}


fn numbered(count: usize) -> Behaviour {
    asset_page((0..count).map(|index| agent(&format!("h{index}"))).collect(), None)
}


#[tokio::test]
async fn fifty_one_hosts_show_fifty_and_the_fixed_line() -> TestResult {
    let rig = host_rig(|_| numbered(HOST_CAP + 1), full).await?;
    let body = network_body(&rig).await?;
    assert!(body.contains("first 50 of 51 hosts"), "{body}");
    assert_eq!(body.matches("<td>up 2 / down 0</td>").count(), HOST_CAP);
    assert!(!body.contains("name:agent:h50"), "{body}");
    assert_eq!(calls_of(&rig).len(), HOST_CAP * READS + 1);
    let whole = host_rig(|_| numbered(HOST_CAP), full).await?;
    let whole_body = network_body(&whole).await?;
    assert_eq!(whole_body.matches("<td>up 2 / down 0</td>").count(), HOST_CAP);
    assert!(!whole_body.contains("first 50"), "{whole_body}");
    Ok(())
}


fn endless(cursor: &str) -> Behaviour {
    let items = (0..FULL_PAGE).map(|index| agent(&format!("x{cursor}-{index}"))).collect();
    asset_page(items, Some(&format!("{cursor}n")))
}


#[tokio::test]
async fn an_endless_asset_list_costs_a_bounded_number_of_reads() -> TestResult {
    let rig = host_rig(endless, full).await?;
    let body = network_body(&rig).await?;
    assert!(body.contains("only the first 500 assets were searched"), "{body}");
    assert!(body.contains("first 50 of 500 hosts"), "{body}");
    assert_eq!(calls_of(&rig).len(), ASSET_PAGES + HOST_CAP * READS);
    Ok(())
}


fn hostile_replies(host: &str, metric: &str) -> Stored {
    match metric {
        UP => Stored::Answer(Behaviour::Raw("{\"points\":[{\"ts\":1699999980,\"value\":\"<b>9</b>\"}]}".to_owned())),
        DOWN => full(host, metric),
        RECEIVE => Stored::Answer(Behaviour::Raw("x".repeat(OVERSIZE_REPLY))),
        _ => Stored::Answer(Behaviour::Status(StatusCode::INTERNAL_SERVER_ERROR)),
    }
}


#[tokio::test]
async fn a_malformed_or_oversize_series_is_a_word_in_its_cell_only() -> TestResult {
    let rig = host_rig(two_hosts, hostile_replies).await?;
    let body = network_body(&rig).await?;
    assert_eq!(
        body.matches(&host_cells(
            "n/a too much data",
            "n/a too much data",
            "n/a too much data",
            "n/a unavailable"
        ))
        .count(),
        PAIR,
        "{body}"
    );
    assert!(!body.contains("<b>") && !body.contains("Incomplete list"), "{body}");
    assert_eq!(calls_of(&rig).len(), READS + READS + 1);
    Ok(())
}


#[tokio::test]
async fn a_hostile_host_id_is_escaped_or_unreadable_and_never_raw() -> TestResult {
    let rig = host_rig(|_| agents(&["<script>", "a\u{202e}b", ""]), full).await?;
    let body = network_body(&rig).await?;
    assert!(!body.contains("<script>") && !body.contains('\u{202e}'), "{body}");
    assert!(
        body.contains("name:agent:&lt;script&gt;") && body.contains(&full_cells().replace("1 KiB/s", "5 B/s").replace("3 MiB/s", "0 B/s")),
        "{body}"
    );
    assert_eq!(body.matches("<td colspan=\"5\">Unreadable asset.</td>").count(), PAIR, "{body}");
    assert_eq!(count_of(&calls_of(&rig), "series:"), READS, "{:?}", calls_of(&rig));
    Ok(())
}


#[tokio::test]
async fn devices_and_hosts_come_from_one_asset_read() -> TestResult {
    let rig = host_rig(|_| asset_page(vec![device("recent"), agent("aaa")], None), full).await?;
    let body = network_body(&rig).await?;
    assert!(body.contains(&cells("recent", "192.0.2.1", RECENT_TEXT, "seen")), "{body}");
    assert!(body.contains(&full_cells()), "{body}");
    assert_eq!(count_of(&calls_of(&rig), "assets?"), 1);
    let none = host_rig(|_| devices(&["recent"]), full).await?;
    assert!(network_body(&none).await?.contains("No agent host among the assets read."));
    Ok(())
}


#[tokio::test]
async fn no_session_or_a_401_on_a_series_read_is_the_login_page() -> TestResult {
    let rig = host_rig(one_host, full).await?;
    let anonymous = fire(&rig.harness, get("/network")).await?;
    assert_eq!(location_of(&anonymous).as_deref(), Some("/login"));
    assert!(calls_of(&rig).is_empty());
    let stages: [fn(&str, &str) -> Stored; READS] = [
        |host, metric| refused_on(UP, host, metric),
        |host, metric| refused_on(DOWN, host, metric),
        |host, metric| refused_on(RECEIVE, host, metric),
        |host, metric| refused_on(TRANSMIT, host, metric),
    ];
    for series in stages {
        let ended = host_rig(one_host, series).await?;
        assert_eq!(location_of(&network_reply(&ended).await?).as_deref(), Some("/login"));
    }
    Ok(())
}


fn refused_on(refused: &str, host: &str, metric: &str) -> Stored {
    if metric == refused {
        Stored::Answer(Behaviour::Status(StatusCode::UNAUTHORIZED))
    } else {
        full(host, metric)
    }
}


#[tokio::test]
async fn the_french_page_has_its_host_words() -> TestResult {
    let rig = host_rig(two_hosts, full).await?;
    let session = sign_in(&rig.harness).await?;
    let mut request = get_with("/network", &session);
    request.language = Some("fr".to_owned());
    let body = fire(&rig.harness, request).await?.body;
    for expected in [
        "Hôtes avec un agent",
        "<td>actives 1 / coupées 1</td><td>coupée</td>",
        "<td>aucune coupée</td>",
    ] {
        assert!(body.contains(expected), "{expected}: {body}");
    }
    Ok(())
}


fn window_of(read: &SeriesRead) -> (String, String, String, String) {
    let path = series_path(read, "a", NOW);
    let query = path.split_once('?').map_or(NO_QUERY, |(_, found)| found);
    (
        value_of(query, "metric"),
        value_of(query, "from"),
        value_of(query, "step"),
        value_of(query, "agg"),
    )
}


#[test]
fn the_reads_of_the_other_pages_keep_their_window_step_and_average() -> TestResult {
    let expected = [
        (&CPU_READ, "system.cpu.utilization", "60"),
        (&MEMORY_LIMIT_READ, "system.memory.limit", "900"),
        (&MEMORY_FREE_READ, "system.memory.available", "900"),
        (&DISK_LIMIT_READ, "system.filesystem.limit", "900"),
        (&WINDOWS_DISK_LIMIT_READ, "system.filesystem.limit", "900"),
        (&DISK_FREE_READ, "system.filesystem.free", "900"),
        (&WINDOWS_DISK_FREE_READ, "system.filesystem.free", "900"),
    ];
    for (read, metric, step) in expected {
        assert_eq!(
            window_of(read),
            (metric.to_owned(), "1699999100".to_owned(), step.to_owned(), "avg".to_owned())
        );
    }
    Ok(())
}


fn points(values: &[(u64, f64)]) -> SeriesOutcome {
    SeriesOutcome::Points(values.iter().map(|(ts, value)| SeriesPointView { ts: *ts, value: *value }).collect())
}


#[test]
fn the_interface_counts_come_from_one_shared_bucket_and_are_whole() -> TestResult {
    let ups = points(&[(MINUTE, TWO), (0, ONE)]);
    assert_eq!(
        interfaces_cell(&ups, &points(&[(0, ONE), (MINUTE, ZERO), (MINUTE + MINUTE, ONE)])),
        InterfacesCell::Counts { up: PAIR as u32, down: 0 }
    );
    assert_eq!(interfaces_cell(&ups, &points(&[(MINUTE + MINUTE, ONE)])), InterfacesCell::Missing);
    for value in [HALF, -ONE, f64::from(u32::MAX) + ONE] {
        assert_eq!(interfaces_cell(&points(&[(0, value)]), &points(&[(0, ONE)])), InterfacesCell::Missing);
        assert_eq!(interfaces_cell(&points(&[(0, ONE)]), &points(&[(0, value)])), InterfacesCell::Missing);
    }
    assert_eq!(interfaces_cell(&ups, &SeriesOutcome::Failed("busy")), InterfacesCell::Failed("busy"));
    Ok(())
}


#[test]
fn a_rate_is_whole_and_in_the_largest_unit_it_fills() -> TestResult {
    assert_eq!(
        traffic_cell(&points(&[(LAST, BASE + ONE), (PREVIOUS, BASE)]), NOW),
        TrafficCell::PerSecond(0)
    );
    let expected = [
        (0, "0 B/s"),
        (KIB - 1, "1023 B/s"),
        (KIB, "1 KiB/s"),
        (MIB - 1, "1023 KiB/s"),
        (MIB, "1 MiB/s"),
        (MIB * KIB, "1024 MiB/s"),
    ];
    for (rate, text) in expected {
        assert_eq!(rate_text(rate), text);
    }
    Ok(())
}
