use super::host_flows::{answer, ask_of, beats_body, full, harness_at, login_handler, Ask, Behaviour, NOT_HEARD, SEEN_TEXT, VERSION, WINDOW_HOURS};
use crate::harness::{fire, get, get_with, location_of, sign_in, without_tokens, Harness, Reply, Req, WALL_NOW};
use crate::stub::{asset, asset_detail, attribute};
use crate::types::{TestError, TestResult};
use axum::extract::State;
use axum::http::{StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};
use tokio::time::Instant;
use web_ui::api::{heard_agents, AGENTS_WAIT, HOSTS_DEADLINE, MAX_AGENTS, NETWORK_KIND, NETWORK_MAX_ASSET_PAGES, OS_ATTRIBUTE};
use web_ui::error::MAX_WORKSTATIONS;
use web_ui::model::{HeardAgent, HostSeen, Language};
use web_ui::orders::named_agent;
use web_ui::pages::age_text;
use web_ui::strings::MISSING_TEXT;


const PRODUCER: &str = include_str!("../../../platform/src/agents.rs");


const NOW: &str = "2023-11-14T22:13:20Z";


const MINUTE_BEFORE: &str = "2023-11-14T22:12:20Z";


const PAGES: [&str; 2] = ["/hosts", "/workstations"];


const MINUTE: u64 = 60;


const HOUR: u64 = 3_600;


const ORDER_FORMS: usize = 3;


const TWO: usize = 2;


const THREE: usize = 3;


const SERIES_PER_HOST: usize = 5;


const PAGE_ITEMS: usize = 100;


const GUESTS: usize = 120;


const CLOCK_OFF: i64 = 7_200;


const LAST_METRIC: &str = "not seen for 24 hours, last metric 2023-11-14 21:00";


const VERSION_BYTES: usize = 32;


const LONGEST_ID: usize = 64;


/// What `GET /agents` answers.
enum Beats {
    Reply(String),
    Refused(StatusCode, &'static str),
    Hold,
}


/// The API of one test: every request but the sign-in is written down in its order.
struct Api {
    calls: Mutex<Vec<String>>,
    beats: Beats,
    pages: Vec<Result<Vec<Value>, StatusCode>>,
    metric: Result<Option<&'static str>, StatusCode>,
    series: fn(&Ask) -> Behaviour,
}


struct SeenRig {
    harness: Harness,
    session: String,
    api: Arc<Api>,
}


fn machine(agent: &str, kind: &str) -> Value {
    asset(&format!("name:agent:{agent}"), kind)
}


fn machines(agents: &[&str]) -> Vec<Value> {
    agents.iter().map(|agent| machine(agent, "workstation")).collect()
}


fn heard(agents: &[&str]) -> Beats {
    let rows: Vec<(&str, &str, &str)> = agents.iter().map(|agent| (*agent, MINUTE_BEFORE, VERSION)).collect();
    Beats::Reply(beats_body(&rows, NOW))
}


fn api(beats: Beats, items: Vec<Value>) -> Api {
    Api {
        calls: Mutex::new(Vec::new()),
        beats,
        pages: vec![Ok(items)],
        metric: Ok(None),
        series: full,
    }
}


fn page_index(query: &str) -> usize {
    query
        .split('&')
        .find_map(|pair| pair.strip_prefix("cursor=c"))
        .and_then(|digits| digits.parse().ok())
        .unwrap_or(0)
}


fn listed(api: &Api, query: &str) -> Behaviour {
    let index = page_index(query);
    let next = (index + 1 < api.pages.len()).then(|| format!("c{}", index + 1));
    match api.pages.get(index) {
        Some(Ok(items)) => Behaviour::Raw(json!({"items": items, "next_cursor": next}).to_string()),
        Some(Err(status)) => Behaviour::Status(*status),
        None => Behaviour::Status(StatusCode::NOT_FOUND),
    }
}


fn detail(api: &Api, id: &str) -> Behaviour {
    match api.metric {
        Ok(date) => {
            let attributes = [attribute(OS_ATTRIBUTE, "windows")]
                .into_iter()
                .chain(date.map(|value| attribute("agent.last_seen", value)))
                .collect();
            Behaviour::Raw(asset_detail(id, attributes, false).to_string())
        }
        Err(status) => Behaviour::Status(status),
    }
}


async fn beats_answer(beats: &Beats) -> Response {
    match beats {
        Beats::Reply(body) => body.clone().into_response(),
        Beats::Refused(status, code) => (*status, Json(json!({"error": {"code": code, "message": "m"}}))).into_response(),
        Beats::Hold => std::future::pending::<Response>().await,
    }
}


async fn serve(State(api): State<Arc<Api>>, uri: Uri) -> Response {
    api.calls.lock().unwrap_or_else(PoisonError::into_inner).push(uri.to_string());
    let query = uri.query().unwrap_or("");
    let path = uri.path().replace("%3A", ":");
    match (path.as_str(), path.strip_prefix("/assets/")) {
        ("/agents", _) => beats_answer(&api.beats).await,
        ("/assets", _) => answer(listed(&api, query)).await,
        ("/metrics/series", _) => answer((api.series)(&ask_of(query))).await,
        (_, Some(id)) => answer(detail(&api, id)).await,
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}


async fn rig_at(double: Api, now: i64) -> Result<SeenRig, TestError> {
    let shared = Arc::new(double);
    let router = Router::new()
        .route("/auth/login", post(login_handler))
        .fallback(serve)
        .with_state(shared.clone());
    let harness = harness_at(router, now).await?;
    Ok(SeenRig {
        session: sign_in(&harness).await?,
        harness,
        api: shared,
    })
}


async fn rig(double: Api) -> Result<SeenRig, TestError> {
    rig_at(double, WALL_NOW).await
}


async fn open(rig: &SeenRig, path: &str) -> Result<Reply, TestError> {
    fire(&rig.harness, get_with(path, &rig.session)).await
}


async fn body_of(rig: &SeenRig, path: &str) -> Result<String, TestError> {
    let reply = open(rig, path).await?;
    assert_eq!(reply.status, StatusCode::OK, "{path}: {}", reply.body);
    Ok(without_tokens(&reply.body))
}


/// The calls since the last look.
fn taken(rig: &SeenRig) -> Vec<String> {
    std::mem::take(&mut *rig.api.calls.lock().unwrap_or_else(PoisonError::into_inner))
}


fn count(calls: &[String], prefix: &str) -> usize {
    calls.iter().filter(|call| call.starts_with(prefix)).count()
}


fn row_of<'page>(page: &'page str, agent: &str) -> Result<&'page str, TestError> {
    let marker = format!("name%3Aagent%3A{agent}\"");
    Ok(page.split("<tr>").find(|row| row.contains(&marker)).ok_or("no row")?)
}


fn both(seen: &str, version: &str) -> String {
    format!("<td>{seen}</td><td>{version}</td>")
}


#[tokio::test]
async fn one_call_for_the_whole_page_is_made_before_any_other() -> TestResult {
    let agents = ["pc01", "pc02", "pc03"];
    let rig = rig(api(heard(&agents), machines(&agents))).await?;
    for path in PAGES {
        let body = body_of(&rig, path).await?;
        let calls = taken(&rig);
        assert_eq!(calls.first().map(String::as_str), Some("/agents"), "{path}: {calls:?}");
        assert_eq!(count(&calls, "/agents"), 1, "{path}: {calls:?}");
        assert_eq!(body.matches(&both(SEEN_TEXT, VERSION)).count(), THREE, "{path}: {body}");
        assert!(
            body.contains("<th>Last seen</th><th>Agent version</th>") && body.contains("<th>Update</th>"),
            "{body}"
        );
    }
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_held_call_costs_its_own_limit_and_no_figure() -> TestResult {
    let rig = rig(api(Beats::Hold, machines(&["pc01"]))).await?;
    for path in PAGES {
        let started = Instant::now();
        let reply = open(&rig, path).await?;
        assert_eq!((reply.status, started.elapsed()), (StatusCode::OK, AGENTS_WAIT), "{path}");
        let shown = format!("{}<td>5%</td><td>50%</td>", both("n/a (unavailable)", "n/a (unavailable)"));
        assert!(reply.body.contains(&shown), "{path}: {}", reply.body);
    }
    Ok(())
}


fn held_series(_ask: &Ask) -> Behaviour {
    Behaviour::Hold
}


#[tokio::test(start_paused = true)]
async fn a_hundred_machines_with_every_read_held_end_at_the_deadline() -> TestResult {
    let names: Vec<String> = (0..PAGE_ITEMS).map(|index| format!("pc{index}")).collect();
    let agents: Vec<&str> = names.iter().map(String::as_str).collect();
    let rig = rig(Api {
        series: held_series,
        ..api(Beats::Hold, machines(&agents))
    })
    .await?;
    for path in PAGES {
        let started = Instant::now();
        let reply = open(&rig, path).await?;
        assert_eq!((reply.status, started.elapsed()), (StatusCode::OK, HOSTS_DEADLINE), "{path}");
        assert!(reply.body.contains("<td>n/a (too slow)</td>"), "{path}");
    }
    Ok(())
}


#[tokio::test]
async fn a_refused_call_has_its_own_word_and_leaves_the_figures() -> TestResult {
    let many: Vec<(&str, &str, &str)> = vec![("pc01", MINUTE_BEFORE, VERSION); MAX_AGENTS + 1];
    for (beats, word) in [
        (Beats::Refused(StatusCode::SERVICE_UNAVAILABLE, "reader_unavailable"), "unavailable"),
        (Beats::Refused(StatusCode::BAD_GATEWAY, "malformed_reply"), "unavailable"),
        (Beats::Refused(StatusCode::NOT_FOUND, "not_found"), "unavailable"),
        (Beats::Refused(StatusCode::FORBIDDEN, "forbidden"), "access denied"),
        (Beats::Refused(StatusCode::TOO_MANY_REQUESTS, "too_many_requests"), "busy"),
        (Beats::Refused(StatusCode::UNPROCESSABLE_ENTITY, "read_limit"), "too much data"),
        (Beats::Reply(beats_body(&many, NOW)), "too much data"),
        (Beats::Reply(beats_body(&[], "yesterday")), "too much data"),
        (Beats::Reply("<script>".to_owned()), "too much data"),
    ] {
        let rig = rig(api(beats, machines(&["pc01", "pc02"]))).await?;
        for path in PAGES {
            let body = body_of(&rig, path).await?;
            let word_cell = format!("n/a ({word})");
            let shown = format!("{}<td>5%</td><td>50%</td>", both(&word_cell, &word_cell));
            assert_eq!(body.matches(&shown).count(), TWO, "{path} {word}: {body}");
            assert!(!body.contains("No machine was heard"), "{path} {word}: {body}");
        }
    }
    Ok(())
}


#[tokio::test]
async fn a_session_the_platform_ended_ends_here_too() -> TestResult {
    for path in PAGES {
        let refused = Beats::Refused(StatusCode::UNAUTHORIZED, "unauthorized");
        let first = rig(api(refused, machines(&["pc01"]))).await?;
        assert_eq!(location_of(&open(&first, path).await?).as_deref(), Some("/login"), "{path}");
        assert_eq!(taken(&first), ["/agents"], "{path}");
    }
    let detail_ends = rig(Api {
        metric: Err(StatusCode::UNAUTHORIZED),
        ..api(heard(&[]), machines(&["pc01"]))
    })
    .await?;
    assert_eq!(location_of(&open(&detail_ends, "/hosts").await?).as_deref(), Some("/login"));
    let walk_ends = rig(Api {
        pages: vec![Ok(machines(&["pc01"])), Err(StatusCode::UNAUTHORIZED)],
        ..api(heard(&["pc01"]), vec![])
    })
    .await?;
    assert_eq!(location_of(&open(&walk_ends, "/workstations").await?).as_deref(), Some("/login"));
    Ok(())
}


#[tokio::test]
async fn the_age_comes_from_the_reply_whatever_the_clock_here_says() -> TestResult {
    let rows = [
        ("pc01", MINUTE_BEFORE, VERSION),
        ("pc02", "2023-11-14T22:14:20Z", VERSION),
        ("pc03", "soon", VERSION),
    ];
    for now in [WALL_NOW - CLOCK_OFF, WALL_NOW, WALL_NOW + CLOCK_OFF] {
        let double = api(Beats::Reply(beats_body(&rows, NOW)), machines(&["pc01", "pc02", "pc03"]));
        let rig = rig_at(double, now).await?;
        for path in PAGES {
            let body = body_of(&rig, path).await?;
            for (agent, seen) in [("pc01", SEEN_TEXT), ("pc02", "0 minutes ago"), ("pc03", "n/a")] {
                assert!(row_of(&body, agent)?.contains(&both(seen, VERSION)), "{path} {now} {agent}: {body}");
            }
        }
    }
    Ok(())
}


#[tokio::test]
async fn a_machine_missing_from_the_reply_is_not_seen_and_its_metric_keeps_its_name() -> TestResult {
    for (metric, shown) in [
        (Ok(Some("2023-11-14T21:00:00Z")), LAST_METRIC),
        (Ok(Some("2023-11-14T23:00:00.5+02:00")), LAST_METRIC),
        (Ok(None), NOT_HEARD),
        (Ok(Some("2023-11-14 21:00")), NOT_HEARD),
        (Ok(Some("1969-12-31T23:59:59Z")), NOT_HEARD),
        (
            Err(StatusCode::INTERNAL_SERVER_ERROR),
            "not seen for 24 hours, last metric n/a (unavailable)",
        ),
    ] {
        let rig = rig(Api {
            metric,
            ..api(heard(&["pc02"]), machines(&["pc01", "pc02"]))
        })
        .await?;
        for path in PAGES {
            let body = body_of(&rig, path).await?;
            assert!(row_of(&body, "pc01")?.contains(&both(shown, "n/a")), "{path}: {body}");
            assert!(row_of(&body, "pc02")?.contains(&both(SEEN_TEXT, VERSION)), "{path}: {body}");
        }
    }
    Ok(())
}


#[tokio::test]
async fn hosts_reads_the_asset_of_a_missing_machine_only() -> TestResult {
    let agents = ["pc01", "pc02"];
    let everyone = rig(api(heard(&agents), machines(&agents))).await?;
    body_of(&everyone, "/hosts").await?;
    let calls = taken(&everyone);
    assert_eq!((count(&calls, "/assets/"), calls.len()), (0, TWO * SERIES_PER_HOST + TWO), "{calls:?}");
    let one_missing = rig(api(heard(&["pc02"]), machines(&agents))).await?;
    body_of(&one_missing, "/hosts").await?;
    let some = taken(&one_missing);
    assert_eq!(count(&some, "/assets/"), 1, "{some:?}");
    assert!(some.contains(&"/assets/name%3Aagent%3Apc01".to_owned()), "{some:?}");
    let unread = rig(api(Beats::Refused(StatusCode::FORBIDDEN, "forbidden"), machines(&agents))).await?;
    body_of(&unread, "/hosts").await?;
    assert_eq!(count(&taken(&unread), "/assets/"), 0);
    Ok(())
}


fn no_metrics(_ask: &Ask) -> Behaviour {
    Behaviour::Points(vec![])
}


#[tokio::test]
async fn a_machine_that_lives_without_metrics_is_seen_with_empty_figures() -> TestResult {
    let rig = rig(Api {
        series: no_metrics,
        metric: Ok(Some("2023-11-14T21:00:00Z")),
        ..api(heard(&["pc01"]), machines(&["pc01"]))
    })
    .await?;
    for path in PAGES {
        let body = body_of(&rig, path).await?;
        let shown = format!("{}<td>n/a</td><td>n/a</td><td>n/a</td>", both(SEEN_TEXT, VERSION));
        assert!(body.contains(&shown) && !body.contains("last metric"), "{path}: {body}");
    }
    Ok(())
}


fn guests(range: std::ops::Range<usize>) -> Vec<Value> {
    range.map(|index| asset(&format!("cloud_id:vm{index}"), "virtual_machine")).collect()
}


#[tokio::test]
async fn a_workstation_behind_a_hundred_and_twenty_guests_is_shown() -> TestResult {
    let last = guests(PAGE_ITEMS..GUESTS).into_iter().chain(machines(&["pc01"])).collect();
    let rig = rig(Api {
        pages: vec![Ok(guests(0..PAGE_ITEMS)), Ok(last)],
        ..api(heard(&["pc01"]), vec![])
    })
    .await?;
    let body = body_of(&rig, "/workstations").await?;
    assert!(row_of(&body, "pc01")?.contains(&both(SEEN_TEXT, VERSION)), "{body}");
    assert!(
        !body.contains("This page does not show all your machines.") && !body.contains("cloud_id"),
        "{body}"
    );
    let lists: Vec<String> = taken(&rig).into_iter().filter(|call| call.starts_with("/assets?")).collect();
    assert_eq!(lists, ["/assets?limit=100", "/assets?cursor=c1&limit=100"]);
    Ok(())
}


#[tokio::test]
async fn a_walk_that_ends_early_keeps_the_notice_and_hides_what_it_did_not_reach() -> TestResult {
    let cap = usize::try_from(NETWORK_MAX_ASSET_PAGES)?;
    let mut pages: Vec<Result<Vec<Value>, StatusCode>> = (0..cap).map(|_| Ok(vec![])).collect();
    pages.push(Ok(vec![machine("far", "server")]));
    if let Some(first) = pages.first_mut() {
        *first = Ok(machines(&["pc01"]));
    }
    let capped = rig(Api {
        pages,
        ..api(heard(&["pc01", "far"]), vec![])
    })
    .await?;
    capped.harness.state.workstations.store(Arc::new(vec!["far".to_owned()]));
    let body = body_of(&capped, "/workstations").await?;
    assert_eq!(count(&taken(&capped), "/assets?"), cap);
    assert!(
        body.contains("This page does not show all your machines.") && !body.contains("far"),
        "{body}"
    );
    for (status, figure) in [
        (StatusCode::INTERNAL_SERVER_ERROR, "5%"),
        (StatusCode::FORBIDDEN, "n/a (access denied)"),
        (StatusCode::TOO_MANY_REQUESTS, "n/a (busy)"),
    ] {
        let broken = rig(Api {
            pages: vec![Ok(machines(&["pc01"])), Err(status), Ok(vec![])],
            ..api(heard(&["pc01"]), vec![])
        })
        .await?;
        let shown = body_of(&broken, "/workstations").await?;
        assert!(shown.contains("This page does not show all your machines."), "{status}: {shown}");
        assert!(
            shown.contains(&format!("{}<td>{figure}</td>", both(SEEN_TEXT, VERSION))),
            "{status}: {shown}"
        );
        assert_eq!(count(&taken(&broken), "/assets?"), TWO, "{status}");
    }
    Ok(())
}


#[tokio::test]
async fn at_most_sixty_four_rows_and_the_rest_is_counted() -> TestResult {
    for (extra, notice) in [
        (0, None),
        (1, Some("1 left out: this page shows no more workstations.")),
        (TWO, Some("2 left out: this page shows no more workstations.")),
    ] {
        let names: Vec<String> = (0..MAX_WORKSTATIONS + extra).map(|index| format!("pc{index}")).collect();
        let agents: Vec<&str> = names.iter().map(String::as_str).collect();
        let rig = rig(api(heard(&agents), machines(&agents))).await?;
        let body = body_of(&rig, "/workstations").await?;
        assert_eq!(body.matches(&both(SEEN_TEXT, VERSION)).count(), MAX_WORKSTATIONS, "{extra}");
        assert_eq!(count(&taken(&rig), "/assets/"), MAX_WORKSTATIONS, "{extra}");
        assert!(notice.map_or(!body.contains("left out"), |line| body.contains(line)), "{extra}: {body}");
    }
    Ok(())
}


#[tokio::test]
async fn a_workstation_is_named_by_the_inventory_or_by_the_setting_and_shown_once() -> TestResult {
    let items = vec![
        machine("by-kind", "workstation"),
        machine("by-setting", "server"),
        machine("plain-server", "server"),
        asset("serial:no-agent", "workstation"),
        asset("name:agent:", "workstation"),
        machine("by-both", "workstation"),
    ];
    let rig = rig(api(heard(&["by-kind", "by-setting", "plain-server", "by-both"]), items)).await?;
    rig.harness
        .state
        .workstations
        .store(Arc::new(["by-setting", "by-both"].map(str::to_owned).to_vec()));
    let body = body_of(&rig, "/workstations").await?;
    for agent in ["by-kind", "by-setting", "by-both"] {
        assert_eq!(body.matches(&format!("name%3Aagent%3A{agent}\"")).count(), 1, "{agent}: {body}");
    }
    assert_eq!(body.matches("<tr>").count(), THREE + 1, "{body}");
    assert!(!body.contains("plain-server") && !body.contains("no-agent"), "{body}");
    let hosts = body_of(&rig, "/hosts").await?;
    assert!(hosts.contains("plain-server") && hosts.contains("serial:no-agent"), "{hosts}");
    Ok(())
}


#[tokio::test]
async fn an_empty_list_with_machines_on_the_page_points_at_the_services() -> TestResult {
    let line = "No machine was heard in the last 24 hours: check that the services of the platform run.";
    let silent = rig(api(heard(&[]), machines(&["pc01"]))).await?;
    let no_agent = rig(api(heard(&[]), vec![asset("name:netdev:sw1", NETWORK_KIND)])).await?;
    let others = rig(api(heard(&["pc09"]), machines(&["pc01"]))).await?;
    for path in PAGES {
        let body = body_of(&silent, path).await?;
        assert!(body.contains(line) && body.contains(&both(NOT_HEARD, "n/a")), "{path}: {body}");
        assert!(body.find(line) < body.find("<table>"), "{path}: {body}");
        assert!(!body_of(&no_agent, path).await?.contains(line), "{path}");
        assert!(!body_of(&others, path).await?.contains(line), "{path}");
    }
    let empty = body_of(&no_agent, "/workstations").await?;
    assert!(empty.contains("the setting workstations names its agent id"), "{empty}");
    Ok(())
}


#[tokio::test]
async fn a_hostile_version_or_asset_id_stays_text() -> TestResult {
    let sharp = "<".repeat(VERSION_BYTES);
    let rows = [("pc01", MINUTE_BEFORE, sharp.as_str()), ("pc02", MINUTE_BEFORE, "invalid")];
    let items = vec![
        machine("pc01", "workstation"),
        machine("pc02", "workstation"),
        machine("\"><script>alert(1)</script>", "workstation"),
    ];
    let rig = rig(api(Beats::Reply(beats_body(&rows, NOW)), items)).await?;
    for path in PAGES {
        let body = body_of(&rig, path).await?;
        assert!(body.contains(&format!("<td>{}</td>", "&lt;".repeat(VERSION_BYTES))), "{path}: {body}");
        assert!(row_of(&body, "pc02")?.contains(&both(SEEN_TEXT, "invalid")), "{path}: {body}");
        assert!(!body.contains(&sharp) && !body.contains("<script"), "{path}: {body}");
        assert_eq!(body.matches("name=\"agent\"").count(), TWO, "{path}: {body}");
        assert_eq!(body.matches("<td></td>").count(), TWO, "{path}: {body}");
    }
    Ok(())
}


#[tokio::test]
async fn the_row_leads_to_the_orders_with_its_machine_and_nothing_else() -> TestResult {
    let rig = rig(api(heard(&["pc01"]), machines(&["pc01"]))).await?;
    for path in PAGES {
        let body = body_of(&rig, path).await?;
        let link = "<td><form method=\"get\" action=\"/orders\" class=\"go\"><input type=\"hidden\" name=\"agent\" value=\"pc01\"><button type=\"submit\">Update</button></form></td>";
        assert!(row_of(&body, "pc01")?.contains(link), "{path}: {body}");
    }
    taken(&rig);
    let plain = open(&rig, "/orders").await?;
    let blank = without_tokens(&plain.body);
    let filled = open(&rig, "/orders?agent=pc01").await?;
    let value = "name=\"agent\" required maxlength=\"64\" value=\"pc01\"";
    assert_eq!(filled.status, StatusCode::OK);
    assert_eq!(filled.body.matches(value).count(), ORDER_FORMS, "{}", filled.body);
    assert_eq!(without_tokens(&filled.body).replace("value=\"pc01\"", "value=\"\""), blank);
    let mut headers = plain.headers.clone();
    headers.insert("content-length", filled.headers.get("content-length").ok_or("no length")?.clone());
    assert_eq!(filled.headers, headers);
    assert!(!format!("{headers:?}").contains("pc01"), "{headers:?}");
    let long = format!("agent={}", "a".repeat(LONGEST_ID + 1));
    for query in [
        "agent=%22%3E%3Cscript%3E",
        "agent=pc01&agent=pc02",
        "agent=pc01&agent=pc01",
        "agent=pc01&agent=",
        "agent=",
        "agent",
        "agent=pc.01",
        "agent=pc01%0d%0ax",
        "agent=%ff",
        "Agent=pc01",
        long.as_str(),
        "other=1",
        "ticket=T-1&version=1.2.3",
        "",
    ] {
        let reply = open(&rig, &format!("/orders?{query}")).await?;
        assert_eq!(reply.status, StatusCode::OK, "{query}");
        assert_eq!(without_tokens(&reply.body), blank, "{query}");
    }
    assert_eq!(named_agent(Some("other=1&agent=pc01")).len(), 1);
    assert_eq!(named_agent(Some(&format!("agent={}", "a".repeat(LONGEST_ID)))).len(), 1);
    assert!(named_agent(None).is_empty());
    assert!(taken(&rig).is_empty());
    let anonymous = fire(&rig.harness, get("/orders?agent=pc01")).await?;
    assert_eq!(location_of(&anonymous).as_deref(), Some("/login"));
    assert!(!anonymous.body.contains("pc01"));
    Ok(())
}


#[tokio::test]
async fn every_new_text_is_in_french_too() -> TestResult {
    let names: Vec<String> = (0..=MAX_WORKSTATIONS).map(|index| format!("pc{index}")).collect();
    let agents: Vec<&str> = names.iter().map(String::as_str).collect();
    let silent = rig(Api {
        metric: Ok(Some("2023-11-14T21:00:00Z")),
        ..api(heard(&[]), machines(&agents))
    })
    .await?;
    let seen = rig(api(heard(&agents), machines(&agents))).await?;
    let nothing = rig(api(heard(&[]), vec![])).await?;
    for (rig, path, words) in [
        (
            &silent,
            "/workstations",
            vec![
                "pas vu depuis 24 heures, dernière mesure 2023-11-14 21:00",
                "Aucune machine n'a donné signe de vie depuis 24 heures",
                "1 poste non affiché",
                "Mettre à jour",
            ],
        ),
        (&seen, "/hosts", vec!["il y a 1 minute", "Version de l'agent"]),
        (&nothing, "/workstations", vec!["Aucun poste parmi les actifs lus."]),
    ] {
        let request = Req {
            language: Some("fr".to_owned()),
            ..get_with(path, &rig.session)
        };
        let body = fire(&rig.harness, request).await?.body.replace("&#39;", "'");
        for word in words {
            assert!(body.contains(word), "{path} {word}: {body}");
        }
        assert!(!body.contains(MISSING_TEXT), "{path}: {body}");
    }
    Ok(())
}


#[test]
fn an_age_is_whole_minutes_then_whole_hours() -> TestResult {
    for (seconds, english, french) in [
        (0, "0 minutes ago", "il y a 0 minutes"),
        (MINUTE - 1, "0 minutes ago", "il y a 0 minutes"),
        (MINUTE, "1 minute ago", "il y a 1 minute"),
        (MINUTE + MINUTE - 1, "1 minute ago", "il y a 1 minute"),
        (HOUR - 1, "59 minutes ago", "il y a 59 minutes"),
        (HOUR, "1 hour ago", "il y a 1 heure"),
        (HOUR + HOUR, "2 hours ago", "il y a 2 heures"),
        (HOUR * WINDOW_HOURS, "24 hours ago", "il y a 24 heures"),
    ] {
        assert_eq!(age_text(Language::English, seconds), english);
        assert_eq!(age_text(Language::French, seconds), french);
    }
    Ok(())
}


#[test]
fn the_longest_list_of_the_platform_is_read_and_one_more_is_not() -> TestResult {
    let names: Vec<String> = (0..=MAX_AGENTS).map(|index| format!("pc{index}")).collect();
    let rows: Vec<(&str, &str, &str)> = names.iter().map(|name| (name.as_str(), MINUTE_BEFORE, VERSION)).collect();
    let most = rows.get(..MAX_AGENTS).ok_or("no list")?;
    assert_eq!(heard_agents(beats_body(most, NOW).as_bytes())?.len(), MAX_AGENTS);
    assert!(heard_agents(beats_body(&rows, NOW).as_bytes()).is_err());
    let one = heard_agents(beats_body(&[("pc01", MINUTE_BEFORE, VERSION)], NOW).as_bytes())?;
    let expected = HeardAgent {
        seen: HostSeen::Ago(MINUTE),
        version: VERSION.to_owned(),
    };
    assert_eq!(one, BTreeMap::from([("pc01".to_owned(), expected)]));
    Ok(())
}


/// The path, the fields and the two limits this page relies on, as the platform writes them.
#[test]
fn the_double_answers_like_the_platform() -> TestResult {
    let flat: String = PRODUCER.lines().map(str::trim).filter(|line| !line.starts_with("///")).collect();
    for line in [
        "pub const AGENTS_PATH: &str = \"/agents\";",
        "pub const WINDOW_HOURS: u64 = 24;",
        "pub const MAX_LISTED_AGENTS: usize = 1_000;",
        "pub struct AgentSeen {pub agent: String,pub last_seen: String,pub version: String,}",
        "pub struct AgentsView {pub agents: Vec<AgentSeen>,pub now: String,pub window_hours: u64,}",
    ] {
        assert!(flat.contains(line), "{line}");
    }
    let double: Value = serde_json::from_str(&beats_body(&[("pc01", MINUTE_BEFORE, VERSION)], NOW))?;
    let producer = json!({
        "agents": [{"agent": "pc01", "last_seen": MINUTE_BEFORE, "version": VERSION}],
        "now": NOW,
        "window_hours": WINDOW_HOURS
    });
    assert_eq!(double, producer);
    Ok(())
}
