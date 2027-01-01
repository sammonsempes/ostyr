use super::host_flows::{answer, ask_of, beats_body, full, harness_over, login_handler, series_body, Behaviour};
use super::network_flows::{asset_page, detail_of, events_by_address, value_of};
use super::workstation_flows::{linux_all, two_open};
use crate::harness::{fire, get_with, sign_in, Harness, Reply, WALL_NOW};
use crate::stub::asset;
use crate::types::{TestError, TestResult};
use axum::extract::State;
use axum::http::{StatusCode, Uri};
use axum::response::Response;
use axum::routing::post;
use axum::Router;
use std::sync::{Arc, Mutex, PoisonError};
use web_ui::api::{NETWORK_KIND, NETWORK_TRAFFIC_STEP};
use web_ui::model::Language;
use web_ui::strings::text;


const SHIPPED_MODULE: &str = include_str!("../../../../deploy/compose/config/module.yaml");


const LIMIT_KEY: &str = "  rate_max_requests: ";


const AGENTS: usize = 10;


const DEVICES: usize = 5;


/// The heartbeats, whose refusal stops nothing, then the asset list.
const HEARTBEATS_AND_LIST: usize = 2;


const HOSTS_REQUESTS: usize = 52;


const WORKSTATIONS_REQUESTS: usize = 72;


const NETWORK_REQUESTS: usize = 56;


/// `/hosts` lists the devices too, reads nothing for them and leaves their five cells empty.
const HOSTS_EMPTY_CELLS: usize = 25;


/// The page, its requests and its empty cells.
const PAGES: [(&str, usize, usize); 3] = [
    ("/hosts", HOSTS_REQUESTS, HOSTS_EMPTY_CELLS),
    ("/workstations", WORKSTATIONS_REQUESTS, 0),
    ("/network", NETWORK_REQUESTS, 0),
];


const LOADS: usize = 3;


/// A passkey sign-in is one start and one finish.
const SIGN_IN_REQUESTS: usize = 2;


/// The first read of the fifth agent on `/hosts`: the heartbeats, the asset list and four agents of five reads were served.
const HOSTS_REFUSED_FROM: usize = 23;


/// The asset read of the fifth agent on `/workstations`: the heartbeats, the asset list and four agents of seven reads were served.
const WORKSTATIONS_REFUSED_FROM: usize = 31;


/// The first read of the fifth agent on `/network`: the asset list, five devices of three reads and four agents of four reads were served.
const NETWORK_REFUSED_FROM: usize = 33;


const REFUSED_AGENTS: usize = 6;


/// The heartbeats were read before the refusal, so the figures only.
const HOST_CELLS: usize = 3;


const WORKSTATION_CELLS: usize = 5;


const NETWORK_CELLS: usize = 4;


const EARLIER_BYTES: f64 = 1_000.0;


const LATER_BYTES: f64 = 922_600.0;


const EMPTY_CELL: &str = "<td>n/a</td>";


struct Counted {
    calls: Mutex<Vec<String>>,
    refused_from: usize,
}


struct PageRig {
    harness: Harness,
    counted: Arc<Counted>,
}


fn listed() -> Behaviour {
    let agents = (0..AGENTS).map(|index| asset(&format!("name:agent:pc{index}"), "server"));
    let devices = (0..DEVICES).map(|index| asset(&format!("name:netdev:sw{index}"), NETWORK_KIND));
    asset_page(agents.chain(devices).collect(), None)
}


fn heard() -> Behaviour {
    let names: Vec<String> = (0..AGENTS).map(|index| format!("pc{index}")).collect();
    let agents: Vec<(&str, &str, &str)> = names.iter().map(|name| (name.as_str(), "2023-11-14T22:12:20Z", "0.4.1")).collect();
    Behaviour::Raw(beats_body(&agents, "2023-11-14T22:13:20Z"))
}


fn series(query: &str) -> Behaviour {
    let now = WALL_NOW.unsigned_abs();
    let last = now - now % NETWORK_TRAFFIC_STEP - NETWORK_TRAFFIC_STEP;
    if value_of(query, "metric").ends_with("_bytes") {
        Behaviour::Raw(series_body(&[(last - NETWORK_TRAFFIC_STEP, EARLIER_BYTES), (last, LATER_BYTES)], &[]).to_string())
    } else {
        full(&ask_of(query))
    }
}


fn served(path: &str, query: &str) -> Behaviour {
    let decoded = path.replace("%3A", ":");
    let id = decoded.rsplit('/').next().unwrap_or("");
    match (path, id.strip_prefix("name:netdev:")) {
        ("/agents", _) => heard(),
        ("/assets", _) => listed(),
        ("/events/search", _) => events_by_address(&value_of(query, "ip")),
        ("/metrics/series", _) => series(query),
        (_, Some(name)) if path.starts_with("/assets/") => detail_of(id, &format!("netdev:{name}"), "192.0.2.2,192.0.2.1"),
        (_, None) if path.starts_with("/assets/") => linux_all(id),
        (_, None) if path.starts_with("/vulnerabilities/assets/") => two_open(id),
        _ => Behaviour::Status(StatusCode::NOT_FOUND),
    }
}


/// Every request but the sign-in ends here, a route the double does not know included, so a new read of a page is counted.
async fn count_request(State(counted): State<Arc<Counted>>, uri: Uri) -> Response {
    let position = {
        let mut calls = counted.calls.lock().unwrap_or_else(PoisonError::into_inner);
        calls.push(uri.to_string());
        calls.len()
    };
    answer(if position >= counted.refused_from {
        Behaviour::Status(StatusCode::TOO_MANY_REQUESTS)
    } else {
        served(uri.path(), uri.query().unwrap_or(""))
    })
    .await
}


async fn page_rig(refused_from: usize) -> Result<PageRig, TestError> {
    let counted = Arc::new(Counted {
        calls: Mutex::new(Vec::new()),
        refused_from,
    });
    let router = Router::new()
        .route("/auth/login", post(login_handler))
        .fallback(count_request)
        .with_state(counted.clone());
    let harness = harness_over(router).await?;
    harness
        .state
        .workstations
        .store(Arc::new((0..AGENTS).map(|index| format!("pc{index}")).collect()));
    Ok(PageRig { harness, counted })
}


async fn load(path: &str, refused_from: usize) -> Result<(Reply, usize), TestError> {
    let rig = page_rig(refused_from).await?;
    let session = sign_in(&rig.harness).await?;
    let reply = fire(&rig.harness, get_with(path, &session)).await?;
    let requests = rig.counted.calls.lock().unwrap_or_else(PoisonError::into_inner).len();
    Ok((reply, requests))
}


fn shipped_limit() -> Result<usize, TestError> {
    let lines: Vec<&str> = SHIPPED_MODULE.lines().filter_map(|line| line.strip_prefix(LIMIT_KEY)).collect();
    match lines.as_slice() {
        [limit] => Ok(limit.parse()?),
        _ => Err(format!("{} lines set the limit", lines.len()).into()),
    }
}


#[tokio::test]
async fn each_page_of_ten_agents_and_five_devices_costs_its_known_requests() -> TestResult {
    for (path, expected, empty) in PAGES {
        let (reply, requests) = load(path, usize::MAX).await?;
        assert_eq!((reply.status, requests), (StatusCode::OK, expected), "{path}: {}", reply.body);
        assert_eq!(reply.body.matches(EMPTY_CELL).count(), empty, "{path}: {}", reply.body);
        assert!(
            !reply.body.contains("n/a (") && !reply.body.contains("n/a busy"),
            "{path}: {}",
            reply.body
        );
    }
    Ok(())
}


#[tokio::test]
async fn the_shipped_limit_admits_three_loads_of_the_dearest_page_and_a_sign_in() -> TestResult {
    let mut dearest = 0;
    for (path, _, _) in PAGES {
        dearest = dearest.max(load(path, usize::MAX).await?.1);
    }
    let limit = shipped_limit()?;
    assert!(
        LOADS * dearest + SIGN_IN_REQUESTS <= limit,
        "{LOADS} loads of {dearest} requests and a sign-in pass the shipped limit of {limit}"
    );
    Ok(())
}


#[tokio::test]
async fn a_page_refused_from_its_first_request_is_the_throttled_page() -> TestResult {
    for path in ["/hosts", "/workstations"] {
        let (reply, requests) = load(path, 1).await?;
        assert_eq!((reply.status, requests), (StatusCode::TOO_MANY_REQUESTS, HEARTBEATS_AND_LIST), "{path}");
        assert!(reply.body.contains(text(Language::English, "error_throttled")), "{path}: {}", reply.body);
    }
    let (reply, requests) = load("/network", 1).await?;
    assert_eq!((reply.status, requests), (StatusCode::OK, 1));
    assert!(reply.body.contains("could not be checked (busy)"), "{}", reply.body);
    Ok(())
}


#[tokio::test]
async fn a_page_refused_half_way_names_every_cell_it_could_not_read() -> TestResult {
    for (path, refused_from, cells, empty, busy) in [
        ("/hosts", HOSTS_REFUSED_FROM, HOST_CELLS, HOSTS_EMPTY_CELLS, "<td>n/a (busy)</td>"),
        ("/workstations", WORKSTATIONS_REFUSED_FROM, WORKSTATION_CELLS, 0, "<td>n/a (busy)</td>"),
        ("/network", NETWORK_REFUSED_FROM, NETWORK_CELLS, 0, "<td>n/a busy</td>"),
    ] {
        let (reply, requests) = load(path, refused_from).await?;
        assert_eq!((reply.status, requests), (StatusCode::OK, refused_from), "{path}");
        assert_eq!(reply.body.matches(busy).count(), REFUSED_AGENTS * cells, "{path}: {}", reply.body);
        assert_eq!(reply.body.matches(EMPTY_CELL).count(), empty, "{path}: {}", reply.body);
    }
    Ok(())
}
