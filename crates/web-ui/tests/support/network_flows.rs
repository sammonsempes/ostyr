use super::assert_hardened;
use super::host_flows::{answer, harness_over, login_handler, Behaviour};
use crate::harness::{fire, get, get_with, location_of, sign_in, without_tokens, Harness, Reply, WALL_NOW};
use crate::stub::{asset, asset_detail, attribute, event_fields, event_item, events_reply};
use crate::types::{TestError, TestResult};
use axum::extract::{Path, RawQuery, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{get as route_get, post};
use axum::Router;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex, PoisonError};
use tokio::time::Instant;
use url::form_urlencoded;
use web_ui::api::{
    network_address, network_events_path, network_seen, HOSTS_DEADLINE, NETWORK_ADDRESSES, NETWORK_KIND, NETWORK_MAX_ASSET_PAGES,
    NETWORK_MAX_DEVICES, NETWORK_SEEN_SECONDS,
};
use web_ui::model::{Language, NetworkSeen};
use web_ui::pages::network_seen_texts;


const NOW: u64 = WALL_NOW as u64;


const MILLIS: i64 = 1_000;


const FIVE_MINUTES: i64 = 300;


const ONE_HOUR: i64 = 3_600;


const TWO_HOURS: i64 = 7_200;


const EDGE: i64 = NETWORK_SEEN_SECONDS as i64;


pub const RECENT_TEXT: &str = "2023-11-14 22:08";


const OLD_TEXT: &str = "2023-11-14 20:13";


const EDGE_TEXT: &str = "2023-11-14 21:58";


const OVERSIZE_REPLY: usize = 5_242_880;


const FULL_PAGE: usize = 100;


const TWO: usize = 2;


const THREE: usize = 3;


const FOUR: usize = 4;


const NO_QUERY: &str = "";


const LAST_PAGE: &str = "p6";


const NO_HOSTS: &str = "No agent host among the assets read.";


pub struct NetRules {
    pub pages: fn(&str) -> Behaviour,
    pub detail: fn(&str) -> Behaviour,
    pub events: fn(&str) -> Behaviour,
}


pub struct NetDoubles {
    pub rules: NetRules,
    pub calls: Mutex<Vec<String>>,
}


pub struct NetRig {
    pub harness: Harness,
    pub doubles: Arc<NetDoubles>,
}


fn note(doubles: &NetDoubles, call: String) {
    doubles.calls.lock().unwrap_or_else(PoisonError::into_inner).push(call);
}


pub fn value_of(raw: &str, name: &str) -> String {
    form_urlencoded::parse(raw.as_bytes())
        .find(|(key, _)| key == name)
        .map_or_else(String::new, |(_, value)| value.into_owned())
}


async fn pages_handler(State(doubles): State<Arc<NetDoubles>>, RawQuery(raw): RawQuery) -> Response {
    let query = raw.unwrap_or_else(|| NO_QUERY.to_owned());
    note(&doubles, format!("assets?{query}"));
    answer((doubles.rules.pages)(&value_of(&query, "cursor"))).await
}


async fn detail_handler(State(doubles): State<Arc<NetDoubles>>, Path(id): Path<String>) -> Response {
    note(&doubles, format!("asset:{id}"));
    answer((doubles.rules.detail)(&id)).await
}


async fn events_handler(State(doubles): State<Arc<NetDoubles>>, RawQuery(raw): RawQuery) -> Response {
    let query = raw.unwrap_or_else(|| NO_QUERY.to_owned());
    note(&doubles, format!("events:{query}"));
    answer((doubles.rules.events)(&value_of(&query, "ip"))).await
}


async fn net_rig(rules: NetRules) -> Result<NetRig, TestError> {
    let doubles = Arc::new(NetDoubles {
        rules,
        calls: Mutex::new(Vec::new()),
    });
    let router = Router::new()
        .route("/auth/login", post(login_handler))
        .route("/assets", route_get(pages_handler))
        .route("/assets/{id}", route_get(detail_handler))
        .route("/events/search", route_get(events_handler))
        .with_state(doubles.clone());
    Ok(NetRig {
        harness: harness_over(router).await?,
        doubles,
    })
}


async fn plain_rig(pages: fn(&str) -> Behaviour) -> Result<NetRig, TestError> {
    net_rig(NetRules {
        pages,
        detail: detail_by_name,
        events: events_by_address,
    })
    .await
}


fn calls_of(rig: &NetRig) -> Vec<String> {
    rig.doubles.calls.lock().unwrap_or_else(PoisonError::into_inner).clone()
}


pub fn count_of(calls: &[String], prefix: &str) -> usize {
    calls.iter().filter(|call| call.starts_with(prefix)).count()
}


async fn network_reply(rig: &NetRig) -> Result<Reply, TestError> {
    let session = sign_in(&rig.harness).await?;
    fire(&rig.harness, get_with("/network", &session)).await
}


async fn network_body(rig: &NetRig) -> Result<String, TestError> {
    let reply = network_reply(rig).await?;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    Ok(without_tokens(&reply.body))
}


pub fn asset_page(items: Vec<Value>, next: Option<&str>) -> Behaviour {
    Behaviour::Raw(json!({"items": items, "next_cursor": next}).to_string())
}


pub fn device(name: &str) -> Value {
    asset(&format!("name:netdev:{name}"), NETWORK_KIND)
}


pub fn devices(names: &[&str]) -> Behaviour {
    asset_page(names.iter().map(|name| device(name)).collect(), None)
}


pub fn detail_of(id: &str, key_value: &str, addresses: &str) -> Behaviour {
    let mut detail = asset_detail(id, vec![attribute("other", "192.0.2.9"), attribute(NETWORK_ADDRESSES, addresses)], false);
    if let Some(fields) = detail.as_object_mut() {
        fields.insert(
            "keys".to_owned(),
            json!([{"key": "serial", "value": "netdev:wrong"}, {"key": "name", "value": key_value}]),
        );
    }
    Behaviour::Raw(detail.to_string())
}


fn addresses_by_name(name: &str) -> &'static str {
    match name {
        "old" => "192.0.2.2",
        "quiet" => "192.0.2.3",
        "zero" => "192.0.2.4",
        "absent" => "192.0.2.5",
        "edge" => "192.0.2.7",
        "past" => "192.0.2.8",
        "vsix" => "2001:db8::1",
        "mapped" => "::ffff:192.0.2.1",
        "old-new" => "192.0.2.2,192.0.2.1",
        "new-old" => "192.0.2.1,192.0.2.2",
        "nine" => "192.0.2.3,192.0.2.3,192.0.2.1,192.0.2.1,192.0.2.1,192.0.2.1,192.0.2.1,192.0.2.1,192.0.2.1",
        "markup" => "1.2.3.4\"><b>",
        "mixed" => "switch.lan,192.0.2.1",
        _ => "192.0.2.1",
    }
}


pub fn detail_by_name(id: &str) -> Behaviour {
    let key_value = id.strip_prefix("name:").unwrap_or(id);
    detail_of(id, key_value, addresses_by_name(key_value.strip_prefix("netdev:").unwrap_or("")))
}


fn event_at(device_ms: i64, ingested_ms: Option<i64>) -> Value {
    let mut item = event_item(device_ms, &event_fields());
    if let (Some(fields), Some(received)) = (item.as_object_mut(), ingested_ms) {
        fields.insert("ingested_ms".to_owned(), json!(received));
    }
    item
}


fn received(ages: &[i64], device_age: i64) -> Behaviour {
    let items = ages
        .iter()
        .map(|age| event_at((WALL_NOW - device_age) * MILLIS, Some((WALL_NOW - age) * MILLIS)))
        .collect();
    Behaviour::Raw(events_reply(items, None, false).to_string())
}


pub fn events_by_address(address: &str) -> Behaviour {
    match address {
        "192.0.2.1" | "2001:db8::1" => received(&[FIVE_MINUTES, TWO_HOURS], -ONE_HOUR),
        "192.0.2.2" => received(&[TWO_HOURS], 0),
        "192.0.2.4" => Behaviour::Raw(events_reply(vec![event_at(WALL_NOW * MILLIS, Some(0))], None, false).to_string()),
        "192.0.2.5" => Behaviour::Raw(events_reply(vec![event_at(WALL_NOW * MILLIS, None)], None, false).to_string()),
        "192.0.2.7" => received(&[EDGE], 0),
        "192.0.2.8" => received(&[EDGE + 1], 0),
        _ => Behaviour::Raw(events_reply(vec![], None, false).to_string()),
    }
}


pub fn cells(name: &str, addresses: &str, time: &str, state: &str) -> String {
    format!("<td>{name}</td><td>network_device</td><td>{addresses}</td><td>{time}</td><td>{state}</td>")
}


pub fn held(word: &str) -> String {
    let text = format!("n/a {word}");
    cells(&text, &text, &text, &text)
}


#[tokio::test]
async fn a_recent_device_is_seen_and_an_old_one_silent_by_receipt_time_only() -> TestResult {
    let rig = plain_rig(|_| devices(&["recent", "old"])).await?;
    let reply = network_reply(&rig).await?;
    assert_eq!(reply.status, StatusCode::OK);
    assert_hardened(&reply);
    let body = without_tokens(&reply.body);
    assert!(body.contains(&cells("recent", "192.0.2.1", RECENT_TEXT, "seen")), "{body}");
    assert!(
        body.contains(&cells("old", "192.0.2.2", OLD_TEXT, "no message for over 15 min")),
        "{body}"
    );
    assert!(body.contains("action=\"/assets/name%3Anetdev%3Arecent\""), "{body}");
    assert!(body.contains(NO_HOSTS) && body.contains("<th>Last syslog</th>"), "{body}");
    assert!(
        body.contains("only flows or traps shows no events") && body.contains("forged on the LAN"),
        "{body}"
    );
    assert!(!body.contains("Incomplete list") && !body.contains("class=\"notice\""), "{body}");
    assert!(!body.contains("srv-1") && !body.contains("auth.log"), "{body}");
    assert_eq!(
        calls_of(&rig),
        [
            "assets?limit=100",
            "asset:name:netdev:recent",
            "events:window=24h&ip=192.0.2.1",
            "asset:name:netdev:old",
            "events:window=24h&ip=192.0.2.2"
        ]
    );
    Ok(())
}


#[tokio::test]
async fn no_event_or_no_receipt_time_is_no_events() -> TestResult {
    let rig = plain_rig(|_| devices(&["quiet", "zero", "absent"])).await?;
    let body = network_body(&rig).await?;
    assert!(body.contains(&cells("quiet", "192.0.2.3", "n/a", "no events")), "{body}");
    assert!(body.contains(&cells("zero", "192.0.2.4", "n/a", "no events")), "{body}");
    assert!(body.contains(&cells("absent", "192.0.2.5", "n/a", "no events")), "{body}");
    Ok(())
}


#[tokio::test]
async fn the_seen_threshold_includes_its_exact_boundary() -> TestResult {
    let rig = plain_rig(|_| devices(&["edge", "past"])).await?;
    let body = network_body(&rig).await?;
    assert!(body.contains(&cells("edge", "192.0.2.7", EDGE_TEXT, "seen")), "{body}");
    assert!(
        body.contains(&cells("past", "192.0.2.8", EDGE_TEXT, "no message for over 15 min")),
        "{body}"
    );
    Ok(())
}


#[tokio::test]
async fn the_newest_receipt_of_two_addresses_wins_in_either_order() -> TestResult {
    let rig = plain_rig(|_| devices(&["old-new", "new-old"])).await?;
    let body = network_body(&rig).await?;
    assert!(body.contains(&cells("old-new", "192.0.2.2, 192.0.2.1", RECENT_TEXT, "seen")), "{body}");
    assert!(body.contains(&cells("new-old", "192.0.2.1, 192.0.2.2", RECENT_TEXT, "seen")), "{body}");
    Ok(())
}


#[tokio::test]
async fn an_asset_of_another_kind_is_not_listed_and_gets_no_read() -> TestResult {
    let rig = plain_rig(|_| asset_page(vec![asset("name:srv", "server"), device("recent"), asset("name:p1", "printer")], None)).await?;
    let body = network_body(&rig).await?;
    assert!(body.contains(&cells("recent", "192.0.2.1", RECENT_TEXT, "seen")), "{body}");
    assert!(!body.contains("name%3Asrv") && !body.contains("name%3Ap1"), "{body}");
    assert_eq!(count_of(&calls_of(&rig), "asset:"), 1, "{:?}", calls_of(&rig));
    let empty = plain_rig(|_| asset_page(vec![asset("name:srv", "server")], None)).await?;
    assert!(network_body(&empty).await?.contains("No network device among the assets read."));
    Ok(())
}


fn busy_on_old(id: &str) -> Behaviour {
    if id.ends_with(":old") {
        Behaviour::Status(StatusCode::TOO_MANY_REQUESTS)
    } else {
        detail_by_name(id)
    }
}


#[tokio::test]
async fn a_429_on_the_second_device_stops_every_later_read_and_says_so() -> TestResult {
    let rig = net_rig(NetRules {
        pages: |_| devices(&["recent", "old", "quiet"]),
        detail: busy_on_old,
        events: events_by_address,
    })
    .await?;
    let body = network_body(&rig).await?;
    assert!(body.contains(&cells("recent", "192.0.2.1", RECENT_TEXT, "seen")), "{body}");
    assert_eq!(body.matches(&held("busy")).count(), TWO, "{body}");
    assert!(body.contains("Incomplete list: 2 of 3 devices could not be checked (busy)."), "{body}");
    assert_eq!(calls_of(&rig).len(), FOUR, "{:?}", calls_of(&rig));
    Ok(())
}


#[tokio::test]
async fn a_429_on_an_events_read_keeps_the_addresses_and_stops_the_rest() -> TestResult {
    let rig = net_rig(NetRules {
        pages: |_| devices(&["old-new", "recent"]),
        detail: detail_by_name,
        events: |_| Behaviour::Status(StatusCode::TOO_MANY_REQUESTS),
    })
    .await?;
    let body = network_body(&rig).await?;
    assert!(body.contains(&cells("old-new", "192.0.2.2, 192.0.2.1", "n/a busy", "n/a busy")), "{body}");
    assert!(body.contains(&held("busy")), "{body}");
    assert!(body.contains("Incomplete list: 2 of 2 devices could not be checked (busy)."), "{body}");
    assert_eq!(calls_of(&rig).len(), THREE, "{:?}", calls_of(&rig));
    Ok(())
}


fn broken_on_old(id: &str) -> Behaviour {
    if id.ends_with(":old") {
        Behaviour::Raw("not json".to_owned())
    } else {
        detail_by_name(id)
    }
}


fn broken_events(address: &str) -> Behaviour {
    match address {
        "192.0.2.3" => Behaviour::Status(StatusCode::INTERNAL_SERVER_ERROR),
        "192.0.2.7" => Behaviour::Raw("x".repeat(OVERSIZE_REPLY)),
        "192.0.2.8" => Behaviour::Raw("{}".to_owned()),
        "192.0.2.4" => Behaviour::Raw(json!({"items": [{"category": []}]}).to_string()),
        _ => events_by_address(address),
    }
}


#[tokio::test]
async fn one_failed_read_is_a_word_in_its_row_only() -> TestResult {
    let rig = net_rig(NetRules {
        pages: |_| devices(&["old", "quiet", "edge", "past", "zero", "recent"]),
        detail: broken_on_old,
        events: broken_events,
    })
    .await?;
    let body = network_body(&rig).await?;
    assert!(body.contains(&held("too much data")), "{body}");
    assert!(
        body.contains(&cells("quiet", "192.0.2.3", "n/a unavailable", "n/a unavailable")),
        "{body}"
    );
    for (name, address) in [("edge", "192.0.2.7"), ("past", "192.0.2.8"), ("zero", "192.0.2.4")] {
        assert!(
            body.contains(&cells(name, address, "n/a too much data", "n/a too much data")),
            "{name}: {body}"
        );
    }
    assert!(body.contains(&cells("recent", "192.0.2.1", RECENT_TEXT, "seen")), "{body}");
    assert!(!body.contains("Incomplete list"), "{body}");
    Ok(())
}


fn failed_first_address(address: &str) -> Behaviour {
    match address {
        "192.0.2.2" => Behaviour::Status(StatusCode::INTERNAL_SERVER_ERROR),
        _ => events_by_address(address),
    }
}


#[tokio::test]
async fn a_failed_address_is_the_answer_of_its_device_and_the_next_address_is_not_read() -> TestResult {
    let rig = net_rig(NetRules {
        pages: |_| devices(&["old-new"]),
        detail: detail_by_name,
        events: failed_first_address,
    })
    .await?;
    let body = network_body(&rig).await?;
    assert!(
        body.contains(&cells("old-new", "192.0.2.2, 192.0.2.1", "n/a unavailable", "n/a unavailable")),
        "{body}"
    );
    assert_eq!(count_of(&calls_of(&rig), "events:"), 1);
    Ok(())
}


fn fifty_one(_cursor: &str) -> Behaviour {
    asset_page((0..=NETWORK_MAX_DEVICES).map(|index| device(&format!("sw{index}"))).collect(), None)
}


fn exactly_fifty(_cursor: &str) -> Behaviour {
    asset_page((0..NETWORK_MAX_DEVICES).map(|index| device(&format!("sw{index}"))).collect(), None)
}


#[tokio::test]
async fn fifty_one_devices_show_fifty_and_the_fixed_line() -> TestResult {
    let rig = plain_rig(fifty_one).await?;
    let body = network_body(&rig).await?;
    assert_eq!(body.matches("<td>network_device</td>").count(), NETWORK_MAX_DEVICES);
    assert!(body.contains("first 50 devices shown") && !body.contains("sw50"), "{body}");
    assert_eq!(calls_of(&rig).len(), NETWORK_MAX_DEVICES * TWO + 1);
    let whole = plain_rig(exactly_fifty).await?;
    let whole_body = network_body(&whole).await?;
    assert_eq!(whole_body.matches("<td>network_device</td>").count(), NETWORK_MAX_DEVICES);
    assert!(!whole_body.contains("devices shown"), "{whole_body}");
    Ok(())
}


fn next_page_of(cursor: &str) -> Option<&'static str> {
    match cursor {
        "" => Some("p2"),
        "p2" => Some("p3"),
        "p3" => Some("p4"),
        "p4" => Some("p5"),
        "p5" => Some(LAST_PAGE),
        _ => None,
    }
}


fn six_pages(cursor: &str) -> Behaviour {
    let place = if cursor.is_empty() { "p1" } else { cursor };
    let servers = (1..FULL_PAGE).map(|index| asset(&format!("name:agent:{place}-{index}"), "server"));
    asset_page(servers.chain([device(place)]).collect(), next_page_of(cursor))
}


fn five_pages(cursor: &str) -> Behaviour {
    asset_page(vec![], next_page_of(cursor).filter(|next| *next != LAST_PAGE))
}


#[tokio::test]
async fn a_sixth_asset_page_is_never_read_and_the_page_says_so() -> TestResult {
    let rig = plain_rig(six_pages).await?;
    let body = network_body(&rig).await?;
    let calls = calls_of(&rig);
    assert_eq!(count_of(&calls, "assets?"), NETWORK_MAX_ASSET_PAGES as usize, "{calls:?}");
    assert_eq!(calls.get(1).map(String::as_str), Some("assets?cursor=p2&limit=100"));
    assert!(body.contains("only the first 500 assets were searched"), "{body}");
    assert_eq!(body.matches("<td>network_device</td>").count(), NETWORK_MAX_ASSET_PAGES as usize);
    assert!(!body.contains("incomplete"), "{body}");
    let whole = plain_rig(five_pages).await?;
    assert!(!network_body(&whole).await?.contains("assets were searched"));
    assert_eq!(count_of(&calls_of(&whole), "assets?"), NETWORK_MAX_ASSET_PAGES as usize);
    Ok(())
}


fn busy_second_page(cursor: &str) -> Behaviour {
    if cursor.is_empty() {
        asset_page(vec![device("recent")], Some("p2"))
    } else {
        Behaviour::Status(StatusCode::TOO_MANY_REQUESTS)
    }
}


fn broken_second_page(cursor: &str) -> Behaviour {
    if cursor.is_empty() {
        asset_page(vec![device("recent")], Some("p2"))
    } else {
        asset_page(vec![], Some("a b"))
    }
}


#[tokio::test]
async fn a_listing_stopped_on_its_second_page_shows_the_first_and_says_so() -> TestResult {
    let rig = plain_rig(busy_second_page).await?;
    let body = network_body(&rig).await?;
    assert!(body.contains("device list incomplete: busy"), "{body}");
    assert!(body.contains("Incomplete list: 1 of 1 devices could not be checked (busy)."), "{body}");
    assert!(body.contains("name:netdev:recent") && body.contains(&held("busy")), "{body}");
    assert_eq!(calls_of(&rig).len(), TWO);
    let broken = plain_rig(broken_second_page).await?;
    let broken_body = network_body(&broken).await?;
    assert!(broken_body.contains("device list incomplete: too much data"), "{broken_body}");
    assert!(broken_body.contains(&cells("recent", "192.0.2.1", RECENT_TEXT, "seen")), "{broken_body}");
    assert!(
        !broken_body.contains("Incomplete list") && !broken_body.contains("were searched"),
        "{broken_body}"
    );
    Ok(())
}


#[tokio::test]
async fn a_403_on_the_first_asset_page_is_a_named_stop_and_not_the_permission_page() -> TestResult {
    let rig = plain_rig(|_| Behaviour::Status(StatusCode::FORBIDDEN)).await?;
    let body = network_body(&rig).await?;
    assert!(body.contains("device list incomplete: access denied"), "{body}");
    assert!(
        body.contains("Incomplete list: 0 of 0 devices could not be checked (access denied)."),
        "{body}"
    );
    assert!(
        body.contains("Incomplete list: 0 of 0 machines could not be checked (access denied)."),
        "{body}"
    );
    assert_eq!(calls_of(&rig), ["assets?limit=100"]);
    Ok(())
}


#[tokio::test]
async fn an_address_that_is_not_an_ip_is_n_a_and_never_read() -> TestResult {
    let rig = plain_rig(|_| devices(&["markup", "mixed"])).await?;
    let body = network_body(&rig).await?;
    assert!(body.contains(&cells("markup", "n/a", "n/a", "n/a")), "{body}");
    assert!(body.contains(&cells("mixed", "n/a, 192.0.2.1", RECENT_TEXT, "seen")), "{body}");
    assert!(!body.contains("1.2.3.4") && !body.contains("switch.lan"), "{body}");
    assert_eq!(count_of(&calls_of(&rig), "events:"), 1, "{:?}", calls_of(&rig));
    Ok(())
}


#[tokio::test]
async fn mapped_ipv6_and_many_addresses_are_read_in_canonical_form_at_most_twice() -> TestResult {
    let rig = plain_rig(|_| devices(&["mapped", "vsix", "nine"])).await?;
    let body = network_body(&rig).await?;
    assert!(body.contains(&cells("mapped", "192.0.2.1", RECENT_TEXT, "seen")), "{body}");
    assert!(body.contains(&cells("vsix", "2001:db8::1", RECENT_TEXT, "seen")), "{body}");
    assert!(
        body.contains(&cells("nine", "192.0.2.3, 192.0.2.3 (first 2 of 9)", "n/a", "no events")),
        "{body}"
    );
    let events: Vec<String> = calls_of(&rig).into_iter().filter(|call| call.starts_with("events:")).collect();
    assert_eq!(
        events,
        [
            "events:window=24h&ip=192.0.2.1",
            "events:window=24h&ip=2001%3Adb8%3A%3A1",
            "events:window=24h&ip=192.0.2.3",
            "events:window=24h&ip=192.0.2.3"
        ]
    );
    Ok(())
}


fn hostile_name(id: &str) -> Behaviour {
    let key_value = if id.ends_with("plain") {
        "printer-7"
    } else {
        "netdev:<script>alert(1)</script>\u{202e}x"
    };
    detail_of(id, key_value, "192.0.2.1")
}


#[tokio::test]
async fn a_hostile_name_is_escaped_a_foreign_name_is_the_id_and_a_hostile_id_is_never_read() -> TestResult {
    let rig = net_rig(NetRules {
        pages: |_| devices(&["evil", "plain", "<script>", "a\u{202e}b"]),
        detail: hostile_name,
        events: events_by_address,
    })
    .await?;
    let body = network_body(&rig).await?;
    assert!(!body.contains("<script>") && !body.contains('\u{202e}'), "{body}");
    assert!(body.contains("<td>&lt;script&gt;alert(1)&lt;/script&gt;\u{fffd}x</td>"), "{body}");
    assert!(body.contains(&cells("name:netdev:plain", "192.0.2.1", RECENT_TEXT, "seen")), "{body}");
    assert!(body.contains("name:netdev:&lt;script&gt;"), "{body}");
    assert_eq!(body.matches("Unreadable asset.").count(), 1, "{body}");
    assert_eq!(count_of(&calls_of(&rig), "asset:"), THREE, "{:?}", calls_of(&rig));
    Ok(())
}


fn held_on_old(id: &str) -> Behaviour {
    if id.ends_with(":old") {
        Behaviour::Hold
    } else {
        detail_by_name(id)
    }
}


#[tokio::test(start_paused = true)]
async fn the_deadline_answers_with_the_devices_read_so_far() -> TestResult {
    let rig = net_rig(NetRules {
        pages: |_| devices(&["recent", "old", "quiet"]),
        detail: held_on_old,
        events: events_by_address,
    })
    .await?;
    let session = sign_in(&rig.harness).await?;
    let started = Instant::now();
    let reply = fire(&rig.harness, get_with("/network", &session)).await?;
    assert_eq!(started.elapsed(), HOSTS_DEADLINE);
    assert_eq!(reply.status, StatusCode::OK);
    let body = reply.body;
    assert!(body.contains(&cells("recent", "192.0.2.1", RECENT_TEXT, "seen")), "{body}");
    assert_eq!(body.matches(&held("too slow")).count(), TWO, "{body}");
    assert!(
        body.contains("Incomplete list: 2 of 3 devices could not be checked (too slow)."),
        "{body}"
    );
    assert_eq!(calls_of(&rig).len(), FOUR, "{:?}", calls_of(&rig));
    Ok(())
}


#[tokio::test]
async fn no_session_or_a_401_on_any_read_is_the_login_page() -> TestResult {
    let refused = |_: &str| Behaviour::Status(StatusCode::UNAUTHORIZED);
    let rig = plain_rig(|_| devices(&["recent"])).await?;
    let anonymous = fire(&rig.harness, get("/network")).await?;
    assert_eq!(location_of(&anonymous).as_deref(), Some("/login"));
    assert!(calls_of(&rig).is_empty());
    let one: fn(&str) -> Behaviour = |_| devices(&["recent"]);
    let stages = [
        NetRules {
            pages: refused,
            detail: detail_by_name,
            events: events_by_address,
        },
        NetRules {
            pages: one,
            detail: refused,
            events: events_by_address,
        },
        NetRules {
            pages: one,
            detail: detail_by_name,
            events: refused,
        },
    ];
    for rules in stages {
        let ended = net_rig(rules).await?;
        let reply = network_reply(&ended).await?;
        assert_eq!(location_of(&reply).as_deref(), Some("/login"));
    }
    Ok(())
}


#[tokio::test]
async fn the_nav_links_the_page_and_the_french_page_has_its_words() -> TestResult {
    let rig = plain_rig(|_| devices(&["recent", "old", "quiet"])).await?;
    let session = sign_in(&rig.harness).await?;
    let mut request = get_with("/network", &session);
    request.language = Some("fr".to_owned());
    let body = fire(&rig.harness, request).await?.body;
    assert_eq!(body.matches("action=\"/network\"").count(), 1, "{body}");
    for expected in [
        "Équipements réseau",
        "<td>vu</td>",
        "<td>aucun message depuis plus de 15 min</td>",
        "<td>aucun événement</td>",
        "n/d",
    ] {
        assert!(body.contains(expected), "{expected}: {body}");
    }
    let hosts = fire(&rig.harness, get_with("/hosts", &session)).await?;
    assert!(hosts.body.contains("action=\"/network\""), "{}", hosts.body);
    Ok(())
}


#[test]
fn the_pure_rules_decide_the_state_and_the_address() -> TestResult {
    assert_eq!(network_seen(None, NOW), NetworkSeen::NoEvents);
    assert_eq!(network_seen(Some(NOW + 1), NOW), NetworkSeen::Seen(NOW + 1));
    assert_eq!(
        network_seen(Some(NOW - NETWORK_SEEN_SECONDS - 1), NOW),
        NetworkSeen::Silent(NOW - NETWORK_SEEN_SECONDS - 1)
    );
    assert_eq!(network_address("2001:DB8:0::1").as_deref(), Some("2001:db8::1"));
    assert!(["", " 192.0.2.1", "192.0.2.1:514", "fe80::1%eth0", "192.0.2.0/24"]
        .iter()
        .all(|text| network_address(text).is_none()));
    assert_eq!(network_events_path("::1"), "events/search?window=24h&ip=%3A%3A1");
    assert_eq!(
        network_seen_texts(Language::English, &NetworkSeen::Seen(u64::MAX)),
        ("n/a".to_owned(), "seen".to_owned())
    );
    Ok(())
}
