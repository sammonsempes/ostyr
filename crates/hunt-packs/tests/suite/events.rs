use crate::common::types::TestResult;
use crate::held::{hold_read, left_after_the_check, CHECK_AND_READ};
use crate::intel_world::ANCHOR;
use crate::sample::params::{param, sent_params};
use crate::schema::events_ddl;
use crate::stub::{accept_guarded, read_request, reply, serve, serve_check, CLEAN_NAMES};
use crate::untouched::untouched;
use hunt_packs::events::{
    canonical, check_lengths, dataset_of, failure_of, fetch_events, first_cursor, in_order, ip_of, load_events_settings, next_page, parse_body,
    parse_cursor, parse_query, parse_search, read_body, read_events, read_pins, render_cursor, statement, text_of, validate_events_settings, Cursor,
    EventView, EventsError, EventsRequest, EventsSettingsError, Filter, LimitKind, Machine, ACTION_CUT, CATEGORY_CUT, CODE_ROWS, DATASET_CUT,
    DESTINATION_IP_CUT, EVENTS_DATABASE, FETCH_ROWS, HOST_CUT, IN_ORDER_PINS, IP_SKEW_MS, KIND_CUT, LAZY_PINS, LIMITS, MAX_BODY_BYTES,
    MAX_CATEGORIES, MAX_LINE_BYTES, MAX_TIE_SKIP, MESSAGE_CUT, MIN_TIMEOUT_MS, OUTCOME_CUT, PAGE_ROWS, PROCESS_CUT, SELECT_LIST, SOURCE_IP_CUT,
    USER_CUT, WAIT_FOR_END,
};
use hunt_packs::run::RunError;
use metric_alerts::fetch::agent_for;
use metric_alerts::fetch::FetchSettings;
use serde_json::{json, Value};
use siem_ingest::error::InsertClass;
use siem_ingest::reader_profile::pin_clause;
use socket2::{Domain, Socket, Type};
use std::cell::Cell;
use std::io::{self, Cursor as IoCursor, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::thread::{spawn, JoinHandle};
use std::time::Duration;


const TENANT: &str = "acme";


#[cfg(unix)]
const OWNER_ONLY: u32 = 0o600;


const LONG_TIMEOUT_MS: u64 = 12_000;


fn on_host(name: &str) -> Filter {
    Filter {
        machine: Some(Machine::Host(name.to_owned())),
        ..Filter::default()
    }
}


fn on_address(address: &str) -> Filter {
    Filter {
        machine: Some(Machine::Ip(address.to_owned())),
        ..Filter::default()
    }
}


fn settings(port: u16) -> FetchSettings {
    FetchSettings {
        url: format!("http://127.0.0.1:{port}"),
        user: "ostyr".to_string(),
        password_file: "unused".into(),
        ca_file: None,
        timeout_ms: LONG_TIMEOUT_MS,
        database: Some(EVENTS_DATABASE.to_string()),
    }
}


const FROM: i64 = 1_000;


const BEFORE: i64 = 5_000_000;


const LONG: Duration = Duration::from_secs(60);


const OK: &str = "200 OK";


const FAILED: &str = "500 Internal Server Error";


const MARKER: &str = "SERVER-MARKER-91c4";


const MAX_PAGES: usize = 40;


const TIES: usize = 120;


const TIE_TIME: i64 = 5_000;


const PORT_MAX: u32 = 65_535;


const SEED_STEP: u64 = 6_364_136_223_846_793_005;


const SEED_ADD: u64 = 1_442_695_040_888_963_407;


const SPREAD: u64 = 40;


const MIXED_EVENTS: usize = 700;


const SMALL_CAP: u32 = 60;


const OFFSET_SEVEN: u32 = 7;


const OVER_LIMIT: usize = 16_385;


const HOSTILE_HOST: usize = 129;


const HOSTILE_ENTRY: usize = 65;


const OVER_URL: usize = 70_000;


const TWO: usize = 2;


const THREE: usize = 3;


const FIVE: usize = 5;


const PORT_HTTPS: u16 = 443;


const SKIP_CARRIED: u32 = 30;


const SKIP_SHOWN: u32 = 20;


const SKIP_SUM: u32 = 80;


const TIES_FIRST: usize = 50;


const TIES_LAST: usize = 20;


const WINDOW_SPAN: i64 = 100;


const TOO_MANY_LINES: i64 = 52;


const ALIASES: usize = 26;


const SEED_START: u64 = 7;


const SEED_SHIFT: u32 = 33;


const OMITTED_TEXT: u64 = 9_872;


const EXECUTION_SECONDS: u64 = 10;


const ROWS_TO_READ: u64 = 10_000_000;


const BYTES_TO_READ: u64 = 2_000_000_000;


const LAST_MS: i64 = 9_999_999_999_999;


const MAX_CLOCK_PLUS: i64 = 10_000_000_000_000;


const CLOCK_MS: i64 = 10_000_000_000;


const WINDOW_HOUR_MS: i64 = 3_600_000;


const CODE_HEADERS: [(&str, LimitKind); 4] = [
    ("X-ClickHouse-Exception-Code: 160\r\n", LimitKind::Time),
    ("X-ClickHouse-Exception-Code: 158\r\n", LimitKind::Rows),
    ("X-ClickHouse-Exception-Code: 307\r\n", LimitKind::Bytes),
    ("X-ClickHouse-Exception-Code: 159\r\n", LimitKind::Time),
];


const WINDOW_TABLE: [(&str, i64); 4] = [("15m", 900_000), ("1h", 3_600_000), ("6h", 21_600_000), ("24h", 86_400_000)];


const CUT_TABLE: [(&str, usize); 10] = [
    ("host.name", 128),
    ("event.kind", 64),
    ("event.action", 128),
    ("event.outcome", 64),
    ("event.dataset", 128),
    ("user.name", 128),
    ("source.ip", 64),
    ("destination.ip", 64),
    ("process.name", 128),
    ("message", MESSAGE_CUT),
];


const LIMIT_TABLE: [(&str, u64); 3] = [
    ("max_execution_time", EXECUTION_SECONDS),
    ("max_rows_to_read", ROWS_TO_READ),
    ("max_bytes_to_read", BYTES_TO_READ),
];


const HOST_MAX: usize = 128;


const CATEGORY_MAX: usize = 8;


const NINE: usize = 9;


const SKIP_LIMIT: u32 = 1_000;


const TWELVE: u64 = 12;


const INVALID_UTF8: [u8; 2] = [0xff, 0xfe];


const PADDED: usize = 600;


fn row(time_ms: i64, host: &str) -> Value {
    json!({
        "out_time": time_ms.to_string(),
        "out_host": host,
        "out_host_omitted": "0",
        "out_kind": "event",
        "out_kind_omitted": "0",
        "out_category": ["process", "network"],
        "out_category_omitted": "0",
        "out_category_cut": "0",
        "out_action": "start",
        "out_action_omitted": "0",
        "out_outcome": "success",
        "out_outcome_omitted": "0",
        "out_dataset": "linux.exec",
        "out_dataset_omitted": "0",
        "out_user": "root",
        "out_user_omitted": "0",
        "out_source_ip": "10.0.0.1",
        "out_source_ip_omitted": "0",
        "out_destination_ip": "10.0.0.2",
        "out_destination_ip_omitted": "0",
        "out_destination_port": "443",
        "out_process": "curl",
        "out_process_omitted": "0",
        "out_ingested": "0",
        "out_message": "Accepted publickey for root",
        "out_message_omitted": "0"
    })
}


fn body_of(rows: &[Value]) -> Vec<u8> {
    rows.iter().map(|value| format!("{value}\n")).collect::<String>().into_bytes()
}


fn with_field(name: &str, value: Value) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut base = row(FROM + 1, "h1");
    base.as_object_mut().ok_or("not an object")?.insert(name.to_owned(), value);
    Ok(body_of(&[base]))
}


fn cursor() -> Cursor {
    Cursor {
        from_ms: FROM,
        before_ms: BEFORE,
        skip: 0,
    }
}


fn request(host: Option<&str>, skip: u32) -> EventsRequest {
    EventsRequest {
        cursor: Cursor { skip, ..cursor() },
        filter: host.map_or_else(Filter::default, on_host),
    }
}


fn bound() -> Result<(TcpListener, u16), io::Error> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let port = listener.local_addr()?.port();
    Ok((listener, port))
}


fn read_at(port: u16, asked: &EventsRequest, tenant: &str, budget: Duration) -> Result<Vec<EventView>, EventsError> {
    let agent = agent_for(&settings(port)).map_err(|_source| EventsError::Setup)?;
    read_events(&agent, &settings(port), "pw", tenant, asked, &|| budget)
}


fn finished(handle: JoinHandle<io::Result<String>>) -> Result<String, Box<dyn std::error::Error>> {
    Ok(handle.join().map_err(|_panic| "the stand-in panicked")??)
}


fn served(status: &'static str, extra: &'static str, body: Vec<u8>) -> Result<(u16, JoinHandle<io::Result<String>>), io::Error> {
    let (listener, port) = bound()?;
    Ok((port, reply(listener, status, extra, body)))
}


fn read_served(status: &'static str, extra: &'static str, body: Vec<u8>) -> Result<Result<Vec<EventView>, EventsError>, Box<dyn std::error::Error>> {
    let (port, handle) = served(status, extra, body)?;
    let outcome = read_at(port, &request(None, 0), TENANT, LONG);
    finished(handle)?;
    Ok(outcome)
}


fn rendered(text: &str) -> Result<String, EventsError> {
    parse_cursor(text).map(|found| render_cursor(&found))
}


#[test]
fn cursors_are_canonical_bounded_and_round_trip() -> TestResult {
    for text in ["0.0.0", "1.2.3", "1700000000000.1700000086400.1000", "9999999999999.9999999999999.0"] {
        assert_eq!(rendered(text), Ok(text.to_owned()));
    }
    for text in [
        "01.2.3",
        "-1.2.3",
        "12345678901234.12345678901234.0",
        "\u{661}.2.3",
        "+1.2.3",
        "1 .2.3",
        " 1.2.3",
        "2.1.0",
        "0.86400001.0",
        "0.1.1001",
        "1.2.00",
        "1.2",
        "1.2.3.4",
        "",
        "1..3",
        "1234567890123.1234567890123.10000",
        "1.2.3\n",
        "a.b.c",
    ] {
        assert_eq!(parse_cursor(text), Err(EventsError::BadRequest), "{text:?}");
    }
    assert_eq!(MAX_TIE_SKIP, SKIP_LIMIT);
    assert_eq!(canonical("0", 1), Some(0));
    assert_eq!(canonical("00", TWO), None);
    assert_eq!(canonical("", TWO), None);
    assert_eq!(canonical("123", TWO), None);
    assert_eq!(canonical("12", TWO), Some(TWELVE));
    Ok(())
}


#[test]
fn the_query_names_window_host_and_cursor_only() -> TestResult {
    let parsed = parse_query(None)?;
    assert_eq!(
        (parsed.window_ms, parsed.filter, parsed.cursor),
        (WINDOW_HOUR_MS, Filter::default(), None)
    );
    assert_eq!(parse_query(Some(""))?, parse_query(None)?);
    for (name, milliseconds) in WINDOW_TABLE {
        assert_eq!(parse_query(Some(&format!("window={name}")))?.window_ms, milliseconds);
    }
    let full = parse_query(Some("window=6h&host=web-01.example_x&cursor=1.2.3"))?;
    assert_eq!(full.filter, on_host("web-01.example_x"));
    assert_eq!(full.cursor.map(|found| found.skip), Some(THREE as u32));
    assert!(parse_query(Some(&format!("host={}", "a".repeat(HOST_MAX)))).is_ok());
    let too_long = format!("host={}", "a".repeat(HOST_MAX + 1));
    let padded = format!("host={}", "a".repeat(PADDED));
    let refused = [
        "tenant=b",
        "limit=999",
        "host=a&host=b",
        "window=1h&window=6h",
        "window=2h",
        "window=",
        "window=1H",
        "host=",
        "host=-x",
        "host=.x",
        "host=a%20b",
        "host=a+b",
        "host=a/b",
        "host=\u{e9}",
        "host=a&window=1h&cursor=1.2.3&tenant=b",
        "window",
        "&",
        "window=1h&",
        "cursor=1.2.3.4",
        "Window=1h",
        "text=abc",
        "dataset=linux.exec",
        padded.as_str(),
        too_long.as_str(),
    ];
    for query in refused {
        assert_eq!(parse_query(Some(query)), Err(EventsError::BadRequest), "{query}");
    }
    Ok(())
}


#[test]
fn the_first_cursor_comes_from_the_injected_clock() -> TestResult {
    let first = first_cursor(WINDOW_HOUR_MS, CLOCK_MS)?;
    assert_eq!((first.from_ms, first.before_ms, first.skip), (CLOCK_MS - WINDOW_HOUR_MS, CLOCK_MS, 0));
    assert_eq!(first_cursor(WINDOW_HOUR_MS, FROM)?.from_ms, 0);
    assert_eq!(first_cursor(1, LAST_MS)?.before_ms, LAST_MS);
    assert_eq!(first_cursor(1, 0)?.before_ms, 0);
    assert_eq!(first_cursor(1, -1), Err(EventsError::Clock));
    assert_eq!(first_cursor(1, MAX_CLOCK_PLUS), Err(EventsError::Clock));
    Ok(())
}


fn page_of(all: &[(i64, usize)], at: &Cursor) -> Vec<(i64, usize)> {
    all.iter()
        .filter(|(time, _)| (at.from_ms..=at.before_ms).contains(time))
        .skip(at.skip as usize)
        .take(FETCH_ROWS as usize)
        .copied()
        .collect()
}


fn walk(all: &[(i64, usize)], first: Cursor, cap: u32) -> (Vec<Vec<(i64, usize)>>, bool) {
    let mut pages: Vec<Vec<(i64, usize)>> = Vec::new();
    let mut overflow = false;
    let mut at = Some(first);
    while let Some(current) = at.filter(|_| pages.len() < MAX_PAGES) {
        let rows = page_of(all, &current);
        let shown: Vec<(i64, usize)> = rows.iter().take(PAGE_ROWS).copied().collect();
        let times: Vec<i64> = shown.iter().map(|(time, _)| *time).collect();
        let paging = next_page(&current, &times, rows.len() > PAGE_ROWS, cap);
        overflow = overflow || paging.tie_overflow;
        pages.push(shown);
        at = paging.next;
    }
    (pages, overflow)
}


fn sorted(mut events: Vec<(i64, usize)>) -> Vec<(i64, usize)> {
    events.sort_by(|left, right| right.0.cmp(&left.0).then(left.1.cmp(&right.1)));
    events
}


fn lengths(pages: &[Vec<(i64, usize)>]) -> Vec<usize> {
    pages.iter().map(Vec::len).collect()
}


#[test]
fn a_hundred_and_twenty_events_in_one_millisecond_page_without_loss() -> TestResult {
    let all = sorted((0..TIES).map(|id| (TIE_TIME, id)).collect());
    let first = Cursor {
        from_ms: FROM,
        before_ms: TIE_TIME,
        skip: 0,
    };
    let (pages, overflow) = walk(&all, first, TIES as u32);
    assert_eq!(lengths(&pages), [TIES_FIRST, TIES_FIRST, TIES_LAST]);
    assert!(!overflow);
    let mut seen: Vec<usize> = pages.iter().flatten().map(|(_, id)| *id).collect();
    seen.sort_unstable();
    assert_eq!(seen, (0..TIES).collect::<Vec<_>>());
    Ok(())
}


#[test]
fn mixed_milliseconds_page_without_loss_or_duplicates() -> TestResult {
    let mut state = SEED_START;
    let events = sorted(
        (0..MIXED_EVENTS)
            .map(|id| {
                state = state.wrapping_mul(SEED_STEP).wrapping_add(SEED_ADD);
                (FROM + i64::try_from((state >> SEED_SHIFT) % SPREAD).unwrap_or(0), id)
            })
            .collect(),
    );
    let first = Cursor {
        from_ms: FROM,
        before_ms: FROM + SPREAD as i64,
        skip: 0,
    };
    let (pages, overflow) = walk(&events, first, SKIP_LIMIT);
    assert!(!overflow);
    let flat: Vec<(i64, usize)> = pages.into_iter().flatten().collect();
    assert_eq!(flat, events);
    Ok(())
}


#[test]
fn past_the_tie_cap_the_rest_of_the_millisecond_is_named_and_the_walk_goes_below() -> TestResult {
    let older: Vec<(i64, usize)> = (0..FIVE).map(|id| (TIE_TIME - THREE as i64, TIES + id)).collect();
    let all = sorted((0..TIES).map(|id| (TIE_TIME, id)).chain(older.clone()).collect());
    let first = Cursor {
        from_ms: FROM,
        before_ms: TIE_TIME,
        skip: 0,
    };
    let (pages, overflow) = walk(&all, first, SMALL_CAP);
    assert!(overflow);
    assert_eq!(lengths(&pages), [TIES_FIRST, TIES_FIRST, FIVE]);
    assert_eq!(pages.last().ok_or("no page")?, &older);
    let times: Vec<i64> = vec![TIE_TIME; PAGE_ROWS];
    let carried = Cursor {
        skip: SMALL_CAP - 1,
        ..first
    };
    let paging = next_page(&carried, &times, true, SMALL_CAP);
    assert!(paging.tie_overflow);
    let below = Cursor {
        from_ms: FROM,
        before_ms: TIE_TIME - 1,
        skip: 0,
    };
    assert_eq!(paging.next, Some(below));
    let bottom = Cursor {
        from_ms: TIE_TIME,
        before_ms: TIE_TIME,
        skip: SMALL_CAP,
    };
    let none = next_page(&bottom, &times, true, SMALL_CAP);
    assert!(none.tie_overflow);
    assert_eq!(none.next, None);
    let zero = Cursor {
        from_ms: 0,
        before_ms: 0,
        skip: MAX_TIE_SKIP,
    };
    let at_zero = next_page(&zero, &[0; PAGE_ROWS], true, MAX_TIE_SKIP);
    assert_eq!((at_zero.next, at_zero.tie_overflow), (None, true));
    Ok(())
}


#[test]
fn the_carried_skip_counts_only_at_the_cursors_own_millisecond() -> TestResult {
    let at = Cursor {
        from_ms: FROM,
        before_ms: TIE_TIME,
        skip: SKIP_CARRIED,
    };
    let mut times = vec![TIE_TIME; SKIP_SHOWN as usize];
    times.extend(vec![TIE_TIME - 1; SKIP_CARRIED as usize]);
    let lower = next_page(&at, &times, true, MAX_TIE_SKIP);
    assert_eq!(lower.next.map(|next| (next.before_ms, next.skip)), Some((TIE_TIME - 1, SKIP_CARRIED)));
    let same = next_page(&at, &[TIE_TIME; PAGE_ROWS], true, MAX_TIE_SKIP);
    assert_eq!(same.next.map(|next| (next.before_ms, next.skip)), Some((TIE_TIME, SKIP_SUM)));
    let finished = next_page(&at, &times, false, MAX_TIE_SKIP);
    assert_eq!((finished.next, finished.tie_overflow), (None, false));
    let empty = next_page(&at, &[], true, MAX_TIE_SKIP);
    assert_eq!(empty.next, None);
    Ok(())
}


const SELECT_START: &str = "SELECT\ntoString(toUnixTimestamp64Milli(`@timestamp`)) AS out_time,";


#[test]
fn the_statement_is_one_template_with_typed_parameters_and_the_pins() -> TestResult {
    let plain = statement(&Filter::default(), 0);
    let hosted = statement(&on_host(""), OFFSET_SEVEN);
    for (text, filter) in [(&plain, Filter::default()), (&hosted, on_host(""))] {
        let pins = pin_clause(&read_pins(&filter), FETCH_ROWS);
        assert!(text.contains("WHERE tenant = {tenant:String}"));
        assert!(text.contains("`@timestamp` >= fromUnixTimestamp64Milli({from_ms:Int64}, 'UTC')"));
        assert!(text.contains("`@timestamp` <= fromUnixTimestamp64Milli({before_ms:Int64}, 'UTC')"));
        assert!(text.contains("FROM events\n"));
        assert!(text.ends_with(&format!("{pins} FORMAT JSONEachRow")));
        assert!(text.contains("LIMIT 51 OFFSET"));
        assert_eq!(text.matches(MESSAGE_SELECT).count(), 1);
        assert!(!text.replacen(MESSAGE_SELECT, "", 1).contains("message"));
        assert!(!text.contains("command_line") && !text.contains("file.path") && !text.contains("process.args"));
    }
    for text in [&plain, &hosted, &statement(&on_address(IP_V4), 0)] {
        assert!(text.starts_with(SELECT_START), "{text}");
    }
    assert!(plain.contains("OFFSET 0 SETTINGS "));
    assert!(hosted.contains("OFFSET 7 SETTINGS "));
    assert!(hosted.contains("\nFROM events\nPREWHERE `host.name` = {host:String}\nWHERE tenant"));
    assert!(!plain.contains("host:String") && !plain.contains("PREWHERE"));
    for (name, value) in LIMIT_TABLE {
        assert!(plain.contains(&format!("{name} = {value}")));
    }
    assert_eq!(LIMITS.len(), THREE);
    let (select, order) = plain.split_once("\nORDER BY ").ok_or("no order")?;
    let aliases: Vec<&str> = select
        .split(" AS out_")
        .skip(1)
        .filter_map(|rest| rest.split([',', '\n']).next())
        .collect();
    assert_eq!(aliases.len(), ALIASES);
    let (ordering, _) = order.split_once("\nLIMIT").ok_or("no limit")?;
    assert!(ordering.starts_with("`@timestamp` DESC, "));
    let ordered: Vec<&str> = ordering.split(", ").skip(1).collect();
    let (text, sorting): (Vec<&str>, Vec<&str>) = aliases.into_iter().partition(|alias| alias.starts_with("message"));
    assert_eq!(text, ["message", "message_omitted"]);
    assert_eq!(ordered.len(), sorting.len() + TIE_KEYS.len());
    assert!(ordered.ends_with(&TIE_KEYS), "{ordered:?}");
    for alias in sorting {
        assert!(ordered.contains(&format!("out_{alias}").as_str()), "{alias}");
    }
    for (column, cut) in CUT_TABLE {
        assert!(plain.contains(&format!("toValidUTF8(substring(`{column}`, 1, {cut}))")), "{column}");
        assert!(
            plain.contains(&format!("toString(greatest(length(`{column}`), {cut}) - {cut})")),
            "{column}"
        );
    }
    assert!(plain.contains("arraySlice(`event.category`, 1, 8)"));
    assert!(plain.contains("arrayCount(entry -> length(entry) > 64"));
    Ok(())
}


#[test]
fn a_read_sends_the_tenant_window_host_skip_and_pins() -> TestResult {
    let (port, handle) = served(OK, "", body_of(&[row(BEFORE, "web-01"), row(FROM + 1, "web-01")]))?;
    let rows = read_at(port, &request(Some("web-01"), OFFSET_SEVEN), TENANT, LONG)?;
    let seen = finished(handle)?;
    assert_eq!(param(&seen, "param_tenant")?, TENANT);
    assert_eq!(param(&seen, "param_from_ms")?, FROM.to_string());
    assert_eq!(param(&seen, "param_before_ms")?, BEFORE.to_string());
    assert_eq!(param(&seen, "param_host")?, "web-01");
    assert_eq!(param(&seen, "readonly")?, "2");
    let pairs = sent_params(&seen)?;
    assert_eq!(pairs.iter().filter(|(name, _)| name == "param_tenant").count(), 1);
    assert_eq!(param(&seen, "database")?, EVENTS_DATABASE);
    assert!(pairs.iter().all(|(name, _)| name != "tenant"));
    let (_, text) = seen.split_once("\r\n\r\n").ok_or("no body")?;
    assert_eq!(text, statement(&on_host("web-01"), OFFSET_SEVEN));
    assert_eq!(rows.len(), TWO);
    let first = rows.first().ok_or("no row")?;
    assert_eq!(
        (first.time_ms, first.host.as_str(), first.destination_port, first.category.len()),
        (BEFORE, "web-01", PORT_HTTPS, TWO)
    );
    Ok(())
}


#[test]
fn no_host_means_no_host_parameter_and_an_empty_reply_is_no_events() -> TestResult {
    let (port, handle) = served(OK, "", Vec::new())?;
    assert!(read_at(port, &request(None, 0), TENANT, LONG)?.is_empty());
    let seen = finished(handle)?;
    assert!(sent_params(&seen)?.iter().all(|(name, _)| name != "param_host"));
    Ok(())
}


#[test]
fn the_settings_check_allows_the_readers_own_limits_and_nothing_else() -> TestResult {
    let (listener, port) = bound()?;
    let limit_names: Vec<&str> = LIMITS.iter().map(|(name, _)| *name).collect();
    let names = format!("{}\n{}\n", CLEAN_NAMES.join("\n"), limit_names.join("\n"));
    let handle = spawn(move || {
        let first = accept_guarded(&listener)?;
        serve(first, OK, "", names.as_bytes())?;
        let second = accept_guarded(&listener)?;
        serve(second, OK, "", &body_of(&[row(FROM + 1, "h")]))
    });
    assert_eq!(read_at(port, &request(None, 0), TENANT, LONG)?.len(), 1);
    finished(handle)?;
    let (stray, stray_port) = bound()?;
    let outside = format!("{}\nmax_threads\n", CLEAN_NAMES.join("\n"));
    let refused = spawn(move || serve(accept_guarded(&stray)?, OK, "", outside.as_bytes()));
    assert_eq!(read_at(stray_port, &request(None, 0), TENANT, LONG), Err(EventsError::ProfileChanged(1)));
    finished(refused)?;
    for (pins, host) in [(&LAZY_PINS[..], None), (&IN_ORDER_PINS[..], Some("web-01"))] {
        let (pinned, pinned_port) = bound()?;
        let pin_names: Vec<&str> = pins.iter().map(|(name, _)| *name).collect();
        let changed = format!("{}\n{}\n", CLEAN_NAMES.join("\n"), pin_names.join("\n"));
        let pin_refused = spawn(move || serve(accept_guarded(&pinned)?, OK, "", changed.as_bytes()));
        assert_eq!(
            read_at(pinned_port, &request(host, 0), TENANT, LONG),
            Err(EventsError::ProfileChanged(pins.len())),
            "{pin_names:?}"
        );
        finished(pin_refused)?;
    }
    Ok(())
}


#[test]
fn a_refused_check_is_a_profile_change_before_any_read() -> TestResult {
    let (listener, port) = bound()?;
    let handle = spawn(move || serve(accept_guarded(&listener)?, FAILED, "X-ClickHouse-Exception-Code: 164\r\n", b""));
    assert_eq!(read_at(port, &request(None, 0), TENANT, LONG), Err(EventsError::ProfileChanged(1)));
    finished(handle)?;
    Ok(())
}


#[test]
fn a_reply_over_its_bounds_is_malformed() -> TestResult {
    let line = |time: i64| row(time, "h");
    let fifty_two: Vec<Value> = (0..TOO_MANY_LINES).map(|step| line(FROM + WINDOW_SPAN - step)).collect();
    let fifty_one: Vec<Value> = (0..FETCH_ROWS as i64).map(|step| line(FROM + WINDOW_SPAN - step)).collect();
    assert_eq!(parse_body(&body_of(&fifty_one))?.len(), FETCH_ROWS as usize);
    assert_eq!(parse_body(&body_of(&fifty_two)), Err(EventsError::Malformed));
    assert_eq!(read_served(OK, "", body_of(&fifty_two))?, Err(EventsError::Malformed));
    let long_line = format!("{}\n", "x".repeat(OVER_LIMIT));
    assert_eq!(parse_body(long_line.as_bytes()), Err(EventsError::Malformed));
    assert_eq!(read_served(OK, "", long_line.into_bytes())?, Err(EventsError::Malformed));
    assert_eq!(MAX_BODY_BYTES, FETCH_ROWS * MAX_LINE_BYTES as u64);
    let at_cap = read_body(&mut IoCursor::new(vec![b'a'; MAX_BODY_BYTES as usize]))?;
    assert_eq!(at_cap.len() as u64, MAX_BODY_BYTES);
    assert_eq!(
        read_body(&mut IoCursor::new(vec![b'a'; MAX_BODY_BYTES as usize + 1])),
        Err(EventsError::Malformed)
    );
    assert_eq!(read_body(&mut Broken), Err(EventsError::Unavailable));
    assert_eq!(parse_body(&INVALID_UTF8), Err(EventsError::Malformed));
    assert_eq!(parse_body(b"{}"), Err(EventsError::Malformed));
    assert_eq!(parse_body(b"{}\n"), Err(EventsError::Malformed));
    assert_eq!(parse_body(b"\n"), Err(EventsError::Malformed));
    assert_eq!(parse_body(b"")?.len(), 0);
    Ok(())
}


struct Broken;


impl Read for Broken {
    fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::other("broken"))
    }
}


fn bad_fields() -> Vec<(&'static str, Value)> {
    vec![
        ("out_time", json!("01")),
        ("out_time", json!("+5")),
        ("out_time", json!("-5")),
        ("out_time", json!("12345678901234")),
        ("out_ingested", json!("-2208988800000")),
        ("out_ingested", json!("10000000000000")),
        ("out_ingested", json!("01")),
        ("out_ingested", json!(0)),
        ("out_time", json!(1)),
        ("out_host_omitted", json!("007")),
        ("out_host_omitted", json!("")),
        ("out_kind_omitted", json!("1.5")),
        ("out_category_omitted", json!("+1")),
        ("out_category_cut", json!("x")),
        ("out_destination_port", json!("65536")),
        ("out_destination_port", json!("-1")),
        ("out_destination_port", json!("0443")),
        ("out_host", json!("h".repeat(HOSTILE_HOST))),
        ("out_kind", json!("k".repeat(HOSTILE_ENTRY))),
        ("out_process", json!("p".repeat(HOSTILE_HOST))),
        ("out_action", json!("a".repeat(HOSTILE_HOST))),
        ("out_outcome", json!("o".repeat(HOSTILE_ENTRY))),
        ("out_dataset", json!("d".repeat(HOSTILE_HOST))),
        ("out_user", json!("u".repeat(HOSTILE_HOST))),
        ("out_source_ip", json!("s".repeat(HOSTILE_ENTRY))),
        ("out_destination_ip", json!("i".repeat(HOSTILE_ENTRY))),
        ("out_category", json!(vec!["c"; NINE])),
        ("out_category", json!(["c".repeat(HOSTILE_ENTRY)])),
        ("out_category", json!("process")),
        ("out_message", json!("m".repeat(MESSAGE_CUT + 1))),
        ("out_message", json!(null)),
        ("out_message_omitted", json!("01")),
        ("out_message_omitted", json!(0)),
        ("out_command_line", json!("extra field")),
    ]
}


#[test]
fn every_field_is_checked_for_shape_count_and_canonical_numbers() -> TestResult {
    for (name, value) in bad_fields() {
        assert_eq!(
            parse_body(&with_field(name, value.clone())?),
            Err(EventsError::Malformed),
            "{name} {value}"
        );
    }
    let missing = "{\"out_time\":\"5\"}\n";
    assert_eq!(parse_body(missing.as_bytes()), Err(EventsError::Malformed));
    let doubled = row(FROM, "h")
        .to_string()
        .replacen("\"out_host\":\"h\"", "\"out_host\":\"h\",\"out_host\":\"i\"", 1);
    assert_eq!(parse_body(format!("{doubled}\n").as_bytes()), Err(EventsError::Malformed));
    let widest = with_field("out_destination_port", json!(PORT_MAX.to_string()))?;
    assert_eq!(
        parse_body(&widest)?.first().map(|event| u32::from(event.destination_port)),
        Some(PORT_MAX)
    );
    let eight = with_field("out_category", json!(vec!["c"; CATEGORY_MAX]))?;
    assert_eq!(parse_body(&eight)?.first().map(|event| event.category.len()), Some(CATEGORY_MAX));
    let longest = with_field("out_host", json!("h".repeat(HOST_MAX)))?;
    assert_eq!(parse_body(&longest)?.first().map(|event| event.host.len()), Some(HOST_MAX));
    let cut = with_field("out_host_omitted", json!("9872"))?;
    assert_eq!(parse_body(&cut)?.first().map(|event| event.host_omitted), Some(OMITTED_TEXT));
    Ok(())
}


#[test]
fn rows_outside_the_window_or_out_of_order_are_malformed() -> TestResult {
    let outside = parse_body(&body_of(&[row(BEFORE + 1, "h")]))?;
    assert!(!in_order(&outside, &cursor(), &Filter::default()));
    let early = parse_body(&body_of(&[row(FROM - 1, "h")]))?;
    assert!(!in_order(&early, &cursor(), &Filter::default()));
    let unordered = parse_body(&body_of(&[row(FROM + 1, "h"), row(FROM + TWO as i64, "h")]))?;
    assert!(!in_order(&unordered, &cursor(), &Filter::default()));
    let ordered = parse_body(&body_of(&[row(FROM + TWO as i64, "h"), row(FROM + TWO as i64, "h"), row(FROM + 1, "h")]))?;
    assert!(in_order(&ordered, &cursor(), &Filter::default()));
    let backwards = body_of(&[row(FROM + 1, "h"), row(FROM + TWO as i64, "h")]);
    assert_eq!(read_served(OK, "", backwards)?, Err(EventsError::Malformed));
    assert_eq!(read_served(OK, "", body_of(&[row(BEFORE + 1, "h")]))?, Err(EventsError::Malformed));
    Ok(())
}


#[test]
fn the_three_read_limits_are_told_by_exception_code() -> TestResult {
    for (header, kind) in CODE_HEADERS {
        assert_eq!(
            read_served(FAILED, header, MARKER.as_bytes().to_vec())?,
            Err(EventsError::ReadLimit(kind)),
            "{header}"
        );
    }
    assert_eq!(
        read_served(FAILED, "X-ClickHouse-Exception-Code: 62\r\n", Vec::new())?,
        Err(EventsError::Unavailable)
    );
    assert_eq!(read_served(FAILED, "", Vec::new())?, Err(EventsError::Unavailable));
    assert_eq!(read_served("401 Unauthorized", "", Vec::new())?, Err(EventsError::Refused));
    for class in [InsertClass::ParseError, InsertClass::Unauthorized, InsertClass::Rejected] {
        assert_eq!(failure_of(None, class), EventsError::Refused);
    }
    for class in [InsertClass::Timeout, InsertClass::Unavailable] {
        assert_eq!(failure_of(Some(1), class), EventsError::Unavailable);
    }
    assert_eq!(
        failure_of(Some(CODE_ROWS), InsertClass::Rejected),
        EventsError::ReadLimit(LimitKind::Rows)
    );
    Ok(())
}


#[test]
fn run_errors_keep_a_class_only() -> TestResult {
    assert_eq!(
        EventsError::from(RunError::ReaderProfileChanged(THREE)),
        EventsError::ProfileChanged(THREE)
    );
    assert_eq!(EventsError::from(RunError::Failed(InsertClass::Timeout)), EventsError::Unavailable);
    assert_eq!(EventsError::from(RunError::Failed(InsertClass::Unavailable)), EventsError::Unavailable);
    assert_eq!(EventsError::from(RunError::Body(io::Error::other(MARKER))), EventsError::Unavailable);
    assert_eq!(EventsError::from(RunError::Failed(InsertClass::Unauthorized)), EventsError::Refused);
    assert_eq!(EventsError::from(RunError::Malformed), EventsError::Refused);
    for error in [
        EventsError::ProfileChanged(TWO),
        EventsError::Unavailable,
        EventsError::Malformed,
        EventsError::Refused,
        EventsError::Setup,
    ] {
        assert!(!format!("{error} {error:?}").contains(MARKER));
        assert!(std::error::Error::source(&error).is_none());
    }
    Ok(())
}


#[test]
fn a_held_peer_ends_by_the_injected_deadline() -> TestResult {
    let (listener, port) = bound()?;
    let (release, stand_in) = hold_read(listener);
    let agent = agent_for(&settings(port))?;
    let asked = Cell::new(0);
    let outcome = read_events(&agent, &settings(port), "pw", TENANT, &request(None, 0), &|| left_after_the_check(&asked));
    drop(release);
    assert_eq!(outcome, Err(EventsError::Unavailable));
    assert_eq!(asked.get(), CHECK_AND_READ);
    stand_in.join().map_err(|_panic| "the stand-in panicked")??;
    Ok(())
}


#[test]
fn a_foreign_connection_leaves_the_listener_untouched_and_the_clients_request_does_not() -> TestResult {
    let (listener, port) = bound()?;
    let foreign = TcpStream::connect((Ipv4Addr::LOCALHOST, port))?;
    let mut silent = TcpStream::connect((Ipv4Addr::LOCALHOST, port))?;
    silent.write_all(b"GET / HTTP/1.1\r\nHost: other\r\n\r\n")?;
    assert!(untouched(&listener)?);
    drop((foreign, silent));
    let (own_listener, own_port) = bound()?;
    let mut own = TcpStream::connect((Ipv4Addr::LOCALHOST, own_port))?;
    own.write_all(b"POST / HTTP/1.1\r\nX-ClickHouse-User: ostyr\r\n\r\n")?;
    assert!(!untouched(&own_listener)?);
    Ok(())
}


#[test]
fn a_dead_server_a_spent_budget_and_a_bad_tenant_never_read() -> TestResult {
    let socket = Socket::new(Domain::IPV4, Type::STREAM, None)?;
    socket.bind(&SocketAddr::from((Ipv4Addr::LOCALHOST, 0)).into())?;
    let port = socket.local_addr()?.as_socket().ok_or("no address")?.port();
    assert_eq!(read_at(port, &request(None, 0), TENANT, LONG), Err(EventsError::Unavailable));
    let (listener, live) = bound()?;
    assert_eq!(read_at(live, &request(None, 0), TENANT, Duration::ZERO), Err(EventsError::Unavailable));
    assert_eq!(read_at(live, &request(None, 0), "-x", LONG), Err(EventsError::Tenant));
    assert_eq!(read_at(live, &request(None, 0), "", LONG), Err(EventsError::Tenant));
    assert!(untouched(&listener)?);
    Ok(())
}


#[test]
fn a_host_name_over_the_routes_length_is_refused_before_any_read() -> TestResult {
    let (listener, port) = bound()?;
    for name in ["h".repeat(HOSTILE_HOST), "\u{e9}".repeat(HOSTILE_ENTRY), "h".repeat(OVER_URL)] {
        assert_eq!(
            read_at(port, &request(Some(&name), 0), TENANT, LONG),
            Err(EventsError::BadRequest),
            "{} bytes",
            name.len()
        );
    }
    assert!(untouched(&listener)?);
    let (longest_port, handle) = served(OK, "", Vec::new())?;
    let longest = "h".repeat(HOST_MAX);
    assert!(read_at(longest_port, &request(Some(&longest), 0), TENANT, LONG)?.is_empty());
    assert_eq!(param(&finished(handle)?, "param_host")?, longest);
    Ok(())
}


#[test]
fn a_failure_after_the_clean_check_is_an_outage() -> TestResult {
    let (listener, port) = bound()?;
    let handle = spawn(move || {
        serve_check(&listener)?;
        let second = accept_guarded(&listener)?;
        drop(second);
        Ok::<(), io::Error>(())
    });
    assert_eq!(read_at(port, &request(None, 0), TENANT, LONG), Err(EventsError::Unavailable));
    handle.join().map_err(|_panic| "the stand-in panicked")??;
    let (spent, spent_port) = bound()?;
    let held = spawn(move || serve_check(&spent));
    let calls = Cell::new(0);
    let agent = agent_for(&settings(spent_port))?;
    let outcome = read_events(&agent, &settings(spent_port), "pw", TENANT, &request(None, 0), &|| {
        calls.set(calls.get() + 1);
        if calls.get() > 1 {
            Duration::ZERO
        } else {
            LONG
        }
    });
    assert_eq!(outcome, Err(EventsError::Unavailable));
    held.join().map_err(|_panic| "the stand-in panicked")??;
    Ok(())
}


#[cfg(unix)]
fn private_file(path: &std::path::Path) -> Result<(), io::Error> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, "pw")?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(OWNER_ONLY))
}


#[cfg(not(unix))]
fn private_file(path: &std::path::Path) -> Result<(), io::Error> {
    std::fs::write(path, "pw")
}


#[test]
fn the_reader_settings_are_checked_before_any_connection() -> TestResult {
    let dir = tempfile::tempdir()?;
    let password_file = dir.path().join("password");
    private_file(&password_file)?;
    let good = FetchSettings {
        password_file: password_file.clone(),
        ..settings(1)
    };
    let (listener, port) = bound()?;
    let live = FetchSettings {
        url: format!("http://127.0.0.1:{port}"),
        ..good.clone()
    };
    let bad_user = FetchSettings {
        user: String::new(),
        ..live.clone()
    };
    let missing_ca = FetchSettings {
        ca_file: Some(dir.path().join("absent.pem")),
        ..live.clone()
    };
    let missing_password = FetchSettings {
        password_file: dir.path().join("absent"),
        ..live.clone()
    };
    let no_database = FetchSettings {
        database: None,
        ..live.clone()
    };
    let other_database = FetchSettings {
        database: Some("default".to_owned()),
        ..live.clone()
    };
    let short_timeout = FetchSettings {
        timeout_ms: MIN_TIMEOUT_MS - 1,
        ..live.clone()
    };
    for broken in [bad_user, missing_ca, missing_password, no_database, other_database, short_timeout] {
        assert_eq!(fetch_events(&broken, TENANT, &request(None, 0)), Err(EventsError::Setup));
    }
    assert!(untouched(&listener)?);
    Ok(())
}


#[test]
fn the_events_settings_name_the_refused_field() -> TestResult {
    let dir = tempfile::tempdir()?;
    let write = |name: &str, database: &str, timeout_ms: u64| -> Result<std::path::PathBuf, io::Error> {
        let path = dir.path().join(name);
        std::fs::write(
            &path,
            format!("url: http://127.0.0.1:1\nuser: events\npassword_file: /unused\ntimeout_ms: {timeout_ms}\n{database}"),
        )?;
        Ok(path)
    };
    let good = load_events_settings(&write("good.yaml", "database: ostyr\n", MIN_TIMEOUT_MS)?)?;
    assert_eq!(good.database.as_deref(), Some(EVENTS_DATABASE));
    let missing = load_events_settings(&write("missing.yaml", "", MIN_TIMEOUT_MS)?);
    assert!(matches!(missing, Err(EventsSettingsError::Database)));
    let other = load_events_settings(&write("other.yaml", "database: default\n", MIN_TIMEOUT_MS)?);
    assert!(matches!(other, Err(EventsSettingsError::Database)));
    let short = load_events_settings(&write("short.yaml", "database: ostyr\n", MIN_TIMEOUT_MS - 1)?);
    assert!(matches!(short, Err(EventsSettingsError::Timeout)));
    let invalid = load_events_settings(&write("invalid.yaml", "database: ostyr\n", 0)?);
    assert!(matches!(invalid, Err(EventsSettingsError::Fetch(_))));
    let absent = load_events_settings(&dir.path().join("absent.yaml"));
    assert!(matches!(absent, Err(EventsSettingsError::Fetch(_))));
    assert!(EventsSettingsError::Database.to_string().contains("database"));
    assert!(EventsSettingsError::Timeout.to_string().contains("timeout_ms"));
    assert!(validate_events_settings(&good).is_ok());
    Ok(())
}


const IP_V4: &str = "192.0.2.1";


const IP_V6: &str = "2001:db8::1";


const IP_LONG_V6: &str = "fd12:3456:789a:1:200:5eff:fe00:5301";


const IP_LONG_ENCODED: &str = "fd12%3A3456%3A789a%3A1%3A200%3A5eff%3Afe00%3A5301";


const TWO_HOURS_MS: i64 = 7_200_000;


const IP_FORTY_FIVE: usize = 45;


const IP_RAW_OVER: usize = 65;


fn ip_request() -> EventsRequest {
    EventsRequest {
        cursor: cursor(),
        filter: on_address(IP_V4),
    }
}


fn ip_row(time_ms: i64, ingested_ms: i64) -> Value {
    let mut base = row(time_ms, "h1");
    if let Some(object) = base.as_object_mut() {
        object.insert("out_ingested".to_owned(), json!(ingested_ms.to_string()));
    }
    base
}


#[test]
fn an_ip_is_one_canonical_text_decoded_once() -> TestResult {
    for text in [IP_V4, IP_V6, "::1", IP_LONG_V6] {
        assert_eq!(ip_of(text)?, text);
    }
    assert_eq!(ip_of("2001%3Adb8%3A%3A1")?, IP_V6);
    assert_eq!(ip_of("2001%3adb8%3a%3a1")?, IP_V6);
    assert_eq!(ip_of(IP_LONG_ENCODED)?, IP_LONG_V6);
    let long_dotted = format!("{}1", "0".repeat(IP_RAW_OVER));
    let nul = "1.2.3.4\u{0}";
    let refused = [
        "::ffff:192.0.2.1",
        "%3A%3Affff%3A192.0.2.1",
        "192.0.2.01",
        "2001:DB8::1",
        "fe80::1%eth0",
        "1.2.3.4\"><b>",
        "1.2.3.4%22%3E%3Cb%3E",
        "%253A%253A1",
        "%2F",
        "2001%2Fdb8%3A%3A1",
        "2001%3Bdb8%3A%3A1",
        "1.2.3.4+",
        "1.2.3.4 ",
        "",
        "%3A",
        "%",
        "1.2.3.4%3",
        nul,
        long_dotted.as_str(),
    ];
    for text in refused {
        assert_eq!(ip_of(text), Err(EventsError::BadRequest), "{text:?}");
    }
    let forty_six = "1".repeat(IP_FORTY_FIVE + 1);
    assert_eq!(ip_of(&forty_six), Err(EventsError::BadRequest));
    let raw_over = format!("{}1", ":".repeat(IP_RAW_OVER - 1));
    assert_eq!(ip_of(&raw_over), Err(EventsError::BadRequest));
    Ok(())
}


#[test]
fn the_ip_key_stands_alone_or_with_a_window_and_counts_as_a_pair() -> TestResult {
    assert_eq!(parse_query(Some("ip=192.0.2.1"))?.filter, on_address(IP_V4));
    let windowed = parse_query(Some("window=24h&ip=2001%3Adb8%3A%3A1"))?;
    assert_eq!((windowed.window_ms, windowed.filter), (WINDOW_TABLE[THREE].1, on_address(IP_V6)));
    for query in [
        "ip=192.0.2.1&host=x",
        "host=x&ip=192.0.2.1",
        "ip=192.0.2.1&cursor=1.2.3",
        "ip=192.0.2.1&ip=192.0.2.2",
        "ip=",
        "ip=a",
        "window=1h&ip=192.0.2.1&host=x&cursor=1.2.3",
        "tenant=b&ip=192.0.2.1",
        "ip=192.0.2.1&window=1h&host=x&tenant=b",
    ] {
        assert_eq!(parse_query(Some(query)), Err(EventsError::BadRequest), "{query}");
    }
    let padded = format!("ip={}", "1".repeat(PADDED));
    assert_eq!(parse_query(Some(&padded)), Err(EventsError::BadRequest));
    Ok(())
}


#[test]
fn the_ip_statement_is_typed_bounded_by_receipt_and_never_holds_the_address() -> TestResult {
    let address = on_address(IP_V4);
    let by_ip = statement(&address, 0);
    let plain = statement(&Filter::default(), 0);
    let hosted = statement(&on_host("web-01"), 0);
    assert!(by_ip.contains("WHERE tenant = {tenant:String}\nAND `@timestamp` >= "));
    assert!(by_ip.contains("AND `@timestamp` <= fromUnixTimestamp64Milli({upper_ms:Int64}, 'UTC')\nAND has(`host.ip`, {ip:String})\nAND "));
    assert!(by_ip.contains("AND `event.ingested` >= fromUnixTimestamp64Milli({from_ms:Int64}, 'UTC')"));
    assert!(by_ip.contains("AND `event.ingested` <= fromUnixTimestamp64Milli({before_ms:Int64}, 'UTC')"));
    assert!(by_ip.contains("\nORDER BY `event.ingested` DESC, `@timestamp` DESC, out_time,"));
    assert!(by_ip.contains("LIMIT 51 OFFSET 0 SETTINGS "));
    assert!(!by_ip.contains(IP_V4) && by_ip.matches("{ip:String}").count() == 1 && !by_ip.contains("PREWHERE"));
    assert!(!by_ip.contains("`@timestamp` <= fromUnixTimestamp64Milli({before_ms:Int64}"));
    for text in [&plain, &hosted] {
        assert!(!text.contains("upper_ms") && !text.contains("host.ip") && !text.contains("ORDER BY `event.ingested`"));
        assert!(text.contains("`@timestamp` <= fromUnixTimestamp64Milli({before_ms:Int64}, 'UTC')"));
        assert!(text.contains("\nORDER BY `@timestamp` DESC, out_time,"));
    }
    for text in [&plain, &hosted, &by_ip] {
        assert!(text.contains(
            "toString(if(`event.ingested` > fromUnixTimestamp64Milli(0, 'UTC') AND `event.ingested` <= fromUnixTimestamp64Milli(9999999999999, 'UTC'), toUnixTimestamp64Milli(`event.ingested`), 0)) AS out_ingested,\n"
        ));
        assert!(text.contains("AS out_message_omitted\nFROM events\n") && text.contains("\nWHERE tenant = {tenant:String}"));
        assert!(text.contains("out_process, out_process_omitted, out_ingested, `event.sequence` NULLS FIRST, `_block_number`, `_part_offset`\nLIMIT"));
    }
    assert_eq!(hunt_packs::events::MAX_NOW_MS.to_string(), "9999999999999");
    assert_eq!(IP_SKEW_MS, WINDOW_TABLE[THREE].1);
    Ok(())
}


#[test]
fn an_ip_read_sends_the_typed_address_the_widened_bound_and_the_tenant() -> TestResult {
    let late = BEFORE + TWO_HOURS_MS;
    let (port, handle) = served(OK, "", body_of(&[ip_row(late, BEFORE), ip_row(FROM + 1, FROM + 1)]))?;
    let rows = read_at(port, &ip_request(), TENANT, LONG)?;
    let seen = finished(handle)?;
    assert_eq!(param(&seen, "param_ip")?, IP_V4);
    assert_eq!(param(&seen, "param_tenant")?, TENANT);
    assert_eq!(param(&seen, "param_from_ms")?, FROM.to_string());
    assert_eq!(param(&seen, "param_before_ms")?, BEFORE.to_string());
    assert_eq!(param(&seen, "param_upper_ms")?, (BEFORE + IP_SKEW_MS).to_string());
    let (_, text) = seen.split_once("\r\n\r\n").ok_or("no body")?;
    assert_eq!(text, statement(&on_address(IP_V4), 0));
    assert!(!text.contains(IP_V4));
    assert_eq!(
        rows.iter().map(|found| (found.time_ms, found.ingested_ms)).collect::<Vec<_>>(),
        [(late, BEFORE), (FROM + 1, FROM + 1)]
    );
    Ok(())
}


#[test]
fn every_mode_sends_the_callers_tenant_once_and_only_the_ip_mode_sends_the_ip_parameters() -> TestResult {
    for (filter, ip_mode) in [(Filter::default(), false), (on_host("web-01"), false), (on_address(IP_V4), true)] {
        let (port, handle) = served(OK, "", Vec::new())?;
        let asked = EventsRequest { cursor: cursor(), filter };
        assert!(read_at(port, &asked, TENANT, LONG)?.is_empty());
        let seen = finished(handle)?;
        let pairs = sent_params(&seen)?;
        assert_eq!(pairs.iter().filter(|(name, value)| name == "param_tenant" && value == TENANT).count(), 1);
        assert_eq!(pairs.iter().any(|(name, _)| name == "param_ip" || name == "param_upper_ms"), ip_mode);
        assert_eq!(
            pairs.iter().any(|(name, _)| name == "param_host"),
            matches!(asked.filter.machine, Some(Machine::Host(_)))
        );
    }
    Ok(())
}


#[test]
fn a_device_time_ahead_is_accepted_for_an_ip_and_refused_otherwise() -> TestResult {
    let late = BEFORE + TWO_HOURS_MS;
    let ahead = body_of(&[ip_row(late, BEFORE)]);
    assert_eq!(read_served(OK, "", ahead.clone())?, Err(EventsError::Malformed));
    let (port, handle) = served(OK, "", ahead)?;
    assert_eq!(read_at(port, &ip_request(), TENANT, LONG)?.len(), 1);
    finished(handle)?;
    let too_late = body_of(&[ip_row(BEFORE + IP_SKEW_MS + 1, BEFORE)]);
    let (port_late, handle_late) = served(OK, "", too_late)?;
    assert_eq!(read_at(port_late, &ip_request(), TENANT, LONG), Err(EventsError::Malformed));
    finished(handle_late)?;
    Ok(())
}


#[test]
fn an_ip_reply_must_run_by_receipt_inside_the_window() -> TestResult {
    let filter = on_address(IP_V4);
    let view = |time: i64, ingested: i64| -> Result<EventView, Box<dyn std::error::Error>> {
        parse_body(&body_of(&[ip_row(time, ingested)]))?.pop().ok_or_else(|| "no row".into())
    };
    let newest = view(FROM + 1, BEFORE)?;
    let older = view(FROM + TWO as i64, FROM + 1)?;
    assert!(in_order(&[newest.clone(), older.clone()], &cursor(), &filter));
    assert!(!in_order(&[older.clone(), newest.clone()], &cursor(), &filter));
    assert!(!in_order(&[view(FROM + 1, BEFORE + 1)?], &cursor(), &filter));
    assert!(!in_order(&[view(FROM + 1, FROM - 1)?], &cursor(), &filter));
    assert!(!in_order(&[view(FROM - 1, FROM + 1)?], &cursor(), &filter));
    let edge = Cursor {
        before_ms: i64::MAX,
        ..cursor()
    };
    assert!(!in_order(&[newest], &edge, &filter));
    let rising = body_of(&[ip_row(FROM + 1, FROM + 1), ip_row(FROM + 1, FROM + TWO as i64)]);
    let (port, handle) = served(OK, "", rising)?;
    assert_eq!(read_at(port, &ip_request(), TENANT, LONG), Err(EventsError::Malformed));
    finished(handle)?;
    Ok(())
}


#[test]
fn a_clock_that_cannot_widen_the_bound_reads_nothing() -> TestResult {
    let (listener, port) = bound()?;
    let edge = EventsRequest {
        cursor: Cursor {
            before_ms: i64::MAX,
            ..cursor()
        },
        filter: Filter::default(),
    };
    assert_eq!(read_at(port, &edge, TENANT, LONG), Err(EventsError::Clock));
    assert!(untouched(&listener)?);
    Ok(())
}


const MESSAGE_SELECT: &str = "toValidUTF8(substring(`message`, 1, 512)) AS out_message,\n\
toString(greatest(length(`message`), 512) - 512) AS out_message_omitted\n";


const STORED_TABLE: [(usize, usize, u64); 5] = [(0, 0, 0), (511, 511, 0), (512, 512, 0), (513, 512, 1), (4_096, 512, 3_584)];


const TEXT_ROWS: usize = 51;


const TWINS: u64 = 73;


const TIE_KEYS: [&str; 3] = ["`event.sequence` NULLS FIRST", "`_block_number`", "`_part_offset`"];


/// Columns ClickHouse gives every row of a MergeTree table, both `UInt64`: `live-events-text.sh` reads their type.
const VIRTUAL_KEYS: [&str; 2] = ["`_block_number`", "`_part_offset`"];


const BLOCK_ROWS: u64 = 7;


const TENANT_CONDITION: &str = "WHERE tenant = {tenant:String}";


const FROM_CONDITION: &str = "AND `@timestamp` >= fromUnixTimestamp64Milli({from_ms:Int64}, 'UTC')";


const BEFORE_CONDITION: &str = "AND `@timestamp` <= fromUnixTimestamp64Milli({before_ms:Int64}, 'UTC')";


fn message_row(message: &str, omitted: u64) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut base = row(FROM + 1, "h1");
    let object = base.as_object_mut().ok_or("not an object")?;
    object.insert("out_message".to_owned(), json!(message));
    object.insert("out_message_omitted".to_owned(), json!(omitted.to_string()));
    Ok(body_of(&[base]))
}


#[test]
fn the_text_of_a_line_is_given_up_to_its_cut_with_the_bytes_left_out() -> TestResult {
    for (stored, shown, left_out) in STORED_TABLE {
        let reply_body = message_row(&"m".repeat(stored.min(MESSAGE_CUT)), stored.saturating_sub(MESSAGE_CUT) as u64)?;
        let event = read_served(OK, "", reply_body)??.pop().ok_or("no row")?;
        assert_eq!((event.message.len(), event.message_omitted), (shown, left_out), "{stored}");
    }
    let cut_inside = format!("{}\u{fffd}", "m".repeat(MESSAGE_CUT - 1));
    let event = parse_body(&message_row(&cut_inside, 1)?)?.pop().ok_or("no row")?;
    assert_eq!((event.message, event.message_omitted), (cut_inside, 1));
    Ok(())
}


#[test]
fn a_line_that_imitates_a_row_stays_one_text() -> TestResult {
    let hostile = "x\"}\n{\"out_time\":\"1\"}\n FORMAT TabSeparated\u{1b}[31m";
    let rows = parse_body(&message_row(hostile, 0)?)?;
    assert_eq!(rows.iter().map(|event| event.message.as_str()).collect::<Vec<_>>(), [hostile]);
    Ok(())
}


fn filled(cut: usize, unit: &str) -> String {
    unit.chars().cycle().take(cut).collect()
}


fn worst_row(unit: &str) -> Value {
    let most = u64::MAX.to_string();
    let last = LAST_MS.to_string();
    json!({
        "out_time": last,
        "out_host": filled(HOST_CUT, unit),
        "out_host_omitted": most,
        "out_kind": filled(KIND_CUT, unit),
        "out_kind_omitted": most,
        "out_category": vec![filled(CATEGORY_CUT, unit); MAX_CATEGORIES],
        "out_category_omitted": most,
        "out_category_cut": most,
        "out_action": filled(ACTION_CUT, unit),
        "out_action_omitted": most,
        "out_outcome": filled(OUTCOME_CUT, unit),
        "out_outcome_omitted": most,
        "out_dataset": filled(DATASET_CUT, unit),
        "out_dataset_omitted": most,
        "out_user": filled(USER_CUT, unit),
        "out_user_omitted": most,
        "out_source_ip": filled(SOURCE_IP_CUT, unit),
        "out_source_ip_omitted": most,
        "out_destination_ip": filled(DESTINATION_IP_CUT, unit),
        "out_destination_ip_omitted": most,
        "out_destination_port": PORT_MAX.to_string(),
        "out_process": filled(PROCESS_CUT, unit),
        "out_process_omitted": most,
        "out_ingested": last,
        "out_message": filled(MESSAGE_CUT, unit),
        "out_message_omitted": most
    })
}


#[test]
fn the_worst_row_of_every_field_fits_a_line() -> TestResult {
    for unit in ["\u{1}", "\u{fffd}", "\u{1}\u{fffd}", "\"", "\u{2028}"] {
        let worst = worst_row(unit);
        let line = worst.to_string();
        assert!(line.len() <= MAX_LINE_BYTES, "{unit:?} {}", line.len());
        let page = vec![worst; TEXT_ROWS];
        let events = parse_body(&body_of(&page))?;
        assert_eq!(events.len(), TEXT_ROWS);
        assert!(events.iter().all(|event| event.message.chars().count() == MESSAGE_CUT));
    }
    Ok(())
}


fn tie_value(column: &str, keys: [u64; THREE]) -> Option<u64> {
    TIE_KEYS.iter().zip(keys).find_map(|(key, value)| (*key == column).then_some(value))
}


fn order_of(filter: &Filter, skip: u32) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let text = statement(filter, skip);
    let (_, order) = text.split_once("\nORDER BY ").ok_or("no order")?;
    let (columns, _) = order.split_once("\nLIMIT").ok_or("no limit")?;
    Ok(columns.split(", ").map(str::to_owned).collect())
}


/// Each row is its text, then its value of each of `TIE_KEYS`, sorted as the statement sorts them; rows equal in every key come in a place that depends on the read.
fn stored_order(twins: &[(u64, [u64; THREE])], skip: u32) -> Result<Vec<u64>, Box<dyn std::error::Error>> {
    let columns = order_of(&Filter::default(), skip)?;
    let mut rows = twins.to_vec();
    rows.rotate_left(skip as usize % twins.len());
    rows.sort_by_key(|(_, keys)| columns.iter().filter_map(|column| tie_value(column, *keys)).collect::<Vec<u64>>());
    Ok(rows.into_iter().map(|(text, _)| text).collect())
}


/// The first page read from one state of the table, the second from another.
fn two_pages(first_state: &[(u64, [u64; THREE])], second_state: &[(u64, [u64; THREE])]) -> Result<Vec<u64>, Box<dyn std::error::Error>> {
    let first = Cursor {
        from_ms: FROM,
        before_ms: TIE_TIME,
        skip: 0,
    };
    let opening = stored_order(first_state, 0)?;
    let mut seen: Vec<u64> = opening.into_iter().take(PAGE_ROWS).collect();
    let next = next_page(&first, &vec![TIE_TIME; seen.len()], first_state.len() > PAGE_ROWS, MAX_TIE_SKIP)
        .next
        .ok_or("no next page")?;
    seen.extend(
        stored_order(second_state, next.skip)?
            .into_iter()
            .skip(next.skip as usize)
            .take(PAGE_ROWS),
    );
    Ok(seen)
}


/// Lines without a sequence, `BLOCK_ROWS` to an insert.
fn inserted() -> Vec<(u64, [u64; THREE])> {
    (0..TWINS).map(|line| (line, [0, line / BLOCK_ROWS + 1, line % BLOCK_ROWS])).collect()
}


#[test]
fn events_that_differ_only_by_their_text_are_each_seen_once_over_a_page_border() -> TestResult {
    let expected: Vec<u64> = (0..TWINS).collect();
    let stored: Vec<(u64, [u64; THREE])> = expected.iter().rev().map(|line| (*line, [*line, 0, 0])).collect();
    assert_eq!(two_pages(&stored, &stored)?, expected);
    Ok(())
}


#[test]
fn events_without_a_sequence_are_each_seen_once_over_a_page_border() -> TestResult {
    let stored: Vec<(u64, [u64; THREE])> = inserted().into_iter().rev().collect();
    assert_eq!(two_pages(&stored, &stored)?, (0..TWINS).collect::<Vec<u64>>());
    Ok(())
}


/// A merge gives the rows of its parts the lowest block number and new places, in the order of the blocks.
#[test]
fn a_merge_between_two_pages_moves_no_event_over_the_border() -> TestResult {
    let parts = inserted();
    let merged: Vec<(u64, [u64; THREE])> = parts.iter().map(|(line, _)| (*line, [0, 1, *line])).collect();
    assert_eq!(two_pages(&parts, &merged)?, (0..TWINS).collect::<Vec<u64>>());
    Ok(())
}


#[test]
fn a_read_filters_on_the_named_conditions_only() -> TestResult {
    let conditions = |filter: &Filter| -> Result<Vec<String>, Box<dyn std::error::Error>> {
        let text = statement(filter, 0);
        let (_, rest) = text.split_once("\nFROM events\n").ok_or("no table")?;
        let (filtered, _) = rest.split_once("\nORDER BY ").ok_or("no order")?;
        Ok(filtered.split('\n').map(str::to_owned).collect())
    };
    let window = [TENANT_CONDITION, FROM_CONDITION, BEFORE_CONDITION];
    assert_eq!(conditions(&Filter::default())?, window);
    assert_eq!(
        conditions(&on_host("web-01"))?,
        ["PREWHERE `host.name` = {host:String}", TENANT_CONDITION, FROM_CONDITION, BEFORE_CONDITION]
    );
    assert_eq!(
        conditions(&on_address(IP_V4))?,
        [
            TENANT_CONDITION,
            FROM_CONDITION,
            "AND `@timestamp` <= fromUnixTimestamp64Milli({upper_ms:Int64}, 'UTC')",
            "AND has(`host.ip`, {ip:String})",
            "AND `event.ingested` >= fromUnixTimestamp64Milli({from_ms:Int64}, 'UTC')",
            "AND `event.ingested` <= fromUnixTimestamp64Milli({before_ms:Int64}, 'UTC')",
        ]
    );
    Ok(())
}


/// The whole text of the reads, settings included: any change of a statement is a change of these files.
#[test]
fn the_whole_text_of_each_statement_is_the_one_measured() -> TestResult {
    let cases = [
        (
            searching(on_host("web-01").machine, Some("linux.exec"), Some("abc")),
            include_str!("statements/host_dataset_text.sql"),
        ),
        (
            searching(on_address(IP_V4).machine, Some("linux.exec"), Some("abc")),
            include_str!("statements/ip_dataset_text.sql"),
        ),
        (
            searching(None, Some("linux.exec"), Some("abc")),
            include_str!("statements/dataset_text.sql"),
        ),
        (searching(None, None, Some("abc")), include_str!("statements/text.sql")),
        (Filter::default(), include_str!("statements/none.sql")),
        (on_host("web-01"), include_str!("statements/host.sql")),
        (on_address(IP_V4), include_str!("statements/ip.sql")),
    ];
    for (filter, expected) in cases {
        assert_eq!(format!("{}\n", statement(&filter, 0)), expected);
        assert_eq!(
            format!("{}\n", statement(&filter, OFFSET_SEVEN)),
            expected.replace(" OFFSET 0 SETTINGS ", " OFFSET 7 SETTINGS ")
        );
    }
    Ok(())
}


#[test]
fn the_pins_of_each_read_are_the_limits_the_lazy_text_and_the_order_of_a_filter() -> TestResult {
    let listed = |filter: &Filter| {
        read_pins(filter)
            .into_iter()
            .map(|(name, value)| format!("{name} = {value}"))
            .collect::<Vec<String>>()
            .join(", ")
    };
    let shared = "max_execution_time = 10, max_rows_to_read = 10000000, max_bytes_to_read = 2000000000, \
        query_plan_optimize_lazy_materialization = 1, query_plan_max_limit_for_lazy_materialization = 1051";
    assert_eq!(listed(&Filter::default()), shared);
    assert_eq!(listed(&on_address(IP_V4)), shared);
    for filter in every_filter() {
        let by_time = !matches!(filter.machine, Some(Machine::Ip(_))) && filter != Filter::default();
        let expected = if by_time {
            format!("{shared}, read_in_order_use_buffering = 0")
        } else {
            shared.to_owned()
        };
        assert_eq!(listed(&filter), expected, "{filter:?}");
    }
    Ok(())
}


#[test]
fn every_event_read_waits_for_the_end_and_its_settings_check_does_not() -> TestResult {
    for filter in [Filter::default(), on_host("web-01"), on_address(IP_V4)] {
        let (listener, port) = bound()?;
        let handle = spawn(move || {
            let check = serve_check(&listener)?;
            serve(accept_guarded(&listener)?, OK, "", b"").map(|read| (check, read))
        });
        let asked = EventsRequest { cursor: cursor(), filter };
        assert!(read_at(port, &asked, TENANT, LONG)?.is_empty());
        let (check, read) = handle.join().map_err(|_panic| "the stand-in panicked")??;
        let waits = |seen: &str| -> Result<Vec<String>, Box<dyn std::error::Error>> {
            Ok(sent_params(seen)?
                .into_iter()
                .filter(|(name, _)| ["wait", "buffer"].iter().any(|word| name.contains(word)))
                .map(|(name, value)| format!("{name}={value}"))
                .collect())
        };
        assert_eq!(waits(&read)?, ["wait_end_of_query=1", "buffer_size=1048576"], "{:?}", asked.filter);
        assert!(waits(&check)?.is_empty(), "{check}");
    }
    Ok(())
}


/// ClickHouse writes what passes the buffer to its disk: a reply that fits is served when that disk is full.
#[test]
fn the_server_holds_the_largest_body_in_memory() -> TestResult {
    let (_, size) = WAIT_FOR_END.iter().find(|(name, _)| *name == "buffer_size").ok_or("no buffer")?;
    assert!(size.parse::<u64>()? > MAX_BODY_BYTES, "{size} {MAX_BODY_BYTES}");
    Ok(())
}


/// As ClickHouse 26.8 does when the byte limit is met after the first rows: asked to wait, an error code, otherwise a 200 cut in the middle.
fn late_limit(mut stream: TcpStream, waits_are_kept: bool) -> io::Result<()> {
    let seen = read_request(&mut stream)?;
    let reply = if waits_are_kept && seen.contains("wait_end_of_query=1") {
        format!("HTTP/1.1 {FAILED}\r\nX-ClickHouse-Exception-Code: 307\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
    } else {
        let line = row(BEFORE, "web-01");
        format!("HTTP/1.1 {OK}\r\nContent-Length: {MAX_BODY_BYTES}\r\nConnection: close\r\n\r\n{line}\n__exception__\r\n{MARKER}")
    };
    stream.write_all(reply.as_bytes())
}


#[test]
fn a_limit_met_late_is_a_read_limit_and_a_body_cut_all_the_same_is_an_outage() -> TestResult {
    for (waits_are_kept, expected) in [(true, EventsError::ReadLimit(LimitKind::Bytes)), (false, EventsError::Unavailable)] {
        let (listener, port) = bound()?;
        let handle = spawn(move || {
            serve_check(&listener)?;
            late_limit(accept_guarded(&listener)?, waits_are_kept)
        });
        assert_eq!(read_at(port, &request(Some("web-01"), 0), TENANT, LONG), Err(expected));
        handle.join().map_err(|_panic| "the stand-in panicked")??;
    }
    Ok(())
}


fn fixed_size(key: &str, ddl: &str) -> bool {
    let column = key.trim_end_matches(" DESC").trim_end_matches(" NULLS FIRST");
    column.starts_with('`')
        && column.ends_with('`')
        && ["DateTime64(", "UInt64"]
            .iter()
            .any(|kind| ddl.lines().any(|line| line.trim_start().starts_with(&format!("{column} {kind}"))))
}


fn cut_alias(key: &str) -> bool {
    key.starts_with("out_")
        && !key.starts_with("out_message")
        && SELECT_LIST
            .lines()
            .any(|line| line.trim_end_matches(',').ends_with(&format!(" AS {key}")))
}


#[test]
fn the_sort_holds_only_columns_of_a_fixed_size_and_the_ones_already_read() -> TestResult {
    let ddl = events_ddl()?;
    for filter in [Filter::default(), on_host("web-01"), on_address(IP_V4)] {
        let keys = order_of(&filter, 0)?;
        let refused: Vec<&String> = keys
            .iter()
            .filter(|key| !fixed_size(key, &ddl) && !cut_alias(key) && !VIRTUAL_KEYS.contains(&key.as_str()))
            .collect();
        assert!(refused.is_empty(), "{refused:?}");
        assert!(keys.ends_with(&TIE_KEYS.map(str::to_owned)), "{keys:?}");
    }
    for sent in ["`event.id`", "`message`", "substring(`event.id`", "out_message", "out_absent", "`_part`"] {
        assert!(!fixed_size(sent, &ddl) && !cut_alias(sent) && !VIRTUAL_KEYS.contains(&sent), "{sent}");
    }
    Ok(())
}


#[test]
fn the_text_is_read_for_the_rows_of_the_page_only() -> TestResult {
    let widest = FETCH_ROWS + u64::from(MAX_TIE_SKIP);
    for filter in [Filter::default(), on_host("web-01"), on_address(IP_V4)] {
        let text = statement(&filter, MAX_TIE_SKIP);
        assert!(text.contains("query_plan_optimize_lazy_materialization = 1, "));
        assert!(text.contains(&format!("query_plan_max_limit_for_lazy_materialization = {widest}, ")));
    }
    Ok(())
}


const LOG_PROBE: &str = "log probe";


#[derive(Clone, Default)]
struct Sink(Arc<Mutex<Vec<u8>>>);


impl Write for Sink {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


fn traced<Outcome>(call: impl FnOnce() -> Outcome) -> Result<(Outcome, String), Box<dyn std::error::Error>> {
    LazyLock::force(&ANCHOR);
    let sink = Sink::default();
    let held = sink.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || held.clone())
        .finish();
    let outcome = tracing::subscriber::with_default(subscriber, || {
        tracing::error!("log probe");
        call()
    });
    let bytes = sink.0.lock().unwrap_or_else(PoisonError::into_inner).clone();
    Ok((outcome, String::from_utf8(bytes)?))
}


#[test]
fn a_refused_line_never_shows_its_text() -> TestResult {
    let long = format!("{MARKER}{}", "m".repeat(MESSAGE_CUT));
    let torn = message_row(MARKER, 0)?;
    let half: Vec<u8> = torn.iter().copied().take(torn.len() - TWO).collect();
    let mut mistyped = row(FROM + 1, "h1");
    let object = mistyped.as_object_mut().ok_or("not an object")?;
    object.insert("out_message".to_owned(), json!(MARKER));
    object.insert("out_message_omitted".to_owned(), json!([MARKER]));
    for refused in [message_row(&long, 0)?, half, body_of(&[mistyped])] {
        assert!(String::from_utf8_lossy(&refused).contains(MARKER));
        let (outcome, logged) = traced(|| read_served(OK, "", refused))?;
        let error = outcome?.err().ok_or("accepted")?;
        assert!(logged.contains(LOG_PROBE) && !logged.contains(MARKER), "{logged}");
        assert_eq!(error, EventsError::Malformed);
        assert!(!format!("{error} {error:?}").contains(MARKER));
        assert!(std::error::Error::source(&error).is_none());
    }
    Ok(())
}


const CLICKHOUSE_CONFIG: &str = include_str!("../../../../deploy/compose/config/clickhouse-config.xml");


const DATASET_MAX: usize = 64;


const TEXT_MIN: usize = 3;


const TEXT_MAX: usize = 128;


const HOSTILE_TEXT: &str = "' OR 1=1 -- \\ {tenant:String} 100%_a*.\"`";


fn searching(machine: Option<Machine>, dataset: Option<&str>, text: Option<&str>) -> Filter {
    Filter {
        machine,
        dataset: dataset.map(str::to_owned),
        text: text.map(str::to_owned),
    }
}


fn every_filter() -> Vec<Filter> {
    [None, on_host("web-01").machine, on_address(IP_V4).machine]
        .into_iter()
        .flat_map(|machine| {
            [
                (None, None),
                (Some("linux.exec"), None),
                (None, Some("abc")),
                (Some("linux.exec"), Some("abc")),
            ]
            .map(|(dataset, text)| searching(machine.clone(), dataset, text))
        })
        .collect()
}


#[test]
fn a_source_is_a_short_plain_name() -> TestResult {
    let longest = "d".repeat(DATASET_MAX);
    for name in ["a", "linux.exec", "docker_x-1", "0", ".x", "_x", longest.as_str()] {
        assert_eq!(dataset_of(name)?, name);
    }
    let over = "d".repeat(DATASET_MAX + 1);
    for name in ["", "-x", "a b", "a/b", "a%", "\u{e9}", "a\n", "a'", over.as_str()] {
        assert_eq!(dataset_of(name), Err(EventsError::BadRequest), "{name:?}");
    }
    Ok(())
}


#[test]
fn a_searched_text_is_bounded_in_bytes_and_holds_no_control_character() -> TestResult {
    let (shortest, longest) = ("t".repeat(TEXT_MIN), "t".repeat(TEXT_MAX));
    let widest = "\u{e9}".repeat(TEXT_MAX / TWO);
    for text in [
        shortest.as_str(),
        longest.as_str(),
        widest.as_str(),
        "100%_a",
        "   ",
        "\u{e9}t",
        HOSTILE_TEXT,
    ] {
        assert_eq!(text_of(text)?, text);
    }
    let (short, over, wide) = ("t".repeat(TEXT_MIN - 1), "t".repeat(TEXT_MAX + 1), format!("{widest}t"));
    for text in [
        "",
        &short,
        &over,
        &wide,
        "\u{e9}",
        "abc\u{0}",
        "a\nbc",
        "a\tbc",
        "abc\u{1b}[m",
        "abc\u{7f}",
        "abc\u{85}",
    ] {
        assert_eq!(text_of(text), Err(EventsError::BadRequest), "{text:?}");
    }
    Ok(())
}


#[test]
fn a_body_names_its_parts_once_and_nothing_else() -> TestResult {
    assert_eq!(parse_search(b"{}")?, parse_query(None)?);
    let full = parse_search(br#"{"window":"6h","host":"web-01","dataset":"linux.exec","text":"100%_a","cursor":"1.2.3"}"#)?;
    assert_eq!(
        (full.window_ms, full.cursor.map(|found| found.skip)),
        (WINDOW_TABLE[TWO].1, Some(THREE as u32))
    );
    assert_eq!(full.filter, searching(on_host("web-01").machine, Some("linux.exec"), Some("100%_a")));
    let address = parse_search(br#"{"ip":"2001:db8::1","dataset":"linux.exec","text":"abc"}"#)?;
    assert_eq!(address.filter, searching(on_address(IP_V6).machine, Some("linux.exec"), Some("abc")));
    let refused: Vec<&[u8]> = vec![
        b"",
        b"abc",
        b"\"abc\"",
        b"{",
        b"{} {}",
        br#"{"text":"ab"}"#,
        br#"{"text":""}"#,
        br#"{"text":5}"#,
        br#"{"text":["abc"]}"#,
        br#"{"text":"abc\u0000"}"#,
        br#"{"text":"abc\ud800"}"#,
        b"{\"text\":\"abc\xff\"}",
        br#"{"text":"abc","text":"abd"}"#,
        br#"{"dataset":"-x"}"#,
        br#"{"dataset":"x","dataset":"y"}"#,
        br#"{"text":"abc","tenant":"b"}"#,
        br#"{"text":"abc","limit":"999"}"#,
        br#"{"host":"web-01","ip":"192.0.2.1"}"#,
        br#"{"ip":"192.0.2.1","cursor":"1.2.3","text":"abc"}"#,
        br#"{"window":"2h"}"#,
    ];
    for body in refused {
        assert_eq!(parse_search(body), Err(EventsError::BadRequest), "{}", String::from_utf8_lossy(body));
    }
    Ok(())
}


#[test]
fn a_filter_over_its_bounds_reads_nothing() -> TestResult {
    let (listener, port) = bound()?;
    let long_text = "t".repeat(OVER_URL);
    let refused = [
        on_host(&"h".repeat(HOST_MAX + 1)),
        searching(None, Some(&"d".repeat(DATASET_MAX + 1)), None),
        searching(None, None, Some(&"t".repeat(TEXT_MAX + 1))),
        searching(None, None, Some(&long_text)),
    ];
    for filter in refused {
        assert_eq!(check_lengths(&filter), Err(EventsError::BadRequest));
        let asked = EventsRequest { cursor: cursor(), filter };
        assert_eq!(read_at(port, &asked, TENANT, LONG), Err(EventsError::BadRequest));
    }
    assert!(untouched(&listener)?);
    let widest = searching(
        on_host(&"h".repeat(HOST_MAX)).machine,
        Some(&"d".repeat(DATASET_MAX)),
        Some(&"t".repeat(TEXT_MAX)),
    );
    assert_eq!(check_lengths(&widest), Ok(()));
    Ok(())
}


/// ClickHouse hides what follows the function and what it says of the parameter `text`: another name or function writes the searched text in its log.
#[test]
fn the_statement_of_a_text_is_the_one_the_log_of_the_server_hides() -> TestResult {
    let rules: Vec<&str> = CLICKHOUSE_CONFIG
        .lines()
        .filter_map(|line| line.trim().strip_prefix("<regexp>")?.strip_suffix("</regexp>"))
        .collect();
    assert_eq!(
        rules,
        [
            r"(?s)[Vv]alue .* cannot be parsed as String for query parameter 'text'.*",
            r"(?s)positionCaseInsensitive\(.*"
        ]
    );
    for filter in every_filter() {
        let text = statement(&filter, 0);
        let hidden = text.split_once("positionCaseInsensitive(");
        assert_eq!(hidden.is_some(), filter.text.is_some());
        assert_eq!(text.matches("{text:String}").count(), usize::from(filter.text.is_some()));
        assert!(hidden.is_none_or(|(shown, rest)| !shown.contains("{text:") && rest.starts_with("`message`, {text:String}) > 0\nORDER BY ")));
    }
    Ok(())
}


#[test]
fn every_part_is_one_more_condition_beside_the_tenant() -> TestResult {
    for filter in every_filter() {
        let text = statement(&filter, 0);
        let (_, rest) = text.split_once("\nFROM events").ok_or("no table")?;
        let (conditions, _) = rest.split_once("\nORDER BY ").ok_or("no order")?;
        let (first, kept) = conditions.split_once("\nWHERE tenant = {tenant:String}\nAND ").ok_or("no tenant")?;
        let hosted = matches!(filter.machine, Some(Machine::Host(_)));
        let expected = match (hosted, filter.dataset.is_some()) {
            (false, false) => "",
            (true, false) => "\nPREWHERE `host.name` = {host:String}",
            (false, true) => "\nPREWHERE `event.dataset` = {dataset:String}",
            (true, true) => "\nPREWHERE `host.name` = {host:String} AND `event.dataset` = {dataset:String}",
        };
        assert_eq!(first, expected);
        assert!(
            !kept.contains(" OR ") && kept.split('\n').skip(1).all(|line| line.starts_with("AND ")),
            "{kept}"
        );
        assert_eq!(
            kept.ends_with("\nAND positionCaseInsensitive(`message`, {text:String}) > 0"),
            filter.text.is_some()
        );
        let bare = statement(&searching(filter.machine.clone(), None, None), 0);
        let sorted = |shown: &str| {
            shown
                .split_once("\nORDER BY ")?
                .1
                .split_once(" SETTINGS ")
                .map(|(order, _)| order.to_owned())
        };
        assert!(sorted(&bare).is_some());
        assert_eq!(sorted(&text), sorted(&bare));
    }
    Ok(())
}


#[test]
fn a_search_sends_its_parts_as_typed_values_and_never_in_the_statement() -> TestResult {
    for machine in [None, on_host("web-01").machine, on_address(IP_V4).machine] {
        let filter = searching(machine, Some("linux.exec"), Some(HOSTILE_TEXT));
        let (port, handle) = served(OK, "", Vec::new())?;
        let asked = EventsRequest { cursor: cursor(), filter };
        assert!(read_at(port, &asked, TENANT, LONG)?.is_empty());
        let seen = finished(handle)?;
        assert_eq!(param(&seen, "param_tenant")?, TENANT);
        assert_eq!(param(&seen, "param_dataset")?, "linux.exec");
        assert_eq!(param(&seen, "param_text")?, HOSTILE_TEXT.replace('\\', "\\\\"));
        let (_, text) = seen.split_once("\r\n\r\n").ok_or("no body")?;
        assert_eq!(text, statement(&asked.filter, 0));
        assert!(!text.contains("1=1") && !text.contains("linux.exec"));
    }
    let (port, handle) = served(OK, "", Vec::new())?;
    assert!(read_at(port, &request(None, 0), TENANT, LONG)?.is_empty());
    let seen = finished(handle)?;
    assert!(sent_params(&seen)?
        .iter()
        .all(|(name, _)| name != "param_text" && name != "param_dataset"));
    Ok(())
}


#[test]
fn a_searched_text_is_in_no_error_and_no_log_when_the_read_is_stopped() -> TestResult {
    let refusal = "X-ClickHouse-Exception-Code: 307\r\nX-ClickHouse-Exception-Message: SERVER-MARKER-91c4\r\n";
    let asked = EventsRequest {
        cursor: cursor(),
        filter: searching(None, None, Some(MARKER)),
    };
    let (port, handle) = served(FAILED, refusal, MARKER.as_bytes().to_vec())?;
    let (outcome, logged) = traced(|| read_at(port, &asked, TENANT, LONG))?;
    assert!(finished(handle)?.contains(MARKER));
    let error = outcome.err().ok_or("accepted")?;
    assert_eq!(error, EventsError::ReadLimit(LimitKind::Bytes));
    assert!(!format!("{error} {error:?}").contains(MARKER));
    assert!(logged.contains(LOG_PROBE) && !logged.contains(MARKER), "{logged}");
    Ok(())
}
