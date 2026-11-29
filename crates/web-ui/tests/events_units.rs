#[path = "support/types.rs"]
mod types;


use types::TestResult;
use web_ui::api::{
    check_events, events_number, events_path, events_window, scan_events, unreadable_failure, valid_events_cursor, valid_events_host,
    DEFAULT_EVENTS_WINDOW, EVENTS_ITEMS, MAX_EVENTS_HOST_BYTES, MAX_EVENT_CATEGORIES,
};
use web_ui::error::ApiFailure;
use web_ui::model::{EventsPageView, EventsQuery, Language};
use web_ui::pages::events_time;


const TIME_DIGITS: usize = 13;


const CURSOR_BYTES: usize = 32;


const PADDING: usize = 28;


const UNPROCESSABLE: u16 = 422;


const SAMPLE_MS: i64 = 1_772_000_000_123;


fn page_with_cursor(cursor: Option<&str>) -> EventsPageView {
    EventsPageView {
        items: Vec::new(),
        next_cursor: cursor.map(str::to_owned),
        tie_overflow: false,
        from_ms: 0,
        before_ms: 1,
    }
}


fn item_with_categories(count: usize) -> String {
    let categories = vec!["\"a\""; count].join(",");
    format!("{{\"category\":[{categories}]}}")
}


#[test]
fn the_windows_are_the_four_fixed_names() -> TestResult {
    for name in ["15m", "1h", "6h", "24h"] {
        assert_eq!(events_window(name), Some(name));
    }
    for bad in ["", "1H", "2h", "1h ", "60m", "7d"] {
        assert_eq!(events_window(bad), None, "{bad}");
    }
    assert_eq!(events_window(DEFAULT_EVENTS_WINDOW), Some("1h"));
    Ok(())
}


#[test]
fn the_host_grammar_is_the_api_grammar() -> TestResult {
    for good in ["a", "srv-1", "a.b_c-d", "0host", "A"] {
        assert!(valid_events_host(good), "{good}");
    }
    assert!(valid_events_host(&"a".repeat(MAX_EVENTS_HOST_BYTES)));
    for bad in ["", "-x", ".a", "_a", "a b", "a/b", "h\u{e9}", "\u{ff21}", "a\n", "a*", "a%41"] {
        assert!(!valid_events_host(bad), "{bad}");
    }
    assert!(!valid_events_host(&"a".repeat(MAX_EVENTS_HOST_BYTES + 1)));
    Ok(())
}


#[test]
fn the_cursor_grammar_is_the_api_grammar() -> TestResult {
    for good in [
        "0.0.0",
        "1771996400000.1772000000123.1",
        "0.86400000.1000",
        "9999999999999.9999999999999.0",
        "1.1.0",
        "1000.86401000.0",
    ] {
        assert!(valid_events_cursor(good), "{good}");
    }
    for bad in [
        "",
        "0",
        "0.0",
        "0.0.0.0",
        "01.2.3",
        "-1.2.3",
        "+1.2.3",
        "1.2. 3",
        "\u{661}.2.3",
        "5.4.0",
        "0.86400001.0",
        "0.1.1001",
        "0.1.00",
        "0.1.12345",
        "1.2.",
        ".1.2",
        "1..2",
        "a.b.c",
        "1.2.3 ",
        "12345678901234.12345678901234.0",
        "0.1.1e3",
        "0x1.2.3",
    ] {
        assert!(!valid_events_cursor(bad), "{bad}");
    }
    let widest = format!("{}.{}.0", "1".repeat(TIME_DIGITS), "1".repeat(TIME_DIGITS));
    assert!(widest.len() <= CURSOR_BYTES && valid_events_cursor(&widest));
    Ok(())
}


#[test]
fn a_cursor_longer_than_32_bytes_is_refused_even_when_every_part_is_canonical() -> TestResult {
    let over = "1.2.3".to_owned() + &" ".repeat(PADDING);
    assert!(over.len() > CURSOR_BYTES && !valid_events_cursor(&over));
    assert_eq!(events_number("0", TIME_DIGITS), Some(0));
    assert_eq!(events_number("00", TIME_DIGITS), None);
    assert_eq!(events_number("", TIME_DIGITS), None);
    assert_eq!(events_number("12", 1), None);
    assert_eq!(events_number("1a", TIME_DIGITS), None);
    Ok(())
}


#[test]
fn the_api_path_carries_a_window_or_a_cursor_and_the_host() -> TestResult {
    let first = EventsQuery {
        window: "6h",
        host: None,
        cursor: None,
    };
    assert_eq!(events_path(&first), "events/search?window=6h");
    let hosted = EventsQuery {
        host: Some("srv-1".to_owned()),
        ..first.clone()
    };
    assert_eq!(events_path(&hosted), "events/search?window=6h&host=srv-1");
    let walked = EventsQuery {
        cursor: Some("1.2.3".to_owned()),
        ..hosted
    };
    assert_eq!(events_path(&walked), "events/search?cursor=1.2.3&host=srv-1");
    Ok(())
}


#[test]
fn the_pre_scan_counts_items_and_categories_before_any_typed_value() -> TestResult {
    let page = |items: usize, categories: usize| {
        let one = item_with_categories(categories);
        format!("{{\"items\":[{}]}}", vec![one; items].join(","))
    };
    scan_events(page(EVENTS_ITEMS, MAX_EVENT_CATEGORIES).as_bytes())?;
    scan_events(page(0, 0).as_bytes())?;
    assert!(matches!(
        scan_events(page(EVENTS_ITEMS + 1, 0).as_bytes()),
        Err(ApiFailure::Malformed("too many items"))
    ));
    assert!(matches!(
        scan_events(page(1, MAX_EVENT_CATEGORIES + 1).as_bytes()),
        Err(ApiFailure::Malformed("too many categories"))
    ));
    assert!(matches!(
        scan_events(page(EVENTS_ITEMS, MAX_EVENT_CATEGORIES + 1).as_bytes()),
        Err(ApiFailure::Malformed("too many categories"))
    ));
    assert!(matches!(scan_events(b"{\"items\":[{}]}"), Err(ApiFailure::Json { .. })));
    assert!(matches!(scan_events(b"[]"), Err(ApiFailure::Json { .. })));
    Ok(())
}


#[test]
fn a_forged_next_cursor_is_malformed() -> TestResult {
    assert!(check_events(&page_with_cursor(None)).is_ok());
    assert!(check_events(&page_with_cursor(Some("1.2.3"))).is_ok());
    for bad in ["", "bad", "2.1.0", "1.2.1001", "01.2.3", "1.2.3\n"] {
        assert!(
            matches!(check_events(&page_with_cursor(Some(bad))), Err(ApiFailure::Malformed("cursor"))),
            "{bad}"
        );
    }
    Ok(())
}


#[test]
fn a_422_read_limit_is_named_and_any_other_422_stays_a_status() -> TestResult {
    let limit = br#"{"error":{"code":"read_limit","message":"x","kind":"rows"}}"#;
    assert!(matches!(unreadable_failure(limit), ApiFailure::ReadLimit));
    let unreadable = br#"{"error":{"code":"unreadable_alert","message":"x"}}"#;
    assert!(matches!(unreadable_failure(unreadable), ApiFailure::Unreadable));
    let other = br#"{"error":{"code":"other","message":"x"}}"#;
    assert!(matches!(unreadable_failure(other), ApiFailure::Status(UNPROCESSABLE)));
    assert!(matches!(unreadable_failure(b"not json"), ApiFailure::Status(UNPROCESSABLE)));
    Ok(())
}


#[test]
fn a_time_is_utc_with_milliseconds_and_out_of_range_is_unknown() -> TestResult {
    assert_eq!(events_time(Language::English, 0), "1970-01-01T00:00:00.000Z");
    assert_eq!(events_time(Language::English, SAMPLE_MS), "2026-02-25T06:13:20.123Z");
    assert_eq!(events_time(Language::English, -1), "1969-12-31T23:59:59.999Z");
    assert_eq!(events_time(Language::English, i64::MAX), "unknown");
    assert_eq!(events_time(Language::French, i64::MIN), events_time(Language::French, i64::MAX));
    Ok(())
}
