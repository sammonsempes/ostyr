use crate::types::TestResult;
use intel_feeds::config::ClickhouseConfig;
use intel_feeds::limits::{HEX_CHARS_PER_BYTE, MAX_RETRO_VALUES, MAX_RETRO_VALUE_BYTES};
use intel_feeds::retro::{
    canonical_ip_value, hex_item_valid, hex_of, prepare_values, retro_run_for, statements, statements_for, value_grammar, values_array, RefusedValue,
    RetroError, RetroReply, RetroRequest, RetroRun, RetroSettings, ValueRefusal, ORDER_FOR_VALUES, ORDER_SCHEDULED,
};
use siem_ingest::error::InsertClass;
use std::cell::RefCell;
use std::collections::VecDeque;
use std::io::Cursor;
use std::time::Duration;
use time::macros::datetime;
use time::OffsetDateTime;
use ureq::http::StatusCode;


const START: OffsetDateTime = datetime!(2026-11-03 00:00:00 UTC);


const END: OffsetDateTime = datetime!(2026-11-03 12:00:00 UTC);


const DICTIONARY_PORT: u16 = 9440;


const TIMEOUT_MS: u64 = 5_000;


const MATCHES: usize = 3;


const EXEC_SECONDS: u32 = 30;


const READ_ROWS: u64 = 1_000_000;


const GROUP_ROWS: u64 = 10_000;


const FIFTH_REQUEST: usize = 4;


const FORTY_FOUR: usize = 44;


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


fn settings() -> RetroSettings {
    RetroSettings {
        reader: ClickhouseConfig {
            url: "http://127.0.0.1:8123".to_owned(),
            user: "retro_reader".to_owned(),
            password_file: "/nonexistent/password".into(),
            ca_file: None,
            database: "ostyr".to_owned(),
            table: "iocs".to_owned(),
            dictionary: "ioc_trie".to_owned(),
            dictionary_user: "ostyr_dict".to_owned(),
            dictionary_port: DICTIONARY_PORT,
            timeout_ms: TIMEOUT_MS,
            tenant: "tenant-a".to_owned(),
        },
        events_database: "ostyr".to_owned(),
        events_table: "events".to_owned(),
        max_matches: MATCHES,
        max_execution_seconds: EXEC_SECONDS,
        max_rows_to_read: READ_ROWS,
        max_rows_to_group_by: GROUP_ROWS,
    }
}


fn text(body: &str) -> Result<RetroReply, RetroError> {
    Ok(RetroReply {
        status: StatusCode::OK,
        code: None,
        body: Box::new(Cursor::new(body.as_bytes().to_vec())),
    })
}


fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| (*item).to_owned()).collect()
}


fn run_for(values_hex: &[String], start: OffsetDateTime, end: OffsetDateTime) -> (Result<RetroRun, RetroError>, Vec<RetroRequest>) {
    let replies = RefCell::new(VecDeque::from(vec![
        text(&format!("{}\n", CLEAN_NAMES.join("\n"))),
        text("0\n"),
        text("0\n"),
        text(""),
    ]));
    let seen = RefCell::new(Vec::new());
    let result = retro_run_for(&settings(), values_hex, start, end, None, &|| Duration::ZERO, &|request| {
        seen.borrow_mut().push(request.clone());
        replies
            .borrow_mut()
            .pop_front()
            .unwrap_or(Err(RetroError::Refused(InsertClass::Rejected)))
    });
    (result, seen.into_inner())
}


#[test]
fn each_ip_form_is_the_hex_of_its_canonical_bytes() -> TestResult {
    let prepared = prepare_values(&strings(&["1.2.3.4", "2001:db8::1", "10.1.0.0/8", "2001:db8::/32", "::ffff:1.2.3.4"]))?;
    assert_eq!(
        prepared.hex,
        strings(&[
            "312e322e332e34",
            "323030313a6462383a3a31",
            "31302e302e302e302f38",
            "323030313a6462383a3a2f3332",
            "312e322e332e34"
        ])
    );
    assert!(prepared.refused.is_empty());
    assert_eq!(hex_of("a/1"), "612f31");
    Ok(())
}


#[test]
fn a_hostile_value_is_refused_alone_and_the_others_proceed() -> TestResult {
    let long = "1".repeat(FORTY_FOUR);
    let hostile = [
        "a'b",
        "a\\b",
        "]",
        "}",
        "\0",
        "1.2.3.4\n",
        "A",
        "",
        long.as_str(),
        "1.2.3.4 ",
        "'; DROP TABLE x; --",
    ];
    let mut values = strings(&hostile);
    values.push("5.6.7.8".to_owned());
    let prepared = prepare_values(&values)?;
    assert_eq!(prepared.hex, strings(&["352e362e372e38"]));
    assert_eq!(prepared.refused.len(), hostile.len());
    assert!(prepared.refused.iter().all(|refused| refused.reason == ValueRefusal::Grammar));
    assert_eq!(
        prepared.refused.first(),
        Some(&RefusedValue {
            index: 0,
            reason: ValueRefusal::Grammar
        })
    );
    Ok(())
}


#[test]
fn the_grammar_is_the_ascii_allowlist_of_at_most_43_bytes() -> TestResult {
    assert!(value_grammar(&"1".repeat(MAX_RETRO_VALUE_BYTES)));
    assert!(!value_grammar(&"1".repeat(MAX_RETRO_VALUE_BYTES + 1)));
    assert!(!value_grammar(""));
    assert!(value_grammar("0123456789abcdef.:/"));
    assert!(!value_grammar("g"));
    Ok(())
}


#[test]
fn a_value_that_is_no_ip_or_not_canonical_is_named_by_reason() -> TestResult {
    assert_eq!(canonical_ip_value("deadbeef"), Err(ValueRefusal::NotIp));
    assert_eq!(canonical_ip_value("abc.def"), Err(ValueRefusal::NotIp));
    assert_eq!(canonical_ip_value("1.0.0.0/4"), Err(ValueRefusal::Canonical));
    assert_eq!(canonical_ip_value("1.2.3.4/99"), Err(ValueRefusal::Canonical));
    assert_eq!(canonical_ip_value("1.2.3.4"), Ok("1.2.3.4".to_owned()));
    let prepared = prepare_values(&strings(&["deadbeef", "1.0.0.0/4", "1.2.3.4"]))?;
    assert_eq!(prepared.hex.len(), 1);
    assert_eq!(
        prepared.refused,
        vec![
            RefusedValue {
                index: 0,
                reason: ValueRefusal::NotIp
            },
            RefusedValue {
                index: 1,
                reason: ValueRefusal::Canonical
            }
        ]
    );
    Ok(())
}


#[test]
fn over_the_count_bound_is_a_named_error() -> TestResult {
    let many = vec!["1.2.3.4".to_owned(); MAX_RETRO_VALUES + 1];
    assert!(matches!(prepare_values(&many), Err(RetroError::TooManyValues(MAX_RETRO_VALUES))));
    let allowed = vec!["1.2.3.4".to_owned(); MAX_RETRO_VALUES];
    assert_eq!(prepare_values(&allowed)?.hex.len(), MAX_RETRO_VALUES);
    let hex = vec!["31".to_owned(); MAX_RETRO_VALUES + 1];
    assert!(matches!(
        statements_for(&settings(), &hex),
        Err(RetroError::TooManyValues(MAX_RETRO_VALUES))
    ));
    let (result, seen) = run_for(&hex, START, END);
    assert!(matches!(result, Err(RetroError::TooManyValues(_))));
    assert!(seen.is_empty());
    Ok(())
}


#[test]
fn an_empty_list_is_named_and_sends_nothing() -> TestResult {
    assert!(matches!(statements_for(&settings(), &[]), Err(RetroError::NoValues)));
    let (result, seen) = run_for(&[], START, END);
    assert!(matches!(result, Err(RetroError::NoValues)));
    assert!(seen.is_empty());
    assert!(prepare_values(&[])?.hex.is_empty());
    Ok(())
}


#[test]
fn only_hex_items_reach_the_statement() -> TestResult {
    assert!(hex_item_valid("312e"));
    assert!(hex_item_valid(&"a".repeat(MAX_RETRO_VALUE_BYTES * HEX_CHARS_PER_BYTE)));
    assert!(!hex_item_valid(
        &"a".repeat(MAX_RETRO_VALUE_BYTES * HEX_CHARS_PER_BYTE + HEX_CHARS_PER_BYTE)
    ));
    assert!(!hex_item_valid(""));
    assert!(!hex_item_valid("abc"));
    assert!(!hex_item_valid("AB"));
    assert!(!hex_item_valid("a'"));
    for bad in ["a'b", "zz", "31\\", "31]", "31}", "31\0", "31\n", "4A"] {
        let found = statements_for(&settings(), &strings(&["31", bad]));
        assert!(matches!(found, Err(RetroError::ValueHex(MAX_RETRO_VALUE_BYTES))), "{bad:?}");
        let (result, seen) = run_for(&strings(&["31", bad]), START, END);
        assert!(matches!(result, Err(RetroError::ValueHex(_))));
        assert!(seen.is_empty());
    }
    Ok(())
}


#[test]
fn the_statement_filters_by_hex_and_orders_the_prefix() -> TestResult {
    let scheduled = statements(&settings(), 0)?;
    let restricted = statements_for(&settings(), &strings(&["312e322e332e34"]))?;
    assert!(restricted
        .matches
        .contains("WHERE dictHas('ostyr.ioc_trie', `key`) AND has(arrayMap(x -> unhex(x), {values_hex:Array(String)}), dictGet('ostyr.ioc_trie', 'indicator', `key`))"));
    assert!(restricted
        .matches
        .contains(&format!("ORDER BY {ORDER_FOR_VALUES} LIMIT {{limit:UInt64}} SETTINGS")));
    assert!(scheduled.matches.contains(&format!("ORDER BY {ORDER_SCHEDULED} LIMIT 20 BY")));
    assert_eq!(
        ORDER_FOR_VALUES,
        "`foreign` DESC, `indicator`, `first_time`, `matched_ip`, `direction`, `host`"
    );
    assert!(!scheduled.matches.contains("values_hex"));
    assert_eq!(restricted.changed, scheduled.changed);
    assert_eq!(restricted.foreign, scheduled.foreign);
    assert_eq!(restricted.not_an_ip, scheduled.not_an_ip);
    assert!(restricted.matches.contains("`tenant` = {tenant:String}"));
    Ok(())
}


#[test]
fn a_bad_identifier_is_a_statement_error() -> TestResult {
    let mut bad = settings();
    bad.reader.dictionary = "x`y".to_owned();
    assert!(matches!(statements_for(&bad, &strings(&["31"])), Err(RetroError::Statement(_))));
    Ok(())
}


#[test]
fn the_array_is_plain_quoted_hex() -> TestResult {
    assert_eq!(values_array(&strings(&["31", "ab"])), "['31','ab']");
    assert_eq!(values_array(&[]), "[]");
    Ok(())
}


#[test]
fn the_run_sends_the_array_only_with_the_match_query() -> TestResult {
    let (result, seen) = run_for(&strings(&["312e322e332e34", "ab"]), START, END);
    let run = result?;
    assert_eq!(run.summary.groups, 0);
    assert_eq!(seen.len(), FIFTH_REQUEST);
    let carrying: Vec<usize> = seen
        .iter()
        .enumerate()
        .filter(|(_, request)| request.params.iter().any(|(name, _)| *name == "values_hex"))
        .map(|(index, _)| index)
        .collect();
    assert_eq!(carrying, vec![FIFTH_REQUEST - 1]);
    let last = seen.get(FIFTH_REQUEST - 1).ok_or("no match request")?;
    assert!(last.params.contains(&("values_hex", "['312e322e332e34','ab']".to_owned())));
    assert!(last.params.contains(&("tenant", "tenant-a".to_owned())));
    assert!(!last.statement.contains("312e322e332e34"));
    Ok(())
}


#[test]
fn an_empty_window_is_refused_before_any_request() -> TestResult {
    let (result, seen) = run_for(&strings(&["31"]), END, START);
    assert!(matches!(result, Err(RetroError::Window)));
    assert!(seen.is_empty());
    Ok(())
}


#[test]
fn settings_out_of_range_are_refused_before_the_values() -> TestResult {
    let mut bad = settings();
    bad.max_matches = 0;
    let result = retro_run_for(&bad, &[], START, END, None, &|| Duration::ZERO, &|_| {
        Err(RetroError::Refused(InsertClass::Rejected))
    });
    assert!(matches!(result, Err(RetroError::Settings(_))));
    Ok(())
}


#[test]
fn a_hunt_ignores_no_network_and_sends_four_requests() -> TestResult {
    let values = strings(&["31302e302e302e35"]);
    let (result, seen) = run_for(&values, START, END);
    let run = result?;
    assert_eq!(seen.len(), FIFTH_REQUEST);
    assert_eq!(
        (run.summary.ignored, run.summary.indicators_matched, run.summary.cut.len()),
        (Some(0), None, 0)
    );
    let found = statements_for(&settings(), &values)?;
    assert_eq!(found.ignored, None);
    let expected = include_str!("../fixtures/retro_hunt_match.sql").trim_end();
    assert_eq!(found.matches, expected);
    assert!(seen
        .iter()
        .all(|request| request.params.iter().all(|(name, _)| *name != "ignored") && !request.statement.contains("isIPAddressInRange")));
    Ok(())
}
