#[path = "common/logging.rs"]
mod logging;
#[path = "common/types.rs"]
mod types;


use ecs_normalise::caddy::{
    address_of, bad_label, host_domain, method_of, number, parse_caddy, path_of, status_of, strip_port, time_from_seconds, ACCESS_LOGGER_FULL,
    MAX_METHOD_CHARS,
};
use ecs_normalise::cli::{parse_format, run_reporting};
use ecs_normalise::convert::Outcome;
use ecs_normalise::error::{CaddyError, NormaliseError};
use ecs_normalise::stream::{decode_caddy, normalise_stream_capped, normalise_stream_format, Counts, Format, RawLine, MAX_LINE_BYTES};
use ecs_normalise::suricata::MAX_FIELD_CHARS;
use logging::capture_dispatch;
use serde_json::value::RawValue;
use serde_json::Value;
use std::error::Error;
use std::io::Write;
use std::process::ExitCode;
use std::sync::{Arc, Mutex, PoisonError};
use tracing_subscriber::fmt::writer::BoxMakeWriter;
use types::TestResult;


const CASES: [(&str, &str); 3] = [
    (include_str!("fixtures/caddy_ok.json"), include_str!("snapshots/caddy_ok.json")),
    (
        include_str!("fixtures/caddy_appsec_block.json"),
        include_str!("snapshots/caddy_appsec_block.json"),
    ),
    (
        include_str!("fixtures/caddy_bouncer_block.json"),
        include_str!("snapshots/caddy_bouncer_block.json"),
    ),
];


const CASE_COUNT: u64 = 3;


const BIG_CAP: u64 = 8_388_608;


const MARKER: &str = "MARKER-7f3a91";


const LABEL_BYTES: usize = 2;


const CUT_FACTOR: usize = 2;


const TS_ONE: f64 = 1.0;


const TS_HALF: f64 = 0.5;


const TS_ZERO: f64 = 0.0;


const BAD_BYTE: u8 = 0xff;


const PATH_BYTES: usize = 65_536;


const HEADER_ENTRIES: usize = 140_000;


const HOST_LABELS_BYTES: usize = 500_000;


const NESTING: usize = 100_000;


const LONG_TEXT: usize = 1_000;


const DEEP_STATUS: &str = "99999999999";


const U64_MAX: &str = "18446744073709551615";


const U64_OVER: &str = "18446744073709551616";


const LAST_SECOND: &str = "253402300799";


const NEXT_SECOND: &str = "253402300800";


const MIN_OK_STATUS: u64 = 100;


const MAX_OK_STATUS: u64 = 599;


const FIRST_FAILURE: u64 = 400;


const BELOW_MIN: u64 = 99;


const ABOVE_MAX: u64 = 600;


fn request(body: &str) -> String {
    format!("{{\"logger\":\"{ACCESS_LOGGER_FULL}\",\"ts\":1797046360.5,\"request\":{{{body}}}}}")
}


fn with_tail(request_body: &str, tail: &str) -> String {
    format!("{{\"logger\":\"{ACCESS_LOGGER_FULL}\",\"ts\":1797046360.5,\"request\":{{{request_body}}}{tail}}}")
}


fn run(input: &str, cap: u64) -> Result<(String, Counts), Box<dyn Error>> {
    let mut out = Vec::new();
    let mut reader = input.as_bytes();
    let counts = normalise_stream_capped(&mut reader, &mut out, cap, Format::Caddy)?;
    Ok((String::from_utf8(out)?, counts))
}


fn one(line: &str) -> Result<Value, Box<dyn Error>> {
    let (out, counts) = run(&format!("{line}\n"), BIG_CAP)?;
    assert_eq!(counts.processed, 1, "{out} {counts:?}");
    Ok(serde_json::from_str(&out)?)
}


fn refused(line: &str) -> Result<(), Box<dyn Error>> {
    let (out, counts) = run(&format!("{line}\n"), BIG_CAP)?;
    assert_eq!(
        (out.as_str(), counts),
        (
            "",
            Counts {
                malformed: 1,
                ..Counts::default()
            }
        )
    );
    Ok(())
}


fn text<'a>(value: &'a Value, pointer: &str) -> Option<&'a str> {
    value.pointer(pointer).and_then(Value::as_str)
}


fn raw(json: &str) -> Result<Box<RawValue>, Box<dyn Error>> {
    Ok(RawValue::from_string(json.to_string())?)
}


fn padded(base: &str, total: usize) -> Result<String, Box<dyn Error>> {
    let stem = base.strip_suffix('}').ok_or("no closing brace")?;
    let fixed = stem.len() + "\"pad\":\"".len() + "\"}".len() + 1;
    let filler = "z".repeat(total.checked_sub(fixed).ok_or("base is longer than the total")?);
    Ok(format!("{stem},\"pad\":\"{filler}\"}}"))
}


fn host_of_bytes(bytes: usize) -> String {
    let mut host = "a.".repeat(bytes / LABEL_BYTES);
    host.push_str(&"a".repeat(bytes % LABEL_BYTES));
    host
}


#[test]
fn every_real_fixture_gives_its_snapshot() -> TestResult {
    let input: String = CASES.iter().map(|(fixture, _)| fixture.to_string()).collect();
    let mut out = Vec::new();
    let mut reader = input.as_bytes();
    let counts = normalise_stream_format(&mut reader, &mut out, Format::Caddy)?;
    let expected: String = CASES.iter().map(|(_, snapshot)| snapshot.to_string()).collect();
    assert_eq!(String::from_utf8(out)?, expected);
    assert_eq!(
        counts,
        Counts {
            processed: CASE_COUNT,
            ..Counts::default()
        }
    );
    Ok(())
}


#[test]
fn the_client_ip_is_preferred_to_the_remote_ip() -> TestResult {
    let value = one(&request("\"remote_ip\":\"10.0.0.1\",\"client_ip\":\"192.0.2.7\""))?;
    assert_eq!(text(&value, "/source/ip"), Some("192.0.2.7"));
    Ok(())
}


#[test]
fn the_remote_ip_is_used_when_there_is_no_client_ip() -> TestResult {
    let value = one(&request("\"remote_ip\":\"10.0.0.1\""))?;
    assert_eq!(text(&value, "/source/ip"), Some("10.0.0.1"));
    assert!(value.pointer("/labels").is_none());
    Ok(())
}


#[test]
fn a_bad_client_ip_is_a_label_and_the_remote_ip_is_the_source() -> TestResult {
    let value = one(&request("\"remote_ip\":\"10.0.0.1\",\"client_ip\":\"::ffff:10.0.0.1%eth0\""))?;
    assert_eq!(text(&value, "/source/ip"), Some("10.0.0.1"));
    assert_eq!(text(&value, "/labels/caddy_bad_client_ip"), Some("::ffff:10.0.0.1%eth0"));
    Ok(())
}


#[test]
fn a_bad_remote_ip_alone_leaves_no_source_and_a_label() -> TestResult {
    let value = one(&request("\"remote_ip\":\"fe80::1%eth0\",\"method\":\"GET\""))?;
    assert!(value.pointer("/source").is_none());
    assert_eq!(text(&value, "/labels/caddy_bad_remote_ip"), Some("fe80::1%eth0"));
    assert_eq!(text(&value, "/event/action"), Some("GET"));
    Ok(())
}


#[test]
fn an_ipv4_mapped_client_address_is_printed_canonical() -> TestResult {
    let value_first = one(&request("\"client_ip\":\"::ffff:10.0.0.1\""))?;
    assert_eq!(text(&value_first, "/source/ip"), Some("10.0.0.1"));
    let value_second = one(&request("\"client_ip\":\"2001:db8::1\""))?;
    assert_eq!(text(&value_second, "/source/ip"), Some("2001:db8::1"));
    Ok(())
}


#[test]
fn a_long_bad_address_label_is_cleaned_and_cut() -> TestResult {
    let bad = format!("\\u001b{}", "9".repeat(LONG_TEXT));
    let value = one(&request(&format!("\"client_ip\":\"{bad}\"")))?;
    let label = text(&value, "/labels/caddy_bad_client_ip").ok_or("no label")?;
    assert!(label.starts_with('\u{FFFD}'), "{label}");
    assert!(label.ends_with(&format!("[cut, {} chars]", LONG_TEXT + 1)), "{label}");
    Ok(())
}


#[test]
fn headers_are_never_read() -> TestResult {
    let line = with_tail(
        &format!(
            "\"headers\":{{\"User-Agent\":[\"{MARKER}-ua\"],\"Referer\":[\"{MARKER}-ref\"],\"X-Api-Key\":[\"{MARKER}-key\"]}},\"host\":\"h.test\""
        ),
        &format!(",\"resp_headers\":{{\"Set-Cookie\":[\"{MARKER}-cookie\"]}},\"status\":200"),
    );
    let (out, counts) = run(&format!("{line}\n"), BIG_CAP)?;
    assert_eq!(counts.processed, 1);
    assert!(!out.contains(MARKER), "{out}");
    assert!(!out.contains("user_agent"), "{out}");
    Ok(())
}


#[test]
fn the_query_is_cut_from_the_path_and_never_kept() -> TestResult {
    let value = one(&request(&format!("\"uri\":\"/cb?code={MARKER}&state=x\"")))?;
    assert_eq!(text(&value, "/url/path"), Some("/cb"));
    assert_eq!(text(&value, "/url/original"), Some("/cb"));
    assert!(!value.to_string().contains(MARKER));
    assert_eq!(path_of("/a/b"), "/a/b");
    assert_eq!(path_of("/a?x=1?y"), "/a");
    Ok(())
}


#[test]
fn an_empty_path_or_host_leaves_no_url() -> TestResult {
    let value_first = one(&request("\"uri\":\"?only=query\",\"host\":\"\",\"proto\":\"\""))?;
    assert!(value_first.pointer("/url").is_none());
    assert!(value_first.pointer("/http").is_none());
    let value_second = one(&request("\"uri\":\"\""))?;
    assert!(value_second.pointer("/url").is_none());
    Ok(())
}


#[test]
fn a_uri_with_control_and_bidirectional_characters_is_cleaned() -> TestResult {
    let value = one(&request("\"uri\":\"/a\\u001b[31m\\u202e\\u0000b?q=1\""))?;
    assert_eq!(text(&value, "/url/path"), Some("/a\u{FFFD}[31m\u{FFFD}\u{FFFD}b"));
    Ok(())
}


#[test]
fn a_64_kib_path_is_cut_with_its_marker() -> TestResult {
    let value = one(&request(&format!("\"uri\":\"/{}\"", "p".repeat(PATH_BYTES))))?;
    let path = text(&value, "/url/path").ok_or("no path")?;
    assert!(path.ends_with(&format!("[cut, {} chars]", PATH_BYTES + 1)), "{}", path.len());
    assert!(path.chars().count() < MAX_FIELD_CHARS * CUT_FACTOR);
    Ok(())
}


#[test]
fn the_host_loses_its_port_and_its_case() -> TestResult {
    assert_eq!(strip_port("example.com:8443"), "example.com");
    assert_eq!(strip_port("example.com"), "example.com");
    assert_eq!(strip_port("[::1]:8443"), "[::1]");
    assert_eq!(strip_port("[::1"), "[::1");
    assert_eq!(strip_port("a:b:c"), "a:b:c");
    assert_eq!(host_domain("Example.COM:8443").as_deref(), Some("example.com"));
    assert_eq!(host_domain(":8443"), None);
    assert_eq!(host_domain(""), None);
    let value = one(&request("\"host\":\"[2001:DB8::1]:9443\""))?;
    assert_eq!(text(&value, "/url/domain"), Some("[2001:db8::1]"));
    Ok(())
}


#[test]
fn a_host_of_half_a_million_labels_is_cut() -> TestResult {
    let value = one(&request(&format!("\"host\":\"{}\"", host_of_bytes(HOST_LABELS_BYTES))))?;
    let domain = text(&value, "/url/domain").ok_or("no domain")?;
    assert!(domain.contains("[cut, "), "{}", domain.len());
    Ok(())
}


#[test]
fn a_host_with_trailing_or_wide_spaces_is_replaced_not_kept() -> TestResult {
    let trailing = one(&request("\"host\":\"admin.example \""))?;
    assert_eq!(text(&trailing, "/url/domain"), Some("admin.example\u{FFFD}"));
    let wide = one(&request("\"host\":\"a\\u3000b.example\""))?;
    assert_eq!(text(&wide, "/url/domain"), Some("a\u{FFFD}b.example"));
    Ok(())
}


#[test]
fn the_protocol_is_cleaned() -> TestResult {
    let value = one(&request("\"proto\":\"HTTP/\\u001b1.1\""))?;
    assert_eq!(text(&value, "/http/version"), Some("HTTP/\u{FFFD}1.1"));
    Ok(())
}


#[test]
fn the_method_is_a_short_token_or_a_label() -> TestResult {
    assert_eq!(method_of(None), (None, None));
    assert_eq!(method_of(Some("DELETE")), (Some("DELETE".to_string()), None));
    let long = "M".repeat(MAX_METHOD_CHARS + 1);
    let (method, label) = method_of(Some(&long));
    assert_eq!(method, None);
    assert_eq!(label.map(|(name, _)| name).as_deref(), Some("caddy_bad_method"));
    let exact = "M".repeat(MAX_METHOD_CHARS);
    assert_eq!(method_of(Some(&exact)).0.as_deref(), Some(exact.as_str()));
    assert_eq!(method_of(Some("")).0, None);
    assert_eq!(method_of(Some("GE T")).0, None);
    assert_eq!(method_of(Some("A-b_9")).0.as_deref(), Some("A-b_9"));
    let value = one(&request("\"method\":\"G\\u001bT\""))?;
    assert!(value.pointer("/event/action").is_none());
    assert_eq!(text(&value, "/labels/caddy_bad_method"), Some("G\u{FFFD}T"));
    Ok(())
}


#[test]
fn the_status_decides_the_outcome_and_a_bad_one_is_a_label() -> TestResult {
    let value_first = one(&with_tail("\"method\":\"GET\"", ",\"status\":399"))?;
    assert_eq!(text(&value_first, "/event/outcome"), Some("success"));
    let value_second = one(&with_tail("\"method\":\"GET\"", &format!(",\"status\":{FIRST_FAILURE}")))?;
    assert_eq!(text(&value_second, "/event/outcome"), Some("failure"));
    let value_third = one(&with_tail("\"method\":\"GET\"", &format!(",\"status\":{DEEP_STATUS}")))?;
    assert!(value_third.pointer("/event/outcome").is_none());
    assert!(value_third.pointer("/http/response").is_none());
    assert_eq!(text(&value_third, "/labels/caddy_bad_status"), Some(DEEP_STATUS));
    let value_fourth = one(&with_tail("\"method\":\"GET\"", ",\"status\":\"200\""))?;
    assert_eq!(text(&value_fourth, "/labels/caddy_bad_status"), Some("\"200\""));
    let value_fifth = one(&with_tail("\"method\":\"GET\"", ",\"status\":null"))?;
    assert!(value_fifth.pointer("/labels").is_none());
    Ok(())
}


#[test]
fn the_status_range_is_exactly_100_to_599() -> TestResult {
    assert_eq!(status_of(Some(&raw(&MIN_OK_STATUS.to_string())?)).0, Some(MIN_OK_STATUS));
    assert_eq!(status_of(Some(&raw(&MAX_OK_STATUS.to_string())?)).0, Some(MAX_OK_STATUS));
    assert_eq!(status_of(Some(&raw(&BELOW_MIN.to_string())?)).0, None);
    assert_eq!(status_of(Some(&raw(&ABOVE_MAX.to_string())?)).0, None);
    assert!(status_of(Some(&raw(&ABOVE_MAX.to_string())?)).1.is_some());
    assert_eq!(status_of(None), (None, None));
    Ok(())
}


#[test]
fn the_size_is_exact_or_a_label() -> TestResult {
    let value_first = one(&with_tail("\"method\":\"GET\"", &format!(",\"size\":{U64_MAX}")))?;
    assert_eq!(value_first.pointer("/http/response/body/bytes").and_then(Value::as_u64), Some(u64::MAX));
    for bad in [U64_OVER, "-1", "1.5", "1e3", "\"7\"", "[]"] {
        let value_second = one(&with_tail("\"method\":\"GET\"", &format!(",\"size\":{bad}")))?;
        assert!(value_second.pointer("/http/response").is_none(), "{bad}");
        assert_eq!(text(&value_second, "/labels/caddy_bad_size"), Some(bad), "{bad}");
    }
    let value_third = one(&with_tail("\"method\":\"GET\"", ",\"size\":0"))?;
    assert_eq!(value_third.pointer("/http/response/body/bytes").and_then(Value::as_u64), Some(0));
    assert_eq!(number("size", None), (None, None));
    Ok(())
}


#[test]
fn the_time_comes_from_ts_and_every_bad_value_is_refused_alone() -> TestResult {
    let good = request("\"method\":\"GET\"");
    let value_first = one(&good)?;
    assert_eq!(text(&value_first, "/@timestamp"), Some("2026-12-12T03:32:40.5Z"));
    let value_second = one(&format!("{{\"logger\":\"{ACCESS_LOGGER_FULL}\",\"ts\":0}}"))?;
    assert_eq!(text(&value_second, "/@timestamp"), Some("1970-01-01T00:00:00Z"));
    let value_third = one(&format!("{{\"logger\":\"{ACCESS_LOGGER_FULL}\",\"ts\":{LAST_SECOND}}}"))?;
    assert_eq!(text(&value_third, "/@timestamp"), Some("9999-12-31T23:59:59Z"));
    for bad in ["NaN", "1e999", "-1", "1e308", NEXT_SECOND, "-1e999", "\"5\"", "[1]", "null"] {
        let line = format!("{{\"logger\":\"{ACCESS_LOGGER_FULL}\",\"ts\":{bad}}}\n{good}\n");
        let (out, counts) = run(&line, BIG_CAP)?;
        assert_eq!(
            counts,
            Counts {
                processed: 1,
                malformed: 1,
                ..Counts::default()
            },
            "{bad}"
        );
        assert_eq!(out.lines().count(), 1, "{bad}");
    }
    Ok(())
}


#[test]
fn a_time_that_cannot_be_stored_is_time() -> TestResult {
    assert!(matches!(time_from_seconds(f64::NAN), Err(CaddyError::Time)));
    assert!(matches!(time_from_seconds(f64::INFINITY), Err(CaddyError::Time)));
    assert!(matches!(time_from_seconds(f64::NEG_INFINITY), Err(CaddyError::Time)));
    assert!(matches!(time_from_seconds(-TS_ONE), Err(CaddyError::Time)));
    assert!(matches!(time_from_seconds(-TS_HALF), Err(CaddyError::Time)));
    assert!(time_from_seconds(TS_ZERO).is_ok());
    assert!(time_from_seconds(-TS_ZERO).is_ok());
    Ok(())
}


#[test]
fn a_line_of_another_logger_is_unknown_with_a_fixed_name() -> TestResult {
    let other = format!("{{\"logger\":\"http.log.error.ostyr\",\"ts\":\"{MARKER}\",\"msg\":\"{MARKER}\"}}\n");
    let (out, counts) = run(&other, BIG_CAP)?;
    assert_eq!(out, "");
    assert_eq!(
        counts,
        Counts {
            unknown: 1,
            ..Counts::default()
        }
    );
    assert_eq!(parse_caddy(&other)?, Outcome::Unknown("caddy:other_logger".to_string()));
    assert_eq!(parse_caddy("{\"ts\":1}")?, Outcome::Unknown("caddy:other_logger".to_string()));
    assert_eq!(parse_caddy("{\"logger\":null}")?, Outcome::Unknown("caddy:other_logger".to_string()));
    refused(&format!("{{\"logger\":{{\"a\":\"{MARKER}\"}}}}"))?;
    refused("{\"logger\":7}")?;
    Ok(())
}


#[test]
fn a_missing_wrong_or_repeated_field_is_malformed() -> TestResult {
    refused(&format!("{{\"logger\":\"{ACCESS_LOGGER_FULL}\"}}"))?;
    refused(&format!("{{\"logger\":\"{ACCESS_LOGGER_FULL}\",\"ts\":1,\"ts\":2}}"))?;
    refused(&format!("{{\"logger\":\"{ACCESS_LOGGER_FULL}\",\"ts\":1,\"request\":\"{MARKER}\"}}"))?;
    refused(&format!(
        "{{\"logger\":\"{ACCESS_LOGGER_FULL}\",\"ts\":1,\"request\":[null,null,null,null,null,null]}}"
    ))?;
    refused(&format!(
        "{{\"logger\":\"{ACCESS_LOGGER_FULL}\",\"ts\":1,\"request\":{{\"host\":\"a\",\"host\":\"b\"}}}}"
    ))?;
    for field in ["remote_ip", "client_ip", "proto", "method", "host", "uri"] {
        refused(&request(&format!("\"{field}\":7")))?;
        refused(&request(&format!("\"{field}\":{{\"x\":\"{MARKER}\"}}")))?;
    }
    let value_first = one(&request("\"host\":null,\"uri\":null"))?;
    assert!(value_first.pointer("/url").is_none());
    let value_second = one(&format!("{{\"logger\":\"{ACCESS_LOGGER_FULL}\",\"ts\":1,\"request\":null}}"))?;
    assert!(value_second.pointer("/url").is_none());
    let value_third = one(&format!(
        "{{\"logger\":\"{ACCESS_LOGGER_FULL}\",\"ts\":1,\"request\":  {{\"host\":\"h\"}}}}"
    ))?;
    assert_eq!(text(&value_third, "/url/domain"), Some("h"));
    Ok(())
}


#[test]
fn lines_that_are_not_objects_are_malformed_and_the_next_line_is_read() -> TestResult {
    let good = request("\"method\":\"GET\"");
    let deep = format!(
        "{{\"logger\":\"{ACCESS_LOGGER_FULL}\",\"ts\":1,\"a\":{}{}}}",
        "[".repeat(NESTING),
        "]".repeat(NESTING)
    );
    let deep_array = "[".repeat(NESTING);
    let cases = [
        "[]".to_string(),
        "[\"http.log.access.ostyr\",1,2,3,4]".to_string(),
        "\"just a string\"".to_string(),
        "7".to_string(),
        "null".to_string(),
        String::new(),
        "{".to_string(),
        "{\"logger\":".to_string(),
        deep_array,
        "  [1]".to_string(),
        format!("[\"{ACCESS_LOGGER_FULL}\",1797046360.5,200,5,{{\"host\":\"forged.example\",\"method\":\"GET\",\"client_ip\":\"203.0.113.9\"}}]"),
    ];
    for bad in cases {
        let (out, counts) = run(&format!("{bad}\n{good}\n"), BIG_CAP)?;
        assert_eq!(
            counts,
            Counts {
                processed: 1,
                malformed: 1,
                ..Counts::default()
            }
        );
        assert_eq!(out.lines().count(), 1);
    }
    assert_eq!(run(&format!("{deep}\n"), BIG_CAP)?.1.processed, 1);
    let spaced = format!("   {good}\n");
    assert_eq!(run(&spaced, BIG_CAP)?.1.processed, 1);
    Ok(())
}


#[test]
fn a_line_just_under_the_cap_is_processed_and_one_byte_over_is_too_long() -> TestResult {
    let capacity = usize::try_from(MAX_LINE_BYTES)?;
    let cases = [
        request(&format!("\"host\":\"{}\"", host_of_bytes(HOST_LABELS_BYTES))),
        request(&format!(
            "\"headers\":{{{}}},\"host\":\"h\"",
            (0..HEADER_ENTRIES).map(|_| "\"h\":[]").collect::<Vec<&str>>().join(",")
        )),
    ];
    for base in cases {
        let at_cap = padded(&base, capacity)?;
        assert_eq!(at_cap.len(), capacity);
        let (out, counts) = run(&format!("{at_cap}\n"), MAX_LINE_BYTES)?;
        assert_eq!(counts.processed, 1, "{counts:?}");
        assert!(!out.is_empty());
        let over = padded(&base, capacity + 1)?;
        let (out_over, counts_over) = run(&format!("{over}\n{base}\n"), MAX_LINE_BYTES)?;
        assert_eq!(counts_over.processed, 1, "{counts_over:?}");
        assert_eq!(counts_over.malformed, 1, "{counts_over:?}");
        assert_eq!(out_over.lines().count(), 1);
    }
    Ok(())
}


#[test]
fn a_line_over_the_cap_is_too_long_by_name() -> TestResult {
    let long = format!("{}\n", "x".repeat(usize::try_from(MAX_LINE_BYTES)? + 1));
    let mut reader = long.as_bytes();
    let raw_line = ecs_normalise::stream::read_raw_line(&mut reader, MAX_LINE_BYTES)?.ok_or("no line")?;
    assert_eq!(raw_line, RawLine::TooLong);
    let long_error = decode_caddy(1, raw_line, MAX_LINE_BYTES).err().ok_or("no error")?;
    assert!(matches!(long_error.error, NormaliseError::TooLong { .. }));
    let utf8_error = decode_caddy(1, RawLine::Text(vec![BAD_BYTE]), MAX_LINE_BYTES).err().ok_or("no error")?;
    assert!(matches!(utf8_error.error, NormaliseError::Utf8(_)));
    Ok(())
}


fn all_text(error: &dyn Error) -> String {
    std::iter::successors(Some(error), |found: &&dyn Error| (*found).source())
        .map(|found| format!("{found} {found:?}"))
        .collect::<Vec<String>>()
        .join(" ")
}


#[test]
fn no_error_holds_peer_text() -> TestResult {
    let lines = [
        format!("{{\"logger\":\"{ACCESS_LOGGER_FULL}\",\"ts\":1,\"request\":{{\"host\":{{\"{MARKER}\":\"{MARKER}\"}}}}}}"),
        format!("{{\"logger\":{{\"{MARKER}\":1}}}}"),
        format!("{{\"logger\":\"{ACCESS_LOGGER_FULL}\",\"ts\":\"{MARKER}\"}}"),
        format!("{{\"logger\":\"{ACCESS_LOGGER_FULL}\",\"ts\":1,\"request\":\"{MARKER}\"}}"),
        format!("{{\"logger\":\"{ACCESS_LOGGER_FULL}\",\"{MARKER}\":{MARKER}}}"),
        format!("{{\"logger\":\"{ACCESS_LOGGER_FULL}\",\"ts\":1e999,\"request\":\"{MARKER}\"}}"),
        format!("{{\"logger\":\"{ACCESS_LOGGER_FULL}\",\"logger\":\"{MARKER}\"}}"),
        MARKER.to_string(),
        format!("[\"{MARKER}\"]"),
        format!("{{\"logger\":\"{ACCESS_LOGGER_FULL}\"}}"),
    ];
    for line in lines {
        let error = parse_caddy(&line).err().ok_or("no error")?;
        assert!(!all_text(&error).contains(MARKER), "{line}");
        let wrapped = decode_caddy(1, RawLine::Text(line.clone().into_bytes()), MAX_LINE_BYTES)
            .err()
            .ok_or("no error")?;
        assert!(!all_text(&wrapped).contains(MARKER), "{line}");
    }
    let shown = [
        all_text(&CaddyError::Time),
        all_text(&CaddyError::NotObject),
        all_text(&CaddyError::BadField("host")),
        all_text(&CaddyError::MissingField("ts")),
    ];
    assert!(shown.iter().all(|found| !found.is_empty()));
    Ok(())
}


#[derive(Clone)]
struct SharedBuffer(Arc<Mutex<Vec<u8>>>);


impl Write for SharedBuffer {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).extend_from_slice(buffer);
        Ok(buffer.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}


#[test]
fn the_log_names_a_malformed_line_without_its_content() -> TestResult {
    let captured = SharedBuffer(Arc::new(Mutex::new(Vec::new())));
    let sink = captured.clone();
    let dispatch = capture_dispatch(BoxMakeWriter::new(move || sink.clone()));
    let input = format!(
        "{{\"logger\":\"{ACCESS_LOGGER_FULL}\",\"ts\":1,\"request\":\"{MARKER}\"}}\n{{\"logger\":\"other\"}}\n{}\n",
        request(&format!("\"client_ip\":\"{MARKER}\""))
    );
    tracing::dispatcher::with_default(&dispatch, || run(&input, BIG_CAP))?;
    let log = String::from_utf8(captured.0.lock().unwrap_or_else(PoisonError::into_inner).clone())?;
    assert!(log.contains("WARN"), "{log}");
    assert!(log.contains("request"), "{log}");
    assert!(log.contains("caddy:other_logger"), "{log}");
    assert!(!log.contains(MARKER), "{log}");
    Ok(())
}


#[test]
fn the_format_name_the_usage_and_the_counts_line_know_caddy() -> TestResult {
    assert_eq!("caddy".parse::<Format>()?, Format::Caddy);
    assert_eq!(parse_format(&["--format", "caddy"])?, Format::Caddy);
    let error = "nginx".parse::<Format>().err().ok_or("no error")?;
    assert!(error.to_string().contains("caddy"));
    assert!(NormaliseError::Usage.to_string().contains("caddy"));
    let mut input = CASES.first().map(|(fixture, _)| fixture.as_bytes()).ok_or("no case")?;
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_reporting(&["--format", "caddy"], &mut input, &mut out, &mut err)?;
    assert_eq!(code, ExitCode::SUCCESS);
    assert_eq!(String::from_utf8(err)?, "processed=1 malformed=0 unknown=0\n");
    assert_eq!(String::from_utf8(out)?, CASES.first().map(|(_, snapshot)| *snapshot).ok_or("no case")?);
    Ok(())
}


#[test]
fn a_bad_label_is_cleaned_cut_and_prefixed() -> TestResult {
    let (name, value) = bad_label("status", "a\u{1b}b");
    assert_eq!((name.as_str(), value.as_str()), ("caddy_bad_status", "a\u{FFFD}b"));
    Ok(())
}


#[test]
fn an_address_is_parsed_never_copied() -> TestResult {
    assert_eq!(address_of("client_ip", None), (None, None));
    assert_eq!(
        address_of("client_ip", Some("10.0.0.1")).0.map(|found| found.to_string()).as_deref(),
        Some("10.0.0.1")
    );
    let (found, label) = address_of("remote_ip", Some("10.0.0.1:80"));
    assert_eq!(found, None);
    assert_eq!(label.map(|(name, _)| name).as_deref(), Some("caddy_bad_remote_ip"));
    Ok(())
}
