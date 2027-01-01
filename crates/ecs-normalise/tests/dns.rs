#[path = "common/logging.rs"]
mod logging;
#[path = "common/types.rs"]
mod types;


use ecs_normalise::cli::{parse_format, run_reporting};
use ecs_normalise::convert::Outcome;
use ecs_normalise::dns::{epoch_time, parse_dns, parse_prefix, valid_name, MAX_EPOCH, OTHER_LINE, RPZ_LINE};
use ecs_normalise::error::{DnsError, NormaliseError};
use ecs_normalise::stream::{decode_dns, normalise_stream_capped, normalise_stream_format, Counts, Format, RawLine, MAX_LINE_BYTES};
use logging::capture_dispatch;
use serde_json::Value;
use std::error::Error;
use std::io::Write;
use std::process::ExitCode;
use std::sync::{Arc, Mutex, PoisonError};
use tracing_subscriber::fmt::writer::BoxMakeWriter;
use types::TestResult;


const FIXTURE: &str = include_str!("fixtures/dns_unbound.log");


const MARKER: &str = "MARKER-7f3a91";


const NAME_253: usize = 253;


const LABEL_63: usize = 63;


const LAST_LABEL_61: usize = 61;


const SPACES: usize = 1_000_000;


const FLOOD: usize = 50;


const NAME_64_KIB: usize = 65_536;


const MAX_SHOWN_BYTES: usize = 512;


const OVER_KIND: usize = 17;


const FIXTURE_EPOCH: i64 = 1_797_083_916;


const BAD_BYTE: u8 = 0xff;


const UNKNOWN_LINES: u64 = 3;


const SMALL_CAP: u64 = 64;


const BIG_CAP: u64 = 8_388_608;


const FIXTURE_EVENTS: u64 = 24;


const FIXTURE_UNKNOWN: u64 = 2;


fn framed(kind: &str, rest: &str) -> String {
    format!("[1797083916] unbound[2328:0] {kind}: {rest}")
}


fn query(rest: &str) -> String {
    framed("query", rest)
}


fn reply(rest: &str) -> String {
    framed("reply", rest)
}


fn run(input: &str, cap: u64) -> Result<(String, Counts), Box<dyn Error>> {
    let mut out = Vec::new();
    let mut reader = input.as_bytes();
    let counts = normalise_stream_capped(&mut reader, &mut out, cap, Format::Dns)?;
    Ok((String::from_utf8(out)?, counts))
}


fn one(line: &str) -> Result<Value, Box<dyn Error>> {
    let (out, counts) = run(&format!("{line}\n"), BIG_CAP)?;
    assert_eq!(counts.processed, 1, "{line} {out} {counts:?}");
    Ok(serde_json::from_str(&out)?)
}


fn text<'a>(value: &'a Value, pointer: &str) -> Option<&'a str> {
    value.pointer(pointer).and_then(Value::as_str)
}


fn label<'a>(value: &'a Value, name: &str) -> Option<&'a str> {
    value.get("labels").and_then(|labels| labels.get(name)).and_then(Value::as_str)
}


fn refused(line: &str) -> Result<DnsError, Box<dyn Error>> {
    let (out, counts) = run(&format!("{line}\n"), BIG_CAP)?;
    assert_eq!((out.as_str(), counts.malformed, counts.processed), ("", 1, 0), "{line}");
    parse_dns(line).err().ok_or_else(|| "no error".into())
}


fn name_of(name: &str) -> Result<Option<String>, Box<dyn Error>> {
    let value = one(&query(&format!("10.0.0.1 {name} A IN")))?;
    Ok(text(&value, "/dns/question/name").map(str::to_string))
}


#[test]
fn the_real_unbound_fixture_maps_line_by_line() -> TestResult {
    let (out, counts) = run(FIXTURE, BIG_CAP)?;
    assert_eq!(
        counts,
        Counts {
            processed: FIXTURE_EVENTS,
            malformed: 0,
            unknown: FIXTURE_UNKNOWN,
            duplicate: 0
        }
    );
    assert_eq!(out.lines().count(), usize::try_from(FIXTURE_EVENTS)?);
    Ok(())
}


#[test]
fn a_query_line_is_a_dns_query_event() -> TestResult {
    let value_1 = one("[1797083916] unbound[2328:0] query: 127.0.0.1 a.example.test. A IN")?;
    assert_eq!(text(&value_1, "/@timestamp"), Some("2026-12-12T13:58:36Z"));
    assert_eq!(text(&value_1, "/event/kind"), Some("event"));
    assert_eq!(text(&value_1, "/event/category/0"), Some("network"));
    assert_eq!(text(&value_1, "/event/module"), Some("unbound"));
    assert_eq!(text(&value_1, "/event/dataset"), Some("unbound.query"));
    assert_eq!(text(&value_1, "/source/ip"), Some("127.0.0.1"));
    assert_eq!(text(&value_1, "/dns/question/name"), Some("a.example.test"));
    assert_eq!(text(&value_1, "/dns/question/type"), Some("A"));
    assert_eq!(text(&value_1, "/dns/type"), Some("query"));
    assert_eq!(text(&value_1, "/dns/response_code"), None);
    assert_eq!(label(&value_1, "unbound_question_class"), Some("IN"));
    Ok(())
}


#[test]
fn a_reply_line_is_a_dns_answer_event_with_its_rcode() -> TestResult {
    let value_1 = one("[1797083916] unbound[2328:0] reply: ::1 nx.example.test. AAAA IN NXDOMAIN 0.000000 1 33")?;
    assert_eq!(text(&value_1, "/event/dataset"), Some("unbound.reply"));
    assert_eq!(text(&value_1, "/source/ip"), Some("::1"));
    assert_eq!(text(&value_1, "/dns/type"), Some("answer"));
    assert_eq!(text(&value_1, "/dns/response_code"), Some("NXDOMAIN"));
    assert_eq!(text(&value_1, "/dns/question/type"), Some("AAAA"));
    Ok(())
}


#[test]
fn every_known_rcode_type_and_class_is_kept() -> TestResult {
    for code in [
        "NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMPL", "REFUSED", "YXDOMAIN", "YXRRSET", "NXRRSET", "NOTAUTH", "NOTZONE",
    ] {
        let value_1 = one(&reply(&format!("10.0.0.1 a. A IN {code} 0.0 0 1")))?;
        assert_eq!(text(&value_1, "/dns/response_code"), Some(code));
    }
    for (qtype, class) in [("TXT", "CH"), ("HTTPS", "HS"), ("TYPE65280", "CLASS77"), ("TYPE1", "CLASS1")] {
        let value_2 = one(&query(&format!("10.0.0.1 a. {qtype} {class}")))?;
        assert_eq!(text(&value_2, "/dns/question/type"), Some(qtype));
        assert_eq!(label(&value_2, "unbound_question_class"), Some(class));
    }
    Ok(())
}


#[test]
fn an_unknown_rcode_type_or_class_is_a_cleaned_label_never_a_field() -> TestResult {
    let value_1 = one(&reply("10.0.0.1 a. a IN RCODE9 0.0 0 1"))?;
    assert_eq!(text(&value_1, "/dns/response_code"), None);
    assert_eq!(text(&value_1, "/dns/question/type"), None);
    assert_eq!(label(&value_1, "unbound_bad_rcode"), Some("RCODE9"));
    assert_eq!(label(&value_1, "unbound_bad_type"), Some("a"));
    let value_2 = one(&query("10.0.0.1 a. TYPE123456 CLASS123456"))?;
    assert_eq!(label(&value_2, "unbound_bad_type"), Some("TYPE123456"));
    assert_eq!(label(&value_2, "unbound_bad_class"), Some("CLASS123456"));
    assert_eq!(label(&value_2, "unbound_question_class"), None);
    let value_3 = one(&query("10.0.0.1 a. TYPE CLASS"))?;
    assert_eq!(label(&value_3, "unbound_bad_type"), Some("TYPE"));
    assert_eq!(label(&value_3, "unbound_bad_class"), Some("CLASS"));
    let value_4 = one(&query("10.0.0.1 a. TYPE1x \u{1b}[31m"))?;
    assert_eq!(label(&value_4, "unbound_bad_type"), Some("TYPE1x"));
    assert_eq!(label(&value_4, "unbound_bad_class"), Some("\u{FFFD}[31m"));
    let value_5 = one(&reply("10.0.0.1 a. A IN 3 0.0 0 1"))?;
    assert_eq!(label(&value_5, "unbound_bad_rcode"), Some("3"));
    Ok(())
}


#[test]
fn a_formerr_reply_has_a_response_code_and_no_question() -> TestResult {
    let value_1 = one("[1797083916] unbound[2328:0] reply: 127.0.0.1 - - - FORMERR - - - ")?;
    assert_eq!(text(&value_1, "/dns/response_code"), Some("FORMERR"));
    assert_eq!(text(&value_1, "/dns/question/name"), None);
    assert_eq!(text(&value_1, "/dns/question/type"), None);
    assert_eq!(label(&value_1, "unbound_question_class"), None);
    assert_eq!(label(&value_1, "unbound_bad_name"), None);
    Ok(())
}


#[test]
fn a_dash_name_is_absent_only_beside_a_dash_type_and_class() -> TestResult {
    let value_1 = one(&query("10.0.0.1 - A IN"))?;
    assert_eq!(text(&value_1, "/dns/question/name"), None);
    assert_eq!(label(&value_1, "unbound_bad_name"), Some("-"));
    let value_2 = one(&query("10.0.0.1 -. A IN"))?;
    assert_eq!(text(&value_2, "/dns/question/name"), Some("-"));
    let value_3 = one(&query("10.0.0.1 - - -"))?;
    assert_eq!(text(&value_3, "/dns/question/name"), None);
    assert_eq!(label(&value_3, "unbound_bad_name"), None);
    Ok(())
}


#[test]
fn a_dash_name_with_only_one_of_type_or_class_absent_is_a_bad_name() -> TestResult {
    let type_absent = one(&query("10.0.0.1 - - IN"))?;
    assert_eq!(text(&type_absent, "/dns/question/name"), None);
    assert_eq!(label(&type_absent, "unbound_bad_name"), Some("-"));
    let class_absent = one(&query("10.0.0.1 - A -"))?;
    assert_eq!(text(&class_absent, "/dns/question/name"), None);
    assert_eq!(label(&class_absent, "unbound_bad_name"), Some("-"));
    Ok(())
}


#[test]
fn a_bare_null_is_no_name_but_the_name_null_is_a_name() -> TestResult {
    let value_1 = one(&query("10.0.0.1 null A IN"))?;
    assert_eq!(text(&value_1, "/dns/question/name"), None);
    assert_eq!(label(&value_1, "unbound_bad_name"), None);
    assert_eq!(name_of("null.")?.as_deref(), Some("null"));
    assert_eq!(name_of("NULL.")?.as_deref(), Some("null"));
    Ok(())
}


#[test]
fn the_name_loses_its_dot_and_its_case_and_the_root_stays_a_dot() -> TestResult {
    assert_eq!(name_of("A.ExAmPlE.TEST.")?.as_deref(), Some("a.example.test"));
    assert_eq!(name_of(".")?.as_deref(), Some("."));
    assert_eq!(name_of("a..")?, None);
    assert_eq!(name_of("..")?, None);
    assert_eq!(name_of("example.test")?, None);
    assert_eq!(name_of("*.example_x-y.test.")?.as_deref(), Some("*.example_x-y.test"));
    Ok(())
}


#[test]
fn a_question_mark_in_a_name_is_counted_in_a_label() -> TestResult {
    let value_1 = one(&query("10.0.0.1 a?b?c.example.test. A IN"))?;
    assert_eq!(text(&value_1, "/dns/question/name"), Some("a?b?c.example.test"));
    assert_eq!(label(&value_1, "unbound_name_replaced"), Some("2"));
    let value_2 = one(&query("10.0.0.1 a.example.test. A IN"))?;
    assert_eq!(label(&value_2, "unbound_name_replaced"), None);
    Ok(())
}


#[test]
fn a_name_outside_the_grammar_is_only_a_cleaned_label() -> TestResult {
    for raw in [
        "aaa.bbb.ccc.&",
        "a#.test.",
        "a\\032b.test.",
        "caf\u{e9}.test.",
        "a\u{1b}[31m.test.",
        "a\u{202e}b.test.",
        "a@b.test.",
        "a\\.",
        "a\\999.test.",
        "[1]unbound[1:0]query:.",
        "\u{43a}\u{438}\u{440}.test.",
        "a&b.test.",
        "&.",
        "a%b.test.",
    ] {
        let value_1 = one(&query(&format!("10.0.0.1 {raw} A IN")))?;
        assert_eq!(text(&value_1, "/dns/question/name"), None, "{raw}");
        assert!(label(&value_1, "unbound_bad_name").is_some(), "{raw}");
        assert_eq!(label(&value_1, "unbound_bad_name").map(|found| found.contains('\u{1b}')), Some(false));
    }
    let value_2 = one(&query("10.0.0.1 a\u{1b}[31m.test. A IN"))?;
    assert_eq!(label(&value_2, "unbound_bad_name"), Some("a\u{FFFD}[31m.test."));
    let value_3 = one(&query("10.0.0.1 a\u{202e}b.test. A IN"))?;
    assert_eq!(label(&value_3, "unbound_bad_name"), Some("a\u{FFFD}b.test."));
    Ok(())
}


#[test]
fn the_name_limits_are_253_characters_and_63_per_label() -> TestResult {
    let label_63 = "a".repeat(LABEL_63);
    let name_253 = format!("{label_63}.{label_63}.{label_63}.{}", "d".repeat(LAST_LABEL_61));
    assert_eq!(name_253.len(), NAME_253);
    assert_eq!(valid_name(&format!("{name_253}.")).as_deref(), Some(name_253.as_str()));
    assert_eq!(valid_name(&format!("{name_253}d.")), None);
    assert_eq!(valid_name(&format!("{label_63}a.b.")), None);
    assert_eq!(valid_name(&format!("{label_63}.b.")).as_deref(), Some(format!("{label_63}.b").as_str()));
    assert_eq!(valid_name(&format!("{}.", "a".repeat(SPACES))), None);
    assert_eq!(name_of(&format!("{name_253}d."))?, None);
    Ok(())
}


#[test]
fn a_client_is_a_canonical_address_or_a_label() -> TestResult {
    let value_1 = one(&query("::ffff:10.1.2.3 a. A IN"))?;
    assert_eq!(text(&value_1, "/source/ip"), Some("10.1.2.3"));
    let value_2 = one(&query("2001:db8::1 a. A IN"))?;
    assert_eq!(text(&value_2, "/source/ip"), Some("2001:db8::1"));
    for raw in ["fe80::1%eth0", "not-an-ip", "10.0.0.1:53", "1.2.3"] {
        let value_3 = one(&query(&format!("{raw} a. A IN")))?;
        assert_eq!(text(&value_3, "/source"), None, "{raw}");
        assert_eq!(label(&value_3, "unbound_bad_client"), Some(raw));
    }
    let value_4 = one(&query(" a. A IN"))?;
    assert_eq!(label(&value_4, "unbound_bad_client"), Some(""));
    Ok(())
}


#[test]
fn the_epoch_is_one_to_twelve_digits_within_the_supported_range() -> TestResult {
    assert_eq!(epoch_time("1")?.unix_timestamp(), 1);
    assert_eq!(epoch_time("0")?.unix_timestamp(), 0);
    let last = i64::try_from(MAX_EPOCH)?;
    assert_eq!(epoch_time(&MAX_EPOCH.to_string())?.unix_timestamp(), last);
    for bad in [
        "",
        "253402300800",
        "999999999999",
        "10000000000000000000",
        "+1",
        "1e9",
        "-1",
        "1 ",
        "\u{661}",
        "0000000000000",
    ] {
        assert!(matches!(epoch_time(bad), Err(DnsError::BadTimestamp)), "{bad}");
    }
    assert!(epoch_time("000000000001").is_ok());
    Ok(())
}


#[test]
fn a_bad_prefix_or_epoch_is_malformed_with_a_fixed_error() -> TestResult {
    let cases = [
        ("unbound[1:0] query: 10.0.0.1 a. A IN".to_string(), false),
        ("[1] query: 10.0.0.1 a. A IN".to_string(), false),
        ("[10000000000000000000] unbound[1:0] query: 10.0.0.1 a. A IN".to_string(), true),
        ("[abc] unbound[1:0] query: 10.0.0.1 a. A IN".to_string(), true),
        ("[] unbound[1:0] query: 10.0.0.1 a. A IN".to_string(), true),
        ("[1] unbound[1:0]query: 10.0.0.1 a. A IN".to_string(), false),
        ("[1] unbound[10] query: 10.0.0.1 a. A IN".to_string(), false),
        ("[1] unbound[x:0] query: 10.0.0.1 a. A IN".to_string(), false),
        ("[1] unbound[1:G] query: 10.0.0.1 a. A IN".to_string(), false),
        ("[1] unbound[1:] query: 10.0.0.1 a. A IN".to_string(), false),
        ("[1] unbound[12345678901:0] query: 10.0.0.1 a. A IN".to_string(), false),
        ("[1] unbound[1:123456789] query: 10.0.0.1 a. A IN".to_string(), false),
        ("[1] unbound[1:0] QUERY: 10.0.0.1 a. A IN".to_string(), false),
        (format!("[1] unbound[1:0] {}: x", "k".repeat(OVER_KIND)), false),
    ];
    for (line, timestamp) in cases {
        let error = refused(&line)?;
        assert_eq!(matches!(error, DnsError::BadTimestamp), timestamp, "{line}");
    }
    assert!(matches!(refused("[1] unbound[1:0] query 10.0.0.1 a. A IN")?, DnsError::BadPrefix));
    assert!(matches!(refused("")?, DnsError::BadPrefix));
    assert!(matches!(refused("[1] unbound[1:0] : x")?, DnsError::BadPrefix));
    Ok(())
}


#[test]
fn the_prefix_is_parsed_into_time_kind_and_rest() -> TestResult {
    let prefix = parse_prefix("[1797083916] unbound[2328:1f] notice: init module 0: x")?;
    assert_eq!(
        (prefix.kind, prefix.rest, prefix.time.unix_timestamp()),
        ("notice", "init module 0: x", FIXTURE_EPOCH)
    );
    Ok(())
}


#[test]
fn the_field_count_of_each_kind_is_exact() -> TestResult {
    for line in [
        query("10.0.0.1 a. A"),
        query("10.0.0.1 a. A IN extra"),
        query("10.0.0.1 a. A IN "),
        query("10.0.0.1  a. A IN"),
        query(""),
        reply("10.0.0.1 a. A IN NOERROR 0.0 0"),
        reply("10.0.0.1 a. A IN NOERROR 0.0 0 1 extra"),
        reply("10.0.0.1 a. A IN NOERROR 0.0 0 1  "),
        reply("10.0.0.1 a. A IN"),
    ] {
        assert!(matches!(refused(&line)?, DnsError::BadFieldCount), "{line}");
    }
    for line in [reply("10.0.0.1 a. A IN NOERROR 0.0 0 1"), reply("10.0.0.1 a. A IN NOERROR 0.0 0 1 ")] {
        assert!(parse_dns(&line).is_ok(), "{line}");
    }
    Ok(())
}


#[test]
fn a_line_of_a_million_spaces_is_one_malformed_line() -> TestResult {
    assert!(matches!(refused(&query(&" ".repeat(SPACES)))?, DnsError::BadFieldCount));
    assert!(matches!(refused(&reply(&" ".repeat(SPACES)))?, DnsError::BadFieldCount));
    Ok(())
}


#[test]
fn other_lines_are_unknown_never_errors() -> TestResult {
    let stats = "[1797083916] unbound[2328:0] info: server stats for thread 0: 0 queries, 0 answers from cache";
    assert!(matches!(parse_dns(stats)?, Outcome::Unknown(ref kind) if kind == OTHER_LINE));
    let notice = "[1797083916] unbound[2328:0] notice: init module 0: subnetcache";
    assert!(matches!(parse_dns(notice)?, Outcome::Unknown(ref kind) if kind == OTHER_LINE));
    let rpz = "[1797083916] unbound[2328:0] info: rpz: applied [my zone]x] bad.test. nxdomain 127.0.0.1@5000 bad.test. A IN";
    assert!(matches!(parse_dns(rpz)?, Outcome::Unknown(ref kind) if kind == RPZ_LINE));
    let not_info = "[1797083916] unbound[2328:0] notice: rpz: applied [x]";
    assert!(matches!(parse_dns(not_info)?, Outcome::Unknown(ref kind) if kind == OTHER_LINE));
    let (out, counts) = run(&format!("{stats}\n{rpz}\n{notice}\n"), BIG_CAP)?;
    assert_eq!(
        (out.as_str(), counts.unknown, counts.processed, counts.malformed),
        ("", UNKNOWN_LINES, 0, 0)
    );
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
fn a_flood_of_unknown_lines_is_counted_and_warned_every_time_without_content() -> TestResult {
    let captured = SharedBuffer(Arc::new(Mutex::new(Vec::new())));
    let sink = captured.clone();
    let dispatch = capture_dispatch(BoxMakeWriter::new(move || sink.clone()));
    let flood = format!("[1] unbound[1:0] info: {MARKER}\n").repeat(FLOOD);
    let (_, counts) = tracing::dispatcher::with_default(&dispatch, || run(&flood, BIG_CAP))?;
    let log = String::from_utf8(captured.0.lock().unwrap_or_else(PoisonError::into_inner).clone())?;
    assert_eq!(counts.unknown, u64::try_from(FLOOD)?);
    assert_eq!(log.matches("dns:other").count(), FLOOD, "{log}");
    assert!(log.contains("line=1") || log.contains("line: 1") || log.contains("line=1 "), "{log}");
    assert!(!log.contains(MARKER), "{log}");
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
        MARKER.to_string(),
        format!("[{MARKER}] unbound[1:0] query: 10.0.0.1 {MARKER}. A IN"),
        format!("[1] unbound[{MARKER}:0] query: 10.0.0.1 {MARKER}. A IN"),
        format!("[1] unbound[1:0] query: {MARKER}"),
        format!("[1] unbound[1:0] reply: 10.0.0.1 {MARKER}. A IN"),
        format!("[1] unbound[1:0] {MARKER}: x"),
    ];
    for line in lines {
        let error = parse_dns(&line).err().ok_or("no error")?;
        assert!(!all_text(&error).contains(MARKER), "{line}");
        let wrapped = decode_dns(1, RawLine::Text(line.clone().into_bytes()), MAX_LINE_BYTES)
            .err()
            .ok_or("no error")?;
        assert!(!all_text(&wrapped).contains(MARKER), "{line}");
        assert!(matches!(wrapped.error, NormaliseError::Dns(_)));
    }
    Ok(())
}


#[test]
fn a_line_over_the_cap_or_not_utf8_is_malformed_by_name() -> TestResult {
    let long = format!("{}\n", "x".repeat(usize::try_from(SMALL_CAP)? + 1));
    let (out, counts) = run(&long, SMALL_CAP)?;
    assert_eq!((out.as_str(), counts.malformed), ("", 1));
    let utf8_error = decode_dns(1, RawLine::Text(vec![BAD_BYTE]), MAX_LINE_BYTES).err().ok_or("no error")?;
    assert!(matches!(utf8_error.error, NormaliseError::Utf8(_)));
    Ok(())
}


#[test]
fn a_64_kib_name_is_cut_in_its_label_with_the_marker() -> TestResult {
    let value_1 = one(&query(&format!("10.0.0.1 {}. A IN", "a".repeat(NAME_64_KIB))))?;
    assert_eq!(text(&value_1, "/dns/question/name"), None);
    let shown = label(&value_1, "unbound_bad_name").ok_or("no label")?;
    assert!(shown.ends_with(&format!("[cut, {} chars]", NAME_64_KIB + 1)), "{}", shown.len());
    assert!(shown.len() < MAX_SHOWN_BYTES);
    Ok(())
}


#[test]
fn a_far_future_epoch_is_kept_within_year_9999_and_refused_beyond() -> TestResult {
    let value_1 = one("[253402300799] unbound[1:0] query: 10.0.0.1 a. A IN")?;
    assert_eq!(text(&value_1, "/@timestamp"), Some("9999-12-31T23:59:59Z"));
    assert!(matches!(
        refused("[253402300800] unbound[1:0] query: 10.0.0.1 a. A IN")?,
        DnsError::BadTimestamp
    ));
    Ok(())
}


#[test]
fn the_format_name_the_usage_and_the_counts_line_know_dns() -> TestResult {
    assert_eq!("dns".parse::<Format>()?, Format::Dns);
    assert_eq!(parse_format(&["--format", "dns"])?, Format::Dns);
    let error = "nginx".parse::<Format>().err().ok_or("no error")?;
    assert!(error.to_string().contains("dns"));
    assert!(NormaliseError::Usage.to_string().contains("dns"));
    let mut input = FIXTURE.as_bytes();
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_reporting(&["--format", "dns"], &mut input, &mut out, &mut err)?;
    assert_eq!(code, ExitCode::SUCCESS);
    assert_eq!(String::from_utf8(err)?, "processed=24 malformed=0 unknown=2\n");
    let mut again = FIXTURE.as_bytes();
    let mut sink = Vec::new();
    let counts = normalise_stream_format(&mut again, &mut sink, Format::Dns)?;
    assert_eq!(counts.processed, FIXTURE_EVENTS);
    assert_eq!(sink, out);
    Ok(())
}
