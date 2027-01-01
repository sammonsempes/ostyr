#![cfg(unix)]


use crate::common::types::TestResult;
use crate::read_stub::{
    changed_reply, failing_reply, finish, lines_of, ok_reply, row_line, row_value, serve_script, with_field, Scripted, BASE_START_NANOS, TRACE_HEX,
    WRITE_FAILED,
};
use core_pg::scope::tenant_scope;
use serde_json::json;
use siem_ingest::clickhouse::new_agent;
use siem_ingest::error::InsertClass;
use std::cell::Cell;
use std::fs::{set_permissions, write, Permissions};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::mpsc::channel;
use std::time::Duration;
use tempfile::tempdir;
use traces_ingest::read::{
    body_lines, class_error, decode_body, failure_of, fetch_trace, full_statement, is_hex_id, left_of, load_read_settings, parse_line,
    read_trace_body, read_trace_timed, shown, trace_limits, trace_sql, validate_read_settings, ReadSettings, RowFault, TraceQuery,
    DEFAULT_READ_TIMEOUT_MS, MAX_BYTES_TO_READ, MAX_EXECUTION_SECONDS, MAX_READ_TIMEOUT_MS, MAX_ROWS_TO_READ, MAX_USER_BYTES,
};
use traces_ingest::read_model::{
    parse_trace_query, TraceError, TraceReply, BOUND_CODES, MAX_ROW_BYTES, MAX_SPAN_ATTRIBUTES, MAX_TEXT_CHARS, MAX_TRACE_BODY_BYTES, MAX_TRACE_SPANS,
};


const NOW: u64 = 1_800_000_000;


const WEEK: u64 = 604_800;


const SINCE: &str = "1799395200";


const STATEMENT: &str = include_str!("../fixtures/trace_statement.sql");


const SECRET_MODE: u32 = 0o600;


const OVER_CEILING: u64 = 2_592_001;


const CEILING: u64 = 2_592_000;


const SHORT_NOW: u64 = 100;


const LONG_RETENTION: u64 = 200;


const HEX_LEN: usize = 4;


const TOTAL_ATTRIBUTES: u32 = 128;


const KEY_CUT: u32 = 3;


const BAD_ID_ROW: u64 = 2;


const HUGE_ROW: u64 = 3;


const CROWDED_ROW: u64 = 4;


const LAST_ROW: u64 = 5;


const GOOD_ROWS: usize = 2;


const BAD_ROWS: u64 = 4;


const CODE_OTHER: u32 = 60;


const SPENT_SECS: u64 = 5;


const PART_SECS: u64 = 2;


const UNUSED_PORT: u16 = 8443;


const MIN_REQUESTS: usize = 2;


const BAD_UTF8: [u8; 2] = [0xff, 0xfe];


const READINGS: usize = 2;


const SPENT: Duration = Duration::from_secs(1_000);


const MARKER: &str = "TRACEMARK-4417";


const USER: &str = "span_reader";


const SMALL_DEADLINE: Duration = Duration::from_millis(300);


const BIG_DEADLINE: Duration = Duration::from_secs(20);


const TIMEOUT_MS: u64 = 5_000;


const HOSTILE_ATTRIBUTES: usize = 100_000;


const HOSTILE_MESSAGE_BYTES: usize = 10_000_000;


const OMITTED: u32 = 835;


const ONE_MORE: usize = 1;


const CODE_ROWS_TEXT: &str = "158";


const CODE_SLOW_TEXT: &str = "160";


const CODE_OTHER_TEXT: &str = "60";


const CODE_NO_RIGHTS_TEXT: &str = "497";


const CODE_READONLY_TEXT: &str = "164";


struct Ran {
    outcome: Result<TraceReply, TraceError>,
    seen: Vec<String>,
}


fn query_for(tenant: &str) -> Result<TraceQuery, Box<dyn std::error::Error>> {
    let trace = parse_trace_query(Some(&format!("trace={TRACE_HEX}")))?;
    Ok(trace_sql(&tenant_scope(tenant)?, &trace, NOW, WEEK)?)
}


fn settings_at(directory: &Path, port: u16) -> Result<ReadSettings, Box<dyn std::error::Error>> {
    let password_file = directory.join("reader.pw");
    write(&password_file, "readerpw")?;
    set_permissions(&password_file, Permissions::from_mode(SECRET_MODE))?;
    Ok(ReadSettings {
        url: format!("http://127.0.0.1:{port}"),
        user: USER.to_owned(),
        password_file,
        ca_file: None,
        timeout_ms: TIMEOUT_MS,
        database: Some("ostyr".to_owned()),
    })
}


fn run_against(script: Vec<Scripted>, deadline: Duration) -> Result<Ran, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let directory = tempdir()?;
    let settings = settings_at(directory.path(), port)?;
    let stand = serve_script(listener, script)?;
    let outcome = fetch_trace(&settings, &query_for("a")?, deadline);
    let seen = finish(stand)?;
    Ok(Ran { outcome, seen })
}


#[test]
fn the_statement_is_pinned_whole() -> TestResult {
    let query = query_for("a")?;
    assert_eq!(full_statement(&query), STATEMENT);
    assert_eq!(
        query.params,
        vec![
            ("tenant".to_owned(), "a".to_owned()),
            ("trace".to_owned(), TRACE_HEX.to_owned()),
            ("since".to_owned(), SINCE.to_owned())
        ]
    );
    Ok(())
}


#[test]
fn the_tenant_is_the_scopes_and_the_trace_never_enters_the_text() -> TestResult {
    let other = query_for("tenant-b")?;
    assert_eq!(other.sql, query_for("a")?.sql);
    assert_eq!(other.params.first(), Some(&("tenant".to_owned(), "tenant-b".to_owned())));
    let marker_trace = parse_trace_query(Some("trace=abababababababababababababababab"))?;
    let marked = trace_sql(&tenant_scope("a")?, &marker_trace, NOW, WEEK)?;
    assert!(!full_statement(&marked).contains("abababab"));
    assert!(marked
        .params
        .iter()
        .any(|(name, value)| name == "trace" && value == "abababababababababababababababab"));
    Ok(())
}


#[test]
fn the_retention_floor_is_checked_and_applied() -> TestResult {
    let trace = parse_trace_query(Some(&format!("trace={TRACE_HEX}")))?;
    let scope = tenant_scope("a")?;
    assert_eq!(trace_sql(&scope, &trace, NOW, 0), Err(TraceError::Setup));
    assert_eq!(trace_sql(&scope, &trace, NOW, OVER_CEILING), Err(TraceError::Setup));
    assert_eq!(trace_sql(&scope, &trace, SHORT_NOW, LONG_RETENTION), Err(TraceError::Setup));
    assert!(trace_sql(&scope, &trace, NOW, CEILING).is_ok());
    assert!(STATEMENT.contains("AND `start` >= toDateTime64({since:UInt64}, 0, 'UTC')"));
    Ok(())
}


#[test]
fn the_pins_name_every_cost_limit() -> TestResult {
    let limits = trace_limits();
    let names: Vec<&str> = limits.iter().map(|(name, _)| *name).collect();
    assert_eq!(names, ["max_result_bytes", "max_execution_time", "max_rows_to_read", "max_bytes_to_read"]);
    let values: Vec<String> = limits.iter().map(|(_, value)| value.clone()).collect();
    let expected = [MAX_TRACE_BODY_BYTES, MAX_EXECUTION_SECONDS, MAX_ROWS_TO_READ, MAX_BYTES_TO_READ].map(|value| value.to_string());
    assert_eq!(values, expected);
    assert!(STATEMENT.contains(&format!("max_result_rows = {}", MAX_TRACE_SPANS + ONE_MORE)));
    assert!(STATEMENT.contains(&format!("LIMIT {}", MAX_TRACE_SPANS + ONE_MORE)));
    assert!(STATEMENT.contains(&format!("leftUTF8(`status_message`, {MAX_TEXT_CHARS})")));
    assert!(STATEMENT.contains(&format!("arraySlice(mapKeys(`attributes`), 1, {MAX_SPAN_ATTRIBUTES})")));
    assert!(!STATEMENT.contains("substring"));
    Ok(())
}


#[test]
fn a_cut_text_shows_the_omitted_bytes() -> TestResult {
    assert_eq!(shown("abc".to_owned(), 0), "abc");
    assert_eq!(shown("abc".to_owned(), OMITTED), "abc...[+835 bytes]");
    Ok(())
}


#[test]
fn ids_are_lower_case_hex_of_the_exact_length() -> TestResult {
    assert!(is_hex_id("00ff", HEX_LEN));
    assert!(!is_hex_id("00FF", HEX_LEN));
    assert!(!is_hex_id("00f", HEX_LEN));
    assert!(!is_hex_id("00fg", HEX_LEN));
    Ok(())
}


#[test]
fn a_line_is_parsed_or_refused_alone() -> TestResult {
    let good = parse_line(row_line(1, "x").as_bytes())?;
    assert_eq!(good.start_nanos, BASE_START_NANOS + 1);
    assert_eq!(good.attributes, vec![("x".to_owned(), "x".to_owned())]);
    assert_eq!(good.attributes_omitted, 0);
    assert_eq!(parse_line(b"{not json"), Err(RowFault::Json));
    assert_eq!(parse_line(&vec![b' '; MAX_ROW_BYTES + ONE_MORE]), Err(RowFault::TooLong));
    let bad_trace = with_field(row_value(1, "x"), "trace", json!("ZZ"));
    assert_eq!(parse_line(bad_trace.to_string().as_bytes()), Err(RowFault::Shape));
    let bad_start = with_field(row_value(1, "x"), "start_nanos", json!("-5"));
    assert_eq!(parse_line(bad_start.to_string().as_bytes()), Err(RowFault::Shape));
    let bad_duration = with_field(row_value(1, "x"), "duration", json!("1e3"));
    assert_eq!(parse_line(bad_duration.to_string().as_bytes()), Err(RowFault::Shape));
    let uneven = with_field(row_value(1, "x"), "attr_values", json!([]));
    assert_eq!(parse_line(uneven.to_string().as_bytes()), Err(RowFault::Shape));
    let listed = MAX_SPAN_ATTRIBUTES + ONE_MORE;
    let too_many = [
        ("attr_keys", json!(vec!["k"; listed])),
        ("attr_keys_cut", json!(vec![0; listed])),
        ("attr_values", json!(vec!["v"; listed])),
        ("attr_values_cut", json!(vec![0; listed])),
    ]
    .into_iter()
    .fold(row_value(1, "x"), |row, (key, value)| with_field(row, key, value));
    assert_eq!(parse_line(too_many.to_string().as_bytes()), Err(RowFault::Shape));
    let extra = with_field(row_value(1, "x"), "tenant", json!("b"));
    assert_eq!(parse_line(extra.to_string().as_bytes()), Err(RowFault::Json));
    Ok(())
}


#[test]
fn cut_attributes_report_what_was_left_out() -> TestResult {
    let cut = with_field(
        with_field(row_value(1, "x"), "attr_total", json!(TOTAL_ATTRIBUTES)),
        "attr_keys_cut",
        json!([KEY_CUT]),
    );
    let span = parse_line(cut.to_string().as_bytes())?;
    assert_eq!(span.attributes_omitted, TOTAL_ATTRIBUTES - 1);
    assert_eq!(span.attributes.first().map(|(key, _)| key.clone()), Some("x...[+3 bytes]".to_owned()));
    Ok(())
}


#[test]
fn control_characters_stay_inside_escaped_strings() -> TestResult {
    let hostile = "line\nbreak\u{1b}[31m";
    let reply = decode_body(&lines_of(1, hostile));
    let span = reply.spans.first().ok_or("no span")?;
    assert_eq!(span.name, hostile);
    let encoded = serde_json::to_string(&reply)?;
    assert!(!encoded.contains('\n') && !encoded.contains('\u{1b}'));
    Ok(())
}


#[test]
fn a_reply_over_the_span_cap_is_cut_and_says_so() -> TestResult {
    let reply = decode_body(&lines_of((MAX_TRACE_SPANS + ONE_MORE) as u64, "x"));
    assert_eq!(reply.spans.len(), MAX_TRACE_SPANS);
    assert!(reply.truncated);
    assert_eq!(reply.skipped, 0);
    let exact = decode_body(&lines_of(MAX_TRACE_SPANS as u64, "x"));
    assert_eq!(exact.spans.len(), MAX_TRACE_SPANS);
    assert!(!exact.truncated);
    Ok(())
}


#[test]
fn hostile_rows_are_skipped_and_counted_while_the_rest_is_served() -> TestResult {
    let mut body = lines_of(1, "x");
    let bad_id = with_field(row_value(BAD_ID_ROW, "x"), "span", json!("not-hex"));
    body.extend_from_slice(format!("{bad_id}\n").as_bytes());
    let huge = with_field(row_value(HUGE_ROW, "x"), "message", json!("m".repeat(HOSTILE_MESSAGE_BYTES)));
    body.extend_from_slice(format!("{huge}\n").as_bytes());
    let crowded = with_field(row_value(CROWDED_ROW, "x"), "attr_keys", json!(vec!["k"; HOSTILE_ATTRIBUTES]));
    body.extend_from_slice(format!("{crowded}\n").as_bytes());
    body.extend_from_slice(b"\xff\xfe broken\n");
    body.extend_from_slice(row_line(LAST_ROW, "y").as_bytes());
    let reply = decode_body(&body);
    assert_eq!(reply.spans.len(), GOOD_ROWS);
    assert_eq!(reply.skipped, BAD_ROWS);
    assert!(!reply.truncated);
    Ok(())
}


#[test]
fn a_body_over_the_cap_is_a_named_bound() -> TestResult {
    let cap = usize::try_from(MAX_TRACE_BODY_BYTES)?;
    assert_eq!(read_trace_body(&mut vec![b'\n'; cap].as_slice()).map(|reply| reply.spans.len()), Ok(0));
    assert_eq!(
        read_trace_body(&mut vec![b'\n'; cap + ONE_MORE].as_slice()),
        Err(TraceError::BoundReached)
    );
    Ok(())
}


struct Broken;


impl std::io::Read for Broken {
    fn read(&mut self, _buffer: &mut [u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other(MARKER))
    }
}


#[test]
fn a_broken_body_is_unavailable_without_its_text() -> TestResult {
    let error = read_trace_body(&mut Broken).err().ok_or("no error")?;
    assert_eq!(error, TraceError::Unavailable);
    assert!(!format!("{error} {error:?}").contains(MARKER));
    Ok(())
}


#[test]
fn classes_and_codes_map_to_fixed_errors() -> TestResult {
    assert_eq!(class_error(InsertClass::Timeout), TraceError::Unavailable);
    assert_eq!(class_error(InsertClass::Unavailable), TraceError::Unavailable);
    assert_eq!(class_error(InsertClass::Unauthorized), TraceError::Refused);
    BOUND_CODES.iter().for_each(|code| {
        assert_eq!(failure_of(Some(*code), InsertClass::Rejected), TraceError::BoundReached, "{code}");
    });
    assert_eq!(failure_of(Some(CODE_OTHER), InsertClass::Rejected), TraceError::Refused);
    assert_eq!(failure_of(None, InsertClass::Unavailable), TraceError::Unavailable);
    Ok(())
}


#[test]
fn the_deadline_left_is_measured_by_the_injected_clock() -> TestResult {
    let spent = Duration::from_secs(SPENT_SECS);
    assert_eq!(
        left_of(spent, &|| Duration::from_secs(PART_SECS)),
        Ok(Duration::from_secs(SPENT_SECS - PART_SECS))
    );
    assert_eq!(left_of(spent, &|| spent), Err(TraceError::Unavailable));
    Ok(())
}


#[test]
fn settings_are_checked_before_any_use() -> TestResult {
    let directory = tempdir()?;
    let good = settings_at(directory.path(), UNUSED_PORT)?;
    assert_eq!(validate_read_settings(&good), Ok(()));
    let cases = [
        ReadSettings {
            url: "http://example.org:8443".to_owned(),
            ..good.clone()
        },
        ReadSettings {
            url: "https://u@example.org".to_owned(),
            ..good.clone()
        },
        ReadSettings {
            user: String::new(),
            ..good.clone()
        },
        ReadSettings {
            user: "a b".to_owned(),
            ..good.clone()
        },
        ReadSettings {
            user: "u".repeat(MAX_USER_BYTES + 1),
            ..good.clone()
        },
        ReadSettings {
            timeout_ms: 0,
            ..good.clone()
        },
        ReadSettings {
            timeout_ms: MAX_READ_TIMEOUT_MS + 1,
            ..good.clone()
        },
        ReadSettings {
            database: Some("a;b".to_owned()),
            ..good.clone()
        },
    ];
    cases
        .iter()
        .for_each(|case| assert_eq!(validate_read_settings(case), Err(TraceError::Setup), "{case:?}"));
    let none = ReadSettings { database: None, ..good };
    assert_eq!(validate_read_settings(&none), Ok(()));
    Ok(())
}


#[test]
fn the_settings_file_is_strict_yaml() -> TestResult {
    let directory = tempdir()?;
    let path = directory.path().join("reader.yaml");
    write(&path, "url: http://127.0.0.1:8123\nuser: span_reader\npassword_file: /x\n")?;
    let loaded = load_read_settings(&path)?;
    assert_eq!(loaded.timeout_ms, DEFAULT_READ_TIMEOUT_MS);
    assert_eq!(loaded.database, None);
    write(&path, "url: http://127.0.0.1:8123\nuser: span_reader\npassword_file: /x\nextra: 1\n")?;
    assert_eq!(load_read_settings(&path), Err(TraceError::Setup));
    write(&path, "url: http://example.org\nuser: span_reader\npassword_file: /x\n")?;
    assert_eq!(load_read_settings(&path), Err(TraceError::Setup));
    assert_eq!(load_read_settings(&directory.path().join("absent.yaml")), Err(TraceError::Setup));
    Ok(())
}


#[test]
fn a_served_trace_goes_through_the_check_and_the_pinned_statement() -> TestResult {
    let Ran { outcome, seen } = run_against(vec![changed_reply(), ok_reply(lines_of(1, "x"))], BIG_DEADLINE)?;
    let reply = outcome?;
    assert_eq!(reply.spans.len(), 1);
    let check = seen.first().ok_or("no check")?;
    let request = seen.get(1).ok_or("no request")?;
    assert!(check.contains("system"), "{check}");
    assert!(request.contains("readonly=2"), "{request}");
    assert!(request.contains("param_tenant=a"));
    assert!(request.contains(&format!("param_trace={TRACE_HEX}")));
    assert!(request.contains(&format!("param_since={SINCE}")));
    assert!(request.contains("database=ostyr"));
    assert!(request.contains("http_write_exception_in_output_format=0"));
    assert!(request.to_ascii_lowercase().contains("x-clickhouse-user: span_reader"));
    assert!(request.ends_with(STATEMENT), "{request}");
    Ok(())
}


#[test]
fn a_two_thousand_and_one_row_reply_is_truncated_and_marked() -> TestResult {
    let rows = (MAX_TRACE_SPANS + ONE_MORE) as u64;
    let Ran { outcome, seen: _ } = run_against(vec![changed_reply(), ok_reply(lines_of(rows, "x"))], BIG_DEADLINE)?;
    let reply = outcome?;
    assert_eq!(reply.spans.len(), MAX_TRACE_SPANS);
    assert!(reply.truncated);
    Ok(())
}


#[test]
fn a_hostile_reply_is_bounded_whatever_it_holds() -> TestResult {
    let mut body = lines_of(1, "x");
    let huge = with_field(row_value(HUGE_ROW, "x"), "message", json!("m".repeat(HOSTILE_MESSAGE_BYTES)));
    body.extend_from_slice(format!("{huge}\n").as_bytes());
    let Ran { outcome, seen: _ } = run_against(vec![changed_reply(), ok_reply(body)], BIG_DEADLINE)?;
    let reply = outcome?;
    assert_eq!((reply.spans.len(), reply.skipped), (1, 1));
    let oversized = vec![b'x'; usize::try_from(MAX_TRACE_BODY_BYTES)? + ONE_MORE];
    let Ran { outcome: refused, seen } = run_against(vec![changed_reply(), ok_reply(oversized)], BIG_DEADLINE)?;
    assert_eq!(refused, Err(TraceError::BoundReached));
    assert!(seen.len() >= MIN_REQUESTS && seen.iter().all(|entry| entry == WRITE_FAILED || !entry.is_empty()));
    Ok(())
}


#[test]
fn a_bound_code_is_a_named_bound_and_other_codes_are_refusals() -> TestResult {
    let bounded = run_against(vec![changed_reply(), failing_reply(CODE_ROWS_TEXT, MARKER)], BIG_DEADLINE)?;
    assert_eq!(bounded.outcome, Err(TraceError::BoundReached));
    let slow = run_against(vec![changed_reply(), failing_reply(CODE_SLOW_TEXT, MARKER)], BIG_DEADLINE)?;
    assert_eq!(slow.outcome, Err(TraceError::BoundReached));
    let other = run_against(vec![changed_reply(), failing_reply(CODE_OTHER_TEXT, MARKER)], BIG_DEADLINE)?;
    assert_eq!(other.outcome, Err(TraceError::Unavailable));
    let rights = run_against(
        vec![
            changed_reply(),
            Scripted {
                status: "403 Forbidden",
                ..failing_reply(CODE_NO_RIGHTS_TEXT, MARKER)
            },
        ],
        BIG_DEADLINE,
    )?;
    assert_eq!(rights.outcome, Err(TraceError::Refused));
    Ok(())
}


#[test]
fn a_write_statement_is_refused_by_the_readonly_setting_it_runs_under() -> TestResult {
    let refused = run_against(
        vec![
            changed_reply(),
            Scripted {
                status: "403 Forbidden",
                ..failing_reply(CODE_READONLY_TEXT, MARKER)
            },
        ],
        BIG_DEADLINE,
    )?;
    assert_eq!(refused.outcome, Err(TraceError::Refused));
    let request = refused.seen.get(1).ok_or("no request")?;
    assert!(request.contains("readonly=2"));
    Ok(())
}


#[test]
fn a_profile_that_changed_a_setting_is_refused_before_the_query() -> TestResult {
    let mut changed = changed_reply();
    changed.body.extend_from_slice(b"\nmax_threads");
    let Ran { outcome, seen } = run_against(vec![changed], BIG_DEADLINE)?;
    assert_eq!(outcome, Err(TraceError::ProfileChanged));
    assert_eq!(seen.len(), 1);
    let Ran { outcome: refused, seen: _ } = run_against(vec![failing_reply("164", MARKER)], BIG_DEADLINE)?;
    assert_eq!(refused, Err(TraceError::ProfileChanged));
    let Ran { outcome: down, seen: _ } = run_against(vec![failing_reply(CODE_OTHER_TEXT, MARKER)], BIG_DEADLINE)?;
    assert_eq!(down, Err(TraceError::Unavailable));
    Ok(())
}


#[test]
fn a_hanging_server_is_unavailable_at_the_injected_deadline() -> TestResult {
    let (release, held) = channel();
    let hung = Scripted {
        hold: Some(held),
        ..changed_reply()
    };
    let Ran { outcome, seen: _ } = run_against_then(vec![hung], SMALL_DEADLINE, &release)?;
    assert_eq!(outcome, Err(TraceError::Unavailable));
    Ok(())
}


fn run_against_then(script: Vec<Scripted>, deadline: Duration, release: &std::sync::mpsc::Sender<()>) -> Result<Ran, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let directory = tempdir()?;
    let settings = settings_at(directory.path(), port)?;
    let stand = serve_script(listener, script)?;
    let outcome = fetch_trace(&settings, &query_for("a")?, deadline);
    release.send(())?;
    let seen = finish(stand)?;
    Ok(Ran { outcome, seen })
}


#[test]
fn a_missing_password_or_certificate_is_a_setup_error() -> TestResult {
    let directory = tempdir()?;
    let mut settings = settings_at(directory.path(), 1)?;
    settings.password_file = directory.path().join("absent.pw");
    assert_eq!(fetch_trace(&settings, &query_for("a")?, BIG_DEADLINE), Err(TraceError::Setup));
    let mut with_ca = settings_at(directory.path(), 1)?;
    with_ca.ca_file = Some(directory.path().join("absent.pem"));
    assert_eq!(fetch_trace(&with_ca, &query_for("a")?, BIG_DEADLINE), Err(TraceError::Setup));
    let mut bad_ca = settings_at(directory.path(), 1)?;
    let pem = directory.path().join("bad.pem");
    write(&pem, "not a certificate")?;
    bad_ca.ca_file = Some(pem);
    assert_eq!(fetch_trace(&bad_ca, &query_for("a")?, BIG_DEADLINE), Err(TraceError::Setup));
    let mut binary = settings_at(directory.path(), 1)?;
    write(&binary.password_file, BAD_UTF8)?;
    set_permissions(&binary.password_file, Permissions::from_mode(SECRET_MODE))?;
    binary.timeout_ms = TIMEOUT_MS;
    assert_eq!(fetch_trace(&binary, &query_for("a")?, BIG_DEADLINE), Err(TraceError::Setup));
    let invalid = ReadSettings {
        timeout_ms: 0,
        ..settings_at(directory.path(), 1)?
    };
    assert_eq!(fetch_trace(&invalid, &query_for("a")?, BIG_DEADLINE), Err(TraceError::Setup));
    Ok(())
}


#[test]
fn a_refused_connection_is_unavailable() -> TestResult {
    let held = TcpListener::bind("127.0.0.1:0")?;
    let port = held.local_addr()?.port();
    drop(held);
    let directory = tempdir()?;
    let settings = settings_at(directory.path(), port)?;
    let outcome = fetch_trace(&settings, &query_for("a")?, BIG_DEADLINE);
    assert_eq!(outcome, Err(TraceError::Unavailable));
    Ok(())
}


#[test]
fn no_error_carries_the_hostile_text_the_server_sent() -> TestResult {
    let hostile = format!("{{\"exception\":\"{MARKER} {TRACE_HEX} a\"}}");
    let outcomes = [
        run_against(vec![changed_reply(), failing_reply(CODE_ROWS_TEXT, &hostile)], BIG_DEADLINE)?.outcome,
        run_against(vec![changed_reply(), failing_reply(CODE_OTHER_TEXT, &hostile)], BIG_DEADLINE)?.outcome,
        run_against(vec![failing_reply("164", &hostile)], BIG_DEADLINE)?.outcome,
    ];
    outcomes.iter().for_each(|outcome| {
        let text = format!("{outcome:?}");
        assert!(!text.contains(MARKER) && !text.contains(TRACE_HEX), "{text}");
        assert!(outcome.is_err());
    });
    Ok(())
}


#[test]
fn a_check_reply_cut_short_is_unavailable() -> TestResult {
    let cut = Scripted {
        cut_body_at: Some(1),
        ..changed_reply()
    };
    let ran = run_against(vec![cut], BIG_DEADLINE)?;
    assert_eq!(ran.outcome, Err(TraceError::Unavailable));
    Ok(())
}


fn timed_read(script: Vec<Scripted>, readings: [Duration; READINGS]) -> Result<Ran, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let directory = tempdir()?;
    let settings = settings_at(directory.path(), port)?;
    let agent = new_agent(None, false)?;
    let stand = serve_script(listener, script)?;
    let calls = Cell::new(0);
    let elapsed = || {
        let index = calls.get();
        calls.set(index + 1);
        readings.get(index).copied().unwrap_or(SPENT)
    };
    let outcome = read_trace_timed(&agent, &settings, "readerpw", &query_for("a")?, BIG_DEADLINE, &elapsed);
    let seen = finish(stand)?;
    Ok(Ran { outcome, seen })
}


#[test]
fn a_spent_budget_sends_nothing_at_either_step() -> TestResult {
    let before = timed_read(vec![], [SPENT, SPENT])?;
    assert_eq!(before.outcome, Err(TraceError::Unavailable));
    assert!(before.seen.is_empty());
    let between = timed_read(vec![changed_reply()], [Duration::ZERO, SPENT])?;
    assert_eq!(between.outcome, Err(TraceError::Unavailable));
    assert_eq!(between.seen.len(), 1);
    Ok(())
}


#[test]
fn a_query_that_gets_no_reply_is_unavailable() -> TestResult {
    let silent = Scripted {
        silent: true,
        ..ok_reply(Vec::new())
    };
    let ran = run_against(vec![changed_reply(), silent], BIG_DEADLINE)?;
    assert_eq!(ran.outcome, Err(TraceError::Unavailable));
    assert_eq!(ran.seen.len(), MIN_REQUESTS);
    Ok(())
}


struct Endless {
    handed: u64,
}


impl std::io::Read for Endless {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        buffer.fill(b'\n');
        self.handed += buffer.len() as u64;
        Ok(buffer.len())
    }
}


#[test]
fn an_endless_body_is_cut_at_the_cap_plus_one_byte() -> TestResult {
    let mut endless = Endless { handed: 0 };
    assert_eq!(read_trace_body(&mut endless), Err(TraceError::BoundReached));
    assert!(endless.handed > MAX_TRACE_BODY_BYTES);
    assert!(endless.handed <= MAX_TRACE_BODY_BYTES + 1 + READ_CHUNK_SLACK);
    Ok(())
}


#[test]
fn a_hang_ends_at_the_injected_deadline_whatever_the_setting_allows() -> TestResult {
    let (release, held) = channel();
    let hung = Scripted {
        hold: Some(held),
        ..changed_reply()
    };
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let directory = tempdir()?;
    let settings = ReadSettings {
        timeout_ms: LONG_SETTING_MS,
        ..settings_at(directory.path(), port)?
    };
    let stand = serve_script(listener, vec![hung])?;
    let outcome = fetch_trace(&settings, &query_for("a")?, SMALL_DEADLINE);
    release.send(())?;
    finish(stand)?;
    assert_eq!(outcome, Err(TraceError::Unavailable));
    Ok(())
}


#[test]
fn many_short_lines_are_collected_only_up_to_the_cap_plus_one() -> TestResult {
    let body = b"a\n".repeat(MANY_LINES);
    assert_eq!(body_lines(&body).len(), MAX_TRACE_SPANS + ONE_MORE);
    let reply = decode_body(&body);
    assert!(reply.spans.len() <= MAX_TRACE_SPANS);
    assert!(reply.truncated);
    Ok(())
}


const READ_CHUNK_SLACK: u64 = 65_536;


const LONG_SETTING_MS: u64 = 300_000;


const MANY_LINES: usize = 100_000;
