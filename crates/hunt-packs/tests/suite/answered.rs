use crate::command_outcome::{bound, finished, scope, set_private, settings};
use crate::common::types::TestResult;
use crate::held::{hold_read, left_after_the_check, CHECK_AND_READ};
use crate::sample::params::{param, sent_params};
use crate::stub::{accept_guarded, read_request, reply, serve, serve_check};
use crate::untouched::untouched;
use hunt_packs::answered::{
    answered_statement, answered_window, class_of, fetch_answered, parse_answered_body, read_answered, read_answered_body, AnsweredClass,
    AnsweredRead, AnsweredRow, MAX_ANSWERED_BODY_BYTES, MAX_ANSWERED_ROWS,
};
use hunt_packs::command_outcome::OutcomeReadError;
use hunt_packs::events::{limits, FetchSettings, LimitKind, MIN_TIMEOUT_MS};
use metric_alerts::fetch::agent_for;
use siem_ingest::reader_profile::pin_clause;
use std::cell::Cell;
use std::io::{self, Read, Write};
use std::net::TcpListener;
use std::thread::{spawn, JoinHandle};
use std::time::Duration;


const NOW: u64 = 1_000_000;


const FROM_MS: &str = "992800000";


const TO_MS: &str = "1000600000";


const LONG: Duration = Duration::from_secs(60);


const OK: &str = "200 OK";


const FAILED: &str = "500 Internal Server Error";


const MARKER: &str = "SERVER-MARKER-5d2e";


const ROWS_AT_THE_BOUND: usize = 20_000;


const BYTES_AT_THE_BOUND: usize = 3_840_000;


const LONGEST_AGENT: usize = 64;


const WINDOW_SECONDS: u64 = 7_200;


const LAST_MILLIS_SECOND: u64 = 9_223_372_036_854_775;


const SKEW: u64 = 600;


const BOTH_BAD: u64 = 2;


const NINE: u64 = 9;


const SEVEN: u64 = 7;


const ENDLESS_CHUNKS: usize = 4_096;


const CHUNK_BYTES: usize = 65_536;


const INVALID_UTF8: [u8; 2] = [0xff, b'\n'];


const STATEMENT: &str = "SELECT
toValidUTF8(substring(`agent.id`, 1, 65)) AS out_agent,
`agent.command.key_class` AS out_class,
toString(max(`agent.command.sequence`)) AS out_sequence
FROM events
WHERE tenant = {tenant:String}
AND `event.dataset` = 'ostyr.agent.command'
AND `agent.command.key_class` IN ('routine', 'sensitive')
AND `agent.command.sequence` > 0
AND `agent.id` != ''
AND `@timestamp` >= fromUnixTimestamp64Milli({from_ms:Int64}, 'UTC')
AND `@timestamp` <= fromUnixTimestamp64Milli({to_ms:Int64}, 'UTC')
GROUP BY out_agent, out_class
ORDER BY out_agent, out_class";


fn attempt_at(port: u16, now: u64, budget: &dyn Fn() -> Duration) -> Result<Result<AnsweredRead, OutcomeReadError>, Box<dyn std::error::Error>> {
    let agent = agent_for(&settings(port))?;
    Ok(read_answered(&agent, &settings(port), "pw", &scope()?, now, budget))
}


fn read_served(
    status: &'static str,
    extra: &'static str,
    body: Vec<u8>,
) -> Result<Result<AnsweredRead, OutcomeReadError>, Box<dyn std::error::Error>> {
    let (listener, port) = bound()?;
    let handle = reply(listener, status, extra, body);
    let outcome = attempt_at(port, NOW, &|| LONG)?;
    finished(handle)?;
    Ok(outcome)
}


fn line(agent: &str, class: &str, sequence: &str) -> String {
    format!("{{\"out_agent\":\"{agent}\",\"out_class\":\"{class}\",\"out_sequence\":\"{sequence}\"}}\n")
}


fn row(agent: &str, class: AnsweredClass, sequence: u64) -> AnsweredRow {
    AnsweredRow {
        agent: agent.to_owned(),
        class,
        sequence,
    }
}


fn list(rows: Vec<AnsweredRow>, skipped: u64) -> AnsweredRead {
    AnsweredRead { rows, skipped }
}


/// Answers the settings check, then starts a reply whose body `write_body` chooses, and closes.
fn raw_reply(listener: TcpListener, head: &'static str, write_body: fn(&mut dyn Write) -> io::Result<()>) -> JoinHandle<io::Result<String>> {
    spawn(move || {
        serve_check(&listener)?;
        let mut stream = accept_guarded(&listener)?;
        let seen = read_request(&mut stream)?;
        stream.write_all(head.as_bytes())?;
        write_body(&mut stream)?;
        Ok(seen)
    })
}


#[test]
fn the_statement_is_pinned_whole_with_the_reader_pins() -> TestResult {
    let pins = pin_clause(&limits(), MAX_ANSWERED_ROWS);
    assert_eq!(answered_statement(), format!("{STATEMENT}{pins} FORMAT JSONEachRow"));
    assert!(pins.contains("max_result_rows = 20000,"), "{pins}");
    assert!(pins.contains("max_rows_to_read = 10000000,"), "{pins}");
    assert!(pins.contains("result_overflow_mode = 'throw'"), "{pins}");
    Ok(())
}


#[test]
fn a_read_sends_the_three_parameters_and_the_whole_statement() -> TestResult {
    let (listener, port) = bound()?;
    let body = format!("{}{}", line("pc-01", "routine", "9"), line("pc-01", "sensitive", "7"));
    let handle = reply(listener, OK, "", body.into_bytes());
    let read = attempt_at(port, NOW, &|| LONG)??;
    let expected_rows = vec![row("pc-01", AnsweredClass::Routine, NINE), row("pc-01", AnsweredClass::Sensitive, SEVEN)];
    assert_eq!(read, list(expected_rows, 0));
    let request = finished(handle)?;
    for (name, value) in [("param_tenant", "acme"), ("param_from_ms", FROM_MS), ("param_to_ms", TO_MS)] {
        assert_eq!(param(&request, name)?, value, "{name}");
    }
    let mut names: Vec<String> = sent_params(&request)?
        .into_iter()
        .map(|(name, _)| name)
        .filter(|name| name.starts_with("param_"))
        .collect();
    names.sort();
    assert_eq!(names, ["param_from_ms", "param_tenant", "param_to_ms"]);
    assert!(request.ends_with(&format!("\r\n\r\n{}", answered_statement())));
    Ok(())
}


#[test]
fn the_window_is_two_hours_back_and_the_skew_ahead() -> TestResult {
    let pair = |from: &str, to: &str| Ok((from.to_owned(), to.to_owned()));
    assert_eq!(answered_window(NOW), pair(FROM_MS, TO_MS));
    assert_eq!(answered_window(0), pair("0", "600000"));
    assert_eq!(answered_window(WINDOW_SECONDS), pair("0", "7800000"));
    assert_eq!(answered_window(WINDOW_SECONDS + 1), pair("1000", "7801000"));
    assert_eq!(
        answered_window(LAST_MILLIS_SECOND - SKEW),
        pair("9223372036846975000", "9223372036854775000")
    );
    assert_eq!(answered_window(LAST_MILLIS_SECOND - SKEW + 1), Err(OutcomeReadError::Window));
    assert_eq!(answered_window(u64::MAX - SKEW), Err(OutcomeReadError::Window));
    assert_eq!(answered_window(u64::MAX), Err(OutcomeReadError::Window));
    let (listener, port) = bound()?;
    assert_eq!(attempt_at(port, u64::MAX, &|| LONG)?, Err(OutcomeReadError::Window));
    assert!(untouched(&listener)?);
    Ok(())
}


#[test]
fn twenty_thousand_rows_are_read_and_one_more_is_a_named_error() -> TestResult {
    let good = line("pc-01", "routine", "9");
    let read = parse_answered_body(good.repeat(ROWS_AT_THE_BOUND).as_bytes())?;
    assert_eq!((read.rows.len(), read.skipped), (ROWS_AT_THE_BOUND, 0));
    let over = good.repeat(ROWS_AT_THE_BOUND + 1);
    assert_eq!(parse_answered_body(over.as_bytes()), Err(OutcomeReadError::ReadLimit(LimitKind::Rows)));
    let counted_first = format!("{MARKER}\n").repeat(ROWS_AT_THE_BOUND + 1);
    assert_eq!(
        parse_answered_body(counted_first.as_bytes()),
        Err(OutcomeReadError::ReadLimit(LimitKind::Rows))
    );
    assert_eq!(read_served(OK, "", over.into_bytes())?, Err(OutcomeReadError::ReadLimit(LimitKind::Rows)));
    Ok(())
}


#[test]
fn a_full_list_of_the_longest_rows_fits_the_byte_cap() -> TestResult {
    let longest = line(&"a".repeat(LONGEST_AGENT), "sensitive", &u64::MAX.to_string());
    let body = longest.repeat(ROWS_AT_THE_BOUND);
    assert!(body.len() <= BYTES_AT_THE_BOUND);
    let read = parse_answered_body(&read_answered_body(&mut body.as_bytes())?)?;
    assert_eq!((read.rows.len(), read.skipped), (ROWS_AT_THE_BOUND, 0));
    Ok(())
}


#[test]
fn a_body_over_the_byte_cap_is_named() -> TestResult {
    assert_eq!(MAX_ANSWERED_BODY_BYTES, BYTES_AT_THE_BOUND as u64);
    let at = vec![b'x'; BYTES_AT_THE_BOUND];
    assert_eq!(read_answered_body(&mut at.as_slice())?.len(), BYTES_AT_THE_BOUND);
    let over = vec![b'x'; BYTES_AT_THE_BOUND + 1];
    assert_eq!(read_answered_body(&mut over.as_slice()), Err(OutcomeReadError::BodyOverCap));
    assert_eq!(read_answered_body(&mut io::repeat(b'x')), Err(OutcomeReadError::BodyOverCap));
    Ok(())
}


#[test]
fn a_bad_row_is_skipped_and_counted_and_the_others_kept() -> TestResult {
    let first = line("pc-01", "routine", "9");
    let last = line("pc-02", "sensitive", "7");
    let kept = vec![row("pc-01", AnsweredClass::Routine, NINE), row("pc-02", AnsweredClass::Sensitive, SEVEN)];
    for bad in [
        line(&"a".repeat(LONGEST_AGENT + 1), "routine", "9"),
        line("", "routine", "9"),
        line("pc-03", "x", "9"),
        line("pc-03", "", "9"),
        line("pc-03", "Routine", "9"),
        line("pc-03", "routine", ""),
        line("pc-03", "routine", "0"),
        line("pc-03", "routine", "09"),
        line("pc-03", "routine", "+9"),
        line("pc-03", "routine", "-9"),
        line("pc-03", "routine", " 9"),
        line("pc-03", "routine", "9.0"),
        line("pc-03", "routine", "18446744073709551616"),
        line("pc-03", "routine", "100000000000000000000"),
    ] {
        let body = format!("{first}{bad}{last}");
        assert_eq!(parse_answered_body(body.as_bytes()), Ok(list(kept.clone(), 1)), "{bad}");
        let twice = format!("{bad}{first}{last}{bad}");
        assert_eq!(parse_answered_body(twice.as_bytes()), Ok(list(kept.clone(), BOTH_BAD)), "{bad}");
    }
    Ok(())
}


#[test]
fn values_at_their_bound_are_kept_exactly() -> TestResult {
    let longest = "a".repeat(LONGEST_AGENT);
    let body = format!("{}{}", line(&longest, "routine", &u64::MAX.to_string()), line("p", "sensitive", "1"));
    let expected = vec![row(&longest, AnsweredClass::Routine, u64::MAX), row("p", AnsweredClass::Sensitive, 1)];
    assert_eq!(parse_answered_body(body.as_bytes()), Ok(list(expected, 0)));
    assert_eq!(class_of("routine"), Some(AnsweredClass::Routine));
    assert_eq!(class_of("sensitive"), Some(AnsweredClass::Sensitive));
    assert_eq!(class_of("routine "), None);
    Ok(())
}


#[test]
fn a_line_of_another_shape_refuses_the_whole_reply_with_a_fixed_text() -> TestResult {
    let good = line("pc-01", "routine", "9");
    for bad in [
        format!("{{\"exception\":\"{MARKER}\"}}\n"),
        format!("Code: 241. DB::Exception: {MARKER}\n"),
        format!("{{\"out_agent\":\"{MARKER}\",\"out_class\":\"routine\"}}\n"),
        format!("{{\"out_agent\":\"{MARKER}\",\"out_class\":\"routine\",\"out_sequence\":9}}\n"),
        format!("{{\"out_agent\":\"{MARKER}\",\"out_class\":\"routine\",\"out_sequence\":\"9\",\"{MARKER}\":1}}\n"),
        format!("[\"{MARKER}\",\"routine\",\"9\"]\n"),
        "\n".to_owned(),
        line(MARKER, "routine", "9").trim_end().to_owned(),
    ] {
        let error = parse_answered_body(format!("{good}{bad}").as_bytes()).err().ok_or("accepted")?;
        assert_eq!(error, OutcomeReadError::MalformedReply, "{bad}");
        assert!(!format!("{error} {error:?}").contains(MARKER));
        assert!(std::error::Error::source(&error).is_none());
    }
    assert_eq!(parse_answered_body(&INVALID_UTF8), Err(OutcomeReadError::MalformedReply));
    Ok(())
}


#[test]
fn an_empty_reply_is_an_empty_list() -> TestResult {
    assert_eq!(read_served(OK, "", Vec::new())?, Ok(list(Vec::new(), 0)));
    Ok(())
}


#[test]
fn a_store_error_is_never_an_empty_list() -> TestResult {
    let table = [
        ("X-ClickHouse-Exception-Code: 396\r\n", OutcomeReadError::ReadLimit(LimitKind::Rows)),
        ("X-ClickHouse-Exception-Code: 158\r\n", OutcomeReadError::ReadLimit(LimitKind::Rows)),
        ("X-ClickHouse-Exception-Code: 307\r\n", OutcomeReadError::ReadLimit(LimitKind::Bytes)),
        ("X-ClickHouse-Exception-Code: 159\r\n", OutcomeReadError::ReadLimit(LimitKind::Time)),
        ("X-ClickHouse-Exception-Code: 62\r\n", OutcomeReadError::Unavailable),
        ("", OutcomeReadError::Unavailable),
    ];
    for (header, expected) in table {
        assert_eq!(read_served(FAILED, header, MARKER.as_bytes().to_vec())?, Err(expected), "{header}");
        assert!(read_served(FAILED, header, Vec::new())?.is_err(), "{header}");
    }
    assert_eq!(read_served("403 Forbidden", "", Vec::new())?, Err(OutcomeReadError::Refused));
    Ok(())
}


#[test]
fn a_reply_that_never_ends_is_stopped_at_the_cap() -> TestResult {
    let (listener, port) = bound()?;
    let handle = raw_reply(listener, "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n", |stream| {
        let chunk = vec![b'x'; CHUNK_BYTES];
        let refused = (0..ENDLESS_CHUNKS).find_map(|_| stream.write_all(&chunk).err());
        refused.map(|_| ()).ok_or_else(|| io::Error::other("the whole reply was taken"))
    });
    assert_eq!(attempt_at(port, NOW, &|| LONG)?, Err(OutcomeReadError::BodyOverCap));
    finished(handle)?;
    Ok(())
}


#[test]
fn a_reply_cut_in_the_middle_is_never_a_shorter_list() -> TestResult {
    let heads = [
        "HTTP/1.1 200 OK\r\nContent-Length: 400\r\nConnection: close\r\n\r\n",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n40\r\n",
    ];
    for head in heads {
        let (listener, port) = bound()?;
        let handle = raw_reply(listener, head, |stream| stream.write_all(line("pc-01", "routine", "9").as_bytes()));
        assert_eq!(attempt_at(port, NOW, &|| LONG)?, Err(OutcomeReadError::Unavailable), "{head}");
        finished(handle)?;
    }
    Ok(())
}


#[test]
fn a_body_that_cannot_be_read_keeps_no_text_of_the_peer() -> TestResult {
    struct Broken;
    impl Read for Broken {
        fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other(MARKER))
        }
    }
    let error = read_answered_body(&mut Broken).err().ok_or("accepted")?;
    assert_eq!(error, OutcomeReadError::Unavailable);
    assert!(!format!("{error} {error:?}").contains(MARKER));
    assert!(std::error::Error::source(&error).is_none());
    Ok(())
}


#[test]
fn a_refused_settings_check_stops_before_the_read() -> TestResult {
    let (listener, port) = bound()?;
    let handle = spawn(move || {
        let stream = accept_guarded(&listener)?;
        let seen = serve(stream, FAILED, "X-ClickHouse-Exception-Code: 164\r\n", MARKER.as_bytes())?;
        untouched(&listener).map(|quiet| (seen, quiet))
    });
    assert_eq!(attempt_at(port, NOW, &|| LONG)?, Err(OutcomeReadError::ProfileChanged(1)));
    let (seen, quiet) = handle.join().map_err(|_panic| "the stand-in panicked")??;
    assert!(seen.contains("`system`.`settings`") && !seen.contains("out_agent"), "{seen}");
    assert!(quiet);
    Ok(())
}


#[test]
fn a_deadline_spent_in_the_check_sends_no_read() -> TestResult {
    let (listener, port) = bound()?;
    let check = spawn(move || serve_check(&listener).map(|_seen| listener));
    let asked = Cell::new(0);
    let budget = || {
        asked.set(asked.get() + 1);
        if asked.get() == 1 {
            LONG
        } else {
            Duration::ZERO
        }
    };
    assert_eq!(attempt_at(port, NOW, &budget)?, Err(OutcomeReadError::Unavailable));
    let kept = check.join().map_err(|_panic| "the stand-in panicked")??;
    assert!(untouched(&kept)?);
    assert_eq!(asked.get(), CHECK_AND_READ);
    let (idle, idle_port) = bound()?;
    assert_eq!(attempt_at(idle_port, NOW, &|| Duration::ZERO)?, Err(OutcomeReadError::Unavailable));
    assert!(untouched(&idle)?);
    Ok(())
}


#[test]
fn a_peer_that_never_answers_the_read_ends_at_the_deadline() -> TestResult {
    let (held, port) = bound()?;
    let (release, stand_in) = hold_read(held);
    let asked = Cell::new(0);
    let outcome = attempt_at(port, NOW, &|| left_after_the_check(&asked))?;
    drop(release);
    assert_eq!(outcome, Err(OutcomeReadError::Unavailable));
    assert_eq!(asked.get(), CHECK_AND_READ);
    stand_in.join().map_err(|_panic| "the stand-in panicked")??;
    Ok(())
}


#[test]
fn the_snapshot_entry_checks_the_settings_then_reads() -> TestResult {
    let dir = tempfile::tempdir()?;
    let password_file = dir.path().join("password");
    std::fs::write(&password_file, "pw")?;
    set_private(&password_file)?;
    let (listener, port) = bound()?;
    let good = FetchSettings {
        password_file,
        ..settings(port)
    };
    let short = FetchSettings {
        timeout_ms: MIN_TIMEOUT_MS - 1,
        ..good.clone()
    };
    let missing_password = FetchSettings {
        password_file: dir.path().join("absent"),
        ..good.clone()
    };
    let missing_ca = FetchSettings {
        ca_file: Some(dir.path().join("absent.pem")),
        ..good.clone()
    };
    for broken in [short, missing_password, missing_ca] {
        assert_eq!(fetch_answered(&broken, &scope()?, NOW), Err(OutcomeReadError::Setup));
    }
    assert!(untouched(&listener)?);
    listener.set_nonblocking(false)?;
    let handle = reply(listener, OK, "", line("pc-01", "routine", "9").into_bytes());
    let read = fetch_answered(&good, &scope()?, NOW)?;
    let request = finished(handle)?;
    assert_eq!(read, list(vec![row("pc-01", AnsweredClass::Routine, NINE)], 0));
    assert_eq!(param(&request, "param_from_ms")?, FROM_MS);
    Ok(())
}
