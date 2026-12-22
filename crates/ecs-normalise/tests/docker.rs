#[path = "common/types.rs"]
mod types;


use ecs_normalise::convert::Outcome;
use ecs_normalise::docker::{docker_event, DockerIdentity, MAX_DOCKER_LINE_BYTES};
use ecs_normalise::error::{DockerFault, NormaliseError};
use serde_json::Value;
use std::error::Error;
use types::TestResult;


const REAL_LINES: &str = include_str!("fixtures/docker_json_file.log");


const MARKER: &str = "MARKER-d0c4e7";


const ID: &str = "3801b059a9f43f7f4c6a05dcdd2364bd9f8a1395d7ced0af511d6490e0460041";


const BIG_NAME_BYTES: usize = 1_000_000;


const LONG_TEXT_BYTES: usize = 10_000_000;


const DEPTH: usize = 20_000;


const ATTR_KEYS: usize = 4_000;


const SECONDS_PREFIX: usize = 19;


const LONG_MESSAGE: usize = 5_000;


fn identity() -> DockerIdentity {
    DockerIdentity {
        container_id: ID.to_string(),
        container_name: Some("web-1".to_string()),
        service_name: Some("web".to_string()),
        runtime: "docker",
    }
}


fn map(line: &str) -> Result<Value, Box<dyn Error>> {
    map_for(line, &identity())
}


fn map_for(line: &str, who: &DockerIdentity) -> Result<Value, Box<dyn Error>> {
    match docker_event(line, who)? {
        Outcome::Event(event) => Ok(serde_json::to_value(&*event)?),
        Outcome::Unknown(kind) => Err(kind.into()),
    }
}


fn record(log: &str, stream: &str, time: &str) -> String {
    format!("{{\"log\":{log},\"stream\":\"{stream}\",\"time\":\"{time}\"}}")
}


fn good_record(log: &str) -> String {
    record(log, "stdout", "2026-12-20T21:32:06.601088994Z")
}


fn fault_of(line: &str) -> Result<DockerFault, Box<dyn Error>> {
    docker_event(line, &identity()).err().ok_or_else(|| "no fault".into())
}


fn all_text(error: &dyn Error) -> String {
    std::iter::successors(Some(error), |found: &&dyn Error| (*found).source())
        .map(|found| format!("{found} {found:?}"))
        .collect::<Vec<String>>()
        .join(" ")
}


fn text<'a>(event: &'a Value, path: &str) -> Option<&'a str> {
    event.pointer(path).and_then(Value::as_str)
}


#[test]
fn every_real_line_maps_with_the_callers_identity() -> TestResult {
    let expected = [
        ("a", "stdout", "2026-12-20T21:32:06.601088994Z"),
        ("b", "stdout", "2026-12-20T21:32:06.652072738Z"),
        ("bad\u{fffd}\u{fffd} end", "stdout", "2026-12-20T21:32:06.940580935Z"),
        ("esc rlo\u{fffd} end", "stdout", "2026-12-20T21:32:07.257095028Z"),
        ("nul\u{fffd} tab\u{fffd}here\u{fffd}", "stdout", "2026-12-20T21:32:07.577153954Z"),
        ("err", "stderr", "2026-12-20T21:32:07.861161704Z"),
        ("tagged", "stdout", "2026-12-20T21:32:08.223196170Z"),
        ("envd", "stdout", "2026-12-20T21:32:08.557462266Z"),
    ];
    let lines: Vec<&str> = REAL_LINES.lines().collect();
    assert_eq!(lines.len(), expected.len());
    for (line, (message, stream, time)) in lines.iter().zip(expected) {
        let event = map(line)?;
        assert_eq!(text(&event, "/message"), Some(message), "{line}");
        assert_eq!(text(&event, "/event/action"), Some(stream), "{line}");
        assert_eq!(text(&event, "/event/dataset"), Some("docker.log"));
        assert_eq!(text(&event, "/event/module"), Some("docker"));
        assert_eq!(text(&event, "/event/kind"), Some("event"));
        assert_eq!(event.pointer("/event/category"), Some(&serde_json::json!(["host"])));
        assert_eq!(event.pointer("/event/type"), Some(&serde_json::json!(["info"])));
        assert_eq!(text(&event, "/container/id"), Some(ID));
        assert_eq!(text(&event, "/container/name"), Some("web-1"));
        assert_eq!(text(&event, "/container/runtime"), Some("docker"));
        assert_eq!(text(&event, "/service/name"), Some("web"));
        let stamp = text(&event, "/@timestamp").ok_or("no time")?;
        assert!(stamp.starts_with(time.get(..SECONDS_PREFIX).ok_or("short time")?), "{stamp}");
    }
    Ok(())
}


#[test]
fn a_colour_code_in_a_container_line_never_splits_a_word() -> TestResult {
    let cases = [
        ("\"pass\\u001b[0mword\\n\"", "password"),
        ("\"pass\\u001b]0;x\\u0007word\\n\"", "password[hidden: 0;x]"),
        ("\"pass\\u001b[4Dword\\n\"", "pass\u{fffd}[4Dword"),
        ("\"\\u001b[0m\\n\"", ""),
    ];
    for (log, message) in cases {
        assert_eq!(text(&map(&good_record(log))?, "/message"), Some(message), "{log}");
    }
    Ok(())
}


#[test]
fn only_one_trailing_line_feed_is_removed() -> TestResult {
    assert_eq!(text(&map(&good_record("\"x\\n\\n\""))?, "/message"), Some("x\u{fffd}"));
    assert_eq!(text(&map(&good_record("\"\\n\""))?, "/message"), Some(""));
    Ok(())
}


#[test]
fn the_identity_comes_from_the_caller_never_from_the_line() -> TestResult {
    let line = format!(
        "{{\"log\":\"x\",\"stream\":\"stdout\",\"container\":{{\"id\":\"{MARKER}\"}},\"service\":{{\"name\":\"{MARKER}\"}},\"attrs\":{{\"container\":\"{MARKER}\"}},\"time\":\"2026-12-20T21:32:06Z\"}}"
    );
    let event = map(&line)?;
    assert_eq!(text(&event, "/container/id"), Some(ID));
    assert_eq!(text(&event, "/service/name"), Some("web"));
    assert!(!event.to_string().contains(MARKER));
    Ok(())
}


#[test]
fn an_identity_without_names_leaves_them_out() -> TestResult {
    let bare = DockerIdentity {
        container_name: None,
        service_name: Some(String::new()),
        ..identity()
    };
    let event = map_for(&good_record("\"x\""), &bare)?;
    assert_eq!(event.pointer("/container/name"), None);
    assert_eq!(event.pointer("/service"), None);
    assert_eq!(text(&event, "/container/id"), Some(ID));
    let blank = DockerIdentity {
        container_name: Some(String::new()),
        ..identity()
    };
    assert_eq!(map_for(&good_record("\"x\""), &blank)?.pointer("/container/name"), None);
    Ok(())
}


#[test]
fn a_one_megabyte_name_is_cut_and_a_control_name_is_cleaned() -> TestResult {
    let huge = DockerIdentity {
        container_name: Some("n".repeat(BIG_NAME_BYTES)),
        service_name: Some("a\u{1b}b".to_string()),
        ..identity()
    };
    let event = map_for(&good_record("\"x\""), &huge)?;
    let name = text(&event, "/container/name").ok_or("no name")?;
    assert!(name.len() < BIG_NAME_BYTES && name.contains("[cut, 1000000 chars]"));
    assert_eq!(text(&event, "/service/name"), Some("a\u{fffd}b"));
    Ok(())
}


#[test]
fn a_bad_container_id_is_refused_before_any_parse() -> TestResult {
    for bad in [&ID[1..], &ID.to_uppercase(), "", &format!("{ID}0"), &format!("g{}", &ID[1..])] {
        let who = DockerIdentity {
            container_id: bad.to_string(),
            ..identity()
        };
        let fault = docker_event(&good_record("\"x\""), &who).err().ok_or("no fault")?;
        assert!(matches!(fault, DockerFault::BadContainerId), "{bad}");
        let unparsable = docker_event(MARKER, &who).err().ok_or("no fault")?;
        assert!(matches!(unparsable, DockerFault::BadContainerId), "{bad}");
    }
    Ok(())
}


#[test]
fn the_length_is_checked_before_the_parser_runs() -> TestResult {
    let padding = "x".repeat(MAX_DOCKER_LINE_BYTES);
    let valid = good_record(&format!("\"{padding}\""));
    assert!(valid.len() > MAX_DOCKER_LINE_BYTES);
    assert!(matches!(fault_of(&valid)?, DockerFault::TooLong));
    let huge = good_record(&format!("\"{}\"", "y".repeat(LONG_TEXT_BYTES)));
    assert!(matches!(fault_of(&huge)?, DockerFault::TooLong));
    let at_limit = format!("{}{}", good_record("\"\""), " ".repeat(MAX_DOCKER_LINE_BYTES - good_record("\"\"").len()));
    assert_eq!(at_limit.len(), MAX_DOCKER_LINE_BYTES);
    assert!(map(&at_limit).is_ok());
    let over_limit = format!("{at_limit} ");
    assert!(matches!(fault_of(&over_limit)?, DockerFault::TooLong));
    Ok(())
}


#[test]
fn a_long_message_is_cut_with_the_visible_marker() -> TestResult {
    let line = good_record(&format!("\"{}\"", "m".repeat(LONG_MESSAGE)));
    let event = map(&line)?;
    let message = text(&event, "/message").ok_or("no message")?;
    assert!(message.ends_with("[cut, 5000 chars]"));
    Ok(())
}


#[test]
fn the_fault_table() -> TestResult {
    let table: Vec<(String, &str)> = vec![
        ("not json".to_string(), "bad_json"),
        ("[\"log\"]".to_string(), "bad_json"),
        ("{\"log\":".to_string(), "bad_json"),
        (String::new(), "bad_json"),
        (
            "{\"log\":\"a\",\"log\":\"b\",\"stream\":\"stdout\",\"time\":\"2026-12-20T21:32:06Z\"}".to_string(),
            "duplicate_key",
        ),
        ("{\"stream\":\"stdout\",\"time\":\"2026-12-20T21:32:06Z\"}".to_string(), "missing_log"),
        (good_record("null"), "missing_log"),
        (good_record("7"), "missing_log"),
        (good_record("[\"a\"]"), "missing_log"),
        ("{\"log\":\"a\",\"stream\":\"stdout\"}".to_string(), "bad_time"),
        (record("\"a\"", "stdout", "yesterday"), "bad_time"),
        ("{\"log\":\"a\",\"stream\":\"stdout\",\"time\":5}".to_string(), "bad_time"),
        ("{\"log\":\"a\",\"time\":\"2026-12-20T21:32:06Z\"}".to_string(), "bad_stream"),
        (record("\"a\"", "STDOUT", "2026-12-20T21:32:06Z"), "bad_stream"),
        (record("\"a\"", "stdout\\u0000", "2026-12-20T21:32:06Z"), "bad_stream"),
        (record("\"a\"", "", "2026-12-20T21:32:06Z"), "bad_stream"),
        (
            "{\"log\":\"a\",\"stream\":null,\"time\":\"2026-12-20T21:32:06Z\"}".to_string(),
            "bad_stream",
        ),
    ];
    for (line, name) in table {
        let fault = fault_of(&line)?;
        assert_eq!(fault.to_string(), name, "{line}");
    }
    Ok(())
}


#[test]
fn the_time_edges() -> TestResult {
    let utc = |time: &str| map(&record("\"a\"", "stdout", time));
    let refused = |time: &str| docker_event(&record("\"a\"", "stdout", time), &identity()).err();
    for bad in [
        "9999-12-31T23:00:00-02:00",
        "10000-01-01T00:00:00Z",
        "0000-01-01T00:00:00+01:00",
        "2026-12-20T21:32:06+99:99",
        "",
    ] {
        assert!(matches!(refused(bad), Some(DockerFault::BadTime)), "{bad}");
    }
    assert_eq!(text(&utc("1969-12-31T23:59:59Z")?, "/@timestamp"), Some("1969-12-31T23:59:59Z"));
    assert_eq!(text(&utc("9999-12-31T23:59:59Z")?, "/@timestamp"), Some("9999-12-31T23:59:59Z"));
    assert_eq!(text(&utc("0000-01-01T00:00:00Z")?, "/@timestamp"), Some("0000-01-01T00:00:00Z"));
    assert_eq!(text(&utc("2026-12-20T23:32:06+02:00")?, "/@timestamp"), Some("2026-12-20T21:32:06Z"));
    assert_eq!(text(&utc("2016-12-31T23:59:60Z")?, "/@timestamp"), Some("2016-12-31T23:59:59.999999999Z"));
    Ok(())
}


#[test]
fn a_depth_bomb_is_a_fixed_fault_or_skipped() -> TestResult {
    let bomb = format!("{{\"log\":{}{}", "[".repeat(DEPTH), "]".repeat(DEPTH));
    let fault = fault_of(&bomb)?;
    assert!(matches!(fault, DockerFault::BadJson));
    let closed = good_record(&format!("{}{}", "[".repeat(DEPTH), "]".repeat(DEPTH)));
    assert!(matches!(fault_of(&closed)?, DockerFault::MissingLog));
    let inside = format!(
        "{{\"log\":\"a\",\"stream\":\"stdout\",\"time\":\"2026-12-20T21:32:06Z\",\"attrs\":{}{}}}",
        "[".repeat(DEPTH),
        "]".repeat(DEPTH)
    );
    assert_eq!(text(&map(&inside)?, "/message"), Some("a"));
    Ok(())
}


#[test]
fn a_forged_event_inside_log_stays_in_the_message() -> TestResult {
    let forged = "{\\\"event\\\":{\\\"kind\\\":\\\"alert\\\"},\\\"container\\\":{\\\"id\\\":\\\"x\\\"}}";
    let event = map(&good_record(&format!("\"{forged}\"")))?;
    assert_eq!(text(&event, "/event/kind"), Some("event"));
    assert_eq!(text(&event, "/container/id"), Some(ID));
    assert!(text(&event, "/message").ok_or("no message")?.contains("alert"));
    Ok(())
}


#[test]
fn unknown_keys_with_big_values_are_skipped() -> TestResult {
    let short: Vec<String> = (0..ATTR_KEYS).map(|index| format!("\"k{index}\":\"v\"")).collect();
    let fits = format!(
        "{{\"log\":\"a\",\"stream\":\"stderr\",\"attrs\":{{{}}},\"time\":\"2026-12-20T21:32:06Z\"}}",
        short.join(",")
    );
    assert!(fits.len() <= MAX_DOCKER_LINE_BYTES);
    assert_eq!(text(&map(&fits)?, "/event/action"), Some("stderr"));
    Ok(())
}


#[test]
fn no_fault_holds_document_text() -> TestResult {
    let lines = [
        format!("{{\"log\":\"{MARKER}\",\"log\":\"{MARKER}\"}}"),
        format!("{{\"{MARKER}\":{MARKER}}}"),
        format!("{{\"log\":\"{MARKER}"),
        record(&format!("\"{MARKER}\""), "stdout", MARKER),
        record(&format!("\"{MARKER}\""), MARKER, "2026-12-20T21:32:06Z"),
        format!("{{\"stream\":\"{MARKER}\",\"time\":\"{MARKER}\"}}"),
        format!("[\"{MARKER}\"]"),
        MARKER.to_string(),
        format!("{{\"log\":{{\"{MARKER}\":[{MARKER}]}}}}"),
    ];
    for line in lines {
        let fault = docker_event(&line, &identity()).err().ok_or("no fault")?;
        assert!(!all_text(&fault).contains(MARKER), "{line}");
        let wrapped = NormaliseError::Docker(fault);
        assert!(!all_text(&wrapped).contains(MARKER), "{line}");
        assert!(wrapped.source().is_some());
    }
    let every = [
        DockerFault::BadJson,
        DockerFault::DuplicateKey,
        DockerFault::MissingLog,
        DockerFault::BadTime,
        DockerFault::BadStream,
        DockerFault::TooLong,
        DockerFault::BadContainerId,
    ];
    let shown: Vec<String> = every.iter().map(ToString::to_string).collect();
    assert_eq!(
        shown,
        [
            "bad_json",
            "duplicate_key",
            "missing_log",
            "bad_time",
            "bad_stream",
            "too_long",
            "bad_container_id"
        ]
    );
    assert_eq!(
        NormaliseError::Docker(DockerFault::BadJson).to_string(),
        "invalid Docker log line: bad_json"
    );
    Ok(())
}
