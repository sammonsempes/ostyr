#[path = "common/logging.rs"]
mod logging;
#[path = "common/types.rs"]
mod types;


use ecs_normalise::cli::{parse_format, run_reporting};
use ecs_normalise::convert::Outcome;
use ecs_normalise::error::{JournalFault, NormaliseError};
use ecs_normalise::journald::{
    basename, clean_bytes_with, clean_to, digits, field_of, is_cursor, is_hex, joined_values, journal_cursor, parse_journal, shape, time_from_micros,
    Field, MAX_MESSAGE_CHARS, MAX_MESSAGE_VALUES, MAX_VALUE_BYTES, OVERLONG_VALUE, TERMINAL_CODE_PATTERN, TERMINAL_CODE_RULE, TRANSPORTS,
};
use ecs_normalise::stream::{decode_journald, normalise_stream_capped, normalise_stream_format, Counts, Format, RawLine, MAX_LINE_BYTES};
use logging::{capture_dispatch, ANCHOR};
use serde_json::value::RawValue;
use serde_json::Value;
use std::error::Error;
use std::io::Write;
use std::process::ExitCode;
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use tracing::{Dispatch, Level};
use tracing_subscriber::fmt::writer::BoxMakeWriter;
use types::TestResult;


const CASES: [(&str, &str); 14] = [
    (
        include_str!("fixtures/journald_ubuntu_syslog.json"),
        include_str!("snapshots/journald_ubuntu_syslog.json"),
    ),
    (
        include_str!("fixtures/journald_ubuntu_stdout.json"),
        include_str!("snapshots/journald_ubuntu_stdout.json"),
    ),
    (
        include_str!("fixtures/journald_ubuntu_journal.json"),
        include_str!("snapshots/journald_ubuntu_journal.json"),
    ),
    (
        include_str!("fixtures/journald_ubuntu_kernel.json"),
        include_str!("snapshots/journald_ubuntu_kernel.json"),
    ),
    (
        include_str!("fixtures/journald_ubuntu_forged.json"),
        include_str!("snapshots/journald_ubuntu_forged.json"),
    ),
    (
        include_str!("fixtures/journald_ubuntu_binary_message.json"),
        include_str!("snapshots/journald_ubuntu_binary_message.json"),
    ),
    (
        include_str!("fixtures/journald_ubuntu_null_message.json"),
        include_str!("snapshots/journald_ubuntu_null_message.json"),
    ),
    (
        include_str!("fixtures/journald_rocky_syslog.json"),
        include_str!("snapshots/journald_rocky_syslog.json"),
    ),
    (
        include_str!("fixtures/journald_rocky_stdout.json"),
        include_str!("snapshots/journald_rocky_stdout.json"),
    ),
    (
        include_str!("fixtures/journald_rocky_journal.json"),
        include_str!("snapshots/journald_rocky_journal.json"),
    ),
    (
        include_str!("fixtures/journald_rocky_kernel.json"),
        include_str!("snapshots/journald_rocky_kernel.json"),
    ),
    (
        include_str!("fixtures/journald_rocky_forged.json"),
        include_str!("snapshots/journald_rocky_forged.json"),
    ),
    (
        include_str!("fixtures/journald_rocky_binary_message.json"),
        include_str!("snapshots/journald_rocky_binary_message.json"),
    ),
    (
        include_str!("fixtures/journald_rocky_null_message.json"),
        include_str!("snapshots/journald_rocky_null_message.json"),
    ),
];


const CASE_COUNT: u64 = 14;


const BIG_CAP: u64 = 8_388_608;


const MARKER: &str = "MARKER-7f3a91";


const STAMP: &str = "1797071163165606";


const MAX_STAMP: &str = "253402300799999999";


const OVER_STAMP: &str = "253402300800000000";


const MAX_U64: &str = "18446744073709551615";


const OVER_U64: &str = "18446744073709551616";


const MAX_U32: &str = "4294967295";


const OVER_U32: &str = "4294967296";


const MACHINE: &str = "1d70ab269e4647a89de0448a517ece00";


const CURSOR: &str = "s=9c666ab08e4f47c9ad42e8ff866ae23b;i=57d;b=eb6f434a7bf543b89c280e153cb54cd5;m=c7672e;t=6626d38863f94;x=6ff7f3ccd637395b";


const MAX_LEVEL: u64 = 7;


const PID: u64 = 4242;


const TWO: usize = 2;


const PAIR: u64 = 2;


const LONG_TEXT: usize = 5_000;


const FIELD_COUNT: usize = 10_000;


const NESTING: usize = 100_000;


const HEX_LONG: usize = 300;


const DIGITS_LONG: usize = 100_000;


const LINE_START: usize = 60;


const JOURNALD_LIMIT_BYTES: usize = 4_096;


const JOURNALD_LIMIT_FIELDS: usize = 1_024;


const LONGEST_SENT: usize = 4_087;


const HIDDEN_BYTES: usize = 4_000;


const MANY_CODES: usize = 1_000;


const MESSAGE_ESCAPES: &str = "a\\u001bb\\u0000c\\u202ed\\u3164e";


fn entry(extra: &str) -> String {
    format!("{{\"__REALTIME_TIMESTAMP\":\"{STAMP}\",{extra}}}")
}


fn bare(extra: &str) -> String {
    format!("{{{extra}}}")
}


fn run(input: &str, cap: u64) -> Result<(String, Counts), Box<dyn Error>> {
    let mut out = Vec::new();
    let mut reader = input.as_bytes();
    let counts = normalise_stream_capped(&mut reader, &mut out, cap, Format::Journald)?;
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
        ),
        "{line}"
    );
    Ok(())
}


/// Bytes the way `journalctl` prints an unprintable value.
fn numbers(bytes: &[u8]) -> String {
    format!("[{}]", bytes.iter().map(u8::to_string).collect::<Vec<String>>().join(","))
}


fn sent(json: &str) -> Result<Value, Box<dyn Error>> {
    one(&entry(&format!("\"MESSAGE\":{json}")))
}


fn assert_clean_texts(cases: &[(&[u8], &str)]) -> TestResult {
    for (bytes, expected) in cases {
        let value = sent(&numbers(bytes))?;
        assert_eq!(text(&value, "/message"), Some(*expected), "{bytes:?}");
        assert!(value.pointer("/labels").is_none(), "{bytes:?}");
    }
    Ok(())
}


fn assert_shown(json: &str, message: Option<&str>, label: Option<&str>) -> TestResult {
    let value = sent(json)?;
    let start: String = json.chars().take(LINE_START).collect();
    assert_eq!(text(&value, "/message"), message, "{start}");
    assert_eq!(text(&value, "/labels/journal_bad_message"), label, "{start}");
    Ok(())
}


fn repeated(json: &str, count: usize) -> String {
    format!("[{}]", vec![json; count].join(","))
}


fn text<'a>(value: &'a Value, pointer: &str) -> Option<&'a str> {
    value.pointer(pointer).and_then(Value::as_str)
}


fn raw(json: &str) -> Result<Box<RawValue>, Box<dyn Error>> {
    Ok(RawValue::from_string(json.to_string())?)
}


fn all_text(error: &dyn Error) -> String {
    std::iter::successors(Some(error), |found: &&dyn Error| (*found).source())
        .map(|found| format!("{found} {found:?}"))
        .collect::<Vec<String>>()
        .join(" ")
}


#[test]
fn every_real_entry_gives_its_snapshot() -> TestResult {
    let input: String = CASES.iter().map(|(fixture, _)| fixture.to_string()).collect();
    let mut out = Vec::new();
    let mut reader = input.as_bytes();
    let counts = normalise_stream_format(&mut reader, &mut out, Format::Journald)?;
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
fn the_sender_cannot_name_the_process_through_any_field() -> TestResult {
    let value = one(&entry(
        "\"_COMM\":\"sshd\",\"_EXE\":\"/tmp/x\",\"SYSLOG_IDENTIFIER\":\"sshd\",\"SYSLOG_PID\":\"1\",\"_PID\":\"4242\",\"_CMDLINE\":\"sshd -D\"",
    ))?;
    assert_eq!(text(&value, "/process/name"), Some("x"));
    assert_eq!(text(&value, "/process/executable"), Some("/tmp/x"));
    assert_eq!(value.pointer("/process/pid").and_then(Value::as_u64), Some(PID));
    assert_eq!(text(&value, "/labels/journal_comm"), Some("sshd"));
    assert_eq!(text(&value, "/labels/journal_syslog_identifier"), Some("sshd"));
    assert_eq!(text(&value, "/labels/journal_syslog_pid"), Some("1"));
    Ok(())
}


#[test]
fn a_comm_or_identifier_alone_names_no_process() -> TestResult {
    let value = one(&entry("\"_COMM\":\"bash\",\"SYSLOG_IDENTIFIER\":\"sshd\",\"SYSLOG_PID\":\"1\""))?;
    assert!(value.pointer("/process").is_none(), "{value}");
    assert_eq!(text(&value, "/labels/journal_comm"), Some("bash"));
    assert_eq!(text(&value, "/labels/journal_syslog_identifier"), Some("sshd"));
    Ok(())
}


#[test]
fn the_message_is_cleaned_and_cut_at_its_own_limit() -> TestResult {
    let value = one(&entry(&format!("\"MESSAGE\":\"{MESSAGE_ESCAPES}\"")))?;
    assert_eq!(text(&value, "/message"), Some("a\u{FFFD}b\u{FFFD}c\u{FFFD}d\u{FFFD}e"));
    let long = one(&entry(&format!("\"MESSAGE\":\"{}\"", "m".repeat(LONG_TEXT))))?;
    let message = text(&long, "/message").ok_or("no message")?;
    assert!(message.ends_with(&format!("[cut, {LONG_TEXT} chars]")), "{}", message.len());
    assert!(message.starts_with(&"m".repeat(MAX_MESSAGE_CHARS)));
    let json = one(&entry("\"MESSAGE\":\"{\\\"event\\\":{\\\"kind\\\":\\\"alert\\\"}}\""))?;
    assert_eq!(text(&json, "/message"), Some("{\"event\":{\"kind\":\"alert\"}}"));
    assert_eq!(text(&json, "/event/kind"), Some("event"));
    Ok(())
}


#[test]
fn a_message_of_another_shape_is_an_event_with_a_label() -> TestResult {
    let cases = [
        ("{\"a\":1}", "object"),
        ("12", "number"),
        ("true", "bool"),
        ("false", "bool"),
        ("\"\\ud800\"", "text"),
    ];
    for (json, word) in cases {
        let value = one(&entry(&format!("\"MESSAGE\" : {json}")))?;
        assert!(value.pointer("/message").is_none(), "{json}");
        assert_eq!(text(&value, "/labels/journal_bad_message"), Some(word), "{json}");
    }
    let nothing = one(&entry("\"MESSAGE\":\"\""))?;
    assert!(nothing.pointer("/message").is_none());
    assert!(nothing.pointer("/labels").is_none());
    Ok(())
}


#[test]
fn a_mapped_field_of_another_shape_is_named_never_copied() -> TestResult {
    let cases = [
        ("_PID", "pid"),
        ("_UID", "uid"),
        ("_COMM", "comm"),
        ("_EXE", "exe"),
        ("_CMDLINE", "cmdline"),
        ("_SYSTEMD_UNIT", "unit"),
        ("_HOSTNAME", "hostname"),
        ("_MACHINE_ID", "machineid"),
        ("_BOOT_ID", "bootid"),
        ("_TRANSPORT", "transport"),
        ("PRIORITY", "priority"),
        ("SYSLOG_IDENTIFIER", "syslogidentifier"),
        ("SYSLOG_PID", "syslogpid"),
        ("SYSLOG_FACILITY", "facility"),
        ("__SEQNUM", "seqnum"),
        ("_SOURCE_REALTIME_TIMESTAMP", "sourcerealtime"),
    ];
    for (key, name) in cases {
        let value = one(&entry(&format!("\"{key}\":[\"{MARKER}\",1]")))?;
        assert_eq!(text(&value, &format!("/labels/journal_bad_{name}")), Some("array"), "{key}");
        assert!(!value.to_string().contains(MARKER), "{key}");
    }
    let huge = one(&entry(&format!("\"_PID\":{}", "9".repeat(DIGITS_LONG))))?;
    assert_eq!(text(&huge, "/labels/journal_bad_pid"), Some("number"));
    Ok(())
}


#[test]
fn a_repeated_mapped_key_is_refused_never_merged() -> TestResult {
    refused(&entry("\"MESSAGE\":\"a\",\"MESSAGE\":\"b\""))?;
    refused(&entry("\"MESSAGE\":null,\"MESSAGE\":\"b\""))?;
    refused(&bare(&format!(
        "\"__REALTIME_TIMESTAMP\":\"{STAMP}\",\"__REALTIME_TIMESTAMP\":\"{STAMP}\""
    )))?;
    let error = parse_journal(&entry("\"_PID\":\"1\",\"_PID\":\"2\"")).err().ok_or("no error")?;
    assert!(matches!(error, JournalFault::Duplicate), "{error:?}");
    let other = one(&entry("\"X\":\"a\",\"X\":\"b\""))?;
    assert!(other.pointer("/labels").is_none());
    Ok(())
}


#[test]
fn only_the_realtime_timestamp_is_the_event_time() -> TestResult {
    let value = one(&entry("\"_SOURCE_REALTIME_TIMESTAMP\":\"1000000\""))?;
    assert_eq!(text(&value, "/@timestamp"), Some("2026-12-12T10:26:03.165606Z"));
    assert_eq!(text(&value, "/labels/journal_source_realtime"), Some("1000000"));
    let late = one(&entry(&format!("\"_SOURCE_REALTIME_TIMESTAMP\":\"{OVER_STAMP}\"")))?;
    assert_eq!(text(&late, "/@timestamp"), Some("2026-12-12T10:26:03.165606Z"));
    assert_eq!(text(&late, "/labels/journal_bad_sourcerealtime"), Some("text"));
    Ok(())
}


#[test]
fn a_timestamp_that_cannot_be_stored_refuses_the_entry() -> TestResult {
    let bad = [
        bare("\"MESSAGE\":\"no time\""),
        bare("\"__REALTIME_TIMESTAMP\":\"99999999999999999999\""),
        bare(&format!("\"__REALTIME_TIMESTAMP\":\"{OVER_U64}\"")),
        bare("\"__REALTIME_TIMESTAMP\":\"-1\""),
        bare(&format!("\"__REALTIME_TIMESTAMP\":\"+{STAMP}\"")),
        bare("\"__REALTIME_TIMESTAMP\":\"\""),
        bare(&format!("\"__REALTIME_TIMESTAMP\":\"{OVER_STAMP}\"")),
        bare(&format!("\"__REALTIME_TIMESTAMP\":{STAMP}")),
        bare("\"__REALTIME_TIMESTAMP\":null"),
        bare("\"__REALTIME_TIMESTAMP\":[\"1\"]"),
        bare(&format!("\"__REALTIME_TIMESTAMP\":\"{STAMP} \"")),
        bare(&format!("\"__REALTIME_TIMESTAMP\":\"{}\"", "9".repeat(DIGITS_LONG))),
    ];
    for line in bad {
        refused(&line)?;
        let error = parse_journal(&line).err().ok_or("no error")?;
        assert!(matches!(error, JournalFault::Timestamp), "{line} {error:?}");
    }
    let last = one(&bare(&format!("\"__REALTIME_TIMESTAMP\":\"{MAX_STAMP}\"")))?;
    assert_eq!(text(&last, "/@timestamp"), Some("9999-12-31T23:59:59.999999Z"));
    let first = one(&bare("\"__REALTIME_TIMESTAMP\":\"0\""))?;
    assert_eq!(text(&first, "/@timestamp"), Some("1970-01-01T00:00:00Z"));
    assert!(time_from_micros(u64::MAX).is_err());
    Ok(())
}


#[test]
fn the_priority_is_one_digit_from_zero_to_seven() -> TestResult {
    for level in 0..=MAX_LEVEL {
        let value = one(&entry(&format!("\"PRIORITY\":\"{level}\"")))?;
        assert_eq!(value.pointer("/event/severity").and_then(Value::as_u64), Some(level));
    }
    for bad in ["7 ", "07", "8", "", " 7", "+7", "-1", "x", "٧"] {
        let value = one(&entry(&format!("\"PRIORITY\":\"{bad}\"")))?;
        assert!(value.pointer("/event/severity").is_none(), "{bad}");
        if bad.is_empty() {
            assert!(value.pointer("/labels/journal_bad_priority").is_none());
        } else {
            assert_eq!(text(&value, "/labels/journal_bad_priority"), Some("text"), "{bad}");
        }
    }
    Ok(())
}


#[test]
fn numbers_are_ascii_digits_within_their_type() -> TestResult {
    let value = one(&entry(&format!("\"_PID\":\"{MAX_U32}\",\"_UID\":\"0\",\"__SEQNUM\":\"{MAX_U64}\"")))?;
    assert_eq!(value.pointer("/process/pid").and_then(Value::as_u64), Some(u64::from(u32::MAX)));
    assert_eq!(text(&value, "/user/id"), Some("0"));
    assert_eq!(value.pointer("/event/sequence").and_then(Value::as_u64), Some(u64::MAX));
    for (key, name) in [
        ("_PID", "pid"),
        ("_UID", "uid"),
        ("SYSLOG_PID", "syslogpid"),
        ("SYSLOG_FACILITY", "facility"),
    ] {
        for bad in [OVER_U32, "+1", "-1", "1.5", "0x1", "", " 1", "1 ", "٣", "1e3"] {
            let found = one(&entry(&format!("\"{key}\":\"{bad}\"")))?;
            let label = format!("/labels/journal_bad_{name}");
            if bad.is_empty() {
                assert!(found.pointer(&label).is_none(), "{key} empty");
            } else {
                assert_eq!(text(&found, &label), Some("text"), "{key} {bad}");
            }
        }
    }
    let over = one(&entry(&format!("\"__SEQNUM\":\"{OVER_U64}\"")))?;
    assert!(over.pointer("/event/sequence").is_none());
    assert_eq!(text(&over, "/labels/journal_bad_seqnum"), Some("text"));
    let digits_only = one(&entry(&format!("\"__SEQNUM\":\"{}\"", "9".repeat(DIGITS_LONG))))?;
    assert!(digits_only.pointer("/event/sequence").is_none());
    Ok(())
}


#[test]
fn identifiers_are_32_lowercase_hex_characters() -> TestResult {
    let value = one(&entry(&format!("\"_MACHINE_ID\":\"{MACHINE}\",\"_BOOT_ID\":\"{MACHINE}\"")))?;
    assert_eq!(text(&value, "/host/id"), Some(MACHINE));
    assert_eq!(text(&value, "/labels/journal_boot_id"), Some(MACHINE));
    let upper = MACHINE.to_ascii_uppercase();
    let short = MACHINE.get(..MACHINE.len() - 1).ok_or("short")?;
    let long = format!("{MACHINE}0");
    let marker = format!("{MARKER}{MARKER}-x");
    for bad in [upper.as_str(), short, long.as_str(), marker.as_str(), "g0000000000000000000000000000000"] {
        let found = one(&entry(&format!("\"_MACHINE_ID\":\"{bad}\",\"_BOOT_ID\":\"{bad}\"")))?;
        assert!(found.pointer("/host").is_none(), "{bad}");
        assert_eq!(text(&found, "/labels/journal_bad_machineid"), Some("text"));
        assert_eq!(text(&found, "/labels/journal_bad_bootid"), Some("text"));
        assert!(!found.to_string().contains(MARKER));
    }
    assert!(is_hex(MACHINE, MACHINE.len()));
    assert!(!is_hex("é", TWO));
    Ok(())
}


#[test]
fn the_host_name_is_a_name_not_a_tenant() -> TestResult {
    for name in ["-x", "web-01.corp.example", "a b"] {
        let value = one(&entry(&format!("\"_HOSTNAME\":\"{name}\"")))?;
        assert_eq!(text(&value, "/host/name"), Some(name));
    }
    let spaced = one(&entry("\"_HOSTNAME\":\"admin \""))?;
    assert_eq!(text(&spaced, "/host/name"), Some("admin\u{FFFD}"));
    let wide = one(&entry("\"_HOSTNAME\":\"a\\u3164b\\u202e\""))?;
    assert_eq!(text(&wide, "/host/name"), Some("a\u{FFFD}b\u{FFFD}"));
    Ok(())
}


#[test]
fn the_transport_chooses_the_dataset() -> TestResult {
    for word in TRANSPORTS {
        let value = one(&entry(&format!("\"_TRANSPORT\":\"{word}\"")))?;
        assert_eq!(text(&value, "/event/dataset"), Some(format!("journald.{word}").as_str()));
    }
    for other in ["weird", "SYSLOG", "", "syslog "] {
        let value = one(&entry(&format!("\"_TRANSPORT\":\"{other}\"")))?;
        assert_eq!(text(&value, "/event/dataset"), Some("journald.other"), "{other}");
        assert!(value.pointer("/labels").is_none());
    }
    let none = one(&entry("\"MESSAGE\":\"x\""))?;
    assert_eq!(text(&none, "/event/dataset"), Some("journald.other"));
    let wrong = one(&entry("\"_TRANSPORT\":{\"a\":1}"))?;
    assert_eq!(text(&wrong, "/event/dataset"), Some("journald.other"));
    assert_eq!(text(&wrong, "/labels/journal_bad_transport"), Some("object"));
    assert_eq!(text(&wrong, "/event/module"), Some("journald"));
    Ok(())
}


#[test]
fn the_process_name_is_the_executable_basename() -> TestResult {
    assert_eq!(basename("/usr/bin/sudo"), Some("sudo"));
    assert_eq!(basename("sudo"), Some("sudo"));
    assert_eq!(basename("/usr/"), None);
    assert_eq!(basename("/"), None);
    let dir = one(&entry("\"_EXE\":\"/usr/\""))?;
    assert!(dir.pointer("/process/name").is_none());
    assert_eq!(text(&dir, "/process/executable"), Some("/usr/"));
    let escaped = one(&entry("\"_EXE\":\"/tmp/a\\u001bb\""))?;
    assert_eq!(text(&escaped, "/process/name"), Some("a\u{FFFD}b"));
    let long = one(&entry(&format!("\"_EXE\":\"/{}\"", "e".repeat(LONG_TEXT))))?;
    let name = text(&long, "/process/name").ok_or("no name")?;
    assert!(name.ends_with(&format!("[cut, {LONG_TEXT} chars]")), "{}", name.len());
    Ok(())
}


#[test]
fn the_command_line_is_cleaned_and_cut_at_its_own_limit() -> TestResult {
    let value = one(&entry(&format!("\"_CMDLINE\":\"x\\u001b{}\"", "c".repeat(LONG_TEXT))))?;
    let command = text(&value, "/process/command_line").ok_or("no command")?;
    assert!(command.starts_with("x\u{FFFD}ccc"), "{command}");
    assert!(command.ends_with(&format!("[cut, {} chars]", LONG_TEXT + TWO)), "{}", command.len());
    assert_eq!(clean_to("a\u{1b}", 1), "a[cut, 2 chars]");
    assert_eq!(clean_to("a\u{1b}", TWO), "a\u{FFFD}");
    Ok(())
}


#[test]
fn labels_are_cleaned_and_cut() -> TestResult {
    let value = one(&entry(&format!(
        "\"_COMM\":\"a\\u001b\",\"_SYSTEMD_UNIT\":\"u\\u202e\",\"SYSLOG_IDENTIFIER\":\"{}\"",
        "i".repeat(LONG_TEXT)
    )))?;
    assert_eq!(text(&value, "/labels/journal_comm"), Some("a\u{FFFD}"));
    assert_eq!(text(&value, "/labels/journal_unit"), Some("u\u{FFFD}"));
    let identifier = text(&value, "/labels/journal_syslog_identifier").ok_or("no label")?;
    assert!(identifier.ends_with(&format!("[cut, {LONG_TEXT} chars]")));
    let empty = one(&entry("\"_COMM\":\"\",\"_SYSTEMD_UNIT\":\"\""))?;
    assert!(empty.pointer("/labels").is_none());
    Ok(())
}


#[test]
fn a_line_that_is_not_an_object_is_refused() -> TestResult {
    for line in ["[1]", "\"x\"", "", "12", "null", "not json", &format!("[\"{MARKER}\"]")] {
        let error = parse_journal(line).err().ok_or("no error")?;
        assert!(matches!(error, JournalFault::NotAnObject), "{line}");
    }
    let broken = parse_journal(&entry("\"MESSAGE\":")).err().ok_or("no error")?;
    assert!(matches!(broken, JournalFault::NotJson { .. }), "{broken:?}");
    let spaced = one(&format!("  \t{}", entry("\"MESSAGE\":\"x\"")))?;
    assert_eq!(text(&spaced, "/message"), Some("x"));
    Ok(())
}


#[test]
fn an_entry_without_a_message_or_comm_is_still_an_event() -> TestResult {
    let value = one(&bare(&format!("\"__REALTIME_TIMESTAMP\":\"{STAMP}\"")))?;
    assert_eq!(text(&value, "/event/dataset"), Some("journald.other"));
    assert!(value.pointer("/message").is_none());
    Ok(())
}


#[test]
fn no_error_holds_peer_text() -> TestResult {
    let lines = [
        entry(&format!("\"MESSAGE\":\"{MARKER}\",\"MESSAGE\":\"{MARKER}\"")),
        entry(&format!("\"{MARKER}\":{MARKER}")),
        entry(&format!("\"MESSAGE\":\"{MARKER}")),
        bare(&format!("\"__REALTIME_TIMESTAMP\":\"{MARKER}\"")),
        bare(&format!("\"{MARKER}\":\"{MARKER}\"")),
        format!("[\"{MARKER}\"]"),
        MARKER.to_string(),
        entry(&format!("\"MESSAGE\":{{\"{MARKER}\":[{MARKER}]}}")),
        entry(&format!("\"MESSAGE\":[\"{MARKER}\",{MARKER}]")),
        entry(&format!("\"MESSAGE\":{},\"MESSAGE\":\"{MARKER}\"", numbers(MARKER.as_bytes()))),
    ];
    for line in lines {
        let error = parse_journal(&line).err().ok_or("no error")?;
        assert!(!all_text(&error).contains(MARKER), "{line}");
        let wrapped = decode_journald(1, RawLine::Text(line.clone().into_bytes()), MAX_LINE_BYTES)
            .err()
            .ok_or("no error")?;
        assert!(!all_text(&wrapped).contains(MARKER), "{line}");
        assert!(!all_text(&wrapped.error).contains(MARKER), "{line}");
    }
    for key in [
        "_PID",
        "_UID",
        "PRIORITY",
        "__SEQNUM",
        "SYSLOG_PID",
        "SYSLOG_FACILITY",
        "_SOURCE_REALTIME_TIMESTAMP",
        "_MACHINE_ID",
        "_BOOT_ID",
        "_TRANSPORT",
    ] {
        let line = entry(&format!("\"{key}\":\"{MARKER}\""));
        let shown_text = match parse_journal(&line) {
            Ok(Outcome::Event(event)) => serde_json::to_string(&*event)?,
            Ok(Outcome::Unknown(kind)) => kind,
            Err(error) => all_text(&error),
        };
        assert!(!shown_text.contains(MARKER), "{key}");
    }
    let shown = [JournalFault::NotAnObject, JournalFault::Duplicate, JournalFault::Timestamp];
    assert!(shown.iter().all(|found| !all_text(found).is_empty()));
    Ok(())
}


#[test]
fn the_field_reader_names_shapes_from_the_first_byte() -> TestResult {
    assert_eq!(field_of(None), Field::Absent);
    assert_eq!(field_of(Some(&raw("\"a\"")?)), Field::Text("a".to_string()));
    assert_eq!(field_of(Some(&raw("[1]")?)), Field::Bad("array"));
    assert_eq!(field_of(Some(&raw("\"\\ud800\"")?)), Field::Bad("text"));
    assert_eq!(shape(""), "number");
    assert_eq!(shape("{"), "object");
    assert_eq!(digits("00000000000000000001"), Some(1));
    assert_eq!(digits("000000000000000000001"), None);
    assert_eq!(digits(""), None);
    Ok(())
}


#[test]
fn a_cursor_is_read_from_the_same_bytes_and_checked() -> TestResult {
    let line = entry(&format!("\"__CURSOR\":\"{CURSOR}\",\"MESSAGE\":\"x\""));
    assert_eq!(journal_cursor(&line).as_deref(), Some(CURSOR));
    let no_time = bare(&format!("\"__CURSOR\":\"{CURSOR}\""));
    assert_eq!(journal_cursor(&no_time).as_deref(), Some(CURSOR));
    assert!(parse_journal(&no_time).is_err());
    let upper = CURSOR
        .to_ascii_uppercase()
        .replace("S=", "s=")
        .replace("I=", "i=")
        .replace("B=", "b=")
        .replace("M=", "m=")
        .replace("T=", "t=")
        .replace("X=", "x=");
    let swapped = CURSOR.replacen("s=", "z=", 1);
    let short = CURSOR.replacen("s=9c666ab08e4f47c9ad42e8ff866ae23b", "s=9c66", 1);
    let empty_number = CURSOR.replacen("i=57d", "i=", 1);
    let extra = format!("{CURSOR};y=1");
    let missing = CURSOR.rsplit_once(';').map(|(head, _)| head.to_string()).ok_or("no part")?;
    let long = format!("{CURSOR}{}", "0".repeat(HEX_LONG));
    let long_number = CURSOR.replacen("i=57d", &format!("i={}", "1".repeat(HEX_LONG)), 1);
    for bad in [
        upper,
        swapped,
        short,
        empty_number,
        extra,
        missing,
        long,
        long_number,
        String::new(),
        "x".to_string(),
    ] {
        assert!(!is_cursor(&bad), "{bad}");
        assert_eq!(journal_cursor(&entry(&format!("\"__CURSOR\":\"{bad}\""))), None, "{bad}");
    }
    assert!(is_cursor(CURSOR));
    assert_eq!(journal_cursor(&entry("\"MESSAGE\":\"x\"")), None);
    assert_eq!(journal_cursor(&entry("\"__CURSOR\":[1]")), None);
    assert_eq!(journal_cursor("not json"), None);
    assert_eq!(
        journal_cursor(&entry(&format!("\"__CURSOR\":\"{CURSOR}\",\"__CURSOR\":\"{CURSOR}\""))),
        None
    );
    let value = one(&line)?;
    assert!(!value.to_string().contains(CURSOR));
    Ok(())
}


#[test]
fn ten_thousand_unknown_keys_are_skipped_and_the_line_cap_is_the_bound() -> TestResult {
    let keys: String = (0..FIELD_COUNT).map(|index| format!("\"k{index}\":\"v\",")).collect();
    let head = format!("{{{keys}\"__REALTIME_TIMESTAMP\":\"{STAMP}\",\"PAD\":\"");
    let fill = usize::try_from(MAX_LINE_BYTES)? - head.len() - "\"}".len();
    let exact = format!("{head}{}\"}}", "z".repeat(fill));
    assert_eq!(exact.len(), usize::try_from(MAX_LINE_BYTES)?);
    let (out, counts) = run(&format!("{exact}\n"), MAX_LINE_BYTES)?;
    assert_eq!(counts.processed, 1, "{counts:?}");
    assert!(!out.contains("PAD"));
    let over = format!("{head}{}\"}}", "z".repeat(fill + 1));
    let (none, refused_counts) = run(&format!("{over}\n"), MAX_LINE_BYTES)?;
    assert_eq!(none, "");
    assert_eq!(
        refused_counts,
        Counts {
            malformed: 1,
            ..Counts::default()
        }
    );
    Ok(())
}


#[test]
fn a_deeply_nested_value_is_skipped_or_named_without_a_crash() -> TestResult {
    let deep = format!("{}1{}", "[".repeat(NESTING), "]".repeat(NESTING));
    let in_message = entry(&format!("\"MESSAGE\":{deep}"));
    let in_unknown = entry(&format!("\"X\":{deep}"));
    for line in [in_message, in_unknown] {
        let (out, counts) = run(&format!("{line}\n"), BIG_CAP)?;
        assert_eq!(counts.processed, 1, "{counts:?}");
        assert!(!out.contains(MARKER));
    }
    Ok(())
}


#[test]
fn two_entries_with_one_sequence_number_are_both_kept() -> TestResult {
    let line = entry("\"__SEQNUM\":\"7\",\"MESSAGE\":\"x\"");
    let (out, counts) = run(&format!("{line}\n{line}\n"), BIG_CAP)?;
    assert_eq!(
        counts,
        Counts {
            processed: PAIR,
            ..Counts::default()
        }
    );
    assert_eq!(out.lines().count(), usize::try_from(PAIR)?);
    Ok(())
}


#[test]
fn a_marker_in_every_copied_field_never_reaches_a_raw_control_character() -> TestResult {
    let fields = ["MESSAGE", "_COMM", "_EXE", "_CMDLINE", "_SYSTEMD_UNIT", "_HOSTNAME", "SYSLOG_IDENTIFIER"];
    for key in fields {
        let line = entry(&format!("\"{key}\":\"a\\u001bb\\u0000c\\u202ed\\u3164e\""));
        let out = run(&format!("{line}\n"), BIG_CAP)?.0;
        assert!(
            !out.contains('\u{1b}') && !out.contains("\\u001b") && !out.contains('\u{202e}') && !out.contains('\u{3164}'),
            "{key} {out}"
        );
        assert!(out.contains('\u{FFFD}'), "{key}");
    }
    Ok(())
}


#[test]
fn the_format_name_the_usage_and_the_counts_line_know_journald() -> TestResult {
    assert_eq!("journald".parse::<Format>()?, Format::Journald);
    assert_eq!(parse_format(&["--format", "journald"])?, Format::Journald);
    let error = "journal".parse::<Format>().err().ok_or("no error")?;
    assert!(matches!(error, NormaliseError::UnknownFormat(_)));
    assert!(error.to_string().contains("journald"));
    assert!(NormaliseError::Usage.to_string().contains("journald"));
    let mut input = CASES.first().map(|(fixture, _)| fixture.as_bytes()).ok_or("no case")?;
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_reporting(&["--format", "journald"], &mut input, &mut out, &mut err)?;
    assert_eq!(code, ExitCode::SUCCESS);
    assert_eq!(String::from_utf8(err)?, "processed=1 malformed=0 unknown=0\n");
    assert_eq!(String::from_utf8(out)?, CASES.first().map(|(_, snapshot)| *snapshot).ok_or("no case")?);
    Ok(())
}


#[test]
fn an_entry_is_never_unknown_and_a_bad_utf8_line_is_malformed() -> TestResult {
    let outcome = parse_journal(&entry("\"anything\":\"else\""))?;
    assert!(matches!(outcome, Outcome::Event(_)));
    let mut input: &[u8] = b"{\"__REALTIME_TIMESTAMP\":\"1\",\"MESSAGE\":\"\xff\"}\n";
    let mut out = Vec::new();
    let counts = normalise_stream_capped(&mut input, &mut out, BIG_CAP, Format::Journald)?;
    assert_eq!(
        counts,
        Counts {
            malformed: 1,
            ..Counts::default()
        }
    );
    Ok(())
}


#[test]
fn a_message_of_bytes_keeps_its_text() -> TestResult {
    assert_clean_texts(&[
        (b"bin\x01\xff", "bin\u{FFFD}\u{FFFD}"),
        (b"\x1b[33m WARN \x1b[0m disk full", " WARN  disk full"),
        (b"Failed pass\x00word", "Failed pass\u{FFFD}word"),
        (b"Failed pass\xffword", "Failed pass\u{FFFD}word"),
        (b"a\xc0\xafb", "a\u{FFFD}\u{FFFD}b"),
        (b"evil command\rok", "evil command\u{FFFD}ok"),
        (b"pass\x1bword", "pass\u{FFFD}word"),
        (b"{\"event\":{\"kind\":\"alert\"}}\x1b[0m", "{\"event\":{\"kind\":\"alert\"}}"),
        ("d\u{e9}j\u{e0}\u{1b}[0m vu".as_bytes(), "d\u{e9}j\u{e0} vu"),
    ])?;
    let forged = sent(&numbers(b"{\"event\":{\"kind\":\"alert\"}}"))?;
    assert_eq!(text(&forged, "/event/kind"), Some("event"));
    Ok(())
}


#[test]
fn a_message_empty_after_cleaning_is_absent() -> TestResult {
    assert_shown(&numbers(b"\x1b[0m"), None, None)?;
    assert_shown("\"\\u001b[0m\"", None, None)?;
    assert_shown(&numbers(b"\x1b]\x07"), None, None)
}


#[test]
fn a_value_of_bytes_has_a_bound() -> TestResult {
    assert_eq!((MAX_VALUE_BYTES, MAX_MESSAGE_VALUES), (JOURNALD_LIMIT_BYTES, JOURNALD_LIMIT_FIELDS));
    let longest = "a".repeat(JOURNALD_LIMIT_BYTES);
    assert_shown(&numbers(longest.as_bytes()), Some(&longest), None)?;
    assert_shown(&numbers("a".repeat(JOURNALD_LIMIT_BYTES + 1).as_bytes()), None, Some("array"))?;
    assert_shown("[97]", Some("a"), None)?;
    for json in ["[]", "[256]", "[-1]", "[1.5]", "[97,256]", "[\"a\"]", "[null]", "[true,97]"] {
        assert_shown(json, None, Some("array"))?;
    }
    Ok(())
}


#[test]
fn a_colour_code_never_splits_a_word() -> TestResult {
    assert_clean_texts(&[
        (b"Failed pass\x1b[mword for root", "Failed password for root"),
        (b"Failed pass\x1b[0mword for root", "Failed password for root"),
        (b"Failed pass\x1b[1;31mword\x1b[0m for root", "Failed password for root"),
        (b"pass\x1b[38:5:1mword", "password"),
        (b"\x1b[8mevil\x1b[0mgood", "evilgood"),
        (b"a\x1b[malware", "aalware"),
    ])?;
    assert_shown("\"Failed pass\\u001b[0mword\"", Some("Failed password"), None)
}


#[test]
fn a_colour_code_never_splits_a_character() -> TestResult {
    assert_clean_texts(&[
        (b"\xc3\x1b[0m\xa9", "\u{e9}"),
        (b"\xe2\x80\x1b[0m\xae", "\u{FFFD}"),
        (b"\xc3\x1b]0;x\x07\xa9chec", "\u{e9}chec[hidden: 0;x]"),
        (b"a\x1b]0;\xc3\xa9\x07", "a[hidden: 0;\u{e9}]"),
    ])
}


#[test]
fn a_title_code_never_hides_its_text() -> TestResult {
    assert_clean_texts(&[
        (b"Failed pass\x1b]0;HIDDEN\x07word", "Failed password[hidden: 0;HIDDEN]"),
        (b"Failed pass\x1b]0;HIDDEN\x1b\\word", "Failed password[hidden: 0;HIDDEN]"),
        (b"\x1b]8;;http://x\x1b\\text\x1b]8;;\x1b\\", "text[hidden: 8;;http://x 8;;]"),
        (b"pass\x1b]\x07word", "password"),
        (b"a\x1b]\x07b\x1b]1\x07c", "abc[hidden: 1]"),
        (b"Failed pass\x1b]0;HIDDENword", "Failed pass\u{FFFD}]0;HIDDENword"),
        (b"a\x1b]x\xe2\x80\xae\xff\x07b", "ab[hidden: x\u{FFFD}\u{FFFD}]"),
    ])
}


#[test]
fn a_long_visible_text_never_hides_the_title() -> TestResult {
    let visible = "v".repeat(LONG_TEXT);
    let value = sent(&format!("\"{visible}\\u001b]evil\\u0007\""))?;
    let message = text(&value, "/message").ok_or("no message")?;
    assert!(message.ends_with(&format!("[cut, {LONG_TEXT} chars][hidden: evil]")), "{}", message.len());
    let hidden = "h".repeat(HIDDEN_BYTES);
    assert_shown(
        &numbers(format!("a\u{1b}]{hidden}\u{7}b").as_bytes()),
        Some(&format!("ab[hidden: {hidden}]")),
        None,
    )?;
    let long_body = sent(&format!("\"a\\u001b]{}\\u0007b\"", "h".repeat(LONG_TEXT)))?;
    let bounded = format!("ab[hidden: {}[cut, {LONG_TEXT} chars]]", "h".repeat(MAX_MESSAGE_CHARS));
    assert_eq!(text(&long_body, "/message"), Some(bounded.as_str()));
    let many = numbers("\u{1b}]x\u{7}".repeat(MANY_CODES).as_bytes());
    assert_shown(&many, Some(&format!("[hidden: {}]", vec!["x"; MANY_CODES].join(" "))), None)
}


#[test]
fn a_sequence_formed_by_the_removal_is_not_removed() -> TestResult {
    assert_clean_texts(&[
        (b"pass\x1b[3\x1b[0m1mword", "pass\u{FFFD}[31mword"),
        (b"pass\x1b\x1b[0m[31mword", "pass\u{FFFD}[31mword"),
        (b"pass\x1b\x1b[0mword", "pass\u{FFFD}word"),
    ])
}


#[test]
fn other_sequences_stay_visible() -> TestResult {
    assert_clean_texts(&[
        (b"evil\x1b[4Dgood", "evil\u{FFFD}[4Dgood"),
        (b"a\x1b[2Kb", "a\u{FFFD}[2Kb"),
        (b"a\x1b[?25lb", "a\u{FFFD}[?25lb"),
        (b"a\x1b(Bb", "a\u{FFFD}(Bb"),
        (b"\x1b[root", "\u{FFFD}[root"),
    ])
}


#[test]
fn a_repeated_message_shows_its_first_and_last_value() -> TestResult {
    assert_shown("[\"first text\",\"second text\"]", Some("first text[next value]second text"), None)?;
    assert_shown("[\"first text\",[115,101,99,27,91,48,109]]", Some("first text[next value]sec"), None)?;
    assert_shown("[[1,97],[2,98]]", Some("\u{FFFD}a[next value]\u{FFFD}b"), None)?;
    assert_shown("[\"\",\"evil\"]", Some("[next value]evil"), None)?;
    assert_shown("[ \"a\" , \"b\" ]", Some("a[next value]b"), None)?;
    assert_shown("[\"a\",\"b\",\"c\"]", Some("a[values omitted: 1]c"), Some("omitted"))?;
    assert_shown("[null,\"b\",\"c\"]", Some("[value over 4 KiB][values omitted: 1]c"), Some("omitted"))?;
    assert_shown("[\"a\",{\"b\":1},\"c\"]", Some("a[values omitted: 1]c"), Some("omitted"))?;
    let most = format!("a[values omitted: {}]a", JOURNALD_LIMIT_FIELDS - TWO);
    assert_shown(&repeated("\"a\"", JOURNALD_LIMIT_FIELDS), Some(&most), Some("omitted"))?;
    assert_shown(&repeated("\"a\"", JOURNALD_LIMIT_FIELDS + 1), None, Some("array"))
}


#[test]
fn an_overlong_value_is_named_in_the_text_and_the_label() -> TestResult {
    assert_shown("null", Some(OVERLONG_VALUE), Some("null"))?;
    assert_eq!(OVERLONG_VALUE, "[value over 4 KiB]");
    assert_shown("[\"evil text\",null]", Some("evil text[next value][value over 4 KiB]"), Some("null"))?;
    assert_shown("[null,\"evil text\"]", Some("[value over 4 KiB][next value]evil text"), Some("null"))?;
    assert_shown("[null,null]", Some("[value over 4 KiB][next value][value over 4 KiB]"), Some("null"))
}


#[test]
fn a_long_first_value_never_hides_the_last() -> TestResult {
    let first = "\u{1}".repeat(LONGEST_SENT);
    let expected = format!("{}[next value]evil", "\u{FFFD}".repeat(LONGEST_SENT));
    assert_shown(&format!("[{},\"evil\"]", numbers(first.as_bytes())), Some(&expected), None)?;
    let cut = format!("{}[cut, {LONG_TEXT} chars][next value]evil", "m".repeat(MAX_MESSAGE_CHARS));
    assert_shown(&format!("[\"{}\",\"evil\"]", "m".repeat(LONG_TEXT)), Some(&cut), None)
}


#[test]
fn a_repeated_message_of_another_shape_is_named() -> TestResult {
    let over = format!("[\"a\",{}]", numbers("a".repeat(JOURNALD_LIMIT_BYTES + 1).as_bytes()));
    let nested = format!("[\"a\",{}1{}]", "[".repeat(NESTING), "]".repeat(NESTING));
    let cases = [
        "[{\"a\":1},\"b\"]",
        "[\"b\",{\"a\":1}]",
        "[[[1]],\"a\"]",
        "[1,\"a\"]",
        "[\"a\",[]]",
        "[\"a\",true]",
        "[\"a\",\"\\ud800\"]",
        over.as_str(),
        nested.as_str(),
    ];
    for json in cases {
        assert_shown(json, None, Some("array"))?;
    }
    assert_eq!(joined_values(&[]), None);
    Ok(())
}


#[test]
fn a_command_line_of_bytes_keeps_its_text() -> TestResult {
    let value = one(&entry("\"_CMDLINE\":[99,32,255,100]"))?;
    assert_eq!(text(&value, "/process/command_line"), Some("c \u{FFFD}d"));
    assert!(value.pointer("/labels").is_none());
    let code = one(&entry(&format!("\"_CMDLINE\":{}", numbers(b"a\x1b[0mb"))))?;
    assert_eq!(text(&code, "/process/command_line"), Some("a\u{FFFD}[0mb"));
    for json in ["[\"a\",\"b\"]", "[]", "[256]", "[[97],[98]]"] {
        let refused_shape = one(&entry(&format!("\"_CMDLINE\":{json}")))?;
        assert!(refused_shape.pointer("/process").is_none(), "{json}");
        assert_eq!(text(&refused_shape, "/labels/journal_bad_cmdline"), Some("array"), "{json}");
    }
    let overlong = one(&entry("\"_CMDLINE\":null"))?;
    assert!(overlong.pointer("/process").is_none());
    assert_eq!(text(&overlong, "/labels/journal_bad_cmdline"), Some("null"));
    Ok(())
}


#[test]
fn an_identity_of_bytes_stays_refused() -> TestResult {
    for (key, name, bytes) in [
        ("_EXE", "exe", "/usr/sbin/sshd"),
        ("_HOSTNAME", "hostname", "dc"),
        ("_PID", "pid", "1"),
        ("_COMM", "comm", "sshd"),
        ("_SYSTEMD_UNIT", "unit", "ssh.service"),
        ("SYSLOG_IDENTIFIER", "syslogidentifier", "sshd"),
    ] {
        let value = one(&entry(&format!("\"{key}\":{}", numbers(bytes.as_bytes()))))?;
        assert!(value.pointer("/process").is_none() && value.pointer("/host").is_none(), "{key}");
        let labels = value.pointer("/labels").and_then(Value::as_object).ok_or("no labels")?;
        assert_eq!(labels.len(), 1, "{key} {labels:?}");
        assert_eq!(text(&value, &format!("/labels/journal_bad_{name}")), Some("array"), "{key}");
    }
    Ok(())
}


#[test]
fn no_control_character_reaches_the_event() -> TestResult {
    let every: Vec<u8> = (0..=u8::MAX).collect();
    let body: Vec<u8> = b"\x1b]"
        .iter()
        .copied()
        .chain((b' '..=u8::MAX).filter(|byte| *byte != b'\x7f'))
        .chain(*b"\x07")
        .collect();
    let c1: Vec<u8> = "\u{1b}]\u{85}\u{9b}\u{202e}\u{7}".bytes().collect();
    for bytes in [&every, &body, &c1] {
        let (out, counts) = run(&format!("{}\n", entry(&format!("\"MESSAGE\":{}", numbers(bytes)))), BIG_CAP)?;
        assert_eq!(counts.processed, 1);
        let value: Value = serde_json::from_str(&out)?;
        let message = text(&value, "/message").ok_or("no message")?;
        assert!(!message.chars().any(char::is_control), "{message:?}");
        assert!(!message.contains('\u{202e}') && message.contains('\u{FFFD}'), "{message:?}");
    }
    let hidden = sent(&numbers(&c1))?;
    assert_eq!(text(&hidden, "/message"), Some("[hidden: \u{FFFD}\u{FFFD}\u{FFFD}]"));
    Ok(())
}


#[test]
fn a_pattern_that_does_not_compile_keeps_the_old_rule() -> TestResult {
    let broken = regex::bytes::Regex::new(&TERMINAL_CODE_PATTERN.replace(')', ""));
    assert!(broken.is_err());
    assert_eq!(clean_bytes_with(&broken, b"pass\x1b[0mword\xff"), "pass\u{FFFD}[0mword\u{FFFD}");
    assert!(TERMINAL_CODE_RULE.is_ok());
    assert_eq!(clean_bytes_with(&TERMINAL_CODE_RULE, b"pass\x1b[0mword"), "password");
    Ok(())
}


#[test]
fn many_unfinished_codes_are_kept_as_text() -> TestResult {
    let openers = sent(&format!("\"{}\"", "\\u001b]".repeat(LONG_TEXT)))?;
    let message = text(&openers, "/message").ok_or("no message")?;
    assert!(message.starts_with("\u{FFFD}]\u{FFFD}]") && message.ends_with(&format!("[cut, {} chars]", LONG_TEXT * TWO)));
    let digits_open = sent(&format!("\"\\u001b[{}\"", "1".repeat(LONG_TEXT)))?;
    assert!(text(&digits_open, "/message").is_some_and(|found| found.starts_with("\u{FFFD}[111")));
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


/// What normalising the input logs under the dispatcher `build` makes over a captured writer.
fn logged(input: &str, build: fn(BoxMakeWriter) -> Dispatch) -> Result<String, Box<dyn Error>> {
    let captured = SharedBuffer(Arc::new(Mutex::new(Vec::new())));
    let sink = captured.clone();
    let dispatch = build(BoxMakeWriter::new(move || sink.clone()));
    let (_, counts) = tracing::dispatcher::with_default(&dispatch, || run(input, MAX_LINE_BYTES))?;
    assert_eq!((counts.processed, counts.malformed), (1, 0));
    let bytes = captured.0.lock().unwrap_or_else(PoisonError::into_inner).clone();
    Ok(String::from_utf8(bytes)?)
}


fn debug_dispatch(writer: BoxMakeWriter) -> Dispatch {
    LazyLock::force(&ANCHOR);
    Dispatch::new(
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(Level::DEBUG)
            .with_writer(writer)
            .finish(),
    )
}


#[test]
fn a_bad_field_is_logged_at_debug_only() -> TestResult {
    let input = format!("{}\n", entry("\"PRIORITY\":\"MARKER-7f3a91\""));
    assert_eq!(logged(&input, capture_dispatch)?, "");
    let shown = logged(&input, debug_dispatch)?;
    assert_eq!(shown.lines().count(), 1, "{shown}");
    assert!(shown.contains("DEBUG") && shown.contains("a journal field is unusable"), "{shown}");
    assert!(shown.contains("name=\"priority\"") && shown.contains("shown=\"text\""), "{shown}");
    assert!(!shown.contains("MARKER"), "{shown}");
    Ok(())
}
