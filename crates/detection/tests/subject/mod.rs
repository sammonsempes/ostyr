//! An alert of one event shows the file, the program and the user it saw; the summary that was whole stays whole.

mod types;


use crate::common::types::TestResult;
use crate::{
    alert_record, bench_with, database, default_gear, documents, line_of, pg_detector, records_of, seen_thrice, statements_of, stored_docs, whoami,
    Bench, Database, PG_CLOCK_MICROS, WHOAMI,
};
use alert_meanings::model::{EventTime, Language, Meanings};
use alerts::id::alert_id;
use alerts::model::Alert;
use alerts::store::MAX_SUMMARY_BYTES;
use detection::detect::detect_batch;
use detection::id::event_identity;
use detection::model::{AlertRecord, MAX_FIELD_CHARS, MAX_GROUP_FIELDS};
use detection::pg::alert_of;
use detection::types::Subject;
use oncall::alert_source::SourceDetails;
use oncall::message::alert_notice;
use oncall::model::{Channel, ChannelKind, Message, NoticeTime, Raised, Wording};
use oncall::render::render;
use serde_json::{json, Map, Value};
use types::Fallible;


const DECOY: &str = "title: Decoy
id: decoy
logsource:
  category: file_event
detection:
  selection:
    Decoy: 1
  condition: selection
";


const DECOY_SEEN: &str = "title: Decoy seen
id: decoy-seen
correlation:
  type: event_count
  rules:
    - decoy
  timespan: 5m
  condition:
    gte: 1
";


/// The fields in the order they are kept, written apart from the constant of the crate.
const FIELDS: &[&str] = &[
    "file.path",
    "process.name",
    "process.executable",
    "ostyr.exec.paths",
    "process.pid",
    "process.real_user.id",
    "user.name",
    "container.name",
    "container.id",
    "source.ip",
    "destination.port",
    "ostyr.exec_probe.reason",
    "ostyr.exec_probe.cgroup_reason",
    "ostyr.file_probe.reason",
];


const MARKER: &str = "MARKERSUBJECT";


const PID: u32 = 4242;


const LONG_CHARS: usize = 10_000;


const CUT_CHARS: usize = 256;


/// Fields of 256 plain characters that 3 000 bytes hold, and the others.
const SHOWN_OF_FULL: usize = 10;


const LEFT_OF_FULL: usize = 4;


const LEFT_OF_ESCAPED: usize = 13;


const MAX_BYTES: usize = 3000;


/// The bytes of a `file.path` entry beside its text: the name, the quotes, the colon and the comma.
const PATH_ENTRY_BYTES: usize = 23;


/// The bytes of `,"subject.omitted":1`.
const COUNT_ENTRY_BYTES: usize = 20;


const ESCAPED_GROUP_CHARS: usize = 1000;


const PAD_FIELDS: usize = 8;


const HALF_KILOBYTE: usize = 500;


/// `file.path` and `process.name` of 200 characters fill 449 of the 500 bytes.
const SHOWN_IN_HALF: usize = 2;


const HALF_TEXT_CHARS: usize = 200;


fn stage(rules: &[&str]) -> Fallible<(Database, Bench)> {
    let base = database()?;
    let bench = bench_with(rules, &format!("sink: postgres\n{}", base.section))?;
    Ok((base, bench))
}


/// The alerts one batch stores, as the PostgreSQL double received them.
fn stored(rules: &[&str], payloads: &[String]) -> Fallible<Vec<Value>> {
    let (mut base, bench) = stage(rules)?;
    detect_batch(&pg_detector(&bench)?, "a", &documents(payloads))?;
    Ok(stored_docs(&statements_of(&mut base), "a")?
        .into_iter()
        .filter_map(|list| list.as_array().cloned())
        .flatten()
        .collect())
}


fn summary_of(alert: &Value) -> Fallible<Value> {
    Ok(serde_json::from_str(alert.get("summary").and_then(Value::as_str).ok_or("no summary")?)?)
}


/// The subject entries of a summary, without their prefix.
fn subject_in(summary: &Value) -> Map<String, Value> {
    summary
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(name, value)| name.strip_prefix("subject.").map(|field| (field.to_owned(), value.clone())))
        .collect()
}


fn one_subject(rules: &[&str], payload: String) -> Fallible<Value> {
    let alerts = stored(rules, &[payload])?;
    assert_eq!(alerts.len(), 1);
    Ok(Value::Object(subject_in(&summary_of(alerts.first().ok_or("no alert")?)?)))
}


fn decoy_event(id: &str, second: usize, more: Value) -> Value {
    let mut event = json!({
        "@timestamp": format!("2026-12-25T10:00:{second:02}Z"),
        "ecs": {"version": "8.11"},
        "event": {"id": id, "kind": "event", "category": ["file"], "type": ["access"], "action": "open", "dataset": "ostyr.file"},
        "host": {"name": "h1"},
        "ostyr.file.decoy": 1,
    });
    event
        .as_object_mut()
        .into_iter()
        .zip(more.as_object().cloned())
        .for_each(|(fields, added)| fields.extend(added));
    event
}


fn decoy_with(more: Value) -> String {
    decoy_event("d1", 0, more).to_string()
}


/// An event with every shown field, each value built from its place in the list.
fn every_field(value: impl Fn(usize) -> Value) -> String {
    let fields: Map<String, Value> = FIELDS
        .iter()
        .enumerate()
        .map(|(place, field)| ((*field).to_owned(), value(place)))
        .collect();
    decoy_with(Value::Object(fields))
}


fn subject_from(value: impl Fn(usize) -> String) -> Subject {
    FIELDS
        .iter()
        .enumerate()
        .map(|(place, field)| ((*field).to_owned(), value(place)))
        .collect()
}


fn whole(record: &AlertRecord) -> Fallible<(Alert, Value)> {
    let alert = alert_of(record, PG_CLOCK_MICROS)?;
    assert!(!alert.summary.truncated, "{}", alert.summary.original_bytes);
    let summary = serde_json::from_str(&alert.summary.text)?;
    Ok((alert, summary))
}


/// A record whose summary has exactly `room` bytes left before the subject is added.
fn with_room(room: usize, subject: &Subject) -> Fallible<AlertRecord> {
    let padded = |bytes: usize| {
        let mut record = alert_record("a", &["e1"]);
        let pads = (0..PAD_FIELDS).map(|number| (format!("pad{number}"), "x".repeat((bytes + number) / PAD_FIELDS)));
        record.group.extend(pads);
        record
    };
    let bare = whole(&padded(0))?.0.summary.text.len();
    let record = padded(MAX_SUMMARY_BYTES - room - bare);
    assert_eq!(whole(&record)?.0.summary.text.len(), MAX_SUMMARY_BYTES - room);
    Ok(AlertRecord {
        subject: subject.clone(),
        ..record
    })
}


#[test]
fn a_decoy_alert_shows_the_file_the_program_and_the_user() -> TestResult {
    let line = decoy_with(json!({
        "file": {"path": "/root/passwords.kdbx", "inode": "7"},
        "process": {"pid": PID, "name": "cat", "executable": "/usr/bin/cat", "real_user": {"id": "0"}},
    }));
    let alerts = stored(&[DECOY, DECOY_SEEN], &[line])?;
    let summary = summary_of(alerts.first().ok_or("no alert")?)?;
    assert_eq!(
        Value::Object(subject_in(&summary)),
        json!({
            "file.path": "/root/passwords.kdbx",
            "process.name": "cat",
            "process.executable": "/usr/bin/cat",
            "process.pid": "4242",
            "process.real_user.id": "0",
        })
    );
    assert_eq!(summary.get("events"), Some(&json!(1)));
    assert_eq!(alerts.len(), 1);
    Ok(())
}


#[test]
fn every_field_of_the_list_is_shown_under_its_own_name() -> TestResult {
    let shown = one_subject(&[DECOY, DECOY_SEEN], every_field(|place| json!(format!("value{place}"))))?;
    let expected: Map<String, Value> = FIELDS
        .iter()
        .enumerate()
        .map(|(place, field)| ((*field).to_owned(), json!(format!("value{place}"))))
        .collect();
    assert_eq!(shown, Value::Object(expected));
    Ok(())
}


#[test]
fn a_decoy_line_without_a_path_still_alerts_and_shows_what_it_has() -> TestResult {
    let lost = json!({"message": "decoy index 0 opened 3 times, records lost"});
    assert_eq!(one_subject(&[DECOY, DECOY_SEEN], decoy_with(lost))?, json!({}));
    let unnamed = json!({"process": {"pid": PID}, "file": {"path": null}});
    assert_eq!(one_subject(&[DECOY, DECOY_SEEN], decoy_with(unnamed))?, json!({"process.pid": "4242"}));
    Ok(())
}


#[test]
fn an_alert_of_three_events_shows_none_of_them() -> TestResult {
    let lines = [whoami("e1", 0), whoami("e2", 1), whoami("e3", 1 + 1)];
    let alerts = stored(&[WHOAMI, &seen_thrice("thrice", "")], &lines)?;
    assert_eq!(alerts.len(), 1);
    let summary = summary_of(alerts.first().ok_or("no alert")?)?;
    assert_eq!(summary.get("events"), Some(&json!(lines.len())));
    assert!(subject_in(&summary).is_empty(), "{summary}");
    Ok(())
}


#[test]
fn two_alerts_of_one_batch_each_show_their_own_event() -> TestResult {
    let lines = ["/root/first", "/root/second"]
        .iter()
        .enumerate()
        .map(|(second, path)| decoy_event(path, second, json!({"file": {"path": path}})).to_string())
        .collect::<Vec<String>>();
    let paths = stored(&[DECOY, DECOY_SEEN], &lines)?
        .iter()
        .map(|alert| summary_of(alert).map(|summary| summary.get("subject.file.path").cloned()))
        .collect::<Fallible<Vec<_>>>()?;
    assert_eq!(paths, [Some(json!("/root/first")), Some(json!("/root/second"))]);
    Ok(())
}


#[test]
fn a_long_text_is_cut_a_list_is_joined_and_an_object_is_never_printed() -> TestResult {
    let line = decoy_with(json!({
        "file": {"path": format!("\u{1b}[31m{}", "p".repeat(LONG_CHARS))},
        "process": {"name": {MARKER: MARKER}, "executable": "nul\u{0}byte", "pid": PID},
        "ostyr": {"exec": {"paths": ["/usr/bin/bash", "/memfd:x"]}},
        "user": {"name": ""},
        "container": {"name": [], "id": [{MARKER: MARKER}, "q".repeat(LONG_CHARS), "", 1, true, "four", "five"]},
    }));
    let shown = one_subject(&[DECOY, DECOY_SEEN], line)?;
    let path: String = "\u{1b}[31m".chars().chain("p".repeat(CUT_CHARS).chars()).take(CUT_CHARS).collect();
    assert_eq!(
        shown,
        json!({
            "file.path": path,
            "process.executable": "nul\u{fffd}byte",
            "ostyr.exec.paths": "/usr/bin/bash | /memfd:x",
            "process.pid": "4242",
            "container.id": format!("{} | 1 | true | four", "q".repeat(CUT_CHARS)),
        })
    );
    Ok(())
}


#[test]
fn past_three_thousand_bytes_the_last_fields_are_left_out_and_counted() -> TestResult {
    let plain = one_subject(&[DECOY, DECOY_SEEN], every_field(|_| json!("x".repeat(LONG_CHARS))))?;
    let shown = plain.as_object().ok_or("no object")?;
    assert_eq!(shown.get("omitted"), Some(&json!(LEFT_OF_FULL)));
    assert_eq!(shown.len(), SHOWN_OF_FULL + 1);
    assert!(FIELDS.iter().take(SHOWN_OF_FULL).all(|field| shown.contains_key(*field)));
    let escaped = one_subject(&[DECOY, DECOY_SEEN], every_field(|_| json!("\u{1}".repeat(LONG_CHARS))))?;
    assert_eq!(
        escaped,
        json!({"file.path": "\u{1}".repeat(CUT_CHARS), "omitted": LEFT_OF_ESCAPED}),
        "the bytes of the JSON text count, not the characters"
    );
    Ok(())
}


#[test]
fn the_three_thousand_bytes_are_counted_to_the_last_one() -> TestResult {
    let path_of = |chars: usize| -> Fallible<Value> {
        let record = AlertRecord {
            subject: [("file.path".to_owned(), "x".repeat(chars))].into_iter().collect(),
            ..alert_record("a", &["e1"])
        };
        Ok(whole(&record)?.1)
    };
    let last = path_of(MAX_BYTES - PATH_ENTRY_BYTES)?;
    assert!(last.get("subject.file.path").is_some() && last.get("subject.omitted").is_none());
    let over = path_of(MAX_BYTES - PATH_ENTRY_BYTES + 1)?;
    assert!(over.get("subject.file.path").is_none());
    assert_eq!(over.get("subject.omitted"), Some(&json!(1)));
    Ok(())
}


#[test]
fn a_group_of_escaped_characters_leaves_a_whole_summary_through_the_batch() -> TestResult {
    let grouped = DECOY_SEEN.replace("  timespan", "  group-by:\n    - rule.name\n  timespan");
    let mut event: Value = serde_json::from_str(&every_field(|_| json!("\u{1}".repeat(LONG_CHARS))))?;
    let name = "\u{1}".repeat(ESCAPED_GROUP_CHARS);
    event
        .as_object_mut()
        .into_iter()
        .for_each(|fields| fields.extend([("rule.name".to_owned(), json!(name)), ("user.name".to_owned(), json!("u"))]));
    let alerts = stored(&[DECOY, &grouped], &[event.to_string()])?;
    let alert = alerts.first().ok_or("no alert")?;
    assert_eq!(alert.get("summary_truncated"), Some(&json!(false)));
    let summary = summary_of(alert)?;
    assert_eq!(summary.pointer("/group/rule.name"), Some(&json!(name)));
    assert_eq!(
        Value::Object(subject_in(&summary)),
        json!({"file.path": "\u{1}".repeat(CUT_CHARS), "omitted": LEFT_OF_ESCAPED})
    );
    Ok(())
}


#[test]
fn a_summary_that_was_whole_stays_whole_to_the_last_byte() -> TestResult {
    let subject = subject_from(|place| format!("v{place}"));
    let bare = with_room(MAX_BYTES, &Subject::new())?;
    let full = with_room(MAX_BYTES, &subject)?;
    let needed = whole(&full)?.0.summary.text.len() - whole(&bare)?.0.summary.text.len();
    let (exact, all) = whole(&with_room(needed, &subject)?)?;
    assert_eq!(exact.summary.text.len(), MAX_SUMMARY_BYTES);
    assert_eq!(subject_in(&all).len(), FIELDS.len());
    let (_, short) = whole(&with_room(needed - 1, &subject)?)?;
    let shown = subject_in(&short);
    assert_eq!(shown.get("omitted"), Some(&json!(1)));
    assert!(!shown.contains_key("ostyr.file_probe.reason") && shown.contains_key("ostyr.exec_probe.cgroup_reason"));
    assert_eq!(short.pointer("/group/host.name"), Some(&json!("h1")));
    assert_eq!(short.get("entity_user_refused"), Some(&Value::Null));
    Ok(())
}


#[test]
fn a_group_that_leaves_little_shows_the_first_fields_or_only_their_number_or_nothing() -> TestResult {
    let subject = subject_from(|_| "y".repeat(HALF_TEXT_CHARS));
    let half = subject_in(&whole(&with_room(HALF_KILOBYTE, &subject)?)?.1);
    assert_eq!(half.get("omitted"), Some(&json!(FIELDS.len() - SHOWN_IN_HALF)));
    assert_eq!(half.len(), SHOWN_IN_HALF + 1);
    assert!(half.contains_key("file.path") && half.contains_key("process.name"));
    let one: Subject = [("file.path".to_owned(), "z".to_owned())].into_iter().collect();
    let counted = subject_in(&whole(&with_room(COUNT_ENTRY_BYTES, &one)?)?.1);
    assert_eq!(Value::Object(counted), json!({"omitted": 1}));
    let none = with_room(COUNT_ENTRY_BYTES - 1, &one)?;
    assert!(subject_in(&whole(&none)?.1).is_empty());
    Ok(())
}


#[test]
fn a_summary_already_cut_is_the_same_byte_for_byte() -> TestResult {
    let crowded = AlertRecord {
        group: (0..MAX_GROUP_FIELDS)
            .map(|number| (format!("field{number}"), "x".repeat(MAX_FIELD_CHARS)))
            .collect(),
        ..alert_record("a", &["e1"])
    };
    let shown = AlertRecord {
        subject: subject_from(|place| format!("v{place}")),
        ..crowded.clone()
    };
    let (before, after) = (alert_of(&crowded, PG_CLOCK_MICROS)?, alert_of(&shown, PG_CLOCK_MICROS)?);
    assert!(before.summary.truncated);
    assert_eq!(before, after);
    Ok(())
}


#[test]
fn a_command_line_is_nowhere_in_what_is_stored() -> TestResult {
    let line = decoy_with(json!({
        "process": {
            "name": "curl", "command_line": MARKER, "args": [MARKER], "title": MARKER,
            "parent": {"command_line": MARKER, "args": [MARKER]},
            "env_vars": [MARKER],
        },
        "message": MARKER,
    }));
    let (mut base, bench) = stage(&[DECOY, DECOY_SEEN])?;
    detect_batch(&pg_detector(&bench)?, "a", &documents(std::slice::from_ref(&line)))?;
    let sent = statements_of(&mut base).join("\n");
    assert!(sent.contains("curl") && !sent.contains(MARKER), "{sent}");
    let files = bench_with(&[DECOY, DECOY_SEEN], "")?;
    let gear = default_gear(&files);
    detect_batch(&gear.detector, "a", &documents(&[line]))?;
    let records = records_of(&gear.output)?;
    let written = serde_json::to_string(&records)?;
    assert!(written.contains("curl") && !written.contains(MARKER), "{written}");
    Ok(())
}


/// SHA-256 of the length-prefixed tenant, rule and event identity, computed apart from this crate.
const DECOY_ALERT_ID: &str = "1a8977c4bb3e354487e095bbac7ab429ea7b805f5e6ba63ebb0e52b356fa1690";


const DECOY_LINE: &str = r#"{"@timestamp":"2026-12-25T10:00:00Z","ecs":{"version":"8.11"},"event":{"id":"d1","kind":"event","category":["file"]},"file":{"path":"/root/passwords.kdbx"},"ostyr":{"file":{"decoy":1}},"host":{"name":"h1"}}"#;


#[test]
fn the_alert_id_is_the_one_of_the_rule_and_the_event_alone() -> TestResult {
    let alerts = stored(&[DECOY, DECOY_SEEN], &[DECOY_LINE.to_owned()])?;
    let alert = alerts.first().ok_or("no alert")?;
    assert!(summary_of(alert)?.get("subject.file.path").is_some());
    assert_eq!(alert.get("id"), Some(&json!(DECOY_ALERT_ID)));
    let identity = event_identity(Some("d1"), DECOY_LINE.as_bytes());
    assert_eq!(alert_id("a", "decoy-seen", &[identity]), DECOY_ALERT_ID);
    Ok(())
}


#[test]
fn the_local_file_keeps_the_subject_and_reads_a_line_written_before_it() -> TestResult {
    let files = bench_with(&[DECOY, DECOY_SEEN], "")?;
    let gear = default_gear(&files);
    detect_batch(&gear.detector, "a", &documents(&[DECOY_LINE.to_owned()]))?;
    let records = records_of(&gear.output)?;
    let record = records.first().ok_or("no record")?;
    assert_eq!(record.subject.get("file.path").map(String::as_str), Some("/root/passwords.kdbx"));
    let old = line_of("x1")?;
    assert!(!old.contains("subject"), "{old}");
    let read: AlertRecord = serde_json::from_str(&old)?;
    assert!(read.subject.is_empty() && read.id == "x1");
    Ok(())
}


const CHANNEL_KINDS: [ChannelKind; 7] = [
    ChannelKind::Smtp,
    ChannelKind::Webhook,
    ChannelKind::Ntfy,
    ChannelKind::Teams,
    ChannelKind::Slack,
    ChannelKind::Sms,
    ChannelKind::Discord,
];


/// The message `oncall` sends for a stored alert, with its row, a link and no words of the table.
fn message_of(alert: &Alert, kind: ChannelKind, language: Language) -> Fallible<Message> {
    let details = SourceDetails {
        severity: format!("{:?}", alert.severity),
        title: alert.rule_title.clone(),
        host: alert.host_name.clone(),
        user: alert.user_name.clone(),
    };
    let time = NoticeTime {
        event: EventTime::Unknown,
        seen: None,
        back: None,
    };
    let raised = Raised {
        id: alert.id.clone(),
        rule: alert.rule_id.clone(),
        level: Some(alert.severity),
    };
    let wording = Wording {
        language,
        meanings: &Meanings::default(),
        public_url: Some("https://ostyr.example"),
    };
    let channel = Channel {
        name: "c".to_owned(),
        tenant: "a".to_owned(),
        kind,
        target: "t".to_owned(),
        secret_file: None,
    };
    Ok(render(&alert_notice("a", &details, time, Some(&raised), &wording, true), &channel)?)
}


/// Neither the file nor the program leaves for a notification channel: no column that `oncall` reads holds them.
#[test]
fn no_channel_of_a_notification_receives_the_subject() -> TestResult {
    let record = AlertRecord {
        subject: subject_from(|_| MARKER.to_owned()),
        ..alert_record("a", &["e1"])
    };
    let alert = whole(&record)?.0;
    assert!(alert.summary.text.contains(MARKER));
    assert_eq!((alert.host_name.as_deref(), alert.user_name.as_deref()), (Some("h1"), None));
    for kind in CHANNEL_KINDS {
        for language in [Language::English, Language::French] {
            let message = message_of(&alert, kind, language)?;
            assert!(message.body.contains("h1") && !format!("{message:?}").contains(MARKER), "{message:?}");
        }
    }
    Ok(())
}


/// The machine is a name that the event claims: a channel shows it as text, never as a link, a mention or a line of its own.
#[test]
fn a_hostile_machine_name_reaches_a_channel_as_plain_text() -> TestResult {
    let record = AlertRecord {
        group: [("host.name".to_owned(), "<!channel> [x](https://evil.example)\nforged".to_owned())]
            .into_iter()
            .collect(),
        ..alert_record("a", &["e1"])
    };
    let alert = whole(&record)?.0;
    let discord = message_of(&alert, ChannelKind::Discord, Language::English)?.body;
    assert!(
        discord.contains("Machine: \\<\\!channel\\> \\[x\\]\\(https\\://evil\\.example\\)"),
        "{discord}"
    );
    let teams = message_of(&alert, ChannelKind::Teams, Language::English)?.body;
    assert!(teams.contains("Machine: \\<\\!channel\\> \\[x\\]\\("), "{teams}");
    let slack = message_of(&alert, ChannelKind::Slack, Language::English)?.body;
    assert!(slack.contains("Machine: &lt;!channel&gt; [x]("), "{slack}");
    for kind in CHANNEL_KINDS {
        let body = message_of(&alert, kind, Language::English)?.body;
        assert!(body.contains("forged") && !body.lines().any(|line| line.starts_with("forged")), "{body}");
    }
    Ok(())
}


#[test]
fn the_details_a_notification_reads_never_include_the_summary() -> TestResult {
    let columns = oncall::alert_source::DETAILS_SQL;
    assert!(columns.contains("title") && !columns.contains("summary"));
    Ok(())
}
