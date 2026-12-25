use crate::common::types::TestResult;
use crate::own_tenant::{inserted_and_logged, requested_and_logged};
use serde_json::{Map, Value};
use siem_ingest::clickhouse::{claim_of, render_rows, KeyClaim};
use siem_ingest::dates::{MAX_AGE_NANOS, MAX_AHEAD_NANOS, MAX_NAMED_AGENTS, SENT_AT_COLUMN};
use siem_ingest::dedup::insert_token;
use siem_ingest::model::{ClaimCounts, Document, Identity, ReceiptCounts};
use siem_ingest::parse::check_message;
use siem_schema::column::ColumnType;
use siem_schema::schema::default_columns;
use std::collections::BTreeSet;
use std::error::Error;
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};


pub const SUBJECT: &str = "tenant-a";


const TIME: &str = "@timestamp";


pub const RECEIVED: &str = "2026-12-24T10:00:00Z";


pub const RECEIVED_SECONDS: f64 = 1_798_106_400.0;


const MESSAGE_CAP: usize = 1_048_576;


const MOVED_LINE: &str = "events dated too far from their receipt, stored at the time of receipt";


const NO_IDENTITY_LINE: &str = "an insert holds a message without a stream identity";


const CLAIM_LINE: &str = "payload claims on authoritative or case-variant columns dropped";


const DAY_SECONDS: f64 = 86_400.0;


const DAYS_KEPT: i64 = 31;


const DAYS_TOUCHED: usize = 33;


const BATCH: i64 = 1_000;


const HALF_BATCH: i64 = 500;


const MOVED_IN_BATCH: usize = 7;


const TWENTY_DAYS: i64 = 20;


const FORTY_DAYS: i64 = 40;


const TWO: usize = 2;


const EXTRA_AGENTS: usize = 3;


pub fn received() -> Result<OffsetDateTime, Box<dyn Error>> {
    Ok(OffsetDateTime::parse(RECEIVED, &Rfc3339)?)
}


pub fn identity_at(stored: OffsetDateTime) -> Result<Option<Identity>, Box<dyn Error>> {
    Ok(Some(Identity {
        sequence: 1,
        stored_nanos: u64::try_from(stored.unix_timestamp_nanos())?,
    }))
}


/// What the admission accepts, with the date of the sender as it reads it.
pub fn dated(text: &str, extra: &str, identity: Option<Identity>) -> Result<Document, Box<dyn Error>> {
    let payload = format!(r#"{{"@timestamp":"{text}","ecs":{{"version":"8.11"}},"event":{{}}{extra}}}"#).into_bytes();
    let timestamp = check_message(&payload, MESSAGE_CAP).map_err(|reason| format!("{reason}: {text}"))?;
    Ok(Document {
        payload,
        timestamp,
        identity,
        agent_id: Some("pc01".to_owned()),
    })
}


/// An event dated this long after its receipt.
fn shifted(shift: Duration) -> Result<Document, Box<dyn Error>> {
    dated(&(received()? + shift).format(&Rfc3339)?, "", identity_at(received()?)?)
}


pub fn rendered(document: Document) -> Result<(Map<String, Value>, ClaimCounts), Box<dyn Error>> {
    let (body, counts) = render_rows(SUBJECT, &[document])?;
    Ok((serde_json::from_slice(&body)?, counts))
}


/// The two times of a row, in seconds.
fn times(row: &Value) -> (Option<f64>, Option<f64>) {
    let read = |name: &str| row.get(name).and_then(Value::as_f64);
    (read(TIME), read(SENT_AT_COLUMN))
}


fn moved_lines(logs: &str) -> Vec<&str> {
    logs.lines().filter(|line| line.contains(MOVED_LINE)).collect()
}


#[test]
fn a_date_on_a_bound_is_kept_and_one_past_it_is_moved() -> TestResult {
    let (oldest, latest) = (-Duration::days(DAYS_KEPT), Duration::days(1));
    assert_eq!(
        (-oldest.whole_nanoseconds(), latest.whole_nanoseconds()),
        (MAX_AGE_NANOS, MAX_AHEAD_NANOS)
    );
    let milli = Duration::milliseconds(1);
    let cases = [
        (oldest, false),
        (oldest + milli, false),
        (oldest - milli, true),
        (oldest - Duration::nanoseconds(1), true),
        (Duration::ZERO, false),
        (latest, false),
        (latest - milli, false),
        (latest + milli, true),
        (latest + Duration::nanoseconds(1), true),
    ];
    cases.into_iter().try_for_each(|(shift, moved)| {
        let millis = (received()? + shift)
            .unix_timestamp_nanos()
            .div_euclid(Duration::MILLISECOND.whole_nanoseconds());
        let sent = millis as f64 / Duration::SECOND.whole_milliseconds() as f64;
        let expected = if moved {
            (Some(RECEIVED_SECONDS), Some(sent))
        } else {
            (Some(sent), None)
        };
        let (row, all_counts) = rendered(shifted(shift)?)?;
        let counts = ClaimCounts {
            received: ReceiptCounts::default(),
            ..all_counts
        };
        assert_eq!(
            (times(&Value::Object(row.clone())), counts),
            (expected, ClaimCounts::default()),
            "{shift}"
        );
        assert_eq!(row.contains_key(SENT_AT_COLUMN), moved, "{shift}");
        let (rows, logs) = inserted_and_logged(&[shifted(shift)?])?;
        assert_eq!(rows.iter().map(times).collect::<Vec<_>>(), [expected], "{shift}");
        assert_eq!(moved_lines(&logs).len(), usize::from(moved), "{shift} {logs}");
        Ok(())
    })
}


/// One date a day over almost three years around the receipt: the insert touches the days of the bounds and no other.
#[test]
fn a_thousand_dates_touch_at_most_thirty_three_days() -> TestResult {
    let documents = (0..BATCH)
        .map(|day| shifted(Duration::days(day - HALF_BATCH)))
        .collect::<Result<Vec<_>, _>>()?;
    let (rows, _) = inserted_and_logged(&documents)?;
    let days: BTreeSet<i64> = rows
        .iter()
        .filter_map(|row| times(row).0)
        .map(|seconds| (seconds / DAY_SECONDS).floor() as i64)
        .collect();
    assert_eq!((rows.len(), days.len()), (documents.len(), DAYS_TOUCHED));
    let moved = rows.iter().filter(|row| times(row).1.is_some()).count();
    assert_eq!(moved, documents.len() - DAYS_TOUCHED);
    Ok(())
}


#[test]
fn an_absurd_date_is_stored_at_the_receipt_with_the_date_beside_it() -> TestResult {
    let cases = [
        ("1800-01-01T00:00:00Z", "-5364662400.0"),
        ("0000-01-01T00:00:00Z", "-62167219200.0"),
        ("9999-12-31T23:00:00-02:00", "253402304400.0"),
        ("1970-01-02T00:00:00Z", "86400.0"),
        ("1969-12-31T23:59:59.9995Z", "-0.001"),
        ("2090-01-01T00:00:00.123Z", "3786912000.123"),
    ];
    cases.into_iter().try_for_each(|(text, sent)| {
        let (rows, _) = inserted_and_logged(&[dated(text, "", identity_at(received()?)?)?])?;
        let written: Vec<Option<String>> = [TIME, SENT_AT_COLUMN]
            .into_iter()
            .map(|name| rows.first().and_then(|row| row.get(name)).map(Value::to_string))
            .collect();
        assert_eq!(written, [Some(format!("{RECEIVED_SECONDS:?}")), Some(sent.to_owned())], "{text}");
        Ok(())
    })
}


/// Only the rule writes the column: whatever the payload says of it leaves, whether the date is kept or moved.
#[test]
fn a_payload_never_fills_the_date_of_the_sender() -> TestResult {
    let values = [
        r#""2026-12-24T09:00:00Z""#,
        r#""0000-01-01T00:00:00Z""#,
        r#""x""#,
        "0",
        "1e25",
        "null",
        r#"["x"]"#,
    ];
    let spellings = |value: &str| {
        [
            format!(r#","ostyr":{{"sent_at":{value}}}"#),
            format!(r#","ostyr.sent_at":{value}"#),
            format!(r#","Ostyr.Sent_At":{value}"#),
            format!(r#","OSTYR":{{"SENT_AT":{value}}}"#),
            format!(r#","":{{"ostyr.sent_at":{value}}}"#),
        ]
    };
    let claimed = ClaimCounts {
        sent_at: 1,
        ..ClaimCounts::default()
    };
    let expected = [(RECEIVED, None), ("1970-01-02T00:00:00Z", Some(DAY_SECONDS))];
    values.into_iter().flat_map(spellings).try_for_each(|extra| {
        expected.into_iter().try_for_each(|(text, sent)| {
            let (row, counts) = rendered(dated(text, &extra, identity_at(received()?)?)?)?;
            let strays = row
                .keys()
                .filter(|key| key.as_str() != SENT_AT_COLUMN && key.eq_ignore_ascii_case(SENT_AT_COLUMN))
                .count();
            assert_eq!((strays, counts), (0, claimed), "{text} {extra}");
            assert_eq!(row.contains_key(SENT_AT_COLUMN), sent.is_some(), "{text} {extra}");
            assert_eq!(times(&Value::Object(row)), (Some(RECEIVED_SECONDS), sent), "{text} {extra}");
            Ok(())
        })
    })
}


#[test]
fn two_claims_on_the_date_of_the_sender_are_counted_and_logged_without_their_values() -> TestResult {
    let extra = r#","ostyr.sent_at":"marker-7f3a","Ostyr.Sent_At":"marker-7f3a""#;
    let (rows, logs) = inserted_and_logged(&[dated(RECEIVED, extra, identity_at(received()?)?)?])?;
    assert_eq!(rows.iter().map(times).collect::<Vec<_>>(), [(Some(RECEIVED_SECONDS), None)]);
    let lines: Vec<&str> = logs.lines().filter(|line| line.contains(CLAIM_LINE)).collect();
    assert_eq!(lines.len(), 1, "{logs}");
    assert!(lines.iter().all(|line| line.contains("WARN") && line.ends_with("sent_at=2")), "{logs}");
    assert!(!logs.contains("marker") && moved_lines(&logs).is_empty(), "{logs}");
    Ok(())
}


#[test]
fn each_row_is_judged_by_its_own_time_of_receipt() -> TestResult {
    let sent = received()? - Duration::days(TWENTY_DAYS);
    let early = || dated(&sent.format(&Rfc3339)?, "", identity_at(received()?)?);
    let late = || dated(&sent.format(&Rfc3339)?, "", identity_at(sent + Duration::days(FORTY_DAYS))?);
    let sent_seconds = sent.unix_timestamp() as f64;
    let kept = (Some(sent_seconds), None);
    let moved = (Some(sent_seconds + FORTY_DAYS as f64 * DAY_SECONDS), Some(sent_seconds));
    [([early()?, late()?], [kept, moved]), ([late()?, early()?], [moved, kept])]
        .into_iter()
        .try_for_each(|(documents, expected)| {
            let (rows, _) = inserted_and_logged(&documents)?;
            assert_eq!(rows.iter().map(times).collect::<Vec<_>>(), expected);
            Ok(())
        })
}


#[test]
fn a_message_without_a_stored_time_keeps_its_date() -> TestResult {
    let cases = [("1970-01-02T00:00:00Z", DAY_SECONDS), (RECEIVED, RECEIVED_SECONDS)];
    cases.into_iter().try_for_each(|(text, sent)| {
        let (rows, logs) = inserted_and_logged(&[dated(text, "", None)?])?;
        assert_eq!(rows.iter().map(times).collect::<Vec<_>>(), [(Some(sent), None)], "{text}");
        assert_eq!((logs.matches(NO_IDENTITY_LINE).count(), moved_lines(&logs).len()), (1, 0), "{logs}");
        Ok(())
    })
}


#[test]
fn a_redelivered_message_gives_the_same_bytes_and_the_same_token() -> TestResult {
    let old = || shifted(-Duration::days(FORTY_DAYS)).map(|document| [document]);
    let (first, second) = (old()?, old()?);
    assert_eq!(render_rows(SUBJECT, &first)?, render_rows(SUBJECT, &second)?);
    let token = insert_token(SUBJECT, &first).ok_or("no token")?;
    assert_eq!(Some(&token), insert_token(SUBJECT, &second).as_ref());
    assert_eq!(Some(&token), insert_token(SUBJECT, &[shifted(Duration::ZERO)?]).as_ref());
    [first, second].into_iter().try_for_each(|documents| {
        let (request, _) = requested_and_logged(&documents)?;
        assert!(request.contains(&format!("insert_deduplication_token={token}")), "{request}");
        assert!(request.contains(&format!(r#""@timestamp":{RECEIVED_SECONDS:?}"#)), "{request}");
        Ok(())
    })
}


#[test]
fn one_warning_an_insert_says_how_many_dates_were_moved_and_whose() -> TestResult {
    let kept = usize::try_from(BATCH)? - MOVED_IN_BATCH;
    let documents = (0..kept)
        .map(|_| shifted(Duration::ZERO))
        .chain((0..MOVED_IN_BATCH).map(|index| {
            let agent_id = (index > 1).then(|| format!("late{}", index % TWO));
            shifted(-Duration::days(FORTY_DAYS)).map(|document| Document { agent_id, ..document })
        }))
        .collect::<Result<Vec<_>, _>>()?;
    let (_, logs) = inserted_and_logged(&documents)?;
    let lines = moved_lines(&logs);
    assert_eq!(lines.len(), 1, "{logs}");
    let expected = r#"dates_moved=7 agents=[None, Some("late0"), Some("late1")] other_agents=0"#;
    assert!(lines.iter().all(|line| line.contains("WARN") && line.ends_with(expected)), "{logs}");
    assert!(!logs.contains("pc01") && !logs.contains("2026-11"), "{logs}");
    let (_, quiet) = inserted_and_logged(&[shifted(Duration::ZERO)?])?;
    assert_eq!(moved_lines(&quiet).len(), 0, "{quiet}");
    Ok(())
}


#[test]
fn at_most_sixteen_agents_are_named_and_the_others_counted() -> TestResult {
    let sent_by = |count: usize| {
        (0..count)
            .map(|index| {
                shifted(-Duration::days(FORTY_DAYS)).map(|document| Document {
                    agent_id: Some(format!("pc{index:03}")),
                    ..document
                })
            })
            .collect::<Result<Vec<_>, _>>()
    };
    [0, EXTRA_AGENTS].into_iter().try_for_each(|others| {
        let (_, logs) = inserted_and_logged(&sent_by(MAX_NAMED_AGENTS + others)?)?;
        let lines = moved_lines(&logs);
        assert_eq!((lines.len(), logs.matches("Some(\"pc").count()), (1, MAX_NAMED_AGENTS), "{logs}");
        assert!(lines.iter().all(|line| line.ends_with(&format!("other_agents={others}"))), "{logs}");
        Ok(())
    })
}


#[test]
fn the_column_of_the_sender_date_is_a_time_of_the_table_that_only_the_rule_writes() -> TestResult {
    let found: Vec<ColumnType> = default_columns()
        .into_iter()
        .filter(|column| column.name == SENT_AT_COLUMN)
        .map(|column| column.column_type)
        .collect();
    assert_eq!(found, [ColumnType::Timestamp]);
    assert_eq!(claim_of(SENT_AT_COLUMN), KeyClaim::SentAt);
    assert_eq!(claim_of("ostyr.sent_at_x"), KeyClaim::Free);
    Ok(())
}
