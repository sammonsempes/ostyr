use crate::common::types::TestResult;
use crate::dates::{dated, identity_at, received, rendered, RECEIVED, RECEIVED_SECONDS, SUBJECT};
use crate::dedup_types::RowTimes;
use crate::own_tenant::{inserted_and_logged, requested_and_logged};
use serde_json::{Map, Value};
use siem_ingest::clickhouse::render_rows;
use siem_ingest::dates::{log_receipts, MAX_AGE_NANOS, SENT_AT_COLUMN};
use siem_ingest::dedup::insert_token;
use siem_ingest::model::{ClaimCounts, Document, ReceiptCounts, RepairCounts};
use std::error::Error;
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};


const INGESTED: &str = "event.ingested";


const TIME: &str = "@timestamp";


const LINE: &str = "receipt times set by the platform";


const FAR: &str = "2090-01-01T00:00:00Z";


const FAR_SECONDS: &str = "3786912000";


const DAYS_KEPT: i64 = 7;


const THREE_DAYS: i64 = 3;


const TEN_DAYS: i64 = 10;


const FORTY_DAYS: i64 = 40;


const THREE_REPLACED: usize = 3;


const TWO_REMOVED: usize = 2;


/// A stored time is not a whole number of milliseconds.
const SUB_MILLI: i64 = 456_789;


const REPLACED: ReceiptCounts = counted(1, 0);


const REMOVED: ReceiptCounts = counted(0, 1);


const UNTOUCHED: ReceiptCounts = counted(0, 0);


const fn counted(ingested_replaced: usize, ingested_removed: usize) -> ReceiptCounts {
    ReceiptCounts {
        ingested_replaced,
        ingested_removed,
    }
}


/// The date of the row, its receipt time and the sender's date beside it, in seconds.
fn times(row: &Map<String, Value>) -> RowTimes {
    [TIME, INGESTED, SENT_AT_COLUMN].map(|name| row.get(name).and_then(Value::as_f64))
}


/// The seconds of an instant as the insert writes them, to the millisecond before.
fn seconds(when: OffsetDateTime) -> f64 {
    let millis = when.unix_timestamp_nanos().div_euclid(Duration::MILLISECOND.whole_nanoseconds());
    millis as f64 / Duration::SECOND.whole_milliseconds() as f64
}


fn text(when: OffsetDateTime) -> Result<String, Box<dyn Error>> {
    Ok(when.format(&Rfc3339)?)
}


/// The times of a row without a receipt time: its own date, or its receipt with the date of the sender beside it.
fn row_times(date: OffsetDateTime, receipt: OffsetDateTime, moved: bool) -> RowTimes {
    if moved {
        [Some(seconds(receipt)), None, Some(seconds(date))]
    } else {
        [Some(seconds(date)), None, None]
    }
}


/// An event of this date received at `RECEIVED`, with this text after its other fields.
fn event(date: OffsetDateTime, extra: &str) -> Result<Document, Box<dyn Error>> {
    dated(&text(date)?, extra, identity_at(received()?)?)
}


fn with_ingested(value: &str) -> String {
    format!(r#","event.ingested":{value}"#)
}


/// The times of one event and what was counted, the same through the render and through the production sink.
fn stored(document: &Document) -> Result<(RowTimes, ReceiptCounts), Box<dyn Error>> {
    let (row, counts) = rendered(document.clone())?;
    let (rows, logs) = inserted_and_logged(std::slice::from_ref(document))?;
    assert_eq!(rows, [Value::Object(row.clone())]);
    assert_eq!(
        logs.matches(LINE).count(),
        usize::from(counts.received != ReceiptCounts::default()),
        "{logs}"
    );
    let ClaimCounts { received, .. } = counts;
    assert_eq!(row.get(INGESTED).is_some_and(Value::is_f64), row.contains_key(INGESTED));
    Ok((times(&row), received))
}


#[test]
fn a_receipt_time_out_of_bounds_becomes_the_time_the_platform_stored_the_event() -> TestResult {
    let texts = [
        FAR,
        "2000-01-01T00:00:00Z",
        "1970-01-01T00:00:00Z",
        "0000-01-01T00:00:00Z",
        "9999-12-31T23:30:00-02:00",
        "2016-12-31T23:59:60Z",
        "2026-12-24t10:00:01z",
    ];
    texts.into_iter().try_for_each(|sent| {
        [0, THREE_DAYS].into_iter().try_for_each(|age| {
            let date = received()? - Duration::days(age);
            let found = stored(&event(date, &with_ingested(&format!("\"{sent}\"")))?)?;
            assert_eq!(found, ([Some(seconds(date)), Some(RECEIVED_SECONDS), None], REPLACED), "{sent} {age}");
            Ok(())
        })
    })
}


/// What ClickHouse would read as a date and RFC 3339 does not name counts as absent, whatever the age of the event.
#[test]
fn any_other_form_is_absent_for_a_recent_event_and_for_a_moved_one() -> TestResult {
    let forms = [
        FAR_SECONDS,
        "3786912000.5",
        "-1",
        "true",
        "null",
        "{}",
        r#"["2090-01-01T00:00:00Z"]"#,
        r#""2090-01-01 00:00:00""#,
        r#""2090-01-01""#,
        r#""3786912000""#,
        r#""20900101000000""#,
        r#""20900101T000000Z""#,
        r#""1 Jan 2090 00:00:00""#,
        r#""2090-01-01T00:00:00""#,
        r#""12090-01-01T00:00:00Z""#,
        r#""+12090-01-01T00:00:00Z""#,
        r#"" 2090-01-01T00:00:00Z""#,
        r#""""#,
    ];
    forms.into_iter().try_for_each(|form| {
        [(0, false), (THREE_DAYS, false), (TEN_DAYS, true)]
            .into_iter()
            .try_for_each(|(age, moved)| {
                let date = received()? - Duration::days(age);
                let found = stored(&event(date, &with_ingested(form))?)?;
                assert_eq!(found, (row_times(date, received()?, moved), UNTOUCHED), "{form} {age}");
                Ok(())
            })
    })
}


#[test]
fn a_receipt_time_on_a_bound_is_kept_and_one_past_it_is_replaced() -> TestResult {
    let oldest = -Duration::days(DAYS_KEPT);
    assert_eq!(-oldest.whole_nanoseconds(), MAX_AGE_NANOS);
    let (milli, nano) = (Duration::milliseconds(1), Duration::nanoseconds(1));
    let cases = [
        (Duration::ZERO, true),
        (-milli, true),
        (nano, false),
        (milli, false),
        (oldest, true),
        (oldest + milli, true),
        (oldest - nano, false),
        (oldest - milli, false),
    ];
    [0, SUB_MILLI].into_iter().try_for_each(|extra| {
        let receipt = received()? + Duration::nanoseconds(extra);
        cases.into_iter().try_for_each(|(shift, kept)| {
            let sent = receipt + shift;
            let document = dated(RECEIVED, &with_ingested(&format!("\"{}\"", text(sent)?)), identity_at(receipt)?)?;
            let expected = if kept {
                (seconds(sent), UNTOUCHED)
            } else {
                (seconds(receipt), REPLACED)
            };
            let found = stored(&document)?;
            assert_eq!(found, ([Some(RECEIVED_SECONDS), Some(expected.0), None], expected.1), "{shift} {extra}");
            Ok(())
        })
    })
}


/// The table counts the 90 days of such a row from its date, so none is older than its receipt by more than the bound.
#[test]
fn an_event_without_a_receipt_time_never_gets_one_and_is_moved_past_seven_days() -> TestResult {
    let oldest = -Duration::days(DAYS_KEPT);
    let cases = [
        (Duration::days(1), false),
        (Duration::ZERO, false),
        (oldest + Duration::milliseconds(1), false),
        (oldest, false),
        (oldest - Duration::nanoseconds(1), true),
        (oldest - Duration::milliseconds(1), true),
    ];
    [0, SUB_MILLI].into_iter().try_for_each(|extra| {
        let receipt = received()? + Duration::nanoseconds(extra);
        cases.into_iter().try_for_each(|(shift, moved)| {
            let date = receipt + shift;
            let found = stored(&dated(&text(date)?, "", identity_at(receipt)?)?)?;
            assert_eq!(found, (row_times(date, receipt, moved), UNTOUCHED), "{shift} {extra}");
            Ok(())
        })
    })
}


/// The rule reads the date the row holds, not the one the sender wrote.
#[test]
fn an_event_moved_to_its_receipt_needs_no_receipt_time() -> TestResult {
    ["1800-01-01T00:00:00Z", FAR].into_iter().try_for_each(|date| {
        let sent = seconds(OffsetDateTime::parse(date, &Rfc3339)?);
        let found = stored(&dated(date, "", identity_at(received()?)?)?)?;
        assert_eq!(found, ([Some(RECEIVED_SECONDS), None, Some(sent)], UNTOUCHED), "{date}");
        Ok(())
    })
}


#[test]
fn a_collector_three_days_late_keeps_its_receipt_time_to_the_millisecond() -> TestResult {
    let sent = received()? - Duration::days(THREE_DAYS) + Duration::nanoseconds(Duration::MILLISECOND.subsec_nanoseconds().into());
    [THREE_DAYS, TEN_DAYS].into_iter().try_for_each(|age| {
        let date = received()? - Duration::days(age);
        let found = stored(&event(date, &with_ingested(&format!("\"{}\"", text(sent)?)))?)?;
        let [time, _, beside] = row_times(date, received()?, age == TEN_DAYS);
        assert_eq!(found, ([time, Some(seconds(sent)), beside], UNTOUCHED), "{age}");
        Ok(())
    })
}


#[test]
fn no_spelling_of_the_key_keeps_a_far_receipt_time() -> TestResult {
    let far = format!("\"{FAR}\"");
    let nested = |inner: &str| format!(r#"{{"@timestamp":"{RECEIVED}","ecs":{{"version":"8.11"}},"event":{{{inner}}}}}"#);
    let flat = |before: &str, after: &str, inner: &str| {
        format!(r#"{{{before}"@timestamp":"{RECEIVED}","ecs":{{"version":"8.11"}},"event":{{{inner}}}{after}}}"#)
    };
    let dotted = format!(r#""event.ingested":{far}"#);
    let inside = format!(r#""ingested":{far}"#);
    let replaced = [
        flat("", &format!(",{dotted}"), ""),
        nested(&inside),
        flat(&format!("{dotted},"), "", &inside),
        flat("", &format!(",{dotted}"), &inside),
        flat("", &format!(",{dotted}"), r#""ingested":"2000-01-01T00:00:00Z""#),
        nested(&format!("{inside},{inside}")),
        flat(&format!("{dotted},"), &format!(",{dotted}"), ""),
        flat("", &format!(r#","":{{{dotted}}}"#), ""),
        flat("", &format!(r#","":{{"event":{{{inside}}}}}"#), ""),
    ];
    let absent = [
        nested(r#""ingested":null"#),
        nested(&format!(r#""ingested":[{far}]"#)),
        nested(&format!(r#""ingested":{{"":{{"x":{far}}}}}"#)),
        flat("", &format!(r#","Event.Ingested":{far}"#), ""),
        flat("", &format!(r#","EVENT":{{"INGESTED":{far}}}"#), ""),
        flat("", "", &format!(r#""Ingested":{far}"#)),
    ];
    let spelled = replaced
        .map(|payload| (payload, Some(RECEIVED_SECONDS)))
        .into_iter()
        .chain(absent.map(|payload| (payload, None)));
    spelled.into_iter().try_for_each(|(payload, ingested)| {
        let base = event(received()?, "")?;
        let document = Document {
            payload: payload.clone().into_bytes(),
            ..base
        };
        let (found, _) = stored(&document)?;
        assert_eq!(found, [Some(RECEIVED_SECONDS), ingested, None], "{payload}");
        let (row, _) = rendered(document)?;
        let written = row.keys().filter(|key| key.eq_ignore_ascii_case(INGESTED)).count();
        assert_eq!(written, usize::from(ingested.is_some()), "{payload}");
        Ok(())
    })
}


#[test]
fn an_event_without_a_stored_time_never_keeps_the_receipt_time_of_its_sender() -> TestResult {
    let texts = [FAR, "2000-01-01T00:00:00Z", RECEIVED];
    [0, TEN_DAYS].into_iter().try_for_each(|age| {
        let date = received()? - Duration::days(age);
        texts.into_iter().try_for_each(|sent| {
            let document = dated(&text(date)?, &with_ingested(&format!("\"{sent}\"")), None)?;
            assert_eq!(stored(&document)?, ([Some(seconds(date)), None, None], REMOVED), "{sent} {age}");
            Ok::<(), Box<dyn Error>>(())
        })?;
        let bare = dated(&text(date)?, "", None)?;
        assert_eq!(stored(&bare)?, ([Some(seconds(date)), None, None], UNTOUCHED), "{age}");
        Ok(())
    })
}


#[test]
fn a_redelivered_message_gives_the_same_receipt_time_and_the_same_token() -> TestResult {
    let sent = [
        event(received()?, &with_ingested(&format!("\"{FAR}\"")))?,
        event(received()? - Duration::days(TEN_DAYS), &with_ingested(&format!("\"{FAR}\"")))?,
    ];
    let again = sent.clone();
    assert_eq!(render_rows(SUBJECT, &sent)?, render_rows(SUBJECT, &again)?);
    let token = insert_token(SUBJECT, &sent).ok_or("no token")?;
    let plain = [event(received()?, "")?, event(received()?, "")?];
    assert_eq!(Some(&token), insert_token(SUBJECT, &plain).as_ref());
    [sent, again].into_iter().try_for_each(|documents| {
        let (request, _) = requested_and_logged(&documents)?;
        assert!(request.contains(&format!("insert_deduplication_token={token}")), "{request}");
        let written = format!(r#""event.ingested":{RECEIVED_SECONDS:?}"#);
        assert_eq!(request.matches(&written).count(), documents.len(), "{request}");
        Ok(())
    })
}


#[test]
fn each_row_is_judged_by_its_own_stored_time() -> TestResult {
    let sent = received()? - Duration::days(THREE_DAYS);
    let line = with_ingested(&format!("\"{}\"", text(sent)?));
    let later = received()? + Duration::days(TEN_DAYS);
    let early = || dated(RECEIVED, &line, identity_at(received()?)?);
    let late = || dated(RECEIVED, &line, identity_at(later)?);
    let (kept, replaced) = (Some(seconds(sent)), Some(seconds(later)));
    [([early()?, late()?], [kept, replaced]), ([late()?, early()?], [replaced, kept])]
        .into_iter()
        .try_for_each(|(documents, expected)| {
            let (rows, _) = inserted_and_logged(&documents)?;
            let found: Vec<Option<f64>> = rows.iter().map(|row| row.get(INGESTED).and_then(Value::as_f64)).collect();
            assert_eq!(found, expected);
            Ok(())
        })
}


#[test]
fn one_line_an_insert_tells_the_two_counts_and_no_value() -> TestResult {
    let far = with_ingested(&format!("\"{FAR}\""));
    let replaced = || event(received()?, &far);
    let removed = || dated(RECEIVED, &far, None);
    let moved = || event(received()? - Duration::days(TEN_DAYS), "");
    let kept = || event(received()?, &with_ingested(&format!("\"{RECEIVED}\"")));
    let documents = [replaced()?, removed()?, moved()?, replaced()?, kept()?, removed()?, replaced()?];
    let (_, counts) = render_rows(SUBJECT, &documents)?;
    let expected = ClaimCounts {
        received: counted(THREE_REPLACED, TWO_REMOVED),
        ..ClaimCounts::default()
    };
    assert_eq!(counts, expected);
    let (rows, logs) = inserted_and_logged(&documents)?;
    assert_eq!((rows.len(), logs.matches(LINE).count()), (documents.len(), 1), "{logs}");
    assert!(logs.contains("ingested_replaced=3 ingested_removed=2"), "{logs}");
    assert!(logs.contains("INFO") && !logs.contains("2090"), "{logs}");
    assert!(!logs.contains("claims") && !logs.contains("gateway tenant keys"), "{logs}");
    Ok(())
}


/// A receipt time that is no date is a repair; it is neither replaced nor removed by the rule.
#[test]
fn an_unreadable_receipt_time_is_counted_as_a_repair() -> TestResult {
    let expected = ClaimCounts {
        repaired: RepairCounts {
            times_removed: 1,
            ..RepairCounts::default()
        },
        ..ClaimCounts::default()
    };
    let old = received()? - Duration::days(TEN_DAYS);
    let (_, recent_counts) = rendered(event(received()?, &with_ingested(FAR_SECONDS))?)?;
    let (_, old_counts) = rendered(event(old, &with_ingested(FAR_SECONDS))?)?;
    assert_eq!([recent_counts, old_counts], [expected.clone(), expected]);
    Ok(())
}


#[test]
fn each_count_alone_writes_the_line() -> TestResult {
    [(REPLACED, 1), (REMOVED, 1), (UNTOUCHED, 0)].into_iter().try_for_each(|(counts, lines)| {
        let (_, logs) = crate::own_tenant::captured(|| log_receipts(counts))?;
        assert_eq!(logs.matches(LINE).count(), lines, "{counts:?} {logs}");
        Ok(())
    })
}


/// A machine off for longer than the bound of the dates has both rules at once: its date moved, and no receipt time needed.
#[test]
fn a_far_receipt_time_beside_a_moved_date_becomes_the_same_instant() -> TestResult {
    let date = received()? - Duration::days(FORTY_DAYS);
    let found = stored(&event(date, &with_ingested(&format!("\"{FAR}\"")))?)?;
    assert_eq!(found, ([Some(RECEIVED_SECONDS), Some(RECEIVED_SECONDS), Some(seconds(date))], REPLACED));
    Ok(())
}
