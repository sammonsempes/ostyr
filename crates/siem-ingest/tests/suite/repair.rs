use crate::common::types::TestResult;
use crate::own_tenant::{captured, inserted_and_logged, requested_and_logged};
use serde_json::{json, Map, Value};
use siem_ingest::clickhouse::{claim_of, render_rows, KeyClaim};
use siem_ingest::dates::SENT_AT_COLUMN;
use siem_ingest::dedup::insert_token;
use siem_ingest::model::{ClaimCounts, Document, Identity, RepairCounts};
use siem_ingest::parse::check_message;
use siem_ingest::repair::{array_groups, is_array, log_repairs, repair_time};
use siem_schema::column::{Column, ColumnType};
use siem_schema::schema::default_columns;
use std::error::Error;
use time::OffsetDateTime;


const SUBJECT: &str = "tenant-a";


const NOW: &str = r#""2026-12-24T10:00:00Z""#;


const NOW_SECONDS: &str = "1798106400.0";


/// The time of `NOW`: these events are received when they are sent.
const RECEIVED_NANOS: u64 = 1_798_106_400_000_000_000;


const REPAIR_LINE: &str = "event values put in the shape of the table";


const CLAIM_LINE: &str = "payload claims on authoritative or case-variant columns dropped";


const MARKER: &str = "marker-7f3a";


const MESSAGE_CAP: usize = 1_048_576;


const ARRAY_COLUMNS: usize = 6;


/// The most elements `cut.rs` leaves in a list of the group.
const BOUNDED_LIST: usize = 256;


const TWO: usize = 2;


const THREE: usize = 3;


/// What the admission accepts, detection's own path, becomes the document the sink receives.
fn admitted(text: &str) -> Result<Document, Box<dyn Error>> {
    let timestamp = check_message(text.as_bytes(), MESSAGE_CAP).map_err(|reason| format!("{reason}: {text}"))?;
    Ok(Document {
        payload: text.as_bytes().to_vec(),
        timestamp,
        identity: Some(Identity {
            sequence: 1,
            stored_nanos: RECEIVED_NANOS,
        }),
        agent_id: None,
    })
}


fn event_at(timestamp: &str, extra: &str) -> Result<Document, Box<dyn Error>> {
    admitted(&format!(r#"{{"@timestamp":{timestamp},"ecs":{{"version":"8.11"}},"event":{{}}{extra}}}"#))
}


fn event(extra: &str) -> Result<Document, Box<dyn Error>> {
    event_at(NOW, extra)
}


fn rendered(document: Document) -> Result<(Map<String, Value>, ClaimCounts), Box<dyn Error>> {
    let (body, counts) = render_rows(SUBJECT, &[document])?;
    Ok((serde_json::from_slice(&body)?, counts))
}


fn repaired(extra: &str) -> Result<(Map<String, Value>, RepairCounts), Box<dyn Error>> {
    rendered(event(extra)?).map(|(row, counts)| (row, counts.repaired))
}


fn counts(listed: usize, padded: usize, times_removed: usize) -> RepairCounts {
    RepairCounts {
        listed,
        padded,
        times_removed,
    }
}


/// The value of a column as the insert spells it.
fn written(row: &Map<String, Value>, name: &str) -> Option<String> {
    row.get(name).map(Value::to_string)
}


fn column(name: &str, column_type: ColumnType) -> Column {
    Column {
        name: name.to_owned(),
        column_type,
    }
}


#[test]
fn a_lone_value_in_an_array_column_is_stored_as_a_list_of_one() -> TestResult {
    let arrays: Vec<Column> = default_columns().into_iter().filter(is_array).collect();
    assert_eq!(arrays.len(), ARRAY_COLUMNS);
    arrays.iter().try_for_each(|array| {
        [json!("x"), json!(TWO), json!(true), json!("")]
            .into_iter()
            .try_for_each(|lone| -> TestResult {
                let (row, found) = repaired(&format!(r#","{}":{lone}"#, array.name))?;
                assert_eq!(row.get(&array.name), Some(&json!([lone])), "{}", array.name);
                assert_eq!((found.listed, found.times_removed), (1, 0), "{}", array.name);
                Ok(())
            })
    })
}


#[test]
fn a_list_keeps_every_element_as_clickhouse_stores_it() -> TestResult {
    let list = json!([TWO, null, ["a"], {"a": 1}, "x", true]);
    let as_text = json!([TWO, null, r#"["a"]"#, r#"{"a":1}"#, "x", true]);
    default_columns().iter().filter(|column| is_array(column)).try_for_each(|array| {
        let expected = if array.column_type == ColumnType::ArrayLowCardinalityText {
            &as_text
        } else {
            &list
        };
        let (row, found) = repaired(&format!(r#","{}":{list}"#, array.name))?;
        assert_eq!(row.get(&array.name), Some(expected), "{}", array.name);
        assert_eq!(found.listed, 0, "{}", array.name);
        Ok(())
    })
}


#[test]
fn category_and_type_get_the_length_of_the_longer_one() -> TestResult {
    let cases = [
        (r#","event.category":"a""#, json!(["a"]), json!([""]), counts(1, 1, 0)),
        (r#","event.category":["a"]"#, json!(["a"]), json!([""]), counts(0, 1, 0)),
        (r#","event.type":["a"]"#, json!([""]), json!(["a"]), counts(0, 1, 0)),
        (r#","event.type":"a""#, json!([""]), json!(["a"]), counts(1, 1, 0)),
        (
            r#","event.category":["a","b"],"event.type":["c"]"#,
            json!(["a", "b"]),
            json!(["c", ""]),
            counts(0, 1, 0),
        ),
        (
            r#","event.category":["c"],"event.type":["a","b"]"#,
            json!(["c", ""]),
            json!(["a", "b"]),
            counts(0, 1, 0),
        ),
        (r#","event.category":["a"],"event.type":[]"#, json!(["a"]), json!([""]), counts(0, 1, 0)),
        (r#","event.category":["a"],"event.type":null"#, json!(["a"]), json!([""]), counts(0, 1, 0)),
        (r#","event.category":"a","event.type":"b""#, json!(["a"]), json!(["b"]), counts(TWO, 0, 0)),
        (
            r#","event.category":["a"],"event.type":["b"]"#,
            json!(["a"]),
            json!(["b"]),
            counts(0, 0, 0),
        ),
    ];
    cases.into_iter().try_for_each(|(extra, category, kind, expected)| {
        let (row, found) = repaired(extra)?;
        assert_eq!(
            (row.get("event.category"), row.get("event.type")),
            (Some(&category), Some(&kind)),
            "{extra}"
        );
        assert_eq!(found, expected, "{extra}");
        Ok(())
    })
}


#[test]
fn two_empty_or_absent_lists_are_left_alone() -> TestResult {
    let (absent, none) = repaired("")?;
    assert!(!absent.contains_key("event.category") && !absent.contains_key("event.type"), "{absent:?}");
    let (null, nothing) = repaired(r#","event.category":null,"event.type":null"#)?;
    assert_eq!(null, absent);
    let (empty, unchanged) = repaired(r#","event.category":[],"event.type":[]"#)?;
    assert_eq!(
        (empty.get("event.category"), empty.get("event.type")),
        (Some(&json!([])), Some(&json!([])))
    );
    assert_eq!([none, nothing, unchanged], [RepairCounts::default(); THREE]);
    Ok(())
}


#[test]
fn a_list_alone_in_its_group_brings_no_other_column() -> TestResult {
    let (bare, _) = repaired("")?;
    let (row, found) = repaired(r#","host":{"ip":["a","b","c"]}"#)?;
    let added: Vec<&str> = row.keys().map(String::as_str).filter(|key| !bare.contains_key(*key)).collect();
    assert_eq!((added, found), (vec!["host.ip"], RepairCounts::default()));
    Ok(())
}


#[test]
fn groups_are_made_of_array_columns_on_the_text_before_the_first_dot() -> TestResult {
    let columns = [
        column("d.e.x", ColumnType::ArrayText),
        column("a", ColumnType::ArrayText),
        column("d.y", ColumnType::ArrayLowCardinalityText),
        column("d.z", ColumnType::Text),
        column("a.x", ColumnType::ArrayText),
        column("de.x", ColumnType::ArrayText),
    ];
    assert_eq!(array_groups(&columns), [vec!["a"], vec!["a.x"], vec!["d.e.x", "d.y"], vec!["de.x"]]);
    Ok(())
}


#[test]
fn the_time_written_is_the_time_judged_as_seconds_to_the_millisecond_before() -> TestResult {
    let cases = [
        (NOW, "", NOW_SECONDS),
        (NOW, r#","":{"@timestamp":"x"}"#, NOW_SECONDS),
        (r#""2026-12-24t10:00:00z""#, "", NOW_SECONDS),
        (r#""2026-12-24T12:00:00.123456+02:00""#, "", "1798106400.123"),
        (r#""2026-12-24T10:00:00.111111111111111111111111111111Z""#, "", "1798106400.111"),
        (r#""0000-01-01T00:00:00Z""#, "", "-62167219200.0"),
        (r#""9999-12-31T23:00:00-02:00""#, "", "253402304400.0"),
        (r#""9999-12-31T23:59:59.999Z""#, "", "253402300799.999"),
        (r#""1969-12-31T23:59:59.999Z""#, "", "-0.001"),
        (r#""1969-12-31T23:59:59.9995Z""#, "", "-0.001"),
        (r#""1969-12-31T23:59:58.5Z""#, "", "-1.5"),
    ];
    cases.into_iter().try_for_each(|(text, extra, seconds)| {
        let (row, found) = rendered(Document {
            identity: None,
            ..event_at(text, extra)?
        })?;
        assert_eq!(written(&row, "@timestamp"), Some(seconds.to_owned()), "{text}");
        assert_eq!(found, ClaimCounts::default(), "{text}");
        Ok(())
    })
}


#[test]
fn an_empty_key_over_an_array_column_is_repaired_too() -> TestResult {
    let (row, found) = repaired(r#","":{"host.ip":"x"}"#)?;
    assert_eq!((row.get("host.ip"), found), (Some(&json!(["x"])), counts(1, 0, 0)));
    Ok(())
}


#[test]
fn another_time_column_keeps_an_rfc_3339_text_and_drops_the_rest() -> TestResult {
    let (kept, none) = repaired(r#","event.ingested":"2026-12-24T11:59:59.123999+02:00""#)?;
    assert_eq!(
        (written(&kept, "event.ingested"), none),
        (Some("1798106399.123".to_owned()), RepairCounts::default())
    );
    let (null, nothing) = repaired(r#","event.ingested":null"#)?;
    assert_eq!((null.get("event.ingested"), nothing), (None, RepairCounts::default()));
    [
        r#""x""#,
        r#""""#,
        "true",
        "1e25",
        "3786912000",
        r#"["2026-12-24T10:00:00Z"]"#,
        r#""2026-12-24 10:00:00""#,
    ]
    .into_iter()
    .try_for_each(|refused| {
        let (row, found) = repaired(&format!(r#","event.ingested":{refused}"#))?;
        assert_eq!((row.get("event.ingested"), found), (None, counts(0, 0, 1)), "{refused}");
        Ok(())
    })
}


/// On its own, before any other rule looks at the column.
#[test]
fn a_time_that_is_no_date_leaves_the_row_at_once() -> TestResult {
    [json!("x"), json!(TWO), json!([NOW_SECONDS]), json!(null)]
        .into_iter()
        .try_for_each(|refused| {
            let mut row = Map::from_iter([("event.ingested".to_owned(), refused.clone())]);
            let counted = repair_time(&mut row, "event.ingested");
            assert_eq!((row, counted), (Map::new(), !refused.is_null()), "{refused}");
            Ok(())
        })
}


#[test]
fn a_case_variant_never_takes_the_place_of_the_exact_column() -> TestResult {
    let texts = [
        r#","Host":{"Ip":"x"},"host":{"ip":["y"]}"#,
        r#","host":{"ip":["y"]},"Host":{"Ip":"x"}"#,
        r#","Host.Ip":"x","host.ip":["y"]"#,
    ];
    texts.into_iter().try_for_each(|extra| {
        let (row, found) = rendered(event(extra)?)?;
        assert_eq!(row.get("host.ip"), Some(&json!(["y"])), "{extra}");
        assert!(!row.contains_key("Host.Ip"), "{extra}");
        assert_eq!((found.case_variants, found.repaired), (1, RepairCounts::default()), "{extra}");
        Ok(())
    })
}


#[test]
fn every_column_type_of_the_table_is_judged_or_repaired_or_takes_any_value() -> TestResult {
    let known = [
        ColumnType::Text,
        ColumnType::LowCardinalityText,
        ColumnType::ArrayText,
        ColumnType::ArrayLowCardinalityText,
        ColumnType::Timestamp,
        ColumnType::UInt8,
        ColumnType::UInt16,
        ColumnType::UInt32,
        ColumnType::UInt64,
        ColumnType::Int32,
    ];
    let unknown: Vec<Column> = default_columns()
        .into_iter()
        .filter(|column| !known.contains(&column.column_type))
        .collect();
    assert_eq!(unknown, []);
    Ok(())
}


/// The columns the repair writes are none of those the subject and the gateway decide, but for the sender's date, which one rule writes.
#[test]
fn no_repaired_column_is_a_claim_but_the_date_of_the_sender() -> TestResult {
    let claimed: Vec<String> = default_columns()
        .into_iter()
        .filter(|column| is_array(column) || column.column_type == ColumnType::Timestamp)
        .filter(|column| claim_of(&column.name) != KeyClaim::Free)
        .map(|column| column.name)
        .collect();
    assert_eq!(claimed, [SENT_AT_COLUMN]);
    Ok(())
}


#[test]
fn an_insert_says_once_how_many_values_it_repaired_and_never_which() -> TestResult {
    let documents = [
        event(&format!(
            r#","event.category":"{MARKER}","host.ip":"{MARKER}","event.ingested":"{MARKER}""#
        ))?,
        event(&format!(r#","event.type":"{MARKER}","process.args":["{MARKER}"]"#))?,
        event("")?,
    ];
    let (rows, logs) = inserted_and_logged(&documents)?;
    assert_eq!((rows.len(), logs.matches(REPAIR_LINE).count()), (THREE, 1), "{logs}");
    assert!(logs.contains("listed=3 padded=2 times_removed=1"), "{logs}");
    assert!(logs.contains("INFO") && !logs.contains(MARKER) && !logs.contains("dropped"), "{logs}");
    assert_eq!(rows.first().and_then(|row| row.get("host.ip")), Some(&json!([MARKER])));
    let (_, clean) = inserted_and_logged(&[event(r#","host.ip":["x"]"#)?])?;
    assert_eq!(clean.matches(REPAIR_LINE).count(), 0, "{clean}");
    Ok(())
}


/// One event is enough for both lines: a repair never hides the claim, and neither line waits for a second event.
#[test]
fn one_event_with_a_claim_and_a_lone_value_writes_both_lines() -> TestResult {
    let (rows, logs) = inserted_and_logged(&[event(&format!(r#","Tenant":"evil","host.ip":"{MARKER}""#))?])?;
    let row = rows.first().ok_or("no row")?;
    assert_eq!((rows.len(), row.get("tenant")), (1, Some(&json!(SUBJECT))));
    assert_eq!(row.get("host.ip"), Some(&json!([MARKER])));
    let claims: Vec<&str> = logs.lines().filter(|line| line.contains(CLAIM_LINE)).collect();
    assert_eq!(claims.len(), 1, "{logs}");
    assert!(
        claims
            .iter()
            .all(|line| line.contains("WARN") && line.contains("claims=tenant=1 own_tenant=0")),
        "{logs}"
    );
    let repairs: Vec<&str> = logs.lines().filter(|line| line.contains(REPAIR_LINE)).collect();
    assert_eq!(repairs.len(), 1, "{logs}");
    assert!(repairs.iter().all(|line| line.contains("listed=1 padded=0 times_removed=0")), "{logs}");
    assert!(!logs.contains("evil") && !logs.contains(MARKER), "{logs}");
    Ok(())
}


#[test]
fn each_count_alone_writes_the_line() -> TestResult {
    [counts(1, 0, 0), counts(0, 1, 0), counts(0, 0, 1)].into_iter().try_for_each(|one| {
        let (_, logs) = captured(|| log_repairs(one))?;
        assert_eq!(logs.matches(REPAIR_LINE).count(), 1, "{one:?}");
        Ok(())
    })
}


#[test]
fn the_same_documents_give_the_same_bytes_and_a_repair_leaves_the_token() -> TestResult {
    let bad = || event(r#","event.category":"a","host.ip":"x","event.ingested":"x""#).map(|document| [document]);
    let (first, second) = (bad()?, bad()?);
    assert_eq!(render_rows(SUBJECT, &first)?, render_rows(SUBJECT, &second)?);
    assert_eq!(insert_token(SUBJECT, &first), insert_token(SUBJECT, &second));
    assert_eq!(insert_token(SUBJECT, &first), insert_token(SUBJECT, &[event("")?]));
    let token = insert_token(SUBJECT, &first).ok_or("no token")?;
    let (request, _) = requested_and_logged(&first)?;
    assert!(request.contains(&format!("insert_deduplication_token={token}")), "{request}");
    Ok(())
}


/// The filling adds an empty text for each element, so a row grows by the longest list of its group at most.
#[test]
fn a_long_list_is_matched_by_as_many_empty_texts() -> TestResult {
    let list = vec!["a"; BOUNDED_LIST];
    let (row, found) = repaired(&format!(r#","event.category":{}"#, json!(list)))?;
    assert_eq!(row.get("event.type"), Some(&json!(vec![""; BOUNDED_LIST])));
    assert_eq!((row.get("event.category"), found), (Some(&json!(list)), counts(0, 1, 0)));
    Ok(())
}


#[test]
fn a_time_of_the_epoch_is_zero_seconds() -> TestResult {
    let document = Document {
        timestamp: OffsetDateTime::UNIX_EPOCH,
        identity: None,
        ..event("")?
    };
    assert_eq!(written(&rendered(document)?.0, "@timestamp"), Some("0.0".to_owned()));
    Ok(())
}
