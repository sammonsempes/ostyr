use crate::common::types::TestResult;
use crate::dates::{dated, identity_at, received, rendered, RECEIVED, SUBJECT};
use crate::own_tenant::{inserted_and_logged, requested_and_logged};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use siem_ingest::clickhouse::{flatten_event, render_rows, AGENT_ID_COLUMN};
use siem_ingest::cut::{value_bound, ADDRESS_COLUMNS, MAX_NAMED_COLUMNS, NAME_COLUMNS, ROW_MARK};
use siem_ingest::dates::MAX_NAMED_AGENTS;
use siem_ingest::dedup::insert_token;
use siem_ingest::model::{ClaimCounts, CutCounts, Document};
use siem_ingest::repair::is_array;
use siem_schema::column::{Column, ColumnType};
use siem_schema::schema::{default_columns, TENANT_COLUMN, TENANT_TIER_COLUMN};
use std::collections::BTreeSet;
use std::error::Error;
use std::fs;
use std::path::Path;


const VALUE_BOUND: usize = 512;


const NAME_BOUND: usize = 256;


const ADDRESS_BOUND: usize = 64;


/// The bytes of a cut name, then of a cut address, before the mark.
const NAME_HEAD: usize = 192;


const ADDRESS_HEAD: usize = 33;


/// The longest name of a file on Linux.
const FILE_NAME_BYTES: usize = 255;


const HOST_NAME_BYTES: usize = 253;


const ROW_BOUND: usize = 2048;


const LIST_BOUND: usize = 256;


/// The bytes of a cut text before its mark.
const HEAD: usize = 448;


const MIB_TEXT: usize = 1_000_000;


const LONG_LIST: usize = 100_000;


const LONG_LIST_REST: usize = 99_745;


const TWO: usize = 2;


const THREE: usize = 3;


const FIVE: usize = 5;


const SEVEN: usize = 7;


const FOUR: usize = 4;


/// Characters of four bytes after a beginning that ends two bytes before the bound.
const FACES: usize = 20;


const ANY: u64 = 7;


const OTHER_TEXT: usize = 5_000;


/// The room of the long texts of one row.
const TEXT_BOUND: usize = 15_360;


/// The two ends of a text cut alone in its room, before and after the mark.
const LONG_HEAD: usize = 11_472;


const LONG_TAIL: usize = 3_824;


const MARK_ROOM: usize = 64;


/// Empty texts, then digits, that fit in the room: whole, and beside a mark.
const EMPTIES_WHOLE: usize = 853;


const EMPTIES_IN_ROOM: usize = 849;


const DIGITS_WHOLE: usize = 903;


const DIGITS_IN_ROOM: usize = 899;


/// With its quotes and the cost of an element, a hundred bytes.
const ELEMENT_TEXT: usize = 82;


const ELEMENT_COST: usize = 16;


/// Elements of a hundred bytes in the room, whole and beside a mark.
const ELEMENTS_WHOLE: usize = 153;


const ELEMENTS_IN_ROOM: usize = 152;


const SHORT_TEXT: usize = 250;


/// A text whose list of one costs as much as a short text.
const SHORT_ELEMENT: usize = 232;


const DIGEST_SHOWN: usize = 8;


/// A bounded column too, and the first of the schema.
const VERSION_COLUMN: &str = "ecs.version";


const VERSION: &str = "8.11";


const VERSION_BYTES: usize = VERSION.len();


const CUT_LINE: &str = "long values cut in the store";


const CLAIM_LINE: &str = "payload claims on authoritative or case-variant columns dropped";


const OWN_KEY_LINE: &str = "gateway tenant keys dropped";


const REPAIR_LINE: &str = "event values put in the shape of the table";


const GROUP_LONG: usize = 300;


/// Seven elements left out of a list, and one text after it.
const MARKED_WITHOUT_ROOM: usize = 8;


const PRODUCER_LINES: usize = 100;


fn event(extra: &Value) -> Result<Document, Box<dyn Error>> {
    let text = extra.to_string();
    let inner = text.strip_prefix('{').and_then(|rest| rest.strip_suffix('}')).ok_or("no object")?;
    dated(RECEIVED, &format!(",{inner}"), identity_at(received()?)?)
}


fn row_of(extra: &Value) -> Result<(Map<String, Value>, CutCounts), Box<dyn Error>> {
    let (row, counts) = rendered(event(extra)?)?;
    Ok((row, counts.cut))
}


/// The one row the production sink sends for this event, and what it logs.
fn sent(extra: &Value) -> Result<(Value, String), Box<dyn Error>> {
    let (rows, logs) = inserted_and_logged(&[event(extra)?])?;
    Ok((rows.into_iter().next().ok_or("no row")?, logs))
}


/// An event with this text in one column; the version is in every event already, so it takes the place of the usual one.
fn filled(name: &str, text: &str) -> Result<Document, Box<dyn Error>> {
    if name == VERSION_COLUMN {
        let document = event(&json!({ "message": "m" }))?;
        let payload = String::from_utf8(document.payload)?.replace(VERSION, text).into_bytes();
        Ok(Document { payload, ..document })
    } else {
        event(&json!({ name: text }))
    }
}


fn text_of<'a>(row: &'a Map<String, Value>, name: &str) -> &'a str {
    row.get(name).and_then(Value::as_str).unwrap_or("absent")
}


/// Every column with a bound, written by the sender, and its bound.
fn bounded_columns() -> Vec<(Column, usize)> {
    default_columns()
        .into_iter()
        .filter(written_by_sender)
        .filter_map(|column| value_bound(&column).map(|most| (column, most)))
        .collect()
}


/// The texts of the columns the row total covers, constants of the row left out.
fn bounded_texts(row: &Map<String, Value>) -> BTreeSet<&str> {
    bounded_columns()
        .iter()
        .filter_map(|(column, _)| row.get(&column.name))
        .flat_map(|value| value.as_array().map_or_else(|| vec![value], |list| list.iter().collect()))
        .filter_map(Value::as_str)
        .filter(|text| *text != ROW_MARK && !text.ends_with(" more]"))
        .collect()
}


/// Every text column without a bound of its own, in the order of the schema.
fn long_columns() -> Vec<Column> {
    default_columns()
        .into_iter()
        .filter(written_by_sender)
        .filter(|column| matches!(column.column_type, ColumnType::Text | ColumnType::ArrayText) && value_bound(column).is_none())
        .collect()
}


/// What the long columns of a row take in their room.
fn long_bytes(row: &Map<String, Value>) -> usize {
    long_columns()
        .iter()
        .filter_map(|column| row.get(&column.name).map(|value| (column, value)))
        .map(|(column, value)| match value {
            Value::Null => 0,
            Value::String(text) => text.len(),
            Value::Array(list) if is_array(column) => list.iter().map(|element| element.to_string().len() + ELEMENT_COST).sum(),
            plain => plain.to_string().len(),
        })
        .sum()
}


/// The row of an event over the cap of the admission, which is one megabyte for all its texts.
fn row_of_any_size(extra: Map<String, Value>) -> Result<(Map<String, Value>, CutCounts), Box<dyn Error>> {
    let document = event(&json!({ "message": "m" }))?;
    let mut payload: Map<String, Value> = serde_json::from_slice(&document.payload)?;
    payload.extend(extra);
    let (row, counts) = rendered(Document {
        payload: Value::Object(payload).to_string().into_bytes(),
        ..document
    })?;
    Ok((row, counts.cut))
}


fn digest_of(text: &str) -> String {
    Sha256::digest(text).iter().take(DIGEST_SHOWN).map(|byte| format!("{byte:02x}")).collect()
}


/// A text of one-byte characters as its share of the room shows it.
fn cut_whole(text: &str, share: usize) -> String {
    let kept = share - MARK_ROOM;
    let tail = kept / FOUR;
    let (head, rest) = text.split_at(kept - tail);
    let (_, end) = rest.split_at(rest.len() - tail);
    format!("{head} [cut {} bytes, sha256 {}] {end}", text.len() - kept, digest_of(text))
}


fn is_low(column: &Column) -> bool {
    matches!(column.column_type, ColumnType::LowCardinalityText | ColumnType::ArrayLowCardinalityText)
}


fn is_text(column: &Column) -> bool {
    is_low(column) || matches!(column.column_type, ColumnType::Text | ColumnType::ArrayText)
}


fn written_by_sender(column: &Column) -> bool {
    ![TENANT_COLUMN, TENANT_TIER_COLUMN, AGENT_ID_COLUMN].contains(&column.name.as_str())
}


/// A text of this length that no other label gives.
fn distinct(label: &str, length: usize) -> String {
    label.chars().chain("x".repeat(length).chars()).take(length).collect()
}


#[test]
fn a_text_of_the_bound_is_whole_and_one_byte_more_is_cut_and_says_so() -> TestResult {
    let whole = "a".repeat(VALUE_BOUND);
    let long = "a".repeat(VALUE_BOUND + 1);
    let cut = format!("{} [cut 65 bytes, sha256 02425c0f5b0dabf3]", "a".repeat(HEAD));
    ["event.dataset", "network.protocol"].into_iter().try_for_each(|name| -> TestResult {
        let (kept, quiet) = sent(&json!({ name: whole }))?;
        assert_eq!(kept.get(name), Some(&json!(whole)), "{name}");
        assert!(!quiet.contains(CUT_LINE), "{quiet}");
        let (changed, logs) = sent(&json!({ name: long }))?;
        assert_eq!(changed.get(name), Some(&json!(cut)), "{name}");
        assert_eq!(logs.matches(CUT_LINE).count(), 1, "{logs}");
        Ok(())
    })?;
    let (row, counts) = row_of(&json!({ "event.category": [whole, long] }))?;
    assert_eq!((row.get("event.category"), counts.values), (Some(&json!([whole, cut])), 1));
    Ok(())
}


#[test]
fn a_name_and_an_address_meet_bounds_of_their_own() -> TestResult {
    let cut_name = format!("{} [cut 65 bytes, sha256 e8d95cc2b4bc198c]", "a".repeat(NAME_HEAD));
    let cut_address = format!("{} [cut, sha256 635361c48bb9eab1]", "a".repeat(ADDRESS_HEAD));
    assert_eq!((cut_name.len() <= NAME_BOUND, cut_address.len()), (true, ADDRESS_BOUND));
    let names = NAME_COLUMNS.map(|name| (name, NAME_BOUND, cut_name.as_str()));
    let addresses = ADDRESS_COLUMNS.map(|name| (name, ADDRESS_BOUND, cut_address.as_str()));
    names.into_iter().chain(addresses).try_for_each(|(name, bound, cut)| -> TestResult {
        let whole = "a".repeat(bound);
        let (kept, quiet) = sent(&json!({ name: whole }))?;
        assert_eq!(kept.get(name), Some(&json!(whole)), "{name}");
        assert!(!quiet.contains(CUT_LINE), "{quiet}");
        let (changed, logs) = sent(&json!({ name: "a".repeat(bound + 1) }))?;
        assert_eq!(changed.get(name), Some(&json!(cut)), "{name}");
        assert!(logs.contains(&format!(r#"values_cut=1 columns=["{name}"]"#)), "{logs}");
        Ok(())
    })?;
    Ok(())
}


#[test]
fn the_longest_real_names_and_an_address_with_its_zone_are_whole() -> TestResult {
    let real = json!({
        "host.name": distinct("host", HOST_NAME_BYTES),
        "process.name": distinct("file", FILE_NAME_BYTES),
        "source.ip": "fe80:1234:5678:9abc:def0:1234:5678:9abc%enp0s31f6abcdef",
        "destination.ip": "::ffff:ffff:ffff:ffff:ffff:255.255.255.255%wlx001122334455",
    });
    let (row, counts) = row_of(&real)?;
    let held = real.as_object().ok_or("no object")?;
    assert!(held.iter().all(|(name, value)| row.get(name) == Some(value)), "{row:?}");
    assert_eq!(counts, CutCounts::default());
    Ok(())
}


#[test]
fn two_addresses_that_differ_after_the_bound_stay_two() -> TestResult {
    let start = "f".repeat(ADDRESS_BOUND);
    let (row, counts) = row_of(&json!({ "source.ip": format!("{start}1"), "destination.ip": format!("{start}2") }))?;
    let [source, destination] = ADDRESS_COLUMNS.map(|name| text_of(&row, name));
    assert_ne!(source, destination);
    assert_eq!((source.len(), destination.len(), counts.values), (ADDRESS_BOUND, ADDRESS_BOUND, TWO));
    Ok(())
}


/// Walks the schema: a `LowCardinality` column added to it is bounded without a change here, and no other column is.
#[test]
fn every_low_cardinality_column_and_the_seven_names_are_cut_and_nothing_else() -> TestResult {
    let bounded = bounded_columns();
    let named: BTreeSet<&str> = NAME_COLUMNS.into_iter().chain(ADDRESS_COLUMNS).collect();
    let expected: BTreeSet<String> = default_columns()
        .into_iter()
        .filter(|column| (is_low(column) && written_by_sender(column)) || named.contains(column.name.as_str()))
        .map(|column| column.name)
        .collect();
    let found: BTreeSet<String> = bounded.iter().map(|(column, _)| column.name.clone()).collect();
    assert_eq!(found, expected);
    assert!(named.len() == SEVEN && named.iter().all(|name| found.contains(*name)));
    let long = distinct("long", MIB_TEXT);
    bounded.iter().try_for_each(|(column, most)| -> TestResult {
        let (row, all_counts) = rendered(filled(&column.name, &long)?)?;
        let counts = all_counts.cut;
        let held = row.get(&column.name).ok_or("no value")?;
        let text = held.get(0).unwrap_or(held).as_str().ok_or("no text")?;
        assert!(
            text.len() <= *most && text.contains(" [cut") && text.contains(", sha256 "),
            "{} {text}",
            column.name
        );
        assert_eq!((counts.values, counts.columns.len()), (1, 1), "{}", column.name);
        assert!(counts.columns.contains(column.name.as_str()), "{}", column.name);
        Ok(())
    })?;
    let plain = distinct("plain", OTHER_TEXT);
    long_columns().iter().try_for_each(|column| {
        let given = if is_array(column) { json!([plain]) } else { json!(plain) };
        let (row, counts) = row_of(&json!({ &column.name: given }))?;
        assert_eq!((row.get(&column.name), counts), (Some(&given), CutCounts::default()), "{}", column.name);
        Ok(())
    })
}


/// Walks the schema: a text column added to it is in one of the two rooms without a change here.
#[test]
fn every_other_text_column_and_list_meets_the_room_of_the_long_texts() -> TestResult {
    let columns = long_columns();
    let arrays: Vec<&str> = columns
        .iter()
        .filter(|column| is_array(column))
        .map(|column| column.name.as_str())
        .collect();
    assert_eq!(arrays, ["host.ip", "process.args"]);
    assert!(TEXT_BOUND / columns.len() >= SHORT_TEXT, "{}", columns.len());
    let long = distinct("long", MIB_TEXT);
    columns.iter().try_for_each(|column| -> TestResult {
        let given = if is_array(column) {
            json!(["first", long])
        } else {
            json!(format!("{long}end"))
        };
        let (row, counts) = row_of(&json!({ &column.name: given }))?;
        let held = row.get(&column.name).ok_or("no value")?;
        let expected = if is_array(column) {
            json!(["first", format!(" [1 more, sha256 {}]", digest_of(&given.to_string()))])
        } else {
            json!(cut_whole(&format!("{long}end"), TEXT_BOUND))
        };
        assert_eq!(held, &expected, "{}", column.name);
        assert_eq!((counts.values, counts.columns), (1, BTreeSet::from([column.name.as_str()])));
        Ok(())
    })
}


#[test]
fn a_long_text_of_the_room_is_whole_and_one_byte_more_keeps_its_two_ends() -> TestResult {
    let whole = distinct("start", TEXT_BOUND);
    let long = format!("{whole}z");
    ["message", "process.command_line"].into_iter().try_for_each(|name| -> TestResult {
        let (kept, quiet) = sent(&json!({ name: whole }))?;
        assert_eq!(kept.get(name), Some(&json!(whole)), "{name}");
        assert!(!quiet.contains(CUT_LINE), "{quiet}");
        let (changed, logs) = sent(&json!({ name: long }))?;
        let text = changed.get(name).and_then(Value::as_str).ok_or("no text")?;
        let mark = format!(" [cut 65 bytes, sha256 {}] ", digest_of(&long));
        let (head, tail) = text.split_once(&mark).ok_or("no mark")?;
        assert_eq!((head.len(), tail.len()), (LONG_HEAD, LONG_TAIL), "{name}");
        assert!(long.starts_with(head) && long.ends_with(tail) && text.len() <= TEXT_BOUND, "{name}");
        assert!(logs.contains(&format!(r#"values_cut=1 columns=["{name}"]"#)), "{logs}");
        Ok(())
    })
}


/// A long path or a long command line never takes the place of the short facts beside it, and what these leave goes to the long ones.
#[test]
fn two_texts_of_a_megabyte_leave_every_other_column_whole_and_keep_their_ends() -> TestResult {
    let long = |label: &str| format!("{}{label}-end", distinct(label, MIB_TEXT));
    let giants = [("message", long("m")), ("process.command_line", long("c"))];
    let columns = long_columns();
    let others: Map<String, Value> = columns
        .iter()
        .filter(|column| giants.iter().all(|(name, _)| *name != column.name))
        .map(|column| {
            let list = is_array(column);
            let text = distinct(&column.name, if list { SHORT_ELEMENT } else { SHORT_TEXT });
            (column.name.clone(), if list { json!([text]) } else { json!(text) })
        })
        .collect();
    let given = giants.clone().map(|(name, text)| (name.to_owned(), json!(text)));
    let (row, counts) = row_of_any_size(others.clone().into_iter().chain(given).collect())?;
    assert!(others.iter().all(|(name, value)| row.get(name) == Some(value)), "{row:?}");
    assert_eq!(others.len() + TWO, columns.len());
    let left = TEXT_BOUND - others.len() * SHORT_TEXT;
    let [message, command] = giants;
    let first = cut_whole(&message.1, left / TWO);
    let second = cut_whole(&command.1, left - first.len());
    assert_eq!([text_of(&row, message.0), text_of(&row, command.0)], [first.as_str(), second.as_str()]);
    assert!([first, second]
        .iter()
        .all(|text| text.ends_with("-end") && text.len() > SHORT_TEXT + SHORT_TEXT));
    assert_eq!((counts.values, long_bytes(&row) <= TEXT_BOUND), (TWO, true));
    Ok(())
}


/// The room of the long texts is their own: the names and the dictionaries of a row take nothing from it, nor it from them.
#[test]
fn the_two_rooms_of_a_row_are_apart() -> TestResult {
    let texts = json!({
        "event.kind": distinct("1", VALUE_BOUND), "event.action": distinct("2", VALUE_BOUND), "event.outcome": distinct("3", VALUE_BOUND),
        "event.dataset": distinct("4", ROW_BOUND - VERSION_BYTES - VALUE_BOUND * THREE), "message": distinct("5", TEXT_BOUND),
    });
    let (row, counts) = row_of(&texts)?;
    assert!(texts
        .as_object()
        .ok_or("no object")?
        .iter()
        .all(|(name, value)| row.get(name) == Some(value)));
    assert_eq!(counts, CutCounts::default());
    Ok(())
}


#[test]
fn every_long_column_full_keeps_its_two_ends_and_the_row_its_total() -> TestResult {
    let face = "\u{1F600}";
    let columns = long_columns();
    let given: Map<String, Value> = columns
        .iter()
        .map(|column| {
            let text = format!("{}{}", column.name, face.repeat(OTHER_TEXT));
            (column.name.clone(), if is_array(column) { json!([text]) } else { json!(text) })
        })
        .collect();
    let (row, counts) = row_of_any_size(given)?;
    assert_eq!((counts.values, counts.columns.len()), (columns.len(), columns.len()));
    assert!(long_bytes(&row) <= TEXT_BOUND, "{}", long_bytes(&row));
    columns.iter().filter(|column| !is_array(column)).try_for_each(|column| {
        let text = text_of(&row, &column.name);
        let (head, tail) = text.split_once(" [cut ").ok_or("no mark")?;
        assert!(head.starts_with(&column.name) && head.ends_with(face) && tail.ends_with(face), "{text}");
        assert!(!text.contains(ROW_MARK) && text.contains(" bytes, sha256 "), "{text}");
        Ok(())
    })
}


#[test]
fn a_character_across_a_cut_of_a_long_text_is_left_out_whole() -> TestResult {
    let (before, after) = ("b".repeat(LONG_HEAD - 1), "e".repeat(LONG_TAIL - 1));
    let middle = "\u{1F600}".repeat(FACES);
    let text = format!("{before}{middle}{after}");
    let (row, _) = row_of(&json!({ "message": text }))?;
    let expected = format!("{before} [cut {} bytes, sha256 {}] {after}", middle.len(), digest_of(&text));
    assert_eq!(text_of(&row, "message"), expected);
    Ok(())
}


#[test]
fn two_long_values_that_differ_in_the_middle_only_stay_two() -> TestResult {
    let half = "h".repeat(TEXT_BOUND);
    let cut_of = |middle: &str| -> Result<[Value; TWO], Box<dyn Error>> {
        let text = format!("{half}{middle}{half}");
        let (alone, _) = row_of(&json!({ "message": text }))?;
        let (listed, _) = row_of(&json!({ "process.args": ["sh", text, "last"] }))?;
        let held = [("message", alone), ("process.args", listed)].map(|(name, row)| row.get(name).cloned().unwrap_or(Value::Null));
        Ok(held)
    };
    let ([one, first], [two, second], again) = (cut_of("1")?, cut_of("2")?, cut_of("1")?);
    assert!(one != two && first != second, "{first} {second}");
    assert_eq!([one, first], again);
    Ok(())
}


/// An element costs its JSON text and a constant, so a list of nothing is bounded too.
#[test]
fn a_list_of_empty_texts_or_numbers_is_bounded_as_one_of_long_texts_is() -> TestResult {
    let element = "e".repeat(ELEMENT_TEXT);
    let cases = [
        (json!(""), LONG_LIST, EMPTIES_IN_ROOM),
        (json!(""), EMPTIES_WHOLE + 1, EMPTIES_IN_ROOM),
        (json!(ANY), LONG_LIST, DIGITS_IN_ROOM),
        (json!(ANY), DIGITS_WHOLE + 1, DIGITS_IN_ROOM),
        (json!(element), ELEMENTS_WHOLE + 1, ELEMENTS_IN_ROOM),
    ];
    cases.into_iter().try_for_each(|(value, count, most)| -> TestResult {
        ["host.ip", "process.args"].into_iter().try_for_each(|name| -> TestResult {
            let given = Value::from(vec![value.clone(); count]);
            let (row, counts) = row_of(&json!({ name: given }))?;
            let mark = json!(format!(" [{} more, sha256 {}]", count - most, digest_of(&given.to_string())));
            let expected: Vec<Value> = vec![value.clone(); most].into_iter().chain([mark]).collect();
            assert_eq!(row.get(name), Some(&Value::Array(expected)), "{name}");
            assert_eq!((counts.values, long_bytes(&row) <= TEXT_BOUND), (count - most, true));
            Ok(())
        })
    })?;
    [(json!(""), EMPTIES_WHOLE), (json!(ANY), DIGITS_WHOLE), (json!(element), ELEMENTS_WHOLE)]
        .into_iter()
        .try_for_each(|(value, count)| {
            let given = json!({ "process.args": vec![value; count] });
            let (row, counts) = row_of(&given)?;
            assert_eq!((row.get("process.args"), counts), (given.get("process.args"), CutCounts::default()));
            Ok(())
        })
}


/// ClickHouse keeps a list in a text column as its JSON text: it is cut as one, and a short value of another kind is not touched.
#[test]
fn a_nested_or_plain_value_in_a_long_text_column_is_bounded_as_its_json_text() -> TestResult {
    let nested = json!([{ "a": distinct("n", MIB_TEXT) }, "tail"]);
    let forged = " [cut 5 bytes, sha256 0123456789abcdef] ";
    let plain = json!({ "file.path": ANY, "user.id": false, "url.path": null, "url.original": ["a", { "b": 1 }], "host.id": forged, "process.args": [" [9 more]"] });
    let mut given = plain.as_object().cloned().ok_or("no object")?;
    given.insert("message".to_owned(), nested.clone());
    let (row, counts) = row_of(&Value::Object(given))?;
    assert!(
        plain
            .as_object()
            .ok_or("no object")?
            .iter()
            .all(|(name, value)| row.get(name) == Some(value)),
        "{row:?}"
    );
    let text = text_of(&row, "message");
    assert!(
        text.starts_with(r#"[{"a":"n"#) && text.ends_with(r#""},"tail"]"#) && text.contains(&digest_of(&nested.to_string())),
        "{text}"
    );
    assert_eq!((counts.values, long_bytes(&row) <= TEXT_BOUND), (1, true));
    Ok(())
}


#[test]
fn the_warning_names_the_long_columns_and_never_their_text() -> TestResult {
    let long = distinct("marker-7f3a", TEXT_BOUND + 1);
    let given = json!({ "message": long, "file.path": long, "process.args": ["a", long, "b"], "user.id": "1000" });
    let (_, logs) = sent(&given)?;
    let line = logs.lines().find(|line| line.contains(CUT_LINE)).ok_or("no line")?;
    let expected = r#"values_cut=4 columns=["file.path", "message", "process.args"] other_columns=0 agents=[Some("pc01")] other_agents=0"#;
    assert!(line.contains("WARN") && line.ends_with(expected), "{line}");
    assert!(!logs.contains("marker") && !logs.contains("sha256"), "{logs}");
    Ok(())
}


#[test]
fn a_character_across_the_bound_is_left_out_whole() -> TestResult {
    let text = format!("{}{}", "b".repeat(HEAD - TWO), "\u{1F600}".repeat(FACES));
    let (row, _) = row_of(&json!({ "event.action": text }))?;
    let expected = format!("{} [cut 80 bytes, sha256 73fdf26c3c2059e5]", "b".repeat(HEAD - TWO));
    assert_eq!(text_of(&row, "event.action"), expected);
    Ok(())
}


#[test]
fn two_long_texts_with_one_beginning_stay_two_and_the_same_stays_one() -> TestResult {
    let start = "c".repeat(VALUE_BOUND + VALUE_BOUND);
    let cut_of = |end: &str| -> Result<String, Box<dyn Error>> {
        let (row, _) = row_of(&json!({ "host.name": format!("{start}{end}") }))?;
        Ok(text_of(&row, "host.name").to_owned())
    };
    let (one, two, again) = (cut_of("1")?, cut_of("2")?, cut_of("1")?);
    assert_ne!(one, two);
    assert_eq!(one, again);
    assert!([one, two]
        .iter()
        .all(|text| text.len() <= NAME_BOUND && text.contains(" [cut 833 bytes, sha256 ")));
    Ok(())
}


#[test]
fn a_text_that_carries_a_mark_of_its_own_is_not_touched() -> TestResult {
    let forged = json!({
        "event.dataset": "x [cut 5 bytes, sha256 0123456789abcdef]",
        "event.action": ROW_MARK,
        "event.category": ["a", " [7 more]"],
        "event.type": ["b", "c"],
    });
    let (row, counts) = row_of(&forged)?;
    let held = forged.as_object().ok_or("no object")?;
    assert!(held.iter().all(|(name, value)| row.get(name) == Some(value)), "{row:?}");
    assert_eq!(counts, CutCounts::default());
    Ok(())
}


/// ClickHouse keeps a list in a text column as its JSON text, so a megabyte inside one has to meet the same bound.
#[test]
fn a_list_or_an_object_is_bounded_as_its_json_text() -> TestResult {
    let long = distinct("nested", MIB_TEXT);
    ["event.dataset", "host.name", "event.category"]
        .into_iter()
        .try_for_each(|name| -> TestResult {
            let shapes = [json!([[long]]), json!([{ "a": long }]), json!([[[long], 1]]), json!([long])];
            shapes.iter().try_for_each(|shape| {
                let (row, counts) = row_of(&json!({ name: shape }))?;
                let held = row.get(name).ok_or("no value")?;
                let text = held.get(0).unwrap_or(held).as_str().ok_or("not a text")?;
                assert!(text.len() <= VALUE_BOUND && text.contains(" bytes, sha256 "), "{name} {text}");
                assert_eq!(counts.values, 1, "{name}");
                Ok(())
            })
        })?;
    let (short, counts) = row_of(&json!({ "event.dataset": ["a", { "b": 1 }], "host.name": [true], "event.type": [["c"], { "d": null }] }))?;
    let held = ["event.dataset", "host.name", "event.type"].map(|name| short.get(name).cloned());
    let expected = [json!(r#"["a",{"b":1}]"#), json!("[true]"), json!([r#"["c"]"#, r#"{"d":null}"#])];
    assert_eq!((held, counts), (expected.map(Some), CutCounts::default()));
    Ok(())
}


#[test]
fn numbers_booleans_and_null_stay_even_with_no_room_left() -> TestResult {
    let full = "f".repeat(VALUE_BOUND);
    let (row, counts) = row_of(&json!({
        "event.kind": full, "event.category": [full, full, full, ANY, null, true, "", "late", "later"], "event.action": ANY, "event.outcome": false,
        "event.dataset": null, "event.module": "", "host.name": ANY, "host.os.type": "linux",
    }))?;
    assert_eq!(row.get("event.category"), Some(&json!([full, full, " [7 more]"])));
    let held = [
        "event.action",
        "event.outcome",
        "event.dataset",
        "event.module",
        "host.name",
        "host.os.type",
    ]
    .map(|name| row.get(name).cloned());
    let expected = [json!(ANY), json!(false), json!(null), json!(""), json!(ANY), json!(ROW_MARK)];
    assert_eq!(held, expected.map(Some));
    assert_eq!(counts.values, MARKED_WITHOUT_ROOM);
    let (spent, _) =
        row_of(&json!({ "event.kind": full, "event.category": [full, full, full], "event.type": [ANY, null, true, "", "late", "later"] }))?;
    assert_eq!(spent.get("event.type"), Some(&json!([ANY, null, true, "", " [2 more]"])));
    let (lone, _) = row_of(&json!({ "event.kind": full, "event.category": [full, full, full], "event.type": "late" }))?;
    assert_eq!(lone.get("event.type").and_then(|list| list.get(0)), Some(&json!(" [1 more]")));
    Ok(())
}


#[test]
fn a_row_keeps_the_total_and_one_byte_more_is_marked() -> TestResult {
    let texts = |last: usize| {
        json!({
            "event.kind": distinct("1", VALUE_BOUND),
            "event.action": distinct("2", VALUE_BOUND),
            "event.outcome": distinct("3", VALUE_BOUND),
            "event.dataset": distinct("4", last),
        })
    };
    let last = ROW_BOUND - VERSION_BYTES - VALUE_BOUND * THREE;
    let (full, quiet) = sent(&texts(last))?;
    assert_eq!(full.get("event.dataset"), Some(&json!(distinct("4", last))));
    assert!(!quiet.contains(CUT_LINE), "{quiet}");
    let (over, logs) = sent(&texts(last + 1))?;
    assert_eq!(over.get("event.dataset"), Some(&json!(ROW_MARK)));
    assert_eq!(over.get("event.outcome"), Some(&json!(distinct("3", VALUE_BOUND))));
    assert!(logs.contains(r#"values_cut=1 columns=["event.dataset"]"#), "{logs}");
    Ok(())
}


/// The order is the schema's, not the sender's: the first text that does not fit closes the row, however short the next ones are.
#[test]
fn after_the_first_text_without_room_every_other_one_is_marked() -> TestResult {
    let (row, counts) = row_of(&json!({
        "network.protocol": "tcp", "event.module": "m", "event.outcome": distinct("3", VALUE_BOUND), "event.kind": distinct("1", VALUE_BOUND),
        "event.dataset": distinct("4", VALUE_BOUND), "event.action": distinct("2", VALUE_BOUND), "host.name": "pc01", "source.ip": "::1", "message": "m",
    }))?;
    let marked = ["event.dataset", "event.module", "host.name", "network.protocol", "source.ip"];
    assert!(marked.iter().all(|name| text_of(&row, name) == ROW_MARK), "{row:?}");
    assert_eq!(counts.columns, BTreeSet::from(marked));
    assert_eq!(counts.values, marked.len());
    assert_eq!(text_of(&row, "message"), "m");
    Ok(())
}


/// A name and an address take room as any other bounded text does, and seven of them at their bounds leave some for the rest.
#[test]
fn the_names_and_the_addresses_count_in_the_total() -> TestResult {
    let names: Map<String, Value> = bounded_columns()
        .iter()
        .filter(|(column, _)| !is_low(column))
        .map(|(column, most)| (column.name.clone(), json!(distinct(&column.name, *most))))
        .collect();
    let spent = VERSION_BYTES + NAME_BOUND * FIVE + ADDRESS_BOUND * TWO;
    let left = ROW_BOUND - spent;
    let with = |last: usize| -> Value {
        let texts = [
            ("event.action", distinct("a", VALUE_BOUND)),
            ("network.protocol", distinct("p", last - VALUE_BOUND)),
        ];
        let extra = texts.map(|(name, text)| (name.to_owned(), json!(text)));
        Value::Object(names.clone().into_iter().chain(extra).collect())
    };
    let (full, counts) = row_of(&with(left))?;
    assert_eq!((names.len(), counts), (SEVEN, CutCounts::default()));
    assert!(names.iter().all(|(name, value)| full.get(name) == Some(value)), "{full:?}");
    let (over, more) = row_of(&with(left + 1))?;
    assert_eq!((text_of(&over, "network.protocol"), more.values), (ROW_MARK, 1));
    Ok(())
}


#[test]
fn a_row_with_every_column_full_keeps_the_total_of_distinct_text() -> TestResult {
    let full: Map<String, Value> = bounded_columns()
        .iter()
        .map(|(column, _)| {
            let text = json!(distinct(&column.name, VALUE_BOUND));
            (column.name.clone(), if is_array(column) { json!([text]) } else { text })
        })
        .collect();
    let (row, _) = row_of(&Value::Object(full))?;
    let texts = bounded_texts(&row);
    let bytes: usize = texts.iter().map(|text| text.len()).sum();
    assert_eq!((texts.len(), bytes), (FOUR, VERSION_BYTES + VALUE_BOUND * THREE));
    Ok(())
}


#[test]
fn a_list_keeps_the_bound_of_elements_and_says_how_many_are_left_out() -> TestResult {
    let ones = |count: usize| json!(vec!["1"; count]);
    let (whole, quiet) = sent(&json!({ "event.category": ones(LIST_BOUND) }))?;
    assert_eq!(whole.get("event.category"), Some(&ones(LIST_BOUND)));
    assert!(!quiet.contains(CUT_LINE), "{quiet}");
    [(LIST_BOUND + 1, " [2 more]", TWO), (LONG_LIST, " [99745 more]", LONG_LIST_REST)]
        .into_iter()
        .try_for_each(|(count, mark, omitted)| {
            let (row, counts) = row_of(&json!({ "event.category": ones(count) }))?;
            let kept: Vec<&str> = vec!["1"; LIST_BOUND - 1].into_iter().chain([mark]).collect();
            assert_eq!((row.get("event.category"), counts.values), (Some(&json!(kept)), omitted));
            Ok(())
        })
}


#[test]
fn the_total_can_be_spent_inside_a_list() -> TestResult {
    let element = |label: &str| distinct(label, VALUE_BOUND);
    let list = [element("1"), element("2"), element("3"), element("4"), "short".to_owned()];
    let (row, counts) = row_of(&json!({ "event.category": list, "event.type": ["start"], "event.action": "late" }))?;
    assert_eq!(
        row.get("event.category"),
        Some(&json!([element("1"), element("2"), element("3"), " [2 more]"]))
    );
    assert_eq!(row.get("event.type"), Some(&json!([" [1 more]", "", "", ""])));
    assert_eq!((text_of(&row, "event.action"), counts.values), (ROW_MARK, FOUR));
    Ok(())
}


#[test]
fn the_lists_of_a_group_keep_one_length_after_a_cut() -> TestResult {
    let (row, _) = row_of(&json!({ "event.category": vec!["c"; GROUP_LONG], "event.type": ["a", "b"] }))?;
    let lists = ["event.category", "event.type"].map(|name| row.get(name).and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]));
    assert_eq!(lists.map(<[Value]>::len), [LIST_BOUND, LIST_BOUND]);
    assert_eq!(lists.map(|list| list.last().cloned()), [Some(json!(" [45 more]")), Some(json!(""))]);
    let start = lists.map(|list| list.get(1).cloned());
    assert_eq!(start, [Some(json!("c")), Some(json!("b"))]);
    Ok(())
}


#[test]
fn one_warning_says_how_many_values_were_cut_in_which_columns_and_whose() -> TestResult {
    let long = distinct("marker-7f3a", VALUE_BOUND + 1);
    let from = |agent: Option<&str>, extra: Value| -> Result<Document, Box<dyn Error>> {
        event(&extra).map(|document| Document {
            agent_id: agent.map(str::to_owned),
            ..document
        })
    };
    let documents = [
        from(Some("quiet"), json!({ "event.action": "login" }))?,
        from(Some("evil"), json!({ "event.action": long, "host.name": long }))?,
        from(None, json!({ "event.action": long }))?,
        from(Some("evil"), json!({ "event.category": [long, "a"], "event.type": ["b", "c"] }))?,
    ];
    let (rows, logs) = inserted_and_logged(&documents)?;
    assert_eq!(rows.len(), documents.len());
    let lines: Vec<&str> = logs.lines().filter(|line| line.contains(CUT_LINE)).collect();
    let expected =
        r#"values_cut=4 columns=["event.action", "event.category", "host.name"] other_columns=0 agents=[None, Some("evil")] other_agents=0"#;
    assert_eq!(lines.len(), 1, "{logs}");
    assert!(lines.iter().all(|line| line.contains("WARN") && line.ends_with(expected)), "{logs}");
    assert!(!logs.contains("marker") && !logs.contains("sha256") && !logs.contains("quiet"), "{logs}");
    assert!([CLAIM_LINE, OWN_KEY_LINE, REPAIR_LINE].iter().all(|line| !logs.contains(line)), "{logs}");
    Ok(())
}


#[test]
fn the_warning_names_a_bounded_number_of_columns_and_agents() -> TestResult {
    let long = distinct("x", VALUE_BOUND + 1);
    let extra: Map<String, Value> = default_columns()
        .iter()
        .filter(|column| is_low(column) && !is_array(column) && written_by_sender(column))
        .take(MAX_NAMED_COLUMNS + TWO)
        .map(|column| (column.name.clone(), json!(long)))
        .collect();
    let documents = (0..=MAX_NAMED_AGENTS)
        .map(|index| {
            event(&Value::Object(extra.clone())).map(|document| Document {
                agent_id: Some(format!("agent{index:02}")),
                ..document
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let (_, counts) = render_rows(SUBJECT, &documents)?;
    assert_eq!(
        (counts.cut.columns.len(), counts.cut.agents.len()),
        (MAX_NAMED_COLUMNS + 1, MAX_NAMED_AGENTS + 1)
    );
    let (_, logs) = inserted_and_logged(&documents)?;
    let line = logs.lines().find(|line| line.contains(CUT_LINE)).ok_or("no line")?;
    assert!(line.contains("other_columns=1 ") && line.ends_with("other_agents=1"), "{line}");
    assert_eq!(line.matches("Some(\"agent").count(), MAX_NAMED_AGENTS, "{line}");
    assert_eq!(line.matches('"').count(), (MAX_NAMED_AGENTS + MAX_NAMED_COLUMNS) * TWO, "{line}");
    Ok(())
}


/// The token holds sequences and times, never row text: a batch sent uncut and sent again cut is one batch.
#[test]
fn a_cut_batch_keeps_its_token_and_its_bytes() -> TestResult {
    let batch = || event(&json!({ "event.dataset": distinct("d", VALUE_BOUND + 1) })).map(|document| [document]);
    let (first, second) = (batch()?, batch()?);
    let pinned = "cb9524ef740cd546e60c47aca7e6e5da40904537e0b80adddd2c33e9db653682";
    assert_eq!(insert_token(SUBJECT, &first).as_deref(), Some(pinned));
    assert_eq!(render_rows(SUBJECT, &first)?, render_rows(SUBJECT, &second)?);
    let (request, _) = requested_and_logged(&first)?;
    assert!(request.contains(&format!("insert_deduplication_token={pinned}")), "{request}");
    Ok(())
}


/// `dated` runs the admission, which live detection shares: it takes the long event, and the bytes the rules read are whole.
#[test]
fn the_admission_takes_a_long_name_and_leaves_its_end_to_the_rules() -> TestResult {
    let name = format!("{}-evil.exe", "n".repeat(MIB_TEXT / TWO));
    let document = event(&json!({ "process.name": name, "event.dataset": [name] }))?;
    let seen = flatten_event(&document.payload)?;
    assert_eq!(seen.get("process.name"), Some(&json!(name)));
    let (row, _) = rendered(document)?;
    assert!(!text_of(&row, "process.name").contains("evil"));
    Ok(())
}


/// The recorded events of our own producers: none loses a byte.
#[test]
fn an_honest_event_of_each_producer_comes_out_as_it_was() -> TestResult {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let snapshots = fs::read_dir(crates.join("ecs-normalise/tests/snapshots"))?
        .map(|entry| entry.map(|found| found.path()))
        .collect::<Result<Vec<_>, _>>()?;
    let agents = [
        "detection/tests/fixtures/agent-health.jsonl",
        "detection/tests/fixtures/file-watch.jsonl",
        "agent-linux/tests/fixtures/sensor/lines-without-a-plan.jsonl",
        "agent-linux/tests/fixtures/fim/mixed-lines-without-plan.jsonl",
    ]
    .map(|name| crates.join(name));
    let texts = snapshots
        .into_iter()
        .chain(agents)
        .map(fs::read_to_string)
        .collect::<Result<Vec<_>, _>>()?;
    let lines: Vec<&str> = texts
        .iter()
        .flat_map(|text| text.lines())
        .filter(|line| !line.trim().is_empty())
        .collect();
    assert!(lines.len() >= PRODUCER_LINES, "{}", lines.len());
    lines.into_iter().try_for_each(|line| {
        let flat = flatten_event(line.as_bytes())?;
        let document = Document {
            payload: line.as_bytes().to_vec(),
            timestamp: received()?,
            identity: identity_at(received()?)?,
            agent_id: Some("pc01".to_owned()),
        };
        let (row, counts): (_, ClaimCounts) = rendered(document)?;
        assert_eq!(counts.cut, CutCounts::default(), "{line}");
        let same = default_columns()
            .iter()
            .filter(|column| is_text(column) && written_by_sender(column))
            .all(|column| flat.get(&column.name) == row.get(&column.name));
        assert!(same, "{line}");
        Ok(())
    })
}
