use crate::cut::cut_row;
use crate::dates::write_dates;
use crate::model::{CutCounts, Document, RepairCounts};
use crate::range::COLUMNS;
use serde_json::{Map, Value};
use siem_schema::column::{Column, ColumnType};
use siem_schema::schema::TIMESTAMP_COLUMN;
use std::collections::BTreeMap;
use std::sync::LazyLock;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use tracing::info;


const NANOS_PER_MILLI: i128 = 1_000_000;


const MILLIS_PER_SECOND: f64 = 1_000.0;


/// The array columns of the events table, by the groups ClickHouse holds to one length.
static ARRAY_GROUPS: LazyLock<Vec<Vec<String>>> = LazyLock::new(|| array_groups(&COLUMNS));


pub fn is_array(column: &Column) -> bool {
    matches!(column.column_type, ColumnType::ArrayText | ColumnType::ArrayLowCardinalityText)
}


/// The array columns by the text up to their first dot: ClickHouse reads each group as one Nested column, whose lists have one length.
pub fn array_groups(columns: &[Column]) -> Vec<Vec<String>> {
    columns
        .iter()
        .filter(|column| is_array(column))
        .fold(BTreeMap::<String, Vec<String>>::new(), |mut groups, column| {
            let stem = column
                .name
                .split_once('.')
                .map_or_else(|| column.name.clone(), |(head, _)| format!("{head}."));
            groups.entry(stem).or_default().push(column.name.clone());
            groups
        })
        .into_values()
        .collect()
}


/// A lone value in an array column becomes a list of one, a `null` leaves; true when a value was wrapped.
pub fn wrap_lone(row: &mut Map<String, Value>, name: &str) -> bool {
    match row.remove(name) {
        None | Some(Value::Null) => false,
        Some(Value::Array(list)) => {
            row.insert(name.to_owned(), Value::Array(list));
            false
        }
        Some(lone) => {
            row.insert(name.to_owned(), Value::Array(vec![lone]));
            true
        }
    }
}


pub fn list_length(row: &Map<String, Value>, name: &str) -> usize {
    row.get(name).and_then(Value::as_array).map_or(0, Vec::len)
}


/// Fills one list with empty texts up to this length, an absent one from nothing; true when it was shorter.
pub fn fill_list(row: &mut Map<String, Value>, name: &str, length: usize) -> bool {
    let short = list_length(row, name) < length;
    if short {
        let mut list = match row.remove(name) {
            Some(Value::Array(held)) => held,
            _ => Vec::new(),
        };
        list.resize(length, Value::String(String::new()));
        row.insert(name.to_owned(), Value::Array(list));
    }
    short
}


/// Gives the lists of one group the length of its longest; true when one was filled.
pub fn pad_group(row: &mut Map<String, Value>, group: &[String]) -> bool {
    let longest = group.iter().map(|name| list_length(row, name)).max().unwrap_or(0);
    let filled = group.iter().filter(|name| fill_list(row, name, longest)).count();
    filled > 0
}


/// Nanoseconds since 1970 as ClickHouse reads a time exactly: seconds as a JSON number, to the millisecond at or before it.
pub fn seconds_value(nanos: i128) -> Value {
    let millis = nanos.div_euclid(NANOS_PER_MILLI);
    Value::from(millis as f64 / MILLIS_PER_SECOND)
}


/// The instant an RFC 3339 text names, in nanoseconds since 1970; none for any other value.
pub fn read_time(value: &Value) -> Option<i128> {
    value
        .as_str()
        .and_then(|text| OffsetDateTime::parse(text, &Rfc3339).ok())
        .map(OffsetDateTime::unix_timestamp_nanos)
}


/// A time column of the payload keeps an RFC 3339 text, as seconds; anything else leaves the row, true unless it was `null` or absent.
pub fn repair_time(row: &mut Map<String, Value>, name: &str) -> bool {
    let held = row.remove(name).unwrap_or(Value::Null);
    let parsed = read_time(&held);
    if let Some(nanos) = parsed {
        row.insert(name.to_owned(), seconds_value(nanos));
    }
    parsed.is_none() && !held.is_null()
}


/// Puts a stripped row in the shape and the bounds of the events table; its dates come from the document the admission judged, so no other writing of them is read again.
pub fn repair_row(row: &mut Map<String, Value>, document: &Document) -> (RepairCounts, CutCounts) {
    let listed = ARRAY_GROUPS.iter().flatten().filter(|name| wrap_lone(row, name)).count();
    let cut = cut_row(row);
    let padded = ARRAY_GROUPS.iter().filter(|group| pad_group(row, group)).count();
    let times_removed = COLUMNS
        .iter()
        .filter(|column| column.column_type == ColumnType::Timestamp && column.name != TIMESTAMP_COLUMN)
        .filter(|column| repair_time(row, &column.name))
        .count();
    write_dates(row, document);
    let repaired = RepairCounts {
        listed,
        padded: usize::from(padded > 0),
        times_removed,
    };
    (repaired, cut)
}


/// Sums two counts.
pub fn add_repairs(left: RepairCounts, right: RepairCounts) -> RepairCounts {
    RepairCounts {
        listed: left.listed + right.listed,
        padded: left.padded + right.padded,
        times_removed: left.times_removed + right.times_removed,
    }
}


/// One line per insert when a value was put in the shape of the table; counts only, and no warning: nothing is lost.
pub fn log_repairs(counts: RepairCounts) {
    let RepairCounts {
        listed,
        padded,
        times_removed,
    } = counts;
    if counts != RepairCounts::default() {
        info!(listed, padded, times_removed, "event values put in the shape of the table");
    }
}
