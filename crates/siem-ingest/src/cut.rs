use crate::dates::MAX_NAMED_AGENTS;
use crate::model::CutCounts;
use crate::range::COLUMNS;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use siem_schema::column::{Column, ColumnType};
use tracing::warn;


/// The most bytes a `LowCardinality` value or list element keeps in the store, its mark included.
pub const MAX_VALUE_BYTES: usize = 512;


/// The most bytes a name keeps, its mark included: a file name of Linux is 255 at most, a host name 253.
pub const MAX_NAME_BYTES: usize = 256;


/// The most bytes an address keeps, its mark included: an IPv6 address with its zone is 61 at most.
pub const MAX_ADDRESS_BYTES: usize = 64;


/// Bytes of a cut value kept for its mark.
pub const MARK_ROOM_BYTES: usize = 64;


/// Bytes of the mark of a cut address, which has no room for a count.
pub const ADDRESS_MARK_BYTES: usize = 31;


/// The most bytes the bounded texts of one row hold together, the constant marks left out.
pub const MAX_ROW_BYTES: usize = 2048;


/// The most elements a bounded list keeps, its last mark included.
pub const MAX_LIST_ELEMENTS: usize = 256;


/// In place of a text the row has no room left for; a constant, so it never fills a dictionary.
pub const ROW_MARK: &str = " [cut: row]";


/// Columns named in one line about cut values; the others are counted.
pub const MAX_NAMED_COLUMNS: usize = 16;


const DIGEST_BYTES: usize = 8;


/// The most bytes the other texts of one row hold together, apart from `MAX_ROW_BYTES`: a granule of 8 192 such rows is 120 MiB.
pub const MAX_TEXT_ROW_BYTES: usize = 15_360;


/// What an element of a list costs beside its JSON text, so the room holds 903 elements at most.
pub const ELEMENT_BYTES: usize = 16;


/// One part in this many of a cut text is its end.
const TAIL_PART: usize = 4;


/// The names the event list shows or the agent list reads: ordinary texts, bounded all the same.
pub const NAME_COLUMNS: [&str; 5] = ["host.name", "user.name", "process.name", "package.version", "package.name"];


/// The addresses the event list shows.
pub const ADDRESS_COLUMNS: [&str; 2] = ["source.ip", "destination.ip"];


/// The most bytes a value of this column keeps: every `LowCardinality` one of the schema, the names and the addresses; `None` for any other.
pub fn value_bound(column: &Column) -> Option<usize> {
    let name = column.name.as_str();
    match column.column_type {
        ColumnType::LowCardinalityText | ColumnType::ArrayLowCardinalityText => Some(MAX_VALUE_BYTES),
        _ if NAME_COLUMNS.contains(&name) => Some(MAX_NAME_BYTES),
        _ if ADDRESS_COLUMNS.contains(&name) => Some(MAX_ADDRESS_BYTES),
        _ => None,
    }
}


/// Every other text column, alone or in a list, shares the room of the long texts: found by its type, so a new column is bounded too.
pub fn is_long_text(column: &Column) -> bool {
    matches!(column.column_type, ColumnType::Text | ColumnType::ArrayText) && value_bound(column).is_none()
}


/// The first bytes of the digest of a text, enough to tell two cut texts apart.
pub fn short_digest(text: &str) -> String {
    Sha256::digest(text).iter().take(DIGEST_BYTES).map(|byte| format!("{byte:02x}")).collect()
}


/// A text over its bound keeps its first bytes, then says how many were left out (an address does not) and the digest of the whole; true when cut.
pub fn bound_text(text: String, most: usize) -> (Value, bool) {
    let long = text.len() > most;
    let bounded = if long {
        let address = most == MAX_ADDRESS_BYTES;
        let mark_room = if address { ADDRESS_MARK_BYTES } else { MARK_ROOM_BYTES };
        let (head, rest) = text.split_at(text.floor_char_boundary(most - mark_room));
        let left_out = if address { String::new() } else { format!(" {} bytes", rest.len()) };
        format!("{head} [cut{left_out}, sha256 {}]", short_digest(&text))
    } else {
        text
    };
    (Value::String(bounded), long)
}


/// A list or an object is taken as its JSON text, what ClickHouse stores of it; a number, a boolean and `null` stay.
pub fn bound_value(value: Value, most: usize) -> (Value, bool) {
    match value {
        Value::String(text) => bound_text(text, most),
        nested @ (Value::Array(_) | Value::Object(_)) => bound_text(nested.to_string(), most),
        plain => (plain, false),
    }
}


/// Takes the text from the room left in the row; the first that does not fit closes the room to every non-empty one after it.
pub fn take_room(value: &Value, room: &mut usize) -> bool {
    let size = value.as_str().map_or(0, str::len);
    let fits = size <= *room;
    *room = if fits { *room - size } else { 0 };
    fits
}


/// One value, and how many values were cut.
pub fn cut_one(value: Value, most: usize, room: &mut usize) -> (Value, usize) {
    let (bounded, long) = bound_value(value, most);
    if take_room(&bounded, room) {
        (bounded, usize::from(long))
    } else {
        (Value::from(ROW_MARK), 1)
    }
}


/// The first elements of a list, up to the bound or the room of the row, then how many were left out; and how many values were cut.
pub fn cut_list(list: Vec<Value>, longest: usize, room: &mut usize) -> (Value, usize) {
    let total = list.len();
    let most = if total > MAX_LIST_ELEMENTS { MAX_LIST_ELEMENTS - 1 } else { total };
    let kept: Vec<(Value, bool)> = list
        .into_iter()
        .take(most)
        .map(|value| bound_value(value, longest))
        .take_while(|(value, _)| take_room(value, room))
        .collect();
    let long = kept.iter().filter(|(_, cut)| *cut).count();
    let omitted = total - kept.len();
    let more = (omitted > 0).then(|| Value::from(format!(" [{omitted} more]")));
    (kept.into_iter().map(|(value, _)| value).chain(more).collect(), long + omitted)
}


/// The value of one bounded column, and how many values were cut in it.
pub fn cut_column(column_type: ColumnType, held: Value, most: usize, room: &mut usize) -> (Value, usize) {
    match (column_type, held) {
        (ColumnType::ArrayLowCardinalityText, Value::Array(list)) => cut_list(list, most, room),
        (_, value) => cut_one(value, most, room),
    }
}


pub fn element_cost(element: &Value) -> usize {
    element.to_string().len() + ELEMENT_BYTES
}


/// The bytes a value takes in the room of the long texts: a list or an object in a text column is its JSON text there.
pub fn text_cost(column_type: ColumnType, value: &Value) -> usize {
    match (column_type, value) {
        (_, Value::Null) => 0,
        (_, Value::String(text)) => text.len(),
        (ColumnType::ArrayText, Value::Array(list)) => list.iter().map(element_cost).sum(),
        (_, other) => other.to_string().len(),
    }
}


/// The first three quarters and the last quarter of a text, on whole characters, and between them how many bytes were left out and the digest of the whole.
pub fn cut_middle(text: &str, share: usize) -> String {
    let kept = share.saturating_sub(MARK_ROOM_BYTES);
    let tail = kept / TAIL_PART;
    let (head, rest) = text.split_at(text.floor_char_boundary(kept - tail));
    let (middle, end) = rest.split_at(rest.ceil_char_boundary(rest.len().saturating_sub(tail)));
    format!("{head} [cut {} bytes, sha256 {}] {end}", middle.len(), short_digest(text))
}


/// The first elements that fit in the share, then how many were left out and the digest of the whole list; and how many were left out.
pub fn cut_elements(list: Vec<Value>, share: usize) -> (Value, usize) {
    let total = list.len();
    let whole = Value::Array(list);
    let figures = short_digest(&whole.to_string());
    let mut kept: Vec<Value> = whole
        .as_array()
        .into_iter()
        .flatten()
        .scan(share.saturating_sub(MARK_ROOM_BYTES), |left, element| {
            left.checked_sub(element_cost(element)).map(|rest| {
                *left = rest;
                element.clone()
            })
        })
        .collect();
    let omitted = total - kept.len();
    kept.push(Value::from(format!(" [{omitted} more, sha256 {figures}]")));
    (Value::Array(kept), omitted)
}


/// One long text or list within its share of the room, and how many values were cut in it.
pub fn share_text(column_type: ColumnType, value: Value, share: usize) -> (Value, usize) {
    let long = text_cost(column_type, &value) > share;
    match (column_type, value) {
        (ColumnType::ArrayText, Value::Array(list)) if long => cut_elements(list, share),
        (_, Value::String(text)) if long => (Value::from(cut_middle(&text, share)), 1),
        (_, other) if long => (Value::from(cut_middle(&other.to_string(), share)), 1),
        (_, whole) => (whole, 0),
    }
}


/// Bounds the other texts together, from the shortest to the longest: each may take the room left divided by the columns left, and leaves the rest.
pub fn cut_long_texts(row: &mut Map<String, Value>) -> CutCounts {
    let mut held: Vec<(&'static Column, usize)> = COLUMNS
        .iter()
        .filter(|column| is_long_text(column))
        .filter_map(|column| row.get(&column.name).map(|value| (column, text_cost(column.column_type, value))))
        .collect();
    held.sort_by_key(|(_, cost)| *cost);
    let total = held.len();
    let mut room = MAX_TEXT_ROW_BYTES;
    held.into_iter().enumerate().fold(CutCounts::default(), |counts, (served, (column, _))| {
        let share = room / (total - served);
        let found = replace_value(row, &column.name, |value| {
            let (shared, cut) = share_text(column.column_type, value, share);
            room = room.saturating_sub(text_cost(column.column_type, &shared));
            (shared, cut)
        });
        count_cut(counts, column, found)
    })
}


/// Puts what `change` makes of a held value in its place; how many values it cut.
pub fn replace_value(row: &mut Map<String, Value>, name: &str, change: impl FnOnce(Value) -> (Value, usize)) -> usize {
    row.get_mut(name).map_or(0, |slot| {
        let (value, cut) = change(slot.take());
        *slot = value;
        cut
    })
}


/// Adds what was cut in one column.
pub fn count_cut(mut counts: CutCounts, column: &'static Column, found: usize) -> CutCounts {
    if found > 0 {
        counts.values += found;
        counts.columns.insert(column.name.as_str());
    }
    counts
}


/// Bounds every text of a row: the long ones share one room, the others another.
pub fn cut_row(row: &mut Map<String, Value>) -> CutCounts {
    add_cuts(cut_short_texts(row), cut_long_texts(row))
}


/// Bounds the texts that ClickHouse keeps in dictionaries or reads for the event list, in the order of the schema.
pub fn cut_short_texts(row: &mut Map<String, Value>) -> CutCounts {
    let mut room = MAX_ROW_BYTES;
    COLUMNS
        .iter()
        .filter_map(|column| value_bound(column).map(|most| (column, most)))
        .fold(CutCounts::default(), |counts, (column, most)| {
            let found = replace_value(row, &column.name, |value| cut_column(column.column_type, value, most, &mut room));
            count_cut(counts, column, found)
        })
}


/// Names the agent of a row in which something was cut.
pub fn cut_by(mut counts: CutCounts, agent_id: Option<&str>) -> CutCounts {
    if counts.values > 0 {
        counts.agents.insert(agent_id.map(str::to_owned));
    }
    counts
}


/// Sums two counts.
pub fn add_cuts(mut left: CutCounts, right: CutCounts) -> CutCounts {
    left.values += right.values;
    left.columns.extend(right.columns);
    left.agents.extend(right.agents);
    left
}


/// One warning per insert when a value was cut: how many, in which columns of the schema and from which agents, never a text nor a digest.
pub fn log_cuts(counts: &CutCounts) {
    let columns: Vec<&str> = counts.columns.iter().copied().take(MAX_NAMED_COLUMNS).collect();
    let agents: Vec<Option<&str>> = counts.agents.iter().map(Option::as_deref).take(MAX_NAMED_AGENTS).collect();
    let (values_cut, other_columns, other_agents) = (counts.values, counts.columns.len() - columns.len(), counts.agents.len() - agents.len());
    if values_cut > 0 {
        warn!(values_cut, ?columns, other_columns, ?agents, other_agents, "long values cut in the store");
    }
}
