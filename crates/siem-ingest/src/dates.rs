use crate::model::Document;
use crate::repair::seconds_value;
use serde_json::{Map, Value};
use siem_schema::schema::TIMESTAMP_COLUMN;
use std::collections::BTreeSet;
use tracing::warn;


/// The sender's date of an event stored at its time of receipt; only this rule fills it, never the payload.
pub const SENT_AT_COLUMN: &str = "ostyr.sent_at";


const NANOS_PER_DAY: i128 = 86_400_000_000_000;


/// The oldest date kept, counted back from the time JetStream stored the message.
pub const MAX_AGE_NANOS: i128 = 31 * NANOS_PER_DAY;


/// The latest date kept, counted on from the time JetStream stored the message.
pub const MAX_AHEAD_NANOS: i128 = NANOS_PER_DAY;


/// Agents named in one line about moved dates; the others are counted.
pub const MAX_NAMED_AGENTS: usize = 16;


/// The time of receipt that replaces the sender's date, none when that date is within the bounds or the message has no stored time.
pub fn receipt_in_place(document: &Document) -> Option<i128> {
    let sent = document.timestamp.unix_timestamp_nanos();
    document
        .identity
        .map(|identity| i128::from(identity.stored_nanos))
        .filter(|stored| !(stored - MAX_AGE_NANOS..=stored + MAX_AHEAD_NANOS).contains(&sent))
}


/// Writes the time of the row, and the sender's date beside it when the receipt took its place.
pub fn write_dates(row: &mut Map<String, Value>, document: &Document) {
    let sent = document.timestamp.unix_timestamp_nanos();
    let receipt = receipt_in_place(document);
    row.insert(TIMESTAMP_COLUMN.to_owned(), seconds_value(receipt.unwrap_or(sent)));
    if receipt.is_some() {
        row.insert(SENT_AT_COLUMN.to_owned(), seconds_value(sent));
    }
}


/// One warning per insert when a date was moved: how many, and the agents of the gateway's header, never a date.
pub fn log_moved_dates(documents: &[Document]) {
    let senders: Vec<Option<&str>> = documents
        .iter()
        .filter(|document| receipt_in_place(document).is_some())
        .map(|document| document.agent_id.as_deref())
        .collect();
    let distinct: BTreeSet<Option<&str>> = senders.iter().copied().collect();
    let agents: Vec<Option<&str>> = distinct.iter().copied().take(MAX_NAMED_AGENTS).collect();
    let (dates_moved, other_agents) = (senders.len(), distinct.len() - agents.len());
    if dates_moved > 0 {
        warn!(
            dates_moved,
            ?agents,
            other_agents,
            "events dated too far from their receipt, stored at the time of receipt"
        );
    }
}
