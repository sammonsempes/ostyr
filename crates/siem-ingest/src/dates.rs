use crate::model::{Document, ReceiptCounts};
use crate::repair::seconds_value;
use serde_json::{Map, Value};
use siem_schema::schema::{INGESTED_COLUMN, TIMESTAMP_COLUMN};
use std::collections::BTreeSet;
use tracing::{info, warn};


/// The sender's date of an event stored at its time of receipt; only this rule fills it, never the payload.
pub const SENT_AT_COLUMN: &str = "ostyr.sent_at";


const NANOS_PER_DAY: i128 = 86_400_000_000_000;


/// The oldest date kept, counted back from the time JetStream stored the message.
pub const MAX_AGE_NANOS: i128 = 31 * NANOS_PER_DAY;


/// The latest date kept, counted on from the time JetStream stored the message.
pub const MAX_AHEAD_NANOS: i128 = NANOS_PER_DAY;


/// The oldest receipt time of a sender kept, and the oldest date a row keeps without one, counted back from the time JetStream stored the message.
pub const MAX_RECEIPT_AGE_NANOS: i128 = 7 * NANOS_PER_DAY;


/// Agents named in one line about moved dates; the others are counted.
pub const MAX_NAMED_AGENTS: usize = 16;


/// The time JetStream stored the message, the same at each redelivery.
pub fn stored_time(document: &Document) -> Option<i128> {
    document.identity.map(|identity| i128::from(identity.stored_nanos))
}


/// The time of receipt that replaces the sender's date, none when that date is within the bounds or the message has no stored time.
pub fn receipt_in_place(document: &Document) -> Option<i128> {
    let sent = document.timestamp.unix_timestamp_nanos();
    stored_time(document).filter(|stored| !(stored - MAX_AGE_NANOS..=stored + MAX_AHEAD_NANOS).contains(&sent))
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


/// Writes `event.ingested`, which decides when the row is deleted: `sent` is the sender's, kept only within the bounds.
pub fn write_ingested(row: &mut Map<String, Value>, sent: Option<i128>, document: &Document) -> ReceiptCounts {
    let date = receipt_in_place(document).unwrap_or(document.timestamp.unix_timestamp_nanos());
    let mut counts = ReceiptCounts::default();
    let written = match (sent, stored_time(document)) {
        (Some(time), Some(stored)) if (stored - MAX_RECEIPT_AGE_NANOS..=stored).contains(&time) => Some(time),
        (Some(_), Some(stored)) => {
            counts.ingested_replaced = 1;
            Some(stored)
        }
        (None, Some(stored)) if date < stored - MAX_RECEIPT_AGE_NANOS => {
            counts.ingested_filled = 1;
            Some(stored)
        }
        (Some(_), None) => {
            counts.ingested_removed = 1;
            None
        }
        (None, _) => None,
    };
    row.remove(INGESTED_COLUMN);
    if let Some(nanos) = written {
        row.insert(INGESTED_COLUMN.to_owned(), seconds_value(nanos));
    }
    counts
}


/// Sums two counts.
pub fn add_receipts(left: ReceiptCounts, right: ReceiptCounts) -> ReceiptCounts {
    ReceiptCounts {
        ingested_replaced: left.ingested_replaced + right.ingested_replaced,
        ingested_filled: left.ingested_filled + right.ingested_filled,
        ingested_removed: left.ingested_removed + right.ingested_removed,
    }
}


/// One line per insert when a receipt time was not the sender's; counts only.
pub fn log_receipts(counts: ReceiptCounts) {
    let ReceiptCounts {
        ingested_replaced,
        ingested_filled,
        ingested_removed,
    } = counts;
    if counts != ReceiptCounts::default() {
        info!(ingested_replaced, ingested_filled, ingested_removed, "receipt times set by the platform");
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
