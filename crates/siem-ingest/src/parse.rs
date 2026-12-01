use crate::clickhouse::flatten_counted;
use crate::model::{DatasetProbe, EcsEnvelope};
use crate::range::first_out_of_range;
use time::OffsetDateTime;
use tracing::debug;


pub const MAX_REASON_CHARS: usize = 200;


pub const OVERSIZE_PREFIX: &str = "message of ";


pub const NOT_ECS_PREFIX: &str = "not an ECS document: ";


pub const OUT_OF_RANGE_PREFIX: &str = "out_of_range:";


/// The dataset of the host metrics the agent sends; metrics-ingest consumes it, every other consumer skips it.
pub const HOST_DATASET: &str = "ostyr.host_metrics";


pub fn truncate_reason(reason: &str) -> String {
    reason.chars().take(MAX_REASON_CHARS).collect()
}


pub fn not_ecs_reason(error: &serde_json::Error) -> String {
    format!(
        "{NOT_ECS_PREFIX}{:?} error at line {} column {}",
        error.classify(),
        error.line(),
        error.column()
    )
}


/// The reason for the first column of the rendered row its type cannot hold; the name is the schema's, never payload text.
pub fn range_verdict(payload: &[u8]) -> Result<(), String> {
    let state = flatten_counted(payload).map_err(|error| not_ecs_reason(&error))?;
    let skipped = state.skipped;
    if skipped > 0 {
        debug!(skipped, "subtrees with a key longer than any column were skipped");
    }
    first_out_of_range(&state.flat).map_or(Ok(()), |name| Err(format!("{OUT_OF_RANGE_PREFIX}{name}")))
}


/// The event timestamp, or a reason that never echoes payload content; the row `render_rows` will write is checked against the column types.
pub fn check_message(payload: &[u8], max_message_bytes: usize) -> Result<OffsetDateTime, String> {
    if payload.len() > max_message_bytes {
        Err(format!(
            "{OVERSIZE_PREFIX}{} bytes exceeds the cap of {max_message_bytes} bytes",
            payload.len()
        ))
    } else {
        let envelope = serde_json::from_slice::<EcsEnvelope>(payload).map_err(|error| not_ecs_reason(&error))?;
        range_verdict(payload).map(|()| envelope.timestamp)
    }
}


/// True when `event.dataset` is the host metrics dataset; any unreadable payload is false. The caller has bounded the payload.
pub fn is_host_metrics(payload: &[u8]) -> bool {
    serde_json::from_slice::<DatasetProbe>(payload)
        .ok()
        .and_then(|probe| probe.event)
        .and_then(|part| part.dataset)
        .is_some_and(|dataset| dataset == HOST_DATASET)
}
