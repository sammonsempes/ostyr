use crate::dedup::{dedup_params, insert_token};
use crate::error::{InsertClass, InsertError};
use crate::model::{Document, Flattening};
use crate::settings::{is_loopback_http, IngestSettings};
use crate::types::SinkFn;
pub use core_clickhouse::client::{
    classify_reply, classify_transport, credentials_failure, exception_code, failure_class, new_agent, read_ca, read_password, read_secret,
    EXCEPTION_CODE_HEADER, KEY_HEADER, MAX_CA_BYTES, MAX_PASSWORD_BYTES, PARSE_CODES, USER_HEADER,
};
use core_clickhouse::client::{post_statement, Statement};
use core_config::reload::{current_config, ReloadEngine};
use serde_json::{Map, Value};
use siem_schema::schema::{TENANT_COLUMN, TENANT_TIER_COLUMN};
use std::fs::File;
use std::sync::Arc;
use std::time::Duration;
use tracing::warn;
use ureq::Agent;


const AGENT_ID_PREFIX: &str = "agent.id.";


pub const MAX_JSON_DEPTH: usize = 130;


/// The longest `default_columns()` name (`ostyr.update.skipped.unparsable_version`), pinned by a test; a longer flattened key holds no column.
pub const MAX_FLAT_KEY_BYTES: usize = 40;


pub fn join_key(prefix: &str, key: &str) -> String {
    if prefix.is_empty() {
        key.to_owned()
    } else {
        format!("{prefix}.{key}")
    }
}


/// True when the key `prefix.segment` stays within `MAX_FLAT_KEY_BYTES`, tested before anything is allocated.
pub fn key_fits(prefix: &str, segment: &str) -> bool {
    let joined = if prefix.is_empty() {
        segment.len()
    } else {
        prefix.len() + 1 + segment.len()
    };
    joined <= MAX_FLAT_KEY_BYTES
}


pub fn flatten_level(frontier: Vec<(String, Value)>, mut state: Flattening) -> (Vec<(String, Value)>, Flattening) {
    let next = frontier
        .into_iter()
        .flat_map(|(prefix, value)| match value {
            Value::Object(object) => object
                .into_iter()
                .filter_map(|(key, child)| {
                    if key_fits(&prefix, &key) {
                        let joined = join_key(&prefix, &key);
                        state.key_bytes += joined.len();
                        Some((joined, child))
                    } else {
                        state.skipped += 1;
                        None
                    }
                })
                .collect::<Vec<_>>(),
            leaf => {
                state.flat.insert(prefix, leaf);
                Vec::new()
            }
        })
        .collect();
    (next, state)
}


/// Nested objects become dotted keys, the column layout of the events table; a key longer than any column is never built, its subtree is skipped and counted.
pub fn flatten_counted(payload: &[u8]) -> Result<Flattening, serde_json::Error> {
    let root: Value = serde_json::from_slice(payload)?;
    let (_, state) = (0..MAX_JSON_DEPTH).fold((vec![(String::new(), root)], Flattening::default()), |(frontier, state), _| {
        flatten_level(frontier, state)
    });
    Ok(state)
}


/// The flattened row of one event, one level per iteration, bounded by the JSON depth limit.
pub fn flatten_event(payload: &[u8]) -> Result<Map<String, Value>, serde_json::Error> {
    flatten_counted(payload).map(|state| state.flat)
}


/// The sending agent's column; only the gateway header fills it, never the payload.
pub const AGENT_ID_COLUMN: &str = "agent.id";


/// Removes `agent.id` and anything under it from a flattened row; true when the payload had any.
pub fn strip_agent_id(row: &mut Map<String, Value>) -> bool {
    let before = row.len();
    row.retain(|key, _| key != AGENT_ID_COLUMN && !key.starts_with(AGENT_ID_PREFIX));
    row.len() != before
}


/// One JSONEachRow line per document, and how many payloads claimed an `agent.id`: that column is the gateway header id or empty.
pub fn render_rows(tenant: &str, documents: &[Document]) -> Result<(Vec<u8>, usize), serde_json::Error> {
    documents.iter().try_fold((Vec::new(), 0), |(mut body, ignored), document| {
        let mut row = flatten_event(&document.payload)?;
        row.remove(TENANT_TIER_COLUMN);
        row.insert(TENANT_COLUMN.to_owned(), Value::String(tenant.to_owned()));
        let claimed = strip_agent_id(&mut row);
        row.insert(
            AGENT_ID_COLUMN.to_owned(),
            Value::String(document.agent_id.as_deref().unwrap_or("").to_owned()),
        );
        body.extend_from_slice(Value::Object(row).to_string().as_bytes());
        body.push(b'\n');
        Ok((body, ignored + usize::from(claimed)))
    })
}


/// The CA file is read again for every batch, so a swapped file applies from the next insert.
pub fn agent_for(settings: &IngestSettings) -> Result<Agent, InsertError> {
    let pem = settings
        .clickhouse_ca_file
        .as_deref()
        .map(|path| read_ca(File::open(path).map_err(InsertError::CaFile)?))
        .transpose()?;
    new_agent(pem.as_deref(), !is_loopback_http(&settings.clickhouse_url))
}


pub fn insert_query(settings: &IngestSettings) -> String {
    format!("INSERT INTO `{}` FORMAT JSONEachRow", settings.clickhouse_table)
}


/// One request with a global deadline from the settings; the table and database were validated as identifiers.
pub fn insert_rows(agent: &Agent, settings: &IngestSettings, password: &str, body: Vec<u8>, token: Option<&str>) -> Result<(), InsertError> {
    let query = insert_query(settings);
    let params: Vec<(&str, &str)> = [
        ("query", query.as_str()),
        ("database", settings.clickhouse_database.as_str()),
        ("input_format_skip_unknown_fields", "1"),
        ("date_time_input_format", "best_effort"),
    ]
    .into_iter()
    .chain(dedup_params(token))
    .collect();
    let statement = Statement {
        agent,
        url: &settings.clickhouse_url,
        params: &params,
        user: &settings.clickhouse_user,
        key: password,
        timeout: Duration::from_millis(settings.insert_timeout_ms),
    };
    let posted = post_statement(&statement, body).map_err(InsertError::Class)?;
    posted.class.map_or(Ok(()), |failed| Err(InsertError::Class(failed)))
}


/// The sink for the batcher: one settings snapshot, one password read and one CA read per call, so a live swap applies from the next batch.
pub fn clickhouse_sink(settings: Arc<ReloadEngine<IngestSettings>>) -> Box<SinkFn> {
    Box::new(move |tenant, documents| {
        let snapshot = current_config(&settings);
        let password = read_password(&snapshot.clickhouse_password_file)?;
        let (body, ignored) = render_rows(tenant, documents).map_err(|error| {
            let class = error.classify();
            warn!(?class, "an event could not be rendered as a row");
            InsertError::Class(InsertClass::ParseError)
        })?;
        if ignored > 0 {
            warn!(ignored, "payload agent ids ignored, the gateway header's id is stored");
        }
        let agent = agent_for(&snapshot)?;
        let token = insert_token(tenant, documents);
        let rows = documents.len();
        if token.is_none() {
            warn!(rows, "an insert holds a message without a stream identity, sent without deduplication");
        }
        insert_rows(&agent, &snapshot, &password, body, token.as_deref())?;
        Ok(())
    })
}
