use crate::error::{InsertClass, InsertError};
use crate::model::Document;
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


pub const MAX_JSON_DEPTH: usize = 130;


pub fn join_key(prefix: &str, key: &str) -> String {
    if prefix.is_empty() {
        key.to_owned()
    } else {
        format!("{prefix}.{key}")
    }
}


pub fn flatten_level(frontier: Vec<(String, Value)>, mut flat: Map<String, Value>) -> (Vec<(String, Value)>, Map<String, Value>) {
    let next = frontier
        .into_iter()
        .flat_map(|(prefix, value)| match value {
            Value::Object(object) => object
                .into_iter()
                .map(|(key, child)| (join_key(&prefix, &key), child))
                .collect::<Vec<_>>(),
            leaf => {
                flat.insert(prefix, leaf);
                Vec::new()
            }
        })
        .collect();
    (next, flat)
}


/// Nested objects become dotted keys, the column layout of the events table; one level per iteration, bounded by the JSON depth limit.
pub fn flatten_event(payload: &[u8]) -> Result<Map<String, Value>, serde_json::Error> {
    let root: Value = serde_json::from_slice(payload)?;
    let (_, flat) = (0..MAX_JSON_DEPTH).fold((vec![(String::new(), root)], Map::new()), |(frontier, flat), _| {
        flatten_level(frontier, flat)
    });
    Ok(flat)
}


/// One JSONEachRow line per document; the tenant column is the subject's, and the tier column can never come from the body.
pub fn render_rows(tenant: &str, documents: &[Document]) -> Result<Vec<u8>, serde_json::Error> {
    documents.iter().try_fold(Vec::new(), |mut body, document| {
        let mut row = flatten_event(&document.payload)?;
        row.remove(TENANT_TIER_COLUMN);
        row.insert(TENANT_COLUMN.to_owned(), Value::String(tenant.to_owned()));
        body.extend_from_slice(Value::Object(row).to_string().as_bytes());
        body.push(b'\n');
        Ok(body)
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
pub fn insert_rows(agent: &Agent, settings: &IngestSettings, password: &str, body: Vec<u8>) -> Result<(), InsertError> {
    let query = insert_query(settings);
    let params = [
        ("query", query.as_str()),
        ("database", settings.clickhouse_database.as_str()),
        ("input_format_skip_unknown_fields", "1"),
        ("date_time_input_format", "best_effort"),
    ];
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
        let body = render_rows(tenant, documents).map_err(|error| {
            warn!(class = ?error.classify(), "an event could not be rendered as a row");
            InsertError::Class(InsertClass::ParseError)
        })?;
        let agent = agent_for(&snapshot)?;
        insert_rows(&agent, &snapshot, &password, body)?;
        Ok(())
    })
}
