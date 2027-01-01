use crate::cut::{add_cuts, cut_by, log_cuts};
use crate::dates::{add_receipts, log_moved_dates, log_receipts, write_ingested, SENT_AT_COLUMN};
use crate::dedup::{dedup_params, insert_token};
use crate::error::{InsertClass, InsertError};
use crate::model::{ClaimCounts, CutCounts, Document, Flattening, ReceiptCounts, RepairCounts};
use crate::repair::{add_repairs, log_repairs, read_time, repair_row};
use crate::settings::{is_loopback_http, IngestSettings};
use crate::types::SinkFn;
pub use core_clickhouse::client::{
    classify_reply, classify_transport, credentials_failure, exception_code, failure_class, new_agent, read_ca, read_password, read_secret,
    EXCEPTION_CODE_HEADER, KEY_HEADER, MAX_CA_BYTES, MAX_PASSWORD_BYTES, PARSE_CODES, USER_HEADER,
};
use core_clickhouse::client::{post_statement, Statement};
use core_config::reload::{current_config, ReloadEngine};
use serde_json::{Map, Value};
use siem_schema::schema::{default_columns, INGESTED_COLUMN, TENANT_COLUMN, TENANT_TIER_COLUMN};
use std::collections::HashMap;
use std::fs::File;
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use tracing::{debug, warn};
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


/// Every schema column by its ASCII-lowercase name: ClickHouse matches JSONEachRow keys ignoring ASCII case, so a case variant fills the column.
pub static COLUMN_BY_FOLD: LazyLock<HashMap<String, String>> = LazyLock::new(|| {
    default_columns()
        .into_iter()
        .map(|column| (column.name.to_ascii_lowercase(), column.name))
        .collect()
});


/// What a flattened payload key claims.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyClaim {
    Free,
    Tenant,
    TenantTier,
    AgentId,
    SentAt,
    CaseVariant,
}


/// True when the key starts with `agent.id.` in any ASCII case; a byte compare, so a multi-byte character at the cut never panics.
pub fn has_agent_id_prefix(key: &str) -> bool {
    key.as_bytes()
        .get(..AGENT_ID_PREFIX.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(AGENT_ID_PREFIX.as_bytes()))
}


/// The authoritative columns are claimed in every ASCII case, the exact key included; any other schema column only by a non-exact case variant.
pub fn claim_of(key: &str) -> KeyClaim {
    let folded = key.to_ascii_lowercase();
    if folded == TENANT_COLUMN {
        KeyClaim::Tenant
    } else if folded == TENANT_TIER_COLUMN {
        KeyClaim::TenantTier
    } else if folded == AGENT_ID_COLUMN || has_agent_id_prefix(key) {
        KeyClaim::AgentId
    } else if folded == SENT_AT_COLUMN {
        KeyClaim::SentAt
    } else if COLUMN_BY_FOLD.get(&folded).is_some_and(|column| column != key) {
        KeyClaim::CaseVariant
    } else {
        KeyClaim::Free
    }
}


/// True for the gateway's own key: exactly `tenant`, no case folding, holding a string equal to the subject tenant.
pub fn is_own_tenant(key: &str, value: &Value, tenant: &str) -> bool {
    key == TENANT_COLUMN && value.as_str() == Some(tenant)
}


/// Removes every key that claims an authoritative column or is a case variant of a schema column, and counts them; the gateway's own key is counted apart.
pub fn strip_claims(row: &mut Map<String, Value>, tenant: &str) -> ClaimCounts {
    let mut counts = ClaimCounts::default();
    row.retain(|key, value| match claim_of(key) {
        KeyClaim::Free => true,
        KeyClaim::Tenant => {
            if is_own_tenant(key, value, tenant) {
                counts.own_tenant += 1;
            } else {
                counts.tenant += 1;
            }
            false
        }
        KeyClaim::TenantTier => {
            counts.tenant_tier += 1;
            false
        }
        KeyClaim::AgentId => {
            counts.agent_id += 1;
            false
        }
        KeyClaim::SentAt => {
            counts.sent_at += 1;
            false
        }
        KeyClaim::CaseVariant => {
            counts.case_variants += 1;
            false
        }
    });
    counts
}


/// Sums two counts.
pub fn add_counts(left: ClaimCounts, right: ClaimCounts) -> ClaimCounts {
    ClaimCounts {
        tenant: left.tenant + right.tenant,
        own_tenant: left.own_tenant + right.own_tenant,
        tenant_tier: left.tenant_tier + right.tenant_tier,
        agent_id: left.agent_id + right.agent_id,
        sent_at: left.sent_at + right.sent_at,
        case_variants: left.case_variants + right.case_variants,
        repaired: add_repairs(left.repaired, right.repaired),
        received: add_receipts(left.received, right.received),
        cut: add_cuts(left.cut, right.cut),
    }
}


/// One line per document in the shape of the table, and what was claimed: `tenant` is the subject's, `agent.id` the header id or empty, no `tenant_tier`.
pub fn render_rows(tenant: &str, documents: &[Document]) -> Result<(Vec<u8>, ClaimCounts), serde_json::Error> {
    documents
        .iter()
        .try_fold((Vec::new(), ClaimCounts::default()), |(mut body, total), document| {
            let mut row = flatten_event(&document.payload)?;
            let claimed = strip_claims(&mut row, tenant);
            let ingested = row.get(INGESTED_COLUMN).and_then(read_time);
            let (repaired, cut) = repair_row(&mut row, document);
            let received = write_ingested(&mut row, ingested, document);
            row.insert(TENANT_COLUMN.to_owned(), Value::String(tenant.to_owned()));
            row.insert(
                AGENT_ID_COLUMN.to_owned(),
                Value::String(document.agent_id.as_deref().unwrap_or("").to_owned()),
            );
            body.extend_from_slice(Value::Object(row).to_string().as_bytes());
            body.push(b'\n');
            let counts = ClaimCounts {
                repaired,
                received,
                cut: cut_by(cut, document.agent_id.as_deref()),
                ..claimed
            };
            Ok((body, add_counts(total, counts)))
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


/// One warn per insert when a payload forged a claim, one debug when only the gateway's own key was dropped; counts only.
pub fn log_claims(counts: ClaimCounts) {
    let ClaimCounts {
        tenant,
        own_tenant,
        tenant_tier,
        agent_id,
        sent_at,
        case_variants,
        ..
    } = counts;
    if tenant + tenant_tier + agent_id + sent_at + case_variants == 0 {
        debug!(own_tenant, "gateway tenant keys dropped");
    } else {
        let columns = format!("tenant={tenant} own_tenant={own_tenant} tenant_tier={tenant_tier} agent_id={agent_id}");
        let claims = format!("{columns} case_variants={case_variants} sent_at={sent_at}");
        warn!(%claims, "payload claims on authoritative or case-variant columns dropped");
    }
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
        let claims = ClaimCounts {
            repaired: RepairCounts::default(),
            received: ReceiptCounts::default(),
            cut: CutCounts::default(),
            ..ignored
        };
        if claims != ClaimCounts::default() {
            log_claims(claims);
        }
        log_repairs(ignored.repaired);
        log_moved_dates(documents);
        log_receipts(ignored.received);
        log_cuts(&ignored.cut);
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
