use crate::error::SinkError;
use crate::id::set_digest;
use crate::model::{
    AlertRecord, AlertStore, PgStore, AGENT_KEY_DOMAIN, HOST_FIELD, LATE_ALERT_MS, LATE_KEY_DOMAIN, MAX_EVENT_MS, MICROS_PER_MILLI,
    MICROS_PER_SECOND, MIN_EVENT_MS, NANOS_PER_MILLI, REPLACEMENT, USER_FIELD,
};
use crate::retro_step::MILLIS_PER_SECOND;
use crate::store::bound_record;
use crate::subject::subject_entries;
use crate::types::{MicrosFn, RuntimeBuildFn};
use alerts::entity::{entity_text, EntityText, ENTITY_CUT_OPEN};
use alerts::error::StoreError;
use alerts::id::{absorb, alert_id};
use alerts::model::{Alert, AttributedAlert, DedupeInput, DedupeReport, Severity};
use alerts::pg::pg_executor;
use alerts::store::{
    check_alert, check_dedupe, insert_attributed, summarise, MAX_ALERTS_PER_INSERT, MAX_EVENT_IDS, MAX_EVENT_ID_CHARS, MAX_RULE_ID_CHARS,
    MAX_TITLE_CHARS, MIGRATIONS, MIGRATION_NAMESPACE,
};
use alerts::types::Executor;
use core_config::main_helpers::checked_multi_thread_runtime;
use core_config::reload::{current_config, ReloadEngine};
use core_pg::connect::connect;
use core_pg::error::PgError;
use core_pg::migrate::migrate_now;
use core_pg::scope::{tenant_scope, TenantScope};
use core_pg::settings::PgSettings;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use stream_correlation::level::Level;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use tokio::runtime::Runtime;
use tokio_postgres::Client;
use tracing::{debug, info, warn};


pub const DATABASE_WORKERS: usize = 1;


pub const REFUSED_TOO_LONG: &str = "too_long";


pub fn severity_of(level: Level) -> Severity {
    match level {
        Level::Informational => Severity::Informational,
        Level::Low => Severity::Low,
        Level::Medium => Severity::Medium,
        Level::High => Severity::High,
        Level::Critical => Severity::Critical,
    }
}


/// At most `max` characters, a NUL replaced (PostgreSQL refuses it in text), so an honest alert is never refused for its content.
pub fn bounded_text(text: &str, max: usize) -> String {
    text.chars()
        .take(max)
        .map(|character| if character == '\0' { REPLACEMENT } else { character })
        .collect()
}


/// An event identity is at most `MAX_EVENT_ID_CHARS` by construction; a longer one is refused rather than cut, so its payload hash is never lost.
pub fn checked_event_id(event_id: &str) -> Result<String, SinkError> {
    if event_id.chars().count() > MAX_EVENT_ID_CHARS {
        Err(SinkError::EventIdTooLong { max: MAX_EVENT_ID_CHARS })
    } else {
        Ok(bounded_text(event_id, MAX_EVENT_ID_CHARS))
    }
}


pub fn system_micros() -> u64 {
    let now = OffsetDateTime::now_utc();
    (now.unix_timestamp() as u64) * MICROS_PER_SECOND + u64::from(now.microsecond())
}


/// The event time as RFC 3339, clamped into years 0 to 9999 (the range the text can express); `clamped_ms` says which instant is written.
pub fn clamped_ms(last_ms: i64) -> i64 {
    last_ms.clamp(MIN_EVENT_MS, MAX_EVENT_MS)
}


pub fn event_time_text(last_ms: i64) -> Result<String, SinkError> {
    let moment = OffsetDateTime::from_unix_timestamp_nanos(i128::from(clamped_ms(last_ms)) * NANOS_PER_MILLI).map_err(SinkError::EventTimeRange)?;
    moment.format(&Rfc3339).map_err(SinkError::EventTimeFormat)
}


pub fn entity_source(record: &AlertRecord, field: &str) -> EntityText {
    record.group.get(field).map_or(EntityText::Absent, |value| entity_text(value))
}


/// The alert's entity from the source text through `alerts::entity::entity_text` (T1028B): `Absent` and `TooLong` store none.
pub fn entity_of(record: &AlertRecord, field: &str) -> Option<String> {
    match entity_source(record, field) {
        EntityText::Named(text) => Some(text),
        EntityText::Absent | EntityText::TooLong => None,
    }
}


/// True when the stored entity carries the digest cut mark (a legitimate entity never holds it).
pub fn entity_cut(record: &AlertRecord, field: &str) -> bool {
    entity_of(record, field).is_some_and(|text| text.contains(ENTITY_CUT_OPEN))
}


/// `"too_long"` when the source entity was refused for its length, else `null`.
pub fn entity_refused(record: &AlertRecord, field: &str) -> Option<&'static str> {
    (entity_source(record, field) == EntityText::TooLong).then_some(REFUSED_TOO_LONG)
}


/// At most `MAX_EVENT_IDS` ids: a longer sorted set keeps its first `MAX_EVENT_IDS - 1` and ends with the digest of the whole set, so the alert id covers every id.
pub fn stored_ids(mut sorted: Vec<String>) -> Vec<String> {
    if sorted.len() > MAX_EVENT_IDS {
        let digest = set_digest(&sorted);
        sorted.truncate(MAX_EVENT_IDS - 1);
        sorted.push(digest);
    }
    sorted
}


/// Milliseconds from the event's own time to the commit; negative when the event is dated after it.
pub fn delay_ms(last_ms: i64, created_micros: u64) -> i64 {
    ((created_micros / MICROS_PER_MILLI) as i64).saturating_sub(last_ms)
}


pub fn is_late(delay: i64) -> bool {
    delay > LATE_ALERT_MS
}


/// Whole seconds between the event and the commit when they are more than `LATE_ALERT_MS` apart, negative for a future event, else `None`.
pub fn delay_seconds(delay: i64) -> Option<i64> {
    (is_late(delay) || delay < -LATE_ALERT_MS).then_some(delay / MILLIS_PER_SECOND)
}


/// The store's alert: texts bounded, at most `MAX_EVENT_IDS` event ids (the first sorted ones and a digest slot), and an id derived from what is stored.
pub fn alert_of(record: &AlertRecord, created_micros: u64) -> Result<Alert, SinkError> {
    let rule_id = bounded_text(&record.rule_id, MAX_RULE_ID_CHARS);
    let mut sorted_ids: Vec<String> = record
        .event_ids
        .iter()
        .map(|event_id| checked_event_id(event_id))
        .collect::<Result<_, SinkError>>()?;
    sorted_ids.sort();
    let event_ids = stored_ids(sorted_ids);
    let mut summary = json!({
        "delay_seconds": delay_seconds(delay_ms(record.last_ms, created_micros)),
        "group": bound_record(record).group,
        "first_ms": record.first_ms,
        "last_ms": record.last_ms,
        "events": record.event_ids.len(),
        "event_time_clamped": clamped_ms(record.last_ms) != record.last_ms,
        "entity_host_cut": entity_cut(record, HOST_FIELD),
        "entity_user_cut": entity_cut(record, USER_FIELD),
        "entity_host_refused": entity_refused(record, HOST_FIELD),
        "entity_user_refused": entity_refused(record, USER_FIELD),
    });
    let summary_bytes = summary.to_string().len();
    summary
        .as_object_mut()
        .iter_mut()
        .for_each(|entries| entries.extend(subject_entries(summary_bytes, &record.subject)));
    Ok(Alert {
        id: alert_id(&record.tenant, &rule_id, &event_ids),
        tenant: record.tenant.clone(),
        rule_id,
        rule_title: bounded_text(&record.rule_title, MAX_TITLE_CHARS),
        severity: severity_of(record.level),
        event_time: event_time_text(record.last_ms)?,
        created_micros,
        host_name: entity_of(record, HOST_FIELD),
        user_name: entity_of(record, USER_FIELD),
        event_ids,
        summary: summarise(&summary),
    })
}


/// Every check the store makes before any SQL, run in memory on one record.
pub fn check_record(scope: &TenantScope, record: &AlertRecord) -> Result<(), SinkError> {
    let alert = alert_of(record, 0)?;
    check_alert(scope, &alert).map_err(SinkError::Store)
}


/// The records the store would accept and the refusals of the others, found without a connection.
pub fn screen_records(tenant: &str, records: &[AlertRecord]) -> Result<(Vec<AlertRecord>, Vec<SinkError>), SinkError> {
    let scope = tenant_scope(tenant).map_err(SinkError::Database)?;
    let (valid, refused): (Vec<_>, Vec<_>) = records
        .iter()
        .map(|record| check_record(&scope, record).map(|()| record.clone()))
        .partition(Result::is_ok);
    Ok((
        valid.into_iter().flatten().collect(),
        refused.into_iter().filter_map(Result::err).collect(),
    ))
}


/// Only a transport or connection failure spoils the connection; a refusal or an answer the server gave leaves it usable.
pub fn is_transport(error: &SinkError) -> bool {
    matches!(error, SinkError::Store(StoreError::Pg(inner)) if !matches!(inner, PgError::Server { .. }))
}


/// The group a record folds into, or none when it has no dedupe or the store would refuse its key or window (the alert is then stored without folding).
pub fn dedupe_input(record: &AlertRecord) -> Option<DedupeInput> {
    record
        .dedupe
        .as_ref()
        .map(|spec| DedupeInput {
            key: spec.key.clone(),
            window_ms: spec.window_ms,
        })
        .filter(|input| check_dedupe(input).is_ok())
}


/// The key a late record folds on; an engine key's digest starts with a text's length, never `LATE_KEY_DOMAIN`, so no event can produce one.
pub fn late_key(key: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(LATE_KEY_DOMAIN);
    absorb(&mut hasher, key);
    format!("{:x}", hasher.finalize())
}


/// The key an alert that names an agent folds on, so an agent claiming another's host never opens the fold the other's alert falls into.
pub fn agent_key(agent_id: &str, key: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(AGENT_KEY_DOMAIN);
    absorb(&mut hasher, agent_id);
    absorb(&mut hasher, key);
    format!("{:x}", hasher.finalize())
}


/// As `dedupe_input` at the commit time: the agent's own key first, then a late record folds only with other late ones; without either the key is kept.
pub fn dedupe_input_at(record: &AlertRecord, created_micros: u64) -> Option<DedupeInput> {
    let late = is_late(delay_ms(record.last_ms, created_micros));
    dedupe_input(record).map(|input| {
        let own = match &record.agent_id {
            Some(agent_id) => agent_key(agent_id, &input.key),
            None => input.key,
        };
        DedupeInput {
            key: if late { late_key(&own) } else { own },
            window_ms: input.window_ms,
        }
    })
}


/// Both reports added, count by count.
pub fn add_reports(sum: &DedupeReport, more: &DedupeReport) -> DedupeReport {
    DedupeReport {
        inserted: sum.inserted + more.inserted,
        folded: sum.folded + more.folded,
        uncapped: sum.uncapped + more.uncapped,
        agent_refused: sum.agent_refused + more.agent_refused,
    }
}


/// The counts worth a line, counts only: repeats folded, alerts stored without a window (the tenant's table was full) and agent ids refused.
pub fn report_dedupe(report: &DedupeReport) {
    let (folded, uncapped, agent_refused) = (report.folded, report.uncapped, report.agent_refused);
    if folded > 0 {
        info!(folded, "repeated alerts folded into open windows");
    }
    if uncapped > 0 {
        warn!(uncapped, "alerts stored without a dedupe window: the tenant's window table is full");
    }
    if agent_refused > 0 {
        warn!(agent_refused, "alerts stored without an agent: the agent id is malformed");
    }
}


/// Inserts the batch under the subject tenant through `exec`; the scope is the tenant of the batch, so an alert of another tenant is refused by the store.
pub fn commit_with(
    runtime: &Runtime,
    exec: Executor<'_, '_>,
    tenant: &str,
    records: &[AlertRecord],
    created_micros: u64,
) -> Result<usize, SinkError> {
    let scope = tenant_scope(tenant).map_err(SinkError::Database)?;
    let mapped: Vec<AttributedAlert> = records
        .iter()
        .map(|record| {
            alert_of(record, created_micros).map(|alert| AttributedAlert {
                alert,
                dedupe: dedupe_input_at(record, created_micros),
                agent_id: record.agent_id.clone(),
            })
        })
        .collect::<Result<_, SinkError>>()?;
    let total = mapped.chunks(MAX_ALERTS_PER_INSERT).try_fold(DedupeReport::default(), |sum, chunk| {
        runtime
            .block_on(insert_attributed(exec, &scope, chunk))
            .map(|report| add_reports(&sum, &report))
            .map_err(SinkError::Store)
    })?;
    report_dedupe(&total);
    Ok(total.inserted as usize)
}


/// A connection with the given settings snapshot, with the schema brought up to date.
pub async fn open_client(settings: &PgSettings) -> Result<Client, SinkError> {
    let client = connect(settings).await.map_err(SinkError::Database)?;
    let deadline = Duration::from_secs(settings.statement_timeout_secs);
    let applied = migrate_now(&client, MIGRATION_NAMESPACE, &MIGRATIONS, deadline)
        .await
        .map_err(SinkError::Database)?;
    debug!(applied = applied.len(), "alert schema ready");
    Ok(client)
}


pub fn open_pg_store(settings: Arc<ReloadEngine<PgSettings>>, clock: MicrosFn) -> Result<PgStore, SinkError> {
    open_pg_store_with(settings, clock, checked_multi_thread_runtime)
}


/// `open_pg_store` over an injected runtime builder, so that a refused worker can be tested.
pub fn open_pg_store_with(settings: Arc<ReloadEngine<PgSettings>>, clock: MicrosFn, build: RuntimeBuildFn) -> Result<PgStore, SinkError> {
    let runtime = build(DATABASE_WORKERS).map_err(SinkError::Runtime)?;
    Ok(PgStore {
        runtime,
        settings,
        link: Mutex::new(None),
        clock,
    })
}


/// Commits through the kept connection, opening one when there is none or it closed; a transport failure drops the connection, so the retry reconnects with the settings then in force.
pub fn commit_pg(store: &PgStore, tenant: &str, records: &[AlertRecord]) -> Result<usize, SinkError> {
    commit_pg_unless_stopped(store, false, tenant, records)
}


/// As `commit_pg`, but once `stopped` a batch that would need a reconnect is refused, decided under the same lock that takes the kept connection.
pub fn commit_pg_unless_stopped(store: &PgStore, stopped: bool, tenant: &str, records: &[AlertRecord]) -> Result<usize, SinkError> {
    if records.is_empty() {
        Ok(0)
    } else {
        commit_records(store, stopped, tenant, records)
    }
}


fn commit_records(store: &PgStore, stopped: bool, tenant: &str, records: &[AlertRecord]) -> Result<usize, SinkError> {
    let settings = current_config(&store.settings);
    let mut slot = store.link.lock().unwrap_or_else(PoisonError::into_inner);
    let kept = slot.take().filter(|open| !open.is_closed());
    if refuse_reconnect(stopped, kept.is_some()) {
        Err(SinkError::RetroStopped)
    } else {
        let client = match kept {
            Some(open) => open,
            None => store.runtime.block_on(open_client(&settings))?,
        };
        let deadline = Duration::from_secs(settings.statement_timeout_secs);
        let outcome = {
            let exec = pg_executor(&client, deadline);
            commit_with(&store.runtime, &exec, tenant, records, (store.clock)())
        };
        if !outcome.as_ref().is_err_and(is_transport) {
            *slot = Some(client);
        }
        outcome
    }
}


/// A reconnect (which migrates) is refused once the stop is asked, so at most one connect is ever in flight at a stop.
pub fn refuse_reconnect(stop_asked: bool, link_open: bool) -> bool {
    stop_asked && !link_open
}


/// Test-only (no production caller): true when the kept connection is usable, so a commit needs no reconnect (and no migration).
pub fn has_open_link(store: &PgStore) -> bool {
    store
        .link
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .as_ref()
        .is_some_and(|client| !client.is_closed())
}


pub fn pg_commit(store: &AlertStore, tenant: &str, records: &[AlertRecord]) -> Result<usize, SinkError> {
    match store {
        AlertStore::Postgres(inner) => commit_pg(inner, tenant, records),
        AlertStore::File(_) => Err(SinkError::WrongStore),
    }
}
