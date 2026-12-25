use crate::error::{DetectionError, SinkError};
use crate::events_lost::note_tenant;
use crate::id::event_identity;
use crate::model::{
    AlertRecord, AlertStore, BatchCut, CommitPolicy, Detector, LossReport, LossTiming, Losses, LostEvents, ACK_WAIT_DIVISOR, DEDUPE_REFUSED_KIND,
    EXCEPTIONS_REPORT_SECONDS, HOST_FIELD, LOSS_REPORT_SECONDS, NANOS_PER_MILLI, SHARES_PER_BATCH, USER_FIELD,
};
use crate::pg::{dedupe_input, entity_refused, screen_records};
use crate::retro_cursor::CURSOR_FILE;
use crate::retro_step::MILLIS_PER_SECOND;
use crate::share::{names_of, share_out};
use crate::subject::subject_of;
use crate::types::{AlertSinkFn, EngineMap, KindCounts, LossMap, SourcedAlert, Subject, SuppressedCounts};
use alerts::error::StoreError;
use alerts::id::alert_id;
use core_config::heartbeat::StoreName;
use core_config::reload::{current_config, ReloadEngine};
use core_config::types::BoxError;
use core_pg::error::PgError;
use core_pg::scope::tenant_scope;
use serde_json::Value;
use siem_ingest::batcher::{backoff_delay, system_clock};
use siem_ingest::heartbeat::note;
use siem_ingest::model::{Document, PullCounts};
use siem_ingest::types::SinkFn;
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};
use stream_correlation::checkpoint::{load_checkpoint, save_checkpoint};
use stream_correlation::cli::EVENT_ID_FIELD;
use stream_correlation::engine::{new_engine, snapshot, step_received, Engine};
use stream_correlation::error::CorrelationError;
use stream_correlation::field::{lookup, scalar_text};
use stream_correlation::ruleset::RuleSet;
use stream_correlation::trim::{trim_state, WindowBudget, WINDOW_BUDGET};
use stream_correlation::window::{lower_future_hits, Alert, Counters, State};
use time::OffsetDateTime;
use tracing::{debug, error, info, warn};


pub const PERMANENT_SQLSTATE_CLASSES: [&str; 2] = ["22", "23"];


pub const CHECKPOINT_SUFFIX: &str = ".json";


pub const UNREADABLE: &str = "unreadable";


pub const CORRUPT: &str = "corrupt";


pub const OTHER_VERSION: &str = "other version";


pub fn new_detector(
    rules: Arc<ReloadEngine<RuleSet>>,
    store: Arc<AlertStore>,
    commit: AlertSinkFn,
    limits: (usize, usize),
    checkpoint_dir: PathBuf,
    retry: CommitPolicy,
    (pulls, loss_timing): (Arc<PullCounts>, LossTiming),
) -> Detector {
    Detector {
        retry,
        late: AtomicU64::new(0),
        ahead: AtomicU64::new(0),
        unstamped: AtomicU64::new(0),
        rules,
        engines: Mutex::new(EngineMap::new()),
        store,
        commit,
        max_alerts: limits.0,
        max_tenants: limits.1,
        checkpoint_dir,
        refused: AtomicU64::new(0),
        invalid: AtomicU64::new(0),
        permanent: Mutex::new(KindCounts::new()),
        dirty: AtomicBool::new(false),
        suppressed_logged: AtomicU64::new(0),
        exceptions_reported: Mutex::new(None),
        budget: WINDOW_BUDGET,
        now: Box::new(Instant::now),
        losses_told: Mutex::new(LossMap::new()),
        pulls,
        loss_timing,
        wall: system_clock,
        lost_events: Mutex::new(LostEvents::default()),
        unopened: Arc::new(Mutex::new(BTreeSet::new())),
    }
}


/// The tenant names a file and scopes the store, so it is exactly what core-pg's `tenant_scope` accepts.
pub fn valid_tenant(tenant: &str) -> bool {
    tenant_scope(tenant).is_ok()
}


pub fn checkpoint_path(directory: &Path, tenant: &str) -> PathBuf {
    directory.join(format!("{tenant}{CHECKPOINT_SUFFIX}"))
}


/// A fixed word for why a checkpoint was refused: its error repeats the file.
pub fn unopened_kind(error: &CorrelationError) -> &'static str {
    match error {
        CorrelationError::CheckpointVersion { .. } => OTHER_VERSION,
        CorrelationError::CheckpointIo { source, .. } if source.kind() != io::ErrorKind::InvalidData => UNREADABLE,
        _ => CORRUPT,
    }
}


/// Keeps a tenant whose saved state could not be opened, told once when it enters; the heartbeat stops while there is one.
pub fn note_unopened(detector: &Detector, tenant: &str, kind: &str) {
    let mut unopened = detector.unopened.lock().unwrap_or_else(PoisonError::into_inner);
    if unopened.len() < detector.max_tenants && unopened.insert(tenant.to_owned()) {
        let path = checkpoint_path(&detector.checkpoint_dir, tenant).display().to_string();
        error!(tenant, kind, path, "saved state cannot be opened, this tenant is not judged");
    }
}


/// Forgets a tenant whose state opened, told once when it was kept.
pub fn note_opened(detector: &Detector, tenant: &str) {
    if detector.unopened.lock().unwrap_or_else(PoisonError::into_inner).remove(tenant) {
        info!(tenant, "saved state opened, this tenant is judged again");
    }
}


/// The tenant's saved windows, `None` at a first start; a refusal keeps the tenant and gives its kind only.
pub fn load_state(detector: &Detector, tenant: &str) -> Result<Option<State>, DetectionError> {
    load_checkpoint(&checkpoint_path(&detector.checkpoint_dir, tenant)).map_err(|refused| {
        let kind = unopened_kind(&refused);
        note_unopened(detector, tenant, kind);
        DetectionError::StateUnopened { kind }
    })
}


/// The tenant a file of the checkpoint directory belongs to; the cursors of the retro thread are no tenant's.
pub fn tenant_of_file(path: &Path) -> Option<&str> {
    path.file_name()
        .and_then(OsStr::to_str)
        .filter(|name| *name != CURSOR_FILE)
        .and_then(|name| name.strip_suffix(CHECKPOINT_SUFFIX))
        .filter(|tenant| valid_tenant(tenant))
}


fn files_in(directory: &Path) -> io::Result<Vec<PathBuf>> {
    fs::read_dir(directory)?.map(|entry| entry.map(|found| found.path())).collect()
}


/// Reads every saved state once at the start, so a bad one is told before its tenant's first event. No engine is kept: a tenant that left would take the place of a new one.
pub fn check_saved_states(detector: &Detector) {
    match files_in(&detector.checkpoint_dir) {
        Ok(paths) => paths.iter().filter_map(|path| tenant_of_file(path)).for_each(|tenant| {
            if let Err(error) = load_state(detector, tenant) {
                debug!(%error, "saved state refused at the start");
            }
        }),
        Err(error) => warn!(%error, "saved states not checked at the start"),
    }
}


/// Milliseconds since the epoch of a clock reading.
pub fn clock_ms(now: OffsetDateTime) -> i64 {
    now.unix_timestamp() * MILLIS_PER_SECOND + i64::from(now.millisecond())
}


/// The tenant's engine, created on first use from its checkpoint, whose dates after now are lowered and whose windows are trimmed once; windows are per tenant, so one tenant's events never join another's.
pub fn engine_for(detector: &Detector, tenant: &str) -> Result<Arc<Engine>, DetectionError> {
    let mut engines = detector.engines.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(engine) = engines.get(tenant) {
        Ok(Arc::clone(engine))
    } else if !valid_tenant(tenant) {
        Err(DetectionError::InvalidTenant)
    } else if engines.len() >= detector.max_tenants {
        Err(DetectionError::TooManyTenants { max: detector.max_tenants })
    } else {
        let restored = load_state(detector, tenant)?;
        let had_checkpoint = restored.is_some();
        debug!(had_checkpoint, "tenant engine started, no checkpoint means a first start");
        let mut state = restored.unwrap_or_else(State::default);
        lower_future_hits(&mut state, clock_ms(system_clock()));
        let saved = state.counters.clone();
        trim_state(&mut state, detector.budget);
        warn_lost(tenant, &losses_between(&saved, &state.counters));
        let engine = Arc::new(new_engine(Arc::clone(&detector.rules), state));
        engines.insert(tenant.to_owned(), Arc::clone(&engine));
        note_opened(detector, tenant);
        Ok(engine)
    }
}


/// Puts back the windows a failed batch had changed, so its redelivery replays from the same state and yields the same alert ids.
pub fn restore_state(engine: &Engine, saved: State) {
    *engine.state.lock().unwrap_or_else(PoisonError::into_inner) = saved;
}


pub fn identity_of(event: &Value, payload: &[u8]) -> String {
    let id = lookup(event, EVENT_ID_FIELD).and_then(scalar_text);
    event_identity(id.as_deref(), payload)
}


/// When the stream stored the event, the same at every redelivery; `None` without a usable one, never the local clock.
pub fn received_ms(document: &Document) -> Option<i64> {
    document
        .identity
        .and_then(|identity| i64::try_from(i128::from(identity.stored_nanos) / NANOS_PER_MILLI).ok())
}


/// One event through the engine's windows under the batch's rules snapshot (`process_event` would read the live rules again for every event).
pub fn process_with(engine: &Engine, rules: &RuleSet, event_id: &str, received: Option<i64>, event: &Value) -> Vec<Alert> {
    let mut state = engine.state.lock().unwrap_or_else(PoisonError::into_inner);
    step_received(&mut state, rules, event_id, received, event)
}


/// True when the event being judged is the only one of the alert.
pub fn is_only_event(alert: &Alert, event_id: &str) -> bool {
    alert.event_ids.iter().all(|counted| counted == event_id)
}


/// The agent an alert names: the certificate that sent its only event. An alert of several events names none: its last sender may not be the others'.
pub fn agent_of(alert: &Alert, event_id: &str, sender: Option<&str>) -> Option<String> {
    sender.filter(|_| is_only_event(alert, event_id)).map(str::to_owned)
}


/// What an alert shows of its only event. An alert of several events shows none: which one would it be?
pub fn subject_for(alert: &Alert, event_id: &str, event: &Value) -> Subject {
    if is_only_event(alert, event_id) {
        subject_of(event)
    } else {
        Subject::new()
    }
}


/// The alerts of every document, each with its agent and its subject; a payload that is not JSON is counted and skipped (the bus adapter already refuses those). The payload's own `tenant` and `agent.id` are never read.
pub fn collect_alerts(engine: &Engine, documents: &[Document], invalid: &AtomicU64) -> Vec<SourcedAlert> {
    let rules = current_config(&engine.rules);
    documents
        .iter()
        .flat_map(|document| match serde_json::from_slice::<Value>(&document.payload) {
            Ok(event) => {
                let event_id = identity_of(&event, &document.payload);
                process_with(engine, &rules, &event_id, received_ms(document), &event)
                    .into_iter()
                    .map(|alert| {
                        let agent_id = agent_of(&alert, &event_id, document.agent_id.as_deref());
                        let subject = subject_for(&alert, &event_id, &event);
                        (alert, agent_id, subject)
                    })
                    .collect()
            }
            Err(error) => {
                warn!(%error, "document ignored: not JSON");
                invalid.fetch_add(1, Ordering::SeqCst);
                Vec::new()
            }
        })
        .collect()
}


pub fn record_of(tenant: &str, (alert, agent_id, subject): SourcedAlert) -> AlertRecord {
    AlertRecord {
        id: alert_id(tenant, &alert.rule_id, &alert.event_ids),
        tenant: tenant.to_owned(),
        rule_id: alert.rule_id,
        rule_title: alert.rule_title,
        level: alert.level,
        group: alert.group,
        first_ms: alert.first_ms,
        last_ms: alert.last_ms,
        event_ids: alert.event_ids,
        dedupe: alert.dedupe,
        agent_id,
        subject,
    }
}


pub fn counters_of(engine: &Engine) -> Counters {
    engine.state.lock().unwrap_or_else(PoisonError::into_inner).counters.clone()
}


/// Tells the bus the batch is still being worked on; a failure is logged, the retry goes on.
pub fn report_progress(detector: &Detector) {
    if let Err(error) = (detector.retry.progress)() {
        warn!(%error, "in-progress acknowledgement failed");
    }
}


/// SQLSTATE classes 22 (data exception) and 23 (integrity constraint violation) are deterministic for the same record; every other server error is transient.
pub fn is_permanent_sqlstate(code: &str) -> bool {
    PERMANENT_SQLSTATE_CLASSES.iter().any(|class| code.starts_with(class))
}


/// A refusal the store would repeat for the same records, however often it is retried (a bound, an identity, a time or a tenant); anything not listed, a new variant included, is transient and retried.
pub fn is_permanent(error: &SinkError) -> bool {
    match error {
        SinkError::EventIdTooLong { .. }
        | SinkError::EventTimeRange(_)
        | SinkError::EventTimeFormat(_)
        | SinkError::TenantMismatch
        | SinkError::Database(PgError::InvalidTenant)
        | SinkError::Serialize(_) => true,
        SinkError::Store(inner) => match inner {
            StoreError::TooManyAlerts { .. }
            | StoreError::TenantMismatch
            | StoreError::IdMismatch
            | StoreError::FieldEmpty { .. }
            | StoreError::FieldTooLong { .. }
            | StoreError::NulByte { .. }
            | StoreError::BadEventCount { .. }
            | StoreError::BadCreated
            | StoreError::BadOriginalBytes
            | StoreError::BadSummary
            | StoreError::BadDedupeKey
            | StoreError::BadDedupeWindow { .. }
            | StoreError::BadId
            | StoreError::Document(_) => true,
            StoreError::Pg(PgError::Server { code, .. }) => is_permanent_sqlstate(code),
            StoreError::Busy => false,
            _ => false,
        },
        _ => false,
    }
}


/// The cause's fixed text, never alert or event content.
pub fn kind_of(error: &SinkError) -> String {
    error.source().map_or_else(|| error.to_string(), ToString::to_string)
}


/// Counts the refused records under a kind and warns with the totals.
pub fn count_refused(detector: &Detector, kind: &str, refused: usize) {
    let total = add_count(detector, kind, refused);
    warn!(kind, refused, total, "alerts refused for good");
}


/// The counter kind of each entity field refused for its length.
pub const ENTITY_COUNTERS: &[(&str, &str)] = &[(HOST_FIELD, "host_too_long"), (USER_FIELD, "user_too_long")];


/// Adds to the counter of a kind and returns its new total.
pub fn add_count(detector: &Detector, kind: &str, added: usize) -> u64 {
    let mut counts = detector.permanent.lock().unwrap_or_else(PoisonError::into_inner);
    let count = counts.entry(kind.to_owned()).or_insert(0);
    *count += added as u64;
    *count
}


/// Counts the alerts whose host or user source was too long to be an entity (T1028B), per field, in one warning with counts only.
pub fn count_entity_refusals(detector: &Detector, records: &[AlertRecord]) {
    ENTITY_COUNTERS
        .iter()
        .map(|(field, kind)| (kind, records.iter().filter(|record| entity_refused(record, field).is_some()).count()))
        .filter(|(_kind, refused)| *refused > 0)
        .for_each(|(kind, refused)| {
            let total = add_count(detector, kind, refused);
            warn!(kind, refused, total, "alert entity refused as too long, stored without it");
        });
}


/// Counts the alerts whose dedupe key or window the store would refuse: they are stored without folding, never dropped (R01G2C), in one warning with counts only.
pub fn count_dedupe_refusals(detector: &Detector, records: &[AlertRecord]) {
    let refused = records
        .iter()
        .filter(|record| record.dedupe.is_some() && dedupe_input(record).is_none())
        .count();
    if refused > 0 {
        let total = add_count(detector, DEDUPE_REFUSED_KIND, refused);
        warn!(kind = DEDUPE_REFUSED_KIND, refused, total, "alert dedupe refused, stored without folding");
    }
}


pub fn refuse_permanent(detector: &Detector, refused: usize, error: &SinkError) {
    count_refused(detector, &kind_of(error), refused);
}


/// One count and one warning per kind of refusal, so a flood of refused records is not a flood of log lines.
pub fn count_refusals(detector: &Detector, refused: &[SinkError]) {
    let kinds = refused.iter().fold(KindCounts::new(), |mut counts, error| {
        *counts.entry(kind_of(error)).or_insert(0) += 1;
        counts
    });
    kinds.iter().for_each(|(kind, count)| count_refused(detector, kind, *count as usize));
}


/// Postgres only: the store's own checks run in memory first, so a refused record never costs a connection and the valid ones go out together.
pub fn screen_batch(detector: &Detector, tenant: &str, records: &[AlertRecord]) -> Result<Vec<AlertRecord>, SinkError> {
    match &*detector.store {
        AlertStore::Postgres(_) => {
            let (valid, refused) = screen_records(tenant, records)?;
            count_refusals(detector, &refused);
            count_entity_refusals(detector, &valid);
            count_dedupe_refusals(detector, &valid);
            Ok(valid)
        }
        AlertStore::File(_) => Ok(records.to_vec()),
    }
}


/// Commits the batch, retrying a transient failure in place; a record the store refuses is counted and dropped, the others are stored.
pub fn commit_in_place(detector: &Detector, tenant: &str, records: &[AlertRecord]) -> Result<usize, SinkError> {
    let valid = screen_batch(detector, tenant, records)?;
    let outcome = match retry_in_place(detector, tenant, &valid) {
        Err(error) if is_permanent(&error) => commit_each(detector, tenant, &valid),
        other => other,
    };
    note_pg(detector, &valid, &outcome);
    outcome
}


/// Records the batch's outcome for the heartbeat: only a non-empty batch to PostgreSQL calls the store, and an answer (stored or refused for good) is reached.
pub fn note_pg(detector: &Detector, valid: &[AlertRecord], outcome: &Result<usize, SinkError>) {
    if matches!(detector.store.as_ref(), AlertStore::Postgres(_)) && !valid.is_empty() {
        detector.retry.record.iter().for_each(|record| note(record, StoreName::Pg, outcome));
    }
}


/// Commits the records one by one after a permanent refusal of the batch: the refused ones are counted per kind, the others are stored.
pub fn commit_each(detector: &Detector, tenant: &str, records: &[AlertRecord]) -> Result<usize, SinkError> {
    records
        .iter()
        .try_fold(0, |stored, record| match retry_in_place(detector, tenant, std::slice::from_ref(record)) {
            Ok(fresh) => Ok(stored + fresh),
            Err(error) if is_permanent(&error) => {
                refuse_permanent(detector, 1, &error);
                Ok(stored)
            }
            Err(error) => Err(error),
        })
}


/// Retries a transient failure in place (nothing later is fetched, so the order survives a store failure) until it works, the service stops or `max_attempts`; a permanent refusal is returned at once.
pub fn retry_in_place(detector: &Detector, tenant: &str, records: &[AlertRecord]) -> Result<usize, SinkError> {
    let policy = &detector.retry;
    let settings = current_config(&policy.ingest);
    let half_wait = Duration::from_millis(settings.nats_ack_wait_ms / ACK_WAIT_DIVISOR);
    let outcome = (0..policy.max_attempts).try_fold(Duration::ZERO, |waited, attempt| {
        let started = Instant::now();
        match (detector.commit)(&detector.store, tenant, records) {
            Ok(stored) => Err(Ok(stored)),
            Err(error) if is_permanent(&error) => Err(Err(error)),
            Err(error) if (policy.stop)() || attempt + 1 == policy.max_attempts => Err(Err(error)),
            Err(error) => {
                let delay = backoff_delay(&settings, attempt);
                let delay_ms = delay.as_millis() as u64;
                warn!(attempt, %error, delay_ms, "store refused the alerts, retrying in place");
                (policy.sleep)(delay);
                let total = waited + delay + started.elapsed();
                if total >= half_wait {
                    report_progress(detector);
                    Ok(Duration::ZERO)
                } else {
                    Ok(total)
                }
            }
        }
    });
    outcome.map_or_else(|done| done, |_| Err(SinkError::Exhausted))
}


/// One batch of one tenant: the engine runs, the alerts (each agent's share of the batch, the excess counted and logged) are committed, and a commit failure restores the windows.
pub fn detect_batch(detector: &Detector, tenant: &str, documents: &[Document]) -> Result<(), BoxError> {
    if valid_tenant(tenant) {
        note_tenant(detector, tenant);
        detect_valid_batch(detector, tenant, documents)
    } else {
        refuse_tenant(detector, documents.len());
        Ok(())
    }
}


/// A tenant core-pg refuses is refused again on every redelivery: its batch is counted per kind and acknowledged, the tenant text is never logged.
pub fn refuse_tenant(detector: &Detector, events: usize) {
    refuse_permanent(detector, events, &SinkError::Database(PgError::InvalidTenant));
}


/// A tenant over the cap is refused again on every redelivery: its events are counted and acknowledged, never redelivered forever.
pub fn detect_valid_batch(detector: &Detector, tenant: &str, documents: &[Document]) -> Result<(), BoxError> {
    match engine_for(detector, tenant) {
        Ok(engine) => detect_with_engine(detector, &engine, tenant, documents),
        Err(error @ DetectionError::TooManyTenants { .. }) => {
            count_refused(detector, &error.to_string(), documents.len());
            Ok(())
        }
        Err(error) => Err(BoxError::from(error)),
    }
}


/// What the windows counted between two readings of a tenant's counters.
pub fn losses_between(before: &Counters, after: &Counters) -> Losses {
    Losses {
        dropped_groups: after.dropped_groups.saturating_sub(before.dropped_groups),
        dropped_events: after.dropped_events.saturating_sub(before.dropped_events),
        trimmed_groups: after.trimmed_groups.saturating_sub(before.trimmed_groups),
        trimmed_hits: after.trimmed_hits.saturating_sub(before.trimmed_hits),
        late: after.late.saturating_sub(before.late),
        ahead: after.ahead.saturating_sub(before.ahead),
        unstamped: 0,
    }
}


pub fn sum_losses(held: &Losses, lost: &Losses) -> Losses {
    Losses {
        dropped_groups: held.dropped_groups.saturating_add(lost.dropped_groups),
        dropped_events: held.dropped_events.saturating_add(lost.dropped_events),
        trimmed_groups: held.trimmed_groups.saturating_add(lost.trimmed_groups),
        trimmed_hits: held.trimmed_hits.saturating_add(lost.trimmed_hits),
        late: held.late.saturating_add(lost.late),
        ahead: held.ahead.saturating_add(lost.ahead),
        unstamped: held.unstamped.saturating_add(lost.unstamped),
    }
}


/// One line for each kind of loss that happened, counts only.
pub fn warn_lost(tenant: &str, losses: &Losses) {
    let Losses {
        dropped_groups,
        dropped_events,
        trimmed_groups,
        trimmed_hits,
        late,
        ahead,
        unstamped,
    } = *losses;
    if dropped_groups > 0 || dropped_events > 0 {
        warn!(tenant, dropped_groups, dropped_events, "windows full, oldest groups or hits dropped");
    }
    if trimmed_groups > 0 || trimmed_hits > 0 {
        warn!(tenant, trimmed_groups, trimmed_hits, "windows over budget, heaviest groups cut");
    }
    if late > 0 {
        warn!(tenant, late, "late events not judged by a rule over several events");
    }
    if ahead > 0 {
        warn!(tenant, ahead, "events dated after their receipt");
    }
    if unstamped > 0 {
        warn!(tenant, unstamped, "events without a stored time, windows use their own time");
    }
}


/// Tells what a tenant holds back when `LOSS_REPORT_SECONDS` have passed since its last lines, or at once when `stopping`.
fn tell_held(tenant: &str, report: &mut LossReport, now: Instant, stopping: bool) {
    let due = stopping || report_due(report.at, now, Duration::from_secs(LOSS_REPORT_SECONDS));
    if due && report.held != Losses::default() {
        warn_lost(tenant, &report.held);
        *report = LossReport {
            at: Some(now),
            held: Losses::default(),
        };
    }
}


/// Adds what a committed batch lost to what its tenant holds back, told at most once per `LOSS_REPORT_SECONDS` with the sum.
pub fn tell_losses(detector: &Detector, tenant: &str, lost: &Losses) {
    let now = (detector.now)();
    let mut told = detector.losses_told.lock().unwrap_or_else(PoisonError::into_inner);
    let report = told.entry(tenant.to_owned()).or_default();
    report.held = sum_losses(&report.held, lost);
    tell_held(tenant, report, now, false);
}


/// The same for every tenant without a batch: the loop asks at each cycle, and once with `stopping` when it ends.
pub fn tell_held_losses(detector: &Detector, stopping: bool) {
    let now = (detector.now)();
    let mut told = detector.losses_told.lock().unwrap_or_else(PoisonError::into_inner);
    told.iter_mut().for_each(|(tenant, report)| tell_held(tenant, report, now, stopping));
}


/// Brings the windows under the memory budget, before the commit, so a failed one puts back what was cut.
pub fn trim_windows(engine: &Engine, budget: WindowBudget) {
    trim_state(&mut engine.state.lock().unwrap_or_else(PoisonError::into_inner), budget);
}


/// One line per batch when the bus delivered again events a window already held.
pub fn tell_repeated(tenant: &str, before: &Counters, after: &Counters) {
    let repeated = after.repeated.saturating_sub(before.repeated);
    if repeated > 0 {
        info!(tenant, repeated, "events already in a window, not counted again");
    }
}


/// Counts what the limits of a committed batch refused, in one line that names the agents cut and tells the share from the total.
pub fn tell_cut(detector: &Detector, tenant: &str, cut: &BatchCut) {
    let BatchCut { over_share, over_total, .. } = *cut;
    let refused = over_share + over_total;
    if refused > 0 {
        let names = names_of(cut);
        let (agents, others) = (names.named, format!("{} agents, {} alerts", names.other_agents, names.other_alerts));
        warn!(tenant, over_share, over_total, agents, others, "alerts over the batch limits refused");
        detector.refused.fetch_add(refused as u64, Ordering::SeqCst);
    }
}


pub fn detect_with_engine(detector: &Detector, engine: &Engine, tenant: &str, documents: &[Document]) -> Result<(), BoxError> {
    let saved = snapshot(engine);
    let alerts = collect_alerts(engine, documents, &detector.invalid);
    trim_windows(engine, detector.budget);
    let found: Vec<AlertRecord> = alerts.into_iter().map(|sourced| record_of(tenant, sourced)).collect();
    let (records, cut) = share_out(found, detector.max_alerts, detector.max_alerts.saturating_mul(SHARES_PER_BATCH));
    match commit_in_place(detector, tenant, &records) {
        Ok(stored) => {
            let counters = counters_of(engine);
            let cut_texts = counters.cut_texts.saturating_sub(saved.counters.cut_texts);
            let unstamped = documents.iter().filter(|document| received_ms(document).is_none()).count() as u64;
            let lost = Losses {
                unstamped,
                ..losses_between(&saved.counters, &counters)
            };
            tell_cut(detector, tenant, &cut);
            if cut_texts > 0 {
                warn!(tenant, cut_texts, "events with a text cut in the windows");
            }
            tell_losses(detector, tenant, &lost);
            tell_repeated(tenant, &saved.counters, &counters);
            detector.late.fetch_add(lost.late, Ordering::SeqCst);
            detector.ahead.fetch_add(lost.ahead, Ordering::SeqCst);
            detector.unstamped.fetch_add(unstamped, Ordering::SeqCst);
            detector.dirty.store(true, Ordering::SeqCst);
            report_suppressed(detector);
            debug!(tenant, stored, "batch committed");
            Ok(())
        }
        Err(error) => {
            restore_state(engine, saved);
            Err(BoxError::from(error))
        }
    }
}


/// The per-exception suppression counts of every tenant engine, summed by exception digest (read from each engine's state, never kept apart: a failed batch rolls them back with the windows).
pub fn suppressed_counts(detector: &Detector) -> SuppressedCounts {
    let engines: Vec<Arc<Engine>> = detector
        .engines
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .values()
        .map(Arc::clone)
        .collect();
    engines.iter().fold(BTreeMap::new(), |mut sums, engine| {
        let suppressed = engine.state.lock().unwrap_or_else(PoisonError::into_inner).suppressed.clone();
        suppressed.into_iter().for_each(|(digest, count)| {
            let sum: &mut u64 = sums.entry(digest).or_insert(0);
            *sum = sum.saturating_add(count);
        });
        sums
    })
}


/// True when no report was made yet or a full period has passed since the last one.
pub fn report_due(last: Option<Instant>, now: Instant, period: Duration) -> bool {
    last.is_none_or(|at| now.saturating_duration_since(at) >= period)
}


/// One `info` line with the total when it changed since the last line (digests and counts only, never an event field); the per-exception counts go to `debug` at most once a period.
pub fn report_suppressed(detector: &Detector) {
    let counts = suppressed_counts(detector);
    let total = counts.values().fold(0u64, |sum, count| sum.saturating_add(*count));
    let exceptions = counts.len();
    if detector.suppressed_logged.swap(total, Ordering::SeqCst) != total {
        info!(total, exceptions, "events suppressed by exceptions");
        report_each(detector, &counts);
    }
}


fn report_each(detector: &Detector, counts: &SuppressedCounts) {
    let mut last = detector.exceptions_reported.lock().unwrap_or_else(PoisonError::into_inner);
    let now = Instant::now();
    if report_due(*last, now, Duration::from_secs(EXCEPTIONS_REPORT_SECONDS)) {
        *last = Some(now);
        counts
            .iter()
            .for_each(|(digest, suppressed)| debug!(digest, suppressed, "exception suppression count"));
    }
}


/// The batcher's sink: documents in, alerts committed or an error that leaves the batch unacknowledged.
pub fn detection_sink(detector: Arc<Detector>) -> Box<SinkFn> {
    Box::new(move |tenant, documents| detect_batch(&detector, tenant, documents))
}


/// Writes every tenant's windows to its checkpoint file (temporary file, fsync, rename); returns how many tenants were saved.
pub fn save_all(detector: &Detector) -> Result<usize, DetectionError> {
    let engines: Vec<(String, Arc<Engine>)> = detector
        .engines
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .map(|(tenant, engine)| (tenant.clone(), Arc::clone(engine)))
        .collect();
    engines
        .iter()
        .try_for_each(|(tenant, engine)| save_checkpoint(&checkpoint_path(&detector.checkpoint_dir, tenant), &snapshot(engine)))?;
    Ok(engines.len())
}


/// Saves when a batch committed since the last save; a failed save is logged and tried again at the next call.
pub fn checkpoint_if_dirty(detector: &Detector) {
    if detector.dirty.swap(false, Ordering::SeqCst) {
        if let Err(error) = save_all(detector) {
            warn!(%error, "checkpoint not saved, will retry");
            detector.dirty.store(true, Ordering::SeqCst);
        }
    }
}
