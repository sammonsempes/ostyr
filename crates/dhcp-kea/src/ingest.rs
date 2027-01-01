//! The NATS source mode of `ostyr-dhcp`: site lease events pulled from the tenant's durable, checked as hostile input, stored per source, acknowledged after the commit.

use crate::alerting::RoundKey;
use crate::error::{HistoryError, RoundError};
use crate::events::{check_delivery, check_prefix, Refusal, Rejected};
use crate::heartbeat::{next_source, SOURCE_OK};
use crate::history::{retained, store_history, HistoryCounts, HistorySettings, MAX_HISTORY_BATCH};
use crate::row::Converted;
use crate::serve::{alert_step, micros_since_epoch, setting_error, AlertsDone, Follower, KnownDevices, RoundReport, ServiceSettings};
use crate::sources::{open_allowlist, Allowlist};
use crate::types::{Commit, LinkFn};
use alerts::error::StoreError;
use alerts::types::Executor;
use core_config::error::ConfigError;
use core_config::main_helpers::checked_multi_thread_runtime;
use core_config::reload::{current_config, open_engine, reload, ReloadContext, ReloadEngine, ReloadOutcome};
use core_config::types::{ConfigState, SharedAuditFn};
use core_pg::error::PgError;
use core_pg::scope::TenantScope;
use serde::Deserialize;
use siem_ingest::error::NatsError;
use siem_ingest::model::{AckAction, Delivery, SessionTarget, Wiring};
use siem_ingest::nats::nats_wiring_with;
use siem_ingest::nats_settings::validate_nats_settings;
use siem_ingest::settings::IngestSettings;
use siem_ingest::tenant::EVENTS_SUBJECT_PREFIX;
use siem_ingest::types::AckToken;
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::mem::take;
use std::path::PathBuf;
use std::sync::Arc;
use time::OffsetDateTime;
use tracing::{error, warn};


pub const MAX_FETCHES_PER_ROUND: usize = 10;


pub const DEFAULT_MAX_MESSAGES: usize = 100;


pub const DEFAULT_ACK_WAIT_MS: u64 = 120_000;


pub const DEFAULT_FETCH_DEADLINE_MS: u64 = 2_000;


pub const DEFAULT_REQUEST_TIMEOUT_MS: u64 = 5_000;


pub const DEFAULT_PING_INTERVAL_MS: u64 = 10_000;


pub const MILLIS_PER_SECOND: u64 = 1_000;


pub const NANOS_PER_MICRO: i128 = 1_000;


pub const CONSUMER_PREFIX: &str = "dhcp-";


pub const CONNECTION_PREFIX: &str = "ostyr-dhcp-";


pub const SOURCE_NATS_DOWN: &str = "nats_unreachable";


pub const EVENTS_STREAM: &str = "events";


/// The SQLSTATE classes that name the data of one event (data exception, integrity, syntax or rule), never the connection or the server.
pub const DATA_CLASSES: [&str; 3] = ["22", "23", "42"];


pub const RAISE_STATE: &str = "P0001";


pub fn default_max_messages() -> usize {
    DEFAULT_MAX_MESSAGES
}


pub fn default_ack_wait_ms() -> u64 {
    DEFAULT_ACK_WAIT_MS
}


pub fn default_fetch_deadline_ms() -> u64 {
    DEFAULT_FETCH_DEADLINE_MS
}


pub fn default_request_timeout_ms() -> u64 {
    DEFAULT_REQUEST_TIMEOUT_MS
}


pub fn default_ping_interval_ms() -> u64 {
    DEFAULT_PING_INTERVAL_MS
}


/// The bus and the allowlist of the `nats` mode; start-only except `fetch_deadline_ms`. The durable is `dhcp-<tenant>` of the `events` stream, filtered to `events.<tenant>`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NatsSettings {
    pub url: String,
    #[serde(default)]
    pub tls_first: bool,
    #[serde(default)]
    pub ca_file: Option<PathBuf>,
    #[serde(default)]
    pub credentials_file: Option<PathBuf>,
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default)]
    pub password_file: Option<PathBuf>,
    pub sources_file: PathBuf,
    #[serde(default = "default_max_messages")]
    pub max_messages: usize,
    #[serde(default = "default_ack_wait_ms")]
    pub ack_wait_ms: u64,
    #[serde(default = "default_fetch_deadline_ms")]
    pub fetch_deadline_ms: u64,
    #[serde(default = "default_request_timeout_ms")]
    pub request_timeout_ms: u64,
    #[serde(default = "default_ping_interval_ms")]
    pub ping_interval_ms: u64,
}


/// What one source keeps between rounds: the leases of its unknown MACs that wait for an alert and its loss-alert round counter.
#[derive(Debug, Default)]
pub struct SourceState {
    pub waiting: Vec<Converted>,
    pub round: u64,
}


/// Refusals of one round: by reason, by listed agent, and the unlisted agents only counted.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Tally {
    pub reasons: BTreeMap<Refusal, u64>,
    pub agents: BTreeMap<String, BTreeMap<Refusal, u64>>,
    pub unlisted_agents: BTreeSet<String>,
    pub ack_failed: usize,
    pub store_refused: u64,
}


/// The bus session, the two live inputs and what each source keeps.
pub struct NatsRun {
    pub wiring: Wiring,
    pub ingest: Arc<ReloadEngine<IngestSettings>>,
    pub list: Arc<ReloadEngine<Allowlist>>,
    pub sources: BTreeMap<String, SourceState>,
    pub ready: bool,
    pub started_micros: u64,
    pub last: Tally,
    pub history: HistorySettings,
}


/// One event that passed every check, with the token to acknowledge it by.
#[derive(Debug, Clone)]
pub struct Accepted {
    pub token: AckToken,
    pub source: String,
    pub lease: Converted,
}


/// A batch after the checks: what may be stored, and the tokens of what was refused.
#[derive(Debug, Default)]
pub struct Checked {
    pub accepted: Vec<Accepted>,
    pub refused: Vec<AckToken>,
}


pub fn ingest_settings(tenant: &str, nats: &NatsSettings) -> IngestSettings {
    IngestSettings {
        nats_url: nats.url.clone(),
        nats_tls_first: nats.tls_first,
        nats_ca_file: nats.ca_file.clone(),
        nats_credentials_file: nats.credentials_file.clone(),
        nats_user: nats.user.clone(),
        nats_password_file: nats.password_file.clone(),
        nats_stream: EVENTS_STREAM.to_owned(),
        nats_consumer: format!("{CONSUMER_PREFIX}{tenant}"),
        nats_fetch_deadline_ms: nats.fetch_deadline_ms,
        nats_request_timeout_ms: nats.request_timeout_ms,
        nats_ack_wait_ms: nats.ack_wait_ms,
        nats_ping_interval_ms: nats.ping_interval_ms,
        max_batch_messages: nats.max_messages,
        ..IngestSettings::default()
    }
}


pub fn session_target(tenant: &str) -> SessionTarget {
    SessionTarget {
        filter_subject: format!("{EVENTS_SUBJECT_PREFIX}.{tenant}"),
        connection_name: format!("{CONNECTION_PREFIX}{tenant}"),
    }
}


/// The bus settings as the siem-ingest session checks them, and an ack wait that outlasts one fetch and one statement between two progress acknowledgements.
pub fn check_nats(settings: &ServiceSettings, nats: &NatsSettings) -> Result<(), ConfigError> {
    validate_nats_settings(&ingest_settings(&settings.tenant, nats)).map_err(|error| setting_error("nats", &error.to_string()))?;
    let statement_ms = settings.statement_deadline_seconds.saturating_mul(MILLIS_PER_SECOND);
    if !(1..=MAX_HISTORY_BATCH).contains(&nats.max_messages) {
        Err(setting_error("nats.max_messages", "must be between 1 and the history batch size"))
    } else if nats.ack_wait_ms <= nats.fetch_deadline_ms.saturating_add(statement_ms) {
        Err(setting_error(
            "nats.ack_wait_ms",
            "must exceed the fetch deadline plus the statement deadline",
        ))
    } else {
        Ok(())
    }
}


pub fn ingest_state(_settings: &IngestSettings) -> ConfigState {
    ConfigState::new()
}


/// The engine `nats_wiring` reads; the service stores a fresh value in it at the start of every round, so only `fetch_deadline_ms` can change live.
pub fn open_ingest_engine(ingest: IngestSettings, audit: Box<SharedAuditFn>) -> Result<ReloadEngine<IngestSettings>, ConfigError> {
    let context = ReloadContext {
        actor_id: "dhcp".to_owned(),
        tenant: core_audit::tenant::AUDIT_TENANT.to_owned(),
        module: "dhcp".to_owned(),
        target: "nats".to_owned(),
        origin: "nats".to_owned(),
    };
    let loader = move || {
        validate_nats_settings(&ingest)
            .map(|()| ingest.clone())
            .map_err(|error| setting_error("nats", &error.to_string()))
    };
    open_engine(Box::new(loader), ingest_state, Vec::new(), audit, context)
}


/// Stores the settings of this round in the engine the bus session reads, and takes in an edited allowlist; a refused edit keeps the old list (the engine audits it).
pub fn refresh(run: &NatsRun, settings: &ServiceSettings, nats: &NatsSettings) {
    run.ingest.current.store(Arc::new(ingest_settings(&settings.tenant, nats)));
    if matches!(reload(&run.list), ReloadOutcome::Refused { .. }) {
        warn!("dhcp allowlist edit refused, the old list stays");
    }
}


pub fn note(tally: &mut Tally, list: &Allowlist, rejected: &Rejected) {
    *tally.reasons.entry(rejected.refusal).or_insert(0) += 1;
    match rejected.agent.as_deref() {
        Some(agent) if list.agents.contains_key(agent) => {
            *tally.agents.entry(agent.to_owned()).or_default().entry(rejected.refusal).or_insert(0) += 1;
        }
        Some(agent) => {
            tally.unlisted_agents.insert(agent.to_owned());
        }
        None => {}
    }
}


/// The tally as counts only: reasons, listed agents by name, and the number of unlisted agents; other producers' events are normal traffic and never named.
pub fn tally_summary(tally: &Tally) -> String {
    let reasons: Vec<String> = tally
        .reasons
        .iter()
        .filter(|(reason, _count)| **reason != Refusal::OtherProducer)
        .map(|(reason, count)| format!("{reason}={count}"))
        .collect();
    let agents: Vec<String> = tally
        .agents
        .iter()
        .flat_map(|(agent, counts)| {
            counts
                .iter()
                .filter(|(reason, _count)| **reason != Refusal::OtherProducer)
                .map(move |(reason, count)| format!("{agent}:{reason}={count}"))
        })
        .collect();
    let unlisted = tally.unlisted_agents.len();
    format!("{} agents[{}] unlisted_agents={unlisted}", reasons.join(" "), agents.join(" "))
}


/// One `warn!` per round that refused something other than another producer's events: counts only, never an event's text.
pub fn log_tally(tally: &Tally) {
    let named = tally.reasons.keys().any(|reason| *reason != Refusal::OtherProducer);
    if named || tally.ack_failed > 0 {
        let summary = tally_summary(tally);
        let ack_failed = tally.ack_failed;
        warn!(summary, ack_failed, "dhcp events refused");
    }
}


/// Every delivery checked against one allowlist snapshot, in order; a refusal is counted and its token kept for the acknowledgement.
pub fn check_batch(tenant: &str, list: &Allowlist, deliveries: &[Delivery], tally: &mut Tally) -> Checked {
    let mut checked = Checked::default();
    for delivery in deliveries {
        match check_delivery(tenant, list, delivery) {
            Ok((source, lease)) => checked.accepted.push(Accepted {
                token: delivery.token,
                source,
                lease,
            }),
            Err(rejected) => {
                note(tally, list, &rejected);
                checked.refused.push(delivery.token);
            }
        }
    }
    checked
}


/// The accepted events against a newer allowlist: the agent and the prefix again; an event that no longer passes is refused alone.
pub fn recheck(list: &Allowlist, accepted: Vec<Accepted>, tally: &mut Tally) -> Checked {
    let mut checked = Checked::default();
    for event in accepted {
        match check_prefix(list, &event.source, &event.lease) {
            Ok(()) => checked.accepted.push(event),
            Err(refusal) => {
                note(
                    tally,
                    list,
                    &Rejected {
                        refusal,
                        agent: Some(event.source.clone()),
                    },
                );
                checked.refused.push(event.token);
            }
        }
    }
    checked
}


pub fn by_source(accepted: Vec<Accepted>) -> BTreeMap<String, Vec<Accepted>> {
    accepted.into_iter().fold(BTreeMap::new(), |mut groups, event| {
        groups.entry(event.source.clone()).or_default().push(event);
        groups
    })
}


/// True for a statement refused for the data of one event; connection, deadline and resource failures are not.
pub fn data_class(error: &PgError) -> bool {
    match error {
        PgError::Server { code, .. } => code == RAISE_STATE || DATA_CLASSES.iter().any(|class| code.starts_with(class)),
        _ => false,
    }
}


pub fn round_data_class(error: &RoundError) -> bool {
    match error {
        RoundError::History(HistoryError::Pg(source)) | RoundError::Pg(source) | RoundError::Alerts(StoreError::Pg(source)) => data_class(source),
        _ => false,
    }
}


/// Runs a bus call on its own thread: the bus link blocks on a runtime of its own, which a thread of this runtime may not do.
pub fn on_thread<Output: Send>(work: impl FnOnce() -> Output + Send) -> Result<Output, RoundError> {
    std::thread::scope(|scope| scope.spawn(work).join()).map_err(|_panic| RoundError::NatsPanic)
}


pub fn fetch_deliveries(run: &mut NatsRun, max: usize) -> Result<Vec<Delivery>, RoundError> {
    let fetch = &mut run.wiring.fetch;
    on_thread(|| fetch(max))?.map_err(RoundError::Nats)
}


/// Acknowledges every token and answers how many acknowledgements failed (those events are redelivered and collapse on their lease key).
pub fn ack_tokens(run: &NatsRun, tokens: &[AckToken]) -> usize {
    let ack = &run.wiring.ack;
    on_thread(|| tokens.iter().filter(|token| ack(**token, AckAction::Ack).is_err()).count()).unwrap_or(tokens.len())
}


/// Restarts the server's ack wait for every message still held, before a statement that may be slow; a failure is logged.
pub fn progress(run: &NatsRun) {
    let beat = Arc::clone(&run.wiring.progress);
    let sent = on_thread(move || beat());
    if !matches!(sent, Ok(Ok(()))) {
        warn!("dhcp progress acknowledgement failed");
    }
}


/// What the history kept of the events of one source, and the tokens of those whose data it refused.
#[derive(Debug, Default)]
pub struct Stored {
    pub kept: Vec<Accepted>,
    pub refused: Vec<AckToken>,
}


fn add_stored(report: &mut RoundReport, counts: &HistoryCounts) {
    report.history.inserted += counts.inserted;
    report.history.extended += counts.extended;
}


/// Stores one lease alone; `None` when the store refused its data, any other failure is returned.
pub async fn store_alone(
    exec: Executor<'_, '_>,
    scope: &TenantScope,
    source: &str,
    (history, now): (&HistorySettings, i64),
    lease: &Converted,
) -> Result<Option<HistoryCounts>, RoundError> {
    match store_history(exec, scope, source, history, now, std::slice::from_ref(lease)).await {
        Ok(counts) => Ok(Some(counts)),
        Err(HistoryError::Pg(failure)) if data_class(&failure) => Ok(None),
        Err(other) => Err(RoundError::from(other)),
    }
}


pub fn count_refused(tally: &mut Tally, list: &Allowlist, source: &str) {
    tally.store_refused += 1;
    let rejected = Rejected {
        refusal: Refusal::StoreRefused,
        agent: Some(source.to_owned()),
    };
    note(tally, list, &rejected);
    error!(class = "data", "dhcp event refused by the store, acknowledged and counted");
}


/// One event per statement, in the same round: the events the store refuses are counted, the others kept.
pub async fn isolate_store(
    exec: Executor<'_, '_>,
    (scope, list, now): (&TenantScope, &Allowlist, i64),
    run: &mut NatsRun,
    (source, events): (&str, Vec<Accepted>),
    report: &mut RoundReport,
) -> Result<Stored, RoundError> {
    let mut stored = Stored::default();
    for event in events {
        progress(run);
        match store_alone(exec, scope, source, (&run.history, now), &event.lease).await? {
            Some(counts) => {
                add_stored(report, &counts);
                stored.kept.push(event);
            }
            None => {
                count_refused(&mut run.last, list, source);
                stored.refused.push(event.token);
            }
        }
    }
    Ok(stored)
}


/// The history of one source: the whole group first, one event at a time when the store refuses the data of the group.
pub async fn store_leases(
    exec: Executor<'_, '_>,
    commit: Commit<'_>,
    run: &mut NatsRun,
    (source, events): (&str, Vec<Accepted>),
    report: &mut RoundReport,
) -> Result<Stored, RoundError> {
    let (scope, _known, list, now) = commit;
    progress(run);
    let leases: Vec<Converted> = events.iter().map(|event| event.lease.clone()).collect();
    match store_history(exec, scope, source, &run.history, now, &leases).await {
        Ok(counts) => {
            add_stored(report, &counts);
            Ok(Stored {
                kept: events,
                refused: Vec::new(),
            })
        }
        Err(HistoryError::Pg(failure)) if data_class(&failure) => isolate_store(exec, (scope, list, now), run, (source, events), report).await,
        Err(other) => Err(RoundError::from(other)),
    }
}


pub fn add_alerts(report: &mut RoundReport, done: &AlertsDone) {
    report.alerts += done.alerts;
    report.loss_alerts += done.loss_alerts;
    report.inserted += done.inserted;
}


/// The alert step of one source over `leases`; its waiting list and loss-alert key are the source's own.
pub async fn source_alerts(
    exec: Executor<'_, '_>,
    (scope, known, now): (&TenantScope, &KnownDevices, i64),
    run: &mut NatsRun,
    (source, leases): (&str, Vec<Converted>),
) -> Result<AlertsDone, RoundError> {
    let started_micros = run.started_micros;
    let state = run.sources.entry(source.to_owned()).or_default();
    let mut view = Follower {
        pending: leases,
        waiting: take(&mut state.waiting),
        key: RoundKey {
            path_digest: source.to_owned(),
            lease_file: source.to_owned(),
            started_micros,
            round: state.round,
        },
        ..Follower::default()
    };
    let outcome = alert_step(exec, scope, known, &mut view, now).await;
    state.waiting = view.waiting;
    state.round = view.key.round;
    outcome
}


/// One event per alert step, in the same round: an event whose data the store refuses is counted and acknowledged, any other failure is returned.
pub async fn isolate_alerts(
    exec: Executor<'_, '_>,
    commit: Commit<'_>,
    run: &mut NatsRun,
    (source, events): (&str, Vec<Accepted>),
    report: &mut RoundReport,
) -> Result<Vec<AckToken>, RoundError> {
    let (scope, known, list, now) = commit;
    let mut tokens = Vec::new();
    for event in events {
        progress(run);
        match source_alerts(exec, (scope, known, now), run, (source, vec![event.lease.clone()])).await {
            Ok(done) => add_alerts(report, &done),
            Err(each) if round_data_class(&each) => count_refused(&mut run.last, list, source),
            Err(each) => Err(each)?,
        }
        tokens.push(event.token);
    }
    Ok(tokens)
}


/// The alerts of the events the history kept; the tokens answered are the ones to acknowledge.
pub async fn alert_leases(
    exec: Executor<'_, '_>,
    commit: Commit<'_>,
    run: &mut NatsRun,
    (source, events): (&str, Vec<Accepted>),
    report: &mut RoundReport,
) -> Result<Vec<AckToken>, RoundError> {
    let (scope, known, _list, now) = commit;
    progress(run);
    let leases: Vec<Converted> = events.iter().map(|event| event.lease.clone()).collect();
    match source_alerts(exec, (scope, known, now), run, (source, leases)).await {
        Ok(done) => {
            add_alerts(report, &done);
            Ok(events.iter().map(|event| event.token).collect())
        }
        Err(failure) if round_data_class(&failure) => isolate_alerts(exec, commit, run, (source, events), report).await,
        Err(failure) => Err(failure),
    }
}


/// The history then the alerts of one source; the answer is every token that may be acknowledged now.
pub async fn commit_source(
    exec: Executor<'_, '_>,
    commit: Commit<'_>,
    run: &mut NatsRun,
    (source, events): (&str, Vec<Accepted>),
    report: &mut RoundReport,
) -> Result<Vec<AckToken>, RoundError> {
    let stored = store_leases(exec, commit, run, (source, events), report).await?;
    let tokens = alert_leases(exec, commit, run, (source, stored.kept), report).await?;
    Ok(tokens.into_iter().chain(stored.refused).collect())
}


/// Acknowledges tokens and counts the failures in the round's tally.
pub fn acknowledge(run: &mut NatsRun, tokens: &[AckToken]) {
    let failed = ack_tokens(run, tokens);
    run.last.ack_failed += failed;
}


/// Re-reads the allowlist just before the store: a newer one means the batch is checked again against it and nothing is stored first.
pub async fn commit_batch(
    exec: Executor<'_, '_>,
    (scope, known, now): (&TenantScope, &KnownDevices, i64),
    run: &mut NatsRun,
    (snapshot, accepted): (Arc<Allowlist>, Vec<Accepted>),
    report: &mut RoundReport,
) -> Result<(), RoundError> {
    let fresh = current_config(&run.list);
    let checked = if Arc::ptr_eq(&snapshot, &fresh) {
        Checked {
            accepted,
            refused: Vec::new(),
        }
    } else {
        recheck(&fresh, accepted, &mut run.last)
    };
    acknowledge(run, &checked.refused);
    report.leases += checked.accepted.len();
    for (source, events) in by_source(checked.accepted) {
        let tokens = commit_source(exec, (scope, known, &fresh, now), run, (&source, events), report).await?;
        acknowledge(run, &tokens);
    }
    Ok(())
}


/// One fetched batch: the checks against one snapshot, the refused acknowledged at once, the rest committed.
pub async fn process_batch(
    exec: Executor<'_, '_>,
    context: (&TenantScope, &KnownDevices, &str, i64),
    run: &mut NatsRun,
    deliveries: &[Delivery],
    report: &mut RoundReport,
) -> Result<(), RoundError> {
    let (scope, known, tenant, now) = context;
    let snapshot = current_config(&run.list);
    let checked = check_batch(tenant, &snapshot, deliveries, &mut run.last);
    acknowledge(run, &checked.refused);
    commit_batch(exec, (scope, known, now), run, (snapshot, checked.accepted), report).await
}


/// One fetch and its batch; the answer is the number of messages the fetch returned.
pub async fn fetch_and_process(
    exec: Executor<'_, '_>,
    context: (&TenantScope, &KnownDevices, &str, i64),
    run: &mut NatsRun,
    (max, report): (usize, &mut RoundReport),
) -> Result<usize, RoundError> {
    let deliveries = fetch_deliveries(run, max)?;
    run.ready = true;
    process_batch(exec, context, run, &deliveries, report).await?;
    Ok(deliveries.len())
}


pub fn bus_failed(failure: &Option<RoundError>) -> bool {
    matches!(failure, Some(RoundError::Nats(_) | RoundError::NatsPanic))
}


/// One round of the `nats` mode: batches are fetched until one comes back short or `MAX_FETCHES_PER_ROUND` is reached (then the next round starts without the pause).
pub async fn nats_round(
    exec: Executor<'_, '_>,
    (scope, known): (&TenantScope, &KnownDevices),
    run: &mut NatsRun,
    follower: &mut Follower,
    (settings, nats, now): (&ServiceSettings, &NatsSettings, i64),
) -> Result<RoundReport, RoundError> {
    refresh(run, settings, nats);
    run.history = retained(settings.retention_days);
    run.last = Tally::default();
    let mut report = RoundReport::default();
    let (mut fetches, mut fetched, mut failure) = (0, nats.max_messages, None);
    while failure.is_none() && fetches < MAX_FETCHES_PER_ROUND && fetched >= nats.max_messages {
        fetches += 1;
        let context = (scope, known, settings.tenant.as_str(), now);
        match fetch_and_process(exec, context, run, (nats.max_messages, &mut report)).await {
            Ok(count) => fetched = count,
            Err(error) => failure = Some(error),
        }
    }
    let class = if bus_failed(&failure) { SOURCE_NATS_DOWN } else { SOURCE_OK };
    follower.source = next_source(follower.source, class);
    follower.behind = failure.is_none() && fetches >= MAX_FETCHES_PER_ROUND && fetched >= nats.max_messages;
    if follower.behind {
        warn!(fetches, "dhcp consumer behind, the next round starts without the pause");
    }
    log_tally(&run.last);
    failure.map_or(Ok(report), Err)
}


/// Opens the two engines and the bus link; nothing connects before the first fetch.
pub fn open_run(
    settings: &ServiceSettings,
    nats: &NatsSettings,
    link: LinkFn,
    audits: (Box<SharedAuditFn>, Box<SharedAuditFn>),
) -> Result<NatsRun, Box<dyn Error>> {
    let ingest = Arc::new(open_ingest_engine(ingest_settings(&settings.tenant, nats), audits.0)?);
    let list = Arc::new(open_allowlist(&nats.sources_file, audits.1)?);
    let wiring = link(Arc::clone(&ingest), session_target(&settings.tenant))?;
    let started = OffsetDateTime::now_utc().unix_timestamp_nanos() / NANOS_PER_MICRO;
    Ok(NatsRun {
        wiring,
        ingest,
        list,
        sources: BTreeMap::new(),
        ready: false,
        started_micros: micros_since_epoch(started),
        last: Tally::default(),
        history: HistorySettings::default(),
    })
}


/// The link production uses: siem-ingest's lazily opened session on a runtime of its own.
pub fn production_link(settings: Arc<ReloadEngine<IngestSettings>>, target: SessionTarget) -> Result<Wiring, NatsError> {
    nats_wiring_with(settings, checked_multi_thread_runtime, target)
}


/// Drops the run on a thread of its own: the bus link owns a runtime, which may not be dropped inside another runtime.
pub fn close_run(run: NatsRun) {
    std::thread::scope(|scope| {
        scope.spawn(move || drop(run));
    });
}


/// Owns the run of a service: dropping it closes the bus link on a thread of its own, whatever path ends the start.
#[derive(Default)]
pub struct BusGuard(pub Option<NatsRun>);


impl Drop for BusGuard {
    fn drop(&mut self) {
        self.0.take().into_iter().for_each(close_run);
    }
}
