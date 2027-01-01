//! The `ostyr-dhcp` service: follows Kea's lease file, stores the lease history and raises the unknown-device alerts of one tenant.

use crate::alerting::{advance_cursor, lookup_batch, micros_of, path_digest, plan_alerts, store_unknown_device_alerts, RoundKey};
use crate::cursor::{MIGRATIONS as CURSOR_MIGRATIONS, MIGRATION_NAMESPACE as CURSOR_NAMESPACE};
use crate::error::{KeaError, RoundError, ServeError};
use crate::follow::{malformed_summary, poll, Counts, FollowState, Limits};
use crate::heartbeat::{
    conclude_round, initial_beat, next_pause, next_source, note_connect, pause_beating, prepare_heartbeat, recording, reset_round, source_class,
    SourceHealth,
};
use crate::history::{
    retained, store_history, stored_leases, HistoryCounts, HistorySettings, DEFAULT_RETENTION_DAYS, LOCAL_SOURCE, MAX_RETENTION_DAYS,
};
use crate::ingest::{check_nats, nats_round, open_run, production_link, BusGuard, NatsRun, NatsSettings};
use crate::row::{normalise_mac, Converted};
use crate::signals::{production_spawn, signal_stoppers, stop_sources, watch_stopper, EarlyReloads, Reloaders};
use crate::types::{InterruptWait, LinkFn, ReloadSpawn, WaitFn};
use alerts::pg::pg_executor;
use alerts::store::{MIGRATIONS as ALERT_MIGRATIONS, MIGRATION_NAMESPACE as ALERT_NAMESPACE};
use core_audit::error::AuditError;
use core_audit::log::{append_declared, open_file_log, AuditLog};
use core_audit::tenant::AUDIT_TENANT;
use core_config::error::ConfigError;
use core_config::heartbeat::{round_start, RoundRecord};
use core_config::load::load_file;
use core_config::parse::read_bytes_capped;
use core_config::reload::{check_watched_files, current_config, open_engine, ReloadContext, ReloadEngine, RELOAD_DECLARED_KEYS};
use core_config::types::{ConfigState, LoaderFn, SharedAuditFn};
use core_pg::connect::connect;
use core_pg::migrate::migrate;
use core_pg::scope::{tenant_scope, TenantScope};
use core_pg::settings::{load_settings as load_pg_settings, PgSettings};
use ecs_normalise::suricata::clean;
use serde::de::Error as _;
use serde::{Deserialize, Deserializer};
use serde_json::Number;
use siem_ingest::logging::build_subscriber;
use std::collections::BTreeSet;
use std::error::Error;
use std::fs::File;
use std::future::Future;
use std::io::{stderr, Write};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use time::OffsetDateTime;
use tokio::sync::oneshot;
use tracing::{error, info, warn};


const MODULE: &str = "dhcp";


const SETTINGS_REQUEST: &str = "settings";


const KNOWN_REQUEST: &str = "known-devices";


const NANOS_PER_MICRO: i128 = 1_000;


pub const MAX_ROUNDS: usize = 10_000_000;


pub const EXIT_ROUND_CAP: u8 = 3;


pub const MAX_INTERRUPTS_COUNTED: u64 = u64::MAX;


pub const STOPPING_REASON: &str = "the service is stopping, no reload is applied";


pub const MIN_INTERVAL_SECONDS: u64 = 10;


pub const MAX_INTERVAL_SECONDS: u64 = 3_600;


pub const MAX_DEADLINE_SECONDS: u64 = 600;


pub const MAX_KNOWN_BYTES: u64 = 2_097_152;


pub const MAX_KNOWN_MACS: usize = 100_000;


const FIRST_PRINTABLE: u8 = 0x20;


const LAST_PRINTABLE: u8 = 0x7E;


const LINE_FEED: u8 = b'\n';


/// Start-only: `tenant` and every path. Live: the interval, the statement deadline and the retention.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceSettings {
    pub tenant: String,
    pub pg_settings: PathBuf,
    #[serde(default)]
    pub lease_file: Option<PathBuf>,
    #[serde(default)]
    pub nats: Option<NatsSettings>,
    pub known_file: PathBuf,
    pub audit_file: PathBuf,
    #[serde(default)]
    pub heartbeat_file: Option<PathBuf>,
    pub interval_seconds: u64,
    pub statement_deadline_seconds: u64,
    #[serde(default = "default_retention_days", deserialize_with = "plain_days")]
    pub retention_days: u32,
}


pub fn default_retention_days() -> u32 {
    DEFAULT_RETENTION_DAYS
}


/// A plain whole number: a quoted one is text and refused, which `u32` alone would read as a number.
pub fn plain_days<'de, Source: Deserializer<'de>>(source: Source) -> Result<u32, Source::Error> {
    let number = Number::deserialize(source)?;
    number
        .as_u64()
        .and_then(|days| u32::try_from(days).ok())
        .ok_or_else(|| Source::Error::custom("must be a whole number of days"))
}


/// The MACs the CMDB knows, in the ECS form.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KnownDevices {
    pub macs: BTreeSet<String>,
}


/// What the reader holds between two rounds: its position, its counts the leases read but not yet stored, and the leases whose unknown MAC waits for an alert.
#[derive(Debug, Default)]
pub struct Follower {
    pub state: FollowState,
    pub counts: Counts,
    pub pending: Vec<Converted>,
    pub unstored: Vec<Converted>,
    pub waiting: Vec<Converted>,
    pub key: RoundKey,
    pub source: SourceHealth,
    pub behind: bool,
    pub history: HistorySettings,
}


/// What one round stored.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RoundReport {
    pub leases: usize,
    pub history: HistoryCounts,
    pub alerts: usize,
    pub loss_alerts: usize,
    pub inserted: usize,
}


pub fn setting_error(field: &str, reason: &str) -> ConfigError {
    ConfigError::WatchedFile {
        file: format!("settings.{field}"),
        reason: reason.to_owned(),
    }
}


pub fn within(field: &str, value: u64, low: u64, high: u64) -> Result<(), ConfigError> {
    if (low..=high).contains(&value) {
        Ok(())
    } else {
        Err(setting_error(field, &format!("must be between {low} and {high}")))
    }
}


pub fn validate_settings(settings: &ServiceSettings) -> Result<(), ConfigError> {
    tenant_scope(&settings.tenant).map_err(|_refused| setting_error("tenant", "is not a valid tenant name"))?;
    within("interval_seconds", settings.interval_seconds, MIN_INTERVAL_SECONDS, MAX_INTERVAL_SECONDS)?;
    within("statement_deadline_seconds", settings.statement_deadline_seconds, 1, MAX_DEADLINE_SECONDS)?;
    within("retention_days", u64::from(settings.retention_days), 1, u64::from(MAX_RETENTION_DAYS))?;
    match (&settings.lease_file, &settings.nats) {
        (Some(_file), None) => Ok(()),
        (None, Some(nats)) => check_nats(settings, nats),
        _ => Err(setting_error("lease_file", "exactly one of lease_file and nats must be set")),
    }
}


/// Everything except the three live values must equal the start-up snapshot.
pub fn start_only_changed(baseline: &ServiceSettings, current: &ServiceSettings) -> bool {
    let same_live = ServiceSettings {
        interval_seconds: baseline.interval_seconds,
        statement_deadline_seconds: baseline.statement_deadline_seconds,
        retention_days: baseline.retention_days,
        nats: current.nats.as_ref().map(|found| NatsSettings {
            fetch_deadline_ms: baseline.nats.as_ref().map_or(found.fetch_deadline_ms, |first| first.fetch_deadline_ms),
            ..found.clone()
        }),
        ..current.clone()
    };
    same_live != *baseline
}


pub fn load_settings(file: &Path) -> Result<ServiceSettings, ConfigError> {
    let settings: ServiceSettings = load_file(file)?;
    validate_settings(&settings)?;
    Ok(settings)
}


pub fn settings_state(settings: &ServiceSettings) -> ConfigState {
    [
        ("tenant", settings.tenant.clone()),
        ("pg_settings", settings.pg_settings.display().to_string()),
        (
            "lease_file",
            settings.lease_file.as_ref().map_or_else(String::new, |path| path.display().to_string()),
        ),
        ("nats", settings.nats.as_ref().map_or_else(String::new, |nats| format!("{nats:?}"))),
        ("known_file", settings.known_file.display().to_string()),
        ("audit_file", settings.audit_file.display().to_string()),
        (
            "heartbeat_file",
            settings
                .heartbeat_file
                .as_ref()
                .map_or_else(String::new, |path| path.display().to_string()),
        ),
        ("interval_seconds", settings.interval_seconds.to_string()),
        ("statement_deadline_seconds", settings.statement_deadline_seconds.to_string()),
        ("retention_days", settings.retention_days.to_string()),
    ]
    .into_iter()
    .map(|(key, value)| (key.to_owned(), value))
    .collect()
}


pub fn settings_loader(file: PathBuf, baseline: ServiceSettings) -> Box<LoaderFn<ServiceSettings>> {
    Box::new(move || {
        let current = load_settings(&file)?;
        if start_only_changed(&baseline, &current) {
            Err(setting_error(
                "start-only",
                "tenant and every path are read at start only, restart the service to change them",
            ))
        } else {
            Ok(current)
        }
    })
}


fn context_for(target: &Path, request: &str) -> ReloadContext {
    ReloadContext {
        actor_id: MODULE.to_owned(),
        tenant: AUDIT_TENANT.to_owned(),
        module: MODULE.to_owned(),
        target: target.display().to_string(),
        origin: request.to_owned(),
    }
}


/// The baseline is the one read of the settings file the caller already made.
pub fn open_service_settings_from(
    file: &Path,
    baseline: ServiceSettings,
    audit: Box<SharedAuditFn>,
) -> Result<ReloadEngine<ServiceSettings>, ConfigError> {
    open_engine(
        settings_loader(file.to_path_buf(), baseline),
        settings_state,
        Vec::new(),
        audit,
        context_for(file, SETTINGS_REQUEST),
    )
}


fn known_error(file: &str, reason: &str) -> ConfigError {
    ConfigError::WatchedFile {
        file: file.to_owned(),
        reason: reason.to_owned(),
    }
}


fn printable(byte: u8) -> bool {
    byte == LINE_FEED || (FIRST_PRINTABLE..=LAST_PRINTABLE).contains(&byte)
}


/// One MAC per line in any form `normalise_mac` reads, blank lines allowed; a byte outside printable ASCII and line feed refuses the file.
pub fn parse_known(bytes: Vec<u8>, file: &str) -> Result<KnownDevices, ConfigError> {
    if bytes.iter().copied().all(printable) {
        let text: String = bytes.into_iter().map(char::from).collect();
        let macs = text
            .lines()
            .enumerate()
            .filter(|(_number, line)| !line.is_empty())
            .try_fold(BTreeSet::new(), |mut found, (number, line)| {
                let mac = normalise_mac(line).ok_or_else(|| known_error(file, &format!("line {} is not a MAC address", number + 1)))?;
                found.insert(mac);
                Ok::<BTreeSet<String>, ConfigError>(found)
            })?;
        if macs.len() > MAX_KNOWN_MACS {
            Err(known_error(file, &format!("holds more than {MAX_KNOWN_MACS} devices")))
        } else {
            Ok(KnownDevices { macs })
        }
    } else {
        Err(known_error(file, "only printable ASCII and line feeds are allowed"))
    }
}


pub fn load_known(path: &Path) -> Result<KnownDevices, ConfigError> {
    parse_known(read_bytes_capped(path, MAX_KNOWN_BYTES)?, &path.display().to_string())
}


pub fn known_state(known: &KnownDevices) -> ConfigState {
    known.macs.iter().map(|mac| (format!("mac:{mac}"), "known".to_owned())).collect()
}


pub fn open_known(path: &Path, audit: Box<SharedAuditFn>) -> Result<ReloadEngine<KnownDevices>, ConfigError> {
    check_watched_files(&[path.display().to_string()])?;
    let file = path.to_path_buf();
    open_engine(
        Box::new(move || load_known(&file)),
        known_state,
        Vec::new(),
        audit,
        context_for(path, KNOWN_REQUEST),
    )
}


/// The audit of every reload: once `stopping` is set it writes nothing and fails, so a reload after the interrupt is refused, never applied or audited.
pub fn reload_audit(log: &Arc<AuditLog<File>>, stopping: &Arc<AtomicBool>) -> Box<SharedAuditFn> {
    let owned = Arc::clone(log);
    let switch = Arc::clone(stopping);
    Box::new(move |entry| {
        if switch.load(Ordering::SeqCst) {
            Err(AuditError::Io(std::io::Error::other(STOPPING_REASON)))
        } else {
            append_declared(&owned, entry, &RELOAD_DECLARED_KEYS)
        }
    })
}


/// Reads the lease file once; whatever it read is kept pending even when the read then fails, because its offset has moved.
pub fn collect(path: &Path, follower: &mut Follower, limits: &Limits) -> Result<(), RoundError> {
    let mut out = Vec::new();
    let absent_before = follower.counts.absent;
    let polled = poll(path, &mut follower.state, limits, &mut follower.counts, &mut out);
    follower.source = next_source(follower.source, source_class(&polled, follower.counts.absent > absent_before));
    follower.pending.extend(out);
    match polled {
        Err(KeaError::NotRegular) => {
            follower.counts.refused += 1;
            warn!("the lease path is not a regular file, refused");
            Ok(())
        }
        other => other.map_err(RoundError::from),
    }
}


/// What the alert step of a round stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlertsDone {
    pub alerts: usize,
    pub loss_alerts: usize,
    pub inserted: usize,
}


/// The lookup, the plan and the inserts for `waiting` then `pending`; on success `waiting` and the round key move, on any failure nothing moves.
pub async fn alert_step(
    exec: alerts::types::Executor<'_, '_>,
    scope: &TenantScope,
    known: &KnownDevices,
    follower: &mut Follower,
    now: i64,
) -> Result<AlertsDone, RoundError> {
    let batch: Vec<Converted> = follower.waiting.iter().chain(follower.pending.iter()).cloned().collect();
    let lookup = lookup_batch(exec, scope, &batch, &known.macs, !follower.waiting.is_empty()).await;
    if lookup.failed {
        Err(RoundError::LookupFailed)
    } else {
        let skipped: BTreeSet<String> = known.macs.union(&lookup.skip).cloned().collect();
        let plan = plan_alerts(
            scope,
            &batch,
            &skipped,
            micros_of(now),
            (&lookup.scan_order, &lookup.deferred),
            &follower.key,
        );
        let device_inserted = store_unknown_device_alerts(exec, scope, &plan.alerts).await?;
        let loss_stored = store_unknown_device_alerts(exec, scope, plan.loss.as_slice()).await?;
        log_unstored_loss(plan.dropped, plan.loss.is_some(), loss_stored);
        advance_cursor(exec, scope, &lookup).await;
        follower.waiting = plan.waiting;
        follower.key.round += 1;
        Ok(AlertsDone {
            alerts: plan.alerts.len(),
            loss_alerts: loss_stored,
            inserted: device_inserted + loss_stored,
        })
    }
}


/// One round: history, then alerts even if the history failed (its leases wait in `unstored`, never alerted twice); `now` is Unix seconds.
pub async fn run_round(
    exec: alerts::types::Executor<'_, '_>,
    scope: &TenantScope,
    known: &KnownDevices,
    follower: &mut Follower,
    (path, limits, now): (&Path, &Limits, i64),
) -> Result<RoundReport, RoundError> {
    let retrying = !follower.unstored.is_empty();
    if follower.pending.is_empty() && !retrying {
        collect(path, follower, limits)?;
    }
    if follower.pending.is_empty() && follower.waiting.is_empty() && !retrying {
        Ok(RoundReport::default())
    } else {
        let to_store = if retrying { &follower.unstored } else { &follower.pending };
        let history = store_history(exec, scope, LOCAL_SOURCE, &follower.history, now, to_store).await;
        let alerted = alert_step(exec, scope, known, follower, now).await;
        let leases = follower.pending.len();
        match (history, alerted) {
            (Ok(stored), Ok(done)) => {
                follower.unstored.clear();
                follower.pending.clear();
                Ok(RoundReport {
                    leases,
                    history: stored,
                    alerts: done.alerts,
                    loss_alerts: done.loss_alerts,
                    inserted: done.inserted,
                })
            }
            (Ok(_stored), Err(failure)) => {
                follower.unstored.clear();
                Err(failure)
            }
            (Err(failure), Ok(_done)) => {
                follower.unstored.append(&mut follower.pending);
                warn_unstored(follower.unstored.len());
                Err(RoundError::from(failure))
            }
            (Err(failure), Err(_refused)) => Err(RoundError::from(failure)),
        }
    }
}


/// The leases the history refused stay in memory, at most one poll, and are stored first next round.
pub fn warn_unstored(unstored: usize) {
    warn!(unstored, "dhcp history failed, the alerts ran, the leases wait for the history");
}


/// A planned loss alert the insert did not store (its id already exists) is an error naming the dropped count, never silent.
pub fn log_unstored_loss(dropped: usize, planned: bool, stored: usize) {
    if planned && stored == 0 {
        error!(dropped, "dhcp loss alert not stored, its id already exists");
    }
}


pub fn log_round(outcome: &Result<RoundReport, RoundError>) {
    match outcome {
        Ok(report) => {
            let (leases, stored, alerts, inserted) = (report.leases, stored_leases(&report.history), report.alerts, report.inserted);
            let loss_alerts = report.loss_alerts;
            info!(leases, stored, alerts, loss_alerts, inserted, "dhcp round done");
        }
        Err(error) => warn!(%error, "dhcp round failed, the leases are retried"),
    }
}


/// What one round added to the follower's counts.
pub fn counts_delta(before: &Counts, after: &Counts) -> Counts {
    Counts {
        evicted: after.evicted.saturating_sub(before.evicted),
        restarts: after.restarts.saturating_sub(before.restarts),
        absent: after.absent.saturating_sub(before.absent),
        refused: after.refused.saturating_sub(before.refused),
        unrecovered: after.unrecovered.saturating_sub(before.unrecovered),
        beyond_seen: after.beyond_seen.saturating_sub(before.beyond_seen),
        malformed: after
            .malformed
            .iter()
            .map(|(kind, number)| (kind.clone(), number.saturating_sub(before.malformed.get(kind).copied().unwrap_or(0))))
            .filter(|(_kind, added)| *added > 0)
            .collect(),
        ..Counts::default()
    }
}


/// One fixed-text warning per round while the lease file is absent, and one warning naming every non-zero count of the round.
pub fn log_counts(delta: &Counts) {
    if delta.absent > 0 {
        warn!("the lease file is absent");
    }
    let malformed = malformed_summary(delta);
    let (refused, evicted, unrecovered, beyond_seen, restarts) = (delta.refused, delta.evicted, delta.unrecovered, delta.beyond_seen, delta.restarts);
    if refused + evicted + unrecovered + beyond_seen + restarts > 0 || !malformed.is_empty() {
        let summary = format!(
            "refused={refused} evicted={evicted} unrecovered={unrecovered} beyond_seen={beyond_seen} restarts={restarts} malformed={malformed}"
        );
        warn!(summary, "dhcp round counts");
    }
}


pub fn pause(duration: Duration) -> Pin<Box<dyn Future<Output = ()>>> {
    Box::pin(tokio::time::sleep(duration))
}


/// Says what an interrupt does: the first stops the service after the round in flight, any later one changes nothing.
pub fn announce(name: &'static str, first: Option<oneshot::Sender<()>>) {
    match first {
        Some(sender) => {
            let sent = sender.send(()).is_ok();
            info!(name, sent, "interrupt received, stopping after the round in flight if there is one");
        }
        None => warn!(name, "second interrupt ignored, stopping after the round in flight if there is one"),
    }
}


/// The `count`th interrupt: the first releases `pending`, a later one is logged by name when `count` is a power of two, and always counted.
pub fn announce_counted(name: &'static str, count: u64, pending: &mut Option<oneshot::Sender<()>>) {
    if pending.is_some() || count.is_power_of_two() {
        announce(name, pending.take());
    }
}


/// Hears up to `limit` interrupts: the first releases `first`, the 2nd, 4th, 8th and so on are logged and ignored, the others only counted.
#[cfg(unix)]
pub async fn announce_interrupts(
    mut terminate: tokio::signal::unix::Signal,
    mut interrupt: tokio::signal::unix::Signal,
    first: oneshot::Sender<()>,
    limit: u64,
) {
    let mut pending = Some(first);
    for count in 1..=limit {
        let name = tokio::select! {
            _ = terminate.recv() => "SIGTERM",
            _ = interrupt.recv() => "SIGINT",
        };
        announce_counted(name, count, &mut pending);
    }
}


/// Completes on the first SIGINT or SIGTERM; both handlers are installed when this returns, and a task logs every later one by name.
#[cfg(unix)]
pub fn termination() -> std::io::Result<InterruptWait> {
    use tokio::signal::unix::{signal, SignalKind};
    let terminate = signal(SignalKind::terminate())?;
    let interrupt = signal(SignalKind::interrupt())?;
    let (first_sender, first_receiver) = oneshot::channel();
    tokio::spawn(announce_interrupts(terminate, interrupt, first_sender, MAX_INTERRUPTS_COUNTED));
    Ok(Box::pin(async move { first_receiver.await.map_err(std::io::Error::other) }))
}


pub fn exit_code(result: &Result<(), ServeError>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(ServeError::RoundCap { .. }) => ExitCode::from(EXIT_ROUND_CAP),
        Err(_) => ExitCode::FAILURE,
    }
}


/// `early` holds the SIGHUP streams `main` registered before this runs, as the interrupt wait holds SIGINT and SIGTERM.
pub async fn run(arguments: &[String], interrupt: InterruptWait, early: EarlyReloads) -> Result<(), ServeError> {
    let settings_file = match arguments {
        [file] => Ok(file),
        _ => Err(ServeError::Usage),
    }?;
    install_logging(production_writer, std::env::var(RUST_LOG).ok().as_deref())?;
    start(Path::new(settings_file), MAX_ROUNDS, interrupt, (early, production_link)).await
}


pub const RUST_LOG: &str = "RUST_LOG";


pub const DEFAULT_LOG_DIRECTIVES: &str = "info";


pub fn production_writer() -> Box<dyn Write> {
    Box::new(stderr())
}


/// The one subscriber of the binary: `build_subscriber` drops the `async_nats` target, which logs peer text raw and unbounded.
pub fn install_logging(writer: fn() -> Box<dyn Write>, directives: Option<&str>) -> Result<(), ServeError> {
    let subscriber =
        build_subscriber(writer, Some(directives.unwrap_or(DEFAULT_LOG_DIRECTIVES))).map_err(|error| ServeError::Failed(Box::new(error)))?;
    tracing::subscriber::set_global_default(subscriber).map_err(|error| ServeError::Failed(Box::new(error)))
}


/// The entry `run` calls: `link` builds the event-bus link of the `nats` mode (production: `production_link`).
pub async fn start(settings_file: &Path, rounds: usize, interrupt: InterruptWait, (early, link): (EarlyReloads, LinkFn)) -> Result<(), ServeError> {
    start_with_link(settings_file, rounds, (interrupt, pause), (early, link)).await
}


async fn migrate_all(pg: &PgSettings, deadline: Duration) -> Result<(), Box<dyn Error>> {
    let client = connect(pg).await?;
    migrate(&client, ALERT_NAMESPACE, &ALERT_MIGRATIONS, deadline).await?;
    migrate(&client, CURSOR_NAMESPACE, &CURSOR_MIGRATIONS, deadline).await?;
    Ok(())
}


/// Opens the two file watches, then the two SIGHUP threads, into `sources`; a failure leaves what already runs there, and dropping it stops it.
pub fn open_sources(
    sources: &mut Reloaders,
    early: EarlyReloads,
    engines: (&Arc<ReloadEngine<ServiceSettings>>, &Arc<ReloadEngine<KnownDevices>>),
    files: (&Path, &Path),
    spawn: ReloadSpawn,
) -> Result<(), Box<dyn Error>> {
    let (settings_engine, known_engine) = engines;
    sources.stoppers.push(watch_stopper(Arc::clone(settings_engine), files.0)?);
    sources.stoppers.push(watch_stopper(Arc::clone(known_engine), files.1)?);
    sources
        .stoppers
        .extend(signal_stoppers(early, Arc::clone(settings_engine), Arc::clone(known_engine), spawn)?);
    Ok(())
}


/// What the start decided: serve, or the interrupt came first.
pub enum Start {
    Ready { pg: PgSettings, scope: TenantScope },
    Interrupted(std::io::Result<()>),
}


/// How the service ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    Interrupted,
    Capped(usize),
}


/// Runs the migrations unless the interrupt comes first (then its result is returned): a stop while they wait on the migration lock ends the start.
pub async fn migrate_or_stop(
    pg: &PgSettings,
    deadline: Duration,
    interrupt: &mut InterruptWait,
) -> Result<Option<std::io::Result<()>>, Box<dyn Error>> {
    let migrating = migrate_all(pg, deadline);
    tokio::pin!(migrating);
    let raced = tokio::select! {
        biased;
        signalled = &mut *interrupt => Err(signalled),
        migrated = &mut migrating => Ok(migrated),
    };
    match raced {
        Ok(migrated) => migrated.map(|()| None),
        Err(signalled) => {
            warn!("stop asked during the start, a migration statement already sent may still finish on the server");
            Ok(Some(signalled))
        }
    }
}


/// The start work after the reload sources run.
pub async fn prepare(settings_file: &Path, start: &ServiceSettings, interrupt: &mut InterruptWait) -> Result<Start, Box<dyn Error>> {
    let pg = load_pg_settings(&start.pg_settings)?;
    prepare_heartbeat(settings_file, start, &pg)?;
    let deadline = Duration::from_secs(start.statement_deadline_seconds);
    match migrate_or_stop(&pg, deadline, interrupt).await? {
        None => Ok(Start::Ready {
            scope: tenant_scope(&start.tenant)?,
            pg,
        }),
        Some(signalled) => Ok(Start::Interrupted(signalled)),
    }
}


/// Takes a reload gate once the sources are stopped: a reload in flight has stored, published and audited before this returns.
pub fn drain_reloads<Config>(engine: &ReloadEngine<Config>) {
    let _drained = engine.gate.lock().unwrap_or_else(PoisonError::into_inner);
}


/// Stops and joins the reload sources, then takes both gates: after this no reload runs or starts.
pub async fn stop_and_drain(sources: &mut Reloaders, engines: (&ReloadEngine<ServiceSettings>, &ReloadEngine<KnownDevices>)) -> std::io::Result<()> {
    stop_sources(sources).await?;
    drain_reloads(engines.0);
    drain_reloads(engines.1);
    Ok(())
}


/// `wait` is called between two rounds with the interval in force. `rounds` is the cap: reaching it is the named error `RoundCap`.
pub async fn start_with(settings_file: &Path, rounds: usize, interrupt: InterruptWait, wait: WaitFn, early: EarlyReloads) -> Result<(), ServeError> {
    start_with_link(settings_file, rounds, (interrupt, wait), (early, production_link)).await
}


/// `start_with` with the event-bus link given.
pub async fn start_with_link(
    settings_file: &Path,
    rounds: usize,
    (interrupt, wait): (InterruptWait, WaitFn),
    (early, link): (EarlyReloads, LinkFn),
) -> Result<(), ServeError> {
    start_with_spawn_link(settings_file, rounds, (interrupt, wait), (early, production_spawn(), link)).await
}


/// `start_with` with the reload thread spawn given: production passes `production_spawn`, a test passes a refusing one.
pub async fn start_with_spawn(
    settings_file: &Path,
    rounds: usize,
    (interrupt, wait): (InterruptWait, WaitFn),
    (early, spawn): (EarlyReloads, ReloadSpawn),
) -> Result<(), ServeError> {
    start_with_spawn_link(settings_file, rounds, (interrupt, wait), (early, spawn, production_link)).await
}


/// `start_with_spawn` with the event-bus link given.
pub async fn start_with_spawn_link(
    settings_file: &Path,
    rounds: usize,
    (interrupt, wait): (InterruptWait, WaitFn),
    reloads: (EarlyReloads, ReloadSpawn, LinkFn),
) -> Result<(), ServeError> {
    let stop = serving(settings_file, rounds, (interrupt, wait), reloads)
        .await
        .map_err(ServeError::Failed)?;
    match stop {
        Stop::Interrupted => Ok(()),
        Stop::Capped(done) => {
            error!(rounds = done, "round_cap_reached, exiting");
            Err(ServeError::RoundCap { rounds: done })
        }
    }
}


async fn serving(
    settings_file: &Path,
    rounds: usize,
    (mut interrupt, wait): (InterruptWait, WaitFn),
    (early, spawn, link): (EarlyReloads, ReloadSpawn, LinkFn),
) -> Result<Stop, Box<dyn Error>> {
    let baseline = load_settings(settings_file)?;
    let log = Arc::new(open_file_log(&baseline.audit_file)?);
    let mut sources = Reloaders::default();
    let settings_engine = Arc::new(open_service_settings_from(
        settings_file,
        baseline,
        reload_audit(&log, &sources.stopping),
    )?);
    let start = current_config(&settings_engine);
    let known_engine = Arc::new(open_known(&start.known_file, reload_audit(&log, &sources.stopping))?);
    open_sources(
        &mut sources,
        early,
        (&settings_engine, &known_engine),
        (settings_file, &start.known_file),
        spawn,
    )?;
    let mut bus = BusGuard(
        match start.nats.as_ref().map(|nats| {
            open_run(
                &start,
                nats,
                link,
                (reload_audit(&log, &sources.stopping), reload_audit(&log, &sources.stopping)),
            )
        }) {
            Some(Ok(run)) => Some(run),
            Some(Err(error)) => {
                stop_and_drain(&mut sources, (&settings_engine, &known_engine)).await?;
                Err(error)?
            }
            None => None,
        },
    );
    let stopped = match prepare(settings_file, &start, &mut interrupt).await {
        Ok(Start::Ready { pg, scope }) => {
            let limits = Limits {
                started: OffsetDateTime::now_utc().unix_timestamp(),
                ..Limits::default()
            };
            info!(tenant = start.tenant, "serving");
            serve(
                rounds,
                (&settings_engine, &known_engine),
                (&pg, &scope, &limits),
                (wait, interrupt),
                (&mut sources, bus.0.as_mut()),
            )
            .await
            .map_err(Box::from)
        }
        Ok(Start::Interrupted(signalled)) => {
            stop_and_drain(&mut sources, (&settings_engine, &known_engine)).await?;
            signalled.map(|()| Stop::Interrupted).map_err(Box::from)
        }
        Err(error) => {
            stop_and_drain(&mut sources, (&settings_engine, &known_engine)).await?;
            Err(error)
        }
    };
    stopped
}


/// Between two rounds: `Some` when the interrupt came before the interval ended.
pub async fn pause_or_stop(interrupt: &mut InterruptWait, wait: WaitFn, interval: Duration) -> Option<std::io::Result<()>> {
    tokio::select! {
        biased;
        signalled = interrupt => Some(signalled),
        () = wait(interval) => None,
    }
}


/// Looks at the interrupt without waiting: a stop asked before the first round skips it.
pub async fn stop_asked(interrupt: &mut InterruptWait) -> Option<std::io::Result<()>> {
    tokio::select! {
        biased;
        signalled = interrupt => Some(signalled),
        () = std::future::ready(()) => None,
    }
}


/// The key of this process: the digest of its lease file path, the file as named and its start in real microseconds, the round counter at 0.
pub fn round_key(lease_file: &Path) -> RoundKey {
    let started = OffsetDateTime::now_utc().unix_timestamp_nanos() / NANOS_PER_MICRO;
    let shown = std::path::absolute(lease_file).unwrap_or_else(|error| {
        warn!(%error, "the lease path has no absolute form, the alert names it as written");
        lease_file.to_path_buf()
    });
    RoundKey {
        path_digest: path_digest(lease_file),
        lease_file: clean(&shown.display().to_string()),
        started_micros: micros_since_epoch(started),
        round: 0,
    }
}


/// A clock before 1970 gives 0, logged: the id stays unique through the path digest and the round counter.
pub fn micros_since_epoch(micros: i128) -> u64 {
    u64::try_from(micros).unwrap_or_else(|_before_epoch| {
        warn!("the clock is before 1970, the round key starts at 0");
        0
    })
}


/// A round runs to its end whatever interrupt arrives; the interrupt first stops the reload sources, so no reload is audited for a configuration that never serves.
pub async fn serve(
    rounds: usize,
    engines: (&ReloadEngine<ServiceSettings>, &ReloadEngine<KnownDevices>),
    site: (&PgSettings, &TenantScope, &Limits),
    (wait, mut interrupt): (WaitFn, InterruptWait),
    (sources, mut nats): (&mut Reloaders, Option<&mut NatsRun>),
) -> std::io::Result<Stop> {
    let (settings_engine, known_engine) = engines;
    let (pg, scope, limits) = site;
    let mut follower = Follower {
        key: current_config(settings_engine)
            .lease_file
            .as_deref()
            .map_or_else(RoundKey::default, round_key),
        ..Follower::default()
    };
    let record = Mutex::new(round_start());
    let mut heartbeat = initial_beat(current_config(settings_engine).heartbeat_file.clone());
    let mut stopped = stop_asked(&mut interrupt).await;
    if stopped.is_some() {
        info!("stop asked before the first round, no round runs");
    }
    let mut done = 0;
    while stopped.is_none() && done < rounds.min(MAX_ROUNDS) {
        let settings = current_config(settings_engine);
        let known = current_config(known_engine);
        let before = follower.counts.clone();
        reset_round(&record);
        let (outcome, interrupted) = {
            let round = round_of(pg, scope, (&settings, &known), (&mut follower, &record, nats.as_deref_mut()), limits);
            tokio::pin!(round);
            tokio::select! {
                biased;
                finished = &mut round => (finished, None),
                signalled = &mut interrupt => {
                    info!("interrupt received, the reload sources stop and the round in flight finishes");
                    let (finished, ended) = tokio::join!(&mut round, stop_sources(sources));
                    ended?;
                    (finished, Some(signalled))
                }
            }
        };
        log_round(&outcome);
        log_counts(&counts_delta(&before, &follower.counts));
        let history_failed = matches!(outcome, Err(RoundError::History(_)));
        conclude_round(&mut heartbeat, &record, follower.source, (history_failed, nats.is_some()));
        let unavailable = start_failure(&outcome, nats.as_deref().is_none_or(|run| run.ready), &settings.tenant);
        stopped = match (interrupted, unavailable) {
            (Some(signalled), _) => Some(signalled),
            (None, Some(failure)) => Some(Err(failure)),
            (None, None) if follower.behind => stop_asked(&mut interrupt).await,
            (None, None) => {
                let planned = next_pause(&heartbeat, Duration::from_secs(settings.interval_seconds));
                pause_beating(wait, planned, &mut interrupt, &mut heartbeat).await
            }
        };
        done += 1;
    }
    log_waiting_at_stop(&follower);
    stop_and_drain(sources, engines).await?;
    match stopped {
        Some(signalled) => signalled.map(|()| Stop::Interrupted),
        None => Ok(Stop::Capped(done)),
    }
}


/// At stop the waiting list and the leases a failed round left pending are in memory only: the MACs in them are dropped, and their numbers are logged, the leases a failed history left in `unstored` too.
pub fn log_waiting_at_stop(follower: &Follower) {
    let (waiting, pending, unstored) = (follower.waiting.len(), follower.pending.len(), follower.unstored.len());
    if waiting + pending + unstored > 0 {
        warn!(waiting, pending, unstored, "dhcp service stopping, the waiting unknown MACs are dropped");
    }
}


pub async fn one_round(
    pg: &PgSettings,
    scope: &TenantScope,
    (settings, known): (&ServiceSettings, &KnownDevices),
    (follower, record): (&mut Follower, &Mutex<RoundRecord>),
    limits: &Limits,
) -> Result<RoundReport, RoundError> {
    let connected = connect(pg).await;
    note_connect(record, connected.is_err());
    let client = connected?;
    let exec = pg_executor(&client, Duration::from_secs(settings.statement_deadline_seconds));
    let recorded = recording(&exec, record);
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let path = settings.lease_file.as_deref().unwrap_or(Path::new(""));
    follower.history = retained(settings.retention_days);
    run_round(&recorded, scope, known, follower, (path, limits, now)).await
}


/// One round of the `nats` mode over a connection to PostgreSQL opened for it.
pub async fn nats_one_round(
    pg: &PgSettings,
    scope: &TenantScope,
    (settings, nats, known): (&ServiceSettings, &NatsSettings, &KnownDevices),
    (follower, record, run): (&mut Follower, &Mutex<RoundRecord>, &mut NatsRun),
) -> Result<RoundReport, RoundError> {
    let connected = connect(pg).await;
    note_connect(record, connected.is_err());
    let client = connected?;
    let exec = pg_executor(&client, Duration::from_secs(settings.statement_deadline_seconds));
    let recorded = recording(&exec, record);
    let now = OffsetDateTime::now_utc().unix_timestamp();
    nats_round(&recorded, (scope, known), run, follower, (settings, nats, now)).await
}


/// The round of the configured mode: the lease file, or the event bus when a run is given.
pub async fn round_of(
    pg: &PgSettings,
    scope: &TenantScope,
    (settings, known): (&ServiceSettings, &KnownDevices),
    (follower, record, run): (&mut Follower, &Mutex<RoundRecord>, Option<&mut NatsRun>),
    limits: &Limits,
) -> Result<RoundReport, RoundError> {
    match (run, settings.nats.as_ref()) {
        (Some(bus), Some(nats)) => nats_one_round(pg, scope, (settings, nats, known), (follower, record, bus)).await,
        _ => one_round(pg, scope, (settings, known), (follower, record), limits).await,
    }
}


/// The bus is unreachable, or its durable is missing, before any fetch worked: the start fails, as a migration failure does, and names the tenant's consumer.
pub fn start_failure(outcome: &Result<RoundReport, RoundError>, ready: bool, tenant: &str) -> Option<std::io::Error> {
    outcome.as_ref().err().filter(|error| !ready && is_bus_error(error)).map(|error| {
        std::io::Error::other(format!(
            "the event bus or the durable consumer dhcp-{tenant} is unavailable at start: {error}"
        ))
    })
}


pub fn is_bus_error(error: &RoundError) -> bool {
    matches!(error, RoundError::Nats(_) | RoundError::NatsPanic)
}
