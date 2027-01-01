//! The service rounds: settings, the rules and settings reload engines, one pass over every tenant and the round loop.

use crate::close::{already_open, close_returned, firing_key};
use crate::error::RuleError;
use crate::fetch::FetchError;
use crate::model::{Condition, RuleFile};
use crate::query::{parse_tenant_id, MetricQuery, SetQuery};
use crate::recover::{recover_states, recovery_class};
use crate::round::{evaluate_round, store_round, Fetches, RoundError, RoundOutcome, RoundStates};
use crate::rules::load_rules;
use crate::types::{InterruptWait, LiveFn, NowFn, PassFn, PauseFn, TenantStates, Timestamp, WaitFn};
use alerts::error::StoreError;
use alerts::types::{Executor, RowFuture};
use core_audit::tenant::AUDIT_TENANT;
use core_config::error::ConfigError;
use core_config::heartbeat::{
    beat_if_reached, check_heartbeat_path, next_verdict, next_wait, record_result, round_verdict, HeartbeatState, RoundRecord, StoreName, Verdict,
    VerdictState, HEARTBEAT_PERIOD_SECONDS,
};
use core_config::load::load_file;
use core_config::reload::{current_config, open_engine, ReloadContext, ReloadEngine};
use core_config::types::{ConfigState, LoaderFn, SharedAuditFn};
use core_pg::scope::{tenant_of, TenantScope};
use serde::Deserialize;
use siem_schema::metrics::MetricsRetention;
use std::collections::BTreeSet;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};
use thiserror::Error;
use tracing::{info, warn};


pub const MIN_ROUND_SECONDS: u64 = 30;


pub const MAX_ROUND_SECONDS: u64 = 3600;


/// The longest pause with a rule that watches for silent machines.
pub const MAX_FLEET_ROUND_SECONDS: u64 = 60;


pub const MAX_TENANTS: usize = 100;


pub const MAX_ROUNDS: u64 = 10_000_000;


pub const HEARTBEAT_PERIOD: Duration = Duration::from_secs(HEARTBEAT_PERIOD_SECONDS);


pub const MAX_WAIT_STEPS: u64 = MAX_ROUND_SECONDS.div_ceil(HEARTBEAT_PERIOD_SECONDS);


pub const MODULE: &str = "metric-alerts";


pub const SETTINGS_REQUEST: &str = "settings";


pub const RULES_REQUEST: &str = "rules";


/// Start-only: `rules_file`, `pg_settings`, `audit_file` and the optional `heartbeat_file`. Live: `fetch_settings`, `tenants`, `round_seconds` and `max_tenants`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceSettings {
    pub fetch_settings: PathBuf,
    pub rules_file: PathBuf,
    pub pg_settings: PathBuf,
    pub tenants: Vec<String>,
    pub round_seconds: u64,
    pub max_tenants: usize,
    pub audit_file: PathBuf,
    pub heartbeat_file: Option<PathBuf>,
}


/// One round's snapshot: the settings and the rules in force when it starts, and the stop flag the signal path sets.
#[derive(Debug, Clone)]
pub struct Live {
    pub settings: Arc<ServiceSettings>,
    pub rules: Arc<RuleFile>,
    pub stop: Arc<AtomicBool>,
}


/// Fixed-size counts of one pass and, in `record`, what it called on each essential store (`None` keeps the verdict).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PassReport {
    pub tenants: usize,
    pub refused: usize,
    pub failed: usize,
    pub unavailable: usize,
    pub record: Option<RoundRecord>,
}


/// What one tenant's round did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TenantReport {
    pub recovered: usize,
    pub evaluated: usize,
    pub firings: usize,
    pub known: usize,
    pub stored: usize,
    pub closed: usize,
}


#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ServeEnd {
    pub rounds: u64,
    pub clock_skips: u64,
    pub interrupted: bool,
}


#[derive(Debug, Error)]
pub enum TenantFault {
    #[error("the round states do not belong to this tenant")]
    Round(#[from] RoundError),
    #[error("the alerts could not be stored")]
    Store(#[from] StoreError),
    #[error("the service is stopping, the evaluation was dropped")]
    Stopped,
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
    within("round_seconds", settings.round_seconds, MIN_ROUND_SECONDS, MAX_ROUND_SECONDS)?;
    within("max_tenants", settings.max_tenants as u64, 1, MAX_TENANTS as u64)?;
    within("tenants", settings.tenants.len() as u64, 1, settings.max_tenants as u64)?;
    if settings.audit_file.is_absolute() {
        Ok(())
    } else {
        Err(setting_error("audit_file", "must be an absolute path"))
    }
}


/// The heartbeat path is checked against the settings file, the PostgreSQL settings file and the audit file.
pub fn validate_heartbeat(settings: &ServiceSettings, file: &Path) -> Result<(), ConfigError> {
    settings.heartbeat_file.iter().try_for_each(|path| {
        check_heartbeat_path(path, file, &[&settings.pg_settings, &settings.audit_file]).map_err(|reason| setting_error("heartbeat_file", reason))
    })
}


/// Everything except the four live values must equal the start-up snapshot.
pub fn start_only_changed(baseline: &ServiceSettings, current: &ServiceSettings) -> bool {
    let same_live = ServiceSettings {
        fetch_settings: baseline.fetch_settings.clone(),
        tenants: baseline.tenants.clone(),
        round_seconds: baseline.round_seconds,
        max_tenants: baseline.max_tenants,
        ..current.clone()
    };
    same_live != *baseline
}


pub fn load_settings(file: &Path) -> Result<ServiceSettings, ConfigError> {
    let settings: ServiceSettings = load_file(file)?;
    validate_settings(&settings)?;
    validate_heartbeat(&settings, file)?;
    Ok(settings)
}


pub fn settings_state(settings: &ServiceSettings) -> ConfigState {
    [
        ("fetch_settings", settings.fetch_settings.display().to_string()),
        ("rules_file", settings.rules_file.display().to_string()),
        ("pg_settings", settings.pg_settings.display().to_string()),
        ("tenants", format!("{:?}", settings.tenants)),
        ("round_seconds", settings.round_seconds.to_string()),
        ("max_tenants", settings.max_tenants.to_string()),
        ("audit_file", settings.audit_file.display().to_string()),
        ("heartbeat_file", format!("{:?}", settings.heartbeat_file)),
    ]
    .into_iter()
    .map(|(key, value)| (key.to_owned(), value))
    .collect()
}


/// Why this pause does not go with these rules: with a longer one a machine that sends every few minutes can hide a dead one.
pub fn pause_fault(rules: &RuleFile, round_seconds: u64) -> Option<String> {
    let fleet = rules
        .rules
        .iter()
        .find(|rule| rule.for_each.is_some() && matches!(rule.condition, Condition::Absence { .. }));
    fleet.filter(|_| round_seconds > MAX_FLEET_ROUND_SECONDS).map(|rule| {
        let id = &rule.id;
        format!("round_seconds is {round_seconds}, at most {MAX_FLEET_ROUND_SECONDS} with the rule `{id}` (absence with for_each): with a longer pause, a machine that sends every few minutes can hide a dead one")
    })
}


/// A pause over `MAX_FLEET_ROUND_SECONDS` is checked against the rules file as it is on disk.
pub fn check_pause(settings: ServiceSettings) -> Result<ServiceSettings, ConfigError> {
    let fault = if settings.round_seconds > MAX_FLEET_ROUND_SECONDS {
        let file = &settings.rules_file;
        let rules = load_rules(file).map_err(|error| rules_error(file, error))?;
        pause_fault(&rules, settings.round_seconds)
    } else {
        None
    };
    fault.map_or(Ok(settings), |reason| Err(setting_error("round_seconds", &reason)))
}


pub fn settings_loader(file: PathBuf, baseline: ServiceSettings) -> Box<LoaderFn<ServiceSettings>> {
    Box::new(move || {
        let current = load_settings(&file)?;
        if start_only_changed(&baseline, &current) {
            Err(setting_error(
                "start-only",
                "rules_file, pg_settings, audit_file and heartbeat_file are read at start only, restart the service to change them",
            ))
        } else {
            check_pause(current)
        }
    })
}


pub fn reload_context(file: &Path, request: &str) -> ReloadContext {
    ReloadContext {
        actor_id: MODULE.to_owned(),
        tenant: AUDIT_TENANT.to_owned(),
        module: MODULE.to_owned(),
        target: file.display().to_string(),
        origin: request.to_owned(),
    }
}


/// The engine of one settings snapshot: the caller read the file once and that value is the baseline.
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
        reload_context(file, SETTINGS_REQUEST),
    )
}


pub fn rules_error(file: &Path, error: RuleError) -> ConfigError {
    match error {
        RuleError::Config(config) => config,
        other => ConfigError::WatchedFile {
            file: file.display().to_string(),
            reason: other.to_string(),
        },
    }
}


/// The pause a reload of the settings would give now, or the one in force when the file on disk is refused.
pub fn coming_pause(settings: Arc<ReloadEngine<ServiceSettings>>) -> Box<PauseFn> {
    Box::new(move || match (settings.loader)() {
        Ok(read) => read.round_seconds,
        Err(error) => {
            warn!(%error, "settings file refused, the rules are checked against the pause in force");
            current_config(&settings).round_seconds
        }
    })
}


/// The rules are read again at each reload and checked against the pause of the settings.
pub fn rules_loader(file: PathBuf, pause: Box<PauseFn>) -> Box<LoaderFn<RuleFile>> {
    Box::new(move || {
        let rules = load_rules(&file).map_err(|error| rules_error(&file, error))?;
        pause_fault(&rules, pause()).map_or(Ok(rules), |reason| {
            Err(ConfigError::WatchedFile {
                file: file.display().to_string(),
                reason,
            })
        })
    })
}


/// One entry per rule id, so a reload audit names the rules that changed.
pub fn rules_state(rules: &RuleFile) -> ConfigState {
    rules
        .rules
        .iter()
        .map(|rule| (format!("rule.{}", rule.id), format!("{rule:?}")))
        .collect()
}


pub fn open_rules(file: &Path, pause: Box<PauseFn>, audit: Box<SharedAuditFn>) -> Result<ReloadEngine<RuleFile>, ConfigError> {
    open_engine(
        rules_loader(file.to_path_buf(), pause),
        rules_state,
        Vec::new(),
        audit,
        reload_context(file, RULES_REQUEST),
    )
}


/// The distinct tenants of the list that pass core-pg's grammar, and how many were refused; a refused name never stops the others.
pub fn tenants_of(settings: &ServiceSettings) -> (Vec<(String, TenantScope)>, usize) {
    let distinct: BTreeSet<&String> = settings.tenants.iter().collect();
    let scopes: Vec<(String, TenantScope)> = distinct
        .iter()
        .filter_map(|name| match parse_tenant_id(name) {
            Ok(scope) => Some((tenant_of(&scope).to_owned(), scope)),
            Err(error) => {
                warn!(%error, "tenant refused, skipped");
                None
            }
        })
        .collect();
    let refused = distinct.len() - scopes.len();
    (scopes, refused)
}


/// A reading not later than the previous round's runs nothing, so the store never gets an evaluation in the past.
pub fn next_now(previous: Option<Timestamp>, reading: Timestamp) -> Option<Timestamp> {
    match previous {
        Some(last) if reading <= last => None,
        _ if reading == 0 => None,
        _ => Some(reading),
    }
}


pub fn fault_class(fault: &TenantFault) -> &'static str {
    match fault {
        TenantFault::Round(_) => "tenant_mismatch",
        TenantFault::Store(_) => "store",
        TenantFault::Stopped => "stopped",
    }
}


/// Answers a fetch only while the service runs: once the flag is set no query is sent.
pub fn guarded_fetch<Asked, Reply>(
    stop: &AtomicBool,
    fetch: &dyn Fn(&Asked) -> Result<Reply, FetchError>,
    query: &Asked,
) -> Result<Reply, FetchError> {
    if stop.load(Ordering::SeqCst) {
        Err(FetchError::Stopped)
    } else {
        fetch(query)
    }
}


/// Stores the firings that no open alert tells already; what was looked up is settled only once they are stored. Answers how many were told already and how many were new.
pub async fn store_new(
    exec: Executor<'_, '_>,
    scope: &TenantScope,
    outcome: &mut RoundOutcome,
    now: Timestamp,
    states: &mut RoundStates,
) -> Result<(usize, usize), StoreError> {
    let (asked, open) = already_open(exec, scope, &outcome.firings, now, &states.known.unsure).await;
    outcome.firings.retain(|firing| !open.contains(&firing_key(firing)));
    let stored = store_round(exec, scope, outcome, now).await?;
    states.known.unsure.retain(|key| !asked.contains(key));
    states.told.retain(|key, _| !open.contains(key));
    let known = open.len();
    states.known.matched.extend(open);
    Ok((known, stored))
}


/// A store fault of the recovery is logged by class and retried next round; the evaluation still runs. A stop drops the evaluation unstored. What was not stored was not told: the table of the hourly limits goes back. The alerts of the series that are back are closed last.
pub async fn attempt(
    exec: Executor<'_, '_>,
    fetch: Fetches<'_>,
    stop: &AtomicBool,
    scope: &TenantScope,
    rules: &RuleFile,
    now: Timestamp,
    states: &mut RoundStates,
) -> Result<TenantReport, TenantFault> {
    let recovered = match recover_states(exec, scope, rules, now, states).await {
        Err(RoundError::Store(fault)) => {
            let class = recovery_class(&fault);
            warn!(class, "recovery failed, retrying next round");
            Ok(states.candidates.len())
        }
        other => other,
    }?;
    let series = |query: &MetricQuery| guarded_fetch(stop, fetch.series, query);
    let sets = |query: &SetQuery| guarded_fetch(stop, fetch.sets, query);
    let guarded = Fetches {
        series: &series,
        sets: &sets,
    };
    let told = states.told.clone();
    let mut outcome = evaluate_round(rules, scope, now, &MetricsRetention::default(), guarded, states)?;
    let result = if stop.load(Ordering::SeqCst) {
        Err(TenantFault::Stopped)
    } else {
        store_new(exec, scope, &mut outcome, now, states).await.map_err(TenantFault::from)
    };
    let (known, stored) = result.inspect_err(|_| states.told = told)?;
    let closed = close_returned(exec, stop, scope, outcome.returned, now, states).await;
    Ok(TenantReport {
        recovered,
        evaluated: outcome.counts.evaluated,
        firings: outcome.firings.len(),
        known,
        stored,
        closed,
    })
}


/// Runs one tenant's round; answers whether it succeeded, a failure is logged by class and never reaches another tenant.
pub async fn tenant_round(
    exec: Executor<'_, '_>,
    fetch: Fetches<'_>,
    stop: &AtomicBool,
    scope: &TenantScope,
    rules: &RuleFile,
    now: Timestamp,
    states: &mut RoundStates,
) -> bool {
    let tenant = tenant_of(scope);
    match attempt(exec, fetch, stop, scope, rules, now, states).await {
        Ok(report) => {
            let TenantReport {
                recovered,
                evaluated,
                firings,
                known,
                stored,
                closed,
            } = report;
            info!(tenant, recovered, evaluated, firings, known, stored, closed, "tenant round done");
            true
        }
        Err(fault) => {
            let class = fault_class(&fault);
            warn!(tenant, class, "tenant round failed");
            false
        }
    }
}


/// One round over every tenant, each with its own `RoundStates`; the stop flag is read before each tenant and each fetch.
pub async fn run_pass(exec: Executor<'_, '_>, fetch: Fetches<'_>, live: &Live, now: Timestamp, states: &mut TenantStates) -> PassReport {
    let (scopes, refused) = tenants_of(&live.settings);
    let listed: BTreeSet<&String> = scopes.iter().map(|(name, _)| name).collect();
    states.retain(|name, _| listed.contains(name));
    let mut failed = 0;
    let stop: &AtomicBool = &live.stop;
    for (name, scope) in scopes.iter().take_while(|_| !stop.load(Ordering::SeqCst)) {
        let tenant_states = states.entry(name.clone()).or_default();
        tenant_states.pause = live.settings.round_seconds;
        if !tenant_round(exec, fetch, stop, scope, &live.rules, now, tenant_states).await {
            failed += 1;
        }
    }
    let tenants = scopes.len();
    info!(tenants, refused, failed, "round done");
    PassReport {
        tenants,
        refused,
        failed,
        unavailable: 0,
        record: None,
    }
}


/// The heartbeat file of the service and the state of its touches; no path means no heartbeat.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Heartbeat {
    pub path: Option<PathBuf>,
    pub state: HeartbeatState,
    pub verdict: VerdictState,
}


/// One touch of the heartbeat file, if one is configured and the last pass reached its stores; a failure is logged on change and never stops the service.
pub fn touch_heartbeat(heartbeat: &mut Heartbeat) {
    if let Some(path) = &heartbeat.path {
        heartbeat.state = beat_if_reached(path, SystemTime::now(), heartbeat.state, heartbeat.verdict.verdict);
    }
}


/// The verdict of a pass: a pass that called no store (or a double with no record) keeps the previous one.
pub fn pass_verdict(report: &PassReport, previous: Verdict) -> Verdict {
    report.record.map_or(previous, |record| round_verdict(&record, previous))
}


/// Notes the result of one call to an essential store in the pass record.
pub fn note_call<Value, Failure>(record: &Mutex<RoundRecord>, store: StoreName, result: &Result<Value, Failure>) {
    record_result(&mut record.lock().unwrap_or_else(PoisonError::into_inner), store, result);
}


/// A connect that succeeded counts as a PostgreSQL call only when the pass ran no statement, so statements alone decide otherwise.
pub fn note_connect_if_quiet(record: &Mutex<RoundRecord>) {
    let quiet = !record
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .stores
        .iter()
        .any(|slot| slot.store == StoreName::Pg && slot.called);
    if quiet {
        note_call::<(), ()>(record, StoreName::Pg, &Ok(()));
    }
}


/// The ClickHouse fetch result is noted and passed on unchanged.
pub fn note_fetch<Reply>(record: &Mutex<RoundRecord>, result: Result<Reply, FetchError>) -> Result<Reply, FetchError> {
    note_call(record, StoreName::ClickHouse, &result);
    result
}


/// The executor that notes every PostgreSQL statement result in the pass record, whatever the answer.
pub fn recording_executor<'a>(
    inner: impl Fn(TenantScope, &'static str, Vec<String>) -> RowFuture<'a> + 'a,
    record: &'a Mutex<RoundRecord>,
) -> impl Fn(TenantScope, &'static str, Vec<String>) -> RowFuture<'a> + 'a {
    move |scope, sql, params| -> RowFuture<'a> {
        let pending = inner(scope, sql, params);
        Box::pin(async move {
            let result = pending.await;
            note_call(record, StoreName::Pg, &result);
            result
        })
    }
}


/// Waits the pause in steps of at most `HEARTBEAT_PERIOD`, touching after each step; the answer is whether the interrupt ended it.
pub async fn wait_beating(wait: &WaitFn<'_>, pause: Duration, interrupt: &mut InterruptWait, heartbeat: &mut Heartbeat) -> io::Result<bool> {
    let mut elapsed = Duration::ZERO;
    let mut stopped = false;
    for _step in 0..MAX_WAIT_STEPS {
        if !stopped && elapsed < pause {
            let step = (pause - elapsed).min(HEARTBEAT_PERIOD);
            let waited = tokio::select! {
                biased;
                waited = &mut *interrupt => Some(waited),
                () = wait(step) => None,
            };
            stopped = waited.transpose()?.is_some();
            elapsed += step;
            if !stopped {
                touch_heartbeat(heartbeat);
            }
        }
    }
    Ok(stopped)
}


/// Looks at the interrupt without waiting: an interrupt that came during a pass or the start is seen here, between passes.
pub async fn interrupt_asked(interrupt: &mut InterruptWait) -> io::Result<bool> {
    let asked = tokio::select! {
        biased;
        waited = &mut *interrupt => Some(waited),
        () = std::future::ready(()) => None,
    };
    Ok(asked.transpose()?.is_some())
}


/// Runs at most `max_rounds` rounds, one clock reading each, pausing between them. The interrupt is raced only against the pause and looked at between passes: a pass in flight, a store statement included, always finishes; a pass that reached its stores touches the heartbeat and so does each step of at most `HEARTBEAT_PERIOD` of the pause, while the verdict is `Reached`; after an unreached pass the pause is capped at `UNREACHED_RETRY_SECONDS`.
pub async fn serve(
    max_rounds: u64,
    live: &LiveFn<'_>,
    now: &NowFn<'_>,
    pass: &mut PassFn<'_>,
    wait: &WaitFn<'_>,
    interrupt: &mut InterruptWait,
    heartbeat: &mut Heartbeat,
) -> io::Result<ServeEnd> {
    let mut rounds = 0;
    let mut clock_skips = 0;
    let mut previous: Option<Timestamp> = None;
    let mut interrupted = false;
    while !interrupted && rounds < MAX_ROUNDS.min(max_rounds) {
        interrupted = interrupt_asked(interrupt).await?;
        if !interrupted {
            let snapshot = live();
            let pause = Duration::from_secs(snapshot.settings.round_seconds);
            let reading = now();
            match next_now(previous, reading) {
                Some(at) => {
                    let report = pass(snapshot, at).await;
                    heartbeat.verdict = next_verdict(heartbeat.verdict, pass_verdict(&report, heartbeat.verdict.verdict));
                    touch_heartbeat(heartbeat);
                    previous = Some(at);
                }
                None => {
                    clock_skips += 1;
                    warn!(reading, clock_skips, "clock_not_advancing, round not run");
                }
            }
            rounds += 1;
            interrupted = wait_beating(wait, next_wait(heartbeat.verdict.verdict, pause), interrupt, heartbeat).await?;
        }
    }
    Ok(ServeEnd {
        rounds,
        clock_skips,
        interrupted,
    })
}
