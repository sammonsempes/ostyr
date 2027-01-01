use crate::error::shown_id;
use crate::finding_alerts::{Publication, Target, MICROS_PER_SECOND};
use crate::model::{HuntPack, Source};
use crate::publish::{add_counts, CaseCounts, PublishError, Stage};
use crate::run::{HuntOutcome, RunError};
use crate::schedule::{RunWindow, ScheduleError};
use crate::stat_model::finding_of;
use crate::store::{last_done, record_done, Param, StateError};
use crate::types::{DueFn, PublishFn, RunFn, StoppedFn};
use core_pg::error::PgError;
use core_pg::scope::{tenant_scope, TenantScope};
use std::future::Future;
use std::ops::Not;
use thiserror::Error;
use tracing::{info, warn};


/// A stored end later than `now` by more than this is a poisoned state, not a clock difference.
pub const MAX_CLOCK_SKEW: i64 = 300;


pub const DEFAULT_MAX_TENANTS: usize = 100;


pub const MAX_TENANTS_CEILING: usize = 10_000;


pub const DEFAULT_MAX_RUNS_PER_TICK: usize = 500;


pub const MAX_RUNS_PER_TICK_CEILING: usize = 10_000;


pub const DEFAULT_MAX_RUNS: u32 = 24;


pub struct TickLimits {
    pub grace_seconds: i64,
    pub max_runs: u32,
    pub max_tenants: usize,
    pub max_runs_per_tick: usize,
}


impl Default for TickLimits {
    fn default() -> Self {
        Self {
            grace_seconds: 0,
            max_runs: DEFAULT_MAX_RUNS,
            max_tenants: DEFAULT_MAX_TENANTS,
            max_runs_per_tick: DEFAULT_MAX_RUNS_PER_TICK,
        }
    }
}


/// The injected steps: production binds `run_pack`, `schedule::due_runs` and the stop flag; `run` is a trait object so a test can record its calls.
pub struct Hooks<'run> {
    pub run: &'run mut RunFn<'run>,
    pub due: DueFn,
    pub stopped: &'run StoppedFn<'run>,
    pub publish: &'run mut PublishFn<'run>,
}


/// The `stopped` hook of a caller that never stops.
pub fn never_stopped() -> bool {
    false
}


#[derive(Debug, Error)]
pub enum TickError {
    #[error("max_tenants must be 1 to {MAX_TENANTS_CEILING} and max_runs_per_tick at most {MAX_RUNS_PER_TICK_CEILING}")]
    InvalidLimits,
    #[error("{count} tenants, at most {max} per tick")]
    TooManyTenants { count: usize, max: usize },
}


/// Fixed texts only: the error kinds of `RunError`, `StateError` and `ScheduleError` carry no query, key or server message.
#[derive(Debug, PartialEq, Eq)]
pub enum PackStatus {
    Done,
    Deferred,
    OutlivesDeadline,
    StateInFuture,
    FutureEnd,
    RunFailed(String),
    StoreFailed(String),
    FindingStoreFailed(String),
    AlertStoreFailed(String),
    CaseStoreFailed(String),
    AlertsStoreDown,
    ScheduleFailed(String),
    Stopped,
}


#[derive(Debug, PartialEq, Eq)]
pub struct RunRecord {
    pub end: i64,
    pub finding: bool,
}


pub struct PackReport {
    pub tenant: String,
    pub pack_id: String,
    pub attempted: usize,
    pub runs: Vec<RunRecord>,
    pub last_end: Option<i64>,
    pub findings_refused: usize,
    pub alerts_inserted: usize,
    pub alerts_refused: usize,
    pub cases: CaseCounts,
    pub status: PackStatus,
}


#[derive(Default)]
pub struct TickReport {
    pub packs: Vec<PackReport>,
    pub deferred: usize,
    pub outlived: usize,
    pub skipped_osquery: usize,
    pub refused_tenants: usize,
    pub findings_failed: usize,
    pub findings_refused: usize,
    pub stores_failed: usize,
    pub alerts_inserted: usize,
    pub alerts_refused: usize,
    pub alerts_failed: usize,
    pub alerts_skipped: usize,
    pub cases: CaseCounts,
    pub cases_failed: usize,
    pub stopped: usize,
}


/// The tenant ceiling and the tenant count are checked before any statement.
pub fn check_limits(limits: &TickLimits, tenants: usize) -> Result<(), TickError> {
    ((1..=MAX_TENANTS_CEILING).contains(&limits.max_tenants) && limits.max_runs_per_tick <= MAX_RUNS_PER_TICK_CEILING)
        .then_some(())
        .ok_or(TickError::InvalidLimits)?;
    (tenants <= limits.max_tenants).then_some(()).ok_or(TickError::TooManyTenants {
        count: tenants,
        max: limits.max_tenants,
    })
}


fn store_failure(tenant: &str, pack_id: &str, error: &StateError) -> PackStatus {
    let id = shown_id(pack_id);
    let text = error.to_string();
    warn!("hunt store failed: tenant {tenant} pack {id}: {text}");
    PackStatus::StoreFailed(text)
}


fn schedule_failure(tenant: &str, pack_id: &str, error: &ScheduleError) -> PackStatus {
    let id = shown_id(pack_id);
    let text = error.to_string();
    warn!("hunt schedule failed: tenant {tenant} pack {id}: {text}");
    PackStatus::ScheduleFailed(text)
}


/// The windows due for the pack, or the status that stops it: a stored end far in the future runs nothing.
pub async fn due_windows<Executor, Pending>(
    exec: &mut Executor,
    tenant: &str,
    pack: &HuntPack,
    now: i64,
    limits: &TickLimits,
    due: DueFn,
) -> Result<Vec<RunWindow>, PackStatus>
where
    Executor: FnMut(&TenantScope, &'static str, Vec<Param>) -> Pending,
    Pending: Future<Output = Result<Vec<i64>, PgError>>,
{
    let stored = last_done(exec, tenant, &pack.id)
        .await
        .map_err(|error| store_failure(tenant, &pack.id, &error))?;
    let latest_allowed = now.saturating_add(MAX_CLOCK_SKEW);
    if stored.is_some_and(|end| end > latest_allowed) {
        let id = shown_id(&pack.id);
        warn!("hunt state in the future: tenant {tenant} pack {id}");
        Err(PackStatus::StateInFuture)
    } else {
        due(pack, stored, now, limits.grace_seconds, limits.max_runs).map_err(|error| schedule_failure(tenant, &pack.id, &error))
    }
}


fn finding_refusal(tenant: &str, finding_id: &str, reason: &str) {
    let id = shown_id(finding_id);
    warn!("hunt finding refused for good, window recorded without it: tenant {tenant} finding {id}: {reason}");
}


/// The one `warn!` of a failed publish and the status it gives: a database failure of the alert step also stops every later alert write of the tick.
pub fn publish_failure(tenant: &str, pack_id: &str, error: &PublishError, alerts_down: &mut bool) -> PackStatus {
    let id = shown_id(pack_id);
    let text = error.reason.clone();
    match error.stage {
        Stage::Stopped => PackStatus::Stopped,
        Stage::Finding => {
            warn!("hunt finding store failed: tenant {tenant} pack {id}: {text}");
            PackStatus::FindingStoreFailed(text)
        }
        Stage::Alerts => {
            *alerts_down = true;
            warn!("hunt alert store failed, no more alerts this tick: tenant {tenant} pack {id}: {text}");
            PackStatus::AlertStoreFailed(text)
        }
        Stage::Cases => {
            *alerts_down = true;
            warn!("hunt case store failed, no more alerts this tick: tenant {tenant} pack {id}: {text}");
            PackStatus::CaseStoreFailed(text)
        }
        Stage::Begin | Stage::Done | Stage::Commit => {
            warn!("hunt store failed: tenant {tenant} pack {id}: {text}");
            PackStatus::StoreFailed(text)
        }
    }
}


/// What `persist` stored: the run end now held, whether a finding was refused for good, and the alerts written.
pub struct Persisted {
    pub stored: i64,
    pub refused: bool,
    pub alerts_inserted: usize,
    pub alerts_refused: usize,
    pub cases: CaseCounts,
}


/// The finding as one publication; the clock must fit microseconds since the epoch.
pub fn publication_of(tenant: &str, pack: &HuntPack, window: &RunWindow, outcome: &HuntOutcome, now: i64) -> Result<Publication, PackStatus> {
    let (finding_id, matches, baseline) = finding_of(pack, outcome);
    let now_micros = u64::try_from(now)
        .ok()
        .and_then(|seconds| seconds.checked_mul(MICROS_PER_SECOND))
        .ok_or_else(|| PackStatus::StoreFailed("the clock does not fit the alert time".to_owned()))?;
    let target = match (&outcome.bound, &outcome.entities) {
        (Some(_), _) => Target::Bound,
        (None, Some(found)) => Target::Entities(found.kind),
        (None, None) => Target::Plain,
    };
    let names = outcome.entities.iter().flat_map(|found| found.names.iter().cloned()).collect();
    let wide = outcome.entities.iter().flat_map(|found| found.wide.clone()).collect();
    Ok(Publication {
        tenant: tenant.to_owned(),
        pack_id: pack.id.clone(),
        finding_id,
        window: *window,
        matches,
        baseline,
        target,
        names,
        wide,
        now_micros,
    })
}


/// A window without a finding records its end; a finding goes through `publish` (finding, alerts, run state in one transaction), a transient failure re-runs the window, a permanent refusal of the finding is logged and the window recorded without it.
pub async fn persist<Executor, Pending>(
    exec: &mut Executor,
    scope: &PersistScope<'_>,
    outcome: &HuntOutcome,
    publish: &mut PublishFn<'_>,
    alerts_down: &mut bool,
) -> Result<Persisted, PackStatus>
where
    Executor: FnMut(&TenantScope, &'static str, Vec<Param>) -> Pending,
    Pending: Future<Output = Result<Vec<i64>, PgError>>,
{
    let PersistScope {
        tenant,
        pack,
        window,
        now,
        stopped,
    } = scope;
    stopped().not().then_some(()).ok_or(PackStatus::Stopped)?;
    if outcome.finding {
        (*alerts_down).not().then_some(()).ok_or(PackStatus::AlertsStoreDown)?;
        let publication = publication_of(tenant, pack, window, outcome, *now)?;
        let finding_id = publication.finding_id.clone();
        let published = publish(publication)
            .await
            .map_err(|error| publish_failure(tenant, &pack.id, &error, alerts_down))?;
        if let Some(reason) = published.refusal {
            finding_refusal(tenant, &finding_id, reason);
        }
        Ok(Persisted {
            stored: published.stored,
            refused: published.refusal.is_some(),
            alerts_inserted: published.inserted,
            alerts_refused: published.alerts_refused,
            cases: published.cases,
        })
    } else {
        let stored = record_done(exec, tenant, &pack.id, window.end)
            .await
            .map_err(|error| store_failure(tenant, &pack.id, &error))?;
        Ok(Persisted {
            stored,
            refused: false,
            alerts_inserted: 0,
            alerts_refused: 0,
            cases: CaseCounts::default(),
        })
    }
}


/// The keys of one window's persist.
pub struct PersistScope<'scope> {
    pub tenant: &'scope str,
    pub pack: &'scope HuntPack,
    pub window: &'scope RunWindow,
    pub now: i64,
    pub stopped: &'scope StoppedFn<'scope>,
}


/// One window: refuse an end after `now`, run, then `persist` (a finding goes through the publish transaction); a failed run or store records nothing.
pub async fn run_window<Executor, Pending>(
    exec: &mut Executor,
    report: &mut PackReport,
    pack: &HuntPack,
    window: &RunWindow,
    now: i64,
    hooks: &mut Hooks<'_>,
    alerts_down: &mut bool,
) where
    Executor: FnMut(&TenantScope, &'static str, Vec<Param>) -> Pending,
    Pending: Future<Output = Result<Vec<i64>, PgError>>,
{
    let stopped = hooks.stopped;
    if stopped() {
        report.status = PackStatus::Stopped;
    } else if window.end > now {
        report.status = PackStatus::FutureEnd;
    } else {
        let result = (hooks.run)(pack, &report.tenant, window.end);
        report.attempted += usize::from(!matches!(result, Err(RunError::PackOutlivesDeadline { .. })));
        match result {
            Ok(outcome) => {
                let scope = PersistScope {
                    tenant: &report.tenant,
                    pack,
                    window,
                    now,
                    stopped,
                };
                match persist(exec, &scope, &outcome, &mut *hooks.publish, alerts_down).await {
                    Ok(persisted) => {
                        report.runs.push(RunRecord {
                            end: window.end,
                            finding: outcome.finding,
                        });
                        report.findings_refused += usize::from(persisted.refused);
                        report.alerts_inserted += persisted.alerts_inserted;
                        report.alerts_refused += persisted.alerts_refused;
                        report.cases = add_counts(report.cases, persisted.cases);
                        report.last_end = Some(persisted.stored);
                    }
                    Err(status) => report.status = status,
                }
            }
            Err(RunError::PackOutlivesDeadline { .. }) => report.status = PackStatus::OutlivesDeadline,
            Err(error) => report.status = PackStatus::RunFailed(error.to_string()),
        }
    }
}


/// The clock, the limits and the runs left in the tick, as one pack sees them.
pub struct Slice<'slice> {
    pub now: i64,
    pub limits: &'slice TickLimits,
    pub budget: usize,
}


/// One pack for one tenant with `slice.budget` runs left in the tick; the windows run oldest first and the first failure stops the pack.
pub async fn tick_pack<Executor, Pending>(
    exec: &mut Executor,
    tenant: &str,
    pack: &HuntPack,
    slice: &Slice<'_>,
    hooks: &mut Hooks<'_>,
    alerts_down: &mut bool,
) -> PackReport
where
    Executor: FnMut(&TenantScope, &'static str, Vec<Param>) -> Pending,
    Pending: Future<Output = Result<Vec<i64>, PgError>>,
{
    let Slice { now, limits, budget } = *slice;
    let mut report = PackReport {
        tenant: tenant.to_owned(),
        pack_id: pack.id.clone(),
        attempted: 0,
        runs: Vec::new(),
        last_end: None,
        findings_refused: 0,
        alerts_inserted: 0,
        alerts_refused: 0,
        cases: CaseCounts::default(),
        status: PackStatus::Done,
    };
    if (hooks.stopped)() {
        report.status = PackStatus::Stopped;
    } else if budget == 0 {
        report.status = PackStatus::Deferred;
    } else {
        match due_windows(exec, tenant, pack, now, limits, hooks.due).await {
            Ok(windows) => {
                if windows.len() > budget {
                    report.status = PackStatus::Deferred;
                }
                for window in windows.iter().take(budget) {
                    if matches!(report.status, PackStatus::Done | PackStatus::Deferred) {
                        run_window(exec, &mut report, pack, window, now, &mut *hooks, alerts_down).await;
                    }
                }
            }
            Err(status) => report.status = status,
        }
    }
    report
}


/// One scheduler tick: every clickhouse pack in id order for every tenant. At most `max_runs_per_tick` runs; the rest is `deferred`.
pub async fn tick<Executor, Pending>(
    tenants: &[String],
    packs: &[HuntPack],
    now: i64,
    limits: &TickLimits,
    exec: &mut Executor,
    hooks: &mut Hooks<'_>,
) -> Result<TickReport, TickError>
where
    Executor: FnMut(&TenantScope, &'static str, Vec<Param>) -> Pending,
    Pending: Future<Output = Result<Vec<i64>, PgError>>,
{
    check_limits(limits, tenants.len())?;
    let mut ordered: Vec<&HuntPack> = packs.iter().collect();
    ordered.sort_by(|left, right| left.id.cmp(&right.id));
    let (valid, refused): (Vec<&String>, Vec<&String>) = tenants.iter().partition(|tenant| tenant_scope(tenant).is_ok());
    let refused_count = refused.len();
    if refused_count > 0 {
        warn!("hunt tick: {refused_count} tenants refused as invalid");
    }
    let mut report = TickReport {
        refused_tenants: refused_count,
        ..TickReport::default()
    };
    let mut budget = limits.max_runs_per_tick;
    let mut alerts_down = false;
    for tenant in valid {
        for pack in &ordered {
            if pack.source == Source::Clickhouse {
                let slice = Slice { now, limits, budget };
                let entry = tick_pack(exec, tenant, pack, &slice, &mut *hooks, &mut alerts_down).await;
                budget = budget.saturating_sub(entry.attempted);
                report.deferred += usize::from(entry.status == PackStatus::Deferred);
                report.outlived += usize::from(entry.status == PackStatus::OutlivesDeadline);
                report.findings_refused += entry.findings_refused;
                report.findings_failed += usize::from(matches!(entry.status, PackStatus::FindingStoreFailed(_)));
                report.stores_failed += usize::from(matches!(
                    entry.status,
                    PackStatus::FindingStoreFailed(_) | PackStatus::StoreFailed(_) | PackStatus::AlertStoreFailed(_) | PackStatus::CaseStoreFailed(_)
                ));
                report.cases = add_counts(report.cases, entry.cases);
                report.cases_failed += usize::from(matches!(entry.status, PackStatus::CaseStoreFailed(_)));
                report.alerts_inserted += entry.alerts_inserted;
                report.alerts_refused += entry.alerts_refused;
                report.alerts_failed += usize::from(matches!(entry.status, PackStatus::AlertStoreFailed(_)));
                report.alerts_skipped += usize::from(entry.status == PackStatus::AlertsStoreDown);
                report.stopped += usize::from(entry.status == PackStatus::Stopped);
                report.packs.push(entry);
            } else {
                report.skipped_osquery += 1;
            }
        }
    }
    let (seen, late, osq, outlived) = (report.packs.len(), report.deferred, report.skipped_osquery, report.outlived);
    let runs: usize = report.packs.iter().map(|entry| entry.runs.len()).sum();
    let (failed, refusals, stopped) = (report.stores_failed, report.findings_refused, report.stopped);
    info!("hunt tick: {seen} packs, {runs} runs, {late} deferred, {outlived} outlived the client deadline, {osq} skipped, {failed} store failed, {refusals} refused, {stopped} stopped");
    let (written, skipped_alerts, down, store_down) = (report.alerts_inserted, report.alerts_refused, report.alerts_failed, report.alerts_skipped);
    info!("hunt alerts: {written} written, {skipped_alerts} refused, {down} store failed, {store_down} skipped (alerts_store_down)");
    let (opened, over, unattached, cases_down) = (
        report.cases.opened,
        report.cases.overflow,
        report.cases.full + report.cases.closed_race,
        report.cases_failed,
    );
    info!("hunt cases: {opened} opened, {over} past the daily budget, {unattached} unattached, {cases_down} store failed");
    Ok(report)
}
