use crate::coverage::{
    check_period, read_coverage, CoverageError, CoverageReport, FindingsRow, RunRow, TechniqueCoverage, TechniqueState, SECONDS_PER_DAY,
};
use crate::model::{HuntPack, Source};
use crate::packs::PackSet;
use crate::stat_model::STAT_TECHNIQUE;
use crate::store::Param;
use core_pg::error::PgError;
use core_pg::scope::TenantScope;
use std::collections::BTreeMap;
use std::future::Future;
use std::num::TryFromIntError;
use thiserror::Error;


/// The GRC indicator name. It measures the freshness of the configured hunts, never ATT&CK coverage.
pub const INDICATOR_NAME: &str = "hunting.loaded_technique_hunt_ratio";


/// Length of the period the report reads, in days.
pub const COVERAGE_DAYS: i64 = 30;


/// A technique counts as hunted when a run ended within this many of its slowest schedules, plus the grace.
pub const FRESH_RUNS: i64 = 2;


/// Seconds added to the freshness window.
pub const MAX_GRACE_SECONDS: i64 = 3_600;


/// Fewer loaded file techniques than this give no figure.
pub const MIN_ASSESSABLE_TECHNIQUES: usize = 10;


pub const MICROS_PER_SECOND: u64 = 1_000_000;


/// Why no figure is given; one fixed text per case.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum Unavailable {
    #[error("no hunt pack is loaded")]
    NoPacks,
    #[error("no technique is loaded")]
    NoTechniques,
    #[error("stored rows could not be trusted")]
    Skipped,
    #[error("pack files refused")]
    RefusedFiles,
    #[error("too few techniques loaded")]
    TooFewTechniques,
}


/// One figure: the share of the loaded file techniques whose hunt ran recently, between 0 and 1. `source` names the denominator, digits only.
#[derive(Debug, Clone, PartialEq)]
pub struct HuntIndicator {
    pub tenant: String,
    pub name: &'static str,
    pub value: f64,
    pub observed_at_micros: u64,
    pub source: String,
}


/// `row` is `Some` exactly when `unavailable` is `None`.
#[derive(Debug, Clone, PartialEq)]
pub struct HuntOutcome {
    pub row: Option<HuntIndicator>,
    pub unavailable: Option<Unavailable>,
}


#[derive(Debug, Error)]
pub enum IndicatorError {
    #[error("the clock is less than the reported period after the epoch")]
    ClockTooEarly,
    #[error("a technique count does not fit the figure")]
    Count(#[from] TryFromIntError),
    #[error("more techniques hunted than loaded")]
    HuntedAboveTotal,
    #[error("the coverage read failed")]
    Coverage(#[from] CoverageError),
}


/// Whole seconds of a microsecond clock reading.
pub fn seconds_of(now_micros: u64) -> Result<i64, TryFromIntError> {
    i64::try_from(now_micros / MICROS_PER_SECOND)
}


/// The oldest run end that is still fresh for a technique whose slowest pack runs every `max_schedule` seconds.
pub fn cutoff(max_schedule: u64, now: i64) -> Option<i64> {
    let schedule = i64::try_from(max_schedule).ok()?;
    let window = schedule.checked_mul(FRESH_RUNS)?.checked_add(MAX_GRACE_SECONDS)?;
    Some(now.saturating_sub(window))
}


/// Hunted: not `NotHunted` and the last run ended between the cutoff of the slowest runnable pack of the technique and now.
pub fn is_hunted(entry: &TechniqueCoverage, schedules: &BTreeMap<&str, u64>, now: i64) -> bool {
    let slowest = entry.packs.iter().filter_map(|id| schedules.get(id.as_str()).copied()).max();
    let fresh = slowest
        .and_then(|schedule| cutoff(schedule, now))
        .zip(entry.last_hunted)
        .is_some_and(|(oldest, end)| end >= oldest && end <= now);
    entry.state != TechniqueState::NotHunted && fresh
}


/// The first reason no figure can be given.
pub fn refusal(report: &CoverageReport, set: &PackSet, techniques: usize) -> Option<Unavailable> {
    if set.refused > 0 {
        Some(Unavailable::RefusedFiles)
    } else if report.skipped > 0 {
        Some(Unavailable::Skipped)
    } else if set.packs.is_empty() {
        Some(Unavailable::NoPacks)
    } else if techniques == 0 {
        Some(Unavailable::NoTechniques)
    } else if techniques < MIN_ASSESSABLE_TECHNIQUES {
        Some(Unavailable::TooFewTechniques)
    } else {
        None
    }
}


/// Counts only: no pack id, no technique name.
pub fn source_text(report: &CoverageReport, set: &PackSet, techniques: usize, hunted: u32) -> String {
    let stat = set.packs.iter().filter(|loaded| loaded.pack.technique == STAT_TECHNIQUE).count();
    let osquery = set
        .packs
        .iter()
        .filter(|loaded| loaded.pack.technique != STAT_TECHNIQUE && loaded.pack.source == Source::Osquery)
        .count();
    format!(
        "hunt-packs;packs={};techniques={techniques};hunted={hunted};unknown_packs={};refused_files={};stat={stat};osquery={osquery}",
        report.packs_loaded, report.unknown_packs, set.refused
    )
}


fn figure(report: &CoverageReport, set: &PackSet, tenant: &str, now_micros: u64, techniques: usize) -> Result<HuntIndicator, IndicatorError> {
    let now = seconds_of(now_micros)?;
    let schedules: BTreeMap<&str, u64> = set
        .packs
        .iter()
        .filter(|loaded| loaded.pack.source != Source::Osquery)
        .map(|loaded| (loaded.pack.id.as_str(), loaded.pack.schedule_seconds))
        .collect();
    let hunted = report
        .entries
        .iter()
        .filter(|entry| entry.technique != STAT_TECHNIQUE && is_hunted(entry, &schedules, now))
        .count();
    let total = u32::try_from(techniques)?;
    let done = u32::try_from(hunted)?;
    (done <= total).then_some(()).ok_or(IndicatorError::HuntedAboveTotal)?;
    Ok(HuntIndicator {
        tenant: tenant.to_owned(),
        name: INDICATOR_NAME,
        value: f64::from(done) / f64::from(total),
        observed_at_micros: now_micros,
        source: source_text(report, set, techniques, done),
    })
}


/// The figure of a report over the pack set it was read for: statistical packs are left out, a refused file or a skipped row gives no figure.
pub fn indicator_of(report: &CoverageReport, set: &PackSet, tenant: &str, now_micros: u64) -> Result<HuntOutcome, IndicatorError> {
    let stat_entries = report.entries.iter().filter(|entry| entry.technique == STAT_TECHNIQUE).count();
    let techniques = report.techniques.saturating_sub(stat_entries);
    match refusal(report, set, techniques) {
        Some(reason) => Ok(HuntOutcome {
            row: None,
            unavailable: Some(reason),
        }),
        None => figure(report, set, tenant, now_micros, techniques).map(|row| HuntOutcome {
            row: Some(row),
            unavailable: None,
        }),
    }
}


/// Reads the last 30 days with `read_coverage` (two tenant-scoped statements) and gives the figure. `set` comes from `load_packs_partial`, never filtered.
pub async fn coverage_indicator<RunsExec, RunsPending, FindingsExec, FindingsPending>(
    runs_exec: &mut RunsExec,
    findings_exec: &mut FindingsExec,
    tenant: &str,
    set: &PackSet,
    now_micros: u64,
) -> Result<HuntOutcome, IndicatorError>
where
    RunsExec: FnMut(&TenantScope, &'static str, Vec<Param>) -> RunsPending,
    RunsPending: Future<Output = Result<Vec<RunRow>, PgError>>,
    FindingsExec: FnMut(&TenantScope, &'static str, Vec<Param>) -> FindingsPending,
    FindingsPending: Future<Output = Result<Vec<FindingsRow>, PgError>>,
{
    let now = seconds_of(now_micros)?;
    let start = now
        .checked_sub(COVERAGE_DAYS * SECONDS_PER_DAY)
        .filter(|seconds| *seconds >= 0)
        .ok_or(IndicatorError::ClockTooEarly)?;
    let period = check_period(start, now)?;
    let packs: Vec<HuntPack> = set.packs.iter().map(|loaded| loaded.pack.clone()).collect();
    let report = read_coverage(runs_exec, findings_exec, tenant, &packs, &period).await?;
    indicator_of(&report, set, tenant, now_micros)
}
