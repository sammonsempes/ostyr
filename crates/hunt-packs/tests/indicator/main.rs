mod types;


use core_pg::error::PgError;
use core_pg::scope::{tenant_of, TenantScope};
use hunt_packs::coverage::{
    check_period, coverage_report, CoverageError, CoveragePeriod, CoverageReport, FindingsRow, RunRow, FINDINGS_SQL, KIND_PACK, KIND_UNKNOWN,
    RUNS_SQL, SECONDS_PER_DAY,
};
use hunt_packs::indicator::{
    coverage_indicator, cutoff, indicator_of, seconds_of, HuntOutcome, IndicatorError, Unavailable, COVERAGE_DAYS, FRESH_RUNS, INDICATOR_NAME,
    MAX_GRACE_SECONDS, MICROS_PER_SECOND, MIN_ASSESSABLE_TECHNIQUES,
};
use hunt_packs::model::{Baseline, Cost, HuntPack, LoadedPack, Source};
use hunt_packs::packs::PackSet;
use hunt_packs::stat_model::STAT_TECHNIQUE;
use hunt_packs::store::Param;
use std::cell::RefCell;
use std::error::Error;
use std::future::{ready, Ready};
use std::rc::Rc;
use types::{Calls, FindingsAnswer, RunsAnswer, StoredFindings, StoredRuns, TestResult};


const NOW: i64 = 10_000_000;


const NOW_MICROS: u64 = 10_000_000_000_000;


const DAY: u64 = 86_400;


const HOUR: i64 = 3_600;


const TEN: usize = 10;


const NINE: usize = 9;


const FIVE: usize = 5;


const TWO_DAYS_AND_GRACE: i64 = 176_400;


const FIVE_DAYS: i64 = 432_000;


const ELEVEN: usize = 11;


const THREE: i64 = 3;


const ALL: f64 = 1.0;


const NOTHING: f64 = 0.0;


const HALF: f64 = 0.5;


const NINE_TENTHS: f64 = 0.9;


const COST_ROWS: u64 = 1_000;


const COST_SECONDS: u64 = 10;


const COST_BYTES: u64 = 1_000_000;


const CLEAR_COUNT: usize = 3;


const FINDING_COUNT: usize = 2;


const STATEMENTS: usize = 2;


const MARKER: &str = "marker-pack-zq";


const MARKER_TECHNIQUE: &str = "T9999.marker";


const LIMIT: usize = 4_096;


fn period() -> Result<CoveragePeriod, CoverageError> {
    check_period(NOW - COVERAGE_DAYS * SECONDS_PER_DAY, NOW)
}


fn pack_with(id: &str, technique: &str, schedule: u64, source: Source) -> HuntPack {
    HuntPack {
        id: id.to_owned(),
        title: "Sample".to_owned(),
        hypothesis: "A sample".to_owned(),
        technique: technique.to_owned(),
        source,
        query: "SELECT 1;".to_owned(),
        schedule_seconds: schedule,
        window_seconds: schedule,
        cost: Cost {
            max_rows: COST_ROWS,
            max_seconds: COST_SECONDS,
            max_bytes_read: Some(COST_BYTES),
        },
        baseline: Baseline { max_matches: 0 },
        tests: Vec::new(),
    }
}


fn numbered(count: usize) -> Vec<HuntPack> {
    (0..count)
        .map(|index| pack_with(&format!("p{index}"), &format!("T1{index:03}"), DAY, Source::Clickhouse))
        .collect()
}


fn set_of(packs: Vec<HuntPack>, refused: usize) -> PackSet {
    PackSet {
        packs: packs
            .into_iter()
            .map(|pack| LoadedPack {
                file: "f.yaml".to_owned(),
                pack,
            })
            .collect(),
        refused,
    }
}


fn run(id: &str, end: i64) -> RunRow {
    RunRow {
        kind: KIND_PACK,
        pack_id: id.to_owned(),
        value: end,
    }
}


fn found(id: &str, windows: i64) -> FindingsRow {
    FindingsRow {
        kind: KIND_PACK,
        pack_id: id.to_owned(),
        windows,
        matches: 1,
        saturated: false,
        negative: 0,
    }
}


fn recent_runs(packs: &[HuntPack]) -> Vec<RunRow> {
    packs.iter().map(|pack| run(&pack.id, NOW - HOUR)).collect()
}


fn report_of(packs: &[HuntPack], runs: &[RunRow], findings: &[FindingsRow]) -> Result<CoverageReport, CoverageError> {
    Ok(coverage_report(packs, runs, findings, &period()?))
}


fn outcome(set: &PackSet, report: &CoverageReport) -> Result<HuntOutcome, IndicatorError> {
    indicator_of(report, set, "acme", NOW_MICROS)
}


fn value_of(result: &HuntOutcome) -> Result<f64, Box<dyn Error>> {
    Ok(result.row.as_ref().ok_or("row")?.value)
}


#[test]
fn zero_packs_and_a_statistical_only_set_are_not_assessable() -> TestResult {
    let empty = set_of(Vec::new(), 0);
    let none = outcome(&empty, &report_of(&[], &[], &[])?)?;
    assert_eq!((none.row, none.unavailable), (None, Some(Unavailable::NoPacks)));
    let stat = vec![pack_with("s1", STAT_TECHNIQUE, DAY, Source::Clickhouse)];
    let only_stat = outcome(&set_of(stat.clone(), 0), &report_of(&stat, &recent_runs(&stat), &[])?)?;
    assert_eq!((only_stat.row, only_stat.unavailable), (None, Some(Unavailable::NoTechniques)));
    Ok(())
}


#[test]
fn fewer_than_the_floor_of_techniques_is_not_assessable() -> TestResult {
    let few = numbered(NINE);
    let low = outcome(&set_of(few.clone(), 0), &report_of(&few, &recent_runs(&few), &[])?)?;
    assert_eq!(low.unavailable, Some(Unavailable::TooFewTechniques));
    assert!(low.row.is_none());
    let enough = numbered(MIN_ASSESSABLE_TECHNIQUES);
    let at_floor = outcome(&set_of(enough.clone(), 0), &report_of(&enough, &recent_runs(&enough), &[])?)?;
    assert_eq!((value_of(&at_floor)?, at_floor.unavailable), (ALL, None));
    Ok(())
}


#[test]
fn the_value_is_the_hunted_share_of_techniques() -> TestResult {
    let packs = numbered(TEN);
    let runs: Vec<RunRow> = packs.iter().take(CLEAR_COUNT).map(|pack| run(&pack.id, NOW - HOUR)).collect();
    let findings: Vec<FindingsRow> = packs
        .iter()
        .skip(CLEAR_COUNT)
        .take(FINDING_COUNT)
        .map(|pack| found(&pack.id, 1))
        .collect();
    let with_runs: Vec<RunRow> = runs
        .into_iter()
        .chain(packs.iter().skip(CLEAR_COUNT).take(FINDING_COUNT).map(|pack| run(&pack.id, NOW - HOUR)))
        .collect();
    let half = outcome(&set_of(packs.clone(), 0), &report_of(&packs, &with_runs, &findings)?)?;
    assert_eq!(value_of(&half)?, HALF);
    let none = outcome(&set_of(packs.clone(), 0), &report_of(&packs, &[], &[])?)?;
    assert_eq!((value_of(&none)?, none.unavailable), (NOTHING, None));
    let all = outcome(&set_of(packs.clone(), 0), &report_of(&packs, &recent_runs(&packs), &[])?)?;
    assert_eq!(value_of(&all)?, ALL);
    let row = all.row.ok_or("row")?;
    assert_eq!(
        (row.tenant.as_str(), row.name, row.observed_at_micros),
        ("acme", INDICATOR_NAME, NOW_MICROS)
    );
    Ok(())
}


#[test]
fn the_denominator_is_techniques_not_packs() -> TestResult {
    let mut packs = numbered(TEN);
    packs.push(pack_with("shared", "T1000", DAY, Source::Clickhouse));
    let result = outcome(&set_of(packs.clone(), 0), &report_of(&packs, &recent_runs(&packs), &[])?)?;
    assert_eq!(value_of(&result)?, ALL);
    let row = result.row.ok_or("row")?;
    assert!(row.source.starts_with(&format!("hunt-packs;packs={ELEVEN};techniques=10;hunted=10;")));
    Ok(())
}


#[test]
fn a_stale_run_does_not_count_and_the_boundary_does() -> TestResult {
    let packs = numbered(TEN);
    let stale_end = NOW - TWO_DAYS_AND_GRACE - 1;
    let boundary_end = NOW - TWO_DAYS_AND_GRACE;
    let run_with = |end: i64| -> Vec<RunRow> {
        packs
            .iter()
            .map(|pack| run(&pack.id, if pack.id == "p0" { end } else { NOW - HOUR }))
            .collect()
    };
    let stale = outcome(&set_of(packs.clone(), 0), &report_of(&packs, &run_with(stale_end), &[])?)?;
    assert_eq!(value_of(&stale)?, NINE_TENTHS);
    let edge = outcome(&set_of(packs.clone(), 0), &report_of(&packs, &run_with(boundary_end), &[])?)?;
    assert_eq!(value_of(&edge)?, ALL);
    Ok(())
}


#[test]
fn the_slowest_pack_of_a_technique_sets_its_window() -> TestResult {
    let mut packs = numbered(TEN);
    packs.push(pack_with("slow", "T1000", DAY * TEN as u64, Source::Clickhouse));
    let runs: Vec<RunRow> = packs
        .iter()
        .filter(|pack| pack.id != "slow")
        .map(|pack| run(&pack.id, if pack.id == "p0" { NOW - FIVE_DAYS } else { NOW - HOUR }))
        .collect();
    let result = outcome(&set_of(packs.clone(), 0), &report_of(&packs, &runs, &[])?)?;
    assert_eq!(value_of(&result)?, ALL);
    Ok(())
}


#[test]
fn an_osquery_pack_never_widens_the_window() -> TestResult {
    let mut packs = numbered(TEN);
    packs.push(pack_with("lazy", "T1000", DAY * TEN as u64, Source::Osquery));
    let runs: Vec<RunRow> = packs
        .iter()
        .filter(|pack| pack.id != "lazy")
        .map(|pack| run(&pack.id, if pack.id == "p0" { NOW - FIVE_DAYS } else { NOW - HOUR }))
        .collect();
    let result = outcome(&set_of(packs.clone(), 0), &report_of(&packs, &runs, &[])?)?;
    assert_eq!(value_of(&result)?, NINE_TENTHS);
    Ok(())
}


#[test]
fn a_run_end_after_now_is_not_fresh() -> TestResult {
    let packs = numbered(TEN);
    let runs: Vec<RunRow> = packs.iter().map(|pack| run(&pack.id, NOW - HOUR)).collect();
    let future: Vec<RunRow> = runs
        .into_iter()
        .map(|row| if row.pack_id == "p0" { run("p0", NOW + HOUR) } else { row })
        .collect();
    let findings = vec![found("p0", 1)];
    let result = outcome(&set_of(packs.clone(), 0), &report_of(&packs, &future, &findings)?)?;
    assert_eq!(value_of(&result)?, NINE_TENTHS);
    Ok(())
}


#[test]
fn a_run_ending_exactly_now_is_fresh() -> TestResult {
    let packs = numbered(TEN);
    let runs: Vec<RunRow> = packs
        .iter()
        .map(|pack| run(&pack.id, if pack.id == "p0" { NOW } else { NOW - HOUR }))
        .collect();
    let findings = vec![found("p0", 1)];
    let report = report_of(&packs, &runs, &findings)?;
    let result = outcome(&set_of(packs.clone(), 0), &report)?;
    assert_eq!(value_of(&result)?, ALL);
    Ok(())
}


#[test]
fn the_loudest_refusal_comes_first() -> TestResult {
    let packs = numbered(TEN);
    let none = outcome(&set_of(Vec::new(), 1), &report_of(&[], &[], &[])?)?;
    assert_eq!(none.unavailable, Some(Unavailable::RefusedFiles));
    let hostile = vec![run("unloaded", NOW - HOUR)];
    let both = outcome(&set_of(packs.clone(), 1), &report_of(&packs, &hostile, &[])?)?;
    assert_eq!(both.unavailable, Some(Unavailable::RefusedFiles));
    let skipped_empty = outcome(&set_of(Vec::new(), 0), &report_of(&[], &hostile, &[])?)?;
    assert_eq!(skipped_empty.unavailable, Some(Unavailable::Skipped));
    Ok(())
}


#[test]
fn a_finding_without_a_run_row_is_not_fresh() -> TestResult {
    let packs = numbered(TEN);
    let findings: Vec<FindingsRow> = packs.iter().map(|pack| found(&pack.id, 1)).collect();
    let result = outcome(&set_of(packs.clone(), 0), &report_of(&packs, &[], &findings)?)?;
    assert_eq!(value_of(&result)?, NOTHING);
    Ok(())
}


#[test]
fn an_entry_whose_packs_are_not_in_the_set_is_not_fresh() -> TestResult {
    let packs = numbered(TEN);
    let other = set_of(vec![pack_with("elsewhere", "T2000", DAY, Source::Clickhouse)], 0);
    let result = outcome(&other, &report_of(&packs, &recent_runs(&packs), &[])?)?;
    assert_eq!(value_of(&result)?, NOTHING);
    Ok(())
}


#[test]
fn skipped_rows_and_refused_files_give_no_figure() -> TestResult {
    let packs = numbered(TEN);
    let hostile = vec![run("unloaded", NOW - HOUR)];
    let runs: Vec<RunRow> = recent_runs(&packs).into_iter().chain(hostile).collect();
    let skipped = outcome(&set_of(packs.clone(), 0), &report_of(&packs, &runs, &[])?)?;
    assert_eq!((skipped.row, skipped.unavailable), (None, Some(Unavailable::Skipped)));
    let refused = outcome(&set_of(packs.clone(), 1), &report_of(&packs, &recent_runs(&packs), &[])?)?;
    assert_eq!((refused.row, refused.unavailable), (None, Some(Unavailable::RefusedFiles)));
    Ok(())
}


#[test]
fn unknown_packs_are_counted_in_the_source_and_the_value_stays() -> TestResult {
    let packs = numbered(TEN);
    let runs: Vec<RunRow> = recent_runs(&packs)
        .into_iter()
        .chain([RunRow {
            kind: KIND_UNKNOWN,
            pack_id: String::new(),
            value: THREE,
        }])
        .collect();
    let result = outcome(&set_of(packs.clone(), 0), &report_of(&packs, &runs, &[])?)?;
    assert_eq!(value_of(&result)?, ALL);
    let row = result.row.ok_or("row")?;
    assert!(row.source.contains(&format!("unknown_packs={THREE};refused_files=0;stat=0;osquery=0")));
    Ok(())
}


#[test]
fn statistical_packs_are_out_of_the_numerator_and_the_denominator() -> TestResult {
    let mut packs = numbered(TEN);
    packs.push(pack_with("stat.one", STAT_TECHNIQUE, DAY, Source::Clickhouse));
    let runs = vec![run("stat.one", NOW - HOUR)];
    let result = outcome(&set_of(packs.clone(), 0), &report_of(&packs, &runs, &[])?)?;
    assert_eq!(value_of(&result)?, NOTHING);
    let row = result.row.ok_or("row")?;
    assert!(row.source.contains("techniques=10;hunted=0;"));
    assert!(row.source.ends_with("stat=1;osquery=0"));
    Ok(())
}


#[test]
fn osquery_packs_never_run_and_are_counted() -> TestResult {
    let mut packs = numbered(TEN);
    packs.push(pack_with("osq", "T3000", DAY, Source::Osquery));
    let result = outcome(&set_of(packs.clone(), 0), &report_of(&packs, &recent_runs(&packs), &[])?)?;
    let row = result.row.ok_or("row")?;
    assert!(row.source.ends_with("stat=0;osquery=1"));
    Ok(())
}


#[test]
fn row_is_some_exactly_when_unavailable_is_none() -> TestResult {
    let packs = numbered(TEN);
    let cases = [
        outcome(&set_of(Vec::new(), 0), &report_of(&[], &[], &[])?)?,
        outcome(&set_of(packs.clone(), 1), &report_of(&packs, &[], &[])?)?,
        outcome(&set_of(packs.clone(), 0), &report_of(&packs, &[], &[])?)?,
    ];
    assert!(cases.iter().all(|case| case.row.is_some() != case.unavailable.is_some()));
    assert_eq!(cases.iter().filter(|case| case.row.is_some()).count(), 1);
    Ok(())
}


#[test]
fn counts_that_do_not_fit_are_refused_never_cast() -> TestResult {
    let packs = numbered(TEN);
    let mut huge = report_of(&packs, &recent_runs(&packs), &[])?;
    huge.techniques = usize::try_from(u64::from(u32::MAX) + 1)?;
    let refused = outcome(&set_of(packs.clone(), 0), &huge);
    assert!(matches!(refused, Err(IndicatorError::Count(_))));
    let mut small = report_of(&packs, &recent_runs(&packs), &[])?;
    let extra = small.entries.first().cloned().ok_or("entry")?;
    small.entries.push(extra);
    let above = outcome(&set_of(packs, 0), &small);
    assert!(matches!(above, Err(IndicatorError::HuntedAboveTotal)));
    Ok(())
}


#[test]
fn the_cutoff_is_checked_arithmetic() -> TestResult {
    assert_eq!(cutoff(DAY, NOW), Some(NOW - TWO_DAYS_AND_GRACE));
    assert_eq!(cutoff(u64::MAX, NOW), None);
    assert_eq!(cutoff(i64::MAX as u64, NOW), None);
    let adds_over = u64::try_from((i64::MAX - MAX_GRACE_SECONDS) / FRESH_RUNS + 1)?;
    assert_eq!(cutoff(adds_over, NOW), None);
    assert_eq!(seconds_of(NOW_MICROS)?, NOW);
    assert_eq!(seconds_of(u64::MAX)?, i64::try_from(u64::MAX / MICROS_PER_SECOND)?);
    Ok(())
}


#[test]
fn texts_are_fixed_and_hold_no_pack_id() -> TestResult {
    let texts: Vec<String> = [
        Unavailable::NoPacks,
        Unavailable::NoTechniques,
        Unavailable::Skipped,
        Unavailable::RefusedFiles,
        Unavailable::TooFewTechniques,
    ]
    .iter()
    .map(ToString::to_string)
    .collect();
    assert_eq!(texts.len(), FIVE);
    assert!(texts.iter().all(|text| !text.is_empty()));
    assert_eq!(
        IndicatorError::ClockTooEarly.to_string(),
        "the clock is less than the reported period after the epoch"
    );
    assert_eq!(IndicatorError::HuntedAboveTotal.to_string(), "more techniques hunted than loaded");
    Ok(())
}


#[test]
fn a_pack_id_and_a_technique_planted_in_the_report_reach_no_output() -> TestResult {
    let mut packs = numbered(TEN);
    packs.push(pack_with(MARKER, MARKER_TECHNIQUE, DAY, Source::Clickhouse));
    let findings = vec![found(MARKER, 1)];
    let result = outcome(&set_of(packs.clone(), 0), &report_of(&packs, &recent_runs(&packs), &findings)?)?;
    let shown = format!("{result:?}");
    assert!(!shown.contains(MARKER) && !shown.contains("marker"));
    let bad = outcome(&set_of(packs.clone(), 1), &report_of(&packs, &[], &[])?)?;
    assert!(!format!("{bad:?}").contains("marker"));
    Ok(())
}


fn runs_fake(calls: &Calls, stored: StoredRuns) -> impl FnMut(&TenantScope, &'static str, Vec<Param>) -> Ready<RunsAnswer> {
    let log = Rc::clone(calls);
    move |scope, sql, params| {
        log.borrow_mut().push((tenant_of(scope).to_owned(), sql, params));
        let own: Vec<RunRow> = stored
            .iter()
            .filter(|entry| entry.0 == tenant_of(scope))
            .map(|entry| entry.1.clone())
            .collect();
        ready(Ok(own))
    }
}


fn findings_fake(calls: &Calls, stored: StoredFindings) -> impl FnMut(&TenantScope, &'static str, Vec<Param>) -> Ready<FindingsAnswer> {
    let log = Rc::clone(calls);
    move |scope, sql, params| {
        log.borrow_mut().push((tenant_of(scope).to_owned(), sql, params));
        let own: Vec<FindingsRow> = stored
            .iter()
            .filter(|entry| entry.0 == tenant_of(scope))
            .map(|entry| entry.1.clone())
            .collect();
        ready(Ok(own))
    }
}


#[tokio::test]
async fn both_statements_bind_the_tenant_and_only_its_rows_count() -> TestResult {
    let packs = numbered(TEN);
    let set = set_of(packs.clone(), 0);
    let calls: Calls = Rc::new(RefCell::new(Vec::new()));
    let acme_runs: StoredRuns = packs.iter().take(FIVE).map(|pack| ("acme", run(&pack.id, NOW - HOUR))).collect();
    let other_runs: StoredRuns = packs.iter().skip(FIVE).map(|pack| ("other", run(&pack.id, NOW - HOUR))).collect();
    let mut runs = runs_fake(&calls, acme_runs.into_iter().chain(other_runs).collect());
    let mut finds = findings_fake(&calls, vec![("other", found("p9", 1))]);
    let result = coverage_indicator(&mut runs, &mut finds, "acme", &set, NOW_MICROS).await?;
    assert_eq!(value_of(&result)?, HALF);
    let ids = Param::Text(
        packs
            .iter()
            .map(|pack| pack.id.clone())
            .collect::<std::collections::BTreeSet<String>>()
            .into_iter()
            .collect::<Vec<_>>()
            .join(","),
    );
    let from = NOW - COVERAGE_DAYS * SECONDS_PER_DAY;
    assert_eq!(
        calls.borrow().clone(),
        vec![
            ("acme".to_owned(), RUNS_SQL, vec![ids.clone()]),
            ("acme".to_owned(), FINDINGS_SQL, vec![Param::Int(from), Param::Int(NOW), ids]),
        ]
    );
    Ok(())
}


#[tokio::test]
async fn more_packs_than_the_limit_are_refused_before_any_statement() -> TestResult {
    let packs = numbered(LIMIT + 1);
    let calls: Calls = Rc::new(RefCell::new(Vec::new()));
    let mut runs = runs_fake(&calls, Vec::new());
    let mut finds = findings_fake(&calls, Vec::new());
    let refused = coverage_indicator(&mut runs, &mut finds, "acme", &set_of(packs, 0), NOW_MICROS).await;
    assert!(matches!(refused, Err(IndicatorError::Coverage(CoverageError::TooManyPacks { count })) if count == LIMIT + 1));
    assert!(calls.borrow().is_empty());
    Ok(())
}


#[tokio::test]
async fn a_clock_before_the_first_period_is_a_named_error() -> TestResult {
    let calls: Calls = Rc::new(RefCell::new(Vec::new()));
    let mut runs = runs_fake(&calls, Vec::new());
    let mut finds = findings_fake(&calls, Vec::new());
    let set = set_of(numbered(TEN), 0);
    let span = u64::try_from(COVERAGE_DAYS * SECONDS_PER_DAY)? * MICROS_PER_SECOND;
    let early = coverage_indicator(&mut runs, &mut finds, "acme", &set, span - 1).await;
    assert!(matches!(early, Err(IndicatorError::ClockTooEarly)));
    assert!(calls.borrow().is_empty());
    let first = coverage_indicator(&mut runs, &mut finds, "acme", &set, span).await?;
    assert_eq!(first.unavailable, None);
    assert_eq!(calls.borrow().len(), STATEMENTS);
    let future = coverage_indicator(&mut runs, &mut finds, "acme", &set, u64::MAX).await;
    assert!(matches!(future, Err(IndicatorError::Coverage(CoverageError::OutOfRange { .. }))));
    Ok(())
}


#[tokio::test]
async fn a_store_failure_is_one_fixed_error() -> TestResult {
    let calls: Calls = Rc::new(RefCell::new(Vec::new()));
    let mut runs = |_: &TenantScope, _: &'static str, _: Vec<Param>| ready(Err::<Vec<RunRow>, PgError>(PgError::InvalidTenant));
    let mut finds = findings_fake(&calls, Vec::new());
    let failed = coverage_indicator(&mut runs, &mut finds, "acme", &set_of(numbered(TEN), 0), NOW_MICROS).await;
    let error = failed.err().ok_or("error")?;
    assert_eq!(error.to_string(), "the coverage read failed");
    assert!(matches!(error, IndicatorError::Coverage(CoverageError::Store(_))));
    Ok(())
}


#[test]
fn a_run_ending_after_the_period_is_not_hunted_even_when_recent() -> TestResult {
    let packs = numbered(TEN);
    let runs: Vec<RunRow> = packs.iter().map(|pack| run(&pack.id, NOW + HOUR)).collect();
    let result = outcome(&set_of(packs.clone(), 0), &report_of(&packs, &runs, &[])?)?;
    assert_eq!(value_of(&result)?, NOTHING);
    Ok(())
}
