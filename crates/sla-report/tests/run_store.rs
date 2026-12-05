mod common;


use common::types::TestResult;
use sla_report::error::StoreError;
use sla_report::model::{Cadence, ErrorBudget, NewReport, Period, ReportDefinition, ReportFormat, SlaFigure, StoreOutcome};
use sla_report::report::default_report_limits;
use sla_report::run::{failure_category, run_definition, run_due};
use sla_report::types::FiguresError;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io::{self, Write};
use std::sync::{Arc, LazyLock, Mutex};
use tracing::Dispatch;


const WEEK_1019: i64 = 1_792_368_000;


const WEEK_1026: i64 = 1_792_972_800;


const WEEK_1109: i64 = 1_794_182_400;


const NOW: i64 = 1_794_189_600;


const OBJECTIVE: u32 = 999_000;


const PERIODS: usize = 3;


const EVICTED: usize = 3;


#[derive(Clone)]
struct Capture(Arc<Mutex<Vec<u8>>>);


impl Write for Capture {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.0.lock().map_err(|_| io::Error::other("poisoned"))?.extend_from_slice(buffer);
        Ok(buffer.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(tracing_subscriber::fmt().with_writer(io::sink).finish()));


fn captured<Output>(work: impl FnOnce() -> Output) -> Result<(Output, String), Box<dyn std::error::Error>> {
    LazyLock::force(&ANCHOR);
    let buffer = Arc::new(Mutex::new(Vec::new()));
    let shared = Arc::clone(&buffer);
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || Capture(Arc::clone(&shared)))
        .with_ansi(false)
        .finish();
    let output = tracing::dispatcher::with_default(&Dispatch::new(subscriber), work);
    let text = String::from_utf8(buffer.lock().map_err(|_| "poisoned")?.clone())?;
    Ok((output, text))
}


fn figure() -> SlaFigure {
    SlaFigure {
        up_seconds: 1,
        down_seconds: 0,
        unknown_seconds: 0,
        excluded_seconds: 0,
        availability_ppm: Some(1),
        budget: ErrorBudget {
            allowed_seconds: 1,
            consumed_seconds: 0,
            remaining_seconds: 1,
            exhausted: false,
        },
        ignored: 0,
        method: "test".to_owned(),
    }
}


fn ok_figures(_service: &str, _period: &Period) -> Result<SlaFigure, FiguresError> {
    Ok(figure())
}


fn definition() -> ReportDefinition {
    ReportDefinition {
        id: "weekly".to_owned(),
        tenant: "acme".to_owned(),
        title: "Weekly".to_owned(),
        services: vec!["web".to_owned()],
        cadence: Cadence::Weekly,
        utc_offset_minutes: 0,
        objective_ppm: OBJECTIVE,
        grace_seconds: 0,
        formats: vec![ReportFormat::Json],
    }
}


fn state() -> BTreeMap<String, i64> {
    BTreeMap::from([("weekly".to_owned(), WEEK_1019)])
}


#[test]
fn every_period_is_stored_after_its_files_with_the_file_stem_as_id() -> TestResult {
    let dir = tempfile::tempdir()?;
    let rows = RefCell::<Vec<NewReport>>::default();
    let store = |report: &NewReport| {
        rows.borrow_mut().push(report.clone());
        Ok(StoreOutcome::Stored { evicted: 0 })
    };
    let summary = run_due(
        &[definition()],
        &ok_figures,
        (dir.path(), Some(&store)),
        &state(),
        NOW,
        &default_report_limits(),
    );
    assert_eq!(
        (summary.written, summary.stored, summary.already_stored, summary.evicted, summary.failed),
        (PERIODS, PERIODS, 0, 0, 0)
    );
    assert_eq!(summary.last_done.get("weekly"), Some(&WEEK_1109));
    let stored = rows.borrow();
    let ids: Vec<&str> = stored.iter().map(|row| row.report_id.as_str()).collect();
    assert_eq!(ids, ["weekly_20261019T000000Z", "weekly_20261026T000000Z", "weekly_20261102T000000Z"]);
    let first = stored.first().ok_or("no row")?;
    assert_eq!(
        (first.tenant.as_str(), first.definition_id.as_str(), first.start, first.end),
        ("acme", "weekly", WEEK_1019, WEEK_1026)
    );
    let file = std::fs::read_to_string(dir.path().join("weekly_20261019T000000Z.json"))?;
    assert_eq!(first.body, file);
    Ok(())
}


#[test]
fn without_a_store_nothing_is_stored() -> TestResult {
    let dir = tempfile::tempdir()?;
    let summary = run_due(&[definition()], &ok_figures, (dir.path(), None), &state(), NOW, &default_report_limits());
    assert_eq!((summary.written, summary.stored, summary.already_stored), (PERIODS, 0, 0));
    Ok(())
}


#[test]
fn an_eviction_is_counted_and_logged_with_the_fixed_message() -> TestResult {
    let dir = tempfile::tempdir()?;
    let store = |_report: &NewReport| Ok(StoreOutcome::Stored { evicted: EVICTED });
    let (summary, text) = captured(|| {
        run_due(
            &[definition()],
            &ok_figures,
            (dir.path(), Some(&store)),
            &state(),
            NOW,
            &default_report_limits(),
        )
    })?;
    assert_eq!(summary.evicted, EVICTED * PERIODS);
    assert!(
        text.contains("sla report store: evicted oldest") && text.contains(&format!("evicted={EVICTED}")),
        "{text}"
    );
    assert!(
        text.contains("definition_id=\"weekly\"") || text.contains("definition_id=weekly"),
        "{text}"
    );
    Ok(())
}


#[test]
fn an_existing_id_is_counted_and_a_conflict_is_logged_by_category() -> TestResult {
    let dir = tempfile::tempdir()?;
    let quiet = |_report: &NewReport| Ok(StoreOutcome::AlreadyStored { conflict: false });
    let (summary, text) = captured(|| {
        run_due(
            &[definition()],
            &ok_figures,
            (dir.path(), Some(&quiet)),
            &state(),
            NOW,
            &default_report_limits(),
        )
    })?;
    assert_eq!((summary.already_stored, summary.stored, summary.failed), (PERIODS, 0, 0));
    assert!(!text.contains("report_id_conflict") && !text.contains("evicted oldest"), "{text}");
    let other = tempfile::tempdir()?;
    let conflict = |_report: &NewReport| Ok(StoreOutcome::AlreadyStored { conflict: true });
    let (again, logged) = captured(|| {
        run_due(
            &[definition()],
            &ok_figures,
            (other.path(), Some(&conflict)),
            &state(),
            NOW,
            &default_report_limits(),
        )
    })?;
    assert_eq!(again.last_done.get("weekly"), Some(&WEEK_1109));
    assert!(logged.contains("category=\"report_id_conflict\""), "{logged}");
    Ok(())
}


#[test]
fn a_store_failure_stops_the_definition_and_never_advances_the_state() -> TestResult {
    let dir = tempfile::tempdir()?;
    let calls = RefCell::new(usize::MIN);
    let store = |_report: &NewReport| {
        *calls.borrow_mut() += 1;
        Err(StoreError::Unavailable)
    };
    let (summary, text) = captured(|| {
        run_due(
            &[definition()],
            &ok_figures,
            (dir.path(), Some(&store)),
            &state(),
            NOW,
            &default_report_limits(),
        )
    })?;
    assert_eq!((summary.written, summary.stored, summary.failed), (1, 0, 1));
    assert_eq!(summary.last_done.get("weekly"), Some(&WEEK_1019));
    assert_eq!(*calls.borrow(), 1);
    assert!(text.contains("category=\"store\"") && text.contains("definition_id=\"weekly\""), "{text}");
    assert!(dir.path().join("weekly_20261019T000000Z.json").exists());
    assert!(!dir.path().join("weekly_20261026T000000Z.json").exists());
    Ok(())
}


#[test]
fn a_retry_after_a_store_failure_stores_the_period_and_the_files_stay() -> TestResult {
    let dir = tempfile::tempdir()?;
    let failing = |_report: &NewReport| Err(StoreError::Deadline);
    let first = run_definition(
        &definition(),
        &ok_figures,
        (dir.path(), Some(&failing)),
        Some(WEEK_1019),
        NOW,
        &default_report_limits(),
    );
    assert_eq!((first.last_done, first.stopped, first.progress.failed), (Some(WEEK_1019), true, 1));
    let working = |_report: &NewReport| Ok(StoreOutcome::Stored { evicted: 0 });
    let second = run_definition(
        &definition(),
        &ok_figures,
        (dir.path(), Some(&working)),
        Some(WEEK_1019),
        NOW,
        &default_report_limits(),
    );
    assert_eq!(
        (second.last_done, second.stopped, second.progress.stored),
        (Some(WEEK_1109), false, PERIODS)
    );
    assert_eq!(second.progress.already_written, 1);
    Ok(())
}


#[test]
fn an_oversized_body_is_a_named_category_and_stops_the_definition() -> TestResult {
    let dir = tempfile::tempdir()?;
    let store = |_report: &NewReport| Err(StoreError::TooLarge { bytes: EVICTED, max: 1 });
    let (summary, text) = captured(|| {
        run_due(
            &[definition()],
            &ok_figures,
            (dir.path(), Some(&store)),
            &state(),
            NOW,
            &default_report_limits(),
        )
    })?;
    assert_eq!((summary.failed, summary.stored), (1, 0));
    assert!(text.contains("category=\"store_too_large\""), "{text}");
    Ok(())
}


#[test]
fn a_store_error_names_a_category_and_no_database_text() -> TestResult {
    let error = sla_report::error::RunError::Store(StoreError::Database { code: "XX000".to_owned() });
    assert_eq!(failure_category(&error), "store");
    assert_eq!(error.to_string(), "cannot store the report");
    Ok(())
}
