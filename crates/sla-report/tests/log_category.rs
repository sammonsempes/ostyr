mod common;


use common::types::TestResult;
use core_config::error::ConfigError;
use metric_alerts::fetch::{FetchError, LineFaults};
use siem_schema::error::SchemaError;
use sla_report::error::{FigureError, RunError, SlaError};
use sla_report::model::{Cadence, Period, ReportDefinition, ReportFormat, SlaFigure};
use sla_report::report::default_report_limits;
use sla_report::run::{failure_category, figures_category, run_definition};
use sla_report::serve::log_state_at_start;
use sla_report::types::{FiguresError, StateMap};
use std::io::{self, Write};
use std::sync::{Arc, LazyLock, Mutex};
use tracing::Dispatch;


const WEEK_1019: i64 = 1_792_368_000;


const NOW: i64 = 1_794_189_600;


const OBJECTIVE: u32 = 999_000;


const TOO_BIG_FOR_I8: i32 = 300;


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


fn definition() -> ReportDefinition {
    ReportDefinition {
        id: "weekly".to_string(),
        tenant: "acme".to_string(),
        title: "Weekly".to_string(),
        services: vec!["web".to_string()],
        cadence: Cadence::Weekly,
        utc_offset_minutes: 0,
        objective_ppm: OBJECTIVE,
        grace_seconds: 0,
        formats: vec![ReportFormat::Csv],
    }
}


fn out_of_retention(_service: &str, _period: &Period) -> Result<SlaFigure, FiguresError> {
    Err(Box::new(FigureError::Table(SchemaError::NoMetricsTable(0, 0))))
}


#[test]
fn a_figure_failure_is_logged_with_its_category_and_period_start() -> TestResult {
    LazyLock::force(&ANCHOR);
    let buffer = Arc::new(Mutex::new(Vec::new()));
    let subscriber = tracing_subscriber::fmt()
        .with_writer({
            let shared = Arc::clone(&buffer);
            move || Capture(Arc::clone(&shared))
        })
        .with_ansi(false)
        .finish();
    let directory = tempfile::tempdir()?;
    tracing::dispatcher::with_default(&Dispatch::new(subscriber), || {
        run_definition(
            &definition(),
            &out_of_retention,
            (directory.path(), None),
            Some(WEEK_1019),
            NOW,
            &default_report_limits(),
        )
    });
    let text = String::from_utf8(buffer.lock().map_err(|_| "poisoned")?.clone())?;
    assert!(text.contains("category=\"table_out_of_retention\""), "{text}");
    assert!(text.contains("period_start=1792368000"), "{text}");
    assert!(
        text.contains("definition_id=weekly") || text.contains("definition_id=\"weekly\""),
        "{text}"
    );
    assert_eq!(text.matches("definition stopped").count(), 1);
    Ok(())
}


#[test]
fn every_figures_failure_has_a_fixed_category() -> TestResult {
    let narrow = i8::try_from(TOO_BIG_FOR_I8).err().ok_or("fits")?;
    let cases: Vec<(FiguresError, &str)> = vec![
        (Box::new(FigureError::Table(SchemaError::NoMetricsTable(0, 0))), "table_out_of_retention"),
        (Box::new(FigureError::Fetch(FetchError::ReaderProfileChanged(1))), "profile_changed"),
        (
            Box::new(FigureError::Fetch(FetchError::Malformed(LineFaults::default()))),
            "malformed_reply",
        ),
        (Box::new(FigureError::Fetch(FetchError::TooLarge)), "malformed_reply"),
        (Box::new(FigureError::Fetch(FetchError::TooManyPoints)), "malformed_reply"),
        (Box::new(FigureError::Fetch(FetchError::User)), "settings"),
        (Box::new(FigureError::Fetch(FetchError::Timeout)), "settings"),
        (Box::new(FigureError::Fetch(FetchError::Database)), "settings"),
        (
            Box::new(FigureError::Fetch(FetchError::Config(ConfigError::Io {
                file: "x".to_string(),
                source: io::Error::other("x"),
            }))),
            "settings",
        ),
        (Box::new(FigureError::Fetch(FetchError::Stopped)), "stopped"),
        (Box::new(FigureError::Fetch(FetchError::Body(io::Error::other("x")))), "transport"),
        (Box::new(FigureError::Timestamp(narrow)), "invalid_figure"),
        (Box::new(FigureError::Sla(SlaError::InvalidPeriod { start: 0, end: 0 })), "invalid_figure"),
        ("other".into(), "unknown"),
    ];
    cases.iter().for_each(|(error, expected)| assert_eq!(figures_category(error), *expected));
    assert_eq!(failure_category(&RunError::InvalidId), "run");
    assert_eq!(failure_category(&RunError::Figures("x".into())), "unknown");
    Ok(())
}


#[test]
fn the_state_at_start_is_logged_once_per_valid_definition() -> TestResult {
    LazyLock::force(&ANCHOR);
    let buffer = Arc::new(Mutex::new(Vec::new()));
    let subscriber = tracing_subscriber::fmt()
        .with_writer({
            let shared = Arc::clone(&buffer);
            move || Capture(Arc::clone(&shared))
        })
        .with_ansi(false)
        .finish();
    let state: StateMap = [("weekly".to_string(), WEEK_1019), ("bad id\nx".to_string(), 1)].into_iter().collect();
    tracing::dispatcher::with_default(&Dispatch::new(subscriber), || log_state_at_start(&state));
    let text = String::from_utf8(buffer.lock().map_err(|_| "poisoned")?.clone())?;
    assert_eq!(text.matches("state at start").count(), 1, "{text}");
    assert!(text.contains("last_done_end=1792368000"), "{text}");
    assert!(text.contains("ignored=1"), "{text}");
    assert!(!text.contains("bad id"), "{text}");
    Ok(())
}
