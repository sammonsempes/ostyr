use crate::error::{FigureError, RunError, ScheduleError, SlaError, StoreError};
use crate::export::{to_csv, to_json};
use crate::model::{
    DefinitionRun, NewReport, Period, Progress, Report, ReportDefinition, ReportFormat, ReportLimits, RunSummary, ServiceInput, StoreOutcome,
    WriteOutcome,
};
use crate::report::build_report;
use crate::schedule::{due_periods, format_rfc3339, id_ok, MAX_DUE_PERIODS};
use crate::store::store_category;
use crate::types::{FiguresError, FiguresFn, StoreFn};
use metric_alerts::fetch::FetchError;
use std::collections::BTreeMap;
use std::io::{ErrorKind, Write};
use std::path::Path;
use tempfile::NamedTempFile;
use tracing::warn;


pub fn period_stamp(start: i64) -> Result<String, ScheduleError> {
    Ok(format_rfc3339(start)?
        .chars()
        .filter(|character| !matches!(character, '-' | ':'))
        .collect())
}


pub fn format_extension(format: ReportFormat) -> Result<&'static str, RunError> {
    match format {
        ReportFormat::Csv => Ok("csv"),
        ReportFormat::Json => Ok("json"),
        ReportFormat::Pdf => Err(RunError::PdfNotSupported),
    }
}


pub fn report_file_name(id: &str, start: i64, format: ReportFormat) -> Result<String, RunError> {
    Ok(format!("{id}_{}.{}", period_stamp(start)?, format_extension(format)?))
}


pub fn render<Output: Write>(format: ReportFormat, report: &Report, output: Output) -> Result<(), RunError> {
    match format {
        ReportFormat::Csv => Ok(to_csv(report, output)?),
        ReportFormat::Json => Ok(to_json(report, output)?),
        ReportFormat::Pdf => Err(RunError::PdfNotSupported),
    }
}


pub fn outcome_of_persist(persisted: Result<(), std::io::Error>) -> Result<WriteOutcome, RunError> {
    match persisted {
        Ok(()) => Ok(WriteOutcome::Written),
        Err(error) if error.kind() == ErrorKind::AlreadyExists => Ok(WriteOutcome::AlreadyWritten),
        Err(error) => Err(RunError::Io(error)),
    }
}


/// Writes to a temporary name, syncs, then links it into place without replacing: an existing file is left untouched.
pub fn write_once(out_dir: &Path, file_name: &str, format: ReportFormat, report: &Report) -> Result<WriteOutcome, RunError> {
    let mut temporary = NamedTempFile::new_in(out_dir)?;
    render(format, report, &mut temporary)?;
    temporary.as_file().sync_all()?;
    let persisted = temporary
        .persist_noclobber(out_dir.join(file_name))
        .map(|_| ())
        .map_err(|failure| failure.error);
    outcome_of_persist(persisted)
}


pub fn period_report(definition: &ReportDefinition, period: &Period, figures: &FiguresFn, limits: &ReportLimits) -> Result<Report, RunError> {
    let too_many = SlaError::TooManyServices {
        count: definition.services.len(),
        max: limits.max_services,
    };
    (definition.services.len() <= limits.max_services).then_some(()).ok_or(too_many)?;
    let services = definition
        .services
        .iter()
        .map(|name| {
            Ok(ServiceInput {
                tenant: definition.tenant.clone(),
                name: name.clone(),
                objective_ppm: definition.objective_ppm,
                figure: figures(name, period).map_err(RunError::Figures)?,
            })
        })
        .collect::<Result<Vec<ServiceInput>, RunError>>()?;
    Ok(build_report(&definition.tenant, period, &services, limits)?)
}


pub fn add_progress(left: Progress, right: Progress) -> Progress {
    Progress {
        written: left.written + right.written,
        already_written: left.already_written + right.already_written,
        failed: left.failed + right.failed,
        stored: left.stored + right.stored,
        already_stored: left.already_stored + right.already_stored,
        evicted: left.evicted + right.evicted,
        unhealthy: left.unhealthy + right.unhealthy,
    }
}


pub fn count_outcome(progress: Progress, outcome: WriteOutcome) -> Progress {
    match outcome {
        WriteOutcome::Written => Progress {
            written: progress.written + 1,
            ..progress
        },
        WriteOutcome::AlreadyWritten => Progress {
            already_written: progress.already_written + 1,
            ..progress
        },
    }
}


pub fn failed_progress() -> Progress {
    Progress {
        failed: 1,
        ..Progress::default()
    }
}


pub fn write_period(definition: &ReportDefinition, period: &Period, report: &Report, out_dir: &Path) -> (Progress, Option<RunError>) {
    definition
        .formats
        .iter()
        .fold((Progress::default(), None), |(progress, failure), format| match failure {
            Some(_) => (progress, failure),
            None => {
                let written = report_file_name(&definition.id, period.start, *format).and_then(|name| write_once(out_dir, &name, *format, report));
                match written {
                    Ok(outcome) => (count_outcome(progress, outcome), None),
                    Err(error) => (progress, Some(error)),
                }
            }
        })
}


/// The row the store takes: the id is the file-name stem and the body is the `to_json` output.
pub fn new_report(definition: &ReportDefinition, period: &Period, report: &Report) -> Result<NewReport, RunError> {
    let mut bytes = Vec::new();
    to_json(report, &mut bytes)?;
    Ok(NewReport {
        tenant: report.tenant.clone(),
        report_id: format!("{}_{}", definition.id, period_stamp(period.start)?),
        definition_id: definition.id.clone(),
        start: period.start,
        end: period.end,
        body: String::from_utf8_lossy(&bytes).into_owned(),
    })
}


pub fn count_stored(progress: Progress, outcome: StoreOutcome, definition_id: &str) -> Progress {
    match outcome {
        StoreOutcome::Stored { evicted } => {
            if evicted > 0 {
                warn!(definition_id, evicted, "sla report store: evicted oldest");
            }
            Progress {
                stored: progress.stored + 1,
                evicted: progress.evicted + evicted,
                ..progress
            }
        }
        StoreOutcome::AlreadyStored { conflict } => {
            if conflict {
                let category = "report_id_conflict";
                warn!(definition_id, category, "sla report store: id kept");
            }
            Progress {
                already_stored: progress.already_stored + 1,
                ..progress
            }
        }
    }
}


/// The store step after the files: a failure stops the definition like a file failure, so `last_done` never moves past an unstored period.
pub fn store_period(
    progress: Progress,
    store: Option<&StoreFn>,
    definition: &ReportDefinition,
    period: &Period,
    report: &Report,
) -> (Progress, Option<RunError>) {
    match store {
        None => (progress, None),
        Some(put) => match new_report(definition, period, report).and_then(|row| put(&row).map_err(RunError::Store)) {
            Ok(outcome) => (count_stored(progress, outcome, &definition.id), None),
            Err(error) => (progress, Some(error)),
        },
    }
}


pub fn run_period(
    definition: &ReportDefinition,
    period: &Period,
    figures: &FiguresFn,
    (out_dir, store): (&Path, Option<&StoreFn>),
    limits: &ReportLimits,
) -> (Progress, Option<RunError>) {
    match period_report(definition, period, figures, limits) {
        Ok(report) => match write_period(definition, period, &report, out_dir) {
            (progress, None) => store_period(progress, store, definition, period, &report),
            failed => failed,
        },
        Err(error) => (Progress::default(), Some(error)),
    }
}


/// Fixed category of a figures failure, never the error text.
pub fn figures_category(error: &FiguresError) -> &'static str {
    match error.downcast_ref::<FigureError>() {
        Some(FigureError::Table(_)) => "table_out_of_retention",
        Some(FigureError::Fetch(FetchError::ReaderProfileChanged(_))) => "profile_changed",
        Some(FigureError::Fetch(FetchError::Malformed(_) | FetchError::TooLarge | FetchError::TooManyPoints)) => "malformed_reply",
        Some(FigureError::Fetch(
            FetchError::User
            | FetchError::Url(_)
            | FetchError::Password(_)
            | FetchError::PasswordEncoding(_)
            | FetchError::CaFile(_)
            | FetchError::Config(_)
            | FetchError::Timeout
            | FetchError::Database,
        )) => "settings",
        Some(FigureError::Fetch(FetchError::Stopped)) => "stopped",
        Some(FigureError::Fetch(_)) => "transport",
        Some(FigureError::Timestamp(_) | FigureError::Sla(_)) => "invalid_figure",
        None => "unknown",
    }
}


/// Fixed category of a run failure for the log line.
pub fn failure_category(error: &RunError) -> &'static str {
    match error {
        RunError::Figures(source) => figures_category(source),
        RunError::Store(source) => store_category(source),
        _ => "run",
    }
}


/// Whether a failure says a store or the metric store is out of reach; data and refusal categories stay healthy.
pub fn failure_unhealthy(error: &RunError) -> bool {
    match error {
        RunError::Figures(source) => matches!(figures_category(source), "settings" | "transport" | "profile_changed"),
        RunError::Store(source) => matches!(source, StoreError::Database { .. } | StoreError::Deadline | StoreError::Unavailable),
        _ => false,
    }
}


pub fn step_period(
    state: DefinitionRun,
    definition: &ReportDefinition,
    period: &Period,
    figures: &FiguresFn,
    sinks: (&Path, Option<&StoreFn>),
    limits: &ReportLimits,
) -> DefinitionRun {
    if state.stopped {
        state
    } else {
        let (progress, failure) = run_period(definition, period, figures, sinks, limits);
        let total = add_progress(state.progress, progress);
        match failure {
            None => DefinitionRun {
                progress: total,
                last_done: Some(period.end),
                stopped: false,
            },
            Some(error) => {
                let category = failure_category(&error);
                let definition_id = definition.id.as_str();
                let period_start = period.start;
                tracing::warn!(definition_id, period_start, category, "definition stopped: {error}");
                DefinitionRun {
                    progress: add_progress(
                        total,
                        Progress {
                            unhealthy: usize::from(failure_unhealthy(&error)),
                            ..failed_progress()
                        },
                    ),
                    stopped: true,
                    ..state
                }
            }
        }
    }
}


pub fn run_definition(
    definition: &ReportDefinition,
    figures: &FiguresFn,
    sinks: (&Path, Option<&StoreFn>),
    last_done: Option<i64>,
    now: i64,
    limits: &ReportLimits,
) -> DefinitionRun {
    let start = DefinitionRun {
        progress: Progress::default(),
        last_done,
        stopped: false,
    };
    let periods = id_ok(&definition.id)
        .then_some(())
        .ok_or(RunError::InvalidId)
        .and_then(|()| Ok(due_periods(definition, last_done, now, MAX_DUE_PERIODS)?));
    match periods {
        Err(error) => {
            tracing::warn!("report not run: {error}");
            DefinitionRun {
                progress: failed_progress(),
                ..start
            }
        }
        Ok(due) => due
            .iter()
            .fold(start, |state, period| step_period(state, definition, period, figures, sinks, limits)),
    }
}


pub fn run_due(
    definitions: &[ReportDefinition],
    figures: &FiguresFn,
    sinks: (&Path, Option<&StoreFn>),
    last_done: &BTreeMap<String, i64>,
    now: i64,
    limits: &ReportLimits,
) -> RunSummary {
    definitions.iter().fold(RunSummary::default(), |mut summary, definition| {
        let run = run_definition(definition, figures, sinks, last_done.get(&definition.id).copied(), now, limits);
        summary.written += run.progress.written;
        summary.already_written += run.progress.already_written;
        summary.failed += run.progress.failed;
        summary.stored += run.progress.stored;
        summary.already_stored += run.progress.already_stored;
        summary.evicted += run.progress.evicted;
        summary.unhealthy += run.progress.unhealthy;
        if let Some(end) = run.last_done {
            summary.last_done.insert(definition.id.clone(), end);
        }
        summary
    })
}
