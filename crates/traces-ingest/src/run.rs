use crate::budget::{admit, allowed_rows, give_back, limited_rows, since, Context, SpanBudget};
use crate::decode::decode_traces;
use crate::insert::{insert_statement, stream_spans};
use crate::model::Refusal;
use crate::sampling::Sampling;
use crate::settings::{load_traces_settings, to_metrics_settings, TracesSettings};
use crate::types::{AdmittedFn, Dropped, RefusedCounts};
use metrics_ingest::insert::{Batch, EncodeError};
use metrics_ingest::send::{failure_reason, statement_sender, was_sent, SendError};
use metrics_ingest::settings::{LoadError, SettingsError};
use metrics_ingest::types::ElapsedFn;
use siem_ingest::error::InsertClass;
use std::io::{self, Write};
use std::path::Path;
use std::time::Instant;
use thiserror::Error;


#[derive(Debug, Error)]
pub enum RunError {
    #[error(transparent)]
    Settings(#[from] LoadError),
    #[error(transparent)]
    Statement(#[from] SettingsError),
    #[error(transparent)]
    Encode(#[from] EncodeError),
    #[error(transparent)]
    Send(#[from] SendError),
}


#[derive(Debug)]
pub struct RunReport {
    pub tenant: String,
    pub rows: usize,
    pub dropped: Dropped,
    pub sampled_out: u64,
    pub refusal: Option<Refusal>,
    pub refused: RefusedCounts,
    pub batches_planned: usize,
    pub batches_sent: usize,
    pub failed_batch: Option<usize>,
    pub unsent_rows: usize,
    pub unknown_rows: usize,
    pub give_back_expired: u64,
    pub rate_limited: u64,
    pub failure: Option<InsertClass>,
    pub revoked: bool,
}


/// The class of a refused batch, when the sender reports one.
pub fn class_of(error: &SendError) -> Option<InsertClass> {
    match error {
        SendError::Failed(class) | SendError::NotSent(class) => Some(*class),
        SendError::Credentials | SendError::Grant => Some(InsertClass::Unauthorized),
        _ => None,
    }
}


/// Decodes for the authenticated `tenant`, encodes and sends; the settings file is read once for this run.
pub fn run_insert(
    settings_path: &Path,
    request: &[u8],
    tenant: &str,
    sampling: &Sampling,
    now_nanos: u64,
    elapsed: &ElapsedFn,
) -> Result<RunReport, RunError> {
    let traces = load_traces_settings(settings_path)?;
    let budget = SpanBudget::default();
    let origin = Instant::now();
    let monotonic = || since(origin);
    let context = Context {
        sampling,
        budget: &budget,
        now_nanos,
        monotonic: &monotonic,
    };
    run_insert_with(&traces, request, tenant, &context, elapsed, &|| true)
}


/// As `run_insert` on one settings snapshot; `admitted` is asked before every batch, and a refusal sends nothing more.
pub fn run_insert_with(
    traces: &TracesSettings,
    request: &[u8],
    tenant: &str,
    context: &Context,
    elapsed: &ElapsedFn,
    admitted: &AdmittedFn,
) -> Result<RunReport, RunError> {
    let now_nanos = context.now_nanos;
    let statement = insert_statement(&traces.database, &traces.table)?;
    let outcome = decode_traces(request, tenant, &traces.limits, context.sampling, now_nanos);
    let row_count = outcome.rows.len();
    let admission = admit(context.budget, &traces.limits, context.monotonic, row_count);
    let mut rows = outcome.rows;
    rows.truncate(allowed_rows(&admission));
    let settings = to_metrics_settings(traces);
    let mut link = None;
    let mut planned = 0;
    let mut sent = 0;
    let mut failed = None;
    let mut failure = None;
    let mut reason = None;
    let mut revoked = false;
    let mut unsent_rows = 0;
    let mut unknown_rows = 0;
    let mut emit = |batch: Batch| {
        planned += 1;
        if failed.is_none() && !admitted() {
            revoked = true;
            failed = Some(sent);
        }
        let mut attempted_failure = false;
        let delivered = failed.is_none()
            && match link.get_or_insert_with(|| statement_sender(&settings, statement.clone(), elapsed)) {
                Ok(send) => send(&batch.body)
                    .map_err(|error| {
                        failure = class_of(&error);
                        reason = failure_reason(&error);
                        attempted_failure = was_sent(&error);
                    })
                    .is_ok(),
                Err(_) => false,
            };
        if delivered {
            sent += 1;
        } else {
            unsent_rows += batch.rows;
            unknown_rows += if attempted_failure { batch.rows } else { 0 };
            failed.get_or_insert(sent);
        }
    };
    let streamed = stream_spans(rows, &traces.limits, now_nanos, &mut emit);
    if let Some(text) = reason {
        tracing::warn!(reason = text, "traces export insert failed");
    }
    let refused_rows = streamed.as_ref().map_or(allowed_rows(&admission), |counts| {
        usize::try_from(counts.values().sum::<u64>()).unwrap_or(usize::MAX)
    });
    let limited = limited_rows(&admission);
    let returned = refused_rows.saturating_add(unsent_rows.saturating_sub(unknown_rows));
    let expired = give_back(context.budget, admission, returned);
    let refused = streamed?;
    link.and_then(Result::err).map_or(Ok(()), |error| Err(RunError::Send(error)))?;
    Ok(RunReport {
        tenant: outcome.tenant,
        rows: row_count,
        dropped: outcome.dropped,
        sampled_out: outcome.sampled_out,
        refusal: outcome.refusal,
        refused,
        batches_planned: planned,
        batches_sent: sent,
        failed_batch: failed,
        unsent_rows,
        unknown_rows,
        give_back_expired: expired,
        rate_limited: u64::try_from(limited).unwrap_or(u64::MAX),
        failure,
        revoked,
    })
}


/// Counts only: no payload text and no server message.
pub fn write_report(report: &RunReport, out: &mut dyn Write) -> io::Result<()> {
    writeln!(out, "tenant {}", report.tenant)?;
    writeln!(out, "rows {}", report.rows)?;
    writeln!(out, "sampled_out {}", report.sampled_out)?;
    report
        .refusal
        .iter()
        .try_for_each(|refusal| writeln!(out, "request refused {refusal:?}"))?;
    report
        .dropped
        .iter()
        .try_for_each(|(reason, count)| writeln!(out, "dropped {reason} {count}"))?;
    report
        .refused
        .iter()
        .try_for_each(|(reason, count)| writeln!(out, "refused {reason} {count}"))?;
    writeln!(out, "rate_limited {}", report.rate_limited)?;
    writeln!(out, "batches planned {}", report.batches_planned)?;
    writeln!(out, "batches sent {}", report.batches_sent)?;
    report.failed_batch.iter().try_for_each(|index| writeln!(out, "failed batch {index}"))?;
    writeln!(out, "outcome_unknown {}", report.unknown_rows)?;
    writeln!(out, "give_back_expired {}", report.give_back_expired)
}
