use crate::cardinality::{due_tenant_caps, log_tenant_caps, CardinalityState};
use crate::decode::decode_request;
use crate::insert::{encode_rows, Batch, EncodeError, RefusedRow};
use crate::model::{Outcome, Refusal};
use crate::send::{failure_reason, statement_sender, was_sent, SendError};
use crate::settings::{validated_statement, MetricsSettings, SettingsError};
use crate::types::{AdmittedFn, Dropped, ElapsedFn};
use opentelemetry_proto::tonic::collector::metrics::v1::{ExportMetricsPartialSuccess, ExportMetricsServiceResponse};
use prost::Message;
use siem_ingest::error::InsertClass;
use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};
use thiserror::Error;


pub const STATUS_OK: u16 = 200;


pub const STATUS_BAD_REQUEST: u16 = 400;


pub const STATUS_UNAUTHORIZED: u16 = 401;


pub const STATUS_TOO_LARGE: u16 = 413;


pub const STATUS_INTERNAL: u16 = 500;


pub const STATUS_UNAVAILABLE: u16 = 503;


pub const PROTOBUF: &str = "application/x-protobuf";


pub const PLAIN: &str = "text/plain";


pub const TEXT_REFUSED: &str = "the request was refused";


pub const TEXT_TOO_LARGE: &str = "the request is over the size limit";


pub const TEXT_REVOKED: &str = "the sender is no longer admitted";


pub const TEXT_UNAVAILABLE: &str = "the metric store is unavailable, retry later";


pub const TEXT_FAILED: &str = "the export failed";


pub const TEXT_SETTINGS: &str = "the metric store settings are unavailable, retry later";


pub const RETRYABLE: [InsertClass; 4] = [
    InsertClass::Unavailable,
    InsertClass::TooManyParts,
    InsertClass::Timeout,
    InsertClass::Unauthorized,
];


/// What the route answers: a status, a fixed body, and whether the client is told to retry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    pub status: u16,
    pub retry_after: bool,
    pub content_type: &'static str,
    pub body: Vec<u8>,
}


/// The numbers an export record carries: points ClickHouse confirmed, points provably never sent, points of a batch that may have reached it: `stored + rejected + unknown` is every decoded point.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    pub stored: u64,
    pub rejected: u64,
    pub unknown: u64,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exported {
    pub reply: Reply,
    pub counts: Counts,
}


#[derive(Debug, Error)]
pub enum ReceiveError {
    #[error(transparent)]
    Statement(#[from] SettingsError),
    #[error(transparent)]
    Encode(#[from] EncodeError),
    #[error(transparent)]
    Send(#[from] SendError),
}


#[derive(Debug)]
pub struct ExportReport {
    pub rows: usize,
    pub dropped: Dropped,
    pub refusal: Option<Refusal>,
    pub refused: BTreeMap<RefusedRow, u64>,
    pub batches_sent: usize,
    pub failed_batch: Option<usize>,
    pub unsent_rows: usize,
    pub unknown_rows: usize,
    pub failure: Option<InsertClass>,
    pub revoked: bool,
}


pub fn fixed(status: u16, text: &str, retry_after: bool) -> Reply {
    Reply {
        status,
        retry_after,
        content_type: PLAIN,
        body: text.as_bytes().to_vec(),
    }
}


pub fn class_of(error: &SendError) -> Option<InsertClass> {
    match error {
        SendError::Failed(class) | SendError::NotSent(class) => Some(*class),
        SendError::Credentials => Some(InsertClass::Unauthorized),
        SendError::Grant => Some(InsertClass::Unauthorized),
        _ => None,
    }
}


/// Counts and reason names only, never payload text.
pub fn partial_text(report: &ExportReport) -> String {
    let dropped: Vec<String> = report.dropped.iter().map(|(reason, count)| format!("{reason} {count}")).collect();
    let refused: Vec<String> = report.refused.iter().map(|(reason, count)| format!("{reason} {count}")).collect();
    format!(
        "dropped [{}], refused [{}], not confirmed {}, outcome unknown {}",
        dropped.join(", "),
        refused.join(", "),
        report.unsent_rows,
        report.unknown_rows
    )
}


/// Every point decoded: the rows kept plus the ones dropped while decoding.
pub fn decoded_points(outcome: &Outcome) -> u64 {
    outcome
        .dropped
        .values()
        .fold(u64::try_from(outcome.rows.len()).unwrap_or(u64::MAX), |total, count| {
            total.saturating_add(*count)
        })
}


/// `rejected_data_points` = dropped, encode-refused and the rows of unsent batches.
pub fn rejected_points(report: &ExportReport) -> u64 {
    let unsent = u64::try_from(report.unsent_rows).unwrap_or(u64::MAX);
    report
        .dropped
        .values()
        .chain(report.refused.values())
        .fold(unsent, |total, count| total.saturating_add(*count))
}


pub fn accepted(report: &ExportReport) -> Exported {
    let rejected = rejected_points(report);
    let partial = (rejected > 0).then(|| ExportMetricsPartialSuccess {
        rejected_data_points: i64::try_from(rejected).unwrap_or(i64::MAX),
        error_message: partial_text(report),
    });
    let unknown = u64::try_from(report.unknown_rows).unwrap_or(u64::MAX);
    let refused: u64 = report.refused.values().fold(0, |total, count| total.saturating_add(*count));
    let sent_rows = report.rows.saturating_sub(report.unsent_rows);
    let stored = u64::try_from(sent_rows).unwrap_or(u64::MAX).saturating_sub(refused);
    Exported {
        reply: Reply {
            status: STATUS_OK,
            retry_after: false,
            content_type: PROTOBUF,
            body: ExportMetricsServiceResponse { partial_success: partial }.encode_to_vec(),
        },
        counts: Counts {
            stored,
            rejected: rejected.saturating_sub(unknown),
            unknown,
        },
    }
}


/// The status of a finished run: refusals 400 or 413, a revoked sender 401, nothing stored 503 or 500, else 200 with the partial count.
pub fn reply_of(report: &ExportReport) -> Exported {
    let nothing_stored = report.failed_batch.is_some() && report.batches_sent == 0;
    let retryable = report.failure.is_some_and(|class| RETRYABLE.contains(&class));
    let unknown = u64::try_from(report.unknown_rows).unwrap_or(u64::MAX);
    let refused = |reply: Reply| Exported {
        reply,
        counts: Counts {
            rejected: rejected_points(report).saturating_sub(unknown),
            unknown,
            ..Counts::default()
        },
    };
    match &report.refusal {
        Some(Refusal::TooLarge { .. }) => refused(fixed(STATUS_TOO_LARGE, TEXT_TOO_LARGE, false)),
        Some(_) => refused(fixed(STATUS_BAD_REQUEST, TEXT_REFUSED, false)),
        None if report.revoked && nothing_stored => refused(fixed(STATUS_UNAUTHORIZED, TEXT_REVOKED, false)),
        None if retryable && nothing_stored => refused(fixed(STATUS_UNAVAILABLE, TEXT_UNAVAILABLE, true)),
        None if nothing_stored => refused(fixed(STATUS_INTERNAL, TEXT_FAILED, false)),
        None => accepted(report),
    }
}


/// A fixed answer for a run that could not start: settings or credentials unreadable is a retryable 503, anything else a 500.
pub fn error_reply(error: &ReceiveError) -> Reply {
    match error {
        ReceiveError::Encode(_) => fixed(STATUS_INTERNAL, TEXT_FAILED, false),
        ReceiveError::Statement(_) | ReceiveError::Send(_) => fixed(STATUS_UNAVAILABLE, TEXT_SETTINGS, true),
    }
}


/// A fixed line for the log: a send failure through its fixed `Display`, any other error as a category.
pub fn error_text(error: &ReceiveError) -> String {
    match error {
        ReceiveError::Send(send) => send.to_string(),
        ReceiveError::Statement(_) => "the settings are refused".to_owned(),
        ReceiveError::Encode(_) => "the batch limits are refused".to_owned(),
    }
}


/// Encodes and sends one decoded outcome on one settings snapshot; no state is taken and `admitted` is asked before every batch.
pub fn run_insert_with(
    settings: &MetricsSettings,
    outcome: Outcome,
    now_nanos: u64,
    elapsed: &ElapsedFn,
    admitted: &AdmittedFn,
) -> Result<ExportReport, ReceiveError> {
    let statement = validated_statement(settings)?;
    let encoded = encode_rows(&outcome.rows, &settings.limits, now_nanos)?;
    let mut link = None;
    let mut sent = 0;
    let mut failed = None;
    let mut failure = None;
    let mut reason = None;
    let mut revoked = false;
    let mut unsent_rows = 0;
    let mut unknown_rows = 0;
    encoded.batches.iter().for_each(|batch: &Batch| {
        if failed.is_none() && !admitted() {
            revoked = true;
            failed = Some(sent);
        }
        let mut attempted_failure = false;
        let delivered = failed.is_none()
            && match link.get_or_insert_with(|| statement_sender(settings, statement.clone(), elapsed)) {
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
    });
    if let Some(text) = reason {
        tracing::warn!(reason = text, "metrics export insert failed on POST /v1/metrics");
    }
    link.and_then(Result::err).map_or(Ok(()), |error| Err(ReceiveError::Send(error)))?;
    Ok(ExportReport {
        rows: outcome.rows.len(),
        dropped: outcome.dropped,
        refusal: outcome.refusal,
        refused: encoded.refused,
        batches_sent: sent,
        failed_batch: failed,
        unsent_rows,
        unknown_rows,
        failure,
        revoked,
    })
}


/// Decodes under the process cardinality state, held for the one decode only (no I/O under it), then encodes and stores outside it.
pub fn receive_export(
    settings: &MetricsSettings,
    request: &[u8],
    tenant: &str,
    state: &Mutex<CardinalityState>,
    now_nanos: u64,
    elapsed: &ElapsedFn,
    admitted: &AdmittedFn,
) -> Exported {
    let (outcome, caps) = {
        let mut held = state.lock().unwrap_or_else(PoisonError::into_inner);
        let decoded = decode_request(request, tenant, &settings.limits, &mut held);
        let due = due_tenant_caps(&mut held, tenant, &decoded.dropped, None, now_nanos);
        (decoded, due)
    };
    log_tenant_caps(tenant, &caps);
    let points = decoded_points(&outcome);
    match run_insert_with(settings, outcome, now_nanos, elapsed, admitted) {
        Ok(report) => reply_of(&report),
        Err(error) => {
            let reason = error_text(&error);
            tracing::warn!(reason, "metrics export failed");
            Exported {
                reply: error_reply(&error),
                counts: Counts {
                    rejected: points,
                    ..Counts::default()
                },
            }
        }
    }
}
