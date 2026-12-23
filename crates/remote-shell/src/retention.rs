use crate::audit::escape_cut;
use crate::error::StoreError;
use crate::recording_files::{judge_recording, recording_entries, remove_recording, sync_directory};
use crate::recording_files_model::{EntryState, FilesError};
use crate::request::DAY_SECONDS;
use crate::retention_model::{
    DueRow, RetentionReport, RowOutcome, SweepError, SweepOutcome, SweepParts, TenantSweep, MAX_DIR_ENTRIES, ORPHAN_LOOKUP_IDS,
    RECORDING_RETENTION_DAYS, RETENTION_BATCH,
};
use crate::store::{cell, int_of, optional_int, required, text_of};
use crate::store_model::{Param, Statement};
use crate::types::{Row, Seconds};
use core_audit::log::append_declared;
use core_audit::model::{Actor, ActorKind, NewEntry, Outcome};
use core_pg::scope::{tenant_of, TenantScope};
use std::io::ErrorKind;
use time::OffsetDateTime;


pub const COL_DUE_SESSION: usize = 0;


pub const COL_DUE_CLOSED_AT: usize = 1;


pub const COL_DUE_FILE_BYTES: usize = 2;


pub const COL_KEPT_ID: usize = 0;


pub const AUDIT_DELETED: &str = "shell.recording_deleted";


pub const RETENTION_MODULE: &str = "remote_shell.retention";


pub const REASON_RETENTION: &str = "retention";


pub const UNKNOWN_BYTES: &str = "unknown";


/// The log's name for a row whose cells do not decode.
pub const UNREAD_ROW: &str = "unreadable row";


/// `attempt` is the tick's time: a deletion cut before its mark is audited again by the next tick, under another attempt.
pub const RETENTION_AUDIT_KEYS: [&str; 5] = ["shell_id", "bytes", "reason", "entry", "attempt"];


/// Params `$2` the cutoff, `$3` the batch: closed rows with or without a hash; an id no file can have never takes a place in the batch.
pub const DUE_SQL: &str = "SELECT session_id, closed_at, recording_file_bytes FROM remote_shell_sessions \
    WHERE tenant = $1 AND closed_at < $2 AND recording_deleted_at IS NULL AND session_id ~ '^[0-9a-f]{32}$' ORDER BY closed_at, session_id LIMIT $3";


/// Params `$2` session id, `$3` the mark, `$4` the row's `closed_at` as read: with it, both indexes the planner may take are point lookups.
pub const MARK_DELETED_SQL: &str = "UPDATE remote_shell_sessions SET recording_deleted_at = $3 \
    WHERE tenant = $1 AND session_id = $2 AND closed_at = $4 AND recording_deleted_at IS NULL RETURNING session_id";


/// Params `$2` ids joined by commas: one key lookup per id; the mark is read outside the `WHERE`, so the partial index is never a choice.
pub const KEPT_IDS_SQL: &str = "SELECT wanted.id FROM unnest(string_to_array($2, ',')) AS wanted(id) \
    WHERE (SELECT s.recording_deleted_at IS NULL FROM remote_shell_sessions s WHERE s.tenant = $1 AND s.session_id = wanted.id)";


/// The time of the audit records, and the cutoff a due row closed before; a clock that no audit record can hold is refused.
pub fn sweep_times(now: Seconds) -> Result<(OffsetDateTime, Seconds), SweepError> {
    let at = OffsetDateTime::from_unix_timestamp(now)
        .ok()
        .filter(|_time| now >= 0)
        .ok_or(SweepError::Clock)?;
    Ok((at, now - RECORDING_RETENTION_DAYS * DAY_SECONDS))
}


pub fn decode_due(row: &Row) -> Result<DueRow, StoreError> {
    Ok(DueRow {
        session_id: text_of(required(cell(row, COL_DUE_SESSION, "session_id")?, "session_id")?, "session_id")?,
        closed_at: int_of(required(cell(row, COL_DUE_CLOSED_AT, "closed_at")?, "closed_at")?, "closed_at")?,
        file_bytes: optional_int(row, COL_DUE_FILE_BYTES, "recording_file_bytes")?,
    })
}


pub fn entry_word(state: EntryState) -> &'static str {
    match state {
        EntryState::Absent => "absent",
        EntryState::Own => "recording",
        EntryState::NoHeader => "no_header",
        EntryState::NotRegular => "not_regular",
        EntryState::Foreign => "foreign",
        EntryState::TooRecent => "too_recent",
    }
}


/// Written before the file goes: the decision to delete. The row's `recording_deleted_at` says that it is done.
pub fn deletion_entry(tenant: &str, row: &DueRow, state: EntryState, at: OffsetDateTime) -> NewEntry {
    let bytes = row.file_bytes.map_or_else(|| UNKNOWN_BYTES.to_owned(), |count| count.to_string());
    let parameters = [
        ("shell_id", row.session_id.clone()),
        ("bytes", bytes),
        ("reason", REASON_RETENTION.to_owned()),
        ("entry", entry_word(state).to_owned()),
        ("attempt", at.unix_timestamp().to_string()),
    ];
    NewEntry {
        timestamp: at,
        actor: Actor {
            kind: ActorKind::System,
            id: RETENTION_MODULE.to_owned(),
        },
        tenant: tenant.to_owned(),
        module: RETENTION_MODULE.to_owned(),
        action: AUDIT_DELETED.to_owned(),
        target: row.session_id.clone(),
        outcome: Outcome::Success,
        request_id: AUDIT_DELETED.to_owned(),
        justification: None,
        parameters: parameters.into_iter().map(|(key, value)| (key.to_owned(), value)).collect(),
    }
}


/// Whether this call took the entry away; one already gone is no failure.
pub fn removed(result: Result<(), FilesError>) -> Result<bool, FilesError> {
    match result {
        Ok(()) => Ok(true),
        Err(FilesError::Remove(ErrorKind::NotFound)) => Ok(false),
        Err(error) => Err(error),
    }
}


async fn ask(parts: &mut SweepParts<'_, '_>, scope: &TenantScope, sql: &'static str, params: Vec<Param>) -> Result<Vec<Row>, StoreError> {
    (parts.exec)(scope, Statement { sql, params }).await
}


/// Audit, unlink, sync, mark: a cut before the mark leaves the row to the next tick, never a marked row with its file still there.
async fn delete_judged(
    parts: &mut SweepParts<'_, '_>,
    scope: &TenantScope,
    row: &DueRow,
    state: EntryState,
    at: OffsetDateTime,
) -> Result<RowOutcome, SweepError> {
    append_declared(parts.audit, deletion_entry(tenant_of(scope), row, state, at), &RETENTION_AUDIT_KEYS)?;
    let taken = state != EntryState::Absent && removed(remove_recording(parts.dir, &row.session_id))?;
    sync_directory(parts.dir)?;
    let params = vec![
        Param::Text(row.session_id.clone()),
        Param::Int(at.unix_timestamp()),
        Param::Int(row.closed_at),
    ];
    let marked = !ask(parts, scope, MARK_DELETED_SQL, params).await?.is_empty();
    Ok(match (marked, taken, state) {
        (false, _, _) => RowOutcome::AlreadyMarked,
        (true, false, _) => RowOutcome::AlreadyGone,
        (true, true, EntryState::NotRegular) => RowOutcome::NotRegular,
        (true, true, _) => RowOutcome::Deleted,
    })
}


/// Judges the entry first: another session's file, or one that does not prove its own age, is kept with nothing audited and nothing marked.
async fn delete_row(
    parts: &mut SweepParts<'_, '_>,
    scope: &TenantScope,
    row: &DueRow,
    at: OffsetDateTime,
    cutoff: Seconds,
) -> Result<RowOutcome, SweepError> {
    match judge_recording(parts.dir, tenant_of(scope), &row.session_id, cutoff)? {
        EntryState::Foreign => Ok(RowOutcome::Foreign),
        EntryState::TooRecent => Ok(RowOutcome::TooRecent),
        state => delete_judged(parts, scope, row, state, at).await,
    }
}


pub fn outcome_of_error(error: &SweepError) -> RowOutcome {
    match error {
        SweepError::Files(FilesError::BadSessionId) => RowOutcome::BadId,
        SweepError::Audit(_) => RowOutcome::AuditFailed,
        _other => RowOutcome::Failed,
    }
}


pub fn tally(report: &mut RetentionReport, outcome: RowOutcome) {
    let count = match outcome {
        RowOutcome::Deleted => &mut report.deleted,
        RowOutcome::AlreadyGone => &mut report.already_gone,
        RowOutcome::NotRegular => &mut report.not_regular,
        RowOutcome::AlreadyMarked => &mut report.already_marked,
        RowOutcome::Foreign => &mut report.foreign,
        RowOutcome::TooRecent => &mut report.too_recent,
        RowOutcome::BadId => &mut report.bad_id,
        RowOutcome::AuditFailed => &mut report.audit_failed,
        RowOutcome::Failed => &mut report.failed,
    };
    *count += 1;
}


/// One row to its outcome; whatever keeps a file, or finds something else in its place, is logged with the session id.
async fn settle_row(
    parts: &mut SweepParts<'_, '_>,
    scope: &TenantScope,
    row: Result<DueRow, StoreError>,
    at: OffsetDateTime,
    cutoff: Seconds,
) -> RowOutcome {
    let shell = row
        .as_ref()
        .map_or_else(|_unread| UNREAD_ROW.to_owned(), |due| escape_cut(&due.session_id));
    let settled = match row {
        Ok(due) => delete_row(parts, scope, &due, at, cutoff).await,
        Err(error) => Err(SweepError::Store(error)),
    };
    match settled {
        Ok(outcome) => {
            if matches!(outcome, RowOutcome::Foreign | RowOutcome::TooRecent | RowOutcome::NotRegular) {
                let found = format!("{outcome:?}");
                tracing::error!(shell_id = shell, recording_replaced = found);
            }
            outcome
        }
        Err(error) => {
            let cause = error.to_string();
            tracing::error!(shell_id = shell, recording_kept = cause);
            outcome_of_error(&error)
        }
    }
}


/// The tenant's oldest due rows, one batch; a row closed at the cutoff or later, a future one included, refuses the batch before any deletion.
async fn sweep_tenant(
    parts: &mut SweepParts<'_, '_>,
    scope: &TenantScope,
    at: OffsetDateTime,
    cutoff: Seconds,
) -> Result<RetentionReport, SweepError> {
    let params = vec![Param::Int(cutoff), Param::Int(RETENTION_BATCH as i64)];
    let rows = ask(parts, scope, DUE_SQL, params).await?;
    let due: Vec<Result<DueRow, StoreError>> = rows.iter().map(decode_due).collect();
    if due.iter().flatten().any(|row| row.closed_at >= cutoff) {
        Err(SweepError::NotDue)
    } else {
        let mut report = RetentionReport {
            full_batch: due.len() >= RETENTION_BATCH,
            ..RetentionReport::default()
        };
        for row in due {
            tally(&mut report, settle_row(parts, scope, row, at, cutoff).await);
        }
        Ok(report)
    }
}


/// What no sweep of these tenants will ever delete: a file with no row, a file whose row is already marked, any other entry.
async fn count_orphans(parts: &mut SweepParts<'_, '_>, tenants: &[TenantScope]) -> Result<usize, SweepError> {
    let entries = recording_entries(parts.dir, MAX_DIR_ENTRIES)?;
    let mut unclaimed = entries.ids;
    for scope in tenants {
        let asked: Vec<String> = unclaimed.iter().cloned().collect();
        for ids in asked.chunks(ORPHAN_LOOKUP_IDS) {
            let params = vec![Param::Text(ids.join(","))];
            for row in ask(parts, scope, KEPT_IDS_SQL, params).await? {
                unclaimed.remove(&text_of(required(cell(&row, COL_KEPT_ID, "id")?, "id")?, "id")?);
            }
        }
    }
    Ok(unclaimed.len() + entries.others)
}


fn log_outcome(outcome: &SweepOutcome) {
    for swept in &outcome.tenants {
        let tenant = swept.tenant.as_str();
        match &swept.result {
            Ok(report) => {
                let counts = format!("{report:?}");
                tracing::info!(tenant, recording_sweep = counts);
            }
            Err(error) => {
                let cause = error.to_string();
                tracing::error!(tenant, recording_sweep_failed = cause);
            }
        }
    }
    match &outcome.orphans {
        Ok(0) => {}
        Ok(count) => {
            let orphans = *count;
            tracing::warn!(recording_orphans = orphans);
        }
        Err(error) => {
            let cause = error.to_string();
            tracing::error!(recording_orphans_unknown = cause);
        }
    }
}


/// One tick over the platform's tenants, on a blocking thread; one tenant's failure never stops the next. A tick that meets a running one is `Busy`.
pub async fn sweep_recordings(mut parts: SweepParts<'_, '_>, tenants: &[TenantScope], now: Seconds) -> Result<SweepOutcome, SweepError> {
    let _running = parts.gate.try_lock().map_err(|_held| SweepError::Busy)?;
    let (at, cutoff) = sweep_times(now)?;
    let mut swept = Vec::new();
    for scope in tenants {
        swept.push(TenantSweep {
            tenant: tenant_of(scope).to_owned(),
            result: sweep_tenant(&mut parts, scope, at, cutoff).await,
        });
    }
    let outcome = SweepOutcome {
        tenants: swept,
        orphans: count_orphans(&mut parts, tenants).await,
    };
    log_outcome(&outcome);
    Ok(outcome)
}
