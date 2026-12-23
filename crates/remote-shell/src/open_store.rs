use crate::audit::escape_cut;
use crate::error::{RequestError, StoreError};
use crate::open::MAX_CLOCK_SKEW_SECONDS;
use crate::policy::CEILING_MAX_DURATION_SECONDS;
use crate::recording::GoodPart;
use crate::request::{check_now, check_request_id, check_requester_of, REQUEST_LIFETIME_SECONDS};
use crate::serve::{refuse_unless, serve_row};
use crate::session::CloseReason;
use crate::store::{check_reference, optional_int, reason_token, run, to_i64};
use crate::store_model::{OpenRow, OpenRows, Param, SessionRow, SignedBounds, Statement};
use crate::types::{Row, Seconds, StoreExec};
use core_pg::scope::{tenant_of, TenantScope};
use std::future::Future;


pub const CEILING_SECONDS: Seconds = CEILING_MAX_DURATION_SECONDS as Seconds;


/// Open rows one sweep reads at most: twice the sessions a tenant can open in a day, so live rows never hide a stale one.
pub const MAX_OPEN_ROWS: u32 = 4_096;


pub const COL_SIGNED_EXPIRES_AT: usize = 13;


pub const COL_SIGNED_MAX_SECONDS: usize = 14;


/// Params `$2` limit: the open rows, oldest first, in the columns of `LIST_SQL`, each with the bounds of its own signed order; `tenant || ''` leaves the planner the index of `rshell_0014` alone.
pub const OPEN_ROWS_SQL: &str = "SELECT s.session_id, s.requester, s.asset, s.ticket, s.opened_at, s.closed_at, s.close_reason, s.recording_frames, \
    s.recording_hash, s.recording_bytes, s.recording_partial_hash, s.recording_partial_bytes, s.recording_deleted_at, b.expires_at, b.max_seconds \
    FROM remote_shell_sessions s LEFT JOIN LATERAL (SELECT g.expires_at, g.max_seconds FROM remote_shell_signed g \
    WHERE g.tenant = s.tenant AND g.session_id = s.session_id LIMIT 1) b ON true \
    WHERE (s.tenant || '') = $1 AND s.closed_at IS NULL ORDER BY s.opened_at, s.session_id LIMIT $2";


/// Params `$2` request id, `$3` requester, `$4` now, `$5` lifetime, `$6` clock skew: the request moves to used and the register row opens in one statement, or neither does.
pub const OPEN_FROM_REQUEST_SQL: &str = "WITH used AS (UPDATE remote_shell_requests SET state = 'used' WHERE tenant = $1 AND request_id = $2 \
    AND state = 'pending' AND kind = 'shell' AND requester = $3 AND created_at > $4::bigint - $5::bigint AND created_at <= $4::bigint + $6::bigint \
    RETURNING request_id, requester, asset, ticket) \
    INSERT INTO remote_shell_sessions (tenant, session_id, requester, asset, ticket, opened_at) \
    SELECT $1::text, request_id, requester, asset, ticket, $4::bigint FROM used \
    RETURNING session_id, requester, asset, ticket, opened_at, closed_at, close_reason, recording_frames, recording_hash, recording_bytes, \
    recording_partial_hash, recording_partial_bytes, recording_deleted_at";


/// Params `$2` session id, `$3` closed_at, `$4` reason; a documented recording-less close: the recording columns stay null.
pub const CLOSE_WITHOUT_RECORDING_SQL: &str = "UPDATE remote_shell_sessions SET closed_at = $3, close_reason = $4 \
    WHERE tenant = $1 AND session_id = $2 AND closed_at IS NULL AND opened_at <= $3 RETURNING session_id";


/// As `CLOSE_WITHOUT_RECORDING_SQL` plus `$5`, the bytes of a file that no hash vouches for: the budget counts it while it is on disk.
pub const CLOSE_UNPROVED_SQL: &str = "UPDATE remote_shell_sessions SET closed_at = $3, close_reason = $4, recording_file_bytes = $5 \
    WHERE tenant = $1 AND session_id = $2 AND closed_at IS NULL AND opened_at <= $3 RETURNING session_id";


/// Params `$2` session id, `$3` closed_at, `$4` reason, `$5` and `$6` the hash of the last good frame and the bytes up to it, `$7` the file's size.
pub const CLOSE_ABANDONED_SQL: &str = "UPDATE remote_shell_sessions SET closed_at = $3, close_reason = $4, recording_partial_hash = $5, \
    recording_partial_bytes = $6, recording_file_bytes = $7 \
    WHERE tenant = $1 AND session_id = $2 AND closed_at IS NULL AND opened_at <= $3 RETURNING session_id";


pub fn open_params(request_id: &str, requester: &str, now: Seconds) -> Vec<Param> {
    vec![
        Param::Text(request_id.to_owned()),
        Param::Text(requester.to_owned()),
        Param::Int(now),
        Param::Int(REQUEST_LIFETIME_SECONDS),
        Param::Int(MAX_CLOCK_SKEW_SECONDS),
    ]
}


/// Consumes the pending shell request of this requester and opens its register row in one statement; any other call is `NotAvailable`, whatever the cause.
pub async fn open_from_request<Executor, Pending>(
    exec: &mut Executor,
    scope: &TenantScope,
    request_id: &str,
    requester: &str,
    now: Seconds,
) -> Result<SessionRow, RequestError>
where
    Executor: FnMut(&TenantScope, Statement) -> Pending,
    Pending: Future<Output = Result<Vec<Row>, StoreError>>,
{
    check_request_id(request_id)?;
    check_requester_of(requester)?;
    check_now(now)?;
    let rows = run(exec, scope, OPEN_FROM_REQUEST_SQL, open_params(request_id, requester, now)).await?;
    let first = rows.first().ok_or(RequestError::NotAvailable)?;
    Ok(serve_row(first)?)
}


pub fn closed_once(rows: &[Row], session_id: &str) -> Result<(), StoreError> {
    if rows.is_empty() {
        Err(StoreError::AlreadyClosed {
            session_id: escape_cut(session_id),
        })
    } else {
        Ok(())
    }
}


/// The bridge's `close_bare`: an open row closes with no proved recording, and with the size of its file when one was made.
pub async fn close_unproved<Executor, Pending>(
    exec: &mut Executor,
    scope: &TenantScope,
    session_id: &str,
    reason: CloseReason,
    now: Seconds,
    file_bytes: Option<u64>,
) -> Result<(), StoreError>
where
    Executor: FnMut(&TenantScope, Statement) -> Pending,
    Pending: Future<Output = Result<Vec<Row>, StoreError>>,
{
    check_reference("session_id", session_id)?;
    let mut params = vec![
        Param::Text(session_id.to_owned()),
        Param::Int(now),
        Param::Text(reason_token(reason).to_owned()),
    ];
    let sql = match file_bytes {
        Some(bytes) => {
            params.push(Param::Int(to_i64("recording_file_bytes", bytes)?));
            CLOSE_UNPROVED_SQL
        }
        None => CLOSE_WITHOUT_RECORDING_SQL,
    };
    closed_once(&run(exec, scope, sql, params).await?, session_id)
}


/// Closes a crashed bridge's open row with what its file proves: `part` up to the last good frame, `file_bytes` the size on disk.
pub async fn close_abandoned<Executor, Pending>(
    exec: &mut Executor,
    scope: &TenantScope,
    session_id: &str,
    part: &GoodPart,
    file_bytes: u64,
    now: Seconds,
) -> Result<(), StoreError>
where
    Executor: FnMut(&TenantScope, Statement) -> Pending,
    Pending: Future<Output = Result<Vec<Row>, StoreError>>,
{
    let params = vec![
        Param::Text(session_id.to_owned()),
        Param::Int(now),
        Param::Text(reason_token(CloseReason::Abandoned).to_owned()),
        Param::Bytes(part.hash.to_vec()),
        Param::Int(to_i64("recording_partial_bytes", part.bytes)?),
        Param::Int(to_i64("recording_file_bytes", file_bytes)?),
    ];
    closed_once(&run(exec, scope, CLOSE_ABANDONED_SQL, params).await?, session_id)
}


/// Closes an open row with no recording; a row already closed or unknown is `AlreadyClosed`.
pub async fn close_without_recording<Executor, Pending>(
    exec: &mut Executor,
    scope: &TenantScope,
    session_id: &str,
    reason: CloseReason,
    now: Seconds,
) -> Result<(), StoreError>
where
    Executor: FnMut(&TenantScope, Statement) -> Pending,
    Pending: Future<Output = Result<Vec<Row>, StoreError>>,
{
    close_unproved(exec, scope, session_id, reason, now, None).await
}


/// Half a signed record, or a maximum no signer can write, is refused: it would close a running session early.
pub fn signed_bounds(row: &Row) -> Result<Option<SignedBounds>, StoreError> {
    let expires_at = optional_int(row, COL_SIGNED_EXPIRES_AT, "expires_at")?;
    let max_seconds = optional_int(row, COL_SIGNED_MAX_SECONDS, "max_seconds")?;
    refuse_unless("max_seconds", expires_at.is_some() == max_seconds.is_some())?;
    refuse_unless("max_seconds", max_seconds.is_none_or(|seconds| (1..=CEILING_SECONDS).contains(&seconds)))?;
    Ok(expires_at.zip(max_seconds).map(|(expires, longest)| SignedBounds {
        expires_at: expires,
        max_seconds: longest,
    }))
}


pub fn open_row(row: &Row) -> Result<OpenRow, StoreError> {
    Ok(OpenRow {
        row: serve_row(row)?,
        bounds: signed_bounds(row)?,
    })
}


/// The tenant's open rows for the stale sweep; a row refused alone is counted, and a list cut at `MAX_OPEN_ROWS` is never silent.
pub async fn open_rows(mut exec: &mut StoreExec<'_>, scope: &TenantScope) -> Result<OpenRows, StoreError> {
    let fetched = run(&mut exec, scope, OPEN_ROWS_SQL, vec![Param::Int(i64::from(MAX_OPEN_ROWS) + 1)]).await?;
    let wanted = MAX_OPEN_ROWS as usize;
    let truncated = fetched.len() > wanted;
    let served: Vec<Result<OpenRow, StoreError>> = fetched.iter().take(wanted).map(open_row).collect();
    let skipped = served.iter().filter(|outcome| outcome.is_err()).count();
    let tenant = tenant_of(scope);
    if truncated {
        tracing::error!(tenant, max_open_rows = MAX_OPEN_ROWS, "open sessions left unread");
    }
    if skipped > 0 {
        tracing::error!(tenant, skipped, "open sessions refused");
    }
    Ok(OpenRows {
        rows: served.into_iter().flatten().collect(),
        skipped,
        truncated,
    })
}
