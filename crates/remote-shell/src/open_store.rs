use crate::audit::escape_cut;
use crate::error::{RequestError, StoreError};
use crate::open::MAX_CLOCK_SKEW_SECONDS;
use crate::recording::GoodPart;
use crate::request::{check_now, check_request_id, check_requester_of, REQUEST_LIFETIME_SECONDS};
use crate::serve::serve_row;
use crate::session::CloseReason;
use crate::store::{check_reference, reason_token, run, to_i64};
use crate::store_model::{Param, SessionRow, Statement};
use crate::types::{Row, Seconds};
use core_pg::scope::TenantScope;
use std::future::Future;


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
