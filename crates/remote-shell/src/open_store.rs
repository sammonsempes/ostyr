use crate::audit::escape_cut;
use crate::error::{RequestError, StoreError};
use crate::open::MAX_CLOCK_SKEW_SECONDS;
use crate::request::{check_now, check_request_id, check_requester_of, REQUEST_LIFETIME_SECONDS};
use crate::serve::serve_row;
use crate::session::CloseReason;
use crate::store::{check_reference, reason_token, run};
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
    RETURNING session_id, requester, asset, ticket, opened_at, closed_at, close_reason, recording_frames, recording_hash, recording_bytes";


/// Params `$2` session id, `$3` closed_at, `$4` reason; a documented recording-less close: the recording columns stay null.
pub const CLOSE_WITHOUT_RECORDING_SQL: &str = "UPDATE remote_shell_sessions SET closed_at = $3, close_reason = $4 \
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
    check_reference("session_id", session_id)?;
    let params = vec![
        Param::Text(session_id.to_owned()),
        Param::Int(now),
        Param::Text(reason_token(reason).to_owned()),
    ];
    let rows = run(exec, scope, CLOSE_WITHOUT_RECORDING_SQL, params).await?;
    if rows.is_empty() {
        Err(StoreError::AlreadyClosed {
            session_id: escape_cut(session_id),
        })
    } else {
        Ok(())
    }
}
