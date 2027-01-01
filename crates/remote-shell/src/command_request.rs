use crate::command_request_model::{CommandBinding, CommandPendingPage, CommandRow, NewCommandRequest};
use crate::error::{RequestError, StoreError};
use crate::open::MAX_CLOCK_SKEW_SECONDS;
use crate::request::{
    check_new, check_now, check_request_id, check_requester_of, decode_request, new_request_id, refusal_of_status, DAY_SECONDS,
    MAX_PENDING_PER_REQUESTER, MAX_PENDING_PER_TENANT, MAX_REQUESTS_PER_DAY, PENDING_FETCH_LIMIT, PENDING_LIST_LIMIT, REQUEST_LIFETIME_SECONDS,
};
use crate::request_model::{NewRequest, RequestKind};
use crate::store::{cell, check_asset, required, run, text_of};
use crate::store_model::{Param, Statement};
use crate::types::Row;
use agent_command::types::FillFn;
use core_pg::scope::TenantScope;
use std::future::Future;


pub const COL_ACTION: usize = 7;


pub const COL_DIGEST: usize = 8;


pub const COL_SUMMARY: usize = 9;


pub const MAX_ACTION_BYTES: usize = 32;


pub const DIGEST_CHARS: usize = 64;


pub const MAX_SUMMARY_BYTES: usize = 255;


/// Params `$2` id to `$14` day: requester, asset, ticket, action, digest, summary, now, lifetime and the three caps.
pub const CREATE_COMMAND_SQL: &str =
    "SELECT out_status FROM remote_shell_command_request_create($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)";


/// Params `$2` id, `$3` requester, `$4` agent, `$5` action, `$6` digest, `$7` now, `$8` lifetime, `$9` clock skew; one winner.
pub const CONSUME_COMMAND_SQL: &str = "UPDATE remote_shell_requests SET state = 'used' WHERE tenant = $1 AND request_id = $2 AND state = 'pending' \
    AND requester = $3 AND kind = 'command' AND asset = $4 AND command_action = $5 AND command_digest = $6 \
    AND created_at > $7::bigint - $8::bigint AND created_at <= $7::bigint + $9::bigint \
    RETURNING request_id, kind, requester, asset, ticket, created_at, state, command_action, command_digest, command_summary";


/// Param `$2` id; the row of kind `command` whatever its state, with its binding.
pub const READ_COMMAND_SQL: &str =
    "SELECT request_id, kind, requester, asset, ticket, created_at, state, command_action, command_digest, command_summary \
    FROM remote_shell_requests WHERE tenant = $1 AND request_id = $2 AND kind = 'command'";


/// Params `$2` now, `$3` lifetime, `$4` clock skew, `$5` the caller, `$6` limit; kind fixed to `command`, rides `(tenant, kind, created_at) WHERE state = 'pending'`.
pub const PENDING_COMMAND_SQL: &str =
    "SELECT request_id, kind, requester, asset, ticket, created_at, state, command_action, command_digest, command_summary \
    FROM remote_shell_requests WHERE tenant = $1 AND state = 'pending' AND kind = 'command' \
    AND created_at > $2::bigint - $3::bigint AND created_at <= $2::bigint + $4::bigint \
    AND requester <> $5 ORDER BY created_at DESC, request_id DESC LIMIT $6";


pub fn valid_action_token(text: &str) -> bool {
    text.len() <= MAX_ACTION_BYTES
        && text.bytes().next().is_some_and(|first| first.is_ascii_lowercase())
        && text
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}


pub fn valid_digest(text: &str) -> bool {
    text.len() == DIGEST_CHARS && text.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}


pub fn valid_summary(text: &str) -> bool {
    !text.is_empty() && text.len() <= MAX_SUMMARY_BYTES && text.bytes().all(|byte| (b' '..=b'~').contains(&byte))
}


pub fn check_action_token(text: &str) -> Result<(), RequestError> {
    valid_action_token(text).then_some(()).ok_or(RequestError::Invalid { field: "action" })
}


pub fn check_digest(text: &str) -> Result<(), RequestError> {
    valid_digest(text).then_some(()).ok_or(RequestError::Invalid { field: "digest" })
}


pub fn check_summary(text: &str) -> Result<(), RequestError> {
    valid_summary(text).then_some(()).ok_or(RequestError::Invalid { field: "summary" })
}


pub fn check_new_command(new: &NewCommandRequest<'_>) -> Result<(), RequestError> {
    check_new(&NewRequest {
        requester: new.requester,
        kind: RequestKind::Command,
        asset: new.asset,
        ticket: new.ticket,
    })?;
    check_action_token(new.action)?;
    check_digest(new.digest)?;
    check_summary(new.summary)
}


pub fn create_command_params(request_id: &str, new: &NewCommandRequest<'_>, now: i64) -> Vec<Param> {
    vec![
        Param::Text(request_id.to_owned()),
        Param::Text(new.requester.to_owned()),
        Param::Text(new.asset.to_owned()),
        Param::Text(new.ticket.to_owned()),
        Param::Text(new.action.to_owned()),
        Param::Text(new.digest.to_owned()),
        Param::Text(new.summary.to_owned()),
        Param::Int(now),
        Param::Int(REQUEST_LIFETIME_SECONDS),
        Param::Int(MAX_PENDING_PER_REQUESTER),
        Param::Int(MAX_PENDING_PER_TENANT),
        Param::Int(MAX_REQUESTS_PER_DAY),
        Param::Int(DAY_SECONDS),
    ]
}


/// Registers a pending command request with the same caps as every request; the digest is the platform's, never a client's.
pub async fn create_command_request<Executor, Pending>(
    exec: &mut Executor,
    scope: &TenantScope,
    new: &NewCommandRequest<'_>,
    now: i64,
    fill: FillFn,
) -> Result<String, RequestError>
where
    Executor: FnMut(&TenantScope, Statement) -> Pending,
    Pending: Future<Output = Result<Vec<Row>, StoreError>>,
{
    check_new_command(new)?;
    check_now(now)?;
    let request_id = new_request_id(fill)?;
    let rows = run(exec, scope, CREATE_COMMAND_SQL, create_command_params(&request_id, new, now)).await?;
    let first = rows.first().ok_or(StoreError::BadRow { column: "out_status" })?;
    let status = text_of(required(cell(first, 0, "out_status")?, "out_status")?, "out_status")?;
    refusal_of_status(&status)?;
    Ok(request_id)
}


pub fn decode_command(row: &Row) -> Result<CommandRow, RequestError> {
    let request = decode_request(row)?;
    let stored = |index: usize, column: &'static str| -> Result<String, StoreError> { text_of(required(cell(row, index, column)?, column)?, column) };
    let action = stored(COL_ACTION, "command_action")?;
    let digest = stored(COL_DIGEST, "command_digest")?;
    let summary = stored(COL_SUMMARY, "command_summary")?;
    let bound = request.kind == RequestKind::Command && valid_action_token(&action) && valid_digest(&digest) && valid_summary(&summary);
    bound
        .then_some(CommandRow {
            request,
            action,
            digest,
            summary,
        })
        .ok_or(RequestError::Store(StoreError::StoredValue { field: "command" }))
}


/// Moves the command request from pending to used once, for this requester, agent, action and digest, inside its lifetime; any other call is `NotAvailable`.
pub async fn consume_command_request<Executor, Pending>(
    exec: &mut Executor,
    scope: &TenantScope,
    request_id: &str,
    requester: &str,
    binding: &CommandBinding<'_>,
    now: i64,
) -> Result<CommandRow, RequestError>
where
    Executor: FnMut(&TenantScope, Statement) -> Pending,
    Pending: Future<Output = Result<Vec<Row>, StoreError>>,
{
    check_request_id(request_id)?;
    check_requester_of(requester)?;
    check_asset(binding.asset).map_err(crate::request::invalid_of)?;
    check_action_token(binding.action)?;
    check_digest(binding.digest)?;
    check_now(now)?;
    let params = vec![
        Param::Text(request_id.to_owned()),
        Param::Text(requester.to_owned()),
        Param::Text(binding.asset.to_owned()),
        Param::Text(binding.action.to_owned()),
        Param::Text(binding.digest.to_owned()),
        Param::Int(now),
        Param::Int(REQUEST_LIFETIME_SECONDS),
        Param::Int(MAX_CLOCK_SKEW_SECONDS),
    ];
    let rows = run(exec, scope, CONSUME_COMMAND_SQL, params).await?;
    let first = rows.first().ok_or(RequestError::NotAvailable)?;
    decode_command(first)
}


/// The command request of this tenant, used or not; `None` for an unknown id, another tenant's or one of another kind, the same shape.
pub async fn read_command_request<Executor, Pending>(
    exec: &mut Executor,
    scope: &TenantScope,
    request_id: &str,
) -> Result<Option<CommandRow>, RequestError>
where
    Executor: FnMut(&TenantScope, Statement) -> Pending,
    Pending: Future<Output = Result<Vec<Row>, StoreError>>,
{
    check_request_id(request_id)?;
    let rows = run(exec, scope, READ_COMMAND_SQL, vec![Param::Text(request_id.to_owned())]).await?;
    rows.first().map(decode_command).transpose()
}


/// At most `PENDING_LIST_LIMIT` rows are decoded; a further row only sets `truncated`, a row the grammars refuse is counted, never served.
pub fn command_page_of(rows: &[Row]) -> CommandPendingPage {
    let truncated = rows.len() > PENDING_LIST_LIMIT;
    let decoded: Vec<Result<CommandRow, RequestError>> = rows.iter().take(PENDING_LIST_LIMIT).map(decode_command).collect();
    let skipped = decoded.iter().filter(|found| found.is_err()).count();
    if skipped > 0 {
        tracing::warn!(skipped, "pending command requests skipped");
    }
    CommandPendingPage {
        rows: decoded.into_iter().flatten().collect(),
        skipped,
        truncated,
    }
}


/// The pending command requests of this tenant that the caller did not make and that can still be approved, newest first.
pub async fn command_pending_page<Executor, Pending>(
    exec: &mut Executor,
    scope: &TenantScope,
    caller: &str,
    now: i64,
) -> Result<CommandPendingPage, RequestError>
where
    Executor: FnMut(&TenantScope, Statement) -> Pending,
    Pending: Future<Output = Result<Vec<Row>, StoreError>>,
{
    check_requester_of(caller)?;
    check_now(now)?;
    let params = vec![
        Param::Int(now),
        Param::Int(REQUEST_LIFETIME_SECONDS),
        Param::Int(MAX_CLOCK_SKEW_SECONDS),
        Param::Text(caller.to_owned()),
        Param::Int(PENDING_FETCH_LIMIT),
    ];
    let rows = run(exec, scope, PENDING_COMMAND_SQL, params).await?;
    Ok(command_page_of(&rows))
}
