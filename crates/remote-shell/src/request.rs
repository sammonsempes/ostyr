use crate::error::{RequestError, StoreError};
use crate::open::MAX_CLOCK_SKEW_SECONDS;
use crate::request_model::{CreatedRequest, NewRequest, PendingPage, RequestKind, RequestRow, RequestState};
use crate::store::{cell, check_asset, check_reference, check_registered_requester, int_of, required, run, text_of};
use crate::store_model::{Param, Statement};
use crate::types::{Row, Seconds};
use agent_command::types::FillFn;
use core_pg::scope::TenantScope;
use std::future::Future;


/// A pending request older than this reads as expired; equal to the default `approval_max_age_seconds`, pinned by a test.
pub const REQUEST_LIFETIME_SECONDS: Seconds = 900;


pub const MAX_PENDING_PER_REQUESTER: i64 = 8;


pub const MAX_PENDING_PER_TENANT: i64 = 256;


pub const MAX_REQUESTS_PER_DAY: i64 = 2048;


pub const DAY_SECONDS: Seconds = 86_400;


pub const REQUEST_ID_BYTES: usize = 16;


pub const ZERO_BYTE: u8 = 0;


pub const REQUEST_ID_CHARS: usize = 32;


pub const COL_ID: usize = 0;


pub const COL_KIND: usize = 1;


pub const COL_REQUESTER: usize = 2;


pub const COL_ASSET: usize = 3;


pub const COL_TICKET: usize = 4;


pub const COL_CREATED_AT: usize = 5;


pub const COL_STATE: usize = 6;


pub const PENDING_LIST_LIMIT: usize = 50;


/// One more than `PENDING_LIST_LIMIT`, so a further row is seen without reading the rest; a test pins the pair.
pub const PENDING_FETCH_LIMIT: i64 = 51;


pub const STATUS_CREATED: &str = "created";


pub const STATUS_REQUESTER_FULL: &str = "requester_full";


pub const STATUS_TENANT_FULL: &str = "tenant_full";


pub const STATUS_DAY_FULL: &str = "day_full";


pub const STATUS_DUPLICATE: &str = "duplicate";


/// Params `$2` id, `$3` kind, `$4` requester, `$5` asset, `$6` ticket, `$7` now, `$8` lifetime, `$9` per requester, `$10` per tenant, `$11` per day, `$12` day.
pub const CREATE_SQL: &str = "SELECT out_status FROM remote_shell_request_create($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)";


/// Params `$2` id, `$3` requester, `$4` kind, `$5` now, `$6` lifetime, `$7` clock skew; one winner, the only statement that edits a row.
pub const CONSUME_SQL: &str = "UPDATE remote_shell_requests SET state = 'used' WHERE tenant = $1 AND request_id = $2 AND state = 'pending' \
    AND requester = $3 AND kind = $4 AND created_at > $5::bigint - $6::bigint AND created_at <= $5::bigint + $7::bigint \
    RETURNING request_id, kind, requester, asset, ticket, created_at, state";


/// Param `$2` id; the row whatever its state, for the callers that check requester and approver themselves.
pub const READ_SQL: &str = "SELECT request_id, kind, requester, asset, ticket, created_at, state FROM remote_shell_requests \
    WHERE tenant = $1 AND request_id = $2";


/// Params `$2` kind, `$3` now, `$4` lifetime, `$5` clock skew, `$6` the caller, `$7` limit; rides `(tenant, kind, created_at) WHERE state = 'pending'`.
pub const PENDING_SQL: &str = "SELECT request_id, kind, requester, asset, ticket, created_at, state FROM remote_shell_requests \
    WHERE tenant = $1 AND state = 'pending' AND kind = $2 AND created_at > $3::bigint - $4::bigint AND created_at <= $3::bigint + $5::bigint \
    AND requester <> $6 ORDER BY created_at DESC, request_id DESC LIMIT $7";


pub fn kind_token(kind: RequestKind) -> &'static str {
    match kind {
        RequestKind::Shell => "shell",
        RequestKind::Desktop => "desktop",
        RequestKind::Command => "command",
        RequestKind::Deployment => "deployment",
    }
}


pub fn kind_of(token: &str) -> Option<RequestKind> {
    [RequestKind::Shell, RequestKind::Desktop, RequestKind::Command, RequestKind::Deployment]
        .into_iter()
        .find(|kind| kind_token(*kind) == token)
}


pub fn state_of(token: &str) -> Option<RequestState> {
    match token {
        "pending" => Some(RequestState::Pending),
        "used" => Some(RequestState::Used),
        _ => None,
    }
}


pub fn valid_request_id(text: &str) -> bool {
    text.len() == REQUEST_ID_CHARS && text.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}


pub fn check_request_id(text: &str) -> Result<(), RequestError> {
    valid_request_id(text).then_some(()).ok_or(RequestError::Invalid { field: "request_id" })
}


/// The clock is refused when its arithmetic in the store could overflow.
pub fn check_now(now: Seconds) -> Result<(), RequestError> {
    now.checked_add(MAX_CLOCK_SKEW_SECONDS)
        .and_then(|_latest| now.checked_sub(DAY_SECONDS))
        .map(|_earliest| ())
        .ok_or(RequestError::Invalid { field: "now" })
}


/// A grammar refusal keeps its field name at the top level; any other store error stays wrapped.
pub fn invalid_of(error: StoreError) -> RequestError {
    match error {
        StoreError::Invalid { field } => RequestError::Invalid { field },
        other => RequestError::Store(other),
    }
}


pub fn check_requester_of(requester: &str) -> Result<(), RequestError> {
    check_registered_requester(requester).map_err(invalid_of)
}


/// Only the kinds without a binding of their own pass the generic statements: a command or a deployment row carries a digest they would not check.
pub fn check_plain_kind(kind: RequestKind) -> Result<(), RequestError> {
    matches!(kind, RequestKind::Shell | RequestKind::Desktop)
        .then_some(())
        .ok_or(RequestError::Invalid { field: "kind" })
}


pub fn check_new(new: &NewRequest<'_>) -> Result<(), RequestError> {
    check_requester_of(new.requester)?;
    check_asset(new.asset).map_err(invalid_of)?;
    check_reference("ticket", new.ticket).map_err(invalid_of)
}


/// 128 bits from the injected source, as 32 lowercase hex characters.
pub fn new_request_id(fill: FillFn) -> Result<String, RequestError> {
    let mut bytes = [ZERO_BYTE; REQUEST_ID_BYTES];
    fill(&mut bytes).map_err(RequestError::Nonce)?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}


pub fn create_params(request_id: &str, new: &NewRequest<'_>, now: Seconds) -> Vec<Param> {
    vec![
        Param::Text(request_id.to_owned()),
        Param::Text(kind_token(new.kind).to_owned()),
        Param::Text(new.requester.to_owned()),
        Param::Text(new.asset.to_owned()),
        Param::Text(new.ticket.to_owned()),
        Param::Int(now),
        Param::Int(REQUEST_LIFETIME_SECONDS),
        Param::Int(MAX_PENDING_PER_REQUESTER),
        Param::Int(MAX_PENDING_PER_TENANT),
        Param::Int(MAX_REQUESTS_PER_DAY),
        Param::Int(DAY_SECONDS),
    ]
}


pub fn refusal_of_status(status: &str) -> Result<(), RequestError> {
    match status {
        STATUS_CREATED => Ok(()),
        STATUS_REQUESTER_FULL => Err(RequestError::RequesterFull),
        STATUS_TENANT_FULL => Err(RequestError::TenantFull),
        STATUS_DAY_FULL => Err(RequestError::DayFull),
        STATUS_DUPLICATE => Err(RequestError::Duplicate),
        _ => Err(RequestError::Store(StoreError::BadRow { column: "out_status" })),
    }
}


/// Registers a pending shell or desktop request (the other kinds carry a digest and have their own create): the id is drawn here, the time is the injected `now`, and the caps are enforced by the store at commit.
pub async fn create_request<Executor, Pending>(
    exec: &mut Executor,
    scope: &TenantScope,
    new: &NewRequest<'_>,
    now: Seconds,
    fill: FillFn,
) -> Result<CreatedRequest, RequestError>
where
    Executor: FnMut(&TenantScope, Statement) -> Pending,
    Pending: Future<Output = Result<Vec<Row>, StoreError>>,
{
    check_plain_kind(new.kind)?;
    check_new(new)?;
    check_now(now)?;
    let request_id = new_request_id(fill)?;
    let rows = run(exec, scope, CREATE_SQL, create_params(&request_id, new, now)).await?;
    let first = rows.first().ok_or(StoreError::BadRow { column: "out_status" })?;
    let status = text_of(required(cell(first, 0, "out_status")?, "out_status")?, "out_status")?;
    refusal_of_status(&status)?;
    Ok(CreatedRequest { request_id, created_at: now })
}


pub fn decode_request(row: &Row) -> Result<RequestRow, RequestError> {
    let stored = |index: usize, column: &'static str| -> Result<String, StoreError> { text_of(required(cell(row, index, column)?, column)?, column) };
    let request_id = stored(COL_ID, "request_id")?;
    let kind_text = stored(COL_KIND, "kind")?;
    let requester = stored(COL_REQUESTER, "requester")?;
    let asset = stored(COL_ASSET, "asset")?;
    let ticket = stored(COL_TICKET, "ticket")?;
    let created_at = int_of(required(cell(row, COL_CREATED_AT, "created_at")?, "created_at")?, "created_at")?;
    let state_text = stored(COL_STATE, "state")?;
    let stored_value = |field: &'static str| RequestError::Store(StoreError::StoredValue { field });
    let kind = kind_of(&kind_text).ok_or_else(|| stored_value("kind"))?;
    let state = state_of(&state_text).ok_or_else(|| stored_value("state"))?;
    valid_request_id(&request_id).then_some(()).ok_or_else(|| stored_value("request_id"))?;
    check_new(&NewRequest {
        requester: &requester,
        kind,
        asset: &asset,
        ticket: &ticket,
    })
    .map_err(|_refused| stored_value("request"))?;
    Ok(RequestRow {
        request_id,
        kind,
        requester,
        asset,
        ticket,
        created_at,
        state,
    })
}


/// Moves the request from pending to used once, for this requester and kind, inside its lifetime; any other call is `NotAvailable`, whatever the cause.
pub async fn consume_request<Executor, Pending>(
    exec: &mut Executor,
    scope: &TenantScope,
    request_id: &str,
    requester: &str,
    kind: RequestKind,
    now: Seconds,
) -> Result<RequestRow, RequestError>
where
    Executor: FnMut(&TenantScope, Statement) -> Pending,
    Pending: Future<Output = Result<Vec<Row>, StoreError>>,
{
    check_plain_kind(kind)?;
    check_request_id(request_id)?;
    check_requester_of(requester)?;
    check_now(now)?;
    let params = vec![
        Param::Text(request_id.to_owned()),
        Param::Text(requester.to_owned()),
        Param::Text(kind_token(kind).to_owned()),
        Param::Int(now),
        Param::Int(REQUEST_LIFETIME_SECONDS),
        Param::Int(MAX_CLOCK_SKEW_SECONDS),
    ];
    let rows = run(exec, scope, CONSUME_SQL, params).await?;
    let first = rows.first().ok_or(RequestError::NotAvailable)?;
    decode_request(first)
}


/// The row of this tenant, used or not; `None` for an unknown id or another tenant's, the same shape.
pub async fn read_request<Executor, Pending>(exec: &mut Executor, scope: &TenantScope, request_id: &str) -> Result<Option<RequestRow>, RequestError>
where
    Executor: FnMut(&TenantScope, Statement) -> Pending,
    Pending: Future<Output = Result<Vec<Row>, StoreError>>,
{
    check_request_id(request_id)?;
    let rows = run(exec, scope, READ_SQL, vec![Param::Text(request_id.to_owned())]).await?;
    rows.first().map(decode_request).transpose()
}


/// The pending requests of this tenant and kind that the caller did not make and that can still be approved, newest first; a row the grammars refuse is counted, never served.
pub async fn pending_page<Executor, Pending>(
    exec: &mut Executor,
    scope: &TenantScope,
    kind: RequestKind,
    caller: &str,
    now: Seconds,
) -> Result<PendingPage, RequestError>
where
    Executor: FnMut(&TenantScope, Statement) -> Pending,
    Pending: Future<Output = Result<Vec<Row>, StoreError>>,
{
    check_plain_kind(kind)?;
    check_requester_of(caller)?;
    check_now(now)?;
    let params = vec![
        Param::Text(kind_token(kind).to_owned()),
        Param::Int(now),
        Param::Int(REQUEST_LIFETIME_SECONDS),
        Param::Int(MAX_CLOCK_SKEW_SECONDS),
        Param::Text(caller.to_owned()),
        Param::Int(PENDING_FETCH_LIMIT),
    ];
    let rows = run(exec, scope, PENDING_SQL, params).await?;
    let truncated = rows.len() > PENDING_LIST_LIMIT;
    let decoded: Vec<Result<RequestRow, RequestError>> = rows.iter().take(PENDING_LIST_LIMIT).map(decode_request).collect();
    let skipped = decoded.iter().filter(|found| found.is_err()).count();
    if skipped > 0 {
        tracing::warn!(skipped, "pending access requests skipped");
    }
    Ok(PendingPage {
        rows: decoded.into_iter().flatten().collect(),
        skipped,
        truncated,
    })
}
