use crate::command_request::{check_digest, valid_digest};
use crate::deployment_request_model::{DeploymentBinding, DeploymentRow, NewDeploymentRequest};
use crate::error::{RequestError, StoreError};
use crate::open::MAX_CLOCK_SKEW_SECONDS;
use crate::request::{
    check_new, check_now, check_request_id, check_requester_of, decode_request, invalid_of, new_request_id, refusal_of_status, DAY_SECONDS,
    MAX_PENDING_PER_REQUESTER, MAX_PENDING_PER_TENANT, MAX_REQUESTS_PER_DAY, REQUEST_LIFETIME_SECONDS,
};
use crate::request_model::{CreatedRequest, NewRequest, RequestKind};
use crate::store::{cell, check_asset, required, run, text_of};
use crate::store_model::{Param, Statement};
use crate::types::{Row, Seconds};
use agent_command::types::FillFn;
use core_pg::scope::TenantScope;
use std::future::Future;


pub const COL_DEPLOYMENT_DIGEST: usize = 7;


/// The fixed ticket of every deployment request: the table wants one, the route takes none.
pub const DEPLOYMENT_TICKET: &str = "deployment";


/// Params `$2` id to `$12` day: requester, deployment, ticket, digest, now, lifetime and the three caps.
pub const CREATE_DEPLOYMENT_SQL: &str =
    "SELECT out_status FROM remote_shell_deployment_request_create($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)";


/// Params `$2` id, `$3` requester, `$4` deployment, `$5` digest, `$6` now, `$7` lifetime, `$8` clock skew; one winner.
pub const CONSUME_DEPLOYMENT_SQL: &str =
    "UPDATE remote_shell_requests SET state = 'used' WHERE tenant = $1 AND request_id = $2 AND state = 'pending' \
    AND requester = $3 AND kind = 'deployment' AND asset = $4 AND deployment_digest = $5 \
    AND created_at > $6::bigint - $7::bigint AND created_at <= $6::bigint + $8::bigint \
    RETURNING request_id, kind, requester, asset, ticket, created_at, state, deployment_digest";


/// Param `$2` id; the row of kind `deployment` whatever its state, with its digest; `tenant || ''` leaves the planner the index of `rshell_0015` alone.
pub const READ_DEPLOYMENT_SQL: &str = "SELECT request_id, kind, requester, asset, ticket, created_at, state, deployment_digest \
    FROM remote_shell_requests WHERE (tenant || '') = $1 AND request_id = $2 AND kind = 'deployment'";


pub fn check_new_deployment(new: &NewDeploymentRequest<'_>) -> Result<(), RequestError> {
    check_new(&NewRequest {
        requester: new.requester,
        kind: RequestKind::Deployment,
        asset: new.deployment,
        ticket: DEPLOYMENT_TICKET,
    })?;
    check_digest(new.digest)
}


pub fn create_deployment_params(request_id: &str, new: &NewDeploymentRequest<'_>, now: Seconds) -> Vec<Param> {
    vec![
        Param::Text(request_id.to_owned()),
        Param::Text(new.requester.to_owned()),
        Param::Text(new.deployment.to_owned()),
        Param::Text(DEPLOYMENT_TICKET.to_owned()),
        Param::Text(new.digest.to_owned()),
        Param::Int(now),
        Param::Int(REQUEST_LIFETIME_SECONDS),
        Param::Int(MAX_PENDING_PER_REQUESTER),
        Param::Int(MAX_PENDING_PER_TENANT),
        Param::Int(MAX_REQUESTS_PER_DAY),
        Param::Int(DAY_SECONDS),
    ]
}


/// Registers a pending deployment request with the same caps as every request.
pub async fn create_deployment_request<Executor, Pending>(
    exec: &mut Executor,
    scope: &TenantScope,
    new: &NewDeploymentRequest<'_>,
    now: Seconds,
    fill: FillFn,
) -> Result<CreatedRequest, RequestError>
where
    Executor: FnMut(&TenantScope, Statement) -> Pending,
    Pending: Future<Output = Result<Vec<Row>, StoreError>>,
{
    check_new_deployment(new)?;
    check_now(now)?;
    let request_id = new_request_id(fill)?;
    let rows = run(exec, scope, CREATE_DEPLOYMENT_SQL, create_deployment_params(&request_id, new, now)).await?;
    let first = rows.first().ok_or(StoreError::BadRow { column: "out_status" })?;
    let status = text_of(required(cell(first, 0, "out_status")?, "out_status")?, "out_status")?;
    refusal_of_status(&status)?;
    Ok(CreatedRequest { request_id, created_at: now })
}


/// A row of another kind, or whose digest fails its grammar, is refused as a bad row, never served.
pub fn decode_deployment(row: &Row) -> Result<DeploymentRow, RequestError> {
    let request = decode_request(row)?;
    let column = "deployment_digest";
    let digest = text_of(required(cell(row, COL_DEPLOYMENT_DIGEST, column)?, column)?, column)?;
    (request.kind == RequestKind::Deployment && valid_digest(&digest))
        .then_some(DeploymentRow { request, digest })
        .ok_or(RequestError::Store(StoreError::BadRow { column }))
}


/// Moves the deployment request from pending to used once, for this requester, deployment and digest, inside its lifetime; any other call is `NotAvailable`.
pub async fn consume_deployment_request<Executor, Pending>(
    exec: &mut Executor,
    scope: &TenantScope,
    request_id: &str,
    requester: &str,
    binding: &DeploymentBinding<'_>,
    now: Seconds,
) -> Result<DeploymentRow, RequestError>
where
    Executor: FnMut(&TenantScope, Statement) -> Pending,
    Pending: Future<Output = Result<Vec<Row>, StoreError>>,
{
    check_request_id(request_id)?;
    check_requester_of(requester)?;
    check_asset(binding.deployment).map_err(invalid_of)?;
    check_digest(binding.digest)?;
    check_now(now)?;
    let params = vec![
        Param::Text(request_id.to_owned()),
        Param::Text(requester.to_owned()),
        Param::Text(binding.deployment.to_owned()),
        Param::Text(binding.digest.to_owned()),
        Param::Int(now),
        Param::Int(REQUEST_LIFETIME_SECONDS),
        Param::Int(MAX_CLOCK_SKEW_SECONDS),
    ];
    let rows = run(exec, scope, CONSUME_DEPLOYMENT_SQL, params).await?;
    let first = rows.first().ok_or(RequestError::NotAvailable)?;
    decode_deployment(first)
}


/// The deployment request of this tenant, used or not; `None` for an unknown id, another tenant's or one of another kind, the same shape.
pub async fn read_deployment_request<Executor, Pending>(
    exec: &mut Executor,
    scope: &TenantScope,
    request_id: &str,
) -> Result<Option<DeploymentRow>, RequestError>
where
    Executor: FnMut(&TenantScope, Statement) -> Pending,
    Pending: Future<Output = Result<Vec<Row>, StoreError>>,
{
    check_request_id(request_id)?;
    let rows = run(exec, scope, READ_DEPLOYMENT_SQL, vec![Param::Text(request_id.to_owned())]).await?;
    rows.first().map(decode_deployment).transpose()
}
