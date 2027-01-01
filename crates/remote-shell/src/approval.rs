use crate::approval_model::{ApproverStanding, StoredApproval};
use crate::error::{ApprovalError, StoreError};
use crate::grammar::valid_subject;
use crate::open::{AccessKind, Approval, Evidence, MfaProof, MAX_APPROVALS, MAX_CLOCK_SKEW_SECONDS};
use crate::request::{check_now, check_request_id, kind_of, kind_token, REQUEST_LIFETIME_SECONDS};
use crate::request_model::RequestKind;
use crate::store::{cell, check_registered_requester, int_of, required, run, text_of};
use crate::store_model::{Param, Statement};
use crate::types::{ApproverRoles, RolesFn, Row, Seconds};
use core_auth::types::RoleSet;
use core_pg::scope::{tenant_of, TenantScope};
use std::future::Future;


/// Equal to `MAX_APPROVALS`, which `check_approvals` enforces first; a test pins equality.
pub const MAX_APPROVALS_STORED: usize = 16;


/// `evidence_of` reads one more than the cap, so a request above it is seen without reading the rest.
pub const LIST_LIMIT: i64 = 17;


/// The cap as the store function's parameter, equal to `MAX_APPROVALS_STORED`; a test pins it.
pub const STORED_CAP_PARAM: i64 = 16;


pub const PURGE_BATCH: i64 = 500;


/// A signature may follow the open by `MAX_SIGN_DELAY_SECONDS`; a test pins this value to it.
pub const PURGE_SIGN_DELAY_SECONDS: Seconds = 120;


/// An approval is kept as long as its request can still be opened and signed: lifetime, signing delay and clock skew.
pub const PURGE_HORIZON_SECONDS: Seconds = REQUEST_LIFETIME_SECONDS + PURGE_SIGN_DELAY_SECONDS + MAX_CLOCK_SKEW_SECONDS;


pub const COL_STATE_KIND: usize = 0;


pub const COL_STATE_STATE: usize = 1;


pub const COL_STATE_REQUESTER: usize = 2;


pub const COL_STATE_CREATED_AT: usize = 3;


pub const COL_STATE_TOTAL: usize = 4;


pub const COL_STATE_MINE: usize = 5;


pub const COL_LIST_APPROVER: usize = 0;


pub const COL_LIST_APPROVED_AT: usize = 1;


pub const COL_LIST_KIND: usize = 2;


/// Params `$2` to `$9`: request id, kind, approver, now, lifetime, clock skew, cap; the store function takes the lock, counts and inserts.
pub const RECORD_SQL: &str = "SELECT out_request FROM remote_shell_approval_record($1, $2, $3, $4, $5, $6, $7, $8)";


/// Params `$2` request id, `$3` approver; read only after a refused record, to name the refusal, and never written.
pub const STATE_SQL: &str = "SELECT r.kind, r.state, r.requester, r.created_at, \
    (SELECT count(*) FROM remote_shell_approvals a WHERE a.tenant = $1 AND a.request_id = $2), \
    (SELECT count(*) FROM remote_shell_approvals a WHERE a.tenant = $1 AND a.request_id = $2 AND a.approver = $3) \
    FROM remote_shell_requests r WHERE r.tenant = $1 AND r.request_id = $2";


/// Params `$2` request id, `$3` limit; the kind comes from the immutable request row.
pub const LIST_SQL: &str = "SELECT a.approver, a.approved_at, r.kind FROM remote_shell_approvals a \
    JOIN remote_shell_requests r ON r.tenant = a.tenant AND r.request_id = a.request_id \
    WHERE a.tenant = $1 AND a.request_id = $2 ORDER BY a.approved_at, a.approver LIMIT $3";


/// Params `$2` the horizon, `$3` the batch; deletes approval rows only and returns how many.
pub const PURGE_SQL: &str = "WITH gone AS (DELETE FROM remote_shell_approvals WHERE tenant = $1 AND (tenant, request_id, approver) IN \
    (SELECT tenant, request_id, approver FROM remote_shell_approvals WHERE tenant = $1 AND request_created_at < $2 \
    ORDER BY request_created_at LIMIT $3) RETURNING 1) SELECT count(*) FROM gone";


pub fn request_kind_of(kind: AccessKind) -> RequestKind {
    match kind {
        AccessKind::Shell => RequestKind::Shell,
        AccessKind::Desktop => RequestKind::Desktop,
        AccessKind::Command => RequestKind::Command,
        AccessKind::Deployment => RequestKind::Deployment,
    }
}


pub fn access_kind_of(kind: RequestKind) -> Option<AccessKind> {
    match kind {
        RequestKind::Shell => Some(AccessKind::Shell),
        RequestKind::Desktop => Some(AccessKind::Desktop),
        RequestKind::Command => Some(AccessKind::Command),
        RequestKind::Deployment => Some(AccessKind::Deployment),
    }
}


pub fn check_ids(request_id: &str, now: Seconds) -> Result<(), ApprovalError> {
    check_request_id(request_id).map_err(|_refused| ApprovalError::Invalid { field: "request_id" })?;
    check_now(now).map_err(|_refused| ApprovalError::Invalid { field: "now" })
}


/// No leading `-`, like the requester grammar: a stored approver is never read as an option.
pub fn check_approver(approver: &str) -> Result<(), ApprovalError> {
    check_registered_requester(approver).map_err(|_refused| ApprovalError::Invalid { field: "approver" })
}


pub fn record_params(request_id: &str, kind: AccessKind, approver: &str, now: Seconds) -> Vec<Param> {
    vec![
        Param::Text(request_id.to_owned()),
        Param::Text(kind_token(request_kind_of(kind)).to_owned()),
        Param::Text(approver.to_owned()),
        Param::Int(now),
        Param::Int(REQUEST_LIFETIME_SECONDS),
        Param::Int(MAX_CLOCK_SKEW_SECONDS),
        Param::Int(STORED_CAP_PARAM),
    ]
}


/// Names why a record returned no row, from one read: unknown, foreign, other kind, used and expired are one shape.
pub fn state_refusal(state: &Row, kind: AccessKind, approver: &str, now: Seconds) -> Result<ApprovalError, StoreError> {
    let kind_text = text_of(required(cell(state, COL_STATE_KIND, "kind")?, "kind")?, "kind")?;
    let state_text = text_of(required(cell(state, COL_STATE_STATE, "state")?, "state")?, "state")?;
    let requester = text_of(required(cell(state, COL_STATE_REQUESTER, "requester")?, "requester")?, "requester")?;
    let created_at = int_of(required(cell(state, COL_STATE_CREATED_AT, "created_at")?, "created_at")?, "created_at")?;
    let total = int_of(required(cell(state, COL_STATE_TOTAL, "total")?, "total")?, "total")?;
    let mine = int_of(required(cell(state, COL_STATE_MINE, "mine")?, "mine")?, "mine")?;
    let available = kind_text == kind_token(request_kind_of(kind))
        && state_text == "pending"
        && created_at > now.saturating_sub(REQUEST_LIFETIME_SECONDS)
        && created_at <= now.saturating_add(MAX_CLOCK_SKEW_SECONDS);
    Ok(if !available {
        ApprovalError::NotAvailable
    } else if requester == approver {
        ApprovalError::SelfApproval
    } else if mine > 0 {
        ApprovalError::Duplicate
    } else if total >= STORED_CAP_PARAM {
        ApprovalError::TooMany
    } else {
        ApprovalError::NotAvailable
    })
}


pub async fn refusal_of_record<Executor, Pending>(
    exec: &mut Executor,
    scope: &TenantScope,
    request_id: &str,
    kind: AccessKind,
    approver: &str,
    now: Seconds,
) -> Result<ApprovalError, ApprovalError>
where
    Executor: FnMut(&TenantScope, Statement) -> Pending,
    Pending: Future<Output = Result<Vec<Row>, StoreError>>,
{
    let params = vec![Param::Text(request_id.to_owned()), Param::Text(approver.to_owned())];
    let rows = run(exec, scope, STATE_SQL, params).await?;
    match rows.first() {
        None => Ok(ApprovalError::NotAvailable),
        Some(state) => Ok(state_refusal(state, kind, approver, now)?),
    }
}


/// Nobody approves a deployment request: its requester proves a step-up instead.
pub fn check_approvable(kind: AccessKind) -> Result<(), ApprovalError> {
    (kind != AccessKind::Deployment).then_some(()).ok_or(ApprovalError::NotAvailable)
}


/// Records the approval of a pending request of this kind, in one store function that locks, counts and inserts from the request row; `approved_at` is the injected `now`.
pub async fn record_approval<Executor, Pending>(
    exec: &mut Executor,
    scope: &TenantScope,
    request_id: &str,
    kind: AccessKind,
    approver: &str,
    now: Seconds,
) -> Result<Approval, ApprovalError>
where
    Executor: FnMut(&TenantScope, Statement) -> Pending,
    Pending: Future<Output = Result<Vec<Row>, StoreError>>,
{
    check_ids(request_id, now)?;
    check_approver(approver)?;
    check_approvable(kind)?;
    let rows = run(exec, scope, RECORD_SQL, record_params(request_id, kind, approver, now)).await?;
    if rows.is_empty() {
        Err(refusal_of_record(exec, scope, request_id, kind, approver, now).await?)
    } else {
        Ok(Approval {
            request_id: request_id.to_owned(),
            tenant: tenant_of(scope).to_owned(),
            approver: approver.to_owned(),
            approved_at: now,
        })
    }
}


pub fn decode_approval(row: &Row) -> Result<StoredApproval, StoreError> {
    let approver = text_of(required(cell(row, COL_LIST_APPROVER, "approver")?, "approver")?, "approver")?;
    let approved_at = int_of(required(cell(row, COL_LIST_APPROVED_AT, "approved_at")?, "approved_at")?, "approved_at")?;
    let kind_text = text_of(required(cell(row, COL_LIST_KIND, "kind")?, "kind")?, "kind")?;
    let kind = kind_of(&kind_text).ok_or(StoreError::StoredValue { field: "kind" })?;
    (valid_subject(&approver) && !approver.starts_with('-'))
        .then_some(())
        .ok_or(StoreError::StoredValue { field: "approver" })?;
    Ok(StoredApproval { approver, approved_at, kind })
}


/// An approval dated at or before the approver's revocation marker counts for no role: the approver's sessions were revoked after it.
pub fn roles_at(standing: ApproverStanding, approved_at: Seconds) -> RoleSet {
    let revoked = standing.sessions_valid_after.is_some_and(|after| approved_at <= after);
    if revoked {
        RoleSet::new()
    } else {
        standing.roles.into_iter().collect()
    }
}


/// Reads the approvals of one request (at most `MAX_APPROVALS` plus one rows), refuses a request of another kind, and reads each approver's roles now through `roles_of`.
pub async fn evidence_of<Executor, Pending>(
    exec: &mut Executor,
    scope: &TenantScope,
    request_id: &str,
    kind: AccessKind,
    proof: Option<MfaProof>,
    roles_of: &RolesFn<'_>,
    now: Seconds,
) -> Result<Evidence, ApprovalError>
where
    Executor: FnMut(&TenantScope, Statement) -> Pending,
    Pending: Future<Output = Result<Vec<Row>, StoreError>>,
{
    check_ids(request_id, now)?;
    let rows = run(exec, scope, LIST_SQL, vec![Param::Text(request_id.to_owned()), Param::Int(LIST_LIMIT)]).await?;
    (rows.len() <= MAX_APPROVALS).then_some(()).ok_or(ApprovalError::TooMany)?;
    let stored = rows.iter().map(decode_approval).collect::<Result<Vec<_>, _>>()?;
    stored.iter().try_for_each(|found| {
        (access_kind_of(found.kind) == Some(kind))
            .then_some(())
            .ok_or(ApprovalError::KindMismatch)
    })?;
    let tenant = tenant_of(scope);
    let approvals = stored
        .iter()
        .map(|found| Approval {
            request_id: request_id.to_owned(),
            tenant: tenant.to_owned(),
            approver: found.approver.clone(),
            approved_at: found.approved_at,
        })
        .collect();
    let approver_roles: ApproverRoles = stored
        .iter()
        .map(|found| (found.approver.clone(), roles_at(roles_of(tenant, &found.approver), found.approved_at)))
        .collect();
    Ok(Evidence {
        mfa: proof,
        approvals,
        approver_roles,
    })
}


/// Deletes one batch of approval rows whose request can no longer be opened or signed; returns how many. Request rows are never deleted.
pub async fn purge_approvals<Executor, Pending>(exec: &mut Executor, scope: &TenantScope, now: Seconds) -> Result<u64, ApprovalError>
where
    Executor: FnMut(&TenantScope, Statement) -> Pending,
    Pending: Future<Output = Result<Vec<Row>, StoreError>>,
{
    check_now(now).map_err(|_refused| ApprovalError::Invalid { field: "now" })?;
    let params = vec![Param::Int(now - PURGE_HORIZON_SECONDS), Param::Int(PURGE_BATCH)];
    let rows = run(exec, scope, PURGE_SQL, params).await?;
    let first = rows.first().ok_or(StoreError::BadRow { column: "count" })?;
    Ok(int_of(required(cell(first, 0, "count")?, "count")?, "count")?.unsigned_abs())
}
