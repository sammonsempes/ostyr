use crate::grammar::{valid_reference, valid_subject};
use crate::policy::{policy_of, ValidatedPolicy};
use crate::types::{ApproverRoles, Seconds};
use cmdb::model::Criticality;
use core_auth::rbac::{check_roles, is_allowed};
use core_auth::types::{RoleCatalog, RoleSet};
use core_pg::scope::tenant_scope;
use serde::Deserialize;
use thiserror::Error;


pub const PERMISSION_REMOTE_SHELL_OPEN: &str = core_auth::rbac::PERMISSION_REMOTE_SHELL_OPEN;


pub const PERMISSION_REMOTE_SHELL_APPROVE: &str = "remote_shell.approve";


pub const PERMISSION_REMOTE_DESKTOP_OPEN: &str = "remote_desktop.open";


pub const PERMISSION_REMOTE_DESKTOP_APPROVE: &str = "remote_desktop.approve";


pub const PERMISSION_COMMAND_REQUEST: &str = "command.request";


pub const PERMISSION_COMMAND_APPROVE: &str = "command.approve";


pub const PERMISSION_DEPLOYMENT_RUN: &str = core_auth::rbac::PERMISSION_DEPLOYMENT_RUN;


/// Reading deployments: it opens nothing here, and is never the approve name of the kind.
pub const PERMISSION_DEPLOYMENT_READ: &str = core_auth::rbac::PERMISSION_DEPLOYMENT_READ;


/// Never mounted and never in a built-in role: a deployment request is proved by its requester's step-up, not approved by another person.
pub const PERMISSION_DEPLOYMENT_APPROVE: &str = "deployment.approve";


/// The kind of access an open gates: closed, never read from an input, so no file or request chooses the permissions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessKind {
    Shell,
    Desktop,
    Command,
    Deployment,
}


/// The two permission names of one kind: only `permissions_of` builds one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Permissions {
    pub open: &'static str,
    pub approve: &'static str,
}


/// The role catalog and the kind of session whose permissions gate the open and the approval.
#[derive(Debug, Clone, Copy)]
pub struct Access<'catalog> {
    pub catalog: &'catalog RoleCatalog,
    pub kind: AccessKind,
}


pub fn permissions_of(kind: AccessKind) -> Permissions {
    match kind {
        AccessKind::Shell => Permissions {
            open: PERMISSION_REMOTE_SHELL_OPEN,
            approve: PERMISSION_REMOTE_SHELL_APPROVE,
        },
        AccessKind::Desktop => Permissions {
            open: PERMISSION_REMOTE_DESKTOP_OPEN,
            approve: PERMISSION_REMOTE_DESKTOP_APPROVE,
        },
        AccessKind::Command => Permissions {
            open: PERMISSION_COMMAND_REQUEST,
            approve: PERMISSION_COMMAND_APPROVE,
        },
        AccessKind::Deployment => Permissions {
            open: PERMISSION_DEPLOYMENT_RUN,
            approve: PERMISSION_DEPLOYMENT_APPROVE,
        },
    }
}


pub const MAX_APPROVALS: usize = 16;


pub const MAX_CLOCK_SKEW_SECONDS: i64 = 5;


pub const UNKNOWN_ASSET_CRITICALITY: Criticality = Criticality::Critical;


#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenRequest {
    pub request_id: String,
    pub tenant: String,
    pub requester: String,
    pub asset: String,
    pub ticket: String,
    pub created_at: Seconds,
}


#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MfaProof {
    pub request_id: String,
    pub tenant: String,
    pub subject: String,
    pub verified_at: Seconds,
}


#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Approval {
    pub request_id: String,
    pub tenant: String,
    pub approver: String,
    pub approved_at: Seconds,
}


#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    pub mfa: Option<MfaProof>,
    pub approvals: Vec<Approval>,
    pub approver_roles: ApproverRoles,
}


/// The reason names are the audit values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum OpenRefusal {
    #[error("tenant")]
    Tenant,
    #[error("requester")]
    Requester,
    #[error("request_id")]
    RequestId,
    #[error("asset")]
    Asset,
    #[error("role")]
    Role,
    #[error("ticket")]
    Ticket,
    #[error("mfa_missing")]
    MfaMissing,
    #[error("mfa_other_request")]
    MfaOtherRequest,
    #[error("mfa_other_tenant")]
    MfaOtherTenant,
    #[error("mfa_other_subject")]
    MfaOtherSubject,
    #[error("mfa_not_fresh")]
    MfaNotFresh,
    #[error("mfa_expired")]
    MfaExpired,
    #[error("too_many_approvals")]
    TooManyApprovals,
    #[error("approval_required")]
    ApprovalRequired,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenDecision {
    Allowed {
        idle_timeout: u64,
        max_duration: u64,
        approved_by: Vec<String>,
    },
    Refused(OpenRefusal),
}


/// Age of `then` at `now` in seconds: `None` when `then` is later than `now` plus `MAX_CLOCK_SKEW_SECONDS` or the arithmetic overflows.
pub fn age_of(then: Seconds, now: Seconds) -> Option<u64> {
    let latest = now.checked_add(MAX_CLOCK_SKEW_SECONDS)?;
    (then <= latest).then_some(())?;
    now.checked_sub(then).map(|age| age.max(0).unsigned_abs())
}


pub fn check_identity(request: &OpenRequest) -> Result<(), OpenRefusal> {
    tenant_scope(&request.tenant).map(|_| ()).map_err(|_| OpenRefusal::Tenant)?;
    valid_subject(&request.requester).then_some(()).ok_or(OpenRefusal::Requester)?;
    valid_reference(&request.request_id).then_some(()).ok_or(OpenRefusal::RequestId)?;
    valid_reference(&request.asset).then_some(()).ok_or(OpenRefusal::Asset)
}


pub fn check_role(access: &Access, roles: &RoleSet) -> Result<(), OpenRefusal> {
    is_allowed(access.catalog, roles, permissions_of(access.kind).open)
        .then_some(())
        .ok_or(OpenRefusal::Role)
}


pub fn check_mfa(policy: &ValidatedPolicy, request: &OpenRequest, mfa: Option<&MfaProof>, now: Seconds) -> Result<(), OpenRefusal> {
    let proof = mfa.ok_or(OpenRefusal::MfaMissing)?;
    (proof.request_id == request.request_id)
        .then_some(())
        .ok_or(OpenRefusal::MfaOtherRequest)?;
    (proof.tenant == request.tenant).then_some(()).ok_or(OpenRefusal::MfaOtherTenant)?;
    (proof.subject == request.requester).then_some(()).ok_or(OpenRefusal::MfaOtherSubject)?;
    let age = age_of(proof.verified_at, now)
        .filter(|_| proof.verified_at >= request.created_at)
        .ok_or(OpenRefusal::MfaNotFresh)?;
    (age <= policy_of(policy).mfa_max_age_seconds)
        .then_some(())
        .ok_or(OpenRefusal::MfaExpired)
}


pub fn approval_valid(
    policy: &ValidatedPolicy,
    access: &Access,
    request: &OpenRequest,
    evidence: &Evidence,
    approval: &Approval,
    now: Seconds,
) -> bool {
    let holds_role = evidence
        .approver_roles
        .get(&approval.approver)
        .is_some_and(|roles| is_allowed(access.catalog, roles, permissions_of(access.kind).approve));
    let known_roles = evidence
        .approver_roles
        .get(&approval.approver)
        .is_some_and(|roles| check_roles(access.catalog, roles).is_ok());
    let fresh = age_of(approval.approved_at, now).is_some_and(|age| age <= policy_of(policy).approval_max_age_seconds);
    let after_request = approval.approved_at >= request.created_at;
    [
        approval.request_id == request.request_id,
        approval.tenant == request.tenant,
        valid_subject(&approval.approver),
        approval.approver != request.requester,
        holds_role,
        known_roles,
        fresh,
        after_request,
    ]
    .into_iter()
    .all(|passed| passed)
}


/// The cap is checked first, before any approval is read, and whatever the criticality; one valid approval is the second person.
pub fn check_approvals(
    policy: &ValidatedPolicy,
    access: &Access,
    request: &OpenRequest,
    criticality: Option<Criticality>,
    evidence: &Evidence,
    now: Seconds,
) -> Result<Vec<String>, OpenRefusal> {
    (evidence.approvals.len() <= MAX_APPROVALS)
        .then_some(())
        .ok_or(OpenRefusal::TooManyApprovals)?;
    match criticality.unwrap_or(UNKNOWN_ASSET_CRITICALITY) >= policy_of(policy).dual_approval_from {
        true => evidence
            .approvals
            .iter()
            .find(|approval| approval_valid(policy, access, request, evidence, approval, now))
            .map(|approval| vec![approval.approver.clone()])
            .ok_or(OpenRefusal::ApprovalRequired),
        false => Ok(Vec::new()),
    }
}


/// Checks run in this order and the first failure is the one reason: tenant, requester, request id, asset, role, ticket, MFA, approval.
pub fn check_open(
    policy: &ValidatedPolicy,
    access: &Access,
    request: &OpenRequest,
    requester_roles: &RoleSet,
    asset_criticality: Option<Criticality>,
    evidence: &Evidence,
    now: Seconds,
) -> Result<Vec<String>, OpenRefusal> {
    check_identity(request)?;
    check_role(access, requester_roles)?;
    valid_reference(&request.ticket).then_some(()).ok_or(OpenRefusal::Ticket)?;
    check_mfa(policy, request, evidence.mfa.as_ref(), now)?;
    check_approvals(policy, access, request, asset_criticality, evidence, now)
}


pub fn decide_open(
    validated: &ValidatedPolicy,
    access: &Access,
    request: &OpenRequest,
    requester_roles: &RoleSet,
    asset_criticality: Option<Criticality>,
    evidence: &Evidence,
    now: Seconds,
) -> OpenDecision {
    let policy = policy_of(validated);
    match check_open(validated, access, request, requester_roles, asset_criticality, evidence, now) {
        Ok(approved_by) => OpenDecision::Allowed {
            idle_timeout: policy.idle_timeout_seconds,
            max_duration: policy.max_duration_seconds,
            approved_by,
        },
        Err(refusal) => OpenDecision::Refused(refusal),
    }
}
