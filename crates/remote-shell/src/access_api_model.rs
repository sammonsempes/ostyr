use crate::open::AccessKind;
use crate::request_model::RequestKind;
use crate::types::{AppendFn, ApproveFn, CommandPendingFn, CreateDeploymentFn, CreateFn, PendingFn, ReadFn};
use axum::http::StatusCode;
use core_api::model::ApiIdentity;
use core_api::types::SharedState;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use utoipa::ToSchema;


/// What the access routes call: injected, so a test serves them from memory and fails each part.
#[derive(Clone)]
pub struct AccessBackend {
    pub create: CreateFn,
    pub create_deployment: CreateDeploymentFn,
    pub approve: ApproveFn,
    pub pending: PendingFn,
    pub command_pending: CommandPendingFn,
    pub read: ReadFn,
    pub append: AppendFn,
}


/// What one request knows of its caller, all from the identity snapshot and the session the guard admitted: never from the body.
#[derive(Clone)]
pub struct Caller {
    pub app: SharedState,
    pub identity: Arc<ApiIdentity>,
    pub user: String,
    pub request_id: String,
    pub backend: AccessBackend,
}


/// An owned request to register: the requester is `Authenticated.user`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewAccess {
    pub requester: String,
    pub kind: RequestKind,
    pub asset: String,
    pub ticket: String,
}


/// An owned deployment request to register: the requester is `Authenticated.user`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewDeployment {
    pub requester: String,
    pub deployment: String,
    pub digest: String,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApproveInput {
    pub request_id: String,
    pub kind: AccessKind,
    pub approver: String,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingInput {
    pub kind: RequestKind,
    pub caller: String,
}


/// A fixed refusal: the status and the stable code, which is also the audited reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refusal {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: &'static str,
}


/// `POST /access-requests/{kind}` body: the asset and the ticket only, an unknown key is refused.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateBody {
    pub asset: String,
    pub ticket: String,
}


/// `POST /access-requests/deployment` body: the deployment name and its entry digest only, an unknown key is refused.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DeploymentBody {
    pub deployment: String,
    pub digest: String,
}


/// `POST .../approve` body: empty or `{}`, any key is refused.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ApproveBody {}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct CreatedView {
    pub request_id: String,
    pub created_at: String,
    pub expires_at: String,
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct DeploymentCreatedView {
    pub request_id: String,
    pub created_at: String,
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct ApprovedView {
    pub request_id: String,
    pub approved_at: String,
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct PendingView {
    pub request_id: String,
    pub asset: String,
    pub requester: String,
    pub ticket: String,
    pub created_at: String,
}


/// `truncated` is true when more than `items` exist; `skipped` counts the stored rows the grammars refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct PendingListView {
    pub items: Vec<PendingView>,
    pub skipped: usize,
    pub truncated: bool,
}


/// What an approver sees of a command request: the agent, the ticket, the bounded ASCII summary, the action token and the first 12 hex of the digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct CommandPendingView {
    pub request_id: String,
    pub asset: String,
    pub requester: String,
    pub ticket: String,
    pub action: String,
    pub summary: String,
    pub digest12: String,
    pub created_at: String,
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct CommandPendingListView {
    pub items: Vec<CommandPendingView>,
    pub skipped: usize,
    pub truncated: bool,
}
