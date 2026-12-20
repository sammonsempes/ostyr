use crate::access_api_model::Refusal;
use crate::attach_ticket_model::TicketTable;
use crate::open::OpenRefusal;
use crate::types::{AgentsFn, AppendFn, IssuerFn, PolicyFn, SharedIssue, SharedStore};
use core_api::model::ApiIdentity;
use core_api::types::SharedState;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use utoipa::ToSchema;


/// One snapshot of the shell pair: the key id the claim records and the issuer that signs with that same pair.
#[derive(Clone)]
pub struct Issuer {
    pub key_id: Arc<str>,
    pub issue: SharedIssue,
}


/// What the opening route calls: injected, so a test serves the store from memory and fails each part.
#[derive(Clone)]
pub struct OpenBackend {
    pub store: SharedStore,
    pub policy: PolicyFn,
    pub agents: AgentsFn,
    pub issuer: IssuerFn,
    pub append: AppendFn,
    pub tickets: Arc<TicketTable>,
}


/// What one request knows of its caller, all from the identity snapshot and the session the guard admitted: never from the body.
#[derive(Clone)]
pub struct Caller {
    pub app: SharedState,
    pub identity: Arc<ApiIdentity>,
    pub user: String,
    pub request_id: String,
    pub backend: OpenBackend,
}


/// Why a request ends: a fixed refusal, or a refusal of the opening decision named by its reason word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    Fixed(Refusal),
    Open(OpenRefusal),
}


impl From<Refusal> for Failure {
    fn from(refusal: Refusal) -> Self {
        Failure::Fixed(refusal)
    }
}


/// What the audit names of one attempt: the session id and the register values once the request row was read, `-` before.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subject {
    pub session_id: String,
    pub asset: String,
    pub ticket: String,
    pub criticality: String,
}


/// `POST /remote-shell/sessions` body: the id of the step-up request, nothing else.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct OpenBody {
    pub request_id: String,
}


/// The session id is the request id; `attach_ticket` is the 30-second single-use browser ticket, written here and nowhere else (no `Debug`).
#[derive(Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct OpenedView {
    pub session_id: String,
    pub attach_ticket: String,
    pub expires_at: String,
    pub max_seconds: u32,
    pub idle_seconds: u32,
}
