use crate::types::{AgentLookupFn, CriticalityFn, OrderFn, PolicyFn, SharedStore};
use core_api::model::ApiIdentity;
use core_api::types::SharedState;
use remote_shell::access_api_model::Refusal;
use remote_shell::open::OpenRefusal;
use remote_shell::types::AppendFn;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use utoipa::ToSchema;


/// What the opening route calls: injected, so a test serves the store from memory and fails each part.
#[derive(Clone)]
pub struct DesktopBackend {
    pub store: SharedStore,
    pub policy: PolicyFn,
    pub peer_agent: AgentLookupFn,
    pub shell_agent: AgentLookupFn,
    pub criticality: CriticalityFn,
    pub order: OrderFn,
    pub append: AppendFn,
}


/// What one request knows of its caller, all from the identity snapshot and the session the guard admitted: never from the body.
#[derive(Clone)]
pub struct Caller {
    pub app: SharedState,
    pub identity: Arc<ApiIdentity>,
    pub user: String,
    pub request_id: String,
    pub backend: DesktopBackend,
}


/// Why a request ends: a fixed refusal, or a refusal of the opening decision named by its reason word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    Fixed(Refusal),
    Open(OpenRefusal),
    Publish(Refusal),
}


impl From<Refusal> for Failure {
    fn from(refusal: Refusal) -> Self {
        Failure::Fixed(refusal)
    }
}


/// `POST /remote-desktop/sessions` body: the id of the step-up request, nothing else.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct OpenBody {
    pub request_id: String,
}


/// The session id is the request id; never a peer, an agent id or a command id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct OpenedView {
    pub session_id: String,
    pub state: String,
    pub expires_at: String,
}
