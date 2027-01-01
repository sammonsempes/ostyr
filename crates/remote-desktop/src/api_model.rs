use crate::claim_model::Credentials;
use crate::types::{AgentLookupFn, CriticalityFn, OrderFn, PeerOfFn, PolicyFn, ReadTable, SharedStore};
use core_api::model::ApiIdentity;
use core_api::types::SharedState;
use remote_shell::access_api_model::Refusal;
use remote_shell::open::OpenRefusal;
use remote_shell::types::AppendFn;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use utoipa::{IntoParams, ToSchema};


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


/// What the credentials route calls: the register, the store of claimed pairs, the read counts, the peer of an asset and the audit append.
#[derive(Clone)]
pub struct CredentialsBackend {
    pub store: SharedStore,
    pub credentials: Arc<Credentials>,
    pub reads: Arc<ReadCounts>,
    pub peer_of: PeerOfFn,
    pub append: remote_shell::types::AppendFn,
}


/// Attempts per session, kept until the row's slot ends: `(tenant, session id)` to `(attempts, forget_at)`.
pub struct ReadCounts {
    pub table: ReadTable,
}


/// What one credentials request knows of its caller, from the identity snapshot and the session the guard admitted.
#[derive(Clone)]
pub struct CredentialsCaller {
    pub app: SharedState,
    pub identity: Arc<ApiIdentity>,
    pub user: String,
    pub request_id: String,
    pub backend: CredentialsBackend,
}


pub fn new_read_counts() -> ReadCounts {
    ReadCounts {
        table: Mutex::new(HashMap::new()),
    }
}


#[doc = "The body of `200`: the one-time password and the peer, serialised once; no `Debug`, `Display` or `Clone`.\n\n```compile_fail\nfn show(view: &remote_desktop::api_model::CredentialsView) -> String {\n    format!(\"{view:?}\")\n}\n```\n"]
#[derive(Serialize, ToSchema)]
pub struct CredentialsView<'text> {
    pub password: &'text str,
    pub peer: &'text str,
    pub expires_at: &'text str,
}


/// A refusal of the credentials route: the answer, the fixed reason word the audit keeps, and the target (the session id once it parsed).
#[derive(Debug, Clone)]
pub struct Denied {
    pub refusal: Refusal,
    pub reason: &'static str,
    pub target: String,
}


/// `GET /remote-desktop/sessions` query: a requester, a tenant or a state key is refused as unknown, so only the caller's own rows are ever listed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct ListQuery {
    /// Asset reference; percent-encode `/`.
    pub asset: Option<String>,
    /// Opaque cursor from `next_cursor`: digits, a dot and 32 lowercase hex.
    pub cursor: Option<String>,
    /// Page size, 1 to 100, ASCII digits only, default 50.
    pub limit: Option<String>,
}


/// One of the caller's sessions: never an agent id, a consent word, a refusal reason, a duration, a peer, a token or a key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct SessionView {
    pub session_id: String,
    pub asset: String,
    pub requester: String,
    pub state: String,
    pub opened_at: String,
    pub live_until: String,
    pub issued_at: Option<String>,
    pub closed_at: Option<String>,
}


/// One page, newest first; `skipped` counts rows the store held outside their grammar or with a time that cannot be written.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct SessionsView {
    pub rows: Vec<SessionView>,
    pub skipped: usize,
    pub next_cursor: Option<String>,
}
