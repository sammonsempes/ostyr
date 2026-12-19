use crate::open::Evidence;
use crate::policy::ValidatedPolicy;
use crate::types::{IssueFuture, Seconds};
use agent_channel::model::Identity;
use agent_command::model::Action;
use cmdb::model::Criticality;
use core_auth::types::{RoleCatalog, RoleSet};


/// What `decide_open` needs besides the row: the caller never hands over a decision, only these inputs.
pub struct SignInputs<'injected> {
    pub policy: &'injected ValidatedPolicy,
    pub catalog: &'injected RoleCatalog,
    pub requester_roles: &'injected RoleSet,
    pub criticality: Option<Criticality>,
    pub evidence: &'injected Evidence,
}


/// The injected ends of the order: the id of the `[open_shell]` key the claim records, and the issuer (command-issue `issue_order` in production).
pub struct Signing<'injected> {
    pub key_id: &'injected str,
    pub issue: &'injected (dyn Fn(OrderRequest) -> IssueFuture + Send + Sync + 'injected),
}


/// What the issuer signs: the platform adapts it to its own order type, the shell pair signs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrderRequest {
    pub tenant: String,
    pub agent_id: String,
    pub action: Action,
    pub issued_at: u64,
}


/// What the issuer hands back: the per-agent sensitive sequence of the signed order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ordered {
    pub sequence: u64,
}


/// What the recomputed `Allowed` and the mapping fix, before anything is recorded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignPlan {
    pub identity: Identity,
    pub approvers: Vec<String>,
    pub max_seconds: u32,
    pub idle_seconds: u32,
    pub issued_at: Seconds,
    pub expires_at: Seconds,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedShell {
    pub identity: Identity,
    pub sequence: u64,
    pub max_seconds: u32,
    pub idle_seconds: u32,
    pub expires_at: Seconds,
}
