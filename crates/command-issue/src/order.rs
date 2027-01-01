use crate::error::IssueError;
use crate::issue::{action_of, check_agent_id, guard_agent_cap, issued_of, role_of, rollback_client, sign_envelope, IssueRequest, Issued};
use crate::key::{check_key, class_of, Pair, Role};
use crate::limits::Limits;
use crate::sequence::{allocate, check_gap, lock_session, read_row, unlock_session, RowState};
use crate::types::{ClockFn, HookFn, PublishFn};
use agent_command::action::validate_action;
use agent_command::model::{KeyClass, TrustedKeys};
use arc_swap::ArcSwap;
use core_pg::scope::{tenant_scope, TenantScope, MAX_TENANT_BYTES};
use core_pg::transaction::{begin, commit};
use siem_ingest::tenant::{is_tenant_char, tenant_from_subject};
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tokio_postgres::Client;
use tracing::warn;


pub const ORDER_SUBJECT_PREFIX: &str = "orders";


/// The most one signed envelope may weigh: the stream's `max_msg_size` and the gateway's per-envelope cap.
pub const MAX_ORDER_BYTES: usize = 65_536;


/// One signed envelope on its way to the stream; `subject` and `message_id` come from the two functions below only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Order {
    pub subject: String,
    pub message_id: String,
    pub payload: Vec<u8>,
}


/// What the publish function says happened to the message; none carries peer text.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum PublishRefusal {
    #[error("the agent queue in the stream is full")]
    Full,
    #[error("the stream refused or cannot be reached; the order never left")]
    Unavailable,
    #[error("the publish deadline elapsed")]
    TimedOut,
    #[error("the acknowledgement is missing; the order may have been stored")]
    Unconfirmed,
    #[error("the stream already holds this message id; a number was reused")]
    Duplicate,
}


/// Everything one order issue works through; no directory: the stream is the queue.
pub struct OrderIssuer<'a> {
    pub client: &'a Client,
    pub keys: &'a TrustedKeys,
    pub pairs: &'a ArcSwap<Pair>,
    pub release: Option<&'a ArcSwap<Pair>>,
    pub policy: Option<&'a ArcSwap<Pair>>,
    pub desktop: Option<&'a ArcSwap<Pair>>,
    pub shell: Option<&'a ArcSwap<Pair>>,
    pub deploy: Option<&'a ArcSwap<Pair>>,
    pub av_scan: Option<&'a ArcSwap<Pair>>,
    pub limits: Limits,
    pub max_order_bytes: usize,
    pub deadline: Duration,
    pub clock: &'a ClockFn,
    pub before_publish: &'a HookFn,
    pub publish: &'a PublishFn,
    pub agent_limit_refusals: &'a AtomicU64,
}


/// The order and the record a successful commit leaves.
pub struct Prepared {
    pub issued: Issued,
    pub order: Order,
}


/// The pair slot of a role; an absent optional slot refuses its actions only.
pub fn pair_for(issuer: &OrderIssuer<'_>, role: Role) -> Result<Arc<Pair>, IssueError> {
    let holder = match role {
        Role::Routine => Some(issuer.pairs),
        Role::Release => issuer.release,
        Role::Policy => issuer.policy,
        Role::Desktop => issuer.desktop,
        Role::Shell => issuer.shell,
        Role::Deploy => issuer.deploy,
        Role::AvScan => issuer.av_scan,
    };
    holder.map(ArcSwap::load_full).ok_or(IssueError::NoKey)
}


pub fn order_subject(tenant: &str, agent: &str) -> String {
    format!("{ORDER_SUBJECT_PREFIX}.{tenant}.{agent}")
}


pub fn order_message_id(tenant: &str, agent: &str, class: KeyClass, sequence: u64) -> String {
    let class_word = match class {
        KeyClass::Routine => "routine",
        KeyClass::Sensitive => "sensitive",
    };
    format!("{tenant}:{agent}:{class_word}:{sequence}")
}


/// Both names are single subject tokens: the gateway's tenant grammar (no `.`), the agent `[A-Za-z0-9_-]` without a leading `-`.
pub fn check_order_target(tenant: &str, agent: &str) -> Result<(), IssueError> {
    check_agent_id(agent)?;
    agent.chars().all(is_tenant_char).then_some(()).ok_or(IssueError::InvalidAgent)?;
    let probe = format!("{ORDER_SUBJECT_PREFIX}.{tenant}");
    tenant_from_subject(&probe, ORDER_SUBJECT_PREFIX, MAX_TENANT_BYTES)
        .map(|_token| ())
        .map_err(|_refused| IssueError::InvalidTenant)
}


pub fn check_order_size(envelope: &[u8], max_bytes: usize) -> Result<(), IssueError> {
    if envelope.len() > max_bytes {
        Err(IssueError::OrderTooLarge)
    } else {
        Ok(())
    }
}


/// Every refusal is decided before the allocation; the hook (the audit) runs after the allocation and before the commit.
pub async fn prepare_order(issuer: &OrderIssuer<'_>, scope: &TenantScope, request: &IssueRequest<'_>, now: u64) -> Result<Prepared, IssueError> {
    let role = role_of(&request.action);
    let class = class_of(role);
    let pair = pair_for(issuer, role)?;
    check_key(issuer.keys, &pair, now, role).map_err(IssueError::KeyUnusable)?;
    let row = read_row(issuer.client, scope, request.agent_id, class, issuer.deadline).await?;
    guard_agent_cap(
        issuer.client,
        scope,
        row,
        class,
        issuer.deadline,
        issuer.limits.max_agents,
        issuer.agent_limit_refusals,
    )
    .await?;
    let state = row.unwrap_or(RowState { last: 0, confirmed: 0 });
    check_gap(state.last, state.confirmed, issuer.limits.max_unconfirmed)?;
    let sequence = allocate(issuer.client, scope, request.agent_id, class, 0, issuer.deadline).await?;
    let (envelope, expires_at) = sign_envelope(&pair, request, now, sequence)?;
    check_order_size(&envelope, issuer.max_order_bytes)?;
    let issued = issued_of(request, &envelope, sequence, now, expires_at);
    (issuer.before_publish)(&issued).map_err(IssueError::Hook)?;
    let order = Order {
        subject: order_subject(request.tenant, request.agent_id),
        message_id: order_message_id(request.tenant, request.agent_id, class, sequence),
        payload: envelope,
    };
    Ok(Prepared { issued, order })
}


/// A failed commit rolls back; the order has not left.
pub async fn commit_order(issuer: &OrderIssuer<'_>, prepared: Prepared) -> Result<Prepared, IssueError> {
    match commit(issuer.client, issuer.deadline).await {
        Ok(()) => Ok(prepared),
        Err(error) => {
            rollback_client(issuer.client, issuer.deadline).await;
            Err(IssueError::Pg(error))
        }
    }
}


pub async fn transact(issuer: &OrderIssuer<'_>, scope: &TenantScope, request: &IssueRequest<'_>, now: u64) -> Result<Prepared, IssueError> {
    match prepare_order(issuer, scope, request, now).await {
        Ok(prepared) => commit_order(issuer, prepared).await,
        Err(error) => {
            rollback_client(issuer.client, issuer.deadline).await;
            Err(error)
        }
    }
}


/// The publish runs after the commit; its refusal keeps the issued record so the caller can audit a number that never left.
pub async fn publish_order(issuer: &OrderIssuer<'_>, prepared: Prepared) -> Result<Issued, IssueError> {
    let Prepared { issued, order } = prepared;
    match (issuer.publish)(order).await {
        Ok(()) => Ok(issued),
        Err(refusal) => Err(IssueError::Publish {
            issued: Box::new(issued),
            refusal,
        }),
    }
}


pub async fn unlock_logged(issuer: &OrderIssuer<'_>, scope: &TenantScope, agent: &str) {
    if let Err(error) = unlock_session(issuer.client, scope, agent, issuer.deadline).await {
        warn!(%error, "command order unlock failed");
    }
}


pub async fn locked_order(issuer: &OrderIssuer<'_>, scope: &TenantScope, request: &IssueRequest<'_>, now: u64) -> Result<Issued, IssueError> {
    begin(issuer.client, issuer.deadline).await?;
    let prepared = transact(issuer, scope, request, now).await?;
    publish_order(issuer, prepared).await
}


/// Signs an order with the pair of its role, commits the number, then hands the envelope to the publish function; the per-agent session lock spans the publish.
pub async fn issue_order(issuer: &OrderIssuer<'_>, request: &IssueRequest<'_>) -> Result<Issued, IssueError> {
    check_order_target(request.tenant, request.agent_id)?;
    validate_action(&action_of(&request.action)).map_err(IssueError::InvalidAction)?;
    let scope = tenant_scope(request.tenant)?;
    let now = (issuer.clock)();
    lock_session(issuer.client, &scope, request.agent_id, issuer.deadline).await?;
    let outcome = locked_order(issuer, &scope, request, now).await;
    unlock_logged(issuer, &scope, request.agent_id).await;
    outcome
}
