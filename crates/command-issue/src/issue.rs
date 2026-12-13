use crate::error::IssueError;
use crate::key::Pair;
use crate::limits::LIFETIME_SECONDS;
use crate::sequence::{check_agent_cap, count_agents, lock_tenant, RowState};
use agent_channel::identity::valid_component;
use agent_command::model::{Action, Command, KeyClass};
use agent_command::sign::{memory_signer, new_nonce, os_random, sign_command};
use core_pg::scope::{tenant_of, TenantScope};
use core_pg::transaction::rollback;
use data_encoding::HEXLOWER;
use sha2::{Digest, Sha256};
use std::sync::atomic::AtomicU64;
use std::time::Duration;
use tokio_postgres::Client;
use tracing::warn;


/// The only two actions a routine key may sign.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssueAction {
    Ping,
    CollectStatus,
}


pub struct IssueRequest<'a> {
    pub tenant: &'a str,
    pub agent_id: &'a str,
    pub action: IssueAction,
}


/// The result of an issue and the argument of the publish hook; `command_id` is the hex SHA-256 of the envelope, never the envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issued {
    pub tenant: String,
    pub agent_id: String,
    pub action: IssueAction,
    pub command_id: String,
    pub sequence: u64,
    pub issued_at: u64,
    pub expires_at: u64,
}


pub fn action_of(action: IssueAction) -> Action {
    match action {
        IssueAction::Ping => Action::Ping,
        IssueAction::CollectStatus => Action::CollectStatus,
    }
}


/// The gateway's identity grammar, called and never copied, minus a leading `-` or `.`: such an enrolled agent cannot be commanded.
pub fn check_agent_id(agent: &str) -> Result<(), IssueError> {
    if valid_component(agent) && !agent.starts_with(['-', '.']) {
        Ok(())
    } else {
        Err(IssueError::InvalidAgent)
    }
}


pub fn sign_envelope(pair: &Pair, request: &IssueRequest<'_>, now: u64, sequence: u64) -> Result<(Vec<u8>, u64), IssueError> {
    let expires_at = now.checked_add(LIFETIME_SECONDS).ok_or(IssueError::Range)?;
    let command = Command {
        key_id: pair.key_id.clone(),
        key_class: KeyClass::Routine,
        agent_id: request.agent_id.to_owned(),
        tenant: request.tenant.to_owned(),
        issued_at: now,
        expires_at,
        sequence,
        nonce: new_nonce(os_random)?,
        action: action_of(request.action),
    };
    let signer = memory_signer(pair.signing_key.clone());
    Ok((sign_command(&command, &pair.key_id, signer.as_ref())?, expires_at))
}


/// A tenant refusal needs the tenant lock and a count before any directory or row exists; used by `issue_order`.
pub async fn guard_agent_cap(
    client: &Client,
    scope: &TenantScope,
    row: Option<RowState>,
    deadline: Duration,
    max_agents: u64,
    refusals: &AtomicU64,
) -> Result<(), IssueError> {
    match row {
        Some(_) => Ok(()),
        None => {
            lock_tenant(client, scope, deadline).await?;
            let count = count_agents(client, scope, deadline).await?;
            check_agent_cap(tenant_of(scope), count, max_agents, refusals)
        }
    }
}


/// The record of one issue; `command_id` is the digest of the envelope bytes.
pub fn issued_of(request: &IssueRequest<'_>, envelope: &[u8], sequence: u64, now: u64, expires_at: u64) -> Issued {
    Issued {
        tenant: request.tenant.to_owned(),
        agent_id: request.agent_id.to_owned(),
        action: request.action,
        command_id: HEXLOWER.encode(&Sha256::digest(envelope)),
        sequence,
        issued_at: now,
        expires_at,
    }
}


pub async fn rollback_client(client: &Client, deadline: Duration) {
    if let Err(error) = rollback(client, deadline).await {
        warn!(%error, "command issue rollback failed");
    }
}
