use crate::error::IssueError;
use crate::key::{class_of, lifetime_of, Pair, Role};
use crate::sequence::{check_agent_cap, count_agents, lock_tenant, RowState};
use agent_channel::identity::valid_component;
use agent_command::model::{Action, Command, KeyClass, PackageManager, RELEASE_SIGNATURE_BYTES};
use agent_command::sign::{memory_signer, new_nonce, os_random, sign_command};
use core_pg::scope::{tenant_of, TenantScope};
use core_pg::transaction::rollback;
use data_encoding::HEXLOWER;
use sha2::{Digest, Sha256};
use std::sync::atomic::AtomicU64;
use std::time::Duration;
use tokio_postgres::Client;
use tracing::warn;


/// The only eight actions this crate signs: two routine, `Update` (release pair), `ChangePolicy` (policy pair), `OpenDesktop` (desktop pair), `OpenShell` (shell pair), `DeployPackage` (deploy pair), `AvScan` (scan pair).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IssueAction {
    Ping,
    CollectStatus,
    Update {
        version: String,
        sha256: String,
        size: u64,
        release_signature: [u8; RELEASE_SIGNATURE_BYTES],
    },
    ChangePolicy {
        version: u64,
        policy: String,
    },
    OpenDesktop {
        session_id: String,
        requester: String,
        max_seconds: u32,
    },
    OpenShell {
        session_id: String,
        asset: String,
        ticket: String,
        requester: String,
        approvers: Vec<String>,
        max_seconds: u32,
        idle_seconds: u32,
    },
    DeployPackage {
        manager: PackageManager,
        package: String,
        version: String,
        service: Option<String>,
        settle_seconds: u32,
    },
    AvScan {
        path: String,
    },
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


pub fn action_of(action: &IssueAction) -> Action {
    match action {
        IssueAction::Ping => Action::Ping,
        IssueAction::CollectStatus => Action::CollectStatus,
        IssueAction::Update {
            version,
            sha256,
            size,
            release_signature,
        } => Action::Update {
            version: version.clone(),
            sha256: sha256.clone(),
            size: *size,
            release_signature: *release_signature,
        },
        IssueAction::ChangePolicy { version, policy } => Action::ChangePolicy {
            version: *version,
            policy: policy.clone(),
        },
        IssueAction::OpenDesktop {
            session_id,
            requester,
            max_seconds,
        } => Action::OpenDesktop {
            session_id: session_id.clone(),
            requester: requester.clone(),
            max_seconds: *max_seconds,
        },
        IssueAction::OpenShell {
            session_id,
            asset,
            ticket,
            requester,
            approvers,
            max_seconds,
            idle_seconds,
        } => Action::OpenShell {
            session_id: session_id.clone(),
            asset: asset.clone(),
            ticket: ticket.clone(),
            requester: requester.clone(),
            approvers: approvers.clone(),
            max_seconds: *max_seconds,
            idle_seconds: *idle_seconds,
        },
        IssueAction::DeployPackage {
            manager,
            package,
            version,
            service,
            settle_seconds,
        } => Action::DeployPackage {
            manager: *manager,
            package: package.clone(),
            version: version.clone(),
            service: service.clone(),
            settle_seconds: *settle_seconds,
        },
        IssueAction::AvScan { path } => Action::AvScan { path: path.clone() },
    }
}


/// The pair slot an action is signed with.
pub fn role_of(action: &IssueAction) -> Role {
    match action {
        IssueAction::Ping | IssueAction::CollectStatus => Role::Routine,
        IssueAction::Update { .. } => Role::Release,
        IssueAction::ChangePolicy { .. } => Role::Policy,
        IssueAction::OpenDesktop { .. } => Role::Desktop,
        IssueAction::OpenShell { .. } => Role::Shell,
        IssueAction::DeployPackage { .. } => Role::Deploy,
        IssueAction::AvScan { .. } => Role::AvScan,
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
    let role = role_of(&request.action);
    let expires_at = now.checked_add(lifetime_of(role)).ok_or(IssueError::Range)?;
    let command = Command {
        key_id: pair.key_id.clone(),
        key_class: class_of(role),
        agent_id: request.agent_id.to_owned(),
        tenant: request.tenant.to_owned(),
        issued_at: now,
        expires_at,
        sequence,
        nonce: new_nonce(os_random)?,
        action: action_of(&request.action),
    };
    let signer = memory_signer(pair.signing_key.clone());
    Ok((sign_command(&command, &pair.key_id, signer.as_ref())?, expires_at))
}


/// A tenant refusal needs the tenant lock and a count before any directory or row exists; used by `issue_order`.
pub async fn guard_agent_cap(
    client: &Client,
    scope: &TenantScope,
    row: Option<RowState>,
    class: KeyClass,
    deadline: Duration,
    max_agents: u64,
    refusals: &AtomicU64,
) -> Result<(), IssueError> {
    match row {
        Some(_) => Ok(()),
        None => {
            lock_tenant(client, scope, deadline).await?;
            let count = count_agents(client, scope, class, deadline).await?;
            check_agent_cap(tenant_of(scope), count, max_agents, refusals)
        }
    }
}


/// The record of one issue; `command_id` is the digest of the envelope bytes.
pub fn issued_of(request: &IssueRequest<'_>, envelope: &[u8], sequence: u64, now: u64, expires_at: u64) -> Issued {
    Issued {
        tenant: request.tenant.to_owned(),
        agent_id: request.agent_id.to_owned(),
        action: request.action.clone(),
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
