//! The approval gate of `run_issue` (AC2E4, AC2G5): every update and change_policy consumes one request bound to that exact action and confirmed by a fresh passkey step-up, approved too from the policy's class up.
#![cfg(unix)]


use crate::command_requests::{command_digest, now_of};
use crate::commands::{action_text, Caller, CommandsState, Refusal, INTERNAL, INVALID_AGENT, NOT_CONFIGURED, UNAVAILABLE};
use crate::deployments_advance::step_up_caller;
use crate::types::GateNote;
use alerts::model::Lease;
use axum::http::StatusCode;
use cmdb::model::Criticality;
use command_issue::issue::{action_of, IssueAction};
use command_issue::order::check_order_target;
use core_api::mfa_step_up::{key_of, mfa_proof_of, remove_proof};
use core_api::state::lock_auth;
use core_audit::model::Outcome;
use core_config::error::ConfigError;
use core_config::parse::read_file;
use core_config::reload::{current_config, open_engine, ReloadEngine};
use core_config::types::{ConfigState, SettingsMap};
use core_pg::scope::{tenant_scope, TenantScope};
use remote_shell::agent_map::{agent_loader, agent_state, resolve_entry, AgentMap};
use remote_shell::approval::evidence_of;
use remote_shell::approval_model::ApproverStanding;
use remote_shell::backend::pg_execute;
use remote_shell::command_request::{consume_command_request, read_command_request};
use remote_shell::command_request_model::{CommandBinding, CommandRow};
use remote_shell::error::{ApprovalError, PolicyError, RequestError};
use remote_shell::open::{
    check_approvals, check_mfa, Access, AccessKind, OpenRefusal, OpenRequest, MAX_CLOCK_SKEW_SECONDS, UNKNOWN_ASSET_CRITICALITY,
};
use remote_shell::open_api::mfa_of;
use remote_shell::policy::{parse_policy, policy_of, ShellPolicy, ValidatedPolicy};
use remote_shell::request::{valid_request_id, REQUEST_LIFETIME_SECONDS};
use remote_shell::request_model::RequestState;
use remote_shell::store_model::Statement;
use std::error::Error;
use std::path::{Path, PathBuf};
use std::sync::Arc;


pub const SETTING_APPROVAL_POLICY_FILE: &str = "commands.approval_policy_file";


pub const SETTING_AGENT_MAP_FILE: &str = "commands.agent_map_file";


pub const NANOS_PER_SECOND: i64 = 1_000_000_000;


/// The class is written in the operator agent map.
pub const SOURCE_MAP: &str = "map";


/// The machine is in the map with no class, so it is critical.
pub const SOURCE_ABSENT: &str = "absent";


/// The map of this tenant names no asset for the agent, so it is critical.
pub const SOURCE_UNMAPPED: &str = "unmapped";


pub const REASON_NO_REQUEST: &str = "no_request";


pub const REASON_REQUEST_MISMATCH: &str = "request_mismatch";


pub const REASON_REQUEST_USED: &str = "request_used";


pub const REASON_TOO_MANY_APPROVALS: &str = "too_many_approvals";


pub const REASON_APPROVAL_INVALID: &str = "approval_invalid";


pub const APPROVAL_REQUIRED: Refusal = Refusal {
    status: StatusCode::FORBIDDEN,
    code: "approval_required",
    message: "this order needs a valid request, and an approval when the asset's class asks for one",
};


/// One answer for every failed passkey check: the cause is only in the audit.
pub const STEP_UP_REQUIRED: Refusal = Refusal {
    status: StatusCode::FORBIDDEN,
    code: "step_up_required",
    message: "confirm this order with your passkey, then send it again",
};


pub const INVALID_REQUEST_ID: Refusal = Refusal {
    status: StatusCode::BAD_REQUEST,
    code: "invalid_request_id",
    message: "the request id is refused",
};


/// The two operator files of the gate, each with its own live engine.
#[derive(Clone)]
pub struct ApprovalRuntime {
    pub policy: Arc<ReloadEngine<ValidatedPolicy>>,
    pub agents: Arc<ReloadEngine<AgentMap>>,
    pub policy_file: PathBuf,
    pub agent_file: PathBuf,
}


/// Whether an action needs a confirmed request; exhaustive, so a new action is gated or exempted by name.
pub fn requires_approval(action: &IssueAction) -> bool {
    match action {
        IssueAction::Ping => false,
        IssueAction::CollectStatus => false,
        IssueAction::OpenDesktop { .. } => false,
        IssueAction::OpenShell { .. } => false,
        IssueAction::Update { .. } => true,
        IssueAction::ChangePolicy { .. } => true,
        IssueAction::DeployPackage { .. } => true,
        IssueAction::AvScan { .. } => false,
    }
}


pub fn criticality_token(level: Criticality) -> &'static str {
    match level {
        Criticality::Low => "low",
        Criticality::Medium => "medium",
        Criticality::High => "high",
        Criticality::Critical => "critical",
    }
}


/// The one asset the operator map names for this agent in this tenant: none, or more than one, is no asset.
pub fn asset_of(map: &AgentMap, tenant: &str, agent: &str) -> Option<String> {
    let mut hits = map
        .agents
        .iter()
        .filter(|(_asset, agent_id)| map.tenant == tenant && agent_id.as_str() == agent)
        .map(|(asset, _agent_id)| asset.clone());
    hits.next().filter(|_first| hits.next().is_none())
}


/// The class an order is judged by, and where it comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AssetClass {
    pub level: Criticality,
    pub source: &'static str,
}


/// The class of the agent's one asset in this snapshot of the map; no asset or no class is critical.
pub fn class_of(map: &AgentMap, tenant: &str, agent: &str) -> AssetClass {
    let written = asset_of(map, tenant, agent)
        .and_then(|asset| resolve_entry(map, tenant, &asset))
        .map(|(_identity, class)| class);
    let (level, source) = match written {
        Some(Some(level)) => (level, SOURCE_MAP),
        Some(None) => (UNKNOWN_ASSET_CRITICALITY, SOURCE_ABSENT),
        None => (UNKNOWN_ASSET_CRITICALITY, SOURCE_UNMAPPED),
    };
    AssetClass { level, source }
}


/// The two audit parameters of a class; every `command.issue` record written after it is known carries them.
pub fn class_note(class: AssetClass) -> GateNote {
    vec![
        ("criticality", criticality_token(class.level).to_owned()),
        ("criticality_source", class.source.to_owned()),
    ]
}


/// Every field of the policy, for its three engines: a reload that changes a field this state does not name is read as unchanged and thrown away.
pub fn policy_state(policy: &ValidatedPolicy) -> ConfigState {
    let ShellPolicy {
        idle_timeout_seconds,
        max_duration_seconds,
        mfa_max_age_seconds,
        approval_max_age_seconds,
        dual_approval_from,
    } = policy_of(policy);
    [
        ("approval.dual_approval_from", criticality_token(*dual_approval_from).to_owned()),
        ("policy.idle_timeout_seconds", idle_timeout_seconds.to_string()),
        ("policy.max_duration_seconds", max_duration_seconds.to_string()),
        ("policy.mfa_max_age_seconds", mfa_max_age_seconds.to_string()),
        ("policy.approval_max_age_seconds", approval_max_age_seconds.to_string()),
    ]
    .into_iter()
    .map(|(key, value)| (key.to_owned(), value))
    .collect()
}


pub fn policy_config_error(error: PolicyError) -> ConfigError {
    match error {
        PolicyError::Config(config) => config,
        PolicyError::Invalid { file, field } => ConfigError::WatchedFile {
            file,
            reason: format!("invalid `{field}`"),
        },
    }
}


/// One read of one regular handle, then the strict parse of those bytes.
pub fn load_approval_policy(path: &Path) -> Result<ValidatedPolicy, ConfigError> {
    let file = path.display().to_string();
    let text = read_file(path)?;
    parse_policy(&mut text.as_bytes(), &file).map_err(policy_config_error)
}


pub fn policy_loader(path: PathBuf) -> Box<core_config::types::LoaderFn<ValidatedPolicy>> {
    Box::new(move || load_approval_policy(&path))
}


/// Both settings or neither: a gate with one file cannot decide, so the start is refused naming the missing one.
pub fn approval_files_of(settings: &SettingsMap) -> Result<Option<(PathBuf, PathBuf)>, crate::error::PlatformError> {
    let policy = settings.get(SETTING_APPROVAL_POLICY_FILE);
    let agents = settings.get(SETTING_AGENT_MAP_FILE);
    match (policy, agents) {
        (Some(policy_file), Some(agent_file)) => Ok(Some((PathBuf::from(policy_file), PathBuf::from(agent_file)))),
        (Some(_), None) => Err(crate::error::PlatformError::MissingCommandsSetting(SETTING_AGENT_MAP_FILE)),
        (None, Some(_)) => Err(crate::error::PlatformError::MissingCommandsSetting(SETTING_APPROVAL_POLICY_FILE)),
        (None, None) => Ok(None),
    }
}


pub fn open_approval(
    settings: &SettingsMap,
    tenant: &str,
    module: &str,
    listener: &core_api::types::SharedListener,
) -> Result<Option<ApprovalRuntime>, Box<dyn Error>> {
    approval_files_of(settings)?
        .map(|(policy_file, agent_file)| {
            let policy = open_engine(
                policy_loader(policy_file.clone()),
                policy_state,
                Vec::new(),
                alerts::settings::module_audit(listener.clone()),
                crate::traces::context_of(tenant, module, &policy_file),
            )?;
            let agents = open_engine(
                agent_loader(agent_file.clone(), tenant.to_owned()),
                agent_state,
                Vec::new(),
                alerts::settings::module_audit(listener.clone()),
                crate::traces::context_of(tenant, module, &agent_file),
            )?;
            Ok(ApprovalRuntime {
                policy: Arc::new(policy),
                agents: Arc::new(agents),
                policy_file,
                agent_file,
            })
        })
        .transpose()
}


/// The tenant scope of the identity; a tenant the register refuses is a fixed internal refusal, audited.
pub fn gate_scope(caller: &Caller, action: &IssueAction, agent: &str) -> Result<TenantScope, Refusal> {
    tenant_scope(&caller.identity.tenant).map_err(|_refused| gate_denied(caller, action, agent, (INTERNAL.code, GateNote::new()), INTERNAL))
}


/// Seconds, as the register uses them: the revocation marker is in nanoseconds, so it is floored.
pub fn standing_of(caller: &Caller, tenant: &str, approver: &str) -> ApproverStanding {
    let auth = lock_auth(&caller.app);
    let same_tenant = caller.app.identity.load().tenant == tenant;
    same_tenant.then(|| auth.accounts.get(approver)).flatten().map_or_else(
        || ApproverStanding {
            roles: Vec::new(),
            sessions_valid_after: None,
        },
        |account| ApproverStanding {
            roles: account.roles.iter().cloned().collect(),
            sessions_valid_after: account.sessions_valid_after.map(|marker| marker.div_euclid(NANOS_PER_SECOND)),
        },
    )
}


/// A refusal is audited `denied` with its fixed reason and the class when it is known; a failed append is logged and the refusal still answers.
pub fn gate_denied(caller: &Caller, action: &IssueAction, target: &str, (reason, note): (&str, GateNote), refusal: Refusal) -> Refusal {
    let parameters = [("reason", reason.to_owned()), ("action", action_text(action).to_owned())]
        .into_iter()
        .chain(note)
        .collect();
    if let Err(error) = crate::commands::audit_record(caller, crate::commands::ACTION_ISSUE, Outcome::Denied, target, parameters) {
        tracing::error!(%error, "command approval denial audit failed");
    }
    refusal
}


/// The bytes the request names must be the bytes about to be signed; the window is the register's.
pub fn request_fault(row: &CommandRow, user: &str, agent: &str, binding: &CommandBinding<'_>, now: i64) -> Option<&'static str> {
    let live =
        now.saturating_sub(row.request.created_at) < REQUEST_LIFETIME_SECONDS && row.request.created_at <= now.saturating_add(MAX_CLOCK_SKEW_SECONDS);
    match (row.request.state, live) {
        (RequestState::Used, _) => Some(REASON_REQUEST_USED),
        (RequestState::Pending, false) => Some(REASON_NO_REQUEST),
        (RequestState::Pending, true) => {
            (row.request.requester != user || row.request.asset != agent || row.action != binding.action || row.digest != binding.digest)
                .then_some(REASON_REQUEST_MISMATCH)
        }
    }
}


pub fn open_refusal_reason(refusal: &OpenRefusal) -> &'static str {
    match refusal {
        OpenRefusal::TooManyApprovals => REASON_TOO_MANY_APPROVALS,
        _ => REASON_APPROVAL_INVALID,
    }
}


pub fn approval_reason(error: &ApprovalError) -> Result<&'static str, Refusal> {
    match error {
        ApprovalError::TooMany => Ok(REASON_TOO_MANY_APPROVALS),
        ApprovalError::Store(_) => Err(UNAVAILABLE),
        _ => Ok(REASON_APPROVAL_INVALID),
    }
}


/// A store failure of the gate: its category in the log, the fixed 503 for the caller.
pub fn store_denied(deny: impl Fn(&str, Refusal) -> Refusal, error: &RequestError) -> Refusal {
    tracing::warn!(%error, "command approval store refused");
    deny(UNAVAILABLE.code, UNAVAILABLE)
}


pub struct GateInput<'text> {
    pub agent: &'text str,
    pub request_id: Option<&'text str>,
}


/// The request id is a 32-character lowercase hex id when present; the refusal is audited by the caller.
pub fn request_id_of(text: Option<&str>) -> Result<Option<&str>, Refusal> {
    text.map(|id| valid_request_id(id).then_some(id).ok_or(INVALID_REQUEST_ID)).transpose()
}


/// What one pass of the gate judges by: the scope of the identity, and one snapshot of the policy and of the class.
pub struct GateTerms {
    pub scope: TenantScope,
    pub policy: Arc<ValidatedPolicy>,
    pub class: AssetClass,
}


/// The terms of a gated action; the class is read once in the agent map.
pub fn terms_of(caller: &Caller, commands: &CommandsState, action: &IssueAction, agent: &str) -> Result<GateTerms, Refusal> {
    let deny = |refusal: Refusal| gate_denied(caller, action, agent, (refusal.code, GateNote::new()), refusal);
    let approval = commands.runtime.approval.as_ref().ok_or_else(|| deny(NOT_CONFIGURED))?;
    let tenant = &caller.identity.tenant;
    check_order_target(tenant, agent).map_err(|_refused| deny(INVALID_AGENT))?;
    Ok(GateTerms {
        scope: gate_scope(caller, action, agent)?,
        policy: current_config(&approval.policy),
        class: class_of(&current_config(&approval.agents), tenant, agent),
    })
}


/// A request that passed every check of the gate and is not used yet.
pub struct Confirmed {
    pub request_id: String,
    pub digest: String,
    pub approvers: Vec<String>,
}


/// Checks the request, its binding, the evidence, the passkey and the approvals, and uses nothing; the proof is read before the row, so the loser of a race sees a used request.
pub async fn checked(
    (caller, commands, held): (&Caller, &CommandsState, &Lease),
    (action, input): (&IssueAction, &GateInput<'_>),
    GateTerms { scope, policy, class }: &GateTerms,
) -> Result<Confirmed, Refusal> {
    let tenant = &caller.identity.tenant;
    let now = now_of(caller);
    let deny = |reason: &str, refusal: Refusal| gate_denied(caller, action, input.agent, (reason, class_note(*class)), refusal);
    let unavailable = |error: &RequestError| store_denied(deny, error);
    let id = input.request_id.ok_or_else(|| deny(REASON_NO_REQUEST, APPROVAL_REQUIRED))?;
    let digest = command_digest(commands.runtime.encode, tenant, input.agent, &action_of(action)).map_err(|_error| deny(INTERNAL.code, INTERNAL))?;
    let binding = CommandBinding {
        asset: input.agent,
        action: action_text(action),
        digest: &digest,
    };
    let proof = mfa_proof_of(&caller.app, &step_up_caller(caller), id).map(mfa_of);
    let mut exec = |bound: &TenantScope, statement: Statement| pg_execute(&held.client, held.deadline, bound.clone(), statement);
    let row = read_command_request(&mut exec, scope, id)
        .await
        .map_err(|error| unavailable(&error))?
        .ok_or_else(|| deny(REASON_NO_REQUEST, APPROVAL_REQUIRED))?;
    request_fault(&row, &caller.user, input.agent, &binding, now).map_or(Ok(()), |reason| Err(deny(reason, APPROVAL_REQUIRED)))?;
    let catalog = caller.app.catalog.load_full();
    let access = Access {
        catalog: &catalog,
        kind: AccessKind::Command,
    };
    let roles_of = |approval_tenant: &str, approver: &str| standing_of(caller, approval_tenant, approver);
    let evidence = evidence_of(&mut exec, scope, id, AccessKind::Command, proof, &roles_of, now)
        .await
        .map_err(|error| approval_reason(&error).map_or_else(|refusal| deny(refusal.code, refusal), |reason| deny(reason, APPROVAL_REQUIRED)))?;
    let open = OpenRequest {
        request_id: row.request.request_id.clone(),
        tenant: tenant.clone(),
        requester: row.request.requester.clone(),
        asset: row.request.asset.clone(),
        ticket: row.request.ticket.clone(),
        created_at: row.request.created_at,
    };
    check_mfa(policy, &open, evidence.mfa.as_ref(), now).map_err(|refusal| deny(&refusal.to_string(), STEP_UP_REQUIRED))?;
    let approvers = check_approvals(policy, &access, &open, Some(class.level), &evidence, now)
        .map_err(|refusal| deny(open_refusal_reason(&refusal), APPROVAL_REQUIRED))?;
    Ok(Confirmed {
        request_id: id.to_owned(),
        digest,
        approvers,
    })
}


/// Every check, then the one use of the request.
pub async fn approved(
    (caller, commands, held): (&Caller, &CommandsState, &Lease),
    (action, input): (&IssueAction, &GateInput<'_>),
    terms: &GateTerms,
) -> Result<GateNote, Refusal> {
    let Confirmed {
        request_id,
        digest,
        approvers,
    } = checked((caller, commands, held), (action, input), terms).await?;
    let deny = |reason: &str, refusal: Refusal| gate_denied(caller, action, input.agent, (reason, class_note(terms.class)), refusal);
    let binding = CommandBinding {
        asset: input.agent,
        action: action_text(action),
        digest: &digest,
    };
    let mut exec = |bound: &TenantScope, statement: Statement| pg_execute(&held.client, held.deadline, bound.clone(), statement);
    consume_command_request(&mut exec, &terms.scope, &request_id, &caller.user, &binding, now_of(caller))
        .await
        .map_err(|error| match error {
            RequestError::NotAvailable => deny(REASON_REQUEST_USED, APPROVAL_REQUIRED),
            other => store_denied(deny, &other),
        })?;
    remove_proof(&caller.app, &key_of(&step_up_caller(caller), &request_id));
    let approved_by = (!approvers.is_empty()).then(|| ("approved_by", approvers.join(",")));
    Ok([("approval_request", request_id)].into_iter().chain(approved_by).collect())
}


/// Every check of the gate and nothing used, so that a question to another store can follow with no connection held; the class for the audit of its answer.
pub async fn looked(
    (caller, commands, held): (&Caller, &CommandsState, &Lease),
    (action, input): (&IssueAction, &GateInput<'_>),
) -> Result<GateNote, Refusal> {
    let terms = terms_of(caller, commands, action, input.agent)?;
    checked((caller, commands, held), (action, input), &terms).await?;
    Ok(class_note(terms.class))
}


/// The gate of one issue: a non-gated action passes with no note; a gated one reads its class once in the agent map and always consumes one confirmed request.
pub async fn gate(
    (caller, commands, held): (&Caller, &CommandsState, &Lease),
    (action, input): (&IssueAction, &GateInput<'_>),
) -> Result<GateNote, Refusal> {
    match requires_approval(action) {
        true => {
            let terms = terms_of(caller, commands, action, input.agent)?;
            let extra = approved((caller, commands, held), (action, input), &terms).await?;
            Ok(class_note(terms.class).into_iter().chain(extra).collect())
        }
        false => Ok(Vec::new()),
    }
}
