//! The `remote_desktop` module: `POST` and `GET /remote-desktop/sessions` of `remote-desktop` on the module's own pool, with its orders signed and published by the commands runtime.
#![cfg(unix)]


use crate::command_approval::{policy_loader, policy_state};
use crate::commands::{
    accepted_pair, audit_after_hook, audit_record, counter_for, issued_parameters, now_seconds, publisher_of, Caller, CommandsRuntime, ACTION_ISSUE,
};
use crate::desktop_claim::{claim_files_of, open_claim_setup, ClaimFiles, ClaimSetup};
use crate::error::PlatformError;
use crate::model::Module;
use crate::traces::context_of;
use alerts::backend::lease;
use alerts::settings::module_audit;
use arc_swap::ArcSwap;
use axum::Router;
use command_issue::error::IssueError;
use command_issue::issue::{IssueAction, IssueRequest, Issued};
use command_issue::key::{load_pair, Pair, Role};
use command_issue::order::{issue_order, OrderIssuer, MAX_ORDER_BYTES};
use core_api::types::{AccessTable, SharedListener, SharedState};
use core_audit::model::Outcome;
use core_config::reload::{current_config, open_engine, ReloadEngine};
use core_config::types::SettingsMap;
use core_pg::settings::PgSettings;
use remote_desktop::api::{append_open, rd_access, rd_document, rd_router};
use remote_desktop::api_credentials::{rd_credentials_access, rd_credentials_document, rd_credentials_router};
use remote_desktop::api_model::{CredentialsBackend, DesktopBackend};
use remote_desktop::peer_map::{open_peer_engine, resolve_peer, PeerMap};
use remote_desktop::types::SharedStore;
use remote_shell::agent_map::{open_agent_engine, resolve_agent, AgentMap};
use remote_shell::backend::pg_execute;
use remote_shell::error::StoreError;
use remote_shell::policy::ValidatedPolicy;
use remote_shell::store_model::Statement;
use std::error::Error;
use std::io;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use tokio::sync::Semaphore;
use utoipa::openapi::OpenApi as OpenApiDocument;


pub const SETTING_PEER_MAP_FILE: &str = "remote_desktop.peer_map_file";


pub const SETTING_POLICY_FILE: &str = "remote_desktop.policy_file";


pub const SETTING_AGENTS_FILE: &str = "remote_desktop.agents_file";


pub const SETTING_DESKTOP_SEED_FILE: &str = "commands.desktop_seed_file";


pub const SETTING_DESKTOP_KEY_ID: &str = "commands.desktop_key_id";


pub const AUDIT_CLOSED: &str = "the audit log is not open";


pub const NO_SUBJECT: &str = "-";


/// The five start-only settings of the module: three operator files, and the desktop seed file with its key id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesktopFiles {
    pub peers: PathBuf,
    pub policy: PathBuf,
    pub agents: PathBuf,
    pub seed: PathBuf,
    pub key_id: String,
    pub claims: ClaimFiles,
}


/// Everything a request reads: the three live engines, the desktop pair loaded once at start, and the commands runtime that publishes.
#[derive(Clone)]
pub struct DesktopRuntime {
    pub peers: Arc<ReloadEngine<PeerMap>>,
    pub policy: Arc<ReloadEngine<ValidatedPolicy>>,
    pub agents: Arc<ReloadEngine<AgentMap>>,
    pub pair: Arc<ArcSwap<Pair>>,
    pub commands: CommandsRuntime,
    pub listener: SharedListener,
    pub claims: ClaimSetup,
}


/// What the order closure holds: the issue path of one mounted module.
#[derive(Clone)]
pub struct OrderPath {
    pub runtime: DesktopRuntime,
    pub engine: Arc<ReloadEngine<PgSettings>>,
    pub permits: Arc<Semaphore>,
}


/// The module needs `remote_shell` (the access routes that create and approve its requests) and `commands` (the signer and the publisher), then each of its five settings, named when missing.
pub fn remote_desktop_files_of(settings: &SettingsMap, modules: &[Module]) -> Result<Option<DesktopFiles>, PlatformError> {
    if modules.contains(&Module::RemoteDesktop) {
        modules
            .contains(&Module::RemoteShell)
            .then_some(())
            .ok_or(PlatformError::RemoteDesktopNeedsShell)?;
        modules
            .contains(&Module::Commands)
            .then_some(())
            .ok_or(PlatformError::RemoteDesktopNeedsCommands)?;
        let value_of = |key: &'static str| settings.get(key).ok_or(PlatformError::MissingRemoteDesktopSetting(key));
        Ok(Some(DesktopFiles {
            peers: PathBuf::from(value_of(SETTING_PEER_MAP_FILE)?),
            policy: PathBuf::from(value_of(SETTING_POLICY_FILE)?),
            agents: PathBuf::from(value_of(SETTING_AGENTS_FILE)?),
            seed: PathBuf::from(value_of(SETTING_DESKTOP_SEED_FILE)?),
            key_id: value_of(SETTING_DESKTOP_KEY_ID)?.clone(),
            claims: claim_files_of(settings)?,
        }))
    } else {
        Ok(None)
    }
}


/// Opens the three engines (a bad first file refuses the start) and loads the desktop pair ONCE, out of its dates or not: no reload re-reads the seed path.
pub fn open_remote_desktop(
    files: &DesktopFiles,
    commands: &CommandsRuntime,
    tenant: &str,
    module: &str,
    listener: &SharedListener,
) -> Result<DesktopRuntime, Box<dyn Error>> {
    let peers = open_peer_engine(
        files.peers.clone(),
        module_audit(listener.clone()),
        context_of(tenant, module, &files.peers),
    )?;
    let policy = open_engine(
        policy_loader(files.policy.clone()),
        policy_state,
        Vec::new(),
        module_audit(listener.clone()),
        context_of(tenant, module, &files.policy),
    )?;
    let agents = open_agent_engine(
        files.agents.clone(),
        module_audit(listener.clone()),
        context_of(tenant, module, &files.agents),
    )?;
    let loaded = load_pair(&files.seed, &files.key_id, &current_config(&commands.keys), now_seconds(), Role::Desktop)?;
    let pair = accepted_pair(loaded, Role::Desktop);
    Ok(DesktopRuntime {
        peers: Arc::new(peers),
        policy: Arc::new(policy),
        agents: Arc::new(agents),
        pair: Arc::new(ArcSwap::from_pointee(pair)),
        commands: commands.clone(),
        listener: listener.clone(),
        claims: open_claim_setup(&files.claims, tenant, module, listener)?,
    })
}


/// One lease per statement, dropped when the statement ends: no request holds one permit while it waits for another.
pub fn store_fn(engine: &Arc<ReloadEngine<PgSettings>>, permits: &Arc<Semaphore>) -> SharedStore {
    let (shared_engine, shared_permits) = (Arc::clone(engine), Arc::clone(permits));
    Arc::new(move |scope, statement: Statement| {
        let (statement_engine, statement_permits) = (Arc::clone(&shared_engine), Arc::clone(&shared_permits));
        Box::pin(async move {
            let held = lease(&statement_engine, &statement_permits).await.map_err(StoreError::from)?;
            pg_execute(&held.client, held.deadline, scope, statement).await
        })
    })
}


/// The requester and the session of the action, for the audit record; any other action is named by a placeholder.
pub fn subject_of(action: &IssueAction) -> (String, String) {
    match action {
        IssueAction::OpenDesktop { requester, session_id, .. } => (requester.clone(), session_id.clone()),
        _other => (NO_SUBJECT.to_owned(), NO_SUBJECT.to_owned()),
    }
}


/// The audit identity of the order: the process audit log through the listener, the requester as actor, the session as request id; none until the log is open.
pub fn caller_of(runtime: &DesktopRuntime, action: &IssueAction) -> Option<Caller> {
    let (user, request_id) = subject_of(action);
    runtime.listener.state.get().map(|app: &SharedState| Caller {
        app: Arc::clone(app),
        identity: app.identity.load_full(),
        request_id,
        user,
        append: runtime.commands.append,
        note: Vec::new(),
    })
}


/// A failure after the hook is audited as CP3 does: `command.publish_failed`, `command.publish_unconfirmed` or `not_committed`.
pub fn audit_failure(error: &IssueError, hooked: Option<(Caller, Issued)>) {
    if let Some((caller, issued)) = hooked {
        audit_after_hook(&caller, &issued, error);
    }
}


/// Signs and publishes one desktop order on its own lease, dropped when the future ends; the hook writes the `command.issue` record before the publish.
pub async fn issue_desktop(path: Arc<OrderPath>, tenant: String, agent: String, action: IssueAction, now: u64) -> Result<Issued, IssueError> {
    let held = lease(&path.engine, &path.permits)
        .await
        .map_err(|error| IssueError::Hook(Box::new(error)))?;
    let commands = &path.runtime.commands;
    let keys = current_config(&commands.keys);
    let routine = ArcSwap::new(current_config(&commands.pair));
    let writer = caller_of(&path.runtime, &action);
    let slot: Arc<Mutex<Option<(Caller, Issued)>>> = Arc::new(Mutex::new(None));
    let recorder = Arc::clone(&slot);
    let hook = move |issued: &Issued| -> Result<(), agent_command::types::BoxError> {
        let caller = writer.clone().ok_or_else(|| io::Error::other(AUDIT_CLOSED))?;
        audit_record(&caller, ACTION_ISSUE, Outcome::Success, &issued.agent_id, issued_parameters(issued))?;
        *recorder.lock().unwrap_or_else(PoisonError::into_inner) = Some((caller, issued.clone()));
        Ok(())
    };
    let counter = counter_for(&commands.counters, &tenant);
    let clock = move || now;
    let publish = publisher_of(commands);
    let issuer = OrderIssuer {
        client: &held.client,
        keys: &keys,
        pairs: &routine,
        release: None,
        policy: None,
        desktop: Some(&path.runtime.pair),
        shell: None,
        deploy: None,
        av_scan: None,
        limits: commands.limits,
        max_order_bytes: MAX_ORDER_BYTES,
        deadline: held.deadline,
        clock: &clock,
        before_publish: &hook,
        publish: &publish,
        agent_limit_refusals: &counter,
    };
    let request = IssueRequest {
        tenant: &tenant,
        agent_id: &agent,
        action,
    };
    let issued = issue_order(&issuer, &request).await;
    if let Err(error) = &issued {
        audit_failure(error, slot.lock().unwrap_or_else(PoisonError::into_inner).take());
    }
    issued
}


/// What the opening route calls. Criticality is `None` (critical: every open needs the higher approval) because the CMDB read is async and `CriticalityFn` is not; never a `block_on`.
pub fn desktop_backend(runtime: &DesktopRuntime, engine: &Arc<ReloadEngine<PgSettings>>, permits: &Arc<Semaphore>) -> DesktopBackend {
    let (peers, agents, policy) = (Arc::clone(&runtime.peers), Arc::clone(&runtime.agents), Arc::clone(&runtime.policy));
    let path = Arc::new(OrderPath {
        runtime: runtime.clone(),
        engine: Arc::clone(engine),
        permits: Arc::clone(permits),
    });
    DesktopBackend {
        store: store_fn(engine, permits),
        policy: Arc::new(move || ValidatedPolicy::clone(&current_config(&policy))),
        peer_agent: Arc::new(move |tenant, asset| resolve_peer(&current_config(&peers), tenant, asset).map(|entry| entry.agent_id)),
        shell_agent: Arc::new(move |tenant, asset| resolve_agent(&current_config(&agents), tenant, asset).map(|identity| identity.agent_id)),
        criticality: Arc::new(|_tenant, _asset| None),
        order: Arc::new(move |tenant, agent, action, now| Box::pin(issue_desktop(Arc::clone(&path), tenant, agent, action, now))),
        append: append_open,
    }
}


/// What the credentials route calls: the module's store lease, the one credential store and read counts of the responder, the live peer map.
pub fn credentials_backend(runtime: &DesktopRuntime, engine: &Arc<ReloadEngine<PgSettings>>, permits: &Arc<Semaphore>) -> CredentialsBackend {
    let peers = Arc::clone(&runtime.peers);
    CredentialsBackend {
        store: store_fn(engine, permits),
        credentials: Arc::clone(&runtime.claims.credentials),
        reads: Arc::clone(&runtime.claims.reads),
        peer_of: Arc::new(move |tenant, asset| resolve_peer(&current_config(&peers), tenant, asset).map(|entry| entry.peer)),
        append: append_open,
    }
}


pub fn remote_desktop_mounted(runtime: &DesktopRuntime, engine: &Arc<ReloadEngine<PgSettings>>, permits: &Arc<Semaphore>) -> Router<SharedState> {
    rd_router(desktop_backend(runtime, engine, permits)).merge(rd_credentials_router(credentials_backend(runtime, engine, permits)))
}


pub fn remote_desktop_access() -> AccessTable {
    rd_access().into_iter().chain(rd_credentials_access()).collect()
}


pub fn remote_desktop_document() -> OpenApiDocument {
    let mut document = rd_document();
    document.merge(rd_credentials_document());
    document
}
