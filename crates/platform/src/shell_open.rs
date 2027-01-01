//! The shell open route of the `remote_shell` module: `POST /remote-shell/sessions` signs `OpenShell` with the `[open_shell]` pair only.
#![cfg(unix)]


use crate::command_approval::{policy_loader, policy_state};
use crate::commands::{
    action_parameters, audit_record, counter_for, issued_parameters, publisher_of, Caller, CommandsRuntime, RolePair, ACTION_ISSUE,
};
use crate::error::PlatformError;
use crate::merge::{
    SETTING_SHELL_AGENTS_FILE, SETTING_SHELL_KEY_ID, SETTING_SHELL_POLICY_FILE, SETTING_SHELL_RECORDINGS_DIR, SETTING_SHELL_SEED_FILE,
};
use crate::model::Module;
use crate::remote_desktop::{audit_failure, AUDIT_CLOSED, NO_SUBJECT};
use crate::shell_claim::{open_claim_setup, shell_claim_files_of, ShellClaimFiles, ShellClaimSetup};
use crate::terminal_bridge::{bridge_request_of, confirm_subscription, open_bridge, settle_bridge, OrderFate};
use crate::terminal_caps::{drain_table, new_table, stop_table, CapLimits, CapTable, SourceTable};
use crate::terminal_route::{terminal_access, terminal_backend, terminal_document, terminal_router};
use crate::traces::context_of;
use crate::types::{ConfirmFn, MountedFn};
use agent_command::model::Action;
use agent_command::types::BoxError;
use alerts::backend::lease;
use alerts::settings::module_audit;
use arc_swap::ArcSwap;
use axum::Router;
use command_issue::error::IssueError;
use command_issue::issue::{IssueAction, IssueRequest, Issued};
use command_issue::key::Pair;
use command_issue::order::{issue_order, OrderIssuer, PublishRefusal, MAX_ORDER_BYTES};
use core_api::types::{AccessTable, SharedListener, SharedState};
use core_audit::model::Outcome;
use core_config::reload::{current_config, open_engine, ReloadEngine};
use core_config::types::SettingsMap;
use core_pg::settings::PgSettings;
use remote_shell::agent_map::{open_agent_engine, AgentMap};
use remote_shell::attach_ticket::production_table;
use remote_shell::attach_ticket_model::TicketTable;
use remote_shell::backend::pg_store_fn;
use remote_shell::error::IssueFailure;
use remote_shell::open_api::{append_open, open_access, open_document, open_router};
use remote_shell::open_api_model::{Issuer, OpenBackend};
use remote_shell::policy::ValidatedPolicy;
use remote_shell::recorder_model::{RecorderSlots, MAX_RECORDER_THREADS};
use remote_shell::recording_files::{open_recording_dir, recordings_mounted};
use remote_shell::recording_files_model::RecordingDir;
use remote_shell::sign_model::{OrderRequest, Ordered};
use std::error::Error;
use std::io;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use tokio::sync::Semaphore;
use utoipa::openapi::OpenApi as OpenApiDocument;


/// The operator files of the route and the recordings directory; the shell pair itself is read by the commands runtime.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShellOpenFiles {
    pub agents: PathBuf,
    pub policy: PathBuf,
    pub claims: ShellClaimFiles,
    pub recordings: PathBuf,
}


/// The live engines of the route and the commands runtime that publishes; `shell` is the engine of the shell slot only. `recordings`, `slots` and `sources` are made once for the process.
#[derive(Clone)]
pub struct ShellOpenRuntime {
    pub agents: Arc<ReloadEngine<AgentMap>>,
    pub policy: Arc<ReloadEngine<ValidatedPolicy>>,
    pub shell: Arc<ReloadEngine<Pair>>,
    pub claims: ShellClaimSetup,
    pub commands: CommandsRuntime,
    pub listener: SharedListener,
    pub tickets: Arc<TicketTable>,
    pub terminal: Arc<CapTable>,
    pub confirm: ConfirmFn,
    pub recordings: Arc<RecordingDir>,
    pub mounted: MountedFn,
    pub slots: RecorderSlots,
    pub sources: Arc<SourceTable>,
}


/// What the issue closure holds: the runtime and the module's own pool.
#[derive(Clone)]
pub struct ShellPath {
    pub runtime: ShellOpenRuntime,
    pub engine: Arc<ReloadEngine<PgSettings>>,
    pub permits: Arc<Semaphore>,
}


/// The route exists only with `commands` and the whole shell pair; one key of the pair alone, or the pair without `commands`, refuses the start.
pub fn shell_open_files_of(settings: &SettingsMap, modules: &[Module]) -> Result<Option<ShellOpenFiles>, PlatformError> {
    let (seed, key_id) = (settings.get(SETTING_SHELL_SEED_FILE), settings.get(SETTING_SHELL_KEY_ID));
    let value_of = |key: &'static str| settings.get(key).ok_or(PlatformError::MissingShellSetting(key));
    match (seed, key_id) {
        (None, None) => Ok(None),
        (Some(_), None) => Err(PlatformError::ShellPairIncomplete(SETTING_SHELL_KEY_ID)),
        (None, Some(_)) => Err(PlatformError::ShellPairIncomplete(SETTING_SHELL_SEED_FILE)),
        (Some(_), Some(_)) if !modules.contains(&Module::Commands) => Err(PlatformError::ShellNeedsCommands),
        (Some(_), Some(_)) if !modules.contains(&Module::RemoteShell) => Ok(None),
        (Some(_), Some(_)) => Ok(Some(ShellOpenFiles {
            agents: PathBuf::from(value_of(SETTING_SHELL_AGENTS_FILE)?),
            policy: PathBuf::from(value_of(SETTING_SHELL_POLICY_FILE)?),
            claims: shell_claim_files_of(settings)?,
            recordings: PathBuf::from(value_of(SETTING_SHELL_RECORDINGS_DIR)?),
        })),
    }
}


/// Opens the two live engines and the recordings directory (a bad one refuses the start) and takes the shell slot of the commands runtime.
pub fn open_shell_open(
    files: &ShellOpenFiles,
    commands: &CommandsRuntime,
    tenant: &str,
    module: &str,
    listener: &SharedListener,
) -> Result<ShellOpenRuntime, Box<dyn Error>> {
    let RolePair { engine: shell, .. } = commands
        .shell
        .clone()
        .ok_or(PlatformError::MissingShellSetting(SETTING_SHELL_SEED_FILE))?;
    let agents = open_agent_engine(
        files.agents.clone(),
        module_audit(listener.clone()),
        context_of(tenant, module, &files.agents),
    )?;
    let policy = open_engine(
        policy_loader(files.policy.clone()),
        policy_state,
        Vec::new(),
        module_audit(listener.clone()),
        context_of(tenant, module, &files.policy),
    )?;
    let recordings = open_recording_dir(&files.recordings).map_err(|source| PlatformError::ShellRecordings {
        key: SETTING_SHELL_RECORDINGS_DIR,
        source,
    })?;
    let claims = open_claim_setup(&files.claims, tenant, module, listener)?;
    Ok(ShellOpenRuntime {
        agents: Arc::new(agents),
        policy: Arc::new(policy),
        shell,
        claims,
        commands: commands.clone(),
        listener: listener.clone(),
        tickets: Arc::new(production_table()),
        terminal: new_table(CapLimits::default()),
        confirm: confirm_subscription,
        recordings: Arc::new(recordings),
        mounted: recordings_mounted,
        slots: RecorderSlots {
            held: Arc::new(Mutex::new(0)),
            cap: MAX_RECORDER_THREADS,
        },
        sources: Arc::new(SourceTable::default()),
    })
}


/// The requester and the session of the action, for the audit record.
pub fn subject_of(action: &IssueAction) -> (String, String) {
    match action {
        IssueAction::OpenShell { requester, session_id, .. } => (requester.clone(), session_id.clone()),
        _other => (NO_SUBJECT.to_owned(), NO_SUBJECT.to_owned()),
    }
}


/// The audit identity of the order: the process audit log through the listener, the requester as actor, the session as request id; none until the log is open.
pub fn caller_of(runtime: &ShellOpenRuntime, action: &IssueAction) -> Option<Caller> {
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


/// Only `OpenShell` is signed here; any other action is refused before a lease is taken.
pub fn shell_action_of(action: &Action) -> Option<IssueAction> {
    match action {
        Action::OpenShell {
            session_id,
            asset,
            ticket,
            requester,
            approvers,
            max_seconds,
            idle_seconds,
        } => Some(IssueAction::OpenShell {
            session_id: session_id.clone(),
            asset: asset.clone(),
            ticket: ticket.clone(),
            requester: requester.clone(),
            approvers: approvers.clone(),
            max_seconds: *max_seconds,
            idle_seconds: *idle_seconds,
        }),
        _other => None,
    }
}


/// `Unconfirmed` and `TimedOut` may still run, so they are `Unconfirmed`, never `Failed`.
pub fn failure_of(error: &IssueError) -> IssueFailure {
    match error {
        IssueError::NoKey | IssueError::KeyUnusable(_) => IssueFailure::NoKey,
        IssueError::SequenceGap => IssueFailure::SequenceGap,
        IssueError::Publish {
            refusal: PublishRefusal::Unconfirmed | PublishRefusal::TimedOut,
            ..
        } => IssueFailure::Unconfirmed,
        _other => IssueFailure::Failed,
    }
}


/// Only an unconfirmed order may run with nobody to close its row: the open route closes the row of a refused one.
pub fn fate_of(issued: &Result<Issued, IssueError>) -> OrderFate {
    match issued.as_ref().map_err(failure_of) {
        Ok(_issued) => OrderFate::Published,
        Err(IssueFailure::Unconfirmed) => OrderFate::Unconfirmed,
        Err(_refused) => OrderFate::Refused,
    }
}


/// Signs and publishes one shell order with the given pair snapshot on its own lease; the hook writes the `command.issue` record before the publish.
pub async fn issue_with_pair(path: Arc<ShellPath>, pair: Arc<Pair>, order: OrderRequest, action: IssueAction) -> Result<Issued, IssueError> {
    let held = lease(&path.engine, &path.permits)
        .await
        .map_err(|error| IssueError::Hook(Box::new(error)))?;
    let wanted = bridge_request_of(&order, &action);
    let bridge = match &wanted {
        Some(request) => Some(open_bridge(&path, request).await.map_err(|error| {
            let reason = error.to_string();
            tracing::warn!(terminal_bridge_refused = reason);
            IssueError::Hook(Box::new(error))
        })?),
        None => None,
    };
    let commands = &path.runtime.commands;
    let keys = current_config(&commands.keys);
    let routine = ArcSwap::new(current_config(&commands.pair));
    let shell = ArcSwap::new(pair);
    let writer = caller_of(&path.runtime, &action);
    let slot: Arc<Mutex<Option<(Caller, Issued)>>> = Arc::new(Mutex::new(None));
    let recorder = Arc::clone(&slot);
    let hook = move |issued: &Issued| -> Result<(), BoxError> {
        let caller = writer.clone().ok_or_else(|| io::Error::other(AUDIT_CLOSED))?;
        let parameters = issued_parameters(issued).into_iter().chain(action_parameters(&issued.action)).collect();
        audit_record(&caller, ACTION_ISSUE, Outcome::Success, &issued.agent_id, parameters)?;
        *recorder.lock().unwrap_or_else(PoisonError::into_inner) = Some((caller, issued.clone()));
        Ok(())
    };
    let counter = counter_for(&commands.counters, &order.tenant);
    let issued_at = order.issued_at;
    let clock = move || issued_at;
    let publish = publisher_of(commands);
    let issuer = OrderIssuer {
        client: &held.client,
        keys: &keys,
        pairs: &routine,
        release: None,
        policy: None,
        desktop: None,
        shell: Some(&shell),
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
        tenant: &order.tenant,
        agent_id: &order.agent_id,
        action,
    };
    let issued = issue_order(&issuer, &request).await;
    let fate = fate_of(&issued);
    bridge.into_iter().for_each(|guard| settle_bridge(guard, fate));
    if let Err(error) = &issued {
        audit_failure(error, slot.lock().unwrap_or_else(PoisonError::into_inner).take());
    }
    issued
}


/// The closure the route calls: the failure is mapped to the route's fixed words and logged by that word.
pub async fn issue_shell(path: Arc<ShellPath>, pair: Arc<Pair>, order: OrderRequest) -> Result<Ordered, IssueFailure> {
    let action = shell_action_of(&order.action).ok_or(IssueFailure::Failed)?;
    issue_with_pair(path, pair, order, action)
        .await
        .map(|issued| Ordered { sequence: issued.sequence })
        .map_err(|error| {
            let failure = failure_of(&error);
            let reason = failure.to_string();
            tracing::warn!(shell_order_refused = reason);
            failure
        })
}


/// One snapshot of the shell pair per open: the key id the claim records and the signer come from the same pair.
pub fn shell_issuer(path: &Arc<ShellPath>) -> Issuer {
    let pair = current_config(&path.runtime.shell);
    let key_id: Arc<str> = Arc::from(pair.key_id.as_str());
    let held = Arc::clone(path);
    Issuer {
        key_id,
        issue: Arc::new(move |order| Box::pin(issue_shell(Arc::clone(&held), Arc::clone(&pair), order))),
    }
}


/// What the open route calls. The class of an asset comes from the same agent map snapshot as its agent (an absent class is critical).
pub fn shell_open_backend(runtime: &ShellOpenRuntime, engine: &Arc<ReloadEngine<PgSettings>>, permits: &Arc<Semaphore>) -> OpenBackend {
    let (agents, policy) = (Arc::clone(&runtime.agents), Arc::clone(&runtime.policy));
    let tickets = Arc::clone(&runtime.tickets);
    let path = Arc::new(ShellPath {
        runtime: runtime.clone(),
        engine: Arc::clone(engine),
        permits: Arc::clone(permits),
    });
    OpenBackend {
        store: pg_store_fn(engine, permits),
        policy: Arc::new(move || ValidatedPolicy::clone(&current_config(&policy))),
        agents: Arc::new(move |tenant| Some(current_config(&agents)).filter(|map| map.tenant == tenant)),
        issuer: Arc::new(move || shell_issuer(&path)),
        append: append_open,
        tickets,
    }
}


/// Ends every live terminal and refuses the next ones; `cause` is logged with their count by the first call only.
pub fn stop_terminals(runtime: Option<&ShellOpenRuntime>, cause: &'static str) {
    if let Some(live) = runtime.and_then(|held| stop_table(&held.terminal)) {
        tracing::info!(live, terminals_stopped = cause);
    }
}


/// Waits for the rows, the recordings and the audit records of the terminals; the ones left at the limit are one error.
pub async fn drain_terminals(runtime: Option<&ShellOpenRuntime>) {
    if let Some(held) = runtime {
        let left = drain_table(&held.terminal).await;
        if left > 0 {
            tracing::error!(left, "terminal_drain");
        } else {
            tracing::info!(left, "terminal_drain");
        }
    }
}


/// The open route and the terminal route that joins what it opened.
pub fn shell_open_mounted(runtime: &ShellOpenRuntime, engine: &Arc<ReloadEngine<PgSettings>>, permits: &Arc<Semaphore>) -> Router<SharedState> {
    let path = ShellPath {
        runtime: runtime.clone(),
        engine: Arc::clone(engine),
        permits: Arc::clone(permits),
    };
    open_router(shell_open_backend(runtime, engine, permits)).merge(terminal_router(terminal_backend(&path)))
}


pub fn shell_open_access() -> AccessTable {
    open_access().into_iter().chain(terminal_access()).collect()
}


pub fn shell_open_document() -> OpenApiDocument {
    open_document().merge_from(terminal_document())
}
