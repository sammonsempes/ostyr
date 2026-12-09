//! The `commands` module: `POST /commands/<action>` signs one routine command (ping, collect_status) for one agent on the `command-issue` library.
#![cfg(unix)]


use crate::error::PlatformError;
use crate::model::Module;
use crate::traces::context_of;
use crate::types::{AppendFn, TenantCounters};
use agent_command::keys::{keys_loader, open_keys_engine};
use agent_command::model::TrustedKeys;
use agent_command::types::BoxError;
use alerts::backend::lease;
use alerts::error::StoreError;
use alerts::settings::module_audit;
use arc_swap::ArcSwap;
use axum::body::Bytes;
use axum::extract::rejection::BytesRejection;
use axum::extract::{DefaultBodyLimit, Extension, RawQuery, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use command_issue::error::IssueError;
use command_issue::issue::{check_agent_id, issue_command, IssueAction, IssueRequest, Issued, Issuer};
use command_issue::key::{load_pair, pair_state, Pair};
use command_issue::limits::Limits;
use command_issue::queue::{open_command_dirs, sync_directory, unlink_name, CommandDirs};
pub use command_issue::sequence::{MIGRATIONS, MIGRATION_NAMESPACE};
use core_api::failure::error_response;
use core_api::model::{ApiError, ApiIdentity, Authenticated, ErrorBody, ErrorDetail, RequestId, Requirement, Rule};
use core_api::routes::route_key;
use core_api::types::{AccessTable, SharedListener, SharedState};
use core_audit::log::append_declared;
use core_audit::model::{Actor, ActorKind, NewEntry, Outcome};
use core_auth::rbac::{PERMISSION_COMMAND_COLLECT_STATUS, PERMISSION_COMMAND_PING};
use core_config::error::ConfigError;
use core_config::load::load_module;
use core_config::reload::{current_config, open_engine, ReloadEngine};
use core_config::types::{ConfigState, LoaderFn, SettingsMap, SharedAuditFn};
use core_pg::settings::PgSettings;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::error::Error;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::Semaphore;
use tokio::task::JoinError;
use utoipa::openapi::OpenApi as OpenApiDocument;
use utoipa::{OpenApi, ToSchema};


pub const SETTING_COMMANDS_DIR: &str = "commands.dir";


pub const SETTING_KEYS_FILE: &str = "commands.keys_file";


pub const SETTING_SEED_FILE: &str = "commands.routine_seed_file";


pub const SETTING_KEY_ID: &str = "commands.key_id";


pub const PING_PATH: &str = "/commands/ping";


pub const COLLECT_STATUS_PATH: &str = "/commands/collect_status";


pub const BODY_LIMIT: usize = 1_024;


pub const MAX_TENANT_COUNTERS: usize = 1_024;


pub const ACTION_ISSUE: &str = "command.issue";


pub const RELOAD_ID_PREFIX: &str = "reload-";


pub const INVALID_TARGET: &str = "<invalid>";


pub const AUDIT_DECLARED_KEYS: [&str; 6] = ["agent", "action", "sequence", "command_id", "expires_at", "reason"];


pub const REASON_PUBLISH_FAILED: &str = "publish_failed";


/// Start-only: the commands directory and the keys file; the seed path is read from the module file at every reload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandsFiles {
    pub dir: PathBuf,
    pub keys: PathBuf,
    pub seed: PathBuf,
}


/// Everything a request reads: the keys file and the routine pair are live snapshots, `limits` and `clock` are injected by tests.
#[derive(Clone)]
pub struct CommandsRuntime {
    pub dirs: Arc<CommandDirs>,
    pub keys: Arc<ReloadEngine<TrustedKeys>>,
    pub pair: Arc<ReloadEngine<Pair>>,
    pub counters: Arc<TenantCounters>,
    pub limits: Limits,
    pub clock: fn() -> u64,
    pub append: AppendFn,
}


#[derive(Clone)]
pub struct CommandsState {
    pub runtime: CommandsRuntime,
    pub engine: Arc<ReloadEngine<PgSettings>>,
    pub permits: Arc<Semaphore>,
}


/// What a handler task knows about the caller, owned so the issue runs detached from the connection.
#[derive(Clone)]
pub struct Caller {
    pub app: SharedState,
    pub identity: Arc<ApiIdentity>,
    pub request_id: String,
    pub user: String,
    pub append: AppendFn,
}


#[derive(Debug, Clone, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct IssueBody {
    pub agent_id: String,
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct IssuedView {
    pub command_id: String,
    pub sequence: u64,
    pub issued_at: u64,
    pub expires_at: u64,
}


/// A fixed refusal: the status and the stable code, which is also the audited reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refusal {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: &'static str,
}


pub const BAD_REQUEST: Refusal = Refusal {
    status: StatusCode::BAD_REQUEST,
    code: "bad_request",
    message: "the request is malformed",
};


pub const TOO_LARGE: Refusal = Refusal {
    status: StatusCode::PAYLOAD_TOO_LARGE,
    code: "payload_too_large",
    message: "the request body is too large",
};


pub const INVALID_AGENT: Refusal = Refusal {
    status: StatusCode::BAD_REQUEST,
    code: "invalid_agent",
    message: "the agent id is refused",
};


pub const POOL_FULL: Refusal = Refusal {
    status: StatusCode::TOO_MANY_REQUESTS,
    code: "too_many_requests",
    message: "too many requests, retry later",
};


pub const QUEUE_FULL: Refusal = Refusal {
    status: StatusCode::TOO_MANY_REQUESTS,
    code: "agent_queue_full",
    message: "the agent queue is full",
};


pub const SEQUENCE_GAP: Refusal = Refusal {
    status: StatusCode::CONFLICT,
    code: "sequence_gap",
    message: "too many routine commands are unconfirmed for this agent",
};


pub const QUEUE_INVALID: Refusal = Refusal {
    status: StatusCode::CONFLICT,
    code: "agent_queue_invalid",
    message: "the agent queue holds an entry that is not an envelope",
};


pub const AGENT_LIMIT: Refusal = Refusal {
    status: StatusCode::CONFLICT,
    code: "agent_limit",
    message: "the tenant already has the maximum number of agents",
};


pub const KEY_UNUSABLE: Refusal = Refusal {
    status: StatusCode::SERVICE_UNAVAILABLE,
    code: "signing_key_unusable",
    message: "the signing key is unusable",
};


pub const UNAVAILABLE: Refusal = Refusal {
    status: StatusCode::SERVICE_UNAVAILABLE,
    code: "command_unavailable",
    message: "the command cannot be issued now",
};


#[derive(OpenApi)]
#[openapi(paths(ping_endpoint, collect_status_endpoint), components(schemas(IssuedView, IssueBody)))]
pub struct CommandsDoc;


pub fn now_seconds() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |elapsed| elapsed.as_secs())
}


/// The settings read at start when `commands` is selected; each missing one is named.
pub fn commands_files_of(settings: &SettingsMap, modules: &[Module]) -> Result<Option<CommandsFiles>, PlatformError> {
    if modules.contains(&Module::Commands) {
        let file_of = |key: &'static str| settings.get(key).map(PathBuf::from).ok_or(PlatformError::MissingCommandsSetting(key));
        Ok(Some(CommandsFiles {
            dir: file_of(SETTING_COMMANDS_DIR)?,
            keys: file_of(SETTING_KEYS_FILE)?,
            seed: file_of(SETTING_SEED_FILE)?,
        }))
    } else {
        Ok(None)
    }
}


/// The seed file and key id of one module file read.
pub fn pair_settings(settings: &SettingsMap) -> Result<(PathBuf, String), ConfigError> {
    let missing = |key: &str| ConfigError::WatchedFile {
        file: key.to_owned(),
        reason: "is required by the commands module".to_owned(),
    };
    let seed = settings.get(SETTING_SEED_FILE).ok_or_else(|| missing(SETTING_SEED_FILE))?;
    let key_id = settings.get(SETTING_KEY_ID).ok_or_else(|| missing(SETTING_KEY_ID))?;
    Ok((PathBuf::from(seed), key_id.clone()))
}


/// One read of the module file, the keys file and the seed: a refusal keeps the old pair and names only the setting.
pub fn pair_loader(module_file: PathBuf, keys_file: PathBuf, clock: fn() -> u64) -> Box<LoaderFn<Pair>> {
    let read_keys = keys_loader(keys_file);
    Box::new(move || {
        let loaded = load_module(&module_file)?;
        let (seed, key_id) = pair_settings(&loaded.settings)?;
        let keys = read_keys()?;
        load_pair(&seed, &key_id, &keys, clock()).map_err(|error| ConfigError::WatchedFile {
            file: SETTING_SEED_FILE.to_owned(),
            reason: error.to_string(),
        })
    })
}


/// The audited state of the pair: the key id and the public key, never the seed.
pub fn commands_state(pair: &Pair) -> ConfigState {
    pair_state(pair).into_iter().collect()
}


/// Gives each audited reload its own request id (`reload-1`, `reload-2`, ...): the engine context holds one fixed id.
pub fn numbered(audit: Box<SharedAuditFn>, reloads: Arc<AtomicU64>) -> Box<SharedAuditFn> {
    Box::new(move |mut entry| {
        entry.request_id = format!("{RELOAD_ID_PREFIX}{}", reloads.fetch_add(1, Ordering::Relaxed).saturating_add(1));
        audit(entry)
    })
}


/// Opens the directories, the keys engine and the pair engine; a refusal of any of them refuses the start.
pub fn open_commands(
    files: &CommandsFiles,
    module_file: &Path,
    tenant: &str,
    module: &str,
    listener: &SharedListener,
) -> Result<CommandsRuntime, Box<dyn Error>> {
    let reloads = Arc::new(AtomicU64::new(0));
    let dirs = open_command_dirs(&files.dir, rustix::process::getuid().as_raw())?;
    let keys = open_keys_engine(
        files.keys.clone(),
        numbered(module_audit(listener.clone()), Arc::clone(&reloads)),
        context_of(tenant, module, &files.keys),
    )?;
    let pair = open_engine(
        pair_loader(module_file.to_path_buf(), files.keys.clone(), now_seconds),
        commands_state,
        Vec::new(),
        numbered(module_audit(listener.clone()), reloads),
        context_of(tenant, module, module_file),
    )?;
    Ok(CommandsRuntime {
        dirs: Arc::new(dirs),
        keys: Arc::new(keys),
        pair: Arc::new(pair),
        counters: Arc::new(Mutex::new(BTreeMap::new())),
        limits: Limits::default(),
        clock: now_seconds,
        append: append_record,
    })
}


/// One counter per tenant; past `MAX_TENANT_COUNTERS` tenants a fresh counter is used, which only makes the warning louder.
pub fn counter_for(counters: &TenantCounters, tenant: &str) -> Arc<AtomicU64> {
    let mut held = counters.lock().unwrap_or_else(PoisonError::into_inner);
    match held.get(tenant) {
        Some(found) => Arc::clone(found),
        None if held.len() < MAX_TENANT_COUNTERS => {
            let fresh = Arc::new(AtomicU64::new(0));
            held.insert(tenant.to_owned(), Arc::clone(&fresh));
            fresh
        }
        None => Arc::new(AtomicU64::new(0)),
    }
}


pub fn action_text(action: IssueAction) -> &'static str {
    match action {
        IssueAction::Ping => "ping",
        IssueAction::CollectStatus => "collect_status",
    }
}


/// The body is counted before it is parsed; a parse error is mapped to a fixed refusal and only its category is logged.
pub fn parse_body(bytes: &[u8]) -> Result<IssueBody, Refusal> {
    if bytes.len() > BODY_LIMIT {
        Err(TOO_LARGE)
    } else {
        serde_json::from_slice::<IssueBody>(bytes).map_err(|error| {
            let category = format!("{:?}", error.classify());
            tracing::debug!(category, "command body refused");
            BAD_REQUEST
        })
    }
}


/// A query string is a 400; so is a body over the limit or unreadable, mapped to its fixed refusal.
pub fn input_of(query: Option<String>, body: Result<Bytes, BytesRejection>) -> Result<IssueBody, Refusal> {
    match (query, body) {
        (Some(_), _) => Err(BAD_REQUEST),
        (None, Err(_rejection)) => Err(TOO_LARGE),
        (None, Ok(bytes)) => parse_body(&bytes),
    }
}


pub fn refusal_of(error: &IssueError) -> Refusal {
    match error {
        IssueError::InvalidAgent => INVALID_AGENT,
        IssueError::KeyUnusable(_) => KEY_UNUSABLE,
        IssueError::QueueFull => QUEUE_FULL,
        IssueError::QueueInvalid => QUEUE_INVALID,
        IssueError::SequenceGap => SEQUENCE_GAP,
        IssueError::AgentLimit => AGENT_LIMIT,
        _ => UNAVAILABLE,
    }
}


pub fn pool_refusal(error: &StoreError) -> Refusal {
    match error {
        StoreError::Busy => POOL_FULL,
        _ => UNAVAILABLE,
    }
}


pub fn refusal_response(refusal: &Refusal) -> Response {
    let body = ErrorBody {
        error: ErrorDetail {
            code: refusal.code.to_owned(),
            message: refusal.message.to_owned(),
        },
    };
    (refusal.status, Json(body)).into_response()
}


pub fn target_of(agent: &str) -> String {
    if check_agent_id(agent).is_ok() {
        agent.to_owned()
    } else {
        INVALID_TARGET.to_owned()
    }
}


pub fn issued_parameters(issued: &Issued) -> Vec<(&'static str, String)> {
    vec![
        ("agent", issued.agent_id.clone()),
        ("action", action_text(issued.action).to_owned()),
        ("sequence", issued.sequence.to_string()),
        ("command_id", issued.command_id.clone()),
        ("expires_at", issued.expires_at.to_string()),
    ]
}


pub fn issue_entry(caller: &Caller, outcome: Outcome, target: &str, parameters: Vec<(&'static str, String)>) -> NewEntry {
    NewEntry {
        timestamp: (caller.app.clock)(),
        actor: Actor {
            kind: ActorKind::User,
            id: caller.user.clone(),
        },
        tenant: caller.identity.tenant.clone(),
        module: caller.identity.module.clone(),
        action: ACTION_ISSUE.to_owned(),
        target: target.to_owned(),
        outcome,
        request_id: caller.request_id.clone(),
        justification: None,
        parameters: parameters.into_iter().map(|(key, value)| (key.to_owned(), value)).collect(),
    }
}


/// The production append: the process audit log of core-api, with the declared keys.
pub fn append_record(app: &SharedState, entry: NewEntry) -> Result<(), BoxError> {
    append_declared(&app.audit, entry, &AUDIT_DECLARED_KEYS)
        .map(|_record| ())
        .map_err(BoxError::from)
}


/// Appends one `command.issue` record; the record only holds fixed words, the validated agent id and numbers.
pub fn audit_issue(caller: &Caller, outcome: Outcome, target: &str, parameters: Vec<(&'static str, String)>) -> Result<(), BoxError> {
    (caller.append)(&caller.app, issue_entry(caller, outcome, target, parameters))
}


/// A refusal is audited `denied` with its fixed reason; a failed append is logged and the refusal still answers.
pub fn denied_record(caller: &Caller, action: IssueAction, target: &str, refusal: Refusal) -> Refusal {
    let parameters = vec![("reason", refusal.code.to_owned()), ("action", action_text(action).to_owned())];
    if let Err(error) = audit_issue(caller, Outcome::Denied, target, parameters) {
        tracing::error!(%error, "command denial audit failed");
    }
    refusal
}


/// A refusal with a parsed body: the target is the agent id when it is valid.
pub fn audited_denial(caller: &Caller, action: IssueAction, body: &IssueBody, refusal: Refusal) -> Refusal {
    denied_record(caller, action, &target_of(&body.agent_id), refusal)
}


pub fn take_issued(slot: &Mutex<Option<Issued>>) -> Option<Issued> {
    slot.lock().unwrap_or_else(PoisonError::into_inner).take()
}


/// A failure after the hook recorded the issue is audited again as `failure`; any other is a `denied` refusal.
pub fn audited_failure(caller: &Caller, action: IssueAction, body: &IssueBody, error: &IssueError, published: Option<Issued>) -> Refusal {
    let refusal = refusal_of(error);
    tracing::warn!(%error, "command issue refused");
    match published {
        Some(issued) => {
            let parameters = issued_parameters(&issued)
                .into_iter()
                .chain([("reason", REASON_PUBLISH_FAILED.to_owned())])
                .collect();
            if let Err(failed) = audit_issue(caller, Outcome::Failure, &issued.agent_id, parameters) {
                tracing::error!(error = %failed, "command failure audit failed");
            }
            refusal
        }
        None => audited_denial(caller, action, body, refusal),
    }
}


/// Leases one connection, issues under it and drops it whatever the result: a failed transaction never reaches another request.
pub async fn run_issue(caller: &Caller, commands: &CommandsState, action: IssueAction, body: &IssueBody) -> Result<Issued, Refusal> {
    let held = lease(&commands.engine, &commands.permits)
        .await
        .map_err(|error| audited_denial(caller, action, body, pool_refusal(&error)))?;
    let runtime = &commands.runtime;
    let keys = current_config(&runtime.keys);
    let pairs = ArcSwap::new(current_config(&runtime.pair));
    let slot = Arc::new(Mutex::new(None));
    let recorder = Arc::clone(&slot);
    let hook_caller = caller.clone();
    let hook = move |issued: &Issued| -> Result<(), BoxError> {
        audit_issue(&hook_caller, Outcome::Success, &issued.agent_id, issued_parameters(issued))?;
        *recorder.lock().unwrap_or_else(PoisonError::into_inner) = Some(issued.clone());
        Ok(())
    };
    let counter = counter_for(&runtime.counters, &caller.identity.tenant);
    let clock = runtime.clock;
    let now = move || clock();
    let issuer = Issuer {
        client: &held.client,
        dirs: &runtime.dirs,
        keys: &keys,
        pairs: &pairs,
        limits: runtime.limits,
        deadline: held.deadline,
        clock: &now,
        before_publish: &hook,
        sync: sync_directory,
        unlink: unlink_name,
        agent_limit_refusals: &counter,
    };
    let request = IssueRequest {
        tenant: &caller.identity.tenant,
        agent_id: &body.agent_id,
        action,
    };
    issue_command(&issuer, &request)
        .await
        .map_err(|error| audited_failure(caller, action, body, &error, take_issued(&slot)))
}


pub fn view_of(issued: &Issued) -> IssuedView {
    IssuedView {
        command_id: issued.command_id.clone(),
        sequence: issued.sequence,
        issued_at: issued.issued_at,
        expires_at: issued.expires_at,
    }
}


pub async fn issue_task(caller: Caller, commands: CommandsState, action: IssueAction, input: Result<IssueBody, Refusal>) -> Response {
    let outcome = match input {
        Ok(body) => run_issue(&caller, &commands, action, &body).await,
        Err(refusal) => Err(denied_record(&caller, action, INVALID_TARGET, refusal)),
    };
    match outcome {
        Ok(issued) => (StatusCode::CREATED, Json(view_of(&issued))).into_response(),
        Err(refusal) => refusal_response(&refusal),
    }
}


/// A task that panicked or was cancelled is a fixed 500, logged without detail.
pub fn finished(joined: Result<Response, JoinError>) -> Response {
    joined.unwrap_or_else(|_error| {
        tracing::error!("command issue task failed");
        error_response(&ApiError::Internal)
    })
}


pub fn caller_of(app: SharedState, identity: Arc<ApiIdentity>, request_id: RequestId, session: Authenticated, commands: &CommandsState) -> Caller {
    Caller {
        app,
        identity,
        request_id: request_id.0,
        user: session.user,
        append: commands.runtime.append,
    }
}


#[utoipa::path(
    post,
    path = "/commands/ping",
    request_body(content = IssueBody, content_type = "application/json"),
    security(("bearer" = [])),
    responses(
        (status = 201, description = "The command was signed and queued for the agent", body = IssuedView),
        (status = 400, description = "Malformed body, unknown field, bad agent id, or a query string", body = ErrorBody),
        (status = 401, description = "No valid session", body = ErrorBody),
        (status = 403, description = "Permission denied", body = ErrorBody),
        (status = 409, description = "Sequence gap, foreign queue entry or agent limit", body = ErrorBody),
        (status = 413, description = "Body over 1 KiB", body = ErrorBody),
        (status = 429, description = "Agent queue full or pool full", body = ErrorBody),
        (status = 503, description = "Signing key unusable or the command cannot be issued now", body = ErrorBody)
    )
)]
pub async fn ping_endpoint(
    State(app): State<SharedState>,
    Extension(identity): Extension<Arc<ApiIdentity>>,
    Extension(request_id): Extension<RequestId>,
    Extension(commands): Extension<CommandsState>,
    Extension(session): Extension<Authenticated>,
    RawQuery(query): RawQuery,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let caller = caller_of(app, identity, request_id, session, &commands);
    finished(tokio::spawn(issue_task(caller, commands, IssueAction::Ping, input_of(query, body))).await)
}


#[utoipa::path(
    post,
    path = "/commands/collect_status",
    request_body(content = IssueBody, content_type = "application/json"),
    security(("bearer" = [])),
    responses(
        (status = 201, description = "The command was signed and queued for the agent", body = IssuedView),
        (status = 400, description = "Malformed body, unknown field, bad agent id, or a query string", body = ErrorBody),
        (status = 401, description = "No valid session", body = ErrorBody),
        (status = 403, description = "Permission denied", body = ErrorBody),
        (status = 409, description = "Sequence gap, foreign queue entry or agent limit", body = ErrorBody),
        (status = 413, description = "Body over 1 KiB", body = ErrorBody),
        (status = 429, description = "Agent queue full or pool full", body = ErrorBody),
        (status = 503, description = "Signing key unusable or the command cannot be issued now", body = ErrorBody)
    )
)]
pub async fn collect_status_endpoint(
    State(app): State<SharedState>,
    Extension(identity): Extension<Arc<ApiIdentity>>,
    Extension(request_id): Extension<RequestId>,
    Extension(commands): Extension<CommandsState>,
    Extension(session): Extension<Authenticated>,
    RawQuery(query): RawQuery,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let caller = caller_of(app, identity, request_id, session, &commands);
    finished(tokio::spawn(issue_task(caller, commands, IssueAction::CollectStatus, input_of(query, body))).await)
}


/// The whole issue runs in its own task: a client that leaves never cancels it between the audit record and the rename.
pub fn commands_router(state: CommandsState) -> Router<SharedState> {
    Router::new()
        .route(PING_PATH, post(ping_endpoint).layer(DefaultBodyLimit::max(BODY_LIMIT)))
        .route(
            COLLECT_STATUS_PATH,
            post(collect_status_endpoint).layer(DefaultBodyLimit::max(BODY_LIMIT)),
        )
        .layer(Extension(state))
}


pub fn commands_mounted(runtime: &CommandsRuntime, engine: &Arc<ReloadEngine<PgSettings>>, permits: &Arc<Semaphore>) -> Router<SharedState> {
    commands_router(CommandsState {
        runtime: runtime.clone(),
        engine: Arc::clone(engine),
        permits: Arc::clone(permits),
    })
}


/// One route and one permission per action, deny by default; sensitive, so every call, allowed or denied, is also an `api.request` record.
pub fn commands_access() -> AccessTable {
    [
        (PING_PATH, PERMISSION_COMMAND_PING),
        (COLLECT_STATUS_PATH, PERMISSION_COMMAND_COLLECT_STATUS),
    ]
    .into_iter()
    .map(|(path, permission)| {
        (
            route_key("POST", path),
            Rule {
                requirement: Requirement::Permission(permission.to_owned()),
                sensitive: true,
            },
        )
    })
    .collect()
}


pub fn commands_document() -> OpenApiDocument {
    CommandsDoc::openapi()
}
