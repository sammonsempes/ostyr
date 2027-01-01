//! The `commands` module: `POST /commands/<action>` signs one command (ping, collect_status, update, change_policy, av_scan) for one agent on the `command-issue` library.
#![cfg(unix)]


use crate::agents::{agents_source, fetch_seen, presence_of, AgentsSource, Presence};
use crate::command_approval::{gate, gate_denied, looked, open_approval, request_id_of, requires_approval, ApprovalRuntime, GateInput};
use crate::command_requests::{pg_store_fn, request_access, request_document, request_routes};
use crate::commands_nats::{nats_loader, new_publisher, publish_order, settings_of, settings_state, Publisher};
use crate::deployments::millis_of;
use crate::error::PlatformError;
use crate::events::EventsRuntime;
use crate::model::Module;
use crate::policies::{policy_path, read_policy, valid_policy_name};
use crate::traces::context_of;
use crate::types::{AppendFn, EncodeFn, GateNote, SeenReadFn, StoreCommandFn, TenantCounters};
use agent_command::action::{validate_action, validate_change_policy};
use agent_command::keys::{keys_loader, open_keys_engine};
use agent_command::model::{Action, TrustedKeys, MAX_POLICY_BYTES, RELEASE_SIGNATURE_BYTES};
use agent_command::types::BoxError;
use alerts::backend::lease;
use alerts::error::StoreError;
use alerts::model::Lease;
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
use command_issue::issue::{action_of, check_agent_id, IssueAction, IssueRequest, Issued};
use command_issue::key::{check_key, load_pair, pair_state, LoadedPair, Pair, Role};
use command_issue::limits::Limits;
use command_issue::order::{check_order_target, issue_order, Order, OrderIssuer, PublishRefusal, MAX_ORDER_BYTES};
pub use command_issue::sequence::{MIGRATIONS, MIGRATION_NAMESPACE};
use command_issue::types::PublishFuture;
use core_api::failure::error_response;
use core_api::model::{ApiError, ApiIdentity, Authenticated, ErrorBody, ErrorDetail, RequestId, Requirement, Rule};
use core_api::routes::route_key;
use core_api::types::{AccessTable, SharedListener, SharedState};
use core_audit::log::append_declared;
use core_audit::model::{Actor, ActorKind, NewEntry, Outcome};
use core_auth::rbac::{
    PERMISSION_COMMAND_AV_SCAN, PERMISSION_COMMAND_CHANGE_POLICY, PERMISSION_COMMAND_COLLECT_STATUS, PERMISSION_COMMAND_PING,
    PERMISSION_COMMAND_UPDATE,
};
use core_config::error::ConfigError;
use core_config::load::load_module;
use core_config::reload::{current_config, open_engine, ReloadEngine};
use core_config::rfc3339::format_unix;
use core_config::types::{ConfigState, LoaderFn, SettingsMap};
use core_pg::scope::tenant_scope;
use core_pg::settings::PgSettings;
use ed25519_dalek::Signer;
use patch_rollout::deploy_file::{manager_word, NO_SERVICE};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::error::Error;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::Semaphore;
use tokio::task::JoinError;
use utoipa::openapi::OpenApi as OpenApiDocument;
use utoipa::{OpenApi, ToSchema};


pub const SETTING_COMMANDS_DIR: &str = "commands.dir";


pub const SETTING_NATS_FILE: &str = "commands.nats_file";


pub const SETTING_KEYS_FILE: &str = "commands.keys_file";


pub const SETTING_SEED_FILE: &str = "commands.routine_seed_file";


pub const SETTING_KEY_ID: &str = "commands.key_id";


pub const SETTING_RELEASE_SEED_FILE: &str = "commands.release_seed_file";


pub const SETTING_POLICY_SEED_FILE: &str = "commands.policy_seed_file";


pub const SETTING_AV_SCAN_SEED_FILE: &str = "commands.av_scan_seed_file";


pub const SETTING_AV_SCAN_KEY_ID: &str = "commands.av_scan_key_id";


pub const SETTING_RELEASE_KEY_ID: &str = "commands.release_key_id";


pub const SETTING_POLICY_KEY_ID: &str = "commands.policy_key_id";


pub const SETTING_POLICIES_DIR: &str = "commands.policies_dir";


pub const PING_PATH: &str = "/commands/ping";


pub const COLLECT_STATUS_PATH: &str = "/commands/collect_status";


pub const UPDATE_PATH: &str = "/commands/update";


pub const CHANGE_POLICY_PATH: &str = "/commands/change_policy";


pub const AV_SCAN_PATH: &str = "/commands/av_scan";


pub const POLICY_DIGEST_BYTES: usize = 6;


pub const VERSION_PROBE: &str = "a";


pub const HEX_TEN: u8 = 10;


pub const HEX_SHIFT: u32 = 4;


pub const HEX_DIGITS_PER_BYTE: usize = 2;


pub const BODY_LIMIT: usize = 1_024;


pub const MAX_TENANT_COUNTERS: usize = 1_024;


pub const ACTION_ISSUE: &str = "command.issue";


pub const INVALID_TARGET: &str = "<invalid>";


pub const AUDIT_DECLARED_KEYS: [&str; 24] = [
    "agent",
    "action",
    "sequence",
    "command_id",
    "expires_at",
    "reason",
    "version",
    "policy_name",
    "policy_digest",
    "approval_request",
    "approved_by",
    "criticality",
    "criticality_source",
    "shell_id",
    "asset",
    "requester",
    "manager",
    "package",
    "service",
    "settle_seconds",
    "deployment",
    "entry_digest",
    "deployment_request",
    "path",
];


pub const REASON_NOT_COMMITTED: &str = "not_committed";


/// The longest wait of each of the two reads that ask whether a machine is there.
pub const PRESENCE_WAIT: Duration = Duration::from_secs(3);


pub const ACTION_PUBLISH_FAILED: &str = "command.publish_failed";


pub const ACTION_PUBLISH_UNCONFIRMED: &str = "command.publish_unconfirmed";


/// Start-only: the NATS settings file and the keys file; the seed path is read from the module file at every reload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandsFiles {
    pub nats: PathBuf,
    pub keys: PathBuf,
    pub seed: PathBuf,
}


/// An optional sensitive pair (release, policy, shell, deploy or scan): its live engine and the seed path it was opened from.
#[derive(Clone)]
pub struct RolePair {
    pub engine: Arc<ReloadEngine<Pair>>,
    pub seed: PathBuf,
}


/// Everything a request reads: the keys file and the pairs are live snapshots, `limits` and `clock` are injected by tests.
#[derive(Clone)]
pub struct CommandsRuntime {
    pub publisher: Arc<Publisher>,
    pub keys: Arc<ReloadEngine<TrustedKeys>>,
    pub pair: Arc<ReloadEngine<Pair>>,
    pub release: Option<RolePair>,
    pub policy: Option<RolePair>,
    pub shell: Option<RolePair>,
    pub deploy: Option<RolePair>,
    pub av_scan: Option<RolePair>,
    pub policies_dir: Option<PathBuf>,
    pub counters: Arc<TenantCounters>,
    pub limits: Limits,
    pub clock: fn() -> u64,
    pub append: AppendFn,
    pub encode: EncodeFn,
    pub store_request: StoreCommandFn,
    pub seen: SeenReadFn,
    pub approval: Option<ApprovalRuntime>,
}


/// `agents` reads the heartbeats at the places of the events module; none when that module is not served, and then no update and no scan leaves.
#[derive(Clone)]
pub struct CommandsState {
    pub runtime: CommandsRuntime,
    pub engine: Arc<ReloadEngine<PgSettings>>,
    pub permits: Arc<Semaphore>,
    pub agents: Option<AgentsSource>,
}


/// What a handler task knows about the caller, owned so the issue runs detached from the connection.
#[derive(Clone)]
pub struct Caller {
    pub app: SharedState,
    pub identity: Arc<ApiIdentity>,
    pub request_id: String,
    pub user: String,
    pub append: AppendFn,
    pub note: Vec<(&'static str, String)>,
}


#[derive(Debug, Clone, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct IssueBody {
    pub agent_id: String,
}


#[derive(Debug, Clone, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateBody {
    pub agent: String,
    pub version: String,
    pub sha256: String,
    pub size: u64,
    pub release_signature: String,
    #[serde(default)]
    pub request_id: Option<String>,
}


#[derive(Debug, Clone, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PolicyBody {
    pub agent: String,
    pub version: u64,
    pub policy_name: String,
    #[serde(default)]
    pub request_id: Option<String>,
}


#[derive(Debug, Clone, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ScanBody {
    pub agent: String,
    pub path: String,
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
    message: "900 orders of this class have no confirmed answer yet: answers are read every 15 minutes",
};


pub const ORDERS_UNAVAILABLE: Refusal = Refusal {
    status: StatusCode::SERVICE_UNAVAILABLE,
    code: "orders_unavailable",
    message: "the order could not be published",
};


pub const ORDERS_TIMEOUT: Refusal = Refusal {
    status: StatusCode::GATEWAY_TIMEOUT,
    code: "orders_timeout",
    message: "the order publish was not confirmed in time",
};


pub const MACHINE_ABSENT: Refusal = Refusal {
    status: StatusCode::CONFLICT,
    code: "machine_absent",
    message: "this machine was not heard from in the last two minutes: off, or busy with an installation; nothing was ordered and no request is used",
};


pub const UPDATE_PRESENCE_UNAVAILABLE: Refusal = Refusal {
    status: StatusCode::SERVICE_UNAVAILABLE,
    code: "presence_unavailable",
    message: "whether this machine is there cannot be read now: nothing was ordered and no request is used",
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


pub const NO_KEY: Refusal = Refusal {
    status: StatusCode::SERVICE_UNAVAILABLE,
    code: "no_key",
    message: "no signing key is configured for this action",
};


pub const DEPLOYMENT_ROUTE_ONLY: Refusal = Refusal {
    status: StatusCode::FORBIDDEN,
    code: "deployment_route_only",
    message: "a package is deployed through its deployment only",
};


pub const UNAVAILABLE: Refusal = Refusal {
    status: StatusCode::SERVICE_UNAVAILABLE,
    code: "command_unavailable",
    message: "the command cannot be issued now",
};


pub const NOT_CONFIGURED: Refusal = Refusal {
    status: StatusCode::SERVICE_UNAVAILABLE,
    code: "not_configured",
    message: "this command is not configured on this platform",
};


pub const INVALID_PAYLOAD: Refusal = Refusal {
    status: StatusCode::BAD_REQUEST,
    code: "invalid_payload",
    message: "the command payload is refused",
};


pub const INVALID_POLICY_NAME: Refusal = Refusal {
    status: StatusCode::BAD_REQUEST,
    code: "invalid_policy_name",
    message: "the policy name is refused",
};


pub const POLICY_NOT_FOUND: Refusal = Refusal {
    status: StatusCode::NOT_FOUND,
    code: "policy_not_found",
    message: "no such policy",
};


pub const POLICY_UNUSABLE: Refusal = Refusal {
    status: StatusCode::UNPROCESSABLE_ENTITY,
    code: "policy_unusable",
    message: "the policy file is refused",
};


pub const POLICY_STORE: Refusal = Refusal {
    status: StatusCode::SERVICE_UNAVAILABLE,
    code: "policies_unavailable",
    message: "the policy store cannot be read now",
};


pub const INVALID_TICKET: Refusal = Refusal {
    status: StatusCode::BAD_REQUEST,
    code: "invalid_ticket",
    message: "the ticket is refused",
};


pub const IDENTITY_REFUSED: Refusal = Refusal {
    status: StatusCode::FORBIDDEN,
    code: "identity_refused",
    message: "the requesting identity is refused",
};


pub const REQUESTS_FULL: Refusal = Refusal {
    status: StatusCode::TOO_MANY_REQUESTS,
    code: "too_many_pending",
    message: "too many command requests are pending",
};


pub const INTERNAL: Refusal = Refusal {
    status: StatusCode::INTERNAL_SERVER_ERROR,
    code: "internal",
    message: "the request cannot be handled",
};


#[derive(OpenApi)]
#[openapi(
    paths(ping_endpoint, collect_status_endpoint, update_endpoint, change_policy_endpoint, av_scan_endpoint),
    components(schemas(IssuedView, IssueBody, UpdateBody, PolicyBody, ScanBody))
)]
pub struct CommandsDoc;


pub const AV_SCAN_WORDING: &str = "Orders a malware scan of one path on one machine; it takes up to one hour.\n\n\
- Windows: a file, a folder or a drive; Defender scans it and may quarantine or remove what it finds.\n\
- Linux: one regular file, and nothing is removed.\n\n\
The 201 says that the order was sent, not that the scan runs: a machine runs one scan at a time; an order sent during a scan is refused by the machine: \
on Linux its outcome is `scan_busy`, on Windows it stays without answer. \
Read the outcome at `GET /commands/av_scan/{agent}/{sequence}/{issued_at}`, with the values of this answer. \
A threat found is also a malware event of the machine.\n\n\
The body holds 1024 bytes at most. They count the JSON, where each `\\` and each `\"` of the path takes two: \
a path the machine would take can be too long for this route. \
The path is written whole in the audit log: put no secret in it.";


pub fn now_seconds() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |elapsed| elapsed.as_secs())
}


/// The settings read at start when `commands` is selected; each missing one is named.
pub fn commands_files_of(settings: &SettingsMap, modules: &[Module]) -> Result<Option<CommandsFiles>, PlatformError> {
    if modules.contains(&Module::Commands) {
        if settings.contains_key(SETTING_COMMANDS_DIR) {
            Err(PlatformError::RemovedCommandsSetting(SETTING_COMMANDS_DIR))?;
        }
        if settings.contains_key(SETTING_RELEASE_SEED_FILE) && !modules.contains(&Module::Events) {
            Err(PlatformError::UpdatesNeedEvents)?;
        }
        if settings.contains_key(SETTING_AV_SCAN_SEED_FILE) && !modules.contains(&Module::Events) {
            Err(PlatformError::ScansNeedEvents)?;
        }
        let file_of = |key: &'static str| settings.get(key).map(PathBuf::from).ok_or(PlatformError::MissingCommandsSetting(key));
        Ok(Some(CommandsFiles {
            nats: file_of(SETTING_NATS_FILE)?,
            keys: file_of(SETTING_KEYS_FILE)?,
            seed: file_of(SETTING_SEED_FILE)?,
        }))
    } else {
        Ok(None)
    }
}


/// The settings that name the key id of a slot.
pub fn key_id_setting(role: Role) -> &'static str {
    match role {
        Role::Routine => SETTING_KEY_ID,
        Role::Release => SETTING_RELEASE_KEY_ID,
        Role::Policy => SETTING_POLICY_KEY_ID,
        Role::Desktop => "commands.desktop_key_id",
        Role::Shell => "commands.shell_key_id",
        Role::Deploy => "commands.deploy_key_id",
        Role::AvScan => SETTING_AV_SCAN_KEY_ID,
    }
}


/// The seed file and key id of one slot in one module file read.
pub fn role_settings(settings: &SettingsMap, role: Role) -> Result<(PathBuf, String), ConfigError> {
    let missing = |key: &str| ConfigError::WatchedFile {
        file: key.to_owned(),
        reason: "is required by the commands module".to_owned(),
    };
    let seed_key = role.to_string();
    let seed = settings.get(&seed_key).ok_or_else(|| missing(&seed_key))?;
    let key_id = settings.get(key_id_setting(role)).ok_or_else(|| missing(key_id_setting(role)))?;
    Ok((PathBuf::from(seed), key_id.clone()))
}


/// The seed file and key id of the routine slot.
pub fn pair_settings(settings: &SettingsMap) -> Result<(PathBuf, String), ConfigError> {
    role_settings(settings, Role::Routine)
}


/// One read of the module file, the keys file and the seed: a refusal keeps the old pair and names only the setting.
pub fn pair_loader(module_file: PathBuf, keys_file: PathBuf, clock: fn() -> u64) -> Box<LoaderFn<Pair>> {
    role_pair_loader(module_file, keys_file, clock, Role::Routine)
}


/// Unix seconds as RFC 3339; a value no date can hold stays a number.
pub fn date_text(seconds: u64) -> String {
    i64::try_from(seconds)
        .ok()
        .and_then(|signed| format_unix(signed).ok())
        .unwrap_or_else(|| seconds.to_string())
}


/// The pair of one load; a key out of its dates is taken and said on one line, and `check_key` refuses every use of it until its dates hold.
pub fn accepted_pair(loaded: LoadedPair, role: Role) -> Pair {
    let LoadedPair { pair, out_of_dates } = loaded;
    if let Some(dates) = out_of_dates {
        let (slot, reason) = (format!("{role:?}"), dates.refusal.to_string());
        let (key_id, not_before, not_after) = (pair.key_id.as_str(), date_text(dates.not_before), date_text(dates.not_after));
        tracing::error!(key_id, role = slot, not_before, not_after, reason, "command key out of its dates");
    }
    pair
}


/// Signs a claim reply only when `check_key` accepts the pair at that moment, with the keys in force; a refusal is logged and nothing is signed.
pub fn sign_claim_reply(keys: &TrustedKeys, pair: &Pair, now: u64, role: Role, message: &[u8]) -> Result<Vec<u8>, BoxError> {
    check_key(keys, pair, now, role).inspect_err(|refusal| {
        let (key_id, slot, reason) = (pair.key_id.as_str(), format!("{role:?}"), refusal.to_string());
        tracing::warn!(key_id, role = slot, reason, "claim reply not signed, the command key is refused");
    })?;
    Ok(pair.signing_key.sign(message).to_bytes().to_vec())
}


/// The loader of one slot: the same reads and checks, the role's own settings, keys and refusal text; only a fault of dates is accepted.
pub fn role_pair_loader(module_file: PathBuf, keys_file: PathBuf, clock: fn() -> u64, role: Role) -> Box<LoaderFn<Pair>> {
    let read_keys = keys_loader(keys_file);
    Box::new(move || {
        let loaded = load_module(&module_file)?;
        let (seed, key_id) = role_settings(&loaded.settings, role)?;
        let keys = read_keys()?;
        load_pair(&seed, &key_id, &keys, clock(), role)
            .map(|loaded_pair| accepted_pair(loaded_pair, role))
            .map_err(|error| ConfigError::WatchedFile {
                file: role.to_string(),
                reason: error.to_string(),
            })
    })
}


/// The audited state of the pair: the key id and the public key, never the seed.
pub fn commands_state(pair: &Pair) -> ConfigState {
    pair_state(pair).into_iter().collect()
}


/// Opens the NATS settings engine, the keys engine and the pair engine; a refusal of any of them but a key's dates refuses the start.
pub fn open_commands(
    files: &CommandsFiles,
    module_file: &Path,
    tenant: &str,
    module: &str,
    listener: &SharedListener,
) -> Result<CommandsRuntime, Box<dyn Error>> {
    let nats = open_engine(
        nats_loader(files.nats.clone()),
        settings_state,
        Vec::new(),
        module_audit(listener.clone()),
        context_of(tenant, module, &files.nats),
    )?;
    let keys = open_keys_engine(
        files.keys.clone(),
        module_audit(listener.clone()),
        context_of(tenant, module, &files.keys),
    )?;
    let pair = open_engine(
        pair_loader(module_file.to_path_buf(), files.keys.clone(), now_seconds),
        commands_state,
        Vec::new(),
        module_audit(listener.clone()),
        context_of(tenant, module, module_file),
    )?;
    let settings = load_module(module_file)?.settings;
    let open_role = |role: Role| -> Result<Option<RolePair>, Box<dyn Error>> {
        settings
            .get(&role.to_string())
            .map(|seed| {
                open_engine(
                    role_pair_loader(module_file.to_path_buf(), files.keys.clone(), now_seconds, role),
                    commands_state,
                    Vec::new(),
                    module_audit(listener.clone()),
                    context_of(tenant, module, module_file),
                )
                .map(|engine| RolePair {
                    engine: Arc::new(engine),
                    seed: PathBuf::from(seed),
                })
                .map_err(Box::from)
            })
            .transpose()
    };
    Ok(CommandsRuntime {
        publisher: Arc::new(new_publisher(Arc::new(nats))),
        keys: Arc::new(keys),
        pair: Arc::new(pair),
        release: open_role(Role::Release)?,
        policy: open_role(Role::Policy)?,
        shell: open_role(Role::Shell)?,
        deploy: open_role(Role::Deploy)?,
        av_scan: open_role(Role::AvScan)?,
        policies_dir: settings.get(SETTING_POLICIES_DIR).map(PathBuf::from),
        counters: Arc::new(Mutex::new(BTreeMap::new())),
        limits: Limits::default(),
        clock: now_seconds,
        append: append_record,
        encode: postcard::to_stdvec::<Action>,
        store_request: pg_store_fn(),
        seen: Arc::new(fetch_seen),
        approval: open_approval(&settings, tenant, module, listener)?,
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


pub fn action_text(action: &IssueAction) -> &'static str {
    match action {
        IssueAction::Ping => "ping",
        IssueAction::CollectStatus => "collect_status",
        IssueAction::Update { .. } => "update",
        IssueAction::ChangePolicy { .. } => "change_policy",
        IssueAction::OpenDesktop { .. } => "open_desktop",
        IssueAction::OpenShell { .. } => "open_shell",
        IssueAction::DeployPackage { .. } => "deploy_package",
        IssueAction::AvScan { .. } => "av_scan",
    }
}


/// The body is counted before it is parsed; a parse error is mapped to a fixed refusal and only its category is logged.
pub fn parse_body(bytes: &[u8]) -> Result<IssueBody, Refusal> {
    check_size(bytes).and_then(|()| parse_json(bytes))
}


pub fn check_size(bytes: &[u8]) -> Result<(), Refusal> {
    if bytes.len() > BODY_LIMIT {
        Err(TOO_LARGE)
    } else {
        Ok(())
    }
}


/// One strict parse; only the error category is logged, never the serde text.
pub fn parse_json<Body: DeserializeOwned>(bytes: &[u8]) -> Result<Body, Refusal> {
    serde_json::from_slice::<Body>(bytes).map_err(|error| {
        let category = format!("{:?}", error.classify());
        tracing::debug!(category, "command body refused");
        BAD_REQUEST
    })
}


/// A query string is a 400; so is a body over the limit or unreadable, mapped to its fixed refusal; the bytes are counted before any parse.
pub fn body_bytes(query: Option<String>, body: Result<Bytes, BytesRejection>) -> Result<Bytes, Refusal> {
    match (query, body) {
        (Some(_), _) => Err(BAD_REQUEST),
        (None, Err(_rejection)) => Err(TOO_LARGE),
        (None, Ok(bytes)) => check_size(&bytes).map(|()| bytes),
    }
}


pub fn input_of(query: Option<String>, body: Result<Bytes, BytesRejection>) -> Result<IssueBody, Refusal> {
    body_bytes(query, body).and_then(|bytes| parse_json(&bytes))
}


pub fn refusal_of(error: &IssueError) -> Refusal {
    match error {
        IssueError::InvalidAgent => INVALID_AGENT,
        IssueError::KeyUnusable(_) => KEY_UNUSABLE,
        IssueError::Publish { refusal, .. } => publish_refusal(*refusal),
        IssueError::SequenceGap => SEQUENCE_GAP,
        IssueError::AgentLimit => AGENT_LIMIT,
        IssueError::NoKey => NO_KEY,
        _ => UNAVAILABLE,
    }
}


pub fn publish_refusal(refusal: PublishRefusal) -> Refusal {
    match refusal {
        PublishRefusal::Full => QUEUE_FULL,
        PublishRefusal::TimedOut | PublishRefusal::Unconfirmed => ORDERS_TIMEOUT,
        PublishRefusal::Unavailable | PublishRefusal::Duplicate => ORDERS_UNAVAILABLE,
    }
}


/// A timeout or a lost confirmation may still have stored the order; any other refusal means it never left.
pub fn publish_action(refusal: PublishRefusal) -> &'static str {
    match refusal {
        PublishRefusal::TimedOut | PublishRefusal::Unconfirmed => ACTION_PUBLISH_UNCONFIRMED,
        PublishRefusal::Full | PublishRefusal::Unavailable | PublishRefusal::Duplicate => ACTION_PUBLISH_FAILED,
    }
}


pub fn publish_reason(refusal: PublishRefusal) -> &'static str {
    match refusal {
        PublishRefusal::Full => "queue_full",
        PublishRefusal::Unavailable => "unavailable",
        PublishRefusal::TimedOut => "timed_out",
        PublishRefusal::Unconfirmed => "unconfirmed",
        PublishRefusal::Duplicate => "duplicate",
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


/// The 12-hex digest of the policy text issued: the audit names the bytes, never holds them.
pub fn policy_digest(policy: &str) -> String {
    Sha256::digest(policy.as_bytes())
        .iter()
        .take(POLICY_DIGEST_BYTES)
        .map(|byte| format!("{byte:02x}"))
        .collect()
}


/// What the audit holds of an action beyond its kind: the version, and for a policy the digest of the issued text.
pub fn action_parameters(action: &IssueAction) -> Vec<(&'static str, String)> {
    match action {
        IssueAction::Update { version, .. } => vec![("version", version.clone())],
        IssueAction::ChangePolicy { version, policy } => vec![("version", version.to_string()), ("policy_digest", policy_digest(policy))],
        IssueAction::OpenShell {
            session_id,
            asset,
            requester,
            approvers,
            ..
        } => vec![
            ("shell_id", session_id.clone()),
            ("asset", asset.clone()),
            ("requester", requester.clone()),
            ("approved_by", approvers.join(",")),
        ],
        IssueAction::DeployPackage {
            manager,
            package,
            version,
            service,
            settle_seconds,
        } => vec![
            ("manager", manager_word(*manager).to_owned()),
            ("package", package.clone()),
            ("version", version.clone()),
            ("service", service.clone().unwrap_or_else(|| NO_SERVICE.to_owned())),
            ("settle_seconds", settle_seconds.to_string()),
        ],
        IssueAction::AvScan { path } => vec![("path", path.clone())],
        IssueAction::Ping | IssueAction::CollectStatus | IssueAction::OpenDesktop { .. } => Vec::new(),
    }
}


pub fn issued_parameters(issued: &Issued) -> Vec<(&'static str, String)> {
    vec![
        ("agent", issued.agent_id.clone()),
        ("action", action_text(&issued.action).to_owned()),
        ("sequence", issued.sequence.to_string()),
        ("command_id", issued.command_id.clone()),
        ("expires_at", issued.expires_at.to_string()),
    ]
    .into_iter()
    .chain(action_parameters(&issued.action))
    .collect()
}


pub fn issue_entry(caller: &Caller, action: &str, outcome: Outcome, target: &str, parameters: Vec<(&'static str, String)>) -> NewEntry {
    NewEntry {
        timestamp: (caller.app.clock)(),
        actor: Actor {
            kind: ActorKind::User,
            id: caller.user.clone(),
        },
        tenant: caller.identity.tenant.clone(),
        module: caller.identity.module.clone(),
        action: action.to_owned(),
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


/// Appends one command record; it only holds fixed words, the validated agent id and numbers.
pub fn audit_record(caller: &Caller, action: &str, outcome: Outcome, target: &str, parameters: Vec<(&'static str, String)>) -> Result<(), BoxError> {
    (caller.append)(&caller.app, issue_entry(caller, action, outcome, target, parameters))
}


/// A refusal is audited `denied` with its fixed reason; a failed append is logged and the refusal still answers.
pub fn denied_record(caller: &Caller, action: &IssueAction, target: &str, refusal: Refusal) -> Refusal {
    noted_denial(caller, action, target, Vec::new(), refusal)
}


/// The same with the notes of the caller added: what the gate found out before an order that then failed.
pub fn noted_denial(caller: &Caller, action: &IssueAction, target: &str, note: GateNote, refusal: Refusal) -> Refusal {
    let parameters = [("reason", refusal.code.to_owned()), ("action", action_text(action).to_owned())]
        .into_iter()
        .chain(note)
        .collect();
    if let Err(error) = audit_record(caller, ACTION_ISSUE, Outcome::Denied, target, parameters) {
        tracing::error!(%error, "command denial audit failed");
    }
    refusal
}


/// A refusal with a parsed body: the target is the agent id when it is valid.
pub fn audited_denial(caller: &Caller, action: &IssueAction, body: &IssueBody, refusal: Refusal) -> Refusal {
    denied_record(caller, action, &target_of(&body.agent_id), refusal)
}


pub fn take_issued(slot: &Mutex<Option<Issued>>) -> Option<Issued> {
    slot.lock().unwrap_or_else(PoisonError::into_inner).take()
}


/// The record of a failure after the hook: a refused publish names what happened to the order, any other failure says it was never committed.
pub fn audit_after_hook(caller: &Caller, issued: &Issued, error: &IssueError) -> Refusal {
    let (action, reason) = match error {
        IssueError::Publish { refusal, .. } => (publish_action(*refusal), publish_reason(*refusal)),
        _ => (ACTION_ISSUE, REASON_NOT_COMMITTED),
    };
    let parameters = issued_parameters(issued)
        .into_iter()
        .chain(caller.note.clone())
        .chain([("reason", reason.to_owned())])
        .collect();
    if let Err(failed) = audit_record(caller, action, Outcome::Failure, &issued.agent_id, parameters) {
        tracing::error!(error = %failed, "command failure audit failed");
    }
    refusal_of(error)
}


/// A failure after the commit is audited from the carried record; one after the hook but before the commit from the hook's record; any other is a `denied` refusal.
pub fn audited_failure(caller: &Caller, action: &IssueAction, body: &IssueBody, error: &IssueError, published: Option<Issued>) -> Refusal {
    tracing::warn!(%error, "command issue refused");
    match (error, published) {
        (IssueError::Publish { issued, .. }, _) => audit_after_hook(caller, issued, error),
        (_, Some(issued)) => audit_after_hook(caller, &issued, error),
        (_, None) => noted_denial(caller, action, &target_of(&body.agent_id), caller.note.clone(), refusal_of(error)),
    }
}


/// The publish closure of one issue: the one NATS settings snapshot of that issue is taken here.
pub fn publisher_of(runtime: &CommandsRuntime) -> impl Fn(Order) -> PublishFuture + Send + Sync {
    let snapshot = settings_of(&runtime.publisher);
    let publisher = Arc::clone(&runtime.publisher);
    move |order: Order| -> PublishFuture {
        let (live, settings) = (Arc::clone(&publisher), Arc::clone(&snapshot));
        Box::pin(async move { publish_order(&live, &settings, order).await })
    }
}


/// The optional pairs one issue may sign with, each the snapshot of that issue; an absent one refuses its actions as `no_key`.
#[derive(Default)]
pub struct IssueSlots {
    pub release: Option<ArcSwap<Pair>>,
    pub policy: Option<ArcSwap<Pair>>,
    pub deploy: Option<ArcSwap<Pair>>,
    pub av_scan: Option<ArcSwap<Pair>>,
}


pub fn slot_of(role: Option<&RolePair>) -> Option<ArcSwap<Pair>> {
    role.map(|held| ArcSwap::new(current_config(&held.engine)))
}


/// Signs and publishes one order on a leased connection; the hook writes the `command.issue` record with the caller's notes before the publish. A failure carries the hook's record.
pub async fn issue_leased(
    caller: &Caller,
    runtime: &CommandsRuntime,
    held: &Lease,
    slots: &IssueSlots,
    request: &IssueRequest<'_>,
) -> Result<Issued, (IssueError, Option<Box<Issued>>)> {
    let keys = current_config(&runtime.keys);
    let pairs = ArcSwap::new(current_config(&runtime.pair));
    let slot = Arc::new(Mutex::new(None));
    let recorder = Arc::clone(&slot);
    let hook_caller = caller.clone();
    let hook = move |issued: &Issued| -> Result<(), BoxError> {
        let parameters = issued_parameters(issued).into_iter().chain(hook_caller.note.clone()).collect();
        audit_record(&hook_caller, ACTION_ISSUE, Outcome::Success, &issued.agent_id, parameters)?;
        *recorder.lock().unwrap_or_else(PoisonError::into_inner) = Some(issued.clone());
        Ok(())
    };
    let counter = counter_for(&runtime.counters, request.tenant);
    let clock = runtime.clock;
    let now = move || clock();
    let publish = publisher_of(runtime);
    let issuer = OrderIssuer {
        client: &held.client,
        keys: &keys,
        pairs: &pairs,
        release: slots.release.as_ref(),
        policy: slots.policy.as_ref(),
        desktop: None,
        shell: None,
        deploy: slots.deploy.as_ref(),
        av_scan: slots.av_scan.as_ref(),
        limits: runtime.limits,
        max_order_bytes: MAX_ORDER_BYTES,
        deadline: held.deadline,
        clock: &now,
        before_publish: &hook,
        publish: &publish,
        agent_limit_refusals: &counter,
    };
    issue_order(&issuer, request)
        .await
        .map_err(|error| (error, take_issued(&slot).map(Box::new)))
}


/// A package never leaves through a generic command, whatever the criticality of the asset: its deployment decides the wave and the confirmation.
pub fn check_generic(action: &IssueAction) -> Result<(), Refusal> {
    match action {
        IssueAction::DeployPackage { .. } => Err(DEPLOYMENT_ROUTE_ONLY),
        _ => Ok(()),
    }
}


/// Whether an action leaves only for a machine that is there; exhaustive, so a new action is asked about or not by name.
pub fn needs_presence(action: &IssueAction) -> bool {
    match action {
        IssueAction::Update { .. } => true,
        IssueAction::Ping => false,
        IssueAction::CollectStatus => false,
        IssueAction::ChangePolicy { .. } => false,
        IssueAction::OpenDesktop { .. } => false,
        IssueAction::OpenShell { .. } => false,
        IssueAction::DeployPackage { .. } => false,
        IssueAction::AvScan { .. } => true,
    }
}


/// One read of the heartbeats of this machine, in the tenant of the identity: not there is a 409, not readable a 503, never one for the other.
pub async fn check_present(caller: &Caller, commands: &CommandsState, agent: &str) -> Result<(), Refusal> {
    let source = commands.agents.as_ref().ok_or(UPDATE_PRESENCE_UNAVAILABLE)?;
    let scope = tenant_scope(&caller.identity.tenant).map_err(|_refused| INTERNAL)?;
    let asked = [agent.to_owned()];
    let presence = presence_of(source, scope, &asked, millis_of((caller.app.clock)()), PRESENCE_WAIT)
        .await
        .map_err(|error| {
            let cause = format!("{error:?}");
            tracing::warn!(cause, "the machine of an order could not be asked for");
            UPDATE_PRESENCE_UNAVAILABLE
        })?;
    (presence.get(agent) == Some(&Presence::There)).then_some(()).ok_or(MACHINE_ABSENT)
}


/// For a gated action every check of the gate, on a connection given back at once; then the machine is asked for with no connection held. `run_issue` checks the gate again.
pub async fn check_target(
    caller: &Caller,
    commands: &CommandsState,
    action: &IssueAction,
    body: &IssueBody,
    input: &GateInput<'_>,
) -> Result<(), Refusal> {
    let class = if requires_approval(action) {
        let held = lease(&commands.engine, &commands.permits)
            .await
            .map_err(|error| audited_denial(caller, action, body, pool_refusal(&error)))?;
        looked((caller, commands, &held), (action, input)).await?
    } else {
        GateNote::new()
    };
    check_present(caller, commands, input.agent)
        .await
        .map_err(|refusal| gate_denied(caller, action, input.agent, (refusal.code, class), refusal))
}


/// Leases one connection, issues under it and drops it whatever the result, success included: a failed unlock never reaches another request.
pub async fn run_issue(
    caller: &Caller,
    commands: &CommandsState,
    action: &IssueAction,
    body: &IssueBody,
    request_id: Option<&str>,
) -> Result<Issued, Refusal> {
    check_generic(action).map_err(|refusal| audited_denial(caller, action, body, refusal))?;
    let input = GateInput {
        agent: &body.agent_id,
        request_id,
    };
    if needs_presence(action) {
        check_target(caller, commands, action, body, &input).await?;
    }
    let held = lease(&commands.engine, &commands.permits)
        .await
        .map_err(|error| audited_denial(caller, action, body, pool_refusal(&error)))?;
    let gated = gate((caller, commands, &held), (action, &input)).await?;
    let noted = &Caller {
        note: caller.note.iter().cloned().chain(gated).collect(),
        ..caller.clone()
    };
    let runtime = &commands.runtime;
    let slots = IssueSlots {
        release: slot_of(runtime.release.as_ref()),
        policy: slot_of(runtime.policy.as_ref()),
        deploy: None,
        av_scan: slot_of(runtime.av_scan.as_ref()),
    };
    let request = IssueRequest {
        tenant: &noted.identity.tenant,
        agent_id: &body.agent_id,
        action: action.clone(),
    };
    issue_leased(noted, runtime, &held, &slots, &request)
        .await
        .map_err(|(error, hooked)| audited_failure(noted, action, body, &error, hooked.map(|issued| *issued)))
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
        Ok(body) => run_issue(&caller, &commands, &action, &body, None).await,
        Err(refusal) => Err(denied_record(&caller, &action, INVALID_TARGET, refusal)),
    };
    answer(outcome)
}


pub fn answer(outcome: Result<Issued, Refusal>) -> Response {
    match outcome {
        Ok(issued) => (StatusCode::CREATED, Json(view_of(&issued))).into_response(),
        Err(refusal) => refusal_response(&refusal),
    }
}


/// The action a denial record names before the payload is known: only its kind is read.
pub fn stub_update() -> IssueAction {
    IssueAction::Update {
        version: String::new(),
        sha256: String::new(),
        size: 0,
        release_signature: [0; RELEASE_SIGNATURE_BYTES],
    }
}


pub fn stub_policy() -> IssueAction {
    IssueAction::ChangePolicy {
        version: 0,
        policy: String::new(),
    }
}


pub fn stub_scan() -> IssueAction {
    IssueAction::AvScan { path: String::new() }
}


/// 128 lowercase hex characters, the 64 bytes of the owner's offline signature; the agent verifies it, the platform only carries it.
pub fn signature_of(text: &str) -> Option<[u8; RELEASE_SIGNATURE_BYTES]> {
    let digits = (text.len() == RELEASE_SIGNATURE_BYTES * HEX_DIGITS_PER_BYTE)
        .then_some(text)?
        .bytes()
        .map(|byte| match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + HEX_TEN),
            _ => None,
        })
        .collect::<Option<Vec<u8>>>()?;
    let bytes = digits
        .as_chunks::<HEX_DIGITS_PER_BYTE>()
        .0
        .iter()
        .map(|pair| pair.iter().fold(0, |high: u8, digit| (high << HEX_SHIFT) | digit))
        .collect::<Vec<u8>>();
    bytes.try_into().ok()
}


/// The refusals before any lease: the agent id, the signature text, the payload, then the configuration; the same action is built for an issue and for a request.
pub fn update_action(commands: &CommandsState, body: &UpdateBody) -> Result<IssueAction, Refusal> {
    check_agent_id(&body.agent).map_err(|_refused| INVALID_AGENT)?;
    let release_signature = signature_of(&body.release_signature).ok_or(INVALID_PAYLOAD)?;
    let action = IssueAction::Update {
        version: body.version.clone(),
        sha256: body.sha256.clone(),
        size: body.size,
        release_signature,
    };
    validate_action(&action_of(&action)).map_err(|_refused| INVALID_PAYLOAD)?;
    commands.runtime.release.as_ref().ok_or(NOT_CONFIGURED)?;
    Ok(action)
}


pub async fn issue_update(caller: &Caller, commands: &CommandsState, body: &UpdateBody) -> Result<Issued, Refusal> {
    let stub = stub_update();
    let target = target_of(&body.agent);
    let action = update_action(commands, body).map_err(|refusal| denied_record(caller, &stub, &target, refusal))?;
    let request_id = request_id_of(body.request_id.as_deref()).map_err(|refusal| denied_record(caller, &stub, &target, refusal))?;
    run_issue(
        caller,
        commands,
        &action,
        &IssueBody {
            agent_id: body.agent.clone(),
        },
        request_id,
    )
    .await
}


/// The refusals before the machine is asked for: the agent id, the path, then the configuration.
pub fn scan_action(caller: &Caller, commands: &CommandsState, body: &ScanBody) -> Result<IssueAction, Refusal> {
    check_order_target(&caller.identity.tenant, &body.agent).map_err(|error| refusal_of(&error))?;
    let action = IssueAction::AvScan { path: body.path.clone() };
    validate_action(&action_of(&action)).map_err(|_refused| INVALID_PAYLOAD)?;
    commands.runtime.av_scan.as_ref().ok_or(NOT_CONFIGURED)?;
    Ok(action)
}


pub async fn issue_scan(caller: &Caller, commands: &CommandsState, body: &ScanBody) -> Result<Issued, Refusal> {
    let action = scan_action(caller, commands, body).map_err(|refusal| denied_record(caller, &stub_scan(), &target_of(&body.agent), refusal))?;
    run_issue(
        caller,
        commands,
        &action,
        &IssueBody {
            agent_id: body.agent.clone(),
        },
        None,
    )
    .await
}


/// The policy text comes from the Git-pushed tree through one trusted read; the bytes returned are the bytes the caller digests and issues.
pub async fn policy_text(commands: &CommandsState, body: &PolicyBody) -> Result<String, Refusal> {
    check_agent_id(&body.agent).map_err(|_refused| INVALID_AGENT)?;
    valid_policy_name(&body.policy_name).then_some(()).ok_or(INVALID_POLICY_NAME)?;
    validate_change_policy(body.version, VERSION_PROBE).map_err(|_refused| INVALID_PAYLOAD)?;
    let runtime = &commands.runtime;
    let dir = runtime.policy.as_ref().and(runtime.policies_dir.as_ref()).ok_or(NOT_CONFIGURED)?;
    let policy = read_policy(policy_path(dir, &body.policy_name), MAX_POLICY_BYTES).await?;
    validate_change_policy(body.version, &policy).map_err(|_refused| POLICY_UNUSABLE)?;
    Ok(policy)
}


pub async fn issue_policy(caller: &Caller, commands: &CommandsState, body: &PolicyBody) -> Result<Issued, Refusal> {
    let stub = stub_policy();
    let target = target_of(&body.agent);
    let policy = policy_text(commands, body)
        .await
        .map_err(|refusal| denied_record(caller, &stub, &target, refusal))?;
    let request_id = request_id_of(body.request_id.as_deref()).map_err(|refusal| denied_record(caller, &stub, &target, refusal))?;
    let noted = Caller {
        note: vec![("policy_name", body.policy_name.clone())],
        ..caller.clone()
    };
    let action = IssueAction::ChangePolicy {
        version: body.version,
        policy,
    };
    run_issue(
        &noted,
        commands,
        &action,
        &IssueBody {
            agent_id: body.agent.clone(),
        },
        request_id,
    )
    .await
}


pub async fn update_task(caller: Caller, commands: CommandsState, input: Result<UpdateBody, Refusal>) -> Response {
    let outcome = match input {
        Ok(body) => issue_update(&caller, &commands, &body).await,
        Err(refusal) => Err(denied_record(&caller, &stub_update(), INVALID_TARGET, refusal)),
    };
    answer(outcome)
}


pub async fn policy_task(caller: Caller, commands: CommandsState, input: Result<PolicyBody, Refusal>) -> Response {
    let outcome = match input {
        Ok(body) => issue_policy(&caller, &commands, &body).await,
        Err(refusal) => Err(denied_record(&caller, &stub_policy(), INVALID_TARGET, refusal)),
    };
    answer(outcome)
}


pub async fn scan_task(caller: Caller, commands: CommandsState, input: Result<ScanBody, Refusal>) -> Response {
    let outcome = match input {
        Ok(body) => issue_scan(&caller, &commands, &body).await,
        Err(refusal) => Err(denied_record(&caller, &stub_scan(), INVALID_TARGET, refusal)),
    };
    answer(outcome)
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
        note: Vec::new(),
    }
}


#[utoipa::path(
    post,
    path = "/commands/ping",
    request_body(content = IssueBody, content_type = "application/json"),
    security(("bearer" = [])),
    responses(
        (status = 201, description = "The command was signed and published for the agent", body = IssuedView),
        (status = 400, description = "Malformed body, unknown field, bad agent id, or a query string", body = ErrorBody),
        (status = 401, description = "No valid session", body = ErrorBody),
        (status = 403, description = "Permission denied", body = ErrorBody),
        (status = 409, description = "Sequence gap or agent limit", body = ErrorBody),
        (status = 413, description = "Body over 1 KiB", body = ErrorBody),
        (status = 429, description = "Agent queue full or pool full", body = ErrorBody),
        (status = 503, description = "Signing key unusable, the order could not be published, or the command cannot be issued now", body = ErrorBody),
        (status = 504, description = "The order publish was not confirmed in time", body = ErrorBody)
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
        (status = 201, description = "The command was signed and published for the agent", body = IssuedView),
        (status = 400, description = "Malformed body, unknown field, bad agent id, or a query string", body = ErrorBody),
        (status = 401, description = "No valid session", body = ErrorBody),
        (status = 403, description = "Permission denied", body = ErrorBody),
        (status = 409, description = "Sequence gap or agent limit", body = ErrorBody),
        (status = 413, description = "Body over 1 KiB", body = ErrorBody),
        (status = 429, description = "Agent queue full or pool full", body = ErrorBody),
        (status = 503, description = "Signing key unusable, the order could not be published, or the command cannot be issued now", body = ErrorBody),
        (status = 504, description = "The order publish was not confirmed in time", body = ErrorBody)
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


#[utoipa::path(
    post,
    path = "/commands/update",
    request_body(content = UpdateBody, content_type = "application/json"),
    security(("bearer" = [])),
    responses(
        (status = 201, description = "The update order was signed and published; the platform does not know whether the package sha256 is in the package store", body = IssuedView),
        (status = 400, description = "Malformed body, unknown field, bad agent id, bad request id, bad payload or signature text, or a query string", body = ErrorBody),
        (status = 401, description = "No valid session", body = ErrorBody),
        (
            status = 403,
            description = "Permission denied; `approval_required`: no valid `request_id`, or no approval where the class asks for one; `step_up_required`: no fresh passkey",
            body = ErrorBody
        ),
        (
            status = 409,
            description = "`machine_absent`: not heard from in the last two minutes, off or busy with an installation, and the request stays usable; or sequence gap or agent limit",
            body = ErrorBody
        ),
        (status = 413, description = "Body over 1 KiB", body = ErrorBody),
        (status = 429, description = "Agent queue full or pool full", body = ErrorBody),
        (
            status = 503,
            description = "`presence_unavailable`: whether the machine is there cannot be read, and the request stays usable; or not configured, signing key unusable, or the order could not be published",
            body = ErrorBody
        ),
        (status = 504, description = "The order publish was not confirmed in time", body = ErrorBody)
    )
)]
pub async fn update_endpoint(
    State(app): State<SharedState>,
    Extension(identity): Extension<Arc<ApiIdentity>>,
    Extension(request_id): Extension<RequestId>,
    Extension(commands): Extension<CommandsState>,
    Extension(session): Extension<Authenticated>,
    RawQuery(query): RawQuery,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let caller = caller_of(app, identity, request_id, session, &commands);
    let input = body_bytes(query, body).and_then(|bytes| parse_json::<UpdateBody>(&bytes));
    finished(tokio::spawn(update_task(caller, commands, input)).await)
}


#[utoipa::path(
    post,
    path = "/commands/change_policy",
    request_body(content = PolicyBody, content_type = "application/json"),
    security(("bearer" = [])),
    responses(
        (status = 201, description = "The policy order was signed and published; the policy text is read from the platform's policy tree", body = IssuedView),
        (status = 400, description = "Malformed body, unknown field, bad agent id, bad request id, bad policy name, or a query string", body = ErrorBody),
        (status = 401, description = "No valid session", body = ErrorBody),
        (
            status = 403,
            description = "Permission denied; `approval_required`: no valid `request_id`, or no approval where the class asks for one; `step_up_required`: no fresh passkey",
            body = ErrorBody
        ),
        (status = 404, description = "No such policy", body = ErrorBody),
        (status = 409, description = "Sequence gap or agent limit", body = ErrorBody),
        (status = 413, description = "Body over 1 KiB", body = ErrorBody),
        (status = 422, description = "The policy file is refused", body = ErrorBody),
        (status = 429, description = "Agent queue full or pool full", body = ErrorBody),
        (status = 503, description = "Not configured, signing key unusable, or the order could not be published", body = ErrorBody),
        (status = 504, description = "The order publish was not confirmed in time", body = ErrorBody)
    )
)]
pub async fn change_policy_endpoint(
    State(app): State<SharedState>,
    Extension(identity): Extension<Arc<ApiIdentity>>,
    Extension(request_id): Extension<RequestId>,
    Extension(commands): Extension<CommandsState>,
    Extension(session): Extension<Authenticated>,
    RawQuery(query): RawQuery,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let caller = caller_of(app, identity, request_id, session, &commands);
    let input = body_bytes(query, body).and_then(|bytes| parse_json::<PolicyBody>(&bytes));
    finished(tokio::spawn(policy_task(caller, commands, input)).await)
}


#[utoipa::path(
    post,
    path = "/commands/av_scan",
    description = AV_SCAN_WORDING,
    request_body(content = ScanBody, content_type = "application/json"),
    security(("bearer" = [])),
    responses(
        (status = 201, description = "The scan order was signed and sent; it does not say that the scan runs", body = IssuedView),
        (status = 400, description = "Malformed body, unknown field, bad agent id, a path the machines refuse, or a query string", body = ErrorBody),
        (status = 401, description = "No valid session", body = ErrorBody),
        (status = 403, description = "Permission denied", body = ErrorBody),
        (
            status = 409,
            description = "`machine_absent`: not heard from in the last two minutes, off or busy with an installation; or sequence gap or agent limit",
            body = ErrorBody
        ),
        (status = 413, description = "Body over 1 KiB", body = ErrorBody),
        (status = 429, description = "Agent queue full or pool full", body = ErrorBody),
        (
            status = 503,
            description = "`presence_unavailable`: whether the machine is there cannot be read; or not configured, signing key unusable, or the order could not be published",
            body = ErrorBody
        ),
        (status = 504, description = "The order publish was not confirmed in time", body = ErrorBody)
    )
)]
pub async fn av_scan_endpoint(
    State(app): State<SharedState>,
    Extension(identity): Extension<Arc<ApiIdentity>>,
    Extension(request_id): Extension<RequestId>,
    Extension(commands): Extension<CommandsState>,
    Extension(session): Extension<Authenticated>,
    RawQuery(query): RawQuery,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let caller = caller_of(app, identity, request_id, session, &commands);
    let input = body_bytes(query, body).and_then(|bytes| parse_json::<ScanBody>(&bytes));
    finished(tokio::spawn(scan_task(caller, commands, input)).await)
}


/// The whole issue runs in its own task: a client that leaves never cancels it between the audit record and the publish.
pub fn commands_router(state: CommandsState) -> Router<SharedState> {
    Router::new()
        .route(PING_PATH, post(ping_endpoint).layer(DefaultBodyLimit::max(BODY_LIMIT)))
        .route(
            COLLECT_STATUS_PATH,
            post(collect_status_endpoint).layer(DefaultBodyLimit::max(BODY_LIMIT)),
        )
        .route(UPDATE_PATH, post(update_endpoint).layer(DefaultBodyLimit::max(BODY_LIMIT)))
        .route(CHANGE_POLICY_PATH, post(change_policy_endpoint).layer(DefaultBodyLimit::max(BODY_LIMIT)))
        .route(AV_SCAN_PATH, post(av_scan_endpoint).layer(DefaultBodyLimit::max(BODY_LIMIT)))
        .merge(request_routes())
        .layer(Extension(state))
}


/// `events` is the reader of the events module with its pool: a heartbeat read here and one on its own routes count together.
pub fn commands_mounted(
    runtime: &CommandsRuntime,
    engine: &Arc<ReloadEngine<PgSettings>>,
    permits: &Arc<Semaphore>,
    events: Option<(&EventsRuntime, &Arc<Semaphore>)>,
) -> Router<SharedState> {
    commands_router(CommandsState {
        runtime: runtime.clone(),
        engine: Arc::clone(engine),
        permits: Arc::clone(permits),
        agents: events.map(|(reader, reads)| AgentsSource {
            read: Arc::clone(&runtime.seen),
            ..agents_source(reader, reads)
        }),
    })
}


/// One route and one permission per action, deny by default; sensitive, so every call, allowed or denied, is also an `api.request` record.
pub fn commands_access() -> AccessTable {
    [
        (PING_PATH, PERMISSION_COMMAND_PING),
        (COLLECT_STATUS_PATH, PERMISSION_COMMAND_COLLECT_STATUS),
        (UPDATE_PATH, PERMISSION_COMMAND_UPDATE),
        (CHANGE_POLICY_PATH, PERMISSION_COMMAND_CHANGE_POLICY),
        (AV_SCAN_PATH, PERMISSION_COMMAND_AV_SCAN),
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
    .chain(request_access())
    .collect()
}


pub fn commands_document() -> OpenApiDocument {
    let mut document = CommandsDoc::openapi();
    document.merge(request_document());
    document
}
