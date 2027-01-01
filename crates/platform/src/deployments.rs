//! The `deployments` module: the software deployments of one Git file, read with their stored state, and advanced wave by wave through signed orders.
#![cfg(unix)]


use crate::agents::{agents_source, heard_agents, presence_at, AgentsSource, AgentsView, Presence, MILLIS_PER_SECOND};
use crate::command_outcomes::outcome_state;
use crate::commands::{
    audit_after_hook, body_bytes, finished, issue_leased, refusal_response, slot_of, Caller, CommandsRuntime, CommandsState, IssueSlots, Refusal,
    BODY_LIMIT, POOL_FULL,
};
use crate::deployments_advance::{
    parse_advance, prefix_of, run_advance, run_refresh, AdvanceBody, AdvanceTools, AdvanceView, Denied, FailedDevice, RefreshView,
    ADVANCE_DECLARED_KEYS,
};
use crate::deployments_outcome::{DeployOutcomes, SettleReport};
use crate::deployments_store::{read_counts, read_run, reason_of, status_of, RunKey, RunRow, RunState, StartCaps, StateCount};
use crate::error::PlatformError;
use crate::events::{EventsRuntime, SETTING_EVENTS_SETTINGS};
use crate::model::Module;
use crate::traces::context_of;
use crate::types::{AdvanceToolsFn, DeployFileFn, HeardTimes, ReadStoreFn};
use alerts::backend::lease;
use alerts::settings::module_audit;
use axum::body::Bytes;
use axum::extract::rejection::{BytesRejection, PathRejection};
use axum::extract::{DefaultBodyLimit, Extension, Path as UrlPath, RawQuery, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use command_issue::error::IssueError;
use command_issue::issue::{IssueAction, IssueRequest, Issued};
use core_api::model::{ApiIdentity, Authenticated, ErrorBody, ErrorDetail, RequestId, Requirement, Rule};
use core_api::routes::route_key;
use core_api::types::{AccessTable, SharedListener, SharedState, StartupReloadFn};
use core_audit::log::append_declared;
use core_audit::model::NewEntry;
use core_config::reload::{current_config, ReloadEngine, ReloadOutcome};
use core_config::rfc3339::{parse_rfc3339, Rfc3339Refusals};
use core_config::types::SettingsMap;
use core_pg::scope::{tenant_scope, TenantScope};
use core_pg::settings::PgSettings;
use hunt_packs::events::EventsError;
use hunt_packs::events_api::error_category;
use patch_rollout::deploy::{next_devices, INTERRUPTED, PROTECTED_PACKAGE_LOST, ROLLBACK_FAILED, TOO_MANY_FAILURES};
use patch_rollout::deploy_file::{manager_word, valid_deployment_name};
use patch_rollout::deploy_load::{load_at_start, open_deployments_engine};
use patch_rollout::types::{Decision, Deployment, DeploymentFile, DeviceRun, DeviceStatus, FailureReason, LoadedDeployments, Wave};
use remote_shell::backend::{pg_execute, pg_store_fn};
use remote_shell::error::StoreError;
use remote_shell::open::{PERMISSION_DEPLOYMENT_READ, PERMISSION_DEPLOYMENT_RUN};
use remote_shell::types::SharedStore;
use serde::Serialize;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::AtomicUsize;
use std::sync::Arc;
use std::time::Duration;
use time::OffsetDateTime;
use tokio::sync::Semaphore;
use tokio::time::timeout;
use utoipa::openapi::OpenApi as OpenApiDocument;
use utoipa::{OpenApi, ToSchema};


pub const SETTING_DEPLOYMENTS_FILE: &str = "deployments.file";


pub const SETTING_DEPLOY_SEED_FILE: &str = "commands.deploy_seed_file";


pub const SETTING_DEPLOY_KEY_ID: &str = "commands.deploy_key_id";


pub const LIST_PATH: &str = "/deployments";


pub const DETAIL_PATH: &str = "/deployments/{name}";


pub const ADVANCE_PATH: &str = "/deployments/{name}/advance";


pub const REFRESH_PATH: &str = "/deployments/{name}/refresh";


/// The rows one tenant may hold: above one full file of 64 deployments of 1 024 devices. Rows are never pruned.
pub const MAX_RUN_ROWS_PER_TENANT: i64 = 100_000;


/// The deployment orders one agent may hold without an outcome, far below the 900 sensitive orders it shares with updates, policies and shells.
pub const MAX_UNCONFIRMED_DEPLOYMENTS_PER_AGENT: i64 = 32;


pub const STATE_NOT_ISSUED: &str = "not_issued";


pub const STATE_FAILED: &str = "failed";


/// A failed device below the failure limit: its wave never ends, so the next one never opens.
pub const WORD_WAITING_ON_FAILURE: &str = "waiting_on_failure";


pub const BAD_REQUEST: Refusal = Refusal {
    status: StatusCode::BAD_REQUEST,
    code: "bad_request",
    message: "the request is malformed",
};


pub const NOT_FOUND: Refusal = Refusal {
    status: StatusCode::NOT_FOUND,
    code: "deployment_not_found",
    message: "no such deployment",
};


pub const NOT_LOADED: Refusal = Refusal {
    status: StatusCode::SERVICE_UNAVAILABLE,
    code: "deployments_not_loaded",
    message: "no valid deployment file is loaded",
};


pub const TENANT_MISMATCH: Refusal = Refusal {
    status: StatusCode::SERVICE_UNAVAILABLE,
    code: "deployment_tenant_mismatch",
    message: "the deployment file belongs to another tenant",
};


pub const DIGEST_CHANGED: Refusal = Refusal {
    status: StatusCode::CONFLICT,
    code: "digest_changed",
    message: "the deployment changed since it was shown",
};


pub const INVALID_DEVICE: Refusal = Refusal {
    status: StatusCode::SERVICE_UNAVAILABLE,
    code: "invalid_device",
    message: "the deployment names a device no order can reach",
};


pub const STEP_UP_UNAVAILABLE: Refusal = Refusal {
    status: StatusCode::SERVICE_UNAVAILABLE,
    code: "step_up_unavailable",
    message: "a deployment needs a passkey confirmation, which this login mode does not offer",
};


pub const REQUEST_NOT_AVAILABLE: Refusal = Refusal {
    status: StatusCode::NOT_FOUND,
    code: "request_not_available",
    message: "no such pending deployment request",
};


pub const REQUEST_MISMATCH: Refusal = Refusal {
    status: StatusCode::FORBIDDEN,
    code: "request_mismatch",
    message: "the request was confirmed for another deployment or another digest",
};


pub const STOPPED: Refusal = Refusal {
    status: StatusCode::CONFLICT,
    code: "deployment_stopped",
    message: "a device of this deployment failed: it starts again only with a changed value in its entry of the file",
};


/// Fixed text: the detail page names the machines.
pub const NO_MACHINE_PRESENT: Refusal = Refusal {
    status: StatusCode::CONFLICT,
    code: "no_machine_present",
    message: "no machine to order was heard from in the last two minutes: nothing was ordered and the confirmation is not used, but a later press may ask for the passkey again",
};


pub const PRESENCE_UNAVAILABLE: Refusal = Refusal {
    status: StatusCode::SERVICE_UNAVAILABLE,
    code: "presence_unavailable",
    message: "which machines are there cannot be read now: nothing was ordered and the confirmation is not used, but a later press may ask for the passkey again",
};


pub const ADVANCE_TOO_SLOW: Refusal = Refusal {
    status: StatusCode::SERVICE_UNAVAILABLE,
    code: "advance_too_slow",
    message: "the reads before the first order took too long: nothing was ordered and the confirmation is not used, but a later press may ask for the passkey again",
};


/// How long the detail page waits for the last heartbeats; without them it is still a page.
pub const PAGE_PRESENCE_WAIT: Duration = Duration::from_secs(2);


pub const PRESENCE_READ: &str = "ok";


pub const PRESENCE_NOT_READ: &str = "unavailable";


pub const RUN_ROWS_FULL: Refusal = Refusal {
    status: StatusCode::SERVICE_UNAVAILABLE,
    code: "run_rows_full",
    message: "the deployment register is full; some devices may already have their order",
};


pub const ROWS_OVER_BOUND: Refusal = Refusal {
    status: StatusCode::SERVICE_UNAVAILABLE,
    code: "rows_over_bound",
    message: "the deployment holds more rows than a file can name",
};


pub const UNAVAILABLE: Refusal = Refusal {
    status: StatusCode::SERVICE_UNAVAILABLE,
    code: "deployments_unavailable",
    message: "the deployment register is unavailable, retry later",
};


pub const STORED_VALUE: Refusal = Refusal {
    status: StatusCode::INTERNAL_SERVER_ERROR,
    code: "stored_value",
    message: "a stored value is refused",
};


pub const INTERNAL: Refusal = Refusal {
    status: StatusCode::INTERNAL_SERVER_ERROR,
    code: "internal",
    message: "the request cannot be handled",
};


/// The settings read at start; the seed and its key id are read by the commands module and required here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeploymentsFiles {
    pub deployments: PathBuf,
}


/// The live file, and the commands runtime that signs and publishes with its deploy pair.
#[derive(Clone)]
pub struct DeploymentsRuntime {
    pub file: Arc<ReloadEngine<LoadedDeployments>>,
    pub commands: CommandsRuntime,
}


/// Why a deployment does not move on, and the machine whose failure holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hold {
    pub word: &'static str,
    pub device: String,
}


/// What the routes work through; a test replaces the file, the store, the issuer and the two readers of the events.
#[derive(Clone)]
pub struct DeploymentsBackend {
    pub file: DeployFileFn,
    pub read: ReadStoreFn,
    pub advance: AdvanceToolsFn,
    pub outcomes: DeployOutcomes,
    pub agents: AgentsSource,
}


/// The devices of one deployment by state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct DeploymentSummary {
    pub name: String,
    /// The first 12 characters of the entry digest
    pub digest: String,
    pub counts: BTreeMap<String, u64>,
    #[schema(value_type = Option<String>)]
    pub stopped: Option<&'static str>,
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct DeploymentListView {
    pub deployments: Vec<DeploymentSummary>,
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct DeviceView {
    pub device: String,
    #[schema(value_type = String)]
    pub state: &'static str,
    pub reason: Option<String>,
    /// Last heartbeat (RFC 3339, UTC) of a machine with no order yet. Null: it has a row, it was not heard in 24 hours, or `presence` is `unavailable`
    pub last_seen: Option<String>,
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct WaveView {
    pub soak_seconds: u32,
    pub devices: Vec<DeviceView>,
}


/// Every value the digest covers, from the one read of the file that gave the digest, with the stored state of each device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct DeploymentView {
    pub name: String,
    /// The full entry digest: what an advance must send back
    pub digest: String,
    #[schema(value_type = String)]
    pub manager: &'static str,
    pub package: String,
    pub version: String,
    pub service: Option<String>,
    pub settle_seconds: u32,
    pub stop_after_failures: usize,
    pub waves: Vec<WaveView>,
    #[schema(value_type = Option<String>)]
    pub stopped: Option<&'static str>,
    /// The machine whose failure holds the deployment
    pub stopped_by: Option<String>,
    /// `ok`, or `unavailable` when the last heartbeats could not be read: `held_by` and `last_seen` then say nothing
    #[schema(value_type = String)]
    pub presence: &'static str,
    /// The machines an advance would order now and that were not heard from in the last two minutes: off, or busy with an installation. The next wave waits for them
    pub held_by: Vec<String>,
}


#[derive(OpenApi)]
#[openapi(
    paths(list_endpoint, detail_endpoint, advance_endpoint, refresh_endpoint),
    components(schemas(
        AdvanceBody,
        AdvanceView,
        FailedDevice,
        RefreshView,
        SettleReport,
        DeploymentListView,
        DeploymentSummary,
        DeploymentView,
        WaveView,
        DeviceView
    ))
)]
pub struct DeploymentsDoc;


/// The module needs `commands` (the signer and the publisher), `remote_shell` (the request and its confirmation) and `events` (the reader of the outcomes), then each of its settings and the one of the reader, named when missing.
pub fn deployments_files_of(settings: &SettingsMap, modules: &[Module]) -> Result<Option<DeploymentsFiles>, PlatformError> {
    if modules.contains(&Module::Deployments) {
        modules
            .contains(&Module::Commands)
            .then_some(())
            .ok_or(PlatformError::DeploymentsNeedCommands)?;
        modules
            .contains(&Module::RemoteShell)
            .then_some(())
            .ok_or(PlatformError::DeploymentsNeedShell)?;
        modules
            .contains(&Module::Events)
            .then_some(())
            .ok_or(PlatformError::DeploymentsNeedEvents)?;
        let value_of = |key: &'static str| settings.get(key).ok_or(PlatformError::MissingDeploymentsSetting(key));
        let deployments = PathBuf::from(value_of(SETTING_DEPLOYMENTS_FILE)?);
        value_of(SETTING_DEPLOY_SEED_FILE)?;
        value_of(SETTING_DEPLOY_KEY_ID)?;
        value_of(SETTING_EVENTS_SETTINGS)?;
        Ok(Some(DeploymentsFiles { deployments }))
    } else {
        Ok(None)
    }
}


/// The engine opens empty: the audit log is not open yet, so the first file is taken by `deployments_startup`.
pub fn open_deployments(
    files: &DeploymentsFiles,
    commands: &CommandsRuntime,
    tenant: &str,
    module: &str,
    listener: &SharedListener,
) -> DeploymentsRuntime {
    DeploymentsRuntime {
        file: Arc::new(open_deployments_engine(
            files.deployments.clone(),
            module_audit(listener.clone()),
            context_of(tenant, module, &files.deployments),
        )),
        commands: commands.clone(),
    }
}


/// Runs once the audit log is open and before the first request: the first file is an audited reload like every later one, no file is one INFO.
pub fn deployments_startup(runtime: &DeploymentsRuntime) -> StartupReloadFn {
    let engine = Arc::clone(&runtime.file);
    Box::new(move || {
        load_at_start(&engine).unwrap_or_else(|| {
            tracing::info!("no deployments file, none loaded");
            ReloadOutcome::Unchanged
        })
    })
}


/// The process audit log, with the keys an advance declares.
pub fn append_advance(app: &SharedState, entry: NewEntry) -> Result<(), agent_command::types::BoxError> {
    append_declared(&app.audit, entry, &ADVANCE_DECLARED_KEYS)
        .map(|_record| ())
        .map_err(agent_command::types::BoxError::from)
}


pub fn store_refusal(error: &StoreError) -> Refusal {
    let category = error.to_string();
    tracing::warn!(category, "deployment register refused");
    match error {
        StoreError::Lease(alerts::error::StoreError::Busy) => POOL_FULL,
        StoreError::BadRow { .. } | StoreError::StoredValue { .. } => STORED_VALUE,
        _ => UNAVAILABLE,
    }
}


/// One snapshot of the file, of this tenant.
pub fn file_of(backend: &DeploymentsBackend, tenant: &str) -> Result<DeploymentFile, Refusal> {
    let loaded = (backend.file)();
    let file = loaded.as_ref().as_ref().ok_or(NOT_LOADED)?;
    (file.tenant == tenant).then(|| file.clone()).ok_or(TENANT_MISMATCH)
}


pub fn entry_of(file: &DeploymentFile, name: &str) -> Result<Deployment, Refusal> {
    file.deployments.iter().find(|entry| entry.name == name).cloned().ok_or(NOT_FOUND)
}


/// A name of letters, digits and `-` only that is not of the grammar names no deployment; anything else is no name at all.
pub fn name_of(path: Result<UrlPath<String>, PathRejection>) -> Result<String, Refusal> {
    let UrlPath(name) = path.map_err(|_rejection| BAD_REQUEST)?;
    let shaped = name.chars().all(|character| character.is_ascii_alphanumeric() || character == '-');
    if valid_deployment_name(&name) {
        Ok(name)
    } else if shaped {
        Err(NOT_FOUND)
    } else {
        Err(BAD_REQUEST)
    }
}


/// The rows of the run, at most the devices one deployment may name.
pub async fn run_devices(store: &SharedStore, key: &RunKey) -> Result<Vec<RunRow>, Refusal> {
    read_run(store, key).await.map_err(|error| store_refusal(&error))?.ok_or(ROWS_OVER_BOUND)
}


/// One status per device of the entry, `NotIssued` written out; a row for a device the entry does not name is refused.
pub fn device_runs(entry: &Deployment, rows: &[RunRow]) -> Result<Vec<DeviceRun>, Refusal> {
    let states: BTreeMap<&str, &RunState> = rows.iter().map(|row| (row.device.as_str(), &row.state)).collect();
    let runs: Vec<DeviceRun> = entry
        .waves
        .iter()
        .flat_map(|wave| wave.devices.iter())
        .map(|device| DeviceRun {
            tenant: entry.tenant.clone(),
            device: device.clone(),
            status: states.get(device.as_str()).map_or(DeviceStatus::NotIssued, |state| status_of(state)),
        })
        .collect();
    let issued = runs.iter().filter(|run| run.status != DeviceStatus::NotIssued).count();
    (issued == rows.len()).then_some(runs).ok_or(STORED_VALUE)
}


/// The failed devices of these waves in file order, with the reason the wave decision reads.
pub fn failures_of(waves: &[Wave], rows: &[RunRow]) -> Vec<(String, FailureReason)> {
    let reasons: BTreeMap<&str, FailureReason> = rows
        .iter()
        .filter_map(|row| match &row.state {
            RunState::Failed { reason } => Some((row.device.as_str(), reason_of(reason))),
            _ => None,
        })
        .collect();
    waves
        .iter()
        .flat_map(|wave| wave.devices.iter())
        .filter_map(|device| reasons.get(device.as_str()).map(|reason| (device.clone(), *reason)))
        .collect()
}


/// The word of a failure that stops at once, whatever the limit.
pub fn stop_word(reason: FailureReason) -> Option<&'static str> {
    match reason {
        FailureReason::RollbackFailed => Some(ROLLBACK_FAILED),
        FailureReason::Interrupted => Some(INTERRUPTED),
        FailureReason::ProtectedPackageLost => Some(PROTECTED_PACKAGE_LOST),
        FailureReason::Other => None,
    }
}


/// The stop of the wave decision (`halt_of` of `patch-rollout`) with its machine: the first failure that stops at once, else the one past the limit.
pub fn stopper_of(entry: &Deployment, rows: &[RunRow]) -> Option<Hold> {
    let failures = failures_of(&entry.waves, rows);
    failures
        .iter()
        .find_map(|(device, reason)| stop_word(*reason).map(|word| (word, device)))
        .or_else(|| {
            failures
                .get(entry.stop_after_failures)
                .map(|(device, _reason)| (TOO_MANY_FAILURES, device))
        })
        .map(|(word, device)| Hold {
            word,
            device: device.clone(),
        })
}


/// Why nothing but a changed entry moves this deployment on: a stop, or a wave that waits on a failed device.
pub fn hold_of(entry: &Deployment, decision: &Decision, rows: &[RunRow]) -> Option<Hold> {
    match decision {
        Decision::Stopped { .. } => stopper_of(entry, rows),
        Decision::Waiting { wave } => entry
            .waves
            .get(*wave..=*wave)
            .and_then(|held| failures_of(held, rows).into_iter().next())
            .map(|(device, _reason)| Hold {
                word: WORD_WAITING_ON_FAILURE,
                device,
            }),
        _ => None,
    }
}


/// The stop of a list line, from its counts alone: a failure that stops at once, else more failures than the limit.
pub fn stop_of_counts(counts: &[StateCount], stop_after_failures: usize) -> Option<&'static str> {
    let reasons: Vec<(FailureReason, u64)> = counts
        .iter()
        .filter_map(|group| group.reason.as_deref().map(|word| (reason_of(word), group.count)))
        .collect();
    let failures: u64 = reasons.iter().map(|(_reason, count)| *count).sum();
    reasons
        .iter()
        .find_map(|(reason, _count)| stop_word(*reason))
        .or_else(|| (usize::try_from(failures).unwrap_or(usize::MAX) > stop_after_failures).then_some(TOO_MANY_FAILURES))
}


pub fn summary_of(entry: &Deployment, counts: &[StateCount]) -> DeploymentSummary {
    let devices: usize = entry.waves.iter().map(|wave| wave.devices.len()).sum();
    let mut states: BTreeMap<String, u64> = BTreeMap::new();
    for group in counts {
        *states.entry(group.state.clone()).or_default() += group.count;
    }
    let issued: u64 = states.values().sum();
    states.insert(
        STATE_NOT_ISSUED.to_owned(),
        u64::try_from(devices).unwrap_or(u64::MAX).saturating_sub(issued),
    );
    DeploymentSummary {
        name: entry.name.clone(),
        digest: prefix_of(&entry.entry_digest),
        counts: states,
        stopped: stop_of_counts(counts, entry.stop_after_failures),
    }
}


pub fn device_view(device: &str, state: Option<&RunState>, heard: Option<&HeardTimes>) -> DeviceView {
    let (word, reason) = match state {
        None => (STATE_NOT_ISSUED, None),
        Some(RunState::Issuing { .. }) => ("issuing", None),
        Some(RunState::Issued { .. }) => ("issued", None),
        Some(RunState::Succeeded { .. }) => ("succeeded", None),
        Some(RunState::Failed { reason }) => (STATE_FAILED, Some(reason.clone())),
    };
    DeviceView {
        device: device.to_owned(),
        state: word,
        reason,
        last_seen: heard
            .filter(|_times| state.is_none())
            .and_then(|times| times.get(device))
            .map(|(shown, _seen_ms)| shown.clone()),
    }
}


/// The platform's clock in the unit of the heartbeats, to the second.
pub fn millis_of(now: OffsetDateTime) -> i64 {
    now.unix_timestamp().saturating_mul(MILLIS_PER_SECOND)
}


/// Each machine of the list with its last heartbeat, as shown and in milliseconds.
pub fn heard_times(view: AgentsView) -> Result<HeardTimes, EventsError> {
    let refusals = Rfc3339Refusals::default();
    view.agents
        .into_iter()
        .map(|seen| {
            let at = parse_rfc3339(&seen.last_seen, &refusals).map_err(|_source| EventsError::Malformed)?;
            Ok((seen.agent, (seen.last_seen, millis_of(at))))
        })
        .collect()
}


/// The one read of the page, for `PAGE_PRESENCE_WAIT` at most; none when it fails, never an empty answer. A read cut here ends by the same wait, which it was given.
pub async fn page_heard(source: &AgentsSource, scope: TenantScope, now: OffsetDateTime) -> Option<HeardTimes> {
    timeout(PAGE_PRESENCE_WAIT, heard_agents(source, scope, millis_of(now), PAGE_PRESENCE_WAIT))
        .await
        .unwrap_or(Err(EventsError::Unavailable))
        .and_then(heard_times)
        .map_err(|error| {
            let category = error_category(&error);
            tracing::warn!(category, "a deployment page without its last heartbeats");
        })
        .ok()
}


/// The machines of the decision itself that are not there, by the rule of `presence_of`: a stopped, soaking, waiting or complete deployment waits for nobody.
pub fn held_by(decision: &Decision, heard: Option<&HeardTimes>, now: OffsetDateTime) -> Vec<String> {
    match (decision, heard) {
        (Decision::Issue { devices, .. }, Some(times)) => devices
            .iter()
            .filter(|device| {
                times
                    .get(*device)
                    .is_none_or(|(_shown, seen_ms)| presence_at(*seen_ms, millis_of(now)) == Presence::NotHeard)
            })
            .cloned()
            .collect(),
        _ => Vec::new(),
    }
}


pub fn detail_of(entry: &Deployment, rows: &[RunRow], now: OffsetDateTime, heard: Option<&HeardTimes>) -> Result<DeploymentView, Refusal> {
    let runs = device_runs(entry, rows)?;
    let decision = next_devices(entry, &runs, now).map_err(|error| {
        tracing::error!(%error, "deployment runs refused");
        INTERNAL
    })?;
    let states: BTreeMap<&str, &RunState> = rows.iter().map(|row| (row.device.as_str(), &row.state)).collect();
    let hold = hold_of(entry, &decision, rows);
    Ok(DeploymentView {
        name: entry.name.clone(),
        digest: entry.entry_digest.clone(),
        manager: manager_word(entry.manager),
        package: entry.package.clone(),
        version: entry.version.clone(),
        service: entry.service.clone(),
        settle_seconds: entry.settle_seconds,
        stop_after_failures: entry.stop_after_failures,
        waves: entry
            .waves
            .iter()
            .map(|wave| WaveView {
                soak_seconds: wave.soak_seconds,
                devices: wave
                    .devices
                    .iter()
                    .map(|device| device_view(device, states.get(device.as_str()).copied(), heard))
                    .collect(),
            })
            .collect(),
        stopped: hold.as_ref().map(|held| held.word),
        stopped_by: hold.map(|held| held.device),
        presence: heard.map_or(PRESENCE_NOT_READ, |_times| PRESENCE_READ),
        held_by: held_by(&decision, heard, now),
    })
}


/// The refusal of an advance; one that a failure causes names its machine and its word.
pub fn advance_answer(outcome: Result<AdvanceView, Denied>) -> Response {
    match outcome {
        Ok(view) => Json(view).into_response(),
        Err(Denied {
            refusal,
            reason,
            stopped_by: Some(machine),
        }) => {
            let error = ErrorDetail {
                code: refusal.code.to_owned(),
                message: format!("{} ({machine}: {reason})", refusal.message),
            };
            (refusal.status, Json(ErrorBody { error })).into_response()
        }
        Err(denied) => refusal_response(&denied.refusal),
    }
}


pub fn no_query(query: Option<String>) -> Result<(), Refusal> {
    query.map_or(Ok(()), |_text| Err(BAD_REQUEST))
}


/// One statement per deployment of the file, on one connection.
pub async fn list_flow(backend: DeploymentsBackend, tenant: String, query: Option<String>) -> Result<DeploymentListView, Refusal> {
    no_query(query)?;
    let file = file_of(&backend, &tenant)?;
    let scope = tenant_scope(&tenant).map_err(|_refused| INTERNAL)?;
    let store = (backend.read)().await.map_err(|error| store_refusal(&error))?;
    let mut deployments = Vec::with_capacity(file.deployments.len());
    for entry in &file.deployments {
        let key = RunKey {
            scope: scope.clone(),
            deployment: entry.name.clone(),
            digest: entry.entry_digest.clone(),
        };
        let counts = read_counts(&store, &key).await.map_err(|error| store_refusal(&error))?;
        deployments.push(summary_of(entry, &counts));
    }
    Ok(DeploymentListView { deployments })
}


/// The rows of one page, on one connection that goes back to the pool before anything else is asked.
pub async fn page_rows(backend: &DeploymentsBackend, key: &RunKey) -> Result<Vec<RunRow>, Refusal> {
    let store = (backend.read)().await.map_err(|error| store_refusal(&error))?;
    run_devices(&store, key).await
}


pub async fn detail_flow(
    backend: DeploymentsBackend,
    app: SharedState,
    tenant: String,
    name: Result<String, Refusal>,
    query: Option<String>,
) -> Result<DeploymentView, Refusal> {
    let wanted = name?;
    no_query(query)?;
    let entry = entry_of(&file_of(&backend, &tenant)?, &wanted)?;
    let key = RunKey {
        scope: tenant_scope(&tenant).map_err(|_refused| INTERNAL)?,
        deployment: entry.name.clone(),
        digest: entry.entry_digest.clone(),
    };
    let rows = page_rows(&backend, &key).await?;
    let now = (app.clock)();
    let heard = page_heard(&backend.agents, key.scope, now).await;
    detail_of(&entry, &rows, now, heard.as_ref())
}


pub fn answer<View: Serialize>(outcome: Result<View, Refusal>) -> Response {
    match outcome {
        Ok(view) => Json(view).into_response(),
        Err(refusal) => refusal_response(&refusal),
    }
}


#[utoipa::path(
    get,
    path = "/deployments",
    security(("bearer" = [])),
    responses(
        (status = 200, description = "Every deployment of the file with its devices by state", body = DeploymentListView),
        (status = 400, description = "`bad_request`: a query string", body = ErrorBody),
        (status = 401, description = "No valid session", body = ErrorBody),
        (status = 403, description = "Permission denied", body = ErrorBody),
        (status = 429, description = "`too_many_requests`: the pool is full", body = ErrorBody),
        (status = 500, description = "`stored_value`: a stored row is refused", body = ErrorBody),
        (status = 503, description = "`deployments_not_loaded`, `deployment_tenant_mismatch` or `deployments_unavailable`", body = ErrorBody)
    )
)]
pub async fn list_endpoint(
    Extension(identity): Extension<Arc<ApiIdentity>>,
    Extension(backend): Extension<DeploymentsBackend>,
    RawQuery(query): RawQuery,
) -> Response {
    let tenant = identity.tenant.clone();
    finished(tokio::spawn(async move { answer(list_flow(backend, tenant, query).await) }).await)
}


#[utoipa::path(
    get,
    path = "/deployments/{name}",
    params(("name" = String, Path, description = "The deployment name of the file")),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "Every value the digest covers and the stored state of each device; `held_by` names the machines the open wave waits for. When the last heartbeats cannot be read within two seconds the page is still a 200, with `presence` `unavailable`", body = DeploymentView),
        (status = 400, description = "`bad_request`: not a name, or a query string", body = ErrorBody),
        (status = 401, description = "No valid session", body = ErrorBody),
        (status = 403, description = "Permission denied", body = ErrorBody),
        (status = 404, description = "`deployment_not_found`", body = ErrorBody),
        (status = 429, description = "`too_many_requests`: the pool is full", body = ErrorBody),
        (status = 500, description = "`stored_value`: a stored row is refused", body = ErrorBody),
        (status = 503, description = "`deployments_not_loaded`, `deployment_tenant_mismatch`, `rows_over_bound` or `deployments_unavailable`", body = ErrorBody)
    )
)]
pub async fn detail_endpoint(
    State(app): State<SharedState>,
    Extension(identity): Extension<Arc<ApiIdentity>>,
    Extension(backend): Extension<DeploymentsBackend>,
    path: Result<UrlPath<String>, PathRejection>,
    RawQuery(query): RawQuery,
) -> Response {
    let tenant = identity.tenant.clone();
    let name = name_of(path);
    finished(tokio::spawn(async move { answer(detail_flow(backend, app, tenant, name, query).await) }).await)
}


pub fn caller_of(app: SharedState, identity: Arc<ApiIdentity>, session: (Extension<RequestId>, Extension<Authenticated>)) -> Caller {
    let (Extension(request_id), Extension(authenticated)) = session;
    Caller {
        app,
        identity,
        request_id: request_id.0,
        user: authenticated.user,
        append: append_advance,
        note: Vec::new(),
    }
}


#[utoipa::path(
    post,
    path = "/deployments/{name}/advance",
    params(("name" = String, Path, description = "The deployment name of the file")),
    request_body(content = AdvanceBody, content_type = "application/json"),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "The confirmation is used; first what the devices reported on earlier orders (`settled_succeeded`, `settled_failed` and the counts), then what was ordered, deferred, already taken or failed, device by device. `absent` names the machines not heard from in the last two minutes (off, or busy with an installation): no order and no failure, the next advance asks again. `stopped` says why the rest was deferred: the word of a failure with its machine in `stopped_by`, `digest_changed` when the entry changed in the file meanwhile, `permission_removed` when the caller lost the right. Every other status but `run_rows_full` and `internal` means that this call ordered nothing", body = AdvanceView),
        (status = 400, description = "`bad_request`: not a name, a malformed body or a query string; nothing ordered", body = ErrorBody),
        (status = 401, description = "No valid session; nothing ordered", body = ErrorBody),
        (status = 403, description = "Permission denied, `mfa_missing`, `mfa_not_fresh`, `mfa_expired`, another `mfa_` code or `request_mismatch`; nothing ordered", body = ErrorBody),
        (status = 404, description = "`deployment_not_found` or `request_not_available`; nothing ordered by this call", body = ErrorBody),
        (status = 409, description = "`digest_changed`, or `deployment_stopped`: a failed device holds it until its entry changes, one whose failure this call has just read included, and the message names it; or `no_machine_present`: every machine to order is absent, or the heartbeats do not arrive; nothing ordered", body = ErrorBody),
        (status = 413, description = "`payload_too_large`: body over 1 KiB; nothing ordered", body = ErrorBody),
        (status = 429, description = "`too_many_requests`: the pool is full; nothing ordered", body = ErrorBody),
        (status = 500, description = "`stored_value`: nothing ordered. `internal`: unknown, read the deployment", body = ErrorBody),
        (status = 503, description = "`step_up_unavailable`, `deployments_not_loaded`, `deployment_tenant_mismatch`, `invalid_device`, `rows_over_bound`, `deployments_unavailable`, `presence_unavailable` or `advance_too_slow`: nothing ordered. `run_rows_full`: some devices may have their order", body = ErrorBody)
    )
)]
pub async fn advance_endpoint(
    State(app): State<SharedState>,
    Extension(identity): Extension<Arc<ApiIdentity>>,
    session: (Extension<RequestId>, Extension<Authenticated>),
    Extension(backend): Extension<DeploymentsBackend>,
    path: Result<UrlPath<String>, PathRejection>,
    RawQuery(query): RawQuery,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let caller = caller_of(app, identity, session);
    let asked = body_bytes(query, body).and_then(|bytes| parse_advance(&bytes));
    finished(tokio::spawn(async move { advance_answer(run_advance(caller, backend, name_of(path), asked).await) }).await)
}


#[utoipa::path(
    post,
    path = "/deployments/{name}/refresh",
    params(("name" = String, Path, description = "The deployment name of the file")),
    request_body(content = (), description = "Empty: any byte is refused"),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "What the devices reported on the orders already given, now stored. Orders nothing and needs no confirmation: opening the next wave takes an advance", body = RefreshView),
        (status = 400, description = "`bad_request`: not a name, a body or a query string", body = ErrorBody),
        (status = 401, description = "No valid session", body = ErrorBody),
        (status = 403, description = "Permission denied", body = ErrorBody),
        (status = 404, description = "`deployment_not_found`", body = ErrorBody),
        (status = 413, description = "`payload_too_large`: body over 1 KiB", body = ErrorBody),
        (status = 429, description = "`too_many_requests`: the pool is full", body = ErrorBody),
        (status = 500, description = "`stored_value`: a stored row is refused; `internal`: unknown, read the deployment", body = ErrorBody),
        (status = 503, description = "`deployments_not_loaded`, `deployment_tenant_mismatch` or `deployments_unavailable`: some outcomes may be stored already", body = ErrorBody)
    )
)]
pub async fn refresh_endpoint(
    State(app): State<SharedState>,
    Extension(identity): Extension<Arc<ApiIdentity>>,
    session: (Extension<RequestId>, Extension<Authenticated>),
    Extension(backend): Extension<DeploymentsBackend>,
    path: Result<UrlPath<String>, PathRejection>,
    RawQuery(query): RawQuery,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let caller = caller_of(app, identity, session);
    let empty = body_bytes(query, body).and_then(|bytes| bytes.is_empty().then_some(()).ok_or(BAD_REQUEST));
    finished(tokio::spawn(async move { answer(run_refresh(caller, backend, name_of(path), empty).await) }).await)
}


/// Signs and publishes one deployment order on its own lease with the live deploy pair; a failure after the audit record gets its own record.
pub async fn issue_deployment(state: Arc<CommandsState>, caller: Caller, device: String, action: IssueAction) -> Result<Issued, IssueError> {
    let writer = Caller {
        append: state.runtime.append,
        ..caller
    };
    let held = lease(&state.engine, &state.permits)
        .await
        .map_err(|error| IssueError::Hook(Box::new(error)))?;
    let slots = IssueSlots {
        deploy: slot_of(state.runtime.deploy.as_ref()),
        ..IssueSlots::default()
    };
    let request = IssueRequest {
        tenant: &writer.identity.tenant,
        agent_id: &device,
        action,
    };
    issue_leased(&writer, &state.runtime, &held, &slots, &request)
        .await
        .map_err(|(error, hooked)| {
            if let Some(issued) = hooked {
                audit_after_hook(&writer, &issued, &error);
            }
            error
        })
}


/// One connection for a whole read; it goes back to the pool with the last statement.
pub async fn leased_store(engine: Arc<ReloadEngine<PgSettings>>, permits: Arc<Semaphore>) -> Result<SharedStore, StoreError> {
    let held = Arc::new(lease(&engine, &permits).await.map_err(StoreError::from)?);
    Ok(Arc::new(move |scope, statement| {
        let own = Arc::clone(&held);
        Box::pin(async move { pg_execute(&own.client, own.deadline, scope, statement).await })
    }))
}


/// One advance takes one place of the pool until it ends, and opens its connections one at a time inside it: a full pool refuses it before anything, never in the middle.
pub fn advance_tools(commands: &CommandsRuntime, engine: &Arc<ReloadEngine<PgSettings>>, permits: &Arc<Semaphore>) -> Option<AdvanceTools> {
    let place = Arc::clone(permits).try_acquire_owned().ok()?;
    let own = Arc::new(Semaphore::new(1));
    let state = Arc::new(CommandsState {
        runtime: commands.clone(),
        engine: Arc::clone(engine),
        permits: Arc::clone(&own),
        agents: None,
    });
    Some(AdvanceTools {
        store: pg_store_fn(engine, &own),
        issue: Arc::new(move |caller, device, action| Box::pin(issue_deployment(Arc::clone(&state), caller, device, action))),
        caps: StartCaps {
            rows: MAX_RUN_ROWS_PER_TENANT,
            device: MAX_UNCONFIRMED_DEPLOYMENTS_PER_AGENT,
        },
        place,
    })
}


pub fn deployments_backend(
    runtime: &DeploymentsRuntime,
    engine: &Arc<ReloadEngine<PgSettings>>,
    permits: &Arc<Semaphore>,
    events: &EventsRuntime,
    reads: &Arc<Semaphore>,
) -> DeploymentsBackend {
    let file = Arc::clone(&runtime.file);
    let (read_engine, read_permits) = (Arc::clone(engine), Arc::clone(permits));
    let (commands, issue_engine, issue_permits) = (runtime.commands.clone(), Arc::clone(engine), Arc::clone(permits));
    DeploymentsBackend {
        file: Arc::new(move || current_config(&file)),
        read: Arc::new(move || Box::pin(leased_store(Arc::clone(&read_engine), Arc::clone(&read_permits)))),
        advance: Arc::new(move || advance_tools(&commands, &issue_engine, &issue_permits)),
        outcomes: DeployOutcomes {
            state: outcome_state(events, reads),
            turn: Arc::new(AtomicUsize::new(0)),
            late_turn: Arc::new(AtomicUsize::new(0)),
        },
        agents: agents_source(events, reads),
    }
}


pub fn deployments_router(backend: DeploymentsBackend) -> Router<SharedState> {
    Router::new()
        .route(LIST_PATH, get(list_endpoint))
        .route(DETAIL_PATH, get(detail_endpoint))
        .route(ADVANCE_PATH, post(advance_endpoint).layer(DefaultBodyLimit::max(BODY_LIMIT)))
        .route(REFRESH_PATH, post(refresh_endpoint).layer(DefaultBodyLimit::max(BODY_LIMIT)))
        .layer(Extension(backend))
}


/// `reads` is the pool of the events module: an outcome or a heartbeat read here and one on its own route count together.
pub fn deployments_mounted(
    runtime: &DeploymentsRuntime,
    engine: &Arc<ReloadEngine<PgSettings>>,
    permits: &Arc<Semaphore>,
    events: &EventsRuntime,
    reads: &Arc<Semaphore>,
) -> Router<SharedState> {
    deployments_router(deployments_backend(runtime, engine, permits, events, reads))
}


/// Among the built-in roles the administrator alone holds the two permissions. Sensitive, so every call is also an `api.request` record.
pub fn deployments_access() -> AccessTable {
    [
        ("GET", LIST_PATH, PERMISSION_DEPLOYMENT_READ),
        ("GET", DETAIL_PATH, PERMISSION_DEPLOYMENT_READ),
        ("POST", ADVANCE_PATH, PERMISSION_DEPLOYMENT_RUN),
        ("POST", REFRESH_PATH, PERMISSION_DEPLOYMENT_RUN),
    ]
    .into_iter()
    .map(|(method, path, permission)| {
        (
            route_key(method, path),
            Rule {
                requirement: Requirement::Permission(permission.to_owned()),
                sensitive: true,
            },
        )
    })
    .collect()
}


pub fn deployments_document() -> OpenApiDocument {
    DeploymentsDoc::openapi()
}
