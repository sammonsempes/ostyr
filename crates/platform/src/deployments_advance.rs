//! `POST /deployments/{name}/advance`: every check, then the one use of the confirmation, then one signed order per device of the next wave.
#![cfg(unix)]


use crate::agents::{presence_of, Presence};
use crate::commands::{audit_record, parse_json, publish_action, refusal_of, Caller, Refusal, ACTION_PUBLISH_UNCONFIRMED, INVALID_TARGET, POOL_FULL};
use crate::deployments::{
    entry_of, file_of, hold_of, millis_of, run_devices, stopper_of, store_refusal, DeploymentsBackend, Hold, ADVANCE_TOO_SLOW, BAD_REQUEST,
    DIGEST_CHANGED, INTERNAL, INVALID_DEVICE, NO_MACHINE_PRESENT, PRESENCE_UNAVAILABLE, REQUEST_MISMATCH, REQUEST_NOT_AVAILABLE, RUN_ROWS_FULL,
    STEP_UP_UNAVAILABLE, STOPPED,
};
use crate::deployments_outcome::{settle_parameters, settle_runs, SettleReport, Settling};
use crate::deployments_store::{
    interrupt_stale, mark_failed, mark_issued, start_run, OrderNumbers, RunKey, RunRow, RunState, Start, INTERRUPTED_ISSUE,
};
use axum::http::StatusCode;
use command_issue::error::IssueError;
use command_issue::issue::{IssueAction, Issued};
use command_issue::order::check_order_target;
use core_api::mfa_step_up::{key_of, mfa_proof_of, remove_proof, zitadel_of, StepUpCaller};
use core_api::state::roles_of;
use core_api::types::SharedState;
use core_audit::model::Outcome;
use core_auth::rbac::is_allowed;
use core_auth::types::RoleSet;
use core_pg::scope::{tenant_scope, TenantScope};
use patch_rollout::deploy::next_devices;
use patch_rollout::deploy_file::{manager_word, valid_device, NO_SERVICE};
use patch_rollout::types::{Decision, Deployment};
use remote_shell::command_request::valid_digest;
use remote_shell::deployment_request::{consume_deployment_request, read_deployment_request, DEPLOYMENT_TICKET};
use remote_shell::deployment_request_model::{DeploymentBinding, DeploymentRow};
use remote_shell::error::RequestError;
use remote_shell::open::{check_mfa, OpenRefusal, OpenRequest, MAX_CLOCK_SKEW_SECONDS, PERMISSION_DEPLOYMENT_RUN};
use remote_shell::open_api::mfa_of;
use remote_shell::policy::ValidatedPolicy;
use remote_shell::request::{valid_request_id, REQUEST_LIFETIME_SECONDS};
use remote_shell::request_model::RequestState;
use remote_shell::store_model::Statement;
use remote_shell::types::SharedStore;
use serde::{Deserialize, Serialize};
use std::time::Duration;
use tokio::time::Instant;
use utoipa::ToSchema;


pub const ACTION_ADVANCE: &str = "deployment.advance";


pub const ACTION_REFRESH: &str = "deployment.refresh";


/// The most devices one confirmation orders.
pub const MAX_ISSUE_PER_ADVANCE: usize = 64;


/// Once spent, no device but the first is started; the reads of earlier outcomes and of the heartbeats come first on the same clock; the worst case adds the one read or issue in flight.
pub const ADVANCE_BUDGET_SECONDS: u64 = 20;


/// How old a row may stay `issuing` before nobody can still own it: above two NATS deadlines at their ceiling and one statement at its ceiling.
pub const ISSUING_GRACE_SECONDS: i64 = 7_200;


/// The oldest passkey confirmation an advance takes; the default policy of `check_mfa` holds the same number.
pub const DEPLOY_MFA_MAX_AGE_SECONDS: u64 = 120;


pub const DIGEST_PREFIX_CHARS: usize = 12;


pub const WORD_WAITING: &str = "waiting";


pub const WORD_SOAKING: &str = "soaking";


pub const WORD_COMPLETE: &str = "complete";


pub const WORD_ROWS_FULL: &str = "run_rows_full";


pub const WORD_STORE_UNAVAILABLE: &str = "store_unavailable";


pub const WORD_AGENT_FULL: &str = "agent_unconfirmed_full";


pub const WORD_UNRECORDED: &str = "issue_unrecorded";


pub const WORD_UNCONFIRMED: &str = "publish_unconfirmed";


/// The caller lost `deployment.run` while the advance ran.
pub const WORD_PERMISSION_REMOVED: &str = "permission_removed";


pub const REASON_NO_REQUEST: &str = "no_request";


pub const REASON_OTHER_REQUESTER: &str = "other_requester";


pub const REASON_REQUEST_USED: &str = "request_used";


pub const REASON_REQUEST_EXPIRED: &str = "request_expired";


pub const REASON_OTHER_DEPLOYMENT: &str = "other_deployment";


pub const REASON_OTHER_DIGEST: &str = "other_digest";


pub const ADVANCE_DECLARED_KEYS: [&str; 25] = [
    "reason",
    "deployment",
    "deployment_request",
    "entry_digest",
    "file_digest",
    "manager",
    "package",
    "version",
    "service",
    "issued",
    "devices",
    "deferred",
    "absent",
    "failed",
    "already_taken",
    "stopped",
    "stopped_by",
    "settled_succeeded",
    "settled_failed",
    "waiting",
    "unread",
    "outcome_unreadable",
    "raced",
    "closed",
    "closed_orders",
];


#[derive(Debug, Clone, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AdvanceBody {
    /// The full entry digest shown by `GET /deployments/{name}`
    pub digest: String,
    /// The confirmed request of `POST /access-requests/deployment`
    pub request_id: String,
}


/// One device this call could not order, with its word.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct FailedDevice {
    pub device: String,
    #[schema(value_type = String)]
    pub reason: &'static str,
}


/// What one call did, device by device; `stopped` says why it ordered nothing more. `failed` holds the orders this call could not give, `settled_failed` the installs of earlier orders.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, ToSchema)]
pub struct AdvanceView {
    pub digest: String,
    pub issued: Vec<String>,
    pub deferred: Vec<String>,
    /// Not heard from in the last two minutes: off, or busy with an installation. No order, no row and no failure; the next advance asks again
    pub absent: Vec<String>,
    pub failed: Vec<FailedDevice>,
    pub already_taken: Vec<String>,
    #[schema(value_type = Option<String>)]
    pub stopped: Option<&'static str>,
    /// The machine whose failure stopped the rest
    pub stopped_by: Option<String>,
    #[serde(flatten)]
    pub settled: SettleReport,
}


/// What a refresh learnt; it orders nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, ToSchema)]
pub struct RefreshView {
    pub digest: String,
    #[serde(flatten)]
    pub settled: SettleReport,
}


/// A refusal before the confirmation is used, with the exact reason for the audit; the answer never tells more than its code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Denied {
    pub refusal: Refusal,
    pub reason: &'static str,
    /// The machine whose failure holds the deployment
    pub stopped_by: Option<String>,
}


/// The entry one call works on: one read of the file, its digests and its run key.
pub struct Target {
    pub file_digest: String,
    pub entry: Deployment,
    pub key: RunKey,
}


/// The next devices, or why there are none; `absent` are those of the wave that are not there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    pub devices: Vec<String>,
    pub absent: Vec<String>,
    pub word: Option<&'static str>,
}


pub fn denied(refusal: Refusal, reason: &'static str) -> Denied {
    Denied {
        refusal,
        reason,
        stopped_by: None,
    }
}


pub fn denied_as(refusal: Refusal) -> Denied {
    denied(refusal, refusal.code)
}


pub fn clock_seconds(app: &SharedState) -> i64 {
    (app.clock)().unix_timestamp()
}


/// Exactly one JSON object with the two fields, each of its grammar; an array of the same values is refused.
pub fn parse_advance(bytes: &[u8]) -> Result<AdvanceBody, Refusal> {
    bytes.trim_ascii_start().starts_with(b"{").then_some(()).ok_or(BAD_REQUEST)?;
    let body = parse_json::<AdvanceBody>(bytes)?;
    (valid_digest(&body.digest) && valid_request_id(&body.request_id))
        .then_some(body)
        .ok_or(BAD_REQUEST)
}


/// Without a passkey login no confirmation can exist: refused before any statement.
pub fn check_step_up_mode(app: &SharedState) -> Result<(), Denied> {
    app.oidc
        .load_full()
        .filter(|runtime| zitadel_of(runtime).is_ok())
        .map(|_passkey| ())
        .ok_or(denied_as(STEP_UP_UNAVAILABLE))
}


/// The live entry of this name, from one read of the file of the caller's tenant.
pub fn live_target(caller: &Caller, backend: &DeploymentsBackend, name: &str) -> Result<Target, Denied> {
    let tenant = &caller.identity.tenant;
    let scope = tenant_scope(tenant).map_err(|_refused| denied_as(INTERNAL))?;
    let file = file_of(backend, tenant).map_err(denied_as)?;
    let entry = entry_of(&file, name).map_err(denied_as)?;
    Ok(Target {
        file_digest: file.file_digest.clone(),
        key: RunKey {
            scope,
            deployment: entry.name.clone(),
            digest: entry.entry_digest.clone(),
        },
        entry,
    })
}


/// Every check that needs no statement: the passkey mode, the file, its tenant, the name, the digest and each device.
pub fn target_of(caller: &Caller, backend: &DeploymentsBackend, name: &str, digest: &str) -> Result<Target, Denied> {
    check_step_up_mode(&caller.app)?;
    let tenant = &caller.identity.tenant;
    let target = live_target(caller, backend, name)?;
    (target.key.digest == digest).then_some(()).ok_or(denied_as(DIGEST_CHANGED))?;
    target
        .entry
        .waves
        .iter()
        .flat_map(|wave| wave.devices.iter())
        .all(|device| valid_device(device) && check_order_target(tenant, device).is_ok())
        .then_some(())
        .ok_or(denied_as(INVALID_DEVICE))?;
    Ok(target)
}


/// Why this row cannot confirm this advance; the requester comes first, so another subject never learns a state.
pub fn request_fault(row: &DeploymentRow, user: &str, key: &RunKey, now: i64) -> Option<Denied> {
    let request = &row.request;
    let live = now.saturating_sub(request.created_at) < REQUEST_LIFETIME_SECONDS && request.created_at <= now.saturating_add(MAX_CLOCK_SKEW_SECONDS);
    if request.requester != user {
        Some(denied(REQUEST_NOT_AVAILABLE, REASON_OTHER_REQUESTER))
    } else if request.state != RequestState::Pending {
        Some(denied(REQUEST_NOT_AVAILABLE, REASON_REQUEST_USED))
    } else if !live {
        Some(denied(REQUEST_NOT_AVAILABLE, REASON_REQUEST_EXPIRED))
    } else if request.asset != key.deployment {
        Some(denied(REQUEST_MISMATCH, REASON_OTHER_DEPLOYMENT))
    } else if row.digest != key.digest {
        Some(denied(REQUEST_MISMATCH, REASON_OTHER_DIGEST))
    } else {
        None
    }
}


pub fn mfa_word(refusal: OpenRefusal) -> &'static str {
    match refusal {
        OpenRefusal::MfaOtherRequest => "mfa_other_request",
        OpenRefusal::MfaOtherTenant => "mfa_other_tenant",
        OpenRefusal::MfaOtherSubject => "mfa_other_subject",
        OpenRefusal::MfaNotFresh => "mfa_not_fresh",
        OpenRefusal::MfaExpired => "mfa_expired",
        _ => "mfa_missing",
    }
}


pub fn mfa_denied(refusal: OpenRefusal) -> Denied {
    denied_as(Refusal {
        status: StatusCode::FORBIDDEN,
        code: mfa_word(refusal),
        message: "a fresh passkey confirmation of this request is required",
    })
}


pub fn step_up_caller(caller: &Caller) -> StepUpCaller {
    StepUpCaller {
        tenant: caller.identity.tenant.clone(),
        user: caller.user.clone(),
        binding: None,
    }
}


/// The stored request and the passkey proof bound to it: the caller's own, pending, for this name and digest, confirmed after its creation and just now.
pub async fn check_confirmation(caller: &Caller, store: &SharedStore, key: &RunKey, request_id: &str) -> Result<(), Denied> {
    let mut exec = |bound: &TenantScope, statement: Statement| store(bound.clone(), statement);
    let row = read_deployment_request(&mut exec, &key.scope, request_id)
        .await
        .map_err(|error| denied_as(request_refusal(&error)))?
        .ok_or(denied(REQUEST_NOT_AVAILABLE, REASON_NO_REQUEST))?;
    let now = clock_seconds(&caller.app);
    request_fault(&row, &caller.user, key, now).map_or(Ok(()), Err)?;
    let proof = mfa_proof_of(&caller.app, &step_up_caller(caller), request_id).map(mfa_of);
    let request = OpenRequest {
        request_id: request_id.to_owned(),
        tenant: caller.identity.tenant.clone(),
        requester: caller.user.clone(),
        asset: key.deployment.clone(),
        ticket: DEPLOYMENT_TICKET.to_owned(),
        created_at: row.request.created_at,
    };
    check_mfa(&ValidatedPolicy::default(), &request, proof.as_ref(), now).map_err(mfa_denied)
}


pub fn request_refusal(error: &RequestError) -> Refusal {
    match error {
        RequestError::Store(store) => store_refusal(store),
        RequestError::NotAvailable => REQUEST_NOT_AVAILABLE,
        _ => INTERNAL,
    }
}


/// Uses the confirmation once, bound to the requester, the name and the digest; its proof is dropped with it.
pub async fn use_confirmation(caller: &Caller, store: &SharedStore, key: &RunKey, request_id: &str) -> Result<(), Denied> {
    let binding = DeploymentBinding {
        deployment: &key.deployment,
        digest: &key.digest,
    };
    let mut exec = |bound: &TenantScope, statement: Statement| store(bound.clone(), statement);
    consume_deployment_request(&mut exec, &key.scope, request_id, &caller.user, &binding, clock_seconds(&caller.app))
        .await
        .map_err(|error| match error {
            RequestError::NotAvailable => denied(REQUEST_NOT_AVAILABLE, REASON_REQUEST_USED),
            other => denied_as(request_refusal(&other)),
        })?;
    remove_proof(&caller.app, &key_of(&step_up_caller(caller), request_id));
    Ok(())
}


/// The stored rows, with each row left `issuing` past the grace failed first.
pub async fn settled_rows(store: &SharedStore, key: &RunKey, now: i64) -> Result<Vec<RunRow>, Refusal> {
    let rows = run_devices(store, key).await?;
    let before = now.saturating_sub(ISSUING_GRACE_SECONDS);
    let stale = rows
        .iter()
        .any(|row| matches!(row.state, RunState::Issuing { started_at } if started_at < before));
    let moved = if stale {
        interrupt_stale(store, key, before).await.map_err(|error| store_refusal(&error))?
    } else {
        Vec::new()
    };
    Ok(rows
        .into_iter()
        .map(|row| {
            if moved.contains(&row.device) {
                RunRow {
                    state: RunState::Failed {
                        reason: INTERRUPTED_ISSUE.to_owned(),
                    },
                    ..row
                }
            } else {
                row
            }
        })
        .collect())
}


/// What the wave decision allows now; a deployment held by a failed device is refused, and the refusal says how it starts again.
pub fn plan_of(entry: &Deployment, rows: &[RunRow], now: time::OffsetDateTime) -> Result<Plan, Denied> {
    let runs = crate::deployments::device_runs(entry, rows).map_err(denied_as)?;
    let decision = next_devices(entry, &runs, now).map_err(|error| {
        tracing::error!(%error, "deployment runs refused");
        denied_as(INTERNAL)
    })?;
    match (hold_of(entry, &decision, rows), decision) {
        (Some(hold), _) => Err(Denied {
            stopped_by: Some(hold.device),
            ..denied(STOPPED, hold.word)
        }),
        (None, Decision::Issue { devices, .. }) => Ok(Plan {
            devices,
            absent: Vec::new(),
            word: None,
        }),
        (None, Decision::Soaking { .. }) => Ok(empty_plan(WORD_SOAKING)),
        (None, Decision::Complete) => Ok(empty_plan(WORD_COMPLETE)),
        (None, _) => Ok(empty_plan(WORD_WAITING)),
    }
}


pub fn empty_plan(word: &'static str) -> Plan {
    Plan {
        devices: Vec::new(),
        absent: Vec::new(),
        word: Some(word),
    }
}


pub fn left_of_budget(started: Instant) -> Duration {
    Duration::from_secs(ADVANCE_BUDGET_SECONDS).saturating_sub(started.elapsed())
}


/// The plan without the machines that are not there, from one read of the heartbeats; an empty plan asks nothing. The caller holds its place of the pool and locks no row meanwhile.
pub async fn present_plan(caller: &Caller, backend: &DeploymentsBackend, key: &RunKey, plan: Plan, started: Instant) -> Result<Plan, Denied> {
    if plan.devices.is_empty() {
        Ok(plan)
    } else {
        let wait = left_of_budget(started);
        (!wait.is_zero()).then_some(()).ok_or(denied_as(ADVANCE_TOO_SLOW))?;
        let now_ms = millis_of((caller.app.clock)());
        let presence = presence_of(&backend.agents, key.scope.clone(), &plan.devices, now_ms, wait)
            .await
            .map_err(|error| {
                let cause = format!("{error:?}");
                tracing::warn!(cause, "the machines of a wave could not be asked for");
                denied_as(PRESENCE_UNAVAILABLE)
            })?;
        let (devices, absent): (Vec<String>, Vec<String>) = plan
            .devices
            .into_iter()
            .partition(|device| presence.get(device) == Some(&Presence::There));
        (!devices.is_empty()).then_some(()).ok_or(denied_as(NO_MACHINE_PRESENT))?;
        (!left_of_budget(started).is_zero()).then_some(()).ok_or(denied_as(ADVANCE_TOO_SLOW))?;
        Ok(Plan {
            devices,
            absent,
            word: plan.word,
        })
    }
}


/// The row word of a failed issue, and the order numbers when the order may have left all the same.
pub fn issue_failure(error: &IssueError) -> (&'static str, Option<OrderNumbers>) {
    match error {
        IssueError::Publish { issued, refusal } if publish_action(*refusal) == ACTION_PUBLISH_UNCONFIRMED => {
            (WORD_UNCONFIRMED, Some(numbers_of(issued)))
        }
        other => (refusal_of(other).code, None),
    }
}


pub fn numbers_of(issued: &Issued) -> OrderNumbers {
    OrderNumbers {
        sequence: issued.sequence,
        issued_at: issued.issued_at,
        expires_at: issued.expires_at,
    }
}


pub fn deploy_action(entry: &Deployment) -> IssueAction {
    IssueAction::DeployPackage {
        manager: entry.manager,
        package: entry.package.clone(),
        version: entry.version.clone(),
        service: entry.service.clone(),
        settle_seconds: entry.settle_seconds,
    }
}


pub fn fail(view: &mut AdvanceView, device: &str, reason: &'static str) {
    view.failed.push(FailedDevice {
        device: device.to_owned(),
        reason,
    });
}


/// Signs and publishes one order, then records what is known of it; no lock and no transaction is open while the order is on its way.
pub async fn order_device(caller: &Caller, tools: &AdvanceTools, target: &Target, device: &str, view: &mut AdvanceView) {
    let issued = (tools.issue)(caller.clone(), device.to_owned(), deploy_action(&target.entry)).await;
    match issued {
        Ok(order) => match mark_issued(&tools.store, &target.key, device, &numbers_of(&order)).await {
            Ok(true) => view.issued.push(device.to_owned()),
            other => {
                let outcome = format!("{other:?}");
                tracing::error!(outcome, "a deployment order left and its row was not updated");
                fail(view, device, WORD_UNRECORDED);
                stop(view, WORD_UNRECORDED, Some(device.to_owned()));
            }
        },
        Err(error) => {
            let (word, numbers) = issue_failure(&error);
            tracing::warn!(%error, word, "a deployment order failed");
            let recorded = mark_failed(&tools.store, &target.key, device, word, numbers.as_ref()).await;
            if !matches!(recorded, Ok(true)) {
                let outcome = format!("{recorded:?}");
                tracing::error!(outcome, "a failed deployment order was not recorded");
            }
            fail(view, device, word);
            stop(view, word, Some(device.to_owned()));
        }
    }
}


pub fn stop(view: &mut AdvanceView, word: &'static str, machine: Option<String>) {
    view.stopped = Some(word);
    view.stopped_by = machine;
}


/// This device gets no order, and none after it.
pub fn defer_rest(view: &mut AdvanceView, device: &str, word: &'static str, machine: Option<String>) {
    view.deferred.push(device.to_owned());
    stop(view, word, machine);
}


/// The stop another call has stored since the wave was planned; rows that cannot be read never hide that there is one.
pub async fn stored_stop(store: &SharedStore, target: &Target) -> (&'static str, Option<String>) {
    let rows = run_devices(store, &target.key).await.unwrap_or_else(|refusal| {
        tracing::warn!(code = refusal.code, "the failure that stopped a deployment could not be read");
        Vec::new()
    });
    stopper_of(&target.entry, &rows).map_or((STOPPED.code, None), |Hold { word, device }| (word, Some(device)))
}


/// Why no further order may leave, read again before each one: the right of the caller, then the live entry of the file.
pub fn order_fault(caller: &Caller, backend: &DeploymentsBackend, target: &Target) -> Option<&'static str> {
    let tenant = &caller.identity.tenant;
    let roles: RoleSet = roles_of(&caller.app, tenant, &caller.user).into_iter().collect();
    let loaded = (backend.file)();
    let live = loaded.as_ref().as_ref().is_some_and(|file| {
        file.tenant == *tenant
            && file
                .deployments
                .iter()
                .any(|entry| entry.name == target.key.deployment && entry.entry_digest == target.key.digest)
    });
    if !is_allowed(&caller.app.catalog.load_full(), &roles, PERMISSION_DEPLOYMENT_RUN) {
        Some(WORD_PERMISSION_REMOVED)
    } else if !live {
        Some(DIGEST_CHANGED.code)
    } else {
        None
    }
}


/// One device: its row first, committed, then its order; a row that exists is never ordered again.
pub async fn advance_device(caller: &Caller, tools: &AdvanceTools, target: &Target, device: &str, view: &mut AdvanceView) {
    let started = start_run(
        &tools.store,
        &target.key,
        device,
        clock_seconds(&caller.app),
        tools.caps,
        target.entry.stop_after_failures,
    )
    .await;
    match started {
        Ok(Start::Started) => order_device(caller, tools, target, device, view).await,
        Ok(Start::Taken) => view.already_taken.push(device.to_owned()),
        Ok(Start::DeviceFull) => fail(view, device, WORD_AGENT_FULL),
        Ok(Start::Halted) => {
            let (word, machine) = stored_stop(&tools.store, target).await;
            defer_rest(view, device, word, machine);
        }
        Ok(Start::RowsFull) => defer_rest(view, device, WORD_ROWS_FULL, None),
        Err(error) => {
            tracing::warn!(%error, "a deployment row could not be started");
            defer_rest(view, device, WORD_STORE_UNAVAILABLE, None);
        }
    }
}


/// What each `command.issue` record of this call says beside the order: a call cut in the middle leaves no record of its own.
pub fn deployment_note(target: &Target, request_id: &str) -> Vec<(&'static str, String)> {
    vec![
        ("deployment", target.entry.name.clone()),
        ("entry_digest", prefix_of(&target.key.digest)),
        ("deployment_request", request_id.to_owned()),
    ]
}


/// The devices in file order; after a stop, a spent budget or the cap of one call, every other one is named `deferred`. The first is tried whatever the clock says: the confirmation is used.
pub async fn advance_devices(
    caller: &Caller,
    backend: &DeploymentsBackend,
    tools: &AdvanceTools,
    target: &Target,
    plan: &Plan,
    started: Instant,
) -> AdvanceView {
    let mut view = AdvanceView {
        digest: target.key.digest.clone(),
        absent: plan.absent.clone(),
        stopped: plan.word,
        ..AdvanceView::default()
    };
    for (index, device) in plan.devices.iter().enumerate() {
        let spent = index > 0 && left_of_budget(started).is_zero();
        if index >= MAX_ISSUE_PER_ADVANCE || view.stopped.is_some() || spent {
            view.deferred.push(device.clone());
        } else if let Some(word) = order_fault(caller, backend, target) {
            defer_rest(&mut view, device, word, None);
        } else {
            advance_device(caller, tools, target, device, &mut view).await;
        }
    }
    view
}


pub fn prefix_of(digest: &str) -> String {
    digest.chars().take(DIGEST_PREFIX_CHARS).collect()
}


/// The one record that always names what is installed and where, whatever the size of the file. The word comes before the device, as in `settle_parameters`.
pub fn advance_parameters(target: &Target, request_id: &str, view: &AdvanceView) -> Vec<(&'static str, String)> {
    let failed: Vec<String> = view
        .failed
        .iter()
        .map(|failure| format!("{}:{}", failure.reason, failure.device))
        .collect();
    vec![
        ("deployment", target.entry.name.clone()),
        ("deployment_request", request_id.to_owned()),
        ("entry_digest", prefix_of(&target.key.digest)),
        ("file_digest", prefix_of(&target.file_digest)),
        ("manager", manager_word(target.entry.manager).to_owned()),
        ("package", target.entry.package.clone()),
        ("version", target.entry.version.clone()),
        ("service", target.entry.service.clone().unwrap_or_else(|| NO_SERVICE.to_owned())),
        ("issued", view.issued.len().to_string()),
        ("devices", view.issued.join(",")),
        ("deferred", view.deferred.len().to_string()),
        ("absent", view.absent.join(",")),
        ("failed", failed.join(",")),
        ("already_taken", view.already_taken.len().to_string()),
        ("stopped", view.stopped.unwrap_or(NO_SERVICE).to_owned()),
        ("stopped_by", view.stopped_by.clone().unwrap_or_else(|| NO_SERVICE.to_owned())),
    ]
    .into_iter()
    .chain(settle_parameters(&view.settled))
    .collect()
}


/// A failed append is logged and the answer stands: each order already has its own `command.issue` record, written before it left.
pub fn record_advance(caller: &Caller, target: &Target, request_id: &str, planned: Option<&'static str>, view: &AdvanceView) {
    let outcome = if view.failed.is_empty() && view.stopped == planned {
        Outcome::Success
    } else {
        Outcome::Failure
    };
    if let Err(error) = audit_record(
        caller,
        ACTION_ADVANCE,
        outcome,
        &target.entry.name,
        advance_parameters(target, request_id, view),
    ) {
        tracing::error!(%error, "deployment advance audit failed");
    }
}


/// The name is written only when it is of the grammar; the request id only when the body was accepted; what was settled before the refusal is stored, so it is named too.
pub fn record_denied(caller: &Caller, action: &str, name: Option<&str>, request_id: Option<&str>, denial: (&Denied, &SettleReport)) {
    let (refused, settled) = denial;
    let changed = *settled != SettleReport::default();
    let parameters = [("reason", refused.reason.to_owned())]
        .into_iter()
        .chain(refused.stopped_by.iter().map(|machine| ("stopped_by", machine.clone())))
        .chain(name.map(|valid| ("deployment", valid.to_owned())))
        .chain(request_id.map(|valid| ("deployment_request", valid.to_owned())))
        .chain(changed.then(|| settle_parameters(settled)).into_iter().flatten())
        .collect();
    if let Err(error) = audit_record(caller, action, Outcome::Denied, name.unwrap_or(INVALID_TARGET), parameters) {
        tracing::error!(%error, "deployment denial audit failed");
    }
}


/// The checks, the outcomes of the earlier orders, the machines that are there, and the one use of the confirmation; nothing was ordered when this refuses.
pub async fn admitted(
    caller: &Caller,
    backend: &DeploymentsBackend,
    asked: (&str, &AdvanceBody),
    started: Instant,
    settled: &mut SettleReport,
) -> Result<(Target, AdvanceTools, Plan), Denied> {
    let (name, body) = asked;
    let target = target_of(caller, backend, name, &body.digest)?;
    let tools = (backend.advance)().ok_or(denied_as(POOL_FULL))?;
    check_confirmation(caller, &tools.store, &target.key, &body.request_id).await?;
    let settling = Settling {
        app: &caller.app,
        store: &tools.store,
        outcomes: &backend.outcomes,
        target: &target,
        started,
    };
    settle_runs(&settling, settled).await.map_err(denied_as)?;
    let now = (caller.app.clock)();
    let rows = settled_rows(&tools.store, &target.key, now.unix_timestamp()).await.map_err(denied_as)?;
    let decided = plan_of(&target.entry, &rows, now)?;
    let plan = present_plan(caller, backend, &target.key, decided, started).await?;
    use_confirmation(caller, &tools.store, &target.key, &body.request_id).await?;
    Ok((target, tools, plan))
}


/// One whole advance; it runs in its own task, so a client that leaves never cuts it between a row and its order.
pub async fn run_advance(
    caller: Caller,
    backend: DeploymentsBackend,
    name: Result<String, Refusal>,
    body: Result<AdvanceBody, Refusal>,
) -> Result<AdvanceView, Denied> {
    let started = Instant::now();
    let known = name.as_ref().ok().cloned();
    let wanted = body.as_ref().ok().map(|asked| asked.request_id.clone());
    let mut settled = SettleReport::default();
    let refused = |refusal: Denied, learnt: &SettleReport| {
        record_denied(&caller, ACTION_ADVANCE, known.as_deref(), wanted.as_deref(), (&refusal, learnt));
        refusal
    };
    let deployment = name.map_err(|refusal| refused(denied_as(refusal), &settled))?;
    let asked = body.map_err(|refusal| refused(denied_as(refusal), &settled))?;
    let entered = admitted(&caller, &backend, (&deployment, &asked), started, &mut settled).await;
    let (target, tools, plan) = entered.map_err(|refusal| refused(refusal, &settled))?;
    let issuer = Caller {
        note: deployment_note(&target, &asked.request_id),
        ..caller.clone()
    };
    let view = AdvanceView {
        settled,
        ..advance_devices(&issuer, &backend, &tools, &target, &plan, started).await
    };
    record_advance(&caller, &target, &asked.request_id, plan.word, &view);
    if view.stopped == Some(WORD_ROWS_FULL) {
        Err(denied_as(RUN_ROWS_FULL))
    } else {
        Ok(view)
    }
}


/// The refresh itself: one place of the pool, then the outcomes; the issuer of the tools is never touched.
pub async fn refreshed(
    caller: &Caller,
    backend: &DeploymentsBackend,
    name: &str,
    started: Instant,
    settled: &mut SettleReport,
) -> Result<Target, Denied> {
    let target = live_target(caller, backend, name)?;
    let tools = (backend.advance)().ok_or(denied_as(POOL_FULL))?;
    let settling = Settling {
        app: &caller.app,
        store: &tools.store,
        outcomes: &backend.outcomes,
        target: &target,
        started,
    };
    settle_runs(&settling, settled).await.map_err(denied_as)?;
    Ok(target)
}


/// Reads the outcomes of the orders already given, without a confirmation: it can only record what the agents reported, or their silence.
pub async fn run_refresh(
    caller: Caller,
    backend: DeploymentsBackend,
    name: Result<String, Refusal>,
    body: Result<(), Refusal>,
) -> Result<RefreshView, Refusal> {
    let started = Instant::now();
    let known = name.as_ref().ok().cloned();
    let mut settled = SettleReport::default();
    let done = match body.and(name) {
        Ok(deployment) => refreshed(&caller, &backend, &deployment, started, &mut settled).await,
        Err(refusal) => Err(denied_as(refusal)),
    };
    let target = done.map_err(|refusal| {
        record_denied(&caller, ACTION_REFRESH, known.as_deref(), None, (&refusal, &settled));
        refusal.refusal
    })?;
    let parameters = [("deployment", target.entry.name.clone()), ("entry_digest", prefix_of(&target.key.digest))]
        .into_iter()
        .chain(settle_parameters(&settled))
        .collect();
    if let Err(error) = audit_record(&caller, ACTION_REFRESH, Outcome::Success, &target.entry.name, parameters) {
        tracing::error!(%error, "deployment refresh audit failed");
    }
    Ok(RefreshView {
        digest: target.key.digest,
        settled,
    })
}


/// What one advance holds until its end: one place of the pool, the statements and the issuer that share it.
pub struct AdvanceTools {
    pub store: SharedStore,
    pub issue: crate::types::DeployIssueFn,
    pub caps: crate::deployments_store::StartCaps,
    pub place: tokio::sync::OwnedSemaphorePermit,
}
