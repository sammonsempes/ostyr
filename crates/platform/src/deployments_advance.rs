//! `POST /deployments/{name}/advance`: every check, then the one use of the confirmation, then one signed order per device of the next wave.
#![cfg(unix)]


use crate::commands::{audit_record, parse_json, publish_action, refusal_of, Caller, Refusal, ACTION_PUBLISH_UNCONFIRMED, INVALID_TARGET, POOL_FULL};
use crate::deployments::{
    entry_of, file_of, hold_word, run_devices, store_refusal, DeploymentsBackend, BAD_REQUEST, DIGEST_CHANGED, INTERNAL, INVALID_DEVICE,
    REQUEST_MISMATCH, REQUEST_NOT_AVAILABLE, RUN_ROWS_FULL, STEP_UP_UNAVAILABLE, STOPPED,
};
use crate::deployments_store::{
    interrupt_stale, mark_failed, mark_issued, start_run, OrderNumbers, RunKey, RunRow, RunState, Start, INTERRUPTED_ISSUE,
};
use axum::http::StatusCode;
use command_issue::error::IssueError;
use command_issue::issue::{IssueAction, Issued};
use command_issue::order::check_order_target;
use core_api::mfa_step_up::{key_of, mfa_proof_of, remove_proof, zitadel_of, StepUpCaller};
use core_api::types::SharedState;
use core_audit::model::Outcome;
use core_pg::scope::{tenant_scope, TenantScope};
use patch_rollout::deploy::next_devices;
use patch_rollout::deploy_file::{manager_word, valid_device, NO_SERVICE};
use patch_rollout::types::{Decision, Deployment};
use remote_shell::command_request::valid_digest;
use remote_shell::deployment_request::{consume_deployment_request, read_deployment_request, DEPLOYMENT_TICKET};
use remote_shell::deployment_request_model::{DeploymentBinding, DeploymentRow};
use remote_shell::error::RequestError;
use remote_shell::open::{check_mfa, OpenRefusal, OpenRequest, MAX_CLOCK_SKEW_SECONDS};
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


/// The most devices one confirmation orders.
pub const MAX_ISSUE_PER_ADVANCE: usize = 64;


/// Once spent, no new device is started; the worst case adds the one issue in flight.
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


pub const REASON_NO_REQUEST: &str = "no_request";


pub const REASON_OTHER_REQUESTER: &str = "other_requester";


pub const REASON_REQUEST_USED: &str = "request_used";


pub const REASON_REQUEST_EXPIRED: &str = "request_expired";


pub const REASON_OTHER_DEPLOYMENT: &str = "other_deployment";


pub const REASON_OTHER_DIGEST: &str = "other_digest";


pub const ADVANCE_DECLARED_KEYS: [&str; 15] = [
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
    "failed",
    "already_taken",
    "stopped",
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


/// What one call did, device by device; `stopped` says why it ordered nothing more.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, ToSchema)]
pub struct AdvanceView {
    pub digest: String,
    pub issued: Vec<String>,
    pub deferred: Vec<String>,
    pub failed: Vec<FailedDevice>,
    pub already_taken: Vec<String>,
    #[schema(value_type = Option<String>)]
    pub stopped: Option<&'static str>,
}


/// A refusal before the confirmation is used, with the exact reason for the audit; the answer never tells more than its code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Denied {
    pub refusal: Refusal,
    pub reason: &'static str,
}


/// The entry one call works on: one read of the file, its digests and its run key.
pub struct Target {
    pub file_digest: String,
    pub entry: Deployment,
    pub key: RunKey,
}


/// The next devices, or why there are none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    pub devices: Vec<String>,
    pub word: Option<&'static str>,
}


pub fn denied(refusal: Refusal, reason: &'static str) -> Denied {
    Denied { refusal, reason }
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


/// Every check that needs no statement: the passkey mode, the file, its tenant, the name, the digest and each device.
pub fn target_of(caller: &Caller, backend: &DeploymentsBackend, name: &str, digest: &str) -> Result<Target, Denied> {
    check_step_up_mode(&caller.app)?;
    let tenant = &caller.identity.tenant;
    let scope = tenant_scope(tenant).map_err(|_refused| denied_as(INTERNAL))?;
    let file = file_of(backend, tenant).map_err(denied_as)?;
    let entry = entry_of(&file, name).map_err(denied_as)?;
    (entry.entry_digest == digest).then_some(()).ok_or(denied_as(DIGEST_CHANGED))?;
    entry
        .waves
        .iter()
        .flat_map(|wave| wave.devices.iter())
        .all(|device| valid_device(device) && check_order_target(tenant, device).is_ok())
        .then_some(())
        .ok_or(denied_as(INVALID_DEVICE))?;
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
    match (hold_word(entry, &decision, rows), decision) {
        (Some(word), _) => Err(denied(STOPPED, word)),
        (None, Decision::Issue { devices, .. }) => Ok(Plan { devices, word: None }),
        (None, Decision::Soaking { .. }) => Ok(empty_plan(WORD_SOAKING)),
        (None, Decision::Complete) => Ok(empty_plan(WORD_COMPLETE)),
        (None, _) => Ok(empty_plan(WORD_WAITING)),
    }
}


pub fn empty_plan(word: &'static str) -> Plan {
    Plan {
        devices: Vec::new(),
        word: Some(word),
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
                view.stopped = Some(WORD_UNRECORDED);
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
            view.stopped = Some(word);
        }
    }
}


/// One device: its row first, committed, then its order; a row that exists is never ordered again.
pub async fn advance_device(caller: &Caller, tools: &AdvanceTools, target: &Target, device: &str, view: &mut AdvanceView) {
    match start_run(&tools.store, &target.key, device, clock_seconds(&caller.app), tools.caps).await {
        Ok(Start::Started) => order_device(caller, tools, target, device, view).await,
        Ok(Start::Taken) => view.already_taken.push(device.to_owned()),
        Ok(Start::DeviceFull) => fail(view, device, WORD_AGENT_FULL),
        Ok(Start::RowsFull) => {
            view.deferred.push(device.to_owned());
            view.stopped = Some(WORD_ROWS_FULL);
        }
        Err(error) => {
            tracing::warn!(%error, "a deployment row could not be started");
            view.deferred.push(device.to_owned());
            view.stopped = Some(WORD_STORE_UNAVAILABLE);
        }
    }
}


/// The devices in file order; after a stop, a spent budget or the cap of one call, every other one is named `deferred`.
pub async fn advance_devices(caller: &Caller, tools: &AdvanceTools, target: &Target, plan: &Plan, started: Instant) -> AdvanceView {
    let budget = Duration::from_secs(ADVANCE_BUDGET_SECONDS);
    let mut view = AdvanceView {
        digest: target.key.digest.clone(),
        stopped: plan.word,
        ..AdvanceView::default()
    };
    for (index, device) in plan.devices.iter().enumerate() {
        if index >= MAX_ISSUE_PER_ADVANCE || view.stopped.is_some() || started.elapsed() >= budget {
            view.deferred.push(device.clone());
        } else {
            advance_device(caller, tools, target, device, &mut view).await;
        }
    }
    view
}


pub fn prefix_of(digest: &str) -> String {
    digest.chars().take(DIGEST_PREFIX_CHARS).collect()
}


/// The one record that always names what is installed and where, whatever the size of the file.
pub fn advance_parameters(target: &Target, request_id: &str, view: &AdvanceView) -> Vec<(&'static str, String)> {
    let failed: Vec<String> = view
        .failed
        .iter()
        .map(|failure| format!("{}:{}", failure.device, failure.reason))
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
        ("failed", failed.join(",")),
        ("already_taken", view.already_taken.len().to_string()),
        ("stopped", view.stopped.unwrap_or(NO_SERVICE).to_owned()),
    ]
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


/// The name is written only when it is of the grammar; the request id only when the body was accepted.
pub fn record_denied(caller: &Caller, name: Option<&str>, request_id: Option<&str>, reason: &'static str) {
    let parameters = [("reason", reason.to_owned())]
        .into_iter()
        .chain(name.map(|valid| ("deployment", valid.to_owned())))
        .chain(request_id.map(|valid| ("deployment_request", valid.to_owned())))
        .collect();
    if let Err(error) = audit_record(caller, ACTION_ADVANCE, Outcome::Denied, name.unwrap_or(INVALID_TARGET), parameters) {
        tracing::error!(%error, "deployment denial audit failed");
    }
}


/// The checks and the one use of the confirmation; nothing was ordered when this refuses.
pub async fn admitted(caller: &Caller, backend: &DeploymentsBackend, name: &str, body: &AdvanceBody) -> Result<(Target, AdvanceTools, Plan), Denied> {
    let target = target_of(caller, backend, name, &body.digest)?;
    let tools = (backend.advance)().ok_or(denied_as(POOL_FULL))?;
    check_confirmation(caller, &tools.store, &target.key, &body.request_id).await?;
    let now = (caller.app.clock)();
    let rows = settled_rows(&tools.store, &target.key, now.unix_timestamp()).await.map_err(denied_as)?;
    let plan = plan_of(&target.entry, &rows, now)?;
    use_confirmation(caller, &tools.store, &target.key, &body.request_id).await?;
    Ok((target, tools, plan))
}


/// One whole advance; it runs in its own task, so a client that leaves never cuts it between a row and its order.
pub async fn run_advance(
    caller: Caller,
    backend: DeploymentsBackend,
    name: Result<String, Refusal>,
    body: Result<AdvanceBody, Refusal>,
) -> Result<AdvanceView, Refusal> {
    let started = Instant::now();
    let known = name.as_ref().ok().cloned();
    let wanted = body.as_ref().ok().map(|asked| asked.request_id.clone());
    let refused = |refusal: Denied| {
        record_denied(&caller, known.as_deref(), wanted.as_deref(), refusal.reason);
        refusal.refusal
    };
    let deployment = name.map_err(|refusal| refused(denied_as(refusal)))?;
    let asked = body.map_err(|refusal| refused(denied_as(refusal)))?;
    let (target, tools, plan) = admitted(&caller, &backend, &deployment, &asked).await.map_err(refused)?;
    let view = advance_devices(&caller, &tools, &target, &plan, started).await;
    record_advance(&caller, &target, &asked.request_id, plan.word, &view);
    if view.stopped == Some(WORD_ROWS_FULL) {
        Err(RUN_ROWS_FULL)
    } else {
        Ok(view)
    }
}


/// What one advance holds until its end: one place of the pool, the statements and the issuer that share it.
pub struct AdvanceTools {
    pub store: SharedStore,
    pub issue: crate::types::DeployIssueFn,
    pub caps: crate::deployments_store::StartCaps,
    pub place: tokio::sync::OwnedSemaphorePermit,
}
