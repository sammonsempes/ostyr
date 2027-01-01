//! A deployment moved on by a person: the confirmation page of an advance, the one call that orders, the refresh of the results, and what a refusal means.

use crate::api::{valid_desktop_id, valid_id, CallWindow};
use crate::deployments::{get_deployment, reason_text, DEPLOYMENTS_BODY_LIMIT, DEPLOYMENT_PATH_PREFIX};
use crate::model::{DeploymentDetail, Language, MachineLine, MoveReport, Principal, WebState};
use crate::orders::{failure_status, log_failure, post_judged, OrderFailure, FORBIDDEN_KEY, ORDER_REPLY_BYTES, REQUEST_ID_FIELD};
use crate::pages::{go, move_page, step_up_page};
use crate::routes::{api_failure, field, html_response, language_of, merge, refusal, refused_body, write_request};
use crate::session::{drop_session, menu_of};
use crate::step_up::{StepUpSummary, DEPLOYMENT_KIND};
use crate::strings::{deployment_stop_key, text};
use crate::types::{Form, OrderCodes, Refused, SharedWeb};
use axum::body::Body;
use axum::extract::rejection::PathRejection;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use maud::html;
use patch_rollout::deploy_file::valid_device;
use patch_rollout::limits::MAX_DEPLOYMENT_DEVICES;
use patch_rollout::valid_deployment_name;
use serde::Deserialize;
use serde_json::json;
use serde_json::value::RawValue;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::time::Instant;


pub const REQUEST_PATH: &str = "access-requests/deployment";


pub const NAME_FIELD: &str = "name";


pub const DIGEST_FIELD: &str = "digest";


/// Above the platform's budget of 20 s plus one order in flight, below the 120 s the WAF gives an answer.
pub const DEPLOY_CALL_SECONDS: u64 = 55;


/// The one refusal that comes after orders have left.
pub const PARTIAL_KEY: &str = "deploy_rows_full";


pub const CHANGED_KEY: &str = "deploy_changed";


/// The machines that got no order because they were not heard: neither a failure nor a success.
pub const ABSENT_KEY: &str = "deploy_absent";


/// One call of a deployment: its last path segment, and what became of the orders when it is refused and when nobody knows.
pub struct DeployCall {
    pub leaf: &'static str,
    pub title: &'static str,
    pub nothing: &'static str,
    pub unknown: &'static str,
}


pub static CREATE_CALL: DeployCall = DeployCall {
    leaf: "request",
    title: "title_error",
    nothing: "order_not_confirmed",
    unknown: "order_not_confirmed",
};


pub static ADVANCE_CALL: DeployCall = DeployCall {
    leaf: "advance",
    title: "title_deploy_advanced",
    nothing: "deploy_nothing",
    unknown: "deploy_unknown",
};


pub static REFRESH_CALL: DeployCall = DeployCall {
    leaf: "refresh",
    title: "title_deploy_refreshed",
    nothing: "deploy_refresh_nothing",
    unknown: "deploy_refresh_unknown",
};


/// The refusals of a request that have their own sentence; a request never orders anything.
pub static CREATE_CODES: &OrderCodes = &[
    ("too_many", "order_too_many"),
    ("too_many_requests", "order_busy"),
    ("busy", "order_busy"),
    ("identity_refused", "order_identity"),
    ("forbidden", FORBIDDEN_KEY),
    ("mfa_enrolment_required", FORBIDDEN_KEY),
];


/// The refusals the platform gives before the first order of a call, and `run_rows_full`; any other code is unknown.
pub static MOVE_CODES: &OrderCodes = &[
    ("bad_request", "order_bad_values"),
    ("payload_too_large", "order_bad_values"),
    ("deployment_not_found", "deploy_gone"),
    ("request_not_available", "deploy_request_gone"),
    ("request_mismatch", "deploy_request_other"),
    ("mfa_missing", "order_no_passkey"),
    ("mfa_not_fresh", "order_no_passkey"),
    ("mfa_expired", "order_no_passkey"),
    ("mfa_other_request", "order_no_passkey"),
    ("mfa_other_tenant", "order_no_passkey"),
    ("mfa_other_subject", "order_no_passkey"),
    ("digest_changed", CHANGED_KEY),
    ("deployment_stopped", "deploy_held"),
    ("too_many_requests", "order_busy"),
    ("busy", "order_busy"),
    ("stored_value", "deploy_register"),
    ("deployments_unavailable", "deploy_register"),
    ("rows_over_bound", "error_rows_over_bound"),
    ("step_up_unavailable", "deploy_no_passkeys"),
    ("deployments_not_loaded", "deploy_no_file"),
    ("deployment_tenant_mismatch", "deploy_other_tenant"),
    ("invalid_device", "deploy_bad_device"),
    ("no_machine_present", "deploy_none_present"),
    ("presence_unavailable", "deploy_presence"),
    ("advance_too_slow", "deploy_slow"),
    ("forbidden", FORBIDDEN_KEY),
    ("mfa_enrolment_required", FORBIDDEN_KEY),
    ("run_rows_full", PARTIAL_KEY),
];


/// Why an advance ordered nothing more, beside the stops of a deployment and the failures of an order.
pub const HALT_WORDS: [(&str, &str); 7] = [
    ("waiting", "deploy_halt_waiting"),
    ("soaking", "deploy_halt_soaking"),
    ("complete", "deploy_halt_complete"),
    ("digest_changed", CHANGED_KEY),
    ("deployment_stopped", "deploy_held"),
    ("permission_removed", "deploy_halt_permission"),
    ("store_unavailable", "deploy_register"),
];


/// The failures of an order that say more than a word: the first two may have left.
pub const ISSUE_WORDS: [(&str, &str); 3] = [
    ("publish_unconfirmed", "deploy_maybe_left"),
    ("issue_unrecorded", "deploy_left_unrecorded"),
    ("agent_unconfirmed_full", "deploy_agent_full"),
];


#[derive(Deserialize)]
pub struct CreatedWire {
    pub request_id: String,
}


#[derive(Deserialize)]
pub struct AdvanceWire<'a> {
    pub digest: String,
    #[serde(borrow)]
    pub issued: Vec<&'a RawValue>,
    #[serde(borrow)]
    pub deferred: Vec<&'a RawValue>,
    #[serde(borrow)]
    pub absent: Vec<&'a RawValue>,
    #[serde(borrow)]
    pub failed: Vec<&'a RawValue>,
    #[serde(borrow)]
    pub already_taken: Vec<&'a RawValue>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub stopped: Option<String>,
    pub stopped_by: Option<String>,
}


/// What the machines reported on earlier orders, in the reply of an advance and of a refresh alike.
#[derive(Deserialize)]
pub struct SettledWire<'a> {
    #[serde(borrow)]
    pub settled_succeeded: Vec<&'a RawValue>,
    #[serde(borrow)]
    pub settled_failed: Vec<&'a RawValue>,
    pub waiting: u64,
    pub unread: u64,
    pub outcome_unreadable: u64,
    pub raced: u64,
    pub closed: u64,
}


#[derive(Deserialize)]
pub struct FailedWire {
    pub device: String,
    pub reason: String,
}


pub fn read_machine(raw: &RawValue) -> Option<MachineLine> {
    let device: String = serde_json::from_str(raw.get()).ok()?;
    valid_device(&device).then_some(MachineLine { device, reason: None })
}


pub fn read_failed(raw: &RawValue) -> Option<MachineLine> {
    let wire: FailedWire = serde_json::from_str(raw.get()).ok()?;
    valid_device(&wire.device).then_some(MachineLine {
        device: wire.device,
        reason: Some(wire.reason),
    })
}


/// Each entry alone, `None` for a bad one; a list longer than a deployment is no reply of the platform.
pub fn lines_of(raw: &[&RawValue], read: fn(&RawValue) -> Option<MachineLine>) -> Option<Vec<Option<MachineLine>>> {
    (raw.len() <= MAX_DEPLOYMENT_DEVICES).then(|| raw.iter().map(|entry| read(entry)).collect())
}


pub fn read_settled(bytes: &[u8]) -> Option<MoveReport> {
    let wire: SettledWire = serde_json::from_slice(bytes).ok()?;
    Some(MoveReport {
        groups: vec![
            ("deploy_settled_succeeded", lines_of(&wire.settled_succeeded, read_machine)?),
            ("deploy_settled_failed", lines_of(&wire.settled_failed, read_failed)?),
        ],
        counts: vec![
            ("deploy_waiting", wire.waiting),
            ("deploy_unread", wire.unread),
            ("deploy_outcome_unreadable", wire.outcome_unreadable),
            ("deploy_raced", wire.raced),
            ("deploy_closed", wire.closed),
        ],
        stopped: None,
        stopped_by: None,
    })
}


/// The reply must be about the digest that was confirmed.
pub fn read_advance(bytes: &[u8], digest: &str) -> Option<MoveReport> {
    let wire: AdvanceWire = serde_json::from_slice::<AdvanceWire>(bytes).ok().filter(|reply| reply.digest == digest)?;
    let settled = read_settled(bytes)?;
    let mut groups = vec![
        ("deployment_state_issued", lines_of(&wire.issued, read_machine)?),
        ("deploy_failed", lines_of(&wire.failed, read_failed)?),
        ("deploy_deferred", lines_of(&wire.deferred, read_machine)?),
        (ABSENT_KEY, lines_of(&wire.absent, read_machine)?),
        ("deploy_taken", lines_of(&wire.already_taken, read_machine)?),
    ];
    groups.extend(settled.groups);
    Some(MoveReport {
        groups,
        stopped: wire.stopped,
        stopped_by: wire.stopped_by,
        ..settled
    })
}


/// A failure of an order in our words, else the platform's own word when it is a known one.
pub fn issue_text(language: Language, word: &str) -> &str {
    ISSUE_WORDS
        .iter()
        .find(|(known, _)| *known == word)
        .map_or_else(|| reason_text(language, word), |(_, key)| text(language, key))
}


pub fn halt_text(language: Language, word: &str) -> &str {
    HALT_WORDS
        .iter()
        .find(|(known, _)| *known == word)
        .map(|(_, key)| *key)
        .or_else(|| deployment_stop_key(word))
        .map_or_else(|| issue_text(language, word), |key| text(language, key))
}


/// Everything the digest covers, all machines included; `None` when a machine cannot be read, because nobody could confirm it.
pub fn confirmed_rows(language: Language, detail: &DeploymentDetail) -> Option<Vec<(&'static str, String)>> {
    let mut rows = vec![
        ("deployment_manager", detail.manager.clone()),
        ("col_package", detail.package.clone()),
        ("col_version", detail.version.clone()),
    ];
    rows.extend(detail.service.iter().map(|service| ("deployment_service", service.clone())));
    rows.extend([
        ("title_deployment", detail.name.clone()),
        ("deployment_settle", detail.settle_seconds.to_string()),
        ("deployment_stop_after", detail.stop_after_failures.to_string()),
        ("deploy_scope", text(language, "deploy_scope_text").to_owned()),
    ]);
    for (index, wave) in detail.waves.iter().enumerate() {
        rows.extend([
            ("deployment_wave", (index + 1).to_string()),
            ("deployment_soak", wave.soak_seconds.to_string()),
            ("deploy_machines", wave.devices.len().to_string()),
        ]);
        for device in &wave.devices {
            rows.push(("deployment_device", device.as_ref()?.device.clone()));
        }
    }
    Some(rows)
}


/// Who asks what of which deployment, for the pages of one call.
pub struct Move<'a> {
    pub language: Language,
    pub principal: &'a Principal,
    pub name: &'a str,
    pub call: &'static DeployCall,
}


/// The reason when it is known, what became of the orders, and the deployment to open: the answer never says more than its code proves.
pub fn move_refused(state: &WebState, asked: &Move<'_>, failure: OrderFailure) -> Refused {
    let (language, call) = (asked.language, asked.call);
    log_failure(call.leaf, failure);
    if failure == OrderFailure::SignedOut {
        drop_session(state, &asked.principal.key);
    }
    let (reason, outcome) = match failure {
        OrderFailure::SignedOut => (Some("step_up_signed_out"), call.nothing),
        OrderFailure::Named(PARTIAL_KEY) => (None, PARTIAL_KEY),
        OrderFailure::Named(key) => (Some(key), call.nothing),
        OrderFailure::Unknown => (None, call.unknown),
    };
    let body = html! {
        h1 { (text(language, "title_error")) }
        @if let Some(key) = reason { div class="notice" { (text(language, key)) } }
        div class="notice" { (text(language, outcome)) }
        (go(&format!("/{DEPLOYMENT_PATH_PREFIX}{}", asked.name), text(language, "deploy_open")))
    };
    Box::new(refused_body(language, failure_status(failure), "title_error", body))
}


/// Session, form and token, then the digest and the name, then one read of the deployment: what it says now is what is confirmed.
pub async fn submit_confirm(state: &WebState, source: IpAddr, headers: &HeaderMap, body: Body) -> Result<Response, Refused> {
    let language = language_of(headers);
    let (principal, form) = write_request(state, headers, body, &state.limits).await?;
    let (name, shown) = (field(&form, NAME_FIELD), field(&form, DIGEST_FIELD));
    valid_id(shown).then_some(()).ok_or_else(|| malformed(language))?;
    let client = state.api.load_full();
    let until = Instant::now() + client.deadline;
    let detail = get_deployment(&client, until, source, &principal.token, name)
        .await
        .map_err(|failure| Box::new(api_failure(state, &principal, language, &failure)))?;
    let asked = Move {
        language,
        principal: &principal,
        name,
        call: &CREATE_CALL,
    };
    let refused = |failure: OrderFailure| move_refused(state, &asked, failure);
    let digest = detail.digest.clone().ok_or_else(|| refused(OrderFailure::Unknown))?;
    (digest == shown).then_some(()).ok_or_else(|| refused(OrderFailure::Named(CHANGED_KEY)))?;
    let rows = confirmed_rows(language, &detail).ok_or_else(|| refused(OrderFailure::Unknown))?;
    let window = CallWindow {
        until,
        limit: ORDER_REPLY_BYTES,
    };
    let sent = json!({ "deployment": detail.name, "digest": digest }).to_string();
    let bytes = post_judged(&client, source, &principal.token, &window, (REQUEST_PATH, Some(sent)), CREATE_CODES)
        .await
        .map_err(refused)?;
    let created: CreatedWire = serde_json::from_slice(&bytes).map_err(|_unread| refused(OrderFailure::Unknown))?;
    let summary = StepUpSummary {
        kind: DEPLOYMENT_KIND,
        request_id: created.request_id,
        digest: Some(digest),
        rows,
        action: format!("/{DEPLOYMENT_PATH_PREFIX}{}/{}", detail.name, ADVANCE_CALL.leaf),
        fields: Vec::new(),
    };
    let page = step_up_page(language, menu_of(&principal), &summary).map_err(|_unshown| refused(OrderFailure::Unknown))?;
    Ok(html_response(StatusCode::OK, &page, &[]))
}


pub fn malformed(language: Language) -> Refused {
    Box::new(refusal(language, StatusCode::BAD_REQUEST, "error_bad_request"))
}


/// What an advance sends, from its two checked fields; `None` when one is outside its grammar.
pub fn advance_body(form: &Form) -> Option<String> {
    let (digest, request_id) = (field(form, DIGEST_FIELD), field(form, REQUEST_ID_FIELD));
    (valid_id(digest) && valid_desktop_id(request_id)).then(|| json!({ "digest": digest, "request_id": request_id }).to_string())
}


/// The one call, never repeated; its answer is shown once and stored nowhere.
pub async fn post_move(
    state: &WebState,
    source: IpAddr,
    asked: &Move<'_>,
    sent: Option<String>,
    read: impl FnOnce(&[u8]) -> Option<MoveReport>,
) -> Result<Response, Refused> {
    let window = CallWindow {
        until: Instant::now() + Duration::from_secs(DEPLOY_CALL_SECONDS),
        limit: DEPLOYMENTS_BODY_LIMIT,
    };
    let target = format!("{DEPLOYMENT_PATH_PREFIX}{}/{}", asked.name, asked.call.leaf);
    let client = state.api.load_full();
    let bytes = post_judged(&client, source, &asked.principal.token, &window, (&target, sent), MOVE_CODES)
        .await
        .map_err(|failure| move_refused(state, asked, failure))?;
    let report = read(&bytes).ok_or_else(|| move_refused(state, asked, OrderFailure::Unknown))?;
    let page = move_page(asked.language, menu_of(asked.principal), asked.call.title, asked.name, &report);
    Ok(html_response(StatusCode::OK, &page, &[]))
}


/// Session, form and token, then the name and the two fields, then the call that orders.
pub async fn submit_advance(state: &WebState, source: IpAddr, headers: &HeaderMap, path: Option<String>, body: Body) -> Result<Response, Refused> {
    let language = language_of(headers);
    let (principal, form) = write_request(state, headers, body, &state.limits).await?;
    let (name, sent) = path
        .filter(|given| valid_deployment_name(given))
        .zip(advance_body(&form))
        .ok_or_else(|| malformed(language))?;
    let asked = Move {
        language,
        principal: &principal,
        name: &name,
        call: &ADVANCE_CALL,
    };
    post_move(state, source, &asked, Some(sent), |bytes| read_advance(bytes, field(&form, DIGEST_FIELD))).await
}


/// Session, form and token, then the name, then a call without a body: it only reads what the machines reported.
pub async fn submit_refresh(state: &WebState, source: IpAddr, headers: &HeaderMap, path: Option<String>, body: Body) -> Result<Response, Refused> {
    let language = language_of(headers);
    let (principal, _form) = write_request(state, headers, body, &state.limits).await?;
    let name = path.filter(|given| valid_deployment_name(given)).ok_or_else(|| malformed(language))?;
    let asked = Move {
        language,
        principal: &principal,
        name: &name,
        call: &REFRESH_CALL,
    };
    post_move(state, source, &asked, None, read_settled).await
}


/// A segment axum cannot decode is no name: answered by our own page, after the session check.
pub fn name_in(path: Result<Path<String>, PathRejection>) -> Option<String> {
    path.map(|Path(name)| name)
        .inspect_err(|_rejection| tracing::warn!("deployment path refused"))
        .ok()
}


pub async fn deployment_confirm_submit(
    State(state): State<SharedWeb>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    merge(submit_confirm(&state, peer.ip(), &headers, body).await)
}


pub async fn deployment_advance_submit(
    State(state): State<SharedWeb>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    path: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    merge(submit_advance(&state, peer.ip(), &headers, name_in(path), body).await)
}


pub async fn deployment_refresh_submit(
    State(state): State<SharedWeb>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    path: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    merge(submit_refresh(&state, peer.ip(), &headers, name_in(path), body).await)
}
