//! The orders an administrator confirms with a passkey: the request, the confirmation page made from the platform's reply, the one issue call and what a refusal means.

use crate::api::{
    read_capped, start_call, valid_desktop_id, valid_id, valid_shell_reference, CallStart, CallWindow, ErrorEnvelope, ID_LENGTH,
    MAX_SHELL_REFERENCE_BYTES,
};
use crate::error::ApiFailure;
use crate::forms::{faults_of, form_markup, Draft, FormField, FormSpec, FIELD, POST};
use crate::model::{ApiClient, Language, Principal, WebState};
use crate::pages::{go, layout, orders_page, step_up_page};
use crate::routes::{
    api_failure, current_principal, field, html_response, language_of, merge, refused_body, refused_form, write_draft, write_request,
};
use crate::session::{drop_session, menu_of};
use crate::step_up::{StepUpSummary, POLICY_KIND, UPDATE_KIND};
use crate::strings::text;
use crate::types::{Form, OrderCodes, Refused, SharedWeb};
use agent_command::action::valid_release_version;
use axum::body::Body;
use axum::extract::{ConnectInfo, RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use maud::{html, Markup};
use reqwest::Method;
use secrecy::SecretString;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use siem_ingest::identity::{is_agent_id, MAX_AGENT_ID_BYTES};
use std::net::{IpAddr, SocketAddr};
use tokio::time::Instant;
use url::form_urlencoded;


pub const ORDERS_PATH: &str = "/orders";


pub const ORDER_REPLY_BYTES: usize = 4_096;


pub const SIGNATURE_CHARS: usize = 128;


pub const MAX_WHOLE_DIGITS: usize = 20;


pub const MAX_RELEASE_VERSION_CHARS: usize = 29;


pub const MAX_POLICY_NAME_CHARS: usize = 64;


pub const TICKET_FIELD: &str = "ticket";


pub const REQUEST_ID_FIELD: &str = "request_id";


/// One kind of order: its form, the field sent as a number, our two pages and the two API paths.
pub struct OrderKind {
    pub word: &'static str,
    pub spec: &'static FormSpec,
    pub number: &'static str,
    pub confirm_path: &'static str,
    pub send_path: &'static str,
    pub request_path: &'static str,
    pub issue_path: &'static str,
}


/// What a failed call means to the person; the codes of the API choose it, never its status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrderFailure {
    SignedOut,
    Named(&'static str),
    Unknown,
}


/// The request as the platform stored it: what the confirmation page shows.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct RequestedOrder {
    pub request_id: String,
    pub agent: String,
    pub action: String,
    pub ticket: String,
    pub digest: String,
    pub summary: String,
}


#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct IssuedOrder {
    pub command_id: String,
    pub sequence: u64,
}


pub const FORBIDDEN_KEY: &str = "error_forbidden";


/// The refusals of an issue that prove that this request ordered nothing; any other code is unknown.
pub static ISSUE_CODES: &OrderCodes = &[
    ("approval_required", "order_no_approval"),
    ("step_up_required", "order_no_passkey"),
    ("bad_request", "order_bad_values"),
    ("invalid_request_id", "order_bad_values"),
    ("invalid_payload", "order_bad_values"),
    ("payload_too_large", "order_bad_values"),
    ("invalid_agent", "order_bad_agent"),
    ("invalid_policy_name", "order_bad_policy_name"),
    ("policy_not_found", "order_no_policy"),
    ("policy_unusable", "order_bad_policy"),
    ("policies_unavailable", "order_policies_unread"),
    ("not_configured", "order_not_configured"),
    ("too_many_requests", "order_busy"),
    ("signing_key_unusable", "order_key"),
    ("sequence_gap", "order_gap"),
    ("agent_limit", "order_agent_limit"),
    ("agent_queue_full", "order_queue_full"),
    ("orders_unavailable", "order_unpublished"),
    ("machine_absent", "order_absent"),
    ("presence_unavailable", "order_presence"),
    ("forbidden", FORBIDDEN_KEY),
    ("mfa_enrolment_required", FORBIDDEN_KEY),
];


/// The refusals of a request that have their own sentence; a request never orders anything.
pub static REQUEST_CODES: &OrderCodes = &[
    ("too_many_pending", "order_too_many"),
    ("invalid_ticket", "order_bad_ticket"),
    ("invalid_agent", "order_bad_agent"),
    ("invalid_payload", "order_bad_values"),
    ("invalid_policy_name", "order_bad_policy_name"),
    ("policy_not_found", "order_no_policy"),
    ("policy_unusable", "order_bad_policy"),
    ("identity_refused", "order_identity"),
    ("not_configured", "order_not_configured"),
    ("machine_absent", "order_absent"),
    ("presence_unavailable", "order_presence"),
    ("forbidden", FORBIDDEN_KEY),
    ("mfa_enrolment_required", FORBIDDEN_KEY),
];


/// Digits only, inside `u64`.
pub fn whole_number(digits: &str) -> Option<u64> {
    let plain = digits.bytes().all(|byte| byte.is_ascii_digit());
    digits.parse().ok().filter(|_| plain)
}


pub fn valid_signature(signature: &str) -> bool {
    signature.len() == SIGNATURE_CHARS && signature.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}


/// A letter or a digit first, then `[a-z0-9_-]`: the name of a file of the platform, never a path.
pub fn valid_policy_name(name: &str) -> bool {
    let plain = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    name.len() <= MAX_POLICY_NAME_CHARS
        && name.bytes().next().is_some_and(plain)
        && name.bytes().all(|byte| plain(byte) || byte == b'_' || byte == b'-')
}


pub const AGENT: FormField = FormField {
    name: "agent",
    label: "order_agent",
    max: MAX_AGENT_ID_BYTES,
    rule: "rule_agent",
    valid: |form| is_agent_id(field(form, "agent"), MAX_AGENT_ID_BYTES),
    ..FIELD
};


const TICKET: FormField = FormField {
    name: TICKET_FIELD,
    label: "order_ticket",
    max: MAX_SHELL_REFERENCE_BYTES,
    rule: "rule_reference",
    valid: |form| valid_shell_reference(field(form, TICKET_FIELD)),
    ..FIELD
};


pub static UPDATE_FORM: FormSpec = FormSpec {
    title: "title_order_update",
    method: POST,
    submit: "order_continue",
    fields: &[
        AGENT,
        FormField {
            name: "version",
            label: "order_version",
            max: MAX_RELEASE_VERSION_CHARS,
            rule: "rule_release",
            valid: |form| valid_release_version(field(form, "version")),
            ..FIELD
        },
        FormField {
            name: "sha256",
            label: "order_sha256",
            max: ID_LENGTH,
            rule: "rule_hex",
            valid: |form| valid_id(field(form, "sha256")),
            ..FIELD
        },
        FormField {
            name: "size",
            label: "order_size",
            max: MAX_WHOLE_DIGITS,
            rule: "rule_whole",
            valid: |form| whole_number(field(form, "size")).is_some(),
            ..FIELD
        },
        FormField {
            name: "release_signature",
            label: "order_signature",
            max: SIGNATURE_CHARS,
            rule: "rule_hex",
            valid: |form| valid_signature(field(form, "release_signature")),
            ..FIELD
        },
        TICKET,
    ],
};


pub static UPDATE_ORDER: OrderKind = OrderKind {
    word: UPDATE_KIND,
    spec: &UPDATE_FORM,
    number: "size",
    confirm_path: "/step-up/update",
    send_path: "/orders/update",
    request_path: "commands/update/requests",
    issue_path: "commands/update",
};


pub static POLICY_FORM: FormSpec = FormSpec {
    title: "title_order_policy",
    method: POST,
    submit: "order_continue",
    fields: &[
        AGENT,
        FormField {
            name: "policy_name",
            label: "order_policy_name",
            max: MAX_POLICY_NAME_CHARS,
            rule: "rule_policy_name",
            valid: |form| valid_policy_name(field(form, "policy_name")),
            ..FIELD
        },
        FormField {
            name: "version",
            label: "order_policy_version",
            max: MAX_WHOLE_DIGITS,
            rule: "rule_whole",
            valid: |form| whole_number(field(form, "version")).is_some(),
            ..FIELD
        },
        TICKET,
    ],
};


pub static POLICY_ORDER: OrderKind = OrderKind {
    word: POLICY_KIND,
    spec: &POLICY_FORM,
    number: "version",
    confirm_path: "/step-up/change_policy",
    send_path: "/orders/change_policy",
    request_path: "commands/change_policy/requests",
    issue_path: "commands/change_policy",
};


/// The fields of the form as the platform names them, the number as a number.
pub fn order_values(order: &OrderKind, form: &Form) -> Map<String, Value> {
    order
        .spec
        .fields
        .iter()
        .map(|known| {
            let given = field(form, known.name);
            let value = if known.name == order.number {
                json!(whole_number(given))
            } else {
                json!(given)
            };
            (known.name.to_owned(), value)
        })
        .collect()
}


pub fn request_body(order: &OrderKind, form: &Form) -> String {
    Value::Object(order_values(order, form)).to_string()
}


/// The issue route knows no ticket and refuses an unknown key; the digest is the platform's to compute.
pub fn issue_body(order: &OrderKind, form: &Form) -> String {
    let mut values = order_values(order, form);
    values.remove(TICKET_FIELD);
    values.insert(REQUEST_ID_FIELD.to_owned(), json!(field(form, REQUEST_ID_FIELD)));
    Value::Object(values).to_string()
}


/// The text of a listed code; an unlisted code or a body that is not the platform's error is unknown.
pub fn named_refusal(codes: &OrderCodes, body: &[u8]) -> OrderFailure {
    serde_json::from_slice::<ErrorEnvelope>(body)
        .ok()
        .and_then(|envelope| codes.iter().find(|(code, _)| *code == envelope.error.code))
        .map_or(OrderFailure::Unknown, |(_, key)| OrderFailure::Named(key))
}


/// A call that never left ordered nothing; once the request may have been written, nobody here knows.
pub fn unsent(failure: &CallStart) -> OrderFailure {
    match failure {
        CallStart::Early(_) => OrderFailure::Named("order_no_slot"),
        CallStart::Send(error) if error.is_connect() => OrderFailure::Named("order_no_connection"),
        CallStart::Send(_) => OrderFailure::Unknown,
    }
}


/// `post_judged` under the client's own deadline.
pub async fn post_order(
    client: &ApiClient,
    source: IpAddr,
    token: &SecretString,
    (path, body): (&str, String),
    codes: &OrderCodes,
) -> Result<Vec<u8>, OrderFailure> {
    let window = CallWindow {
        until: Instant::now() + client.deadline,
        limit: ORDER_REPLY_BYTES,
    };
    post_judged(client, source, token, &window, (path, Some(body)), codes).await
}


/// One call, never repeated: its refusal is read under the cap and judged by its code alone.
pub async fn post_judged(
    client: &ApiClient,
    source: IpAddr,
    token: &SecretString,
    window: &CallWindow,
    (path, body): (&str, Option<String>),
    codes: &OrderCodes,
) -> Result<Vec<u8>, OrderFailure> {
    let (_permit, response) = start_call(client, window, source, Method::POST, path, Some(token), body)
        .await
        .map_err(|failure| unsent(&failure))?;
    let status = response.status();
    if status == StatusCode::UNAUTHORIZED {
        Err(OrderFailure::SignedOut)
    } else {
        let bytes = read_capped(response, window.limit).await.map_err(|_unread| OrderFailure::Unknown)?;
        if status.is_success() {
            Ok(bytes)
        } else {
            Err(named_refusal(codes, &bytes))
        }
    }
}


/// The reply must be about the machine, the action and the ticket that were sent.
pub fn requested_of(order: &OrderKind, form: &Form, bytes: &[u8]) -> Option<RequestedOrder> {
    serde_json::from_slice::<RequestedOrder>(bytes)
        .ok()
        .filter(|reply| reply.agent == field(form, "agent") && reply.action == order.word && reply.ticket == field(form, TICKET_FIELD))
}


pub fn issued_of(bytes: &[u8]) -> Option<IssuedOrder> {
    serde_json::from_slice::<IssuedOrder>(bytes)
        .ok()
        .filter(|issued| valid_id(&issued.command_id) && issued.sequence > 0)
}


/// Every row is the platform's; the hidden form sends back what was typed, which the platform compares by its own digest.
pub fn order_summary(order: &'static OrderKind, form: &Form, requested: RequestedOrder) -> StepUpSummary {
    StepUpSummary {
        kind: order.word,
        request_id: requested.request_id,
        digest: Some(requested.digest),
        rows: vec![
            ("order_agent", requested.agent),
            ("order_action", requested.action),
            ("order_summary", requested.summary),
            ("order_ticket", requested.ticket),
        ],
        action: order.send_path.to_owned(),
        fields: order
            .spec
            .fields
            .iter()
            .map(|known| (known.name, field(form, known.name).to_owned()))
            .collect(),
    }
}


/// The status of a page of ours; a `403` also lets the layer say that the page is not switched on.
pub fn failure_status(failure: OrderFailure) -> StatusCode {
    match failure {
        OrderFailure::SignedOut => StatusCode::UNAUTHORIZED,
        OrderFailure::Named(FORBIDDEN_KEY) => StatusCode::FORBIDDEN,
        OrderFailure::Named(_) => StatusCode::CONFLICT,
        OrderFailure::Unknown => StatusCode::BAD_GATEWAY,
    }
}


/// The reason, when it is known, and what became of the order.
pub fn failure_markup(language: Language, failure: OrderFailure) -> Markup {
    let (reason, outcome) = match failure {
        OrderFailure::SignedOut => (Some("step_up_signed_out"), "order_nothing"),
        OrderFailure::Named(key) => (Some(key), "order_nothing"),
        OrderFailure::Unknown => (None, "order_unknown"),
    };
    html! {
        h1 { (text(language, "title_error")) }
        @if let Some(key) = reason { div class="notice" { (text(language, key)) } }
        div class="notice" { (text(language, outcome)) }
    }
}


pub fn log_failure(call: &'static str, failure: OrderFailure) {
    let outcome = format!("{failure:?}");
    tracing::warn!(call, outcome, "order call failed");
}


pub fn issue_refused(state: &WebState, principal: &Principal, language: Language, failure: OrderFailure) -> Response {
    log_failure("issue", failure);
    if failure == OrderFailure::SignedOut {
        drop_session(state, &principal.key);
    }
    refused_body(language, failure_status(failure), "title_error", failure_markup(language, failure))
}


/// Nothing is done by a request, whatever its answer: the reason when it has one, `outcome`, then the form as it was filled.
pub fn request_refused(
    state: &WebState,
    principal: &Principal,
    language: Language,
    (draft, outcome): (&Draft<'_>, &'static str),
    failure: OrderFailure,
) -> Response {
    log_failure("request", failure);
    let named = match failure {
        OrderFailure::Named(key) => Some(key),
        OrderFailure::SignedOut | OrderFailure::Unknown => None,
    };
    if failure == OrderFailure::SignedOut {
        api_failure(state, principal, language, &ApiFailure::Unauthorized)
    } else {
        let body = html! {
            h1 { (text(language, draft.spec.title)) }
            @if let Some(key) = named { div class="notice" { (text(language, key)) } }
            div class="notice" { (text(language, outcome)) }
            (form_markup(language, &principal.csrf, draft.spec, &draft.action, draft.values))
        };
        refused_body(language, failure_status(failure), draft.spec.title, body)
    }
}


pub fn sent_page(language: Language, principal: &Principal, order: &OrderKind, agent: &str, issued: &IssuedOrder) -> Markup {
    let rows = [
        ("order_agent", agent.to_owned()),
        ("order_action", order.word.to_owned()),
        ("order_sequence", issued.sequence.to_string()),
        ("order_command_id", issued.command_id.clone()),
    ];
    layout(
        language,
        "title_order_sent",
        Some(menu_of(principal)),
        html! {
            h1 { (text(language, "title_order_sent")) }
            table {
                @for (key, value) in &rows { tr { th { (text(language, key)) } td { (value) } } }
            }
            div { (text(language, "order_sent_note")) }
            (go(ORDERS_PATH, text(language, "nav_orders")))
            (go("/events", text(language, "nav_events")))
        },
    )
}


/// The machine field when the address names one machine, once, by a valid id; anything else fills nothing.
pub fn named_agent(query: Option<&str>) -> Form {
    let named: Vec<String> = form_urlencoded::parse(query.unwrap_or("").as_bytes())
        .filter(|(name, _)| name == AGENT.name)
        .map(|(_, value)| value.into_owned())
        .collect();
    match named.as_slice() {
        [agent] if is_agent_id(agent, MAX_AGENT_ID_BYTES) => Form::from([(AGENT.name.to_owned(), agent.clone())]),
        _ => Form::new(),
    }
}


/// The forms only: no API call and no permission decided here.
pub async fn show_orders(State(state): State<SharedWeb>, RawQuery(query): RawQuery, headers: HeaderMap) -> Response {
    let language = language_of(&headers);
    let values = named_agent(query.as_deref());
    merge(
        current_principal(&state, &headers).map(|principal| html_response(StatusCode::OK, &orders_page(language, menu_of(&principal), &values), &[])),
    )
}


/// Session, form and token, then every field, then the one call; the page is made from the platform's reply.
pub async fn submit_order_request(
    state: &WebState,
    source: IpAddr,
    headers: &HeaderMap,
    body: Body,
    order: &'static OrderKind,
) -> Result<Response, Refused> {
    let language = language_of(headers);
    let (principal, form) = write_request(state, headers, body, &state.limits).await?;
    let draft = write_draft(order.spec, order.confirm_path, "", &form);
    if faults_of(&draft).is_empty() {
        Ok(())
    } else {
        Err(Box::new(refused_form(language, &principal.csrf, &draft, false)))
    }?;
    let client = state.api.load_full();
    let refused = |failure: OrderFailure| Box::new(request_refused(state, &principal, language, (&draft, "order_not_confirmed"), failure));
    let bytes = post_order(
        &client,
        source,
        &principal.token,
        (order.request_path, request_body(order, &form)),
        REQUEST_CODES,
    )
    .await
    .map_err(refused)?;
    let requested = requested_of(order, &form, &bytes).ok_or_else(|| refused(OrderFailure::Unknown))?;
    let summary = order_summary(order, &form, requested);
    let page = step_up_page(language, menu_of(&principal), &summary).map_err(|_unshown| refused(OrderFailure::Unknown))?;
    Ok(html_response(StatusCode::OK, &page, &[]))
}


/// Session, form and token, then every field and the request id, then the one call that orders.
pub async fn submit_order(state: &WebState, source: IpAddr, headers: &HeaderMap, body: Body, order: &'static OrderKind) -> Result<Response, Refused> {
    let language = language_of(headers);
    let (principal, form) = write_request(state, headers, body, &state.limits).await?;
    let refused = |failure: OrderFailure| Box::new(issue_refused(state, &principal, language, failure));
    let known = faults_of(&write_draft(order.spec, order.send_path, "", &form)).is_empty();
    if known && valid_desktop_id(field(&form, REQUEST_ID_FIELD)) {
        Ok(())
    } else {
        let failure = failure_markup(language, OrderFailure::Named("error_bad_request"));
        Err(Box::new(refused_body(language, StatusCode::BAD_REQUEST, "title_error", failure)))
    }?;
    let client = state.api.load_full();
    let bytes = post_order(
        &client,
        source,
        &principal.token,
        (order.issue_path, issue_body(order, &form)),
        ISSUE_CODES,
    )
    .await
    .map_err(refused)?;
    let issued = issued_of(&bytes).ok_or_else(|| refused(OrderFailure::Unknown))?;
    Ok(html_response(
        StatusCode::OK,
        &sent_page(language, &principal, order, field(&form, "agent"), &issued),
        &[],
    ))
}


pub async fn update_confirm_submit(
    State(state): State<SharedWeb>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    merge(submit_order_request(&state, peer.ip(), &headers, body, &UPDATE_ORDER).await)
}


pub async fn update_order_submit(
    State(state): State<SharedWeb>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    merge(submit_order(&state, peer.ip(), &headers, body, &UPDATE_ORDER).await)
}


pub async fn policy_confirm_submit(
    State(state): State<SharedWeb>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    merge(submit_order_request(&state, peer.ip(), &headers, body, &POLICY_ORDER).await)
}


pub async fn policy_order_submit(
    State(state): State<SharedWeb>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    merge(submit_order(&state, peer.ip(), &headers, body, &POLICY_ORDER).await)
}
