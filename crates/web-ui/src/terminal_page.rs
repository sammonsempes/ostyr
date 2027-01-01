//! A terminal asked for by a person: the form, the one request to the platform, the page the passkey confirms, then the one call that opens it.

use crate::advance::CreatedWire;
use crate::api::{opened_terminal, valid_desktop_id, valid_shell_reference, MAX_SHELL_REFERENCE_BYTES};
use crate::error::{ApiFailure, HandleRefusal};
use crate::forms::{faults_of, form_markup, FormField, FormSpec, FIELD, POST};
use crate::model::{Language, Menu, Principal, WebState};
use crate::orders::{failure_status, log_failure, post_order, request_refused, OrderFailure, FORBIDDEN_KEY, REQUEST_ID_FIELD, TICKET_FIELD};
use crate::pages::{go, layout, step_up_page};
use crate::routes::{
    api_failure, current_principal, field, html_response, language_of, merge, refused_body, refused_form, require, write_draft, write_request,
};
use crate::session::menu_of;
use crate::step_up::{StepUpSummary, SHELL_KIND, SHELL_REQUEST_PATH};
use crate::strings::text;
use crate::terminal::{fill, reserve, terminal_on};
use crate::types::{Form, OrderCodes, Refused, SharedWeb};
use axum::body::Body;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use maud::{html, Markup};
use serde_json::json;
use std::net::{IpAddr, SocketAddr};


pub const SHELL_CONFIRM_PATH: &str = "/step-up/shell";


/// Where the confirmed form goes: `request_id`, and `asset` and `ticket` as they were typed.
pub const TERMINAL_OPEN_PATH: &str = "/terminal/open";


pub const ASSET_FIELD: &str = "asset";


pub static TERMINAL_FORM: FormSpec = FormSpec {
    title: "nav_terminal",
    method: POST,
    submit: "order_continue",
    fields: &[
        FormField {
            name: ASSET_FIELD,
            label: "order_agent",
            max: MAX_SHELL_REFERENCE_BYTES,
            rule: "rule_reference",
            valid: |form| valid_shell_reference(field(form, ASSET_FIELD)),
            ..FIELD
        },
        FormField {
            name: TICKET_FIELD,
            label: "order_ticket",
            max: MAX_SHELL_REFERENCE_BYTES,
            rule: "rule_reference",
            valid: |form| valid_shell_reference(field(form, TICKET_FIELD)),
            ..FIELD
        },
    ],
};


/// The refusals of a request that have their own sentence; a request opens nothing, so any other code is safe with the general one.
pub static SHELL_CODES: &OrderCodes = &[
    ("identity_refused", FORBIDDEN_KEY),
    ("forbidden", FORBIDDEN_KEY),
    ("mfa_enrolment_required", FORBIDDEN_KEY),
    ("too_many", "terminal_too_many"),
    ("bad_request", "order_bad_values"),
    ("busy", "order_busy"),
    ("too_many_requests", "order_busy"),
    ("unavailable", "open_unavailable"),
];


pub const SHELL_OPEN_PATH: &str = "remote-shell/sessions";


pub const SESSIONS_PATH: &str = "/remote-shell";


/// Its sentence says itself what the first confirmation may have done.
pub const USED_KEY: &str = "terminal_used";


/// The refusals of an open that prove that this confirmation opened nothing; any other code, `issue_failed`, `publish_unconfirmed` and `ticket_unavailable` among them, may have opened a terminal.
pub static OPEN_CODES: &OrderCodes = &[
    ("already_used", USED_KEY),
    ("asset", "terminal_no_machine"),
    ("asset_unavailable", "terminal_no_machine"),
    ("mfa_missing", "terminal_passkey"),
    ("mfa_other_request", "terminal_passkey"),
    ("mfa_other_tenant", "terminal_passkey"),
    ("mfa_other_subject", "terminal_passkey"),
    ("mfa_not_fresh", "terminal_passkey"),
    ("mfa_expired", "terminal_passkey"),
    ("approval_required", "terminal_approval"),
    ("too_many_approvals", "terminal_approval"),
    ("tenant_full", "terminal_full"),
    ("busy", "terminal_busy"),
    ("no_key", "terminal_unsigned"),
    ("sequence_gap", "terminal_unsigned"),
    ("not_found", "terminal_gone"),
    ("not_requester", "terminal_refused"),
    ("requester", "terminal_refused"),
    ("request_id", "terminal_refused"),
    ("tenant", "terminal_refused"),
    ("role", "terminal_refused"),
    ("ticket", "terminal_refused"),
    ("identity_refused", "terminal_refused"),
    ("forbidden", "terminal_refused"),
    ("mfa_enrolment_required", "terminal_refused"),
    ("bad_request", "terminal_refused"),
];


/// The sentence of each end byte of `terminal_relay.rs`; `general` is `00` and a byte of no line, and the last three are said by the script alone.
pub const TERMINAL_ENDS: [(&str, &str); 21] = [
    ("01", "terminal_end_idle"),
    ("02", "terminal_end_max"),
    ("03", "terminal_end_recording"),
    ("04", "terminal_end_channel"),
    ("05", "terminal_end_user"),
    ("06", "terminal_end_clock"),
    ("07", "terminal_end_issue"),
    ("08", "terminal_end_abandoned"),
    ("09", "terminal_end_claim"),
    ("0a", "terminal_end_secret"),
    ("0b", "terminal_end_exit"),
    ("0c", "terminal_end_unproved"),
    ("0d", "terminal_end_frame"),
    ("0e", "terminal_end_count"),
    ("0f", "terminal_end_oversized"),
    ("80", "terminal_end_slow"),
    ("81", "terminal_end_session"),
    ("general", "terminal_end_general"),
    ("refused", "terminal_end_refused"),
    ("lost", "terminal_end_lost"),
    ("flood", "terminal_end_flood"),
];


/// Why the script pasted nothing.
pub const TERMINAL_PASTES: [(&str, &str); 2] = [("control", "terminal_paste_control"), ("large", "terminal_paste_large")];


/// What the page of an open terminal shows; the machine is the text of the form, which nothing ties to the request, and the handle is all the browser gets of the ticket.
pub struct TerminalView<'a> {
    pub asset: &'a str,
    pub session_id: &'a str,
    pub max_seconds: u32,
    pub idle_seconds: u32,
    pub handle: &'a str,
}


/// The session, then the setting: while the terminal is off its addresses do not exist.
pub fn terminal_principal(state: &WebState, headers: &HeaderMap) -> Result<Principal, Refused> {
    let principal = current_principal(state, headers)?;
    require(terminal_on(state), language_of(headers), StatusCode::NOT_FOUND, "error_not_found")?;
    Ok(principal)
}


pub fn terminal_page(language: Language, menu: Menu<'_>) -> Markup {
    layout(
        language,
        TERMINAL_FORM.title,
        Some(menu),
        html! {
            h1 { (text(language, TERMINAL_FORM.title)) }
            div { (text(language, "terminal_intro")) }
            (form_markup(language, menu.csrf, &TERMINAL_FORM, SHELL_CONFIRM_PATH, &Form::new()))
            (go("/remote-shell", text(language, "title_shell")))
        },
    )
}


/// The platform sends back neither the machine nor the ticket: the page shows, and posts, the two values that were sent to it.
pub fn shell_summary(language: Language, form: &Form, request_id: String) -> StepUpSummary {
    let (asset, ticket) = (field(form, ASSET_FIELD), field(form, TICKET_FIELD));
    StepUpSummary {
        kind: SHELL_KIND,
        request_id,
        digest: None,
        rows: vec![
            ("order_agent", asset.to_owned()),
            ("order_ticket", ticket.to_owned()),
            ("terminal_action", text(language, "terminal_action_text").to_owned()),
        ],
        action: TERMINAL_OPEN_PATH.to_owned(),
        fields: vec![(ASSET_FIELD, asset.to_owned()), (TICKET_FIELD, ticket.to_owned())],
    }
}


/// The form only: no API call, no permission decided here, nothing read from the address.
pub async fn show_terminal(State(state): State<SharedWeb>, headers: HeaderMap) -> Response {
    let language = language_of(&headers);
    merge(terminal_principal(&state, &headers).map(|principal| html_response(StatusCode::OK, &terminal_page(language, menu_of(&principal)), &[])))
}


/// Session, setting, form and token, then both fields, then the one call: it registers a request and opens nothing.
pub async fn submit_shell_request(state: &WebState, source: IpAddr, headers: &HeaderMap, body: Body) -> Result<Response, Refused> {
    let language = language_of(headers);
    terminal_principal(state, headers)?;
    let (principal, form) = write_request(state, headers, body, &state.limits).await?;
    let draft = write_draft(&TERMINAL_FORM, SHELL_CONFIRM_PATH, "", &form);
    if faults_of(&draft).is_empty() {
        Ok(())
    } else {
        Err(Box::new(refused_form(language, &principal.csrf, &draft, false)))
    }?;
    let client = state.api.load_full();
    let refused = |failure: OrderFailure| Box::new(request_refused(state, &principal, language, (&draft, "terminal_not_opened"), failure));
    let sent = json!({ ASSET_FIELD: field(&form, ASSET_FIELD), TICKET_FIELD: field(&form, TICKET_FIELD) }).to_string();
    let bytes = post_order(&client, source, &principal.token, (SHELL_REQUEST_PATH, sent), SHELL_CODES)
        .await
        .map_err(refused)?;
    let created: CreatedWire = serde_json::from_slice(&bytes).map_err(|_unread| refused(OrderFailure::Unknown))?;
    let summary = shell_summary(language, &form, created.request_id);
    let page = step_up_page(language, menu_of(&principal), &summary).map_err(|_unshown| refused(OrderFailure::Unknown))?;
    Ok(html_response(StatusCode::OK, &page, &[]))
}


pub async fn shell_confirm_submit(
    State(state): State<SharedWeb>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    merge(submit_shell_request(&state, peer.ip(), &headers, body).await)
}


pub fn opened_page(language: Language, menu: Menu<'_>, view: &TerminalView<'_>) -> Markup {
    let rows = [
        ("col_session", view.session_id.to_owned()),
        ("terminal_max", view.max_seconds.to_string()),
        ("terminal_idle", view.idle_seconds.to_string()),
    ];
    layout(
        language,
        TERMINAL_FORM.title,
        Some(menu),
        html! {
            h1 { (text(language, "terminal_asked_for")) ": " (view.asset) }
            table {
                @for (key, value) in &rows { tr { th { (text(language, key)) } td { (value) } } }
            }
            div { (text(language, "terminal_frame")) }
            div { (text(language, "terminal_keys")) }
            div class="notice" id="terminal-waiting" { (text(language, "terminal_waiting")) }
            @for (end, key) in &TERMINAL_ENDS {
                div class="notice" id=(format!("terminal-end-{end}")) data-end hidden { (text(language, key)) }
            }
            @for (refusal, key) in &TERMINAL_PASTES {
                div class="notice" id=(format!("terminal-paste-{refusal}")) data-paste hidden { (text(language, key)) }
            }
            div id="terminal-paste-lines" hidden { (text(language, "terminal_paste_lines")) }
            button id="terminal-close" type="button" { (text(language, "terminal_close")) }
            link rel="stylesheet" href="/xterm.css";
            div id="terminal" data-handle=(view.handle) {}
            (go(SESSIONS_PATH, text(language, "title_shell")))
            script src="/xterm.js" {}
            script src="/terminal.js" {}
        },
    )
}


/// The one address our page may open a socket to; none for a host the URL grammar admits and a policy would read as more than a name.
pub fn socket_source(origin: &str) -> Option<String> {
    let authority = origin.strip_prefix("https://")?;
    let (host, port) = authority.split_once(':').unwrap_or((authority, "0"));
    let named = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit() || b".-".contains(&byte);
    let plain = !host.is_empty() && host.bytes().all(named) && !port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit());
    plain.then(|| format!("wss://{authority}"))
}


/// The policy of `TERMINAL_OPEN_PATH` alone: the library writes its own styles, and no script but ours runs.
pub fn terminal_policy(origin: &str) -> String {
    let connect = socket_source(origin).unwrap_or_else(|| "'none'".to_owned());
    format!(
        "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src {connect}; img-src 'none'; \
         frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    )
}


/// The reason, when it is known, and what this confirmation did; only the unknown sends to the list of sessions.
pub fn open_failure_markup(language: Language, failure: OrderFailure) -> Markup {
    let (reason, outcome) = match failure {
        OrderFailure::Named(USED_KEY) => (USED_KEY, None),
        OrderFailure::Named(key) => (key, Some("terminal_none_opened")),
        OrderFailure::SignedOut | OrderFailure::Unknown => ("terminal_unknown", None),
    };
    html! {
        h1 { (text(language, TERMINAL_FORM.title)) }
        div class="notice" { (text(language, reason)) }
        @if let Some(key) = outcome { div class="notice" { (text(language, key)) } }
        @if failure == OrderFailure::Unknown { (go(SESSIONS_PATH, text(language, "title_shell"))) }
    }
}


pub fn open_refused(state: &WebState, principal: &Principal, language: Language, failure: OrderFailure) -> Response {
    log_failure("terminal_open", failure);
    if failure == OrderFailure::SignedOut {
        api_failure(state, principal, language, &ApiFailure::Unauthorized)
    } else {
        refused_body(
            language,
            failure_status(failure),
            TERMINAL_FORM.title,
            open_failure_markup(language, failure),
        )
    }
}


/// No place, no call: a shell nobody can reach is never opened.
pub fn place_refused(language: Language, refusal: &HandleRefusal) -> Response {
    let (status, key) = match refusal {
        HandleRefusal::PerSession | HandleRefusal::Full => (StatusCode::TOO_MANY_REQUESTS, "terminal_no_place"),
        HandleRefusal::Random(_) | HandleRefusal::Gone => (StatusCode::SERVICE_UNAVAILABLE, "open_unavailable"),
    };
    refused_body(
        language,
        status,
        TERMINAL_FORM.title,
        open_failure_markup(language, OrderFailure::Named(key)),
    )
}


pub fn open_fields_valid(form: &Form) -> bool {
    valid_desktop_id(field(form, REQUEST_ID_FIELD))
        && valid_shell_reference(field(form, ASSET_FIELD))
        && valid_shell_reference(field(form, TICKET_FIELD))
}


/// Session, setting, form and token, then the three fields, then a place for the ticket, then the one call that opens the shell, never repeated.
pub async fn submit_terminal_open(state: &WebState, source: IpAddr, headers: &HeaderMap, body: Body) -> Result<Response, Refused> {
    let language = language_of(headers);
    terminal_principal(state, headers)?;
    let (principal, form) = write_request(state, headers, body, &state.limits).await?;
    require(open_fields_valid(&form), language, StatusCode::BAD_REQUEST, "error_bad_request")?;
    let guard =
        reserve(&state.handles, state.random, &principal.key, (state.clock)()).map_err(|refusal| Box::new(place_refused(language, &refusal)))?;
    let client = state.api.load_full();
    let refused = |failure: OrderFailure| Box::new(open_refused(state, &principal, language, failure));
    let request_id = field(&form, REQUEST_ID_FIELD);
    let sent = json!({ REQUEST_ID_FIELD: request_id }).to_string();
    let bytes = post_order(&client, source, &principal.token, (SHELL_OPEN_PATH, sent), OPEN_CODES)
        .await
        .map_err(refused)?;
    let opened = opened_terminal(&bytes, request_id).map_err(|failure| {
        let reason = failure.to_string();
        tracing::warn!(reason, "the answer to a terminal open was refused");
        refused(OrderFailure::Unknown)
    })?;
    let handle = fill(guard, opened.attach_ticket, opened.session_id, (state.clock)()).map_err(|_gone| refused(OrderFailure::Unknown))?;
    let view = TerminalView {
        asset: field(&form, ASSET_FIELD),
        session_id: request_id,
        max_seconds: opened.max_seconds,
        idle_seconds: opened.idle_seconds,
        handle: &handle,
    };
    Ok(html_response(StatusCode::OK, &opened_page(language, menu_of(&principal), &view), &[]))
}


pub async fn terminal_open_submit(
    State(state): State<SharedWeb>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    merge(submit_terminal_open(&state, peer.ip(), &headers, body).await)
}
