//! The malware scan of one machine: the one call that orders it, what a refusal means, and the page that reads what the machine answered.

use crate::advance::malformed;
use crate::api::{call_limited, valid_id, valid_outcome_word};
use crate::error::ApiFailure;
use crate::forms::{faults_of, form_markup, Draft, FormField, FormSpec, FIELD, POST};
use crate::model::{Language, Principal, WebState};
use crate::orders::{failure_status, log_failure, post_order, OrderFailure, AGENT, FORBIDDEN_KEY, ORDER_REPLY_BYTES};
use crate::pages::scan_page;
use crate::routes::{
    api_failure, current_principal, field, html_response, language_of, merge, refused_body, refused_form, write_draft, write_request,
};
use crate::session::{drop_session, menu_of};
use crate::strings::text;
use crate::types::{Form, OrderCodes, Refused, SharedWeb};
use crate::way_out::{redirect_to, Refusal};
use axum::body::Body;
use axum::extract::rejection::PathRejection;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use maud::{html, Markup};
use serde::Deserialize;
use serde_json::json;
use siem_ingest::identity::{is_agent_id, MAX_AGENT_ID_BYTES};
use std::net::{IpAddr, SocketAddr};


/// Our own address of the order; the page of its answer is below it.
pub const SCAN_PATH: &str = "/orders/av_scan";


/// The platform's path of the order; the outcome is read below it.
pub const SCAN_CALL: &str = "commands/av_scan";


pub const PATH_FIELD: &str = "path";


/// The platform's limit on the JSON of the order, where each backslash and each quote takes two bytes.
pub const SCAN_BODY_BYTES: usize = 1_024;


/// One more than the longest path that fits beside a machine of one letter: a path the browser cuts there is always refused.
pub const MAX_SCAN_PATH_CHARS: usize = 1_002;


/// The refusals that prove that this request ordered nothing; any other code is unknown.
pub static SCAN_CODES: &OrderCodes = &[
    ("bad_request", "order_bad_values"),
    ("payload_too_large", "scan_path_long"),
    ("invalid_agent", "order_bad_agent"),
    ("invalid_payload", "scan_path_refused"),
    ("not_configured", "order_not_configured"),
    ("machine_absent", "order_absent"),
    ("presence_unavailable", "order_presence"),
    ("too_many_requests", "order_busy"),
    ("busy", "order_busy"),
    ("signing_key_unusable", "order_key"),
    ("no_key", "order_key"),
    ("sequence_gap", "order_gap"),
    ("agent_limit", "order_agent_limit"),
    ("agent_queue_full", "order_queue_full"),
    ("orders_unavailable", "order_unpublished"),
    ("forbidden", FORBIDDEN_KEY),
    ("mfa_enrolment_required", FORBIDDEN_KEY),
];


pub static SCAN_FORM: FormSpec = FormSpec {
    title: "title_order_scan",
    method: POST,
    submit: "scan_send",
    fields: &[
        AGENT,
        FormField {
            name: PATH_FIELD,
            label: "scan_path",
            max: MAX_SCAN_PATH_CHARS,
            rule: "rule_scan_path",
            valid: |form| plain_path(field(form, PATH_FIELD)),
            ..FIELD
        },
    ],
};


/// The platform's reply to an order that left.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct SentScan {
    pub command_id: String,
    pub sequence: u64,
    pub issued_at: u64,
}


/// The answer of one order as the platform tells it: a state word, and the word of the machine when it has one.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ScanOutcome {
    pub state: String,
    pub reason: Option<String>,
}


/// What the page says of an answer: fixed sentences, then the word of the machine as a quotation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanAnswer {
    pub lines: &'static [&'static str],
    pub word: Option<String>,
}


/// The three parts of the address of an answer, each inside its grammar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanKey {
    pub agent: String,
    pub sequence: u64,
    pub issued_at: u64,
}


/// The platform decides what a path is: only an empty one or a control character is refused here.
pub fn plain_path(path: &str) -> bool {
    !path.is_empty() && !path.chars().any(char::is_control)
}


pub fn scan_body(form: &Form) -> String {
    json!({ "agent": field(form, AGENT.name), "path": field(form, PATH_FIELD) }).to_string()
}


/// The digits of the platform's own path: no sign, no leading zero, inside `u64`.
pub fn decimal(digits: &str) -> Option<u64> {
    let plain = digits.bytes().all(|byte| byte.is_ascii_digit()) && !digits.starts_with('0');
    digits.parse().ok().filter(|_| plain)
}


pub fn scan_key((agent, sequence, issued_at): (String, String, String)) -> Option<ScanKey> {
    let known = is_agent_id(&agent, MAX_AGENT_ID_BYTES);
    let (order, second) = decimal(&sequence).zip(decimal(&issued_at)).filter(|_| known)?;
    Some(ScanKey {
        agent,
        sequence: order,
        issued_at: second,
    })
}


/// The same three parts below our address and below the platform's.
pub fn scan_address(root: &str, key: &ScanKey) -> String {
    format!("{root}/{}/{}/{}", key.agent, key.sequence, key.issued_at)
}


/// The machine is the one of the form, which was checked; the two numbers are those of the reply.
pub fn sent_scan(agent: &str, bytes: &[u8]) -> Option<ScanKey> {
    serde_json::from_slice::<SentScan>(bytes)
        .ok()
        .filter(|sent| valid_id(&sent.command_id) && sent.sequence > 0 && sent.issued_at > 0)
        .map(|sent| ScanKey {
            agent: agent.to_owned(),
            sequence: sent.sequence,
            issued_at: sent.issued_at,
        })
}


/// The table of the platform's own text: no answer is ever told as health, and what is not in it is unreadable.
pub fn scan_answer(outcome: &ScanOutcome) -> ScanAnswer {
    let known = outcome.reason.as_deref().filter(|word| valid_outcome_word(word));
    let lines: &'static [&'static str] = match (outcome.state.as_str(), known) {
        ("success", Some("ok")) => &["scan_none_found"],
        ("failure", Some("threat_found")) => &["scan_threat"],
        ("failure", Some("spool_full" | "append_failed")) => &["scan_threat_unstored"],
        ("failure", Some("scan_ended")) => &["scan_ended"],
        ("failure", Some("scan_busy")) => &["scan_no_result", "scan_maybe_threat", "scan_was_busy"],
        ("failure", Some(_)) => &["scan_no_result", "scan_maybe_threat"],
        ("outcome_unknown", _) => &["scan_no_answer"],
        _ => &["scan_unreadable"],
    };
    ScanAnswer {
        lines,
        word: known.filter(|_| lines.contains(&"scan_no_result")).map(str::to_owned),
    }
}


/// The form as it was filled, below what became of the order: only when nothing was ordered, so that nobody is invited to send it twice.
pub fn scan_refusal(language: Language, csrf: &str, draft: &Draft<'_>, failure: OrderFailure) -> Markup {
    let reason = match failure {
        OrderFailure::SignedOut => Some("step_up_signed_out"),
        OrderFailure::Named(key) => Some(key),
        OrderFailure::Unknown => None,
    };
    html! {
        h1 { (text(language, draft.spec.title)) }
        @if let Some(key) = reason {
            div class="notice" { (text(language, key)) }
            div class="notice" { (text(language, "scan_nothing_ordered")) }
        } @else {
            div class="notice" { (text(language, "order_unknown")) }
        }
        @if matches!(failure, OrderFailure::Named(_)) { (form_markup(language, csrf, draft.spec, &draft.action, draft.values)) }
    }
}


pub fn scan_refused(state: &WebState, principal: &Principal, language: Language, draft: &Draft<'_>, failure: OrderFailure) -> Response {
    log_failure("av_scan", failure);
    if failure == OrderFailure::SignedOut {
        drop_session(state, &principal.key);
    }
    let body = scan_refusal(language, &principal.csrf, draft, failure);
    refused_body(language, failure_status(failure), draft.spec.title, body)
}


/// Session, form and token, then the machine, the path and the length of what will be sent, then the one call.
pub async fn submit_scan(state: &WebState, source: IpAddr, headers: &HeaderMap, body: Body) -> Result<Response, Refused> {
    let language = language_of(headers);
    let (principal, form) = write_request(state, headers, body, &state.limits).await?;
    let draft = write_draft(&SCAN_FORM, SCAN_PATH, "", &form);
    if faults_of(&draft).is_empty() {
        Ok(())
    } else {
        Err(Box::new(refused_form(language, &principal.csrf, &draft, false)))
    }?;
    let sent = scan_body(&form);
    if sent.len() <= SCAN_BODY_BYTES {
        Ok(())
    } else {
        let long = scan_refusal(language, &principal.csrf, &draft, OrderFailure::Named("scan_path_long"));
        Err(Box::new(refused_body(language, StatusCode::BAD_REQUEST, SCAN_FORM.title, long)))
    }?;
    let client = state.api.load_full();
    let refused = |failure: OrderFailure| Box::new(scan_refused(state, &principal, language, &draft, failure));
    let bytes = post_order(&client, source, &principal.token, (SCAN_CALL, sent), SCAN_CODES)
        .await
        .map_err(refused)?;
    let key = sent_scan(field(&form, AGENT.name), &bytes).ok_or_else(|| refused(OrderFailure::Unknown))?;
    Ok(redirect_to(&scan_address(SCAN_PATH, &key)))
}


/// An answer that cannot be read says so and keeps what the person must know: the order may already have left.
pub fn unread_outcome(state: &WebState, principal: &Principal, language: Language, failure: &ApiFailure) -> Response {
    let refused = api_failure(state, principal, language, failure);
    match refused.extensions().get::<Refusal>() {
        Some(found) => {
            let body = html! {
                (found.body)
                div class="notice" { (text(language, "scan_unread")) }
            };
            refused_body(language, refused.status(), found.title, body)
        }
        None => refused,
    }
}


/// Session, then the three parts of the address, then one read; it orders nothing.
pub async fn show_scan_page(
    state: &WebState,
    source: IpAddr,
    headers: &HeaderMap,
    parts: Option<(String, String, String)>,
) -> Result<Response, Refused> {
    let language = language_of(headers);
    let principal = current_principal(state, headers)?;
    let key = parts.and_then(scan_key).ok_or_else(|| malformed(language))?;
    let client = state.api.load_full();
    let unread = |failure: ApiFailure| Box::new(unread_outcome(state, &principal, language, &failure));
    let bytes = call_limited(&client, source, &scan_address(SCAN_CALL, &key), &principal.token, ORDER_REPLY_BYTES)
        .await
        .map_err(unread)?;
    let outcome: ScanOutcome = serde_json::from_slice(&bytes).map_err(|error| unread(error.into()))?;
    let page = scan_page(language, menu_of(&principal), &key, &scan_answer(&outcome));
    Ok(html_response(StatusCode::OK, &page, &[]))
}


pub async fn scan_submit(State(state): State<SharedWeb>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Body) -> Response {
    merge(submit_scan(&state, peer.ip(), &headers, body).await)
}


pub async fn show_scan(
    State(state): State<SharedWeb>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    path: Result<Path<(String, String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Response {
    let parts = path
        .map(|Path(found)| found)
        .inspect_err(|_rejection| tracing::warn!("scan path refused"))
        .ok();
    merge(show_scan_page(&state, peer.ip(), &headers, parts).await)
}
