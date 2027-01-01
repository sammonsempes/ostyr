use crate::advance::{deployment_advance_submit, deployment_confirm_submit, deployment_refresh_submit};
use crate::api::{
    cert_filter, checked_observable, checked_status_incident, events_window, get_alert, get_asset, get_attack, get_case, get_cert, get_dhcp, get_grc,
    get_grc_csv, get_oncall_alert, get_playbook_run, get_posture, get_risk_entity, get_shell_session, get_sla, get_sla_csv, get_software,
    get_state_asset, get_vuln_asset, list_alerts, list_assets, list_attack, list_backups, list_case_links, list_case_observables, list_cases,
    list_certs, list_desktop_sessions, list_events, list_findings, list_grc, list_groups, list_look, list_machines, list_oncall, list_playbook_runs,
    list_risk, list_shell_sessions, list_sla, list_states, list_vulns, login, logout, look_date, machines_table, no_state, parse_dhcp_address,
    parse_dhcp_mac, parse_dhcp_time, parse_dhcp_window, post_alert_triage, post_case_action, post_case_comment, post_case_link, post_case_observable,
    post_desktop_open, post_desktop_request, post_oncall_change, post_status_incident, probe_dhcp, probe_posture, probe_reports, read_hosts,
    read_network, read_workstations, risk_kind, search_events, shell_open_filter, system_cell, valid_asset_cursor, valid_case_id, valid_cert_cursor,
    valid_cursor, valid_desktop_cursor, valid_desktop_id, valid_events_cursor, valid_events_dataset, valid_events_host, valid_events_text,
    valid_hunt_cursor, valid_id, valid_shell_cursor, valid_shell_filter_requester, valid_shell_reference, valid_state_cursor, valid_state_id,
    valid_vuln_cursor, verdict_filter, DesktopCreatedView, HostsRun, DEFAULT_EVENTS_WINDOW, FORWARDED, HOSTS_DEADLINE, MAX_COMMENT_CHARS,
    MAX_EVENTS_DATASET_BYTES, MAX_EVENTS_HOST_BYTES, MAX_EVENTS_TEXT_BYTES, MAX_NOTE_CHARS, MAX_OBSERVABLE_CHARS, MAX_SOURCE_CHARS,
    MAX_STATUS_NOTE_CHARS, MAX_STATUS_SERVICE_CHARS, MAX_STATUS_TITLE_CHARS, RUN_CHANGED_KEY, SECONDS_PER_DAY, VERDICT_ALL, VERDICT_DEFAULT,
};
use crate::deployments::{show_deployment, show_deployments};
use crate::error::{ApiFailure, FormRefusal, SessionError};
use crate::forms::{
    action_spec, faults_of, refused_markup, values_of, Control, Draft, FormSpec, COMMENT_FORM, DESKTOP_FORM, EVENTS_FORM, LEASE_AT_FORM,
    LEASE_MAC_FORM, LINK_FORM, OBSERVABLE_FORM, POSTURE_FORM, REPORT_FORM, SEARCH_FORM, SHELL_FORM, STATE_FORM, STATUS_FORM, TRIAGE_FORM,
};
use crate::model::{
    ApiClient, DhcpQuery, EventsQuery, EventsSearch, Language, LinksPanel, MachinesTable, ObservablesPanel, OncallAction, Opened, Principal,
    ReportState, ShellQuery, StateListView, WebLimits, WebState,
};
use crate::orders::{policy_confirm_submit, policy_order_submit, show_orders, update_confirm_submit, update_order_submit};
use crate::pages::{
    alert_page, alerts_page, asset_page, assets_page, attack_page, attack_report_page, backup_page, case_page, cases_page, cert_page, certs_page,
    compliance_asset_page, compliance_page, desktop_created_page, desktop_page, dhcp_page, error_body, events_page, events_stopped_body, grc_page,
    grc_report_page, groups_page, hosts_page, hunts_page, login_page, network_page, oncall_alert_page, oncall_page, passkey_login_page,
    playbook_page, playbook_run_page, posture_form_page, posture_page, posture_refused_body, risk_entity_page, risk_page, searching,
    shell_detail_page, shell_page, sla_page, sla_report_page, software_page, status_incident_opened_page, status_incident_page, vuln_asset_page,
    vuln_never_body, vulns_page, window_time, workstations_page, PASSKEY_SCRIPT, STEP_UP_SCRIPT, STYLESHEET, TERMINAL_SCRIPT, XTERM_SCRIPT,
    XTERM_STYLE,
};
use crate::passkey::{passkey_finish_submit, passkey_start_submit};
use crate::scan::{scan_submit, show_scan};
use crate::session::{
    admit_login, clear_cookie, cookie_value, create_session, csrf_matches, drop_session, find_session, menu_of, new_secret, set_cookie,
    LANGUAGE_COOKIE, LANGUAGE_COOKIE_SECONDS, LOGIN_COOKIE, LOGIN_COOKIE_SECONDS, SESSION_COOKIE,
};
use crate::step_up::{step_up_begin_submit, step_up_complete_submit};
use crate::strings::{checked_action, checked_triage_status};
use crate::terminal_page::{shell_confirm_submit, show_terminal, terminal_open_submit, terminal_policy, SHELL_CONFIRM_PATH, TERMINAL_OPEN_PATH};
use crate::terminal_route::{terminal_socket, TERMINAL_WS_PATH};
use crate::types::{Form, Refused, SharedWeb};
use crate::way_out::{
    alert_asked, done_text, draw_refusals, keep_alert, known_alert, location_value, object_address, redirect_done, show_parent, ObjectPage, Refusal,
    ALERT_FIELD, DONE_ADDED, DONE_COMMENTED, DONE_HELD, DONE_LINKED, DONE_SAVED, DONE_SENT,
};
use axum::body::{to_bytes, Body};
use axum::extract::{ConnectInfo, Path, Query, RawQuery, Request, State};
use axum::http::header::{
    HeaderName, HeaderValue, CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_SECURITY_POLICY, CONTENT_TYPE, LOCATION, REFERRER_POLICY, SET_COOKIE,
    STRICT_TRANSPORT_SECURITY, X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::{from_fn_with_state, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use core_api::middleware::{forwarded_address, X_FORWARDED_FOR};
use maud::Markup;
use secrecy::SecretString;
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::time::{timeout, Instant};
use url::form_urlencoded;


pub const CSP: &str = "default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";


pub const LOGIN_CSP: &str =
    "default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'; script-src 'self'; connect-src 'self'";


/// The exact addresses whose answer may run a script of ours.
pub const LOGIN_CSP_PATHS: [&str; 6] = [
    "/login",
    "/passkey.js",
    "/step-up/update",
    "/step-up/change_policy",
    "/step-up/deployment",
    SHELL_CONFIRM_PATH,
];


pub const SECURITY_HEADERS: [(HeaderName, HeaderValue); 5] = [
    (STRICT_TRANSPORT_SECURITY, HeaderValue::from_static("max-age=31536000; includeSubDomains")),
    (X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff")),
    (X_FRAME_OPTIONS, HeaderValue::from_static("DENY")),
    (CACHE_CONTROL, HeaderValue::from_static("no-store")),
    (REFERRER_POLICY, HeaderValue::from_static("no-referrer")),
];


pub const HTML_TYPE: HeaderValue = HeaderValue::from_static("text/html; charset=utf-8");


pub const CSS_TYPE: HeaderValue = HeaderValue::from_static("text/css; charset=utf-8");


pub const MAX_LIMIT: u32 = 100;


pub const DEFAULT_WEIGHT: f32 = 1.0;


pub const NO_WEIGHT: f32 = 0.0;


pub const FALLBACK_LANGUAGE: Language = Language::English;


/// Counts one forwarding header event and warns when the count is a power of two, so the log stays bounded and never carries header text.
pub fn note_forwarding(counter: &AtomicU64, what: &'static str) -> u64 {
    let count = counter.fetch_add(1, Ordering::Relaxed).saturating_add(1);
    if count.is_power_of_two() {
        tracing::warn!(count, what, "forwarding headers handled");
    }
    count
}


/// The source of a request: the TCP peer, unless the peer is a trusted forwarder, which must then name the client (`None`, never its own address).
pub fn resolve_source(state: &WebState, peer: SocketAddr, headers: &HeaderMap) -> Option<SocketAddr> {
    let canonical = peer.ip().to_canonical();
    if state.forwarders.load().iter().any(|network| network.contains(&canonical)) {
        forwarded_address(headers).map(|address| SocketAddr::new(address, peer.port()))
    } else {
        if headers.contains_key(FORWARDED) || headers.contains_key(X_FORWARDED_FOR) {
            note_forwarding(&state.ignored_forwarding, "ignored");
        }
        Some(peer)
    }
}


/// Outermost layer: replaces the connection address by the forwarded client address of a trusted forwarder, else 400.
pub async fn forwarding(State(state): State<SharedWeb>, mut request: Request, next: Next) -> Response {
    let peer = request.extensions().get::<ConnectInfo<SocketAddr>>().map(|connection| connection.0);
    match peer.map(|address| resolve_source(&state, address, request.headers())) {
        Some(None) => {
            note_forwarding(&state.refused_forwarding, "refused");
            StatusCode::BAD_REQUEST.into_response()
        }
        Some(Some(source)) => {
            request.extensions_mut().insert(ConnectInfo(source));
            next.run(request).await
        }
        None => next.run(request).await,
    }
}


/// A text no header can hold gives the policy that allows the least.
pub fn policy_header(policy: &str) -> HeaderValue {
    HeaderValue::from_str(policy).unwrap_or_else(|error| {
        tracing::error!(%error, "a content policy is not a valid header value");
        HeaderValue::from_static(CSP)
    })
}


/// The policy of an answer: one snapshot of the origin, and only while the terminal is on does its page get its own.
pub fn policy_of(state: &WebState, path: &str) -> HeaderValue {
    let origin = state.public_origin.load_full();
    match origin.as_deref() {
        Some(public_origin) if path == TERMINAL_OPEN_PATH => policy_header(&terminal_policy(public_origin)),
        _ if LOGIN_CSP_PATHS.contains(&path) => HeaderValue::from_static(LOGIN_CSP),
        _ => HeaderValue::from_static(CSP),
    }
}


pub async fn harden(State(state): State<SharedWeb>, request: Request, next: Next) -> Response {
    let path = request.uri().path().to_owned();
    let mut response = next.run(request).await;
    SECURITY_HEADERS.iter().for_each(|(name, value)| {
        response.headers_mut().insert(name.clone(), value.clone());
    });
    response.headers_mut().insert(CONTENT_SECURITY_POLICY, policy_of(&state, &path));
    response
}


pub fn language_from_code(code: &str) -> Option<Language> {
    match code {
        "en" => Some(Language::English),
        "fr" => Some(Language::French),
        _ => None,
    }
}


/// The supported language with the highest `q`, the first listed on a tie; `q=0` and malformed weights exclude a tag.
pub fn accept_language(value: &str) -> Option<Language> {
    value
        .split(',')
        .filter_map(|entry| {
            let mut parts = entry.split(';');
            let tag = parts.next()?.trim().split('-').next()?.to_ascii_lowercase();
            let weight = parts
                .next()
                .map_or(Some(DEFAULT_WEIGHT), |parameter| parameter.trim().strip_prefix("q=")?.parse::<f32>().ok())?;
            language_from_code(&tag).filter(|_| weight > NO_WEIGHT).map(|language| (language, weight))
        })
        .min_by(|left, right| right.1.total_cmp(&left.1))
        .map(|(language, _)| language)
}


/// The explicit choice (cookie) first, then `Accept-Language`, then English.
pub fn language_of(headers: &HeaderMap) -> Language {
    cookie_value(headers, LANGUAGE_COOKIE)
        .and_then(|code| language_from_code(&code))
        .or_else(|| {
            headers
                .get(axum::http::header::ACCEPT_LANGUAGE)
                .and_then(|value| value.to_str().ok())
                .and_then(accept_language)
        })
        .unwrap_or(FALLBACK_LANGUAGE)
}


pub fn cookie_header(cookie: &str) -> HeaderValue {
    HeaderValue::from_str(cookie).unwrap_or_else(|error| {
        tracing::error!(%error, "a cookie is not a valid header value");
        HeaderValue::from_static("")
    })
}


pub fn html_response(status: StatusCode, markup: &Markup, cookies: &[String]) -> Response {
    let mut response = (status, [(CONTENT_TYPE, HTML_TYPE)], markup.0.clone()).into_response();
    cookies.iter().for_each(|cookie| {
        response.headers_mut().append(SET_COOKIE, cookie_header(cookie));
    });
    response
}


/// A fixed target: the only value of a request that reaches `Location` is an identifier that passed its grammar (`way_out.rs`, `signed_in`).
pub fn redirect(location: &'static str, cookies: &[String]) -> Response {
    let mut response = (StatusCode::SEE_OTHER, [(LOCATION, HeaderValue::from_static(location))]).into_response();
    cookies.iter().for_each(|cookie| {
        response.headers_mut().append(SET_COOKIE, cookie_header(cookie));
    });
    response
}


/// A refusal of ours: the text of `key`, drawn with its ways out by the layer.
pub fn refusal(language: Language, status: StatusCode, key: &str) -> Response {
    refused_body(language, status, "title_error", error_body(language, key))
}


pub fn refused_body(language: Language, status: StatusCode, title: &'static str, body: Markup) -> Response {
    let mut response = status.into_response();
    response.extensions_mut().insert(Refusal { language, title, body });
    response
}


/// A form refused by a check made here, with its fields named, or by the platform, without one; a value only our own page writes gives the plain refusal.
pub fn refused_form(language: Language, csrf: &str, draft: &Draft<'_>, platform: bool) -> Response {
    let faults = faults_of(draft);
    let written = faults.iter().any(|fault| matches!(fault.control, Control::Hidden));
    if written || (faults.is_empty() && !platform) {
        refusal(language, StatusCode::BAD_REQUEST, "error_bad_request")
    } else {
        let body = refused_markup(language, csrf, draft, &faults);
        refused_body(language, StatusCode::BAD_REQUEST, draft.spec.title, body)
    }
}


/// A failed call behind a form: a `400` draws the form again, every other failure is the page of its class.
pub fn form_failure(
    state: &WebState,
    principal: &Principal,
    language: Language,
    (draft, platform): (&Draft<'_>, bool),
    failure: &ApiFailure,
) -> Response {
    match failure {
        ApiFailure::BadRequest => {
            let class = failure_class(failure);
            tracing::warn!(class, "a form was refused");
            refused_form(language, &principal.csrf, draft, platform)
        }
        other => api_failure(state, principal, language, other),
    }
}


pub fn require(accepted: bool, language: Language, status: StatusCode, key: &str) -> Result<(), Refused> {
    if accepted {
        Ok(())
    } else {
        Err(Box::new(refusal(language, status, key)))
    }
}


pub fn merge(result: Result<Response, Refused>) -> Response {
    result.unwrap_or_else(|refused| *refused)
}


pub fn form_refusal(language: Language, reason: FormRefusal) -> Response {
    match reason {
        FormRefusal::Timeout => refusal(language, StatusCode::REQUEST_TIMEOUT, "error_form_slow"),
        FormRefusal::TooLarge => refusal(language, StatusCode::PAYLOAD_TOO_LARGE, "error_form_large"),
        FormRefusal::Malformed => refusal(language, StatusCode::BAD_REQUEST, "error_bad_request"),
    }
}


pub fn session_refusal(language: Language, failure: &SessionError) -> Response {
    tracing::error!(%failure, "cannot open a session");
    match failure {
        SessionError::Full => refusal(language, StatusCode::SERVICE_UNAVAILABLE, "error_full"),
        SessionError::Random(_) => refusal(language, StatusCode::INTERNAL_SERVER_ERROR, "error_generic"),
    }
}


/// A fixed class name per failure, safe to log: never the URL, the status text or an API value.
pub fn failure_class(failure: &ApiFailure) -> &'static str {
    match failure {
        ApiFailure::Unauthorized => "unauthorized",
        ApiFailure::Forbidden => "forbidden",
        ApiFailure::NotFound => "not_found",
        ApiFailure::BadId => "bad_id",
        ApiFailure::Throttled => "throttled",
        ApiFailure::BadRequest => "bad_request",
        ApiFailure::Unavailable(_) => "unavailable",
        ApiFailure::Handshake(_) => "handshake",
        ApiFailure::Conflict(_) => "conflict",
        ApiFailure::OpenRefused(_, _) => "open_refused",
        ApiFailure::Unreadable => "unreadable",
        ApiFailure::ReadLimit => "read_limit",
        ApiFailure::RowsOverBound => "rows_over_bound",
        ApiFailure::Status(_) => "status",
        ApiFailure::TooLarge => "too_large",
        ApiFailure::Malformed(_) => "malformed",
        ApiFailure::Json { .. } => "json",
    }
}


/// The status of an open refusal page: a 503 stays a 503, everything else (a 403) is a 403.
pub fn open_status(status: u16) -> StatusCode {
    if status == StatusCode::SERVICE_UNAVAILABLE.as_u16() {
        StatusCode::SERVICE_UNAVAILABLE
    } else {
        StatusCode::FORBIDDEN
    }
}


/// A page for a failed API call: our own text per class, never the API's.
pub fn api_refusal(language: Language, failure: &ApiFailure) -> Response {
    let class = failure_class(failure);
    tracing::warn!(class, "API call failed");
    match failure {
        ApiFailure::Unauthorized | ApiFailure::Forbidden => refusal(language, StatusCode::FORBIDDEN, "error_forbidden"),
        ApiFailure::NotFound | ApiFailure::BadId => refusal(language, StatusCode::NOT_FOUND, "error_not_found"),
        ApiFailure::Throttled => refusal(language, StatusCode::TOO_MANY_REQUESTS, "error_throttled"),
        ApiFailure::BadRequest => refusal(language, StatusCode::BAD_REQUEST, "error_bad_request"),
        ApiFailure::Conflict(key) => refusal(language, StatusCode::CONFLICT, key),
        ApiFailure::OpenRefused(status, key) => refusal(language, open_status(*status), key),
        ApiFailure::Unreadable => refusal(language, StatusCode::UNPROCESSABLE_ENTITY, "oncall_unreadable"),
        ApiFailure::ReadLimit => refusal(language, StatusCode::UNPROCESSABLE_ENTITY, "error_read_limit"),
        ApiFailure::RowsOverBound => refusal(language, StatusCode::SERVICE_UNAVAILABLE, "error_rows_over_bound"),
        ApiFailure::Unavailable(_)
        | ApiFailure::Handshake(_)
        | ApiFailure::Status(_)
        | ApiFailure::TooLarge
        | ApiFailure::Malformed(_)
        | ApiFailure::Json { .. } => refusal(language, StatusCode::BAD_GATEWAY, "error_unavailable"),
    }
}


/// An API `401` ends the session here too, whatever its cause.
pub fn api_failure(state: &WebState, principal: &Principal, language: Language, failure: &ApiFailure) -> Response {
    match failure {
        ApiFailure::Unauthorized => {
            drop_session(state, &principal.key);
            redirect("/login", &[clear_cookie(SESSION_COOKIE)])
        }
        other => api_refusal(language, other),
    }
}


/// At most `form_bytes` within `form_timeout`, so a slow or endless body cannot hold the handler; a name given twice is there twice.
pub async fn read_pairs(body: Body, limits: &WebLimits) -> Result<Vec<(String, String)>, FormRefusal> {
    let bytes = timeout(limits.form_timeout, to_bytes(body, limits.form_bytes))
        .await
        .map_err(|_elapsed| FormRefusal::Timeout)?
        .map_err(|_refused| FormRefusal::TooLarge)?;
    Ok(form_urlencoded::parse(&bytes).into_owned().collect())
}


pub async fn read_form(body: Body, limits: &WebLimits) -> Result<Form, FormRefusal> {
    Ok(read_pairs(body, limits).await?.into_iter().collect())
}


/// A search form refused: its fields are in the query.
pub fn search_draft<'form>(spec: &'static FormSpec, action: &str, values: &'form Form) -> Draft<'form> {
    write_draft(spec, action, "", values)
}


/// A form that writes, sent to `leaf` below a checked address.
pub fn write_draft<'form>(spec: &'static FormSpec, address: &str, leaf: &str, values: &'form Form) -> Draft<'form> {
    Draft {
        spec,
        action: format!("{address}{leaf}"),
        values,
    }
}


/// Without a cursor every value sent came from the form, so a `400` of the API is about one of them.
pub fn first_page(query: &Form) -> bool {
    !query.contains_key("cursor")
}


pub fn current_principal(state: &WebState, headers: &HeaderMap) -> Result<Principal, Refused> {
    find_session(state, headers).ok_or_else(|| Box::new(redirect("/login", &[])))
}


pub async fn index() -> Response {
    redirect("/alerts", &[])
}


pub const SCRIPT_TYPE: HeaderValue = HeaderValue::from_static("text/javascript; charset=utf-8");


pub async fn passkey_script(State(state): State<SharedWeb>, headers: HeaderMap) -> Response {
    if state.passkey.load(Ordering::SeqCst) {
        (StatusCode::OK, [(CONTENT_TYPE, SCRIPT_TYPE)], PASSKEY_SCRIPT).into_response()
    } else {
        refusal(language_of(&headers), StatusCode::NOT_FOUND, "error_not_found")
    }
}


/// Served whatever the `login` setting is: with password login the API answers the step-up itself with a 503.
pub async fn step_up_script() -> Response {
    (StatusCode::OK, [(CONTENT_TYPE, SCRIPT_TYPE)], STEP_UP_SCRIPT).into_response()
}


/// The library of the terminal, served whatever the settings are.
pub async fn xterm_script() -> Response {
    (StatusCode::OK, [(CONTENT_TYPE, SCRIPT_TYPE)], XTERM_SCRIPT).into_response()
}


pub async fn terminal_script() -> Response {
    (StatusCode::OK, [(CONTENT_TYPE, SCRIPT_TYPE)], TERMINAL_SCRIPT).into_response()
}


pub async fn xterm_style() -> Response {
    (StatusCode::OK, [(CONTENT_TYPE, CSS_TYPE)], XTERM_STYLE).into_response()
}


pub async fn stylesheet() -> Response {
    (StatusCode::OK, [(CONTENT_TYPE, CSS_TYPE)], STYLESHEET).into_response()
}


pub const HEALTH_BODY: &str = "ok\n";


/// Liveness only: no state, no API call.
pub async fn health() -> Response {
    (
        StatusCode::OK,
        [(CONTENT_TYPE, "text/plain; charset=utf-8"), (CACHE_CONTROL, "no-store")],
        HEALTH_BODY,
    )
        .into_response()
}


pub async fn not_found(headers: HeaderMap) -> Response {
    refusal(language_of(&headers), StatusCode::NOT_FOUND, "error_not_found")
}


/// The switch token is the session's CSRF token, or the login cookie's value on the sign-in page.
pub fn switch_token_valid(state: &WebState, headers: &HeaderMap, form: &Form) -> bool {
    find_session(state, headers).is_some_and(|principal| csrf_matches(&principal.csrf, field(form, "csrf"))) || login_csrf_valid(headers, form)
}


pub async fn submit_language(state: &WebState, code: &str, headers: &HeaderMap, body: Body) -> Result<Response, Refused> {
    let language = language_of(headers);
    let form = read_form(body, &state.limits)
        .await
        .map_err(|reason| Box::new(form_refusal(language, reason)))?;
    require(switch_token_valid(state, headers, &form), language, StatusCode::FORBIDDEN, "error_csrf")?;
    require(language_from_code(code).is_some(), language, StatusCode::NOT_FOUND, "error_not_found")?;
    Ok(redirect("/alerts", &[set_cookie(LANGUAGE_COOKIE, code, LANGUAGE_COOKIE_SECONDS)]))
}


pub async fn switch_language(State(state): State<SharedWeb>, Path(code): Path<String>, headers: HeaderMap, body: Body) -> Response {
    merge(submit_language(&state, &code, &headers, body).await)
}


/// The sign-in page of the current mode with a new token: the pages opened before it can no longer be sent.
pub fn fresh_login(state: &WebState, language: Language, status: StatusCode, note: Option<&'static str>, alert: Option<&str>) -> Response {
    let passkey = state.passkey.load(Ordering::SeqCst);
    match new_secret(state.random) {
        Ok(csrf) => html_response(
            status,
            &if passkey {
                passkey_login_page(language, &csrf, note, alert)
            } else {
                login_page(language, &csrf, note, alert)
            },
            &[set_cookie(LOGIN_COOKIE, &csrf, LOGIN_COOKIE_SECONDS)],
        ),
        Err(failure) => session_refusal(language, &failure),
    }
}


pub async fn login_form(State(state): State<SharedWeb>, headers: HeaderMap, Query(query): Query<Form>, RawQuery(raw): RawQuery) -> Response {
    let alert = raw.as_deref().and_then(alert_asked);
    fresh_login(&state, language_of(&headers), StatusCode::OK, done_text(&query), alert.as_deref())
}


/// Login CSRF is the double-submit of a `__Host-` cookie: both values must be present, non-empty and equal.
pub fn login_csrf_valid(headers: &HeaderMap, form: &Form) -> bool {
    cookie_value(headers, LOGIN_COOKIE)
        .zip(form.get("csrf"))
        .is_some_and(|(cookie, field)| !cookie.is_empty() && csrf_matches(&cookie, field))
}


pub const MAX_USERNAME_BYTES: usize = 256;


pub const MAX_PASSWORD_BYTES: usize = 1024;


pub const MAX_TOTP_BYTES: usize = 16;


pub fn field<'form>(form: &'form Form, name: &str) -> &'form str {
    form.get(name).map_or("", String::as_str)
}


pub fn credentials_shaped(username: &str, password: &str, totp: &str) -> bool {
    !username.is_empty()
        && username.len() <= MAX_USERNAME_BYTES
        && !password.is_empty()
        && password.len() <= MAX_PASSWORD_BYTES
        && totp.len() <= MAX_TOTP_BYTES
}


/// Ends sessions at the API for the tokens the UI just dropped; a failure is logged and never blocks the caller.
pub async fn end_remote(client: &ApiClient, source: IpAddr, tokens: &[SecretString]) {
    for token in tokens {
        logout(client, source, token)
            .await
            .unwrap_or_else(|failure| tracing::warn!(class = failure_class(&failure), "the API did not confirm the logout of a dropped session"));
    }
}


/// Replaces the presented session by a new one; every token the UI drops, or cannot keep, is ended at the API.
pub async fn open_session(
    state: &WebState,
    client: &ApiClient,
    source: IpAddr,
    headers: &HeaderMap,
    username: &str,
    token: SecretString,
) -> Result<Opened, Refused> {
    let language = language_of(headers);
    let previous: Vec<SecretString> = find_session(state, headers)
        .into_iter()
        .inspect(|found| drop_session(state, &found.key))
        .map(|found| found.token)
        .collect();
    let spare = token.clone();
    match create_session(state, username, token) {
        Ok(opened) => {
            end_remote(client, source, &previous).await;
            end_remote(client, source, &opened.evicted).await;
            Ok(opened)
        }
        Err(failure) => {
            end_remote(client, source, &previous).await;
            end_remote(client, source, &[spare]).await;
            Err(Box::new(session_refusal(language, &failure)))
        }
    }
}


pub async fn submit_login(state: &WebState, source: IpAddr, headers: &HeaderMap, body: Body) -> Result<Response, Refused> {
    let language = language_of(headers);
    require(!state.passkey.load(Ordering::SeqCst), language, StatusCode::NOT_FOUND, "error_not_found")?;
    require(admit_login(state, source), language, StatusCode::TOO_MANY_REQUESTS, "error_throttled")?;
    let form = read_form(body, &state.limits)
        .await
        .map_err(|reason| Box::new(form_refusal(language, reason)))?;
    if login_csrf_valid(headers, &form) {
        check_login(state, source, headers, &form).await
    } else {
        let alert = known_alert(field(&form, ALERT_FIELD));
        Err(Box::new(fresh_login(
            state,
            language,
            StatusCode::FORBIDDEN,
            Some("login_expired"),
            alert,
        )))
    }
}


/// The alert asked before the sign-in, else the list.
pub fn signed_in(alert: Option<&str>, cookies: &[String]) -> Response {
    let mut response = redirect("/alerts", cookies);
    if let Some(id) = alert {
        response.headers_mut().insert(LOCATION, location_value(&format!("/alerts/{id}")));
    }
    response
}


/// Every refusal of the credentials is one page, the enrolment and the malformed ones included: which one it was is never said.
pub async fn check_login(state: &WebState, source: IpAddr, headers: &HeaderMap, form: &Form) -> Result<Response, Refused> {
    let language = language_of(headers);
    let (username, password, totp) = (field(form, "username"), field(form, "password"), field(form, "totp_code"));
    let alert = known_alert(field(form, ALERT_FIELD));
    let client = state.api.load_full();
    let outcome = if credentials_shaped(username, password, totp) {
        login(&client, source, username, password, Some(totp).filter(|code| !code.is_empty())).await
    } else {
        Err(ApiFailure::Unauthorized)
    };
    match outcome {
        Ok(token) => {
            let opened = open_session(state, &client, source, headers, username, token).await?;
            Ok(signed_in(
                alert,
                &[
                    set_cookie(SESSION_COOKIE, &opened.id, state.limits.session_seconds),
                    clear_cookie(LOGIN_COOKIE),
                ],
            ))
        }
        Err(ApiFailure::Unauthorized | ApiFailure::Forbidden | ApiFailure::BadRequest) => Ok(html_response(
            StatusCode::UNAUTHORIZED,
            &login_page(language, field(form, "csrf"), Some("login_failed"), alert),
            &[],
        )),
        Err(failure) => Err(Box::new(api_refusal(language, &failure))),
    }
}


pub async fn login_submit(State(state): State<SharedWeb>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Body) -> Response {
    merge(submit_login(&state, peer.ip(), &headers, body).await)
}


pub async fn submit_logout(state: &WebState, source: IpAddr, headers: &HeaderMap, body: Body) -> Result<Response, Refused> {
    let language = language_of(headers);
    let principal = current_principal(state, headers)?;
    let form = read_form(body, &state.limits)
        .await
        .map_err(|reason| Box::new(form_refusal(language, reason)))?;
    require(
        csrf_matches(&principal.csrf, field(&form, "csrf")),
        language,
        StatusCode::FORBIDDEN,
        "error_csrf",
    )?;
    let client = state.api.load_full();
    logout(&client, source, &principal.token)
        .await
        .unwrap_or_else(|failure| tracing::warn!(class = failure_class(&failure), "the API did not confirm the logout"));
    drop_session(state, &principal.key);
    Ok(redirect("/login", &[clear_cookie(SESSION_COOKIE)]))
}


pub async fn logout_submit(State(state): State<SharedWeb>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Body) -> Response {
    merge(submit_logout(&state, peer.ip(), &headers, body).await)
}


pub fn parse_limit(query: &BTreeMap<String, String>) -> Result<Option<u32>, FormRefusal> {
    query
        .get("limit")
        .map(|text| {
            text.parse::<u32>()
                .ok()
                .filter(|limit| (1..=MAX_LIMIT).contains(limit))
                .ok_or(FormRefusal::Malformed)
        })
        .transpose()
}


pub fn parse_cursor(query: &BTreeMap<String, String>) -> Result<Option<&str>, FormRefusal> {
    query
        .get("cursor")
        .map(|text| Some(text.as_str()).filter(|cursor| valid_cursor(cursor)).ok_or(FormRefusal::Malformed))
        .transpose()
}


pub async fn show_alerts_page(state: &WebState, source: IpAddr, headers: &HeaderMap, query: &BTreeMap<String, String>) -> Result<Response, Refused> {
    let language = language_of(headers);
    let principal = current_principal(state, headers)?;
    let cursor = parse_cursor(query).map_err(|reason| Box::new(form_refusal(language, reason)))?;
    let limit = parse_limit(query).map_err(|reason| Box::new(form_refusal(language, reason)))?;
    let client = state.api.load_full();
    let page = list_alerts(&client, source, &principal.token, cursor, limit)
        .await
        .map_err(|failure| Box::new(api_failure(state, &principal, language, &failure)))?;
    Ok(html_response(StatusCode::OK, &alerts_page(language, menu_of(&principal), &page), &[]))
}


pub async fn show_alerts(
    State(state): State<SharedWeb>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(query): Query<BTreeMap<String, String>>,
) -> Response {
    merge(show_alerts_page(&state, peer.ip(), &headers, &query).await)
}


pub async fn show_alert_page(state: &WebState, source: IpAddr, headers: &HeaderMap, id: &str, query: &Form) -> Result<Response, Refused> {
    let language = language_of(headers);
    let principal = current_principal(state, headers).map_err(|refused| keep_alert(refused, id, query))?;
    require(valid_id(id), language, StatusCode::NOT_FOUND, "error_not_found")?;
    let client = state.api.load_full();
    let alert = get_alert(&client, source, &principal.token, id)
        .await
        .map_err(|failure| keep_alert(Box::new(api_failure(state, &principal, language, &failure)), id, query))?;
    let page = alert_page(language, menu_of(&principal), &alert, &state.meanings.load_full(), done_text(query));
    Ok(html_response(StatusCode::OK, &page, &[]))
}


pub async fn show_alert(
    State(state): State<SharedWeb>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(query): Query<Form>,
) -> Response {
    merge(show_alert_page(&state, peer.ip(), &headers, &id, &query).await)
}


pub async fn show_cases_page(state: &WebState, source: IpAddr, headers: &HeaderMap, query: &BTreeMap<String, String>) -> Result<Response, Refused> {
    let language = language_of(headers);
    let principal = current_principal(state, headers)?;
    let cursor = parse_cursor(query).map_err(|reason| Box::new(form_refusal(language, reason)))?;
    let limit = parse_limit(query).map_err(|reason| Box::new(form_refusal(language, reason)))?;
    let client = state.api.load_full();
    let page = list_cases(&client, source, &principal.token, cursor, limit)
        .await
        .map_err(|failure| Box::new(api_failure(state, &principal, language, &failure)))?;
    Ok(html_response(
        StatusCode::OK,
        &cases_page(language, menu_of(&principal), &page, limit),
        &[],
    ))
}


pub async fn show_cases(
    State(state): State<SharedWeb>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(query): Query<BTreeMap<String, String>>,
) -> Response {
    merge(show_cases_page(&state, peer.ip(), &headers, &query).await)
}


pub fn parse_links_cursor(query: &BTreeMap<String, String>) -> Result<Option<&str>, FormRefusal> {
    query
        .get("links_cursor")
        .map(|text| Some(text.as_str()).filter(|cursor| valid_cursor(cursor)).ok_or(FormRefusal::Malformed))
        .transpose()
}


/// The panel of the linked alerts: a `401` ends the session, any other failure is our unavailable text and the case page still renders.
pub async fn load_links(
    state: &WebState,
    client: &ApiClient,
    source: IpAddr,
    principal: &Principal,
    language: Language,
    (id, cursor): (&str, Option<&str>),
) -> Result<LinksPanel, Refused> {
    match list_case_links(client, source, &principal.token, id, cursor).await {
        Ok(page) => Ok(LinksPanel::Shown(page)),
        Err(ApiFailure::Unauthorized) => Err(Box::new(api_failure(state, principal, language, &ApiFailure::Unauthorized))),
        Err(failure) => {
            let class = failure_class(&failure);
            tracing::warn!(class, "the linked alerts could not be read");
            Ok(LinksPanel::Unavailable)
        }
    }
}


pub async fn show_case_page(
    state: &WebState,
    source: IpAddr,
    headers: &HeaderMap,
    id: &str,
    query: &BTreeMap<String, String>,
) -> Result<Response, Refused> {
    let language = language_of(headers);
    let principal = current_principal(state, headers)?;
    require(valid_case_id(id), language, StatusCode::NOT_FOUND, "error_not_found")?;
    let cursor = parse_links_cursor(query).map_err(|reason| Box::new(form_refusal(language, reason)))?;
    let client = state.api.load_full();
    let case = get_case(&client, source, &principal.token, id)
        .await
        .map_err(|failure| Box::new(api_failure(state, &principal, language, &failure)))?;
    let panel = load_links(state, &client, source, &principal, language, (id, cursor)).await?;
    let observables = load_observables(state, &client, source, &principal, language, id).await?;
    Ok(html_response(
        StatusCode::OK,
        &case_page(language, menu_of(&principal), &case, (&panel, &observables), done_text(query)),
        &[],
    ))
}


pub async fn show_case(
    State(state): State<SharedWeb>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(query): Query<BTreeMap<String, String>>,
) -> Response {
    merge(show_case_page(&state, peer.ip(), &headers, &id, &query).await)
}


pub fn parse_asset_cursor(query: &BTreeMap<String, String>) -> Result<Option<&str>, FormRefusal> {
    query
        .get("cursor")
        .map(|text| {
            Some(text.as_str())
                .filter(|cursor| valid_asset_cursor(cursor))
                .ok_or(FormRefusal::Malformed)
        })
        .transpose()
}


pub async fn show_assets_page(state: &WebState, source: IpAddr, headers: &HeaderMap, query: &BTreeMap<String, String>) -> Result<Response, Refused> {
    let language = language_of(headers);
    let principal = current_principal(state, headers)?;
    let cursor = parse_asset_cursor(query).map_err(|reason| Box::new(form_refusal(language, reason)))?;
    let limit = parse_limit(query).map_err(|reason| Box::new(form_refusal(language, reason)))?;
    let client = state.api.load_full();
    let page = list_assets(&client, source, &principal.token, cursor, limit)
        .await
        .map_err(|failure| Box::new(api_failure(state, &principal, language, &failure)))?;
    Ok(html_response(
        StatusCode::OK,
        &assets_page(language, menu_of(&principal), &page, limit),
        &[],
    ))
}


pub async fn show_assets(
    State(state): State<SharedWeb>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(query): Query<BTreeMap<String, String>>,
) -> Response {
    merge(show_assets_page(&state, peer.ip(), &headers, &query).await)
}


/// What every read of one hosts, workstations or network page shares; its deadline starts here, before the first read.
pub fn hosts_run<'a>(state: &WebState, client: &'a ApiClient, token: &'a SecretString, source: IpAddr) -> HostsRun<'a> {
    HostsRun {
        client,
        source,
        token,
        until: Instant::now() + HOSTS_DEADLINE,
        to: (state.wall)().max(0).unsigned_abs(),
    }
}


pub async fn show_hosts_page(state: &WebState, source: IpAddr, headers: &HeaderMap) -> Result<Response, Refused> {
    let language = language_of(headers);
    let principal = current_principal(state, headers)?;
    let client = state.api.load_full();
    let view = read_hosts(&hosts_run(state, &client, &principal.token, source))
        .await
        .map_err(|failure| Box::new(api_failure(state, &principal, language, &failure)))?;
    Ok(html_response(StatusCode::OK, &hosts_page(language, menu_of(&principal), &view), &[]))
}


pub async fn show_hosts(State(state): State<SharedWeb>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap) -> Response {
    merge(show_hosts_page(&state, peer.ip(), &headers).await)
}


pub async fn show_workstations_page(state: &WebState, source: IpAddr, headers: &HeaderMap) -> Result<Response, Refused> {
    let language = language_of(headers);
    let principal = current_principal(state, headers)?;
    let client = state.api.load_full();
    let listed = state.workstations.load_full();
    let view = read_workstations(&hosts_run(state, &client, &principal.token, source), &listed)
        .await
        .map_err(|failure| Box::new(api_failure(state, &principal, language, &failure)))?;
    Ok(html_response(
        StatusCode::OK,
        &workstations_page(language, menu_of(&principal), &view),
        &[],
    ))
}


pub async fn show_workstations(State(state): State<SharedWeb>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap) -> Response {
    merge(show_workstations_page(&state, peer.ip(), &headers).await)
}


pub async fn show_software_page(state: &WebState, source: IpAddr, headers: &HeaderMap, agent: &str) -> Result<Response, Refused> {
    let language = language_of(headers);
    let principal = current_principal(state, headers)?;
    let client = state.api.load_full();
    let view = get_software(&client, source, &principal.token, agent)
        .await
        .map_err(|failure| Box::new(api_failure(state, &principal, language, &failure)))?;
    Ok(html_response(StatusCode::OK, &software_page(language, menu_of(&principal), &view), &[]))
}


/// No query is read: the platform refuses one.
pub async fn show_software(
    State(state): State<SharedWeb>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(agent): Path<String>,
) -> Response {
    merge(show_software_page(&state, peer.ip(), &headers, &agent).await)
}


/// The asset listing is one of the reads under the page's deadline, so the run is built before it.
pub async fn show_network_page(state: &WebState, source: IpAddr, headers: &HeaderMap) -> Result<Response, Refused> {
    let language = language_of(headers);
    let principal = current_principal(state, headers)?;
    let client = state.api.load_full();
    let view = read_network(&hosts_run(state, &client, &principal.token, source))
        .await
        .map_err(|failure| Box::new(api_failure(state, &principal, language, &failure)))?;
    Ok(html_response(StatusCode::OK, &network_page(language, menu_of(&principal), &view), &[]))
}


pub async fn show_network(State(state): State<SharedWeb>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap) -> Response {
    merge(show_network_page(&state, peer.ip(), &headers).await)
}


pub async fn show_asset_page(state: &WebState, source: IpAddr, headers: &HeaderMap, id: &str) -> Result<Response, Refused> {
    let language = language_of(headers);
    let principal = current_principal(state, headers)?;
    let client = state.api.load_full();
    let asset = get_asset(&client, source, &principal.token, id)
        .await
        .map_err(|failure| Box::new(api_failure(state, &principal, language, &failure)))?;
    Ok(html_response(StatusCode::OK, &asset_page(language, menu_of(&principal), &asset), &[]))
}


pub async fn show_asset(
    State(state): State<SharedWeb>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    merge(show_asset_page(&state, peer.ip(), &headers, &id).await)
}


/// The risk module answers `503` when a computation passes its deadline: our own retry text, never the API's.
pub fn risk_failure(state: &WebState, principal: &Principal, language: Language, failure: &ApiFailure) -> Response {
    match failure {
        ApiFailure::Status(status) if *status == StatusCode::SERVICE_UNAVAILABLE.as_u16() => {
            tracing::warn!(class = failure_class(failure), "risk computation unavailable");
            refusal(language, StatusCode::SERVICE_UNAVAILABLE, "risk_busy")
        }
        other => api_failure(state, principal, language, other),
    }
}


pub fn parse_risk_kind(query: &BTreeMap<String, String>) -> Result<Option<&'static str>, FormRefusal> {
    query.get("kind").map(|text| risk_kind(text).ok_or(FormRefusal::Malformed)).transpose()
}


pub async fn show_risk_page(state: &WebState, source: IpAddr, headers: &HeaderMap, query: &BTreeMap<String, String>) -> Result<Response, Refused> {
    let language = language_of(headers);
    let principal = current_principal(state, headers)?;
    let kind = parse_risk_kind(query).map_err(|reason| Box::new(form_refusal(language, reason)))?;
    let client = state.api.load_full();
    let list = list_risk(&client, source, &principal.token, kind)
        .await
        .map_err(|failure| Box::new(risk_failure(state, &principal, language, &failure)))?;
    Ok(html_response(StatusCode::OK, &risk_page(language, menu_of(&principal), &list), &[]))
}


pub async fn show_risk(
    State(state): State<SharedWeb>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(query): Query<BTreeMap<String, String>>,
) -> Response {
    merge(show_risk_page(&state, peer.ip(), &headers, &query).await)
}


pub async fn show_risk_entity_page(state: &WebState, source: IpAddr, headers: &HeaderMap, kind: &str, id: &str) -> Result<Response, Refused> {
    let language = language_of(headers);
    let principal = current_principal(state, headers)?;
    let client = state.api.load_full();
    let detail = get_risk_entity(&client, source, &principal.token, kind, id)
        .await
        .map_err(|failure| Box::new(risk_failure(state, &principal, language, &failure)))?;
    Ok(html_response(
        StatusCode::OK,
        &risk_entity_page(language, menu_of(&principal), &detail),
        &[],
    ))
}


pub async fn show_risk_entity(
    State(state): State<SharedWeb>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path((kind, id)): Path<(String, String)>,
) -> Response {
    merge(show_risk_entity_page(&state, peer.ip(), &headers, &kind, &id).await)
}


pub fn parse_cert_filter(query: &BTreeMap<String, String>) -> Result<&'static str, FormRefusal> {
    query
        .get("expiring")
        .map_or(Ok("all"), |text| cert_filter(text).ok_or(FormRefusal::Malformed))
}


pub fn parse_cert_cursor(query: &BTreeMap<String, String>) -> Result<Option<&str>, FormRefusal> {
    query
        .get("cursor")
        .map(|text| {
            Some(text.as_str())
                .filter(|cursor| valid_cert_cursor(cursor))
                .ok_or(FormRefusal::Malformed)
        })
        .transpose()
}


/// The cut-off is the injected wall clock plus a fixed number of days: the browser never supplies a time.
pub fn expiring_before(wall: i64, filter: &str) -> Option<i64> {
    filter
        .parse::<i64>()
        .ok()
        .map(|days| wall.saturating_add(days.saturating_mul(SECONDS_PER_DAY)))
}


pub async fn show_certs_page(state: &WebState, source: IpAddr, headers: &HeaderMap, query: &BTreeMap<String, String>) -> Result<Response, Refused> {
    let language = language_of(headers);
    let principal = current_principal(state, headers)?;
    let filter = parse_cert_filter(query).map_err(|reason| Box::new(form_refusal(language, reason)))?;
    let cursor = parse_cert_cursor(query).map_err(|reason| Box::new(form_refusal(language, reason)))?;
    let client = state.api.load_full();
    let list = list_certs(&client, source, &principal.token, cursor, expiring_before((state.wall)(), filter))
        .await
        .map_err(|failure| Box::new(api_failure(state, &principal, language, &failure)))?;
    Ok(html_response(
        StatusCode::OK,
        &certs_page(language, menu_of(&principal), &list, filter),
        &[],
    ))
}


pub async fn show_certs(
    State(state): State<SharedWeb>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(query): Query<BTreeMap<String, String>>,
) -> Response {
    merge(show_certs_page(&state, peer.ip(), &headers, &query).await)
}


pub async fn show_cert_page(state: &WebState, source: IpAddr, headers: &HeaderMap, fingerprint: &str) -> Result<Response, Refused> {
    let language = language_of(headers);
    let principal = current_principal(state, headers)?;
    let client = state.api.load_full();
    let detail = get_cert(&client, source, &principal.token, fingerprint)
        .await
        .map_err(|failure| Box::new(api_failure(state, &principal, language, &failure)))?;
    Ok(html_response(StatusCode::OK, &cert_page(language, menu_of(&principal), &detail), &[]))
}


pub async fn show_cert(
    State(state): State<SharedWeb>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(fingerprint): Path<String>,
) -> Response {
    merge(show_cert_page(&state, peer.ip(), &headers, &fingerprint).await)
}


pub fn parse_hunt_cursor(query: &BTreeMap<String, String>) -> Result<Option<&str>, FormRefusal> {
    query
        .get("cursor")
        .map(|text| {
            Some(text.as_str())
                .filter(|cursor| valid_hunt_cursor(cursor))
                .ok_or(FormRefusal::Malformed)
        })
        .transpose()
}


/// The events query the browser asked for: `window` (default `1h`), `host` (empty is no filter) and `cursor`, nothing else is read.
pub fn parse_events_query(query: &BTreeMap<String, String>) -> Result<EventsQuery, FormRefusal> {
    let window = query
        .get("window")
        .map_or(Some(DEFAULT_EVENTS_WINDOW), |text| events_window(text))
        .ok_or(FormRefusal::Malformed)?;
    let cursor = query
        .get("cursor")
        .map(|text| valid_events_cursor(text).then(|| text.clone()).ok_or(FormRefusal::Malformed))
        .transpose()?;
    Ok(EventsQuery {
        window,
        host: shell_filter(query, "host", valid_events_host)?,
        cursor,
    })
}


pub async fn show_events_page(state: &WebState, source: IpAddr, headers: &HeaderMap, query: &BTreeMap<String, String>) -> Result<Response, Refused> {
    let language = language_of(headers);
    let principal = current_principal(state, headers)?;
    let draft = search_draft(&EVENTS_FORM, "/events", query);
    let checked = parse_events_query(query).map_err(|_reason| Box::new(refused_form(language, &principal.csrf, &draft, false)))?;
    let client = state.api.load_full();
    let page = list_events(&client, source, &principal.token, &checked)
        .await
        .map_err(|failure| Box::new(form_failure(state, &principal, language, (&draft, first_page(query)), &failure)))?;
    let shown = EventsSearch {
        query: checked,
        dataset: None,
        text: None,
    };
    Ok(html_response(
        StatusCode::OK,
        &events_page(language, menu_of(&principal), &page, &shown),
        &[],
    ))
}


/// The search the browser posted: the parts of `parse_events_query`, then `dataset` and `text`, empty for none; nothing else is read.
pub fn parse_events_search(form: &Form) -> Result<EventsSearch, FormRefusal> {
    Ok(EventsSearch {
        query: parse_events_query(form)?,
        dataset: shell_filter(form, "dataset", valid_events_dataset)?,
        text: shell_filter(form, "text", valid_events_text)?.map(SecretString::from),
    })
}


pub const SEARCH_FORM_BYTES: usize =
    (MAX_EVENTS_TEXT_BYTES + MAX_EVENTS_HOST_BYTES + MAX_EVENTS_DATASET_BYTES) * FORM_BYTES_PER_CHAR + FORM_OVERHEAD_BYTES;


/// A text over its limit still gets its sentence, so this route may read more than `form_bytes`, still bounded.
pub fn search_limits(limits: &WebLimits) -> WebLimits {
    WebLimits {
        form_bytes: limits.form_bytes.max(SEARCH_FORM_BYTES),
        ..*limits
    }
}


/// `write_request` for a search: a field given twice is refused, because the one searched would not be the one checked or shown.
pub async fn search_request(state: &WebState, headers: &HeaderMap, body: Body) -> Result<(Principal, Form), Refused> {
    let language = language_of(headers);
    let principal = current_principal(state, headers)?;
    let pairs = read_pairs(body, &search_limits(&state.limits))
        .await
        .map_err(|reason| Box::new(form_refusal(language, reason)))?;
    let given = pairs.len();
    let form: Form = pairs.into_iter().collect();
    require(
        csrf_matches(&principal.csrf, field(&form, "csrf")),
        language,
        StatusCode::FORBIDDEN,
        "error_csrf",
    )?;
    require(form.len() == given, language, StatusCode::BAD_REQUEST, "error_bad_request")?;
    Ok((principal, form))
}


/// A search without an answer is never an empty page: a stopped read (422) and a refused one (503) each say so above the form with its values.
pub fn search_failure(
    state: &WebState,
    principal: &Principal,
    language: Language,
    (draft, search): (&Draft<'_>, &EventsSearch),
    failure: &ApiFailure,
) -> Response {
    let known = match failure {
        ApiFailure::ReadLimit => Some((StatusCode::UNPROCESSABLE_ENTITY, "events_too_heavy", None)),
        ApiFailure::Status(status) if *status == StatusCode::SERVICE_UNAVAILABLE.as_u16() => {
            Some((StatusCode::SERVICE_UNAVAILABLE, "events_busy", Some(search)))
        }
        _ => None,
    };
    match known {
        Some((status, key, again)) => {
            let class = failure_class(failure);
            tracing::warn!(class, "a search gave no answer");
            let body = events_stopped_body(language, &principal.csrf, draft, key, again);
            refused_body(language, status, draft.spec.title, body)
        }
        None => form_failure(state, principal, language, (draft, first_page(draft.values)), failure),
    }
}


/// The answer is the page itself: a redirect would carry the text in an address.
pub async fn submit_events_search(state: &WebState, source: IpAddr, headers: &HeaderMap, body: Body) -> Result<Response, Refused> {
    let language = language_of(headers);
    let (principal, form) = search_request(state, headers, body).await?;
    let draft = write_draft(&SEARCH_FORM, "/events", "", &form);
    let search = parse_events_search(&form).map_err(|_reason| Box::new(refused_form(language, &principal.csrf, &draft, false)))?;
    if searching(&search) {
        let client = state.api.load_full();
        let page = search_events(&client, source, &principal.token, &search)
            .await
            .map_err(|failure| Box::new(search_failure(state, &principal, language, (&draft, &search), &failure)))?;
        Ok(html_response(
            StatusCode::OK,
            &events_page(language, menu_of(&principal), &page, &search),
            &[],
        ))
    } else {
        let blank = events_stopped_body(language, &principal.csrf, &draft, "events_search_blank", None);
        Err(Box::new(refused_body(language, StatusCode::BAD_REQUEST, draft.spec.title, blank)))
    }
}


pub async fn events_search_submit(
    State(state): State<SharedWeb>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    merge(submit_events_search(&state, peer.ip(), &headers, body).await)
}


pub async fn show_events(
    State(state): State<SharedWeb>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(query): Query<BTreeMap<String, String>>,
) -> Response {
    merge(show_events_page(&state, peer.ip(), &headers, &query).await)
}


pub async fn show_groups_page(state: &WebState, source: IpAddr, headers: &HeaderMap, query: &BTreeMap<String, String>) -> Result<Response, Refused> {
    let language = language_of(headers);
    let principal = current_principal(state, headers)?;
    require(query.is_empty(), language, StatusCode::BAD_REQUEST, "error_bad_request")?;
    let client = state.api.load_full();
    let outcome = list_groups(&client, source, &principal.token).await;
    match outcome {
        Ok(list) => Ok(html_response(StatusCode::OK, &groups_page(language, menu_of(&principal), &list), &[])),
        Err(ApiFailure::TooLarge) => {
            tracing::warn!(class = "groups_too_large", "Alert groups reply over the cap");
            Err(Box::new(refusal(language, StatusCode::BAD_GATEWAY, "groups_too_large")))
        }
        Err(failure) => Err(Box::new(api_failure(state, &principal, language, &failure))),
    }
}


pub async fn show_groups(
    State(state): State<SharedWeb>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(query): Query<BTreeMap<String, String>>,
) -> Response {
    merge(show_groups_page(&state, peer.ip(), &headers, &query).await)
}


pub async fn show_hunts_page(state: &WebState, source: IpAddr, headers: &HeaderMap, query: &BTreeMap<String, String>) -> Result<Response, Refused> {
    let language = language_of(headers);
    let principal = current_principal(state, headers)?;
    let cursor = parse_hunt_cursor(query).map_err(|reason| Box::new(form_refusal(language, reason)))?;
    let client = state.api.load_full();
    let list = list_findings(&client, source, &principal.token, cursor)
        .await
        .map_err(|failure| Box::new(api_failure(state, &principal, language, &failure)))?;
    Ok(html_response(StatusCode::OK, &hunts_page(language, menu_of(&principal), &list), &[]))
}


pub async fn show_hunts(
    State(state): State<SharedWeb>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(query): Query<BTreeMap<String, String>>,
) -> Response {
    merge(show_hunts_page(&state, peer.ip(), &headers, &query).await)
}


/// The verdict from its fixed set (`fail` when absent), an empty baseline as none, any other baseline inside the API's grammar.
pub fn parse_state_filter(query: &BTreeMap<String, String>) -> Result<(&'static str, Option<&str>), FormRefusal> {
    let verdict = query
        .get("verdict")
        .map_or(Some(VERDICT_DEFAULT), |text| verdict_filter(text))
        .ok_or(FormRefusal::Malformed)?;
    let baseline = query
        .get("baseline")
        .map(String::as_str)
        .filter(|name| !name.is_empty())
        .map_or(Ok(None), |name| valid_state_id(name).then_some(Some(name)).ok_or(FormRefusal::Malformed))?;
    Ok((verdict, baseline))
}


pub fn parse_state_cursor(query: &BTreeMap<String, String>) -> Result<Option<&str>, FormRefusal> {
    query
        .get("cursor")
        .map(|text| {
            Some(text.as_str())
                .filter(|cursor| valid_state_cursor(cursor))
                .ok_or(FormRefusal::Malformed)
        })
        .transpose()
}


/// Rows that could not be read prove nothing, and neither does a failed read.
pub fn report_state(probe: &Result<StateListView, ApiFailure>) -> ReportState {
    match probe {
        Ok(list) if !list.items.is_empty() => ReportState::Present,
        Ok(list) if no_state(list, None, None) => ReportState::Absent,
        _ => ReportState::Unknown,
    }
}


/// Asks for one row of any verdict only when an empty answer leaves the question open; a list of every verdict has answered it.
pub async fn read_report_state(
    client: &ApiClient,
    source: IpAddr,
    principal: &Principal,
    open: bool,
    verdict: &str,
) -> Result<Option<ReportState>, ApiFailure> {
    match (open, verdict) {
        (false, _) => Ok(None),
        (true, VERDICT_ALL) => Ok(Some(ReportState::Absent)),
        (true, _) => match probe_reports(client, source, &principal.token).await {
            Err(ApiFailure::Unauthorized) => Err(ApiFailure::Unauthorized),
            probe => {
                if let Err(failure) = &probe {
                    let class = failure_class(failure);
                    tracing::warn!(class, "the compliance report probe failed");
                }
                Ok(Some(report_state(&probe)))
            }
        },
    }
}


pub async fn show_compliance_page(
    state: &WebState,
    source: IpAddr,
    headers: &HeaderMap,
    query: &BTreeMap<String, String>,
) -> Result<Response, Refused> {
    let language = language_of(headers);
    let principal = current_principal(state, headers)?;
    let draft = search_draft(&STATE_FORM, "/compliance", query);
    let (verdict, baseline) = parse_state_filter(query).map_err(|_reason| Box::new(refused_form(language, &principal.csrf, &draft, false)))?;
    let cursor = parse_state_cursor(query).map_err(|reason| Box::new(form_refusal(language, reason)))?;
    let client = state.api.load_full();
    let list = list_states(&client, source, &principal.token, verdict, baseline, cursor)
        .await
        .map_err(|failure| Box::new(form_failure(state, &principal, language, (&draft, first_page(query)), &failure)))?;
    let open = no_state(&list, baseline, cursor);
    let reports = read_report_state(&client, source, &principal, open, verdict)
        .await
        .map_err(|failure| Box::new(api_failure(state, &principal, language, &failure)))?;
    Ok(html_response(
        StatusCode::OK,
        &compliance_page(language, menu_of(&principal), &list, (verdict, baseline), reports),
        &[],
    ))
}


pub async fn show_compliance(
    State(state): State<SharedWeb>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(query): Query<BTreeMap<String, String>>,
) -> Response {
    merge(show_compliance_page(&state, peer.ip(), &headers, &query).await)
}


pub async fn show_compliance_asset_page(state: &WebState, source: IpAddr, headers: &HeaderMap, asset: &str) -> Result<Response, Refused> {
    let language = language_of(headers);
    let principal = current_principal(state, headers)?;
    let client = state.api.load_full();
    let detail = get_state_asset(&client, source, &principal.token, asset)
        .await
        .map_err(|failure| Box::new(api_failure(state, &principal, language, &failure)))?;
    Ok(html_response(
        StatusCode::OK,
        &compliance_asset_page(language, menu_of(&principal), asset, &detail),
        &[],
    ))
}


pub async fn show_compliance_asset(
    State(state): State<SharedWeb>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(asset): Path<String>,
) -> Response {
    merge(show_compliance_asset_page(&state, peer.ip(), &headers, &asset).await)
}


pub fn parse_vuln_cursor(query: &BTreeMap<String, String>) -> Result<Option<&str>, FormRefusal> {
    query
        .get("cursor")
        .map(|text| {
            Some(text.as_str())
                .filter(|cursor| valid_vuln_cursor(cursor))
                .ok_or(FormRefusal::Malformed)
        })
        .transpose()
}


pub async fn show_vulns_page(state: &WebState, source: IpAddr, headers: &HeaderMap, query: &BTreeMap<String, String>) -> Result<Response, Refused> {
    let language = language_of(headers);
    let principal = current_principal(state, headers)?;
    let cursor = parse_vuln_cursor(query).map_err(|reason| Box::new(form_refusal(language, reason)))?;
    let client = state.api.load_full();
    let until = Instant::now() + client.deadline;
    let refused = |failure| Box::new(api_failure(state, &principal, language, &failure));
    let list = list_vulns(&client, until, source, &principal.token, cursor).await.map_err(refused)?;
    let now = (state.wall)();
    let machines = if cursor.is_none() {
        machines_table(list_machines(&client, until, source, &principal.token).await, now).map_err(refused)?
    } else {
        MachinesTable::NotAsked
    };
    let look = list_look(&list, cursor.is_none(), now);
    Ok(html_response(
        StatusCode::OK,
        &vulns_page(language, menu_of(&principal), &list, look, cursor.is_none(), &machines),
        &[],
    ))
}


pub async fn show_vulns(
    State(state): State<SharedWeb>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(query): Query<BTreeMap<String, String>>,
) -> Response {
    merge(show_vulns_page(&state, peer.ip(), &headers, &query).await)
}


pub async fn show_vuln_asset_page(state: &WebState, source: IpAddr, headers: &HeaderMap, asset: &str) -> Result<Response, Refused> {
    let language = language_of(headers);
    let principal = current_principal(state, headers)?;
    let client = state.api.load_full();
    match get_vuln_asset(&client, source, &principal.token, asset).await {
        Ok(detail) => {
            let now = (state.wall)();
            let look = look_date(detail.scanned_at.as_deref(), now);
            let page = vuln_asset_page(
                language,
                menu_of(&principal),
                asset,
                &detail,
                look,
                &system_cell(detail.system.as_deref(), now),
            );
            Ok(html_response(StatusCode::OK, &page, &[]))
        }
        Err(ApiFailure::NotFound) => {
            let body = vuln_never_body(language, asset);
            Ok(refused_body(language, StatusCode::NOT_FOUND, "title_vuln_asset", body))
        }
        Err(failure) => Err(Box::new(api_failure(state, &principal, language, &failure))),
    }
}


pub async fn show_vuln_asset(
    State(state): State<SharedWeb>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(asset): Path<String>,
) -> Response {
    merge(show_vuln_asset_page(&state, peer.ip(), &headers, &asset).await)
}


pub async fn show_oncall_page(state: &WebState, source: IpAddr, headers: &HeaderMap) -> Result<Response, Refused> {
    let language = language_of(headers);
    let principal = current_principal(state, headers)?;
    let client = state.api.load_full();
    let list = list_oncall(&client, source, &principal.token)
        .await
        .map_err(|failure| Box::new(api_failure(state, &principal, language, &failure)))?;
    Ok(html_response(StatusCode::OK, &oncall_page(language, menu_of(&principal), &list), &[]))
}


pub async fn show_oncall(State(state): State<SharedWeb>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap) -> Response {
    merge(show_oncall_page(&state, peer.ip(), &headers).await)
}


pub async fn show_oncall_alert_page(state: &WebState, source: IpAddr, headers: &HeaderMap, id: &str, query: &Form) -> Result<Response, Refused> {
    let language = language_of(headers);
    let principal = current_principal(state, headers)?;
    let client = state.api.load_full();
    let alert = get_oncall_alert(&client, source, &principal.token, id)
        .await
        .map_err(|failure| Box::new(api_failure(state, &principal, language, &failure)))?;
    let page = oncall_alert_page(language, menu_of(&principal), &alert, done_text(query));
    Ok(html_response(StatusCode::OK, &page, &[]))
}


pub async fn show_oncall_alert(
    State(state): State<SharedWeb>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(query): Query<Form>,
) -> Response {
    merge(show_oncall_alert_page(&state, peer.ip(), &headers, &id, &query).await)
}


pub async fn submit_oncall_change(
    state: &WebState,
    source: IpAddr,
    headers: &HeaderMap,
    id: &str,
    body: Body,
    action: OncallAction,
) -> Result<Response, Refused> {
    let language = language_of(headers);
    let (principal, _form) = write_request(state, headers, body, &state.limits).await?;
    let target = object_address(ObjectPage::Oncall, id).map_err(|failure| Box::new(api_refusal(language, &failure)))?;
    let client = state.api.load_full();
    post_oncall_change(&client, source, &principal.token, id, action)
        .await
        .map_err(|failure| Box::new(api_failure(state, &principal, language, &failure)))?;
    Ok(redirect_done(&target, DONE_SAVED))
}


pub async fn oncall_acknowledge_submit(
    State(state): State<SharedWeb>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Body,
) -> Response {
    merge(submit_oncall_change(&state, peer.ip(), &headers, &id, body, OncallAction::Acknowledge).await)
}


pub async fn oncall_resolve_submit(
    State(state): State<SharedWeb>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Body,
) -> Response {
    merge(submit_oncall_change(&state, peer.ip(), &headers, &id, body, OncallAction::Resolve).await)
}


pub fn parse_report_framework(query: &BTreeMap<String, String>) -> Option<&str> {
    query.get("framework").map(String::as_str).filter(|name| !name.is_empty())
}


pub async fn show_grc_page(state: &WebState, source: IpAddr, headers: &HeaderMap, query: &BTreeMap<String, String>) -> Result<Response, Refused> {
    let language = language_of(headers);
    let principal = current_principal(state, headers)?;
    let draft = search_draft(&REPORT_FORM, "/grc", query);
    let framework = parse_report_framework(query);
    let client = state.api.load_full();
    let list = list_grc(&client, source, &principal.token, framework)
        .await
        .map_err(|failure| Box::new(form_failure(state, &principal, language, (&draft, first_page(query)), &failure)))?;
    Ok(html_response(
        StatusCode::OK,
        &grc_page(language, menu_of(&principal), &list, framework),
        &[],
    ))
}


pub async fn show_grc(
    State(state): State<SharedWeb>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(query): Query<BTreeMap<String, String>>,
) -> Response {
    merge(show_grc_page(&state, peer.ip(), &headers, &query).await)
}


pub async fn show_backups_page(state: &WebState, source: IpAddr, headers: &HeaderMap) -> Result<Response, Refused> {
    let language = language_of(headers);
    let principal = current_principal(state, headers)?;
    let client = state.api.load_full();
    let list = list_backups(&client, source, &principal.token)
        .await
        .map_err(|failure| Box::new(api_failure(state, &principal, language, &failure)))?;
    Ok(html_response(StatusCode::OK, &backup_page(language, menu_of(&principal), &list), &[]))
}


pub async fn show_backups(State(state): State<SharedWeb>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap) -> Response {
    merge(show_backups_page(&state, peer.ip(), &headers).await)
}


pub async fn show_grc_report_page(state: &WebState, source: IpAddr, headers: &HeaderMap, id: &str) -> Result<Response, Refused> {
    let language = language_of(headers);
    let principal = current_principal(state, headers)?;
    let client = state.api.load_full();
    let report = get_grc(&client, source, &principal.token, id)
        .await
        .map_err(|failure| Box::new(api_failure(state, &principal, language, &failure)))?;
    Ok(html_response(
        StatusCode::OK,
        &grc_report_page(language, menu_of(&principal), &report),
        &[],
    ))
}


pub async fn show_grc_report(
    State(state): State<SharedWeb>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    merge(show_grc_report_page(&state, peer.ip(), &headers, &id).await)
}


/// The API's CSV as an attachment; the file name carries the parsed numeric id only.
pub fn csv_download(number: i64, bytes: Vec<u8>) -> Response {
    (
        [
            (CONTENT_TYPE, "text/csv; charset=utf-8".to_owned()),
            (CONTENT_DISPOSITION, format!("attachment; filename=\"grc-report-{number}.csv\"")),
            (CACHE_CONTROL, "no-store".to_owned()),
        ],
        bytes,
    )
        .into_response()
}


pub async fn show_grc_csv_page(state: &WebState, source: IpAddr, headers: &HeaderMap, id: &str) -> Result<Response, Refused> {
    let language = language_of(headers);
    let principal = current_principal(state, headers)?;
    let client = state.api.load_full();
    let (number, bytes) = get_grc_csv(&client, source, &principal.token, id)
        .await
        .map_err(|failure| Box::new(api_failure(state, &principal, language, &failure)))?;
    Ok(csv_download(number, bytes))
}


pub async fn show_grc_csv(
    State(state): State<SharedWeb>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    merge(show_grc_csv_page(&state, peer.ip(), &headers, &id).await)
}


pub fn parse_sla_cursor(query: &BTreeMap<String, String>) -> Option<&str> {
    query.get("cursor").map(String::as_str).filter(|digits| !digits.is_empty())
}


pub async fn show_sla_page(state: &WebState, source: IpAddr, headers: &HeaderMap, query: &BTreeMap<String, String>) -> Result<Response, Refused> {
    let language = language_of(headers);
    let principal = current_principal(state, headers)?;
    let client = state.api.load_full();
    let list = list_sla(&client, source, &principal.token, parse_sla_cursor(query))
        .await
        .map_err(|failure| Box::new(api_failure(state, &principal, language, &failure)))?;
    Ok(html_response(StatusCode::OK, &sla_page(language, menu_of(&principal), &list), &[]))
}


pub async fn show_sla(
    State(state): State<SharedWeb>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(query): Query<BTreeMap<String, String>>,
) -> Response {
    merge(show_sla_page(&state, peer.ip(), &headers, &query).await)
}


pub async fn show_playbooks_page(
    state: &WebState,
    source: IpAddr,
    headers: &HeaderMap,
    query: &BTreeMap<String, String>,
) -> Result<Response, Refused> {
    let language = language_of(headers);
    let principal = current_principal(state, headers)?;
    let client = state.api.load_full();
    let list = list_playbook_runs(&client, source, &principal.token, parse_sla_cursor(query))
        .await
        .map_err(|failure| Box::new(api_failure(state, &principal, language, &failure)))?;
    Ok(html_response(StatusCode::OK, &playbook_page(language, menu_of(&principal), &list), &[]))
}


pub async fn show_playbooks(
    State(state): State<SharedWeb>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(query): Query<BTreeMap<String, String>>,
) -> Response {
    merge(show_playbooks_page(&state, peer.ip(), &headers, &query).await)
}


pub async fn show_playbook_run_page(state: &WebState, source: IpAddr, headers: &HeaderMap, id: &str) -> Result<Response, Refused> {
    let language = language_of(headers);
    let principal = current_principal(state, headers)?;
    let client = state.api.load_full();
    let view = get_playbook_run(&client, source, &principal.token, id)
        .await
        .map_err(|failure| Box::new(api_failure(state, &principal, language, &failure)))?;
    Ok(html_response(
        StatusCode::OK,
        &playbook_run_page(language, menu_of(&principal), &view),
        &[],
    ))
}


pub async fn show_playbook_run(
    State(state): State<SharedWeb>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    merge(show_playbook_run_page(&state, peer.ip(), &headers, &id).await)
}


pub async fn show_sla_report_page(state: &WebState, source: IpAddr, headers: &HeaderMap, id: &str) -> Result<Response, Refused> {
    let language = language_of(headers);
    let principal = current_principal(state, headers)?;
    let client = state.api.load_full();
    let report = get_sla(&client, source, &principal.token, id)
        .await
        .map_err(|failure| Box::new(api_failure(state, &principal, language, &failure)))?;
    Ok(html_response(
        StatusCode::OK,
        &sla_report_page(language, menu_of(&principal), &report),
        &[],
    ))
}


pub async fn show_sla_report(
    State(state): State<SharedWeb>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    merge(show_sla_report_page(&state, peer.ip(), &headers, &id).await)
}


pub const SLA_CSV_DISPOSITION: &str = "attachment; filename=\"sla-report.csv\"";


/// The API's CSV bytes as an attachment under the same fixed headers the platform sends.
pub fn sla_csv_download(bytes: Vec<u8>) -> Response {
    (
        [
            (CONTENT_TYPE, "text/csv; charset=utf-8"),
            (CONTENT_DISPOSITION, SLA_CSV_DISPOSITION),
            (CACHE_CONTROL, "no-store"),
        ],
        bytes,
    )
        .into_response()
}


pub async fn show_sla_csv_page(state: &WebState, source: IpAddr, headers: &HeaderMap, id: &str) -> Result<Response, Refused> {
    let language = language_of(headers);
    let principal = current_principal(state, headers)?;
    let client = state.api.load_full();
    let bytes = get_sla_csv(&client, source, &principal.token, id)
        .await
        .map_err(|failure| Box::new(api_failure(state, &principal, language, &failure)))?;
    Ok(sla_csv_download(bytes))
}


pub async fn show_sla_csv(
    State(state): State<SharedWeb>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    merge(show_sla_csv_page(&state, peer.ip(), &headers, &id).await)
}


pub async fn show_attack_page(state: &WebState, source: IpAddr, headers: &HeaderMap) -> Result<Response, Refused> {
    let language = language_of(headers);
    let principal = current_principal(state, headers)?;
    let client = state.api.load_full();
    let list = list_attack(&client, source, &principal.token)
        .await
        .map_err(|failure| Box::new(api_failure(state, &principal, language, &failure)))?;
    Ok(html_response(StatusCode::OK, &attack_page(language, menu_of(&principal), &list), &[]))
}


pub async fn show_attack(State(state): State<SharedWeb>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap) -> Response {
    merge(show_attack_page(&state, peer.ip(), &headers).await)
}


pub async fn show_attack_report_page(state: &WebState, source: IpAddr, headers: &HeaderMap, id: &str) -> Result<Response, Refused> {
    let language = language_of(headers);
    let principal = current_principal(state, headers)?;
    let client = state.api.load_full();
    let report = get_attack(&client, source, &principal.token, id)
        .await
        .map_err(|failure| Box::new(api_failure(state, &principal, language, &failure)))?;
    Ok(html_response(
        StatusCode::OK,
        &attack_report_page(language, menu_of(&principal), &report),
        &[],
    ))
}


pub async fn show_attack_report(
    State(state): State<SharedWeb>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    merge(show_attack_report_page(&state, peer.ip(), &headers, &id).await)
}


pub const COMMENT_FORM_BYTES: usize = MAX_COMMENT_CHARS * FORM_BYTES_PER_CHAR + FORM_OVERHEAD_BYTES;


pub const FORM_BYTES_PER_CHAR: usize = 12;


pub const FORM_OVERHEAD_BYTES: usize = 1024;


/// A comment of the API's cap of four-byte characters must fit the form, so this route reads more than `form_bytes`, still bounded.
pub fn comment_limits(limits: &WebLimits) -> WebLimits {
    WebLimits {
        form_bytes: limits.form_bytes.max(COMMENT_FORM_BYTES),
        ..*limits
    }
}


/// The session, the form and the CSRF token, in that order and before anything else; the form is returned for the fields.
pub async fn write_request(state: &WebState, headers: &HeaderMap, body: Body, limits: &WebLimits) -> Result<(Principal, Form), Refused> {
    let language = language_of(headers);
    let principal = current_principal(state, headers)?;
    let form = read_form(body, limits).await.map_err(|reason| Box::new(form_refusal(language, reason)))?;
    require(
        csrf_matches(&principal.csrf, field(&form, "csrf")),
        language,
        StatusCode::FORBIDDEN,
        "error_csrf",
    )?;
    Ok((principal, form))
}


pub async fn submit_case_action(state: &WebState, source: IpAddr, headers: &HeaderMap, id: &str, body: Body) -> Result<Response, Refused> {
    let language = language_of(headers);
    let (principal, form) = write_request(state, headers, body, &state.limits).await?;
    let target = object_address(ObjectPage::Case, id).map_err(|failure| Box::new(api_refusal(language, &failure)))?;
    let draft = write_draft(action_spec(field(&form, "action")), &target, "/action", &form);
    let resolution = form.get("resolution").map(String::as_str).filter(|value| !value.is_empty());
    let (action, fixed_resolution) =
        checked_action(field(&form, "action"), resolution).ok_or_else(|| Box::new(refused_form(language, &principal.csrf, &draft, false)))?;
    let client = state.api.load_full();
    post_case_action(&client, source, &principal.token, id, action, fixed_resolution)
        .await
        .map_err(|failure| Box::new(form_failure(state, &principal, language, (&draft, true), &failure)))?;
    Ok(redirect_done(&target, DONE_SAVED))
}


pub async fn case_action_submit(
    State(state): State<SharedWeb>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Body,
) -> Response {
    merge(submit_case_action(&state, peer.ip(), &headers, &id, body).await)
}


/// The characters a textarea counts: a browser sends a line break as CRLF, which the user sees and the `maxlength` counts as one.
pub fn browser_chars(text: &str) -> usize {
    text.chars().count() - text.matches("\r\n").count()
}


pub fn comment_shaped(text: &str) -> bool {
    !text.is_empty() && browser_chars(text) <= MAX_COMMENT_CHARS
}


pub async fn submit_case_comment(state: &WebState, source: IpAddr, headers: &HeaderMap, id: &str, body: Body) -> Result<Response, Refused> {
    let language = language_of(headers);
    let (principal, form) = write_request(state, headers, body, &comment_limits(&state.limits)).await?;
    let target = object_address(ObjectPage::Case, id).map_err(|failure| Box::new(api_refusal(language, &failure)))?;
    let draft = write_draft(&COMMENT_FORM, &target, "/comment", &form);
    let text = Some(field(&form, "text"))
        .filter(|typed| comment_shaped(typed))
        .ok_or_else(|| Box::new(refused_form(language, &principal.csrf, &draft, false)))?;
    let client = state.api.load_full();
    post_case_comment(&client, source, &principal.token, id, text)
        .await
        .map_err(|failure| Box::new(form_failure(state, &principal, language, (&draft, true), &failure)))?;
    Ok(redirect_done(&target, DONE_COMMENTED))
}


pub async fn case_comment_submit(
    State(state): State<SharedWeb>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Body,
) -> Response {
    merge(submit_case_comment(&state, peer.ip(), &headers, &id, body).await)
}


/// The note of the form: an empty textarea is no note, at most `MAX_NOTE_CHARS` characters otherwise; `None` is a refusal.
pub fn triage_note(form: &Form) -> Option<Option<&str>> {
    let note = field(form, "note");
    Some(note)
        .filter(|text| browser_chars(text) <= MAX_NOTE_CHARS)
        .map(|text| Some(text).filter(|kept| !kept.is_empty()))
}


/// The version of the form: absent while the alert is new, else ASCII digits of an integer from 1; `None` is a refusal.
pub fn triage_version(form: &Form) -> Option<Option<i64>> {
    form.get("version").map_or(Some(None), |text| {
        Some(text)
            .filter(|digits| !digits.is_empty() && digits.chars().all(|character| character.is_ascii_digit()))
            .and_then(|digits| digits.parse::<i64>().ok())
            .filter(|read| *read >= 1)
            .map(Some)
    })
}


pub async fn submit_alert_triage(state: &WebState, source: IpAddr, headers: &HeaderMap, id: &str, body: Body) -> Result<Response, Refused> {
    let language = language_of(headers);
    let (principal, form) = write_request(state, headers, body, &comment_limits(&state.limits)).await?;
    let target = object_address(ObjectPage::Alert, id).map_err(|failure| Box::new(api_refusal(language, &failure)))?;
    let draft = write_draft(&TRIAGE_FORM, &target, "/triage", &form);
    let refused = || Box::new(refused_form(language, &principal.csrf, &draft, false));
    let status = checked_triage_status(field(&form, "status")).ok_or_else(refused)?;
    let note = triage_note(&form).ok_or_else(refused)?;
    let version = triage_version(&form).ok_or_else(refused)?;
    let client = state.api.load_full();
    post_alert_triage(&client, source, &principal.token, id, status, note, version)
        .await
        .map_err(|failure| Box::new(form_failure(state, &principal, language, (&draft, true), &failure)))?;
    Ok(redirect_done(&target, DONE_SAVED))
}


pub async fn alert_triage_submit(
    State(state): State<SharedWeb>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Body,
) -> Response {
    merge(submit_alert_triage(&state, peer.ip(), &headers, &id, body).await)
}


pub async fn submit_case_link(state: &WebState, source: IpAddr, headers: &HeaderMap, id: &str, body: Body) -> Result<Response, Refused> {
    let language = language_of(headers);
    let (principal, form) = write_request(state, headers, body, &state.limits).await?;
    let target = object_address(ObjectPage::Case, id).map_err(|failure| Box::new(api_refusal(language, &failure)))?;
    let draft = write_draft(&LINK_FORM, &target, "/alerts", &form);
    let alert_id = Some(field(&form, "alert_id"))
        .filter(|typed| valid_id(typed))
        .ok_or_else(|| Box::new(refused_form(language, &principal.csrf, &draft, false)))?;
    let client = state.api.load_full();
    post_case_link(&client, source, &principal.token, id, alert_id)
        .await
        .map_err(|failure| Box::new(form_failure(state, &principal, language, (&draft, true), &failure)))?;
    Ok(redirect_done(&target, DONE_LINKED))
}


pub async fn case_link_submit(
    State(state): State<SharedWeb>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Body,
) -> Response {
    merge(submit_case_link(&state, peer.ip(), &headers, &id, body).await)
}


/// The observables panel: a `401` ends the session, any other failure is our unavailable text and the case page still renders.
pub async fn load_observables(
    state: &WebState,
    client: &ApiClient,
    source: IpAddr,
    principal: &Principal,
    language: Language,
    id: &str,
) -> Result<ObservablesPanel, Refused> {
    match list_case_observables(client, source, &principal.token, id).await {
        Ok(list) => Ok(ObservablesPanel::Shown(list)),
        Err(ApiFailure::Unauthorized) => Err(Box::new(api_failure(state, principal, language, &ApiFailure::Unauthorized))),
        Err(ApiFailure::TooLarge) => {
            tracing::warn!(class = "observables_too_large", "The observables answer is over the body cap");
            Ok(ObservablesPanel::TooLarge)
        }
        Err(failure) => {
            let class = failure_class(&failure);
            tracing::warn!(class, "the observables could not be read");
            Ok(ObservablesPanel::Unavailable)
        }
    }
}


pub const OBSERVABLE_FORM_BYTES: usize = (MAX_OBSERVABLE_CHARS + MAX_SOURCE_CHARS) * FORM_BYTES_PER_CHAR + FORM_OVERHEAD_BYTES;


/// A value and a source of the API's caps, four-byte characters percent-encoded, must fit the form.
pub fn observable_limits(limits: &WebLimits) -> WebLimits {
    WebLimits {
        form_bytes: limits.form_bytes.max(OBSERVABLE_FORM_BYTES),
        ..*limits
    }
}


/// Session, form and CSRF first; then the four selects and the two texts against the fixed tables and shapes; then the API.
pub async fn submit_case_observable(state: &WebState, source: IpAddr, headers: &HeaderMap, id: &str, body: Body) -> Result<Response, Refused> {
    let language = language_of(headers);
    let (principal, form) = write_request(state, headers, body, &observable_limits(&state.limits)).await?;
    let target = object_address(ObjectPage::Case, id).map_err(|failure| Box::new(api_refusal(language, &failure)))?;
    let draft = write_draft(&OBSERVABLE_FORM, &target, "/observables", &form);
    let fields = checked_observable(
        (field(&form, "kind"), field(&form, "tlp"), field(&form, "pap"), field(&form, "ioc")),
        (field(&form, "value"), field(&form, "source")),
    )
    .ok_or_else(|| Box::new(refused_form(language, &principal.csrf, &draft, false)))?;
    let client = state.api.load_full();
    let already = post_case_observable(&client, source, &principal.token, id, &fields)
        .await
        .map_err(|failure| Box::new(form_failure(state, &principal, language, (&draft, true), &failure)))?;
    Ok(redirect_done(&target, if already { DONE_HELD } else { DONE_ADDED }))
}


pub async fn case_observable_submit(
    State(state): State<SharedWeb>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Body,
) -> Response {
    merge(submit_case_observable(&state, peer.ip(), &headers, &id, body).await)
}


/// The three texts and a note of the API's caps, four-byte characters percent-encoded, must fit the form.
pub const STATUS_FORM_BYTES: usize =
    (MAX_STATUS_SERVICE_CHARS + MAX_STATUS_TITLE_CHARS + MAX_STATUS_NOTE_CHARS) * FORM_BYTES_PER_CHAR + FORM_OVERHEAD_BYTES;


pub fn status_limits(limits: &WebLimits) -> WebLimits {
    WebLimits {
        form_bytes: limits.form_bytes.max(STATUS_FORM_BYTES),
        ..*limits
    }
}


/// The form only: no API call, and no permission decided here (the API's 403 is the answer to a submit).
pub async fn show_status_incident_page(state: &WebState, headers: &HeaderMap) -> Result<Response, Refused> {
    let language = language_of(headers);
    let principal = current_principal(state, headers)?;
    Ok(html_response(StatusCode::OK, &status_incident_page(language, menu_of(&principal)), &[]))
}


pub async fn show_status_incident(State(state): State<SharedWeb>, headers: HeaderMap) -> Response {
    merge(show_status_incident_page(&state, &headers).await)
}


/// Session, form and CSRF first; then the advisory checks; the start time is the injected wall clock, never a field.
pub async fn submit_status_incident(state: &WebState, source: IpAddr, headers: &HeaderMap, body: Body) -> Result<Response, Refused> {
    let language = language_of(headers);
    let (principal, form) = write_request(state, headers, body, &status_limits(&state.limits)).await?;
    let draft = write_draft(&STATUS_FORM, "/status-incidents", "", &form);
    let new = checked_status_incident(
        (
            field(&form, "service"),
            field(&form, "title"),
            field(&form, "published"),
            field(&form, "internal_note"),
        ),
        (state.wall)(),
    )
    .ok_or_else(|| Box::new(refused_form(language, &principal.csrf, &draft, false)))?;
    let client = state.api.load_full();
    let opened = post_status_incident(&client, source, &principal.token, &new)
        .await
        .map_err(|failure| Box::new(form_failure(state, &principal, language, (&draft, true), &failure)))?;
    Ok(html_response(
        StatusCode::OK,
        &status_incident_opened_page(language, menu_of(&principal), &opened),
        &[],
    ))
}


pub async fn status_incident_submit(
    State(state): State<SharedWeb>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    merge(submit_status_incident(&state, peer.ip(), &headers, body).await)
}


pub fn build_router(state: SharedWeb) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/style.css", get(stylesheet))
        .route("/health", get(health))
        .route("/passkey.js", get(passkey_script))
        .route("/step-up.js", get(step_up_script))
        .route("/xterm.js", get(xterm_script))
        .route("/xterm.css", get(xterm_style))
        .route("/terminal.js", get(terminal_script))
        .route("/step-up/{kind}/{id}/begin", post(step_up_begin_submit))
        .route("/step-up/{kind}/{id}/complete", post(step_up_complete_submit))
        .route("/step-up/update", post(update_confirm_submit))
        .route("/step-up/change_policy", post(policy_confirm_submit))
        .route("/step-up/deployment", post(deployment_confirm_submit))
        .route("/step-up/shell", post(shell_confirm_submit))
        .route("/terminal", get(show_terminal))
        .route("/terminal/open", get(show_parent).post(terminal_open_submit))
        .route(TERMINAL_WS_PATH, get(terminal_socket))
        .route("/orders", get(show_orders))
        .route("/orders/update", post(update_order_submit))
        .route("/orders/change_policy", post(policy_order_submit))
        .route("/orders/av_scan", post(scan_submit))
        .route("/orders/av_scan/{agent}/{sequence}/{issued_at}", get(show_scan))
        .route("/login", get(login_form).post(login_submit))
        .route("/logout", post(logout_submit))
        .route("/login/passkey/start", post(passkey_start_submit))
        .route("/login/passkey/finish", post(passkey_finish_submit))
        .route("/alerts", get(show_alerts))
        .route("/alerts/{id}", get(show_alert))
        .route("/cases", get(show_cases))
        .route("/cases/{id}", get(show_case))
        .route("/assets", get(show_assets))
        .route("/assets/{id}", get(show_asset))
        .route("/hosts", get(show_hosts))
        .route("/workstations", get(show_workstations))
        .route("/machines/{agent}/software", get(show_software))
        .route("/network", get(show_network))
        .route("/risk", get(show_risk))
        .route("/risk/{kind}/{id}", get(show_risk_entity))
        .route("/certificates", get(show_certs))
        .route("/certificates/{fingerprint}", get(show_cert))
        .route("/alert-groups", get(show_groups))
        .route("/hunts", get(show_hunts))
        .route("/events", get(show_events).post(events_search_submit))
        .route("/compliance", get(show_compliance))
        .route("/compliance/{asset}", get(show_compliance_asset))
        .route("/dhcp", get(show_dhcp))
        .route("/posture", get(show_posture_form))
        .route("/posture/{account}", get(show_posture))
        .route("/remote-desktop", get(show_desktop))
        .route("/remote-desktop/requests", get(show_parent).post(desktop_request_submit))
        .route("/remote-desktop/open", get(show_parent).post(desktop_open_submit))
        .route("/deployments", get(show_deployments))
        .route("/deployments/{name}", get(show_deployment))
        .route("/deployments/{name}/advance", post(deployment_advance_submit))
        .route("/deployments/{name}/refresh", post(deployment_refresh_submit))
        .route("/remote-shell", get(show_shell))
        .route("/remote-shell/{id}", get(show_shell_session))
        .route("/vulnerabilities", get(show_vulns))
        .route("/vulnerabilities/{asset}", get(show_vuln_asset))
        .route("/oncall", get(show_oncall))
        .route("/oncall/{id}", get(show_oncall_alert))
        .route("/oncall/{id}/acknowledge", get(show_parent).post(oncall_acknowledge_submit))
        .route("/oncall/{id}/resolve", get(show_parent).post(oncall_resolve_submit))
        .route("/grc", get(show_grc))
        .route("/backups", get(show_backups))
        .route("/grc/{id}", get(show_grc_report))
        .route("/grc/{id}/csv", get(show_grc_csv))
        .route("/sla", get(show_sla))
        .route("/sla/{id}", get(show_sla_report))
        .route("/sla/{id}/csv", get(show_sla_csv))
        .route("/playbooks", get(show_playbooks))
        .route("/playbooks/{id}", get(show_playbook_run))
        .route("/attack-paths", get(show_attack))
        .route("/attack-paths/{id}", get(show_attack_report))
        .route("/alerts/{id}/triage", get(show_parent).post(alert_triage_submit))
        .route("/cases/{id}/action", get(show_parent).post(case_action_submit))
        .route("/cases/{id}/comment", get(show_parent).post(case_comment_submit))
        .route("/cases/{id}/alerts", get(show_parent).post(case_link_submit))
        .route("/cases/{id}/observables", get(show_parent).post(case_observable_submit))
        .route("/status-incidents", get(show_status_incident).post(status_incident_submit))
        .route("/language/{code}", post(switch_language))
        .fallback(not_found)
        .layer(from_fn_with_state(state.clone(), draw_refusals))
        .layer(from_fn_with_state(state.clone(), harden))
        .layer(from_fn_with_state(state.clone(), forwarding))
        .with_state(state)
}


/// The lookup the browser asked for: `address` and `at` are the first form, `mac`, `from` and `to` the second; nothing else is read, and a value outside the API's grammar is refused before any call.
pub fn parse_dhcp_query(query: &BTreeMap<String, String>) -> Result<Option<DhcpQuery>, FormRefusal> {
    let value = |name: &str| query.get(name).map(String::as_str);
    let at_form = ["address", "at"].iter().any(|name| query.contains_key(*name));
    let mac_form = ["mac", "from", "to"].iter().any(|name| query.contains_key(*name));
    match (at_form, mac_form) {
        (false, false) => Ok(None),
        (true, false) => parse_dhcp_address(value("address"))
            .zip(parse_dhcp_time(value("at")))
            .map(|(address, at)| Some(DhcpQuery::At { address, at }))
            .ok_or(FormRefusal::Malformed),
        (false, true) => parse_dhcp_mac(value("mac"))
            .zip(parse_dhcp_window(value("from"), value("to")))
            .map(|(mac, (from, to))| Some(DhcpQuery::Mac { mac, from, to }))
            .ok_or(FormRefusal::Malformed),
        (true, true) => Err(FormRefusal::Malformed),
    }
}


pub async fn show_dhcp_page(state: &WebState, source: IpAddr, headers: &HeaderMap, query: &BTreeMap<String, String>) -> Result<Response, Refused> {
    let language = language_of(headers);
    let principal = current_principal(state, headers)?;
    let draft = search_draft(if query.contains_key("mac") { &LEASE_MAC_FORM } else { &LEASE_AT_FORM }, "/dhcp", query);
    let checked = parse_dhcp_query(query).map_err(|_reason| Box::new(refused_form(language, &principal.csrf, &draft, false)))?;
    let client = state.api.load_full();
    let found = match &checked {
        Some(lookup) => Some(
            get_dhcp(&client, source, &principal.token, lookup)
                .await
                .map_err(|failure| Box::new(form_failure(state, &principal, language, (&draft, true), &failure)))?,
        ),
        None => {
            probe_dhcp(&client, source, &principal.token)
                .await
                .map_err(|failure| Box::new(api_failure(state, &principal, language, &failure)))?;
            None
        }
    };
    Ok(html_response(
        StatusCode::OK,
        &dhcp_page(language, menu_of(&principal), found.as_ref()),
        &[],
    ))
}


/// The 409 `run_changed` and a page over the body cap link to the first page; a bad account is the form again; every other failure is the generic one.
pub fn posture_failure(
    state: &WebState,
    principal: &Principal,
    language: Language,
    (draft, platform): (&Draft<'_>, bool),
    failure: &ApiFailure,
) -> Response {
    let account = field(draft.values, "account");
    let refused = |status: StatusCode, key: &str| refused_body(language, status, "title_posture", posture_refused_body(language, account, key));
    match failure {
        ApiFailure::Conflict(key) if *key == RUN_CHANGED_KEY => refused(StatusCode::CONFLICT, key),
        ApiFailure::TooLarge => {
            tracing::warn!(class = "posture_page_too_large", "Posture page over the body cap");
            refused(StatusCode::BAD_GATEWAY, "posture_too_large")
        }
        other => form_failure(state, principal, language, (draft, platform), other),
    }
}


/// One findings page: the account and the cursor are checked inside `get_posture`, before any API call.
pub async fn show_posture_page(
    state: &WebState,
    source: IpAddr,
    headers: &HeaderMap,
    account: &str,
    cursor: Option<&str>,
) -> Result<Response, Refused> {
    let language = language_of(headers);
    let principal = current_principal(state, headers)?;
    let values = values_of(&[("account", account)]);
    let draft = search_draft(&POSTURE_FORM, "/posture", &values);
    let client = state.api.load_full();
    let view = get_posture(&client, source, &principal.token, account, cursor)
        .await
        .map_err(|failure| Box::new(posture_failure(state, &principal, language, (&draft, cursor.is_none()), &failure)))?;
    Ok(html_response(
        StatusCode::OK,
        &posture_page(language, menu_of(&principal), account, &view),
        &[],
    ))
}


/// `GET /posture`: with `account` the first findings page, without it the form after one permission probe; nothing else is read.
pub async fn show_posture_form_page(
    state: &WebState,
    source: IpAddr,
    headers: &HeaderMap,
    query: &BTreeMap<String, String>,
) -> Result<Response, Refused> {
    match query.get("account") {
        Some(account) => show_posture_page(state, source, headers, account, None).await,
        None => {
            let language = language_of(headers);
            let principal = current_principal(state, headers)?;
            let client = state.api.load_full();
            probe_posture(&client, source, &principal.token)
                .await
                .map_err(|failure| Box::new(api_failure(state, &principal, language, &failure)))?;
            Ok(html_response(StatusCode::OK, &posture_form_page(language, menu_of(&principal)), &[]))
        }
    }
}


pub async fn show_posture_form(
    State(state): State<SharedWeb>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(query): Query<BTreeMap<String, String>>,
) -> Response {
    merge(show_posture_form_page(&state, peer.ip(), &headers, &query).await)
}


pub async fn show_posture(
    State(state): State<SharedWeb>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(account): Path<String>,
    Query(query): Query<BTreeMap<String, String>>,
) -> Response {
    merge(show_posture_page(&state, peer.ip(), &headers, &account, query.get("cursor").map(String::as_str)).await)
}


/// The only key read from the browser query is `cursor`, and it must pass the desktop grammar.
pub fn parse_desktop_cursor(query: &BTreeMap<String, String>) -> Result<Option<String>, FormRefusal> {
    query
        .get("cursor")
        .map(|text| valid_desktop_cursor(text).then(|| text.clone()).ok_or(FormRefusal::Malformed))
        .transpose()
}


pub async fn show_desktop_page(state: &WebState, source: IpAddr, headers: &HeaderMap, query: &BTreeMap<String, String>) -> Result<Response, Refused> {
    let language = language_of(headers);
    let principal = current_principal(state, headers)?;
    let cursor = parse_desktop_cursor(query).map_err(|reason| Box::new(form_refusal(language, reason)))?;
    let client = state.api.load_full();
    let list = list_desktop_sessions(&client, source, &principal.token, cursor.as_deref())
        .await
        .map_err(|failure| Box::new(api_failure(state, &principal, language, &failure)))?;
    Ok(html_response(
        StatusCode::OK,
        &desktop_page(language, menu_of(&principal), &list, done_text(query)),
        &[],
    ))
}


pub async fn show_desktop(
    State(state): State<SharedWeb>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(query): Query<BTreeMap<String, String>>,
) -> Response {
    merge(show_desktop_page(&state, peer.ip(), &headers, &query).await)
}


/// The created request, checked before it is shown: an id of 32 lowercase hex and two times inside the window grammar.
pub fn checked_desktop_created(created: &DesktopCreatedView) -> Result<String, ApiFailure> {
    valid_desktop_id(&created.request_id)
        .then(|| window_time(&created.created_at).and(window_time(&created.expires_at)))
        .flatten()
        .ok_or(ApiFailure::Malformed("created request"))
}


/// Session, form and CSRF first; asset and ticket are checked here for a plain 400, the API stays the authority; nothing else is forwarded.
pub async fn submit_desktop_request(state: &WebState, source: IpAddr, headers: &HeaderMap, body: Body) -> Result<Response, Refused> {
    let language = language_of(headers);
    let (principal, form) = write_request(state, headers, body, &state.limits).await?;
    let (asset, ticket) = (field(&form, "asset"), field(&form, "ticket"));
    let draft = write_draft(&DESKTOP_FORM, "/remote-desktop/requests", "", &form);
    if faults_of(&draft).is_empty() {
        Ok(())
    } else {
        Err(Box::new(refused_form(language, &principal.csrf, &draft, false)))
    }?;
    let client = state.api.load_full();
    let created = post_desktop_request(&client, source, &principal.token, (asset, ticket))
        .await
        .map_err(|failure| Box::new(form_failure(state, &principal, language, (&draft, true), &failure)))?;
    let expires_at = checked_desktop_created(&created).map_err(|failure| Box::new(api_failure(state, &principal, language, &failure)))?;
    Ok(html_response(
        StatusCode::OK,
        &desktop_created_page(language, menu_of(&principal), &created.request_id, &expires_at),
        &[],
    ))
}


pub async fn desktop_request_submit(
    State(state): State<SharedWeb>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    merge(submit_desktop_request(&state, peer.ip(), &headers, body).await)
}


/// Only `request_id` is read from the form (32 lowercase hex before any call); a success is a redirect to the list.
pub async fn submit_desktop_open(state: &WebState, source: IpAddr, headers: &HeaderMap, body: Body) -> Result<Response, Refused> {
    let language = language_of(headers);
    let (principal, form) = write_request(state, headers, body, &state.limits).await?;
    let request_id = field(&form, "request_id");
    require(valid_desktop_id(request_id), language, StatusCode::BAD_REQUEST, "error_bad_request")?;
    let client = state.api.load_full();
    post_desktop_open(&client, source, &principal.token, request_id)
        .await
        .map_err(|failure| Box::new(api_failure(state, &principal, language, &failure)))?;
    Ok(redirect_done("/remote-desktop", DONE_SENT))
}


pub async fn desktop_open_submit(
    State(state): State<SharedWeb>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    merge(submit_desktop_open(&state, peer.ip(), &headers, body).await)
}


/// A filter text: absent or empty is no filter, any other must pass `valid`.
pub fn shell_filter(query: &BTreeMap<String, String>, name: &str, valid: fn(&str) -> bool) -> Result<Option<String>, FormRefusal> {
    query
        .get(name)
        .filter(|text| !text.is_empty())
        .map_or(Ok(None), |text| valid(text).then(|| Some(text.clone())).ok_or(FormRefusal::Malformed))
}


/// The register query the browser asked for: `asset`, `requester`, `open` and `cursor`, each inside the API's grammar, nothing else is read.
pub fn parse_shell_query(query: &BTreeMap<String, String>) -> Result<ShellQuery, FormRefusal> {
    let open = query
        .get("open")
        .map_or(Some(None), |text| shell_open_filter(text))
        .ok_or(FormRefusal::Malformed)?;
    let cursor = query
        .get("cursor")
        .map(|text| valid_shell_cursor(text).then(|| text.clone()).ok_or(FormRefusal::Malformed))
        .transpose()?;
    Ok(ShellQuery {
        asset: shell_filter(query, "asset", valid_shell_reference)?,
        requester: shell_filter(query, "requester", valid_shell_filter_requester)?,
        open,
        cursor,
    })
}


pub async fn show_shell_page(state: &WebState, source: IpAddr, headers: &HeaderMap, query: &BTreeMap<String, String>) -> Result<Response, Refused> {
    let language = language_of(headers);
    let principal = current_principal(state, headers)?;
    let draft = search_draft(&SHELL_FORM, "/remote-shell", query);
    let checked = parse_shell_query(query).map_err(|_reason| Box::new(refused_form(language, &principal.csrf, &draft, false)))?;
    let client = state.api.load_full();
    let list = list_shell_sessions(&client, source, &principal.token, &checked)
        .await
        .map_err(|failure| Box::new(form_failure(state, &principal, language, (&draft, first_page(query)), &failure)))?;
    Ok(html_response(
        StatusCode::OK,
        &shell_page(language, menu_of(&principal), &list, &checked),
        &[],
    ))
}


pub async fn show_shell(
    State(state): State<SharedWeb>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(query): Query<BTreeMap<String, String>>,
) -> Response {
    merge(show_shell_page(&state, peer.ip(), &headers, &query).await)
}


pub async fn show_shell_session_page(state: &WebState, source: IpAddr, headers: &HeaderMap, id: &str) -> Result<Response, Refused> {
    let language = language_of(headers);
    let principal = current_principal(state, headers)?;
    let client = state.api.load_full();
    let session = get_shell_session(&client, source, &principal.token, id)
        .await
        .map_err(|failure| Box::new(api_failure(state, &principal, language, &failure)))?;
    Ok(html_response(
        StatusCode::OK,
        &shell_detail_page(language, menu_of(&principal), &session),
        &[],
    ))
}


pub async fn show_shell_session(
    State(state): State<SharedWeb>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    merge(show_shell_session_page(&state, peer.ip(), &headers, &id).await)
}


pub async fn show_dhcp(
    State(state): State<SharedWeb>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(query): Query<BTreeMap<String, String>>,
) -> Response {
    merge(show_dhcp_page(&state, peer.ip(), &headers, &query).await)
}
