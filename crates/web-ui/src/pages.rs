use crate::advance::{halt_text, issue_text, ABSENT_KEY};
use crate::alert_facts::{alert_title, facts_of, stored_time, table_words, warnings_of};
use crate::api::{
    encode_asset_id, host_of_asset, never_checked, oncall_action_name, oncall_action_states, parse_dhcp_address, parse_dhcp_mac, risk_kind,
    utc_moment, valid_asset_id, valid_case_id, valid_desktop_id, valid_dhcp_hostname, valid_events_host, valid_id, valid_oncall_text,
    valid_outcome_word, valid_pack_id, valid_shell_hash, valid_shell_reference, valid_shell_subject, valid_sla_report_id, valid_state_asset,
    valid_state_id, valid_vuln_asset, valid_vuln_field, vuln_score, CERT_FILTERS, EVENTS_ITEMS, HOST_WORD_BOUND, HOST_WORD_BUSY, HOST_WORD_FORBIDDEN,
    HOST_WORD_NOT_SCANNED, HOST_WORD_OS_UNKNOWN, HOST_WORD_TIMEOUT, HOST_WORD_UNAVAILABLE, MAX_OBSERVABLE_CHARS, MAX_ONCALL_FINGERPRINT_BYTES,
    MAX_RISK_VALUE, MIN_SHELL_FRAMES, NETWORK_ASSET_PAGE, NETWORK_KIND, NETWORK_MAX_ASSET_PAGES, NETWORK_MAX_DEVICES, NETWORK_SEEN_SECONDS,
    OBSERVABLE_IOCS, OBSERVABLE_KINDS, OBSERVABLE_PAPS, OBSERVABLE_TLPS, RISK_KINDS, VERDICT_DEFAULT, VULN_CVSS_MAX, VULN_EPSS_MAX,
};
use crate::deployments::{digest_prefix, reason_text, wave_advice};
use crate::error::ApiFailure;
use crate::forms::{
    action_spec, form_markup, values_of, Draft, COMMENT_FORM, DESKTOP_FORM, EVENTS_FORM, GET, LEASE_AT_FORM, LEASE_MAC_FORM, LINK_FORM,
    OBSERVABLE_FORM, POST, POSTURE_FORM, REPORT_FORM, SEARCH_FORM, SHELL_FORM, STATE_FORM, STATUS_FORM, TRIAGE_FORM,
};
use crate::model::{
    Alert, AlertDetailView, AlertPage, AssetDetailView, AssetPageView, AssetSummaryView, AttackListView, AttackReportItem, AttackReportView,
    BackupItem, BackupListView, CaseDetailView, CasePageView, CaseSummaryView, CertDetailView, CertListView, CertView, DeploymentDetail,
    DeploymentDevice, DeploymentSummary, DesktopFacts, DesktopListView, DesktopRowView, EventRowView, EventsPageView, EventsQuery, EventsSearch,
    FindingView, FindingsView, GrcListView, GrcReportItem, GrcReportView, GroupListView, GroupView, HostCell, HostOs, HostRow, HostSeen, HostVersion,
    HostsView, InterfacesCell, Language, LastMetric, LastSeen, LeaseView, LinksPanel, ListLook, LookDate, LookupView, MachineLine, MachineRow,
    MachinesTable, Menu, MoveReport, NetworkDetail, NetworkHostRow, NetworkRow, NetworkSeen, NetworkView, ObservableView, ObservablesPanel,
    OncallAction, OncallAlertView, OncallListView, PlaybookListView, PlaybookRunItem, PlaybookRunView, PlaybookTrace, PostureFindingView,
    PostureRunView, PostureView, ReportState, RiskDetailView, RiskEntityView, RiskListView, RiskTruncatedView, ShellEnd, ShellFacts, ShellListView,
    ShellQuery, ShellSessionView, SlaLineView, SlaListView, SlaReportItem, SlaReportView, SoftwareFailure, SoftwareItemView, SoftwareKind,
    SoftwareLines, SoftwareState, SoftwareView, StateAssetView, StateListView, StateView, StatusIncidentView, SystemCell, SystemEnd, TraceStepView,
    TrafficCell, TriageView, VulnAssetView, VulnCell, VulnListView, VulnView, WorkstationRow, WorkstationsView,
};
use crate::orders::{ORDERS_PATH, POLICY_ORDER, UPDATE_ORDER};
use crate::scan::{scan_address, ScanAnswer, ScanKey, SCAN_FORM, SCAN_PATH};
use crate::step_up::{digest_fits, step_up_kind, StepUpSummary, STEP_UP_ROWS_MAX, STEP_UP_VALUE_CHARS};
use crate::strings::{
    allowed_actions, case_severity_class, case_severity_key, checked_triage_status, desktop_state_key, dhcp_action_key, language_tag,
    posture_severity_key, posture_status_key, resolution_key, severity_class, severity_key, shell_reason_key, status_key, task_status_key, text,
    triage_key, MISSING_TEXT, NOT_ISSUED_KEY, STOP_UNKNOWN_KEY,
};
use crate::terminal::TERMINAL_PATH;
use crate::types::Form;
use crate::way_out::{ALERT_FIELD, HOME_PATH, LOGIN_PATH};
use alert_meanings::lookup::entry_of;
use alert_meanings::model::Meanings;
use ecs_normalise::suricata::{is_unsafe, REPLACEMENT};
use maud::{html, Markup, DOCTYPE};
use patch_rollout::deploy_file::valid_device;
use secrecy::ExposeSecret;
use serde_json::{Map, Value};
use siem_ingest::identity::{is_agent_id, MAX_AGENT_ID_BYTES};
use std::collections::BTreeSet;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;


pub const MAX_FIELD_CHARS: usize = 256;


pub const MAX_VALUE_CHARS: usize = 512;


pub const MAX_SUMMARY_ENTRIES: usize = 64;


pub const MAX_EVENT_IDS: usize = 50;


pub const MAX_TEXT_CHARS: usize = 4096;


/// The lines of a note or description shown, beside `MAX_TEXT_CHARS` characters in all.
pub const MAX_TEXT_LINES: usize = 64;


pub const MAX_TASKS: usize = 64;


pub const MAX_ROW_DNS_NAMES: usize = 20;


pub const MAX_DETAIL_DNS_NAMES: usize = 100;


pub const STYLESHEET: &str = "body{font-family:sans-serif;margin:0;color:#1b1f23}header{display:flex;gap:1rem;align-items:center;padding:.5rem 1rem;\
background:#1b1f23;color:#fff}header button{color:#fff;background:none;border:0;font:inherit;cursor:pointer;text-decoration:underline}\
main{padding:1rem}table{border-collapse:collapse;width:100%}th,td{border-bottom:1px solid #ccc;padding:.4rem;text-align:left}td,h1{overflow-wrap:anywhere}\
.sev-low{color:#0a6}.sev-medium{color:#b80}.sev-high{color:#c30}.sev-critical{color:#c00;font-weight:bold}\
form.go{display:inline;margin:0}td button,main>form.go button{color:#06c}label{display:block;margin:.5rem 0}.notice{color:#c00}\
.absent{color:#666;font-style:italic}dt{font-weight:bold}\
main>form{margin:.5rem 0}textarea{display:block;width:100%;min-height:6rem}.comment{white-space:pre-wrap;border:1px solid #ccc;padding:.5rem}\
.log,.log>div{overflow-wrap:anywhere;white-space:pre-wrap;overflow:hidden}\
#terminal{height:70vh;overflow:hidden;contain:strict}.xterm .xterm-helper-textarea{min-height:0}";


/// Text from the API or any peer: control and bidirectional-override characters replaced by U+FFFD, long values cut with a visible count.
pub fn clip(language: Language, value: &str, max: usize) -> String {
    let shown: String = value
        .chars()
        .map(|character| if displayable(character) { character } else { REPLACEMENT })
        .collect();
    let omitted = shown.chars().count().saturating_sub(max);
    if omitted == 0 {
        shown
    } else {
        let kept: String = shown.chars().take(max).collect();
        format!("{kept}... [{omitted} {}]", text(language, "omitted"))
    }
}


/// Identity text: `clip`, plus every whitespace character except a lone inner U+0020 shown as U+FFFD, so no look-alike of another name renders alike.
pub fn clip_identity(language: Language, value: &str, max: usize) -> String {
    let mapped: Vec<char> = value
        .chars()
        .map(|character| if displayable(character) { character } else { REPLACEMENT })
        .collect();
    let before = std::iter::once(None).chain(mapped.iter().copied().map(Some));
    let after = mapped.iter().skip(1).copied().map(Some).chain(std::iter::once(None));
    let marked: String = mapped
        .iter()
        .copied()
        .zip(before)
        .zip(after)
        .map(|((character, previous), next)| {
            if character.is_whitespace() && !(character == ' ' && inner_neighbour(previous) && inner_neighbour(next)) {
                REPLACEMENT
            } else {
                character
            }
        })
        .collect();
    clip(language, &marked, max)
}


pub fn inner_neighbour(neighbour: Option<char>) -> bool {
    neighbour.is_some_and(|character| !character.is_whitespace())
}


/// A DNS name is IA5String (IDNs are `xn--` labels): `clip_identity`, plus every non-ASCII character shown as U+FFFD.
pub fn clip_dns(language: Language, value: &str, max: usize) -> String {
    let ascii: String = value
        .chars()
        .map(|character| if character.is_ascii() { character } else { REPLACEMENT })
        .collect();
    clip_identity(language, &ascii, max)
}


pub fn displayable(character: char) -> bool {
    !is_unsafe(character)
}


pub fn optional(language: Language, value: Option<&String>) -> String {
    value.map_or_else(|| text(language, "none").to_owned(), |present| clip(language, present, MAX_FIELD_CHARS))
}


pub fn optional_identity(language: Language, value: Option<&String>) -> Markup {
    value.map_or_else(
        || html! { span class="absent" { (text(language, "none_marker")) } },
        |present| html! { (clip_identity(language, present, MAX_FIELD_CHARS)) },
    )
}


pub fn display_identity(language: Language, value: &Value) -> String {
    match value {
        Value::String(plain) => clip_identity(language, plain, MAX_VALUE_CHARS),
        other => clip_identity(language, &other.to_string(), MAX_VALUE_CHARS),
    }
}


pub fn display_value(language: Language, value: &Value) -> String {
    match value {
        Value::String(plain) => clip(language, plain, MAX_VALUE_CHARS),
        other => clip(language, &other.to_string(), MAX_VALUE_CHARS),
    }
}


/// Navigation is a GET form with a button styled as a link: no anchor, and the target is a fixed path or an API-validated identifier.
pub fn go(action: &str, label: &str) -> Markup {
    html! {
        form method="get" action=(action) class="go" { button type="submit" { (label) } }
    }
}


/// The language switch is a POST form: its token is the session's or the login cookie's, so a page without one offers no switch.
pub fn switch_form(code: &str, label: &str, token: &str) -> Markup {
    html! {
        form method="post" action=(format!("/language/{code}")) class="go" {
            input type="hidden" name="csrf" value=(token);
            button type="submit" { (label) }
        }
    }
}


/// The lists of the interface, in the order of the bar: also what a page can go back to.
pub const NAV: [(&str, &str); 27] = [
    ("/alerts", "nav_alerts"),
    ("/cases", "nav_cases"),
    ("/assets", "nav_assets"),
    ("/hosts", "nav_hosts"),
    ("/workstations", "nav_workstations"),
    ("/network", "nav_network"),
    ("/risk", "nav_risk"),
    ("/certificates", "nav_certs"),
    ("/alert-groups", "nav_groups"),
    ("/hunts", "nav_hunts"),
    ("/events", "nav_events"),
    ("/compliance", "nav_compliance"),
    ("/vulnerabilities", "nav_vulns"),
    ("/dhcp", "nav_dhcp"),
    ("/posture", "nav_posture"),
    ("/oncall", "nav_oncall"),
    ("/grc", "nav_grc"),
    ("/sla", "nav_sla"),
    ("/playbooks", "nav_playbooks"),
    ("/backups", "nav_backups"),
    ("/attack-paths", "nav_attack_paths"),
    ("/remote-shell", "nav_shell"),
    (TERMINAL_PATH, "nav_terminal"),
    ("/remote-desktop", "nav_desktop"),
    ("/deployments", "nav_deployments"),
    ("/orders", "nav_orders"),
    ("/status-incidents", "nav_status"),
];


/// The links of the bar in the order of `NAV`, without the hidden ones; a hidden page still answers at its address.
pub fn menu_links(hidden: &[String]) -> Vec<(&'static str, &'static str)> {
    NAV.into_iter().filter(|(path, _)| !hidden.iter().any(|page| page == path)).collect()
}


pub fn layout(language: Language, title_key: &str, menu: Option<Menu<'_>>, body: Markup) -> Markup {
    layout_with(language, title_key, menu, menu.map(|shown| shown.csrf), body)
}


pub fn layout_with(language: Language, title_key: &str, menu: Option<Menu<'_>>, switch: Option<&str>, body: Markup) -> Markup {
    html! {
        (DOCTYPE)
        html lang=(language_tag(language)) {
            head {
                meta charset="utf-8";
                meta name="viewport" content="width=device-width, initial-scale=1";
                title { (text(language, title_key)) " - " (text(language, "app_name")) }
                link rel="stylesheet" href="/style.css";
            }
            body {
                header {
                    strong { (text(language, "app_name")) }
                    @if let Some(shown) = menu {
                        @for (path, label) in menu_links(shown.hidden) { (go(path, text(language, label))) }
                        form method="post" action="/logout" {
                            input type="hidden" name="csrf" value=(shown.csrf);
                            button type="submit" { (text(language, "nav_logout")) }
                        }
                    }
                    @if let Some(token) = switch {
                        (switch_form("en", text(language, "nav_language_en"), token))
                        (switch_form("fr", text(language, "nav_language_fr"), token))
                    }
                }
                main { (body) }
            }
        }
    }
}


/// For a person whose session cookie the browser held back on a link of another site: a touch on our own page sends it.
pub fn open_alert(language: Language, alert: Option<&str>) -> Markup {
    html! {
        @if let Some(id) = alert { (go(&format!("/alerts/{id}"), text(language, "login_open_alert"))) }
    }
}


/// The password form; `note` is one of our own texts, the same for every refusal of the server, and `alert` an id that passed its grammar.
pub fn login_page(language: Language, csrf: &str, note: Option<&'static str>, alert: Option<&str>) -> Markup {
    layout_with(
        language,
        "title_login",
        None,
        Some(csrf),
        html! {
            h1 { (text(language, "title_login")) }
            @if let Some(key) = note { div class="notice" { (text(language, key)) } }
            (open_alert(language, alert))
            form method="post" action="/login" {
                input type="hidden" name="csrf" value=(csrf);
                @if let Some(id) = alert { input type="hidden" name=(ALERT_FIELD) value=(id); }
                label { (text(language, "login_username")) input type="text" name="username" autocomplete="username" required maxlength="256"; }
                label { (text(language, "login_password")) input type="password" name="password" autocomplete="current-password" required maxlength="1024"; }
                label { (text(language, "login_totp")) input type="text" name="totp_code" autocomplete="one-time-code" maxlength="16"; }
                button type="submit" { (text(language, "login_submit")) }
            }
        },
    )
}


pub const PASSKEY_SCRIPT: &str = include_str!("../static/passkey.js");


/// One hidden line per cause the script can tell apart: the statuses of our own answers and the names of the browser's errors.
pub const PASSKEY_OUTCOMES: [(&str, &str); 8] = [
    ("400 401", "passkey_refused"),
    ("403", "passkey_expired"),
    ("429", "passkey_throttled"),
    ("502 503", "passkey_unavailable"),
    ("network", "passkey_no_answer"),
    ("unsupported", "passkey_unsupported"),
    ("SecurityError", "passkey_address"),
    ("NotAllowedError", "passkey_cancelled"),
];


pub fn passkey_login_page(language: Language, csrf: &str, note: Option<&'static str>, alert: Option<&str>) -> Markup {
    layout_with(
        language,
        "title_login",
        None,
        Some(csrf),
        html! {
            h1 { (text(language, "title_login")) }
            @if let Some(key) = note { div class="notice" { (text(language, key)) } }
            @for (causes, key) in &PASSKEY_OUTCOMES {
                div class="notice" data-causes=(causes) hidden { (text(language, key)) }
            }
            div class="notice" id="passkey-error" hidden { (text(language, "passkey_failed")) }
            (open_alert(language, alert))
            form id="passkey-form" method="post" action="/login" data-csrf=(csrf) data-alert=[alert] {
                label { (text(language, "login_username")) input type="text" name="username" autocomplete="username webauthn" required maxlength="256"; }
                button type="submit" { (text(language, "login_passkey_submit")) }
            }
            script src="/passkey.js" {}
        },
    )
}


pub const STEP_UP_SCRIPT: &str = include_str!("../static/step-up.js");


/// The library that draws the terminal, never edited: `static/xterm-NOTICE.txt` names its package and digests.
pub const XTERM_SCRIPT: &str = include_str!("../static/xterm.js");


pub const XTERM_STYLE: &str = include_str!("../static/xterm.css");


pub const TERMINAL_SCRIPT: &str = include_str!("../static/terminal.js");


/// One hidden line per outcome the script may show: the element's suffix (a status, or `failed` for everything else) and its text.
pub const STEP_UP_OUTCOMES: [(&str, &str); 5] = [
    ("401", "step_up_signed_out"),
    ("403", "step_up_refused"),
    ("404", "step_up_gone"),
    ("429", "step_up_throttled"),
    ("failed", "step_up_failed"),
];


/// Names a caller may not give a hidden field: the three the page writes itself, and `submit`, which would hide the script's `form.submit()`.
pub const STEP_UP_REFUSED_FIELDS: [&str; 4] = ["csrf", "request_id", "digest", "submit"];


/// A value the operator reads exactly as the digest covers it: never empty, cut or marked.
pub fn step_up_value_shown(language: Language, value: &str) -> bool {
    !value.is_empty() && clip_identity(language, value, STEP_UP_VALUE_CHARS) == value
}


/// `/` then at least one of `[a-z0-9/._-]`, with neither `//` nor `..`.
pub fn step_up_action_valid(action: &str) -> bool {
    action.strip_prefix('/').is_some_and(|rest| {
        !rest.is_empty()
            && rest
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"/._-".contains(&byte))
    }) && !action.contains("//")
        && !action.contains("..")
}


pub fn check_step_up(language: Language, summary: &StepUpSummary) -> Result<(), ApiFailure> {
    if !valid_desktop_id(&summary.request_id) {
        Err(ApiFailure::Malformed("step-up identity"))
    } else if !step_up_kind(summary.kind).is_some_and(|kind| digest_fits(&kind, summary.digest.as_deref())) {
        Err(ApiFailure::Malformed("step-up kind or digest"))
    } else if summary.rows.is_empty() || summary.rows.len() > STEP_UP_ROWS_MAX {
        Err(ApiFailure::Malformed("step-up row count"))
    } else if summary.rows.iter().any(|(key, _)| text(language, key) == MISSING_TEXT) {
        Err(ApiFailure::Malformed("step-up label"))
    } else if !summary.rows.iter().all(|(_, value)| step_up_value_shown(language, value)) {
        Err(ApiFailure::Malformed("step-up value"))
    } else if !step_up_action_valid(&summary.action) {
        Err(ApiFailure::Malformed("step-up action"))
    } else if summary.fields.iter().any(|(name, _)| STEP_UP_REFUSED_FIELDS.contains(name)) {
        Err(ApiFailure::Malformed("step-up field"))
    } else {
        Ok(())
    }
}


/// The facts, the passkey button, then the form the script submits once the API verified the passkey; an unreadable fact refuses the page.
pub fn step_up_page(language: Language, menu: Menu<'_>, summary: &StepUpSummary) -> Result<Markup, ApiFailure> {
    check_step_up(language, summary)?;
    Ok(layout(
        language,
        "title_step_up",
        Some(menu),
        html! {
            h1 { (text(language, "title_step_up")) }
            div { (text(language, "step_up_intro")) }
            table {
                @for (key, value) in &summary.rows {
                    tr { th { (text(language, key)) } td { (value) } }
                }
                @if let Some(digest) = &summary.digest { tr { th { (text(language, "step_up_digest")) } td { (digest) } } }
            }
            button type="button" id="step-up-confirm" data-kind=(summary.kind) data-id=(summary.request_id) data-csrf=(menu.csrf) {
                (text(language, "step_up_confirm"))
            }
            @for (outcome, key) in &STEP_UP_OUTCOMES {
                div class="notice" id=(format!("step-up-{outcome}")) data-outcome hidden { (text(language, key)) }
            }
            form method="post" action=(summary.action) id="step-up-form" hidden {
                input type="hidden" name="csrf" value=(menu.csrf);
                input type="hidden" name="request_id" value=(summary.request_id);
                @if let Some(digest) = &summary.digest { input type="hidden" name="digest" value=(digest); }
                @for (name, value) in &summary.fields {
                    input type="hidden" name=(name) value=(value);
                }
            }
            script src="/step-up.js" {}
        },
    ))
}


/// The text of a refusal, before its ways out.
pub fn error_body(language: Language, message_key: &str) -> Markup {
    html! {
        h1 { (text(language, "title_error")) }
        div { (text(language, message_key)) }
    }
}


/// What a refused page ends with: the note of a write that worked, then the page above and the home page, or the sign-in page without a session.
pub fn way_out(language: Language, signed_in: bool, done: Option<&str>, body: &Markup, back: Option<&(String, &'static str)>) -> Markup {
    html! {
        @if let Some(note) = done { div class="done" { (note) } }
        (body)
        @if signed_in {
            @if let Some((address, label)) = back { (go(address, &text(language, "back_to").replace("{page}", text(language, label)))) }
            (go(HOME_PATH, text(language, "nav_home")))
        } @else {
            (go(LOGIN_PATH, text(language, "title_login")))
        }
    }
}


/// The one line after a write that worked, our own text.
pub fn done_note(language: Language, note: Option<&'static str>) -> Markup {
    html! {
        @if let Some(key) = note { div class="done" { (text(language, key)) } }
    }
}


/// An alert that never folded a repeat was seen once.
pub fn alert_hits(alert: &Alert) -> u64 {
    alert.hit_count.unwrap_or(1)
}


/// The words of the detail page; a word this version does not know is said to be unknown and shown beside it.
pub fn triage_cell(language: Language, status: Option<&str>) -> String {
    match status {
        None => text(language, "triage_state_new").to_owned(),
        Some(word) if checked_triage_status(word).is_some() => text(language, triage_key(word)).to_owned(),
        Some(word) => format!("{} ({})", text(language, "unknown"), clip_identity(language, word, MAX_FIELD_CHARS)),
    }
}


pub fn alert_row(language: Language, alert: &Alert) -> Markup {
    html! {
        tr {
            td class=(severity_class(alert.severity)) { (text(language, severity_key(alert.severity))) }
            td { (go(&format!("/alerts/{}", alert.id), &clip(language, &alert.rule_title, MAX_FIELD_CHARS))) }
            td { (optional_identity(language, alert.host_name.as_ref())) }
            td { (optional_identity(language, alert.user_name.as_ref())) }
            td { (stored_time(language, &alert.event_time)) }
            td { (triage_cell(language, alert.triage_status.as_deref())) }
            td { (alert_hits(alert)) }
        }
    }
}


pub fn alerts_page(language: Language, menu: Menu<'_>, page: &AlertPage) -> Markup {
    layout(
        language,
        "title_alerts",
        Some(menu),
        html! {
            h1 { (text(language, "title_alerts")) }
            @if page.items.is_empty() {
                div { (text(language, "alerts_empty")) }
            } @else {
                table {
                    thead {
                        tr {
                            th { (text(language, "col_severity")) }
                            th { (text(language, "col_rule")) }
                            th { (text(language, "col_host")) }
                            th { (text(language, "col_user")) }
                            th { (text(language, "col_time")) }
                            th { (text(language, "triage_heading")) }
                            th { (text(language, "col_count")) }
                        }
                    }
                    tbody {
                        @for alert in &page.items { (alert_row(language, alert)) }
                    }
                }
            }
            @if let Some(cursor) = &page.next_cursor {
                form method="get" action="/alerts" class="go" {
                    input type="hidden" name="cursor" value=(cursor);
                    button type="submit" { (text(language, "alerts_next")) }
                }
            }
        },
    )
}


pub fn summary_list(language: Language, summary: &Map<String, Value>) -> Markup {
    let omitted = summary.len().saturating_sub(MAX_SUMMARY_ENTRIES);
    html! {
        dl {
            @for (name, value) in summary.iter().take(MAX_SUMMARY_ENTRIES) {
                dt { (clip_identity(language, name, MAX_FIELD_CHARS)) }
                dd { (display_identity(language, value)) }
            }
        }
        @if omitted > 0 {
            div { (omitted) " " (text(language, "omitted")) }
        }
    }
}


pub fn event_list(language: Language, ids: &[String]) -> Markup {
    let omitted = ids.len().saturating_sub(MAX_EVENT_IDS);
    html! {
        ul {
            @for id in ids.iter().take(MAX_EVENT_IDS) { li { (clip_identity(language, id, MAX_FIELD_CHARS)) } }
        }
        @if omitted > 0 {
            div { (omitted) " " (text(language, "omitted")) }
        }
    }
}


/// The triage read with the page, or the fixed "new" text.
pub fn triage_summary(language: Language, triage: Option<&TriageView>) -> Markup {
    html! {
        h2 { (text(language, "triage_heading")) }
        @if let Some(current) = triage {
            dl {
                dt { (text(language, "triage_status")) }
                dd { (text(language, triage_key(&current.status))) }
                dt { (text(language, "triage_actor")) }
                dd { (clip_identity(language, &current.actor, MAX_FIELD_CHARS)) }
                dt { (text(language, "triage_time")) }
                dd { (clip(language, &current.updated_at, MAX_FIELD_CHARS)) }
                dt { (text(language, "triage_note")) }
                dd { (description_text(language, current.note.as_ref())) }
            }
        } @else {
            div { (text(language, "triage_new")) }
        }
    }
}


/// The triage form: the version read with the page rides along as a hidden field, absent while the alert is new.
pub fn triage_form(language: Language, csrf: &str, id: &str, triage: Option<&TriageView>) -> Markup {
    let version = triage.map(|current| ("version".to_owned(), current.version.to_string()));
    form_markup(
        language,
        csrf,
        &TRIAGE_FORM,
        &format!("/alerts/{id}/triage"),
        &version.into_iter().collect(),
    )
}


/// The texts of the API as they came, each with its bound: what the page shows in words or as a date is here too.
pub fn alert_details(language: Language, alert: &Alert) -> Markup {
    let raw = |key: &str| format!("{} ({})", text(language, key), text(language, "raw_value"));
    html! {
        details {
            summary { (text(language, "alert_details")) }
            dl {
                dt { (text(language, "alert_stored_title")) }
                dd { (clip(language, &alert.rule_title, MAX_FIELD_CHARS)) }
                dt { (text(language, "alert_rule_id")) }
                dd { (clip_identity(language, &alert.rule_id, MAX_FIELD_CHARS)) }
                dt { (raw("col_time")) }
                dd { (clip(language, &alert.event_time, MAX_FIELD_CHARS)) }
                dt { (raw("alert_created")) }
                dd { (clip(language, &alert.created, MAX_FIELD_CHARS)) }
                @if let Some(last_seen) = &alert.last_seen {
                    dt { (raw("col_last_seen")) }
                    dd { (clip(language, last_seen, MAX_FIELD_CHARS)) }
                }
            }
            h2 { (text(language, "alert_events")) }
            (event_list(language, &alert.event_ids))
            h2 { (text(language, "alert_summary")) }
            (summary_list(language, &alert.summary))
        }
    }
}


/// The words of the table and the dates in the open, the API's own texts in the closed details; without an entry the stored title stands alone.
pub fn alert_page(language: Language, menu: Menu<'_>, detail: &AlertDetailView, meanings: &Meanings, note: Option<&'static str>) -> Markup {
    let alert = &detail.alert;
    let entry = entry_of(meanings, &alert.rule_id);
    let facts = facts_of(language, &alert.summary);
    layout(
        language,
        "title_alert",
        Some(menu),
        html! {
            h1 { (alert_title(language, alert, entry)) }
            (done_note(language, note))
            @if let Some(words) = entry.map(|found| table_words(found, language)) {
                h2 { (text(language, "alert_meaning")) }
                div { (words.meaning) }
                h2 { (text(language, "alert_action")) }
                div { (words.action) }
            }
            @for key in warnings_of(&alert.summary) { div class="notice" { (text(language, key)) } }
            @if alert.summary_truncated {
                div class="notice" { (text(language, "alert_summary_truncated")) }
            }
            dl {
                dt { (text(language, "col_severity")) }
                dd class=(severity_class(alert.severity)) { (text(language, severity_key(alert.severity))) }
                dt { (text(language, "col_host")) }
                dd { (optional_identity(language, alert.host_name.as_ref())) }
                dt { (text(language, "col_user")) }
                dd { (optional_identity(language, alert.user_name.as_ref())) }
                dt { (text(language, "col_time")) }
                dd { (stored_time(language, &alert.event_time)) }
                dt { (text(language, "alert_created")) }
                dd { (stored_time(language, &alert.created)) }
                dt { (text(language, "col_count")) }
                dd { (alert_hits(alert)) }
                @if let Some(last_seen) = &alert.last_seen {
                    dt { (text(language, "col_last_seen")) }
                    dd { (stored_time(language, last_seen)) }
                }
            }
            @if !facts.is_empty() {
                dl class="facts" {
                    @for fact in &facts { dt { (fact.label) } dd { (fact.value) } }
                }
            }
            (alert_details(language, alert))
            (triage_summary(language, detail.triage.as_ref()))
            (triage_form(language, menu.csrf, &alert.id, detail.triage.as_ref()))
            (go("/alerts", text(language, "alert_back")))
        },
    )
}


/// Unix seconds as UTC RFC 3339; a value outside the calendar is the fixed "unknown" text.
pub fn format_time(language: Language, seconds: i64) -> String {
    OffsetDateTime::from_unix_timestamp(seconds)
        .ok()
        .and_then(|moment| moment.format(&Rfc3339).ok())
        .unwrap_or_else(|| text(language, "unknown").to_owned())
}


/// A case id is a link only inside the id grammar; any other id is text with a fixed marker.
pub fn case_title_cell(language: Language, case: &CaseSummaryView) -> Markup {
    let title = clip(language, &case.title, MAX_FIELD_CHARS);
    html! {
        @if valid_case_id(&case.id) {
            (go(&format!("/cases/{}", case.id), &title))
        } @else {
            (title) " [" (text(language, "not_linkable")) "]"
        }
    }
}


pub fn case_row(language: Language, case: &CaseSummaryView) -> Markup {
    html! {
        tr {
            td class=(case_severity_class(&case.severity)) { (text(language, case_severity_key(&case.severity))) }
            td { (case_title_cell(language, case)) }
            td { (text(language, status_key(&case.status))) }
            td { (optional_identity(language, case.assignee.as_ref())) }
            td { (format_time(language, case.updated_at)) }
        }
    }
}


pub fn cases_page(language: Language, menu: Menu<'_>, page: &CasePageView, limit: Option<u32>) -> Markup {
    layout(
        language,
        "title_cases",
        Some(menu),
        html! {
            h1 { (text(language, "title_cases")) }
            @if page.items.is_empty() {
                div { (text(language, "cases_empty")) }
            } @else {
                table {
                    thead {
                        tr {
                            th { (text(language, "col_severity")) }
                            th { (text(language, "col_case_title")) }
                            th { (text(language, "col_status")) }
                            th { (text(language, "col_assignee")) }
                            th { (text(language, "col_updated")) }
                        }
                    }
                    tbody {
                        @for case in &page.items { (case_row(language, case)) }
                    }
                }
            }
            @if let Some(cursor) = &page.next_cursor {
                form method="get" action="/cases" class="go" {
                    input type="hidden" name="cursor" value=(cursor);
                    @if let Some(kept) = limit {
                        input type="hidden" name="limit" value=(kept);
                    }
                    button type="submit" { (text(language, "cases_next")) }
                }
            }
        },
    )
}


/// A list row is readable only when its id may become a link and its kind and life cycle hold no character `is_unsafe` refuses.
pub fn asset_readable(asset: &AssetSummaryView) -> bool {
    valid_asset_id(&asset.id) && !asset.kind.chars().any(is_unsafe) && !asset.lifecycle.chars().any(is_unsafe)
}


pub fn asset_row(language: Language, asset: &AssetSummaryView) -> Markup {
    if asset_readable(asset) {
        asset_row_readable(language, asset)
    } else {
        html! {
            tr { td colspan="6" { (text(language, "asset_unreadable")) } }
        }
    }
}


pub fn asset_row_readable(language: Language, asset: &AssetSummaryView) -> Markup {
    let link = format!("/assets/{}", encode_asset_id(&asset.id));
    html! {
        tr {
            td { (go(&link, &asset.id)) }
            td { (clip_identity(language, &asset.kind, MAX_FIELD_CHARS)) }
            td { (clip_identity(language, &asset.lifecycle, MAX_FIELD_CHARS)) }
            td { (asset.counts.keys) }
            td { (asset.counts.attributes) }
            td { (asset.counts.open_conflicts) }
        }
    }
}


pub fn assets_page(language: Language, menu: Menu<'_>, page: &AssetPageView, limit: Option<u32>) -> Markup {
    layout(
        language,
        "title_assets",
        Some(menu),
        html! {
            h1 { (text(language, "title_assets")) }
            @if page.items.is_empty() {
                div { (text(language, "assets_empty")) }
            } @else {
                table {
                    thead {
                        tr {
                            th { (text(language, "col_asset_id")) }
                            th { (text(language, "col_kind")) }
                            th { (text(language, "col_lifecycle")) }
                            th { (text(language, "count_keys")) }
                            th { (text(language, "count_attributes")) }
                            th { (text(language, "count_conflicts")) }
                        }
                    }
                    tbody {
                        @for asset in &page.items { (asset_row(language, asset)) }
                    }
                }
            }
            @if let Some(cursor) = &page.next_cursor {
                form method="get" action="/assets" class="go" {
                    input type="hidden" name="cursor" value=(cursor);
                    @if let Some(kept) = limit {
                        input type="hidden" name="limit" value=(kept);
                    }
                    button type="submit" { (text(language, "assets_next")) }
                }
            }
        },
    )
}


/// `YYYY-MM-DD HH:MM` in UTC, `None` when the time is outside the years the calendar here holds.
pub fn seen_time(seconds: u64) -> Option<String> {
    i64::try_from(seconds)
        .ok()
        .and_then(|stamp| OffsetDateTime::from_unix_timestamp(stamp).ok())
        .map(|moment| {
            format!(
                "{:04}-{:02}-{:02} {:02}:{:02}",
                moment.year(),
                u8::from(moment.month()),
                moment.day(),
                moment.hour(),
                moment.minute()
            )
        })
}


/// Each word of a read that gave nothing and the key of its text; every word of `api.rs` has its line.
pub const HOST_WORDS: [(&str, &str); 8] = [
    (HOST_WORD_OS_UNKNOWN, "word_os_unknown"),
    (HOST_WORD_NOT_SCANNED, "word_not_scanned"),
    (HOST_WORD_BUSY, "word_busy"),
    (HOST_WORD_UNAVAILABLE, "word_unavailable"),
    (HOST_WORD_BOUND, "word_bound"),
    (HOST_WORD_FORBIDDEN, "word_forbidden"),
    (HOST_WORD_TIMEOUT, "word_timeout"),
    (NETWORK_WORD_RESET, "word_reset"),
];


/// The word in the language of the page; one that has no line is "unknown", never drawn as it is.
pub fn word_text(language: Language, word: &str) -> &'static str {
    let key = HOST_WORDS.iter().find(|(known, _)| *known == word).map_or("unknown", |(_, found)| *found);
    text(language, key)
}


pub fn failed_text(language: Language, word: &str) -> String {
    format!("{} ({})", text(language, "hosts_na"), word_text(language, word))
}


pub fn host_cell_text(language: Language, cell: &HostCell) -> String {
    match cell {
        HostCell::Percent(value) => format!("{value}%"),
        HostCell::Missing => text(language, "hosts_na").to_owned(),
        HostCell::Failed(word) => failed_text(language, word),
    }
}


/// Whole minutes under an hour, whole hours above.
pub fn age_text(language: Language, seconds: u64) -> String {
    if seconds < SECONDS_PER_HOUR {
        counted_notice(language, "hosts_minute", "hosts_minutes", seconds / SECONDS_PER_MINUTE)
    } else {
        counted_notice(language, "hosts_hour", "hosts_hours", seconds / SECONDS_PER_HOUR)
    }
}


/// Never heard in 24 hours; the date of the last metric is named as such, because it proves no heartbeat.
pub fn not_heard_text(language: Language, metric: &LastMetric) -> String {
    let date = match metric {
        LastMetric::At(seconds) => seen_time(*seconds),
        LastMetric::Failed(word) => Some(failed_text(language, word)),
        LastMetric::Absent => None,
    };
    date.map_or_else(
        || text(language, "hosts_not_heard").to_owned(),
        |shown| text(language, "hosts_last_metric").replace("{date}", &shown),
    )
}


pub fn host_version_text(language: Language, version: &HostVersion) -> String {
    match version {
        HostVersion::Known(shown) => clip_identity(language, shown, MAX_FIELD_CHARS),
        HostVersion::Missing => text(language, "hosts_na").to_owned(),
        HostVersion::Failed(word) => failed_text(language, word),
    }
}


pub fn host_seen_text(language: Language, seen: &HostSeen) -> String {
    match seen {
        HostSeen::Ago(seconds) => age_text(language, *seconds),
        HostSeen::NotHeard(metric) => not_heard_text(language, metric),
        HostSeen::Missing => text(language, "hosts_na").to_owned(),
        HostSeen::Failed(word) => failed_text(language, word),
    }
}


pub fn host_cells(language: Language, row: &HostRow) -> Markup {
    html! {
        td { (host_seen_text(language, &row.seen)) }
        td { (host_version_text(language, &row.version)) }
        td { (host_cell_text(language, &row.cpu)) }
        td { (host_cell_text(language, &row.memory)) }
        td { (host_cell_text(language, &row.disk)) }
    }
}


/// The way to `/orders` with the machine filled in; an asset without a valid agent id has none.
pub fn update_cell(language: Language, asset: &str) -> Markup {
    let agent = host_of_asset(asset).filter(|host| is_agent_id(host, MAX_AGENT_ID_BYTES));
    html! {
        td {
            @if let Some(named) = agent {
                form method="get" action=(ORDERS_PATH) class="go" {
                    input type="hidden" name="agent" value=(named);
                    button type="submit" { (text(language, "hosts_update")) }
                }
            }
        }
    }
}


/// The way to the software of the same machine, under the same condition as `update_cell`.
pub fn software_cell(language: Language, asset: &str) -> Markup {
    let agent = host_of_asset(asset).filter(|host| is_agent_id(host, MAX_AGENT_ID_BYTES));
    html! {
        td {
            @if let Some(named) = agent { (go(&format!("/machines/{named}/software"), text(language, "software_link"))) }
        }
    }
}


pub fn host_row(language: Language, row: &HostRow) -> Markup {
    if valid_asset_id(&row.id) {
        html! {
            tr {
                td { (go(&format!("/assets/{}", encode_asset_id(&row.id)), &row.id)) }
                (host_cells(language, row))
                (update_cell(language, &row.id))
                (software_cell(language, &row.id))
            }
        }
    } else {
        html! {
            tr { td colspan="8"{ (text(language, "asset_unreadable")) } }
        }
    }
}


pub fn more_assets_notice(language: Language, more: bool) -> Markup {
    html! {
        @if more {
            div class="notice" { (text(language, "hosts_more")) }
        }
    }
}


pub fn silent_notice(language: Language, silent: bool) -> Markup {
    html! {
        @if silent {
            div class="notice" { (text(language, "hosts_silent")) }
        }
    }
}


pub fn hosts_page(language: Language, menu: Menu<'_>, view: &HostsView) -> Markup {
    layout(
        language,
        "title_hosts",
        Some(menu),
        html! {
            h1 { (text(language, "title_hosts")) }
            (more_assets_notice(language, view.more))
            (silent_notice(language, view.silent))
            @if view.rows.is_empty() {
                div { (text(language, "hosts_empty")) }
            } @else {
                table {
                    thead {
                        tr {
                            th { (text(language, "col_asset_id")) }
                            th { (text(language, "col_last_seen")) }
                            th { (text(language, "col_agent_version")) }
                            th { (text(language, "col_cpu")) }
                            th { (text(language, "col_memory")) }
                            th { (text(language, "col_disk")) }
                            th { (text(language, "hosts_update")) }
                            th { (text(language, "software_link")) }
                        }
                    }
                    tbody {
                        @for row in &view.rows { (host_row(language, row)) }
                    }
                }
            }
        },
    )
}


const SECONDS_PER_MINUTE: u64 = 60;


const SECONDS_PER_HOUR: u64 = 3_600;


const KIB: u64 = 1_024;


const MIB: u64 = 1_048_576;


/// The word of a counter that went down between the two buckets of a rate.
pub const NETWORK_WORD_RESET: &str = "reset";


pub fn network_failed_text(language: Language, word: &str) -> String {
    format!("{} {}", text(language, "hosts_na"), word_text(language, word))
}


/// The state of a device without a message for longer than the limit, which is given in seconds and said in minutes.
pub fn silent_text(language: Language, limit_seconds: u64) -> String {
    text(language, "network_silent").replace("{minutes}", &(limit_seconds / SECONDS_PER_MINUTE).to_string())
}


/// The line of a stop, then the next step; a refusal has none here, because the same page would be refused again.
pub fn stopped_text(language: Language, key: &str, word: &'static str, unread: usize, total: usize) -> String {
    let line = text(language, key)
        .replace("{word}", word_text(language, word))
        .replace("{unread}", &unread.to_string())
        .replace("{total}", &total.to_string());
    if word == HOST_WORD_FORBIDDEN {
        line
    } else {
        format!("{line} {}", text(language, "network_retry"))
    }
}


/// The addresses read, each one that is no address as `n/a`, then how many the asset lists when some were left out.
pub fn network_addresses_text(language: Language, detail: &NetworkDetail) -> String {
    let shown: Vec<&str> = detail
        .addresses
        .iter()
        .map(|address| address.as_deref().unwrap_or(text(language, "hosts_na")))
        .collect();
    let cut = if detail.listed > shown.len() {
        text(language, "network_addresses_cut")
            .replace("{shown}", &shown.len().to_string())
            .replace("{count}", &detail.listed.to_string())
    } else {
        String::new()
    };
    format!("{}{cut}", shown.join(", "))
}


/// The time cell and the state cell of a device.
pub fn network_seen_texts(language: Language, seen: &NetworkSeen) -> (String, String) {
    let missing = || text(language, "hosts_na").to_owned();
    let time = |seconds: u64| seen_time(seconds).unwrap_or_else(missing);
    match seen {
        NetworkSeen::Seen(seconds) => (time(*seconds), text(language, "network_seen").to_owned()),
        NetworkSeen::Silent(seconds) => (time(*seconds), silent_text(language, NETWORK_SEEN_SECONDS)),
        NetworkSeen::NoEvents => (missing(), text(language, "network_no_events").to_owned()),
        NetworkSeen::Missing => (missing(), missing()),
        NetworkSeen::Failed(word) => (network_failed_text(language, word), network_failed_text(language, word)),
    }
}


pub fn network_row(language: Language, row: &NetworkRow) -> Markup {
    if valid_asset_id(&row.id) {
        let (name, addresses) = match &row.detail {
            Ok(detail) => (
                clip_identity(language, &detail.name, MAX_FIELD_CHARS),
                network_addresses_text(language, detail),
            ),
            Err(word) => (network_failed_text(language, word), network_failed_text(language, word)),
        };
        let (time, state) = network_seen_texts(language, &row.seen);
        html! {
            tr {
                td { (go(&format!("/assets/{}", encode_asset_id(&row.id)), &row.id)) }
                td { (name) }
                td { (NETWORK_KIND) }
                td { (addresses) }
                td { (time) }
                td { (state) }
            }
        }
    } else {
        html! {
            tr { td colspan="6" { (text(language, "asset_unreadable")) } }
        }
    }
}


/// The line of a stopped page; a device counts as not read when the word that stopped the page is its answer.
pub fn network_stopped_text(language: Language, word: &'static str, rows: &[NetworkRow]) -> String {
    let unread = rows.iter().filter(|row| row.seen == NetworkSeen::Failed(word)).count();
    stopped_text(language, "network_stopped", word, unread, rows.len())
}


/// Every bound reached and every stop, above the table.
pub fn network_notices(language: Language, view: &NetworkView) -> Markup {
    let searched = NETWORK_MAX_ASSET_PAGES * NETWORK_ASSET_PAGE;
    html! {
        @if let Some(word) = view.stopped {
            div class="notice" { (network_stopped_text(language, word, &view.rows)) }
        }
        @if let Some(word) = view.list_failed {
            div class="notice" { (text(language, "network_list_incomplete").replace("{word}", word_text(language, word))) }
        }
        @if view.unsearched {
            div class="notice" { (text(language, "network_unsearched").replace("{count}", &searched.to_string())) }
        }
        @if view.over_cap {
            div class="notice" { (text(language, "network_over_cap").replace("{count}", &NETWORK_MAX_DEVICES.to_string())) }
        }
    }
}


/// The interface counts and the word that says whether one is down.
pub fn interfaces_texts(language: Language, cell: &InterfacesCell) -> (String, String) {
    let missing = || text(language, "hosts_na").to_owned();
    match cell {
        InterfacesCell::Counts { up, down } => (
            text(language, "network_interfaces")
                .replace("{up}", &up.to_string())
                .replace("{down}", &down.to_string()),
            text(language, if *down > 0 { "network_interface_down" } else { "network_none_down" }).to_owned(),
        ),
        InterfacesCell::Missing => (missing(), missing()),
        InterfacesCell::Failed(word) => (network_failed_text(language, word), network_failed_text(language, word)),
    }
}


/// A rate in the largest unit it fills, rounded down.
pub fn rate_text(rate: u64) -> String {
    if rate >= MIB {
        format!("{} MiB/s", rate / MIB)
    } else if rate >= KIB {
        format!("{} KiB/s", rate / KIB)
    } else {
        format!("{rate} B/s")
    }
}


pub fn traffic_text(language: Language, cell: &TrafficCell) -> String {
    match cell {
        TrafficCell::PerSecond(rate) => rate_text(*rate),
        TrafficCell::Reset => network_failed_text(language, NETWORK_WORD_RESET),
        TrafficCell::Missing => text(language, "hosts_na").to_owned(),
        TrafficCell::Failed(word) => network_failed_text(language, word),
    }
}


pub fn network_host_row(language: Language, row: &NetworkHostRow) -> Markup {
    if host_of_asset(&row.id).is_some() {
        let (interfaces, state) = interfaces_texts(language, &row.interfaces);
        html! {
            tr {
                td { (go(&format!("/assets/{}", encode_asset_id(&row.id)), &row.id)) }
                td { (interfaces) }
                td { (state) }
                td { (traffic_text(language, &row.receive)) }
                td { (traffic_text(language, &row.transmit)) }
            }
        }
    } else {
        html! {
            tr { td colspan="5" { (text(language, "asset_unreadable")) } }
        }
    }
}


/// The line of a stop reached by the host table; a host counts as not read when any of its cells holds the word that stopped the page.
pub fn network_hosts_stopped_text(language: Language, word: &'static str, hosts: &[NetworkHostRow]) -> String {
    let unread = hosts
        .iter()
        .filter(|row| {
            row.interfaces == InterfacesCell::Failed(word) || row.receive == TrafficCell::Failed(word) || row.transmit == TrafficCell::Failed(word)
        })
        .count();
    stopped_text(language, "network_hosts_stopped", word, unread, hosts.len())
}


/// The agent hosts under the devices, with their own stop line and cap line.
pub fn network_hosts(language: Language, view: &NetworkView) -> Markup {
    html! {
        h2 { (text(language, "network_hosts")) }
        @if let Some(word) = view.hosts_stopped {
            div class="notice" { (network_hosts_stopped_text(language, word, &view.hosts)) }
        }
        @if view.hosts_found > view.hosts.len() {
            div class="notice" {
                (text(language, "network_hosts_over_cap")
                    .replace("{shown}", &view.hosts.len().to_string())
                    .replace("{count}", &view.hosts_found.to_string()))
            }
        }
        div { (text(language, "network_interfaces_note")) }
        div { (text(language, "network_traffic_note")) }
        div { (text(language, "network_members_note")) }
        @if view.hosts.is_empty() {
            div { (text(language, "network_hosts_empty")) }
        } @else {
            table {
                thead {
                    tr {
                        th { (text(language, "col_asset_id")) }
                        th { (text(language, "col_interfaces")) }
                        th { (text(language, "col_status")) }
                        th { (text(language, "col_traffic_in")) }
                        th { (text(language, "col_traffic_out")) }
                    }
                }
                tbody {
                    @for row in &view.hosts { (network_host_row(language, row)) }
                }
            }
        }
    }
}


pub fn network_page(language: Language, menu: Menu<'_>, view: &NetworkView) -> Markup {
    layout(
        language,
        "title_network",
        Some(menu),
        html! {
            h1 { (text(language, "title_network")) }
            (network_notices(language, view))
            div { (text(language, "network_syslog_only")) }
            div { (text(language, "network_claimed")) }
            @if view.rows.is_empty() {
                div { (text(language, "network_empty")) }
            } @else {
                table {
                    thead {
                        tr {
                            th { (text(language, "col_asset_id")) }
                            th { (text(language, "col_name")) }
                            th { (text(language, "col_kind")) }
                            th { (text(language, "col_addresses")) }
                            th { (text(language, "col_last_syslog")) }
                            th { (text(language, "col_status")) }
                        }
                    }
                    tbody {
                        @for row in &view.rows { (network_row(language, row)) }
                    }
                }
            }
            (network_hosts(language, view))
        },
    )
}


pub fn host_os_text(language: Language, os: &HostOs) -> String {
    match os {
        HostOs::Linux => "linux".to_owned(),
        HostOs::Windows => "windows".to_owned(),
        HostOs::Other(value) => clip_identity(language, value, MAX_FIELD_CHARS),
        HostOs::Unknown => text(language, "hosts_na").to_owned(),
        HostOs::Failed(word) => failed_text(language, word),
    }
}


pub fn dated(language: Language, key: &str, at: i64) -> String {
    text(language, key).replace("{date}", &format_time(language, at))
}


/// The date of a look on its own, or why it vouches for nothing.
pub fn look_text(language: Language, look: LookDate) -> String {
    match look {
        LookDate::Recent(at) => format_time(language, at),
        LookDate::Old(at) => dated(language, "vulns_since", at),
        LookDate::Unknown => text(language, "vulns_date_unknown").to_owned(),
    }
}


/// The written names of the platforms; one that is not in the list is shown as it was sent.
pub const PLATFORM_NAMES: [(&str, &str); 14] = [
    ("almalinux", "AlmaLinux"),
    ("alpine", "Alpine Linux"),
    ("amzn", "Amazon Linux"),
    ("arch", "Arch Linux"),
    ("centos", "CentOS"),
    ("debian", "Debian"),
    ("fedora", "Fedora"),
    ("linuxmint", "Linux Mint"),
    ("opensuse-leap", "openSUSE Leap"),
    ("raspbian", "Raspbian"),
    ("rhel", "Red Hat Enterprise Linux"),
    ("rocky", "Rocky Linux"),
    ("sles", "SUSE Linux Enterprise Server"),
    ("ubuntu", "Ubuntu"),
];


pub fn platform_name(platform: &str) -> &str {
    PLATFORM_NAMES
        .iter()
        .find_map(|(known, name)| (*known == platform).then_some(*name))
        .unwrap_or(platform)
}


/// The line of a machine's system, `None` when nothing was said about it; the date is put in first, so no text of the machine takes its place.
pub fn system_text(language: Language, system: &SystemCell) -> Option<String> {
    match system {
        SystemCell::Absent => None,
        SystemCell::Unknown => Some(text(language, "system_unknown").to_owned()),
        SystemCell::Known { platform, version, end } => {
            let sentence = match end {
                SystemEnd::Until(day) => text(language, "system_until").replace("{date}", day),
                SystemEnd::Ended(day) => text(language, "system_ended").replace("{date}", day),
                SystemEnd::Unknown => text(language, "system_end_unknown").to_owned(),
            };
            let name = format!("{} {version}", platform_name(platform));
            Some(sentence.replace("{system}", &clip_identity(language, &name, MAX_FIELD_CHARS)))
        }
    }
}


pub fn system_line(language: Language, system: &SystemCell) -> Markup {
    html! {
        @if let Some(line) = system_text(language, system) { div { (line) } }
    }
}


/// "None open" is written only here, for a list that is empty after a complete recent look.
pub fn vuln_cell_text(language: Language, cell: &VulnCell) -> String {
    match cell {
        VulnCell::Open {
            count,
            truncated,
            skipped,
            look,
        } => {
            let plus = if *truncated { "+" } else { "" };
            let more = if *skipped > 0 {
                format!(" ({skipped} {})", text(language, "ws_vulns_skipped"))
            } else {
                String::new()
            };
            let when = match look {
                LookDate::Recent(_) => String::new(),
                LookDate::Old(_) | LookDate::Unknown => format!(" ({})", look_text(language, *look)),
            };
            format!("{count}{plus}{more}{when}")
        }
        VulnCell::Empty(LookDate::Recent(at)) => dated(language, "vulns_none", *at),
        VulnCell::Empty(look) => look_text(language, *look),
        VulnCell::NeverChecked => text(language, "vulns_never").to_owned(),
        VulnCell::NotScanned => failed_text(language, HOST_WORD_NOT_SCANNED),
        VulnCell::Failed(word) => failed_text(language, word),
    }
}


pub fn workstation_row(language: Language, row: &WorkstationRow) -> Markup {
    if valid_asset_id(&row.row.id) {
        html! {
            tr {
                td { (go(&format!("/assets/{}", encode_asset_id(&row.row.id)), &row.row.id)) }
                td { (host_os_text(language, &row.os)) (system_line(language, &row.system)) }
                (host_cells(language, &row.row))
                td { (vuln_cell_text(language, &row.vulns)) }
                (update_cell(language, &row.row.id))
                (software_cell(language, &row.row.id))
            }
        }
    } else {
        html! {
            tr { td colspan="10"{ (text(language, "asset_unreadable")) } }
        }
    }
}


pub fn workstations_page(language: Language, menu: Menu<'_>, view: &WorkstationsView) -> Markup {
    layout(
        language,
        "title_workstations",
        Some(menu),
        html! {
            h1 { (text(language, "title_workstations")) }
            (more_assets_notice(language, view.more))
            (silent_notice(language, view.silent))
            @if view.left_out > 0 {
                div class="notice" { (counted_notice(language, "workstations_left_one", "workstations_left", view.left_out as u64)) }
            }
            @if view.rows.is_empty() {
                div { (text(language, "workstations_empty")) }
            } @else {
                table {
                    thead {
                        tr {
                            th { (text(language, "col_asset_id")) }
                            th { (text(language, "col_os")) }
                            th { (text(language, "col_last_seen")) }
                            th { (text(language, "col_agent_version")) }
                            th { (text(language, "col_cpu")) }
                            th { (text(language, "col_memory")) }
                            th { (text(language, "col_system_disk")) }
                            th { (text(language, "col_vulns")) }
                            th { (text(language, "hosts_update")) }
                            th { (text(language, "software_link")) }
                        }
                    }
                    tbody {
                        @for row in &view.rows { (workstation_row(language, row)) }
                    }
                }
            }
        },
    )
}


pub fn asset_page(language: Language, menu: Menu<'_>, asset: &AssetDetailView) -> Markup {
    let counts = asset.summary.counts;
    layout(
        language,
        "title_asset",
        Some(menu),
        html! {
            h1 { (text(language, "title_asset")) " " (asset.summary.id) }
            dl {
                dt { (text(language, "col_kind")) }
                dd { (clip_identity(language, &asset.summary.kind, MAX_FIELD_CHARS)) }
                dt { (text(language, "col_lifecycle")) }
                dd { (clip_identity(language, &asset.summary.lifecycle, MAX_FIELD_CHARS)) }
                dt { (text(language, "count_keys")) }
                dd { (counts.keys) }
                dt { (text(language, "count_attributes")) }
                dd { (counts.attributes) }
                dt { (text(language, "count_conflicts")) }
                dd { (counts.open_conflicts) }
            }
            h2 { (text(language, "asset_keys")) }
            table {
                tbody {
                    @for entry in &asset.keys {
                        tr {
                            td { (clip_identity(language, &entry.key, MAX_FIELD_CHARS)) }
                            td { (clip_identity(language, &entry.value, MAX_VALUE_CHARS)) }
                        }
                    }
                }
            }
            h2 { (text(language, "asset_attributes")) }
            table {
                thead {
                    tr {
                        th { (text(language, "col_name")) }
                        th { (text(language, "col_value")) }
                        th { (text(language, "col_source")) }
                    }
                }
                tbody {
                    @for entry in &asset.attributes {
                        tr {
                            td { (clip_identity(language, &entry.name, MAX_FIELD_CHARS)) }
                            td { (clip_identity(language, &entry.value, MAX_VALUE_CHARS)) }
                            td { (clip_identity(language, &entry.source, MAX_FIELD_CHARS)) }
                        }
                    }
                }
            }
            @if asset.truncated {
                div class="notice" { (text(language, "asset_truncated")) }
            }
            (go("/assets", text(language, "asset_back")))
        },
    )
}


pub fn case_tasks(language: Language, case: &CaseDetailView) -> Markup {
    let omitted = case.tasks.len().saturating_sub(MAX_TASKS);
    html! {
        ul {
            @for task in case.tasks.iter().take(MAX_TASKS) {
                li {
                    (clip(language, &task.title, MAX_FIELD_CHARS)) " (" (text(language, task_status_key(&task.status))) ")"
                    @if let Some(due) = task.due {
                        " " (text(language, "case_due")) " " (format_time(language, due))
                    }
                }
            }
        }
        @if omitted > 0 {
            div { (omitted) " " (text(language, "omitted")) }
        }
    }
}


pub fn case_counts(language: Language, case: &CaseDetailView) -> Markup {
    let counts = case.summary.counts;
    html! {
        dl {
            dt { (text(language, "count_tasks")) }
            dd { (counts.tasks) }
            dt { (text(language, "count_observables")) }
            dd { (counts.observables) }
            dt { (text(language, "count_comments")) }
            dd { (counts.comments) }
            dt { (text(language, "count_history")) }
            dd { (counts.history) }
            dt { (text(language, "count_alerts")) }
            dd { (counts.alerts) }
        }
    }
}


pub fn resolution_text(language: Language, resolution: Option<&String>) -> &'static str {
    resolution.map_or_else(|| text(language, "none"), |value| text(language, resolution_key(value)))
}


/// Free text line by line: at most `MAX_TEXT_CHARS` characters and `MAX_TEXT_LINES` lines, the notice counts the characters both left out.
pub fn text_lines(language: Language, value: &str) -> Markup {
    let whole = value.replace("\r\n", "\n");
    let within: String = whole.chars().take(MAX_TEXT_CHARS).collect();
    let kept: String = within.split_inclusive('\n').take(MAX_TEXT_LINES).collect();
    let omitted = whole.chars().count() - kept.chars().count();
    html! {
        div class="log" {
            @for line in kept.split_terminator('\n') { div { (clip(language, line, MAX_TEXT_CHARS)) br; } }
        }
        @if omitted > 0 {
            div class="notice" { "... [" (omitted) " " (text(language, "text_omitted")) "]" }
        }
    }
}


pub fn description_text(language: Language, description: Option<&String>) -> Markup {
    description.map_or_else(|| html! { (text(language, "none")) }, |value| text_lines(language, value))
}


/// One POST form per action the status allows; `close` carries the resolution list of the fixed table.
pub fn action_form(language: Language, csrf: &str, id: &str, action: &str) -> Markup {
    form_markup(
        language,
        csrf,
        action_spec(action),
        &format!("/cases/{id}/action"),
        &values_of(&[("action", action)]),
    )
}


/// The linked alerts: each id is a GET form to the alert, the next page a GET form back to the case with the checked cursor.
pub fn links_panel(language: Language, case_id: &str, panel: &LinksPanel) -> Markup {
    html! {
        @match panel {
            LinksPanel::Absent => {}
            LinksPanel::Unavailable => {
                h2 { (text(language, "links_title")) }
                div { (text(language, "links_unavailable")) }
            }
            LinksPanel::Shown(page) => {
                h2 { (text(language, "links_title")) }
                @if page.items.is_empty() {
                    div { (text(language, "links_none")) }
                }
                @for item in &page.items { (go(&format!("/alerts/{}", item.alert_id), &item.alert_id)) }
                @if let Some(cursor) = &page.next_cursor {
                    form method="get" action=(format!("/cases/{case_id}")) class="go" {
                        input type="hidden" name="links_cursor" value=(cursor);
                        button type="submit" { (text(language, "links_more")) }
                    }
                }
            }
        }
    }
}


/// The observables: a table whose labels come from fixed tables, the value through `clip`, each other case a GET form to it.
pub fn observables_panel(language: Language, panel: &ObservablesPanel) -> Markup {
    html! {
        @match panel {
            ObservablesPanel::Absent => {}
            ObservablesPanel::Unavailable => {
                h2 { (text(language, "obs_title")) }
                div { (text(language, "obs_unavailable")) }
            }
            ObservablesPanel::TooLarge => {
                h2 { (text(language, "obs_title")) }
                div { (text(language, "obs_too_large")) }
            }
            ObservablesPanel::Shown(list) => {
                h2 { (text(language, "obs_title")) }
                @if list.items.is_empty() {
                    div { (text(language, "obs_none")) }
                } @else {
                    table {
                        tr {
                            th { (text(language, "obs_col_kind")) }
                            th { (text(language, "obs_col_value")) }
                            th { "TLP" }
                            th { "PAP" }
                            th { (text(language, "obs_col_ioc")) }
                            th { (text(language, "obs_col_seen")) }
                        }
                        @for item in &list.items { (observable_row(language, item)) }
                    }
                }
            }
        }
    }
}


pub fn table_label(language: Language, table: &'static [(&'static str, &'static str)], name: &str, translated: bool) -> &'static str {
    table.iter().find(|(known, _)| *known == name).map_or(
        text(language, "unknown"),
        |(_, label)| if translated { text(language, label) } else { label },
    )
}


/// A `seen_in` id is a GET form inside the case grammar; any other id is identity text with the fixed marker.
pub fn seen_case(language: Language, case: &str) -> Markup {
    html! {
        @if valid_case_id(case) {
            (go(&format!("/cases/{case}"), case))
        } @else {
            div { (clip_identity(language, case, MAX_FIELD_CHARS)) " [" (text(language, "not_linkable")) "]" }
        }
    }
}


pub fn observable_row(language: Language, item: &ObservableView) -> Markup {
    html! {
        tr {
            td { (table_label(language, &OBSERVABLE_KINDS, &item.kind, true)) }
            td { (clip(language, &item.value, MAX_OBSERVABLE_CHARS)) }
            td { (table_label(language, &OBSERVABLE_TLPS, &item.tlp, false)) }
            td { (table_label(language, &OBSERVABLE_PAPS, &item.pap, false)) }
            td { (table_label(language, &OBSERVABLE_IOCS, &item.ioc, true)) }
            td {
                @for case in &item.seen_in { (seen_case(language, case)) }
                @if item.seen_in_truncated { div { (text(language, "obs_more_cases")) } }
            }
        }
    }
}


/// The write forms exist only for an id inside the case grammar, because the id becomes part of their action.
pub fn case_forms(language: Language, csrf: &str, case: &CaseDetailView) -> Markup {
    let id = &case.summary.id;
    html! {
        @if valid_case_id(id) {
            h2 { (text(language, "case_actions")) }
            @for action in allowed_actions(&case.summary.status) { (action_form(language, csrf, id, action)) }
            (form_markup(language, csrf, &COMMENT_FORM, &format!("/cases/{id}/comment"), &Form::new()))
            (form_markup(language, csrf, &LINK_FORM, &format!("/cases/{id}/alerts"), &Form::new()))
            (form_markup(language, csrf, &OBSERVABLE_FORM, &format!("/cases/{id}/observables"), &Form::new()))
        }
    }
}


/// The case page with both panels, and the note of the write that led to it.
pub fn case_page(
    language: Language,
    menu: Menu<'_>,
    case: &CaseDetailView,
    (panel, observables): (&LinksPanel, &ObservablesPanel),
    note: Option<&'static str>,
) -> Markup {
    let summary = &case.summary;
    layout(
        language,
        "title_case",
        Some(menu),
        html! {
            h1 { (clip(language, &summary.title, MAX_FIELD_CHARS)) }
            (done_note(language, note))
            dl {
                dt { (text(language, "col_severity")) }
                dd class=(case_severity_class(&summary.severity)) { (text(language, case_severity_key(&summary.severity))) }
                dt { (text(language, "col_status")) }
                dd { (text(language, status_key(&summary.status))) }
                dt { (text(language, "col_assignee")) }
                dd { (optional_identity(language, summary.assignee.as_ref())) }
                dt { (text(language, "col_type")) }
                dd { (optional(language, summary.case_type.as_ref())) }
                dt { (text(language, "case_template")) }
                dd { (optional(language, case.template.as_ref())) }
                dt { (text(language, "col_created")) }
                dd { (format_time(language, summary.created_at)) }
                dt { (text(language, "col_updated")) }
                dd { (format_time(language, summary.updated_at)) }
                dt { (text(language, "case_resolution")) }
                dd { (resolution_text(language, case.resolution.as_ref())) }
            }
            h2 { (text(language, "case_description")) }
            div { (description_text(language, case.description.as_ref())) }
            h2 { (text(language, "case_tasks")) }
            (case_tasks(language, case))
            h2 { (text(language, "case_counts")) }
            (case_counts(language, case))
            (links_panel(language, &summary.id, panel))
            (observables_panel(language, observables))
            (case_forms(language, menu.csrf, case))
            (go("/cases",text(language, "case_back")))
        },
    )
}


/// A fixed key per bound name of the risk API; any other name is the fixed "unknown" text.
pub fn risk_limit_key(limit: &str) -> &'static str {
    match limit {
        "alerts" => "risk_limit_alerts",
        "contributions" => "risk_limit_contributions",
        "entities" => "risk_limit_entities",
        _ => "unknown",
    }
}


pub fn risk_kind_key(kind: &str) -> &'static str {
    match kind {
        "host" => "risk_kind_host",
        _ => "risk_kind_user",
    }
}


/// The visible banner of a partial computation: the bound by its fixed name and the two numbers.
pub fn risk_banner(language: Language, truncated: &Option<RiskTruncatedView>) -> Markup {
    html! {
        @if let Some(bound) = truncated {
            div class="notice" {
                (text(language, "risk_truncated")
                    .replace("{limit}", text(language, risk_limit_key(&bound.limit)))
                    .replace("{read}", &bound.read.to_string())
                    .replace("{cap}", &bound.cap.to_string()))
            }
        }
    }
}


/// A row is readable only for a kind of the API, a score in 0 to 100 and an id that renders as itself.
pub fn risk_readable(entity: &RiskEntityView) -> bool {
    risk_kind(&entity.kind).is_some() && entity.value <= MAX_RISK_VALUE && valid_asset_id(&entity.id)
}


pub fn risk_bar(value: u64) -> Markup {
    html! {
        meter min="0" max=(MAX_RISK_VALUE) value=(value) { (value) } " " (value)
    }
}


pub fn risk_row(language: Language, entity: &RiskEntityView) -> Markup {
    if risk_readable(entity) {
        let link = format!("/risk/{}/{}", entity.kind, encode_asset_id(&entity.id));
        html! {
            tr {
                td { (text(language, risk_kind_key(&entity.kind))) }
                td { (go(&link, &entity.id)) }
                td { (risk_bar(entity.value)) }
                td { (entity.contributions_used) }
                td { (entity.contributions_dropped) }
            }
        }
    } else {
        html! {
            tr { td colspan="5" { (text(language, "risk_unreadable")) } }
        }
    }
}


pub fn risk_filter(language: Language) -> Markup {
    html! {
        (go("/risk", text(language, "risk_kind_all")))
        @for kind in RISK_KINDS {
            form method="get" action="/risk" class="go" {
                input type="hidden" name="kind" value=(kind);
                button type="submit" { (text(language, risk_kind_key(kind))) }
            }
        }
    }
}


pub fn risk_page(language: Language, menu: Menu<'_>, list: &RiskListView) -> Markup {
    layout(
        language,
        "title_risk",
        Some(menu),
        html! {
            h1 { (text(language, "title_risk")) }
            (risk_filter(language))
            div { (text(language, "risk_computed")) " " (format_time(language, list.computed_at)) }
            (risk_banner(language, &list.truncated))
            @if list.entities.is_empty() {
                div { (text(language, "risk_empty")) }
            } @else {
                table {
                    thead {
                        tr {
                            th { (text(language, "col_kind")) }
                            th { (text(language, "col_risk_entity")) }
                            th { (text(language, "col_risk_value")) }
                            th { (text(language, "col_risk_used")) }
                            th { (text(language, "col_risk_dropped")) }
                        }
                    }
                    tbody {
                        @for entity in &list.entities { (risk_row(language, entity)) }
                    }
                }
            }
        },
    )
}


pub fn risk_entity_page(language: Language, menu: Menu<'_>, detail: &RiskDetailView) -> Markup {
    let entity = &detail.entity;
    layout(
        language,
        "title_risk_entity",
        Some(menu),
        html! {
            h1 { (text(language, "title_risk_entity")) " " (entity.id) }
            (risk_banner(language, &detail.truncated))
            dl {
                dt { (text(language, "col_kind")) }
                dd { (text(language, risk_kind_key(&entity.kind))) }
                dt { (text(language, "col_risk_value")) }
                dd { (risk_bar(entity.value)) }
                dt { (text(language, "col_risk_used")) }
                dd { (entity.contributions_used) }
                dt { (text(language, "col_risk_dropped")) }
                dd { (entity.contributions_dropped) }
                dt { (text(language, "risk_computed")) }
                dd { (format_time(language, detail.computed_at)) }
            }
            (go("/risk", text(language, "risk_back")))
        },
    )
}


/// A fixed key per expiry state of the API; any other value is the fixed "unknown" text.
pub fn cert_expiry_key(expiry: &str) -> &'static str {
    match expiry {
        "expired" => "cert_expired",
        "near" => "cert_near",
        "ok" => "cert_ok",
        _ => "unknown",
    }
}


pub fn cert_filter_key(filter: &str) -> &'static str {
    match filter {
        "30" => "certs_filter_30",
        "90" => "certs_filter_90",
        _ => "certs_filter_all",
    }
}


/// At most `shown` DNS names, each clipped, then the count of the others.
pub fn cert_dns_names(language: Language, names: &[String], shown: usize) -> Markup {
    let hidden = names.len().saturating_sub(shown);
    html! {
        @for name in names.iter().take(shown) {
            div { (clip_dns(language, name, MAX_FIELD_CHARS)) }
        }
        @if hidden > 0 {
            div { (text(language, "cert_dns_more").replace("{count}", &hidden.to_string())) }
        }
    }
}


pub fn cert_key_text(language: Language, cert: &CertView) -> String {
    let kind = clip_identity(language, &cert.key_type, MAX_FIELD_CHARS);
    cert.key_bits.map_or(kind.clone(), |bits| format!("{kind} {bits}"))
}


pub fn cert_row(language: Language, cert: &CertView) -> Markup {
    if valid_id(&cert.fingerprint) {
        html! {
            tr {
                td { (go(&format!("/certificates/{}", cert.fingerprint), &cert.fingerprint)) }
                td { (clip_identity(language, &cert.subject, MAX_FIELD_CHARS)) }
                td { (clip_identity(language, &cert.issuer, MAX_FIELD_CHARS)) }
                td { (cert_dns_names(language, &cert.dns_names, MAX_ROW_DNS_NAMES)) }
                td { (clip(language, &cert.not_after, MAX_FIELD_CHARS)) }
                td { (text(language, cert_expiry_key(&cert.expiry))) }
                td { (cert_key_text(language, cert)) }
            }
        }
    } else {
        html! {
            tr { td colspan="7" { (text(language, "certs_unreadable")) } }
        }
    }
}


pub fn cert_filter_forms(language: Language) -> Markup {
    html! {
        @for filter in CERT_FILTERS {
            form method="get" action="/certificates" class="go" {
                input type="hidden" name="expiring" value=(filter);
                button type="submit" { (text(language, cert_filter_key(filter))) }
            }
        }
    }
}


pub fn certs_page(language: Language, menu: Menu<'_>, list: &CertListView, filter: &str) -> Markup {
    layout(
        language,
        "title_certs",
        Some(menu),
        html! {
            h1 { (text(language, "title_certs")) }
            (cert_filter_forms(language))
            @if list.skipped > 0 {
                div class="notice" { (text(language, "certs_skipped").replace("{count}", &list.skipped.to_string())) }
            }
            @if list.items.is_empty() {
                div { (text(language, "certs_empty")) }
            } @else {
                table {
                    thead {
                        tr {
                            th { (text(language, "col_fingerprint")) }
                            th { (text(language, "col_subject")) }
                            th { (text(language, "col_issuer")) }
                            th { (text(language, "col_dns")) }
                            th { (text(language, "col_not_after")) }
                            th { (text(language, "col_expiry")) }
                            th { (text(language, "col_key")) }
                        }
                    }
                    tbody {
                        @for cert in &list.items { (cert_row(language, cert)) }
                    }
                }
            }
            @if let Some(cursor) = &list.next_cursor {
                form method="get" action="/certificates" class="go" {
                    input type="hidden" name="cursor" value=(cursor);
                    input type="hidden" name="expiring" value=(filter);
                    button type="submit" { (text(language, "certs_next")) }
                }
            }
        },
    )
}


pub fn cert_page(language: Language, menu: Menu<'_>, detail: &CertDetailView) -> Markup {
    let cert = &detail.cert;
    let self_signed = if cert.self_signed { "cert_yes" } else { "cert_no" };
    layout(
        language,
        "title_cert",
        Some(menu),
        html! {
            h1 { (text(language, "title_cert")) " " (cert.fingerprint) }
            dl {
                dt { (text(language, "col_subject")) }
                dd { (clip_identity(language, &cert.subject, MAX_FIELD_CHARS)) }
                dt { (text(language, "col_issuer")) }
                dd { (clip_identity(language, &cert.issuer, MAX_FIELD_CHARS)) }
                dt { (text(language, "col_dns")) }
                dd { (cert_dns_names(language, &cert.dns_names, MAX_DETAIL_DNS_NAMES)) }
                dt { (text(language, "col_not_before")) }
                dd { (clip(language, &cert.not_before, MAX_FIELD_CHARS)) }
                dt { (text(language, "col_not_after")) }
                dd { (clip(language, &cert.not_after, MAX_FIELD_CHARS)) }
                dt { (text(language, "col_expiry")) }
                dd { (text(language, cert_expiry_key(&cert.expiry))) }
                dt { (text(language, "col_key")) }
                dd { (cert_key_text(language, cert)) }
                dt { (text(language, "cert_self_signed")) }
                dd { (text(language, self_signed)) }
                dt { (text(language, "col_first_seen")) }
                dd { (clip(language, &cert.first_seen, MAX_FIELD_CHARS)) }
                dt { (text(language, "col_last_seen")) }
                dd { (clip(language, &cert.last_seen, MAX_FIELD_CHARS)) }
            }
            h2 { (text(language, "cert_sightings")) }
            @if detail.sightings_skipped > 0 {
                div class="notice" { (text(language, "cert_sightings_skipped").replace("{count}", &detail.sightings_skipped.to_string())) }
            }
            @if detail.sightings_truncated {
                div class="notice" { (text(language, "cert_sightings_truncated")) }
            }
            table {
                thead {
                    tr {
                        th { (text(language, "col_sighting_kind")) }
                        th { (text(language, "col_reference")) }
                        th { (text(language, "col_last_seen")) }
                    }
                }
                tbody {
                    @for sighting in &detail.sightings {
                        tr {
                            td { (clip_identity(language, &sighting.kind, MAX_FIELD_CHARS)) }
                            td { (clip_identity(language, &sighting.reference, MAX_FIELD_CHARS)) }
                            td { (clip(language, &sighting.last_seen, MAX_FIELD_CHARS)) }
                        }
                    }
                }
            }
            (go("/certificates", text(language, "cert_back")))
        },
    )
}


/// A window end as UTC RFC 3339, `None` unless it parses and the UTC date stays within years 0 to 9999.
pub fn window_time(value: &str) -> Option<String> {
    utc_moment(value).and_then(|utc| utc.format(&Rfc3339).ok())
}


pub fn finding_row(language: Language, finding: &FindingView) -> Markup {
    let start = window_time(&finding.window_start);
    let end = window_time(&finding.window_end);
    match (valid_pack_id(&finding.pack_id), start, end) {
        (true, Some(from), Some(until)) => html! {
            tr {
                td { (finding.pack_id) }
                td { (from) }
                td { (until) }
                td { (finding.matches) }
                td { (finding.max_matches) }
            }
        },
        _ => html! {
            tr { td colspan="5" { (text(language, "hunts_unreadable")) } }
        },
    }
}


pub fn hunts_notices(language: Language, list: &FindingsView) -> Markup {
    let oversized_key = if list.oversized.capped {
        "hunts_oversized_capped"
    } else {
        "hunts_oversized"
    };
    let oversized_one_key = if list.oversized.capped {
        "hunts_oversized_capped_one"
    } else {
        "hunts_oversized_one"
    };
    html! {
        @if list.skipped > 0 {
            div class="notice" { (counted_notice(language, "hunts_skipped_one", "hunts_skipped", list.skipped)) }
        }
        @if list.oversized.count > 0 {
            div class="notice" { (counted_notice(language, oversized_one_key, oversized_key, list.oversized.count.unsigned_abs())) }
        }
    }
}


/// The singular text for a count of one, else the plural text with its `{count}`.
pub fn counted_notice(language: Language, one_key: &str, many_key: &str, count: u64) -> String {
    let key = if count == 1 { one_key } else { many_key };
    text(language, key).replace("{count}", &count.to_string())
}


/// The representative alert is a link only when its id passes `valid_id`, else clipped text.
pub fn group_representative(representative: &str, language: Language) -> Markup {
    if valid_id(representative) {
        go(&format!("/alerts/{representative}"), representative)
    } else {
        html! { (clip_identity(language, representative, MAX_FIELD_CHARS)) }
    }
}


pub fn group_notes(language: Language, group: &GroupView) -> Markup {
    html! {
        @if group.omitted { (text(language, "group_omitted")) " " }
        @if group.cut_at_older { (text(language, "group_cut")) }
    }
}


pub fn group_row(language: Language, group: &GroupView) -> Markup {
    html! {
        tr {
            td { (clip_identity(language, &group.rule_id, MAX_FIELD_CHARS)) }
            td { (optional_identity(language, group.host_name.as_ref())) }
            td { (optional_identity(language, group.user_name.as_ref())) }
            td { (group.alert_count) }
            td { (group.duplicates) }
            td { (clip_identity(language, &group.max_severity, MAX_FIELD_CHARS)) }
            td { (clip_identity(language, &group.first_time, MAX_FIELD_CHARS)) }
            td { (clip_identity(language, &group.last_time, MAX_FIELD_CHARS)) }
            td { (group_representative(&group.representative, language)) }
            td { (group_notes(language, group)) }
        }
    }
}


pub fn groups_page(language: Language, menu: Menu<'_>, list: &GroupListView) -> Markup {
    let oldest = list.oldest_read.as_deref().map_or_else(
        || text(language, "none_marker").to_owned(),
        |time| clip_identity(language, time, MAX_FIELD_CHARS),
    );
    let read = text(language, "groups_read")
        .replace("{count}", &list.alerts_read.to_string())
        .replace("{oldest}", &oldest);
    layout(
        language,
        "title_groups",
        Some(menu),
        html! {
            h1 { (text(language, "title_groups")) }
            @if !list.complete {
                div class="notice" { (text(language, "groups_incomplete")) }
            }
            div { (read) }
            @if list.groups.is_empty() {
                div { (text(language, "groups_empty")) }
            } @else {
                table {
                    thead {
                        tr {
                            th { (text(language, "col_rule")) }
                            th { (text(language, "col_host")) }
                            th { (text(language, "col_user")) }
                            th { (text(language, "col_count")) }
                            th { (text(language, "col_duplicates")) }
                            th { (text(language, "col_severity")) }
                            th { (text(language, "col_first")) }
                            th { (text(language, "col_last")) }
                            th { (text(language, "col_representative")) }
                            th { (text(language, "col_notes")) }
                        }
                    }
                    tbody {
                        @for group in &list.groups { (group_row(language, group)) }
                    }
                }
            }
        },
    )
}


pub fn hunts_page(language: Language, menu: Menu<'_>, list: &FindingsView) -> Markup {
    layout(
        language,
        "title_hunts",
        Some(menu),
        html! {
            h1 { (text(language, "title_hunts")) }
            (hunts_notices(language, list))
            @if list.items.is_empty() {
                div { (text(language, if list.skipped > 0 { "hunts_no_readable" } else { "hunts_empty" })) }
            } @else {
                table {
                    thead {
                        tr {
                            th { (text(language, "col_pack")) }
                            th { (text(language, "col_window_start")) }
                            th { (text(language, "col_window_end")) }
                            th { (text(language, "col_matches")) }
                            th { (text(language, "col_max_matches")) }
                        }
                    }
                    tbody {
                        @for finding in &list.items { (finding_row(language, finding)) }
                    }
                }
            }
            @if let Some(cursor) = &list.next_cursor {
                form method="get" action="/hunts" class="go" {
                    input type="hidden" name="cursor" value=(cursor);
                    button type="submit" { (text(language, "hunts_next")) }
                }
            }
        },
    )
}


pub const MILLIS_PER_SECOND: i64 = 1_000;


pub const MILLIS_DIGITS: usize = 3;


pub const EVENT_CUT_HOST: usize = 128;


pub const EVENT_CUT_KIND: usize = 64;


pub const EVENT_CUT_CATEGORY: usize = 64;


pub const EVENT_CUT_ACTION: usize = 128;


pub const EVENT_CUT_OUTCOME: usize = 64;


pub const EVENT_CUT_DATASET: usize = 128;


pub const EVENT_CUT_USER: usize = 128;


pub const EVENT_CUT_IP: usize = 64;


pub const EVENT_CUT_PROCESS: usize = 128;


/// The events API's `MESSAGE_CUT`.
pub const EVENT_CUT_MESSAGE: usize = 512;


pub const EVENT_COLUMNS: [&str; 12] = [
    "events_col_time",
    "events_col_host",
    "events_col_kind",
    "events_col_category",
    "events_col_action",
    "events_col_outcome",
    "events_col_dataset",
    "events_col_user",
    "events_col_source",
    "events_col_destination",
    "events_col_port",
    "events_col_process",
];


/// Epoch milliseconds as UTC RFC 3339 with three fractional digits; out of range is the fixed "unknown".
pub fn events_time(language: Language, milliseconds: i64) -> String {
    let moment = OffsetDateTime::from_unix_timestamp(milliseconds.div_euclid(MILLIS_PER_SECOND))
        .ok()
        .and_then(|seconds| seconds.format(&Rfc3339).ok());
    moment.map_or_else(
        || text(language, "unknown").to_owned(),
        |whole| {
            format!(
                "{}.{:0width$}Z",
                whole.trim_end_matches('Z'),
                milliseconds.rem_euclid(MILLIS_PER_SECOND),
                width = MILLIS_DIGITS
            )
        },
    )
}


/// A text the API already cut: shown through `clip_identity`, `-` when empty, and the bytes it left out beside it.
pub fn event_text(language: Language, value: &str, omitted: u64, cut: usize) -> Markup {
    html! {
        @if value.is_empty() {
            (NO_TIME)
        } @else {
            (clip_identity(language, value, cut))
        }
        @if omitted > 0 {
            " "
            span class="notice" { (counted_notice(language, "events_omitted_one", "events_omitted", omitted)) }
        }
    }
}


/// At most eight categories, each through `clip_identity`, with the entries and the cut ones the API counted.
pub fn event_categories(language: Language, event: &EventRowView) -> Markup {
    let shown: Vec<String> = event
        .category
        .iter()
        .map(|entry| clip_identity(language, entry, EVENT_CUT_CATEGORY))
        .collect();
    html! {
        @if shown.is_empty() {
            (NO_TIME)
        } @else {
            (shown.join(", "))
        }
        @if event.category_cut > 0 {
            " "
            span class="notice" { (text(language, "events_cut").replace("{count}", &event.category_cut.to_string())) }
        }
        @if event.category_omitted > 0 {
            " "
            span class="notice" { (text(language, "events_more").replace("{count}", &event.category_omitted.to_string())) }
        }
    }
}


pub fn event_row(language: Language, event: &EventRowView) -> Markup {
    let port = if event.destination_port == 0 {
        NO_TIME.to_owned()
    } else {
        event.destination_port.to_string()
    };
    html! {
        tr {
            td { (events_time(language, event.time_ms)) }
            td { (event_text(language, &event.host, event.host_omitted, EVENT_CUT_HOST)) }
            td { (event_text(language, &event.kind, event.kind_omitted, EVENT_CUT_KIND)) }
            td { (event_categories(language, event)) }
            td { (event_text(language, &event.action, event.action_omitted, EVENT_CUT_ACTION)) }
            td { (event_text(language, &event.outcome, event.outcome_omitted, EVENT_CUT_OUTCOME)) }
            td { (event_text(language, &event.dataset, event.dataset_omitted, EVENT_CUT_DATASET)) }
            td { (event_text(language, &event.user, event.user_omitted, EVENT_CUT_USER)) }
            td { (event_text(language, &event.source_ip, event.source_ip_omitted, EVENT_CUT_IP)) }
            td { (event_text(language, &event.destination_ip, event.destination_ip_omitted, EVENT_CUT_IP)) }
            td { (port) }
            td { (event_text(language, &event.process, event.process_omitted, EVENT_CUT_PROCESS)) }
        }
        @if !event.message.is_empty() { (event_message_row(language, event)) }
    }
}


/// The text of the log line over the full width: our label, the text alone in its own element, then the bytes the API left out.
pub fn event_message_row(language: Language, event: &EventRowView) -> Markup {
    html! {
        tr {
            td class="log" colspan=(EVENT_COLUMNS.len()) {
                strong { (text(language, "events_message")) }
                div class="comment" { (clip(language, &event.message, EVENT_CUT_MESSAGE)) }
                @if event.message_omitted > 0 {
                    span class="notice" { (counted_notice(language, "events_omitted_one", "events_omitted", event.message_omitted)) }
                }
            }
        }
    }
}


pub fn events_filter_form(language: Language, query: &EventsQuery) -> Markup {
    let values = values_of(&[("window", query.window), ("host", query.host.as_deref().unwrap_or(""))]);
    form_markup(language, "", &EVENTS_FORM, "/events", &values)
}


/// Whether a source or a text is searched, which is posted, or only a window and a host, which stay in the address.
pub fn searching(search: &EventsSearch) -> bool {
    search.dataset.is_some() || search.text.is_some()
}


/// The search form filled with the values of the page shown.
pub fn events_search_form(language: Language, csrf: &str, search: &EventsSearch) -> Markup {
    let values = values_of(&[
        ("window", search.query.window),
        ("host", search.query.host.as_deref().unwrap_or("")),
        ("dataset", search.dataset.as_deref().unwrap_or("")),
        ("text", search.text.as_ref().map_or("", ExposeSecret::expose_secret)),
    ]);
    form_markup(language, csrf, &SEARCH_FORM, "/events", &values)
}


/// One button to the page of `cursor`: posted with the same source and text when there is one, else an address.
pub fn events_walk_form(language: Language, csrf: &str, search: &EventsSearch, cursor: &str, label: &str) -> Markup {
    let posted = searching(search);
    html! {
        form method=(if posted { POST } else { GET }) action="/events" class="go" autocomplete=[posted.then_some("off")] {
            @if posted { input type="hidden" name="csrf" value=(csrf); }
            input type="hidden" name="cursor" value=(cursor);
            input type="hidden" name="window" value=(search.query.window);
            @if let Some(host) = &search.query.host { input type="hidden" name="host" value=(host); }
            @if let Some(dataset) = &search.dataset { input type="hidden" name="dataset" value=(dataset); }
            @if let Some(searched) = &search.text { input type="hidden" name="text" value=(searched.expose_secret()); }
            button type="submit" { (text(language, label)) }
        }
    }
}


/// Why a page holds no event: an older page follows matches already shown, and a search looks at the log text alone.
pub fn events_empty_key(search: &EventsSearch) -> &'static str {
    match (searching(search), search.query.cursor.is_some()) {
        (false, _) => "events_empty",
        (true, false) => "events_search_empty",
        (true, true) => "events_older_empty",
    }
}


/// A search that gave no answer: what happened, the same page again when it was an older one, then the form with the values typed.
pub fn events_stopped_body(language: Language, csrf: &str, draft: &Draft<'_>, key: &str, again: Option<&EventsSearch>) -> Markup {
    let older = again.and_then(|search| search.query.cursor.as_deref().map(|cursor| (search, cursor)));
    html! {
        h1 { (text(language, draft.spec.title)) }
        div class="notice" { (text(language, key)) }
        @if let Some((search, cursor)) = older { (events_walk_form(language, csrf, search, cursor, "events_again")) }
        (form_markup(language, csrf, draft.spec, &draft.action, draft.values))
    }
}


pub fn events_page(language: Language, menu: Menu<'_>, page: &EventsPageView, search: &EventsSearch) -> Markup {
    let from = events_time(language, page.from_ms);
    let before = events_time(language, page.before_ms);
    layout(
        language,
        "title_events",
        Some(menu),
        html! {
            h1 { (text(language, "title_events")) }
            (events_filter_form(language, &search.query))
            h2 { (text(language, "events_search_heading")) }
            (events_search_form(language, menu.csrf, search))
            div { (text(language, "events_range").replace("{from}", &from).replace("{before}", &before)) }
            @if page.tie_overflow {
                div class="notice" { (text(language, "events_tie")) }
            }
            @if page.items.len() >= EVENTS_ITEMS && page.next_cursor.is_none() {
                div class="notice" { (text(language, "events_full")) }
            }
            @if page.items.is_empty() {
                div { (text(language, events_empty_key(search))) }
            } @else {
                table {
                    thead {
                        tr {
                            @for key in EVENT_COLUMNS.iter() { th { (text(language, key)) } }
                        }
                    }
                    tbody {
                        @for event in &page.items { (event_row(language, event)) }
                    }
                }
            }
            @if let Some(cursor) = &page.next_cursor {
                (events_walk_form(language, menu.csrf, search, cursor, "events_next"))
            }
        },
    )
}


pub const NO_TIME: &str = "-";


pub const STATE_LIST_COLUMNS: u32 = 6;


pub const STATE_ASSET_COLUMNS: u32 = 5;


/// The text key of one of the four stored verdicts, `None` for anything else.
pub fn verdict_key(verdict: &str) -> Option<&'static str> {
    match verdict {
        "fail" => Some("verdict_fail"),
        "error" => Some("verdict_error"),
        "excepted" => Some("verdict_excepted"),
        "pass" => Some("verdict_pass"),
        _other => None,
    }
}


/// The verdict key and both times as UTC text, `None` unless every field is inside its grammar.
pub fn readable_state(state: &StateView) -> Option<(&'static str, String, String)> {
    let first_failed = state.first_failed.as_deref().map_or(Some(NO_TIME.to_owned()), window_time);
    let last_seen = window_time(&state.last_seen);
    let identity = valid_state_id(&state.baseline) && valid_state_id(&state.control) && valid_state_asset(&state.asset);
    identity
        .then(|| verdict_key(&state.verdict))
        .flatten()
        .zip(first_failed)
        .zip(last_seen)
        .map(|((key, first), last)| (key, first, last))
}


/// One row; `only_asset` is the asset of a detail page, where a row of another asset is refused alone.
pub fn state_row(language: Language, state: &StateView, only_asset: Option<&str>) -> Markup {
    let shown = readable_state(state).filter(|_| only_asset.is_none_or(|asset| asset == state.asset));
    match shown {
        Some((key, first_failed, last_seen)) => html! {
            tr {
                td { (state.baseline) }
                td { (state.control) }
                @if only_asset.is_none() {
                    td { (go(&format!("/compliance/{}", encode_asset_id(&state.asset)), &state.asset)) }
                }
                td { (text(language, key)) }
                td { (first_failed) }
                td { (last_seen) }
            }
        },
        None => html! {
            tr { td colspan=(if only_asset.is_none() { STATE_LIST_COLUMNS } else { STATE_ASSET_COLUMNS }) { (text(language, "compliance_unreadable")) } }
        },
    }
}


pub fn state_head(language: Language, with_asset: bool) -> Markup {
    html! {
        thead {
            tr {
                th { (text(language, "col_baseline")) }
                th { (text(language, "col_control")) }
                @if with_asset {
                    th { (text(language, "col_asset")) }
                }
                th { (text(language, "col_verdict")) }
                th { (text(language, "col_first_failed")) }
                th { (text(language, "col_last_seen")) }
            }
        }
    }
}


pub fn state_filter_form(language: Language, verdict: &str, baseline: Option<&str>) -> Markup {
    let values = values_of(&[("verdict", verdict), ("baseline", baseline.unwrap_or(""))]);
    form_markup(language, "", &STATE_FORM, "/compliance", &values)
}


/// Why the list is empty; `reports` is known only when nothing narrowed the list.
pub fn empty_state_key(list: &StateListView, verdict: &str, reports: Option<ReportState>) -> &'static str {
    match reports {
        _ if list.skipped > 0 => "compliance_no_readable",
        Some(ReportState::Absent) => "compliance_never",
        Some(ReportState::Unknown) => "compliance_report_unknown",
        Some(ReportState::Present) if verdict == VERDICT_DEFAULT => "compliance_no_failed",
        Some(ReportState::Present) | None => "compliance_empty",
    }
}


pub fn compliance_page(
    language: Language,
    menu: Menu<'_>,
    list: &StateListView,
    (verdict, baseline): (&str, Option<&str>),
    reports: Option<ReportState>,
) -> Markup {
    layout(
        language,
        "title_compliance",
        Some(menu),
        html! {
            h1 { (text(language, "title_compliance")) }
            (state_filter_form(language, verdict, baseline))
            @if list.skipped > 0 {
                div class="notice" { (counted_notice(language, "compliance_skipped_one", "compliance_skipped", list.skipped)) }
            }
            @if list.items.is_empty() {
                div { (text(language, empty_state_key(list, verdict, reports))) }
            } @else {
                table {
                    (state_head(language, true))
                    tbody {
                        @for state in &list.items { (state_row(language, state, None)) }
                    }
                }
            }
            @if let Some(cursor) = &list.next_cursor {
                form method="get" action="/compliance" class="go" {
                    input type="hidden" name="cursor" value=(cursor);
                    input type="hidden" name="verdict" value=(verdict);
                    @if let Some(name) = baseline {
                        input type="hidden" name="baseline" value=(name);
                    }
                    button type="submit" { (text(language, "compliance_next")) }
                }
            }
        },
    )
}


pub fn compliance_asset_page(language: Language, menu: Menu<'_>, asset: &str, detail: &StateAssetView) -> Markup {
    layout(
        language,
        "title_compliance_asset",
        Some(menu),
        html! {
            h1 { (text(language, "title_compliance_asset")) " " (asset) }
            @if detail.skipped > 0 {
                div class="notice" { (counted_notice(language, "compliance_skipped_one", "compliance_skipped", detail.skipped)) }
            }
            @if detail.truncated {
                div class="notice" { (text(language, "compliance_truncated")) }
            }
            @if detail.items.is_empty() {
                div { (text(language, if detail.skipped > 0 { "compliance_no_readable" } else { "compliance_empty" })) }
            } @else {
                table {
                    (state_head(language, false))
                    tbody {
                        @for state in &detail.items { (state_row(language, state, Some(asset))) }
                    }
                }
            }
            (go("/compliance", text(language, "compliance_back")))
        },
    )
}


pub const VULN_LIST_COLUMNS: u32 = 12;


pub const VULN_ASSET_COLUMNS: u32 = 11;


pub const MACHINE_COLUMNS: u32 = 3;


/// Both scores and both times as text, `None` unless every text is inside the store's grammar and both scores inside their ranges.
pub fn readable_vuln(view: &VulnView) -> Option<(String, String, String, String)> {
    let texts_fit = valid_vuln_asset(&view.asset)
        && [&view.ecosystem, &view.package, &view.record_id, &view.installed_version]
            .iter()
            .all(|value| valid_vuln_field(value))
        && view.fixed_version.as_deref().is_none_or(valid_vuln_field);
    let cvss = vuln_score(&view.cvss, VULN_CVSS_MAX).map(|score| format!("{score:.1}"));
    let epss = vuln_score(&view.epss, VULN_EPSS_MAX).map(|score| format!("{score:.3}"));
    texts_fit
        .then_some(cvss)
        .flatten()
        .zip(epss)
        .zip(window_time(&view.first_seen))
        .zip(window_time(&view.last_seen))
        .map(|(((cvss_text, epss_text), first), last)| (cvss_text, epss_text, first, last))
}


/// One row; `only_asset` is the asset of a detail page, where a row of another asset is refused alone.
pub fn vuln_row(language: Language, view: &VulnView, only_asset: Option<&str>) -> Markup {
    let shown = readable_vuln(view).filter(|_| only_asset.is_none_or(|asset| asset == view.asset));
    match shown {
        Some((cvss, epss, first_seen, last_seen)) => html! {
            tr {
                @if only_asset.is_none() {
                    td { (go(&format!("/vulnerabilities/{}", encode_asset_id(&view.asset)), &view.asset)) }
                }
                td { (view.ecosystem) }
                td { (view.package) }
                td { (view.record_id) }
                td { (view.installed_version) }
                td { (view.fixed_version.as_deref().unwrap_or(NO_TIME)) }
                td { (cvss) }
                td { (epss) }
                td {
                    @if view.kev {
                        strong class="badge" { (text(language, "vulns_kev")) }
                    }
                }
                td { (view.priority) }
                td { (first_seen) }
                td { (last_seen) }
            }
        },
        None => html! {
            tr { td colspan=(if only_asset.is_none() { VULN_LIST_COLUMNS } else { VULN_ASSET_COLUMNS }) { (text(language, "vulns_unreadable")) } }
        },
    }
}


pub fn vuln_head(language: Language, with_asset: bool) -> Markup {
    html! {
        thead {
            tr {
                @if with_asset {
                    th { (text(language, "col_asset")) }
                }
                th { (text(language, "col_ecosystem")) }
                th { (text(language, "col_package")) }
                th { (text(language, "col_record")) }
                th { (text(language, "col_installed")) }
                th { (text(language, "col_fixed")) }
                th { (text(language, "col_cvss")) }
                th { (text(language, "col_epss")) }
                th { (text(language, "vulns_kev")) }
                th { (text(language, "col_priority")) }
                th { (text(language, "col_first_seen")) }
                th { (text(language, "col_last_seen")) }
            }
        }
    }
}


pub fn last_line(language: Language, when: &str) -> String {
    text(language, "vulns_last").replace("{when}", when)
}


/// How far the list can be trusted: when the machines were looked at and which one was left behind.
pub fn list_look_lines(language: Language, look: ListLook) -> Markup {
    let last = |date: LookDate| last_line(language, &look_text(language, date));
    let checked = |machines: u64| text(language, "vulns_machines").replace("{count}", &machines.to_string());
    html! {
        @match look {
            ListLook::Never => { div { (text(language, "vulns_never_run")) } }
            ListLook::Complete { machines, last: at } => {
                div { (last(LookDate::Recent(at))) }
                div { (checked(machines)) }
            }
            ListLook::Partial { machines, last: at, oldest } => {
                div { (last(LookDate::Recent(at))) }
                div { (checked(machines)) }
                div class="notice" { (dated(language, "vulns_oldest", oldest)) }
            }
            ListLook::Old(at) => { div class="notice" { (last(LookDate::Old(at))) } }
            ListLook::Unknown => { div class="notice" { (last(LookDate::Unknown)) } }
        }
    }
}


/// The sentence of an empty list; `None` when the dates above it already say why nothing can be promised.
pub fn empty_vulns_key(list: &VulnListView, look: ListLook, first_page: bool) -> Option<&'static str> {
    match look {
        _ if list.skipped > 0 || list.next_cursor.is_some() => Some("vulns_no_readable"),
        _ if !first_page => Some("vulns_end"),
        ListLook::Complete { .. } => Some("vulns_empty"),
        _ => None,
    }
}


/// The date of the last complete look at one machine; without one nothing is said of a look that was not complete.
pub fn machine_look_text(language: Language, look: Option<LookDate>) -> String {
    look.map_or_else(|| text(language, "machines_no_look").to_owned(), |date| look_text(language, date))
}


/// A name that cannot be an address costs its own row and has no link.
pub fn machine_row(language: Language, row: &MachineRow) -> Markup {
    if valid_vuln_asset(&row.asset) {
        html! {
            tr {
                td { (go(&format!("/vulnerabilities/{}", encode_asset_id(&row.asset)), &row.asset)) }
                td { (system_line(language, &row.system)) }
                td { (machine_look_text(language, row.look)) }
            }
        }
    } else {
        html! {
            tr { td colspan=(MACHINE_COLUMNS) { (text(language, "vulns_unreadable")) } }
        }
    }
}


/// The machines seen, or why they are not there: a failure is never an empty table, and an empty table never hides a skipped or cut machine.
pub fn machines_section(language: Language, machines: &MachinesTable) -> Markup {
    match machines {
        MachinesTable::NotAsked => html! {},
        MachinesTable::Failed => html! {
            h2 { (text(language, "machines_title")) }
            div class="notice" { (text(language, "machines_failed")) }
        },
        MachinesTable::Read { rows, skipped, truncated } => html! {
            h2 { (text(language, "machines_title")) }
            @if *skipped > 0 {
                div class="notice" { (counted_notice(language, "machines_skipped_one", "machines_skipped", *skipped)) }
            }
            @if *truncated {
                div class="notice" { (text(language, "machines_cut")) }
            }
            @if !rows.is_empty() {
                table {
                    thead {
                        tr {
                            th { (text(language, "fact_machine")) }
                            th { (text(language, "col_os")) }
                            th { (text(language, "col_last_look")) }
                        }
                    }
                    tbody {
                        @for row in rows { (machine_row(language, row)) }
                    }
                }
            } @else if *skipped == 0 && !*truncated {
                div { (text(language, "machines_none")) }
            }
        },
    }
}


pub fn vulns_page(language: Language, menu: Menu<'_>, list: &VulnListView, look: ListLook, first_page: bool, machines: &MachinesTable) -> Markup {
    layout(
        language,
        "title_vulns",
        Some(menu),
        html! {
            h1 { (text(language, "title_vulns")) }
            (list_look_lines(language, look))
            @if list.skipped > 0 {
                div class="notice" { (counted_notice(language, "vulns_skipped_one", "vulns_skipped", list.skipped)) }
            }
            @if list.items.is_empty() {
                @if let Some(key) = empty_vulns_key(list, look, first_page) { div { (text(language, key)) } }
            } @else {
                table {
                    (vuln_head(language, true))
                    tbody {
                        @for view in &list.items { (vuln_row(language, view, None)) }
                    }
                }
            }
            @if let Some(cursor) = &list.next_cursor {
                form method="get" action="/vulnerabilities" class="go" {
                    input type="hidden" name="cursor" value=(cursor);
                    button type="submit" { (text(language, "vulns_next")) }
                }
            }
            (machines_section(language, machines))
        },
    )
}


/// The answer to a 404 of the API: nobody has looked at this machine, which is not the same as nothing found.
pub fn vuln_never_body(language: Language, asset: &str) -> Markup {
    html! {
        h1 { (text(language, "title_vuln_asset")) " " (asset) }
        div { (last_line(language, text(language, "vulns_never"))) }
    }
}


/// The sentence of an empty answer; `None` when its date already says why nothing can be promised.
pub fn empty_asset_key(detail: &VulnAssetView, look: LookDate) -> Option<&'static str> {
    match look {
        _ if detail.skipped > 0 || detail.truncated => Some("vulns_no_readable"),
        LookDate::Recent(_) => Some("vulns_empty"),
        LookDate::Old(_) | LookDate::Unknown => None,
    }
}


pub fn vuln_asset_page(language: Language, menu: Menu<'_>, asset: &str, detail: &VulnAssetView, look: LookDate, system: &SystemCell) -> Markup {
    let when = if never_checked(detail) {
        text(language, "vulns_never").to_owned()
    } else {
        look_text(language, look)
    };
    layout(
        language,
        "title_vuln_asset",
        Some(menu),
        html! {
            h1 { (text(language, "title_vuln_asset")) " " (asset) }
            (system_line(language, system))
            div { (last_line(language, &when)) }
            @if detail.skipped > 0 {
                div class="notice" { (counted_notice(language, "vulns_skipped_one", "vulns_skipped", detail.skipped)) }
            }
            @if detail.truncated {
                div class="notice" { (text(language, "vulns_truncated")) }
            }
            @if detail.items.is_empty() {
                @if let Some(key) = empty_asset_key(detail, look) { div { (text(language, key)) } }
            } @else {
                table {
                    (vuln_head(language, false))
                    tbody {
                        @for view in &detail.items { (vuln_row(language, view, Some(asset))) }
                    }
                }
            }
            (go("/vulnerabilities", text(language, "vulns_back")))
        },
    )
}


pub const ONCALL_COLUMNS: u32 = 8;


/// The text key of one of the four phases the oncall API names, `None` for anything else.
pub fn oncall_state_key(state: &str) -> Option<&'static str> {
    match state {
        "open" => Some("oncall_state_open"),
        "acknowledged" => Some("oncall_state_acknowledged"),
        "escalated" => Some("oncall_state_escalated"),
        "resolved" => Some("oncall_state_resolved"),
        _other => None,
    }
}


/// The state key and the three times as UTC text, `None` unless the fingerprint, state, counters and times are all inside their rules.
pub fn readable_oncall(alert: &OncallAlertView) -> Option<(&'static str, String, String, String)> {
    let acknowledged = alert.acknowledged_at.as_deref().map_or(Some(NO_TIME.to_owned()), window_time);
    let resolved = alert.resolved_at.as_deref().map_or(Some(NO_TIME.to_owned()), window_time);
    let opened = window_time(&alert.opened_at);
    let sound = valid_oncall_text(&alert.fingerprint, MAX_ONCALL_FINGERPRINT_BYTES) && alert.id >= 0 && alert.occurrences >= 0;
    sound
        .then(|| oncall_state_key(&alert.state))
        .flatten()
        .zip(opened)
        .zip(acknowledged)
        .zip(resolved)
        .map(|(((key, opened_at), acknowledged_at), resolved_at)| (key, opened_at, acknowledged_at, resolved_at))
}


/// One row; the id is a link only on the list.
pub fn oncall_row(language: Language, alert: &OncallAlertView, linked: bool) -> Markup {
    match readable_oncall(alert) {
        Some((key, opened, acknowledged, resolved)) => html! {
            tr {
                td {
                    @if linked {
                        (go(&format!("/oncall/{}", alert.id), &alert.id.to_string()))
                    } @else {
                        (alert.id)
                    }
                }
                td { (alert.fingerprint) }
                td { (text(language, key)) }
                td { (alert.level) }
                td { (alert.occurrences) }
                td { (opened) }
                td { (acknowledged) }
                td { (resolved) }
            }
        },
        None => html! {
            tr { td colspan=(ONCALL_COLUMNS) { (text(language, "oncall_unreadable")) } }
        },
    }
}


pub fn oncall_head(language: Language) -> Markup {
    html! {
        thead {
            tr {
                th { (text(language, "col_oncall_id")) }
                th { (text(language, "col_fingerprint")) }
                th { (text(language, "col_status")) }
                th { (text(language, "col_level")) }
                th { (text(language, "col_occurrences")) }
                th { (text(language, "col_opened_at")) }
                th { (text(language, "col_acknowledged_at")) }
                th { (text(language, "col_resolved_at")) }
            }
        }
    }
}


/// The create form: the tenant and the start time are never fields; the handler checks every value again.
pub fn status_incident_page(language: Language, menu: Menu<'_>) -> Markup {
    layout(
        language,
        "title_status_incident",
        Some(menu),
        html! {
            h1 { (text(language, "title_status_incident")) }
            (form_markup(language, menu.csrf, &STATUS_FORM, "/status-incidents", &Form::new()))
        },
    )
}


/// The window of the events a scan page opens: the longest, because an answer is often read hours after the scan.
pub const SCAN_EVENTS_WINDOW: &str = "24h";


/// The forms of the orders, blank: nothing is asked of the platform before one is sent.
pub fn orders_page(language: Language, menu: Menu<'_>, values: &Form) -> Markup {
    layout(
        language,
        "nav_orders",
        Some(menu),
        html! {
            h1 { (text(language, "nav_orders")) }
            div { (text(language, "orders_critical_hint")) }
            @for order in [&UPDATE_ORDER, &POLICY_ORDER] {
                h2 { (text(language, order.spec.title)) }
                (form_markup(language, menu.csrf, order.spec, order.confirm_path, values))
            }
            h2 { (text(language, SCAN_FORM.title)) }
            div { (text(language, "scan_before")) }
            div { (text(language, "scan_at_once")) }
            (form_markup(language, menu.csrf, &SCAN_FORM, SCAN_PATH, values))
        },
    )
}


/// What one machine answered to one scan. No colour is chosen from the answer: on Windows every scan ends as a failure.
pub fn scan_page(language: Language, menu: Menu<'_>, key: &ScanKey, answer: &ScanAnswer) -> Markup {
    let host = Some(key.agent.as_str()).filter(|agent| valid_events_host(agent));
    layout(
        language,
        "title_scan",
        Some(menu),
        html! {
            h1 { (text(language, "title_scan")) }
            table {
                tr { th { (text(language, "order_agent")) } td { (key.agent) } }
                tr { th { (text(language, "order_sequence")) } td { (key.sequence) } }
            }
            div id="scan-outcome" {
                @for line in answer.lines { div { (text(language, line)) } }
                @if let Some(word) = &answer.word { div { (text(language, "scan_word")) " " (word) } }
            }
            (go(&scan_address(SCAN_PATH, key), text(language, "scan_again")))
            div { (text(language, "scan_keep")) }
            h2 { (text(language, "scan_events")) }
            div { (text(language, "scan_events_match")) }
            form method="get" action="/events" class="go" {
                input type="hidden" name="window" value=(SCAN_EVENTS_WINDOW);
                @if let Some(name) = host { input type="hidden" name="host" value=(name); }
                button type="submit" { (text(language, "scan_events_open")) }
            }
        },
    )
}


/// The answer to a created incident: two checked numbers, no form (a second submit would open a second incident).
pub fn status_incident_opened_page(language: Language, menu: Menu<'_>, incident: &StatusIncidentView) -> Markup {
    layout(
        language,
        "title_status_incident",
        Some(menu),
        html! {
            h1 { (text(language, "title_status_incident")) }
            div {
                (text(language, "status_opened_prefix")) " " (incident.id) " " (text(language, "status_opened_suffix")) " " (incident.version)
            }
            (go("/status-incidents", text(language, "nav_status")))
        },
    )
}


pub fn oncall_page(language: Language, menu: Menu<'_>, list: &OncallListView) -> Markup {
    layout(
        language,
        "title_oncall",
        Some(menu),
        html! {
            h1 { (text(language, "title_oncall")) }
            @if list.skipped > 0 {
                div class="notice" { (counted_notice(language, "oncall_skipped_one", "oncall_skipped", list.skipped)) }
            }
            @if list.items.is_empty() {
                div { (text(language, if list.skipped > 0 { "oncall_no_readable" } else { "oncall_empty" })) }
            } @else {
                table {
                    (oncall_head(language))
                    tbody {
                        @for alert in &list.items { (oncall_row(language, alert, true)) }
                    }
                }
            }
        },
    )
}


pub fn oncall_alert_page(language: Language, menu: Menu<'_>, alert: &OncallAlertView, note: Option<&'static str>) -> Markup {
    layout(
        language,
        "title_oncall_alert",
        Some(menu),
        html! {
            h1 { (text(language, "title_oncall_alert")) " " (alert.id) }
            (done_note(language, note))
            table {
                (oncall_head(language))
                tbody { (oncall_row(language, alert, false)) }
            }
            @if readable_oncall(alert).is_some() {
                @for action in [OncallAction::Acknowledge, OncallAction::Resolve] {
                    @if oncall_action_states(action).contains(&alert.state.as_str()) {
                        (oncall_change_form(language, menu.csrf, alert.id, action))
                    }
                }
            }
            (go("/oncall", text(language, "oncall_back")))
        },
    )
}


/// One action form: only the session's token and the fixed path word, the API takes an empty object.
pub fn oncall_change_form(language: Language, csrf: &str, id: i64, action: OncallAction) -> Markup {
    let name = oncall_action_name(action);
    html! {
        form method="post" action=(format!("/oncall/{id}/{name}")) {
            input type="hidden" name="csrf" value=(csrf);
            button type="submit" { (text(language, &format!("oncall_{name}"))) }
        }
    }
}


pub const DHCP_COLUMNS: u32 = 7;


/// What one lease row prints, every part already checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadableLease {
    pub address: String,
    pub mac: String,
    pub hostname: String,
    pub hostname_refused: bool,
    pub starts: String,
    pub ends: String,
}


/// `None` unless the address parses, the MAC and the hostname are inside the store's grammars (an absent one is `-`) and both times are RFC 3339.
pub fn readable_lease(view: &LeaseView) -> Option<ReadableLease> {
    let address = parse_dhcp_address(Some(&view.address)).map(|found| found.to_string());
    let mac = view.mac.as_deref().map_or(Some(NO_TIME.to_owned()), |found| parse_dhcp_mac(Some(found)));
    let hostname = view
        .hostname
        .as_deref()
        .map_or(Some(NO_TIME.to_owned()), |found| valid_dhcp_hostname(found).then(|| found.to_owned()));
    address
        .zip(mac)
        .zip(hostname)
        .zip(window_time(&view.starts))
        .zip(window_time(&view.ends))
        .map(|((((address_text, mac_text), hostname_text), starts), ends)| ReadableLease {
            address: address_text,
            mac: mac_text,
            hostname: hostname_text,
            hostname_refused: view.hostname_refused,
            starts,
            ends,
        })
}


pub fn lease_row(language: Language, view: &LeaseView) -> Markup {
    match readable_lease(view) {
        Some(lease) => html! {
            tr {
                td { (lease.address) }
                td { (lease.mac) }
                td {
                    @if lease.hostname_refused {
                        (text(language, "dhcp_hostname_refused"))
                    } @else {
                        (lease.hostname)
                    }
                }
                td { (lease.starts) }
                td { (lease.ends) }
                td { (text(language, dhcp_action_key(&view.action))) }
                td { (view.subnet_id) }
            }
        },
        None => html! {
            tr { td colspan=(DHCP_COLUMNS) { (text(language, "dhcp_unreadable")) } }
        },
    }
}


pub fn lease_head(language: Language) -> Markup {
    html! {
        thead {
            tr {
                th { (text(language, "col_address")) }
                th { (text(language, "col_mac")) }
                th { (text(language, "col_hostname")) }
                th { (text(language, "col_starts")) }
                th { (text(language, "col_ends")) }
                th { (text(language, "col_action")) }
                th { (text(language, "col_subnet")) }
            }
        }
    }
}


pub fn dhcp_result(language: Language, found: &LookupView) -> Markup {
    html! {
        @if found.skipped > 0 {
            div class="notice" { (counted_notice(language, "dhcp_skipped_one", "dhcp_skipped", found.skipped)) }
        }
        @if found.truncated {
            div class="notice" { (text(language, "dhcp_truncated")) }
        }
        @if found.intervals.is_empty() {
            div { (text(language, if found.skipped > 0 { "dhcp_no_readable" } else { "dhcp_empty" })) }
        } @else {
            table {
                (lease_head(language))
                tbody {
                    @for view in &found.intervals { (lease_row(language, view)) }
                }
            }
        }
    }
}


pub fn dhcp_page(language: Language, menu: Menu<'_>, found: Option<&LookupView>) -> Markup {
    layout(
        language,
        "title_dhcp",
        Some(menu),
        html! {
            h1 { (text(language, "title_dhcp")) }
            h2 { (text(language, "dhcp_at_title")) }
            (form_markup(language, menu.csrf, &LEASE_AT_FORM, "/dhcp", &Form::new()))
            h2 { (text(language, "dhcp_mac_title")) }
            (form_markup(language, menu.csrf, &LEASE_MAC_FORM, "/dhcp", &Form::new()))
            @if let Some(result) = found {
                (dhcp_result(language, result))
            }
        },
    )
}


pub const MICROS_PER_SECOND: i64 = 1_000_000;


/// The run's counts as `(label key, value)` rows, in the order they are shown.
pub fn posture_counts(run: &PostureRunView) -> Vec<(&'static str, u64)> {
    vec![
        ("posture_items", run.items),
        ("posture_unparsable", run.unparsable),
        ("posture_bad_field", run.bad_field),
        ("posture_duplicate", run.duplicate),
        ("posture_foreign", run.foreign_account),
        ("posture_refused", run.refused_items),
        ("posture_refused_pass", run.refused_pass),
        ("posture_refused_muted", run.refused_muted),
        ("posture_refused_manual", run.refused_manual),
        ("posture_refused_fail", run.refused_fail),
        ("posture_store_refused", run.store_refused),
    ]
}


/// A microsecond time as UTC RFC 3339, an absent one as `-`.
pub fn posture_time(language: Language, micros: Option<i64>) -> String {
    micros.map_or_else(|| NO_TIME.to_owned(), |found| format_time(language, found.div_euclid(MICROS_PER_SECOND)))
}


pub fn posture_header(language: Language, view: &PostureView) -> Markup {
    html! {
        @if view.unservable > 0 {
            div class="notice" { (counted_notice(language, "posture_unservable_one", "posture_unservable", view.unservable)) }
        }
        @match &view.run {
            Some(run) => {
                @if run.refusal_pending {
                    div class="notice" { (text(language, "posture_pending")) }
                }
                dl {
                    dt { (text(language, "posture_finished")) }
                    dd { (posture_time(language, run.finished_micros)) }
                    dt { (text(language, "posture_refused_at")) }
                    dd { (posture_time(language, run.refused_micros)) }
                    @for (key, count) in posture_counts(run) {
                        dt { (text(language, key)) }
                        dd { (count) }
                    }
                }
            }
            None => {
                div { (text(language, "posture_none")) }
            }
        }
    }
}


/// A cut count as its own marker, never part of the (escaped) text it follows.
pub fn posture_cut(language: Language, cut: u64) -> Markup {
    html! {
        @if cut > 0 {
            " "
            span class="notice" { (text(language, "posture_cut").replace("{count}", &cut.to_string())) }
        }
    }
}


pub fn posture_row(language: Language, finding: &PostureFindingView) -> Markup {
    html! {
        tr {
            td { (clip_identity(language, &finding.check_id, MAX_FIELD_CHARS)) }
            td { (text(language, posture_severity_key(&finding.severity))) }
            td { (text(language, posture_status_key(&finding.status))) }
            td { (clip_identity(language, &finding.resource_uid, MAX_FIELD_CHARS)) }
            td { (format_time(language, finding.time_unix)) }
            td { (clip(language, &finding.title, MAX_FIELD_CHARS)) (posture_cut(language, finding.title_cut)) }
            td { (clip(language, &finding.detail, MAX_FIELD_CHARS)) (posture_cut(language, finding.detail_cut)) }
        }
    }
}


pub fn posture_head(language: Language) -> Markup {
    html! {
        thead {
            tr {
                th { (text(language, "col_check")) }
                th { (text(language, "col_severity")) }
                th { (text(language, "col_status")) }
                th { (text(language, "col_resource")) }
                th { (text(language, "col_time")) }
                th { (text(language, "col_finding_title")) }
                th { (text(language, "col_finding_detail")) }
            }
        }
    }
}


pub fn posture_form_page(language: Language, menu: Menu<'_>) -> Markup {
    layout(
        language,
        "title_posture",
        Some(menu),
        html! {
            h1 { (text(language, "title_posture")) }
            (form_markup(language, menu.csrf, &POSTURE_FORM, "/posture", &Form::new()))
        },
    )
}


pub fn posture_page(language: Language, menu: Menu<'_>, account: &str, view: &PostureView) -> Markup {
    layout(
        language,
        "title_posture",
        Some(menu),
        html! {
            h1 { (text(language, "title_posture")) " " (account) }
            (posture_header(language, view))
            @if view.run.is_some() {
                @if view.items.is_empty() {
                    div { (text(language, "posture_empty")) }
                } @else {
                    table {
                        (posture_head(language))
                        tbody {
                            @for finding in &view.items { (posture_row(language, finding)) }
                        }
                    }
                }
            }
            @if let Some(cursor) = &view.next_cursor {
                form method="get" action=(format!("/posture/{}", encode_asset_id(account))) class="go" {
                    input type="hidden" name="cursor" value=(cursor);
                    button type="submit" { (text(language, "posture_next")) }
                }
            }
            (go("/posture", text(language, "posture_back")))
        },
    )
}


/// Why a findings page cannot be shown (the run was replaced between two pages, or the page is over the body cap) and a link to the first page.
pub fn posture_refused_body(language: Language, account: &str, message_key: &str) -> Markup {
    html! {
        h1 { (text(language, "title_posture")) }
        div class="notice" { (text(language, message_key)) }
        (go(&format!("/posture/{}", encode_asset_id(account)), text(language, "posture_first")))
    }
}


pub const DESKTOP_COLUMNS: u32 = 7;


pub const DESKTOP_FIELD_ROWS: [&str; DESKTOP_COLUMNS as usize] = [
    "col_session",
    "col_requester",
    "col_asset",
    "col_state",
    "col_opened_at",
    "col_live_until",
    "col_closed_at",
];


/// A time that may be absent: `Some(None)` when absent, `None` when present and outside the window grammar.
pub fn desktop_optional_time(value: &Option<String>) -> Option<Option<String>> {
    value.as_ref().map_or(Some(None), |found| window_time(found).map(Some))
}


/// `None` unless every part is inside its grammar: id, asset, requester (no leading `-`), a known state word and valid times.
pub fn readable_desktop(row: &DesktopRowView) -> Option<DesktopFacts> {
    let identity = valid_desktop_id(&row.session_id)
        && valid_shell_reference(&row.asset)
        && valid_shell_subject(&row.requester)
        && !row.requester.starts_with('-');
    let times = window_time(&row.opened_at)
        .zip(window_time(&row.live_until))
        .zip(desktop_optional_time(&row.issued_at))
        .zip(desktop_optional_time(&row.closed_at));
    identity
        .then(|| desktop_state_key(&row.state))
        .flatten()
        .zip(times)
        .map(|(state_key, (((opened_at, live_until), issued_at), closed_at))| DesktopFacts {
            state_key,
            opened_at,
            live_until,
            issued_at,
            closed_at,
        })
}


pub fn desktop_row(language: Language, row: &Option<DesktopRowView>) -> Markup {
    match row.as_ref().and_then(|found| readable_desktop(found).map(|facts| (found, facts))) {
        Some((found, facts)) => html! {
            tr {
                td { (found.session_id) }
                td { (found.requester) }
                td { (found.asset) }
                td { (text(language, facts.state_key)) }
                td { (facts.opened_at) }
                td { (facts.live_until) }
                td { (facts.closed_at.as_deref().unwrap_or(NO_TIME)) }
            }
        },
        None => html! {
            tr { td colspan=(DESKTOP_COLUMNS) { (text(language, "desktop_unreadable")) } }
        },
    }
}


pub fn desktop_head(language: Language) -> Markup {
    html! {
        thead {
            tr {
                @for key in DESKTOP_FIELD_ROWS.iter() {
                    th { (text(language, key)) }
                }
            }
        }
    }
}


pub fn desktop_page(language: Language, menu: Menu<'_>, list: &DesktopListView, note: Option<&'static str>) -> Markup {
    layout(
        language,
        "title_desktop",
        Some(menu),
        html! {
            h1 { (text(language, "title_desktop")) }
            (done_note(language, note))
            (form_markup(language, menu.csrf, &DESKTOP_FORM, "/remote-desktop/requests", &Form::new()))
            div { (text(language, "desktop_no_link")) }
            @if list.skipped > 0 {
                div class="notice" { (counted_notice(language, "desktop_skipped_one", "desktop_skipped", list.skipped)) }
            }
            @if list.rows.is_empty() {
                div { (text(language, if list.skipped > 0 { "desktop_no_readable" } else { "desktop_empty" })) }
            } @else {
                table {
                    (desktop_head(language))
                    tbody {
                        @for row in &list.rows { (desktop_row(language, row)) }
                    }
                }
            }
            @if let Some(cursor) = &list.next_cursor {
                form method="get" action="/remote-desktop" class="go" {
                    input type="hidden" name="cursor" value=(cursor);
                    button type="submit" { (text(language, "desktop_next")) }
                }
            }
        },
    )
}


/// The answer to a created request: the id is the only handle (pending requests are not listed), and the open form carries it.
pub fn desktop_created_page(language: Language, menu: Menu<'_>, request_id: &str, expires_at: &str) -> Markup {
    layout(
        language,
        "title_desktop",
        Some(menu),
        html! {
            h1 { (text(language, "title_desktop")) }
            div { (text(language, "desktop_created")) " " (request_id) }
            div { (text(language, "desktop_expires")) " " (expires_at) }
            form method="post" action="/remote-desktop/open" {
                input type="hidden" name="csrf" value=(menu.csrf);
                input type="hidden" name="request_id" value=(request_id);
                button type="submit" { (text(language, "desktop_open_submit")) }
            }
            (go("/remote-desktop", text(language, "nav_desktop")))
        },
    )
}


pub const SHELL_COLUMNS: u32 = 7;


pub const SHELL_FIELD_ROWS: [&str; 10] = [
    "col_session",
    "col_requester",
    "col_asset",
    "col_ticket",
    "col_opened_at",
    "col_closed_at",
    "col_close_reason",
    "col_frames",
    "col_hash",
    "col_bytes",
];


/// How a closed row ended: `Some(None)` for an open one, `None` unless every closed part is present and inside its grammar.
pub fn shell_end(view: &ShellSessionView) -> Option<Option<ShellEnd>> {
    match (
        &view.closed_at,
        &view.close_reason,
        view.recording_frames,
        &view.recording_hash,
        view.recording_bytes,
    ) {
        (None, None, None, None, None) => Some(None),
        (Some(closed), Some(reason), Some(frames), Some(hash), Some(bytes)) => window_time(closed)
            .zip(shell_reason_key(reason))
            .filter(|_| frames >= MIN_SHELL_FRAMES && bytes >= 0 && valid_shell_hash(hash))
            .map(|(closed_at, reason_key)| {
                Some(ShellEnd {
                    closed_at,
                    reason_key,
                    frames,
                    hash: hash.clone(),
                    bytes,
                })
            }),
        _ => None,
    }
}


/// `None` unless the four texts are inside the register's grammars, the open time is a UTC year 0 to 9999 and the end is consistent.
pub fn readable_shell(view: &ShellSessionView) -> Option<ShellFacts> {
    let identity = valid_shell_reference(&view.session_id)
        && valid_shell_subject(&view.requester)
        && valid_shell_reference(&view.asset)
        && valid_shell_reference(&view.ticket);
    identity
        .then(|| window_time(&view.opened_at))
        .flatten()
        .zip(shell_end(view))
        .map(|(opened_at, end)| ShellFacts { opened_at, end })
}


pub fn shell_row(language: Language, view: &ShellSessionView) -> Markup {
    match readable_shell(view) {
        Some(facts) => html! {
            tr {
                td { (go(&format!("/remote-shell/{}", encode_asset_id(&view.session_id)), &view.session_id)) }
                td { (view.requester) }
                td { (view.asset) }
                td { (view.ticket) }
                td { (facts.opened_at) }
                @if let Some(end) = &facts.end {
                    td { (end.closed_at) }
                    td { (text(language, end.reason_key)) }
                } @else {
                    td { (NO_TIME) }
                    td { (text(language, "shell_still_open")) }
                }
            }
        },
        None => html! {
            tr { td colspan=(SHELL_COLUMNS) { (text(language, "shell_unreadable")) } }
        },
    }
}


pub fn shell_head(language: Language) -> Markup {
    html! {
        thead {
            tr {
                @for key in SHELL_FIELD_ROWS.iter().take(SHELL_COLUMNS as usize) {
                    th { (text(language, key)) }
                }
            }
        }
    }
}


pub fn shell_filter_form(language: Language, query: &ShellQuery) -> Markup {
    let values = values_of(&[
        ("asset", query.asset.as_deref().unwrap_or("")),
        ("requester", query.requester.as_deref().unwrap_or("")),
        ("open", query.open.unwrap_or("")),
    ]);
    form_markup(language, "", &SHELL_FORM, "/remote-shell", &values)
}


pub fn shell_page(language: Language, menu: Menu<'_>, list: &ShellListView, query: &ShellQuery) -> Markup {
    layout(
        language,
        "title_shell",
        Some(menu),
        html! {
            h1 { (text(language, "title_shell")) }
            (shell_filter_form(language, query))
            @if list.skipped > 0 {
                div class="notice" { (counted_notice(language, "shell_skipped_one", "shell_skipped", list.skipped)) }
            }
            @if list.items.is_empty() {
                div { (text(language, if list.skipped > 0 { "shell_no_readable" } else { "shell_empty" })) }
            } @else {
                table {
                    (shell_head(language))
                    tbody {
                        @for view in &list.items { (shell_row(language, view)) }
                    }
                }
            }
            @if let Some(cursor) = &list.next_cursor {
                form method="get" action="/remote-shell" class="go" {
                    input type="hidden" name="cursor" value=(cursor);
                    @if let Some(asset) = &query.asset {
                        input type="hidden" name="asset" value=(asset);
                    }
                    @if let Some(requester) = &query.requester {
                        input type="hidden" name="requester" value=(requester);
                    }
                    @if let Some(open) = query.open {
                        input type="hidden" name="open" value=(open);
                    }
                    button type="submit" { (text(language, "shell_next")) }
                }
            }
        },
    )
}


pub fn shell_detail_rows(language: Language, view: &ShellSessionView, facts: &ShellFacts) -> Markup {
    let (closed, reason, frames, hash, bytes) = match &facts.end {
        Some(end) => (
            end.closed_at.clone(),
            text(language, end.reason_key).to_owned(),
            end.frames.to_string(),
            end.hash.clone(),
            end.bytes.to_string(),
        ),
        None => (
            NO_TIME.to_owned(),
            text(language, "shell_still_open").to_owned(),
            NO_TIME.to_owned(),
            NO_TIME.to_owned(),
            NO_TIME.to_owned(),
        ),
    };
    let values = [
        view.session_id.clone(),
        view.requester.clone(),
        view.asset.clone(),
        view.ticket.clone(),
        facts.opened_at.clone(),
        closed,
        reason,
        frames,
        hash,
        bytes,
    ];
    html! {
        table {
            tbody {
                @for (key, value) in SHELL_FIELD_ROWS.iter().zip(values.iter()) {
                    tr { th { (text(language, key)) } td { (value) } }
                }
            }
        }
    }
}


pub fn shell_detail_page(language: Language, menu: Menu<'_>, view: &ShellSessionView) -> Markup {
    layout(
        language,
        "title_shell_session",
        Some(menu),
        html! {
            h1 { (text(language, "title_shell_session")) }
            @if let Some(facts) = readable_shell(view) {
                (shell_detail_rows(language, view, &facts))
            } @else {
                div { (text(language, "shell_unreadable")) }
            }
            (go("/remote-shell", text(language, "shell_back")))
        },
    )
}


pub const REPORT_COLUMNS: u32 = 7;


pub const GRC_COLUMNS: u32 = 6;


/// A boolean as the fixed yes or no text.
pub fn yes_no(language: Language, value: bool) -> &'static str {
    text(language, if value { "cert_yes" } else { "cert_no" })
}


/// One row of the grc list: a negative id is the fixed unreadable row, every text goes through `clip_identity`.
pub fn grc_row(language: Language, item: &GrcReportItem) -> Markup {
    if item.id >= 0 {
        html! {
            tr {
                td { (go(&format!("/grc/{}", item.id), &item.id.to_string())) }
                td { (clip_identity(language, &item.framework, MAX_FIELD_CHARS)) }
                td { (item.version) }
                td { (clip_identity(language, &item.generated, MAX_FIELD_CHARS)) }
                td { (item.bytes) }
                td { (format_time(language, item.stored_at)) }
            }
        }
    } else {
        html! { tr { td colspan=(GRC_COLUMNS) { (text(language, "report_unreadable")) } } }
    }
}


/// One row of the backup list: every text goes through `clip_identity`, a time that is not RFC 3339 is shown as such, clipped.
pub fn backup_row(language: Language, item: &BackupItem) -> Markup {
    html! {
        tr {
            td { (clip_identity(language, &item.repository, MAX_FIELD_CHARS)) }
            td { (clip_identity(language, &item.host, MAX_FIELD_CHARS)) }
            td { (clip_identity(language, &item.path, MAX_FIELD_CHARS)) }
            td { (clip_identity(language, &item.outcome, MAX_FIELD_CHARS)) }
            td { (clip_identity(language, item.snapshot_id.as_deref().unwrap_or(""), MAX_FIELD_CHARS)) }
            td { (clip_identity(language, item.snapshot_at.as_deref().unwrap_or(""), MAX_FIELD_CHARS)) }
            td { (clip_identity(language, &item.tested_at, MAX_FIELD_CHARS)) }
            td { (clip_identity(language, item.error_category.as_deref().unwrap_or(""), MAX_FIELD_CHARS)) }
        }
    }
}


pub fn backup_page(language: Language, menu: Menu<'_>, list: &BackupListView) -> Markup {
    layout(
        language,
        "title_backups",
        Some(menu),
        html! {
            h1 { (text(language, "title_backups")) }
            @if list.truncated {
                div class="notice" { (text(language, "backups_truncated")) }
            }
            @if list.items.is_empty() {
                div { (text(language, "backups_empty")) }
            } @else {
                table {
                    thead {
                        tr {
                            th { (text(language, "col_repository")) }
                            th { (text(language, "col_host")) }
                            th { (text(language, "col_path")) }
                            th { (text(language, "col_outcome")) }
                            th { (text(language, "col_snapshot")) }
                            th { (text(language, "col_snapshot_at")) }
                            th { (text(language, "col_tested_at")) }
                            th { (text(language, "col_error_category")) }
                        }
                    }
                    tbody {
                        @for item in &list.items { (backup_row(language, item)) }
                    }
                }
            }
        },
    )
}


pub fn grc_page(language: Language, menu: Menu<'_>, list: &GrcListView, framework: Option<&str>) -> Markup {
    layout(
        language,
        "title_grc",
        Some(menu),
        html! {
            h1 { (text(language, "title_grc")) }
            (form_markup(language, menu.csrf, &REPORT_FORM, "/grc", &values_of(&[("framework", framework.unwrap_or(""))])))
            @if list.items.is_empty() {
                div { (text(language, "report_empty")) }
            } @else {
                table {
                    thead {
                        tr {
                            th { (text(language, "col_report_id")) }
                            th { (text(language, "col_framework")) }
                            th { (text(language, "col_version")) }
                            th { (text(language, "col_generated")) }
                            th { (text(language, "col_report_bytes")) }
                            th { (text(language, "col_stored_at")) }
                        }
                    }
                    tbody {
                        @for item in &list.items { (grc_row(language, item)) }
                    }
                }
            }
        },
    )
}


/// One labelled row of a report page.
pub fn fact_row(language: Language, key: &str, value: &str) -> Markup {
    html! { tr { th { (text(language, key)) } td { (value) } } }
}


pub fn grc_report_page(language: Language, menu: Menu<'_>, report: &GrcReportView) -> Markup {
    layout(
        language,
        "title_grc_report",
        Some(menu),
        html! {
            h1 { (text(language, "title_grc_report")) " " (report.id) }
            table {
                tbody {
                    (fact_row(language, "col_framework", &clip_identity(language, &report.framework, MAX_FIELD_CHARS)))
                    (fact_row(language, "col_version", &report.version.to_string()))
                    (fact_row(language, "col_generated", &clip_identity(language, &report.generated, MAX_FIELD_CHARS)))
                    (fact_row(language, "grc_compliant", &report.counts.compliant.to_string()))
                    (fact_row(language, "grc_partial", &report.counts.partially_compliant.to_string()))
                    (fact_row(language, "grc_non_compliant", &report.counts.non_compliant.to_string()))
                    (fact_row(language, "grc_not_assessable", &report.counts.not_assessable.to_string()))
                    (fact_row(language, "grc_controls", &report.controls.to_string()))
                    (fact_row(language, "grc_gaps", &report.gaps.to_string()))
                    (fact_row(language, "grc_plan", &report.plan.to_string()))
                }
            }
            (go(&format!("/grc/{}/csv", report.id), text(language, "report_csv")))
            (go("/grc", text(language, "report_back_grc")))
        },
    )
}


pub const SLA_COLUMNS: u32 = 6;


/// One row of the SLA list: an id outside the module's grammar is the fixed unreadable row, the definition goes through `clip_identity`.
pub fn sla_row(language: Language, item: &SlaReportItem) -> Markup {
    if valid_sla_report_id(&item.report_id) {
        html! {
            tr {
                td { (go(&format!("/sla/{}", item.report_id), &item.report_id)) }
                td { (clip_identity(language, &item.definition_id, MAX_FIELD_CHARS)) }
                td { (format_time(language, item.period_start)) }
                td { (format_time(language, item.period_end)) }
                td { (item.bytes) }
                td { (format_time(language, item.stored_at)) }
            }
        }
    } else {
        html! { tr { td colspan=(SLA_COLUMNS) { (text(language, "report_unreadable")) } } }
    }
}


pub fn sla_page(language: Language, menu: Menu<'_>, list: &SlaListView) -> Markup {
    layout(
        language,
        "title_sla",
        Some(menu),
        html! {
            h1 { (text(language, "title_sla")) }
            @if list.items.is_empty() {
                div { (text(language, "report_empty")) }
            } @else {
                table {
                    thead {
                        tr {
                            th { (text(language, "col_report_id")) }
                            th { (text(language, "col_definition")) }
                            th { (text(language, "col_period_start")) }
                            th { (text(language, "col_period_end")) }
                            th { (text(language, "col_report_bytes")) }
                            th { (text(language, "col_stored_at")) }
                        }
                    }
                    tbody {
                        @for item in &list.items { (sla_row(language, item)) }
                    }
                }
            }
            @if let Some(cursor) = &list.next_cursor {
                form method="get" action="/sla" class="go" {
                    input type="hidden" name="cursor" value=(cursor);
                    button type="submit" { (text(language, "sla_next")) }
                }
            }
        },
    )
}


/// One service line: every text goes through `clip_identity`, an absent availability is `-`.
pub fn sla_line_row(language: Language, line: &SlaLineView) -> Markup {
    html! {
        tr {
            td { (clip_identity(language, &line.name, MAX_FIELD_CHARS)) }
            td { (clip_identity(language, &line.objective_percent, MAX_FIELD_CHARS)) }
            td { (clip_identity(language, line.availability_percent.as_deref().unwrap_or("-"), MAX_FIELD_CHARS)) }
            td { (line.budget_used_seconds) }
            td { (line.budget_allowed_seconds) }
            td { (line.down_seconds) }
            td { (line.unknown_seconds) }
            td { (clip_identity(language, &line.method, MAX_FIELD_CHARS)) }
        }
    }
}


pub fn sla_report_page(language: Language, menu: Menu<'_>, report: &SlaReportView) -> Markup {
    layout(
        language,
        "title_sla_report",
        Some(menu),
        html! {
            h1 { (text(language, "title_sla_report")) " " (report.id) }
            table {
                tbody {
                    (fact_row(language, "col_period_start", &format_time(language, report.start)))
                    (fact_row(language, "col_period_end", &format_time(language, report.end)))
                    (fact_row(language, "sla_services", &report.totals.services.to_string()))
                    (fact_row(language, "col_budget_used", &report.totals.budget_used_seconds.to_string()))
                    (fact_row(language, "col_down", &report.totals.down_seconds.to_string()))
                    (fact_row(language, "col_unknown", &report.totals.unknown_seconds.to_string()))
                }
            }
            table {
                thead {
                    tr {
                        th { (text(language, "col_name")) }
                        th { (text(language, "col_objective")) }
                        th { (text(language, "col_availability")) }
                        th { (text(language, "col_budget_used")) }
                        th { (text(language, "col_budget_allowed")) }
                        th { (text(language, "col_down")) }
                        th { (text(language, "col_unknown")) }
                        th { (text(language, "col_method")) }
                    }
                }
                tbody {
                    @for line in &report.lines { (sla_line_row(language, line)) }
                }
            }
            (go(&format!("/sla/{}/csv", report.id), text(language, "report_csv")))
            (go("/sla", text(language, "report_back_sla")))
        },
    )
}


pub const PLAYBOOK_COLUMNS: u32 = 7;


/// One row of the playbook run list: an id outside the run grammar is the fixed unreadable row, every other text goes through `clip_identity`.
pub fn playbook_row(language: Language, item: &PlaybookRunItem) -> Markup {
    if valid_id(&item.id) {
        html! {
            tr {
                td { (go(&format!("/playbooks/{}", item.id), &item.id)) }
                td { (clip_identity(language, &item.alert_id, MAX_FIELD_CHARS)) }
                td { (clip_identity(language, &item.playbook, MAX_FIELD_CHARS)) }
                td { (clip_identity(language, &item.mode, MAX_FIELD_CHARS)) }
                td { (clip_identity(language, &item.outcome, MAX_FIELD_CHARS)) }
                td { (item.steps) }
                td { (format_time(language, item.created)) }
            }
        }
    } else {
        html! { tr { td colspan=(PLAYBOOK_COLUMNS) { (text(language, "report_unreadable")) } } }
    }
}


pub fn playbook_page(language: Language, menu: Menu<'_>, list: &PlaybookListView) -> Markup {
    layout(
        language,
        "title_playbooks",
        Some(menu),
        html! {
            h1 { (text(language, "title_playbooks")) }
            @if list.items.is_empty() {
                div { (text(language, "playbook_empty")) }
            } @else {
                table {
                    thead {
                        tr {
                            th { (text(language, "col_run_id")) }
                            th { (text(language, "col_alert")) }
                            th { (text(language, "col_playbook")) }
                            th { (text(language, "col_mode")) }
                            th { (text(language, "col_outcome")) }
                            th { (text(language, "col_steps")) }
                            th { (text(language, "col_created")) }
                        }
                    }
                    tbody {
                        @for item in &list.items { (playbook_row(language, item)) }
                    }
                }
            }
            @if let Some(cursor) = &list.next_cursor {
                form method="get" action="/playbooks" class="go" {
                    input type="hidden" name="cursor" value=(cursor);
                    button type="submit" { (text(language, "playbook_next")) }
                }
            }
        },
    )
}


/// One optional trace text: `clip_identity`, `-` when absent.
pub fn trace_text(language: Language, value: Option<&String>) -> String {
    clip_identity(language, value.map_or("-", String::as_str), MAX_FIELD_CHARS)
}


/// The parameters as `name: kind` lines, then the omitted-events line of an `omitted` element.
pub fn trace_params_cell(language: Language, step: &TraceStepView) -> Markup {
    let omitted = step.events.filter(|_| step.kind.as_deref() == Some(OMITTED_KIND));
    html! {
        @for (name, kind) in step.params.iter().flatten() {
            div { (clip_identity(language, name, MAX_FIELD_CHARS)) ": " (clip_identity(language, kind, MAX_FIELD_CHARS)) }
        }
        @if let Some(count) = omitted {
            div { (counted_notice(language, "playbook_omitted", "playbook_omitted", count)) }
        }
    }
}


/// The `kind` the module gives the element that stands for events it cut.
pub const OMITTED_KIND: &str = "omitted";


/// One trace element: an element that did not decode is the fixed unreadable row, the others still show.
pub fn trace_row(language: Language, step: Option<&TraceStepView>) -> Markup {
    match step {
        Some(found) => html! {
            tr {
                td { (trace_text(language, found.kind.as_ref())) }
                td { (trace_text(language, found.outcome.as_ref())) }
                td { (trace_text(language, found.path.as_ref())) }
                td { (trace_text(language, found.action.as_ref())) }
                td { (trace_text(language, found.connector.as_ref())) }
                td { (trace_text(language, found.step.as_ref())) }
                td { (trace_params_cell(language, found)) }
            }
        },
        None => html! { tr { td colspan=(PLAYBOOK_COLUMNS) { (text(language, "playbook_step_unreadable")) } } },
    }
}


pub fn playbook_trace_table(language: Language, trace: &PlaybookTrace) -> Markup {
    match trace {
        PlaybookTrace::TooLarge(count) => html! {
            div { (text(language, "playbook_trace_large").replace("{count}", &count.to_string())) }
        },
        PlaybookTrace::Steps(steps) => html! {
            table {
                thead {
                    tr {
                        th { (text(language, "col_kind")) }
                        th { (text(language, "col_outcome")) }
                        th { (text(language, "col_path")) }
                        th { (text(language, "col_action")) }
                        th { (text(language, "col_connector")) }
                        th { (text(language, "col_step")) }
                        th { (text(language, "col_params")) }
                    }
                }
                tbody {
                    @for step in steps { (trace_row(language, step.as_ref())) }
                }
            }
        },
    }
}


pub fn playbook_run_page(language: Language, menu: Menu<'_>, view: &PlaybookRunView) -> Markup {
    layout(
        language,
        "title_playbook_run",
        Some(menu),
        html! {
            h1 { (text(language, "title_playbook_run")) " " (view.run.id) }
            table {
                tbody {
                    (fact_row(language, "col_alert", &clip_identity(language, &view.run.alert_id, MAX_FIELD_CHARS)))
                    (fact_row(language, "col_playbook", &clip_identity(language, &view.run.playbook, MAX_FIELD_CHARS)))
                    (fact_row(language, "col_mode", &clip_identity(language, &view.run.mode, MAX_FIELD_CHARS)))
                    (fact_row(language, "col_outcome", &clip_identity(language, &view.run.outcome, MAX_FIELD_CHARS)))
                    (fact_row(language, "col_steps", &view.run.steps.to_string()))
                    (fact_row(language, "col_created", &format_time(language, view.run.created)))
                }
            }
            h2 { (text(language, "playbook_trace")) }
            (playbook_trace_table(language, &view.trace))
            (go("/playbooks", text(language, "playbook_back")))
        },
    )
}


/// One row of the attack-path list: a negative id or a time outside UTC years 0 to 9999 is the fixed unreadable row.
pub fn attack_row(language: Language, item: &AttackReportItem) -> Markup {
    match window_time(&item.generated).filter(|_| item.id >= 0) {
        Some(generated) => html! {
            tr {
                td { (go(&format!("/attack-paths/{}", item.id), &item.id.to_string())) }
                td { (generated) }
                td { (item.bytes) }
                td { (yes_no(language, item.truncated)) }
                td { (yes_no(language, item.budget_reached)) }
                td { (item.unsearched_count) }
                td { (format_time(language, item.stored_at)) }
            }
        },
        None => html! { tr { td colspan=(REPORT_COLUMNS) { (text(language, "report_unreadable")) } } },
    }
}


/// The loud line shown when a stored search did not finish: never read as "no path".
pub fn incomplete_notice(language: Language, truncated: bool, budget_reached: bool, unsearched: bool) -> Markup {
    html! {
        @if truncated || budget_reached || unsearched {
            div class="notice" { (text(language, "attack_incomplete")) }
        }
    }
}


pub fn attack_page(language: Language, menu: Menu<'_>, list: &AttackListView) -> Markup {
    layout(
        language,
        "title_attack",
        Some(menu),
        html! {
            h1 { (text(language, "title_attack")) }
            @if list.items.is_empty() {
                div { (text(language, "report_empty")) }
            } @else {
                table {
                    thead {
                        tr {
                            th { (text(language, "col_report_id")) }
                            th { (text(language, "col_generated")) }
                            th { (text(language, "col_report_bytes")) }
                            th { (text(language, "col_truncated")) }
                            th { (text(language, "col_budget_reached")) }
                            th { (text(language, "col_unsearched")) }
                            th { (text(language, "col_stored_at")) }
                        }
                    }
                    tbody {
                        @for item in &list.items { (attack_row(language, item)) }
                    }
                }
            }
        },
    )
}


pub fn attack_report_page(language: Language, menu: Menu<'_>, report: &AttackReportView) -> Markup {
    layout(
        language,
        "title_attack_report",
        Some(menu),
        html! {
            h1 { (text(language, "title_attack_report")) " " (report.id) }
            (incomplete_notice(language, report.truncated, report.budget_reached, report.unsearched > 0))
            table {
                tbody {
                    (fact_row(language, "col_graph_digest", &clip_identity(language, &report.graph_digest, MAX_FIELD_CHARS)))
                    (fact_row(language, "col_truncated", yes_no(language, report.truncated)))
                    (fact_row(language, "col_budget_reached", yes_no(language, report.budget_reached)))
                    (fact_row(language, "col_unsearched", &report.unsearched.to_string()))
                    (fact_row(language, "attack_paths", &report.paths.to_string()))
                    (fact_row(language, "attack_choke_points", &report.choke_points.to_string()))
                    (fact_row(language, "attack_recommendations", &report.recommendations.to_string()))
                }
            }
            (go("/attack-paths", text(language, "report_back_attack")))
        },
    )
}


pub const DEPLOYMENT_COLUMNS: [&str; 8] = [
    "col_name",
    "deployment_digest",
    "deployment_state_not_issued",
    "deployment_state_issuing",
    "deployment_state_issued",
    "deployment_state_succeeded",
    "deployment_state_failed",
    "deployment_stopped",
];


pub const DEPLOYMENT_DEVICE_COLUMNS: [&str; 3] = ["deployment_device", "col_state", "deployment_reason"];


pub fn head_of(language: Language, keys: &[&str]) -> Markup {
    html! {
        thead { tr { @for key in keys { th { (text(language, key)) } } } }
    }
}


/// The updates; the version to copy is the offered one, and the title of its column says so.
pub const SOFTWARE_UPDATE_COLUMNS: [&str; 4] = ["col_name", "software_installed", "software_offered", "software_security"];


pub const SOFTWARE_PROGRAM_COLUMNS: [&str; 2] = ["col_name", "software_version"];


/// The refusal words of `platform` `software_list.rs` and the text of each; any other word has one fixed text.
pub const SOFTWARE_REFUSALS: [(&str, &str); 4] = [
    ("too_many", "software_too_many"),
    ("too_large", "software_too_large"),
    ("not_read", "software_not_read"),
    ("no_complete_run", "software_no_run"),
];


/// The words of a run that is not shown which the platform makes itself; the others are the outcome words of an agent.
pub const SOFTWARE_FAILURES: [(&str, &str); 3] = [
    ("moved", "software_failed_moved"),
    ("empty", "software_failed_empty"),
    ("other", STOP_UNKNOWN_KEY),
];


/// From two days on, an age is told in days.
const AGE_IN_DAYS_FROM: u64 = 172_800;


const SECONDS_PER_DAY: u64 = 86_400;


/// A text the owner copies into a file that installs as root: anything but the exact plain text is marked as such.
pub fn software_text(language: Language, value: &str) -> Markup {
    let shown = clip_identity(language, value, MAX_FIELD_CHARS);
    let exact = shown == value && value.is_ascii();
    html! {
        (shown)
        @if !exact { " " span class="notice" { "(" (text(language, "software_altered")) ")" } }
    }
}


pub fn software_name(language: Language, row: &SoftwareItemView) -> Markup {
    html! {
        td {
            (software_text(language, &row.name))
            @if row.refused_by_deploy { div class="notice" { (text(language, "software_undeployed")) } }
        }
    }
}


/// Null is "not known by winget": the page never says "no" for a machine that did not.
pub fn software_security(security: Option<bool>) -> &'static str {
    match security {
        Some(true) => "cert_yes",
        Some(false) => "cert_no",
        None => "software_security_unknown",
    }
}


pub fn software_item(language: Language, row: Option<&SoftwareItemView>, columns: usize) -> Markup {
    let version = |value: Option<&String>| {
        value.map_or_else(
            || html! { (text(language, "software_no_version")) },
            |known| software_text(language, known),
        )
    };
    match row {
        Some(found) => html! {
            tr {
                (software_name(language, found))
                td { (version(found.version.as_ref())) }
                @if let Some(offered) = &found.candidate {
                    td { (software_text(language, offered)) }
                    td { (text(language, software_security(found.security))) }
                }
            }
        },
        None => deployment_unreadable(language, columns),
    }
}


/// The word of a run that is not shown; a text that is no outcome word is never repeated.
pub fn software_failure_text(language: Language, word: &str) -> &str {
    match SOFTWARE_FAILURES.iter().find(|(known, _)| *known == word) {
        Some((_, key)) => text(language, key),
        None if valid_outcome_word(word) => word,
        None => text(language, STOP_UNKNOWN_KEY),
    }
}


pub fn software_failure_line(language: Language, failure: &SoftwareFailure) -> String {
    let date = failure
        .at
        .as_deref()
        .map_or_else(|| text(language, "unknown").to_owned(), |at| stored_time(language, at));
    text(language, "software_failed")
        .replace("{date}", &date)
        .replace("{word}", software_failure_text(language, &failure.word))
}


pub fn software_age(language: Language, seconds: u64) -> String {
    if seconds < AGE_IN_DAYS_FROM {
        counted_notice(language, "software_age_hour", "software_age_hours", seconds / SECONDS_PER_HOUR)
    } else {
        text(language, "software_age_days").replace("{count}", &(seconds / SECONDS_PER_DAY).to_string())
    }
}


/// What is not in the table, one line for each cause.
pub fn software_gaps(language: Language, lines: &SoftwareLines) -> Vec<String> {
    [
        (lines.skipped, "software_skipped_one", "software_skipped"),
        (lines.truncated, "software_truncated_one", "software_truncated"),
        (lines.missing, "software_missing_one", "software_missing"),
        (lines.refused, "software_left_out_one", "software_left_out"),
    ]
    .into_iter()
    .filter(|(count, _, _)| *count > 0)
    .map(|(count, one, many)| counted_notice(language, one, many, count))
    .collect()
}


/// "Nothing to update" is a promise: only for an empty list of updates with nothing left out.
pub fn software_empty_key(updates: bool, gaps: &[String]) -> &'static str {
    if updates && gaps.is_empty() {
        "software_nothing"
    } else {
        "software_no_line"
    }
}


pub fn software_table(language: Language, lines: &SoftwareLines, updates: bool) -> Markup {
    let columns: &[&str] = if updates { &SOFTWARE_UPDATE_COLUMNS } else { &SOFTWARE_PROGRAM_COLUMNS };
    let gaps = software_gaps(language, lines);
    html! {
        div { (text(language, "software_run").replace("{date}", &stored_time(language, &lines.run_at))) }
        @if let Some(age) = lines.lists_age_seconds { div { (software_age(language, age)) } }
        @for gap in &gaps { div class="notice" { (gap) } }
        @if lines.rows.is_empty() {
            div { (text(language, software_empty_key(updates, &gaps))) }
        } @else {
            @if !updates { div { (text(language, "software_check_winget")) } }
            table {
                (head_of(language, columns))
                tbody { @for row in &lines.rows { (software_item(language, row.as_ref(), columns.len())) } }
            }
        }
    }
}


pub fn software_refusal(language: Language, word: &str, count: Option<u64>) -> String {
    let key = SOFTWARE_REFUSALS
        .iter()
        .find(|(known, _)| *known == word)
        .map_or("software_refused", |(_, found)| *found);
    let reason = text(language, key);
    count.map_or_else(
        || format!("{reason}."),
        |number| format!("{reason} ({}).", counted_notice(language, "software_line", "software_lines", number)),
    )
}


pub fn software_section(language: Language, kind: &SoftwareKind, updates: bool) -> Markup {
    html! {
        h2 { (text(language, if updates { "software_updates" } else { "software_programs" })) }
        @if let Some(failure) = &kind.failure { div class="notice" { (software_failure_line(language, failure)) } }
        @match &kind.state {
            SoftwareState::NotSent => div { (text(language, "software_not_sent")) },
            SoftwareState::Refused { word, count } => div class="notice" { (software_refusal(language, word, *count)) },
            SoftwareState::Listed(lines) => (software_table(language, lines, updates)),
        }
    }
}


/// The software of one machine, the updates first: no script, and nothing here orders anything.
pub fn software_page(language: Language, menu: Menu<'_>, view: &SoftwareView) -> Markup {
    layout(
        language,
        "title_software",
        Some(menu),
        html! {
            h1 { (text(language, "title_software")) ": " (view.agent) }
            div { (text(language, "software_copy")) " " (go("/deployments", text(language, "title_deployments"))) }
            (software_section(language, &view.updates, true))
            (software_section(language, &view.programs, false))
        },
    )
}


pub fn deployment_unreadable(language: Language, columns: usize) -> Markup {
    html! {
        tr { td colspan=(columns) { (text(language, "deployment_unreadable")) } }
    }
}


pub fn deployment_summary_row(language: Language, line: Option<&DeploymentSummary>) -> Markup {
    match line {
        Some(found) => html! {
            tr {
                td { (go(&format!("/deployments/{}", found.name), &found.name)) }
                td { (found.digest) }
                td { (found.counts.not_issued) }
                td { (found.counts.issuing) }
                td { (found.counts.issued) }
                td { (found.counts.succeeded) }
                td { (found.counts.failed) }
                td { (found.stop_key.map_or(NO_TIME, |key| text(language, key))) }
            }
        },
        None => deployment_unreadable(language, DEPLOYMENT_COLUMNS.len()),
    }
}


pub fn deployments_page(language: Language, menu: Menu<'_>, list: &[Option<DeploymentSummary>]) -> Markup {
    layout(
        language,
        "title_deployments",
        Some(menu),
        html! {
            h1 { (text(language, "title_deployments")) }
            @if list.is_empty() {
                div { (text(language, "deployments_empty")) }
            } @else {
                table {
                    (head_of(language, &DEPLOYMENT_COLUMNS))
                    tbody { @for line in list { (deployment_summary_row(language, line.as_ref())) } }
                }
            }
        },
    )
}


/// A machine the next wave waits for: neither a failure nor a success, and what happens next.
pub fn absent_text(language: Language, seen: &LastSeen) -> String {
    let word = |key: &str| text(language, key);
    let last = match seen {
        LastSeen::At(stored) => format!("{} {}", word("deploy_last_seen"), stored_time(language, stored)),
        LastSeen::Never => word("deploy_seen_never").to_owned(),
        LastSeen::Unread => format!("{} {}", word("deploy_last_seen"), word("unknown")),
    };
    format!("{} ({last}): {}", word("deploy_not_heard"), word("deploy_absent_rest"))
}


/// Whom the next wave waits for; an empty list says nothing, because a stopped, soaking or complete deployment has one too.
pub fn held_line(language: Language, held_by: Option<&[Option<String>]>) -> Markup {
    let unreadable = text(language, "deployment_unreadable");
    let names = held_by.map(|held| {
        held.iter()
            .map(|name| name.as_deref().unwrap_or(unreadable))
            .collect::<Vec<_>>()
            .join(", ")
    });
    html! {
        @match names {
            None => div class="notice" { (text(language, "deploy_presence_unread")) },
            Some(waited) if !waited.is_empty() => div class="notice" { (text(language, "deploy_held_by")) ": " (waited) },
            Some(_) => {}
        }
    }
}


/// Why a machine is where it is: its failure, or that the next wave waits for it while it has no order.
pub fn device_reason(language: Language, found: &DeploymentDevice, held: &BTreeSet<&str>) -> String {
    let absent = found.state_key == NOT_ISSUED_KEY && held.contains(found.device.as_str());
    match &found.reason {
        Some(word) => reason_text(language, word).to_owned(),
        None if absent => absent_text(language, &found.last_seen),
        None => NO_TIME.to_owned(),
    }
}


pub fn deployment_device_row(language: Language, row: Option<&DeploymentDevice>, held: &BTreeSet<&str>) -> Markup {
    match row {
        Some(found) => html! {
            tr {
                td { (clip_identity(language, &found.device, MAX_FIELD_CHARS)) }
                td { (text(language, found.state_key)) }
                td { (device_reason(language, found, held)) }
            }
        },
        None => deployment_unreadable(language, DEPLOYMENT_DEVICE_COLUMNS.len()),
    }
}


/// The two acts on a deployment; without a readable digest, or once it is stopped, there is nothing to confirm and no Advance.
pub fn deployment_forms(language: Language, csrf: &str, detail: &DeploymentDetail) -> Markup {
    let name = clip_identity(language, &detail.name, MAX_FIELD_CHARS);
    html! {
        @if let Some(digest) = detail.digest.as_ref().filter(|_| detail.stop_key.is_none()) {
            div { (text(language, "deploy_rollback_note")) }
            form method="post" action="/step-up/deployment" {
                input type="hidden" name="csrf" value=(csrf);
                input type="hidden" name="name" value=(name);
                input type="hidden" name="digest" value=(digest);
                button type="submit" { (text(language, "deploy_advance")) }
            }
        }
        form method="post" action=(format!("/deployments/{name}/refresh")) {
            input type="hidden" name="csrf" value=(csrf);
            button type="submit" { (text(language, "deploy_refresh")) }
        }
    }
}


pub fn moved_row(language: Language, line: Option<&MachineLine>) -> Markup {
    match line {
        Some(found) => html! {
            tr {
                td { (found.device) }
                td { (found.reason.as_ref().map_or(NO_TIME, |word| issue_text(language, word))) }
            }
        },
        None => deployment_unreadable(language, MOVED_COLUMNS.len()),
    }
}


pub const MOVED_COLUMNS: [&str; 2] = ["deployment_device", "deployment_reason"];


/// What one advance or refresh did, drawn once from its answer: the counts, why nothing more was ordered, then each machine.
pub fn move_page(language: Language, menu: Menu<'_>, title: &'static str, name: &str, report: &MoveReport) -> Markup {
    let sizes = report.groups.iter().map(|(key, lines)| (*key, lines.len().to_string()));
    let counts = report.counts.iter().map(|(key, count)| (*key, count.to_string()));
    layout(
        language,
        title,
        Some(menu),
        html! {
            h1 { (text(language, title)) " " (name) }
            @if let Some(word) = &report.stopped {
                div class="notice" {
                    (text(language, "deploy_halted")) ": " (halt_text(language, word))
                    @if let Some(machine) = &report.stopped_by {
                        " (" (if valid_device(machine) { machine } else { text(language, "deployment_unreadable") }) ")"
                    }
                }
            }
            table { tbody { @for (key, count) in sizes.chain(counts) { tr { th { (text(language, key)) } td { (count) } } } } }
            @for (key, lines) in report.groups.iter().filter(|(_, lines)| !lines.is_empty()) {
                h2 { (text(language, key)) }
                @if *key == ABSENT_KEY { div { (text(language, "deploy_absent_note")) } }
                table {
                    (head_of(language, &MOVED_COLUMNS))
                    tbody { @for line in lines { (moved_row(language, line.as_ref())) } }
                }
            }
            div { (text(language, "deploy_result_note")) }
            (go(&format!("/deployments/{name}"), text(language, "deploy_open")))
        },
    )
}


/// One deployment and its waves in file order, then its forms: no script; every text of the reply is clipped and escaped.
pub fn deployment_page(language: Language, menu: Menu<'_>, detail: &DeploymentDetail) -> Markup {
    let identity = |value: &str| clip_identity(language, value, MAX_FIELD_CHARS);
    let held: BTreeSet<&str> = detail.held_by.iter().flatten().flatten().map(String::as_str).collect();
    layout(
        language,
        "title_deployment",
        Some(menu),
        html! {
            h1 { (text(language, "title_deployment")) " " (identity(&detail.name)) }
            @if let Some(key) = detail.stop_key {
                div class="notice" { (text(language, "deployment_stopped")) ": " (text(language, key)) }
            }
            (held_line(language, detail.held_by.as_deref()))
            table {
                tbody {
                    tr { th { (text(language, "deployment_digest")) } td { (detail.digest.as_deref().map_or(text(language, "deployment_no_digest").to_owned(), digest_prefix)) } }
                    tr { th { (text(language, "deployment_manager")) } td { (identity(&detail.manager)) } }
                    tr { th { (text(language, "col_package")) } td { (identity(&detail.package)) } }
                    tr { th { (text(language, "col_version")) } td { (identity(&detail.version)) } }
                    tr { th { (text(language, "deployment_service")) } td { (optional_identity(language, detail.service.as_ref())) } }
                    tr { th { (text(language, "deployment_settle")) } td { (detail.settle_seconds) } }
                    tr { th { (text(language, "deployment_stop_after")) } td { (detail.stop_after_failures) } }
                }
            }
            @for (index, wave) in detail.waves.iter().enumerate() {
                h2 { (text(language, "deployment_wave")) " " (index + 1) }
                div { (text(language, "deployment_soak")) ": " (wave.soak_seconds) }
                table {
                    (head_of(language, &DEPLOYMENT_DEVICE_COLUMNS))
                    tbody { @for row in &wave.devices { (deployment_device_row(language, row.as_ref(), &held)) } }
                }
                @for key in wave_advice(&detail.manager, wave) {
                    div class="notice" { (text(language, key)) " " (text(language, "deployment_advice_again")) }
                }
            }
            (deployment_forms(language, menu.csrf, detail))
            (go("/deployments", text(language, "deployment_back")))
        },
    )
}
