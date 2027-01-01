use crate::deployments::{is_read_path, read_refusal_failure};
use crate::error::{unavailable, ApiFailure, MAX_WORKSTATIONS};
use crate::model::{
    AgentsReplyView, Alert, AlertDetailView, AlertLinkPageView, AlertPage, ApiClient, AssetDetailView, AssetPageView, AssetSummaryView,
    AttackBodyScan, AttackListView, AttackReportView, BackupListView, CaseDetailView, CasePageView, CertDetailView, CertListView, DesktopListView,
    DesktopListWire, DesktopRowView, DhcpQuery, EventsPageView, EventsQuery, EventsSearch, FindingsView, GrcBodyScan, GrcListView, GrcReportView,
    GroupListView, HeardAgent, Heartbeats, HostCell, HostOs, HostRow, HostSeen, HostVersion, HostsView, InterfacesCell, LastMetric, ListLook,
    LookDate, LookupView, MachineRow, MachineView, MachinesTable, MachinesView, NetworkDetail, NetworkHostRow, NetworkListing, NetworkRow,
    NetworkSeen, NetworkView, NewObservable, NewStatusIncident, ObservableListView, OncallAction, OncallAlertView, OncallListView, PlaybookListView,
    PlaybookRunItem, PlaybookRunScan, PlaybookRunView, PlaybookTrace, PostureView, RiskDetailView, RiskListView, SeriesPointView, SeriesReplyView,
    ShellListView, ShellQuery, ShellSessionView, SlaBodyScan, SlaListView, SlaReportView, SoftwareFailure, SoftwareItemView, SoftwareKind,
    SoftwareLines, SoftwareReplyScan, SoftwareScan, SoftwareState, SoftwareView, StateAssetView, StateListView, StatusIncidentView, SystemCell,
    SystemEnd, SystemView, TraceStepView, TrafficCell, VulnAssetView, VulnCell, VulnListView, WorkstationRow, WorkstationsView,
};
use crate::strings::checked_triage_status;
use data_encoding::{BASE64URL_NOPAD, HEXLOWER};
use ecs_normalise::suricata::{clean_identity, is_unsafe, MAX_FIELD_CHARS};
use reqwest::header::{HeaderName, HeaderValue, CONTENT_TYPE};
use reqwest::{Method, Response, StatusCode};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Deserializer};
use serde_json::json;
use serde_json::value::RawValue;
use siem_ingest::identity::{is_agent_id, MAX_AGENT_ID_BYTES};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;
use time::format_description::well_known::Rfc3339;
use time::{OffsetDateTime, UtcOffset};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::{timeout_at, Instant};
use unicode_bidi::{BidiInfo, Level};
use unicode_normalization::is_nfc;
use url::form_urlencoded::{byte_serialize, Serializer};


pub const MAX_BODY_BYTES: usize = 1_048_576;


pub const MAX_BODY_READS: usize = 32_768;


pub const MAX_ITEMS: usize = 100;


/// The page size asked of `GET /cases/{id}/alerts` and the most items accepted back.
pub const LINKS_LIMIT: usize = 50;


pub const MAX_TOKEN_BYTES: usize = 4096;


pub const MAX_CURSOR_CHARS: usize = 512;


pub const MAX_ASSET_ID_BYTES: usize = 512;


pub const MAX_ASSET_CURSOR_CHARS: usize = 768;


pub const MAX_ASSET_KEYS: usize = 64;


pub const MAX_ASSET_ATTRIBUTES: usize = 500;


pub const RISK_KINDS: [&str; 2] = ["host", "user"];


pub const RISK_LIMIT: u32 = 100;


pub const MAX_RISK_ENTITIES: usize = 500;


pub const MAX_RISK_VALUE: u64 = 100;


pub const CERT_LIMIT: u32 = 100;


pub const MAX_CERT_CURSOR_CHARS: usize = 85;


pub const MAX_CERT_SIGHTINGS: usize = 500;


pub const SECONDS_PER_DAY: i64 = 86_400;


pub const CERT_FILTERS: [&str; 3] = ["all", "30", "90"];


pub const ID_LENGTH: usize = 64;


pub const MAX_CASE_ID_CHARS: usize = 128;


pub const MAX_COMMENT_CHARS: usize = 8_192;


/// The alerts module's `MAX_NOTE_CHARS`: change both together.
pub const MAX_NOTE_CHARS: usize = 2_048;


pub const CONFLICT_CODES: [(&str, &str); 7] = [
    ("transition_not_allowed", "error_transition_not_allowed"),
    ("resolution_required", "error_resolution_required"),
    ("case_changed", "error_case_changed"),
    ("full", "error_comment_full"),
    ("run_changed", RUN_CHANGED_KEY),
    ("triage_changed", "error_triage_changed"),
    ("alerts_full", "error_alerts_full"),
];


/// The on-call API's generic 409 code, mapped only on its own routes: other modules send `conflict` too.
pub const ONCALL_CONFLICT_CODE: (&str, &str) = ("conflict", "error_oncall_changed");


/// The path prefix of the on-call API routes.
pub const ONCALL_PATH_PREFIX: &str = "oncall/";


/// The text key of the posture API's 409 `run_changed`.
pub const RUN_CHANGED_KEY: &str = "error_run_changed";


pub const UNREADABLE_CODE: &str = "unreadable_alert";


/// The events API's `422` code when ClickHouse stopped the read at a limit.
pub const READ_LIMIT_CODE: &str = "read_limit";


pub const FORWARDED: HeaderName = HeaderName::from_static("forwarded");


pub const JSON_TYPE: HeaderValue = HeaderValue::from_static("application/json");


#[derive(Debug, Deserialize)]
pub struct TokenReply {
    pub token: String,
}


#[derive(Debug, Deserialize)]
pub struct ErrorDetail {
    pub code: String,
}


#[derive(Debug, Deserialize)]
pub struct ErrorEnvelope {
    pub error: ErrorDetail,
}


pub fn valid_id(id: &str) -> bool {
    id.len() == ID_LENGTH && id.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}


/// A case id that may become a link or an API path: ASCII alphanumeric first, then alphanumerics and `._-`, at most 128 characters.
pub fn valid_case_id(id: &str) -> bool {
    id.len() <= MAX_CASE_ID_CHARS
        && id.bytes().next().is_some_and(|first| first.is_ascii_alphanumeric())
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'_' || byte == b'-')
}


/// The opaque cursor alphabet of the API contract: URL-safe base64.
pub fn valid_cursor(cursor: &str) -> bool {
    !cursor.is_empty()
        && cursor.len() <= MAX_CURSOR_CHARS
        && cursor
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_' || byte == b'=')
}


pub fn valid_token(token: &str) -> bool {
    !token.is_empty() && token.len() <= MAX_TOKEN_BYTES && token.bytes().all(|byte| byte.is_ascii_graphic())
}


pub fn classify(status: StatusCode) -> Result<(), ApiFailure> {
    match status {
        success if success.is_success() => Ok(()),
        StatusCode::BAD_REQUEST => Err(ApiFailure::BadRequest),
        StatusCode::UNAUTHORIZED => Err(ApiFailure::Unauthorized),
        StatusCode::FORBIDDEN => Err(ApiFailure::Forbidden),
        StatusCode::NOT_FOUND => Err(ApiFailure::NotFound),
        StatusCode::TOO_MANY_REQUESTS => Err(ApiFailure::Throttled),
        other => Err(ApiFailure::Status(other.as_u16())),
    }
}


/// Reads at most `limit` bytes in at most `MAX_BODY_READS` chunks (sized for `GROUPS_BODY_LIMIT`); anything longer is refused, never cut.
pub async fn read_capped(mut response: Response, limit: usize) -> Result<Vec<u8>, ApiFailure> {
    let mut body = Vec::new();
    let mut finished = false;
    let mut reads = usize::MIN;
    while !finished && reads < MAX_BODY_READS && body.len() <= limit {
        let chunk = response.chunk().await.map_err(unavailable)?;
        finished = chunk.is_none();
        chunk.iter().for_each(|piece| body.extend_from_slice(piece));
        reads += 1;
    }
    if finished {
        Ok(body)
    } else {
        Err(ApiFailure::TooLarge)
    }
}


/// The `Forwarded` element the API reads from a trusted forwarder: an IPv4 literal, or a quoted bracketed IPv6 literal.
pub fn forwarded_value(source: IpAddr) -> String {
    match source.to_canonical() {
        IpAddr::V4(address) => format!("for={address}"),
        IpAddr::V6(address) => format!("for=\"[{address}]\""),
    }
}


pub fn header_from_text(text: &str) -> Result<HeaderValue, ApiFailure> {
    HeaderValue::from_str(text).map_err(|_invalid| ApiFailure::Malformed("forwarded address"))
}


/// A slot of `permits` before the instant `until`; a closed or exhausted semaphore is `Throttled`.
pub async fn acquire(permits: &Arc<Semaphore>, until: Instant) -> Result<OwnedSemaphorePermit, ApiFailure> {
    timeout_at(until, permits.clone().acquire_owned())
        .await
        .map_err(|_elapsed| ApiFailure::Throttled)?
        .map_err(|_closed| ApiFailure::Throttled)
}


/// One bounded pool of calls: the wait for a slot and the request share the deadline, and the slot is held until the body is read.
pub async fn call(
    client: &ApiClient,
    source: IpAddr,
    method: Method,
    path: &str,
    token: Option<&SecretString>,
    body: Option<String>,
) -> Result<Vec<u8>, ApiFailure> {
    call_until(client, Instant::now() + client.deadline, source, method, path, token, body).await
}


/// `call` with a body cap of its own, for a route whose worst-case reply is above `MAX_BODY_BYTES`.
pub async fn call_limited(client: &ApiClient, source: IpAddr, path: &str, token: &SecretString, limit: usize) -> Result<Vec<u8>, ApiFailure> {
    let window = CallWindow {
        until: Instant::now() + client.deadline,
        limit,
    };
    call_window(client, &window, source, Method::GET, path, Some(token), None).await
}


/// The shared deadline of one operation and the most bytes one reply may hold.
pub struct CallWindow {
    pub until: Instant,
    pub limit: usize,
}


/// `call` against an instant computed once by the caller, so several waits of one operation share one deadline.
pub async fn call_until(
    client: &ApiClient,
    until: Instant,
    source: IpAddr,
    method: Method,
    path: &str,
    token: Option<&SecretString>,
    body: Option<String>,
) -> Result<Vec<u8>, ApiFailure> {
    let window = CallWindow {
        until,
        limit: MAX_BODY_BYTES,
    };
    call_window(client, &window, source, method, path, token, body).await
}


/// Why a call has no answer: refused here before anything was sent, or by the transport.
#[derive(Debug)]
pub enum CallStart {
    Early(ApiFailure),
    Send(reqwest::Error),
}


pub fn start_failure(failure: CallStart) -> ApiFailure {
    match failure {
        CallStart::Early(refused) => refused,
        CallStart::Send(error) => unavailable(error),
    }
}


/// The slot and the answer, its body still unread; the slot is held as long as the caller keeps it.
pub async fn start_call(
    client: &ApiClient,
    window: &CallWindow,
    source: IpAddr,
    method: Method,
    path: &str,
    token: Option<&SecretString>,
    body: Option<String>,
) -> Result<(OwnedSemaphorePermit, Response), CallStart> {
    let permit = acquire(&client.permits, window.until).await.map_err(CallStart::Early)?;
    let forwarded = header_from_text(&forwarded_value(source)).map_err(CallStart::Early)?;
    let mut request = client
        .http
        .request(method, format!("{}{path}", client.base))
        .timeout(window.until.saturating_duration_since(Instant::now()))
        .header(FORWARDED, forwarded);
    request = token.iter().fold(request, |pending, secret| pending.bearer_auth(secret.expose_secret()));
    request = body
        .into_iter()
        .fold(request, |pending, text| pending.header(CONTENT_TYPE, JSON_TYPE).body(text));
    let response = request.send().await.map_err(CallStart::Send)?;
    Ok((permit, response))
}


/// `call_until` with the reply cap of the window.
pub async fn call_window(
    client: &ApiClient,
    window: &CallWindow,
    source: IpAddr,
    method: Method,
    path: &str,
    token: Option<&SecretString>,
    body: Option<String>,
) -> Result<Vec<u8>, ApiFailure> {
    let limit = window.limit;
    let (_permit, response) = start_call(client, window, source, method, path, token, body)
        .await
        .map_err(start_failure)?;
    match response.status() {
        StatusCode::CONFLICT => Err(conflict_failure_for(path, &read_capped(response, limit).await?)),
        StatusCode::UNPROCESSABLE_ENTITY => Err(unreadable_failure(&read_capped(response, limit).await?)),
        refused @ (StatusCode::FORBIDDEN | StatusCode::SERVICE_UNAVAILABLE) if path == DESKTOP_OPEN_PATH => {
            Err(open_refusal_failure(refused, &read_capped(response, limit).await?))
        }
        StatusCode::SERVICE_UNAVAILABLE if is_read_path(path) => Err(read_refusal_failure(&read_capped(response, limit).await?)),
        status => {
            classify(status)?;
            read_capped(response, limit).await
        }
    }
}


/// `conflict_failure`, plus the on-call generic code on the on-call routes only.
pub fn conflict_failure_for(path: &str, body: &[u8]) -> ApiFailure {
    let oncall = path.starts_with(ONCALL_PATH_PREFIX)
        && serde_json::from_slice::<ErrorEnvelope>(body).is_ok_and(|envelope| envelope.error.code == ONCALL_CONFLICT_CODE.0);
    if oncall {
        ApiFailure::Conflict(ONCALL_CONFLICT_CODE.1)
    } else {
        conflict_failure(body)
    }
}


/// A `409` is one of the fixed codes of the cases module, kept as the key of our own text; anything else is a plain status.
pub fn conflict_failure(body: &[u8]) -> ApiFailure {
    serde_json::from_slice::<ErrorEnvelope>(body)
        .ok()
        .and_then(|envelope| {
            CONFLICT_CODES
                .iter()
                .find(|(code, _)| *code == envelope.error.code)
                .map(|(_, key)| ApiFailure::Conflict(key))
        })
        .unwrap_or(ApiFailure::Status(StatusCode::CONFLICT.as_u16()))
}


/// A `422` is "unreadable" or "read limit" only with a fixed code of the on-call or events API; any other code or body is a plain status.
pub fn unreadable_failure(body: &[u8]) -> ApiFailure {
    let code = serde_json::from_slice::<ErrorEnvelope>(body).ok().map(|envelope| envelope.error.code);
    match code.as_deref() {
        Some(UNREADABLE_CODE) => ApiFailure::Unreadable,
        Some(READ_LIMIT_CODE) => ApiFailure::ReadLimit,
        _ => ApiFailure::Status(StatusCode::UNPROCESSABLE_ENTITY.as_u16()),
    }
}


/// The platform's `CEILING_MAX_DURATION_SECONDS`, twelve hours: no limit of a terminal is above it.
pub const TERMINAL_SECONDS_MAX: u32 = 43_200;


/// 32 bytes in unpadded base64url: the platform's `TICKET_CHARS`.
pub const ATTACH_TICKET_CHARS: usize = 43;


/// The last character carries four bits: any other one leaves bits that the platform refuses.
pub const ATTACH_TICKET_LAST: &str = "AEIMQUYcgkosw048";


/// The 201 of `POST /remote-shell/sessions`; its ticket opens a shell and is a secret from the parse on.
#[derive(Debug, Deserialize)]
pub struct OpenedTerminal {
    pub session_id: String,
    #[serde(deserialize_with = "secret_text")]
    pub attach_ticket: SecretString,
    pub max_seconds: u32,
    pub idle_seconds: u32,
}


pub fn secret_text<'de, Input: Deserializer<'de>>(input: Input) -> Result<SecretString, Input::Error> {
    String::deserialize(input).map(SecretString::from)
}


/// The platform's `ticket_digest`, without a decoded copy of the secret.
pub fn valid_attach_ticket(ticket: &str) -> bool {
    ticket.len() == ATTACH_TICKET_CHARS
        && ticket.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        && ticket.chars().next_back().is_some_and(|last| ATTACH_TICKET_LAST.contains(last))
}


/// The answer must be about the request that was sent, with a ticket and limits that the platform can give.
pub fn opened_terminal(bytes: &[u8], request_id: &str) -> Result<OpenedTerminal, ApiFailure> {
    let opened: OpenedTerminal = serde_json::from_slice(bytes)?;
    let limits = 1..=TERMINAL_SECONDS_MAX;
    if opened.session_id != request_id {
        Err(ApiFailure::Malformed("terminal session"))
    } else if !valid_attach_ticket(opened.attach_ticket.expose_secret()) {
        Err(ApiFailure::Malformed("terminal ticket"))
    } else if limits.contains(&opened.max_seconds) && limits.contains(&opened.idle_seconds) {
        Ok(opened)
    } else {
        Err(ApiFailure::Malformed("terminal limits"))
    }
}


/// `POST /auth/login`: the token goes straight into a secret and nothing of the answer is kept otherwise; logins hold at most half of the pool.
pub async fn login(client: &ApiClient, source: IpAddr, username: &str, password: &str, totp_code: Option<&str>) -> Result<SecretString, ApiFailure> {
    let until = Instant::now() + client.deadline;
    let _slot = acquire(&client.login_permits, until).await?;
    let body = json!({ "username": username, "password": password, "totp_code": totp_code }).to_string();
    let bytes = call_until(client, until, source, Method::POST, "auth/login", None, Some(body)).await?;
    let reply: TokenReply = serde_json::from_slice(&bytes)?;
    if valid_token(&reply.token) {
        Ok(SecretString::from(reply.token))
    } else {
        Err(ApiFailure::Malformed("token"))
    }
}


pub async fn logout(client: &ApiClient, source: IpAddr, token: &SecretString) -> Result<(), ApiFailure> {
    call(client, source, Method::POST, "auth/logout", Some(token), None)
        .await
        .map(|_ignored| ())
}


pub fn check_alert(alert: &Alert) -> Result<(), ApiFailure> {
    if valid_id(&alert.id) {
        Ok(())
    } else {
        Err(ApiFailure::Malformed("alert id"))
    }
}


pub fn check_page(page: &AlertPage) -> Result<(), ApiFailure> {
    if page.items.len() > MAX_ITEMS {
        Err(ApiFailure::Malformed("too many items"))
    } else if page.next_cursor.as_deref().is_some_and(|cursor| !valid_cursor(cursor)) {
        Err(ApiFailure::Malformed("cursor"))
    } else {
        page.items.iter().try_for_each(check_alert)
    }
}


pub fn alerts_path(cursor: Option<&str>, limit: Option<u32>) -> String {
    let mut query = Serializer::new(String::new());
    cursor.iter().for_each(|value| {
        query.append_pair("cursor", value);
    });
    limit.iter().for_each(|value| {
        query.append_pair("limit", &value.to_string());
    });
    format!("alerts?{}", query.finish())
}


pub async fn list_alerts(
    client: &ApiClient,
    source: IpAddr,
    token: &SecretString,
    cursor: Option<&str>,
    limit: Option<u32>,
) -> Result<AlertPage, ApiFailure> {
    let bytes = call(client, source, Method::GET, &alerts_path(cursor, limit), Some(token), None).await?;
    let page: AlertPage = serde_json::from_slice(&bytes)?;
    check_page(&page).map(|()| page)
}


/// An identifier that is not 64 lower-case hex digits is a missing alert without any call; a triage outside the fixed statuses is a malformed answer.
pub async fn get_alert(client: &ApiClient, source: IpAddr, token: &SecretString, id: &str) -> Result<AlertDetailView, ApiFailure> {
    if valid_id(id) {
        let bytes = call(client, source, Method::GET, &format!("alerts/{id}"), Some(token), None).await?;
        let detail: AlertDetailView = serde_json::from_slice(&bytes)?;
        if detail.alert.id != id {
            Err(ApiFailure::Malformed("alert id differs"))
        } else if detail
            .triage
            .as_ref()
            .is_some_and(|triage| checked_triage_status(&triage.status).is_none() || triage.version < 1)
        {
            Err(ApiFailure::Malformed("triage"))
        } else {
            Ok(detail)
        }
    } else {
        Err(ApiFailure::NotFound)
    }
}


/// `POST /alerts/{id}/triage`: the id is checked first, the status comes from the fixed table; nothing of the answer is kept.
pub async fn post_alert_triage(
    client: &ApiClient,
    source: IpAddr,
    token: &SecretString,
    id: &str,
    status: &str,
    note: Option<&str>,
    version: Option<i64>,
) -> Result<(), ApiFailure> {
    if valid_id(id) {
        let mut fields = serde_json::Map::new();
        fields.insert("status".to_owned(), json!(status));
        note.iter().for_each(|text| {
            fields.insert("note".to_owned(), json!(text));
        });
        version.iter().for_each(|read| {
            fields.insert("version".to_owned(), json!(read));
        });
        let body = serde_json::Value::Object(fields).to_string();
        call(client, source, Method::POST, &format!("alerts/{id}/triage"), Some(token), Some(body))
            .await
            .map(|_ignored| ())
    } else {
        Err(ApiFailure::NotFound)
    }
}


/// An asset id may become a link and an API path: 1 to 512 bytes, never a dot segment, in NFC, and it must render as itself (no unsafe character, no space twin, no right-to-left letter).
pub fn valid_asset_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_ASSET_ID_BYTES
        && id != "."
        && id != ".."
        && id.chars().all(|character| !is_unsafe(character))
        && !id.starts_with(|character: char| character.is_ascii_whitespace())
        && !id.ends_with(|character: char| character.is_ascii_whitespace())
        && !id.contains("  ")
        && !id.split_once(':').is_some_and(|(_, value)| value.starts_with(' '))
        && id.split(' ').all(unchanged_by_clean_identity)
        && is_nfc(id)
        && displays_left_to_right(id)
}


/// In a left-to-right paragraph every level stays 0 unless a letter of bidi class R, AL or AN is present, which the display algorithm reorders.
pub fn displays_left_to_right(id: &str) -> bool {
    BidiInfo::new(id, Some(Level::ltr())).levels.iter().all(|level| *level == Level::ltr())
}


/// `clean_identity` cuts at `MAX_FIELD_CHARS`, so a space-free token is checked in chunks of that size.
pub fn unchanged_by_clean_identity(token: &str) -> bool {
    let characters: Vec<char> = token.chars().collect();
    characters.chunks(MAX_FIELD_CHARS).all(|chunk| {
        let piece: String = chunk.iter().collect();
        clean_identity(&piece) == piece
    })
}


/// The cursor of the CMDB: URL-safe base64 of an id, so up to 768 characters.
pub fn valid_asset_cursor(cursor: &str) -> bool {
    !cursor.is_empty()
        && cursor.len() <= MAX_ASSET_CURSOR_CHARS
        && cursor
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_' || byte == b'=')
}


/// The id as one path segment: every byte outside ASCII alphanumerics and `*-._` is percent-encoded (the form encoder's `+` for a space is rewritten, a real `+` is `%2B`).
pub fn encode_asset_id(id: &str) -> String {
    byte_serialize(id.as_bytes()).collect::<String>().replace('+', "%20")
}


pub fn check_asset_page(page: &AssetPageView) -> Result<(), ApiFailure> {
    if page.items.len() > MAX_ITEMS {
        Err(ApiFailure::Malformed("too many items"))
    } else if page.next_cursor.as_deref().is_some_and(|cursor| !valid_asset_cursor(cursor)) {
        Err(ApiFailure::Malformed("cursor"))
    } else {
        Ok(())
    }
}


pub fn check_asset_detail(asset: &AssetDetailView, id: &str) -> Result<(), ApiFailure> {
    if asset.summary.id != id {
        Err(ApiFailure::Malformed("asset id differs"))
    } else if asset.keys.len() > MAX_ASSET_KEYS || asset.attributes.len() > MAX_ASSET_ATTRIBUTES {
        Err(ApiFailure::Malformed("too many entries"))
    } else {
        Ok(())
    }
}


pub fn assets_path(cursor: Option<&str>, limit: Option<u32>) -> String {
    let mut query = Serializer::new(String::new());
    cursor.iter().for_each(|value| {
        query.append_pair("cursor", value);
    });
    limit.iter().for_each(|value| {
        query.append_pair("limit", &value.to_string());
    });
    format!("assets?{}", query.finish())
}


pub async fn list_assets(
    client: &ApiClient,
    source: IpAddr,
    token: &SecretString,
    cursor: Option<&str>,
    limit: Option<u32>,
) -> Result<AssetPageView, ApiFailure> {
    let bytes = call(client, source, Method::GET, &assets_path(cursor, limit), Some(token), None).await?;
    let page: AssetPageView = serde_json::from_slice(&bytes)?;
    check_asset_page(&page).map(|()| page)
}


/// An identifier outside the asset grammar is a missing asset without any call; the path holds the encoded id only.
pub async fn get_asset(client: &ApiClient, source: IpAddr, token: &SecretString, id: &str) -> Result<AssetDetailView, ApiFailure> {
    if valid_asset_id(id) {
        let path = format!("assets/{}", encode_asset_id(id));
        let bytes = call(client, source, Method::GET, &path, Some(token), None).await?;
        let asset: AssetDetailView = serde_json::from_slice(&bytes)?;
        check_asset_detail(&asset, id).map(|()| asset)
    } else {
        Err(ApiFailure::NotFound)
    }
}


/// The CMDB id of an agent host is `name:agent:<agent id>`, and the agent id is the `host.id` label of its metrics.
pub const HOST_ASSET_PREFIX: &str = "name:agent:";


pub const HOST_LABEL: &str = "host.id";


pub const HOST_ROOT_MOUNT: &str = "mountpoint=/";


/// The `mountpoint` label the Windows agent writes for the system drive (`agent-windows` `drive_root`).
pub const HOST_WINDOWS_MOUNT: &str = "mountpoint=C:\\";


/// The CMDB attribute that holds the agent's operating system type.
pub const OS_ATTRIBUTE: &str = "host.os.type";


/// The CMDB attribute that holds the time of a metric, written once an hour at most (`metrics-ingest` `LAST_SEEN`).
pub const METRIC_ATTRIBUTE: &str = "agent.last_seen";


/// The CMDB kind word of a workstation.
pub const WORKSTATION_KIND: &str = "workstation";


pub const AGENTS_PATH: &str = "agents";


/// The own limit of the read of the heartbeats, inside the page's deadline.
pub const AGENTS_WAIT: Duration = Duration::from_secs(2);


/// The most machines the platform lists (`platform` `MAX_LISTED_AGENTS`); a longer reply is refused.
pub const MAX_AGENTS: usize = 1_000;


/// One asset read, five series reads and one vulnerability read per workstation row.
pub const WORKSTATION_CALLS_PER_ROW: usize = 7;


/// The words of the reads that gave nothing: English in a log, turned into the language of the page by `word_text`.
pub const HOST_WORD_OS_UNKNOWN: &str = "os unknown";


pub const HOST_WORD_NOT_SCANNED: &str = "not scanned";


/// One deadline for every read of one hosts, workstations or network page.
pub const HOSTS_DEADLINE: Duration = Duration::from_secs(10);


pub const HOSTS_WINDOW_SECONDS: u64 = 900;


pub const HOSTS_CPU_STEP_SECONDS: u64 = 60;


/// A 900 second window holds at most 16 buckets of 60 seconds; a longer reply is refused.
pub const HOSTS_MAX_POINTS: usize = 16;


pub const HOST_WORD_BUSY: &str = "busy";


pub const HOST_WORD_UNAVAILABLE: &str = "unavailable";


pub const HOST_WORD_BOUND: &str = "bound";


pub const HOST_WORD_FORBIDDEN: &str = "forbidden";


pub const HOST_WORD_TIMEOUT: &str = "timeout";


pub const HOST_STOP_WORDS: [&str; 3] = [HOST_WORD_BUSY, HOST_WORD_FORBIDDEN, HOST_WORD_TIMEOUT];


const PERCENT: f64 = 100.0;


const RATIO_MAX: f64 = 1.0;


const RATIO_MIN: f64 = 0.0;


/// The aggregates of `GET /metrics/series` the pages ask for (`metric-alerts` `aggregate_of_name`).
pub const AGGREGATE_AVG: &str = "avg";


pub const AGGREGATE_MIN: &str = "min";


pub const AGGREGATE_MAX: &str = "max";


/// A series a page reads: the metric, the aggregate, the window and bucket in seconds and the `mountpoint` label to ask for, if any.
pub struct SeriesRead {
    pub metric: &'static str,
    pub aggregate: &'static str,
    pub window: u64,
    pub step: u64,
    pub mount: Option<&'static str>,
}


pub const CPU_READ: SeriesRead = SeriesRead {
    metric: "system.cpu.utilization",
    aggregate: AGGREGATE_AVG,
    window: HOSTS_WINDOW_SECONDS,
    step: HOSTS_CPU_STEP_SECONDS,
    mount: None,
};


pub const MEMORY_LIMIT_READ: SeriesRead = SeriesRead {
    metric: "system.memory.limit",
    aggregate: AGGREGATE_AVG,
    window: HOSTS_WINDOW_SECONDS,
    step: HOSTS_WINDOW_SECONDS,
    mount: None,
};


pub const MEMORY_FREE_READ: SeriesRead = SeriesRead {
    metric: "system.memory.available",
    aggregate: AGGREGATE_AVG,
    window: HOSTS_WINDOW_SECONDS,
    step: HOSTS_WINDOW_SECONDS,
    mount: None,
};


pub const DISK_LIMIT_READ: SeriesRead = SeriesRead {
    metric: "system.filesystem.limit",
    aggregate: AGGREGATE_AVG,
    window: HOSTS_WINDOW_SECONDS,
    step: HOSTS_WINDOW_SECONDS,
    mount: Some(HOST_ROOT_MOUNT),
};


pub const WINDOWS_DISK_LIMIT_READ: SeriesRead = SeriesRead {
    metric: "system.filesystem.limit",
    aggregate: AGGREGATE_AVG,
    window: HOSTS_WINDOW_SECONDS,
    step: HOSTS_WINDOW_SECONDS,
    mount: Some(HOST_WINDOWS_MOUNT),
};


pub const DISK_FREE_READ: SeriesRead = SeriesRead {
    metric: "system.filesystem.free",
    aggregate: AGGREGATE_AVG,
    window: HOSTS_WINDOW_SECONDS,
    step: HOSTS_WINDOW_SECONDS,
    mount: Some(HOST_ROOT_MOUNT),
};


pub const WINDOWS_DISK_FREE_READ: SeriesRead = SeriesRead {
    metric: "system.filesystem.free",
    aggregate: AGGREGATE_AVG,
    window: HOSTS_WINDOW_SECONDS,
    step: HOSTS_WINDOW_SECONDS,
    mount: Some(HOST_WINDOWS_MOUNT),
};


/// What one hosts page needs for every read: the client, the caller, the shared deadline and the end of the window (Unix seconds).
pub struct HostsRun<'a> {
    pub client: &'a ApiClient,
    pub source: IpAddr,
    pub token: &'a SecretString,
    pub until: Instant,
    pub to: u64,
}


pub enum SeriesOutcome {
    Points(Vec<SeriesPointView>),
    Failed(&'static str),
}


/// The agent id of an asset, only for the exact id form the agent writes into the CMDB.
pub fn host_of_asset(id: &str) -> Option<&str> {
    Some(id)
        .filter(|found| valid_asset_id(found))
        .and_then(|found| found.strip_prefix(HOST_ASSET_PREFIX))
        .filter(|agent| !agent.is_empty())
}


pub fn series_path(read: &SeriesRead, host: &str, to: u64) -> String {
    let mut query = Serializer::new(String::new());
    query.append_pair("metric", read.metric);
    query.append_pair("from", &to.saturating_sub(read.window).to_string());
    query.append_pair("to", &to.to_string());
    query.append_pair("step", &read.step.to_string());
    query.append_pair("agg", read.aggregate);
    query.append_pair("label", &format!("{HOST_LABEL}={host}"));
    read.mount.iter().for_each(|mount| {
        query.append_pair("label", mount);
    });
    format!("metrics/series?{}", query.finish())
}


/// At most `HOSTS_MAX_POINTS` buckets, and only those that start inside the window asked for.
pub fn series_points(bytes: &[u8], lower: u64, to: u64) -> Result<Vec<SeriesPointView>, ApiFailure> {
    let reply: SeriesReplyView = serde_json::from_slice(bytes)?;
    if reply.points.len() > HOSTS_MAX_POINTS {
        Err(ApiFailure::Malformed("points"))
    } else {
        Ok(reply.points.into_iter().filter(|point| (lower..=to).contains(&point.ts)).collect())
    }
}


pub fn failure_word(failure: &ApiFailure) -> &'static str {
    match failure {
        ApiFailure::Throttled => HOST_WORD_BUSY,
        ApiFailure::Forbidden => HOST_WORD_FORBIDDEN,
        ApiFailure::TooLarge | ApiFailure::Malformed(_) | ApiFailure::Json { .. } => HOST_WORD_BOUND,
        _ => HOST_WORD_UNAVAILABLE,
    }
}


/// The word that holds every further read: the page was already stopped, or the shared deadline has passed.
pub fn held_word(run: &HostsRun<'_>, stopped: &mut Option<&'static str>) -> Option<&'static str> {
    let held = stopped.or_else(|| (Instant::now() >= run.until).then_some(HOST_WORD_TIMEOUT));
    *stopped = held.or(*stopped);
    held
}


/// The word of a failed read; a busy, forbidden or late answer also stops the reads that share `stopped`.
pub fn failure_noted(run: &HostsRun<'_>, stopped: &mut Option<&'static str>, failure: &ApiFailure) -> &'static str {
    let late = Instant::now() >= run.until;
    let word = if late { HOST_WORD_TIMEOUT } else { failure_word(failure) };
    *stopped = Some(word).filter(|found| HOST_STOP_WORDS.contains(found)).or(*stopped);
    word
}


/// One series read: nothing is sent once a read has stopped the page or the deadline has passed.
pub async fn read_series(run: &HostsRun<'_>, stopped: &mut Option<&'static str>, read: &SeriesRead, host: &str) -> Result<SeriesOutcome, ApiFailure> {
    match held_word(run, stopped) {
        Some(word) => Ok(SeriesOutcome::Failed(word)),
        None => fetch_series(run, stopped, read, host).await,
    }
}


/// A `401` ends the session; any other failure is a word for the cells, and a busy, forbidden or late answer stops the remaining reads.
pub async fn fetch_series(
    run: &HostsRun<'_>,
    stopped: &mut Option<&'static str>,
    read: &SeriesRead,
    host: &str,
) -> Result<SeriesOutcome, ApiFailure> {
    let path = series_path(read, host, run.to);
    let lower = run.to.saturating_sub(read.window).saturating_sub(read.step);
    match call_until(run.client, run.until, run.source, Method::GET, &path, Some(run.token), None).await {
        Ok(bytes) => {
            Ok(series_points(&bytes, lower, run.to).map_or_else(|failure| SeriesOutcome::Failed(failure_word(&failure)), SeriesOutcome::Points))
        }
        Err(ApiFailure::Unauthorized) => Err(ApiFailure::Unauthorized),
        Err(failure) => Ok(SeriesOutcome::Failed(failure_noted(run, stopped, &failure))),
    }
}


pub fn newest_point(points: &[SeriesPointView]) -> Option<SeriesPointView> {
    points.iter().copied().max_by_key(|point| point.ts)
}


/// A ratio of 0 to 1 as a whole percentage.
pub fn percent_of(ratio: f64) -> u8 {
    (ratio * PERCENT).round() as u8
}


/// The mean of the bucket averages, as a percentage; a mean outside 0 to 1 is not shown.
pub fn cpu_cell(points: &[SeriesPointView]) -> HostCell {
    let total: f64 = points.iter().map(|point| point.value).sum();
    u32::try_from(points.len())
        .ok()
        .filter(|count| *count > 0)
        .map(|count| total / f64::from(count))
        .filter(|mean| (RATIO_MIN..=RATIO_MAX).contains(mean))
        .map_or(HostCell::Missing, |mean| HostCell::Percent(percent_of(mean)))
}


pub fn cpu_outcome(outcome: &SeriesOutcome) -> HostCell {
    match outcome {
        SeriesOutcome::Failed(word) => HostCell::Failed(word),
        SeriesOutcome::Points(points) => cpu_cell(points),
    }
}


/// Used share of a limit and a free value; a limit of zero or a free value outside 0 to the limit is not shown.
pub fn used_cell(limit: f64, free: f64) -> HostCell {
    if (RATIO_MIN..=limit).contains(&free) && limit > RATIO_MIN {
        HostCell::Percent(percent_of((limit - free) / limit))
    } else {
        HostCell::Missing
    }
}


/// The newest value of each series, so the limit and the free value come from the latest samples.
pub fn pair_cell(limit: &SeriesOutcome, free: &SeriesOutcome) -> HostCell {
    match (limit, free) {
        (SeriesOutcome::Failed(word), _) | (_, SeriesOutcome::Failed(word)) => HostCell::Failed(word),
        (SeriesOutcome::Points(limits), SeriesOutcome::Points(frees)) => newest_point(limits)
            .zip(newest_point(frees))
            .map_or(HostCell::Missing, |(max, left)| used_cell(max.value, left.value)),
    }
}


/// The word of a failed read of the heartbeats; only here a reply over the platform's limits has its own word.
pub fn heartbeats_word(failure: &ApiFailure) -> &'static str {
    match failure {
        ApiFailure::ReadLimit => HOST_WORD_BOUND,
        other => failure_word(other),
    }
}


/// The machines of one reply. An age is the reply's clock less its own date, never our clock, and 0 for a date ahead of it.
pub fn heard_agents(bytes: &[u8]) -> Result<BTreeMap<String, HeardAgent>, ApiFailure> {
    let reply: AgentsReplyView = serde_json::from_slice(bytes)?;
    let now = utc_moment(&reply.now).ok_or(ApiFailure::Malformed("now"))?.unix_timestamp();
    let age = |at: OffsetDateTime| HostSeen::Ago(now.saturating_sub(at.unix_timestamp()).max(0).unsigned_abs());
    if reply.agents.len() > MAX_AGENTS {
        Err(ApiFailure::Malformed("agents"))
    } else {
        Ok(reply
            .agents
            .into_iter()
            .map(|found| {
                let seen = utc_moment(&found.last_seen).map_or(HostSeen::Missing, age);
                (
                    found.agent,
                    HeardAgent {
                        seen,
                        version: found.version,
                    },
                )
            })
            .collect())
    }
}


/// The one call to `GET /agents` of a page, before any other: its failure is a word for its two columns and stops no other read.
pub async fn read_heartbeats(run: &HostsRun<'_>) -> Result<Heartbeats, ApiFailure> {
    let window = CallWindow {
        until: run.until.min(Instant::now() + AGENTS_WAIT),
        limit: MAX_BODY_BYTES,
    };
    let read = call_window(run.client, &window, run.source, Method::GET, AGENTS_PATH, Some(run.token), None)
        .await
        .and_then(|bytes| heard_agents(&bytes));
    match read {
        Ok(agents) => Ok(Heartbeats::Read(agents)),
        Err(ApiFailure::Unauthorized) => Err(ApiFailure::Unauthorized),
        Err(failure) => Ok(Heartbeats::Failed(heartbeats_word(&failure))),
    }
}


/// The most lines of each list of the platform (`platform` `MAX_PROGRAMS`, `MAX_UPDATES`): change both together.
pub const MAX_SOFTWARE_PROGRAMS: usize = 5_000;


pub const MAX_SOFTWARE_UPDATES: usize = 1_000;


/// One line, or `None`: a text that is there is not empty, and an offered version is there exactly for an update.
pub fn software_row(raw: &RawValue, updates: bool) -> Option<SoftwareItemView> {
    let row: SoftwareItemView = serde_json::from_str(raw.get()).ok()?;
    let filled = [Some(&row.name), row.version.as_ref(), row.candidate.as_ref()]
        .into_iter()
        .flatten()
        .all(|value| !value.is_empty());
    (filled && row.candidate.is_some() == updates).then_some(row)
}


/// The rows by name, without regard to capitals; the unreadable ones come first.
pub fn software_rows(items: &[&RawValue], updates: bool) -> Vec<Option<SoftwareItemView>> {
    let mut rows: Vec<Option<SoftwareItemView>> = items.iter().map(|item| software_row(item, updates)).collect();
    rows.sort_by_cached_key(|row| row.as_ref().map(|found| found.name.to_ascii_lowercase()));
    rows
}


/// The lines of a run, counted on raw slices before any is built; a list without its date or a counter is refused whole.
pub fn software_lines(scan: &SoftwareScan<'_>, items: &[&RawValue], updates: bool) -> Result<SoftwareLines, ApiFailure> {
    let most = if updates { MAX_SOFTWARE_UPDATES } else { MAX_SOFTWARE_PROGRAMS };
    let counter = |value: Option<u64>| value.ok_or(ApiFailure::Malformed("software counters"));
    if items.len() > most {
        Err(ApiFailure::Malformed("too many software lines"))
    } else {
        Ok(SoftwareLines {
            run_at: scan.run_at.clone().ok_or(ApiFailure::Malformed("software run"))?,
            lists_age_seconds: scan.lists_age_seconds,
            skipped: counter(scan.skipped)?,
            truncated: counter(scan.truncated)?,
            missing: counter(scan.missing)?,
            refused: serde_json::from_str(scan.refused.get())?,
            rows: software_rows(items, updates),
        })
    }
}


/// One of the two lists: null is a machine that sent none, never an empty list.
pub fn software_kind(raw: &RawValue, updates: bool) -> Result<SoftwareKind, ApiFailure> {
    let sent: Option<SoftwareScan> = serde_json::from_str(raw.get())?;
    match sent {
        None => Ok(SoftwareKind {
            state: SoftwareState::NotSent,
            failure: None,
        }),
        Some(scan) => {
            let state = match &scan.items {
                None => SoftwareState::Refused {
                    word: serde_json::from_str(scan.refused.get())?,
                    count: scan.count,
                },
                Some(items) => SoftwareState::Listed(software_lines(&scan, items, updates)?),
            };
            let at = scan.newest_failed_at;
            Ok(SoftwareKind {
                state,
                failure: scan.newest_failed.map(|word| SoftwareFailure { word, at }),
            })
        }
    }
}


pub fn read_software(bytes: &[u8], agent: &str) -> Result<SoftwareView, ApiFailure> {
    let reply: SoftwareReplyScan = serde_json::from_slice(bytes)?;
    if reply.agent == agent {
        Ok(SoftwareView {
            programs: software_kind(reply.programs, false)?,
            updates: software_kind(reply.updates, true)?,
            agent: reply.agent,
        })
    } else {
        Err(ApiFailure::Malformed("agent differs"))
    }
}


/// The one check of the machine's id, before any call: one outside the grammar of the agents is a missing page.
pub async fn get_software(client: &ApiClient, source: IpAddr, token: &SecretString, agent: &str) -> Result<SoftwareView, ApiFailure> {
    if is_agent_id(agent, MAX_AGENT_ID_BYTES) {
        let path = format!("{AGENTS_PATH}/{agent}/software");
        read_software(&call(client, source, Method::GET, &path, Some(token), None).await?, agent)
    } else {
        Err(ApiFailure::BadId)
    }
}


/// The last-seen and version cells of a machine, `None` when the list was read and does not hold it.
pub fn heartbeat_cells(heartbeats: &Heartbeats, host: &str) -> Option<(HostSeen, HostVersion)> {
    match heartbeats {
        Heartbeats::Failed(word) => Some((HostSeen::Failed(word), HostVersion::Failed(word))),
        Heartbeats::Read(agents) => agents.get(host).map(|found| (found.seen, HostVersion::Known(found.version.clone()))),
    }
}


pub fn not_heard(asset: &Result<AssetDetailView, &'static str>) -> (HostSeen, HostVersion) {
    (HostSeen::NotHeard(last_metric(asset)), HostVersion::Missing)
}


/// The date the inventory holds for the last metric; one that does not parse is left out.
pub fn last_metric(asset: &Result<AssetDetailView, &'static str>) -> LastMetric {
    match asset {
        Err(word) => LastMetric::Failed(word),
        Ok(found) => found
            .attributes
            .iter()
            .find(|attribute| attribute.name == METRIC_ATTRIBUTE)
            .and_then(|attribute| utc_moment(&attribute.value))
            .and_then(|moment| u64::try_from(moment.unix_timestamp()).ok())
            .map_or(LastMetric::Absent, LastMetric::At),
    }
}


/// Everybody missing at once is more often a stopped pipeline than an empty house.
pub fn nobody_heard(heartbeats: &Heartbeats) -> bool {
    matches!(heartbeats, Heartbeats::Read(agents) if agents.is_empty())
}


/// One page of assets under the page's deadline.
pub async fn read_asset_page(run: &HostsRun<'_>, cursor: Option<&str>, limit: Option<u32>) -> Result<AssetPageView, ApiFailure> {
    let path = assets_path(cursor, limit);
    call_until(run.client, run.until, run.source, Method::GET, &path, Some(run.token), None)
        .await
        .and_then(|bytes| network_assets(&bytes))
}


/// The assets of the first `NETWORK_MAX_ASSET_PAGES` pages; a cursor is left when assets were not read, because of the cap or of a later page that failed.
pub async fn walk_assets(run: &HostsRun<'_>, stopped: &mut Option<&'static str>) -> Result<AssetPageView, ApiFailure> {
    let mut found = read_asset_page(run, None, Some(NETWORK_ASSET_PAGE)).await?;
    let mut failed = false;
    let mut pages = 1;
    while found.next_cursor.is_some() && !failed && pages < NETWORK_MAX_ASSET_PAGES {
        match read_asset_page(run, found.next_cursor.as_deref(), Some(NETWORK_ASSET_PAGE)).await {
            Ok(page) => {
                found.items.extend(page.items);
                found.next_cursor = page.next_cursor;
            }
            Err(ApiFailure::Unauthorized) => Err(ApiFailure::Unauthorized)?,
            Err(failure) => {
                failure_noted(run, stopped, &failure);
                failed = true;
            }
        }
        pages += 1;
    }
    Ok(found)
}


/// An asset that is not an agent host makes no read and shows nothing; the five reads of a host run one after the other, then the asset of a machine not heard.
pub async fn read_host(
    run: &HostsRun<'_>,
    stopped: &mut Option<&'static str>,
    heartbeats: &Heartbeats,
    asset: &AssetSummaryView,
) -> Result<HostRow, ApiFailure> {
    match host_of_asset(&asset.id) {
        None => Ok(HostRow {
            id: asset.id.clone(),
            seen: HostSeen::Missing,
            version: HostVersion::Missing,
            cpu: HostCell::Missing,
            memory: HostCell::Missing,
            disk: HostCell::Missing,
        }),
        Some(host) => {
            let cpu = read_series(run, stopped, &CPU_READ, host).await?;
            let memory_limit = read_series(run, stopped, &MEMORY_LIMIT_READ, host).await?;
            let memory_free = read_series(run, stopped, &MEMORY_FREE_READ, host).await?;
            let disk_limit = read_series(run, stopped, &DISK_LIMIT_READ, host).await?;
            let disk_free = read_series(run, stopped, &DISK_FREE_READ, host).await?;
            let (seen, version) = match heartbeat_cells(heartbeats, host) {
                Some(cells) => cells,
                None => not_heard(&read_asset(run, stopped, &asset.id).await?),
            };
            Ok(HostRow {
                id: asset.id.clone(),
                seen,
                version,
                cpu: cpu_outcome(&cpu),
                memory: pair_cell(&memory_limit, &memory_free),
                disk: pair_cell(&disk_limit, &disk_free),
            })
        }
    }
}


/// The heartbeats, then the first asset page, then each host of it.
pub async fn read_hosts(run: &HostsRun<'_>) -> Result<HostsView, ApiFailure> {
    let heartbeats = read_heartbeats(run).await?;
    let page = read_asset_page(run, None, None).await?;
    let mut stopped: Option<&'static str> = None;
    let mut rows = Vec::with_capacity(page.items.len());
    for asset in &page.items {
        rows.push(read_host(run, &mut stopped, &heartbeats, asset).await?);
    }
    Ok(HostsView {
        silent: nobody_heard(&heartbeats) && page.items.iter().any(|asset| host_of_asset(&asset.id).is_some()),
        more: page.next_cursor.is_some(),
        rows,
    })
}


/// The system drive series of an operating system: `/` on Linux, `C:\` on Windows, none for any other.
pub fn disk_reads(os: &HostOs) -> Option<(&'static SeriesRead, &'static SeriesRead)> {
    match os {
        HostOs::Linux => Some((&DISK_LIMIT_READ, &DISK_FREE_READ)),
        HostOs::Windows => Some((&WINDOWS_DISK_LIMIT_READ, &WINDOWS_DISK_FREE_READ)),
        HostOs::Other(_) | HostOs::Unknown | HostOs::Failed(_) => None,
    }
}


/// The operating system of an asset, from its `host.os.type` attribute.
pub fn os_of(asset: &AssetDetailView) -> HostOs {
    match asset
        .attributes
        .iter()
        .find(|attribute| attribute.name == OS_ATTRIBUTE)
        .map(|attribute| attribute.value.as_str())
    {
        Some("linux") => HostOs::Linux,
        Some("windows") => HostOs::Windows,
        Some(other) => HostOs::Other(other.to_owned()),
        None => HostOs::Unknown,
    }
}


/// One asset read under the page's shared stop state, or the word that stands for it.
pub async fn read_asset(
    run: &HostsRun<'_>,
    stopped: &mut Option<&'static str>,
    id: &str,
) -> Result<Result<AssetDetailView, &'static str>, ApiFailure> {
    match held_word(run, stopped) {
        Some(word) => Ok(Err(word)),
        None => {
            let path = format!("assets/{}", encode_asset_id(id));
            let read = call_until(run.client, run.until, run.source, Method::GET, &path, Some(run.token), None)
                .await
                .and_then(|bytes| serde_json::from_slice::<AssetDetailView>(&bytes).map_err(ApiFailure::from))
                .and_then(|asset| check_asset_detail(&asset, id).map(|()| asset));
            match read {
                Ok(asset) => Ok(Ok(asset)),
                Err(ApiFailure::Unauthorized) => Err(ApiFailure::Unauthorized),
                Err(failure) => Ok(Err(failure_noted(run, stopped, &failure))),
            }
        }
    }
}


/// A parsed RFC 3339 time in UTC, `None` when the UTC date leaves the years 0 to 9999.
pub fn utc_moment(value: &str) -> Option<OffsetDateTime> {
    OffsetDateTime::parse(value, &Rfc3339)
        .ok()
        .and_then(|moment| moment.checked_to_offset(UtcOffset::UTC))
        .filter(|utc| (0..=MAX_YEAR).contains(&utc.year()))
}


pub const MAX_YEAR: i32 = 9999;


/// Eight days: the look reads seven days of inventories, so an older one vouches for nothing.
pub const LOOK_MAX_AGE_SECONDS: i64 = 691_200;


/// One day of clock difference; a date further in the future is not believed.
pub const LOOK_MAX_AHEAD_SECONDS: i64 = 86_400;


pub fn look_date(value: Option<&str>, now: i64) -> LookDate {
    match value.and_then(utc_moment).map(OffsetDateTime::unix_timestamp) {
        Some(at) if at > now.saturating_add(LOOK_MAX_AHEAD_SECONDS) => LookDate::Unknown,
        Some(at) if at < now.saturating_sub(LOOK_MAX_AGE_SECONDS) => LookDate::Old(at),
        Some(at) => LookDate::Recent(at),
        None => LookDate::Unknown,
    }
}


/// The oldest date decides as much as the last one: a machine left behind is named, and a pair that contradicts itself is not believed.
pub fn list_look(list: &VulnListView, first_page: bool, now: i64) -> ListLook {
    let undated = list.last_scan_at.is_none() && list.oldest_scan_at.is_none();
    let nothing = first_page && list.items.is_empty() && list.skipped == 0 && list.next_cursor.is_none();
    let last_look = look_date(list.last_scan_at.as_deref(), now);
    let oldest_look = look_date(list.oldest_scan_at.as_deref(), now);
    match (list.scanned_assets, last_look, oldest_look) {
        (Some(0), _, _) if undated && nothing => ListLook::Never,
        (Some(machines @ 1..), LookDate::Recent(last), LookDate::Recent(_)) => ListLook::Complete { machines, last },
        (Some(machines @ 1..), LookDate::Recent(last), LookDate::Old(oldest)) => ListLook::Partial { machines, last, oldest },
        (Some(1..), LookDate::Old(last), LookDate::Old(_)) => ListLook::Old(last),
        _ => ListLook::Unknown,
    }
}


/// The API holds the machine's system and nothing of a look: nobody has checked it, which is not the same as nothing found.
pub fn never_checked(view: &VulnAssetView) -> bool {
    view.system.is_some() && view.scanned_at.is_none() && view.items.is_empty() && !view.truncated && view.skipped == 0
}


/// The first second of a `YYYY-MM-DD` day in UTC, `None` for any other text.
pub fn day_start(day: &str) -> Option<i64> {
    utc_moment(&format!("{day}T00:00:00Z")).map(OffsetDateTime::unix_timestamp)
}


/// The updates count as ended on the end date itself, in UTC, as in the alert of `vuln-match`.
pub fn system_end(raw: Option<&RawValue>, now: i64) -> SystemEnd {
    let dated = raw
        .and_then(|value| serde_json::from_str::<String>(value.get()).ok())
        .and_then(|day| day_start(&day).map(|start| (day, start)));
    match dated {
        Some((day, start)) if start <= now => SystemEnd::Ended(day),
        Some((day, _)) => SystemEnd::Until(day),
        None => SystemEnd::Unknown,
    }
}


/// The system named by an answer about a machine; one that is missing, odd or without a name is not known, never hidden.
pub fn system_cell(system: Option<&RawValue>, now: i64) -> SystemCell {
    system
        .and_then(|raw| serde_json::from_str::<SystemView>(raw.get()).ok())
        .filter(|named| !named.platform.is_empty() && !named.version.is_empty())
        .map_or(SystemCell::Unknown, |named| SystemCell::Known {
            end: system_end(named.end_of_updates.as_deref(), now),
            platform: named.platform,
            version: named.version,
        })
}


pub fn vuln_cell(view: &VulnAssetView, now: i64) -> VulnCell {
    let look = look_date(view.scanned_at.as_deref(), now);
    if never_checked(view) {
        VulnCell::NeverChecked
    } else if view.items.is_empty() && !view.truncated && view.skipped == 0 {
        VulnCell::Empty(look)
    } else {
        VulnCell::Open {
            count: view.items.len() as u64,
            truncated: view.truncated,
            skipped: view.skipped,
            look,
        }
    }
}


/// The vulnerabilities and the system of a Linux host in one read; a `404` is a machine never checked, and its stop state is its own, so a refusal here leaves the metric cells filled.
pub async fn read_vulns(run: &HostsRun<'_>, vuln_stopped: &mut Option<&'static str>, host: &str) -> Result<(VulnCell, SystemCell), ApiFailure> {
    match held_word(run, vuln_stopped) {
        Some(word) => Ok((VulnCell::Failed(word), SystemCell::Absent)),
        None if !valid_vuln_asset(host) => Ok((VulnCell::Failed(HOST_WORD_BOUND), SystemCell::Absent)),
        None => {
            let path = format!("vulnerabilities/assets/{}", encode_asset_id(host));
            let read = call_until(run.client, run.until, run.source, Method::GET, &path, Some(run.token), None)
                .await
                .and_then(|bytes| scan_state_items(&bytes, MAX_VULN_ASSET_ITEMS).map(|()| bytes))
                .and_then(|bytes| serde_json::from_slice::<VulnAssetView>(&bytes).map_err(ApiFailure::from));
            match read {
                Ok(view) => Ok((
                    vuln_cell(&view, run.to.cast_signed()),
                    system_cell(view.system.as_deref(), run.to.cast_signed()),
                )),
                Err(ApiFailure::NotFound) => Ok((VulnCell::NeverChecked, SystemCell::Absent)),
                Err(ApiFailure::Unauthorized) => Err(ApiFailure::Unauthorized),
                Err(failure) => Ok((VulnCell::Failed(failure_noted(run, vuln_stopped, &failure)), SystemCell::Absent)),
            }
        }
    }
}


pub fn disk_without_reads(os: &HostOs) -> HostCell {
    match os {
        HostOs::Failed(word) => HostCell::Failed(word),
        _ => HostCell::Failed(HOST_WORD_OS_UNKNOWN),
    }
}


/// The seven reads of one workstation, one after the other: the asset, five series and the vulnerabilities (Linux only, the only scanned system).
pub async fn read_workstation(
    run: &HostsRun<'_>,
    stopped: &mut Option<&'static str>,
    vuln_stopped: &mut Option<&'static str>,
    heartbeats: &Heartbeats,
    asset: &AssetSummaryView,
    host: &str,
) -> Result<WorkstationRow, ApiFailure> {
    let detail = read_asset(run, stopped, &asset.id).await?;
    let os = detail.as_ref().map_or_else(|word| HostOs::Failed(word), os_of);
    let cpu = read_series(run, stopped, &CPU_READ, host).await?;
    let memory_limit = read_series(run, stopped, &MEMORY_LIMIT_READ, host).await?;
    let memory_free = read_series(run, stopped, &MEMORY_FREE_READ, host).await?;
    let disk = match disk_reads(&os) {
        Some((limit_read, free_read)) => {
            let disk_limit = read_series(run, stopped, limit_read, host).await?;
            let disk_free = read_series(run, stopped, free_read, host).await?;
            pair_cell(&disk_limit, &disk_free)
        }
        None => disk_without_reads(&os),
    };
    let (vulns, system) = match &os {
        HostOs::Linux => read_vulns(run, vuln_stopped, host).await?,
        HostOs::Failed(word) => (VulnCell::Failed(word), SystemCell::Absent),
        HostOs::Windows | HostOs::Other(_) | HostOs::Unknown => (VulnCell::NotScanned, SystemCell::Absent),
    };
    let (seen, version) = heartbeat_cells(heartbeats, host).unwrap_or_else(|| not_heard(&detail));
    Ok(WorkstationRow {
        row: HostRow {
            id: asset.id.clone(),
            seen,
            version,
            cpu: cpu_outcome(&cpu),
            memory: pair_cell(&memory_limit, &memory_free),
            disk,
        },
        os,
        system,
        vulns,
    })
}


/// An agent that the inventory calls a workstation, or that the setting names.
pub fn is_workstation(asset: &AssetSummaryView, host: &str, listed: &[String]) -> bool {
    asset.kind == WORKSTATION_KIND || listed.iter().any(|id| id == host)
}


/// The heartbeats, then the assets, then at most `MAX_WORKSTATIONS` rows of `WORKSTATION_CALLS_PER_ROW` calls at most, under one deadline.
pub async fn read_workstations(run: &HostsRun<'_>, listed: &[String]) -> Result<WorkstationsView, ApiFailure> {
    let heartbeats = read_heartbeats(run).await?;
    let mut stopped: Option<&'static str> = None;
    let mut vuln_stopped: Option<&'static str> = None;
    let found = walk_assets(run, &mut stopped).await?;
    let chosen: Vec<(&AssetSummaryView, &str)> = found
        .items
        .iter()
        .filter_map(|asset| {
            host_of_asset(&asset.id)
                .filter(|host| is_workstation(asset, host, listed))
                .map(|host| (asset, host))
        })
        .collect();
    let mut rows = Vec::with_capacity(chosen.len().min(MAX_WORKSTATIONS));
    for (asset, host) in chosen.iter().take(MAX_WORKSTATIONS) {
        rows.push(read_workstation(run, &mut stopped, &mut vuln_stopped, &heartbeats, asset, host).await?);
    }
    Ok(WorkstationsView {
        silent: nobody_heard(&heartbeats) && !rows.is_empty(),
        more: found.next_cursor.is_some(),
        left_out: chosen.len() - rows.len(),
        rows,
    })
}


/// The CMDB kind word of a switch, router, firewall or access point.
pub const NETWORK_KIND: &str = "network_device";


pub const NETWORK_NAME_KEY: &str = "name";


/// The prefix the declared network devices carry in their `name` key (`network-devices` `NAME_PREFIX`).
pub const NETWORK_NAME_PREFIX: &str = "netdev:";


/// The CMDB attribute with the comma-separated addresses of a device (`network-devices` `ADDRESSES_ATTRIBUTE`).
pub const NETWORK_ADDRESSES: &str = "network.addresses";


/// The largest page the CMDB serves (`cmdb` `MAX_LIST_LIMIT`).
pub const NETWORK_ASSET_PAGE: u32 = 100;


pub const NETWORK_MAX_ASSET_PAGES: u32 = 5;


pub const NETWORK_MAX_DEVICES: usize = 50;


pub const NETWORK_MAX_ADDRESSES: usize = 2;


pub const NETWORK_SEEN_SECONDS: u64 = 900;


pub const NETWORK_WINDOW: &str = "24h";


const NETWORK_MILLISECONDS: u64 = 1_000;


pub const NETWORK_HOST_MAX: usize = 50;


/// The bucket of the traffic counters: the rate is over one complete bucket.
pub const NETWORK_TRAFFIC_STEP: u64 = 900;


/// Two steps back from any moment always hold two complete buckets, since the store rounds the start down.
pub const NETWORK_TRAFFIC_WINDOW: u64 = 2 * NETWORK_TRAFFIC_STEP;


/// The lowest `up` and the highest `down` of one bucket never add up to more interfaces than one sample held.
pub const INTERFACES_UP_READ: SeriesRead = SeriesRead {
    metric: "system.network.interfaces_up",
    aggregate: AGGREGATE_MIN,
    window: HOSTS_WINDOW_SECONDS,
    step: HOSTS_CPU_STEP_SECONDS,
    mount: None,
};


pub const INTERFACES_DOWN_READ: SeriesRead = SeriesRead {
    metric: "system.network.interfaces_down",
    aggregate: AGGREGATE_MAX,
    window: HOSTS_WINDOW_SECONDS,
    step: HOSTS_CPU_STEP_SECONDS,
    mount: None,
};


pub const RECEIVE_READ: SeriesRead = SeriesRead {
    metric: "system.network.receive_bytes",
    aggregate: AGGREGATE_MAX,
    window: NETWORK_TRAFFIC_WINDOW,
    step: NETWORK_TRAFFIC_STEP,
    mount: None,
};


pub const TRANSMIT_READ: SeriesRead = SeriesRead {
    metric: "system.network.transmit_bytes",
    aggregate: AGGREGATE_MAX,
    window: NETWORK_TRAFFIC_WINDOW,
    step: NETWORK_TRAFFIC_STEP,
    mount: None,
};


/// One read of the network page: the held word without a call, a `401` as an error that ends the session, any other failure as its word.
pub async fn read_network_bytes(
    run: &HostsRun<'_>,
    stopped: &mut Option<&'static str>,
    path: &str,
) -> Result<Result<Vec<u8>, &'static str>, ApiFailure> {
    match held_word(run, stopped) {
        Some(word) => Ok(Err(word)),
        None => match call_until(run.client, run.until, run.source, Method::GET, path, Some(run.token), None).await {
            Ok(bytes) => Ok(Ok(bytes)),
            Err(ApiFailure::Unauthorized) => Err(ApiFailure::Unauthorized),
            Err(failure) => Ok(Err(failure_noted(run, stopped, &failure))),
        },
    }
}


pub fn network_assets(bytes: &[u8]) -> Result<AssetPageView, ApiFailure> {
    let page: AssetPageView = serde_json::from_slice(bytes)?;
    check_asset_page(&page).map(|()| page)
}


/// The network devices and the agent hosts of the first `NETWORK_MAX_ASSET_PAGES` asset pages; a page that cannot be read ends the search and is named.
pub async fn list_network_devices(run: &HostsRun<'_>, stopped: &mut Option<&'static str>) -> Result<NetworkListing, ApiFailure> {
    let mut listing = NetworkListing {
        devices: Vec::new(),
        hosts: Vec::new(),
        unsearched: true,
        failed: None,
    };
    let mut cursor: Option<String> = None;
    let mut pages = 0;
    while listing.unsearched && pages < NETWORK_MAX_ASSET_PAGES {
        let path = assets_path(cursor.as_deref(), Some(NETWORK_ASSET_PAGE));
        let read = read_network_bytes(run, stopped, &path)
            .await?
            .and_then(|bytes| network_assets(&bytes).map_err(|failure| failure_word(&failure)));
        match read {
            Ok(page) => {
                let hosts = page.items.iter().filter(|asset| asset.id.starts_with(HOST_ASSET_PREFIX));
                listing.hosts.extend(hosts.map(|asset| asset.id.clone()));
                listing.devices.extend(page.items.into_iter().filter(|asset| asset.kind == NETWORK_KIND));
                listing.unsearched = page.next_cursor.is_some();
                cursor = page.next_cursor;
            }
            Err(word) => {
                listing.unsearched = false;
                listing.failed = Some(word);
            }
        }
        pages += 1;
    }
    Ok(listing)
}


/// The canonical text of an address, the form the collector writes into `host.ip`.
pub fn network_address(text: &str) -> Option<String> {
    text.parse::<IpAddr>().ok().map(|address| address.to_canonical().to_string())
}


/// The declared name without its prefix, or the asset id when no such key exists; the addresses are cut before any is parsed.
pub fn network_detail(asset: &AssetDetailView) -> NetworkDetail {
    let addresses = asset
        .attributes
        .iter()
        .find(|attribute| attribute.name == NETWORK_ADDRESSES)
        .map_or("", |attribute| attribute.value.as_str());
    NetworkDetail {
        name: asset
            .keys
            .iter()
            .filter(|key| key.key == NETWORK_NAME_KEY)
            .find_map(|key| key.value.strip_prefix(NETWORK_NAME_PREFIX))
            .unwrap_or(&asset.summary.id)
            .to_owned(),
        addresses: addresses.split(',').take(NETWORK_MAX_ADDRESSES).map(network_address).collect(),
        listed: addresses.split(',').count(),
    }
}


pub fn network_asset(bytes: &[u8], id: &str) -> Result<NetworkDetail, ApiFailure> {
    let asset: AssetDetailView = serde_json::from_slice(bytes)?;
    check_asset_detail(&asset, id).map(|()| network_detail(&asset))
}


pub fn network_events_path(address: &str) -> String {
    let mut query = Serializer::new(String::new());
    query.append_pair("window", NETWORK_WINDOW);
    query.append_pair("ip", address);
    format!("events/search?{}", query.finish())
}


/// The receipt time (Unix seconds) of the first row, which an `ip` read serves newest first; the device's own clock is never read.
pub fn newest_receipt(bytes: &[u8]) -> Result<Option<u64>, ApiFailure> {
    scan_events(bytes)?;
    let page: EventsPageView = serde_json::from_slice(bytes)?;
    check_events(&page).map(|()| {
        page.items
            .first()
            .and_then(|event| u64::try_from(event.ingested_ms).ok())
            .filter(|received| *received > 0)
            .map(|received| received / NETWORK_MILLISECONDS)
    })
}


pub fn network_seen(newest: Option<u64>, now: u64) -> NetworkSeen {
    match newest {
        Some(received) if now.saturating_sub(received) <= NETWORK_SEEN_SECONDS => NetworkSeen::Seen(received),
        Some(received) => NetworkSeen::Silent(received),
        None => NetworkSeen::NoEvents,
    }
}


/// One events read per address, the newest receipt of all kept; the first failed read is the answer of the device.
pub async fn read_network_seen(
    run: &HostsRun<'_>,
    stopped: &mut Option<&'static str>,
    addresses: &[Option<String>],
) -> Result<NetworkSeen, ApiFailure> {
    let mut newest: Result<Option<u64>, &'static str> = Ok(None);
    for address in addresses.iter().flatten() {
        if let Ok(found) = newest {
            newest = read_network_bytes(run, stopped, &network_events_path(address))
                .await?
                .and_then(|bytes| newest_receipt(&bytes).map_err(|failure| failure_word(&failure)))
                .map(|received| received.max(found));
        }
    }
    Ok(match newest {
        Err(word) => NetworkSeen::Failed(word),
        Ok(_) if addresses.iter().all(Option::is_none) => NetworkSeen::Missing,
        Ok(received) => network_seen(received, run.to),
    })
}


/// The asset read of a device, then its events; an id outside the asset grammar makes no read.
pub async fn read_network_device(run: &HostsRun<'_>, stopped: &mut Option<&'static str>, id: &str) -> Result<NetworkRow, ApiFailure> {
    let detail = if valid_asset_id(id) {
        read_network_bytes(run, stopped, &format!("assets/{}", encode_asset_id(id)))
            .await?
            .and_then(|bytes| network_asset(&bytes, id).map_err(|failure| failure_word(&failure)))
    } else {
        Err(HOST_WORD_BOUND)
    };
    let seen = match &detail {
        Ok(found) => read_network_seen(run, stopped, &found.addresses).await?,
        Err(word) => NetworkSeen::Failed(word),
    };
    Ok(NetworkRow {
        id: id.to_owned(),
        detail,
        seen,
    })
}


/// The value of the bucket that starts exactly at `ts`.
pub fn value_at(points: &[SeriesPointView], ts: u64) -> Option<f64> {
    points.iter().find(|point| point.ts == ts).map(|point| point.value)
}


const COUNT_MIN: f64 = 0.0;


/// A gauge value as an interface count; a value that is not a whole count is not shown.
pub fn interface_count(value: f64) -> Option<u32> {
    Some(value)
        .filter(|found| (COUNT_MIN..=f64::from(u32::MAX)).contains(found) && found.fract() == COUNT_MIN)
        .map(|found| found as u32)
}


/// Both gauges from the newest bucket they share, so one cell never mixes two moments.
pub fn interfaces_cell(up: &SeriesOutcome, down: &SeriesOutcome) -> InterfacesCell {
    match (up, down) {
        (SeriesOutcome::Failed(word), _) | (_, SeriesOutcome::Failed(word)) => InterfacesCell::Failed(word),
        (SeriesOutcome::Points(ups), SeriesOutcome::Points(downs)) => ups
            .iter()
            .filter_map(|point| value_at(downs, point.ts).map(|value| (point, value)))
            .max_by_key(|(point, _)| point.ts)
            .and_then(|(point, value)| interface_count(point.value).zip(interface_count(value)))
            .map_or(InterfacesCell::Missing, |(up_count, down_count)| InterfacesCell::Counts {
                up: up_count,
                down: down_count,
            }),
    }
}


/// The rate over the last complete bucket: the newest bucket is still filling, and a counter that went down was reset.
pub fn traffic_cell(outcome: &SeriesOutcome, to: u64) -> TrafficCell {
    let filling = to - to % NETWORK_TRAFFIC_STEP;
    let last = filling.saturating_sub(NETWORK_TRAFFIC_STEP);
    let previous = last.saturating_sub(NETWORK_TRAFFIC_STEP);
    match outcome {
        SeriesOutcome::Failed(word) => TrafficCell::Failed(word),
        SeriesOutcome::Points(points) => match value_at(points, last).zip(value_at(points, previous)) {
            Some((after, before)) if after < before => TrafficCell::Reset,
            Some((after, before)) => TrafficCell::PerSecond(((after - before) / NETWORK_TRAFFIC_STEP as f64) as u64),
            None => TrafficCell::Missing,
        },
    }
}


/// The four reads of an agent host, one after the other; an id outside the agent form makes no read.
pub async fn read_network_host(run: &HostsRun<'_>, stopped: &mut Option<&'static str>, id: &str) -> Result<NetworkHostRow, ApiFailure> {
    match host_of_asset(id) {
        None => Ok(NetworkHostRow {
            id: id.to_owned(),
            interfaces: InterfacesCell::Missing,
            receive: TrafficCell::Missing,
            transmit: TrafficCell::Missing,
        }),
        Some(host) => {
            let up = read_series(run, stopped, &INTERFACES_UP_READ, host).await?;
            let down = read_series(run, stopped, &INTERFACES_DOWN_READ, host).await?;
            let receive = read_series(run, stopped, &RECEIVE_READ, host).await?;
            let transmit = read_series(run, stopped, &TRANSMIT_READ, host).await?;
            Ok(NetworkHostRow {
                id: id.to_owned(),
                interfaces: interfaces_cell(&up, &down),
                receive: traffic_cell(&receive, run.to),
                transmit: traffic_cell(&transmit, run.to),
            })
        }
    }
}


/// The asset pages, then at most `NETWORK_MAX_DEVICES` devices and `NETWORK_HOST_MAX` hosts one after the other, all under one deadline and one stop state.
pub async fn read_network(run: &HostsRun<'_>) -> Result<NetworkView, ApiFailure> {
    let mut stopped: Option<&'static str> = None;
    let listing = list_network_devices(run, &mut stopped).await?;
    let mut rows = Vec::with_capacity(NETWORK_MAX_DEVICES);
    for asset in listing.devices.iter().take(NETWORK_MAX_DEVICES) {
        rows.push(read_network_device(run, &mut stopped, &asset.id).await?);
    }
    let devices_stopped = stopped;
    let mut hosts = Vec::with_capacity(NETWORK_HOST_MAX);
    for id in listing.hosts.iter().take(NETWORK_HOST_MAX) {
        hosts.push(read_network_host(run, &mut stopped, id).await?);
    }
    Ok(NetworkView {
        rows,
        over_cap: listing.devices.len() > NETWORK_MAX_DEVICES,
        unsearched: listing.unsearched,
        list_failed: listing.failed,
        stopped: devices_stopped,
        hosts,
        hosts_found: listing.hosts.len(),
        hosts_stopped: stopped,
    })
}


pub fn check_case_page(page: &CasePageView) -> Result<(), ApiFailure> {
    if page.items.len() > MAX_ITEMS {
        Err(ApiFailure::Malformed("too many items"))
    } else if page.next_cursor.as_deref().is_some_and(|cursor| !valid_cursor(cursor)) {
        Err(ApiFailure::Malformed("cursor"))
    } else {
        Ok(())
    }
}


pub fn cases_path(cursor: Option<&str>, limit: Option<u32>) -> String {
    let mut query = Serializer::new(String::new());
    cursor.iter().for_each(|value| {
        query.append_pair("cursor", value);
    });
    limit.iter().for_each(|value| {
        query.append_pair("limit", &value.to_string());
    });
    format!("cases?{}", query.finish())
}


pub async fn list_cases(
    client: &ApiClient,
    source: IpAddr,
    token: &SecretString,
    cursor: Option<&str>,
    limit: Option<u32>,
) -> Result<CasePageView, ApiFailure> {
    let bytes = call(client, source, Method::GET, &cases_path(cursor, limit), Some(token), None).await?;
    let page: CasePageView = serde_json::from_slice(&bytes)?;
    check_case_page(&page).map(|()| page)
}


/// An identifier outside the case grammar is a missing case without any call.
pub async fn get_case(client: &ApiClient, source: IpAddr, token: &SecretString, id: &str) -> Result<CaseDetailView, ApiFailure> {
    if valid_case_id(id) {
        let bytes = call(client, source, Method::GET, &format!("cases/{id}"), Some(token), None).await?;
        let case: CaseDetailView = serde_json::from_slice(&bytes)?;
        if case.summary.id == id {
            Ok(case)
        } else {
            Err(ApiFailure::Malformed("case id differs"))
        }
    } else {
        Err(ApiFailure::NotFound)
    }
}


/// `POST /cases/{id}/actions`: the id is checked first, the action and resolution come from the caller's fixed tables.
pub async fn post_case_action(
    client: &ApiClient,
    source: IpAddr,
    token: &SecretString,
    id: &str,
    action: &str,
    resolution: Option<&str>,
) -> Result<CaseDetailView, ApiFailure> {
    if valid_case_id(id) {
        let body = json!({ "action": action, "resolution": resolution }).to_string();
        let bytes = call(client, source, Method::POST, &format!("cases/{id}/actions"), Some(token), Some(body)).await?;
        let case: CaseDetailView = serde_json::from_slice(&bytes)?;
        if case.summary.id == id {
            Ok(case)
        } else {
            Err(ApiFailure::Malformed("case id differs"))
        }
    } else {
        Err(ApiFailure::NotFound)
    }
}


/// The status page's `MAX_SERVICE_CHARACTERS`: change both together.
pub const MAX_STATUS_SERVICE_CHARS: usize = 128;


/// The status page's `MAX_TITLE_CHARACTERS`: change both together.
pub const MAX_STATUS_TITLE_CHARS: usize = 200;


/// The status page's `MAX_NOTE_CHARACTERS`: change both together.
pub const MAX_STATUS_NOTE_CHARS: usize = 2_000;


/// The reply of a created incident is two integers.
pub const STATUS_REPLY_BYTES: usize = 1_024;


pub const STATUS_INCIDENTS_PATH: &str = "status/incidents";


/// A form text for the status API: at most `max` characters and no character `is_unsafe` refuses, except a line break where `multiline`.
pub fn status_text(text: &str, max: usize, multiline: bool) -> bool {
    text.chars().take(max + 1).count() <= max && text.chars().all(|character| !is_unsafe(character) || (multiline && character == '\n'))
}


/// The advisory pre-check of the form: the API still decides blank, readability and the declared services.
pub fn checked_status_incident<'form>(
    (service, title, published, note): (&'form str, &'form str, &str, &str),
    started_at: i64,
) -> Option<NewStatusIncident<'form>> {
    Some(NewStatusIncident {
        service,
        title,
        published: published == "on",
        started_at,
        internal_note: note.replace("\r\n", "\n"),
    })
    .filter(|new| {
        !new.service.is_empty()
            && !new.title.is_empty()
            && status_text(new.service, MAX_STATUS_SERVICE_CHARS, false)
            && status_text(new.title, MAX_STATUS_TITLE_CHARS, false)
            && status_text(&new.internal_note, MAX_STATUS_NOTE_CHARS, true)
    })
}


/// `POST /status/incidents`: the body is built from the checked fields only, and the reply must hold a positive id and a non-negative version.
pub async fn post_status_incident(
    client: &ApiClient,
    source: IpAddr,
    token: &SecretString,
    new: &NewStatusIncident<'_>,
) -> Result<StatusIncidentView, ApiFailure> {
    let body = json!({
        "service": new.service,
        "title": new.title,
        "published": new.published,
        "started_at": new.started_at,
        "internal_note": new.internal_note,
    })
    .to_string();
    let window = CallWindow {
        until: Instant::now() + client.deadline,
        limit: STATUS_REPLY_BYTES,
    };
    let bytes = call_window(client, &window, source, Method::POST, STATUS_INCIDENTS_PATH, Some(token), Some(body)).await?;
    let view: StatusIncidentView = serde_json::from_slice(&bytes)?;
    if view.id >= 1 && view.version >= 0 {
        Ok(view)
    } else {
        Err(ApiFailure::Malformed("incident"))
    }
}


/// `POST /cases/{id}/comments`: nothing of the answer is kept, so a stored comment is never called a failure.
pub async fn post_case_comment(client: &ApiClient, source: IpAddr, token: &SecretString, id: &str, text: &str) -> Result<(), ApiFailure> {
    if valid_case_id(id) {
        let body = json!({ "text": text }).to_string();
        call(client, source, Method::POST, &format!("cases/{id}/comments"), Some(token), Some(body))
            .await
            .map(|_ignored| ())
    } else {
        Err(ApiFailure::NotFound)
    }
}


/// An item that is not a 64 lowercase hex id or a cursor outside the base64url alphabet is a malformed answer (the item count is the pre-scan's).
pub fn check_links(page: &AlertLinkPageView) -> Result<(), ApiFailure> {
    if page.items.iter().any(|item| !valid_id(&item.alert_id)) {
        Err(ApiFailure::Malformed("links"))
    } else if page.next_cursor.as_deref().is_some_and(|cursor| !valid_cursor(cursor)) {
        Err(ApiFailure::Malformed("cursor"))
    } else {
        Ok(())
    }
}


pub fn links_path(id: &str, cursor: Option<&str>) -> String {
    let mut query = Serializer::new(String::new());
    query.append_pair("limit", &LINKS_LIMIT.to_string());
    cursor.iter().for_each(|value| {
        query.append_pair("cursor", value);
    });
    format!("cases/{id}/alerts?{}", query.finish())
}


/// `GET /cases/{id}/alerts`: the case id is checked first, the items are counted on raw slices before the typed decode.
pub async fn list_case_links(
    client: &ApiClient,
    source: IpAddr,
    token: &SecretString,
    id: &str,
    cursor: Option<&str>,
) -> Result<AlertLinkPageView, ApiFailure> {
    if valid_case_id(id) {
        let bytes = call(client, source, Method::GET, &links_path(id, cursor), Some(token), None).await?;
        scan_state_items(&bytes, LINKS_LIMIT)?;
        let page: AlertLinkPageView = serde_json::from_slice(&bytes)?;
        check_links(&page).map(|()| page)
    } else {
        Err(ApiFailure::NotFound)
    }
}


/// `POST /cases/{id}/alerts`: the case id and the alert id are checked first; nothing of the answer is kept.
pub async fn post_case_link(client: &ApiClient, source: IpAddr, token: &SecretString, id: &str, alert_id: &str) -> Result<(), ApiFailure> {
    if valid_case_id(id) && valid_id(alert_id) {
        let body = json!({ "alert_id": alert_id }).to_string();
        call(client, source, Method::POST, &format!("cases/{id}/alerts"), Some(token), Some(body))
            .await
            .map(|_ignored| ())
    } else {
        Err(ApiFailure::NotFound)
    }
}


/// The cases module's `MAX_OBSERVABLES`: the most items the observables list may hold; change both together.
pub const MAX_OBSERVABLES: usize = 500;


/// The cases module's `SEEN_IN_LIMIT`: the most case ids one observable lists.
pub const MAX_SEEN_IN: usize = 20;


/// The cases module's `MAX_OBSERVABLE_CHARS`.
pub const MAX_OBSERVABLE_CHARS: usize = 2_048;


/// The cases module's `MAX_NAME_CHARS`, the cap of the source.
pub const MAX_SOURCE_CHARS: usize = 256;


/// The API's `full` conflict code reads as the comment text elsewhere; on the observables route it can only mean observables.
pub const OBSERVABLES_FULL_KEY: &str = "error_observables_full";


pub const COMMENT_FULL_KEY: &str = "error_comment_full";


/// The API's enum names with our text key: `kind`.
pub const OBSERVABLE_KINDS: [(&str, &str); 7] = [
    ("ip", "obs_kind_ip"),
    ("domain", "obs_kind_domain"),
    ("url", "obs_kind_url"),
    ("hash", "obs_kind_hash"),
    ("email", "obs_kind_email"),
    ("filename", "obs_kind_filename"),
    ("other", "obs_kind_other"),
];


/// `tlp` with its fixed label (language neutral).
pub const OBSERVABLE_TLPS: [(&str, &str); 5] = [
    ("clear", "TLP:CLEAR"),
    ("green", "TLP:GREEN"),
    ("amber", "TLP:AMBER"),
    ("amber_strict", "TLP:AMBER+STRICT"),
    ("red", "TLP:RED"),
];


/// `pap` with its fixed label (language neutral).
pub const OBSERVABLE_PAPS: [(&str, &str); 4] = [("clear", "PAP:CLEAR"), ("green", "PAP:GREEN"), ("amber", "PAP:AMBER"), ("red", "PAP:RED")];


pub const OBSERVABLE_IOCS: [(&str, &str); 3] = [
    ("not_ioc", "obs_ioc_not_ioc"),
    ("suspected", "obs_ioc_suspected"),
    ("confirmed", "obs_ioc_confirmed"),
];


/// The table row of `name`, so only the table's own strings ever reach the API.
pub fn table_row(table: &'static [(&'static str, &'static str)], name: &str) -> Option<&'static (&'static str, &'static str)> {
    table.iter().find(|(known, _)| *known == name)
}


/// A form text for the API: not blank, at most `max` characters, no character `is_unsafe` refuses.
pub fn observable_text(text: &str, max: usize) -> bool {
    !text.trim().is_empty() && text.chars().take(max + 1).count() <= max && !text.chars().any(is_unsafe)
}


/// The five fields of the form against the fixed tables and the shapes; `None` is a refusal.
pub fn checked_observable<'form>(
    (kind, tlp, pap, ioc): (&str, &str, &str, &str),
    (value, source): (&'form str, &'form str),
) -> Option<NewObservable<'form>> {
    let kind_row = table_row(&OBSERVABLE_KINDS, kind)?;
    let tlp_row = table_row(&OBSERVABLE_TLPS, tlp)?;
    let pap_row = table_row(&OBSERVABLE_PAPS, pap)?;
    let ioc_row = table_row(&OBSERVABLE_IOCS, ioc)?;
    Some(NewObservable {
        kind: kind_row.0,
        value,
        tlp: tlp_row.0,
        pap: pap_row.0,
        ioc: ioc_row.0,
        source,
    })
    .filter(|new| observable_text(new.value, MAX_OBSERVABLE_CHARS) && observable_text(new.source, MAX_SOURCE_CHARS))
}


#[derive(Deserialize)]
pub struct SeenScan<'a> {
    #[serde(borrow)]
    pub seen_in: Vec<&'a RawValue>,
}


#[derive(Deserialize)]
pub struct AddedScan {
    pub already_present: bool,
}


/// Counts the items, then the `seen_in` ids of each, on raw slices before any typed value is built.
pub fn scan_observables(bytes: &[u8]) -> Result<(), ApiFailure> {
    let scan: ListScan = serde_json::from_slice(bytes)?;
    if scan.items.len() > MAX_OBSERVABLES {
        Err(ApiFailure::Malformed("too many items"))
    } else {
        scan.items.iter().try_for_each(|item| {
            let seen: SeenScan = serde_json::from_str(item.get())?;
            if seen.seen_in.len() > MAX_SEEN_IN {
                Err(ApiFailure::Malformed("too many cases"))
            } else {
                Ok(())
            }
        })
    }
}


/// Every enum name is one of the tables', else the whole list is malformed; a `seen_in` id outside the case grammar is shown as text, alone.
pub fn check_observables(list: &ObservableListView) -> Result<(), ApiFailure> {
    let sound = list.items.iter().all(|item| {
        table_row(&OBSERVABLE_KINDS, &item.kind).is_some()
            && table_row(&OBSERVABLE_TLPS, &item.tlp).is_some()
            && table_row(&OBSERVABLE_PAPS, &item.pap).is_some()
            && table_row(&OBSERVABLE_IOCS, &item.ioc).is_some()
    });
    if sound {
        Ok(())
    } else {
        Err(ApiFailure::Malformed("observables"))
    }
}


/// `GET /cases/{id}/observables`: the case id is checked first, items and `seen_in` are counted before the typed decode.
pub async fn list_case_observables(client: &ApiClient, source: IpAddr, token: &SecretString, id: &str) -> Result<ObservableListView, ApiFailure> {
    if valid_case_id(id) {
        let bytes = call(client, source, Method::GET, &format!("cases/{id}/observables"), Some(token), None).await?;
        scan_observables(&bytes)?;
        let list: ObservableListView = serde_json::from_slice(&bytes)?;
        check_observables(&list).map(|()| list)
    } else {
        Err(ApiFailure::NotFound)
    }
}


pub fn observables_full(failure: ApiFailure) -> ApiFailure {
    match failure {
        ApiFailure::Conflict(COMMENT_FULL_KEY) => ApiFailure::Conflict(OBSERVABLES_FULL_KEY),
        other => other,
    }
}


/// `POST /cases/{id}/observables`: the case id is checked first; the answer is read for `already_present` only.
pub async fn post_case_observable(
    client: &ApiClient,
    source: IpAddr,
    token: &SecretString,
    id: &str,
    new: &NewObservable<'_>,
) -> Result<bool, ApiFailure> {
    if valid_case_id(id) {
        let body = json!({ "kind": new.kind, "value": new.value, "tlp": new.tlp, "pap": new.pap, "ioc": new.ioc, "source": new.source }).to_string();
        let bytes = call(client, source, Method::POST, &format!("cases/{id}/observables"), Some(token), Some(body))
            .await
            .map_err(observables_full)?;
        let added: AddedScan = serde_json::from_slice(&bytes)?;
        Ok(added.already_present)
    } else {
        Err(ApiFailure::NotFound)
    }
}


/// The fixed spelling of an entity kind of the risk API, `None` for anything else.
pub fn risk_kind(text: &str) -> Option<&'static str> {
    RISK_KINDS.iter().find(|kind| **kind == text).copied()
}


pub fn risk_path(kind: Option<&str>) -> String {
    let mut query = Serializer::new(String::new());
    query.append_pair("limit", &RISK_LIMIT.to_string());
    kind.iter().for_each(|value| {
        query.append_pair("kind", value);
    });
    format!("risk/entities?{}", query.finish())
}


pub fn check_risk_list(list: &RiskListView) -> Result<(), ApiFailure> {
    if list.entities.len() > MAX_RISK_ENTITIES {
        Err(ApiFailure::Malformed("too many entities"))
    } else {
        Ok(())
    }
}


pub fn check_risk_detail(detail: &RiskDetailView, kind: &str, id: &str) -> Result<(), ApiFailure> {
    if detail.entity.kind != kind || detail.entity.id != id {
        Err(ApiFailure::Malformed("entity differs"))
    } else if detail.entity.value > MAX_RISK_VALUE {
        Err(ApiFailure::Malformed("score"))
    } else {
        Ok(())
    }
}


pub async fn list_risk(client: &ApiClient, source: IpAddr, token: &SecretString, kind: Option<&str>) -> Result<RiskListView, ApiFailure> {
    let bytes = call(client, source, Method::GET, &risk_path(kind), Some(token), None).await?;
    let list: RiskListView = serde_json::from_slice(&bytes)?;
    check_risk_list(&list).map(|()| list)
}


/// A kind outside `host` and `user` or an id outside the asset id grammar is a missing entity without any call; the path holds the encoded id only.
pub async fn get_risk_entity(client: &ApiClient, source: IpAddr, token: &SecretString, kind: &str, id: &str) -> Result<RiskDetailView, ApiFailure> {
    match risk_kind(kind).filter(|_| valid_asset_id(id)) {
        Some(fixed) => {
            let path = format!("risk/entities/{fixed}/{}", encode_asset_id(id));
            let bytes = call(client, source, Method::GET, &path, Some(token), None).await?;
            let detail: RiskDetailView = serde_json::from_slice(&bytes)?;
            check_risk_detail(&detail, fixed, id).map(|()| detail)
        }
        None => Err(ApiFailure::NotFound),
    }
}


/// The fixed spelling of a certificate filter, `None` for anything else.
pub fn cert_filter(text: &str) -> Option<&'static str> {
    CERT_FILTERS.iter().find(|filter| **filter == text).copied()
}


/// The certificate cursor of the API: a signed decimal time, `:` and a 64 character fingerprint, at most 85 characters.
pub fn valid_cert_cursor(cursor: &str) -> bool {
    cursor.len() <= MAX_CERT_CURSOR_CHARS
        && cursor.split_once(':').is_some_and(|(time, fingerprint)| {
            let digits = time.strip_prefix('-').unwrap_or(time);
            !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit()) && valid_id(fingerprint)
        })
}


/// `expiring_before` is computed by the caller from its clock and a fixed filter, never taken from the browser.
pub fn certs_path(cursor: Option<&str>, expiring_before: Option<i64>) -> String {
    let mut query = Serializer::new(String::new());
    query.append_pair("limit", &CERT_LIMIT.to_string());
    expiring_before.iter().for_each(|seconds| {
        query.append_pair("expiring_before", &seconds.to_string());
    });
    cursor.iter().for_each(|value| {
        query.append_pair("cursor", value);
    });
    format!("certificates?{}", query.finish())
}


pub fn check_cert_list(list: &CertListView) -> Result<(), ApiFailure> {
    if list.next_cursor.as_deref().is_some_and(|cursor| !valid_cert_cursor(cursor)) {
        Err(ApiFailure::Malformed("cursor"))
    } else {
        Ok(())
    }
}


pub fn check_cert_detail(detail: &CertDetailView, fingerprint: &str) -> Result<(), ApiFailure> {
    if detail.cert.fingerprint != fingerprint {
        Err(ApiFailure::Malformed("fingerprint differs"))
    } else {
        Ok(())
    }
}


pub const MAX_CERT_DNS_NAMES: usize = 1000;


#[derive(Deserialize)]
pub struct ListScan<'a> {
    #[serde(borrow)]
    pub items: Vec<&'a RawValue>,
}


#[derive(Deserialize)]
pub struct NamesScan<'a> {
    #[serde(borrow)]
    pub dns_names: Vec<&'a RawValue>,
}


#[derive(Deserialize)]
pub struct DetailScan<'a> {
    #[serde(borrow)]
    pub dns_names: Vec<&'a RawValue>,
    #[serde(borrow)]
    pub sightings: Vec<&'a RawValue>,
}


/// Counts items and DNS names on raw slices, before any typed value is built.
pub fn scan_cert_list(bytes: &[u8]) -> Result<(), ApiFailure> {
    let scan: ListScan = serde_json::from_slice(bytes)?;
    if scan.items.len() > MAX_ITEMS {
        Err(ApiFailure::Malformed("too many items"))
    } else {
        scan.items.iter().try_for_each(|item| {
            let names: NamesScan = serde_json::from_str(item.get())?;
            if names.dns_names.len() > MAX_CERT_DNS_NAMES {
                Err(ApiFailure::Malformed("too many DNS names"))
            } else {
                Ok(())
            }
        })
    }
}


pub fn scan_cert_detail(bytes: &[u8]) -> Result<(), ApiFailure> {
    let scan: DetailScan = serde_json::from_slice(bytes)?;
    if scan.dns_names.len() > MAX_CERT_DNS_NAMES {
        Err(ApiFailure::Malformed("too many DNS names"))
    } else if scan.sightings.len() > MAX_CERT_SIGHTINGS {
        Err(ApiFailure::Malformed("too many sightings"))
    } else {
        Ok(())
    }
}


pub async fn list_certs(
    client: &ApiClient,
    source: IpAddr,
    token: &SecretString,
    cursor: Option<&str>,
    expiring_before: Option<i64>,
) -> Result<CertListView, ApiFailure> {
    let bytes = call(client, source, Method::GET, &certs_path(cursor, expiring_before), Some(token), None).await?;
    scan_cert_list(&bytes)?;
    let list: CertListView = serde_json::from_slice(&bytes)?;
    check_cert_list(&list).map(|()| list)
}


/// A fingerprint that is not 64 lower-case hex digits is a missing certificate without any call.
pub async fn get_cert(client: &ApiClient, source: IpAddr, token: &SecretString, fingerprint: &str) -> Result<CertDetailView, ApiFailure> {
    if valid_id(fingerprint) {
        let bytes = call(client, source, Method::GET, &format!("certificates/{fingerprint}"), Some(token), None).await?;
        scan_cert_detail(&bytes)?;
        let detail: CertDetailView = serde_json::from_slice(&bytes)?;
        check_cert_detail(&detail, fingerprint).map(|()| detail)
    } else {
        Err(ApiFailure::NotFound)
    }
}


pub const HUNT_LIMIT: u32 = 100;


pub const MAX_HUNT_CURSOR_CHARS: usize = 114;


pub const MAX_PACK_ID_CHARS: usize = 64;


/// The hunt cursor of the API: unpadded base64url, at most 114 characters.
pub fn valid_hunt_cursor(cursor: &str) -> bool {
    !cursor.is_empty() && cursor.len() <= MAX_HUNT_CURSOR_CHARS && BASE64URL_NOPAD.decode(cursor.as_bytes()).is_ok()
}


/// The pack id grammar of the hunt-packs module: `[a-z0-9][a-z0-9_.-]{0,63}`.
pub fn valid_pack_id(id: &str) -> bool {
    let mut characters = id.chars();
    id.len() <= MAX_PACK_ID_CHARS
        && characters
            .next()
            .is_some_and(|first| first.is_ascii_lowercase() || first.is_ascii_digit())
        && characters.all(|next| next.is_ascii_lowercase() || next.is_ascii_digit() || matches!(next, '_' | '.' | '-'))
}


pub fn hunts_path(cursor: Option<&str>) -> String {
    let mut query = Serializer::new(String::new());
    query.append_pair("limit", &HUNT_LIMIT.to_string());
    cursor.iter().for_each(|value| {
        query.append_pair("cursor", value);
    });
    format!("hunts/findings?{}", query.finish())
}


pub fn check_hunt_list(list: &FindingsView) -> Result<(), ApiFailure> {
    if list.next_cursor.as_deref().is_some_and(|cursor| !valid_hunt_cursor(cursor)) {
        Err(ApiFailure::Malformed("cursor"))
    } else {
        Ok(())
    }
}


/// Counts the items on raw slices, at most the limit that was sent, before any typed value is built.
pub fn scan_hunt_list(bytes: &[u8]) -> Result<(), ApiFailure> {
    let scan: ListScan = serde_json::from_slice(bytes)?;
    if scan.items.len() > HUNT_LIMIT as usize {
        Err(ApiFailure::Malformed("too many items"))
    } else {
        Ok(())
    }
}


pub async fn list_findings(client: &ApiClient, source: IpAddr, token: &SecretString, cursor: Option<&str>) -> Result<FindingsView, ApiFailure> {
    let bytes = call(client, source, Method::GET, &hunts_path(cursor), Some(token), None).await?;
    scan_hunt_list(&bytes)?;
    let list: FindingsView = serde_json::from_slice(&bytes)?;
    check_hunt_list(&list).map(|()| list)
}


/// The grouping route's `MAX_GROUPS`.
pub const MAX_GROUPS: usize = 1_000;


/// The grouping route's `MAX_ALERTS_PER_GROUP`.
pub const MAX_GROUP_IDS: usize = 50;


pub const GROUPS_PATH: &str = "alert-groups";


#[derive(Deserialize)]
pub struct GroupsScan<'a> {
    #[serde(borrow)]
    pub groups: Vec<&'a RawValue>,
}


#[derive(Deserialize)]
pub struct GroupIdsScan<'a> {
    #[serde(borrow)]
    pub alert_ids: Vec<&'a RawValue>,
}


/// Counts the groups, then the ids of each, on raw slices before any typed value is built.
pub fn scan_groups(bytes: &[u8]) -> Result<(), ApiFailure> {
    let scan: GroupsScan = serde_json::from_slice(bytes)?;
    if scan.groups.len() > MAX_GROUPS {
        Err(ApiFailure::Malformed("too many groups"))
    } else {
        scan.groups.iter().try_for_each(|group| {
            let ids: GroupIdsScan = serde_json::from_str(group.get())?;
            if ids.alert_ids.len() > MAX_GROUP_IDS {
                Err(ApiFailure::Malformed("too many alert ids"))
            } else {
                Ok(())
            }
        })
    }
}


/// The alerts store's `MAX_ENTITY_CHARS`: host and user names.
pub const GROUPS_ENTITY_CHARS: usize = 256;


/// The alerts store's `MAX_RULE_ID_CHARS`.
pub const GROUPS_RULE_CHARS: usize = 128;


/// The longest JSON form of one stored character: ESC is written as six bytes.
pub const GROUPS_JSON_BYTES_PER_CHAR: usize = 6;


/// An alert id between quotes, then a comma.
pub const GROUPS_ID_BYTES: usize = 67;


/// The fixed keys, the two counts, the two times, the severity and the flags of one group, with a wide margin.
pub const GROUPS_FIXED_BYTES: usize = 512;


/// One worst-case group: rule, host and user at their caps in the longest JSON form, the representative and `MAX_GROUP_IDS` ids.
pub const GROUPS_WORST_GROUP_BYTES: usize =
    GROUPS_JSON_BYTES_PER_CHAR * (GROUPS_RULE_CHARS + 2 * GROUPS_ENTITY_CHARS) + GROUPS_ID_BYTES * (MAX_GROUP_IDS + 1) + GROUPS_FIXED_BYTES;


/// The envelope: `complete`, `alerts_read` and `oldest_read`, with a wide margin.
pub const GROUPS_HEADER_BYTES: usize = 1_024;


/// The reply cap of the groups route: `MAX_GROUPS` worst-case groups, derived, never typed (about 7.4 MiB).
pub const GROUPS_BODY_LIMIT: usize = GROUPS_HEADER_BYTES + MAX_GROUPS * GROUPS_WORST_GROUP_BYTES;


pub async fn list_groups(client: &ApiClient, source: IpAddr, token: &SecretString) -> Result<GroupListView, ApiFailure> {
    let bytes = call_limited(client, source, GROUPS_PATH, token, GROUPS_BODY_LIMIT).await?;
    scan_groups(&bytes)?;
    Ok(serde_json::from_slice(&bytes)?)
}


pub const COMPLIANCE_LIMIT: u32 = 100;


pub const MAX_STATE_ASSET_ITEMS: usize = 1000;


pub const MAX_STATE_ID_CHARS: usize = 50;


pub const MAX_STATE_ASSET_CHARS: usize = 100;


pub const STATE_ID_PUNCTUATION: &str = "._-";


pub const STATE_ASSET_PUNCTUATION: &str = "._+-:@/~^";


pub const STATE_FIELD_SEPARATOR: char = '\0';


/// Two hexadecimal characters per byte of `baseline NUL control NUL asset`, at the longest each: the API's `MAX_CURSOR_HEX`.
pub const MAX_STATE_CURSOR_HEX: usize = 2 * (2 * MAX_STATE_ID_CHARS + MAX_STATE_ASSET_CHARS + 2);


pub const STATE_VERDICTS: [&str; 4] = ["fail", "error", "excepted", "pass"];


pub const VERDICT_ALL: &str = "all";


pub const VERDICT_DEFAULT: &str = "fail";


/// Alphanumeric first, then alphanumerics and `punctuation`, at most `max` characters: the grammar of the compliance module.
pub fn state_grammar(text: &str, max: usize, punctuation: &str) -> bool {
    let mut characters = text.chars();
    text.chars().take(max + 1).count() <= max
        && characters.next().is_some_and(|first| first.is_ascii_alphanumeric())
        && characters.all(|next| next.is_ascii_alphanumeric() || punctuation.contains(next))
}


/// A baseline name or control id of the compliance module.
pub fn valid_state_id(text: &str) -> bool {
    state_grammar(text, MAX_STATE_ID_CHARS, STATE_ID_PUNCTUATION)
}


/// An asset of the compliance module (`is_asset` there); it is percent-encoded into every path.
pub fn valid_state_asset(text: &str) -> bool {
    state_grammar(text, MAX_STATE_ASSET_CHARS, STATE_ASSET_PUNCTUATION)
}


/// The state cursor of the API: lowercase hexadecimal of `baseline NUL control NUL asset`, every field inside its grammar.
pub fn valid_state_cursor(cursor: &str) -> bool {
    cursor.len() <= MAX_STATE_CURSOR_HEX
        && HEXLOWER
            .decode(cursor.as_bytes())
            .ok()
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .is_some_and(|joined| {
                matches!(
                    joined.split(STATE_FIELD_SEPARATOR).collect::<Vec<_>>().as_slice(),
                    [baseline, control, asset] if valid_state_id(baseline) && valid_state_id(control) && valid_state_asset(asset)
                )
            })
}


/// The fixed spelling of a verdict filter (`all` or one of the four verdicts), `None` for anything else.
pub fn verdict_filter(text: &str) -> Option<&'static str> {
    STATE_VERDICTS.iter().chain([&VERDICT_ALL]).find(|verdict| **verdict == text).copied()
}


pub fn states_path(verdict: &str, baseline: Option<&str>, cursor: Option<&str>) -> String {
    let mut query = Serializer::new(String::new());
    query.append_pair("verdict", verdict);
    query.append_pair("limit", &COMPLIANCE_LIMIT.to_string());
    baseline.iter().for_each(|value| {
        query.append_pair("baseline", value);
    });
    cursor.iter().for_each(|value| {
        query.append_pair("cursor", value);
    });
    format!("compliance/state?{}", query.finish())
}


pub fn check_state_list(list: &StateListView) -> Result<(), ApiFailure> {
    if list.next_cursor.as_deref().is_some_and(|cursor| !valid_state_cursor(cursor)) {
        Err(ApiFailure::Malformed("cursor"))
    } else {
        Ok(())
    }
}


/// Counts items on raw slices, at most `max`, before any typed value is built.
pub fn scan_state_items(bytes: &[u8], max: usize) -> Result<(), ApiFailure> {
    let scan: ListScan = serde_json::from_slice(bytes)?;
    if scan.items.len() > max {
        Err(ApiFailure::Malformed("too many items"))
    } else {
        Ok(())
    }
}


pub async fn list_states(
    client: &ApiClient,
    source: IpAddr,
    token: &SecretString,
    verdict: &str,
    baseline: Option<&str>,
    cursor: Option<&str>,
) -> Result<StateListView, ApiFailure> {
    read_states(client, source, token, &states_path(verdict, baseline, cursor), COMPLIANCE_LIMIT as usize).await
}


pub async fn read_states(client: &ApiClient, source: IpAddr, token: &SecretString, path: &str, max: usize) -> Result<StateListView, ApiFailure> {
    let bytes = call(client, source, Method::GET, path, Some(token), None).await?;
    scan_state_items(&bytes, max)?;
    let list: StateListView = serde_json::from_slice(&bytes)?;
    check_state_list(&list).map(|()| list)
}


/// One row of any verdict is enough to know that a report exists.
pub const REPORT_PROBE: &str = "compliance/state?verdict=all&limit=1";


pub async fn probe_reports(client: &ApiClient, source: IpAddr, token: &SecretString) -> Result<StateListView, ApiFailure> {
    read_states(client, source, token, REPORT_PROBE, 1).await
}


/// Nothing at all in the first page of a whole verdict: the one answer that leaves open whether a report exists.
pub fn no_state(list: &StateListView, baseline: Option<&str>, cursor: Option<&str>) -> bool {
    list.items.is_empty() && list.skipped == 0 && list.next_cursor.is_none() && baseline.is_none() && cursor.is_none()
}


/// An asset outside the module's grammar is a missing asset without any call.
pub async fn get_state_asset(client: &ApiClient, source: IpAddr, token: &SecretString, asset: &str) -> Result<StateAssetView, ApiFailure> {
    if valid_state_asset(asset) {
        let path = format!("compliance/assets/{}", encode_asset_id(asset));
        let bytes = call(client, source, Method::GET, &path, Some(token), None).await?;
        scan_state_items(&bytes, MAX_STATE_ASSET_ITEMS)?;
        serde_json::from_slice(&bytes).map_err(ApiFailure::from)
    } else {
        Err(ApiFailure::NotFound)
    }
}


/// The limit sent to the vulnerability findings list, under its `MAX_PAGE_LIMIT` of 500.
pub const VULN_LIMIT: u32 = 100;


/// The vulnerability API's `MAX_ASSET_FINDINGS`: the most items one asset detail may hold.
pub const MAX_VULN_ASSET_ITEMS: usize = 1000;


/// The vulnerability API's `MAX_FIELD_BYTES`.
pub const MAX_VULN_FIELD_BYTES: usize = 128;


/// The vulnerability API's `CURSOR_FIELDS`: a priority and four fields.
pub const VULN_CURSOR_FIELDS: usize = 5;


/// The vulnerability API's `MAX_PRIORITY_DIGITS`.
pub const MAX_VULN_PRIORITY_DIGITS: usize = 10;


/// The vulnerability API's `MAX_CURSOR_BYTES`.
pub const MAX_VULN_CURSOR_BYTES: usize = MAX_VULN_PRIORITY_DIGITS + (VULN_CURSOR_FIELDS - 1) * (MAX_VULN_FIELD_BYTES + 1);


pub const VULN_CURSOR_SEPARATOR: char = ' ';


pub const VULN_SCORE_MIN: f64 = 0.0;


pub const VULN_CVSS_MAX: f64 = 10.0;


pub const VULN_EPSS_MAX: f64 = 1.0;


/// The vulnerability store's `is_field` (copy): printable ASCII without space or a leading `-`, 1 to 128 bytes.
pub fn valid_vuln_field(text: &str) -> bool {
    (1..=MAX_VULN_FIELD_BYTES).contains(&text.len()) && !text.starts_with('-') && text.chars().all(|found| found.is_ascii_graphic())
}


/// An asset segment: the store's field grammar and never `.` or `..`, which the URL parser would read as dot segments.
pub fn valid_vuln_asset(text: &str) -> bool {
    valid_vuln_field(text) && !matches!(text, "." | "..")
}


/// The vulnerability store's cursor grammar (copy): a canonical `u32` priority and four fields, space separated.
pub fn valid_vuln_cursor(cursor: &str) -> bool {
    let parts: Vec<&str> = if cursor.len() > MAX_VULN_CURSOR_BYTES {
        Vec::new()
    } else {
        cursor.split(VULN_CURSOR_SEPARATOR).collect()
    };
    let priority_fits = parts
        .first()
        .is_some_and(|digits| digits.parse::<u32>().is_ok_and(|parsed| parsed.to_string() == *digits));
    parts.len() == VULN_CURSOR_FIELDS && priority_fits && parts.iter().skip(1).all(|part| valid_vuln_field(part))
}


/// A raw JSON score as a number inside `VULN_SCORE_MIN..=max`, `None` for a string, a null, an infinity or anything out of range.
pub fn vuln_score(raw: &RawValue, max: f64) -> Option<f64> {
    raw.get()
        .parse::<f64>()
        .ok()
        .filter(|score| score.is_finite() && score.is_sign_positive() && (VULN_SCORE_MIN..=max).contains(score))
}


pub fn vulns_path(cursor: Option<&str>) -> String {
    let mut query = Serializer::new(String::new());
    query.append_pair("limit", &VULN_LIMIT.to_string());
    cursor.iter().for_each(|value| {
        query.append_pair("cursor", value);
    });
    format!("vulnerabilities/findings?{}", query.finish())
}


pub fn check_vuln_list(list: &VulnListView) -> Result<(), ApiFailure> {
    if list.next_cursor.as_deref().is_some_and(|cursor| !valid_vuln_cursor(cursor)) {
        Err(ApiFailure::Malformed("cursor"))
    } else {
        Ok(())
    }
}


pub async fn list_vulns(
    client: &ApiClient,
    until: Instant,
    source: IpAddr,
    token: &SecretString,
    cursor: Option<&str>,
) -> Result<VulnListView, ApiFailure> {
    let bytes = call_until(client, until, source, Method::GET, &vulns_path(cursor), Some(token), None).await?;
    scan_state_items(&bytes, VULN_LIMIT as usize)?;
    let list: VulnListView = serde_json::from_slice(&bytes)?;
    check_vuln_list(&list).map(|()| list)
}


/// The machines of the vulnerability API, which takes no parameter here.
pub const MACHINES_PATH: &str = "vulnerabilities/systems";


/// The vulnerability API's `MAX_LISTED_MACHINES`: the most machines one answer may hold.
pub const MAX_MACHINES: usize = 500;


pub async fn list_machines(client: &ApiClient, until: Instant, source: IpAddr, token: &SecretString) -> Result<MachinesView, ApiFailure> {
    let bytes = call_until(client, until, source, Method::GET, MACHINES_PATH, Some(token), None).await?;
    scan_state_items(&bytes, MAX_MACHINES)?;
    serde_json::from_slice(&bytes).map_err(ApiFailure::from)
}


pub fn machine_row(view: MachineView, now: i64) -> MachineRow {
    MachineRow {
        system: system_cell(view.system.as_deref(), now),
        look: view.scanned_at.as_deref().map(|date| look_date(Some(date), now)),
        asset: view.asset,
    }
}


/// The table of a read that may have failed: only a session that ended is a failure of the page, any other is told in the place of the table.
pub fn machines_table(read: Result<MachinesView, ApiFailure>, now: i64) -> Result<MachinesTable, ApiFailure> {
    match read {
        Ok(view) => Ok(MachinesTable::Read {
            rows: view.items.into_iter().map(|item| machine_row(item, now)).collect(),
            skipped: view.skipped,
            truncated: view.truncated,
        }),
        Err(ApiFailure::Unauthorized) => Err(ApiFailure::Unauthorized),
        Err(failure) => {
            let word = failure_word(&failure);
            tracing::warn!(word, "the machines cannot be read");
            Ok(MachinesTable::Failed)
        }
    }
}


/// An asset outside the store's grammar is `BadId` without any call: only the API can say that a machine was never checked.
pub async fn get_vuln_asset(client: &ApiClient, source: IpAddr, token: &SecretString, asset: &str) -> Result<VulnAssetView, ApiFailure> {
    if valid_vuln_asset(asset) {
        let path = format!("vulnerabilities/assets/{}", encode_asset_id(asset));
        let bytes = call(client, source, Method::GET, &path, Some(token), None).await?;
        scan_state_items(&bytes, MAX_VULN_ASSET_ITEMS)?;
        serde_json::from_slice(&bytes).map_err(ApiFailure::from)
    } else {
        Err(ApiFailure::BadId)
    }
}


/// The oncall API's `MAX_OPEN_ALERTS`: the limit sent, and the most items one list may hold.
pub const ONCALL_LIMIT: u32 = 1000;


/// The oncall API's `MAX_FINGERPRINT_BYTES`.
pub const MAX_ONCALL_FINGERPRINT_BYTES: usize = 256;


/// The four phases the oncall API names.
pub const ONCALL_STATES: [&str; 4] = ["open", "acknowledged", "escalated", "resolved"];


/// The phases the oncall lifecycle lets `acknowledge` apply to (`lifecycle::transition`): change both together.
pub const ONCALL_ACKNOWLEDGE_STATES: [&str; 2] = ["open", "escalated"];


/// The phases `resolve` applies to: every one but `resolved`.
pub const ONCALL_RESOLVE_STATES: [&str; 3] = ["open", "acknowledged", "escalated"];


/// The oncall store's `valid_text`: printable ASCII and single inner spaces, at most `max` bytes.
pub fn valid_oncall_text(text: &str, max: usize) -> bool {
    !text.is_empty()
        && text.len() <= max
        && text.chars().all(|found| found.is_ascii_graphic() || found == ' ')
        && !text.starts_with(' ')
        && !text.ends_with(' ')
        && !text.contains("  ")
}


/// Digits only and inside `i64`, like the oncall API's `parse_id`.
pub fn parse_oncall_id(text: &str) -> Option<i64> {
    text.bytes().all(|byte| byte.is_ascii_digit()).then(|| text.parse::<i64>().ok()).flatten()
}


pub fn oncall_path() -> String {
    format!("oncall/alerts?limit={ONCALL_LIMIT}")
}


pub async fn list_oncall(client: &ApiClient, source: IpAddr, token: &SecretString) -> Result<OncallListView, ApiFailure> {
    let bytes = call(client, source, Method::GET, &oncall_path(), Some(token), None).await?;
    scan_state_items(&bytes, ONCALL_LIMIT as usize)?;
    serde_json::from_slice(&bytes).map_err(ApiFailure::from)
}


/// An id outside `i64` digits is a missing alert without any call; the answer must carry the id asked for.
pub async fn get_oncall_alert(client: &ApiClient, source: IpAddr, token: &SecretString, id: &str) -> Result<OncallAlertView, ApiFailure> {
    match parse_oncall_id(id) {
        Some(number) => {
            let bytes = call(client, source, Method::GET, &format!("oncall/alerts/{number}"), Some(token), None).await?;
            let alert: OncallAlertView = serde_json::from_slice(&bytes)?;
            if alert.id == number {
                Ok(alert)
            } else {
                Err(ApiFailure::Malformed("alert id differs"))
            }
        }
        None => Err(ApiFailure::BadId),
    }
}


/// The fixed path word of one action.
pub fn oncall_action_name(action: OncallAction) -> &'static str {
    match action {
        OncallAction::Acknowledge => "acknowledge",
        OncallAction::Resolve => "resolve",
    }
}


/// The phases an action can apply to.
pub fn oncall_action_states(action: OncallAction) -> &'static [&'static str] {
    match action {
        OncallAction::Acknowledge => &ONCALL_ACKNOWLEDGE_STATES,
        OncallAction::Resolve => &ONCALL_RESOLVE_STATES,
    }
}


/// `POST /oncall/alerts/{id}/{action}` with the empty object the API demands; the answer must carry the id asked for.
pub async fn post_oncall_change(
    client: &ApiClient,
    source: IpAddr,
    token: &SecretString,
    id: &str,
    action: OncallAction,
) -> Result<OncallAlertView, ApiFailure> {
    match parse_oncall_id(id) {
        Some(number) => {
            let path = format!("oncall/alerts/{number}/{}", oncall_action_name(action));
            let bytes = call(client, source, Method::POST, &path, Some(token), Some("{}".to_owned())).await?;
            let alert: OncallAlertView = serde_json::from_slice(&bytes)?;
            if alert.id == number {
                Ok(alert)
            } else {
                Err(ApiFailure::Malformed("alert id differs"))
            }
        }
        None => Err(ApiFailure::BadId),
    }
}


/// The most reports one list may hold: the grc and attack-paths `MAX_LIST_LIMIT`, sent as `limit` and the pre-scan cap.
pub const REPORT_LIMIT: usize = 100;


/// The grc `MAX_ID_CHARS`.
pub const MAX_REPORT_FRAMEWORK_CHARS: usize = 64;


/// The grc `is_identifier(_, MAX_ID_CHARS)`: an ASCII alphanumeric first, then alphanumerics and `._-`.
pub fn valid_report_framework(text: &str) -> bool {
    let mut characters = text.chars();
    text.len() <= MAX_REPORT_FRAMEWORK_CHARS
        && characters.next().is_some_and(|first| first.is_ascii_alphanumeric())
        && characters.all(|next| next.is_ascii_alphanumeric() || matches!(next, '.' | '_' | '-'))
}


/// Digits only and inside `i64`, like the two report APIs' id parsers.
pub fn parse_report_id(text: &str) -> Option<i64> {
    parse_oncall_id(text)
}


pub fn grc_list_path(framework: Option<&str>) -> String {
    framework.map_or_else(
        || format!("grc/reports?limit={REPORT_LIMIT}"),
        |name| format!("grc/reports?limit={REPORT_LIMIT}&framework={name}"),
    )
}


/// The rows one backup page asks for: the API's default, also the pre-scan cap.
pub const BACKUP_LIMIT: usize = 100;


pub fn backup_list_path() -> String {
    format!("backups/restore-tests?limit={BACKUP_LIMIT}")
}


pub async fn list_backups(client: &ApiClient, source: IpAddr, token: &SecretString) -> Result<BackupListView, ApiFailure> {
    let bytes = call(client, source, Method::GET, &backup_list_path(), Some(token), None).await?;
    scan_state_items(&bytes, BACKUP_LIMIT)?;
    serde_json::from_slice(&bytes).map_err(ApiFailure::from)
}


/// The sla-report `MAX_LIST_LIMIT`, sent as `limit` and the pre-scan cap.
pub const SLA_LIST_LIMIT: usize = 200;


/// The sla-report `DEFAULT_MAX_SERVICES`: the most lines one report holds.
pub const SLA_LINES_LIMIT: usize = 500;


/// The sla-report `MAX_CSV_BYTES`.
pub const SLA_CSV_LIMIT: usize = 4_194_304;


/// The sla-report `MAX_REPORT_ID_BYTES`.
pub const SLA_ID_BYTES: usize = 81;


/// The sla-report `MAX_CURSOR_DIGITS`.
pub const SLA_CURSOR_DIGITS: usize = 19;


/// The sla-report period stamp `YYYYMMDDTHHMMSSZ`.
pub const SLA_STAMP_CHARS: usize = 16;


pub const SLA_STAMP_T_AT: usize = 8;


pub const SLA_STAMP_Z_AT: usize = 15;


pub fn sla_stamp_ok(stamp: &str) -> bool {
    stamp.len() == SLA_STAMP_CHARS
        && stamp.char_indices().all(|(index, character)| match index {
            SLA_STAMP_T_AT => character == 'T',
            SLA_STAMP_Z_AT => character == 'Z',
            _ => character.is_ascii_digit(),
        })
}


pub fn sla_definition_ok(text: &str) -> bool {
    let mut characters = text.chars();
    characters.next().is_some_and(|first| first.is_ascii_alphanumeric())
        && characters.all(|next| next.is_ascii_alphanumeric() || matches!(next, '_' | '.' | '-'))
}


/// The sla-report `report_id_ok`: a definition id, `_` and the 16-character period stamp, at most 81 ASCII bytes.
pub fn valid_sla_report_id(id: &str) -> bool {
    id.len() <= SLA_ID_BYTES
        && id.is_ascii()
        && id
            .rsplit_once('_')
            .is_some_and(|(head, stamp)| sla_definition_ok(head) && sla_stamp_ok(stamp))
}


/// The sla-report `parse_cursor`: one to 19 digits, no leading zero, a positive `i64`.
pub fn valid_sla_cursor(text: &str) -> bool {
    text.len() <= SLA_CURSOR_DIGITS && !text.starts_with('0') && text.bytes().all(|byte| byte.is_ascii_digit()) && text.parse::<i64>().is_ok()
}


pub fn sla_list_path(cursor: Option<&str>) -> String {
    cursor.map_or_else(
        || format!("sla/reports?limit={SLA_LIST_LIMIT}"),
        |digits| format!("sla/reports?limit={SLA_LIST_LIMIT}&cursor={digits}"),
    )
}


/// A cursor outside the grammar is a 400 without any call; a `next_cursor` outside it is a malformed answer.
pub async fn list_sla(client: &ApiClient, source: IpAddr, token: &SecretString, cursor: Option<&str>) -> Result<SlaListView, ApiFailure> {
    match cursor.filter(|digits| !valid_sla_cursor(digits)) {
        Some(_refused) => Err(ApiFailure::BadRequest),
        None => {
            let bytes = call(client, source, Method::GET, &sla_list_path(cursor), Some(token), None).await?;
            scan_state_items(&bytes, SLA_LIST_LIMIT)?;
            let list: SlaListView = serde_json::from_slice(&bytes)?;
            match list.next_cursor.as_deref().filter(|digits| !valid_sla_cursor(digits)) {
                Some(_refused) => Err(ApiFailure::Malformed("next cursor")),
                None => Ok(list),
            }
        }
    }
}


/// An id outside the module's grammar is a missing report without any call; the lines are counted on raw slices before they are decoded.
pub async fn get_sla(client: &ApiClient, source: IpAddr, token: &SecretString, id: &str) -> Result<SlaReportView, ApiFailure> {
    if valid_sla_report_id(id) {
        let bytes = call(client, source, Method::GET, &format!("sla/reports/{id}"), Some(token), None).await?;
        let scan: SlaBodyScan = serde_json::from_slice(&bytes)?;
        if scan.lines.len() > SLA_LINES_LIMIT {
            Err(ApiFailure::Malformed("too many lines"))
        } else {
            let lines = scan
                .lines
                .iter()
                .map(|raw| serde_json::from_str(raw.get()))
                .collect::<Result<Vec<_>, _>>()?;
            Ok(SlaReportView {
                id: id.to_owned(),
                start: scan.start,
                end: scan.end,
                lines,
                totals: scan.totals,
            })
        }
    } else {
        Err(ApiFailure::NotFound)
    }
}


/// The CSV export of a stored report, the API's bytes under the CSV cap.
pub async fn get_sla_csv(client: &ApiClient, source: IpAddr, token: &SecretString, id: &str) -> Result<Vec<u8>, ApiFailure> {
    if valid_sla_report_id(id) {
        call_limited(client, source, &format!("sla/reports/{id}/csv"), token, SLA_CSV_LIMIT).await
    } else {
        Err(ApiFailure::NotFound)
    }
}


/// The response-playbooks `MAX_PAGE_SIZE`: sent as `limit` and the pre-scan cap (the module answers 400 above it).
pub const PLAYBOOK_LIST_LIMIT: usize = 100;


/// The most bytes one run reply may hold: the module's stored trace text cap, the API escapes and wraps it.
pub const PLAYBOOK_RUN_BODY_LIMIT: usize = 262_144;


/// More trace elements than this is a fixed line, never a partial trace.
pub const PLAYBOOK_TRACE_ELEMENTS: usize = 2_048;


/// The response-playbooks `MAX_CURSOR_DIGITS` is the SLA one: the cursor is `valid_sla_cursor`.
pub fn playbook_list_path(cursor: Option<&str>) -> String {
    cursor.map_or_else(
        || format!("playbooks/runs?limit={PLAYBOOK_LIST_LIMIT}"),
        |digits| format!("playbooks/runs?limit={PLAYBOOK_LIST_LIMIT}&cursor={digits}"),
    )
}


/// A cursor outside the grammar is a 400 without any call; a `next_cursor` outside it is a malformed answer.
pub async fn list_playbook_runs(
    client: &ApiClient,
    source: IpAddr,
    token: &SecretString,
    cursor: Option<&str>,
) -> Result<PlaybookListView, ApiFailure> {
    match cursor.filter(|digits| !valid_sla_cursor(digits)) {
        Some(_refused) => Err(ApiFailure::BadRequest),
        None => {
            let bytes = call(client, source, Method::GET, &playbook_list_path(cursor), Some(token), None).await?;
            scan_state_items(&bytes, PLAYBOOK_LIST_LIMIT)?;
            let list: PlaybookListView = serde_json::from_slice(&bytes)?;
            match list.next_cursor.as_deref().filter(|digits| !valid_sla_cursor(digits)) {
                Some(_refused) => Err(ApiFailure::Malformed("next cursor")),
                None => Ok(list),
            }
        }
    }
}


/// One trace element alone: one that does not decode is `None` and logged by class only (serde's message repeats peer text).
pub fn decode_trace_step(raw: &RawValue) -> Option<TraceStepView> {
    serde_json::from_str(raw.get()).map(Some).unwrap_or_else(|failure| {
        let class = ApiFailure::from(failure);
        tracing::warn!(class = %class, "playbook trace step unreadable");
        None
    })
}


/// The run and its trace: more than `PLAYBOOK_TRACE_ELEMENTS` elements is only counted, otherwise each is decoded alone.
pub fn playbook_run_view(scan: &PlaybookRunScan) -> PlaybookRunView {
    let trace = if scan.trace.len() > PLAYBOOK_TRACE_ELEMENTS {
        PlaybookTrace::TooLarge(scan.trace.len())
    } else {
        PlaybookTrace::Steps(scan.trace.iter().map(|raw| decode_trace_step(raw)).collect())
    };
    PlaybookRunView {
        run: PlaybookRunItem {
            id: scan.id.clone(),
            alert_id: scan.alert_id.clone(),
            playbook: scan.playbook.clone(),
            mode: scan.mode.clone(),
            outcome: scan.outcome.clone(),
            steps: scan.steps,
            created: scan.created,
        },
        trace,
    }
}


/// An id outside the run grammar is a missing run without any call; the path has no query; a reply for another id is malformed.
pub async fn get_playbook_run(client: &ApiClient, source: IpAddr, token: &SecretString, id: &str) -> Result<PlaybookRunView, ApiFailure> {
    if valid_id(id) {
        let bytes = call_limited(client, source, &format!("playbooks/runs/{id}"), token, PLAYBOOK_RUN_BODY_LIMIT).await?;
        let scan: PlaybookRunScan = serde_json::from_slice(&bytes)?;
        if scan.id == id {
            Ok(playbook_run_view(&scan))
        } else {
            Err(ApiFailure::Malformed("run id"))
        }
    } else {
        Err(ApiFailure::NotFound)
    }
}


pub fn attack_list_path() -> String {
    format!("attack-paths/reports?limit={REPORT_LIMIT}")
}


/// A framework outside the grammar is a 400 without any call.
pub async fn list_grc(client: &ApiClient, source: IpAddr, token: &SecretString, framework: Option<&str>) -> Result<GrcListView, ApiFailure> {
    match framework.filter(|name| !valid_report_framework(name)) {
        Some(_refused) => Err(ApiFailure::BadRequest),
        None => {
            let bytes = call(client, source, Method::GET, &grc_list_path(framework), Some(token), None).await?;
            scan_state_items(&bytes, REPORT_LIMIT)?;
            serde_json::from_slice(&bytes).map_err(ApiFailure::from)
        }
    }
}


pub async fn list_attack(client: &ApiClient, source: IpAddr, token: &SecretString) -> Result<AttackListView, ApiFailure> {
    let bytes = call(client, source, Method::GET, &attack_list_path(), Some(token), None).await?;
    scan_state_items(&bytes, REPORT_LIMIT)?;
    serde_json::from_slice(&bytes).map_err(ApiFailure::from)
}


/// An id outside `i64` digits is a missing report without any call.
pub async fn get_grc(client: &ApiClient, source: IpAddr, token: &SecretString, id: &str) -> Result<GrcReportView, ApiFailure> {
    match parse_report_id(id) {
        Some(number) => {
            let bytes = call(client, source, Method::GET, &format!("grc/reports/{number}"), Some(token), None).await?;
            let scan: GrcBodyScan = serde_json::from_slice(&bytes)?;
            Ok(GrcReportView {
                id: number,
                framework: scan.framework,
                version: scan.version,
                generated: scan.generated,
                counts: scan.counts,
                controls: scan.controls.len(),
                gaps: scan.gaps.len(),
                plan: scan.plan.len(),
            })
        }
        None => Err(ApiFailure::NotFound),
    }
}


/// The CSV export of a stored report: the id is rebuilt from the number, the answer is the API's bytes under the shared body cap.
pub async fn get_grc_csv(client: &ApiClient, source: IpAddr, token: &SecretString, id: &str) -> Result<(i64, Vec<u8>), ApiFailure> {
    match parse_report_id(id) {
        Some(number) => call(client, source, Method::GET, &format!("grc/reports/{number}/csv"), Some(token), None)
            .await
            .map(|bytes| (number, bytes)),
        None => Err(ApiFailure::NotFound),
    }
}


pub async fn get_attack(client: &ApiClient, source: IpAddr, token: &SecretString, id: &str) -> Result<AttackReportView, ApiFailure> {
    match parse_report_id(id) {
        Some(number) => {
            let bytes = call(client, source, Method::GET, &format!("attack-paths/reports/{number}"), Some(token), None).await?;
            let scan: AttackBodyScan = serde_json::from_slice(&bytes)?;
            Ok(AttackReportView {
                id: number,
                graph_digest: scan.graph_digest,
                truncated: scan.truncated,
                budget_reached: scan.budget_reached,
                unsearched: scan.unsearched.len(),
                paths: scan.paths.len(),
                choke_points: scan.choke_points.len(),
                recommendations: scan.recommendations.len(),
            })
        }
        None => Err(ApiFailure::NotFound),
    }
}


/// The DHCP history API's `MAX_LOOKUP_ROWS`: the most intervals one answer may hold.
pub const DHCP_LIMIT: usize = 100;


/// The DHCP history API's `MAX_TIME_CHARS`.
pub const DHCP_MAX_TIME_CHARS: usize = 20;


/// The DHCP history API's `MAX_DAY_SECONDS`: 9999-12-31T23:59:59Z.
pub const DHCP_MAX_SECONDS: u64 = 253_402_300_799;


/// The DHCP history API's `MAX_WINDOW_DAYS`.
pub const DHCP_MAX_WINDOW_DAYS: i64 = 400;


/// Seconds in a day.
pub const DHCP_SECONDS_PER_DAY: i64 = 86_400;


/// The DHCP history store's MAC shape: six groups of two hex digits.
pub const MAC_OCTETS: usize = 6;


/// Digits in one MAC group.
pub const MAC_OCTET_DIGITS: usize = 2;


/// The longest hostname the store keeps.
pub const MAX_DHCP_HOSTNAME_CHARS: usize = 253;


/// The longest hostname label the store keeps.
pub const MAX_DHCP_LABEL_CHARS: usize = 63;


/// The API's `parse_time` (copy): ASCII digits with an optional leading `-`, at most 20 characters, inside years 0 to 9999.
pub fn parse_dhcp_time(text: Option<&str>) -> Option<i64> {
    let digits = text?;
    let unsigned = digits.strip_prefix('-').unwrap_or(digits);
    let plain = !unsigned.is_empty() && digits.len() <= DHCP_MAX_TIME_CHARS && unsigned.bytes().all(|byte| byte.is_ascii_digit());
    plain
        .then(|| digits.parse::<i64>().ok())
        .flatten()
        .filter(|seconds| u64::try_from(*seconds).is_ok_and(|found| found <= DHCP_MAX_SECONDS))
}


/// The API's `normalise_mac` (copy): six groups of two hex digits, `:` or `-`, answered in the ECS upper case dash form.
pub fn parse_dhcp_mac(text: Option<&str>) -> Option<String> {
    let octets: Vec<&str> = text?.split([':', '-']).collect();
    let valid = octets.len() == MAC_OCTETS
        && octets
            .iter()
            .all(|octet| octet.len() == MAC_OCTET_DIGITS && octet.chars().all(|found| found.is_ascii_hexdigit()));
    valid.then(|| octets.join("-").to_ascii_uppercase())
}


/// The API's `parse_address` (copy): `IpAddr::from_str`, so no zone id and no brackets.
pub fn parse_dhcp_address(text: Option<&str>) -> Option<IpAddr> {
    text.and_then(|found| IpAddr::from_str(found).ok())
}


/// A window of the API's grammar: `from <= to` and at most 400 days.
pub fn parse_dhcp_window(from: Option<&str>, to: Option<&str>) -> Option<(i64, i64)> {
    parse_dhcp_time(from)
        .zip(parse_dhcp_time(to))
        .filter(|(start, end)| start <= end && end - start <= DHCP_MAX_WINDOW_DAYS * DHCP_SECONDS_PER_DAY)
}


fn valid_dhcp_label(label: &str) -> bool {
    (1..=MAX_DHCP_LABEL_CHARS).contains(&label.len())
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label.chars().all(|found| found.is_ascii_alphanumeric() || found == '-' || found == '_')
}


/// The store's hostname grammar (copy of dhcp-kea `valid_hostname`, no trailing dot): a hostname is client text, so only this ASCII shape is printed.
pub fn valid_dhcp_hostname(text: &str) -> bool {
    !text.is_empty() && text.len() <= MAX_DHCP_HOSTNAME_CHARS && text.split('.').all(valid_dhcp_label)
}


/// The API path and query of a checked lookup.
pub fn dhcp_path(query: &DhcpQuery) -> String {
    let mut pairs = Serializer::new(String::new());
    match query {
        DhcpQuery::At { address, at } => {
            pairs.append_pair("address", &address.to_string());
            pairs.append_pair("at", &at.to_string());
            format!("dhcp/leases/at?{}", pairs.finish())
        }
        DhcpQuery::Mac { mac, from, to } => {
            pairs.append_pair("mac", mac);
            pairs.append_pair("from", &from.to_string());
            pairs.append_pair("to", &to.to_string());
            format!("dhcp/leases/mac?{}", pairs.finish())
        }
    }
}


#[derive(Deserialize)]
pub struct IntervalScan<'a> {
    #[serde(borrow)]
    pub intervals: Vec<&'a RawValue>,
}


/// Counts the intervals on raw slices, at most `DHCP_LIMIT`, before any typed value is built.
pub fn scan_dhcp_intervals(bytes: &[u8]) -> Result<(), ApiFailure> {
    let scan: IntervalScan = serde_json::from_slice(bytes)?;
    if scan.intervals.len() > DHCP_LIMIT {
        Err(ApiFailure::Malformed("too many items"))
    } else {
        Ok(())
    }
}


/// Counts the intervals on raw slices before the typed decode, then reads the answer.
pub async fn get_dhcp(client: &ApiClient, source: IpAddr, token: &SecretString, query: &DhcpQuery) -> Result<LookupView, ApiFailure> {
    let bytes = call(client, source, Method::GET, &dhcp_path(query), Some(token), None).await?;
    scan_dhcp_intervals(&bytes)?;
    serde_json::from_slice(&bytes).map_err(ApiFailure::from)
}


/// The address a form-less `GET /dhcp` looks up: one cheap read whose only use is the API's own permission answer.
pub const DHCP_PROBE: DhcpQuery = DhcpQuery::At {
    address: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
    at: 0,
};


/// The permission probe of the form-less DHCP page: the lookup is refused with 403 for a session without `cmdb.read`; its answer is dropped.
pub async fn probe_dhcp(client: &ApiClient, source: IpAddr, token: &SecretString) -> Result<(), ApiFailure> {
    get_dhcp(client, source, token, &DHCP_PROBE).await.map(|_lookup| ())
}


/// Characters the API writes for one stored byte of `uid`, `title` or `detail` at worst: a 6-character escape, each backslash doubled by JSON.
pub const POSTURE_CHARS_PER_BYTE: usize = 7;


/// The posture store's `uid` bound in stored bytes.
pub const POSTURE_UID_BYTES: usize = 2_048;


/// The posture store's `title` and `detail` bound in stored bytes, each.
pub const POSTURE_TEXT_BYTES: usize = 1_024;


/// The identity fields (about 1.7 KB) and the JSON keys (about 0.3 KB) of one finding.
pub const POSTURE_FIXED_FIELD_BYTES: usize = 2_048;


/// One worst-case finding: 7 characters per stored byte on `uid`, `title` and `detail`, plus the fixed fields (30 720).
pub const POSTURE_WORST_FINDING_BYTES: usize = POSTURE_CHARS_PER_BYTE * (POSTURE_UID_BYTES + 2 * POSTURE_TEXT_BYTES) + POSTURE_FIXED_FIELD_BYTES;


/// The run header, `unservable` and `next_cursor` of one page, with a wide margin.
pub const POSTURE_HEADER_BYTES: usize = 8_192;


/// The page limit sent as `limit` and the pre-scan's item cap: as many worst-case findings as `MAX_BODY_BYTES` holds (33).
pub const POSTURE_LIMIT: usize = (MAX_BODY_BYTES - POSTURE_HEADER_BYTES) / POSTURE_WORST_FINDING_BYTES;


/// The posture API's `MAX_ACCOUNT_BYTES`.
pub const MAX_POSTURE_ACCOUNT_BYTES: usize = 256;


/// The posture store's `MAX_RUN_ID_BYTES`.
pub const MAX_POSTURE_RUN_ID_BYTES: usize = 128;


/// The posture store's `MAX_CURSOR_BYTES`.
pub const MAX_POSTURE_CURSOR_BYTES: usize = 512;


/// The posture store's `CURSOR_FIELDS`: run id, finish time, rank and identity.
pub const POSTURE_CURSOR_FIELDS: usize = 4;


/// The posture store's `IDENTITY_HEX_CHARACTERS`.
pub const POSTURE_IDENTITY_HEX_CHARACTERS: usize = 64;


/// The posture text grammar's punctuation (`IDENTITY_PUNCTUATION`).
pub const POSTURE_PUNCTUATION: &str = "_.:/@=+,*()$#-";


/// What a form-less `GET /posture` reads with `limit=1`: the API's own permission answer is all it is for.
pub const POSTURE_PROBE_PATH: &str = "posture/accounts/probe/findings?limit=1";


/// The posture crate's `valid_reference` (copy): ASCII alphanumerics and `_.:/@=+,*()$#-`, no leading `-`, within `max_bytes`.
pub fn valid_posture_reference(text: &str, max_bytes: usize) -> bool {
    !text.is_empty()
        && text.len() <= max_bytes
        && !text.starts_with('-')
        && text
            .chars()
            .all(|found| found.is_ascii_alphanumeric() || POSTURE_PUNCTUATION.contains(found))
}


/// An account: the crate's grammar and no `.` or `..` between slashes (`../x`, `a/..`), which a path parser would read as dot segments.
pub fn valid_posture_account(text: &str) -> bool {
    valid_posture_reference(text, MAX_POSTURE_ACCOUNT_BYTES) && !text.split('/').any(|segment| matches!(segment, "." | ".."))
}


/// The posture store's cursor grammar (copy): `<run id> <finish micros> <rank> <identity hex>`, the numbers canonical.
pub fn valid_posture_cursor(cursor: &str) -> bool {
    let parts: Vec<&str> = if cursor.len() > MAX_POSTURE_CURSOR_BYTES {
        Vec::new()
    } else {
        cursor.splitn(POSTURE_CURSOR_FIELDS + 1, ' ').collect()
    };
    match parts.as_slice() {
        [run_id, finished, rank, identity] => {
            valid_posture_reference(run_id, MAX_POSTURE_RUN_ID_BYTES)
                && finished.parse::<i64>().is_ok_and(|parsed| parsed >= 0 && parsed.to_string() == *finished)
                && rank.parse::<i16>().is_ok_and(|parsed| parsed.to_string() == *rank)
                && identity.len() == POSTURE_IDENTITY_HEX_CHARACTERS
                && identity.chars().all(|found| found.is_ascii_digit() || ('a'..='f').contains(&found))
        }
        _other => false,
    }
}


pub fn posture_path(account: &str, cursor: Option<&str>) -> String {
    let mut query = Serializer::new(String::new());
    query.append_pair("limit", &POSTURE_LIMIT.to_string());
    cursor.iter().for_each(|value| {
        query.append_pair("cursor", value);
    });
    format!("posture/accounts/{}/findings?{}", encode_asset_id(account), query.finish())
}


/// An account or cursor outside the grammars is our 400 before any call; the items are counted on raw slices before the typed decode.
pub async fn get_posture(
    client: &ApiClient,
    source: IpAddr,
    token: &SecretString,
    account: &str,
    cursor: Option<&str>,
) -> Result<PostureView, ApiFailure> {
    if valid_posture_account(account) && cursor.is_none_or(valid_posture_cursor) {
        let bytes = call(client, source, Method::GET, &posture_path(account, cursor), Some(token), None).await?;
        scan_state_items(&bytes, POSTURE_LIMIT)?;
        let view: PostureView = serde_json::from_slice(&bytes)?;
        if view.next_cursor.as_deref().is_some_and(|next| !valid_posture_cursor(next)) {
            Err(ApiFailure::Malformed("cursor"))
        } else {
            Ok(view)
        }
    } else {
        Err(ApiFailure::BadRequest)
    }
}


/// The permission probe of the form-less posture page: its answer is dropped.
pub async fn probe_posture(client: &ApiClient, source: IpAddr, token: &SecretString) -> Result<(), ApiFailure> {
    call(client, source, Method::GET, POSTURE_PROBE_PATH, Some(token), None)
        .await
        .map(|_bytes| ())
}


/// The limit sent to the register list, under the API's `MAX_PAGE` of 200: also the most items one answer may hold.
pub const SHELL_LIMIT: u32 = 100;


/// The remote-shell grammars' `MAX_SUBJECT_BYTES`.
pub const MAX_SHELL_SUBJECT_BYTES: usize = 255;


/// The remote-shell grammars' `MAX_REFERENCE_BYTES`.
pub const MAX_SHELL_REFERENCE_BYTES: usize = 128;


/// The remote-shell grammars' `SUBJECT_PUNCTUATION`.
pub const SHELL_SUBJECT_PUNCTUATION: &str = "-_.@:+/=|";


/// The remote-shell grammars' `REFERENCE_PUNCTUATION`.
pub const SHELL_REFERENCE_PUNCTUATION: &str = "_.:/-";


/// The remote-shell serving module's `MAX_I64_CHARS`.
pub const MAX_SHELL_I64_CHARS: usize = 20;


/// The remote-shell serving module's `MAX_CURSOR_BYTES`.
pub const MAX_SHELL_CURSOR_BYTES: usize = MAX_SHELL_I64_CHARS + 1 + MAX_SHELL_REFERENCE_BYTES;


/// The remote-shell serving module's `CURSOR_SEPARATOR`.
pub const SHELL_CURSOR_SEPARATOR: char = '.';


/// A recording holds at least a header and a trailer (the register's `recording_frames >= 2`).
pub const MIN_SHELL_FRAMES: i64 = 2;


/// A SHA-256 as lowercase hex.
pub const SHELL_HASH_CHARS: usize = 64;


/// The API's `OPEN_TRUE`: open sessions only.
pub const SHELL_OPEN_ONLY: &str = "true";


/// The API's `OPEN_FALSE`: every session.
pub const SHELL_OPEN_EVERY: &str = "false";


/// The only two words `open` takes.
pub const SHELL_OPEN_WORDS: [&str; 2] = [SHELL_OPEN_ONLY, SHELL_OPEN_EVERY];


/// An empty text is no filter; any other text must be one of the two words, returned as the fixed one.
pub fn shell_open_filter(text: &str) -> Option<Option<&'static str>> {
    match text {
        "" => Some(None),
        other => SHELL_OPEN_WORDS.iter().find(|word| **word == other).map(|word| Some(*word)),
    }
}


/// The register's `valid_subject` (copy): 1 to 255 bytes of ASCII letters, digits and `-_.@:+/=|`.
pub fn valid_shell_subject(subject: &str) -> bool {
    (1..=MAX_SHELL_SUBJECT_BYTES).contains(&subject.len())
        && subject
            .chars()
            .all(|found| found.is_ascii_alphanumeric() || SHELL_SUBJECT_PUNCTUATION.contains(found))
}


/// A requester typed into the filter: the register's grammar and never a leading `-` (stricter than the API, which admits one, like `valid_vuln_asset`).
pub fn valid_shell_filter_requester(subject: &str) -> bool {
    valid_shell_subject(subject) && !subject.starts_with('-')
}


/// The register's `valid_reference` (copy): `[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}`.
pub fn valid_shell_reference(reference: &str) -> bool {
    let mut characters = reference.chars();
    (1..=MAX_SHELL_REFERENCE_BYTES).contains(&reference.len())
        && characters.next().is_some_and(|first| first.is_ascii_alphanumeric())
        && characters.all(|found| found.is_ascii_alphanumeric() || SHELL_REFERENCE_PUNCTUATION.contains(found))
}


/// The register's `parse_cursor` (copy): the length cap, then `<opened_at>.<session id>` with a canonical `i64` and a reference.
pub fn valid_shell_cursor(cursor: &str) -> bool {
    let parts = Some(cursor)
        .filter(|text| text.len() <= MAX_SHELL_CURSOR_BYTES)
        .and_then(|text| text.split_once(SHELL_CURSOR_SEPARATOR));
    parts.is_some_and(|(opened_at, session_id)| {
        opened_at.parse::<i64>().is_ok_and(|parsed| parsed.to_string() == opened_at) && valid_shell_reference(session_id)
    })
}


/// A recording hash as the API writes it: 64 lowercase hex digits.
pub fn valid_shell_hash(hash: &str) -> bool {
    hash.len() == SHELL_HASH_CHARS && hash.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}


/// The API path and query of a checked list request; the form encoder percent-encodes `+ | / =` in the requester and the cursor.
pub fn shell_list_path(query: &ShellQuery) -> String {
    let mut pairs = Serializer::new(String::new());
    pairs.append_pair("limit", &SHELL_LIMIT.to_string());
    query.asset.iter().for_each(|value| {
        pairs.append_pair("asset", value);
    });
    query.requester.iter().for_each(|value| {
        pairs.append_pair("requester", value);
    });
    query.open.iter().for_each(|value| {
        pairs.append_pair("open", value);
    });
    query.cursor.iter().for_each(|value| {
        pairs.append_pair("cursor", value);
    });
    format!("remote-shell/sessions?{}", pairs.finish())
}


pub fn check_shell_list(list: &ShellListView) -> Result<(), ApiFailure> {
    if list.next_cursor.as_deref().is_some_and(|cursor| !valid_shell_cursor(cursor)) {
        Err(ApiFailure::Malformed("cursor"))
    } else {
        Ok(())
    }
}


pub async fn list_shell_sessions(client: &ApiClient, source: IpAddr, token: &SecretString, query: &ShellQuery) -> Result<ShellListView, ApiFailure> {
    let bytes = call(client, source, Method::GET, &shell_list_path(query), Some(token), None).await?;
    scan_state_items(&bytes, SHELL_LIMIT as usize)?;
    let list: ShellListView = serde_json::from_slice(&bytes)?;
    check_shell_list(&list).map(|()| list)
}


/// An id outside the register's reference grammar is a missing session without any call; the answer must carry the id asked for.
pub async fn get_shell_session(client: &ApiClient, source: IpAddr, token: &SecretString, id: &str) -> Result<ShellSessionView, ApiFailure> {
    if valid_shell_reference(id) {
        let path = format!("remote-shell/sessions/{}", encode_asset_id(id));
        let bytes = call(client, source, Method::GET, &path, Some(token), None).await?;
        let session: ShellSessionView = serde_json::from_slice(&bytes)?;
        if session.session_id == id {
            Ok(session)
        } else {
            Err(ApiFailure::Malformed("session id differs"))
        }
    } else {
        Err(ApiFailure::NotFound)
    }
}


/// The limit sent to the desktop session list: the API's `MAX_PAGE` and the most rows one answer may hold.
pub const DESKTOP_LIMIT: u32 = 100;


/// The desktop register's `MAX_CURSOR_BYTES`.
pub const MAX_DESKTOP_CURSOR_BYTES: usize = 64;


/// The length of a session or request id: 32 lowercase hex digits.
pub const DESKTOP_ID_CHARS: usize = 32;


/// The state words the desktop list may carry.
pub const DESKTOP_STATES: [&str; 5] = ["requested", "issued", "closed", "refused", "expired"];


/// 32 lowercase hex digits.
pub fn valid_desktop_id(id: &str) -> bool {
    id.len() == DESKTOP_ID_CHARS && id.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}


/// The desktop register's `parse_cursor` (copy): at most 64 bytes, `<opened_at>.<32 hex>` with a canonical non-negative `i64`.
pub fn valid_desktop_cursor(cursor: &str) -> bool {
    let parts = Some(cursor)
        .filter(|text| text.len() <= MAX_DESKTOP_CURSOR_BYTES)
        .and_then(|text| text.split_once(SHELL_CURSOR_SEPARATOR));
    parts.is_some_and(|(opened_at, session_id)| {
        opened_at.bytes().all(|byte| byte.is_ascii_digit())
            && opened_at.parse::<i64>().is_ok_and(|parsed| parsed.to_string() == opened_at)
            && valid_desktop_id(session_id)
    })
}


/// The API path and query of a checked list request; the cursor goes through the form encoder.
pub fn desktop_list_path(cursor: Option<&str>) -> String {
    let mut pairs = Serializer::new(String::new());
    pairs.append_pair("limit", &DESKTOP_LIMIT.to_string());
    cursor.iter().for_each(|value| {
        pairs.append_pair("cursor", value);
    });
    format!("remote-desktop/sessions?{}", pairs.finish())
}


#[derive(Deserialize)]
pub struct RowsScan<'a> {
    #[serde(borrow)]
    pub rows: Vec<&'a RawValue>,
}


/// Counts the rows on raw slices (at most the limit sent) before any typed value is built, then parses each row alone.
pub fn scan_desktop_rows(bytes: &[u8]) -> Result<Vec<Option<DesktopRowView>>, ApiFailure> {
    let scan: RowsScan = serde_json::from_slice(bytes)?;
    if scan.rows.len() > DESKTOP_LIMIT as usize {
        Err(ApiFailure::Malformed("too many rows"))
    } else {
        Ok(scan
            .rows
            .iter()
            .map(|raw| serde_json::from_str::<DesktopRowView>(raw.get()).ok())
            .collect())
    }
}


pub fn check_desktop_list(list: &DesktopListView) -> Result<(), ApiFailure> {
    if list.next_cursor.as_deref().is_some_and(|cursor| !valid_desktop_cursor(cursor)) {
        Err(ApiFailure::Malformed("cursor"))
    } else {
        Ok(())
    }
}


pub async fn list_desktop_sessions(
    client: &ApiClient,
    source: IpAddr,
    token: &SecretString,
    cursor: Option<&str>,
) -> Result<DesktopListView, ApiFailure> {
    let bytes = call(client, source, Method::GET, &desktop_list_path(cursor), Some(token), None).await?;
    let rows = scan_desktop_rows(&bytes)?;
    let wire: DesktopListWire = serde_json::from_slice(&bytes)?;
    let list = DesktopListView {
        rows,
        skipped: wire.skipped,
        next_cursor: wire.next_cursor,
    };
    check_desktop_list(&list).map(|()| list)
}


/// The events API's `PAGE_ROWS`: the page size and the pre-scan's item cap.
pub const EVENTS_ITEMS: usize = 50;


/// The events API's `MAX_CATEGORIES`.
pub const MAX_EVENT_CATEGORIES: usize = 8;


/// The events API's `MAX_HOST_BYTES`.
pub const MAX_EVENTS_HOST_BYTES: usize = 128;


/// The events API's `MAX_CURSOR_BYTES`.
pub const MAX_EVENTS_CURSOR_BYTES: usize = 32;


/// The events API's `MAX_TIME_DIGITS`.
pub const MAX_EVENTS_TIME_DIGITS: usize = 13;


/// The events API's `MAX_SKIP_DIGITS`.
pub const MAX_EVENTS_SKIP_DIGITS: usize = 4;


/// The events API's `MAX_SPAN_MS`.
pub const MAX_EVENTS_SPAN_MS: u64 = 86_400_000;


/// The events API's `MAX_TIE_SKIP`.
pub const MAX_EVENTS_TIE_SKIP: u64 = 1_000;


/// The events API's `DEFAULT_WINDOW`.
pub const DEFAULT_EVENTS_WINDOW: &str = "1h";


/// The events API's `WINDOWS` names with the text key of each label.
pub const EVENTS_WINDOWS: [(&str, &str); 4] = [
    ("15m", "events_window_15m"),
    ("1h", "events_window_1h"),
    ("6h", "events_window_6h"),
    ("24h", "events_window_24h"),
];


/// One of the four window names, returned as the fixed one.
pub fn events_window(text: &str) -> Option<&'static str> {
    EVENTS_WINDOWS.iter().find(|(name, _)| *name == text).map(|(name, _)| *name)
}


/// `platform` `MAX_OUTCOME_BYTES`.
pub const MAX_OUTCOME_BYTES: usize = 64;


/// A word an agent gives for the end of an order: `[a-z0-9_]`, never an empty or a long one.
pub fn valid_outcome_word(word: &str) -> bool {
    (1..=MAX_OUTCOME_BYTES).contains(&word.len())
        && word
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}


/// The events API's `host_of` (copy): 1 to 128 ASCII bytes, a letter or digit first, then letters, digits, dot, underscore or hyphen.
pub fn valid_events_host(host: &str) -> bool {
    (1..=MAX_EVENTS_HOST_BYTES).contains(&host.len())
        && host.starts_with(|first: char| first.is_ascii_alphanumeric())
        && host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}


/// The events API's `MAX_DATASET_BYTES`.
pub const MAX_EVENTS_DATASET_BYTES: usize = 64;


/// The events API's `MIN_TEXT_BYTES`.
pub const MIN_EVENTS_TEXT_BYTES: usize = 3;


/// The events API's `MAX_TEXT_BYTES`.
pub const MAX_EVENTS_TEXT_BYTES: usize = 128;


/// The events API's `dataset_of` (copy): 1 to 64 letters, digits, dots, underscores or hyphens, no hyphen first.
pub fn valid_events_dataset(dataset: &str) -> bool {
    (1..=MAX_EVENTS_DATASET_BYTES).contains(&dataset.len())
        && !dataset.starts_with('-')
        && dataset
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}


/// Stricter than the events API's `text_of`: a character the page cannot show, or shows in place of one, would search for something else than what is seen.
pub fn valid_events_text(text: &str) -> bool {
    (MIN_EVENTS_TEXT_BYTES..=MAX_EVENTS_TEXT_BYTES).contains(&text.len())
        && text
            .chars()
            .all(|character| !character.is_control() && !is_unsafe(character) && character != char::REPLACEMENT_CHARACTER)
}


/// The events API's `canonical` (copy): ASCII digits without a leading zero, at most `max_digits`.
pub fn events_number(text: &str, max_digits: usize) -> Option<u64> {
    let plain =
        !text.is_empty() && text.len() <= max_digits && text.bytes().all(|byte| byte.is_ascii_digit()) && (text == "0" || !text.starts_with('0'));
    plain.then(|| text.parse::<u64>().ok()).flatten()
}


/// The events API's `parse_cursor` (copy): `<from_ms>.<before_ms>.<skip>`, canonical numbers, `from <= before`, a span of at most a day, a skip of at most 1000.
pub fn valid_events_cursor(cursor: &str) -> bool {
    let parts: Vec<&str> = cursor.split('.').collect();
    match parts.as_slice() {
        [from, before, skip] if cursor.len() <= MAX_EVENTS_CURSOR_BYTES => {
            let numbers = (
                events_number(from, MAX_EVENTS_TIME_DIGITS),
                events_number(before, MAX_EVENTS_TIME_DIGITS),
                events_number(skip, MAX_EVENTS_SKIP_DIGITS),
            );
            matches!(numbers, (Some(first), Some(last), Some(skipped))
                if last.checked_sub(first).is_some_and(|span| span <= MAX_EVENTS_SPAN_MS) && skipped <= MAX_EVENTS_TIE_SKIP)
        }
        _ => false,
    }
}


/// The API path of a checked query; a cursor carries its own window, so only one of the two is sent.
pub fn events_path(query: &EventsQuery) -> String {
    let mut pairs = Serializer::new(String::new());
    match &query.cursor {
        Some(cursor) => {
            pairs.append_pair("cursor", cursor);
        }
        None => {
            pairs.append_pair("window", query.window);
        }
    }
    query.host.iter().for_each(|value| {
        pairs.append_pair("host", value);
    });
    format!("events/search?{}", pairs.finish())
}


#[derive(Deserialize)]
pub struct CategoryScan<'a> {
    #[serde(borrow)]
    pub category: Vec<&'a RawValue>,
}


/// Counts the items, then the categories of each item, on raw slices before any typed value is built.
pub fn scan_events(bytes: &[u8]) -> Result<(), ApiFailure> {
    let scan: ListScan = serde_json::from_slice(bytes)?;
    if scan.items.len() > EVENTS_ITEMS {
        Err(ApiFailure::Malformed("too many items"))
    } else {
        scan.items.iter().try_for_each(|item| {
            let categories: CategoryScan = serde_json::from_str(item.get())?;
            if categories.category.len() > MAX_EVENT_CATEGORIES {
                Err(ApiFailure::Malformed("too many categories"))
            } else {
                Ok(())
            }
        })
    }
}


pub fn check_events(page: &EventsPageView) -> Result<(), ApiFailure> {
    if page.next_cursor.as_deref().is_some_and(|cursor| !valid_events_cursor(cursor)) {
        Err(ApiFailure::Malformed("cursor"))
    } else {
        Ok(())
    }
}


pub fn read_events_page(bytes: &[u8]) -> Result<EventsPageView, ApiFailure> {
    scan_events(bytes)?;
    let page: EventsPageView = serde_json::from_slice(bytes)?;
    check_events(&page).map(|()| page)
}


pub async fn list_events(client: &ApiClient, source: IpAddr, token: &SecretString, query: &EventsQuery) -> Result<EventsPageView, ApiFailure> {
    read_events_page(&call(client, source, Method::GET, &events_path(query), Some(token), None).await?)
}


/// The path of `POST /events/search`: never a query string, the API refuses one.
pub const EVENTS_SEARCH_PATH: &str = "events/search";


/// The body of a checked search; the next page sends the same one with the cursor in place of the window.
pub fn events_search_body(search: &EventsSearch) -> String {
    let query = &search.query;
    let period = match query.cursor.as_deref() {
        Some(cursor) => ("cursor", cursor),
        None => ("window", query.window),
    };
    let filters = [
        ("host", query.host.as_deref()),
        ("dataset", search.dataset.as_deref()),
        ("text", search.text.as_ref().map(ExposeSecret::expose_secret)),
    ];
    let parts = filters.into_iter().filter_map(|(name, value)| value.map(|given| (name, given)));
    let fields: BTreeMap<&str, &str> = std::iter::once(period).chain(parts).collect();
    json!(fields).to_string()
}


/// Longer than the API's own limits (the read at 10 s, the store at 15 s): its answer says why a search was stopped, a cut wait does not.
pub const EVENTS_SEARCH_DEADLINE: Duration = Duration::from_secs(20);


pub async fn search_events(client: &ApiClient, source: IpAddr, token: &SecretString, search: &EventsSearch) -> Result<EventsPageView, ApiFailure> {
    let body = events_search_body(search);
    let until = Instant::now() + client.deadline.max(EVENTS_SEARCH_DEADLINE);
    read_events_page(&call_until(client, until, source, Method::POST, EVENTS_SEARCH_PATH, Some(token), Some(body)).await?)
}


/// The API path of a desktop request (`POST`) and of the open and the list (`POST` and `GET`, the list carries a query).
pub const DESKTOP_REQUEST_PATH: &str = "access-requests/desktop";


/// The state word of a freshly opened session.
pub const DESKTOP_OPENED_STATE: &str = "requested";


pub const DESKTOP_OPEN_PATH: &str = "remote-desktop/sessions";


/// The 403 codes of the open route (the `OpenRefusal` words and `identity_refused`) and the key of our own text for each.
pub const OPEN_FORBIDDEN_CODES: [(&str, &str); 17] = [
    ("tenant", "open_tenant"),
    ("requester", "open_requester"),
    ("request_id", "open_request_id"),
    ("asset", "open_asset"),
    ("role", "open_role"),
    ("ticket", "open_ticket"),
    ("mfa_missing", "open_mfa_missing"),
    ("mfa_other_request", "open_mfa_other_request"),
    ("mfa_other_tenant", "open_mfa_other_tenant"),
    ("mfa_other_subject", "open_mfa_other_subject"),
    ("mfa_not_fresh", "open_mfa_not_fresh"),
    ("mfa_expired", "open_mfa_expired"),
    ("too_many_approvals", "open_too_many_approvals"),
    ("approval_required", "open_approval_required"),
    ("identity_refused", "open_identity_refused"),
    ("forbidden", "error_forbidden"),
    ("mfa_enrolment_required", "error_forbidden"),
];


/// The 503 codes of the open route.
pub const OPEN_UNAVAILABLE_CODES: [(&str, &str); 5] = [
    ("no_key", "open_no_key"),
    ("sequence_gap", "open_sequence_gap"),
    ("order_unavailable", "open_order_unavailable"),
    ("unavailable", "open_unavailable"),
    ("busy", "open_busy"),
];


/// A `403` or `503` of the open route is one of the fixed codes, kept as the key of our own text; anything else is a plain status.
pub fn open_refusal_failure(status: StatusCode, body: &[u8]) -> ApiFailure {
    let table: &[(&str, &str)] = if status == StatusCode::FORBIDDEN {
        &OPEN_FORBIDDEN_CODES
    } else {
        &OPEN_UNAVAILABLE_CODES
    };
    serde_json::from_slice::<ErrorEnvelope>(body)
        .ok()
        .and_then(|envelope| table.iter().find(|(code, _)| *code == envelope.error.code).map(|(_, key)| *key))
        .map_or(ApiFailure::Status(status.as_u16()), |key| ApiFailure::OpenRefused(status.as_u16(), key))
}


/// `POST /access-requests/desktop`: the body holds the two checked fields and nothing else.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct DesktopCreatedView {
    pub request_id: String,
    pub created_at: String,
    pub expires_at: String,
}


/// `POST /remote-desktop/sessions` answer: the id and the state word are compared before the redirect.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct DesktopOpenedView {
    pub session_id: String,
    pub state: String,
}


pub async fn post_desktop_request(
    client: &ApiClient,
    source: IpAddr,
    token: &SecretString,
    (asset, ticket): (&str, &str),
) -> Result<DesktopCreatedView, ApiFailure> {
    let body = json!({ "asset": asset, "ticket": ticket }).to_string();
    let bytes = call(client, source, Method::POST, DESKTOP_REQUEST_PATH, Some(token), Some(body)).await?;
    Ok(serde_json::from_slice(&bytes)?)
}


pub async fn post_desktop_open(client: &ApiClient, source: IpAddr, token: &SecretString, request_id: &str) -> Result<(), ApiFailure> {
    let body = json!({ "request_id": request_id }).to_string();
    let bytes = call(client, source, Method::POST, DESKTOP_OPEN_PATH, Some(token), Some(body)).await?;
    let opened: DesktopOpenedView = serde_json::from_slice(&bytes)?;
    if opened.session_id == request_id && opened.state == DESKTOP_OPENED_STATE {
        Ok(())
    } else {
        Err(ApiFailure::Malformed("opened session"))
    }
}
