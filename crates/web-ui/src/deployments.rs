//! The software deployments as they are read: the list and one deployment with its waves, stored state as `GET /deployments` gives it.

use crate::api::{call_limited, call_window, valid_id, CallWindow, ErrorEnvelope};
use crate::error::ApiFailure;
use crate::model::{
    ApiClient, DeploymentCounts, DeploymentDetail, DeploymentDevice, DeploymentSummary, DeploymentWave, Language, LastSeen, WebState,
};
use crate::pages::{deployment_page, deployments_page};
use crate::routes::{api_failure, current_principal, html_response, language_of, merge};
use crate::session::menu_of;
use crate::strings::{deployment_state_key, deployment_stop_key, text, STOP_UNKNOWN_KEY};
use crate::types::{Refused, SharedWeb};
use agent_command::deploy::DEPLOY_FAILURE_WORDS;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use patch_rollout::deploy_file::valid_device;
use patch_rollout::limits::{MAX_DEPLOYMENTS, MAX_DEPLOYMENT_DEVICES, MAX_WAVES, MAX_WAVE_DEVICES};
use patch_rollout::valid_deployment_name;
use reqwest::Method;
use secrecy::SecretString;
use serde::{Deserialize, Deserializer};
use serde_json::value::RawValue;
use std::net::{IpAddr, SocketAddr};
use tokio::time::Instant;


pub const DEPLOYMENTS_PATH: &str = "deployments";


pub const DEPLOYMENT_PATH_PREFIX: &str = "deployments/";


/// The platform's `DIGEST_PREFIX_CHARS`: the digest of a list line, and what the detail page shows of the full one.
pub const DIGEST_PREFIX_CHARS: usize = 12;


/// Above one device with an id and a reason of 64 bytes each, keys and punctuation included.
pub const DEVICE_ROW_BYTES: usize = 256;


/// Room for everything of a reply that is not a device.
pub const REPLY_HEAD_BYTES: usize = 16_384;


pub const DEPLOYMENTS_BODY_LIMIT: usize = MAX_DEPLOYMENT_DEVICES * DEVICE_ROW_BYTES + REPLY_HEAD_BYTES;


/// The platform's 503 code for a run with more stored rows than a file can name.
pub const ROWS_OVER_BOUND_CODE: &str = "rows_over_bound";


pub const STATE_FAILED: &str = "failed";


/// The word of an order that no machine answered.
pub const NO_OUTCOME: &str = "no_outcome";


/// The one manager whose failure words have an advice: the Linux agent says `install_deadline` too.
pub const ADVISED_MANAGER: &str = "winget";


/// The endings whose word is not enough, each with the key of its sentence.
pub const REASON_ADVICE: [(&str, &str); 3] = [
    ("repair_after_restart", "deployment_advice_repair"),
    ("installer_aborted", "deployment_advice_aborted"),
    ("install_deadline", "deployment_advice_deadline"),
];


/// The platform's word for heartbeats that were read; any other one says nothing of the machines.
pub const PRESENCE_READ: &str = "ok";


/// The failure words the platform stores itself (`issue_failure`, `INTERRUPTED_ISSUE`, the outcome settling), beside the agent's: change both together.
pub const PLATFORM_FAILURE_WORDS: [&str; 12] = [
    "no_outcome",
    "outcome_conflict",
    "interrupted_issue",
    "publish_unconfirmed",
    "no_key",
    "invalid_agent",
    "signing_key_unusable",
    "agent_queue_full",
    "orders_unavailable",
    "sequence_gap",
    "agent_limit",
    "command_unavailable",
];


#[derive(Deserialize)]
pub struct ListScan<'a> {
    #[serde(borrow)]
    pub deployments: Vec<&'a RawValue>,
}


#[derive(Deserialize)]
pub struct SummaryWire {
    pub name: String,
    pub digest: String,
    pub counts: DeploymentCounts,
    #[serde(deserialize_with = "Option::deserialize")]
    pub stopped: Option<String>,
}


/// The detail reply with its waves and its digest still raw; one without `stopped` is refused, never read as "not stopped".
#[derive(Deserialize)]
pub struct DetailScan<'a> {
    pub name: String,
    #[serde(borrow)]
    pub digest: Option<&'a RawValue>,
    pub manager: String,
    pub package: String,
    pub version: String,
    pub service: Option<String>,
    pub settle_seconds: u32,
    pub stop_after_failures: u32,
    #[serde(borrow)]
    pub waves: Vec<&'a RawValue>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub stopped: Option<String>,
    #[serde(borrow)]
    pub presence: Option<&'a RawValue>,
    #[serde(borrow)]
    pub held_by: Option<&'a RawValue>,
}


#[derive(Deserialize)]
pub struct WaveScan<'a> {
    pub soak_seconds: u32,
    #[serde(borrow)]
    pub devices: Vec<&'a RawValue>,
}


#[derive(Deserialize)]
pub struct DeviceWire<'a> {
    pub device: String,
    pub state: String,
    pub reason: Option<String>,
    #[serde(borrow, default, deserialize_with = "raw_even_null")]
    pub last_seen: Option<&'a RawValue>,
}


/// A null stays a value: only a missing key is `None`.
pub fn raw_even_null<'de: 'a, 'a, Reader: Deserializer<'de>>(deserializer: Reader) -> Result<Option<&'a RawValue>, Reader::Error> {
    <&RawValue>::deserialize(deserializer).map(Some)
}


/// The two read routes only, never the advance below the same prefix.
pub fn is_read_path(path: &str) -> bool {
    path == DEPLOYMENTS_PATH || path.strip_prefix(DEPLOYMENT_PATH_PREFIX).is_some_and(valid_deployment_name)
}


/// A `503` of a read route is named only by its one fixed code; any other code or body is a plain status.
pub fn read_refusal_failure(body: &[u8]) -> ApiFailure {
    let over = serde_json::from_slice::<ErrorEnvelope>(body).is_ok_and(|envelope| envelope.error.code == ROWS_OVER_BOUND_CODE);
    if over {
        ApiFailure::RowsOverBound
    } else {
        ApiFailure::Status(StatusCode::SERVICE_UNAVAILABLE.as_u16())
    }
}


pub fn known_reason(word: &str) -> bool {
    DEPLOY_FAILURE_WORDS.contains(&word) || PLATFORM_FAILURE_WORDS.contains(&word)
}


/// The word when the platform or an agent writes it, else "unknown reason": never the text of the reply.
pub fn reason_text(language: Language, word: &str) -> &str {
    if word == NO_OUTCOME {
        text(language, "deployment_no_outcome")
    } else if known_reason(word) {
        word
    } else {
        text(language, STOP_UNKNOWN_KEY)
    }
}


/// The sentences of a wave, one for each word one of its machines failed with, whatever their number.
pub fn wave_advice(manager: &str, wave: &DeploymentWave) -> Vec<&'static str> {
    REASON_ADVICE
        .iter()
        .filter(|(word, _)| manager == ADVISED_MANAGER && wave.devices.iter().flatten().any(|found| found.reason.as_deref() == Some(*word)))
        .map(|(_, key)| *key)
        .collect()
}


/// The full digest, 64 lowercase hex; `None` for anything else.
pub fn full_digest(raw: Option<&RawValue>) -> Option<String> {
    raw.and_then(|value| serde_json::from_str::<String>(value.get()).ok())
        .filter(|digest| valid_id(digest))
}


/// What a page shows of a digest.
pub fn digest_prefix(digest: &str) -> String {
    digest.chars().take(DIGEST_PREFIX_CHARS).collect()
}


pub fn valid_digest_prefix(text: &str) -> bool {
    text.len() == DIGEST_PREFIX_CHARS && text.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}


/// One list line, or `None` when any part is outside its grammar.
pub fn read_summary(raw: &RawValue) -> Option<DeploymentSummary> {
    let wire: SummaryWire = serde_json::from_str(raw.get()).ok()?;
    let stop_key = wire.stopped.as_deref().map(deployment_stop_key);
    (valid_deployment_name(&wire.name) && valid_digest_prefix(&wire.digest) && stop_key != Some(None)).then(|| DeploymentSummary {
        name: wire.name,
        digest: wire.digest,
        counts: wire.counts,
        stop_key: stop_key.flatten(),
    })
}


/// A date that is no text is unread and costs the machine nothing: the page still shows it.
pub fn read_last_seen(raw: Option<&RawValue>) -> LastSeen {
    raw.and_then(|value| serde_json::from_str::<Option<String>>(value.get()).ok())
        .map_or(LastSeen::Unread, |seen| seen.map_or(LastSeen::Never, LastSeen::At))
}


/// Whom the next wave waits for, each name alone; `None` when the platform could not read it, or for anything that is not its reply.
pub fn read_held(presence: Option<&RawValue>, held_by: Option<&RawValue>) -> Option<Vec<Option<String>>> {
    let word: String = serde_json::from_str(presence?.get()).ok()?;
    let names: Vec<&RawValue> = serde_json::from_str(held_by?.get()).ok()?;
    let readable = word == PRESENCE_READ && names.len() <= MAX_WAVE_DEVICES;
    readable.then(|| {
        names
            .into_iter()
            .map(|name| serde_json::from_str::<String>(name.get()).ok().filter(|device| valid_device(device)))
            .collect()
    })
}


/// One device, or `None`: its id by the file's own grammar, a known state, and a reason exactly when it failed (`reason_text` says which).
pub fn read_device(raw: &RawValue) -> Option<DeploymentDevice> {
    let wire: DeviceWire = serde_json::from_str(raw.get()).ok()?;
    let state_key = deployment_state_key(&wire.state)?;
    let reasoned = wire.reason.is_some() == (wire.state == STATE_FAILED);
    (valid_device(&wire.device) && reasoned).then_some(DeploymentDevice {
        device: wire.device,
        state_key,
        reason: wire.reason,
        last_seen: read_last_seen(wire.last_seen),
    })
}


/// Counts the lines on raw slices before any typed value is built, then reads each one alone.
pub fn read_list(bytes: &[u8]) -> Result<Vec<Option<DeploymentSummary>>, ApiFailure> {
    let scan: ListScan = serde_json::from_slice(bytes)?;
    if scan.deployments.len() > MAX_DEPLOYMENTS {
        Err(ApiFailure::Malformed("too many deployments"))
    } else {
        Ok(scan.deployments.into_iter().map(read_summary).collect())
    }
}


/// Counts the waves, then the devices of all of them, on raw slices before any device is built.
pub fn read_waves(raw: &[&RawValue]) -> Result<Vec<DeploymentWave>, ApiFailure> {
    if raw.len() > MAX_WAVES {
        Err(ApiFailure::Malformed("too many waves"))
    } else {
        let scans = raw
            .iter()
            .map(|wave| serde_json::from_str::<WaveScan>(wave.get()))
            .collect::<Result<Vec<_>, _>>()?;
        if scans.iter().map(|wave| wave.devices.len()).sum::<usize>() > MAX_DEPLOYMENT_DEVICES {
            Err(ApiFailure::Malformed("too many devices"))
        } else {
            Ok(scans
                .into_iter()
                .map(|wave| DeploymentWave {
                    soak_seconds: wave.soak_seconds,
                    devices: wave.devices.into_iter().map(read_device).collect(),
                })
                .collect())
        }
    }
}


pub fn read_detail(bytes: &[u8], asked: &str) -> Result<DeploymentDetail, ApiFailure> {
    let scan: DetailScan = serde_json::from_slice(bytes)?;
    if scan.name == asked {
        Ok(DeploymentDetail {
            name: scan.name,
            digest: full_digest(scan.digest),
            manager: scan.manager,
            package: scan.package,
            version: scan.version,
            service: scan.service,
            settle_seconds: scan.settle_seconds,
            stop_after_failures: scan.stop_after_failures,
            waves: read_waves(&scan.waves)?,
            stop_key: scan.stopped.as_deref().map(|word| deployment_stop_key(word).unwrap_or(STOP_UNKNOWN_KEY)),
            held_by: read_held(scan.presence, scan.held_by),
        })
    } else {
        Err(ApiFailure::Malformed("deployment name differs"))
    }
}


pub async fn list_deployments(client: &ApiClient, source: IpAddr, token: &SecretString) -> Result<Vec<Option<DeploymentSummary>>, ApiFailure> {
    read_list(&call_limited(client, source, DEPLOYMENTS_PATH, token, DEPLOYMENTS_BODY_LIMIT).await?)
}


/// The one check of the name, before any call: a name outside the grammar of the file is our 400.
pub async fn get_deployment(
    client: &ApiClient,
    until: Instant,
    source: IpAddr,
    token: &SecretString,
    name: &str,
) -> Result<DeploymentDetail, ApiFailure> {
    if valid_deployment_name(name) {
        let path = format!("{DEPLOYMENT_PATH_PREFIX}{name}");
        let window = CallWindow {
            until,
            limit: DEPLOYMENTS_BODY_LIMIT,
        };
        let bytes = call_window(client, &window, source, Method::GET, &path, Some(token), None).await?;
        read_detail(&bytes, name)
    } else {
        Err(ApiFailure::BadRequest)
    }
}


pub async fn show_deployments_page(state: &WebState, source: IpAddr, headers: &HeaderMap) -> Result<Response, Refused> {
    let language = language_of(headers);
    let principal = current_principal(state, headers)?;
    let client = state.api.load_full();
    let list = list_deployments(&client, source, &principal.token)
        .await
        .map_err(|failure| Box::new(api_failure(state, &principal, language, &failure)))?;
    Ok(html_response(
        StatusCode::OK,
        &deployments_page(language, menu_of(&principal), &list),
        &[],
    ))
}


/// No query is read: a forged `limit` or `tenant` reaches nothing.
pub async fn show_deployments(State(state): State<SharedWeb>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap) -> Response {
    merge(show_deployments_page(&state, peer.ip(), &headers).await)
}


pub async fn show_deployment_page(state: &WebState, source: IpAddr, headers: &HeaderMap, name: &str) -> Result<Response, Refused> {
    let language = language_of(headers);
    let principal = current_principal(state, headers)?;
    let client = state.api.load_full();
    let detail = get_deployment(&client, Instant::now() + client.deadline, source, &principal.token, name)
        .await
        .map_err(|failure| Box::new(api_failure(state, &principal, language, &failure)))?;
    Ok(html_response(
        StatusCode::OK,
        &deployment_page(language, menu_of(&principal), &detail),
        &[],
    ))
}


pub async fn show_deployment(
    State(state): State<SharedWeb>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Response {
    merge(show_deployment_page(&state, peer.ip(), &headers, &name).await)
}
