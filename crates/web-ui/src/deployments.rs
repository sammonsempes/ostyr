//! The software deployments, read only: the list and one deployment with its waves, stored state as `GET /deployments` gives it.

use crate::api::{call_limited, valid_id, ErrorEnvelope};
use crate::error::ApiFailure;
use crate::model::{ApiClient, DeploymentCounts, DeploymentDetail, DeploymentDevice, DeploymentSummary, DeploymentWave, WebState};
use crate::pages::{deployment_page, deployments_page};
use crate::routes::{api_failure, current_principal, html_response, language_of, merge};
use crate::session::menu_of;
use crate::strings::{deployment_state_key, deployment_stop_key, STOP_UNKNOWN_KEY};
use crate::types::{Refused, SharedWeb};
use agent_command::deploy::DEPLOY_FAILURE_WORDS;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use patch_rollout::deploy_file::valid_device;
use patch_rollout::limits::{MAX_DEPLOYMENTS, MAX_DEPLOYMENT_DEVICES, MAX_WAVES};
use patch_rollout::valid_deployment_name;
use secrecy::SecretString;
use serde::Deserialize;
use serde_json::value::RawValue;
use std::net::{IpAddr, SocketAddr};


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
    pub stopped: Option<String>,
}


/// The detail reply with its waves and its digest still raw.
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
    pub stopped: Option<String>,
}


#[derive(Deserialize)]
pub struct WaveScan<'a> {
    pub soak_seconds: u32,
    #[serde(borrow)]
    pub devices: Vec<&'a RawValue>,
}


#[derive(Deserialize)]
pub struct DeviceWire {
    pub device: String,
    pub state: String,
    pub reason: Option<String>,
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


/// The first characters of a full digest of 64 lowercase hex; `None` for anything else.
pub fn digest_prefix(raw: Option<&RawValue>) -> Option<String> {
    raw.and_then(|value| serde_json::from_str::<String>(value.get()).ok())
        .filter(|digest| valid_id(digest))
        .map(|digest| digest.chars().take(DIGEST_PREFIX_CHARS).collect())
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


/// One device, or `None`: its id by the file's own grammar, a known state, and a known reason exactly when it failed.
pub fn read_device(raw: &RawValue) -> Option<DeploymentDevice> {
    let wire: DeviceWire = serde_json::from_str(raw.get()).ok()?;
    let state_key = deployment_state_key(&wire.state)?;
    let reasoned = match &wire.reason {
        Some(word) => wire.state == STATE_FAILED && known_reason(word),
        None => wire.state != STATE_FAILED,
    };
    (valid_device(&wire.device) && reasoned).then_some(DeploymentDevice {
        device: wire.device,
        state_key,
        reason: wire.reason,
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
            digest: digest_prefix(scan.digest),
            manager: scan.manager,
            package: scan.package,
            version: scan.version,
            service: scan.service,
            settle_seconds: scan.settle_seconds,
            stop_after_failures: scan.stop_after_failures,
            waves: read_waves(&scan.waves)?,
            stop_key: scan.stopped.as_deref().map(|word| deployment_stop_key(word).unwrap_or(STOP_UNKNOWN_KEY)),
        })
    } else {
        Err(ApiFailure::Malformed("deployment name differs"))
    }
}


pub async fn list_deployments(client: &ApiClient, source: IpAddr, token: &SecretString) -> Result<Vec<Option<DeploymentSummary>>, ApiFailure> {
    read_list(&call_limited(client, source, DEPLOYMENTS_PATH, token, DEPLOYMENTS_BODY_LIMIT).await?)
}


/// The one check of the name, before any call: a name outside the grammar of the file is our 400.
pub async fn get_deployment(client: &ApiClient, source: IpAddr, token: &SecretString, name: &str) -> Result<DeploymentDetail, ApiFailure> {
    if valid_deployment_name(name) {
        let path = format!("{DEPLOYMENT_PATH_PREFIX}{name}");
        read_detail(&call_limited(client, source, &path, token, DEPLOYMENTS_BODY_LIMIT).await?, name)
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
    let detail = get_deployment(&client, source, &principal.token, name)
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
