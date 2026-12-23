//! The Git deployment file: every pass over the bytes, the grammars and the digests. Any refused entry refuses the whole file.

use crate::count::count_bounds;
use crate::error::{
    BAD_DEVICE, BAD_NAME, BAD_TENANT, DEPLOYMENTS_FILE, DUPLICATE_DEVICE, DUPLICATE_KEY, DUPLICATE_NAME, EMPTY_WAVE, FORBIDDEN_CHARACTER,
    INVALID_DOCUMENT, NOT_UTF8, NO_DEPLOYMENT, NO_WAVE, SOAK_OVER, STOP_AFTER_FAILURES_OVER, TOO_LARGE,
};
use crate::limits::{MAX_DEPLOYMENT_FILE_BYTES, MAX_DEPLOYMENT_NAME_BYTES, MAX_SOAK_SECONDS, MAX_STOP_AFTER_FAILURES};
use crate::types::{Deployment, DeploymentFile, LoadedDeployments, ManagerWord, RawDeployment, RawFile, RawWave, Wave};
use agent_command::action::validate_deploy_package;
use agent_command::model::PackageManager;
use core_config::error::ConfigError;
use core_config::parse::{describe_path, root_cause};
use core_config::strict::{refuse, refuse_features, refuse_forbidden_bytes, Rules};
use core_config::types::ConfigState;
use serde::{Deserialize, Deserializer};
use serde_path_to_error::deserialize as deserialize_with_path;
use serde_saphyr::Error as YamlError;
use sha2::{Digest, Sha256};
use siem_ingest::identity::{is_agent_id, MAX_AGENT_ID_BYTES};
use siem_ingest::settings::DEFAULT_MAX_TENANT_BYTES;
use siem_ingest::tenant::{tenant_from_subject, EVENTS_SUBJECT_PREFIX};
use std::collections::BTreeSet;


pub const DEPLOYMENTS_KEY: &str = "deployments";


/// It sorts before `deployments.`, so no cut of the audited diff reaches it.
pub const FILE_KEY_PREFIX: &str = "bytes_sha256.";


pub const FILE_KEY_VALUE: &str = "loaded\n";


/// Never empty and never changed: the audited diff puts the old and the new values of a deployment before its waves.
pub const WAVES_LINE: &str = "waves:\n";


pub const RULES: Rules<'static> = Rules {
    list_key: DEPLOYMENTS_KEY,
    invalid_text: INVALID_DOCUMENT,
    allow_flow: false,
    show_line: false,
};


/// The service as shown and digested when none is written; the service grammar refuses it, so it never names one.
pub const NO_SERVICE: &str = "-";


/// `[a-z0-9][a-z0-9-]{0,63}`: the one grammar of a deployment name, for the file, the platform and the web pages.
pub fn valid_deployment_name(name: &str) -> bool {
    name.len() <= MAX_DEPLOYMENT_NAME_BYTES
        && name
            .chars()
            .next()
            .is_some_and(|first| first.is_ascii_lowercase() || first.is_ascii_digit())
        && name
            .chars()
            .all(|character| character.is_ascii_lowercase() || character.is_ascii_digit() || character == '-')
}


/// An optional text that is a string once its key is written: an empty or null value is refused, never read as absent.
pub fn written_text<'de, Source: Deserializer<'de>>(source: Source) -> Result<Option<String>, Source::Error> {
    String::deserialize(source).map(Some)
}


/// The event gateway's agent id grammar, and no leading `-`.
pub fn valid_device(device: &str) -> bool {
    is_agent_id(device, MAX_AGENT_ID_BYTES) && !device.starts_with('-')
}


/// The tenant grammar of the event subjects: the core-pg grammar, and no `.`.
pub fn valid_tenant(tenant: &str) -> bool {
    let probe = format!("{EVENTS_SUBJECT_PREFIX}.{tenant}");
    tenant_from_subject(&probe, EVENTS_SUBJECT_PREFIX, DEFAULT_MAX_TENANT_BYTES).is_ok()
}


pub fn manager_of(word: ManagerWord) -> PackageManager {
    match word {
        ManagerWord::Apt => PackageManager::Apt,
        ManagerWord::Winget => PackageManager::Winget,
    }
}


pub fn manager_word(manager: PackageManager) -> &'static str {
    match manager {
        PackageManager::Apt => "apt",
        PackageManager::Winget => "winget",
    }
}


/// Lowercase hexadecimal SHA-256.
pub fn digest_of(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}


/// The digest of an entry's values, each written with its length and each list with its count, so two different entries never share one text.
pub fn entry_digest(raw: &RawDeployment) -> String {
    let head = [
        raw.name.clone(),
        manager_word(manager_of(raw.manager)).to_owned(),
        raw.package.clone(),
        raw.version.clone(),
        raw.service.clone().unwrap_or_else(|| NO_SERVICE.to_owned()),
        raw.settle_seconds.to_string(),
        raw.stop_after_failures.to_string(),
        raw.waves.len().to_string(),
    ];
    let waves = raw.waves.iter().flat_map(|wave| {
        [wave.soak_seconds.to_string(), wave.devices.len().to_string()]
            .into_iter()
            .chain(wave.devices.iter().cloned())
    });
    let text: String = head.into_iter().chain(waves).map(|field| format!("{}:{field}", field.len())).collect();
    digest_of(text.as_bytes())
}


/// One wave through its checks; `seen` holds every device of the deployment so far, case folded.
pub fn convert_wave(raw: RawWave, seen: &mut BTreeSet<String>) -> Result<Wave, &'static str> {
    if raw.devices.is_empty() {
        Err(EMPTY_WAVE)
    } else if raw.soak_seconds > MAX_SOAK_SECONDS {
        Err(SOAK_OVER)
    } else if !raw.devices.iter().all(|device| valid_device(device)) {
        Err(BAD_DEVICE)
    } else if !raw.devices.iter().all(|device| seen.insert(device.to_ascii_lowercase())) {
        Err(DUPLICATE_DEVICE)
    } else {
        Ok(Wave {
            devices: raw.devices,
            soak_seconds: raw.soak_seconds,
        })
    }
}


pub fn convert_waves(raw: Vec<RawWave>) -> Result<Vec<Wave>, String> {
    let mut seen = BTreeSet::new();
    raw.into_iter()
        .enumerate()
        .map(|(index, wave)| convert_wave(wave, &mut seen).map_err(|reason| format!("waves[{index}]: {reason}")))
        .collect()
}


/// One deployment through every grammar, the package, version, service and settle time by the validator the agent itself runs.
pub fn convert_deployment(tenant: &str, raw: RawDeployment) -> Result<Deployment, String> {
    let digest = entry_digest(&raw);
    let manager = manager_of(raw.manager);
    validate_deploy_package(manager, &raw.package, &raw.version, raw.service.as_deref(), raw.settle_seconds).map_err(|error| error.to_string())?;
    if !valid_deployment_name(&raw.name) {
        Err(BAD_NAME.to_owned())
    } else if raw.stop_after_failures > MAX_STOP_AFTER_FAILURES {
        Err(STOP_AFTER_FAILURES_OVER.to_owned())
    } else if raw.waves.is_empty() {
        Err(NO_WAVE.to_owned())
    } else {
        Ok(Deployment {
            tenant: tenant.to_owned(),
            name: raw.name,
            manager,
            package: raw.package,
            version: raw.version,
            service: raw.service,
            settle_seconds: raw.settle_seconds,
            stop_after_failures: raw.stop_after_failures,
            waves: convert_waves(raw.waves)?,
            entry_digest: digest,
        })
    }
}


pub fn refuse_file(reason: &str) -> ConfigError {
    refuse(DEPLOYMENTS_FILE, reason.to_owned())
}


pub fn refuse_entry(index: usize, reason: &str) -> ConfigError {
    refuse_file(&format!("{DEPLOYMENTS_KEY}[{index}]: {reason}"))
}


pub fn convert_all(tenant: &str, raw: Vec<RawDeployment>) -> Result<Vec<Deployment>, ConfigError> {
    let mut names = BTreeSet::new();
    raw.into_iter()
        .enumerate()
        .map(|(index, entry)| {
            let deployment = convert_deployment(tenant, entry).map_err(|reason| refuse_entry(index, &reason))?;
            names
                .insert(deployment.name.clone())
                .then_some(deployment)
                .ok_or_else(|| refuse_entry(index, DUPLICATE_NAME))
        })
        .collect()
}


/// Typed pass with `no_schema`: a bare number, boolean or null in a string field, an unknown, missing or repeated key, named by path only.
pub fn typed_pass(text: &str) -> Result<RawFile, ConfigError> {
    let options = serde_saphyr::options! { no_schema: true, with_snippet: false };
    let mut place = String::new();
    serde_saphyr::with_deserializer_from_str_with_options(text, options, |deserializer| {
        deserialize_with_path::<_, RawFile>(deserializer).map_err(|error| {
            place = describe_path(error.path(), matches!(root_cause(error.inner()), YamlError::SerdeUnknownField { .. }));
            error.into_inner()
        })
    })
    .map_err(|error| {
        let repeated = matches!(root_cause(&error), YamlError::DuplicateMappingKey { .. });
        let reason = if repeated { DUPLICATE_KEY } else { INVALID_DOCUMENT };
        refuse_file(&format!("{place}: {reason}"))
    })
}


pub fn refuse_forbidden_characters(text: &str) -> Result<(), ConfigError> {
    if text.contains(['%', '#']) {
        Err(refuse_file(FORBIDDEN_CHARACTER))
    } else {
        Ok(())
    }
}


pub fn validate_file(file_digest: String, raw: RawFile) -> Result<DeploymentFile, ConfigError> {
    if !valid_tenant(&raw.tenant) {
        Err(refuse_file(BAD_TENANT))
    } else if raw.deployments.is_empty() {
        Err(refuse_file(NO_DEPLOYMENT))
    } else {
        Ok(DeploymentFile {
            deployments: convert_all(&raw.tenant, raw.deployments)?,
            tenant: raw.tenant,
            file_digest,
        })
    }
}


/// Every pass over exactly these bytes: size, UTF-8, byte allowlist, `%` and `#`, YAML features, counts, typed parse, validation.
pub fn parse_deployments(bytes: &[u8]) -> Result<DeploymentFile, ConfigError> {
    if bytes.len() > MAX_DEPLOYMENT_FILE_BYTES {
        Err(refuse_file(TOO_LARGE))
    } else {
        let text = std::str::from_utf8(bytes).map_err(|_| refuse_file(NOT_UTF8))?;
        refuse_forbidden_bytes(text, DEPLOYMENTS_FILE)?;
        refuse_forbidden_characters(text)?;
        refuse_features(text, DEPLOYMENTS_FILE, RULES)?;
        count_bounds(text)?;
        validate_file(digest_of(bytes), typed_pass(text)?)
    }
}


/// One wave as one line; its last word is a number, so a device name read as a secret by the redaction never erases the next line.
pub fn wave_text(wave: &Wave) -> String {
    format!("devices={} soak_seconds={}\n", wave.devices.join(","), wave.soak_seconds)
}


/// One deployment as the audited diff shows it: what is installed, then a line that never changes, so the diff gives it before any wave.
pub fn deployment_text(entry: &Deployment) -> String {
    let waves: String = entry.waves.iter().map(wave_text).collect();
    format!(
        "entry_sha256={} manager={} package={} version={} service={} settle_seconds={} stop_after_failures={}\n{WAVES_LINE}{waves}",
        entry.entry_digest,
        manager_word(entry.manager),
        entry.package,
        entry.version,
        entry.service.as_deref().unwrap_or(NO_SERVICE),
        entry.settle_seconds,
        entry.stop_after_failures,
    )
}


/// The key that carries the file digest: new for every changed byte, and a diff gives new keys first, in order.
pub fn file_key(file_digest: &str) -> String {
    format!("{FILE_KEY_PREFIX}{file_digest}")
}


/// The file digest (so every changed byte is an audited reload), one key per deployment and the tenant; nothing when no file is loaded.
pub fn deployments_state(loaded: &LoadedDeployments) -> ConfigState {
    loaded
        .iter()
        .flat_map(|file| {
            [
                ("tenant".to_owned(), file.tenant.clone()),
                (file_key(&file.file_digest), FILE_KEY_VALUE.to_owned()),
            ]
            .into_iter()
            .chain(
                file.deployments
                    .iter()
                    .map(|entry| (format!("{DEPLOYMENTS_KEY}.{}", entry.name), deployment_text(entry))),
            )
        })
        .collect()
}
