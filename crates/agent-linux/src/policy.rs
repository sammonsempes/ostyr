//! The `policy.yaml` overlay: root-owned live sections laid over the settings file, read once per load through the trusted reader.

use crate::exec_events::now_text;
use crate::fim::load_with_plan;
use crate::model::{ExecProbeSettings, LinuxFile, MetricsSettings, PolicyFile, SourceSettings};
use crate::settings::validate_file;
use crate::spool::append_locked;
use crate::types::{ReadBytesFn, SpoolLock};
use core_audit::ecs::ECS_VERSION;
use core_config::error::ConfigError;
use core_config::parse::parse_document;
use core_config::trusted_dir::open_trusted_dir;
use rustix::fs::{renameat, unlinkat, AtFlags};
use rustix::io::Errno;
use rustix::process::geteuid;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io;
use std::iter::once;
use std::path::{Path, PathBuf};


pub const POLICY_FILE: &str = "policy.yaml";


pub const POLICY_REFUSED_FILE: &str = "policy.yaml.refused";


pub const POLICY_NEW_FILE: &str = "policy.yaml.new";


pub const POLICY_PREV_FILE: &str = "policy.yaml.prev";


pub const MAX_POLICY_BYTES: u64 = 16_384;


pub const WORD_TOO_LARGE: &str = "too_large";


pub const WORD_CHARSET: &str = "charset";


pub const WORD_NOT_MAPPING: &str = "not_mapping";


pub const WORD_SECTION_NOT_ALLOWED: &str = "section_not_allowed";


pub const WORD_INVALID: &str = "invalid";


pub const WORD_STATE_UNREADABLE: &str = "state_unreadable";


pub const ABSENT_DIGEST: &str = "none";


pub const ALLOWED_SECTIONS: [&str; 6] = ["settings", "sensor", "updates", "packages", "metrics", "exec_probe"];


pub const PATH_KEYS: [&str; 2] = ["mounts", "all_disks"];


pub const DECOYS_KEY: &str = "decoys";


pub const FORBIDDEN_BYTES: &[u8] = b"!&*|>\\";


pub const FORBIDDEN_TEXTS: [&str; 3] = ["---", "...", "<<"];


/// The overlay's path: beside the settings file, never a setting.
pub fn policy_path(settings: &Path) -> PathBuf {
    settings.with_file_name(POLICY_FILE)
}


/// Printable ASCII and line feed only, none of the bytes or texts that hide, alias, tag, escape or split a document.
pub fn check_charset(bytes: &[u8]) -> Result<&str, &'static str> {
    let text = std::str::from_utf8(bytes).map_err(|_| WORD_CHARSET)?;
    let plain = bytes.iter().all(|byte| (b' '..=b'~').contains(byte) || *byte == b'\n');
    let hidden = bytes.iter().any(|byte| FORBIDDEN_BYTES.contains(byte)) || FORBIDDEN_TEXTS.iter().any(|forbidden| text.contains(forbidden));
    if plain && !hidden {
        Ok(text)
    } else {
        Err(WORD_CHARSET)
    }
}


/// A mapping whose keys are allowed sections, with no path key inside `metrics`.
pub fn check_sections(value: &Value) -> Result<(), &'static str> {
    let map = value.as_object().ok_or(WORD_NOT_MAPPING)?;
    let foreign = map.keys().any(|key| !ALLOWED_SECTIONS.contains(&key.as_str()));
    let mounts = map
        .get("metrics")
        .and_then(Value::as_object)
        .is_some_and(|metrics| PATH_KEYS.iter().any(|key| metrics.contains_key(*key)));
    let decoys = map
        .get("exec_probe")
        .and_then(Value::as_object)
        .is_some_and(|probe| probe.contains_key(DECOYS_KEY));
    if foreign || mounts || decoys {
        Err(WORD_SECTION_NOT_ALLOWED)
    } else {
        Ok(())
    }
}


/// The overlay of the bytes: charset first, then one parse, the sections, the typed sections.
pub fn parse_policy(bytes: &[u8]) -> Result<PolicyFile, &'static str> {
    let text = check_charset(bytes)?;
    let value: Value = parse_document(text, POLICY_FILE).map_err(|_error| {
        tracing::debug!("policy overlay does not parse");
        WORD_INVALID
    })?;
    check_sections(&value)?;
    serde_json::from_value(value).map_err(|_error| {
        tracing::debug!("policy overlay has a section out of shape");
        WORD_INVALID
    })
}


/// Each section present replaces the same section of the file whole; the FIM plan and the mounts, which the overlay cannot name, stay. The probe runs only when the file and the overlay both say so.
pub fn merge_policy(file: LinuxFile, policy: PolicyFile) -> LinuxFile {
    let plan = file.settings.fim.clone();
    let (mounts, all_disks) = (file.metrics.mounts.clone(), file.metrics.all_disks);
    let (decoys, file_probe) = (file.exec_probe.decoys.clone(), file.exec_probe.enabled);
    let asked = policy.exec_probe.as_ref().is_some_and(|probe| probe.enabled);
    LinuxFile {
        settings: policy.settings.map_or(file.settings, |settings| SourceSettings { fim: plan, ..settings }),
        sensor: policy.sensor.unwrap_or(file.sensor),
        updates: policy.updates.unwrap_or(file.updates),
        packages: policy.packages.unwrap_or(file.packages),
        metrics: policy.metrics.map_or(file.metrics, |metrics| MetricsSettings {
            mounts,
            all_disks,
            ..metrics
        }),
        exec_probe: policy.exec_probe.map_or(file.exec_probe, |probe| ExecProbeSettings {
            enabled: probe.enabled && file_probe,
            decoys,
        }),
        probe_kept_off_by_file: asked && !file_probe,
        ..file
    }
}


/// The file with the overlay of these bytes laid over it, validated as a whole; the digest is of the very bytes parsed.
pub fn apply_policy(file: LinuxFile, bytes: &[u8]) -> Result<LinuxFile, &'static str> {
    let policy = parse_policy(bytes)?;
    let merged = merge_policy(file, policy);
    validate_file(&merged).map_err(|_error| {
        tracing::debug!("policy overlay makes the settings invalid");
        WORD_INVALID
    })?;
    Ok(LinuxFile {
        policy_sha256: Some(format!("{:x}", Sha256::digest(bytes))),
        ..merged
    })
}


/// The bytes of the overlay, `None` when there is none; an untrusted or unreadable file is `state_unreadable`.
pub fn read_policy(path: &Path, read: ReadBytesFn) -> Result<Option<Vec<u8>>, &'static str> {
    match read(path, MAX_POLICY_BYTES) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(ConfigError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(ConfigError::TooLarge { .. }) => Err(WORD_TOO_LARGE),
        Err(error) => {
            tracing::warn!(%error, "policy overlay refused by the trusted reader");
            Err(WORD_STATE_UNREADABLE)
        }
    }
}


/// The refusal a live reload reports: the closed word only, never any text of the file.
pub fn policy_refusal(word: &'static str) -> ConfigError {
    ConfigError::WatchedFile {
        file: POLICY_FILE.to_owned(),
        reason: word.to_owned(),
    }
}


/// At start: reaps the stale `.new` and `.prev`, and moves a refused overlay aside, all through the directory handle.
pub fn start_housekeeping(directory: &Path, refused: bool) -> io::Result<()> {
    let handle = open_trusted_dir(directory, geteuid().as_raw()).map_err(|error| io::Error::other(error.to_string()))?;
    [POLICY_NEW_FILE, POLICY_PREV_FILE]
        .iter()
        .try_for_each(|name| match unlinkat(&handle, *name, AtFlags::empty()) {
            Err(Errno::NOENT) | Ok(()) => Ok(()),
            Err(errno) => Err(io::Error::from(errno)),
        })?;
    if refused {
        renameat(&handle, POLICY_FILE, &handle, POLICY_REFUSED_FILE)?;
    }
    Ok(())
}


/// Runs the start housekeeping of the overlay's directory; a failure is logged, the agent still starts.
pub fn housekeep(settings: &Path, refused: bool) {
    let directory = settings.parent().unwrap_or(settings);
    if let Err(error) = start_housekeeping(directory, refused) {
        tracing::error!(%error, "policy overlay housekeeping failed");
    }
}


/// Loads the settings file and lays the overlay over it. At start a refused overlay is moved aside and the file alone is used; on a reload it refuses the load.
pub fn load_with_policy(path: &Path, read: ReadBytesFn, start: bool) -> Result<LinuxFile, ConfigError> {
    let base = load_with_plan(path, read)?;
    let verdict = read_policy(&policy_path(path), read).and_then(|bytes| match bytes {
        Some(text) => apply_policy(base.clone(), &text),
        None => Ok(base.clone()),
    });
    match (verdict, start) {
        (Ok(file), true) => {
            housekeep(path, false);
            Ok(file)
        }
        (Ok(file), false) => Ok(file),
        (Err(word), true) => {
            housekeep(path, true);
            Ok(LinuxFile {
                policy_refused: Some(word),
                ..base
            })
        }
        (Err(word), false) => Err(policy_refusal(word)),
    }
}


/// The agent-channel event of a refusal at start (kind `agent.policy`); the word is the closed one, never file text.
pub fn policy_refused_event(word: &str, timestamp: &str) -> String {
    json!({
        "@timestamp": timestamp,
        "ecs": {"version": ECS_VERSION},
        "event": {"kind": "agent.policy"},
        "agent": {"policy": {"state": "policy_refused", "reason": word}},
    })
    .to_string()
}


/// Spools the refusal at start, if any; returns whether a line was written.
pub fn spool_policy_refused(refused: Option<&str>, spool: &Path, lock: &SpoolLock) -> io::Result<bool> {
    refused.map_or(Ok(false), |word| {
        append_locked(lock, once(Ok(policy_refused_event(word, &now_text()))), spool)
    })
}
