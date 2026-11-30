//! Resolves `sops:<file>#<key path>` references by running the SOPS tool on a checked file (Linux only, PLAN-v1 CN1d).

use crate::secret::SecretRef;
use crate::sops_document::{check_target, parse_document_text, read_identity};
use crate::sops_file::read_sops_file;
use crate::sops_run::{acquire, decrypt, production_run, SopsRun};
use secrecy::SecretString;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::AtomicUsize;
use std::sync::Arc;
use thiserror::Error;


pub const SOPS_PREFIX: &str = "sops:";


pub const VAULT_PREFIX: &str = "vault://";


pub const REFERENCE_PLACEHOLDER: &str = "<reference>";


pub const MAX_FILE_NAME_BYTES: usize = 255;


pub const MAX_KEY_SEGMENTS: usize = 8;


pub const MAX_SEGMENT_BYTES: usize = 64;


pub const MAX_CONCURRENT_SOPS: usize = 4;


/// A reference that passed the grammar: a relative file name and 1 to 8 key path segments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SopsRef {
    pub file: String,
    pub key_path: Vec<String>,
}


/// Where the files and the age identity are, and the count of resolves in flight; clones and snapshots built with the same counter share it.
#[derive(Debug, Clone)]
pub struct SopsSettings {
    pub secrets_dir: PathBuf,
    pub age_key_file: PathBuf,
    pub running: Arc<AtomicUsize>,
}


/// Every refusal; no variant holds a value, the tool's output or a byte of the file.
#[derive(Debug, Error)]
pub enum SopsFailure {
    #[error("the reference is outside the sops grammar")]
    Grammar,
    #[error("vault:// references are not supported")]
    VaultUnsupported,
    #[error("file refused: {0}")]
    File(&'static str),
    #[error("{step} cannot be accessed: {kind}")]
    Io { step: &'static str, kind: io::ErrorKind },
    #[error("age key file refused: {0}")]
    Key(&'static str),
    #[error("key source refused: {0}")]
    KeySourceRefused(&'static str),
    #[error("target refused: {0}")]
    Target(&'static str),
    #[error("sops program refused: {0}")]
    ToolRefused(&'static str),
    #[error("sops cannot be started: {0}")]
    Spawn(io::ErrorKind),
    #[error("sops did not finish before its deadline")]
    Timeout,
    #[error("sops failed (exit {exit:?})")]
    Decrypt { exit: Option<i32> },
    #[error("a size bound was exceeded")]
    TooLarge,
    #[error("sops returned an empty value")]
    Empty,
    #[error("the value is not UTF-8")]
    NotUtf8,
    #[error("too many sops runs are in flight")]
    Busy,
}


/// The reference text (file and key path, never a value) beside the refusal.
#[derive(Debug, Error)]
#[error("sops:{file}#{key_path}: {kind}")]
pub struct SopsError {
    pub file: String,
    pub key_path: String,
    pub kind: SopsFailure,
}


pub fn is_name_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')
}


pub fn is_file_segment(segment: &str) -> bool {
    !segment.is_empty() && segment != "." && segment != ".." && !segment.starts_with('-') && segment.bytes().all(is_name_byte)
}


pub fn is_key_segment(segment: &str) -> bool {
    !segment.is_empty() && segment.len() <= MAX_SEGMENT_BYTES && segment.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}


/// Only YAML is read: a `.json` file (tabs, `null` key sources, `\n` escapes in real SOPS output) and any other extension are refused.
pub fn is_yaml_name(file: &str) -> bool {
    file.ends_with(".yaml") || file.ends_with(".yml")
}


/// `<file>#<key path>` for a text that already lost its `sops:` prefix.
pub fn split_reference(rest: &str) -> Option<SopsRef> {
    let (file, path) = rest.split_once('#')?;
    let key_path: Vec<String> = path.split('.').map(str::to_owned).collect();
    let valid = file.len() <= MAX_FILE_NAME_BYTES
        && is_yaml_name(file)
        && file.split('/').all(is_file_segment)
        && key_path.len() <= MAX_KEY_SEGMENTS
        && key_path.iter().all(|segment| is_key_segment(segment));
    valid.then(|| SopsRef {
        file: file.to_owned(),
        key_path,
    })
}


pub fn placeholder_error(kind: SopsFailure) -> SopsError {
    SopsError {
        file: REFERENCE_PLACEHOLDER.to_owned(),
        key_path: REFERENCE_PLACEHOLDER.to_owned(),
        kind,
    }
}


/// The grammar `sops:<file>#<key path>`; `vault://` is a named refusal and anything else is `Grammar`.
pub fn parse_reference(reference: &SecretRef) -> Result<SopsRef, SopsError> {
    let text = reference.0.as_str();
    if text.starts_with(VAULT_PREFIX) {
        Err(placeholder_error(SopsFailure::VaultUnsupported))
    } else {
        text.strip_prefix(SOPS_PREFIX)
            .and_then(split_reference)
            .ok_or_else(|| placeholder_error(SopsFailure::Grammar))
    }
}


/// A snapshot of the settings; every snapshot of one process gets the same `running` counter, so a reload cannot double the cap.
pub fn sops_settings(secrets_dir: PathBuf, age_key_file: PathBuf, running: Arc<AtomicUsize>) -> SopsSettings {
    SopsSettings {
        secrets_dir,
        age_key_file,
        running,
    }
}


/// The path as SOPS `--extract` writes it: `["a"]["b"]` (segments are `[A-Za-z0-9_]`, so nothing needs escaping).
pub fn extract_expression(key_path: &[String]) -> String {
    key_path.iter().map(|segment| format!("[\"{segment}\"]")).collect()
}


pub fn resolve_parsed(parsed: &SopsRef, settings: &SopsSettings, run: &SopsRun) -> Result<SecretString, SopsFailure> {
    let _permit = acquire(&settings.running)?;
    let bytes = read_sops_file(&settings.secrets_dir, &parsed.file)?;
    let value = parse_document_text(&bytes)?;
    check_target(&value, &parsed.key_path)?;
    let identity = read_identity(&settings.age_key_file)?;
    decrypt(run, &identity, &extract_expression(&parsed.key_path), &bytes)
}


/// The resolver every `ResolveFn` wraps, with the program and deadline of `run`; tests pass their own.
pub fn resolve_secret_with(reference: &SecretRef, settings: &SopsSettings, run: &SopsRun) -> Result<SecretString, SopsError> {
    let parsed = parse_reference(reference)?;
    resolve_parsed(&parsed, settings, run).map_err(|kind| SopsError {
        file: parsed.file.clone(),
        key_path: parsed.key_path.join("."),
        kind,
    })
}


/// A load-time call (start and reload, through `spawn_blocking`): a request path keeps the returned `SecretString` and never calls this.
pub fn resolve_secret(reference: &SecretRef, settings: &SopsSettings) -> Result<SecretString, SopsError> {
    resolve_secret_with(reference, settings, &production_run())
}
