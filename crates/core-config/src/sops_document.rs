//! What the SOPS file and the age key file may hold before any byte reaches the tool (Linux only).

use crate::parse::parse_document;
use crate::secret_file::{open_secret, SecretFileError};
use crate::sops::SopsFailure;
use crate::sops_file::read_step;
use crate::strict::{refuse_features_sops, refuse_forbidden_bytes, Rules};
use serde::de::IgnoredAny;
use serde::Deserialize;
use serde_json::Value;
use std::path::Path;
use zeroize::Zeroizing;


pub const DOCUMENT_LABEL: &str = "sops file";


pub const SOPS_KEY: &str = "sops";


pub const MAX_AGE_KEY_BYTES: usize = 16_384;


pub const AGE_RECIPIENT_PREFIX: &str = "age1";


pub const AGE_RECIPIENT_BYTES: usize = 62;


pub const AGE_IDENTITY_PREFIX: &str = "AGE-SECRET-KEY-1";


pub const ENC_PREFIX: &str = "ENC[AES256_GCM,";


pub const ENC_SUFFIX: &str = ",type:str]";


pub const NOT_STRICT: &str = "not strict YAML";


/// One age recipient of the file: the public key and its wrapped data key.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgeEntry {
    pub recipient: String,
    pub enc: String,
}


/// The only keys the top-level `sops` map may hold; the five other key sources must be the empty list `[]` real SOPS writes, `key_groups` and any future key are refused.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SopsMetadata {
    pub age: Vec<AgeEntry>,
    #[serde(default)]
    pub kms: Vec<IgnoredAny>,
    #[serde(default)]
    pub gcp_kms: Vec<IgnoredAny>,
    #[serde(default)]
    pub azure_kv: Vec<IgnoredAny>,
    #[serde(default)]
    pub hc_vault: Vec<IgnoredAny>,
    #[serde(default)]
    pub pgp: Vec<IgnoredAny>,
    pub mac: IgnoredAny,
    pub lastmodified: Option<IgnoredAny>,
    pub version: Option<IgnoredAny>,
    pub unencrypted_suffix: Option<IgnoredAny>,
    pub encrypted_suffix: Option<IgnoredAny>,
    pub unencrypted_regex: Option<IgnoredAny>,
    pub encrypted_regex: Option<IgnoredAny>,
    pub unencrypted_comment_regex: Option<IgnoredAny>,
    pub encrypted_comment_regex: Option<IgnoredAny>,
    pub mac_only_encrypted: Option<IgnoredAny>,
}


pub fn is_age_recipient(recipient: &str) -> bool {
    recipient.len() == AGE_RECIPIENT_BYTES
        && recipient.starts_with(AGE_RECIPIENT_PREFIX)
        && recipient.bytes().all(|byte| byte.is_ascii_digit() || byte.is_ascii_lowercase())
}


/// The `sops` map holds a non-empty age list of well-formed recipients and nothing else outside the allowlist.
pub fn check_metadata(value: &Value) -> Result<(), SopsFailure> {
    let metadata: SopsMetadata = value
        .get(SOPS_KEY)
        .cloned()
        .ok_or(SopsFailure::KeySourceRefused("no sops metadata"))
        .and_then(|section| {
            serde_json::from_value(section).map_err(|_| SopsFailure::KeySourceRefused("sops metadata is outside the age allowlist"))
        })?;
    let other_sources = [&metadata.kms, &metadata.gcp_kms, &metadata.azure_kv, &metadata.hc_vault, &metadata.pgp];
    if other_sources.iter().any(|list| !list.is_empty()) {
        Err(SopsFailure::KeySourceRefused("a key source other than age is in use"))
    } else if metadata.age.is_empty() {
        Err(SopsFailure::KeySourceRefused("no age recipient"))
    } else if !metadata
        .age
        .iter()
        .all(|entry| is_age_recipient(&entry.recipient) && !entry.enc.is_empty())
    {
        Err(SopsFailure::KeySourceRefused("malformed age recipient"))
    } else {
        Ok(())
    }
}


/// Strict text (printable ASCII, no tag, anchor, alias, merge key or escape; block scalars allowed for the age `enc`), one parse, metadata checked.
pub fn parse_document_text(bytes: &[u8]) -> Result<Value, SopsFailure> {
    let text = std::str::from_utf8(bytes).map_err(|_| SopsFailure::NotUtf8)?;
    let rules = Rules {
        list_key: SOPS_KEY,
        invalid_text: NOT_STRICT,
        allow_flow: false,
        show_line: false,
    };
    refuse_forbidden_bytes(text, DOCUMENT_LABEL).map_err(|_| SopsFailure::File(NOT_STRICT))?;
    refuse_features_sops(text, DOCUMENT_LABEL, rules).map_err(|_| SopsFailure::File(NOT_STRICT))?;
    let value = parse_document::<Value>(text, DOCUMENT_LABEL).map_err(|_| SopsFailure::File(NOT_STRICT))?;
    check_metadata(&value)?;
    Ok(value)
}


/// The key path reaches a scalar `ENC[AES256_GCM,...,type:str]`: a mapping, a list, a missing path, another type or a clear scalar is refused.
pub fn check_target(value: &Value, key_path: &[String]) -> Result<(), SopsFailure> {
    let leaf = key_path
        .iter()
        .try_fold(value, |node, segment| node.get(segment))
        .ok_or(SopsFailure::Target("the key path does not exist"))?;
    if key_path.first().is_some_and(|segment| segment == SOPS_KEY) {
        Err(SopsFailure::Target("the sops metadata is not a secret"))
    } else {
        leaf.as_str()
            .filter(|text| text.starts_with(ENC_PREFIX) && text.ends_with(ENC_SUFFIX))
            .map(drop)
            .ok_or(SopsFailure::Target("the key path is not an encrypted string"))
    }
}


pub fn key_file_failure(error: SecretFileError) -> SopsFailure {
    match error {
        SecretFileError::Io { source, .. } => SopsFailure::Io {
            step: "age key file",
            kind: source.kind(),
        },
        SecretFileError::NotRegular { .. } => SopsFailure::Key("not a regular file"),
        SecretFileError::Symlink { .. } => SopsFailure::Key("a symlink"),
        SecretFileError::Mode { .. } => SopsFailure::Key("grants permissions to group or other"),
        SecretFileError::Owner { .. } => SopsFailure::Key("owned by neither the service user nor root"),
    }
}


pub fn is_identity_line(line: &str) -> bool {
    line.strip_prefix(AGE_IDENTITY_PREFIX)
        .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|byte| byte.is_ascii_digit() || byte.is_ascii_uppercase()))
}


/// The identity lines of a key file text: comments and blanks are skipped, any other line (a plugin identity included) is refused.
pub fn identity_lines(text: &str) -> Result<Zeroizing<String>, SopsFailure> {
    let lines: Vec<&str> = text.lines().filter(|line| !line.is_empty() && !line.starts_with('#')).collect();
    if lines.is_empty() {
        Err(SopsFailure::Key("no age identity"))
    } else if lines.iter().all(|line| is_identity_line(line)) {
        Ok(Zeroizing::new(lines.join("\n")))
    } else {
        Err(SopsFailure::Key("holds something other than age identities"))
    }
}


/// The age identity from the 0600 key file, read through `open_secret` and capped.
pub fn read_identity(path: &Path) -> Result<Zeroizing<String>, SopsFailure> {
    let mut handle = open_secret(path).map_err(key_file_failure)?;
    let (bytes, over) = read_step(&mut handle, MAX_AGE_KEY_BYTES, "age key file")?;
    if over {
        Err(SopsFailure::TooLarge)
    } else {
        let text = std::str::from_utf8(&bytes).map_err(|_| SopsFailure::Key("not UTF-8"))?;
        identity_lines(text)
    }
}
