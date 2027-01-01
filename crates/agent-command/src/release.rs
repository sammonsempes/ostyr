use crate::action::{valid_release_version, valid_sha256};
use crate::model::{MAX_PACKAGE_BYTES, RELEASE_SIGNATURE_BYTES};
use crate::release_ledger::{ledger_path, open_ledger, remember_build, signed_build, LedgerError, LedgerSteps, SYSTEM_LEDGER_STEPS};
use crate::types::ReleaseKeyId;
use core_config::error::ConfigError;
use core_config::parse::{parse_document, read_bytes_capped};
use core_config::secret_file::{open_secret, SecretFileError};
use data_encoding::{BASE64, HEXLOWER};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey, PUBLIC_KEY_LENGTH, SECRET_KEY_LENGTH};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::Path;
use thiserror::Error;
use tracing::warn;


pub const RELEASE_CONTEXT: &[u8] = b"ostyr-agent-release-v1\0";


pub const RELEASE_OSES: &[&str] = &["linux", "windows"];


pub const MAX_RELEASE_KEYS_BYTES: u64 = 16_384;


pub const MAX_RELEASE_KEYS: usize = 16;


pub const MAX_RELEASE_KEY_ID_BYTES: usize = 64;


pub const FORBIDDEN_KEYS_BYTES: &[u8] = b"!&*|>\\#[]{}?";


pub const FORBIDDEN_KEYS_SEQUENCES: [&str; 3] = ["<<", "---", "..."];


pub const KEYS_FILE_LABEL: &str = "release-keys";


pub const SEED_FILE_MAX_BYTES: u64 = 65;


/// The refusal words are fixed; no signature byte or key text is ever echoed.
#[derive(Debug, Error)]
pub enum ReleaseError {
    #[error("bad_signature")]
    BadSignature,
    #[error("key_unknown")]
    KeyUnknown,
    #[error("key_not_live")]
    KeyNotLive,
    #[error("key_revoked")]
    KeyRevoked,
    #[error("keys_invalid")]
    KeysInvalid,
    #[error("keys_invalid")]
    KeysFile(#[source] ConfigError),
    #[error("bad_field")]
    BadField,
    #[error("seed_invalid")]
    SeedInvalid,
    #[error("seed_invalid")]
    SeedFile(#[source] SecretFileError),
    #[error("seed_invalid")]
    SeedRead(#[source] std::io::Error),
    #[error("usage: {0}")]
    Usage(&'static str),
    #[error("bad_number")]
    Number,
    #[error("bad_hex")]
    Hex,
    #[error("cannot write: {0}")]
    Io(#[from] std::io::Error),
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseKey {
    pub public_key: VerifyingKey,
    pub not_before: u64,
    pub not_after: u64,
    pub revoked: bool,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseKeys {
    pub keys: BTreeMap<ReleaseKeyId, ReleaseKey>,
}


#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawReleaseKey {
    pub id: String,
    pub public_key: String,
    pub not_before: u64,
    pub not_after: u64,
    #[serde(default)]
    pub revoked: bool,
}


#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawReleaseKeyFile {
    pub keys: Vec<RawReleaseKey>,
}


/// Context, then `os`, `version` and `sha256` each with a big-endian u32 length, then `size` as a big-endian u64.
pub fn release_message(os: &str, version: &str, sha256: &str, size: u64) -> Vec<u8> {
    let mut message = RELEASE_CONTEXT.to_vec();
    [os, version, sha256].iter().for_each(|field| {
        message.extend_from_slice(&(field.len() as u32).to_be_bytes());
        message.extend_from_slice(field.as_bytes());
    });
    message.extend_from_slice(&size.to_be_bytes());
    message
}


/// Closed OS set, the LA3A version grammar, 64 lowercase hex, size 1 to `MAX_PACKAGE_BYTES`.
pub fn valid_release_tuple(os: &str, version: &str, sha256: &str, size: u64) -> bool {
    RELEASE_OSES.contains(&os) && valid_release_version(version) && valid_sha256(sha256) && (1..=MAX_PACKAGE_BYTES).contains(&size)
}


pub fn valid_release_key_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_RELEASE_KEY_ID_BYTES
        && !id.starts_with(['-', '.'])
        && id.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
}


/// Size, ASCII allowlist (printable and LF), no tag, anchor, alias, block scalar, escape, comment, flow or merge syntax, bounded key lines.
pub fn precheck_keys_bytes(bytes: &[u8]) -> Result<&str, ReleaseError> {
    let text = std::str::from_utf8(bytes).map_err(|_| ReleaseError::KeysInvalid)?;
    let key_lines = text.lines().filter(|line| line.trim_start().starts_with('-')).count();
    if bytes.len() as u64 > MAX_RELEASE_KEYS_BYTES
        || !bytes
            .iter()
            .all(|byte| (*byte == b'\n' || (b' '..=b'~').contains(byte)) && !FORBIDDEN_KEYS_BYTES.contains(byte))
        || FORBIDDEN_KEYS_SEQUENCES.iter().any(|sequence| text.contains(sequence))
        || key_lines > MAX_RELEASE_KEYS
    {
        Err(ReleaseError::KeysInvalid)
    } else {
        Ok(text)
    }
}


pub fn release_public_key(text: &str) -> Result<VerifyingKey, ReleaseError> {
    let bytes = BASE64.decode(text.as_bytes()).map_err(|_| ReleaseError::KeysInvalid)?;
    let array = <[u8; PUBLIC_KEY_LENGTH]>::try_from(bytes.as_slice()).map_err(|_| ReleaseError::KeysInvalid)?;
    let key = VerifyingKey::from_bytes(&array).map_err(|_| ReleaseError::KeysInvalid)?;
    if key.is_weak() {
        Err(ReleaseError::KeysInvalid)
    } else {
        Ok(key)
    }
}


pub fn release_key(raw: &RawReleaseKey) -> Result<ReleaseKey, ReleaseError> {
    if raw.not_before > raw.not_after || !valid_release_key_id(&raw.id) {
        Err(ReleaseError::KeysInvalid)
    } else {
        Ok(ReleaseKey {
            public_key: release_public_key(&raw.public_key)?,
            not_before: raw.not_before,
            not_after: raw.not_after,
            revoked: raw.revoked,
        })
    }
}


/// Parses the bytes of `release-keys.yaml`; the caller reads them through its trusted reader. Any refusal is `keys_invalid`.
pub fn parse_release_keys(bytes: &[u8]) -> Result<ReleaseKeys, ReleaseError> {
    let text = precheck_keys_bytes(bytes)?;
    let file = parse_document::<RawReleaseKeyFile>(text, KEYS_FILE_LABEL).map_err(|error| {
        warn!(%error, "release keys file refused");
        ReleaseError::KeysInvalid
    })?;
    let keys = file.keys.iter().try_fold(BTreeMap::<ReleaseKeyId, ReleaseKey>::new(), |mut keys, raw| {
        let key = release_key(raw)?;
        let same_key = keys.values().any(|other| other.public_key == key.public_key);
        if same_key || keys.insert(raw.id.clone(), key).is_some() {
            Err(ReleaseError::KeysInvalid)
        } else {
            Ok(keys)
        }
    })?;
    if keys.is_empty() {
        Err(ReleaseError::KeysInvalid)
    } else {
        Ok(ReleaseKeys { keys })
    }
}


/// One signature is valid for exactly one `(os, version, sha256, size)`; the key must be listed, unrevoked and live at `now`.
pub fn verify_release(
    keys: &ReleaseKeys,
    now: u64,
    os: &str,
    version: &str,
    sha256: &str,
    size: u64,
    signature: &[u8; RELEASE_SIGNATURE_BYTES],
) -> Result<ReleaseKeyId, ReleaseError> {
    if !valid_release_tuple(os, version, sha256, size) {
        Err(ReleaseError::BadSignature)
    } else if keys.keys.is_empty() {
        Err(ReleaseError::KeyUnknown)
    } else {
        let message = release_message(os, version, sha256, size);
        let parsed = Signature::from_bytes(signature);
        let (key_id, key) = keys
            .keys
            .iter()
            .find(|(_, key)| key.public_key.verify_strict(&message, &parsed).is_ok())
            .ok_or(ReleaseError::BadSignature)?;
        if key.revoked {
            Err(ReleaseError::KeyRevoked)
        } else if now < key.not_before || now > key.not_after {
            Err(ReleaseError::KeyNotLive)
        } else {
            Ok(key_id.clone())
        }
    }
}


/// Signs the tuple with the owner's seed; refuses a tuple `verify_release` would refuse.
pub fn sign_release(
    seed: &[u8; SECRET_KEY_LENGTH],
    os: &str,
    version: &str,
    sha256: &str,
    size: u64,
) -> Result<[u8; RELEASE_SIGNATURE_BYTES], ReleaseError> {
    if valid_release_tuple(os, version, sha256, size) {
        Ok(SigningKey::from_bytes(seed).sign(&release_message(os, version, sha256, size)).to_bytes())
    } else {
        Err(ReleaseError::BadField)
    }
}


/// The seed file holds 64 lowercase hex characters and an optional final LF; nothing read is ever put in an error.
pub fn read_seed(reader: &mut dyn Read) -> Result<[u8; SECRET_KEY_LENGTH], ReleaseError> {
    let mut text = Vec::new();
    reader
        .take(SEED_FILE_MAX_BYTES + 1)
        .read_to_end(&mut text)
        .map_err(ReleaseError::SeedRead)?;
    let trimmed = text.strip_suffix(b"\n").unwrap_or(&text);
    let decoded = HEXLOWER.decode(trimmed).map_err(|_| ReleaseError::SeedInvalid)?;
    <[u8; SECRET_KEY_LENGTH]>::try_from(decoded.as_slice()).map_err(|_| ReleaseError::SeedInvalid)
}


pub fn parse_size(text: &str) -> Result<u64, ReleaseError> {
    if text.bytes().all(|byte| byte.is_ascii_digit()) {
        text.parse().map_err(|_| ReleaseError::Number)
    } else {
        Err(ReleaseError::Number)
    }
}


pub fn parse_signature(text: &str) -> Result<[u8; RELEASE_SIGNATURE_BYTES], ReleaseError> {
    let bytes = HEXLOWER.decode(text.as_bytes()).map_err(|_| ReleaseError::Hex)?;
    <[u8; RELEASE_SIGNATURE_BYTES]>::try_from(bytes.as_slice()).map_err(|_| ReleaseError::Hex)
}


pub const RELEASE_SIGN_USAGE: &str = "release-sign <seed-file> <os> <version> <sha256> <size> (owner's machine only, never the platform host)";


pub const RELEASE_VERIFY_USAGE: &str = "release-verify <keys-file> <os> <version> <sha256> <size> <signature-hex>";


/// Writes the signature as 128 lowercase hex characters, once the ledger beside the seed says that this version names this build only.
pub fn write_release_signature<Output: Write, Notices: Write>(args: &[&str], out: &mut Output, notices: &mut Notices) -> Result<(), LedgerError> {
    write_release_signature_with(args, out, notices, &SYSTEM_LEDGER_STEPS)
}


/// The seed file goes through `open_secret` (mode and owner checks, one handle) and is read only after the ledger was accepted.
pub fn write_release_signature_with<Output: Write, Notices: Write>(
    args: &[&str],
    out: &mut Output,
    notices: &mut Notices,
    steps: &LedgerSteps,
) -> Result<(), LedgerError> {
    match args {
        [seed_file, os, version, sha256, size] => {
            let build = signed_build(os, version, sha256, parse_size(size)?);
            valid_release_tuple(os, version, sha256, build.size)
                .then_some(())
                .ok_or(ReleaseError::BadField)?;
            let mut handle = open_secret(Path::new(seed_file)).map_err(ReleaseError::SeedFile)?;
            let mut ledger = open_ledger(&ledger_path(Path::new(seed_file)))?;
            let seed = read_seed(&mut handle)?;
            let signature = sign_release(&seed, os, version, sha256, build.size)?;
            remember_build(&mut ledger, &build, notices, steps)?;
            writeln!(out, "{}", HEXLOWER.encode(&signature)).map_err(ReleaseError::Io)?;
            Ok(())
        }
        _ => Err(ReleaseError::Usage(RELEASE_SIGN_USAGE).into()),
    }
}


/// Writes `accepted <key id>` or refuses with the fixed word.
pub fn write_release_verdict<Output: Write>(args: &[&str], now: u64, out: &mut Output) -> Result<(), ReleaseError> {
    match args {
        [keys_file, os, version, sha256, size, signature] => {
            let bytes = read_bytes_capped(Path::new(keys_file), MAX_RELEASE_KEYS_BYTES).map_err(ReleaseError::KeysFile)?;
            let keys = parse_release_keys(&bytes)?;
            let key_id = verify_release(&keys, now, os, version, sha256, parse_size(size)?, &parse_signature(signature)?)?;
            writeln!(out, "accepted {key_id}")?;
            Ok(())
        }
        _ => Err(ReleaseError::Usage(RELEASE_VERIFY_USAGE)),
    }
}
