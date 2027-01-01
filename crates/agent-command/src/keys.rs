use crate::error::KeyFileError;
use crate::model::{KeyClass, RawKey, RawKeyFile, TrustedKey, TrustedKeys, ACTION_NAMES, EXCLUSIVE_ACTIONS, SENSITIVE_ACTION_NAMES};
use crate::types::SeenDigest;
use core_config::error::ConfigError;
use core_config::parse::parse_document;
#[cfg(any(unix, feature = "unjudged-files"))]
use core_config::parse::read_file;
#[cfg(any(unix, feature = "unjudged-files"))]
use core_config::reload::{open_engine, ReloadContext, ReloadEngine};
#[cfg(any(unix, feature = "unjudged-files"))]
use core_config::types::SharedAuditFn;
use core_config::types::{ConfigState, LoaderFn};
use data_encoding::HEXLOWER;
use ed25519_dalek::{VerifyingKey, PUBLIC_KEY_LENGTH};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::PoisonError;


pub fn class_name(class: KeyClass) -> &'static str {
    match class {
        KeyClass::Routine => "routine",
        KeyClass::Sensitive => "sensitive",
    }
}


pub fn parse_public_key(id: &str, text: &str) -> Result<VerifyingKey, KeyFileError> {
    let bytes = HEXLOWER
        .decode(text.as_bytes())
        .map_err(|source| KeyFileError::Hex { id: id.to_owned(), source })?;
    let array = <[u8; PUBLIC_KEY_LENGTH]>::try_from(bytes.as_slice()).map_err(|_| KeyFileError::Length { id: id.to_owned() })?;
    let key = VerifyingKey::from_bytes(&array).map_err(|source| KeyFileError::PublicKey { id: id.to_owned(), source })?;
    if key.is_weak() {
        Err(KeyFileError::WeakKey { id: id.to_owned() })
    } else {
        Ok(key)
    }
}


pub fn scope_of(id: &str, names: &[String], exclusive: &[&str]) -> Result<BTreeSet<String>, KeyFileError> {
    let scope = names.iter().try_fold(BTreeSet::<String>::new(), |mut scope, name| {
        if !ACTION_NAMES.contains(&name.as_str()) {
            Err(KeyFileError::ActionsUnknown {
                id: id.to_owned(),
                action: name.clone(),
            })
        } else if scope.insert(name.clone()) {
            Ok(scope)
        } else {
            Err(KeyFileError::ActionsDuplicate {
                id: id.to_owned(),
                action: name.clone(),
            })
        }
    })?;
    if scope.is_empty() {
        Err(KeyFileError::ActionsEmpty { id: id.to_owned() })
    } else if scope.len() > 1 && exclusive.iter().any(|kind| scope.contains(*kind)) {
        Err(KeyFileError::ActionsExclusive { id: id.to_owned() })
    } else {
        Ok(scope)
    }
}


pub fn routine_scope(id: &str, class: KeyClass, scope: BTreeSet<String>) -> Result<BTreeSet<String>, KeyFileError> {
    match scope.iter().find(|name| SENSITIVE_ACTION_NAMES.contains(&name.as_str())) {
        Some(action) if class == KeyClass::Routine => Err(KeyFileError::ActionsSensitiveOnRoutine {
            id: id.to_owned(),
            action: action.clone(),
        }),
        Some(_) | None => Ok(scope),
    }
}


pub fn trusted_key(raw: &RawKey) -> Result<TrustedKey, KeyFileError> {
    trusted_key_with(raw, EXCLUSIVE_ACTIONS)
}


pub fn trusted_key_with(raw: &RawKey, exclusive: &[&str]) -> Result<TrustedKey, KeyFileError> {
    if raw.not_before > raw.not_after {
        Err(KeyFileError::Validity { id: raw.id.clone() })
    } else {
        let actions = match &raw.actions {
            None => Ok(None),
            Some(None) => Err(KeyFileError::ActionsNull { id: raw.id.clone() }),
            Some(Some(names)) => scope_of(&raw.id, names, exclusive).and_then(|scope| routine_scope(&raw.id, raw.class, scope).map(Some)),
        }?;
        Ok(TrustedKey {
            class: raw.class,
            public_key: parse_public_key(&raw.id, &raw.public_key)?,
            not_before: raw.not_before,
            not_after: raw.not_after,
            revoked: raw.revoked,
            actions,
        })
    }
}


impl TryFrom<RawKeyFile> for TrustedKeys {
    type Error = KeyFileError;

    fn try_from(file: RawKeyFile) -> Result<Self, Self::Error> {
        let keys = file.keys.iter().try_fold(BTreeMap::<String, TrustedKey>::new(), |mut keys, raw| {
            let key = trusted_key(raw)?;
            let same_key = keys
                .iter()
                .find_map(|(id, other)| (other.public_key == key.public_key).then(|| id.clone()));
            match (same_key, keys.insert(raw.id.clone(), key)) {
                (_, Some(_)) => Err(KeyFileError::Duplicate { id: raw.id.clone() }),
                (Some(first), None) => Err(KeyFileError::DuplicatePublicKey { id: raw.id.clone(), first }),
                (None, None) => Ok(keys),
            }
        })?;
        Ok(TrustedKeys { keys })
    }
}


/// One line per key so a reload's diff and audit entry show which key changed.
pub fn keys_state(keys: &TrustedKeys) -> ConfigState {
    keys.keys
        .iter()
        .map(|(id, key)| {
            let summary = format!(
                "class={} not_before={} not_after={} revoked={} actions={} public_key={}",
                class_name(key.class),
                key.not_before,
                key.not_after,
                key.revoked,
                key.actions
                    .as_ref()
                    .map_or_else(|| "all".to_owned(), |scope| scope.iter().cloned().collect::<Vec<_>>().join(",")),
                HEXLOWER.encode(&key.public_key.to_bytes())
            );
            (format!("keys.{id}"), summary)
        })
        .collect()
}


pub fn set_seen(seen: &SeenDigest, digest: Option<String>) {
    *seen.lock().unwrap_or_else(PoisonError::into_inner) = digest;
}


pub fn seen_digest(seen: &SeenDigest) -> Option<String> {
    seen.lock().unwrap_or_else(PoisonError::into_inner).clone()
}


/// Notes the digest of `text`, then parses that same text, so a refused text has its digest too.
pub fn parse_noted(text: &str, name: &str, seen: &SeenDigest) -> Result<TrustedKeys, ConfigError> {
    set_seen(seen, Some(HEXLOWER.encode(&Sha256::digest(text.as_bytes()))));
    parse_document::<TrustedKeys>(text, name)
}


#[cfg(any(unix, feature = "unjudged-files"))]
pub fn keys_loader(path: PathBuf) -> Box<LoaderFn<TrustedKeys>> {
    keys_loader_noted(path, SeenDigest::default())
}


/// Each load empties `seen` before it opens the file, then notes the digest of the text it parses.
#[cfg(any(unix, feature = "unjudged-files"))]
pub fn keys_loader_noted(path: PathBuf, seen: SeenDigest) -> Box<LoaderFn<TrustedKeys>> {
    Box::new(move || {
        set_seen(&seen, None);
        parse_noted(&read_file(&path)?, &path.display().to_string(), &seen)
    })
}


/// `keys_loader_noted` from a judged handle, at the first load and each reload: no untrusted principal may write the file. A refusal keeps the previous keys.
#[cfg(not(unix))]
pub fn keys_loader_judged(path: PathBuf, seen: SeenDigest) -> Box<LoaderFn<TrustedKeys>> {
    Box::new(move || {
        set_seen(&seen, None);
        let name = path.display().to_string();
        let mut handle = sys_windows::native::open_judged_trusted(&path).map_err(|source| {
            tracing::error!(%source, "keys file refused");
            ConfigError::WatchedFile {
                file: name.clone(),
                reason: source.to_string(),
            }
        })?;
        let text = core_config::parse::read_text(&mut handle, &name)?;
        parse_noted(&text, &name, &seen)
    })
}


#[cfg(any(unix, feature = "unjudged-files"))]
pub fn open_keys_engine(path: PathBuf, audit: Box<SharedAuditFn>, context: ReloadContext) -> Result<ReloadEngine<TrustedKeys>, ConfigError> {
    open_engine(keys_loader(path), keys_state, Vec::new(), audit, context)
}
