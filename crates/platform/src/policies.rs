//! The policy tree of the platform: one trusted, bounded read of `<policies_dir>/<name>.yaml` per request.
#![cfg(unix)]


use crate::commands::{Refusal, POLICY_NOT_FOUND, POLICY_STORE, POLICY_UNUSABLE};
use core_config::trusted_file::{read_trusted_utf8, TrustedFileError};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use tokio::task::JoinError;


pub const MAX_POLICY_NAME_BYTES: usize = 64;


pub const POLICY_EXTENSION: &str = "yaml";


/// `[a-z0-9][a-z0-9_-]{0,63}`: no slash, no dot, no leading `-` or `.`.
pub fn valid_policy_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes.next().is_some_and(|first| first.is_ascii_lowercase() || first.is_ascii_digit())
        && name.len() <= MAX_POLICY_NAME_BYTES
        && bytes.all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_' || byte == b'-')
}


pub fn policy_path(dir: &Path, name: &str) -> PathBuf {
    dir.join(format!("{name}.{POLICY_EXTENSION}"))
}


/// A missing file is a 404, an unreadable store a 503, any other judgement of the file a 422: never the path.
pub fn policy_refusal_of(error: &TrustedFileError) -> Refusal {
    match error {
        TrustedFileError::Io(source) if source.kind() == ErrorKind::NotFound => POLICY_NOT_FOUND,
        TrustedFileError::Directory(_) | TrustedFileError::Io(_) => POLICY_STORE,
        _ => POLICY_UNUSABLE,
    }
}


/// A refused read keeps only its fixed category in the log; a lost blocking task is a fixed 503.
pub fn policy_joined(joined: Result<Result<String, TrustedFileError>, JoinError>) -> Result<String, Refusal> {
    match joined {
        Ok(read) => read.map_err(|error| {
            tracing::warn!(%error, "policy file refused");
            policy_refusal_of(&error)
        }),
        Err(_failed) => {
            tracing::error!("policy read task failed");
            Err(POLICY_STORE)
        }
    }
}


/// The one read of one handle: judged, bounded by `max_bytes`, UTF-8; run off the async threads.
pub async fn read_policy(path: PathBuf, max_bytes: usize) -> Result<String, Refusal> {
    policy_joined(tokio::task::spawn_blocking(move || read_trusted_utf8(&path, max_bytes as u64)).await)
}
