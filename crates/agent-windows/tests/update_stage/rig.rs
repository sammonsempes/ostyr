use crate::isolation_common as isolation;
use crate::pe::{pe_file, VersionSpec, MAGIC_PE32_PLUS};
use crate::types::{Behaviour, TestResult};
use agent_channel::error::FetchError;
use agent_channel::model::Staged;
use agent_command::model::RELEASE_SIGNATURE_BYTES;
use agent_windows::install::hex_text;
use agent_windows::update_stage::{StageEnv, UpdateOrder, STAGE_DIR, UPDATE_DIR};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use sys_windows::service_plan::executable_digest;
use sys_windows::types::VersionParts;
use tempfile::{tempdir, TempDir};


pub const SEED: u8 = 1;


pub const OTHER_SEED: u8 = 2;


pub const SEED_BYTES: usize = 32;


pub const PUBLIC_KEY: &str = "iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w=";


pub const NOW: u64 = 1_000;


pub const FAR: u64 = u64::MAX / 2;


pub const RUNNING: &str = "0.1.0";


pub const NEWER: &str = "0.2.0";


pub const SEQUENCE: u64 = 7;


pub const DIGEST_CHARS: usize = 64;


pub fn keys_text(revoked: bool, not_after: u64) -> String {
    format!("keys:\n  - id: release-1\n    public_key: {PUBLIC_KEY}\n    not_before: 0\n    not_after: {not_after}\n    revoked: {revoked}\n")
}


pub fn now_fixed() -> u64 {
    NOW
}


pub fn pe_with(version: VersionParts) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    pe_file(&VersionSpec {
        strings: Vec::new(),
        version,
        magic: MAGIC_PE32_PLUS,
    })
}


pub fn digest_of(bytes: &[u8]) -> String {
    hex_text(&executable_digest(bytes))
}


pub fn order_for(content: &[u8], version: &str, seed: u8) -> Result<UpdateOrder, Box<dyn std::error::Error>> {
    let sha256 = digest_of(content);
    let size = u64::try_from(content.len())?;
    let signature: [u8; RELEASE_SIGNATURE_BYTES] = agent_command::release::sign_release(&[seed; SEED_BYTES], "windows", version, &sha256, size)?;
    Ok(UpdateOrder {
        sequence: SEQUENCE,
        version: version.to_owned(),
        sha256,
        size,
        signature,
    })
}


pub fn staged_of(sha256: &str, size: u64, directory: &Path) -> Staged {
    Staged {
        path: directory.join(sha256),
        sha256: sha256.to_owned(),
        size,
    }
}


pub fn put(directory: &Path, sha256: &str, content: &[u8]) -> TestResult {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(directory.join(format!("{sha256}.exe")))?;
    file.write_all(content)?;
    Ok(())
}


pub fn writing(content: Vec<u8>) -> Behaviour {
    Box::new(move |sha256, size, directory| {
        put(directory, sha256, &content).map_err(|_error| FetchError::Connect)?;
        Ok(staged_of(sha256, size, directory))
    })
}


pub fn counting(calls: &Arc<AtomicUsize>, behaviour: Behaviour) -> agent_windows::types::StageFetchFn {
    let counter = Arc::clone(calls);
    Box::new(move |_runtime, sha256, size, directory| {
        counter.fetch_add(1, Ordering::SeqCst);
        behaviour(sha256, size, directory)
    })
}


pub struct Rig {
    pub root: TempDir,
    pub env: StageEnv,
    pub calls: Arc<AtomicUsize>,
}


pub fn stage_path(root: &Path) -> PathBuf {
    root.join(UPDATE_DIR).join(STAGE_DIR)
}


pub fn rig_with(behaviour: Behaviour) -> Result<Rig, Box<dyn std::error::Error>> {
    isolation::force_logging()?;
    let root = tempdir()?;
    fs::write(root.path().join("release-keys.yaml"), keys_text(false, FAR))?;
    let calls = Arc::new(AtomicUsize::new(0));
    let env = StageEnv {
        now: now_fixed,
        fetch: counting(&calls, behaviour),
        ..isolation::stage_base(root.path())?
    };
    Ok(Rig { root, env, calls })
}


pub fn rig_good(content: &[u8]) -> Result<Rig, Box<dyn std::error::Error>> {
    rig_with(writing(content.to_vec()))
}


pub fn stage_names(rig: &Rig) -> Vec<String> {
    match fs::read_dir(stage_path(rig.root.path())) {
        Ok(entries) => entries
            .filter_map(|entry| entry.ok().map(|found| found.file_name().to_string_lossy().into_owned()))
            .collect(),
        Err(error) => {
            tracing::debug!(%error, "no stage directory yet");
            Vec::new()
        }
    }
}


pub fn update_dir(rig: &Rig) -> PathBuf {
    rig.root.path().join(UPDATE_DIR)
}


pub fn fetches(rig: &Rig) -> usize {
    rig.calls.load(Ordering::SeqCst)
}
