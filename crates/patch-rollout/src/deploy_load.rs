//! The deployment file read once through the trusted-file path, and its live reload engine.

use crate::deploy_file::{deployments_state, parse_deployments, refuse_file};
use crate::limits::MAX_DEPLOYMENT_FILE_BYTES;
use crate::types::{DeploymentFile, LoadedDeployments};
use arc_swap::ArcSwap;
use core_config::error::ConfigError;
use core_config::reload::{reload, ReloadContext, ReloadEngine};
use core_config::trusted_file::read_trusted_file;
use core_config::types::SharedAuditFn;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::Mutex;


/// Parses exactly the bytes of one trusted read; a read refusal is `read:` and its category, never the path.
pub fn load_deployments(path: &Path) -> Result<DeploymentFile, ConfigError> {
    let bytes = read_trusted_file(path, MAX_DEPLOYMENT_FILE_BYTES as u64).map_err(|error| refuse_file(&format!("read: {error}")))?;
    parse_deployments(&bytes)
}


/// Starts with no deployments, then runs the first load as an audited reload: a bad first file leaves `None` until a good one is reloaded.
pub fn open_deployments_engine(path: PathBuf, audit: Box<SharedAuditFn>, context: ReloadContext) -> ReloadEngine<LoadedDeployments> {
    let engine = ReloadEngine {
        current: ArcSwap::from_pointee(None),
        loader: Box::new(move || load_deployments(&path).map(Some)),
        to_state: deployments_state,
        subscribers: Vec::new(),
        audit,
        context,
        gate: Mutex::new(()),
        stopping: AtomicBool::new(false),
    };
    drop(reload(&engine));
    engine
}
