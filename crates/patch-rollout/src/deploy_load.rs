//! The deployment file read once through the trusted-file path, and its live reload engine.

use crate::deploy_file::{deployments_state, parse_deployments, refuse_file};
use crate::error::DEPLOYMENTS_FILE;
use crate::limits::MAX_DEPLOYMENT_FILE_BYTES;
use crate::types::{DeploymentFile, LoadedDeployments};
use arc_swap::ArcSwap;
use core_config::error::ConfigError;
use core_config::reload::{current_config, reload, ReloadContext, ReloadEngine, ReloadOutcome};
use core_config::trusted_file::{read_trusted_file, TrustedFileError};
use core_config::types::SharedAuditFn;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::Mutex;


/// An absent file is `ConfigError::Io` of kind `NotFound`; any other read refusal is `read:` and its category; never the path.
pub fn read_refusal(error: TrustedFileError) -> ConfigError {
    match error {
        TrustedFileError::Io(source) if source.kind() == ErrorKind::NotFound => ConfigError::Io {
            file: DEPLOYMENTS_FILE.to_owned(),
            source: io::Error::new(ErrorKind::NotFound, TrustedFileError::Io(source)),
        },
        other => refuse_file(&format!("read: {other}")),
    }
}


/// Parses exactly the bytes of one trusted read.
pub fn load_deployments(path: &Path) -> Result<DeploymentFile, ConfigError> {
    let bytes = read_trusted_file(path, MAX_DEPLOYMENT_FILE_BYTES as u64).map_err(read_refusal)?;
    parse_deployments(&bytes)
}


/// The load of the start: `None` when the engine's own loader finds no file and none was ever loaded, else an ordinary audited reload.
pub fn load_at_start(engine: &ReloadEngine<LoadedDeployments>) -> Option<ReloadOutcome> {
    let absent = matches!((engine.loader)(), Err(ConfigError::Io { source, .. }) if source.kind() == ErrorKind::NotFound);
    if absent && current_config(engine).is_none() {
        None
    } else {
        Some(reload(engine))
    }
}


/// Starts with no deployments, then runs `load_at_start`: an absent or a bad first file leaves `None` until a good one is reloaded.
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
    drop(load_at_start(&engine));
    engine
}
