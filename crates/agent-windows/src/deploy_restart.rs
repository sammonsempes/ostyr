//! The restart key of a package: a volatile key beside the marker, which Windows drops at a real restart and only there. While it is there nothing is installed.

use crate::deploy::{failed, Run};
use crate::deploy_marker::package_digest;
use crate::deploy_slot::{note, DeployEnd, DeployEnv, DeployTrail};
use crate::deploy_words::{NOTE_STILL_WAITING, WORD_INSTALL_DEADLINE, WORD_REPAIR_AFTER_RESTART, WORD_STATE_UNWRITABLE};
use crate::desktop_unit::READ_DEADLINE_SECONDS;
use crate::types::RestartKeyFn;
use std::time::Duration;
use tracing::error;


/// The three calls on the key of a digest, each within a deadline.
#[derive(Clone)]
pub struct RestartKeys {
    pub exists: RestartKeyFn<bool>,
    pub make: RestartKeyFn<()>,
    pub forget: RestartKeyFn<()>,
}


const KEY_DEADLINE: Duration = Duration::from_secs(READ_DEADLINE_SECONDS);


/// The production calls.
#[cfg(windows)]
pub fn restart_keys() -> RestartKeys {
    RestartKeys {
        exists: std::sync::Arc::new(sys_windows::restart_key_native::restart_key_exists),
        make: std::sync::Arc::new(sys_windows::restart_key_native::make_restart_key),
        forget: std::sync::Arc::new(sys_windows::restart_key_native::delete_restart_key),
    }
}


/// Off Windows there is no such key: every call fails, so nothing is installed.
#[cfg(not(windows))]
pub fn restart_keys() -> RestartKeys {
    use sys_windows::types::SysmonReadError;
    const MISSING: SysmonReadError = SysmonReadError::NotFound { what: "restart key" };
    RestartKeys {
        exists: std::sync::Arc::new(|_digest, _deadline| Err(MISSING)),
        make: std::sync::Arc::new(|_digest, _deadline| Err(MISSING)),
        forget: std::sync::Arc::new(|_digest, _deadline| Err(MISSING)),
    }
}


/// Before any run of winget: a package whose key is there waits for a restart, whatever the version; a look that fails runs nothing either, under a word that does not promise that a restart helps.
pub fn refuse_waiting(env: &DeployEnv, package: &str, trail: &DeployTrail<'_>) -> Result<(), DeployEnd> {
    match (env.restart.exists)(&package_digest(package), KEY_DEADLINE) {
        Ok(false) => Ok(()),
        Ok(true) => {
            note(trail, NOTE_STILL_WAITING.to_owned());
            Err(failed(WORD_REPAIR_AFTER_RESTART))
        }
        Err(refused) => {
            error!(%refused, "the restart key cannot be looked up, the deploy is not started");
            Err(failed(WORD_STATE_UNWRITABLE))
        }
    }
}


/// Makes the key before the install; without it nothing is run.
pub fn make_key(run: &Run<'_>) -> Result<(), DeployEnd> {
    (run.env.restart.make)(&package_digest(&run.deploy.package), KEY_DEADLINE).map_err(|refused| {
        error!(%refused, "the restart key cannot be made, the deploy is not started");
        failed(WORD_STATE_UNWRITABLE)
    })?;
    run.trail.key_made.set(true);
    Ok(())
}


/// Whether the key of this run goes once the run is told: not while files can still wait for the restart, nor while an installer can still run.
pub fn key_goes(made: bool, result: Result<(), &'static str>) -> bool {
    made && !matches!(result, Err(WORD_REPAIR_AFTER_RESTART | WORD_INSTALL_DEADLINE))
}


/// Deletes the key; false when it stays, and the next order then waits for a restart that is not needed.
pub fn forget_key(env: &DeployEnv, package: &str) -> bool {
    (env.restart.forget)(&package_digest(package), KEY_DEADLINE)
        .inspect_err(|refused| error!(%refused, "the restart key was not deleted"))
        .is_ok()
}
