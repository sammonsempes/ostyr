//! The one-line file that says which install is running, so that the next start can name an interrupted one.

use crate::deploy_words::WORD_STATE_UNWRITABLE;
use crate::dispatch::AdminOrder;
use crate::types::ProtectFn;
use crate::update_install::{rename_in, write_state, StateFiles};
use crate::update_stage::{entry_exists, remove_if_present};
use agent_command::model::KeyClass;
use std::path::Path;
use tracing::error;


pub const DEPLOY_STATE_FILE: &str = "deploy-state";


/// Stands for a package that was not installed; never a valid version.
pub const NO_PREVIOUS: &str = "-";


/// The install an order started: the order's identity, what it installs, with which kind of installer, and what was there before.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeployState {
    pub order: AdminOrder,
    pub package: String,
    pub version: String,
    pub installer_type: &'static str,
    pub previous: Option<String>,
}


pub fn class_word(class: KeyClass) -> &'static str {
    match class {
        KeyClass::Routine => "routine",
        KeyClass::Sensitive => "sensitive",
    }
}


/// The previous version as the file and the audit write it.
pub fn previous_text(state: &DeployState) -> &str {
    state.previous.as_deref().unwrap_or(NO_PREVIOUS)
}


/// `<sequence> <key class> <issued at> <Id> <commanded version> <installer type> <previous version or ->`: every field is checked before it comes here.
pub fn deploy_state_text(state: &DeployState) -> String {
    let AdminOrder {
        key_class,
        sequence,
        issued_at,
        ..
    } = state.order;
    let class = class_word(key_class);
    let previous = previous_text(state);
    let DeployState {
        package,
        version,
        installer_type,
        ..
    } = state;
    format!("{sequence} {class} {issued_at} {package} {version} {installer_type} {previous}\n")
}


/// Writes the file through the judged directory and never replaces one: the file of an earlier run waits for its report.
pub fn create_deploy_state(directory: &Path, protect: ProtectFn, state: &DeployState) -> Result<(), &'static str> {
    let held = protect(directory).map_err(|failure| {
        error!(%failure, "the state directory is refused, the deploy is not started");
        WORD_STATE_UNWRITABLE
    })?;
    match entry_exists(&held.path.join(DEPLOY_STATE_FILE)) {
        Ok(false) => {
            let rename = |from: &str, to: &str| rename_in(&held, from, to);
            let files = StateFiles {
                directory: &held.path,
                rename: &rename,
            };
            write_state(&files, DEPLOY_STATE_FILE, &deploy_state_text(state))
        }
        Ok(true) => {
            error!("the state file of an earlier deploy is still there, the deploy is not started");
            Err(WORD_STATE_UNWRITABLE)
        }
        Err(failure) => {
            error!(kind = ?failure.kind(), "the deploy state file cannot be looked up");
            Err(WORD_STATE_UNWRITABLE)
        }
    }
}


/// Deletes the file this run created, once its outcome line is written; after a failure every later order is `state_unwritable`.
pub fn forget_deploy_state(directory: &Path, protect: ProtectFn) {
    match protect(directory) {
        Err(failure) => error!(%failure, "the state directory is refused, the deploy state stays"),
        Ok(held) => {
            if let Err(failure) = remove_if_present(&held.path.join(DEPLOY_STATE_FILE)) {
                error!(kind = ?failure.kind(), "the deploy state file was not deleted");
            }
        }
    }
}
