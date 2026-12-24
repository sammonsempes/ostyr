//! The one-line file that says which install is running, so that the next start can name an interrupted one.

use crate::deploy_show::INSTALLER_TYPES;
use crate::deploy_words::WORD_STATE_UNWRITABLE;
use crate::dispatch::{AdminKind, AdminOrder};
use crate::error::DeployStateError;
use crate::types::{LinksFn, OpenFn, ProtectFn};
use crate::update_install::{rename_in, write_state, StateFiles};
use crate::update_stage::{entry_exists, remove_if_present};
use agent_command::action::{valid_winget_id, valid_winget_version};
use agent_command::model::KeyClass;
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;
use sys_windows::types::ProtectedDir;
use tracing::error;


pub const DEPLOY_STATE_FILE: &str = "deploy-state";


/// A file no run can be told from; the next one replaces it.
pub const DEPLOY_BAD_FILE: &str = "deploy-state.bad";


/// More than the longest valid line, 320 bytes: two numbers of 20, two words of 9 and 8, an Id of 128, two versions of 64, six spaces and the newline.
pub const MAX_DEPLOY_STATE_BYTES: u64 = 4_096;


/// The three fields that name an order, and the rest of the line.
const IDENTITY_PARTS: usize = 4;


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


/// Exactly what `deploy_state_text` writes, every field checked again by its grammar; anything else is none.
pub fn parse_deploy_state(text: &str) -> Option<DeployState> {
    let fields: Vec<&str> = text.split_whitespace().collect();
    let parsed = match fields.as_slice() {
        [_sequence, _class, _issued_at, package, version, installer_type, previous] => Some(DeployState {
            order: parse_identity(text)?,
            package: (*package).to_owned(),
            version: (*version).to_owned(),
            installer_type: INSTALLER_TYPES.into_iter().find(|word| word == installer_type)?,
            previous: (*previous != NO_PREVIOUS).then(|| (*previous).to_owned()),
        }),
        _ => None,
    };
    parsed.filter(|state| deploy_state_text(state) == text && names_are_valid(state))
}


fn names_are_valid(state: &DeployState) -> bool {
    valid_winget_id(&state.package) && valid_winget_version(&state.version) && state.previous.as_deref().is_none_or(valid_winget_version)
}


/// The order a malformed line still names: its first three fields as they are written, each ended by its space, so that no cut number passes. A deploy is always signed by a key of the sensitive class.
pub fn parse_identity(text: &str) -> Option<AdminOrder> {
    let parts: Vec<&str> = text.splitn(IDENTITY_PARTS, ' ').collect();
    match parts.as_slice() {
        [sequence, class, issued_at, _rest] if *class == class_word(KeyClass::Sensitive) => Some(AdminOrder {
            kind: AdminKind::DeployPackage,
            key_class: KeyClass::Sensitive,
            sequence: written_number(sequence)?,
            issued_at: written_number(issued_at)?,
        }),
        _ => None,
    }
}


fn written_number(text: &str) -> Option<u64> {
    text.parse::<u64>().ok().filter(|number| number.to_string() == text)
}


/// The number of names of an open file.
#[cfg(windows)]
pub fn held_links(file: &File) -> io::Result<u64> {
    sys_windows::secret_file::link_count(file).map(u64::from).map_err(io::Error::other)
}


#[cfg(not(windows))]
pub fn held_links(file: &File) -> io::Result<u64> {
    use std::os::unix::fs::MetadataExt;
    file.metadata().map(|metadata| metadata.nlink())
}


/// The one read of the file: judged on the handle that is read, one name only, under the cap.
pub fn read_state_bytes(held: &ProtectedDir, tools: (OpenFn, LinksFn)) -> Result<Vec<u8>, DeployStateError> {
    let (open, links) = tools;
    let file = open(&held.path.join(DEPLOY_STATE_FILE)).map_err(DeployStateError::Refused)?;
    (links(&file)? == 1).then_some(()).ok_or(DeployStateError::Linked)?;
    let mut bytes = Vec::new();
    file.take(MAX_DEPLOY_STATE_BYTES + 1).read_to_end(&mut bytes)?;
    let within = u64::try_from(bytes.len()).is_ok_and(|length| length <= MAX_DEPLOY_STATE_BYTES);
    within.then_some(bytes).ok_or(DeployStateError::TooLarge)
}


/// Frees the name and keeps what was under it for the administrator; what cannot be renamed stays, and every later order is `state_unwritable`.
pub fn set_aside_state(held: &ProtectedDir) {
    if let Err(failure) = rename_in(held, DEPLOY_STATE_FILE, DEPLOY_BAD_FILE) {
        error!(kind = ?failure.kind(), "the deploy state file was not set aside");
    }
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
        Ok(held) => remove_state(&held),
    }
}


/// Deletes the file of a run that is reported.
pub fn remove_state(held: &ProtectedDir) {
    if let Err(failure) = remove_if_present(&held.path.join(DEPLOY_STATE_FILE)) {
        error!(kind = ?failure.kind(), "the deploy state file was not deleted");
    }
}
