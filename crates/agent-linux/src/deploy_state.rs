//! The one-line file that says which install is running, so that a start after a crash can name it.
use crate::deploy_words::{WORD_STATE_PENDING, WORD_STATE_UNWRITABLE};
use crate::error::DeployStateError;
use crate::model::StateDir;
use crate::osquery::{reopen_regular, ANCHOR_FLAGS};
use crate::stop::marker_trusted;
use crate::types::NameSwapFn;
use crate::update_stage::remove_in;
use crate::update_swap::sync_directory;
use agent_command::action::{valid_apt_package, valid_apt_version};
use rustix::fs::{openat, renameat, renameat_with, Mode, OFlags, RenameFlags};
use rustix::io::Errno;
use rustix::process::geteuid;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::OwnedFd;
use std::sync::atomic::{AtomicBool, Ordering};


pub const DEPLOY_STATE_FILE: &str = "deploy-state";


pub const DEPLOY_STAGED_FILE: &str = "deploy-state.new";


/// A file no run can be told from; the next one replaces it.
pub const DEPLOY_BAD_FILE: &str = "deploy-state.bad";


/// More than the longest valid line, 247 bytes: two numbers of 20, the class word, three names of 64, five spaces and the newline.
pub const MAX_DEPLOY_STATE_BYTES: usize = 4_096;


/// A deploy order is always signed by a key of the sensitive class.
const CLASS_WORD: &str = "sensitive";


const NOT_REGULAR: &str = "deploy state is not a regular file";


/// The three fields that name an order, and the rest of the line.
const IDENTITY_PARTS: usize = 4;


/// Stands for a package that was not installed; never a valid version.
pub const NO_PREVIOUS: &str = "-";


/// The install an order started: the order's identity, what it installs and what was there before.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeployState {
    pub sequence: u64,
    pub issued_at: u64,
    pub package: String,
    pub version: String,
    pub previous: Option<String>,
}


/// What names the order of a line whose other fields may be unreadable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeployIdentity {
    pub sequence: u64,
    pub issued_at: u64,
}


/// The previous version as the file and the audit write it.
pub fn previous_text(previous: Option<&str>) -> &str {
    previous.unwrap_or(NO_PREVIOUS)
}


pub fn deploy_state_text(state: &DeployState) -> String {
    let DeployState {
        sequence,
        issued_at,
        package,
        version,
        previous,
    } = state;
    let before = previous_text(previous.as_deref());
    format!("{sequence} {CLASS_WORD} {issued_at} {package} {version} {before}\n")
}


/// Exactly what `deploy_state_text` writes, every field checked again by its grammar; anything else is none.
pub fn parse_deploy_state(text: &str) -> Option<DeployState> {
    let fields: Vec<&str> = text.split_whitespace().collect();
    let parsed = match fields.as_slice() {
        [sequence, _class, issued_at, package, version, previous] => Some(DeployState {
            sequence: sequence.parse().ok()?,
            issued_at: issued_at.parse().ok()?,
            package: (*package).to_owned(),
            version: (*version).to_owned(),
            previous: (*previous != NO_PREVIOUS).then(|| (*previous).to_owned()),
        }),
        _ => None,
    };
    parsed.filter(|state| deploy_state_text(state) == text && names_are_valid(state))
}


fn names_are_valid(state: &DeployState) -> bool {
    valid_apt_package(&state.package) && valid_apt_version(&state.version) && state.previous.as_deref().is_none_or(valid_apt_version)
}


/// The order a malformed line still names: its first three fields as they are written, each ended by its space, so that no cut number passes.
pub fn parse_identity(text: &str) -> Option<DeployIdentity> {
    let parts: Vec<&str> = text.splitn(IDENTITY_PARTS, ' ').collect();
    match parts.as_slice() {
        [sequence, CLASS_WORD, issued_at, _rest] => Some(DeployIdentity {
            sequence: written_number(sequence)?,
            issued_at: written_number(issued_at)?,
        }),
        _ => None,
    }
}


fn written_number(text: &str) -> Option<u64> {
    text.parse::<u64>().ok().filter(|number| number.to_string() == text)
}


/// Creates the file and never replaces one; `created` is set as soon as the name is this run's, even when the flush after it fails.
pub fn create_deploy_state(directory: &StateDir, state: &DeployState, created: &AtomicBool) -> Result<(), &'static str> {
    stage(directory, &deploy_state_text(state)).map_err(unwritable)?;
    place(directory).map_err(not_placed)?;
    created.store(true, Ordering::SeqCst);
    sync_directory(directory).map_err(unwritable)
}


/// Renames the staged file onto a name that must be free; a refused one is not left behind.
fn place(directory: &StateDir) -> io::Result<()> {
    let handle = &directory.handle;
    let placed = renameat_with(handle, DEPLOY_STAGED_FILE, handle, DEPLOY_STATE_FILE, RenameFlags::NOREPLACE);
    remove_in(directory, DEPLOY_STAGED_FILE)?;
    Ok(placed?)
}


/// A name already taken is the file of another run; any other failure is this one's.
pub fn not_placed(error: io::Error) -> &'static str {
    if error.kind() == io::ErrorKind::AlreadyExists {
        tracing::error!("state file of an earlier deploy still there");
        WORD_STATE_PENDING
    } else {
        unwritable(error)
    }
}


fn unwritable(error: io::Error) -> &'static str {
    tracing::error!(%error, "deploy state not written");
    WORD_STATE_UNWRITABLE
}


/// Writes the text to a fresh staged file: one left by an earlier run is removed first.
fn stage(directory: &StateDir, text: &str) -> io::Result<()> {
    remove_in(directory, DEPLOY_STAGED_FILE)?;
    let mut file = open_staged(directory)?;
    file.write_all(text.as_bytes())?;
    file.sync_all()
}


/// A new private file, never one already there nor through a link, and never handed to a child process.
pub fn open_staged(directory: &StateDir) -> io::Result<File> {
    let descriptor = openat(
        &directory.handle,
        DEPLOY_STAGED_FILE,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )?;
    Ok(File::from(descriptor))
}


/// The one read of the file, none when it is absent: anchored without running any driver, reopened as the same file, judged on that handle, then read under the cap.
pub fn read_state_bytes(directory: &StateDir, between: NameSwapFn) -> Result<Option<Vec<u8>>, DeployStateError> {
    let handle = OwnedFd::from(directory.handle.try_clone()?);
    match openat(&handle, DEPLOY_STATE_FILE, ANCHOR_FLAGS, Mode::empty()) {
        Ok(anchor) => {
            let file = reopen_regular(&handle, DEPLOY_STATE_FILE, &anchor, NOT_REGULAR, between)?;
            read_judged(File::from(file)).map(Some)
        }
        Err(Errno::NOENT) => Ok(None),
        Err(errno) => Err(DeployStateError::Io(errno.into())),
    }
}


/// Only a private file of the agent's own user, under one name.
fn read_judged(file: File) -> Result<Vec<u8>, DeployStateError> {
    marker_trusted(&file.metadata()?, geteuid().as_raw())
        .then_some(())
        .ok_or(DeployStateError::Untrusted)?;
    let mut bytes = Vec::new();
    let read = file.take(MAX_DEPLOY_STATE_BYTES as u64 + 1).read_to_end(&mut bytes)?;
    (read <= MAX_DEPLOY_STATE_BYTES).then_some(bytes).ok_or(DeployStateError::TooLarge)
}


/// Frees the name and keeps what was under it for the operator; a link is moved, never followed.
pub fn set_aside_deploy_state(directory: &StateDir) {
    renameat(&directory.handle, DEPLOY_STATE_FILE, &directory.handle, DEPLOY_BAD_FILE)
        .map_err(io::Error::from)
        .and_then(|()| sync_directory(directory))
        .inspect_err(|error| tracing::error!(%error, "deploy state not set aside"))
        .ok();
}


/// Deletes the file this run created, once its outcome line is written; after a failure every later order is `state_pending`.
pub fn forget_deploy_state(directory: &StateDir) {
    remove_in(directory, DEPLOY_STATE_FILE)
        .and_then(|()| sync_directory(directory))
        .inspect_err(|error| tracing::error!(%error, "deploy state not deleted"))
        .ok();
}
