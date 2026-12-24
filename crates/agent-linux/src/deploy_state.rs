//! The one-line file that says which install is running, so that a start after a crash can name it.
use crate::cursor::{open_state_file, read_state_text_capped};
use crate::deploy_words::{WORD_STATE_PENDING, WORD_STATE_UNWRITABLE};
use crate::error::SourceError;
use crate::model::StateDir;
use crate::osquery::lock_fault;
use crate::update_stage::remove_in;
use crate::update_swap::sync_directory;
use agent_command::action::{valid_apt_package, valid_apt_version};
use rustix::fs::{openat, renameat_with, Mode, OFlags, RenameFlags};
use rustix::process::geteuid;
use std::fs::File;
use std::io::{self, Write};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};


pub const DEPLOY_STATE_FILE: &str = "deploy-state";


pub const DEPLOY_STAGED_FILE: &str = "deploy-state.new";


/// More than the longest valid line, 247 bytes: two numbers of 20, the class word, three names of 64, five spaces and the newline.
pub const MAX_DEPLOY_STATE_BYTES: usize = 4_096;


/// A deploy order is always signed by a key of the sensitive class.
const CLASS_WORD: &str = "sensitive";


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


/// The file, judged and read through one handle: a link, another owner, an open mode, a longer or malformed text is an error; absent is none.
pub fn read_deploy_state(directory: &StateDir) -> Result<Option<DeployState>, SourceError> {
    let path = Path::new(DEPLOY_STATE_FILE);
    open_state_file(directory, path)?.map(|file| read_judged(file, path)).transpose()
}


fn read_judged(file: File, path: &Path) -> Result<DeployState, SourceError> {
    let metadata = file.metadata()?;
    match lock_fault(metadata.mode(), metadata.uid(), geteuid().as_raw()) {
        Some(_) => Err(SourceError::DeployState(path.to_path_buf())),
        None => {
            let text = read_state_text_capped(file, path, MAX_DEPLOY_STATE_BYTES, SourceError::DeployState)?;
            parse_deploy_state(&text).ok_or_else(|| SourceError::DeployState(path.to_path_buf()))
        }
    }
}


/// Deletes the file this run created, once its outcome line is written; after a failure every later order is `state_pending`.
pub fn forget_deploy_state(directory: &StateDir) {
    remove_in(directory, DEPLOY_STATE_FILE)
        .and_then(|()| sync_directory(directory))
        .inspect_err(|error| tracing::error!(%error, "deploy state not deleted"))
        .ok();
}
