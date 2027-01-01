//! The pending marker, the held image and the start recovery of the Windows update swap (W13B3B); nothing here swaps a file yet.

use crate::envelope::OwnLine;
use crate::install::hex_text;
use crate::policy::WORD_STATE_UNREADABLE;
use crate::types::{IdentityFn, OpenFn, ProtectFn, ReopenFn, SpoolLine};
use crate::update_stage::{
    entry_exists, harden_create, read_capped, release_version_key, remove_if_present, HIGHEST_FILE, MAX_VERSION_FILE_BYTES, PENDING_FILE, UPDATE_DIR,
};
use serde_json::{json, Map, Value};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use sys_windows::pe_version::MAX_FILE_BYTES;
use sys_windows::service_plan::executable_digest;
use sys_windows::types::ProtectedDir;
use tracing::{error, info, warn};


pub const UPDATE_STATE_DATASET: &str = "ostyr.agent.update";


pub const PREVIOUS_FILE: &str = "ostyr-agent-windows.previous.exe";


pub const UPDATE_TEMP_FILE: &str = ".ostyr-agent-windows.update";


pub const MARKER_TEMP_SUFFIX: &str = ".update";


pub const MAX_PENDING_BYTES: u64 = 512;


pub const SHA256_HEX_LEN: usize = 64;


pub const MARKER_LINES: usize = 6;


pub const NO_PRIOR_HIGHEST: &str = "none";


pub const WORD_UNEXPECTED_LOCATION: &str = "unexpected_location";


pub const WORD_STATE_UNWRITABLE: &str = "state_unwritable";


pub const WORD_IMAGE_UNREADABLE: &str = "image_unreadable";


pub const WORD_UPDATE_ABORTED: &str = "update_aborted";


/// The running image: its path text and the handle held, shared for read and delete, for the life of the process.
#[derive(Debug)]
pub struct HeldImage {
    pub path: PathBuf,
    pub file: File,
}


/// `update\pending`: what an install in flight lets the next start decide on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingMarker {
    pub version: String,
    pub previous_sha256: String,
    pub new_sha256: String,
    pub starts: u32,
    pub created: u64,
    pub prior_highest: Option<String>,
}


/// What the start found: no marker, an install that happened (the marker stays for the confirm), or one that never did (undone).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recovery {
    Clear,
    Installed,
    Aborted,
}


/// The state directory `update` held for its renames: the directory and the rename inside it.
pub struct StateFiles<'a> {
    pub directory: &'a Path,
    pub rename: &'a dyn Fn(&str, &str) -> io::Result<()>,
}


/// The marker text: six `key value` lines, in this order.
pub fn render_pending(marker: &PendingMarker) -> String {
    format!(
        "version {}\nprevious_sha256 {}\nnew_sha256 {}\nstarts {}\ncreated {}\nprior_highest {}\n",
        marker.version,
        marker.previous_sha256,
        marker.new_sha256,
        marker.starts,
        marker.created,
        marker.prior_highest.as_deref().unwrap_or(NO_PRIOR_HIGHEST)
    )
}


fn field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    line.strip_prefix(key).and_then(|rest| rest.strip_prefix(' '))
}


fn lower_hex(text: &str) -> bool {
    text.len() == SHA256_HEX_LEN && text.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}


fn prior_of(text: &str) -> Option<Option<String>> {
    if text == NO_PRIOR_HIGHEST {
        Some(None)
    } else {
        release_version_key(text).map(|_key| Some(text.to_owned()))
    }
}


/// The marker of a text that is exactly what `render_pending` writes; a `prior_highest` at or above the version, or any other form, is `None`.
pub fn parse_pending(text: &str) -> Option<PendingMarker> {
    let lines: Vec<&str> = text.split_terminator('\n').collect();
    match lines.as_slice() {
        [version, previous, new, starts, created, prior] => marker_of([version, previous, new, starts, created, prior], text),
        _ => None,
    }
}


fn marker_of(lines: [&str; MARKER_LINES], text: &str) -> Option<PendingMarker> {
    let [version, previous, new, starts, created, prior] = lines;
    let marker = PendingMarker {
        version: field(version, "version")
            .filter(|candidate| release_version_key(candidate).is_some())?
            .to_owned(),
        previous_sha256: field(previous, "previous_sha256").filter(|candidate| lower_hex(candidate))?.to_owned(),
        new_sha256: field(new, "new_sha256").filter(|candidate| lower_hex(candidate))?.to_owned(),
        starts: field(starts, "starts")?.parse().ok()?,
        created: field(created, "created")?.parse().ok()?,
        prior_highest: prior_of(field(prior, "prior_highest")?)?,
    };
    let below_version = marker
        .prior_highest
        .as_deref()
        .is_none_or(|earlier| release_version_key(earlier) < release_version_key(&marker.version));
    (below_version && render_pending(&marker) == text).then_some(marker)
}


/// `update\pending`: absent is no install in flight; a reparse point, oversize or garbage is `state_unreadable`, never "no update".
pub fn read_pending(open: OpenFn, update: &Path) -> Result<Option<PendingMarker>, &'static str> {
    read_capped(open, &update.join(PENDING_FILE), MAX_PENDING_BYTES)?
        .map(|bytes| {
            String::from_utf8(bytes).ok().and_then(|text| parse_pending(&text)).ok_or_else(|| {
                warn!("the pending marker is not a marker");
                WORD_STATE_UNREADABLE
            })
        })
        .transpose()
}


fn unwritable(error: &io::Error) -> &'static str {
    warn!(kind = ?error.kind(), "update state not written");
    WORD_STATE_UNWRITABLE
}


fn create_temp(path: &Path, text: &str) -> io::Result<()> {
    let mut options = OpenOptions::new();
    let mut file = harden_create(options.write(true).create_new(true)).open(path)?;
    file.write_all(text.as_bytes())?;
    file.sync_all()
}


/// Writes `<name>.update` with `CREATE_NEW`, flushes it, then renames it over `name` with write-through; a failure removes the temporary.
pub fn write_state(files: &StateFiles<'_>, name: &str, text: &str) -> Result<(), &'static str> {
    let temp_name = format!("{name}{MARKER_TEMP_SUFFIX}");
    let temp = files.directory.join(&temp_name);
    remove_if_present(&temp).map_err(|failure| unwritable(&failure))?;
    let written = create_temp(&temp, text).and_then(|()| (files.rename)(&temp_name, name));
    written.map_err(|failure| {
        if let Err(leftover) = remove_if_present(&temp) {
            error!(kind = ?leftover.kind(), "update temporary not removed");
        }
        unwritable(&failure)
    })
}


pub fn write_pending(files: &StateFiles<'_>, marker: &PendingMarker) -> Result<(), &'static str> {
    write_state(files, PENDING_FILE, &render_pending(marker))
}


pub fn write_highest(files: &StateFiles<'_>, version: &str) -> Result<(), &'static str> {
    write_state(files, HIGHEST_FILE, &format!("{version}\n"))
}


/// Puts `highest` back to what it was before the install began: the prior version, or no file.
pub fn restore_highest(files: &StateFiles<'_>, prior: Option<&str>) -> Result<(), &'static str> {
    match prior {
        Some(version) => write_highest(files, version),
        None => remove_if_present(&files.directory.join(HIGHEST_FILE))
            .map(|_removed| ())
            .map_err(|failure| unwritable(&failure)),
    }
}


/// Drops an install that did not reach its rename: `highest` first, and only while it still holds the marker's version (a forged marker never lowers the floor), then the marker.
pub fn abandon_pending(files: &StateFiles<'_>, open: OpenFn, marker: &PendingMarker) -> Result<(), &'static str> {
    let current = read_capped(open, &files.directory.join(HIGHEST_FILE), MAX_VERSION_FILE_BYTES)?;
    if current.is_some_and(|bytes| bytes == format!("{}\n", marker.version).into_bytes()) {
        restore_highest(files, marker.prior_highest.as_deref())?;
    }
    remove_if_present(&files.directory.join(PENDING_FILE))
        .map(|_removed| ())
        .map_err(|failure| unwritable(&failure))
}


/// Writes the marker, then raises `highest`; a failure of either undoes both, so a disk error never blocks the signed version as `not_newer`.
pub fn record_install(files: &StateFiles<'_>, open: OpenFn, marker: &PendingMarker) -> Result<(), &'static str> {
    write_pending(files, marker)
        .and_then(|()| write_highest(files, &marker.version))
        .inspect_err(|_word| {
            if let Err(word) = abandon_pending(files, open, marker) {
                error!(word, "install record not undone");
            }
        })
}


/// The image file opened for the life of the process: shared for read and delete (a rename of a running image is a delete of its name), no reparse point followed.
#[cfg(windows)]
pub fn open_held(path: &Path) -> io::Result<File> {
    use crate::update_stage::{OPEN_REPARSE_POINT, SHARE_DELETE, SHARE_READ};
    use std::os::windows::fs::OpenOptionsExt;
    OpenOptions::new()
        .read(true)
        .share_mode(SHARE_READ | SHARE_DELETE)
        .custom_flags(OPEN_REPARSE_POINT)
        .open(path)
}


#[cfg(not(windows))]
pub fn open_held(path: &Path) -> io::Result<File> {
    File::open(path)
}


/// The running executable, opened once.
pub fn open_current_image() -> io::Result<HeldImage> {
    let path = std::env::current_exe()?;
    let file = open_held(&path)?;
    Ok(HeldImage { path, file })
}


/// The volume serial and file index of an open file.
#[cfg(windows)]
pub fn held_identity(file: &File) -> io::Result<(u64, u64)> {
    sys_windows::native::file_identity(file)
        .map(|identity| (u64::from(identity.volume), identity.index))
        .map_err(io::Error::other)
}


#[cfg(not(windows))]
pub fn held_identity(file: &File) -> io::Result<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    file.metadata().map(|metadata| (metadata.dev(), metadata.ino()))
}


/// True when the running image's own path text is the installed program path.
pub fn location_matches(executable: &Path, expected: &str) -> bool {
    executable.to_str() == Some(expected)
}


/// The held image and a fresh open of the program path must be one file (volume serial and file index), else `unexpected_location`.
pub fn check_same_image(held: &HeldImage, program: &Path, tools: (IdentityFn, ReopenFn)) -> Result<(), &'static str> {
    let (identity, reopen) = tools;
    let fresh = reopen(program).map_err(|failure| {
        warn!(kind = ?failure.kind(), "the program path is not readable");
        WORD_UNEXPECTED_LOCATION
    })?;
    match (identity(&held.file), identity(&fresh)) {
        (Ok(first), Ok(second)) if first == second => Ok(()),
        _ => Err(WORD_UNEXPECTED_LOCATION),
    }
}


/// The SHA-256 of the held image, read from that handle from its start and capped at `MAX_FILE_BYTES`.
pub fn image_digest(file: &File) -> Result<String, &'static str> {
    let mut handle = file;
    let mut bytes = Vec::new();
    handle
        .seek(SeekFrom::Start(0))
        .and_then(|_start| handle.take(MAX_FILE_BYTES.saturating_add(1)).read_to_end(&mut bytes))
        .map_err(|failure| {
            warn!(kind = ?failure.kind(), "the running image is not readable");
            WORD_IMAGE_UNREADABLE
        })?;
    if u64::try_from(bytes.len()).is_ok_and(|length| length <= MAX_FILE_BYTES) {
        Ok(hex_text(&executable_digest(&bytes)))
    } else {
        warn!("the running image is over its cap");
        Err(WORD_IMAGE_UNREADABLE)
    }
}


/// The start decision: no marker is `Clear`; a marker whose `new_sha256` is the held image's digest is `Installed` (left for the confirm); any other never installed and is undone.
pub fn recover_pending(files: &StateFiles<'_>, open: OpenFn, image: &File) -> Result<Recovery, &'static str> {
    match read_pending(open, files.directory)? {
        None => Ok(Recovery::Clear),
        Some(marker) => {
            if image_digest(image)? == marker.new_sha256 {
                Ok(Recovery::Installed)
            } else {
                abandon_pending(files, open, &marker).map(|()| Recovery::Aborted)
            }
        }
    }
}


/// The rename of the held directory: a bare name to a bare name through the judged handle.
#[cfg(windows)]
pub fn rename_in(held: &ProtectedDir, from: &str, to: &str) -> io::Result<()> {
    sys_windows::update_files::rename_replace_write_through(held, from, to).map_err(io::Error::other)
}


#[cfg(not(windows))]
pub fn rename_in(held: &ProtectedDir, from: &str, to: &str) -> io::Result<()> {
    std::fs::rename(held.path.join(from), held.path.join(to))
}


/// The fields of an update state with no detail; the word is a closed one.
pub fn update_fields(word: &str) -> Map<String, Value> {
    Map::from_iter([("agent".to_owned(), json!({"update": {"state": word}}))])
}


fn spool_logged(spool_line: SpoolLine<'_>, word: &str) {
    if let Err(failure) = spool_line(OwnLine::AgentUpdate, update_fields(word)) {
        error!(kind = ?failure.kind(), word, "update state line not spooled");
    }
}


/// Start recovery (binding 6), under the agent lock and before the reaper: only an image at the installed program path decides, so a console run or `isolation release` from another place never undoes an install.
pub fn update_start(paths: (&Path, &str), tools: (OpenFn, ProtectFn), image: &HeldImage, spool_line: SpoolLine<'_>) {
    let (state_dir, program) = paths;
    let update = state_dir.join(UPDATE_DIR);
    match entry_exists(&update.join(PENDING_FILE)) {
        Ok(false) => {}
        Err(failure) => {
            warn!(kind = ?failure.kind(), "the pending marker cannot be looked up");
            spool_logged(spool_line, WORD_STATE_UNREADABLE);
        }
        Ok(true) if !location_matches(&image.path, program) => info!("a pending update is left alone: this image is not the installed program"),
        Ok(true) => match settle_pending(&update, tools, &image.file) {
            Ok(Recovery::Aborted) => {
                info!("an update that never installed was undone at start");
                spool_logged(spool_line, WORD_UPDATE_ABORTED);
            }
            Ok(Recovery::Installed | Recovery::Clear) => info!("an installed update waits for its confirm"),
            Err(word) => {
                error!(word, "the pending update could not be settled at start");
                spool_logged(spool_line, word);
            }
        },
    }
}


/// Settles a marker that exists: the update directory is held through the judge, then `recover_pending` decides.
pub fn settle_pending(update: &Path, tools: (OpenFn, ProtectFn), image: &File) -> Result<Recovery, &'static str> {
    let (open, protect) = tools;
    let held = protect(update).map_err(|failure| {
        warn!(%failure, "the update directory is refused");
        WORD_STATE_UNREADABLE
    })?;
    let rename = |from: &str, to: &str| rename_in(&held, from, to);
    recover_pending(
        &StateFiles {
            directory: update,
            rename: &rename,
        },
        open,
        image,
    )
}


/// Removes the program directory's update temporary at every start, whatever the marker says; the count removed.
pub fn reap_program_temp(directory: &Path) -> usize {
    match remove_if_present(&directory.join(UPDATE_TEMP_FILE)) {
        Ok(removed) => usize::from(removed),
        Err(failure) => {
            warn!(kind = ?failure.kind(), "the update temporary of the program directory was not removed");
            0
        }
    }
}
