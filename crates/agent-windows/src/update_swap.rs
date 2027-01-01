//! The swap of the Windows update (W13B3C): the staged bytes are copied beside the program, the marker is written, then two renames put the new image in place.

use crate::install::{hex_text, PROGRAM_DIRECTORY, PROGRAM_PATH};
use crate::policy::WORD_STATE_UNREADABLE;
use crate::types::{CreateTempFn, FreeBytesFn, IdentityFn, JudgeProgramFn, OpenFn, RenameFn, ReopenFn};
use crate::update_install::{
    abandon_pending, check_same_image, held_identity, image_digest, open_held, record_install, rename_in, HeldImage, PendingMarker, StateFiles,
    PREVIOUS_FILE, UPDATE_TEMP_FILE,
};
use crate::update_stage::{
    read_capped, release_version_key, remove_if_present, remove_logged, staged_file_name, unreadable_fetch, StageEnv, UpdateOrder, HIGHEST_FILE,
    MAX_VERSION_FILE_BYTES, WORD_DIGEST_MISMATCH, WORD_NO_SPACE,
};
use agent_channel::model::FREE_SPACE_MARGIN_BYTES;
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use sys_windows::service_plan::executable_digest;
use sys_windows::types::{ProtectedDir, UpdateFileError};
use tracing::{error, warn};


pub const PROGRAM_FILE: &str = "ostyr-agent-windows.exe";


pub const WORD_INSTALLING: &str = "installing";


pub const WORD_INSTALL_FAILED: &str = "install_failed";


pub const WORD_INSTALL_BROKEN: &str = "install_broken";


pub const WORD_PROGRAM_REFUSED: &str = "program_directory_refused";


pub const WORD_SPOOL_UNAVAILABLE: &str = "spool_unavailable";


pub const WORD_UPDATE_INSTALLING: &str = "update_installing";


pub const INSTALLING_ACTION: &str = "update.installing";


/// The program directory side of an install: where the image lives and the calls that touch it (function pointers, so a test swaps each).
pub struct SwapEnv {
    pub program_dir: PathBuf,
    pub program_path: PathBuf,
    pub image: Arc<HeldImage>,
    pub judge: JudgeProgramFn,
    pub create: CreateTempFn,
    pub rename: RenameFn,
    pub free_bytes: FreeBytesFn,
    pub reopen_temp: ReopenFn,
    pub identity: IdentityFn,
    pub reopen_program: ReopenFn,
}


/// What the install calls around the renames: the intent (audit and spool line, on disk before the first rename) and the report of a broken install.
pub struct Sinks<'a> {
    pub intent: &'a dyn Fn() -> Result<(), &'static str>,
    pub broken: &'a dyn Fn(),
}


/// The install's working set once the program directory is judged.
pub struct Install<'a> {
    pub env: &'a StageEnv,
    pub update: &'a ProtectedDir,
    pub program: &'a ProtectedDir,
}


#[cfg(windows)]
pub fn judge_program(path: &Path) -> Result<ProtectedDir, UpdateFileError> {
    sys_windows::update_files::judge_program_directory(path)
}


#[cfg(windows)]
pub fn create_temp(directory: &ProtectedDir, name: &str) -> Result<File, UpdateFileError> {
    sys_windows::update_files::create_new_executable(directory, name)
}


#[cfg(windows)]
pub fn free_bytes(path: &Path) -> io::Result<u64> {
    sys_windows::update_files::available_bytes(path).map_err(io::Error::other)
}


/// Off Windows no program directory can be judged: a fixed refusal.
#[cfg(not(windows))]
pub fn judge_program(_path: &Path) -> Result<ProtectedDir, UpdateFileError> {
    Err(UpdateFileError::DirectoryRefused { reason: "windows only" })
}


#[cfg(not(windows))]
pub fn create_temp(_directory: &ProtectedDir, _name: &str) -> Result<File, UpdateFileError> {
    Err(UpdateFileError::DirectoryRefused { reason: "windows only" })
}


#[cfg(not(windows))]
pub fn free_bytes(_path: &Path) -> io::Result<u64> {
    Err(io::Error::from(io::ErrorKind::Unsupported))
}


/// The production side: the installed program, the image held since start, the sys-windows calls.
pub fn production_swap(image: Arc<HeldImage>) -> SwapEnv {
    SwapEnv {
        program_dir: PathBuf::from(PROGRAM_DIRECTORY),
        program_path: PathBuf::from(PROGRAM_PATH),
        image,
        judge: judge_program,
        create: create_temp,
        rename: rename_in,
        free_bytes,
        reopen_temp: open_held,
        identity: held_identity,
        reopen_program: open_held,
    }
}


fn refused(error: &UpdateFileError) -> &'static str {
    warn!(%error, "the program directory is refused");
    WORD_PROGRAM_REFUSED
}


fn failed(error: &UpdateFileError) -> &'static str {
    warn!(%error, "the update file was not created");
    WORD_INSTALL_FAILED
}


fn io_failed(error: &io::Error) -> &'static str {
    warn!(kind = ?error.kind(), "the update file was not written");
    WORD_INSTALL_FAILED
}


/// The staged file read again through `open_staged`: its length and digest must be the signed ones.
pub fn read_staged(env: &StageEnv, path: &Path, order: &UpdateOrder) -> Result<Vec<u8>, &'static str> {
    let file = (env.open_staged)(path).map_err(|error| unreadable_fetch(&error))?;
    let mut bytes = Vec::new();
    file.take(order.size.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|error| unreadable_fetch(&error))?;
    let exact = u64::try_from(bytes.len()).ok() == Some(order.size) && hex_text(&executable_digest(&bytes)) == order.sha256;
    exact.then_some(bytes).ok_or(WORD_DIGEST_MISMATCH)
}


/// The program volume must hold the image plus the margin.
pub fn check_room(swap: &SwapEnv, size: u64) -> Result<(), &'static str> {
    let available = (swap.free_bytes)(&swap.program_dir).map_err(|error| io_failed(&error))?;
    (available >= size.saturating_add(FREE_SPACE_MARGIN_BYTES))
        .then_some(())
        .ok_or(WORD_NO_SPACE)
}


/// Removes the update temporary of the program directory; a failure is logged, never silent.
pub fn remove_temp(swap: &SwapEnv) {
    if let Err(error) = remove_if_present(&swap.program_dir.join(UPDATE_TEMP_FILE)) {
        error!(kind = ?error.kind(), "the update temporary was not removed");
    }
}


/// Writes, flushes and closes the new file, then holds it again shared for read and delete; its digest is read back from that handle.
pub fn fill_temp(swap: &SwapEnv, mut file: File, bytes: &[u8], sha256: &str) -> Result<File, &'static str> {
    file.write_all(bytes).and_then(|()| file.sync_all()).map_err(|error| io_failed(&error))?;
    drop(file);
    let held = (swap.reopen_temp)(&swap.program_dir.join(UPDATE_TEMP_FILE)).map_err(|error| io_failed(&error))?;
    (image_digest(&held)? == sha256).then_some(held).ok_or(WORD_DIGEST_MISMATCH)
}


/// The new file beside the program: created once, filled, flushed and held; a failure after the creation removes it.
pub fn write_temp(swap: &SwapEnv, program: &ProtectedDir, bytes: &[u8], sha256: &str) -> Result<File, &'static str> {
    let file = (swap.create)(program, UPDATE_TEMP_FILE).map_err(|error| failed(&error))?;
    fill_temp(swap, file, bytes, sha256).inspect_err(|_word| remove_temp(swap))
}


/// `update\highest` as a version text; absent is none, corrupt is `state_unreadable`.
pub fn prior_highest(open: OpenFn, update: &Path) -> Result<Option<String>, &'static str> {
    read_capped(open, &update.join(HIGHEST_FILE), MAX_VERSION_FILE_BYTES)?
        .map(|bytes| {
            String::from_utf8(bytes)
                .ok()
                .and_then(|text| text.strip_suffix('\n').map(str::to_owned))
                .filter(|text| release_version_key(text).is_some())
                .ok_or(WORD_STATE_UNREADABLE)
        })
        .transpose()
}


/// Undoes an install that did not reach its second rename: `highest`, the marker, the temporary.
pub fn undo(plan: &Install<'_>, files: &StateFiles<'_>, marker: &PendingMarker) {
    if let Err(word) = abandon_pending(files, plan.env.open, marker) {
        error!(word, "the install record was not undone");
    }
    remove_temp(&plan.env.swap);
}


/// The second rename failed: the first is undone by hand; success is `install_failed` (the old code goes on), a failed restore is `install_broken`.
pub fn undo_first_rename(plan: &Install<'_>, files: &StateFiles<'_>, marker: &PendingMarker, sinks: &Sinks<'_>) -> &'static str {
    match (plan.env.swap.rename)(plan.program, PREVIOUS_FILE, PROGRAM_FILE) {
        Ok(()) => {
            undo(plan, files, marker);
            WORD_INSTALL_FAILED
        }
        Err(error) => {
            error!(kind = ?error.kind(), "the program could not be put back, the install is broken and its marker stays");
            (sinks.broken)();
            WORD_INSTALL_BROKEN
        }
    }
}


/// The record, the intent on disk, then the two renames; nothing here ends the process.
pub fn swap_images(plan: &Install<'_>, files: &StateFiles<'_>, marker: &PendingMarker, sinks: &Sinks<'_>) -> Result<(), &'static str> {
    let rename = plan.env.swap.rename;
    record_install(files, plan.env.open, marker).inspect_err(|_word| remove_temp(&plan.env.swap))?;
    (sinks.intent)().inspect_err(|_word| undo(plan, files, marker))?;
    rename(plan.program, PROGRAM_FILE, PREVIOUS_FILE).map_err(|error| {
        warn!(kind = ?error.kind(), "the running program could not be renamed");
        undo(plan, files, marker);
        WORD_INSTALL_FAILED
    })?;
    rename(plan.program, UPDATE_TEMP_FILE, PROGRAM_FILE).map_err(|error| {
        warn!(kind = ?error.kind(), "the new program could not be renamed into place");
        undo_first_rename(plan, files, marker, sinks)
    })
}


/// The install, then the staged file removed whatever its end: a refused install leaves nothing that would make a later order `busy`.
pub fn install_staged(env: &StageEnv, order: &UpdateOrder, dirs: (&ProtectedDir, &ProtectedDir), sinks: &Sinks<'_>) -> Result<(), &'static str> {
    let (update, stage) = dirs;
    let staged_path = stage.path.join(staged_file_name(&order.sha256).ok_or(WORD_DIGEST_MISMATCH)?);
    let installed = install_from(env, order, (update, &staged_path), sinks);
    remove_logged(&staged_path);
    installed
}


/// The whole install from the staged file: read again, room, program directory judged, image identity, the temporary written, then the swap.
pub fn install_from(env: &StageEnv, order: &UpdateOrder, places: (&ProtectedDir, &Path), sinks: &Sinks<'_>) -> Result<(), &'static str> {
    let swap = &env.swap;
    let (update, staged_path) = places;
    let bytes = read_staged(env, staged_path, order)?;
    check_room(swap, order.size)?;
    let program = (swap.judge)(&swap.program_dir).map_err(|error| refused(&error))?;
    check_same_image(&swap.image, &swap.program_path, (swap.identity, swap.reopen_program))?;
    let marker = PendingMarker {
        version: order.version.clone(),
        previous_sha256: image_digest(&swap.image.file)?,
        new_sha256: order.sha256.clone(),
        starts: 0,
        created: (env.now)(),
        prior_highest: prior_highest(env.open, &update.path)?,
    };
    let held = write_temp(swap, &program, &bytes, &order.sha256)?;
    let rename = |from: &str, to: &str| (swap.rename)(update, from, to);
    let files = StateFiles {
        directory: &update.path,
        rename: &rename,
    };
    let plan = Install {
        env,
        update,
        program: &program,
    };
    let swapped = swap_images(&plan, &files, &marker, sinks);
    drop(held);
    swapped
}
