//! The one-use handoff file of the Windows endpoint (RD4A): the only definition of the contract the reader (S6C) takes.

use crate::error::HandoffError;
use agent_command::action::valid_desktop_session_id;
use agent_command::desktop_claim::{valid_grant_password, valid_grant_token, Grant, GRANT_PASSWORD_BYTES, MAX_GRANT_TOKEN_BYTES};
use agent_command::model::DESKTOP_SESSION_ID_HEX;
use std::error::Error;
use std::fmt::Debug;
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::Path;
use sys_windows::judge::{SID_ADMINISTRATORS, SID_SYSTEM};
use sys_windows::types::{DirAclError, ParsedDescriptor, ProtectedDir, UpdateFileError};
use tracing::{info, warn};


pub const HANDOFF_DIRECTORY: &str = "C:\\ProgramData\\Ostyr\\rd";


pub const HANDOFF_NAME: &str = "handoff";


pub const HANDOFF_LINES: usize = 3;


pub const MAX_HANDOFF_BYTES: usize = DESKTOP_SESSION_ID_HEX + MAX_GRANT_TOKEN_BYTES + GRANT_PASSWORD_BYTES + HANDOFF_LINES;


pub const SESSION_LINE_BYTES: u64 = DESKTOP_SESSION_ID_HEX as u64 + 1;


pub const HANDOFF_EXPIRY_SECONDS: u64 = 65;


pub const ERROR_ACCESS_DENIED: u32 = 5;


/// The file calls a test replaces; production uses `PRODUCTION_OPS`.
pub struct HandoffOps<'a> {
    pub judge: &'a dyn Fn(&Path) -> Result<ProtectedDir, UpdateFileError>,
    pub create: &'a dyn Fn(&ProtectedDir, &str) -> Result<File, UpdateFileError>,
    pub disposition: &'a dyn Fn(&File, bool) -> Result<(), UpdateFileError>,
    pub sync: &'a dyn Fn(&File) -> io::Result<()>,
    pub open_expiry: &'a dyn Fn(&ProtectedDir, &str) -> Result<File, UpdateFileError>,
    pub links: &'a dyn Fn(&File) -> Result<u32, UpdateFileError>,
    pub descriptor: &'a dyn Fn(&File) -> Result<ParsedDescriptor, DirAclError>,
    pub delete: &'a dyn Fn(File) -> Result<(), UpdateFileError>,
}


#[cfg(windows)]
pub fn sync_file(file: &File) -> io::Result<()> {
    file.sync_all()
}


#[cfg(windows)]
pub const PRODUCTION_OPS: HandoffOps<'static> = HandoffOps {
    judge: &sys_windows::update_files::judge_program_directory,
    create: &sys_windows::secret_file::create_new_secret,
    disposition: &sys_windows::secret_file::set_delete_disposition,
    sync: &sync_file,
    open_expiry: &sys_windows::secret_file::open_for_expiry,
    links: &sys_windows::secret_file::link_count,
    descriptor: &sys_windows::native::read_descriptor,
    delete: &sys_windows::secret_file::delete_by_handle,
};


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expiry {
    Removed,
    Absent,
    OtherSession,
    InUse,
}


/// A missing directory is `NoDirectory`; any other refusal of the judge keeps its fixed cause.
pub fn directory_error(error: UpdateFileError) -> HandoffError {
    match error {
        UpdateFileError::Io {
            kind: io::ErrorKind::NotFound,
            ..
        } => HandoffError::NoDirectory,
        other => HandoffError::Update(other),
    }
}


/// An existing entry, and the entry of a file marked for deletion (code 5), are both `Busy`, with distinct log words.
pub fn create_error(error: UpdateFileError) -> HandoffError {
    match error {
        UpdateFileError::Exists => {
            info!("handoff create refused: a file exists");
            HandoffError::Busy
        }
        UpdateFileError::Windows {
            code: ERROR_ACCESS_DENIED, ..
        } => {
            info!("handoff create refused: access denied, an entry marked for deletion or not ours");
            HandoffError::Busy
        }
        other => HandoffError::Update(other),
    }
}


/// Writes the three lines; the secrets are written straight from their wiped strings, never copied.
pub fn write_lines<Sink: Write>(out: &mut Sink, session_id: &str, grant: &Grant) -> io::Result<()> {
    out.write_all(session_id.as_bytes())?;
    out.write_all(b"\n")?;
    out.write_all(grant.device_token.as_bytes())?;
    out.write_all(b"\n")?;
    out.write_all(grant.password.as_bytes())?;
    out.write_all(b"\n")?;
    out.flush()
}


/// Writes and syncs the file, then clears the delete disposition: only a complete, durable file survives its handle.
pub fn fill_handoff(file: &File, session_id: &str, grant: &Grant, ops: &HandoffOps<'_>) -> Result<(), HandoffError> {
    let mut sink = file;
    write_lines(&mut sink, session_id, grant).map_err(|error| HandoffError::Io(error.kind()))?;
    (ops.sync)(file).map_err(|error| HandoffError::Io(error.kind()))?;
    (ops.disposition)(file, false).map_err(HandoffError::Update)
}


pub fn fields_fit(session_id: &str, grant: &Grant) -> bool {
    valid_desktop_session_id(session_id) && valid_grant_token(&grant.device_token) && valid_grant_password(&grant.password)
}


pub fn write_handoff_with(directory: &Path, session_id: &str, grant: &Grant, ops: &HandoffOps<'_>) -> Result<(), HandoffError> {
    if fields_fit(session_id, grant) {
        let judged = (ops.judge)(directory).map_err(directory_error)?;
        let file = (ops.create)(&judged, HANDOFF_NAME).map_err(create_error)?;
        (ops.disposition)(&file, true).map_err(|error| {
            warn!("handoff file left: the delete disposition was refused");
            HandoffError::Update(error)
        })?;
        fill_handoff(&file, session_id, grant, ops)
    } else {
        Err(HandoffError::Field)
    }
}


/// Creates `<directory>\handoff` for the endpoint: `<session id>`, `<token>`, `<password>`, one per line; the handle is dropped (deleting a failed file) before this returns.
#[cfg(windows)]
pub fn write_handoff(directory: &Path, session_id: &str, grant: &Grant) -> Result<(), HandoffError> {
    write_handoff_with(directory, session_id, grant, &PRODUCTION_OPS)
}


/// Whether the owner of the file is SYSTEM or Administrators.
pub fn owner_fits(descriptor: &ParsedDescriptor) -> bool {
    descriptor.owner == SID_SYSTEM || descriptor.owner == SID_ADMINISTRATORS
}


/// Reads at most the session line and the byte after it.
pub fn read_first_line(file: &File) -> io::Result<Vec<u8>> {
    let mut first = Vec::new();
    file.take(SESSION_LINE_BYTES).read_to_end(&mut first)?;
    Ok(first)
}


/// Judges the opened handle: owner SYSTEM or Administrators and one link, else `NotOurs`.
pub fn judge_ours(file: &File, ops: &HandoffOps<'_>) -> Result<(), HandoffError> {
    let descriptor = (ops.descriptor)(file).map_err(|_| HandoffError::Descriptor)?;
    let links = (ops.links)(file).map_err(HandoffError::Update)?;
    if owner_fits(&descriptor) && links == 1 {
        Ok(())
    } else {
        Err(HandoffError::NotOurs)
    }
}


/// Judges the opened handle (owner, one link), then deletes it by that handle only when line 1 is this session.
pub fn expire_file(file: File, session_id: &str, ops: &HandoffOps<'_>) -> Result<Expiry, HandoffError> {
    judge_ours(&file, ops).inspect_err(|error| {
        if matches!(error, HandoffError::Descriptor) {
            warn!("handoff expiry refused: the descriptor could not be read");
        }
    })?;
    let first = read_first_line(&file).map_err(|error| HandoffError::Io(error.kind()))?;
    if first == format!("{session_id}\n").as_bytes() {
        (ops.delete)(file).map_err(HandoffError::Update)?;
        Ok(Expiry::Removed)
    } else {
        Ok(Expiry::OtherSession)
    }
}


pub fn expire_handoff_with(directory: &Path, session_id: &str, ops: &HandoffOps<'_>) -> Result<Expiry, HandoffError> {
    if valid_desktop_session_id(session_id) {
        let judged = (ops.judge)(directory).map_err(directory_error)?;
        match (ops.open_expiry)(&judged, HANDOFF_NAME) {
            Ok(file) => expire_file(file, session_id, ops),
            Err(UpdateFileError::Absent) => Ok(Expiry::Absent),
            Err(UpdateFileError::InUse) => {
                info!("handoff expiry skipped: the reader holds the file");
                Ok(Expiry::InUse)
            }
            Err(UpdateFileError::AccessDenied) => {
                warn!("handoff expiry refused: access denied, an entry marked for deletion or not a file");
                Err(HandoffError::Refused)
            }
            Err(other) => Err(HandoffError::Update(other)),
        }
    } else {
        Err(HandoffError::Field)
    }
}


/// Removes an unread handoff of that session; a file of another session, or none, is left alone.
#[cfg(windows)]
pub fn expire_handoff(directory: &Path, session_id: &str) -> Result<Expiry, HandoffError> {
    expire_handoff_with(directory, session_id, &PRODUCTION_OPS)
}


/// The variant name of a debug value: its leading identifier, never a field.
pub fn variant_name<Value: Debug + ?Sized>(value: &Value) -> String {
    format!("{value:?}").chars().take_while(char::is_ascii_alphanumeric).collect()
}


/// Deletes the handoff file by its judged handle, never by age or content; nothing of the file is read.
pub fn sweep_handoff_with(directory: &Path, ops: &HandoffOps<'_>) -> Result<Expiry, HandoffError> {
    let judged = (ops.judge)(directory).map_err(directory_error);
    match judged {
        Err(HandoffError::NoDirectory) => Ok(Expiry::Absent),
        Err(other) => Err(other),
        Ok(handle) => match (ops.open_expiry)(&handle, HANDOFF_NAME) {
            Ok(file) => {
                judge_ours(&file, ops)?;
                (ops.delete)(file).map_err(HandoffError::Update)?;
                Ok(Expiry::Removed)
            }
            Err(UpdateFileError::Absent) => Ok(Expiry::Absent),
            Err(UpdateFileError::InUse) => Ok(Expiry::InUse),
            Err(UpdateFileError::AccessDenied) => Err(HandoffError::Refused),
            Err(other) => Err(HandoffError::Update(other)),
        },
    }
}


/// The start sweep: a file left in place is logged by variant names only, so later writes stay `Busy` (fail closed), and the start goes on.
pub fn sweep_at_start(directory: &Path, ops: &HandoffOps<'_>) {
    match sweep_handoff_with(directory, ops) {
        Ok(Expiry::Removed) => info!("handoff file left by an earlier run removed"),
        Ok(Expiry::InUse) => info!("handoff sweep skipped: the file is held open"),
        Ok(_) => {}
        Err(error) => {
            let refusal = variant_name(&error);
            let cause = error.source().map_or_else(String::new, variant_name);
            warn!(refusal, cause, "handoff sweep left the file in place");
        }
    }
}


#[cfg(windows)]
pub fn sweep_production(_state_dir: &Path) {
    sweep_at_start(Path::new(HANDOFF_DIRECTORY), &PRODUCTION_OPS);
}


#[cfg(windows)]
pub const SWEEP_FN: crate::types::SweepFn = sweep_production;


/// Off Windows no endpoint exists, so there is nothing to sweep.
#[cfg(not(windows))]
pub fn no_sweep(_state_dir: &Path) {}


#[cfg(not(windows))]
pub const SWEEP_FN: crate::types::SweepFn = no_sweep;
