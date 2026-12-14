use std::io;
use thiserror::Error;


#[derive(Debug, Error)]
pub enum RunError {
    #[error("cannot start the log tool")]
    Spawn(#[source] io::Error),
    #[error("cannot wait for the log tool")]
    Wait(#[source] io::Error),
    #[error("cannot stop the log tool")]
    Kill(#[source] io::Error),
    #[error("the output reader failed")]
    Reader,
    #[error("cannot create the output pipe")]
    Pipe(#[source] io::Error),
    #[error("the job run failed")]
    Job(#[source] sys_windows::types::ConsoleError),
}


#[derive(Debug, Error)]
pub enum DefenderError {
    #[error("the interval is below the 300 second floor")]
    IntervalBelowFloor,
    #[error("writing the defender line failed")]
    Sink(#[source] io::Error),
}


#[derive(Debug, Error)]
pub enum PollError {
    #[error("running the log tool failed")]
    Run(#[from] RunError),
    #[error("cursor file write failed")]
    Cursor(#[source] io::Error),
    #[error("cursor file read failed")]
    CursorRead(#[source] io::Error),
    #[error("spool size read failed")]
    SpoolSize(#[source] io::Error),
    #[error("spool append failed")]
    Spool(#[source] io::Error),
}


/// Why a desktop handoff file was not written or expired: fixed texts, an `io::ErrorKind` or a Win32 code, never a field value.
#[derive(Debug, Error)]
pub enum HandoffError {
    #[error("a handoff field is not in its grammar")]
    Field,
    #[error("the handoff directory is absent")]
    NoDirectory,
    #[error("a handoff file already exists")]
    Busy,
    #[error("the handoff entry is not a plain single-link file of an administrator")]
    NotOurs,
    #[error("the handoff entry refuses access (an entry marked for deletion, a junction or a directory)")]
    Refused,
    #[error("the handoff descriptor could not be read")]
    Descriptor,
    #[error("handoff input or output failed: {0:?}")]
    Io(io::ErrorKind),
    #[error("handoff file call failed")]
    Update(#[source] sys_windows::types::UpdateFileError),
}


/// Why no user session is trusted: the same three outcomes as the Linux lookup, never a user.
#[derive(Debug, Error)]
pub enum SessionError {
    #[error("no interactive user session is active")]
    NoSession,
    #[error("more than one interactive user session is active")]
    Ambiguous,
    #[error("the session lookup is unreadable")]
    Unreadable(#[source] sys_windows::types::ActiveSessionError),
}
