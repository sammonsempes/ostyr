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


/// Why one step of a deployment gave no exit code: fixed texts, a number or a system code, never a byte of the child's output.
#[derive(Debug, Error)]
pub enum DeployRunError {
    #[error("the deployment step could not be run")]
    Job(#[from] sys_windows::types::ConsoleError),
    #[error("the step printed more than {0} bytes")]
    TooLarge(usize),
    /// With how many times the machine slept during the step.
    #[error("the step was still running at its deadline")]
    Deadline(u32),
    #[error("the service stopped during the step")]
    Stopped,
}


/// Why the state file of a deployment is not read; never a byte of it.
#[derive(Debug, Error)]
pub enum DeployStateError {
    #[error("the deploy state file is refused")]
    Refused(#[source] sys_windows::types::DirAclError),
    #[error("the deploy state file cannot be read")]
    Io(#[from] io::Error),
    #[error("the deploy state file has another name")]
    Linked,
    #[error("the deploy state file is too long")]
    TooLarge,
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


/// Why one `OpenDesktop` order was refused or failed; the audit and the log hold `desktop::error_word` only, never the text of a cause.
#[derive(Debug, Error)]
pub enum DesktopError {
    #[error("the remote desktop is disabled")]
    Disabled,
    #[error("the remote desktop switch could not be judged")]
    SwitchRefused,
    #[error("a desktop order for this session was already seen")]
    Replayed,
    #[error("the remote desktop endpoint is not running")]
    Endpoint(crate::desktop_unit::EndpointState),
    #[error("no single user session could be chosen")]
    Session(#[source] SessionError),
    #[error("the session lookup did not finish")]
    SessionStalled,
    #[error("a consent prompt is already open")]
    Busy,
    #[error("the user refused the session")]
    RefusedConsent,
    #[error("the user at the screen changed")]
    SessionChanged,
    #[error("the claim window of the order is over")]
    Expired,
    #[error("the command keys are not readable")]
    KeysUnreadable(#[source] core_config::error::ConfigError),
    #[error("the claim channel could not be prepared at start")]
    NoChannel,
    #[error("the claim failed")]
    Claim(#[source] agent_channel::error::ChannelError),
    #[error("the handoff failed")]
    Handoff(#[source] HandoffError),
    #[error("the handoff did not finish in time")]
    HandoffTimeout,
    #[error("the order could not be audited")]
    AuditUnavailable,
    #[error("a worker thread did not run")]
    WorkerUnavailable(#[source] agent_channel::error::BlockingError),
}
