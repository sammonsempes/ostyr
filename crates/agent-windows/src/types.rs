use crate::envelope::OwnLine;
use crate::error::RunError;
use crate::model::{CursorState, RunEnd, RunRequest};
use core_export::ecs::EcsEvent;
use core_export::error::ExportError;
use serde_json::{Map, Value};


pub type Runner<'a> = &'a mut dyn FnMut(&RunRequest<'_>, &mut dyn FnMut(&[u8])) -> Result<RunEnd, RunError>;


pub type Sink<'a> = &'a mut dyn FnMut(&str) -> std::io::Result<()>;


/// Stamps the fields of one state line with its own clock, puts them in the envelope and appends them to the spool.
pub type SpoolLine<'a> = &'a mut dyn FnMut(OwnLine, Map<String, Value>) -> std::io::Result<bool>;


pub type EncodeFn = fn(&EcsEvent) -> Result<String, ExportError>;


pub type Found<'a> = (&'a CursorState, u64, Option<&'a str>);


pub type Raw = Box<serde_json::value::RawValue>;


/// What a settings file looked like when a reload refused it: its bytes, or the text of the read error.
pub type Fingerprint = Result<Vec<u8>, String>;


/// The loader's record shared with the round loop.
pub type SharedObserved = std::sync::Arc<std::sync::Mutex<crate::settings::Observed>>;


/// The production runner or a test double, as a plain function pointer.
pub type RunFn = fn(&RunRequest<'_>, &mut dyn FnMut(&[u8])) -> Result<RunEnd, RunError>;


/// The host-metrics hooks of a round state: `production_metrics` in production, a test double in a test.
pub type MetricsSource = fn() -> Option<crate::metrics::MetricsHooks>;


/// Seconds of a wait as a duration: seconds in production, zero in a test.
pub type Pace = fn(u64) -> std::time::Duration;


/// Resolves when the process is asked to stop.
pub type InterruptWait = std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<()>>>>;


/// One winget run as lines: the runner, the lookup result, the run id and the line limit.
pub type LinesFn =
    for<'a> fn(Runner<'a>, &Result<crate::winget_find::Located, crate::winget_find::FindError>, u64, usize) -> crate::winget::WingetLines;


/// Lists a directory for the winget lookup: entries with their directory flag.
pub type ListFn = fn(&std::path::Path) -> std::io::Result<Vec<crate::winget_find::Entry>>;


/// The size of an open log file.
pub type LogLengthFn = fn(&std::fs::File) -> std::io::Result<u64>;


/// A second handle on an open log file.
pub type LogCloneFn = fn(&std::fs::File) -> std::io::Result<std::fs::File>;


/// The service log's counters, shared with the writer of every event.
pub type SharedGauge = std::sync::Arc<crate::agent_log::LogGauge>;


/// Installs the service log inside the judged state directory and returns its gauge.
pub type InstallLogFn = fn(&crate::serve::JudgedDirectory, agent_channel::types::EntriesJudge, u64) -> Result<SharedGauge, crate::serve::ServeError>;


/// Builds the runtime of a service run.
pub type BuildRuntimeFn = fn() -> std::io::Result<tokio::runtime::Runtime>;


/// Starts the stop bridge thread.
pub type SpawnBridgeFn = fn(crate::service::BridgeJob) -> std::io::Result<std::thread::JoinHandle<Option<crate::service::BridgeEnd>>>;


/// Opens a file and judges it on the handle that is returned.
pub type OpenFn = fn(&std::path::Path) -> Result<std::fs::File, sys_windows::types::DirAclError>;


/// The pause between two channel runs: a sleep in production, a future that never resolves or resolves at once in a test.
pub type SessionPause = fn(std::time::Duration) -> agent_channel::types::PauseFuture;


/// The settings read of a `CollectStatus`: the status line, or the fixed reason it failed.
pub type StatusFn = fn(&std::path::Path) -> Result<String, &'static str>;


/// The session's runs as a boxed future, so a test can stand in for it.
pub type CyclesFn = for<'a> fn(
    &'a agent_channel::agent_app::AgentFile,
    &'a agent_channel::spool_dirs::SpoolDirs,
    &'a agent_channel::model::Executors<'a>,
    &'a crate::session::SessionConfig,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = u64> + 'a>>;


/// The isolate call of sys-windows with the range already read, or a test double.
pub type IsolateWithFn = fn(
    &sys_windows::isolation_types::IsolationPlan,
    &sys_windows::isolation_types::PortRanges,
) -> Result<(), sys_windows::isolation_types::IsolationError>;


/// The isolation listing of sys-windows (`None` ranges judge the installed range alone), or a test double.
pub type ListingFn = fn(
    &sys_windows::isolation_types::IsolationPlan,
    Option<&sys_windows::isolation_types::PortRanges>,
) -> Result<sys_windows::isolation_types::ListedStatus, sys_windows::isolation_types::IsolationError>;


/// The capped read of the machine's dynamic port range, or a test double.
pub type RangeReadFn =
    fn(&sys_windows::types::RangeWorkers) -> Result<sys_windows::isolation_types::PortRanges, sys_windows::isolation_types::IsolationError>;


/// The last Isolate order of this run: its sequence and its outcome word; none before the first.
pub type LastIsolate = Option<(u64, Result<(), &'static str>)>;


/// What an `Isolate` order settled to: the status line or the fixed reason, and the fixed word for the filters when they were looked at.
pub type Settled = (Result<String, &'static str>, Option<&'static str>);


/// Opens the lock file of the state directory, or a test double.
pub type OpenLockFn = fn(&std::path::Path) -> std::io::Result<std::fs::File>;


/// Opens (and continues) the audit file of the state directory, or a test double.
pub type OpenAuditFn = fn(&std::path::Path) -> Result<core_audit::log::AuditLog<std::fs::File>, core_audit::error::AuditError>;


/// Takes the exclusive lock without waiting, or a test double.
pub type LockFn = fn(&std::fs::File) -> Result<(), std::fs::TryLockError>;


/// The release of sys-windows, or a test double.
pub type ReleaseFn = fn() -> Result<sys_windows::isolation_types::ReleaseOutcome, sys_windows::isolation_types::IsolationError>;


/// The judged terminate of sys-windows, or a test double.
pub type TerminateFn = fn(u32, &sys_windows::types::ExpectedProcess) -> sys_windows::types::KillOutcome;


/// Replaces `to` by `from` inside a directory by bare names (write-through on Windows), or a test double.
pub type ReplaceFn = fn(&std::path::Path, &str, &str) -> std::io::Result<()>;


/// A call the policy executor makes with no argument and no answer: the forced settings reload and the pause between two polls.
pub type HookFn = std::sync::Arc<dyn Fn() + Send + Sync>;


/// The digest of the overlay in force, or none.
pub type ObserveFn = std::sync::Arc<dyn Fn() -> Option<String> + Send + Sync>;


/// A monotonic clock in milliseconds.
pub type ClockFn = std::sync::Arc<dyn Fn() -> u64 + Send + Sync>;


/// What a `ChangePolicy` order settled to: the order, its version and the applied policy or the closed word.
pub type PolicyDone = (crate::dispatch::AdminOrder, u64, Result<crate::policy_change::Applied, &'static str>);


/// A policy change in flight (or already refused): resolves once, at its end.
pub type PolicyRun = std::pin::Pin<Box<dyn std::future::Future<Output = PolicyDone>>>;


/// Creates a directory with the protected DACL (or reuses one the judge accepts) and returns it open, or a test double.
pub type ProtectFn = fn(&std::path::Path) -> Result<sys_windows::types::ProtectedDir, sys_windows::types::ServiceError>;


/// Opens a staged file without following a reparse point, or a test double.
pub type OpenStagedFn = fn(&std::path::Path) -> std::io::Result<std::fs::File>;


/// Fetches the package of a digest and size into a directory on the runtime the worker captured; a test double injects a canned answer.
pub type StageFetchFn = Box<
    dyn Fn(&tokio::runtime::Handle, &str, u64, &std::path::Path) -> Result<agent_channel::model::Staged, agent_channel::error::FetchError>
        + Send
        + Sync,
>;


/// The volume serial and file index of an open file.
pub type IdentityFn = fn(&std::fs::File) -> std::io::Result<(u64, u64)>;


/// Opens the program file again, as the held image was opened.
pub type ReopenFn = fn(&std::path::Path) -> std::io::Result<std::fs::File>;


/// Opens the running image once at start and holds it.
pub type OpenImageFn = fn() -> std::io::Result<crate::update_install::HeldImage>;


/// Checks that the service runs from the installed program path.
pub type LocationFn = fn() -> Result<(), crate::serve::ServeError>;


/// The service state read: `sys_windows::sysmon_native::read_service` in production, a double in tests.
pub type ServiceReadFn = fn(&str, std::time::Duration) -> Result<sys_windows::types::ServiceInfo, sys_windows::types::SysmonReadError>;


/// The active user session lookup: the native one in production, a double in tests.
pub type ActiveSessionFn = fn() -> Result<sys_windows::types::ActiveSession, sys_windows::types::ActiveSessionError>;


/// The start sweep of the handoff file, given the state directory.
pub type SweepFn = fn(&std::path::Path);


/// Opens and judges the program directory, or a test double.
pub type JudgeProgramFn = fn(&std::path::Path) -> Result<sys_windows::types::ProtectedDir, sys_windows::types::UpdateFileError>;


/// Creates a new file in the judged program directory, or a test double.
pub type CreateTempFn = fn(&sys_windows::types::ProtectedDir, &str) -> Result<std::fs::File, sys_windows::types::UpdateFileError>;


/// Renames a bare name to a bare name inside a judged directory, or a test double.
pub type RenameFn = fn(&sys_windows::types::ProtectedDir, &str, &str) -> std::io::Result<()>;


/// The bytes still free on the volume of a directory, or a test double.
pub type FreeBytesFn = fn(&std::path::Path) -> std::io::Result<u64>;


/// Replaces pieces of the production update environment before the service runs; production keeps it as it is.
pub type StageHook = fn(&mut crate::update_stage::StageEnv);


/// Builds the program directory side of an update from the held image, or a test double.
pub type SwapFn = fn(std::sync::Arc<crate::update_install::HeldImage>) -> crate::update_swap::SwapEnv;


/// Writes the release keys into the judged state directory at install, or a test double.
pub type WriteKeysFn<'a> = dyn Fn(&sys_windows::types::ProtectedDir, &[u8]) -> Result<(), crate::serve::ServeError> + 'a;


/// The consent helper launch: session id, program, filtered requester, whole minutes, wait in milliseconds.
pub type LaunchFn = fn(u32, &str, &str, u32, u32) -> Result<sys_windows::types::ConsentOutcome, sys_windows::types::ConsoleError>;


/// The system random source: fills the whole buffer or gives the failing status.
pub type DrawFn = fn(&mut [u8]) -> Result<(), u32>;


pub type DrawSource<'source> = &'source mut dyn FnMut(&mut [u8]) -> Result<(), u32>;


#[derive(Debug, thiserror::Error)]
pub enum CodeDrawError {
    #[error("the random source failed with status {status:#010x}")]
    Source { status: u32 },
    #[error("no unbiased value in {draws} draws")]
    Exhausted { draws: u32 },
}


/// The code dialog: title, text, expected code, deadline in seconds.
pub type AskCodeFn = fn(&str, &str, &str, u32) -> Result<sys_windows::types::Answer, sys_windows::types::CodeDialogError>;


/// A blocking sleep: a real one in production, a record or a gate in a test.
pub type SleepFn = fn(std::time::Duration);


/// Reads the command keys through the judged open (production), or a test double.
pub type KeysFn = fn(&std::path::Path) -> Result<agent_command::model::TrustedKeys, core_config::error::ConfigError>;


/// The claim future of one order, borrowing the channel and the call.
pub type ClaimFuture<'call> = std::pin::Pin<
    Box<dyn std::future::Future<Output = Result<agent_channel::model::DesktopGranted, agent_channel::error::ChannelError>> + Send + 'call>,
>;


/// Dials and claims for one order (production: `desktop::claim_over_channel`); a test double injects a grant, a failure or a hang.
pub type ClaimFn = for<'call> fn(&'call crate::desktop::DesktopChannel, &'call crate::desktop::ClaimCall<'call>) -> ClaimFuture<'call>;


/// Writes the handoff file (production: `desktop_handoff::write_handoff`).
pub type HandoffWriteFn = fn(&std::path::Path, &str, &agent_command::desktop_claim::Grant) -> Result<(), crate::error::HandoffError>;


/// Expires the handoff file of a session (production: `desktop_handoff::expire_handoff`).
pub type HandoffExpireFn = fn(&std::path::Path, &str) -> Result<crate::desktop_handoff::Expiry, crate::error::HandoffError>;


/// What the deploy thread runs for one order: `deploy::deploy_body` in the service, `unsupported_body` on the console, or a test double.
pub type DeployBodyFn =
    fn(&crate::deploy_slot::DeployEnv, &crate::deploy_slot::DeployOrder, &crate::deploy_slot::DeployTrail<'_>) -> crate::deploy_slot::DeployEnd;


/// Finds winget (production: `winget_find::locate_winget`), or a test double.
pub type LocateFn = fn() -> Result<crate::winget_find::Located, crate::winget_find::FindError>;


/// One winget run of a deploy (production: `deploy_run::run_deploy_step`), or a test double.
pub type DeployStepFn = dyn Fn(
        &crate::deploy_run::DeployStep<'_>,
        crate::deploy_run::CaptureMode,
        &std::sync::atomic::AtomicBool,
    ) -> Result<crate::deploy_run::StepResult, crate::error::DeployRunError>
    + Send
    + Sync;


/// One bounded read of the output of a deploy step.
pub type DeployReadFn<'a> = dyn FnMut(&mut [u8], std::time::Duration) -> Result<crate::deploy_run::Look, sys_windows::types::ConsoleError> + 'a;


/// The number of processes the job of a deploy step still holds.
pub type DeployTreeFn<'a> = dyn Fn() -> Result<usize, sys_windows::types::ConsoleError> + 'a;


/// One bounded look at the exit code of a deploy step.
pub type DeployExitFn<'a> = dyn FnMut(std::time::Duration) -> Result<Option<u32>, sys_windows::types::ConsoleError> + 'a;


/// The number of names of an open file (production: `deploy_state::held_links`).
pub type LinksFn = fn(&std::fs::File) -> std::io::Result<u64>;


/// Reads one key of the machine's registry within a deadline, or a test double.
pub type RegistryFn = std::sync::Arc<
    dyn Fn(&str, std::time::Duration) -> Result<sys_windows::types::RegistrySnapshot, sys_windows::types::SysmonReadError> + Send + Sync,
>;


/// One call on the restart key of a digest within a deadline, or a test double.
pub type RestartKeyFn<Answer> =
    std::sync::Arc<dyn Fn(&str, std::time::Duration) -> Result<Answer, sys_windows::types::SysmonReadError> + Send + Sync>;


/// The paths of the lists of files pending at restart, in UTF-16 units: no text is refused.
pub type PendingTexts = Vec<Vec<u16>>;


/// Held by whoever runs winget: the round, which never waits for it, or the deploy thread.
pub type WingetLock = std::sync::Arc<std::sync::Mutex<()>>;


/// Appends one declared audit record (production: `core_audit::log::append_declared`), or a test double that refuses chosen records.
pub type AppendFn = fn(
    &core_audit::log::AuditLog<std::fs::File>,
    core_audit::model::NewEntry,
    &[&str],
) -> Result<core_audit::model::Record, core_audit::error::AuditError>;
