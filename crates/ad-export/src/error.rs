use core_config::sops::SopsError;
use thiserror::Error;


/// The text holds the grammar-checked file and key path and a fixed failure kind, never a value.
#[derive(Debug, Error)]
pub enum CredentialError {
    #[error("bind password: {0}")]
    Sops(#[from] SopsError),
}


/// Fixed text and no source: nothing the child wrote reaches a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ChildError {
    #[error("the child failed")]
    Failed,
    #[error("the child passed its deadline")]
    Timeout,
    #[error("the child program is not trusted")]
    Program,
    #[error("the child cannot be waited on")]
    Unwaitable,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum CliError {
    #[error("usage: ad_export <echo|overflow|memory|hang|flood|garbage|exit|panic> [parameter] [deadline_millis] [note]")]
    Usage,
}


/// Why one snapshot was not written: fixed text and an `io::ErrorKind` at most, never a path or entry bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum WriteError {
    #[error("bad_entry: an entry is not one JSON object")]
    BadEntry,
    #[error("over_cap: the document is above the reader's byte cap")]
    OverCap,
    #[error("bad_clock: the capture time has no UTC form")]
    BadClock,
    #[error("bad_target: the snapshot file name is not a plain regular file name")]
    BadTarget,
    #[error("dir_refused: {0}")]
    DirRefused(&'static str),
    #[error("dir_failed: {0}")]
    DirFailed(std::io::ErrorKind),
    #[error("collision: settings.tenants[{0}].snapshot_file is another tenant's file or a protected file")]
    Collision(usize),
    #[error("temp_refused: {0}")]
    TempRefused(std::io::ErrorKind),
    #[error("temp_swapped: the temporary file was replaced before the rename")]
    TempSwapped,
    #[error("temp_protected: the temporary file name is a protected file")]
    TempProtected,
    #[error("mode_failed: {0}")]
    ModeFailed(std::io::ErrorKind),
    #[error("write_failed: {0}")]
    WriteFailed(std::io::ErrorKind),
    #[error("sync_failed: {0}")]
    SyncFailed(std::io::ErrorKind),
    #[error("rename_failed: {0}")]
    RenameFailed(std::io::ErrorKind),
    #[error("dir_sync_failed: {0} (the new file is in place)")]
    DirSyncFailed(std::io::ErrorKind),
}


/// Why the binary could not finish: the isolation program, or a refused write of the outcome line.
#[derive(Debug, Error)]
pub enum EntryError {
    #[error("{0}")]
    Child(#[from] ChildError),
    #[error("the outcome could not be written: {0}")]
    Write(#[from] std::io::Error),
}


/// Why the service did not run: each text is fixed or names a settings field, never a value.
#[derive(Debug, Error)]
pub enum ServiceError {
    #[error("usage: ostyr-ad-export <settings.yaml>")]
    Usage,
    #[error("refused: the exporter must not run as root")]
    Root,
    #[error("program_refused: an isolation program is not trusted")]
    ProgramRefused,
    #[error("the signals could not be armed: {0}")]
    Signals(#[source] std::io::Error),
    #[error("{0}")]
    Settings(#[from] core_config::error::ConfigError),
    #[error("logging could not start")]
    Logging,
    #[error("audit_file_refused: the audit file cannot be opened: {0}")]
    Audit(#[source] core_audit::error::AuditError),
    #[error("salt_unreadable: the random salt could not be read: {0}")]
    Salt(#[source] std::io::Error),
    #[error("heartbeat_file_refused: {0}")]
    Heartbeat(#[from] crate::heartbeat::PrepareError),
    #[error("the reload thread ended badly")]
    ReloadThread,
}


/// A reload that changes a start-only setting: the text names the field, never a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum StartOnlyError {
    #[error("settings.{0} is start-only: restart the service to change it")]
    Field(&'static str),
    #[error("settings.tenants[{index}].{field} is start-only: restart the service to change it")]
    TenantField { index: usize, field: &'static str },
    #[error("settings.tenants is start-only: restart the service to add or remove a tenant")]
    TenantCount,
}
