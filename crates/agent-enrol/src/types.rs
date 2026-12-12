pub type FillFn = fn(&mut [u8]) -> Result<(), getrandom::Error>;


/// The clock of one enrolment; a test injects a fixed one.
pub type NowFn = fn() -> time::OffsetDateTime;


/// Opens the issue command's audit log through the checked open; a test injects one that loses a creation race.
pub type OpenFn = fn(&std::path::Path) -> Result<std::fs::File, crate::error::CliError>;


/// Appends one declared record; a test injects one that fails or looks at the lock.
pub type AppendFn<Audit> =
    fn(&core_audit::log::AuditLog<Audit>, core_audit::model::NewEntry, &[&str]) -> Result<core_audit::model::Record, core_audit::error::AuditError>;


/// Builds the multi-thread runtime of the binary for a worker count; a test injects a refusing one.
pub type RuntimeFn = fn(usize) -> std::io::Result<tokio::runtime::Runtime>;
