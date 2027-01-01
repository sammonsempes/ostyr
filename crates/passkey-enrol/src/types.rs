pub type FillFn = fn(&mut [u8]) -> Result<(), getrandom::Error>;


/// A future that resolves when the process is told to stop; an error is the failure to wait.
pub type InterruptWait = std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<()>> + Send>>;


/// Builds the Zitadel transport from the start settings (the real one reads `ca_file`); a test injects a function pointer of its own.
pub type HttpBuilder = fn(&crate::settings::EnrolSettings) -> Result<core_api::types::ZitadelHttpFn, crate::error::ServeError>;


/// One pause between two self-checks; a test injects one that returns at once.
pub type WaitFn = fn(std::time::Duration) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>;


/// Appends the audit record of a self-check transition: the reason word, the recorded user id and the outcome.
pub type SelfAuditFn<'a> = &'a (dyn Fn(&str, &str, core_audit::model::Outcome) -> Result<(), core_audit::error::AuditError> + Sync);


/// The blocking part of a check, injectable so a test can make it fail or panic.
pub type CheckFn = fn(&crate::serve::Runtime) -> Result<crate::drift::CheckOutcome, core_config::error::ConfigError>;


/// Appends one audit record with its declared parameter keys; a test injects one that fails.
pub type AppendFn = fn(
    &core_audit::log::AuditLog<std::fs::File>,
    core_audit::model::NewEntry,
    &[&str],
) -> Result<core_audit::model::Record, core_audit::error::AuditError>;


/// Opens the CLI audit log through the checked open; a test injects one that loses a creation race.
pub type OpenFn = fn(&std::path::Path) -> Result<std::fs::File, crate::error::CliError>;


/// Takes one snapshot of the live enrol settings.
pub type SnapshotFn = fn(&crate::serve::Runtime) -> Result<crate::serve::Snapshot, core_config::error::ConfigError>;


/// Returns the 65-byte uncompressed public point of a fresh P-256 key whose private half is already dropped; a test injects a fixed one.
pub type PublicKeyFn = fn() -> Result<[u8; crate::limits::POINT_BYTES], crate::error::CliError>;


/// Builds the multi-thread runtime for a worker count; production passes the core-config checked builder, a test one that refuses.
pub type RuntimeFn = fn(usize) -> std::io::Result<tokio::runtime::Runtime>;


/// The key that signs the codes; its `Debug` names the algorithm only.
pub type CodeKey = ring::hmac::Key;


/// Reads the key file bytes in force at the call: the live key of the service.
pub type StoreKeyFn<'a> = &'a (dyn Fn() -> std::sync::Arc<secrecy::SecretSlice<u8>> + Sync);
