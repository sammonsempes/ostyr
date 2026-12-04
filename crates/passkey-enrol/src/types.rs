pub type FillFn = fn(&mut [u8]) -> Result<(), getrandom::Error>;


/// A future that resolves when the process is told to stop; an error is the failure to wait.
pub type InterruptWait = std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<()>> + Send>>;


/// Builds the Zitadel transport from the start settings (the real one reads `ca_file`); a test injects a function pointer of its own.
pub type HttpBuilder = fn(&crate::settings::EnrolSettings) -> Result<core_api::types::ZitadelHttpFn, crate::error::ServeError>;
