pub type FillFn = fn(&mut [u8]) -> Result<(), getrandom::Error>;


/// A future that resolves when the process is told to stop; an error is the failure to wait.
pub type InterruptWait = std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<()>> + Send>>;
