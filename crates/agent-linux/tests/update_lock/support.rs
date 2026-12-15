use std::error::Error;
use std::fs;
use std::path::Path;


pub static ANCHOR: std::sync::LazyLock<tracing::Dispatch> =
    std::sync::LazyLock::new(|| tracing::Dispatch::new(tracing_subscriber::fmt().with_writer(std::io::sink).finish()));


pub struct CaptureWriter(pub std::sync::Arc<std::sync::Mutex<Vec<u8>>>);


impl std::io::Write for CaptureWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .map_err(|_poisoned| std::io::Error::other("capture poisoned"))
            .map(|mut held| {
                held.extend_from_slice(bytes);
                bytes.len()
            })
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}


pub fn scoped_logging() -> tracing::subscriber::DefaultGuard {
    std::sync::LazyLock::force(&ANCHOR);
    tracing::subscriber::set_default(tracing_subscriber::fmt().with_writer(std::io::sink).finish())
}


pub fn lines(path: &Path) -> Result<Vec<String>, Box<dyn Error>> {
    Ok(fs::read_to_string(path)?.lines().map(str::to_owned).collect())
}
