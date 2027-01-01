#![cfg(unix)]


#[path = "common/types.rs"]
mod types;


use dhcp_kea::serve::install_logging;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::sync::{Arc, LazyLock};
use types::TestResult;


static CAPTURE: LazyLock<Option<Arc<File>>> = LazyLock::new(|| {
    tempfile::tempfile()
        .inspect_err(|error| tracing::error!(%error, "no capture file"))
        .ok()
        .map(Arc::new)
});


struct Shared(Option<Arc<File>>);


impl Write for Shared {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        let mut file: &File = self.0.as_deref().ok_or_else(|| std::io::Error::other("no capture"))?;
        file.write(buffer)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        let mut file: &File = self.0.as_deref().ok_or_else(|| std::io::Error::other("no capture"))?;
        file.flush()
    }
}


fn capture_writer() -> Box<dyn Write> {
    Box::new(Shared(CAPTURE.clone()))
}


#[test]
fn the_binary_subscriber_drops_async_nats_events_and_keeps_the_service_ones() -> TestResult {
    assert!(install_logging(capture_writer, Some("=[")).is_err());
    install_logging(capture_writer, None)?;
    tracing::error!(target: "async_nats::connector", "PEERMARKER expected INFO, got different operation");
    tracing::info!(target: "dhcp_kea::serve", "SERVICEMARKER round done");
    assert!(install_logging(capture_writer, None).is_err());
    let mut file: &File = CAPTURE.as_deref().ok_or("no capture")?;
    file.seek(SeekFrom::Start(0))?;
    let mut logged = String::new();
    file.read_to_string(&mut logged)?;
    assert!(!logged.contains("PEERMARKER"), "{logged}");
    assert!(logged.contains("SERVICEMARKER"), "{logged}");
    Ok(())
}


#[test]
fn run_installs_the_binary_subscriber_and_no_plain_one() -> TestResult {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/serve.rs"))?;
    assert!(text.contains("install_logging(production_writer, "));
    assert!(!text.contains("tracing_subscriber::fmt()"));
    Ok(())
}
