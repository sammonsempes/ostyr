use crate::types::Captured;
use std::io::Write;
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use tracing::Dispatch;
use tracing_subscriber::fmt::writer::BoxMakeWriter;


pub static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(tracing_subscriber::fmt().with_writer(std::io::sink).finish()));


pub struct Sink(pub Captured);


impl Write for Sink {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}


pub fn capture() -> (Dispatch, Captured) {
    capture_at(tracing::Level::INFO)
}


pub fn capture_debug() -> (Dispatch, Captured) {
    capture_at(tracing::Level::DEBUG)
}


pub fn capture_at(level: tracing::Level) -> (Dispatch, Captured) {
    LazyLock::force(&ANCHOR);
    let captured: Captured = Arc::new(Mutex::new(Vec::new()));
    let writer = Arc::clone(&captured);
    let dispatch = Dispatch::new(
        tracing_subscriber::fmt()
            .with_max_level(level)
            .with_writer(BoxMakeWriter::new(move || Sink(Arc::clone(&writer))))
            .finish(),
    );
    (dispatch, captured)
}


pub fn text_of(captured: &Captured) -> String {
    String::from_utf8_lossy(&captured.lock().unwrap_or_else(PoisonError::into_inner)).into_owned()
}
