use std::io::{self, Write};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use tracing::dispatcher::with_default;
use tracing::Dispatch;


static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(tracing_subscriber::fmt().with_writer(io::sink).finish()));


pub struct Capture(pub Arc<Mutex<Vec<u8>>>);


impl Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


/// Registers the permanent anchor: call it first in every test that can reach a `tracing` callsite, so no callsite caches "never".
pub fn anchor() {
    LazyLock::force(&ANCHOR);
}


/// Runs `work` with a dispatcher that keeps every line this thread logs; the permanent anchor is forced first.
pub fn captured<Output>(work: impl FnOnce() -> Output) -> (Output, String) {
    anchor();
    let sink = Arc::new(Mutex::new(Vec::new()));
    let writer = Arc::clone(&sink);
    let dispatch = Dispatch::new(
        tracing_subscriber::fmt()
            .with_writer(move || Capture(Arc::clone(&writer)))
            .with_ansi(false)
            .finish(),
    );
    let output = with_default(&dispatch, work);
    let text = String::from_utf8_lossy(&sink.lock().unwrap_or_else(PoisonError::into_inner)).into_owned();
    (output, text)
}
