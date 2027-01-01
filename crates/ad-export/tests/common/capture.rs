use std::io::{self, Write};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use tracing::Dispatch;


static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(tracing_subscriber::fmt().with_writer(io::sink).finish()));


#[derive(Clone)]
struct Capture(Arc<Mutex<Vec<u8>>>);


impl Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


pub fn captured<Output>(action: impl FnOnce() -> Output) -> (Output, String) {
    LazyLock::force(&ANCHOR);
    let store = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&store);
    let dispatch = Dispatch::new(
        tracing_subscriber::fmt()
            .with_writer(move || Capture(Arc::clone(&sink)))
            .with_ansi(false)
            .with_max_level(tracing::Level::TRACE)
            .finish(),
    );
    let output = tracing::dispatcher::with_default(&dispatch, action);
    let text = String::from_utf8_lossy(&store.lock().unwrap_or_else(PoisonError::into_inner)).into_owned();
    (output, text)
}
