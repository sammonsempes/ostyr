#![cfg(unix)]

#[path = "retro_cursor/types.rs"]
mod types;


use detection::serve::{note_signal, register_stop};
use signal_hook::low_level::raise;
use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;
use tracing::Dispatch;
use tracing_subscriber::fmt::writer::BoxMakeWriter;
use types::TestResult;


const FIRST: &str = "stop requested";


const SECOND: &str = "a stop is already in progress";


const RAISED: i32 = signal_hook::consts::SIGUSR2;


const POLLS: usize = 6_000;


const POLL: Duration = Duration::from_millis(10);


static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(tracing_subscriber::fmt().with_writer(io::sink).finish()));


#[derive(Clone)]
struct Capture(Arc<Mutex<Vec<u8>>>);


impl Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().map_err(|_| io::Error::other("poisoned"))?.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


#[test]
fn the_first_signal_raises_the_flag_and_a_second_one_is_logged_and_changes_nothing() -> TestResult {
    LazyLock::force(&ANCHOR);
    let captured = Arc::new(Mutex::new(Vec::new()));
    let sink = Capture(Arc::clone(&captured));
    let dispatch = Dispatch::new(
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(BoxMakeWriter::new(move || sink.clone()))
            .finish(),
    );
    let stop = AtomicBool::new(false);
    tracing::dispatcher::with_default(&dispatch, || {
        note_signal(&stop, RAISED);
        note_signal(&stop, RAISED);
    });
    assert!(stop.load(Ordering::SeqCst));
    let text = String::from_utf8(captured.lock().map_err(|_| "poisoned")?.clone())?;
    assert_eq!(text.matches(FIRST).count(), 1);
    assert_eq!(text.matches(SECOND).count(), 1);
    Ok(())
}


#[test]
fn a_real_signal_raises_the_flag_through_the_registered_handler() -> TestResult {
    let stop = register_stop(&[RAISED])?;
    assert!(!stop.load(Ordering::SeqCst));
    raise(RAISED)?;
    let seen = (0..POLLS).any(|_| {
        stop.load(Ordering::SeqCst) || {
            std::thread::sleep(POLL);
            false
        }
    });
    assert!(seen);
    Ok(())
}
