#[path = "common/types.rs"]
mod types;


use core_config::thread::stop_off_runtime;
use core_config::types::StopBody;
use std::io;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use types::TestResult;


const STOP_THREAD: &str = "core-config-refused-log-test";


const EXPECTED_LINES: usize = 2;


struct SharedBuffer(Arc<Mutex<Vec<u8>>>);


impl io::Write for SharedBuffer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


pub fn refuse(_thread: &'static str, _job: Box<dyn FnOnce() + Send + 'static>) -> io::Result<JoinHandle<()>> {
    Err(io::Error::other("no thread"))
}


#[tokio::test]
async fn a_refused_stop_thread_logs_the_error_and_no_second_warn() -> TestResult {
    let captured = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&captured);
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || SharedBuffer(Arc::clone(&sink)))
        .finish();
    tracing::subscriber::set_global_default(subscriber).map_err(|error| error.to_string())?;
    let stop: StopBody = Box::new(|| true);
    assert!(stop_off_runtime(refuse, STOP_THREAD, stop).await);
    let text = String::from_utf8(captured.lock().unwrap_or_else(PoisonError::into_inner).clone())?;
    assert!(text.contains("the system refused a thread"));
    assert!(!text.contains("the stop thread was refused"));
    assert_eq!(text.lines().count(), EXPECTED_LINES);
    Ok(())
}
