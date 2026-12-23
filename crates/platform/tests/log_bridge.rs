//! The `log` bridge of the service, in its own process: a logger is installed once per process.

use alerts::backend::LOG_IGNORED_CRATE;
use core_api::server::new_listener;
use log::{Level, Record};
use platform::serve::run_on;
use std::error::Error;
use std::fs;
use std::io::{self, Write};
use std::sync::{Arc, Mutex, PoisonError};
use tempfile::tempdir;
use tracing::Dispatch;
use tracing_subscriber::fmt::writer::BoxMakeWriter;


const MARKER: &str = "peer-bytes-marker";


const CONTROL: &str = "another_crate";


/// `log` is built with `max_level_debug`: `trace` records do not exist in this binary.
const LEVELS: [Level; 4] = [Level::Error, Level::Warn, Level::Info, Level::Debug];


const SILENT: [&str; 6] = [
    LOG_IGNORED_CRATE,
    "tungstenite",
    "tungstenite::protocol",
    "tungstenite::protocol::frame",
    "tokio_tungstenite",
    "tokio_tungstenite::compat",
];


struct Sink(Arc<Mutex<Vec<u8>>>);


impl Write for Sink {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


fn emit(target: &str) {
    for level in LEVELS {
        log::logger().log(&Record::builder().level(level).target(target).args(format_args!("{MARKER}")).build());
    }
}


/// Runs the real start of the service up to the settings it cannot read, which is after the bridge.
#[tokio::test]
async fn no_tungstenite_record_reaches_the_log() -> Result<(), Box<dyn Error>> {
    let dir = tempdir()?;
    let module_file = dir.path().join("platform.yaml");
    let missing = dir.path().join("missing.yaml");
    fs::write(
        &module_file,
        format!(
            "name: platform\nversion: \"1\"\ntenant: acme\nlisten: \"127.0.0.1:0\"\nsettings:\n  modules: \"alerts\"\n  pg_settings: {}\n",
            missing.display()
        ),
    )?;
    let refused = run_on(&[module_file.display().to_string()], new_listener()).await;
    assert!(refused.is_err());
    let buffer = Arc::new(Mutex::new(Vec::new()));
    let writer = Arc::clone(&buffer);
    let dispatch = Dispatch::new(
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(BoxMakeWriter::new(move || Sink(Arc::clone(&writer))))
            .finish(),
    );
    let _guard = tracing::dispatcher::set_default(&dispatch);
    SILENT.iter().for_each(|target| emit(target));
    let silent = buffer.lock().map_err(|_poisoned| "poisoned")?.len();
    assert_eq!(silent, 0, "a record of a silenced target went through");
    emit(CONTROL);
    let text = String::from_utf8(buffer.lock().map_err(|_poisoned| "poisoned")?.clone())?;
    assert_eq!(text.matches(MARKER).count(), LEVELS.len(), "{text}");
    Ok(())
}
