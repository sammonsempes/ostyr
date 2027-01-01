#[path = "common/types.rs"]
mod types;


use agent_windows::desktop_session::session_user;
use agent_windows::desktop_switch::{read_handle, read_switch, switch_path, SwitchVerdict};
use std::error::Error;
use std::fs::File;
use std::io::{ErrorKind, Read};
use std::path::Path;
use std::sync::{Arc, LazyLock, Mutex};
use sys_windows::types::{ActiveSession, ActiveSessionError, DirAclError};
use tempfile::TempDir;
use types::TestResult;


const ERROR_MARKER: &str = "marker-in-the-read-error-7f3a";


const BYTES_MARKER: &str = "marker-in-the-file-bytes-91c2";


const ACCESS_DENIED: u32 = 5;


static ANCHOR: LazyLock<tracing::Dispatch> = LazyLock::new(|| tracing::Dispatch::new(tracing_subscriber::fmt().with_writer(std::io::sink).finish()));


struct CaptureWriter(Arc<Mutex<Vec<u8>>>);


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


struct Failing;


impl Read for Failing {
    fn read(&mut self, _buffer: &mut [u8]) -> std::io::Result<usize> {
        Err(std::io::Error::new(ErrorKind::PermissionDenied, ERROR_MARKER))
    }
}


fn open_file(path: &Path) -> Result<File, DirAclError> {
    File::open(path).map_err(|error| DirAclError::FileOpen {
        path: path.to_path_buf(),
        kind: error.kind(),
    })
}


fn open_refused(path: &Path) -> Result<File, DirAclError> {
    Err(DirAclError::UntrustedOwner {
        path: path.to_path_buf(),
        sid: ERROR_MARKER.to_string(),
    })
}


fn captured<Value>(work: impl FnOnce() -> Value) -> Result<(Value, String), Box<dyn Error>> {
    LazyLock::force(&ANCHOR);
    let buffer = Arc::new(Mutex::new(Vec::new()));
    let writer = Arc::clone(&buffer);
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || CaptureWriter(Arc::clone(&writer)))
        .finish();
    let value = tracing::subscriber::with_default(subscriber, work);
    let text = String::from_utf8_lossy(&buffer.lock().map_err(|_poisoned| "capture poisoned")?).into_owned();
    Ok((value, text))
}


fn session_chain<'a>(error: &'a (dyn Error + 'static)) -> String {
    std::iter::successors(Some(error), |cause| (*cause).source())
        .map(|cause| format!("{cause} {cause:?}"))
        .collect::<Vec<_>>()
        .join(" ")
}


fn unreadable() -> Result<ActiveSession, ActiveSessionError> {
    Err(ActiveSessionError::Unreadable {
        operation: "WTSEnumerateSessionsW",
        code: ACCESS_DENIED,
    })
}


#[test]
fn a_read_error_and_the_file_bytes_never_reach_the_log() -> TestResult {
    let (verdict, log) = captured(|| read_handle(&mut Failing))?;
    assert_eq!(verdict, SwitchVerdict::Refused);
    assert!(!log.contains(ERROR_MARKER), "{log}");
    assert!(log.contains("switch_refused"), "{log}");
    let directory = TempDir::new()?;
    std::fs::write(switch_path(directory.path()), format!("enabled: true\n{BYTES_MARKER}\n"))?;
    let (disabled, bytes_log) = captured(|| read_switch(directory.path(), open_file))?;
    assert_eq!(disabled, SwitchVerdict::Disabled);
    assert!(!bytes_log.contains(BYTES_MARKER), "{bytes_log}");
    assert!(bytes_log.contains("disabled"), "{bytes_log}");
    Ok(())
}


#[test]
fn a_judge_refusal_logs_its_variant_and_no_file_content() -> TestResult {
    let directory = TempDir::new()?;
    std::fs::write(switch_path(directory.path()), format!("enabled: true\n{BYTES_MARKER}\n"))?;
    let (verdict, log) = captured(|| read_switch(directory.path(), open_refused))?;
    assert_eq!(verdict, SwitchVerdict::Refused);
    assert!(!log.contains(BYTES_MARKER) && !log.contains(ERROR_MARKER), "{log}");
    assert!(log.contains("switch_refused") && log.contains("UntrustedOwner"), "{log}");
    Ok(())
}


#[test]
fn the_session_errors_keep_their_cause_and_carry_no_account_text() -> TestResult {
    let error = session_user(unreadable).err().ok_or("expected an error")?;
    let text = session_chain(&error);
    assert!(text.contains("WTSEnumerateSessionsW"), "{text}");
    assert!(!text.contains(ERROR_MARKER) && !text.contains(BYTES_MARKER), "{text}");
    assert!(error.source().is_some());
    Ok(())
}
