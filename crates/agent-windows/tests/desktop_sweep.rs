#[cfg(unix)]
#[path = "common/agent.rs"]
mod agent;
#[path = "common/types.rs"]
mod types;


use agent_windows::desktop_handoff::{expire_file, sweep_at_start, sweep_handoff_with, variant_name, Expiry, HandoffOps, HANDOFF_NAME, SWEEP_FN};
use agent_windows::error::HandoffError;
use agent_windows::release::RELEASE_OPENS;
use agent_windows::serve::CREATING_OPENS;
use std::cell::{Cell, RefCell};
use std::error::Error;
use std::fs::{File, OpenOptions};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::ptr::fn_addr_eq;
use std::sync::{Arc, LazyLock, Mutex};
use sys_windows::types::{DirAclError, ParsedDescriptor, ProtectedDir, UpdateFileError};
use tempfile::tempdir;
use types::TestResult;


const SYSTEM: &str = "S-1-5-18";


const ADMINISTRATORS: &str = "S-1-5-32-544";


const SID_MARKER: &str = "S-1-5-21-777-888-999-1001";


const SESSION: &str = "0123456789abcdef0123456789abcdef";


const OTHER_CODE: u32 = 1234;


const TWO_LINKS: u32 = 2;


const ONE_TIB: u64 = 1 << 40;


const SECRET_LINES: &str = "0123456789abcdef0123456789abcdef\ntoken\n00112233445566778899aabbccddeeff\n";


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


struct Plant {
    directory: PathBuf,
    judge_error: RefCell<Option<UpdateFileError>>,
    open_error: RefCell<Option<UpdateFileError>>,
    delete_error: RefCell<Option<UpdateFileError>>,
    descriptor_fails: bool,
    links: u32,
    owner: &'static str,
    deleted: Cell<bool>,
}


fn plant(directory: &Path) -> Plant {
    Plant {
        directory: directory.to_path_buf(),
        judge_error: RefCell::new(None),
        open_error: RefCell::new(None),
        delete_error: RefCell::new(None),
        descriptor_fails: false,
        links: 1,
        owner: SYSTEM,
        deleted: Cell::new(false),
    }
}


fn io_failure(error: &std::io::Error) -> UpdateFileError {
    UpdateFileError::Io {
        operation: "test",
        kind: error.kind(),
    }
}


fn run<Out>(state: &Plant, body: impl FnOnce(&HandoffOps<'_>) -> Out) -> Out {
    let path = state.directory.join(HANDOFF_NAME);
    let judge = |directory: &Path| {
        state.judge_error.take().map_or_else(
            || {
                std::env::current_exe()
                    .and_then(File::open)
                    .map(|handle| ProtectedDir {
                        path: directory.to_path_buf(),
                        handle,
                    })
                    .map_err(|error| io_failure(&error))
            },
            Err,
        )
    };
    let create = |_directory: &ProtectedDir, _name: &str| Err(UpdateFileError::Exists);
    let disposition = |_file: &File, _delete: bool| Ok(());
    let sync = |_file: &File| Ok(());
    let open_expiry = |_directory: &ProtectedDir, _name: &str| {
        state.open_error.take().map_or_else(
            || {
                OpenOptions::new().write(true).open(&path).map_err(|error| match error.kind() {
                    ErrorKind::NotFound => UpdateFileError::Absent,
                    _ => io_failure(&error),
                })
            },
            Err,
        )
    };
    let links = |_file: &File| Ok(state.links);
    let descriptor = |_file: &File| {
        if state.descriptor_fails {
            Err(DirAclError::Malformed("test"))
        } else {
            Ok(ParsedDescriptor {
                owner: state.owner.to_owned(),
                dacl: None,
            })
        }
    };
    let delete = |file: File| {
        state.deleted.set(true);
        drop(file);
        state
            .delete_error
            .take()
            .map_or_else(|| std::fs::remove_file(&path).map_err(|error| io_failure(&error)), Err)
    };
    let ops = HandoffOps {
        judge: &judge,
        create: &create,
        disposition: &disposition,
        sync: &sync,
        open_expiry: &open_expiry,
        links: &links,
        descriptor: &descriptor,
        delete: &delete,
    };
    body(&ops)
}


fn sweep(state: &Plant) -> Result<(Expiry, String), Box<dyn Error>> {
    let (swept, log) = captured(|| run(state, |ops| sweep_handoff_with(&state.directory, ops)))?;
    Ok((swept?, log))
}


fn logged_sweep(state: &Plant) -> Result<String, Box<dyn Error>> {
    let (_unit, log) = captured(|| run(state, |ops| sweep_at_start(&state.directory, ops)))?;
    Ok(log)
}


fn handoff(directory: &Path) -> PathBuf {
    directory.join(HANDOFF_NAME)
}


#[test]
fn an_empty_file_and_a_three_line_file_are_both_removed() -> TestResult {
    let directory = tempdir()?;
    let state = plant(directory.path());
    std::fs::write(handoff(directory.path()), "")?;
    assert_eq!(sweep(&state)?.0, Expiry::Removed);
    assert!(!handoff(directory.path()).exists());
    std::fs::write(handoff(directory.path()), SECRET_LINES)?;
    let log = logged_sweep(&state)?;
    assert!(!handoff(directory.path()).exists(), "{log}");
    assert!(!log.contains("token") && !log.contains(SESSION), "{log}");
    assert!(log.contains("removed"), "{log}");
    Ok(())
}


#[test]
fn an_administrators_file_is_removed_whatever_it_holds() -> TestResult {
    let directory = tempdir()?;
    let mut state = plant(directory.path());
    state.owner = ADMINISTRATORS;
    std::fs::write(handoff(directory.path()), "not even a session line")?;
    assert_eq!(sweep(&state)?.0, Expiry::Removed);
    assert!(state.deleted.get());
    Ok(())
}


fn assert_left(state: &Plant, directory: &Path, words: &[&str]) -> TestResult {
    std::fs::write(handoff(directory), SECRET_LINES)?;
    let log = logged_sweep(state)?;
    assert!(handoff(directory).exists(), "{log}");
    assert!(!state.deleted.get(), "{log}");
    words.iter().for_each(|word| assert!(log.contains(word), "{word} in {log}"));
    assert!(!log.contains(SID_MARKER) && !log.contains("token") && !log.contains("expiry"), "{log}");
    Ok(())
}


#[test]
fn a_symlink_or_reparse_point_is_left_in_place_by_variant() -> TestResult {
    let directory = tempdir()?;
    let state = plant(directory.path());
    state.open_error.replace(Some(UpdateFileError::ReparsePoint { role: "secret" }));
    assert_left(&state, directory.path(), &["Update", "ReparsePoint", "in place"])
}


#[test]
fn a_hard_link_is_left_in_place_by_variant() -> TestResult {
    let directory = tempdir()?;
    let mut state = plant(directory.path());
    state.links = TWO_LINKS;
    assert_left(&state, directory.path(), &["NotOurs"])
}


#[test]
fn a_file_owned_by_a_standard_user_is_left_in_place_by_variant() -> TestResult {
    let directory = tempdir()?;
    let mut state = plant(directory.path());
    state.owner = SID_MARKER;
    assert_left(&state, directory.path(), &["NotOurs"])
}


#[test]
fn a_junction_at_the_directory_is_left_in_place_by_variant() -> TestResult {
    let directory = tempdir()?;
    let state = plant(directory.path());
    state
        .judge_error
        .replace(Some(UpdateFileError::DirectoryRefused { reason: "reparse point" }));
    assert_left(&state, directory.path(), &["Update", "DirectoryRefused"])
}


#[test]
fn an_entry_marked_for_deletion_is_a_named_refusal() -> TestResult {
    let directory = tempdir()?;
    let state = plant(directory.path());
    state.open_error.replace(Some(UpdateFileError::AccessDenied));
    assert_left(&state, directory.path(), &["Refused"])
}


#[test]
fn an_unreadable_descriptor_and_a_failed_delete_are_named_refusals() -> TestResult {
    let directory = tempdir()?;
    let mut state = plant(directory.path());
    state.descriptor_fails = true;
    assert_left(&state, directory.path(), &["Descriptor"])?;
    let failing = plant(directory.path());
    failing.delete_error.replace(Some(UpdateFileError::Windows {
        operation: "test",
        code: OTHER_CODE,
    }));
    let log = logged_sweep_with_file(&failing, directory.path())?;
    assert!(log.contains("Update") && log.contains("Windows"), "{log}");
    assert!(handoff(directory.path()).exists(), "{log}");
    Ok(())
}


fn logged_sweep_with_file(state: &Plant, directory: &Path) -> Result<String, Box<dyn Error>> {
    std::fs::write(handoff(directory), SECRET_LINES)?;
    logged_sweep(state)
}


#[test]
fn a_held_file_is_skipped_and_named() -> TestResult {
    let directory = tempdir()?;
    let state = plant(directory.path());
    state.open_error.replace(Some(UpdateFileError::InUse));
    let log = logged_sweep_with_file(&state, directory.path())?;
    assert!(log.contains("held open"), "{log}");
    assert!(handoff(directory.path()).exists());
    Ok(())
}


#[test]
fn an_absent_file_or_directory_is_silent() -> TestResult {
    let directory = tempdir()?;
    let state = plant(directory.path());
    let (absent, log) = captured(|| run(&state, |ops| sweep_handoff_with(&state.directory, ops)))?;
    assert_eq!(absent?, Expiry::Absent);
    assert!(log.is_empty(), "{log}");
    let missing = plant(directory.path());
    missing.judge_error.replace(Some(UpdateFileError::Io {
        operation: "test",
        kind: ErrorKind::NotFound,
    }));
    let silent = logged_sweep(&missing)?;
    assert!(silent.is_empty(), "{silent}");
    let quiet = logged_sweep(&state)?;
    assert!(quiet.is_empty(), "{quiet}");
    Ok(())
}


#[cfg(windows)]
const FSUTIL_PATH: &str = "C:\\Windows\\System32\\fsutil.exe";


#[cfg(windows)]
fn mark_sparse(path: &Path) -> TestResult {
    let status = std::process::Command::new(FSUTIL_PATH)
        .args(["sparse", "setflag"])
        .arg(path)
        .stdin(std::process::Stdio::null())
        .status()?;
    assert!(status.success(), "fsutil sparse setflag failed: {status}");
    Ok(())
}


#[cfg(not(windows))]
fn mark_sparse(_path: &Path) -> TestResult {
    Ok(())
}


#[test]
fn a_sparse_file_is_never_read() -> TestResult {
    let directory = tempdir()?;
    let state = plant(directory.path());
    let path = handoff(directory.path());
    drop(File::create(&path)?);
    mark_sparse(&path)?;
    let file = OpenOptions::new().write(true).open(&path)?;
    file.set_len(ONE_TIB)?;
    drop(file);
    assert_eq!(sweep(&state)?.0, Expiry::Removed);
    Ok(())
}


#[test]
fn the_variant_name_is_the_leading_identifier_only() -> TestResult {
    assert_eq!(variant_name(&HandoffError::NotOurs), "NotOurs");
    assert_eq!(variant_name(&HandoffError::Io(ErrorKind::NotFound)), "Io");
    assert_eq!(variant_name(&DirAclError::InvalidSid("x")), "InvalidSid");
    assert_eq!(
        variant_name(&DirAclError::UntrustedOwner {
            path: PathBuf::from("a"),
            sid: SID_MARKER.into()
        }),
        "UntrustedOwner"
    );
    Ok(())
}


#[test]
fn the_production_start_calls_the_sweep() -> TestResult {
    assert!(fn_addr_eq(CREATING_OPENS.sweep, SWEEP_FN));
    assert!(fn_addr_eq(RELEASE_OPENS.sweep, SWEEP_FN));
    Ok(())
}


#[cfg(unix)]
mod start {
    use super::*;
    use agent_channel::spool_dirs::accept_any_entries;
    use agent_windows::agent_file::platform_openers;
    use agent_windows::lock::lock_path;
    use agent_windows::serve::{start_site_opening, SiteOpens};
    use agent_windows::update_install::{open_current_image, HeldImage};
    use std::os::unix::fs::PermissionsExt;
    use sys_windows::types::ServiceError;

    const OWNER_ONLY: u32 = 0o700;

    const PROBE: &str = "sweep-probe";

    const OLD_FILE: &str = "settings.yaml";

    fn probe_the_lock(state_dir: &Path) {
        let verdict = File::options()
            .read(true)
            .write(true)
            .open(lock_path(state_dir))
            .map_or("no lock file", |other| if other.try_lock().is_err() { "locked" } else { "free" });
        if let Err(error) = std::fs::write(state_dir.join(PROBE), verdict) {
            tracing::warn!(kind = ?error.kind(), "probe not written");
        }
    }

    fn held_directory(path: &Path) -> Result<ProtectedDir, ServiceError> {
        File::open(path)
            .map(|handle| ProtectedDir {
                path: path.to_path_buf(),
                handle,
            })
            .map_err(|_failure| ServiceError::NotElevated)
    }

    fn image() -> std::io::Result<HeldImage> {
        open_current_image()
    }

    #[test]
    fn the_start_sweeps_under_the_agent_lock() -> TestResult {
        let root = tempdir()?;
        let state = root.path().join("state");
        let spool_dir = root.path().join("spool");
        [&state, &spool_dir].iter().try_for_each(|directory| {
            std::fs::create_dir(directory)?;
            std::fs::set_permissions(directory, std::fs::Permissions::from_mode(OWNER_ONLY))
        })?;
        std::fs::write(state.join(OLD_FILE), "audit_file: audit-log\n")?;
        agent::install_agent_file(&state, &spool_dir.join("spool"))?;
        let program = root.path().join("program").join("ostyr-agent-windows.exe");
        let leaked: &'static str = Box::leak(program.to_string_lossy().into_owned().into_boxed_str());
        let opens = SiteOpens {
            image,
            protect: held_directory,
            program: leaked,
            sweep: probe_the_lock,
            ..CREATING_OPENS
        };
        let started = start_site_opening(&state, &spool_dir.join("spool"), accept_any_entries, (&platform_openers(), &opens))?;
        assert_eq!(std::fs::read_to_string(state.join(PROBE))?, "locked");
        drop(started);
        Ok(())
    }
}


#[test]
fn a_not_ours_refusal_of_the_expiry_logs_no_expiry_refused_line() -> TestResult {
    let directory = tempdir()?;
    let mut state = plant(directory.path());
    state.links = TWO_LINKS;
    std::fs::write(handoff(directory.path()), SECRET_LINES)?;
    let file = OpenOptions::new().read(true).open(handoff(directory.path()))?;
    let (refused, log) = captured(|| run(&state, |ops| expire_file(file, SESSION, ops)))?;
    assert!(matches!(refused, Err(HandoffError::NotOurs)), "{log}");
    assert!(!log.contains("expiry refused"), "{log}");
    Ok(())
}
