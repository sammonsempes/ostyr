use crate::support::{captured_logs_at, scoped_logging};
use crate::types::TestResult;
use agent_linux::cursor::open_state_directory;
use agent_linux::deploy_state::{
    create_deploy_state, deploy_state_text, forget_deploy_state, not_placed, open_staged, parse_deploy_state, read_deploy_state, DeployState,
    DEPLOY_STAGED_FILE, DEPLOY_STATE_FILE, MAX_DEPLOY_STATE_BYTES,
};
use agent_linux::error::SourceError;
use agent_linux::model::StateDir;
use rustix::io::{fcntl_getfd, FdFlags};
use std::fs::{self, OpenOptions};
use std::io::ErrorKind;
use std::os::unix::fs::{symlink, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use tempfile::tempdir;


const LINE: &str = "41 sensitive 1800000000 tree 2.1.1-2 1.8.0-1\n";


const SEQUENCE: u64 = 41;


const ISSUED_AT: u64 = 1_800_000_000;


const GROUP_READABLE: u32 = 0o640;


const PRIVATE_MODE: u32 = 0o600;


const MODE_BITS: u32 = 0o777;


const LONGEST_NAME: usize = 64;


const LONGEST_LINE: usize = 247;


fn state() -> DeployState {
    DeployState {
        sequence: SEQUENCE,
        issued_at: ISSUED_AT,
        package: "tree".to_owned(),
        version: "2.1.1-2".to_owned(),
        previous: Some("1.8.0-1".to_owned()),
    }
}


/// The directory reached through a handle that opens names but cannot be flushed.
fn unflushable(directory: &Path) -> std::io::Result<StateDir> {
    let handle = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_DIRECTORY)
        .open(directory)?;
    Ok(StateDir { handle })
}


#[test]
fn the_line_holds_every_field_and_is_read_back_the_same() -> TestResult {
    assert_eq!(deploy_state_text(&state()), LINE);
    assert_eq!(parse_deploy_state(LINE), Some(state()));
    let first = DeployState { previous: None, ..state() };
    assert_eq!(deploy_state_text(&first), "41 sensitive 1800000000 tree 2.1.1-2 -\n");
    assert_eq!(parse_deploy_state(&deploy_state_text(&first)), Some(first));
    let longest = DeployState {
        sequence: u64::MAX,
        issued_at: u64::MAX,
        package: "a".repeat(LONGEST_NAME),
        version: "1".repeat(LONGEST_NAME),
        previous: Some("2".repeat(LONGEST_NAME)),
    };
    let text = deploy_state_text(&longest);
    assert_eq!(text.len(), LONGEST_LINE);
    assert!(text.len() < MAX_DEPLOY_STATE_BYTES);
    assert_eq!(parse_deploy_state(&text), Some(longest));
    Ok(())
}


#[test]
fn a_line_with_any_field_out_of_its_grammar_is_refused() -> TestResult {
    for text in [
        "",
        "\n",
        "41 sensitive 1800000000 tree 2.1.1-2\n",
        "41 sensitive 1800000000 tree 2.1.1-2 1.8.0-1 x\n",
        "41 sensitive 1800000000 tree 2.1.1-2 1.8.0-1",
        "41 sensitive 1800000000 tree 2.1.1-2 1.8.0-1\n\n",
        "41  sensitive 1800000000 tree 2.1.1-2 1.8.0-1\n",
        "41 routine 1800000000 tree 2.1.1-2 1.8.0-1\n",
        "x sensitive 1800000000 tree 2.1.1-2 1.8.0-1\n",
        "041 sensitive 1800000000 tree 2.1.1-2 1.8.0-1\n",
        "+41 sensitive 1800000000 tree 2.1.1-2 1.8.0-1\n",
        "18446744073709551616 sensitive 1800000000 tree 2.1.1-2 1.8.0-1\n",
        "41 sensitive x tree 2.1.1-2 1.8.0-1\n",
        "41 sensitive 1800000000 Tree 2.1.1-2 1.8.0-1\n",
        "41 sensitive 1800000000 tree latest 1.8.0-1\n",
        "41 sensitive 1800000000 tree 2.1.1-2 --\n",
    ] {
        assert_eq!(parse_deploy_state(text), None, "{text}");
    }
    Ok(())
}


#[test]
fn the_file_is_private_created_once_and_never_replaced() -> TestResult {
    let _logging = scoped_logging();
    let dir = tempdir()?;
    let directory = open_state_directory(dir.path())?;
    let victim = dir.path().join("victim");
    fs::write(&victim, "kept")?;
    symlink(&victim, dir.path().join(DEPLOY_STAGED_FILE))?;
    let created = AtomicBool::new(false);
    assert_eq!(create_deploy_state(&directory, &state(), &created), Ok(()));
    assert!(created.load(Ordering::SeqCst));
    let path = dir.path().join(DEPLOY_STATE_FILE);
    assert_eq!(fs::read_to_string(&path)?, LINE);
    assert_eq!(fs::symlink_metadata(&path)?.permissions().mode() & MODE_BITS, PRIVATE_MODE);
    assert_eq!(fs::read_to_string(&victim)?, "kept");
    assert_eq!(read_deploy_state(&directory)?, Some(state()));
    let later = DeployState {
        sequence: SEQUENCE + 1,
        ..state()
    };
    let again = AtomicBool::new(false);
    assert_eq!(create_deploy_state(&directory, &later, &again), Err("state_pending"));
    assert!(!again.load(Ordering::SeqCst));
    assert_eq!(fs::read_to_string(&path)?, LINE);
    assert!(!dir.path().join(DEPLOY_STAGED_FILE).exists());
    fs::remove_file(&path)?;
    symlink(&victim, &path)?;
    assert_eq!(create_deploy_state(&directory, &later, &again), Err("state_pending"));
    assert_eq!(fs::read_to_string(&victim)?, "kept");
    forget_deploy_state(&directory);
    assert!(fs::symlink_metadata(&path).is_err());
    assert_eq!(fs::read_to_string(&victim)?, "kept");
    assert_eq!(read_deploy_state(&directory)?, None);
    Ok(())
}


#[test]
fn a_file_whose_name_was_not_flushed_is_unwritable_but_belongs_to_the_run() -> TestResult {
    let dir = tempdir()?;
    let directory = unflushable(dir.path())?;
    let created = AtomicBool::new(false);
    let logs = captured_logs_at(tracing::Level::INFO, || {
        assert_eq!(create_deploy_state(&directory, &state(), &created), Err("state_unwritable"));
    })?;
    assert!(logs.contains("deploy state not written"));
    assert!(created.load(Ordering::SeqCst));
    let ended = captured_logs_at(tracing::Level::INFO, || forget_deploy_state(&directory))?;
    assert!(ended.contains("deploy state not deleted"));
    assert!(!dir.path().join(DEPLOY_STATE_FILE).exists());
    Ok(())
}


#[test]
fn the_staged_file_is_new_and_no_child_inherits_it() -> TestResult {
    let dir = tempdir()?;
    let directory = open_state_directory(dir.path())?;
    let staged = open_staged(&directory)?;
    assert!(fcntl_getfd(&staged)?.contains(FdFlags::CLOEXEC));
    let refused = open_staged(&directory).map(|_file| ()).map_err(|error| error.kind());
    assert_eq!(refused, Err(ErrorKind::AlreadyExists));
    Ok(())
}


#[test]
fn only_a_name_already_taken_is_the_file_of_another_run() -> TestResult {
    let _logging = scoped_logging();
    assert_eq!(not_placed(ErrorKind::AlreadyExists.into()), "state_pending");
    assert_eq!(not_placed(ErrorKind::StorageFull.into()), "state_unwritable");
    Ok(())
}


#[test]
fn a_directory_that_is_gone_is_unwritable_and_nothing_is_claimed() -> TestResult {
    let _logging = scoped_logging();
    let dir = tempdir()?;
    let directory = open_state_directory(dir.path())?;
    dir.close()?;
    let created = AtomicBool::new(false);
    assert_eq!(create_deploy_state(&directory, &state(), &created), Err("state_unwritable"));
    assert!(!created.load(Ordering::SeqCst));
    Ok(())
}


#[test]
fn a_file_the_agent_did_not_write_is_never_read_as_a_state() -> TestResult {
    let dir = tempdir()?;
    let directory = open_state_directory(dir.path())?;
    let path = dir.path().join(DEPLOY_STATE_FILE);
    fs::write(&path, LINE)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(GROUP_READABLE))?;
    assert!(matches!(read_deploy_state(&directory), Err(SourceError::DeployState(_))));
    fs::set_permissions(&path, fs::Permissions::from_mode(PRIVATE_MODE))?;
    assert_eq!(read_deploy_state(&directory)?, Some(state()));
    fs::write(&path, "garbage\n")?;
    let refused = read_deploy_state(&directory).err().ok_or("garbage was read")?;
    assert!(matches!(refused, SourceError::DeployState(_)));
    assert!(!refused.to_string().contains("garbage"));
    fs::write(&path, format!("{LINE}{}", " ".repeat(MAX_DEPLOY_STATE_BYTES)))?;
    assert!(matches!(read_deploy_state(&directory), Err(SourceError::DeployState(_))));
    fs::remove_file(&path)?;
    let real = dir.path().join("real");
    fs::write(&real, LINE)?;
    fs::set_permissions(&real, fs::Permissions::from_mode(PRIVATE_MODE))?;
    symlink(&real, &path)?;
    assert!(matches!(read_deploy_state(&directory), Err(SourceError::Io(_))));
    fs::remove_file(&path)?;
    fs::create_dir(&path)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(PRIVATE_MODE))?;
    assert!(matches!(read_deploy_state(&directory), Err(SourceError::DeployState(_))));
    Ok(())
}
