#![cfg(unix)]

#[path = "retro_cursor/types.rs"]
mod types;


use detection::error::CursorError;
use detection::retro_cursor::{upsert_entry, CursorEntry, RetroCursors};
use detection::retro_cursor_file::{
    load_cursors_at, new_name, remove_stale, rename_at, save_cursors_at, save_cursors_with, sync_dir_at, CURSOR_FILE, NEW_FILE_MODE,
};
use detection::state_dir::open_state_dir;
use std::fs::{self, File};
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{symlink, PermissionsExt};
use tempfile::tempdir;
use types::TestResult;


const MODE_MASK: u32 = 0o777;


const MODE_OPEN: u32 = 0o666;


const NEXT: i64 = 1_793_664_000;


const STEP: i64 = 600;


const MAX_ENTRIES: usize = 8;


const FULL_DEVICE: &str = "/dev/full";


const VICTIM_TEXT: &str = "victim";


fn entry(tenant: &str, next: i64) -> CursorEntry {
    CursorEntry {
        tenant: tenant.to_owned(),
        fingerprint: "aa".to_owned(),
        next,
        step: STEP,
    }
}


fn sample() -> RetroCursors {
    RetroCursors {
        entries: vec![entry("t-one", NEXT), entry("t-two", NEXT + 1)],
    }
}


fn sync_ok(_file: &File) -> io::Result<()> {
    Ok(())
}


fn sync_fails(_file: &File) -> io::Result<()> {
    Err(io::Error::other("sync"))
}


fn rename_fails(_dir: &OwnedFd, _from: &str, _to: &str) -> io::Result<()> {
    Err(io::Error::other("rename"))
}


fn dir_fails(_dir: &OwnedFd) -> io::Result<()> {
    Err(io::Error::other("directory"))
}


#[test]
fn a_saved_document_loads_back_owner_only_and_a_missing_file_is_no_cursor_yet() -> TestResult {
    let directory = tempdir()?;
    let handle = open_state_dir(&directory.path().join("state"))?;
    assert_eq!(load_cursors_at(&handle, CURSOR_FILE, MAX_ENTRIES)?, RetroCursors::default());
    save_cursors_at(&handle, CURSOR_FILE, &sample())?;
    assert_eq!(load_cursors_at(&handle, CURSOR_FILE, MAX_ENTRIES)?, sample());
    let path = directory.path().join("state").join(CURSOR_FILE);
    assert!(!directory.path().join("state").join(new_name(CURSOR_FILE)).exists());
    assert_eq!(fs::metadata(path)?.permissions().mode() & MODE_MASK, NEW_FILE_MODE);
    Ok(())
}


#[test]
fn a_link_planted_at_the_new_name_is_replaced_never_followed() -> TestResult {
    let directory = tempdir()?;
    let handle = open_state_dir(&directory.path().join("state"))?;
    let victim = directory.path().join("victim.txt");
    fs::write(&victim, VICTIM_TEXT)?;
    symlink(&victim, directory.path().join("state").join(new_name(CURSOR_FILE)))?;
    save_cursors_at(&handle, CURSOR_FILE, &sample())?;
    assert_eq!(fs::read_to_string(&victim)?, VICTIM_TEXT);
    assert_eq!(load_cursors_at(&handle, CURSOR_FILE, MAX_ENTRIES)?, sample());
    Ok(())
}


#[test]
fn a_device_linked_at_the_new_name_is_never_written() -> TestResult {
    let directory = tempdir()?;
    let handle = open_state_dir(&directory.path().join("state"))?;
    symlink(FULL_DEVICE, directory.path().join("state").join(new_name(CURSOR_FILE)))?;
    save_cursors_at(&handle, CURSOR_FILE, &sample())?;
    assert_eq!(load_cursors_at(&handle, CURSOR_FILE, MAX_ENTRIES)?, sample());
    Ok(())
}


#[test]
fn a_stale_new_file_keeps_no_mode_and_a_directory_in_its_place_is_an_error() -> TestResult {
    let directory = tempdir()?;
    let handle = open_state_dir(&directory.path().join("state"))?;
    let stale = directory.path().join("state").join(new_name(CURSOR_FILE));
    fs::write(&stale, "stale")?;
    fs::set_permissions(&stale, fs::Permissions::from_mode(MODE_OPEN))?;
    save_cursors_at(&handle, CURSOR_FILE, &sample())?;
    assert_eq!(
        fs::metadata(directory.path().join("state").join(CURSOR_FILE))?.permissions().mode() & MODE_MASK,
        NEW_FILE_MODE
    );
    fs::create_dir(&stale)?;
    assert!(matches!(save_cursors_at(&handle, CURSOR_FILE, &sample()), Err(CursorError::Write(_))));
    assert!(remove_stale(&handle, "absent").is_ok());
    Ok(())
}


#[test]
fn a_directory_that_vanished_is_a_write_error() -> TestResult {
    let directory = tempdir()?;
    let state = directory.path().join("state");
    let handle = open_state_dir(&state)?;
    fs::remove_dir(&state)?;
    assert!(matches!(save_cursors_at(&handle, CURSOR_FILE, &sample()), Err(CursorError::Write(_))));
    assert!(matches!(load_cursors_at(&handle, CURSOR_FILE, MAX_ENTRIES)?, found if found == RetroCursors::default()));
    Ok(())
}


#[test]
fn every_failed_save_step_is_an_error_and_keeps_the_old_file() -> TestResult {
    let directory = tempdir()?;
    let handle = open_state_dir(&directory.path().join("state"))?;
    save_cursors_at(&handle, CURSOR_FILE, &sample())?;
    let newer = upsert_entry(&sample(), entry("t-one", NEXT + STEP));
    assert!(matches!(
        save_cursors_with(&handle, CURSOR_FILE, &newer, sync_fails, (rename_at, sync_dir_at)),
        Err(CursorError::Write(_))
    ));
    assert!(matches!(
        save_cursors_with(&handle, CURSOR_FILE, &newer, sync_ok, (rename_fails, sync_dir_at)),
        Err(CursorError::Write(_))
    ));
    assert_eq!(load_cursors_at(&handle, CURSOR_FILE, MAX_ENTRIES)?, sample());
    assert!(matches!(
        save_cursors_with(&handle, CURSOR_FILE, &newer, sync_ok, (rename_at, dir_fails)),
        Err(CursorError::Write(_))
    ));
    assert_eq!(load_cursors_at(&handle, CURSOR_FILE, MAX_ENTRIES)?, newer);
    Ok(())
}


#[test]
fn a_cursor_file_that_cannot_be_trusted_is_an_error_never_an_empty_state() -> TestResult {
    let directory = tempdir()?;
    let state = directory.path().join("state");
    let handle = open_state_dir(&state)?;
    save_cursors_at(&handle, CURSOR_FILE, &sample())?;
    assert!(matches!(load_cursors_at(&handle, CURSOR_FILE, 1), Err(CursorError::TooManyEntries(1))));
    fs::write(state.join(CURSOR_FILE), "{")?;
    assert!(matches!(load_cursors_at(&handle, CURSOR_FILE, MAX_ENTRIES), Err(CursorError::Corrupt)));
    fs::remove_file(state.join(CURSOR_FILE))?;
    symlink(directory.path().join("elsewhere"), state.join(CURSOR_FILE))?;
    assert!(matches!(load_cursors_at(&handle, CURSOR_FILE, MAX_ENTRIES), Err(CursorError::Read(_))));
    Ok(())
}
