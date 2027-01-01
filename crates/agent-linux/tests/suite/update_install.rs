use crate::support::{scoped_logging, wait_for_update_lock};
use crate::types::TestResult;
use agent_linux::cursor::{open_state_dir, write_state_text};
use agent_linux::error::SourceError;
use agent_linux::model::{EndReason, StateDir};
use agent_linux::stop::{end_reason_of, request_end};
use agent_linux::update_install::{
    abandon_pending, parse_pending, read_pending, reap_install_temps, record_install, render_pending, rooted, take_update_lock,
    take_update_lock_with, write_pending, PendingMarker, BIN_DIR, INSTALL_TEMP_NAME, LOCK_FILE, MAX_PENDING_BYTES, PREVIOUS_DIR, PREVIOUS_TEMP_NAME,
    PRODUCTION_INSTALL_ROOT,
};
use agent_linux::update_stage::{open_sub, HIGHEST_FILE, PENDING_FILE, UPDATE_DIR};
use rustix::io::Errno;
use std::fs;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tempfile::{tempdir, TempDir};
use tokio::sync::Notify;


const DIR_MODE: u32 = 0o700;


const OPEN_MODE: u32 = 0o666;


const GROUP_WRITABLE: u32 = 0o777;


const MODE_MASK: u32 = 0o777;


const PRIVATE_FILE: u32 = 0o600;


const PREVIOUS_SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";


const NEW_SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";


const CREATED: u64 = 1_700_000_000;


const TWO_TEMPS: usize = 2;


const SIX_LINES: usize = 6;


const HANG_GUARD: Duration = Duration::from_secs(20);


struct Rig {
    dir: TempDir,
    state: StateDir,
    update: StateDir,
}


fn rig() -> Result<Rig, Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    fs::create_dir(dir.path().join(UPDATE_DIR))?;
    fs::set_permissions(dir.path().join(UPDATE_DIR), fs::Permissions::from_mode(DIR_MODE))?;
    let state = open_state_dir(&dir.path().join("cursor"))?;
    let update = open_sub(&state, UPDATE_DIR)?;
    Ok(Rig { dir, state, update })
}


fn update_path(rig: &Rig) -> PathBuf {
    rig.dir.path().join(UPDATE_DIR)
}


fn marker(prior: Option<&str>) -> PendingMarker {
    PendingMarker {
        version: "0.2.0".to_owned(),
        previous_sha256: PREVIOUS_SHA.to_owned(),
        new_sha256: NEW_SHA.to_owned(),
        starts: 0,
        created: CREATED,
        prior_highest: prior.map(str::to_owned),
    }
}


fn fail_pending(state: &StateDir, path: &Path, text: &str) -> Result<(), SourceError> {
    if path == Path::new(PENDING_FILE) {
        Err(SourceError::Io(std::io::Error::other("injected marker write failure")))
    } else {
        write_state_text(state, path, text)
    }
}


fn write_then_fail_highest(state: &StateDir, path: &Path, text: &str) -> Result<(), SourceError> {
    write_state_text(state, path, text)?;
    if path == Path::new(HIGHEST_FILE) {
        Err(SourceError::Io(std::io::Error::other("injected failure after the highest write")))
    } else {
        Ok(())
    }
}


fn would_block(_file: &OwnedFd) -> Result<(), Errno> {
    Err(Errno::WOULDBLOCK)
}


fn broken(_file: &OwnedFd) -> Result<(), Errno> {
    Err(Errno::IO)
}


#[test]
fn the_production_paths_and_temporary_names_are_pinned() -> TestResult {
    assert_eq!(PRODUCTION_INSTALL_ROOT, "/");
    assert_eq!(rooted(Path::new(PRODUCTION_INSTALL_ROOT), BIN_DIR), PathBuf::from("/usr/local/bin"));
    assert_eq!(
        rooted(Path::new(PRODUCTION_INSTALL_ROOT), PREVIOUS_DIR),
        PathBuf::from("/usr/local/lib/ostyr")
    );
    assert_eq!(rooted(Path::new("/fake"), BIN_DIR), PathBuf::from("/fake/usr/local/bin"));
    assert_eq!(INSTALL_TEMP_NAME, ".ostyr-agent-linux.update");
    assert_eq!(PREVIOUS_TEMP_NAME, ".ostyr-agent-linux.previous.update");
    Ok(())
}


#[test]
fn a_held_lock_is_busy_for_a_second_taker() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let held = take_update_lock(&rig.update)?;
    assert_eq!(take_update_lock(&rig.update).err(), Some("busy"));
    assert_eq!(
        fs::metadata(update_path(&rig).join(LOCK_FILE))?.permissions().mode() & MODE_MASK,
        PRIVATE_FILE
    );
    drop(held);
    Ok(())
}


#[test]
fn the_lock_refuses_by_word_a_link_a_wide_open_file_and_a_failing_flock() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let path = update_path(&rig).join(LOCK_FILE);
    assert_eq!(take_update_lock_with(&rig.update, would_block).err(), Some("busy"));
    assert_eq!(take_update_lock_with(&rig.update, broken).err(), Some("state_unreadable"));
    fs::set_permissions(&path, fs::Permissions::from_mode(OPEN_MODE))?;
    assert_eq!(take_update_lock(&rig.update).err(), Some("state_unreadable"));
    fs::remove_file(&path)?;
    symlink(rig.dir.path().join("target"), &path)?;
    assert_eq!(take_update_lock(&rig.update).err(), Some("state_unreadable"));
    Ok(())
}


#[test]
fn the_marker_is_six_lines_and_round_trips() -> TestResult {
    let text = render_pending(&marker(Some("0.1.5")));
    assert_eq!(
        text,
        format!("version 0.2.0\nprevious_sha256 {PREVIOUS_SHA}\nnew_sha256 {NEW_SHA}\nstarts 0\ncreated {CREATED}\nprior_highest 0.1.5\n")
    );
    assert_eq!(parse_pending(&text), Some(marker(Some("0.1.5"))));
    assert!(render_pending(&marker(None)).ends_with("prior_highest none\n"));
    assert_eq!(parse_pending(&render_pending(&marker(None))), Some(marker(None)));
    Ok(())
}


#[test]
fn every_deviation_from_the_marker_grammar_is_refused() -> TestResult {
    let good = render_pending(&marker(Some("0.1.5")));
    let cases = [
        good.replace("version 0.2.0", "version 0.02.0"),
        good.replace("version 0.2.0", "version 0.2"),
        good.replace(PREVIOUS_SHA, &PREVIOUS_SHA.to_uppercase()),
        good.replace(NEW_SHA, &NEW_SHA[1..]),
        good.replace("starts 0", "starts 00"),
        good.replace("starts 0", "starts +0"),
        good.replace("starts 0", "starts 4294967296"),
        good.replace("starts 0", "starts -1"),
        good.replace(&format!("created {CREATED}"), "created 18446744073709551616"),
        good.replace(&format!("created {CREATED}"), &format!("created 0{CREATED}")),
        good.replace("prior_highest 0.1.5", "prior_highest 0.2.0"),
        good.replace("prior_highest 0.1.5", "prior_highest 9.0.0"),
        good.replace("prior_highest 0.1.5", "prior_highest x"),
        good.replace("prior_highest 0.1.5", "prior_highest "),
        good.replace("prior_highest 0.1.5", "prior_highest  0.1.5"),
        good.replace('\n', "\r\n"),
        good.trim_end().to_owned(),
        format!("{good}extra 1\n"),
        format!("{good}\n"),
        good.lines().take(SIX_LINES - 1).collect::<Vec<_>>().join("\n") + "\n",
        good.lines().rev().collect::<Vec<_>>().join("\n") + "\n",
        good.replace("new_sha256", "new_sha"),
        good.replace(' ', "="),
        String::new(),
    ];
    cases.iter().for_each(|text| assert_eq!(parse_pending(text), None, "{text:?}"));
    Ok(())
}


#[test]
fn a_marker_is_read_through_the_handle_with_its_cap() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    assert_eq!(read_pending(None)?, None);
    assert_eq!(read_pending(Some(&rig.update))?, None);
    write_pending(&rig.update, &marker(None), write_state_text)?;
    assert_eq!(fs::read_to_string(update_path(&rig).join(PENDING_FILE))?, render_pending(&marker(None)));
    assert_eq!(
        fs::metadata(update_path(&rig).join(PENDING_FILE))?.permissions().mode() & MODE_MASK,
        PRIVATE_FILE
    );
    assert_eq!(read_pending(Some(&rig.update))?, Some(marker(None)));
    fs::write(update_path(&rig).join(PENDING_FILE), "garbage\n")?;
    assert_eq!(read_pending(Some(&rig.update)), Err("state_unreadable"));
    fs::write(update_path(&rig).join(PENDING_FILE), "x".repeat(MAX_PENDING_BYTES + 1))?;
    assert_eq!(read_pending(Some(&rig.update)), Err("state_unreadable"));
    fs::remove_file(update_path(&rig).join(PENDING_FILE))?;
    symlink(rig.dir.path().join("elsewhere"), update_path(&rig).join(PENDING_FILE))?;
    assert_eq!(read_pending(Some(&rig.update)), Err("state_unreadable"));
    assert_eq!(write_pending(&rig.update, &marker(None), fail_pending), Err("state_unreadable"));
    Ok(())
}


#[test]
fn recording_an_install_writes_the_marker_then_raises_highest() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    record_install(&rig.update, &marker(Some("0.1.5")), write_state_text)?;
    assert_eq!(read_pending(Some(&rig.update))?, Some(marker(Some("0.1.5"))));
    assert_eq!(fs::read_to_string(update_path(&rig).join(HIGHEST_FILE))?, "0.2.0\n");
    Ok(())
}


#[test]
fn a_marker_write_failure_leaves_no_marker_and_the_prior_highest() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    fs::write(update_path(&rig).join(HIGHEST_FILE), "0.1.5\n")?;
    assert_eq!(record_install(&rig.update, &marker(Some("0.1.5")), fail_pending), Err("state_unreadable"));
    assert!(!update_path(&rig).join(PENDING_FILE).exists());
    assert_eq!(fs::read_to_string(update_path(&rig).join(HIGHEST_FILE))?, "0.1.5\n");
    Ok(())
}


#[test]
fn a_highest_write_failure_restores_highest_and_removes_the_marker() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    fs::write(update_path(&rig).join(HIGHEST_FILE), "0.1.5\n")?;
    assert_eq!(
        record_install(&rig.update, &marker(Some("0.1.5")), write_then_fail_highest),
        Err("state_unreadable")
    );
    assert!(!update_path(&rig).join(PENDING_FILE).exists());
    assert_eq!(fs::read_to_string(update_path(&rig).join(HIGHEST_FILE))?, "0.1.5\n");
    fs::remove_file(update_path(&rig).join(HIGHEST_FILE))?;
    assert_eq!(
        record_install(&rig.update, &marker(None), write_then_fail_highest),
        Err("state_unreadable")
    );
    assert!(!update_path(&rig).join(PENDING_FILE).exists());
    assert!(!update_path(&rig).join(HIGHEST_FILE).exists());
    Ok(())
}


#[test]
fn an_undo_that_cannot_run_is_logged_and_the_first_word_is_returned() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    fs::create_dir(update_path(&rig).join(HIGHEST_FILE))?;
    assert_eq!(record_install(&rig.update, &marker(None), write_state_text), Err("state_unreadable"));
    assert_eq!(abandon_pending(&rig.update, &marker(None)), Err("state_unreadable"));
    Ok(())
}


#[test]
fn abandoning_removes_the_marker_after_restoring_highest() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    record_install(&rig.update, &marker(Some("0.1.5")), write_state_text)?;
    abandon_pending(&rig.update, &marker(Some("0.1.5")))?;
    assert!(!update_path(&rig).join(PENDING_FILE).exists());
    assert_eq!(fs::read_to_string(update_path(&rig).join(HIGHEST_FILE))?, "0.1.5\n");
    Ok(())
}


fn fake_root(rig: &Rig) -> Result<(PathBuf, PathBuf, PathBuf), Box<dyn std::error::Error>> {
    let root = rig.dir.path().join("root");
    let bin = root.join("usr/local/bin");
    let previous = root.join("usr/local/lib/ostyr");
    fs::create_dir_all(&bin)?;
    fs::create_dir_all(&previous)?;
    Ok((root, bin, previous))
}


#[test]
fn the_reaper_removes_both_temporary_files_whatever_the_marker_says() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let (root, bin, previous) = fake_root(&rig)?;
    write_pending(&rig.update, &marker(None), write_state_text)?;
    fs::write(bin.join(INSTALL_TEMP_NAME), "a")?;
    fs::write(previous.join(PREVIOUS_TEMP_NAME), "b")?;
    fs::write(bin.join("ostyr-agent-linux"), "running")?;
    fs::write(bin.join(".ostyr-agent-linux.new"), "install.sh")?;
    fs::write(previous.join("ostyr-agent-linux.previous"), "old")?;
    assert_eq!(reap_install_temps(&rig.state, &root), Ok(TWO_TEMPS));
    assert!(!bin.join(INSTALL_TEMP_NAME).exists() && !previous.join(PREVIOUS_TEMP_NAME).exists());
    assert!(bin.join("ostyr-agent-linux").exists() && bin.join(".ostyr-agent-linux.new").exists());
    assert!(previous.join("ostyr-agent-linux.previous").exists());
    assert!(update_path(&rig).join(PENDING_FILE).exists());
    wait_for_update_lock(&rig.update)?;
    assert_eq!(reap_install_temps(&rig.state, &root), Ok(0));
    Ok(())
}


#[test]
fn the_reaper_skips_a_missing_directory_and_a_missing_update_directory() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let (root, bin, previous) = fake_root(&rig)?;
    fs::remove_dir(&previous)?;
    fs::write(bin.join(INSTALL_TEMP_NAME), "a")?;
    assert_eq!(reap_install_temps(&rig.state, &root), Ok(1));
    let bare = tempdir()?;
    let bare_state = open_state_dir(&bare.path().join("cursor"))?;
    fs::write(bin.join(INSTALL_TEMP_NAME), "a")?;
    assert_eq!(reap_install_temps(&bare_state, &root), Ok(0));
    assert!(bin.join(INSTALL_TEMP_NAME).exists());
    Ok(())
}


#[test]
fn the_reaper_leaves_an_untrusted_directory_and_a_name_it_cannot_unlink() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let (root, bin, previous) = fake_root(&rig)?;
    fs::write(bin.join(INSTALL_TEMP_NAME), "a")?;
    fs::set_permissions(&bin, fs::Permissions::from_mode(GROUP_WRITABLE))?;
    fs::create_dir(previous.join(PREVIOUS_TEMP_NAME))?;
    assert_eq!(reap_install_temps(&rig.state, &root), Ok(0));
    assert!(bin.join(INSTALL_TEMP_NAME).exists());
    assert!(previous.join(PREVIOUS_TEMP_NAME).exists());
    Ok(())
}


#[test]
fn the_reaper_logs_a_directory_that_cannot_be_opened_and_reaps_the_other() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let (root, bin, previous) = fake_root(&rig)?;
    fs::remove_dir(&bin)?;
    fs::write(&bin, "a file where the directory belongs")?;
    fs::write(previous.join(PREVIOUS_TEMP_NAME), "b")?;
    assert_eq!(reap_install_temps(&rig.state, &root), Ok(1));
    assert!(!previous.join(PREVIOUS_TEMP_NAME).exists());
    Ok(())
}


#[test]
fn a_held_lock_stops_the_reaper_with_busy_and_nothing_is_removed() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let (root, bin, _previous) = fake_root(&rig)?;
    fs::write(bin.join(INSTALL_TEMP_NAME), "a")?;
    let held = take_update_lock(&rig.update)?;
    assert_eq!(reap_install_temps(&rig.state, &root), Err("busy"));
    assert!(bin.join(INSTALL_TEMP_NAME).exists());
    drop(held);
    Ok(())
}


#[test]
fn the_reaper_reports_an_update_entry_that_is_not_a_directory() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    fs::remove_dir(update_path(&rig))?;
    fs::write(update_path(&rig), "not a directory")?;
    assert_eq!(reap_install_temps(&rig.state, rig.dir.path()), Err("state_unreadable"));
    Ok(())
}


#[tokio::test]
async fn the_stronger_end_reason_wins_in_either_order_and_wakes_the_loop() -> TestResult {
    let reason = Arc::new(parking_lot::Mutex::new(EndReason::None));
    let notify = Arc::new(Notify::new());
    assert_eq!(end_reason_of(&reason), EndReason::None);
    request_end(&reason, &notify, EndReason::Update);
    assert_eq!(end_reason_of(&reason), EndReason::Update);
    assert!(tokio::time::timeout(HANG_GUARD, notify.notified()).await.is_ok());
    request_end(&reason, &notify, EndReason::Stop);
    assert_eq!(end_reason_of(&reason), EndReason::Stop);
    request_end(&reason, &notify, EndReason::Update);
    assert_eq!(end_reason_of(&reason), EndReason::Stop);
    let stop_first = Arc::new(parking_lot::Mutex::new(EndReason::None));
    request_end(&stop_first, &notify, EndReason::Stop);
    request_end(&stop_first, &notify, EndReason::Update);
    assert_eq!(end_reason_of(&stop_first), EndReason::Stop);
    request_end(&stop_first, &notify, EndReason::None);
    assert_eq!(end_reason_of(&stop_first), EndReason::Stop);
    Ok(())
}
