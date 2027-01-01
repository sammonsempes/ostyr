#![cfg(unix)]


use crate::types::TestResult;
use agent_windows::agent_file::open_plain;
use agent_windows::envelope::{own_line, run_stamp, OwnLine};
use agent_windows::install::hex_text;
use agent_windows::lock::open_lock_file;
use agent_windows::types::OpenFn;
use agent_windows::update_confirm::{
    booted_since, clear_marker, count_and_decide, detail_fields, early_state, forbids_version, gate_image, open_previous, reap_failed, reason_word,
    record_rolled_back, rename_images, roll_back, settle_rollback, start_gate, start_trigger, verified_previous, ConfirmOps, Early, Gate,
    RollbackOutcome, RollbackReason, BOOT_MARGIN_SECONDS, FAILED_FILE, HEALTH_DEADLINE_SECONDS, MAX_PENDING_STARTS, PRODUCTION_CONFIRM, REASON_AGE,
    REASON_STARTS, REASON_VERSION_MISMATCH, REASON_WATCHDOG, RESTART_MARGIN_SECONDS, STATE_ROLLBACK_BROKEN, STATE_ROLLBACK_FAILED,
    STATE_ROLLBACK_IMPOSSIBLE, STATE_ROLLED_BACK, STATE_UNWRITABLE, UPTIME_FN, WORD_NO_PREVIOUS, WORD_PREVIOUS_CHANGED,
};
use agent_windows::update_install::{
    held_identity, open_held, read_pending, rename_in, render_pending, HeldImage, PendingMarker, StateFiles, PREVIOUS_FILE, WORD_IMAGE_UNREADABLE,
    WORD_STATE_UNWRITABLE, WORD_UPDATE_ABORTED,
};
use agent_windows::update_swap::{create_temp, free_bytes, SwapEnv, PROGRAM_FILE, WORD_INSTALL_FAILED, WORD_PROGRAM_REFUSED};
use serde_json::{json, Map, Value};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use sys_windows::service_plan::{executable_digest, RESTART_DELAY_MILLIS};
use sys_windows::types::{ProtectedDir, ServiceError, UpdateFileError};
use tempfile::{tempdir, TempDir};


const NEW_BYTES: &[u8] = b"the new image";


const OLD_BYTES: &[u8] = b"the previous image";


const VERSION: &str = "0.2.0";


const PRIOR: &str = "0.1.5";


const CREATED: u64 = 1_700_000_000;


const SOON: u64 = CREATED + 10;


const EDGE: u64 = CREATED + HEALTH_DEADLINE_SECONDS + RESTART_MARGIN_SECONDS;


const PAST_CREATED: u64 = 3_600;


const NOT_BOOTED: RollbackReason = RollbackReason::Starts { booted: false };


const BOOTED: RollbackReason = RollbackReason::Starts { booted: true };


const MILLIS_PER_SECOND: u64 = 1_000;


const SECOND_START: u32 = 2;


const SIXTEEN: usize = 16;


const THREE_STARTS: u32 = 3;


const FIVE_SECONDS: u64 = 5;


const FIVE_MINUTES: u64 = 300;


const NOT_UTF8: [u8; 2] = [0xff, 0xfe];


const TWO_LINES: usize = 2;


const OVER_THE_CAP: usize = 1024;


fn digest(bytes: &[u8]) -> String {
    hex_text(&executable_digest(bytes))
}


fn at_start() -> u64 {
    SOON
}


fn at_the_edge() -> u64 {
    EDGE
}


/// Up since before the install, whatever clock of these tests is used.
fn up_all_along() -> u64 {
    PAST_CREATED * MILLIS_PER_SECOND
}


fn just_booted() -> u64 {
    MILLIS_PER_SECOND
}


fn past_the_edge() -> u64 {
    EDGE + 1
}


fn before_creation() -> u64 {
    CREATED - 1
}


struct Rig {
    _root: TempDir,
    state: PathBuf,
    update: PathBuf,
    program_dir: PathBuf,
    exe: PathBuf,
}


fn rig() -> Result<Rig, Box<dyn std::error::Error>> {
    let root = tempdir()?;
    let state = root.path().join("state");
    let update = state.join("update");
    let program_dir = root.path().join("program");
    fs::create_dir_all(&update)?;
    fs::create_dir_all(&program_dir)?;
    let exe = program_dir.join(PROGRAM_FILE);
    fs::write(&exe, NEW_BYTES)?;
    fs::write(program_dir.join(PREVIOUS_FILE), OLD_BYTES)?;
    Ok(Rig {
        _root: root,
        state,
        update,
        program_dir,
        exe,
    })
}


fn marker(starts: u32) -> PendingMarker {
    PendingMarker {
        version: VERSION.to_owned(),
        previous_sha256: digest(OLD_BYTES),
        new_sha256: digest(NEW_BYTES),
        starts,
        created: CREATED,
        prior_highest: Some(PRIOR.to_owned()),
    }
}


fn put_marker(rig: &Rig, marker: &PendingMarker) -> TestResult {
    fs::write(rig.update.join("pending"), render_pending(marker))?;
    fs::write(rig.update.join("highest"), format!("{VERSION}\n"))?;
    Ok(())
}


fn image_of(rig: &Rig) -> Result<HeldImage, Box<dyn std::error::Error>> {
    Ok(HeldImage {
        path: rig.exe.clone(),
        file: open_held(&rig.exe)?,
    })
}


fn judge_plain(path: &Path) -> Result<ProtectedDir, UpdateFileError> {
    fs::File::open(path)
        .map(|handle| ProtectedDir {
            path: path.to_path_buf(),
            handle,
        })
        .map_err(|_failure| UpdateFileError::DirectoryRefused { reason: "test" })
}


fn refuse_judge(_path: &Path) -> Result<ProtectedDir, UpdateFileError> {
    Err(UpdateFileError::DirectoryRefused { reason: "test" })
}


fn held_directory(path: &Path) -> Result<ProtectedDir, ServiceError> {
    fs::File::open(path)
        .map(|handle| ProtectedDir {
            path: path.to_path_buf(),
            handle,
        })
        .map_err(|_failure| ServiceError::NotElevated)
}


fn refused_directory(_path: &Path) -> Result<ProtectedDir, ServiceError> {
    Err(ServiceError::NotElevated)
}


fn swap_of(image: Arc<HeldImage>) -> SwapEnv {
    let program_path = image.path.clone();
    let program_dir = program_path.parent().map_or_else(PathBuf::new, Path::to_path_buf);
    SwapEnv {
        program_dir,
        program_path,
        image,
        judge: judge_plain,
        create: create_temp,
        rename: rename_in,
        free_bytes,
        reopen_temp: open_held,
        identity: held_identity,
        reopen_program: open_held,
    }
}


fn second_rename_refused(directory: &ProtectedDir, from: &str, to: &str) -> io::Result<()> {
    if from == PREVIOUS_FILE {
        Err(io::Error::from(io::ErrorKind::PermissionDenied))
    } else {
        rename_in(directory, from, to)
    }
}


fn no_way_back(directory: &ProtectedDir, from: &str, to: &str) -> io::Result<()> {
    if from == PREVIOUS_FILE || from == FAILED_FILE {
        Err(io::Error::from(io::ErrorKind::PermissionDenied))
    } else {
        rename_in(directory, from, to)
    }
}


fn marker_unwritable(directory: &ProtectedDir, from: &str, to: &str) -> io::Result<()> {
    if to == "pending" {
        Err(io::Error::from(io::ErrorKind::PermissionDenied))
    } else {
        rename_in(directory, from, to)
    }
}


fn swap_second_refused(image: Arc<HeldImage>) -> SwapEnv {
    SwapEnv {
        rename: second_rename_refused,
        ..swap_of(image)
    }
}


fn swap_no_way_back(image: Arc<HeldImage>) -> SwapEnv {
    SwapEnv {
        rename: no_way_back,
        ..swap_of(image)
    }
}


fn swap_marker_unwritable(image: Arc<HeldImage>) -> SwapEnv {
    SwapEnv {
        rename: marker_unwritable,
        ..swap_of(image)
    }
}


fn swap_refused_judge(image: Arc<HeldImage>) -> SwapEnv {
    SwapEnv {
        judge: refuse_judge,
        ..swap_of(image)
    }
}


fn failing_identity(_file: &fs::File) -> io::Result<(u64, u64)> {
    Err(io::Error::from(io::ErrorKind::PermissionDenied))
}


fn swap_other_identity(image: Arc<HeldImage>) -> SwapEnv {
    SwapEnv {
        identity: failing_identity,
        ..swap_of(image)
    }
}


fn previous_denied(path: &Path) -> io::Result<fs::File> {
    if path.ends_with(PREVIOUS_FILE) {
        Err(io::Error::from(io::ErrorKind::PermissionDenied))
    } else {
        open_held(path)
    }
}


fn previous_write_only(path: &Path) -> io::Result<fs::File> {
    if path.ends_with(PREVIOUS_FILE) {
        fs::OpenOptions::new().write(true).open(path)
    } else {
        open_held(path)
    }
}


fn swap_previous_denied(image: Arc<HeldImage>) -> SwapEnv {
    SwapEnv {
        reopen_program: previous_denied,
        ..swap_of(image)
    }
}


fn swap_previous_write_only(image: Arc<HeldImage>) -> SwapEnv {
    SwapEnv {
        reopen_program: previous_write_only,
        ..swap_of(image)
    }
}


fn no_image() -> io::Result<HeldImage> {
    Err(io::Error::from(io::ErrorKind::NotFound))
}


fn leaked(path: &Path) -> &'static str {
    Box::leak(path.to_string_lossy().into_owned().into_boxed_str())
}


fn ops(rig: &Rig, swap: fn(Arc<HeldImage>) -> SwapEnv, now: fn() -> u64) -> ConfirmOps {
    ConfirmOps {
        lock: open_lock_file,
        image: no_image,
        open: open_plain,
        protect: held_directory,
        swap,
        now,
        uptime: up_all_along,
        program: leaked(&rig.exe),
    }
}


/// Each line in its envelope, so a test reads the kind and the fields the gate gave to its closure.
fn collect(lines: &mut Vec<String>) -> impl FnMut(OwnLine, Map<String, Value>) -> io::Result<bool> + '_ {
    move |kind, fields| {
        lines.push(own_line(kind, run_stamp(CREATED), fields));
        Ok(true)
    }
}


fn gate_with(rig: &Rig, configured: &ConfirmOps) -> Result<(Gate, Vec<String>), Box<dyn std::error::Error>> {
    let mut lines = Vec::new();
    let gate = gate_image(configured, &rig.state, image_of(rig)?, &mut collect(&mut lines));
    Ok((gate, lines))
}


fn text(path: &Path) -> Result<String, Box<dyn std::error::Error>> {
    Ok(fs::read_to_string(path)?)
}


fn exe_text(rig: &Rig) -> Result<String, Box<dyn std::error::Error>> {
    text(&rig.exe)
}


fn pending_starts(rig: &Rig) -> Result<Option<u32>, Box<dyn std::error::Error>> {
    Ok(read_pending(open_plain, &rig.update)?.map(|found| found.starts))
}


fn only_line(lines: &[String]) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    match lines {
        [line] => {
            let parsed: Value = serde_json::from_str(line)?;
            assert_eq!(parsed.pointer("/event/dataset"), Some(&json!("ostyr.agent.update")), "{line}");
            Ok(parsed)
        }
        other => Err(format!("{} lines", other.len()).into()),
    }
}


fn update_of(line: &Value) -> Value {
    line.pointer("/agent/update").cloned().unwrap_or(Value::Null)
}


fn state_of(line: &serde_json::Value) -> Option<&str> {
    line.pointer("/agent/update/state").and_then(serde_json::Value::as_str)
}


fn field_of<'a>(line: &'a serde_json::Value, name: &str) -> Option<&'a str> {
    line.pointer(&format!("/agent/update/{name}")).and_then(serde_json::Value::as_str)
}


#[test]
fn the_restart_margin_covers_the_service_manager_pause() -> TestResult {
    assert!(RESTART_MARGIN_SECONDS * MILLIS_PER_SECOND >= u64::from(RESTART_DELAY_MILLIS));
    assert_eq!(u64::try_from(SIXTEEN)?, agent_windows::update_stage::MAX_ROLLED_BACK);
    assert_eq!(MAX_PENDING_STARTS, THREE_STARTS);
    assert_eq!(HEALTH_DEADLINE_SECONDS, FIVE_MINUTES);
    Ok(())
}


#[test]
fn a_start_rolls_back_at_the_cap_or_past_the_window_and_a_clock_set_back_reads_as_age_zero() -> TestResult {
    let up = up_all_along();
    assert_eq!(start_trigger(&marker(SECOND_START), SOON, up), None);
    assert_eq!(start_trigger(&marker(MAX_PENDING_STARTS), SOON, up), Some(NOT_BOOTED));
    assert_eq!(start_trigger(&marker(MAX_PENDING_STARTS), SOON, just_booted()), Some(BOOTED));
    assert_eq!(start_trigger(&marker(MAX_PENDING_STARTS + 1), SOON, up), Some(NOT_BOOTED));
    assert_eq!(
        start_trigger(&marker(MAX_PENDING_STARTS), EDGE + 1, up),
        Some(NOT_BOOTED),
        "starts before age"
    );
    assert_eq!(start_trigger(&marker(0), EDGE, up), None);
    assert_eq!(start_trigger(&marker(0), EDGE + 1, up), Some(RollbackReason::Age));
    assert_eq!(start_trigger(&marker(0), CREATED - 1, up), None);
    Ok(())
}


#[test]
fn a_boot_counts_only_past_the_margin_and_a_clock_behind_the_install_is_no_boot() -> TestResult {
    let boot_at = |seconds: u64| booted_since(CREATED, seconds + PAST_CREATED, PAST_CREATED * MILLIS_PER_SECOND);
    assert!(!boot_at(CREATED - 1));
    assert!(!boot_at(CREATED));
    assert!(!boot_at(CREATED + BOOT_MARGIN_SECONDS));
    assert!(boot_at(CREATED + BOOT_MARGIN_SECONDS + 1));
    assert!(!booted_since(CREATED, CREATED - 1, 0));
    assert!(!booted_since(CREATED, SOON, u64::MAX));
    assert!(!booted_since(u64::MAX, u64::MAX, 0));
    assert_eq!(BOOT_MARGIN_SECONDS, FIVE_SECONDS);
    Ok(())
}


#[test]
fn only_an_image_at_fault_or_a_state_that_cannot_be_written_forbids_the_version() -> TestResult {
    let read = [
        NOT_BOOTED,
        BOOTED,
        RollbackReason::Age,
        RollbackReason::StateUnwritable,
        RollbackReason::VersionMismatch,
        RollbackReason::Watchdog,
    ]
    .map(|reason| (reason_word(reason), forbids_version(reason)));
    assert_eq!(
        read,
        [
            (REASON_STARTS, true),
            (REASON_STARTS, false),
            (REASON_AGE, false),
            (WORD_STATE_UNWRITABLE, true),
            (REASON_VERSION_MISMATCH, true),
            (REASON_WATCHDOG, false),
        ]
    );
    Ok(())
}


#[test]
fn off_windows_no_boot_is_ever_seen() -> TestResult {
    assert!(std::ptr::fn_addr_eq(PRODUCTION_CONFIRM.uptime, UPTIME_FN));
    assert!(!booted_since(CREATED, SOON, UPTIME_FN()));
    Ok(())
}


fn list_unwritable(directory: &ProtectedDir, from: &str, to: &str) -> io::Result<()> {
    if to == "rolled_back" {
        Err(io::Error::from(io::ErrorKind::PermissionDenied))
    } else {
        rename_in(directory, from, to)
    }
}


fn state_unwritable(directory: &ProtectedDir, from: &str, to: &str) -> io::Result<()> {
    if to == "pending" {
        Err(io::Error::from(io::ErrorKind::PermissionDenied))
    } else {
        list_unwritable(directory, from, to)
    }
}


fn swap_list_unwritable(image: Arc<HeldImage>) -> SwapEnv {
    SwapEnv {
        rename: list_unwritable,
        ..swap_of(image)
    }
}


fn swap_state_unwritable(image: Arc<HeldImage>) -> SwapEnv {
    SwapEnv {
        rename: state_unwritable,
        ..swap_of(image)
    }
}


#[test]
fn a_list_that_cannot_be_written_stops_only_a_rollback_that_writes_it() -> TestResult {
    let site = rig()?;
    put_marker(&site, &marker(SECOND_START))?;
    let (gate, lines) = gate_with(&site, &ops(&site, swap_list_unwritable, at_start))?;
    assert_eq!(gate, Gate::Go);
    assert_eq!(
        update_of(&only_line(&lines)?),
        json!({"state": STATE_ROLLBACK_FAILED, "reason": REASON_STARTS, "detail": WORD_STATE_UNWRITABLE, "version": VERSION})
    );
    assert_eq!(exe_text(&site)?.as_bytes(), NEW_BYTES);

    let late = rig()?;
    put_marker(&late, &marker(0))?;
    let (gate_late, lines_late) = gate_with(&late, &ops(&late, swap_list_unwritable, past_the_edge))?;
    assert_eq!(gate_late, Gate::Restart);
    assert_eq!(field_of(&only_line(&lines_late)?, "reason"), Some(REASON_AGE));
    assert_eq!(exe_text(&late)?.as_bytes(), OLD_BYTES);
    assert!(!late.update.join("rolled_back").exists());
    Ok(())
}


#[test]
fn a_state_that_cannot_be_written_at_all_keeps_the_new_image_and_says_so() -> TestResult {
    let site = rig()?;
    put_marker(&site, &marker(0))?;
    let (gate, lines) = gate_with(&site, &ops(&site, swap_state_unwritable, at_start))?;
    assert_eq!(gate, Gate::Go);
    let states = lines
        .iter()
        .map(|line| serde_json::from_str::<Value>(line).map(|parsed| update_of(&parsed)))
        .collect::<Result<Vec<_>, _>>()?;
    let failed = json!({
        "state": STATE_ROLLBACK_FAILED, "reason": WORD_STATE_UNWRITABLE, "detail": WORD_STATE_UNWRITABLE, "version": VERSION,
    });
    assert_eq!(states, vec![failed, json!({"state": STATE_UNWRITABLE, "version": VERSION})]);
    assert_eq!(exe_text(&site)?.as_bytes(), NEW_BYTES);
    assert!(site.program_dir.join(PREVIOUS_FILE).exists() && !site.update.join("rolled_back").exists());
    Ok(())
}


#[test]
fn a_version_already_listed_stays_listed_after_a_rollback_that_writes_nothing() -> TestResult {
    let site = rig()?;
    put_marker(&site, &marker(0))?;
    fs::write(site.update.join("rolled_back"), "0.0.7\n")?;
    let (gate, _lines) = gate_with(&site, &ops(&site, swap_of, past_the_edge))?;
    assert_eq!(gate, Gate::Restart);
    assert_eq!(text(&site.update.join("rolled_back"))?, "0.0.7\n");
    Ok(())
}


#[test]
fn a_state_line_holds_fixed_fields_only() -> TestResult {
    let given = [("reason", "starts"), ("detail", WORD_NO_PREVIOUS), ("version", VERSION)];
    assert_eq!(
        Value::Object(detail_fields("update_x", &given)),
        json!({"agent": {"update": {"state": "update_x", "reason": "starts", "detail": WORD_NO_PREVIOUS, "version": VERSION}}})
    );
    let bare = json!({"agent": {"update": {"state": WORD_UPDATE_ABORTED}}});
    assert_eq!(Value::Object(detail_fields(WORD_UPDATE_ABORTED, &[])), bare);
    assert_eq!(Value::Object(agent_windows::update_install::update_fields(WORD_UPDATE_ABORTED)), bare);
    Ok(())
}


fn files_of<'a>(rig: &'a Rig, rename: &'a dyn Fn(&str, &str) -> io::Result<()>) -> StateFiles<'a> {
    StateFiles {
        directory: &rig.update,
        rename,
    }
}


fn plain_rename(rig: &Rig) -> impl Fn(&str, &str) -> io::Result<()> + '_ {
    |from, to| fs::rename(rig.update.join(from), rig.update.join(to))
}


#[test]
fn the_rolled_back_list_gains_the_version_once_and_drops_its_oldest_line_when_full() -> TestResult {
    let site = rig()?;
    let rename = plain_rename(&site);
    let files = files_of(&site, &rename);
    record_rolled_back(&files, open_plain, VERSION)?;
    assert_eq!(text(&site.update.join("rolled_back"))?, format!("{VERSION}\n"));
    record_rolled_back(&files, open_plain, VERSION)?;
    assert_eq!(text(&site.update.join("rolled_back"))?, format!("{VERSION}\n"));
    record_rolled_back(&files, open_plain, "0.3.0")?;
    assert_eq!(text(&site.update.join("rolled_back"))?, format!("{VERSION}\n0.3.0\n"));
    let full: String = (0..SIXTEEN).map(|minor| format!("1.{minor}.0\n")).collect();
    fs::write(site.update.join("rolled_back"), &full)?;
    record_rolled_back(&files, open_plain, "2.0.0")?;
    let kept = text(&site.update.join("rolled_back"))?;
    assert_eq!(kept.lines().count(), SIXTEEN);
    assert!(kept.ends_with("2.0.0\n") && !kept.contains("1.0.0\n"), "{kept}");
    Ok(())
}


#[test]
fn a_corrupt_or_unwritable_rolled_back_list_is_a_named_failure() -> TestResult {
    let site = rig()?;
    let rename = plain_rename(&site);
    let files = files_of(&site, &rename);
    fs::write(site.update.join("rolled_back"), NOT_UTF8)?;
    assert_eq!(record_rolled_back(&files, open_plain, VERSION), Err("state_unreadable"));
    fs::write(site.update.join("rolled_back"), "garbage\n")?;
    assert_eq!(record_rolled_back(&files, open_plain, VERSION), Err("state_unreadable"));
    fs::remove_file(site.update.join("rolled_back"))?;
    let refusing = |_from: &str, _to: &str| Err(io::Error::from(io::ErrorKind::PermissionDenied));
    assert_eq!(
        record_rolled_back(&files_of(&site, &refusing), open_plain, VERSION),
        Err(WORD_STATE_UNWRITABLE)
    );
    Ok(())
}


#[test]
fn the_previous_image_opens_only_as_a_regular_file() -> TestResult {
    let site = rig()?;
    let swap = swap_of(Arc::new(image_of(&site)?));
    assert!(open_previous(&swap)?.is_some());
    fs::remove_file(site.program_dir.join(PREVIOUS_FILE))?;
    assert!(open_previous(&swap)?.is_none());
    fs::create_dir(site.program_dir.join(PREVIOUS_FILE))?;
    assert!(open_previous(&swap)?.is_none());
    let denied = SwapEnv {
        reopen_program: previous_denied,
        ..swap
    };
    assert!(open_previous(&denied).is_err());
    Ok(())
}


#[test]
fn the_previous_image_is_verified_on_its_own_handle_before_anything_moves() -> TestResult {
    let site = rig()?;
    let image = Arc::new(image_of(&site)?);
    let verified = verified_previous(&swap_of(Arc::clone(&image)), &marker(0));
    assert!(verified.is_ok());
    assert_eq!(
        verified_previous(&swap_refused_judge(Arc::clone(&image)), &marker(0)).err(),
        Some(RollbackOutcome::Failed(WORD_PROGRAM_REFUSED))
    );
    assert_eq!(
        verified_previous(&swap_other_identity(Arc::clone(&image)), &marker(0)).err(),
        Some(RollbackOutcome::Failed(agent_windows::update_install::WORD_UNEXPECTED_LOCATION))
    );
    assert_eq!(
        verified_previous(&swap_previous_denied(Arc::clone(&image)), &marker(0)).err(),
        Some(RollbackOutcome::Failed(WORD_INSTALL_FAILED))
    );
    assert_eq!(
        verified_previous(&swap_previous_write_only(Arc::clone(&image)), &marker(0)).err(),
        Some(RollbackOutcome::Failed(WORD_IMAGE_UNREADABLE))
    );
    let changed = PendingMarker {
        previous_sha256: digest(NEW_BYTES),
        ..marker(0)
    };
    assert_eq!(
        verified_previous(&swap_of(Arc::clone(&image)), &changed).err(),
        Some(RollbackOutcome::Impossible(WORD_PREVIOUS_CHANGED))
    );
    fs::remove_file(site.program_dir.join(PREVIOUS_FILE))?;
    assert_eq!(
        verified_previous(&swap_of(image), &marker(0)).err(),
        Some(RollbackOutcome::Impossible(WORD_NO_PREVIOUS))
    );
    Ok(())
}


#[test]
fn the_renames_put_the_previous_image_in_place_and_undo_the_first_when_the_second_fails() -> TestResult {
    let site = rig()?;
    let image = Arc::new(image_of(&site)?);
    let program = judge_plain(&site.program_dir)?;
    assert_eq!(rename_images(&swap_of(Arc::clone(&image)), &program), RollbackOutcome::RolledBack);
    assert_eq!(exe_text(&site)?.as_bytes(), OLD_BYTES);
    assert_eq!(text(&site.program_dir.join(FAILED_FILE))?.as_bytes(), NEW_BYTES);
    assert!(!site.program_dir.join(PREVIOUS_FILE).exists());
    Ok(())
}


#[test]
fn a_failed_second_rename_puts_the_running_image_back() -> TestResult {
    let site = rig()?;
    let image = Arc::new(image_of(&site)?);
    let program = judge_plain(&site.program_dir)?;
    assert_eq!(
        rename_images(&swap_second_refused(Arc::clone(&image)), &program),
        RollbackOutcome::Failed(STATE_ROLLBACK_FAILED)
    );
    assert_eq!(exe_text(&site)?.as_bytes(), NEW_BYTES);
    assert!(!site.program_dir.join(FAILED_FILE).exists());
    assert!(site.program_dir.join(PREVIOUS_FILE).exists());
    Ok(())
}


#[test]
fn a_restore_that_also_fails_is_broken_and_names_it() -> TestResult {
    let site = rig()?;
    let image = Arc::new(image_of(&site)?);
    let program = judge_plain(&site.program_dir)?;
    assert_eq!(rename_images(&swap_no_way_back(image), &program), RollbackOutcome::Broken);
    assert!(!site.exe.exists());
    assert_eq!(text(&site.program_dir.join(FAILED_FILE))?.as_bytes(), NEW_BYTES);
    Ok(())
}


#[test]
fn a_first_rename_that_fails_moves_nothing() -> TestResult {
    let site = rig()?;
    let image = Arc::new(image_of(&site)?);
    let program = judge_plain(&site.program_dir)?;
    fs::create_dir(site.program_dir.join(FAILED_FILE))?;
    fs::write(site.program_dir.join(FAILED_FILE).join("kept"), "x")?;
    assert_eq!(rename_images(&swap_of(image), &program), RollbackOutcome::Failed(WORD_INSTALL_FAILED));
    assert_eq!(exe_text(&site)?.as_bytes(), NEW_BYTES);
    assert!(site.program_dir.join(PREVIOUS_FILE).exists());
    Ok(())
}


fn rolled_back_state(
    site: &Rig,
    swap: fn(Arc<HeldImage>) -> SwapEnv,
    counted: &PendingMarker,
) -> Result<RollbackOutcome, Box<dyn std::error::Error>> {
    put_marker(site, counted)?;
    let rename = plain_rename(site);
    Ok(roll_back(
        &swap(Arc::new(image_of(site)?)),
        open_plain,
        &files_of(site, &rename),
        counted,
        NOT_BOOTED,
    ))
}


#[test]
fn a_rollback_writes_rolled_back_swaps_the_images_then_restores_highest_and_clears_the_marker() -> TestResult {
    let site = rig()?;
    assert_eq!(
        rolled_back_state(&site, swap_of, &marker(MAX_PENDING_STARTS))?,
        RollbackOutcome::RolledBack
    );
    assert_eq!(exe_text(&site)?.as_bytes(), OLD_BYTES);
    assert_eq!(text(&site.update.join("rolled_back"))?, format!("{VERSION}\n"));
    assert_eq!(text(&site.update.join("highest"))?, format!("{PRIOR}\n"));
    assert!(!site.update.join("pending").exists());
    Ok(())
}


#[test]
fn an_unreadable_rolled_back_list_moves_no_image() -> TestResult {
    let site = rig()?;
    fs::write(site.update.join("rolled_back"), "garbage\n")?;
    assert_eq!(
        rolled_back_state(&site, swap_of, &marker(MAX_PENDING_STARTS))?,
        RollbackOutcome::Failed("state_unreadable")
    );
    assert_eq!(exe_text(&site)?.as_bytes(), NEW_BYTES);
    assert!(site.program_dir.join(PREVIOUS_FILE).exists() && !site.program_dir.join(FAILED_FILE).exists());
    assert!(site.update.join("pending").exists());
    Ok(())
}


#[test]
fn a_rollback_that_cannot_clear_its_record_still_ends_rolled_back() -> TestResult {
    let site = rig()?;
    put_marker(&site, &marker(MAX_PENDING_STARTS))?;
    let refusing_highest = |from: &str, to: &str| {
        if to == "highest" {
            Err(io::Error::from(io::ErrorKind::PermissionDenied))
        } else {
            fs::rename(site.update.join(from), site.update.join(to))
        }
    };
    let outcome = roll_back(
        &swap_of(Arc::new(image_of(&site)?)),
        open_plain,
        &files_of(&site, &refusing_highest),
        &marker(MAX_PENDING_STARTS),
        NOT_BOOTED,
    );
    assert_eq!(outcome, RollbackOutcome::RolledBack);
    assert_eq!(exe_text(&site)?.as_bytes(), OLD_BYTES);
    assert!(site.update.join("pending").exists());
    Ok(())
}


fn settled(site: &Rig, swap: fn(Arc<HeldImage>) -> SwapEnv, counted: &PendingMarker) -> Result<(Gate, Vec<String>), Box<dyn std::error::Error>> {
    put_marker(site, counted)?;
    let rename = plain_rename(site);
    let mut lines = Vec::new();
    let gate = settle_rollback(
        &swap(Arc::new(image_of(site)?)),
        open_plain,
        &files_of(site, &rename),
        counted,
        NOT_BOOTED,
        &mut collect(&mut lines),
    );
    Ok((gate, lines))
}


#[test]
fn each_rollback_outcome_is_one_named_line_and_only_a_finished_rollback_restarts() -> TestResult {
    let site = rig()?;
    let (gate, lines) = settled(&site, swap_of, &marker(MAX_PENDING_STARTS))?;
    let line = only_line(&lines)?;
    assert_eq!(gate, Gate::Restart);
    assert_eq!(
        update_of(&line),
        json!({"state": STATE_ROLLED_BACK, "reason": REASON_STARTS, "version": VERSION})
    );

    let failed = rig()?;
    let (gate_failed, lines_failed) = settled(&failed, swap_second_refused, &marker(MAX_PENDING_STARTS))?;
    let line_failed = only_line(&lines_failed)?;
    assert_eq!(gate_failed, Gate::Go);
    assert_eq!(
        update_of(&line_failed),
        json!({"state": STATE_ROLLBACK_FAILED, "reason": REASON_STARTS, "detail": STATE_ROLLBACK_FAILED, "version": VERSION})
    );
    assert!(failed.update.join("pending").exists());

    let broken = rig()?;
    let (gate_broken, lines_broken) = settled(&broken, swap_no_way_back, &marker(MAX_PENDING_STARTS))?;
    assert_eq!(gate_broken, Gate::Go);
    assert_eq!(
        update_of(&only_line(&lines_broken)?),
        json!({"state": STATE_ROLLBACK_BROKEN, "reason": REASON_STARTS, "version": VERSION})
    );
    assert!(broken.update.join("pending").exists());

    let impossible = rig()?;
    fs::remove_file(impossible.program_dir.join(PREVIOUS_FILE))?;
    let (gate_impossible, lines_impossible) = settled(&impossible, swap_of, &marker(MAX_PENDING_STARTS))?;
    let line_impossible = only_line(&lines_impossible)?;
    assert_eq!(gate_impossible, Gate::Go);
    assert_eq!(
        update_of(&line_impossible),
        json!({"state": STATE_ROLLBACK_IMPOSSIBLE, "reason": REASON_STARTS, "detail": WORD_NO_PREVIOUS, "version": VERSION})
    );
    assert!(!impossible.update.join("pending").exists());
    assert_eq!(text(&impossible.update.join("highest"))?, format!("{VERSION}\n"));
    assert!(!impossible.update.join("rolled_back").exists());
    assert_eq!(exe_text(&impossible)?.as_bytes(), NEW_BYTES);
    Ok(())
}


#[test]
fn a_line_that_cannot_be_spooled_changes_no_decision() -> TestResult {
    let site = rig()?;
    put_marker(&site, &marker(MAX_PENDING_STARTS))?;
    let rename = plain_rename(&site);
    let mut refusing = |_kind: OwnLine, _fields: Map<String, Value>| Err(io::Error::from(io::ErrorKind::StorageFull));
    let gate = settle_rollback(
        &swap_of(Arc::new(image_of(&site)?)),
        open_plain,
        &files_of(&site, &rename),
        &marker(MAX_PENDING_STARTS),
        NOT_BOOTED,
        &mut refusing,
    );
    assert_eq!(gate, Gate::Restart);
    assert_eq!(exe_text(&site)?.as_bytes(), OLD_BYTES);
    Ok(())
}


#[test]
fn clearing_the_marker_alone_is_logged_when_it_fails() -> TestResult {
    let site = rig()?;
    let rename = plain_rename(&site);
    fs::create_dir(site.update.join("pending"))?;
    clear_marker(&files_of(&site, &rename));
    assert!(site.update.join("pending").exists());
    fs::remove_dir(site.update.join("pending"))?;
    fs::write(site.update.join("pending"), "x")?;
    clear_marker(&files_of(&site, &rename));
    assert!(!site.update.join("pending").exists());
    Ok(())
}


#[test]
fn the_early_state_tells_no_marker_from_an_install_that_never_happened_from_an_installed_one() -> TestResult {
    let site = rig()?;
    let image = Arc::new(image_of(&site)?);
    let configured = ops(&site, swap_of, at_start);
    assert!(matches!(
        early_state(&configured, &swap_of(Arc::clone(&image)), &site.update),
        Ok(Early::Clear)
    ));
    put_marker(&site, &marker(0))?;
    assert!(matches!(
        early_state(&configured, &swap_of(Arc::clone(&image)), &site.update),
        Ok(Early::Installed(_, _))
    ));
    let never = PendingMarker {
        new_sha256: digest(b"another image"),
        ..marker(0)
    };
    put_marker(&site, &never)?;
    assert!(matches!(
        early_state(&configured, &swap_of(Arc::clone(&image)), &site.update),
        Ok(Early::Aborted)
    ));
    assert!(!site.update.join("pending").exists());
    assert_eq!(text(&site.update.join("highest"))?, format!("{PRIOR}\n"));
    fs::write(site.update.join("pending"), "garbage\n")?;
    assert!(matches!(
        early_state(&configured, &swap_of(Arc::clone(&image)), &site.update),
        Err("state_unreadable")
    ));
    let refused = ConfirmOps {
        protect: refused_directory,
        ..configured
    };
    assert!(matches!(early_state(&refused, &swap_of(image), &site.update), Err("state_unreadable")));
    Ok(())
}


#[test]
fn an_image_that_cannot_be_read_is_named() -> TestResult {
    let site = rig()?;
    put_marker(&site, &marker(0))?;
    let write_only = HeldImage {
        path: site.exe.clone(),
        file: fs::OpenOptions::new().write(true).open(&site.exe)?,
    };
    let configured = ops(&site, swap_of, at_start);
    assert!(matches!(
        early_state(&configured, &swap_of(Arc::new(write_only)), &site.update),
        Err(WORD_IMAGE_UNREADABLE)
    ));
    Ok(())
}


#[test]
fn the_first_start_counts_and_goes_on_with_the_image_in_place() -> TestResult {
    let site = rig()?;
    put_marker(&site, &marker(0))?;
    let (gate, lines) = gate_with(&site, &ops(&site, swap_of, at_start))?;
    assert_eq!((gate, lines.len()), (Gate::Go, 0));
    assert_eq!(pending_starts(&site)?, Some(1));
    assert_eq!(exe_text(&site)?.as_bytes(), NEW_BYTES);
    let (second, _lines) = gate_with(&site, &ops(&site, swap_of, at_start))?;
    assert_eq!((second, pending_starts(&site)?), (Gate::Go, Some(SECOND_START)));
    Ok(())
}


#[test]
fn the_third_start_rolls_back_to_the_previous_image_and_ends_the_service() -> TestResult {
    let site = rig()?;
    put_marker(&site, &marker(SECOND_START))?;
    let (gate, lines) = gate_with(&site, &ops(&site, swap_of, at_start))?;
    assert_eq!(gate, Gate::Restart);
    let line = only_line(&lines)?;
    assert_eq!(
        (state_of(&line), field_of(&line, "reason")),
        (Some(STATE_ROLLED_BACK), Some(REASON_STARTS))
    );
    assert_eq!(exe_text(&site)?.as_bytes(), OLD_BYTES);
    assert_eq!(text(&site.update.join("rolled_back"))?, format!("{VERSION}\n"));
    assert_eq!(text(&site.update.join("highest"))?, format!("{PRIOR}\n"));
    assert!(!site.update.join("pending").exists());
    assert!(!site.program_dir.join(PREVIOUS_FILE).exists());
    Ok(())
}


#[test]
fn a_marker_older_than_the_window_and_the_margin_rolls_back_at_the_first_start() -> TestResult {
    let site = rig()?;
    put_marker(&site, &marker(0))?;
    let (gate, _lines) = gate_with(&site, &ops(&site, swap_of, at_the_edge))?;
    assert_eq!((gate, pending_starts(&site)?), (Gate::Go, Some(1)));
    let (late, lines) = gate_with(&site, &ops(&site, swap_of, past_the_edge))?;
    assert_eq!(late, Gate::Restart);
    assert_eq!(field_of(&only_line(&lines)?, "reason"), Some(REASON_AGE));
    assert_eq!(exe_text(&site)?.as_bytes(), OLD_BYTES);
    let back = rig()?;
    put_marker(&back, &marker(0))?;
    let (set_back, _set_back_lines) = gate_with(&back, &ops(&back, swap_of, before_creation))?;
    assert_eq!(set_back, Gate::Go);
    Ok(())
}


#[test]
fn an_install_that_never_happened_is_undone_and_spooled() -> TestResult {
    let site = rig()?;
    let never = PendingMarker {
        new_sha256: digest(b"another image"),
        ..marker(0)
    };
    put_marker(&site, &never)?;
    let (gate, lines) = gate_with(&site, &ops(&site, swap_of, at_start))?;
    assert_eq!(gate, Gate::Go);
    assert_eq!(state_of(&only_line(&lines)?), Some(WORD_UPDATE_ABORTED));
    assert!(!site.update.join("pending").exists());
    assert_eq!(text(&site.update.join("highest"))?, format!("{PRIOR}\n"));
    assert_eq!(exe_text(&site)?.as_bytes(), NEW_BYTES);
    Ok(())
}


#[test]
fn nothing_to_restore_clears_the_marker_and_keeps_running_on_the_new_image() -> TestResult {
    let site = rig()?;
    put_marker(&site, &marker(SECOND_START))?;
    fs::remove_file(site.program_dir.join(PREVIOUS_FILE))?;
    let (gate, lines) = gate_with(&site, &ops(&site, swap_of, at_start))?;
    assert_eq!(gate, Gate::Go);
    assert_eq!(field_of(&only_line(&lines)?, "detail"), Some(WORD_NO_PREVIOUS));
    assert!(!site.update.join("pending").exists());
    assert_eq!(exe_text(&site)?.as_bytes(), NEW_BYTES);

    let directory = rig()?;
    put_marker(&directory, &marker(SECOND_START))?;
    fs::remove_file(directory.program_dir.join(PREVIOUS_FILE))?;
    fs::create_dir(directory.program_dir.join(PREVIOUS_FILE))?;
    let (gate_directory, lines_directory) = gate_with(&directory, &ops(&directory, swap_of, at_start))?;
    assert_eq!(
        (gate_directory, field_of(&only_line(&lines_directory)?, "detail")),
        (Gate::Go, Some(WORD_NO_PREVIOUS))
    );

    let changed = rig()?;
    put_marker(&changed, &marker(SECOND_START))?;
    fs::write(changed.program_dir.join(PREVIOUS_FILE), b"swapped by someone")?;
    let (gate_changed, lines_changed) = gate_with(&changed, &ops(&changed, swap_of, at_start))?;
    assert_eq!(
        (gate_changed, field_of(&only_line(&lines_changed)?, "detail")),
        (Gate::Go, Some(WORD_PREVIOUS_CHANGED))
    );
    assert_eq!(exe_text(&changed)?.as_bytes(), NEW_BYTES);
    Ok(())
}


#[test]
fn a_failed_second_rename_keeps_the_marker_and_the_running_image_for_the_next_start() -> TestResult {
    let site = rig()?;
    put_marker(&site, &marker(SECOND_START))?;
    let (gate, lines) = gate_with(&site, &ops(&site, swap_second_refused, at_start))?;
    assert_eq!(gate, Gate::Go);
    assert_eq!(state_of(&only_line(&lines)?), Some(STATE_ROLLBACK_FAILED));
    assert_eq!(exe_text(&site)?.as_bytes(), NEW_BYTES);
    assert_eq!(pending_starts(&site)?, Some(MAX_PENDING_STARTS));
    assert!(site.program_dir.join(PREVIOUS_FILE).exists());
    Ok(())
}


#[test]
fn a_start_that_cannot_be_counted_rolls_back_and_names_the_state_when_it_cannot() -> TestResult {
    let site = rig()?;
    put_marker(&site, &marker(0))?;
    let (gate, lines) = gate_with(&site, &ops(&site, swap_marker_unwritable, at_start))?;
    assert_eq!(gate, Gate::Restart);
    let line = only_line(&lines)?;
    assert_eq!(
        (state_of(&line), field_of(&line, "reason")),
        (Some(STATE_ROLLED_BACK), Some(WORD_STATE_UNWRITABLE))
    );
    assert_eq!(exe_text(&site)?.as_bytes(), OLD_BYTES);

    let stuck = rig()?;
    put_marker(&stuck, &marker(0))?;
    fs::remove_file(stuck.program_dir.join(PREVIOUS_FILE))?;
    let (gate_stuck, lines_stuck) = gate_with(&stuck, &ops(&stuck, swap_marker_unwritable, at_start))?;
    assert_eq!(gate_stuck, Gate::Go);
    assert_eq!(lines_stuck.len(), TWO_LINES);
    let named = lines_stuck
        .iter()
        .map(|entry| serde_json::from_str::<serde_json::Value>(entry))
        .collect::<Result<Vec<_>, _>>()?;
    let impossible = json!({
        "state": STATE_ROLLBACK_IMPOSSIBLE, "reason": WORD_STATE_UNWRITABLE, "detail": WORD_NO_PREVIOUS, "version": VERSION,
    });
    let states: Vec<Value> = named.iter().map(update_of).collect();
    assert_eq!(states, vec![impossible, json!({"state": STATE_UNWRITABLE, "version": VERSION})]);
    Ok(())
}


#[test]
fn a_hostile_marker_is_refused_by_name_and_deletes_nothing() -> TestResult {
    let site = rig()?;
    let kept = ["garbage\n".to_owned(), "x".repeat(OVER_THE_CAP)];
    kept.iter().try_for_each(|content| -> TestResult {
        fs::write(site.update.join("pending"), content)?;
        let (gate, lines) = gate_with(&site, &ops(&site, swap_of, at_start))?;
        assert_eq!((gate, lines.len()), (Gate::Go, 0));
        assert_eq!(exe_text(&site)?.as_bytes(), NEW_BYTES);
        assert!(site.update.join("pending").exists() && site.program_dir.join(PREVIOUS_FILE).exists());
        Ok(())
    })?;
    fs::remove_file(site.update.join("pending"))?;
    fs::create_dir(site.update.join("pending"))?;
    let (gate, _lines) = gate_with(&site, &ops(&site, swap_of, at_start))?;
    assert_eq!(gate, Gate::Go);
    assert_eq!(exe_text(&site)?.as_bytes(), NEW_BYTES);
    Ok(())
}


fn open_missing(path: &Path) -> Result<fs::File, sys_windows::types::DirAclError> {
    Err(sys_windows::types::DirAclError::Open {
        path: path.to_path_buf(),
        kind: io::ErrorKind::NotFound,
    })
}


#[test]
fn a_marker_that_vanishes_between_the_look_up_and_the_read_is_no_marker() -> TestResult {
    let site = rig()?;
    put_marker(&site, &marker(SECOND_START))?;
    let vanishing = ConfirmOps {
        open: open_missing as OpenFn,
        ..ops(&site, swap_of, at_start)
    };
    let (gate, lines) = gate_with(&site, &vanishing)?;
    assert_eq!((gate, lines.len()), (Gate::Go, 0));
    assert_eq!(exe_text(&site)?.as_bytes(), NEW_BYTES);
    Ok(())
}


#[test]
fn a_refused_update_directory_leaves_the_marker_to_the_later_start_step() -> TestResult {
    let site = rig()?;
    put_marker(&site, &marker(SECOND_START))?;
    let refused = ConfirmOps {
        protect: refused_directory,
        ..ops(&site, swap_of, at_start)
    };
    let (gate, lines) = gate_with(&site, &refused)?;
    assert_eq!((gate, lines.len()), (Gate::Go, 0));
    assert_eq!(pending_starts(&site)?, Some(SECOND_START));
    Ok(())
}


#[test]
fn an_image_that_is_not_the_installed_program_never_touches_an_install() -> TestResult {
    let site = rig()?;
    put_marker(&site, &marker(SECOND_START))?;
    let elsewhere = ConfirmOps {
        program: "C:\\Program Files\\Ostyr\\ostyr-agent-windows.exe",
        ..ops(&site, swap_of, at_start)
    };
    let (gate, lines) = gate_with(&site, &elsewhere)?;
    assert_eq!((gate, lines.len()), (Gate::Go, 0));
    assert_eq!(pending_starts(&site)?, Some(SECOND_START));
    assert_eq!(exe_text(&site)?.as_bytes(), NEW_BYTES);
    Ok(())
}


#[test]
fn no_marker_and_an_unreadable_update_directory_both_go_on() -> TestResult {
    let site = rig()?;
    let (gate, lines) = gate_with(&site, &ops(&site, swap_of, at_start))?;
    assert_eq!((gate, lines.len()), (Gate::Go, 0));
    fs::remove_dir_all(&site.update)?;
    fs::write(&site.update, "a file where the directory should be")?;
    let (blocked, blocked_lines) = gate_with(&site, &ops(&site, swap_of, at_start))?;
    assert_eq!((blocked, blocked_lines.len()), (Gate::Go, 0));
    Ok(())
}


#[test]
fn the_count_is_written_before_the_decision_and_the_marker_keeps_its_other_lines() -> TestResult {
    let site = rig()?;
    put_marker(&site, &marker(0))?;
    let held = judge_plain(&site.update)?;
    let swap = swap_of(Arc::new(image_of(&site)?));
    let mut lines = Vec::new();
    let gate = count_and_decide(&ops(&site, swap_of, at_start), &swap, &held, &marker(0), &mut collect(&mut lines));
    assert_eq!(gate, Gate::Go);
    let after = read_pending(open_plain, &site.update)?.ok_or("no marker")?;
    assert_eq!(after, PendingMarker { starts: 1, ..marker(0) });
    Ok(())
}


#[test]
fn the_failed_image_of_an_earlier_rollback_is_reaped_at_every_start() -> TestResult {
    let site = rig()?;
    let program = leaked(&site.exe);
    assert_eq!(reap_failed(program), 0);
    fs::write(site.program_dir.join(FAILED_FILE), "old")?;
    assert_eq!(reap_failed(program), 1);
    assert!(!site.program_dir.join(FAILED_FILE).exists());
    fs::create_dir(site.program_dir.join(FAILED_FILE))?;
    assert_eq!(reap_failed(program), 0);
    assert_eq!(reap_failed("/"), 0);
    Ok(())
}


fn installed_image() -> io::Result<HeldImage> {
    INSTALLED
        .as_ref()
        .map(|(_directory, path)| path.clone())
        .map_err(|text| io::Error::other(text.clone()))
        .and_then(|path| open_held(&path).map(|file| HeldImage { path, file }))
}


static INSTALLED: std::sync::LazyLock<Result<(TempDir, PathBuf), String>> = std::sync::LazyLock::new(|| {
    let directory = tempdir().map_err(|failure| failure.to_string())?;
    let path = directory.path().join(PROGRAM_FILE);
    fs::write(&path, NEW_BYTES).map_err(|failure| failure.to_string())?;
    fs::write(directory.path().join(FAILED_FILE), "stale").map_err(|failure| failure.to_string())?;
    Ok((directory, path))
});


#[test]
fn the_start_gate_reaps_the_failed_image_and_a_start_without_a_readable_image_goes_on() -> TestResult {
    let site = rig()?;
    let (_directory, path) = INSTALLED.as_ref().map_err(|text| io::Error::other(text.clone()))?;
    let configured = ConfirmOps {
        image: installed_image,
        program: leaked(path),
        ..ops(&site, swap_of, at_start)
    };
    let mut lines = Vec::new();
    assert_eq!(start_gate(&configured, &site.state, &mut collect(&mut lines)), Gate::Go);
    assert!(!path.with_file_name(FAILED_FILE).exists());
    let blind = ops(&site, swap_of, at_start);
    assert_eq!(start_gate(&blind, &site.state, &mut collect(&mut lines)), Gate::Go);
    assert!(lines.is_empty());
    Ok(())
}


#[test]
fn the_production_gate_is_wired_to_the_production_calls() -> TestResult {
    assert_eq!(PRODUCTION_CONFIRM.program, agent_windows::install::PROGRAM_PATH);
    assert!(std::ptr::fn_addr_eq(
        PRODUCTION_CONFIRM.image,
        agent_windows::update_install::open_current_image as fn() -> io::Result<HeldImage>
    ));
    assert!(std::ptr::fn_addr_eq(PRODUCTION_CONFIRM.protect, agent_windows::update_stage::PROTECT_FN));
    assert!(std::ptr::fn_addr_eq(
        PRODUCTION_CONFIRM.open,
        agent_windows::agent_file::platform_openers().trusted
    ));
    assert!(std::ptr::fn_addr_eq(
        PRODUCTION_CONFIRM.now,
        agent_windows::update_stage::wall_seconds as fn() -> u64
    ));
    assert!(std::ptr::fn_addr_eq(
        PRODUCTION_CONFIRM.swap,
        agent_windows::update_swap::production_swap as fn(Arc<HeldImage>) -> SwapEnv
    ));
    assert!(std::ptr::fn_addr_eq(
        PRODUCTION_CONFIRM.lock,
        open_lock_file as fn(&Path) -> io::Result<fs::File>
    ));
    assert!(std::ptr::fn_addr_eq(
        agent_windows::service::PRODUCTION.confirm.now,
        PRODUCTION_CONFIRM.now
    ));
    Ok(())
}
