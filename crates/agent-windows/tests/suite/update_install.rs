#![cfg(unix)]


use crate::agent;
use crate::types;
use agent::install_agent_file;
use agent_channel::spool_dirs::accept_any_entries;
use agent_windows::agent_file::{open_plain, platform_openers};
use agent_windows::envelope::OwnLine;
use agent_windows::install::hex_text;
use agent_windows::install::PROGRAM_PATH;
use agent_windows::lock::{open_existing_lock_file, open_lock_file};
use agent_windows::release::{open_existing_audit_file, RELEASE_OPENS};
use agent_windows::serve::{start_site_locked, start_site_opening, ServeError, StartError, CREATING_OPENS};
use agent_windows::service::{check_location, service_location, PRODUCTION};
use agent_windows::types::{IdentityFn, ReopenFn};
use agent_windows::update_install::{
    abandon_pending, check_same_image, held_identity, image_digest, location_matches, open_current_image, open_held, parse_pending, read_pending,
    reap_program_temp, record_install, recover_pending, render_pending, restore_highest, settle_pending, update_start, write_state, HeldImage,
    PendingMarker, Recovery, StateFiles, MAX_PENDING_BYTES, UPDATE_TEMP_FILE, WORD_IMAGE_UNREADABLE, WORD_STATE_UNWRITABLE, WORD_UNEXPECTED_LOCATION,
    WORD_UPDATE_ABORTED,
};
use agent_windows::update_stage::{wall_seconds, PROTECT_FN};
use core_audit::log::open_file_log;
use serde_json::{json, Map, Value};
use siem_ingest::parse::check_message;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::ptr::fn_addr_eq;
use std::sync::LazyLock;
use sys_windows::pe_version::MAX_FILE_BYTES;
use sys_windows::service_plan::executable_digest;
use sys_windows::types::{ProtectedDir, ServiceError};
use tempfile::{tempdir, TempDir};
use types::TestResult;


const OWNER_ONLY: u32 = 0o700;


const DIGEST_CHARS: usize = 64;


const VERSION: &str = "0.2.0";


const PRIOR: &str = "0.1.5";


const CREATED: u64 = 1_700_000_000;


const GOOD_SETTINGS: &str = "audit_file: audit-log\n";


const STATE_UNREADABLE: &str = "state_unreadable";


const MARKER_LINES: usize = 6;


const START_SECOND: u64 = 1_766_448_123;


const START_TIME: &str = "2025-12-23T00:02:03Z";


const LINE_LIMIT: usize = 524_288;


const NOT_UTF8: [u8; 2] = [0xff, 0xfe];


fn digest_of(letter: &str) -> String {
    letter.repeat(DIGEST_CHARS)
}


fn marker_with(new_sha256: String, prior_highest: Option<&str>) -> PendingMarker {
    PendingMarker {
        version: VERSION.to_owned(),
        previous_sha256: digest_of("b"),
        new_sha256,
        starts: 0,
        created: CREATED,
        prior_highest: prior_highest.map(str::to_owned),
    }
}


fn plain_rename(from: &str, to: &str, directory: &Path) -> io::Result<()> {
    fs::rename(directory.join(from), directory.join(to))
}


fn with_files<Output>(directory: &Path, body: impl FnOnce(&StateFiles<'_>) -> Output) -> Output {
    let rename = |from: &str, to: &str| plain_rename(from, to, directory);
    body(&StateFiles { directory, rename: &rename })
}


fn refusing_rename(_from: &str, _to: &str) -> io::Result<()> {
    Err(io::Error::from(io::ErrorKind::PermissionDenied))
}


fn files_that_fail(directory: &Path) -> StateFiles<'_> {
    StateFiles {
        directory,
        rename: &refusing_rename,
    }
}


fn image_file(directory: &Path, bytes: &[u8]) -> Result<HeldImage, Box<dyn std::error::Error>> {
    let path = directory.join("image.exe");
    fs::write(&path, bytes)?;
    let file = open_held(&path)?;
    Ok(HeldImage { path, file })
}


fn held_directory(path: &Path) -> Result<ProtectedDir, ServiceError> {
    fs::File::open(path)
        .map(|handle| ProtectedDir {
            path: path.to_path_buf(),
            handle,
        })
        .map_err(|_failure| ServiceError::NotElevated)
}


fn failing_identity(_file: &fs::File) -> io::Result<(u64, u64)> {
    Err(io::Error::from(io::ErrorKind::PermissionDenied))
}


fn failing_reopen(_path: &Path) -> io::Result<fs::File> {
    Err(io::Error::from(io::ErrorKind::NotFound))
}


fn leaked(path: &Path) -> &'static str {
    Box::leak(path.to_string_lossy().into_owned().into_boxed_str())
}


fn site(root: &Path) -> Result<(PathBuf, PathBuf), Box<dyn std::error::Error>> {
    let state = root.join("state");
    let spool_dir = root.join("spool");
    [&state, &spool_dir].iter().try_for_each(|directory| {
        fs::create_dir(directory)?;
        fs::set_permissions(directory, fs::Permissions::from_mode(OWNER_ONLY))
    })?;
    fs::write(state.join("settings.yaml"), GOOD_SETTINGS)?;
    install_agent_file(&state, &spool_dir.join("spool"))?;
    Ok((state, spool_dir.join("spool")))
}


#[test]
fn a_marker_is_the_six_lines_and_reads_back() -> TestResult {
    let marker = marker_with(digest_of("c"), Some(PRIOR));
    let text = render_pending(&marker);
    assert_eq!(text.lines().count(), MARKER_LINES);
    assert_eq!(parse_pending(&text), Some(marker));
    let first = marker_with(digest_of("c"), None);
    assert!(render_pending(&first).ends_with("prior_highest none\n"));
    assert_eq!(parse_pending(&render_pending(&first)), Some(first));
    Ok(())
}


#[test]
fn every_other_form_of_a_marker_is_refused() -> TestResult {
    let text = render_pending(&marker_with(digest_of("c"), Some(PRIOR)));
    let upper = digest_of("C");
    let short = "a".repeat(DIGEST_CHARS - 1);
    let forms = [
        text.replace("version 0.2.0", "version 0.2"),
        text.replace("version 0.2.0\n", ""),
        text.replace("previous_sha256", "previous"),
        text.replace(&digest_of("c"), &upper),
        text.replace(&digest_of("b"), &short),
        text.replace("starts 0", "starts +1"),
        text.replace("starts 0", "starts 00"),
        text.replace("starts 0", "starts x"),
        text.replace("created 1700000000", "created -1"),
        text.replace("prior_highest 0.1.5", "prior_highest 0.1"),
        text.replace("prior_highest 0.1.5", "prior_highest 0.2.0"),
        text.replace("prior_highest 0.1.5", "prior_highest 0.3.0"),
        text.replace("prior_highest 0.1.5", "prior_highest"),
        text.trim_end().to_owned(),
        format!("{text}extra 1\n"),
        String::new(),
    ];
    forms.iter().for_each(|form| assert_eq!(parse_pending(form), None, "{form}"));
    Ok(())
}


#[test]
fn a_marker_on_disk_is_read_capped_and_a_bad_one_is_named() -> TestResult {
    let root = tempdir()?;
    assert_eq!(read_pending(open_plain, root.path())?, None);
    let path = root.path().join("pending");
    let marker = marker_with(digest_of("c"), None);
    fs::write(&path, render_pending(&marker))?;
    assert_eq!(read_pending(open_plain, root.path()), Ok(Some(marker)));
    fs::write(&path, "x".repeat(usize::try_from(MAX_PENDING_BYTES)? + 1))?;
    assert_eq!(read_pending(open_plain, root.path()), Err(STATE_UNREADABLE));
    fs::write(&path, NOT_UTF8)?;
    assert_eq!(read_pending(open_plain, root.path()), Err(STATE_UNREADABLE));
    fs::write(&path, "garbage\n")?;
    assert_eq!(read_pending(open_plain, root.path()), Err(STATE_UNREADABLE));
    fs::remove_file(&path)?;
    fs::create_dir(&path)?;
    assert_eq!(read_pending(open_plain, root.path()), Err(STATE_UNREADABLE));
    Ok(())
}


#[test]
fn a_state_file_is_written_as_a_temporary_flushed_and_renamed() -> TestResult {
    let root = tempdir()?;
    fs::write(root.path().join("highest.update"), "stale")?;
    with_files(root.path(), |files| write_state(files, "highest", "0.2.0\n"))?;
    assert_eq!(fs::read_to_string(root.path().join("highest"))?, "0.2.0\n");
    assert!(!root.path().join("highest.update").exists());
    with_files(root.path(), |files| write_state(files, "highest", "0.3.0\n"))?;
    assert_eq!(fs::read_to_string(root.path().join("highest"))?, "0.3.0\n");
    Ok(())
}


#[test]
fn a_failed_write_leaves_neither_the_name_nor_the_temporary() -> TestResult {
    let root = tempdir()?;
    assert_eq!(write_state(&files_that_fail(root.path()), "pending", "x"), Err(WORD_STATE_UNWRITABLE));
    assert!(!root.path().join("pending").exists() && !root.path().join("pending.update").exists());
    fs::create_dir(root.path().join("highest.update"))?;
    assert_eq!(
        with_files(root.path(), |files| write_state(files, "highest", "x")),
        Err(WORD_STATE_UNWRITABLE)
    );
    fs::remove_dir(root.path().join("highest.update"))?;
    let missing = root.path().join("missing");
    assert_eq!(
        with_files(&missing, |files| write_state(files, "highest", "x")),
        Err(WORD_STATE_UNWRITABLE)
    );
    Ok(())
}


#[test]
fn a_temporary_that_cannot_be_removed_is_still_a_named_failure() -> TestResult {
    let root = tempdir()?;
    let directory = root.path();
    let swapping = |from: &str, _to: &str| {
        fs::remove_file(directory.join(from))?;
        fs::create_dir(directory.join(from))?;
        Err(io::Error::from(io::ErrorKind::PermissionDenied))
    };
    let files = StateFiles {
        directory,
        rename: &swapping,
    };
    assert_eq!(write_state(&files, "pending", "x"), Err(WORD_STATE_UNWRITABLE));
    Ok(())
}


#[test]
fn highest_goes_back_to_the_prior_version_or_to_no_file() -> TestResult {
    let root = tempdir()?;
    with_files(root.path(), |files| restore_highest(files, Some(PRIOR)))?;
    assert_eq!(fs::read_to_string(root.path().join("highest"))?, format!("{PRIOR}\n"));
    with_files(root.path(), |files| restore_highest(files, None))?;
    assert!(!root.path().join("highest").exists());
    with_files(root.path(), |files| restore_highest(files, None))?;
    fs::create_dir(root.path().join("highest"))?;
    assert_eq!(with_files(root.path(), |files| restore_highest(files, None)), Err(WORD_STATE_UNWRITABLE));
    Ok(())
}


#[test]
fn an_abandoned_install_restores_highest_only_while_it_holds_the_marker_version() -> TestResult {
    let root = tempdir()?;
    let marker = marker_with(digest_of("c"), Some(PRIOR));
    fs::write(root.path().join("pending"), render_pending(&marker))?;
    fs::write(root.path().join("highest"), format!("{VERSION}\n"))?;
    with_files(root.path(), |files| abandon_pending(files, open_plain, &marker))?;
    assert_eq!(fs::read_to_string(root.path().join("highest"))?, format!("{PRIOR}\n"));
    assert!(!root.path().join("pending").exists());
    fs::write(root.path().join("pending"), render_pending(&marker))?;
    fs::write(root.path().join("highest"), "0.9.0\n")?;
    with_files(root.path(), |files| abandon_pending(files, open_plain, &marker))?;
    assert_eq!(fs::read_to_string(root.path().join("highest"))?, "0.9.0\n");
    fs::remove_file(root.path().join("highest"))?;
    let first = marker_with(digest_of("c"), None);
    with_files(root.path(), |files| abandon_pending(files, open_plain, &first))?;
    assert!(!root.path().join("highest").exists());
    Ok(())
}


#[test]
fn an_abandon_that_cannot_read_highest_or_remove_the_marker_is_named() -> TestResult {
    let root = tempdir()?;
    let marker = marker_with(digest_of("c"), None);
    fs::write(root.path().join("highest"), "x".repeat(MAX_PENDING_BYTES.try_into()?))?;
    assert_eq!(
        with_files(root.path(), |files| abandon_pending(files, open_plain, &marker)),
        Err(STATE_UNREADABLE)
    );
    fs::remove_file(root.path().join("highest"))?;
    fs::create_dir(root.path().join("pending"))?;
    assert_eq!(
        with_files(root.path(), |files| abandon_pending(files, open_plain, &marker)),
        Err(WORD_STATE_UNWRITABLE)
    );
    Ok(())
}


#[test]
fn an_install_record_is_the_marker_then_highest_and_a_failure_undoes_both() -> TestResult {
    let root = tempdir()?;
    let marker = marker_with(digest_of("c"), Some(PRIOR));
    with_files(root.path(), |files| record_install(files, open_plain, &marker))?;
    assert_eq!(read_pending(open_plain, root.path()), Ok(Some(marker.clone())));
    assert_eq!(fs::read_to_string(root.path().join("highest"))?, format!("{VERSION}\n"));
    fs::remove_file(root.path().join("pending"))?;
    fs::remove_file(root.path().join("highest"))?;
    assert_eq!(
        record_install(&files_that_fail(root.path()), open_plain, &marker),
        Err(WORD_STATE_UNWRITABLE)
    );
    assert!(!root.path().join("pending").exists() && !root.path().join("highest").exists());
    let directory = root.path();
    let failing_on_highest = |from: &str, to: &str| {
        if to == "highest" {
            Err(io::Error::from(io::ErrorKind::PermissionDenied))
        } else {
            plain_rename(from, to, directory)
        }
    };
    let files = StateFiles {
        directory,
        rename: &failing_on_highest,
    };
    assert_eq!(record_install(&files, open_plain, &marker), Err(WORD_STATE_UNWRITABLE));
    assert!(!root.path().join("pending").exists(), "the marker is removed with the failed record");
    fs::write(root.path().join("highest"), "x".repeat(MAX_PENDING_BYTES.try_into()?))?;
    assert_eq!(record_install(&files, open_plain, &marker), Err(WORD_STATE_UNWRITABLE));
    Ok(())
}


#[test]
fn the_held_image_is_hashed_from_its_own_handle_even_after_its_name_is_replaced() -> TestResult {
    let root = tempdir()?;
    let image = image_file(root.path(), b"old image bytes")?;
    let expected = hex_text(&executable_digest(b"old image bytes"));
    assert_eq!(image_digest(&image.file), Ok(expected.clone()));
    fs::write(root.path().join("other.exe"), b"new image bytes")?;
    fs::rename(root.path().join("other.exe"), &image.path)?;
    assert_eq!(image_digest(&image.file), Ok(expected));
    assert_eq!(fs::read(&image.path)?, b"new image bytes");
    Ok(())
}


#[test]
fn an_unreadable_or_oversized_image_is_named() -> TestResult {
    let root = tempdir()?;
    let write_only = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(root.path().join("w.exe"))?;
    assert_eq!(image_digest(&write_only), Err(WORD_IMAGE_UNREADABLE));
    let huge = root.path().join("huge.exe");
    let file = fs::File::create(&huge)?;
    file.set_len(MAX_FILE_BYTES + 1)?;
    assert_eq!(image_digest(&open_held(&huge)?), Err(WORD_IMAGE_UNREADABLE));
    file.set_len(MAX_FILE_BYTES)?;
    assert!(image_digest(&open_held(&huge)?).is_ok());
    Ok(())
}


#[test]
fn the_running_image_is_opened_once_by_its_own_path() -> TestResult {
    let image = open_current_image()?;
    assert_eq!(image.path, std::env::current_exe()?);
    assert!(held_identity(&image.file)?.1 > 0);
    Ok(())
}


#[test]
fn the_held_image_must_be_the_file_at_the_program_path() -> TestResult {
    let root = tempdir()?;
    let image = image_file(root.path(), b"one")?;
    let tools: (IdentityFn, ReopenFn) = (held_identity, open_held);
    assert_eq!(check_same_image(&image, &image.path, tools), Ok(()));
    fs::write(root.path().join("other.exe"), b"two")?;
    fs::rename(root.path().join("other.exe"), &image.path)?;
    assert_eq!(check_same_image(&image, &image.path, tools), Err(WORD_UNEXPECTED_LOCATION));
    assert_eq!(
        check_same_image(&image, &image.path, (held_identity, failing_reopen)),
        Err(WORD_UNEXPECTED_LOCATION)
    );
    assert_eq!(
        check_same_image(&image, &image.path, (failing_identity, open_held)),
        Err(WORD_UNEXPECTED_LOCATION)
    );
    Ok(())
}


#[test]
fn the_service_runs_only_from_the_program_path() -> TestResult {
    assert!(location_matches(Path::new("/a/b.exe"), "/a/b.exe"));
    assert!(!location_matches(Path::new("/a/B.exe"), "/a/b.exe"));
    assert!(check_location(Ok(PathBuf::from("/a/b.exe")), "/a/b.exe").is_ok());
    assert!(matches!(
        check_location(Ok(PathBuf::from("/a/c.exe")), "/a/b.exe"),
        Err(ServeError::UnexpectedLocation)
    ));
    assert!(matches!(
        check_location(Err(io::Error::from(io::ErrorKind::NotFound)), "/a/b.exe"),
        Err(ServeError::Program(_))
    ));
    assert!(matches!(service_location(), Err(ServeError::UnexpectedLocation)));
    Ok(())
}


#[test]
fn the_start_decides_from_the_digest_of_the_held_image() -> TestResult {
    let root = tempdir()?;
    let image = image_file(root.path(), b"running image")?;
    let update = root.path().join("update");
    fs::create_dir(&update)?;
    let running = hex_text(&executable_digest(b"running image"));
    assert_eq!(
        with_files(&update, |files| recover_pending(files, open_plain, &image.file)),
        Ok(Recovery::Clear)
    );
    let installed = marker_with(running, Some(PRIOR));
    fs::write(update.join("pending"), render_pending(&installed))?;
    fs::write(update.join("highest"), format!("{VERSION}\n"))?;
    assert_eq!(
        with_files(&update, |files| recover_pending(files, open_plain, &image.file)),
        Ok(Recovery::Installed)
    );
    assert!(update.join("pending").exists());
    assert_eq!(fs::read_to_string(update.join("highest"))?, format!("{VERSION}\n"));
    fs::write(update.join("pending"), render_pending(&marker_with(digest_of("c"), Some(PRIOR))))?;
    assert_eq!(
        with_files(&update, |files| recover_pending(files, open_plain, &image.file)),
        Ok(Recovery::Aborted)
    );
    assert!(!update.join("pending").exists());
    assert_eq!(fs::read_to_string(update.join("highest"))?, format!("{PRIOR}\n"));
    fs::write(update.join("pending"), "garbage")?;
    assert_eq!(
        with_files(&update, |files| recover_pending(files, open_plain, &image.file)),
        Err(STATE_UNREADABLE)
    );
    fs::write(update.join("pending"), render_pending(&marker_with(digest_of("c"), None)))?;
    let write_only = fs::OpenOptions::new().write(true).open(&image.path)?;
    assert_eq!(
        with_files(&update, |files| recover_pending(files, open_plain, &write_only)),
        Err(WORD_IMAGE_UNREADABLE)
    );
    Ok(())
}


fn collect(lines: &mut Vec<(OwnLine, Value)>) -> impl FnMut(OwnLine, Map<String, Value>) -> io::Result<bool> + '_ {
    |kind, fields| {
        lines.push((kind, Value::Object(fields)));
        Ok(true)
    }
}


fn state_of(word: &str) -> (OwnLine, Value) {
    (OwnLine::AgentUpdate, json!({"agent": {"update": {"state": word}}}))
}


#[test]
fn the_start_step_undoes_an_install_that_never_happened_and_names_it() -> TestResult {
    let root = tempdir()?;
    let image = image_file(root.path(), b"running image")?;
    let state = root.path().join("state");
    let update = state.join("update");
    fs::create_dir_all(&update)?;
    fs::write(update.join("pending"), render_pending(&marker_with(digest_of("c"), Some(PRIOR))))?;
    fs::write(update.join("highest"), format!("{VERSION}\n"))?;
    let program = image.path.to_string_lossy().into_owned();
    let mut lines = Vec::new();
    update_start((&state, &program), (open_plain, held_directory), &image, &mut collect(&mut lines));
    assert_eq!(lines, vec![state_of(WORD_UPDATE_ABORTED)]);
    assert!(!update.join("pending").exists());
    assert_eq!(fs::read_to_string(update.join("highest"))?, format!("{PRIOR}\n"));
    let mut quiet = Vec::new();
    update_start((&state, &program), (open_plain, held_directory), &image, &mut collect(&mut quiet));
    assert!(quiet.is_empty());
    Ok(())
}


#[test]
fn the_start_step_leaves_an_install_that_happened_and_an_image_elsewhere_alone() -> TestResult {
    let root = tempdir()?;
    let image = image_file(root.path(), b"running image")?;
    let state = root.path().join("state");
    let update = state.join("update");
    fs::create_dir_all(&update)?;
    let text = render_pending(&marker_with(hex_text(&executable_digest(b"running image")), None));
    fs::write(update.join("pending"), &text)?;
    let program = image.path.to_string_lossy().into_owned();
    let mut lines = Vec::new();
    update_start((&state, &program), (open_plain, held_directory), &image, &mut collect(&mut lines));
    assert!(lines.is_empty());
    assert_eq!(fs::read_to_string(update.join("pending"))?, text);
    fs::write(update.join("pending"), render_pending(&marker_with(digest_of("c"), None)))?;
    update_start(
        (&state, "/elsewhere/ostyr-agent-windows.exe"),
        (open_plain, held_directory),
        &image,
        &mut collect(&mut lines),
    );
    assert!(lines.is_empty() && update.join("pending").exists());
    Ok(())
}


#[test]
fn a_marker_that_cannot_be_settled_is_spooled_by_name_and_a_failed_spool_is_logged() -> TestResult {
    let root = tempdir()?;
    let image = image_file(root.path(), b"running image")?;
    let state = root.path().join("state");
    let update = state.join("update");
    fs::create_dir_all(&update)?;
    fs::write(update.join("pending"), "garbage")?;
    let program = image.path.to_string_lossy().into_owned();
    let mut lines = Vec::new();
    update_start((&state, &program), (open_plain, held_directory), &image, &mut collect(&mut lines));
    assert_eq!(lines, vec![state_of(STATE_UNREADABLE)]);
    let mut refused = Vec::new();
    update_start(
        (&state, &program),
        (open_plain, |_path| Err(ServiceError::NotElevated)),
        &image,
        &mut collect(&mut refused),
    );
    assert_eq!(refused, vec![state_of(STATE_UNREADABLE)]);
    let blocked = root.path().join("blocked");
    fs::create_dir(&blocked)?;
    fs::write(blocked.join("update"), "x")?;
    let mut unreadable = Vec::new();
    update_start((&blocked, &program), (open_plain, held_directory), &image, &mut collect(&mut unreadable));
    assert_eq!(unreadable, vec![state_of(STATE_UNREADABLE)]);
    let mut failing = |_kind: OwnLine, _fields: Map<String, Value>| Err(io::Error::from(io::ErrorKind::StorageFull));
    update_start((&state, &program), (open_plain, held_directory), &image, &mut failing);
    assert!(settle_pending(&update, (open_plain, held_directory), &image.file).is_err());
    Ok(())
}


#[test]
fn the_program_directory_temporary_is_removed_whatever_it_is() -> TestResult {
    let root = tempdir()?;
    assert_eq!(reap_program_temp(root.path()), 0);
    fs::write(root.path().join(UPDATE_TEMP_FILE), "x")?;
    assert_eq!(reap_program_temp(root.path()), 1);
    assert!(!root.path().join(UPDATE_TEMP_FILE).exists());
    fs::create_dir(root.path().join(UPDATE_TEMP_FILE))?;
    assert_eq!(reap_program_temp(root.path()), 0);
    Ok(())
}


static INSTALLED: LazyLock<Result<(TempDir, PathBuf), String>> = LazyLock::new(|| {
    let directory = tempdir().map_err(|failure| failure.to_string())?;
    let path = directory.path().join("ostyr-agent-windows.exe");
    fs::write(&path, b"installed image").map_err(|failure| failure.to_string())?;
    Ok((directory, path))
});


fn installed_image() -> io::Result<HeldImage> {
    let path = INSTALLED
        .as_ref()
        .map(|(_directory, program)| program.clone())
        .map_err(|text| io::Error::other(text.clone()))?;
    open_held(&path).map(|file| HeldImage { path, file })
}


#[test]
fn the_start_recovers_before_the_reaper_and_reaps_the_program_temporary() -> TestResult {
    let root = tempdir()?;
    let (state, spool) = site(root.path())?;
    let (program_holder, program_ref) = INSTALLED.as_ref().map_err(|text| io::Error::other(text.clone()))?;
    let program_directory = program_holder.path().to_path_buf();
    let program = program_ref.clone();
    let update = state.join("update");
    let stage = update.join("stage");
    fs::create_dir_all(&stage)?;
    fs::write(stage.join("leftover.exe"), "x")?;
    fs::write(update.join("pending"), render_pending(&marker_with(digest_of("c"), Some(PRIOR))))?;
    fs::write(update.join("highest"), format!("{VERSION}\n"))?;
    fs::write(program_directory.join(UPDATE_TEMP_FILE), "x")?;
    let opens = agent_windows::serve::SiteOpens {
        image: installed_image,
        protect: held_directory,
        program: leaked(&program),
        ..CREATING_OPENS
    };
    let started = start_site_opening(&state, &spool, accept_any_entries, (&platform_openers(), &opens))?;
    assert!(!update.join("pending").exists());
    assert_eq!(fs::read_to_string(update.join("highest"))?, format!("{PRIOR}\n"));
    assert!(
        fs::read_dir(&stage)?.next().is_none(),
        "the stage is reaped only after the marker is gone"
    );
    assert!(!program_directory.join(UPDATE_TEMP_FILE).exists());
    assert!(fs::read_to_string(&spool)?.contains(WORD_UPDATE_ABORTED));
    assert_eq!(started.image.path, program);
    Ok(())
}


fn start_clock() -> u64 {
    START_SECOND
}


#[test]
fn a_start_spools_a_refused_overlay_then_an_unreadable_marker_with_the_time_of_its_own_clock() -> TestResult {
    let root = tempdir()?;
    let (state, spool) = site(root.path())?;
    let program = INSTALLED
        .as_ref()
        .map(|(_holder, path)| path)
        .map_err(|text| io::Error::other(text.clone()))?;
    fs::create_dir_all(state.join("update"))?;
    fs::write(state.join("policy.yaml"), "poll_interval_seconds: \u{e9}\n")?;
    fs::write(state.join("update").join("pending"), "garbage")?;
    let opens = agent_windows::serve::SiteOpens {
        image: installed_image,
        protect: held_directory,
        program: leaked(program),
        now: start_clock,
        ..CREATING_OPENS
    };
    let started = start_site_locked(&state, &spool, accept_any_entries, (&platform_openers(), &opens), None)?;
    let text = fs::read_to_string(&spool)?;
    let lines: Vec<Value> = text.lines().map(serde_json::from_str).collect::<Result<_, _>>()?;
    let expected = |dataset: &str, agent: Value| {
        json!({
            "@timestamp": START_TIME,
            "ecs": {"version": "8.11"},
            "event": {"kind": "state", "dataset": dataset},
            "agent": agent,
        })
    };
    assert_eq!(
        lines,
        vec![
            expected("ostyr.agent.policy", json!({"policy": {"state": "policy_refused", "reason": "charset"}})),
            expected("ostyr.agent.update", json!({"update": {"state": STATE_UNREADABLE}})),
        ]
    );
    text.lines()
        .try_for_each(|line| check_message(line.as_bytes(), LINE_LIMIT).map(|_time| ()))?;
    assert!(fs::read_to_string(state.join("audit-log"))?.contains("policy.refused_at_start"));
    assert!(state.join("policy.yaml.refused").is_file() && !state.join("policy.yaml").exists());
    drop(started);
    Ok(())
}


fn no_image() -> io::Result<HeldImage> {
    Err(io::Error::from(io::ErrorKind::NotFound))
}


#[test]
fn a_start_that_cannot_open_its_own_image_is_refused() -> TestResult {
    let root = tempdir()?;
    let (state, spool) = site(root.path())?;
    let opens = agent_windows::serve::SiteOpens {
        image: no_image,
        ..CREATING_OPENS
    };
    let refused = start_site_opening(&state, &spool, accept_any_entries, (&platform_openers(), &opens)).err();
    assert!(matches!(refused, Some(StartError::Image(_))), "{refused:?}");
    Ok(())
}


#[test]
fn the_creating_opens_are_the_production_ones() -> TestResult {
    assert_eq!(CREATING_OPENS.program, PROGRAM_PATH);
    assert!(fn_addr_eq(CREATING_OPENS.image, open_current_image as fn() -> io::Result<HeldImage>));
    assert!(fn_addr_eq(CREATING_OPENS.protect, PROTECT_FN));
    assert!(fn_addr_eq(CREATING_OPENS.lock, open_lock_file as fn(&Path) -> io::Result<fs::File>));
    assert!(fn_addr_eq(CREATING_OPENS.audit, open_file_log as fn(&Path) -> _));
    assert!(fn_addr_eq(CREATING_OPENS.now, wall_seconds as fn() -> u64));
    Ok(())
}


#[test]
fn the_release_opens_are_the_production_ones() -> TestResult {
    assert_eq!(RELEASE_OPENS.program, PROGRAM_PATH);
    assert!(fn_addr_eq(RELEASE_OPENS.image, open_current_image as fn() -> io::Result<HeldImage>));
    assert!(fn_addr_eq(RELEASE_OPENS.protect, PROTECT_FN));
    assert!(fn_addr_eq(
        RELEASE_OPENS.lock,
        open_existing_lock_file as fn(&Path) -> io::Result<fs::File>
    ));
    assert!(fn_addr_eq(RELEASE_OPENS.audit, open_existing_audit_file as fn(&Path) -> _));
    assert!(fn_addr_eq(RELEASE_OPENS.now, wall_seconds as fn() -> u64));
    Ok(())
}


#[test]
fn the_service_location_guard_is_wired_and_refuses_the_test_binary() -> TestResult {
    assert!(fn_addr_eq(PRODUCTION.location, service_location as fn() -> Result<(), ServeError>));
    assert!(fn_addr_eq(
        PRODUCTION.stage,
        agent_windows::serve::keep_stage as agent_windows::types::StageHook
    ));
    assert!(matches!((PRODUCTION.location)(), Err(ServeError::UnexpectedLocation)));
    Ok(())
}
