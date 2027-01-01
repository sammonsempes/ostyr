use crate::isolation_common as isolation;
use crate::rig::{digest_of, now_fixed, order_for, put, NEWER, NOW, SEED};
use crate::types::TestResult;
use agent_channel::model::FREE_SPACE_MARGIN_BYTES;
use agent_windows::policy::WORD_STATE_UNREADABLE;
use agent_windows::update_install::{
    open_held, parse_pending, record_install, rename_in, settle_pending, HeldImage, PendingMarker, Recovery, StateFiles, PREVIOUS_FILE,
    UPDATE_TEMP_FILE, WORD_IMAGE_UNREADABLE, WORD_STATE_UNWRITABLE, WORD_UNEXPECTED_LOCATION,
};
use agent_windows::update_stage::{
    StageEnv, UpdateOrder, HIGHEST_FILE, PENDING_FILE, STAGE_DIR, UPDATE_DIR, WORD_DIGEST_MISMATCH, WORD_FETCH_FAILED, WORD_NO_SPACE,
};
use agent_windows::update_swap::{
    check_room, install_staged, prior_highest, production_swap, read_staged, Sinks, PROGRAM_FILE, WORD_INSTALL_BROKEN, WORD_INSTALL_FAILED,
    WORD_PROGRAM_REFUSED,
};
use std::cell::{Cell, RefCell};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::ptr::fn_addr_eq;
use std::sync::Arc;
use sys_windows::types::{ProtectedDir, UpdateFileError};
use tempfile::{tempdir, TempDir};


const NEW_IMAGE: &[u8] = b"the new image, longer than the old one";


const NOT_UTF8_LINE: [u8; 3] = [0xff, 0xfe, b'\n'];


const PRIOR: &str = "0.1.5";


const MARKER_RENAME: &str = "pending.update";


const HIGHEST_RENAME: &str = "highest.update";


struct Fixture {
    root: TempDir,
    env: StageEnv,
    order: UpdateOrder,
    update: ProtectedDir,
    stage: ProtectedDir,
}


fn fixture(prepare: impl FnOnce(&mut StageEnv)) -> Result<Fixture, Box<dyn std::error::Error>> {
    isolation::force_logging()?;
    let root = tempdir()?;
    let mut env = isolation::stage_base(root.path())?;
    env.now = now_fixed;
    prepare(&mut env);
    let order = order_for(NEW_IMAGE, NEWER, SEED)?;
    let update = isolation::protect_plain(&root.path().join(UPDATE_DIR)).map_err(|_error| "update directory")?;
    let stage = isolation::protect_plain(&root.path().join(UPDATE_DIR).join(STAGE_DIR)).map_err(|_error| "stage directory")?;
    put(&stage.path, &order.sha256, NEW_IMAGE)?;
    Ok(Fixture {
        root,
        env,
        order,
        update,
        stage,
    })
}


fn program(fixture: &Fixture) -> PathBuf {
    fixture.root.path().join("program")
}


fn current(fixture: &Fixture) -> PathBuf {
    program(fixture).join(PROGRAM_FILE)
}


fn previous(fixture: &Fixture) -> PathBuf {
    program(fixture).join(PREVIOUS_FILE)
}


fn temporary(fixture: &Fixture) -> PathBuf {
    program(fixture).join(UPDATE_TEMP_FILE)
}


fn marker_path(fixture: &Fixture) -> PathBuf {
    fixture.update.path.join(PENDING_FILE)
}


fn highest_path(fixture: &Fixture) -> PathBuf {
    fixture.update.path.join(HIGHEST_FILE)
}


fn staged_path(fixture: &Fixture) -> PathBuf {
    fixture.stage.path.join(format!("{}.exe", fixture.order.sha256))
}


struct Run {
    result: Result<(), &'static str>,
    seen_at_intent: Vec<String>,
    broken: usize,
}


fn snapshot(fixture: &Fixture) -> Result<String, Box<dyn std::error::Error>> {
    let image = if current(fixture).exists() {
        if fs::read(current(fixture))? == isolation::OLD_IMAGE {
            "old"
        } else {
            "new"
        }
    } else {
        "none"
    };
    Ok(format!(
        "current={image} previous={} marker={} highest={} temp={}",
        previous(fixture).exists(),
        marker_path(fixture).exists(),
        highest_path(fixture).exists(),
        temporary(fixture).exists()
    ))
}


fn install_with_intent(fixture: &Fixture, intent_answer: Result<(), &'static str>) -> Result<Run, Box<dyn std::error::Error>> {
    let seen = RefCell::new(Vec::new());
    let broken = Cell::new(0);
    let intent = || {
        seen.borrow_mut().push(snapshot(fixture).unwrap_or_else(|error| error.to_string()));
        intent_answer
    };
    let report = || broken.set(broken.get() + 1);
    let result = install_staged(
        &fixture.env,
        &fixture.order,
        (&fixture.update, &fixture.stage),
        &Sinks {
            intent: &intent,
            broken: &report,
        },
    );
    Ok(Run {
        result,
        seen_at_intent: seen.into_inner(),
        broken: broken.get(),
    })
}


fn install_once(fixture: &Fixture) -> Result<Run, Box<dyn std::error::Error>> {
    install_with_intent(fixture, Ok(()))
}


fn nothing_changed(fixture: &Fixture) -> TestResult {
    assert_eq!(snapshot(fixture)?, "current=old previous=false marker=false highest=false temp=false");
    assert_eq!(fs::read(current(fixture))?, isolation::OLD_IMAGE);
    Ok(())
}


#[test]
fn a_good_install_puts_the_record_on_disk_before_the_first_rename_and_leaves_the_marker() -> TestResult {
    let site = fixture(|_env| {})?;
    let outcome = install_once(&site)?;
    assert_eq!(outcome.result, Ok(()));
    assert_eq!(outcome.seen_at_intent, ["current=old previous=false marker=true highest=true temp=true"]);
    assert_eq!(fs::read(current(&site))?, NEW_IMAGE);
    assert_eq!(fs::read(previous(&site))?, isolation::OLD_IMAGE);
    assert!(!temporary(&site).exists() && !staged_path(&site).exists());
    let marker = parse_pending(&fs::read_to_string(marker_path(&site))?).ok_or("the marker is not a marker")?;
    assert_eq!(
        marker,
        PendingMarker {
            version: NEWER.to_owned(),
            previous_sha256: digest_of(isolation::OLD_IMAGE),
            new_sha256: digest_of(NEW_IMAGE),
            starts: 0,
            created: NOW,
            prior_highest: None,
        }
    );
    assert_eq!(fs::read_to_string(highest_path(&site))?, format!("{NEWER}\n"));
    assert_eq!(outcome.broken, 0);
    Ok(())
}


#[test]
fn the_highest_before_the_install_is_the_markers_prior_highest() -> TestResult {
    let site = fixture(|_env| {})?;
    fs::write(highest_path(&site), format!("{PRIOR}\n"))?;
    assert_eq!(install_once(&site)?.result, Ok(()));
    let marker = parse_pending(&fs::read_to_string(marker_path(&site))?).ok_or("the marker is not a marker")?;
    assert_eq!(marker.prior_highest.as_deref(), Some(PRIOR));
    Ok(())
}


#[test]
fn a_staged_file_that_cannot_be_read_or_differs_from_the_signed_bytes_is_refused_before_anything_changes() -> TestResult {
    let missing = fixture(|_env| {})?;
    fs::remove_file(staged_path(&missing))?;
    assert_eq!(install_once(&missing)?.result, Err(WORD_FETCH_FAILED));
    nothing_changed(&missing)?;
    let other = fixture(|_env| {})?;
    fs::write(staged_path(&other), b"other bytes of the same length as new....")?;
    assert_eq!(install_once(&other)?.result, Err(WORD_DIGEST_MISMATCH));
    nothing_changed(&other)?;
    assert!(!staged_path(&other).exists());
    let longer = fixture(|_env| {})?;
    fs::write(staged_path(&longer), [NEW_IMAGE, b"x"].concat())?;
    assert_eq!(install_once(&longer)?.result, Err(WORD_DIGEST_MISMATCH));
    let shorter = fixture(|_env| {})?;
    fs::write(staged_path(&shorter), NEW_IMAGE.get(1..).ok_or("short image")?)?;
    assert_eq!(install_once(&shorter)?.result, Err(WORD_DIGEST_MISMATCH));
    assert!(!staged_path(&longer).exists() && !staged_path(&shorter).exists());
    let directory = fixture(|_env| {})?;
    fs::remove_file(staged_path(&directory))?;
    fs::create_dir(staged_path(&directory))?;
    assert_eq!(install_once(&directory)?.result, Err(WORD_FETCH_FAILED));
    assert!(staged_path(&directory).is_dir());
    Ok(())
}


fn short_by_one(_path: &Path) -> io::Result<u64> {
    Ok(u64::try_from(NEW_IMAGE.len())
        .map_err(io::Error::other)?
        .saturating_add(FREE_SPACE_MARGIN_BYTES)
        - 1)
}


fn exactly_enough(_path: &Path) -> io::Result<u64> {
    Ok(u64::try_from(NEW_IMAGE.len())
        .map_err(io::Error::other)?
        .saturating_add(FREE_SPACE_MARGIN_BYTES))
}


fn unreadable_space(_path: &Path) -> io::Result<u64> {
    Err(io::Error::from(io::ErrorKind::PermissionDenied))
}


#[test]
fn the_program_volume_must_hold_the_image_and_the_margin_before_any_write() -> TestResult {
    let short = fixture(|env| env.swap.free_bytes = short_by_one)?;
    assert_eq!(install_once(&short)?.result, Err(WORD_NO_SPACE));
    nothing_changed(&short)?;
    let exact = fixture(|env| env.swap.free_bytes = exactly_enough)?;
    assert_eq!(install_once(&exact)?.result, Ok(()));
    let unreadable = fixture(|env| env.swap.free_bytes = unreadable_space)?;
    assert_eq!(install_once(&unreadable)?.result, Err(WORD_INSTALL_FAILED));
    nothing_changed(&unreadable)?;
    assert_eq!(check_room(&exact.env.swap, u64::MAX), Err(WORD_NO_SPACE));
    Ok(())
}


fn refuse_directory(_path: &Path) -> Result<ProtectedDir, UpdateFileError> {
    Err(UpdateFileError::DirectoryRefused { reason: "an extra writer" })
}


#[test]
fn a_program_directory_the_judge_refuses_changes_nothing() -> TestResult {
    let site = fixture(|env| env.swap.judge = refuse_directory)?;
    assert_eq!(install_once(&site)?.result, Err(WORD_PROGRAM_REFUSED));
    nothing_changed(&site)
}


fn length_identity(file: &File) -> io::Result<(u64, u64)> {
    Ok((file.metadata()?.len(), 0))
}


fn open_null(_path: &Path) -> io::Result<File> {
    File::open("/dev/null")
}


fn same_identity(_file: &File) -> io::Result<(u64, u64)> {
    Ok((1, 1))
}


fn open_directory(_path: &Path) -> io::Result<File> {
    File::open("/")
}


#[test]
fn an_image_that_is_not_the_file_at_the_program_path_is_refused_before_the_marker() -> TestResult {
    let site = fixture(|env| {
        env.swap.identity = length_identity;
        env.swap.reopen_program = open_null;
    })?;
    assert_eq!(install_once(&site)?.result, Err(WORD_UNEXPECTED_LOCATION));
    nothing_changed(&site)
}


#[test]
fn an_image_that_cannot_be_read_is_refused_before_the_marker() -> TestResult {
    let mut site = fixture(|env| {
        env.swap.identity = same_identity;
        env.swap.reopen_program = open_directory;
    })?;
    site.env.swap.image = Arc::new(HeldImage {
        path: PathBuf::from("/"),
        file: File::open("/")?,
    });
    assert_eq!(install_once(&site)?.result, Err(WORD_IMAGE_UNREADABLE));
    nothing_changed(&site)
}


#[test]
fn a_highest_that_is_not_a_version_line_is_state_unreadable() -> TestResult {
    let site = fixture(|_env| {})?;
    fs::write(highest_path(&site), "garbage")?;
    assert_eq!(install_once(&site)?.result, Err(WORD_STATE_UNREADABLE));
    assert_eq!(fs::read_to_string(highest_path(&site))?, "garbage");
    assert!(!marker_path(&site).exists() && !temporary(&site).exists() && !staged_path(&site).exists());
    fs::write(highest_path(&site), NOT_UTF8_LINE)?;
    assert_eq!(prior_highest(isolation::open_plain, &site.update.path), Err(WORD_STATE_UNREADABLE));
    fs::write(highest_path(&site), PRIOR)?;
    assert_eq!(prior_highest(isolation::open_plain, &site.update.path), Err(WORD_STATE_UNREADABLE));
    fs::write(highest_path(&site), format!("{PRIOR}\n"))?;
    assert_eq!(prior_highest(isolation::open_plain, &site.update.path), Ok(Some(PRIOR.to_owned())));
    fs::remove_file(highest_path(&site))?;
    assert_eq!(prior_highest(isolation::open_plain, &site.update.path), Ok(None));
    Ok(())
}


#[test]
fn an_existing_temporary_is_never_replaced_or_removed() -> TestResult {
    let site = fixture(|_env| {})?;
    fs::write(temporary(&site), b"another install's temporary")?;
    assert_eq!(install_once(&site)?.result, Err(WORD_INSTALL_FAILED));
    assert_eq!(fs::read(temporary(&site))?, b"another install's temporary");
    assert!(!marker_path(&site).exists() && !highest_path(&site).exists());
    assert_eq!(fs::read(current(&site))?, isolation::OLD_IMAGE);
    assert!(!staged_path(&site).exists());
    Ok(())
}


fn create_full(_directory: &ProtectedDir, _name: &str) -> Result<File, UpdateFileError> {
    OpenOptions::new().write(true).open("/dev/full").map_err(|error| UpdateFileError::Io {
        operation: "create",
        kind: error.kind(),
    })
}


fn reopen_missing(_path: &Path) -> io::Result<File> {
    Err(io::Error::from(io::ErrorKind::NotFound))
}


#[test]
fn a_temporary_that_cannot_be_written_or_held_or_read_back_is_removed_and_changes_nothing() -> TestResult {
    let full = fixture(|env| env.swap.create = create_full)?;
    assert_eq!(install_once(&full)?.result, Err(WORD_INSTALL_FAILED));
    nothing_changed(&full)?;
    let missing = fixture(|env| env.swap.reopen_temp = reopen_missing)?;
    assert_eq!(install_once(&missing)?.result, Err(WORD_INSTALL_FAILED));
    nothing_changed(&missing)?;
    let other = fixture(|env| env.swap.reopen_temp = open_null)?;
    assert_eq!(install_once(&other)?.result, Err(WORD_DIGEST_MISMATCH));
    nothing_changed(&other)
}


fn fail_marker(held: &ProtectedDir, from: &str, to: &str) -> io::Result<()> {
    if from == MARKER_RENAME {
        Err(io::Error::from(io::ErrorKind::PermissionDenied))
    } else {
        rename_in(held, from, to)
    }
}


fn fail_highest(held: &ProtectedDir, from: &str, to: &str) -> io::Result<()> {
    if from == HIGHEST_RENAME {
        Err(io::Error::from(io::ErrorKind::PermissionDenied))
    } else {
        rename_in(held, from, to)
    }
}


fn fail_first(held: &ProtectedDir, from: &str, to: &str) -> io::Result<()> {
    if from == PROGRAM_FILE {
        Err(io::Error::from(io::ErrorKind::PermissionDenied))
    } else {
        rename_in(held, from, to)
    }
}


fn fail_second(held: &ProtectedDir, from: &str, to: &str) -> io::Result<()> {
    if from == UPDATE_TEMP_FILE {
        Err(io::Error::from(io::ErrorKind::PermissionDenied))
    } else {
        rename_in(held, from, to)
    }
}


fn fail_second_and_restore(held: &ProtectedDir, from: &str, to: &str) -> io::Result<()> {
    if from == UPDATE_TEMP_FILE || from == PREVIOUS_FILE {
        Err(io::Error::from(io::ErrorKind::PermissionDenied))
    } else {
        rename_in(held, from, to)
    }
}


#[test]
fn a_marker_or_highest_that_cannot_be_written_undoes_both_and_removes_the_temporary() -> TestResult {
    let marker = fixture(|env| env.swap.rename = fail_marker)?;
    assert_eq!(install_once(&marker)?.result, Err(WORD_STATE_UNWRITABLE));
    nothing_changed(&marker)?;
    let highest = fixture(|env| env.swap.rename = fail_highest)?;
    assert_eq!(install_once(&highest)?.result, Err(WORD_STATE_UNWRITABLE));
    nothing_changed(&highest)
}


#[test]
fn an_intent_that_is_not_on_disk_refuses_the_install_before_any_rename_and_restores_highest() -> TestResult {
    let site = fixture(|_env| {})?;
    fs::write(highest_path(&site), format!("{PRIOR}\n"))?;
    let outcome = install_with_intent(&site, Err("audit_unavailable"))?;
    assert_eq!(outcome.result, Err("audit_unavailable"));
    assert_eq!(outcome.seen_at_intent.len(), 1);
    assert_eq!(snapshot(&site)?, "current=old previous=false marker=false highest=true temp=false");
    assert_eq!(fs::read_to_string(highest_path(&site))?, format!("{PRIOR}\n"));
    assert!(!staged_path(&site).exists());
    Ok(())
}


#[test]
fn a_first_rename_that_fails_undoes_the_record_and_the_old_code_goes_on() -> TestResult {
    let site = fixture(|env| env.swap.rename = fail_first)?;
    let outcome = install_once(&site)?;
    assert_eq!(outcome.result, Err(WORD_INSTALL_FAILED));
    assert_eq!(outcome.seen_at_intent.len(), 1);
    nothing_changed(&site)?;
    assert!(!staged_path(&site).exists());
    assert_eq!(outcome.broken, 0);
    Ok(())
}


#[test]
fn a_second_rename_that_fails_puts_the_old_program_back_and_undoes_the_record() -> TestResult {
    let site = fixture(|env| env.swap.rename = fail_second)?;
    let outcome = install_once(&site)?;
    assert_eq!(outcome.result, Err(WORD_INSTALL_FAILED));
    nothing_changed(&site)?;
    assert!(!staged_path(&site).exists());
    assert_eq!(outcome.broken, 0);
    Ok(())
}


#[test]
fn a_second_rename_whose_restore_also_fails_keeps_the_marker_reports_broken_and_never_ends() -> TestResult {
    let site = fixture(|env| env.swap.rename = fail_second_and_restore)?;
    let outcome = install_once(&site)?;
    assert_eq!(outcome.result, Err(WORD_INSTALL_BROKEN));
    assert_eq!(outcome.broken, 1);
    assert_eq!(snapshot(&site)?, "current=none previous=true marker=true highest=true temp=true");
    assert_eq!(fs::read(previous(&site))?, isolation::OLD_IMAGE);
    Ok(())
}


#[test]
fn the_staged_bytes_are_read_through_the_injected_open_and_capped_at_the_signed_size() -> TestResult {
    let site = fixture(|_env| {})?;
    assert_eq!(read_staged(&site.env, &staged_path(&site), &site.order)?, NEW_IMAGE);
    let smaller = UpdateOrder {
        size: site.order.size - 1,
        ..site.order.clone()
    };
    assert_eq!(read_staged(&site.env, &staged_path(&site), &smaller), Err(WORD_DIGEST_MISMATCH));
    Ok(())
}


#[test]
fn the_production_swap_is_the_installed_program_with_the_real_calls() -> TestResult {
    let image = Arc::new(agent_windows::update_install::open_current_image()?);
    let swap = production_swap(image);
    assert_eq!(swap.program_dir, PathBuf::from(agent_windows::install::PROGRAM_DIRECTORY));
    assert_eq!(swap.program_path, PathBuf::from(agent_windows::install::PROGRAM_PATH));
    assert!(fn_addr_eq(swap.rename, rename_in as agent_windows::types::RenameFn));
    assert!(fn_addr_eq(swap.reopen_temp, open_held as agent_windows::types::ReopenFn));
    assert!(fn_addr_eq(swap.reopen_program, open_held as agent_windows::types::ReopenFn));
    assert!(fn_addr_eq(
        swap.identity,
        agent_windows::update_install::held_identity as agent_windows::types::IdentityFn
    ));
    assert!(fn_addr_eq(
        swap.judge,
        agent_windows::update_swap::judge_program as agent_windows::types::JudgeProgramFn
    ));
    assert!(fn_addr_eq(
        swap.create,
        agent_windows::update_swap::create_temp as agent_windows::types::CreateTempFn
    ));
    assert!(fn_addr_eq(
        swap.free_bytes,
        agent_windows::update_swap::free_bytes as agent_windows::types::FreeBytesFn
    ));
    let held = isolation::protect_plain(Path::new("/"));
    assert!((swap.judge)(Path::new(agent_windows::install::PROGRAM_DIRECTORY)).is_err());
    assert!((swap.create)(&held.map_err(|_error| "root")?, "x").is_err());
    assert!((swap.free_bytes)(Path::new("/")).is_err());
    Ok(())
}


fn plain_protect(path: &Path) -> Result<ProtectedDir, sys_windows::types::ServiceError> {
    isolation::protect_plain(path)
}


#[test]
fn each_crash_window_is_settled_by_the_start_step_from_the_image_it_holds() -> TestResult {
    let after_marker = fixture(|_env| {})?;
    let files_rename = |from: &str, to: &str| rename_in(&after_marker.update, from, to);
    let files = StateFiles {
        directory: &after_marker.update.path,
        rename: &files_rename,
    };
    fs::write(highest_path(&after_marker), format!("{PRIOR}\n"))?;
    let marker = PendingMarker {
        version: NEWER.to_owned(),
        previous_sha256: digest_of(isolation::OLD_IMAGE),
        new_sha256: digest_of(NEW_IMAGE),
        starts: 0,
        created: NOW,
        prior_highest: Some(PRIOR.to_owned()),
    };
    record_install(&files, isolation::open_plain, &marker).map_err(|word| word.to_owned())?;
    let old = open_held(&current(&after_marker))?;
    let settled = settle_pending(&after_marker.update.path, (isolation::open_plain, plain_protect), &old);
    assert_eq!(settled, Ok(Recovery::Aborted));
    assert_eq!(
        snapshot(&after_marker)?,
        "current=old previous=false marker=false highest=true temp=false"
    );
    assert_eq!(fs::read_to_string(highest_path(&after_marker))?, format!("{PRIOR}\n"));
    let after_renames = fixture(|_env| {})?;
    assert_eq!(install_once(&after_renames)?.result, Ok(()));
    let new = open_held(&current(&after_renames))?;
    let installed = settle_pending(&after_renames.update.path, (isolation::open_plain, plain_protect), &new);
    assert_eq!(installed, Ok(Recovery::Installed));
    assert!(marker_path(&after_renames).exists());
    Ok(())
}


fn reopen_as_directory(path: &Path) -> io::Result<File> {
    fs::remove_file(path)?;
    fs::create_dir(path)?;
    File::open(path)
}


fn fail_restore_of_prior(held: &ProtectedDir, from: &str, to: &str) -> io::Result<()> {
    let restoring = fs::read(held.path.join(HIGHEST_RENAME)).is_ok_and(|bytes| bytes.starts_with(PRIOR.as_bytes()));
    if from == HIGHEST_RENAME && restoring {
        Err(io::Error::from(io::ErrorKind::PermissionDenied))
    } else {
        rename_in(held, from, to)
    }
}


#[test]
fn a_temporary_that_cannot_be_removed_is_logged_and_the_refusal_stands() -> TestResult {
    let site = fixture(|env| env.swap.reopen_temp = reopen_as_directory)?;
    assert_eq!(install_once(&site)?.result, Err(WORD_IMAGE_UNREADABLE));
    assert!(temporary(&site).is_dir());
    assert_eq!(fs::read(current(&site))?, isolation::OLD_IMAGE);
    assert!(!marker_path(&site).exists());
    Ok(())
}


#[test]
fn a_record_that_cannot_be_undone_stays_for_the_start_step_and_the_refusal_stands() -> TestResult {
    let site = fixture(|env| env.swap.rename = fail_restore_of_prior)?;
    fs::write(highest_path(&site), format!("{PRIOR}\n"))?;
    let outcome = install_with_intent(&site, Err("audit_unavailable"))?;
    assert_eq!(outcome.result, Err("audit_unavailable"));
    assert!(marker_path(&site).exists());
    assert_eq!(fs::read_to_string(highest_path(&site))?, format!("{NEWER}\n"));
    assert_eq!(fs::read(current(&site))?, isolation::OLD_IMAGE);
    assert!(!temporary(&site).exists());
    Ok(())
}


#[test]
fn a_digest_that_is_not_a_digest_and_an_unreadable_highest_are_refused_before_anything_changes() -> TestResult {
    let mut named = fixture(|_env| {})?;
    named.order = UpdateOrder {
        sha256: "../escape".to_owned(),
        ..named.order.clone()
    };
    assert_eq!(install_once(&named)?.result, Err(WORD_DIGEST_MISMATCH));
    nothing_changed(&named)?;
    let unreadable = fixture(|_env| {})?;
    fs::create_dir(highest_path(&unreadable))?;
    assert_eq!(install_once(&unreadable)?.result, Err(WORD_STATE_UNREADABLE));
    assert!(!temporary(&unreadable).exists() && !marker_path(&unreadable).exists());
    Ok(())
}
