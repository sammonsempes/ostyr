use crate::cut_log::{check_repaired, content, copy_of, cut_site, is_unterminated, last_line, names, put, site, verified, Cut, LOG, PART, RECORDS};
use crate::log_builder::build_log;
use crate::types::TestResult;
use core_audit::error::{AuditError, BrokenReason};
use core_audit::tail::write_whole;
use core_audit::torn_exclusive::{continue_or_repair, rename_file, repair_exclusive, ExclusiveSteps, SHARING_VIOLATION};
use core_audit::verify::MAX_RECORD_BYTES;
use std::error::Error;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Write};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use tempfile::tempdir;


const HALF: usize = 2;


const LONG_NAME: usize = 240;


const TRACE: &str = "trace";


/// What `open_alone` finds in the place of the log's content when this file exists.
const CHANGED: &str = "changed";


const OPENED: [&str; 2] = ["open_log", "open_alone, 0 other handles"];


const COPIED: [&str; 4] = ["write_part", "sync_part", "rename", "sync_copy"];


const CUT: [&str; 4] = ["cut", "sync_log", "write_record", "sync_log"];


const OPENED_AGAIN: [&str; 1] = ["open_again, 0 other handles"];


pub fn open_to_append(path: &Path) -> Result<File, AuditError> {
    Ok(OpenOptions::new().read(true).append(true).open(path)?)
}


fn open_to_write(path: &Path) -> io::Result<File> {
    OpenOptions::new().read(true).write(true).open(path)
}


/// The production steps, with an opener that, like the one of Windows, neither creates nor appends.
pub const PLAIN: ExclusiveSteps = ExclusiveSteps {
    open_alone: open_to_write,
    write_copy: write_whole,
    sync_copy: File::sync_all,
    rename: rename_file,
    cut: File::set_len,
    sync_log: File::sync_all,
    write_record: write_whole,
    open_again: open_to_append,
};


fn path_of(file: &File) -> io::Result<PathBuf> {
    fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))
}


fn trace_of(directory: &Path) -> io::Result<Vec<String>> {
    let trace = directory.join(TRACE);
    if trace.exists() {
        Ok(fs::read_to_string(trace)?.lines().map(str::to_owned).collect())
    } else {
        Ok(Vec::new())
    }
}


/// Notes the step beside the log, then fails it when `fail-<step>` or `fail-<step>#<call>` lies there.
fn step(beside: &Path, name: &str) -> io::Result<()> {
    let directory = beside.parent().ok_or_else(|| io::Error::other("no parent"))?;
    let word = name.split(',').next().unwrap_or(name);
    let call = trace_of(directory)?.iter().filter(|line| line.starts_with(word)).count() + 1;
    writeln!(OpenOptions::new().append(true).create(true).open(directory.join(TRACE))?, "{name}")?;
    if directory.join(format!("fail-{word}")).exists() || directory.join(format!("fail-{word}#{call}")).exists() {
        Err(io::Error::from(ErrorKind::StorageFull))
    } else {
        Ok(())
    }
}


/// The step with the count of handles this process still has on the log.
fn step_with_handles(path: &Path, name: &str) -> io::Result<()> {
    let handles = fs::read_dir("/proc/self/fd")?
        .filter(|entry| {
            entry
                .as_ref()
                .is_ok_and(|held| fs::read_link(held.path()).is_ok_and(|target| target == path))
        })
        .count();
    step(path, &format!("{name}, {handles} other handles"))
}


fn traced_open_log(path: &Path) -> Result<File, AuditError> {
    step(path, "open_log")?;
    open_to_append(path)
}


fn traced_open_alone(path: &Path) -> io::Result<File> {
    step_with_handles(path, "open_alone")?;
    let changed = path.with_file_name(CHANGED);
    if changed.exists() {
        fs::write(path, fs::read(&changed)?)?;
    }
    open_to_write(path)
}


fn traced_open_again(path: &Path) -> Result<File, AuditError> {
    step_with_handles(path, "open_again")?;
    open_to_append(path)
}


fn half_then(file: &File, bytes: &[u8], name: &str) -> io::Result<()> {
    let (first, second) = bytes.split_at(bytes.len() / HALF);
    write_whole(file, first)?;
    step(&path_of(file)?, name)?;
    write_whole(file, second)
}


fn traced_write_copy(file: &File, bytes: &[u8]) -> io::Result<()> {
    half_then(file, bytes, "write_part")
}


fn traced_sync_copy(file: &File) -> io::Result<()> {
    let path = path_of(file)?;
    let is_part = path.file_name().is_some_and(|name| name == PART);
    step(&path, if is_part { "sync_part" } else { "sync_copy" }).and_then(|()| file.sync_all())
}


fn traced_rename(from: &Path, to: &Path) -> io::Result<()> {
    step(from, "rename").and_then(|()| rename_file(from, to))
}


fn traced_cut(file: &File, length: u64) -> io::Result<()> {
    step(&path_of(file)?, "cut").and_then(|()| file.set_len(length))
}


fn traced_sync_log(file: &File) -> io::Result<()> {
    step(&path_of(file)?, "sync_log").and_then(|()| file.sync_all())
}


fn traced_write_record(file: &File, bytes: &[u8]) -> io::Result<()> {
    half_then(file, bytes, "write_record")
}


const TRACED: ExclusiveSteps = ExclusiveSteps {
    open_alone: traced_open_alone,
    write_copy: traced_write_copy,
    sync_copy: traced_sync_copy,
    rename: traced_rename,
    cut: traced_cut,
    sync_log: traced_sync_log,
    write_record: traced_write_record,
    open_again: traced_open_again,
};


fn open_traced(cut: &Cut) -> Result<(), AuditError> {
    continue_or_repair(&cut.log, traced_open_log, &TRACED).map(drop)
}


fn failing(cut: &Cut, marker: &str) -> TestResult {
    let file = cut.dir.path().join(marker);
    put(&file, b"")?;
    let refused = open_traced(cut);
    assert!(
        matches!(&refused, Err(AuditError::Io(error)) if error.kind() == ErrorKind::StorageFull),
        "{marker}: {refused:?}"
    );
    fs::remove_file(file)?;
    Ok(())
}


fn copies(cut: &Cut) -> io::Result<Vec<String>> {
    Ok(names(cut.dir.path())?.into_iter().filter(|name| name.contains(".torn-")).collect())
}


#[test]
fn a_repair_takes_its_steps_in_the_promised_order() -> TestResult {
    let cut = cut_site()?;
    open_traced(&cut)?;
    check_repaired(&cut, RECORDS - 1)?;
    let expected = [OPENED.as_slice(), &COPIED, &CUT, &OPENED_AGAIN].concat();
    assert_eq!(trace_of(cut.dir.path())?, expected);
    let kept_copy = cut_site()?;
    put(&kept_copy.dir.path().join(copy_of(&kept_copy)?), &kept_copy.rest)?;
    open_traced(&kept_copy)?;
    let used_again = [OPENED.as_slice(), &["sync_copy"], &CUT, &OPENED_AGAIN].concat();
    assert_eq!(trace_of(kept_copy.dir.path())?, used_again);
    let whole = site(RECORDS - 1, &last_line()?)?;
    open_traced(&whole)?;
    let completed = [OPENED.as_slice(), &["write_record", "sync_log"], &OPENED_AGAIN].concat();
    assert_eq!(trace_of(whole.dir.path())?, completed);
    Ok(())
}


#[test]
fn a_sound_log_is_opened_once_and_read_once() -> TestResult {
    let sound = site(RECORDS, b"")?;
    open_traced(&sound)?;
    assert_eq!(trace_of(sound.dir.path())?, vec!["open_log"]);
    assert_eq!(fs::read(&sound.log)?, sound.kept);
    Ok(())
}


#[test]
fn a_log_with_a_damaged_line_is_never_opened_to_be_repaired() -> TestResult {
    let cut = cut_site()?;
    let damaged = String::from_utf8(content(&cut))?.replacen("ticket 42", "ticket 43", 1);
    fs::write(&cut.log, &damaged)?;
    let refused = open_traced(&cut);
    assert!(matches!(refused, Err(AuditError::Broken { line: 1, .. })));
    assert_eq!(trace_of(cut.dir.path())?, vec!["open_log"]);
    assert_eq!(fs::read_to_string(&cut.log)?, damaged);
    Ok(())
}


#[test]
fn a_failure_before_the_cut_changes_nothing_and_the_next_run_repairs() -> TestResult {
    let before = ["open_alone", "write_part", "sync_part", "rename", "sync_copy", "cut"];
    before.iter().try_for_each(|name| -> TestResult {
        let cut = cut_site()?;
        failing(&cut, &format!("fail-{name}"))?;
        assert_eq!(fs::read(&cut.log)?, content(&cut), "{name}");
        let made = usize::from(["sync_copy", "cut"].contains(name));
        assert_eq!(copies(&cut)?.len(), made, "{name}");
        open_traced(&cut)?;
        check_repaired(&cut, RECORDS - 1)?;
        assert_eq!(copies(&cut)?, vec![copy_of(&cut)?]);
        Ok(())
    })
}


#[test]
fn a_failure_after_the_cut_leaves_the_kept_lines_and_the_copy() -> TestResult {
    let after = [
        ("sync_log#1", vec!["cut", "sync_log"]),
        ("write_record", vec!["cut", "sync_log", "write_record", "cut", "sync_log"]),
        ("sync_log#2", vec!["cut", "sync_log", "write_record", "sync_log", "cut", "sync_log"]),
    ];
    after.iter().try_for_each(|(name, steps)| -> TestResult {
        let cut = cut_site()?;
        failing(&cut, &format!("fail-{name}"))?;
        let expected = [OPENED.as_slice(), &COPIED, steps].concat();
        assert_eq!(trace_of(cut.dir.path())?, expected, "{name}");
        assert_eq!(fs::read(&cut.log)?, cut.kept, "{name}");
        assert_eq!(fs::read(cut.dir.path().join(copy_of(&cut)?))?, cut.rest);
        open_traced(&cut)?;
        assert_eq!(verified(&cut.log)?, RECORDS - 1);
        assert_eq!(copies(&cut)?.len(), 1);
        Ok(())
    })
}


#[test]
fn a_repaired_log_that_cannot_be_opened_again_is_an_error_and_the_next_run_opens_it() -> TestResult {
    let cut = cut_site()?;
    failing(&cut, "fail-open_again")?;
    check_repaired(&cut, RECORDS - 1)?;
    open_traced(&cut)?;
    check_repaired(&cut, RECORDS - 1)
}


#[test]
fn a_half_record_that_cannot_be_cut_back_is_put_aside_by_the_next_run() -> TestResult {
    let cut = cut_site()?;
    put(&cut.dir.path().join("fail-cut#2"), b"")?;
    failing(&cut, "fail-write_record")?;
    assert!(fs::read(&cut.log)?.len() > cut.kept.len());
    open_traced(&cut)?;
    assert_eq!(verified(&cut.log)?, RECORDS);
    assert_eq!(copies(&cut)?.len(), HALF);
    Ok(())
}


#[test]
fn a_whole_record_whose_completion_fails_is_left_as_it_was() -> TestResult {
    ["write_record", "sync_log#1"].iter().try_for_each(|name| -> TestResult {
        let cut = site(RECORDS - 1, &last_line()?)?;
        failing(&cut, &format!("fail-{name}"))?;
        assert_eq!(fs::read(&cut.log)?, content(&cut), "{name}");
        assert_eq!(trace_of(cut.dir.path())?.last().map(String::as_str), Some("sync_log"));
        open_traced(&cut)?;
        assert_eq!(verified(&cut.log)?, RECORDS + 1);
        assert!(copies(&cut)?.is_empty());
        Ok(())
    })
}


/// A cut log whose content is `changed` when it is opened to be repaired.
fn changed_site(changed: &[u8]) -> Result<Cut, Box<dyn Error>> {
    let cut = cut_site()?;
    put(&cut.dir.path().join(CHANGED), changed)?;
    Ok(cut)
}


#[test]
fn only_the_reading_on_the_held_handle_decides_what_is_cut() -> TestResult {
    let whole = build_log(RECORDS)?.0.concat().into_bytes();
    let ended = changed_site(&whole)?;
    open_traced(&ended)?;
    assert_eq!(fs::read(&ended.log)?, whole);
    assert!(copies(&ended)?.is_empty());
    let kept = ended.kept.as_slice();
    let mut grown = changed_site(&[whole.as_slice(), b"{\"times"].concat())?;
    open_traced(&grown)?;
    grown.kept.clone_from(&whole);
    grown.rest = b"{\"times".to_vec();
    check_repaired(&grown, RECORDS)?;
    let broken = [kept, b"not a record\n{".as_slice()].concat();
    let damaged = changed_site(&broken)?;
    let refused = open_traced(&damaged);
    assert!(matches!(
        refused,
        Err(AuditError::Broken {
            line: RECORDS,
            reason: BrokenReason::Malformed(_)
        })
    ));
    assert_eq!(fs::read(&damaged.log)?, broken);
    let unbounded = changed_site(&[kept, &vec![b'x'; MAX_RECORD_BYTES + 1]].concat())?;
    assert!(matches!(open_traced(&unbounded), Err(AuditError::RecordTooLong { line: RECORDS, .. })));
    assert!(copies(&unbounded)?.is_empty());
    Ok(())
}


fn held_by_another(_path: &Path) -> io::Result<File> {
    Err(io::Error::from_raw_os_error(SHARING_VIOLATION))
}


fn denied(_path: &Path) -> io::Result<File> {
    Err(io::Error::from(ErrorKind::PermissionDenied))
}


#[test]
fn a_cut_log_held_by_another_program_keeps_its_refusal_and_any_other_error_is_told() -> TestResult {
    let cut = cut_site()?;
    let held = continue_or_repair(
        &cut.log,
        open_to_append,
        &ExclusiveSteps {
            open_alone: held_by_another,
            ..PLAIN
        },
    );
    assert!(is_unterminated(&held, RECORDS));
    let refused = continue_or_repair(&cut.log, open_to_append, &ExclusiveSteps { open_alone: denied, ..PLAIN });
    assert!(matches!(refused, Err(AuditError::Io(error)) if error.kind() == ErrorKind::PermissionDenied));
    assert_eq!(fs::read(&cut.log)?, content(&cut));
    assert_eq!(names(cut.dir.path())?, vec![LOG.to_owned()]);
    Ok(())
}


fn only_absolute(path: &Path) -> io::Result<File> {
    Err(io::Error::from(if path.is_absolute() {
        ErrorKind::PermissionDenied
    } else {
        ErrorKind::NotFound
    }))
}


#[test]
fn a_bare_name_is_repaired_in_its_directory_and_a_path_without_a_name_is_refused() -> TestResult {
    let steps = ExclusiveSteps {
        open_alone: only_absolute,
        ..PLAIN
    };
    let bare = repair_exclusive(Path::new(LOG), 1, &steps);
    assert!(matches!(bare, Err(AuditError::Io(error)) if error.kind() == ErrorKind::PermissionDenied));
    let nameless = repair_exclusive(Path::new("/"), 1, &steps);
    assert!(matches!(nameless, Err(AuditError::Io(error)) if error.kind() == ErrorKind::InvalidInput));
    Ok(())
}


#[test]
fn a_log_name_too_long_for_the_name_of_the_copy_is_refused_and_unchanged() -> TestResult {
    let dir = tempdir()?;
    let log = dir.path().join("x".repeat(LONG_NAME));
    let torn = content(&cut_site()?);
    put(&log, &torn)?;
    let refused = continue_or_repair(&log, open_to_append, &PLAIN);
    assert!(matches!(refused, Err(AuditError::Io(error)) if error.kind() == ErrorKind::InvalidFilename));
    assert_eq!(fs::read(&log)?, torn);
    assert_eq!(names(dir.path())?, vec!["x".repeat(LONG_NAME)]);
    Ok(())
}
