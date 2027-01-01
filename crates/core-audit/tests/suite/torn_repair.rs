use crate::log_builder::build_log;
use crate::swap::{as_service, private_subdirectory, swap_directory, MOVED_NAME, SERVICE_ID};
use crate::types::TestResult;
use core_audit::canonical::{render_line, seal};
use core_audit::cli::{run, sample_entry};
use core_audit::error::{AuditError, BrokenReason};
use core_audit::log::{
    append, continue_locked_log, continue_locked_log_with, continue_log, names_file, open_checked, open_file_log, open_file_log_with, walk_to_parent,
    AuditLog, Opener, SYSTEM_OPENER,
};
use core_audit::model::{ActorKind, Outcome, Record};
use core_audit::tail::{copy_name, whole_record, write_whole, COMPLETED_NOTE, MAX_TORN_FILES};
use core_audit::torn::{repair, Place, RepairSteps};
use core_audit::types::Walked;
use core_audit::verify::{empty_scan, verify, Scan, VerifyReport, MAX_RECORD_BYTES};
use rustix::fs::{flock, mknodat, FileType, FlockOperation, Mode, CWD};
use rustix::io::{fcntl_getfd, Errno, FdFlags};
use sha2::{Digest, Sha256};
use std::error::Error;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::{chown, symlink, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use tempfile::{tempdir, TempDir};


const RECORDS: usize = 3;


const PRIVATE: u32 = 0o600;


const LOOSE: u32 = 0o640;


const MODE_BITS: u32 = 0o777;


const HALF: usize = 2;


const STARTS: usize = 20;


const LOG: &str = "audit.log";


const TRACE: &str = "trace";


const PENDING: &str = "pending";


const TWO_GIB: u64 = 2 << 30;


const KEY_BYTES: usize = 32;


const HIGH_BYTE: u8 = 0x90;


const WRITE_SEARCH_ONLY: u32 = 0o300;


const OPEN_TO_ALL: u32 = 0o777;


const OWNER_ALL: u32 = 0o700;


const FOREIGN_FILES: usize = 6;


const PLANTS: usize = 3;


const EIGHT: usize = 8;


const HASH_IN_NAME: usize = 16;


fn directory_behind(file: &File) -> io::Result<PathBuf> {
    let shown = fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))?;
    let above = shown.parent().map(Path::to_owned).ok_or_else(|| io::Error::other("no parent"))?;
    Ok(if shown.is_dir() { shown } else { above })
}


fn refuse_inherited(name: &str) -> io::Result<()> {
    Err(io::Error::other(format!("{name}: a child would inherit the handle")))
}


fn lines_of(path: &Path) -> io::Result<Vec<String>> {
    if path.exists() {
        Ok(fs::read_to_string(path)?.lines().map(str::to_owned).collect())
    } else {
        Ok(Vec::new())
    }
}


/// Notes the step, refuses a handle a child would inherit, then plays the marker files of the log's directory: `shrink-` (holds the length), `grow-`, `swap-` and `fail-<step>`, or `fail-<step>#<call>`.
fn step(file: &File, name: &str) -> io::Result<()> {
    let directory = directory_behind(file)?;
    if !fcntl_getfd(file)?.contains(FdFlags::CLOEXEC) {
        refuse_inherited(name)?;
    }
    let trace = directory.join(TRACE);
    let call = lines_of(&trace)?.iter().filter(|line| *line == name).count() + 1;
    writeln!(OpenOptions::new().append(true).create(true).open(&trace)?, "{name}")?;
    let log = directory.join(LOG);
    if directory.join(format!("shrink-{name}")).exists() {
        let length = fs::read_to_string(directory.join(format!("shrink-{name}")))?;
        OpenOptions::new()
            .write(true)
            .open(&log)?
            .set_len(length.parse().map_err(io::Error::other)?)?;
    }
    if directory.join(format!("grow-{name}")).exists() {
        OpenOptions::new()
            .append(true)
            .open(&log)?
            .write_all(&fs::read(directory.join(PENDING))?)?;
    }
    if directory.join(format!("swap-{name}")).exists() && call == 1 {
        fs::rename(&log, directory.join("moved"))?;
        fs::write(&log, "other")?;
    }
    if directory.join(format!("fail-{name}")).exists() || directory.join(format!("fail-{name}#{call}")).exists() {
        Err(io::Error::from_raw_os_error(Errno::NOSPC.raw_os_error()))
    } else {
        Ok(())
    }
}


fn traced_lock(file: &File, operation: FlockOperation) -> Result<(), Errno> {
    let name = if matches!(operation, FlockOperation::NonBlockingLockExclusive) {
        "exclusive"
    } else {
        "shared"
    };
    step(file, name).map_err(|_error| Errno::NOLCK).and_then(|()| flock(file, operation))
}


fn traced_write_copy(file: &File, bytes: &[u8]) -> io::Result<()> {
    let (first, second) = bytes.split_at(bytes.len() / HALF);
    write_whole(file, first)?;
    step(file, "write_copy")?;
    write_whole(file, second)
}


fn traced_sync_copy(file: &File) -> io::Result<()> {
    step(file, "sync_copy").and_then(|()| file.sync_all())
}


fn traced_sync_directory(file: &File) -> io::Result<()> {
    step(file, "sync_directory").and_then(|()| file.sync_all())
}


fn traced_cut(file: &File, length: u64) -> io::Result<()> {
    let probe = File::open(directory_behind(file)?.join(LOG))?;
    let locked_out = flock(&probe, FlockOperation::NonBlockingLockShared) == Err(Errno::WOULDBLOCK);
    let own = directory_behind(file)?.join("moved").exists();
    step(file, if locked_out || own { "cut" } else { "cut without the lock" }).and_then(|()| file.set_len(length))
}


fn traced_sync_log(file: &File) -> io::Result<()> {
    step(file, "sync_log").and_then(|()| file.sync_all())
}


fn traced_write_record(file: &File, bytes: &[u8]) -> io::Result<()> {
    let (first, second) = bytes.split_at(bytes.len() / HALF);
    write_whole(file, first)?;
    step(file, "write_record")?;
    write_whole(file, second)
}


const TRACED: Opener = Opener {
    steps: RepairSteps {
        lock: traced_lock,
        write_copy: traced_write_copy,
        sync_copy: traced_sync_copy,
        sync_directory: traced_sync_directory,
        cut: traced_cut,
        sync_log: traced_sync_log,
        write_record: traced_write_record,
    },
    ..SYSTEM_OPENER
};


struct Site {
    dir: TempDir,
    log: PathBuf,
}


fn private_file(path: &Path, content: &[u8]) -> io::Result<()> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(PRIVATE)
        .open(path)?
        .write_all(content)
}


fn site(content: &[u8]) -> Result<Site, Box<dyn Error>> {
    let dir = tempdir()?;
    let log = dir.path().join(LOG);
    private_file(&log, content)?;
    Ok(Site { dir, log })
}


fn mark(site: &Site, name: &str) -> io::Result<()> {
    fs::write(site.dir.path().join(name), "")
}


fn unmark(site: &Site, name: &str) -> io::Result<()> {
    fs::remove_file(site.dir.path().join(name))
}


/// The text of `RECORDS` records, the length of all but the last, and the head before the last.
struct Sample {
    text: String,
    whole: usize,
    head: String,
}


fn sample() -> Result<Sample, Box<dyn Error>> {
    let (lines, _) = build_log(RECORDS)?;
    let (_, head) = build_log(RECORDS - 1)?;
    Ok(Sample {
        whole: lines.iter().take(RECORDS - 1).map(String::len).sum(),
        text: lines.concat(),
        head,
    })
}


fn part(text: &str, from: usize, to: usize) -> Result<&[u8], Box<dyn Error>> {
    Ok(text.as_bytes().get(from..to).ok_or("cut out of range")?)
}


/// A log cut in the middle of its last record.
fn cut_site(made: &Sample) -> Result<Site, Box<dyn Error>> {
    site(part(&made.text, 0, middle(made))?)
}


fn middle(made: &Sample) -> usize {
    (made.whole + made.text.len()) / HALF
}


fn copies(site: &Site) -> io::Result<Vec<String>> {
    let names = fs::read_dir(site.dir.path())?
        .map(|entry| entry.map(|held| held.file_name().to_string_lossy().into_owned()))
        .collect::<io::Result<Vec<_>>>()?;
    Ok(names.into_iter().filter(|name| name.contains(".torn-")).collect())
}


fn verified(path: &Path) -> Result<VerifyReport, AuditError> {
    verify(BufReader::new(File::open(path)?), None)
}


fn record_at(path: &Path, index: usize) -> Result<Record, Box<dyn Error>> {
    let text = fs::read_to_string(path)?;
    Ok(serde_json::from_str(text.lines().nth(index).ok_or("no such record")?)?)
}


fn is_unterminated<Output>(result: &Result<Output, AuditError>, expected: usize) -> bool {
    matches!(result, Err(AuditError::Broken { line, reason: BrokenReason::Unterminated }) if *line == expected)
}


fn value_of(record: &Record, key: &str) -> Result<String, Box<dyn Error>> {
    Ok(record.parameters.get(key).ok_or("no such parameter")?.clone())
}


fn check_moved(site: &Site, kept: &[u8], rest: &[u8], records: usize) -> TestResult {
    let digest = format!("{:x}", Sha256::digest(rest));
    let name = format!("{LOG}.torn-{}-{}", kept.len(), digest.get(..HASH_IN_NAME).ok_or("digest")?);
    assert_eq!(copies(site)?, vec![name.clone()]);
    let copy = site.dir.path().join(&name);
    assert_eq!(fs::read(&copy)?, rest);
    assert_eq!(fs::metadata(&copy)?.permissions().mode() & MODE_BITS, PRIVATE);
    assert_eq!(fs::read(&site.log)?.get(..kept.len()), Some(kept));
    assert_eq!(verified(&site.log)?.records, records + 1);
    let record = record_at(&site.log, records)?;
    assert_eq!((record.action.as_str(), record.outcome), ("audit.torn_tail", Outcome::Failure));
    assert_eq!((record.actor_kind, record.actor_id.as_str()), (ActorKind::System, "core-audit"));
    assert_eq!(
        (record.tenant.as_str(), record.module.as_str(), record.target.as_str()),
        ("all", "core-audit", LOG)
    );
    assert_eq!(record.parameters.len(), RECORDS);
    assert_eq!(value_of(&record, "bytes")?, rest.len().to_string());
    assert_eq!(value_of(&record, "sha256")?, digest);
    assert_eq!(value_of(&record, "file")?, name);
    Ok(())
}


#[test]
fn a_log_cut_at_every_byte_of_its_last_record_opens_and_keeps_the_cut_end() -> TestResult {
    let made = sample()?;
    (made.whole + 1..made.text.len() - 1).try_for_each(|length| -> TestResult {
        let site = site(part(&made.text, 0, length)?)?;
        let log = open_file_log(&site.log)?;
        check_moved(
            &site,
            part(&made.text, 0, made.whole)?,
            part(&made.text, made.whole, length)?,
            RECORDS - 1,
        )?;
        append(&log, sample_entry(0))?;
        assert_eq!(verified(&site.log)?.records, RECORDS + 1);
        Ok(())
    })
}


#[test]
fn a_first_line_cut_at_every_byte_leaves_an_empty_log_and_the_record() -> TestResult {
    let (lines, _) = build_log(1)?;
    let line = lines.first().ok_or("no line")?;
    (1..line.len() - 1).try_for_each(|length| -> TestResult {
        let site = site(part(line, 0, length)?)?;
        drop(open_file_log(&site.log)?);
        check_moved(&site, b"", part(line, 0, length)?, 0)
    })
}


#[test]
fn only_the_missing_line_feed_is_added_to_a_whole_record() -> TestResult {
    [1, RECORDS].iter().try_for_each(|count| -> TestResult {
        let (lines, head) = build_log(*count)?;
        let full = lines.concat();
        let site = site(part(&full, 0, full.len() - 1)?)?;
        let log = open_file_log(&site.log)?;
        assert!(copies(&site)?.is_empty());
        assert!(fs::read_to_string(&site.log)?.starts_with(&full));
        assert_eq!(verified(&site.log)?.records, count + 1);
        let record = record_at(&site.log, *count)?;
        assert_eq!((record.action.as_str(), record.outcome), ("audit.tail_completed", Outcome::Success));
        assert_eq!(record.parameters.len(), HALF);
        assert_eq!(value_of(&record, "record")?, head);
        assert_eq!(value_of(&record, "note")?, COMPLETED_NOTE);
        append(&log, sample_entry(0))?;
        assert_eq!(verified(&site.log)?.records, count + HALF);
        Ok(())
    })
}


fn three(lines: &[String]) -> Result<(&String, &String, &String), Box<dyn Error>> {
    match lines {
        [first, second, third] => Ok((first, second, third)),
        _ => Err("three lines".into()),
    }
}


fn altered(line: &str) -> String {
    line.replace("ticket 42", "ticket 43")
}


fn refused_untouched(content: &[u8]) -> Result<AuditError, Box<dyn Error>> {
    let site = site(content)?;
    let refused = open_file_log(&site.log).err().ok_or("the log was opened")?;
    assert_eq!(fs::read(&site.log)?, content);
    assert_eq!(fs::read_dir(site.dir.path())?.count(), 1);
    Ok(refused)
}


#[test]
fn an_ended_line_that_does_not_verify_is_refused_with_or_without_a_cut_end() -> TestResult {
    let (lines, _) = build_log(RECORDS)?;
    let (first, second, third) = three(&lines)?;
    let last = refused_untouched(format!("{first}{second}{}", altered(third)).as_bytes())?;
    assert!(matches!(
        last,
        AuditError::Broken {
            line: RECORDS,
            reason: BrokenReason::HashMismatch
        }
    ));
    let inside = refused_untouched(format!("{first}{}{}", altered(second), third.trim_end()).as_bytes())?;
    assert!(matches!(
        inside,
        AuditError::Broken {
            line: HALF,
            reason: BrokenReason::HashMismatch
        }
    ));
    let missing = refused_untouched(format!("{first}{third}{{").as_bytes())?;
    assert!(matches!(
        missing,
        AuditError::Broken {
            line: HALF,
            reason: BrokenReason::ChainMismatch
        }
    ));
    Ok(())
}


#[test]
fn a_whole_record_that_does_not_continue_the_chain_is_moved_aside() -> TestResult {
    let (lines, _) = build_log(RECORDS)?;
    let (first, second, third) = three(&lines)?;
    [third.trim_end().to_owned(), altered(second).trim_end().to_owned()]
        .iter()
        .try_for_each(|rest| -> TestResult {
            let site = site(format!("{first}{rest}").as_bytes())?;
            drop(open_file_log(&site.log)?);
            check_moved(&site, first.as_bytes(), rest.as_bytes(), 1)
        })
}


#[test]
fn any_rest_is_moved_aside_after_a_verified_record() -> TestResult {
    let (lines, _) = build_log(1)?;
    let first = lines.first().ok_or("no line")?;
    [vec![0; KEY_BYTES], b"key: value".to_vec(), vec![b'x'; MAX_RECORD_BYTES]]
        .iter()
        .try_for_each(|rest| -> TestResult {
            let site = site(&[first.as_bytes(), rest].concat())?;
            drop(open_file_log(&site.log)?);
            check_moved(&site, first.as_bytes(), rest, 1)
        })
}


#[test]
fn a_file_that_is_not_an_audit_log_is_never_touched() -> TestResult {
    let key: Vec<u8> = (HIGH_BYTE..).take(KEY_BYTES).collect();
    let others: [&[u8]; FOREIGN_FILES] = [
        &key,
        &[0; KEY_BYTES],
        b"{\"accounts\":[{\"name\":\"a\",\"timestamp\":\"x\"}]}",
        b"{\"timestamp\":5}",
        b"{\"timestamp\"; ",
        b"root:x:0:0",
    ];
    others.iter().try_for_each(|content| -> TestResult {
        let refused = refused_untouched(content)?;
        assert!(is_unterminated::<()>(&Err(refused), 1));
        Ok(())
    })
}


#[test]
fn a_rest_over_the_record_bound_is_refused_by_line_and_never_read_whole() -> TestResult {
    let made = sample()?;
    let over = refused_untouched(&[part(&made.text, 0, made.whole)?, &vec![b'x'; MAX_RECORD_BYTES + 1]].concat())?;
    assert!(matches!(
        over,
        AuditError::RecordTooLong {
            line: RECORDS,
            max: MAX_RECORD_BYTES
        }
    ));
    let site = site(part(&made.text, 0, made.whole)?)?;
    OpenOptions::new().write(true).open(&site.log)?.set_len(TWO_GIB)?;
    assert!(matches!(open_file_log(&site.log), Err(AuditError::RecordTooLong { line: RECORDS, .. })));
    assert_eq!(fs::metadata(&site.log)?.len(), TWO_GIB);
    assert!(copies(&site)?.is_empty());
    Ok(())
}


#[test]
fn a_whole_record_is_completed_only_within_the_bound_with_its_line_feed() -> TestResult {
    let made = sample()?;
    let found = Scan {
        head: made.head.clone(),
        rest: part(&made.text, made.whole, made.text.len() - 1)?.to_vec(),
        ..empty_scan()
    };
    let ended = made.text.len() - made.whole;
    assert!(whole_record(&found, ended).is_some());
    assert!(whole_record(&found, ended - 1).is_none());
    Ok(())
}


const MOVED_ORDER: [&str; 10] = [
    "shared",
    "exclusive",
    "write_copy",
    "sync_copy",
    "sync_directory",
    "cut",
    "sync_log",
    "write_record",
    "sync_log",
    "shared",
];


#[test]
fn a_repair_takes_its_steps_in_the_promised_order() -> TestResult {
    let made = sample()?;
    let moved = cut_site(&made)?;
    drop(open_file_log_with(&moved.log, &TRACED)?);
    assert_eq!(lines_of(&moved.dir.path().join(TRACE))?, MOVED_ORDER);
    let completed = site(part(&made.text, 0, made.text.len() - 1)?)?;
    drop(open_file_log_with(&completed.log, &TRACED)?);
    assert_eq!(
        lines_of(&completed.dir.path().join(TRACE))?,
        ["shared", "exclusive", "write_record", "sync_log", "shared"]
    );
    let sound = site(made.text.as_bytes())?;
    drop(open_file_log_with(&sound.log, &TRACED)?);
    assert_eq!(lines_of(&sound.dir.path().join(TRACE))?, ["shared"]);
    Ok(())
}


#[test]
fn a_failure_before_or_at_the_cut_changes_nothing_and_leaves_no_copy_and_the_next_start_repairs() -> TestResult {
    let made = sample()?;
    ["write_copy", "sync_copy", "sync_directory", "cut"]
        .iter()
        .try_for_each(|name| -> TestResult {
            let site = cut_site(&made)?;
            let content = fs::read(&site.log)?;
            mark(&site, &format!("fail-{name}"))?;
            (0..STARTS).try_for_each(|_| -> TestResult {
                let refused = open_file_log_with(&site.log, &TRACED);
                assert!(matches!(refused, Err(AuditError::Io(error)) if error.kind() == io::ErrorKind::StorageFull));
                assert_eq!(fs::read(&site.log)?, content);
                assert!(copies(&site)?.is_empty(), "{name}");
                Ok(())
            })?;
            unmark(&site, &format!("fail-{name}"))?;
            drop(open_file_log_with(&site.log, &TRACED)?);
            check_moved(
                &site,
                part(&made.text, 0, made.whole)?,
                part(&made.text, made.whole, middle(&made))?,
                RECORDS - 1,
            )
        })
}


#[test]
fn a_failure_after_the_cut_fails_the_open_and_leaves_whole_lines_and_one_copy() -> TestResult {
    let made = sample()?;
    ["sync_log#1", "write_record", "sync_log#2"].iter().try_for_each(|name| -> TestResult {
        let site = cut_site(&made)?;
        mark(&site, &format!("fail-{name}"))?;
        assert!(matches!(open_file_log_with(&site.log, &TRACED), Err(AuditError::Io(_))));
        assert_eq!(fs::read(&site.log)?, part(&made.text, 0, made.whole)?);
        assert_eq!(copies(&site)?.len(), 1);
        drop(open_file_log(&site.log)?);
        assert_eq!(verified(&site.log)?.records, RECORDS - 1);
        Ok(())
    })
}


#[test]
fn a_half_record_that_cannot_be_cut_back_is_repaired_at_the_next_start() -> TestResult {
    let made = sample()?;
    let site = cut_site(&made)?;
    mark(&site, "fail-write_record")?;
    mark(&site, "fail-cut#2")?;
    assert!(matches!(open_file_log_with(&site.log, &TRACED), Err(AuditError::Io(_))));
    assert!(verified(&site.log).is_err());
    drop(open_file_log(&site.log)?);
    assert_eq!(verified(&site.log)?.records, RECORDS);
    assert_eq!(copies(&site)?.len(), HALF);
    Ok(())
}


#[test]
fn a_whole_record_stays_when_the_record_of_its_completion_fails() -> TestResult {
    let made = sample()?;
    let content = part(&made.text, 0, made.text.len() - 1)?;
    ["write_record", "sync_log#1"].iter().try_for_each(|name| -> TestResult {
        let site = site(content)?;
        mark(&site, &format!("fail-{name}"))?;
        assert!(matches!(open_file_log_with(&site.log, &TRACED), Err(AuditError::Io(_))));
        assert_eq!(fs::read(&site.log)?, content);
        drop(open_file_log(&site.log)?);
        assert_eq!(verified(&site.log)?.records, RECORDS + 1);
        Ok(())
    })
}


fn planned_copy(made: &Sample, site: &Site) -> Result<PathBuf, Box<dyn Error>> {
    let digest = format!("{:x}", Sha256::digest(part(&made.text, made.whole, middle(made))?));
    Ok(site.dir.path().join(copy_name(LOG.as_ref(), made.whole as u64, &digest)))
}


#[test]
fn a_copy_left_by_a_killed_start_is_used_again() -> TestResult {
    let made = sample()?;
    let site = cut_site(&made)?;
    let rest = part(&made.text, made.whole, middle(&made))?;
    private_file(&planned_copy(&made, &site)?, rest)?;
    mark(&site, "fail-cut")?;
    assert!(open_file_log_with(&site.log, &TRACED).is_err());
    assert_eq!(copies(&site)?.len(), 1);
    unmark(&site, "fail-cut")?;
    drop(open_file_log_with(&site.log, &TRACED)?);
    check_moved(&site, part(&made.text, 0, made.whole)?, rest, RECORDS - 1)
}


#[test]
fn a_used_again_copy_is_synced_before_the_cut() -> TestResult {
    let made = sample()?;
    let site = cut_site(&made)?;
    private_file(&planned_copy(&made, &site)?, part(&made.text, made.whole, middle(&made))?)?;
    mark(&site, "fail-sync_copy")?;
    let content = fs::read(&site.log)?;
    assert!(open_file_log_with(&site.log, &TRACED).is_err());
    assert_eq!(fs::read(&site.log)?, content);
    assert_eq!(copies(&site)?.len(), 1);
    Ok(())
}


fn plant_other_bytes(path: &Path, rest: &[u8]) -> TestResult {
    Ok(private_file(path, &vec![b'x'; rest.len()])?)
}


fn plant_a_longer_file(path: &Path, rest: &[u8]) -> TestResult {
    Ok(private_file(path, &[rest, b"x"].concat())?)
}


fn plant_a_shorter_file(path: &Path, rest: &[u8]) -> TestResult {
    Ok(private_file(path, rest.get(1..).ok_or("short")?)?)
}


fn plant_a_loose_file(path: &Path, rest: &[u8]) -> TestResult {
    private_file(path, rest)?;
    Ok(fs::set_permissions(path, fs::Permissions::from_mode(LOOSE))?)
}


fn plant_a_link(path: &Path, rest: &[u8]) -> TestResult {
    let target = path.with_file_name("target");
    private_file(&target, rest)?;
    Ok(symlink(&target, path)?)
}


fn plant_a_fifo(path: &Path, _rest: &[u8]) -> TestResult {
    Ok(mknodat(CWD, path, FileType::Fifo, Mode::RUSR | Mode::WUSR, 0)?)
}


#[test]
fn a_taken_name_is_refused_by_name_and_nothing_is_cut() -> TestResult {
    let made = sample()?;
    let differing: [fn(&Path, &[u8]) -> TestResult; PLANTS] = [plant_other_bytes, plant_a_longer_file, plant_a_shorter_file];
    let foreign: [fn(&Path, &[u8]) -> TestResult; PLANTS] = [plant_a_loose_file, plant_a_link, plant_a_fifo];
    let rest = part(&made.text, made.whole, middle(&made))?;
    differing
        .iter()
        .map(|plant| (plant, true))
        .chain(foreign.iter().map(|plant| (plant, false)))
        .try_for_each(|(plant, differs)| -> TestResult {
            let site = cut_site(&made)?;
            let content = fs::read(&site.log)?;
            let taken = planned_copy(&made, &site)?;
            plant(&taken, rest)?;
            let before = fs::symlink_metadata(&taken)?;
            let refused = open_file_log(&site.log).err().ok_or("the log was opened")?;
            assert_eq!(matches!(refused, AuditError::TornCopyDiffers { .. }), differs);
            assert_eq!(matches!(refused, AuditError::TornCopyRefused { .. }), !differs);
            assert!(refused.to_string().contains(".torn-"));
            assert_eq!(fs::read(&site.log)?, content);
            assert_eq!(fs::symlink_metadata(&taken)?.modified()?, before.modified()?);
            assert_eq!(copies(&site)?.len(), 1);
            Ok(())
        })
}


fn plant_copies(site: &Site, count: usize) -> io::Result<()> {
    (0..count).try_for_each(|index| private_file(&site.dir.path().join(format!("{LOG}.torn-{index}-planted")), b"x"))
}


#[test]
fn the_eighth_copy_is_kept_and_the_ninth_is_refused_with_its_directory() -> TestResult {
    let made = sample()?;
    let room = cut_site(&made)?;
    plant_copies(&room, MAX_TORN_FILES - 1)?;
    drop(open_file_log(&room.log)?);
    assert_eq!(copies(&room)?.len(), MAX_TORN_FILES);
    let full = cut_site(&made)?;
    plant_copies(&full, MAX_TORN_FILES)?;
    let content = fs::read(&full.log)?;
    let refused = open_file_log(&full.log).err().ok_or("the log was opened")?;
    assert!(matches!(refused, AuditError::TooManyTornFiles { max: EIGHT, .. }));
    assert!(refused.to_string().contains(&full.dir.path().display().to_string()));
    assert_eq!(fs::read(&full.log)?, content);
    assert_eq!(copies(&full)?.len(), MAX_TORN_FILES);
    let again = cut_site(&made)?;
    plant_copies(&again, MAX_TORN_FILES - 1)?;
    private_file(&planned_copy(&made, &again)?, part(&made.text, made.whole, middle(&made))?)?;
    drop(open_file_log(&again.log)?);
    assert_eq!(copies(&again)?.len(), MAX_TORN_FILES);
    let sound = site(made.text.as_bytes())?;
    plant_copies(&sound, MAX_TORN_FILES + 1)?;
    drop(open_file_log(&sound.log)?);
    Ok(())
}


/// Half a line written through the service's own handle, while its state lock is held.
fn write_through(log: &AuditLog<File>, bytes: &[u8]) -> TestResult {
    let held = log.state.lock().map_err(|_| "poisoned")?;
    Ok(write_whole(&held.writer, bytes)?)
}


#[test]
fn a_half_written_line_of_a_living_writer_is_never_cut() -> TestResult {
    let made = sample()?;
    let site = site(part(&made.text, 0, made.whole)?)?;
    fs::create_dir(site.dir.path().join("sub"))?;
    let other_spelling = site.dir.path().join("sub").join("..").join(LOG);
    let service = open_file_log(&site.log)?;
    write_through(&service, part(&made.text, made.whole, middle(&made))?)?;
    let content = fs::read(&site.log)?;
    [&site.log, &other_spelling].iter().for_each(|path| {
        assert!(is_unterminated(&open_file_log(path), RECORDS));
    });
    let whole = part(&made.text, middle(&made), made.text.len() - 1)?;
    assert_eq!(fs::read(&site.log)?, content);
    write_through(&service, whole)?;
    assert!(is_unterminated(&open_file_log(&site.log), RECORDS));
    write_through(&service, b"\n")?;
    drop(open_file_log(&other_spelling)?);
    assert_eq!(fs::read_to_string(&site.log)?, made.text);
    assert!(copies(&site)?.is_empty());
    write_through(&service, b"{")?;
    drop(service);
    drop(open_file_log(&site.log)?);
    assert_eq!(verified(&site.log)?.records, RECORDS + 1);
    Ok(())
}


#[test]
fn lines_ended_before_the_exclusive_lock_are_read_again_and_kept() -> TestResult {
    let made = sample()?;
    let site = cut_site(&made)?;
    let record = seal(sample_entry(0), &build_log(RECORDS)?.1)?;
    let pending = [part(&made.text, middle(&made), made.text.len())?, render_line(&record).as_bytes()].concat();
    fs::write(site.dir.path().join(PENDING), &pending)?;
    mark(&site, "grow-exclusive")?;
    let log = open_file_log_with(&site.log, &TRACED)?;
    assert_eq!(fs::read_to_string(&site.log)?, format!("{}{}", made.text, render_line(&record)));
    assert!(copies(&site)?.is_empty());
    append(&log, sample_entry(1))?;
    assert_eq!(verified(&site.log)?.records, RECORDS + HALF);
    Ok(())
}


#[test]
fn a_cut_made_by_another_opener_before_the_exclusive_lock_is_not_made_again() -> TestResult {
    let made = sample()?;
    let site = cut_site(&made)?;
    fs::write(site.dir.path().join("shrink-exclusive"), made.whole.to_string())?;
    let log = open_file_log_with(&site.log, &TRACED)?;
    assert_eq!(fs::read(&site.log)?, part(&made.text, 0, made.whole)?);
    assert!(copies(&site)?.is_empty());
    append(&log, sample_entry(0))?;
    assert_eq!(verified(&site.log)?.records, RECORDS);
    Ok(())
}


#[test]
fn a_writer_without_a_lock_that_goes_on_during_the_repair_stops_it() -> TestResult {
    let made = sample()?;
    let site = cut_site(&made)?;
    fs::write(site.dir.path().join(PENDING), part(&made.text, middle(&made), made.text.len())?)?;
    mark(&site, "grow-sync_directory")?;
    assert!(is_unterminated(&open_file_log_with(&site.log, &TRACED), RECORDS));
    assert_eq!(fs::read_to_string(&site.log)?, made.text);
    assert!(copies(&site)?.is_empty());
    Ok(())
}


#[test]
fn a_line_ended_by_a_writer_without_a_lock_after_the_scan_is_not_ended_twice() -> TestResult {
    let made = sample()?;
    let site = site(made.text.as_bytes())?;
    let found = Scan {
        records: RECORDS - 1,
        head: made.head.clone(),
        length: made.whole as u64,
        rest: part(&made.text, made.whole, made.text.len() - 1)?.to_vec(),
    };
    let (parent, leaf) = walk_to_parent(&site.log, &SYSTEM_OPENER)?;
    let place = Place {
        parent: &parent,
        leaf,
        path: &site.log,
        opener: &SYSTEM_OPENER,
    };
    let file = open_checked(&site.log, &SYSTEM_OPENER)?;
    assert!(is_unterminated(&repair(&place, &file, 0, &found), RECORDS));
    assert_eq!(fs::read_to_string(&site.log)?, made.text);
    Ok(())
}


#[test]
fn the_shared_lock_lives_as_long_as_the_writer_and_an_exclusive_holder_refuses_the_open() -> TestResult {
    let made = sample()?;
    [made.text.len(), middle(&made), made.text.len() - 1]
        .iter()
        .try_for_each(|length| -> TestResult {
            let site = site(part(&made.text, 0, *length)?)?;
            let probe = File::open(&site.log)?;
            let log = open_file_log(&site.log)?;
            drop(open_file_log(&site.log)?);
            assert_eq!(flock(&probe, FlockOperation::NonBlockingLockExclusive), Err(Errno::WOULDBLOCK));
            let state = log.state.into_inner()?;
            assert_eq!(flock(&probe, FlockOperation::NonBlockingLockExclusive), Err(Errno::WOULDBLOCK));
            drop(state);
            flock(&probe, FlockOperation::NonBlockingLockExclusive)?;
            let content = fs::read(&site.log)?;
            assert!(matches!(open_file_log(&site.log), Err(AuditError::LockedElsewhere)));
            assert_eq!(fs::read(&site.log)?, content);
            Ok(())
        })
}


#[test]
fn a_caller_with_its_own_exclusive_lock_continues_a_sound_log_and_keeps_its_lock() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join(LOG);
    (0..RECORDS).try_for_each(|index| -> TestResult {
        let file = open_checked(&path, &SYSTEM_OPENER)?;
        flock(&file, FlockOperation::NonBlockingLockExclusive)?;
        append(&continue_log(file)?, sample_entry(index))?;
        assert!(flock(File::open(&path)?, FlockOperation::NonBlockingLockExclusive).is_ok());
        Ok(())
    })?;
    let file = open_checked(&path, &SYSTEM_OPENER)?;
    flock(&file, FlockOperation::NonBlockingLockExclusive)?;
    let log = continue_log(file)?;
    assert_eq!(flock(File::open(&path)?, FlockOperation::NonBlockingLockShared), Err(Errno::WOULDBLOCK));
    append(&log, sample_entry(RECORDS))?;
    assert_eq!(verified(&path)?.records, RECORDS + 1);
    Ok(())
}


#[test]
fn a_filesystem_without_locks_opens_a_sound_log_and_repairs_nothing() -> TestResult {
    let made = sample()?;
    let sound = site(made.text.as_bytes())?;
    mark(&sound, "fail-shared")?;
    drop(open_file_log_with(&sound.log, &TRACED)?);
    let cut = cut_site(&made)?;
    let content = fs::read(&cut.log)?;
    mark(&cut, "fail-shared")?;
    mark(&cut, "fail-exclusive")?;
    assert!(is_unterminated(&open_file_log_with(&cut.log, &TRACED), RECORDS));
    assert_eq!(fs::read(&cut.log)?, content);
    assert!(copies(&cut)?.is_empty());
    Ok(())
}


#[test]
fn a_file_put_in_the_place_of_the_log_during_the_repair_is_never_written() -> TestResult {
    let made = sample()?;
    ["exclusive", "write_copy", "cut"].iter().try_for_each(|name| -> TestResult {
        let site = cut_site(&made)?;
        mark(&site, &format!("swap-{name}"))?;
        drop(open_file_log_with(&site.log, &TRACED)?);
        assert_eq!(fs::read_to_string(&site.log)?, "other");
        assert_eq!(verified(&site.dir.path().join("moved"))?.records, RECORDS);
        Ok(())
    })
}


/// Opens the log as the service user, which owns it and its directory for that time only.
fn open_as_the_service(site: &Site, directory_mode: u32) -> Result<Result<(), AuditError>, Box<dyn Error>> {
    let own = rustix::process::geteuid().as_raw();
    fs::set_permissions(site.dir.path(), fs::Permissions::from_mode(directory_mode))?;
    chown(&site.log, Some(SERVICE_ID), None)?;
    chown(site.dir.path(), Some(SERVICE_ID), None)?;
    let opened = as_service(|path| open_file_log(path).map(drop), site.log.clone());
    chown(site.dir.path(), Some(own), None)?;
    chown(&site.log, Some(own), None)?;
    fs::set_permissions(site.dir.path(), fs::Permissions::from_mode(OWNER_ALL))?;
    opened
}


#[test]
fn a_directory_the_service_cannot_list_keeps_the_refusal() -> TestResult {
    let made = sample()?;
    let site = cut_site(&made)?;
    let content = fs::read(&site.log)?;
    assert!(is_unterminated(&open_as_the_service(&site, WRITE_SEARCH_ONLY)?, RECORDS));
    assert_eq!(fs::read(&site.log)?, content);
    assert!(copies(&site)?.is_empty());
    open_as_the_service(&site, OWNER_ALL)??;
    assert_eq!(copies(&site)?.len(), 1);
    assert_eq!(verified(&site.log)?.records, RECORDS);
    Ok(())
}


#[test]
fn the_command_line_reads_never_repair_and_append_does() -> TestResult {
    let made = sample()?;
    let site = cut_site(&made)?;
    let content = fs::read(&site.log)?;
    let name = site.log.to_str().ok_or("path")?;
    [vec!["verify", name], vec!["export", name], vec!["verify", name, &made.head]]
        .iter()
        .try_for_each(|words| -> TestResult {
            assert!(is_unterminated(&run(words, &mut Vec::new()), RECORDS));
            assert_eq!(fs::read(&site.log)?, content);
            assert!(copies(&site)?.is_empty());
            Ok(())
        })?;
    run(&["append", name, "1"], &mut Vec::new())?;
    assert_eq!(verified(&site.log)?.records, RECORDS + 1);
    Ok(())
}


#[test]
fn a_line_written_before_the_shared_lock_is_part_of_the_verified_chain() -> TestResult {
    let made = sample()?;
    let site = site(part(&made.text, 0, made.whole)?)?;
    fs::write(site.dir.path().join(PENDING), part(&made.text, made.whole, made.text.len())?)?;
    mark(&site, "grow-shared")?;
    let log = open_file_log_with(&site.log, &TRACED)?;
    append(&log, sample_entry(0))?;
    assert_eq!(verified(&site.log)?.records, RECORDS + 1);
    Ok(())
}


#[test]
fn a_log_shortened_during_the_repair_is_refused_and_never_padded() -> TestResult {
    let made = sample()?;
    let site = cut_site(&made)?;
    let shortened = made.whole - 1;
    fs::write(site.dir.path().join("shrink-sync_directory"), shortened.to_string())?;
    assert!(is_unterminated(&open_file_log_with(&site.log, &TRACED), RECORDS));
    assert_eq!(fs::read(&site.log)?, part(&made.text, 0, shortened)?);
    assert!(copies(&site)?.is_empty());
    Ok(())
}


const CUT_BACK_ORDER: [&str; 10] = [
    "shared",
    "exclusive",
    "write_copy",
    "sync_copy",
    "sync_directory",
    "cut",
    "sync_log",
    "write_record",
    "cut",
    "sync_log",
];


#[test]
fn a_cut_back_is_synced() -> TestResult {
    let made = sample()?;
    let site = cut_site(&made)?;
    mark(&site, "fail-write_record")?;
    assert!(matches!(open_file_log_with(&site.log, &TRACED), Err(AuditError::Io(_))));
    assert_eq!(lines_of(&site.dir.path().join(TRACE))?, CUT_BACK_ORDER);
    Ok(())
}


#[test]
fn the_copies_are_counted_in_the_walked_directory_not_in_the_one_put_in_its_place() -> TestResult {
    let made = sample()?;
    let root = tempdir()?;
    let directory = private_subdirectory(root.path())?;
    let content = part(&made.text, 0, middle(&made))?;
    private_file(&directory.join(LOG), content)?;
    (0..MAX_TORN_FILES).try_for_each(|index| private_file(&directory.join(format!("{LOG}.torn-{index}-planted")), b"x"))?;
    let opener = Opener {
        walked: swap_directory,
        ..SYSTEM_OPENER
    };
    let refused = open_file_log_with(&directory.join(LOG), &opener);
    assert!(matches!(refused, Err(AuditError::TooManyTornFiles { max: EIGHT, .. })));
    let moved = root.path().join(MOVED_NAME);
    assert_eq!(fs::read(moved.join(LOG))?, content);
    assert_eq!(fs::read_dir(&moved)?.count(), MAX_TORN_FILES + 1);
    assert!(fs::read_dir(&directory)?.next().is_none());
    Ok(())
}


/// Another opener takes the log exclusively before the repair is back to its shared lock.
fn lock_lost_after_the_repair(file: &File, operation: FlockOperation) -> Result<(), Errno> {
    let trace = directory_behind(file).map_err(|_error| Errno::IO)?.join(TRACE);
    let repaired = lines_of(&trace).map_err(|_error| Errno::IO)?.iter().any(|line| line == "exclusive");
    if repaired && matches!(operation, FlockOperation::NonBlockingLockShared) {
        Err(Errno::WOULDBLOCK)
    } else {
        traced_lock(file, operation)
    }
}


#[test]
fn a_repaired_log_is_not_served_without_its_shared_lock() -> TestResult {
    let made = sample()?;
    let site = cut_site(&made)?;
    let opener = Opener {
        steps: RepairSteps {
            lock: lock_lost_after_the_repair,
            ..TRACED.steps
        },
        ..SYSTEM_OPENER
    };
    assert!(matches!(open_file_log_with(&site.log, &opener), Err(AuditError::LockedElsewhere)));
    assert_eq!(verified(&site.log)?.records, RECORDS);
    Ok(())
}


#[test]
fn a_rest_that_grows_over_the_bound_before_the_exclusive_lock_is_refused() -> TestResult {
    let made = sample()?;
    let site = cut_site(&made)?;
    let pending = vec![b'x'; MAX_RECORD_BYTES];
    fs::write(site.dir.path().join(PENDING), &pending)?;
    mark(&site, "grow-exclusive")?;
    assert!(matches!(
        open_file_log_with(&site.log, &TRACED),
        Err(AuditError::RecordTooLong {
            line: RECORDS,
            max: MAX_RECORD_BYTES
        })
    ));
    assert_eq!(fs::metadata(&site.log)?.len(), (middle(&made) + pending.len()) as u64);
    assert!(copies(&site)?.is_empty());
    Ok(())
}


/// A valid record that continues `head`, whose line without its line feed holds exactly `length` bytes.
fn record_of_length(head: &str, length: usize) -> Result<String, Box<dyn Error>> {
    let mut entry = sample_entry(0);
    entry.justification = Some(String::new());
    let shortest = render_line(&seal(entry.clone(), head)?).trim_end().len();
    entry.justification = Some("x".repeat(length - shortest));
    let line = render_line(&seal(entry, head)?).trim_end().to_owned();
    assert_eq!(line.len(), length);
    Ok(line)
}


#[test]
fn a_valid_record_too_long_once_ended_is_moved_aside_and_one_byte_less_is_completed() -> TestResult {
    let made = sample()?;
    let kept = part(&made.text, 0, made.whole)?;
    let long = record_of_length(&made.head, MAX_RECORD_BYTES)?;
    let over = site(&[kept, long.as_bytes()].concat())?;
    drop(open_file_log(&over.log)?);
    check_moved(&over, kept, long.as_bytes(), RECORDS - 1)?;
    let longest = record_of_length(&made.head, MAX_RECORD_BYTES - 1)?;
    let within = site(&[kept, longest.as_bytes()].concat())?;
    drop(open_file_log(&within.log)?);
    assert!(copies(&within)?.is_empty());
    assert_eq!(verified(&within.log)?.records, RECORDS + 1);
    Ok(())
}


#[test]
fn the_copies_of_another_log_do_not_count() -> TestResult {
    let made = sample()?;
    let site = cut_site(&made)?;
    (0..MAX_TORN_FILES).try_for_each(|index| private_file(&site.dir.path().join(format!("other.log.torn-{index}-planted")), b"x"))?;
    drop(open_file_log(&site.log)?);
    assert_eq!(copies(&site)?.len(), MAX_TORN_FILES + 1);
    assert_eq!(record_at(&site.log, RECORDS - 1)?.action, "audit.torn_tail");
    Ok(())
}


fn cut_done_then_error(file: &File, length: u64) -> io::Result<()> {
    file.set_len(length)?;
    Err(io::Error::from_raw_os_error(Errno::IO.raw_os_error()))
}


#[test]
fn a_cut_that_took_effect_but_answers_an_error_keeps_the_only_copy() -> TestResult {
    let made = sample()?;
    let site = cut_site(&made)?;
    let opener = Opener {
        steps: RepairSteps {
            cut: cut_done_then_error,
            ..SYSTEM_OPENER.steps
        },
        ..SYSTEM_OPENER
    };
    assert!(matches!(open_file_log_with(&site.log, &opener), Err(AuditError::Io(_))));
    assert_eq!(fs::read(&site.log)?, part(&made.text, 0, made.whole)?);
    let kept = planned_copy(&made, &site)?;
    assert_eq!(fs::read(&kept)?, part(&made.text, made.whole, middle(&made))?);
    drop(open_file_log(&site.log)?);
    assert_eq!(verified(&site.log)?.records, RECORDS - 1);
    assert_eq!(copies(&site)?.len(), 1);
    Ok(())
}


/// Opens the log and locks it as relay, remote-desktop and the two enrolment commands do.
fn locked(path: &Path) -> Result<File, AuditError> {
    let file = open_checked(path, &SYSTEM_OPENER)?;
    flock(&file, FlockOperation::NonBlockingLockExclusive).map_err(io::Error::from)?;
    Ok(file)
}


fn second_handle(path: &Path) -> Result<Result<(), Errno>, io::Error> {
    Ok(flock(File::open(path)?, FlockOperation::NonBlockingLockShared))
}


#[test]
fn a_log_the_caller_locked_is_repaired_by_the_same_steps_without_any_lock_call() -> TestResult {
    let made = sample()?;
    let unlocked: Vec<&str> = MOVED_ORDER.into_iter().filter(|name| !["shared", "exclusive"].contains(name)).collect();
    let cases: [(usize, Vec<&str>); RECORDS] = [
        (middle(&made), unlocked),
        (made.text.len() - 1, vec!["write_record", "sync_log"]),
        (made.text.len(), Vec::new()),
    ];
    cases.iter().try_for_each(|(length, steps)| -> TestResult {
        let site = site(part(&made.text, 0, *length)?)?;
        let log = continue_locked_log_with(&site.log, locked(&site.log)?, &TRACED)?;
        assert_eq!(&lines_of(&site.dir.path().join(TRACE))?, steps);
        assert_eq!(second_handle(&site.log)?, Err(Errno::WOULDBLOCK));
        append(&log, sample_entry(0))?;
        assert!(verified(&site.log)?.records > RECORDS);
        Ok(())
    })
}


#[test]
fn a_locked_log_cut_in_its_last_record_gets_the_copy_and_the_record_of_an_open() -> TestResult {
    let made = sample()?;
    let site = cut_site(&made)?;
    drop(continue_locked_log(&site.log, locked(&site.log)?)?);
    check_moved(
        &site,
        part(&made.text, 0, made.whole)?,
        part(&made.text, made.whole, middle(&made))?,
        RECORDS - 1,
    )
}


fn put_another_log(path: &Path) -> io::Result<()> {
    fs::rename(path, path.with_file_name("moved"))?;
    private_file(path, b"")
}


fn take_the_name_away(path: &Path) -> io::Result<()> {
    fs::rename(path, path.with_file_name("moved"))
}


fn link_the_held_log(path: &Path) -> io::Result<()> {
    take_the_name_away(path)?;
    symlink(path.with_file_name("moved"), path)
}


#[test]
fn a_locked_log_whose_name_no_longer_is_its_file_is_refused_sound_or_cut() -> TestResult {
    let made = sample()?;
    let swaps: [(Walked, bool); RECORDS] = [(put_another_log, true), (link_the_held_log, true), (take_the_name_away, false)];
    [middle(&made), made.text.len()].iter().try_for_each(|length| -> TestResult {
        swaps.iter().try_for_each(|(walked, replaced)| -> TestResult {
            let content = part(&made.text, 0, *length)?;
            let site = site(content)?;
            let opener = Opener {
                walked: *walked,
                ..SYSTEM_OPENER
            };
            let refused = continue_locked_log_with(&site.log, locked(&site.log)?, &opener)
                .err()
                .ok_or("the log was opened")?;
            assert_eq!(matches!(refused, AuditError::Replaced), *replaced);
            assert_eq!(
                matches!(refused, AuditError::Io(error) if error.kind() == io::ErrorKind::NotFound),
                !*replaced
            );
            assert_eq!(fs::read(site.dir.path().join("moved"))?, content);
            assert!(copies(&site)?.is_empty());
            Ok(())
        })
    })
}


#[test]
fn a_locked_repair_that_fails_at_any_step_is_done_by_a_later_start() -> TestResult {
    let made = sample()?;
    [
        "write_copy",
        "sync_copy",
        "sync_directory",
        "cut",
        "sync_log#1",
        "write_record",
        "sync_log#2",
    ]
    .iter()
    .try_for_each(|name| -> TestResult {
        let site = cut_site(&made)?;
        mark(&site, &format!("fail-{name}"))?;
        assert!(matches!(
            continue_locked_log_with(&site.log, locked(&site.log)?, &TRACED),
            Err(AuditError::Io(_))
        ));
        let log = continue_locked_log(&site.log, locked(&site.log)?)?;
        append(&log, sample_entry(0))?;
        assert!(verified(&site.log)?.records >= RECORDS);
        assert_eq!(copies(&site)?.len(), 1);
        Ok(())
    })
}


#[test]
fn the_ninth_cut_of_a_locked_log_is_refused_and_changes_nothing() -> TestResult {
    let made = sample()?;
    let site = cut_site(&made)?;
    plant_copies(&site, MAX_TORN_FILES)?;
    let content = fs::read(&site.log)?;
    let refused = continue_locked_log(&site.log, locked(&site.log)?);
    assert!(matches!(refused, Err(AuditError::TooManyTornFiles { max: EIGHT, .. })));
    assert_eq!(fs::read(&site.log)?, content);
    assert_eq!(copies(&site)?.len(), MAX_TORN_FILES);
    Ok(())
}


/// A pipe refuses `fsync`, so a log that skips the sync of its records gives no error here.
fn refuses_a_pipe(log: &AuditLog<File>) -> TestResult {
    let (_reader, writer) = io::pipe()?;
    let mut pipe = File::from(OwnedFd::from(writer));
    let refused = (log.sync)(&mut pipe).err().ok_or("nothing was synced")?;
    assert_eq!(refused.raw_os_error(), Some(Errno::INVAL.raw_os_error()));
    Ok(())
}


#[test]
fn every_continued_log_syncs_its_records_sound_or_repaired() -> TestResult {
    let made = sample()?;
    [middle(&made), made.text.len()].iter().try_for_each(|length| -> TestResult {
        let opened = site(part(&made.text, 0, *length)?)?;
        refuses_a_pipe(&open_file_log(&opened.log)?)?;
        let held = site(part(&made.text, 0, *length)?)?;
        refuses_a_pipe(&continue_locked_log(&held.log, locked(&held.log)?)?)
    })
}


#[test]
fn a_directory_opened_to_all_after_the_lock_is_refused_and_nothing_changes() -> TestResult {
    let made = sample()?;
    [middle(&made), made.text.len()].iter().try_for_each(|length| -> TestResult {
        let content = part(&made.text, 0, *length)?;
        let site = site(content)?;
        let held = locked(&site.log)?;
        fs::set_permissions(site.dir.path(), fs::Permissions::from_mode(OPEN_TO_ALL))?;
        assert!(matches!(continue_locked_log(&site.log, held), Err(AuditError::UntrustedDirectory { .. })));
        assert_eq!(fs::read(&site.log)?, content);
        assert!(copies(&site)?.is_empty());
        Ok(())
    })
}


/// The roots of two file systems of the kernel hold the same inode number.
#[test]
fn the_same_inode_number_on_another_file_system_is_another_file() -> TestResult {
    let (held, other) = (File::open("/proc")?, fs::metadata("/sys")?);
    assert_eq!(held.metadata()?.ino(), other.ino());
    assert_ne!(held.metadata()?.dev(), other.dev());
    let root = OwnedFd::from(File::open("/")?);
    assert!(names_file(&root, "proc".as_ref(), &held)?);
    assert!(!names_file(&root, "sys".as_ref(), &held)?);
    Ok(())
}
