use crate::log_builder::build_log;
use crate::types::TestResult;
use core_audit::canonical::{render_line, seal};
use core_audit::cli::sample_entry;
use core_audit::error::{AuditError, BrokenReason};
use core_audit::log::{append, owner_only, AuditLog};
use core_audit::model::{ActorKind, Outcome, Record};
use core_audit::tail::{COMPLETED_NOTE, MAX_TORN_FILES};
use core_audit::torn_exclusive::count_copies;
use core_audit::verify::{verify, MAX_RECORD_BYTES};
use sha2::{Digest, Sha256};
use std::error::Error;
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, Write};
use std::path::{Path, PathBuf};
use tempfile::{tempdir, TempDir};


pub const RECORDS: usize = 3;


pub const LOG: &str = "audit.log";


pub const PART: &str = "audit.log.part";


const HALF: usize = 2;


const NUL_BYTES: usize = 4096;


const EIGHT: usize = 8;


const HASH_IN_NAME: usize = 16;


/// The production entry on Windows; elsewhere the same repair with an opener of its kind, which does not append.
#[cfg(windows)]
pub fn open(path: &Path) -> Result<AuditLog<File>, AuditError> {
    core_audit::log::open_file_log(path)
}


#[cfg(unix)]
pub fn open(path: &Path) -> Result<AuditLog<File>, AuditError> {
    core_audit::torn_exclusive::continue_or_repair(path, crate::torn_steps::open_to_append, &crate::torn_steps::PLAIN)
}


pub struct Cut {
    pub dir: TempDir,
    pub log: PathBuf,
    pub kept: Vec<u8>,
    pub rest: Vec<u8>,
}


pub fn put(path: &Path, content: &[u8]) -> std::io::Result<()> {
    owner_only(OpenOptions::new().write(true).create_new(true)).open(path)?.write_all(content)
}


/// A log of `records` records followed by `rest`.
pub fn site(records: usize, rest: &[u8]) -> Result<Cut, Box<dyn Error>> {
    let dir = tempdir()?;
    let log = dir.path().join(LOG);
    let kept = build_log(records)?.0.concat().into_bytes();
    put(&log, &[kept.as_slice(), rest].concat())?;
    Ok(Cut {
        dir,
        log,
        kept,
        rest: rest.to_owned(),
    })
}


/// The third record without its line feed.
pub fn last_line() -> Result<Vec<u8>, Box<dyn Error>> {
    let (lines, _) = build_log(RECORDS)?;
    Ok(lines.last().ok_or("no line")?.trim_end().as_bytes().to_vec())
}


/// A log cut in the middle of its third record.
pub fn cut_site() -> Result<Cut, Box<dyn Error>> {
    let line = last_line()?;
    site(RECORDS - 1, line.get(..line.len() / HALF).ok_or("half")?)
}


pub fn copy_of(cut: &Cut) -> Result<String, Box<dyn Error>> {
    let digest = format!("{:x}", Sha256::digest(&cut.rest));
    Ok(format!("{LOG}.torn-{}-{}", cut.kept.len(), digest.get(..HASH_IN_NAME).ok_or("digest")?))
}


pub fn content(cut: &Cut) -> Vec<u8> {
    [cut.kept.as_slice(), cut.rest.as_slice()].concat()
}


pub fn names(directory: &Path) -> std::io::Result<Vec<String>> {
    let mut found = fs::read_dir(directory)?
        .map(|entry| entry.map(|held| held.file_name().to_string_lossy().into_owned()))
        .collect::<std::io::Result<Vec<_>>>()?;
    found.sort();
    Ok(found)
}


pub fn verified(path: &Path) -> Result<usize, AuditError> {
    verify(BufReader::new(File::open(path)?), None).map(|report| report.records)
}


fn record_at(path: &Path, index: usize) -> Result<Record, Box<dyn Error>> {
    let text = fs::read_to_string(path)?;
    Ok(serde_json::from_str(text.lines().nth(index).ok_or("no such record")?)?)
}


fn value_of(record: &Record, key: &str) -> Result<String, Box<dyn Error>> {
    Ok(record.parameters.get(key).ok_or("no such parameter")?.clone())
}


/// The copy holds the cut end, the kept lines are unchanged, one record tells it and nothing else lies there.
pub fn check_repaired(cut: &Cut, records: usize) -> TestResult {
    let name = copy_of(cut)?;
    assert_eq!(fs::read(cut.dir.path().join(&name))?, cut.rest);
    assert_eq!(fs::read(&cut.log)?.get(..cut.kept.len()), Some(cut.kept.as_slice()));
    assert_eq!(verified(&cut.log)?, records + 1);
    let record = record_at(&cut.log, records)?;
    assert_eq!((record.action.as_str(), record.outcome), ("audit.torn_tail", Outcome::Failure));
    assert_eq!((record.actor_kind, record.actor_id.as_str()), (ActorKind::System, "core-audit"));
    assert_eq!((record.tenant.as_str(), record.target.as_str()), ("all", LOG));
    assert_eq!(value_of(&record, "bytes")?, cut.rest.len().to_string());
    assert_eq!(value_of(&record, "sha256")?, format!("{:x}", Sha256::digest(&cut.rest)));
    assert_eq!(value_of(&record, "file")?, name);
    assert!(!cut.dir.path().join(PART).exists());
    Ok(())
}


pub fn is_unterminated<Output>(result: &Result<Output, AuditError>, expected: usize) -> bool {
    matches!(result, Err(AuditError::Broken { line, reason: BrokenReason::Unterminated }) if *line == expected)
}


#[test]
fn a_log_cut_in_its_third_record_opens_with_the_copy_and_the_record() -> TestResult {
    let cut = cut_site()?;
    let log = open(&cut.log)?;
    check_repaired(&cut, RECORDS - 1)?;
    assert_eq!(names(cut.dir.path())?, vec![LOG.to_owned(), copy_of(&cut)?]);
    append(&log, sample_entry(0))?;
    assert_eq!(verified(&cut.log)?, RECORDS + 1);
    drop(log);
    drop(open(&cut.log)?);
    assert_eq!(verified(&cut.log)?, RECORDS + 1);
    assert_eq!(names(cut.dir.path())?.len(), HALF);
    Ok(())
}


#[test]
fn a_cut_end_of_nul_bytes_is_put_aside_after_a_record_only() -> TestResult {
    let after_two = site(HALF, &[0; NUL_BYTES])?;
    drop(open(&after_two.log)?);
    check_repaired(&after_two, HALF)?;
    let alone = site(0, &[0; NUL_BYTES])?;
    assert!(is_unterminated(&open(&alone.log), 1));
    assert_eq!(fs::read(&alone.log)?, content(&alone));
    assert_eq!(names(alone.dir.path())?, vec![LOG.to_owned()]);
    Ok(())
}


#[test]
fn a_first_record_cut_in_the_middle_leaves_the_record_of_the_repair_alone() -> TestResult {
    let line = build_log(1)?.0.concat().into_bytes();
    let cut = site(0, line.get(..line.len() / HALF).ok_or("half")?)?;
    drop(open(&cut.log)?);
    check_repaired(&cut, 0)
}


#[test]
fn a_whole_record_without_its_line_feed_is_kept_and_named() -> TestResult {
    let cut = site(RECORDS - 1, &last_line()?)?;
    let log = open(&cut.log)?;
    assert_eq!(names(cut.dir.path())?, vec![LOG.to_owned()]);
    let (lines, head) = build_log(RECORDS)?;
    assert!(fs::read_to_string(&cut.log)?.starts_with(&lines.concat()));
    let record = record_at(&cut.log, RECORDS)?;
    assert_eq!((record.action.as_str(), record.outcome), ("audit.tail_completed", Outcome::Success));
    assert_eq!(
        (value_of(&record, "record")?, value_of(&record, "note")?),
        (head, COMPLETED_NOTE.to_owned())
    );
    append(&log, sample_entry(0))?;
    assert_eq!(verified(&cut.log)?, RECORDS + HALF);
    Ok(())
}


#[test]
fn a_damaged_line_before_the_cut_end_is_refused_and_nothing_changes() -> TestResult {
    let cut = cut_site()?;
    let damaged = String::from_utf8(content(&cut))?.replacen("ticket 42", "ticket 43", 1);
    fs::write(&cut.log, &damaged)?;
    let refused = open(&cut.log);
    assert!(matches!(
        refused,
        Err(AuditError::Broken {
            line: 1,
            reason: BrokenReason::HashMismatch
        })
    ));
    assert_eq!(fs::read_to_string(&cut.log)?, damaged);
    assert_eq!(names(cut.dir.path())?, vec![LOG.to_owned()]);
    Ok(())
}


#[test]
fn a_part_left_by_a_killed_run_is_emptied_and_used_again() -> TestResult {
    let cut = cut_site()?;
    put(&cut.dir.path().join(PART), &[0; NUL_BYTES])?;
    drop(open(&cut.log)?);
    check_repaired(&cut, RECORDS - 1)
}


#[test]
fn a_copy_an_earlier_run_left_is_used_again_and_any_other_bytes_are_refused() -> TestResult {
    let ready = cut_site()?;
    put(&ready.dir.path().join(copy_of(&ready)?), &ready.rest)?;
    drop(open(&ready.log)?);
    check_repaired(&ready, RECORDS - 1)?;
    let good = cut_site()?.rest;
    let longer = [good.as_slice(), b"x"].concat();
    let shorter = good.get(..good.len() - 1).ok_or("shorter")?;
    [longer.as_slice(), shorter, b"other", b""].iter().try_for_each(|planted| -> TestResult {
        let cut = cut_site()?;
        let name = copy_of(&cut)?;
        let copy = cut.dir.path().join(&name);
        put(&copy, planted)?;
        let refused = open(&cut.log).err().ok_or("opened over other bytes")?;
        assert!(matches!(&refused, AuditError::TornCopyDiffers { name: shown } if *shown == name));
        assert_eq!(fs::read(&copy)?, *planted);
        assert_eq!(fs::read(&cut.log)?, content(&cut));
        assert_eq!(names(cut.dir.path())?.len(), HALF);
        Ok(())
    })
}


#[test]
fn a_directory_under_the_name_of_the_copy_is_refused_by_name() -> TestResult {
    let cut = cut_site()?;
    fs::create_dir(cut.dir.path().join(copy_of(&cut)?))?;
    let refused = open(&cut.log);
    assert!(matches!(refused, Err(AuditError::TornCopyRefused { .. })));
    assert_eq!(fs::read(&cut.log)?, content(&cut));
    Ok(())
}


#[test]
fn the_eighth_copy_is_made_and_the_ninth_is_refused_whatever_the_case() -> TestResult {
    assert_eq!(MAX_TORN_FILES, EIGHT);
    let cut = cut_site()?;
    let directory = cut.dir.path();
    put(&directory.join(PART), b"left")?;
    put(&directory.join("other.log.torn-0-0"), b"")?;
    put(&directory.join("audit.log.tor"), b"")?;
    (1..EIGHT).try_for_each(|index| {
        let start = if index == 1 { "AUDIT.LOG.TORN" } else { "audit.log.torn" };
        put(&directory.join(format!("{start}-{index}-0")), b"")
    })?;
    assert_eq!(count_copies(directory, OsStr::new(LOG))?, EIGHT - 1);
    drop(open(&cut.log)?);
    check_repaired(&cut, RECORDS - 1)?;
    let repaired = fs::read(&cut.log)?;
    let torn = [repaired.as_slice(), b"{"].concat();
    fs::write(&cut.log, &torn)?;
    let refused = open(&cut.log);
    assert!(matches!(refused, Err(AuditError::TooManyTornFiles { directory: named, max: EIGHT }) if named == directory));
    assert_eq!(fs::read(&cut.log)?, torn);
    assert_eq!(count_copies(directory, OsStr::new(LOG))?, EIGHT);
    Ok(())
}


/// The third record, without its line feed, `length` bytes long.
fn third_record(length: usize) -> Result<Vec<u8>, Box<dyn Error>> {
    let head = build_log(RECORDS - 1)?.1;
    let mut entry = sample_entry(0);
    entry.justification = Some(String::new());
    let shortest = render_line(&seal(entry.clone(), &head)?).trim_end().len();
    entry.justification = Some("x".repeat(length - shortest));
    Ok(render_line(&seal(entry, &head)?).trim_end().as_bytes().to_vec())
}


#[test]
fn a_cut_end_is_bounded_by_one_record_with_its_line_feed() -> TestResult {
    let over = site(RECORDS - 1, &third_record(MAX_RECORD_BYTES)?)?;
    drop(open(&over.log)?);
    check_repaired(&over, RECORDS - 1)?;
    let within = site(RECORDS - 1, &third_record(MAX_RECORD_BYTES - 1)?)?;
    drop(open(&within.log)?);
    assert_eq!(names(within.dir.path())?, vec![LOG.to_owned()]);
    assert_eq!(verified(&within.log)?, RECORDS + 1);
    let past = site(RECORDS - 1, &vec![b'x'; MAX_RECORD_BYTES + 1])?;
    let refused = open(&past.log);
    assert!(matches!(
        refused,
        Err(AuditError::RecordTooLong {
            line: RECORDS,
            max: MAX_RECORD_BYTES
        })
    ));
    assert_eq!(fs::read(&past.log)?, content(&past));
    Ok(())
}
