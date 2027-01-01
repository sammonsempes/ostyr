use crate::run::{no_systemctl, write_files};
use crate::support::{captured_logs, lines, scoped_logging, unused_root};
use crate::types::TestResult;
use agent_channel::blocking::spawn_named;
use agent_channel::types::PauseFuture;
use agent_linux::app::{production_injected, run_linux_with, Injected};
use agent_linux::capabilities::read_bounded;
use agent_linux::hostmetrics::{list_names, path_exists};
use agent_linux::model::ArrayLoss::{Broken, Missing, Stopped};
use agent_linux::model::{ArrayFile, ArrayFiles, ArrayVerdict, RaidEnv, RaidMemory, RaidWord, SourceSettings};
use agent_linux::raid::{is_array_name, look_at_arrays, parse_degraded, raid_line, run_raid, verdict_of, RAID_ROUND_SECONDS};
use agent_linux::types::{SharedSource, SpoolLock};
use arc_swap::ArcSwap;
use rustix::fs::{mkfifoat, Mode, CWD};
use serde_json::{json, Value};
use std::error::Error;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tempfile::{tempdir, TempDir};


/// What a VM showed state by state (Ubuntu 24.04, kernel 6.8, mdadm 4.3): measure, state, array, then `level`, `array_state`, `degraded` and `metadata_version`; `$` is a line feed, `-` an absent file, `?` one that was not looked at.
const MEASURED: &str = include_str!("../fixtures/raid/arrays-6.8.tsv");


const MEASURED_ROWS: usize = 73;


const FILES: usize = 4;


const LOOK: u64 = 300;


const DAY: u64 = 86_400;


const LOOKS_A_DAY: u64 = 288;


const FOUR: u64 = 4;


const FIVE: u64 = 5;


const TEN: u64 = 10;


const TWO: u16 = 2;


const WIDEST: u16 = 9_999;


const ENTRIES_CAP: usize = 4_096;


const ARRAYS_CAP: usize = 64;


const LONGEST_TAIL: usize = 28;


const FILE_CAP: usize = 32;


const PIPE_MODE: u32 = 0o600;


const ENVELOPE_LIMIT: usize = 1_000_000;


const SPOOL_BOUND: u64 = 1_000_000;


struct Rig {
    dir: TempDir,
    env: RaidEnv,
}


fn rig() -> Result<Rig, Box<dyn Error>> {
    let dir = tempdir()?;
    let block_dir = dir.path().join("block");
    fs::create_dir(&block_dir)?;
    let env = RaidEnv {
        block_dir,
        read: read_bounded,
        list: list_names,
        exists: path_exists,
        spool: dir.path().join("spool"),
        sending: dir.path().join("spool.sending"),
        lock: SpoolLock::default(),
        spawn: spawn_named,
        host: Some("pc-1".to_owned()),
    };
    Ok(Rig { dir, env })
}


/// The files of an array, an absent one for `None`; what was there is replaced.
fn write_array(block_dir: &Path, name: &str, files: [Option<&str>; FILES]) -> io::Result<()> {
    let md = block_dir.join(name).join("md");
    fs::create_dir_all(&md)?;
    ["level", "array_state", "degraded", "metadata_version"]
        .into_iter()
        .zip(files)
        .try_for_each(|(file, text)| match text {
            Some(content) => fs::write(md.join(file), content),
            None if md.join(file).exists() => fs::remove_file(md.join(file)),
            None => Ok(()),
        })
}


const WHOLE: [Option<&str>; FILES] = [Some("raid1\n"), Some("clean\n"), Some("0\n"), Some("1.2\n")];


const ONE_LOST: [Option<&str>; FILES] = [Some("raid1\n"), Some("active\n"), Some("1\n"), Some("1.2\n")];


const TWO_LOST: [Option<&str>; FILES] = [Some("raid6\n"), Some("active\n"), Some("2\n"), Some("1.2\n")];


const NOT_STARTED: [Option<&str>; FILES] = [Some(""), Some("inactive\n"), None, Some("1.2\n")];


const UNREADABLE: [Option<&str>; FILES] = [Some("raid1\n"), Some("no such word\n"), Some("0\n"), Some("1.2\n")];


const GONE: [Option<&str>; FILES] = [None, None, None, None];


/// The words and the sentences of the spool.
fn told(env: &RaidEnv) -> Result<Vec<(String, String)>, Box<dyn Error>> {
    if env.spool.exists() {
        lines(&env.spool)?
            .iter()
            .map(|line| {
                let event: Value = serde_json::from_str(line)?;
                let text = |key: &str| event.pointer(key).and_then(Value::as_str).map(str::to_owned).ok_or("no such key");
                Ok((text("/event/action")?, text("/message")?))
            })
            .collect()
    } else {
        Ok(Vec::new())
    }
}


fn words(env: &RaidEnv) -> Result<Vec<String>, Box<dyn Error>> {
    Ok(told(env)?.into_iter().map(|(word, _)| word).collect())
}


/// One look for each state of `md0`, five minutes apart.
fn looks_from(rig: &Rig, start: RaidMemory, first: u64, states: &[[Option<&str>; FILES]]) -> Result<RaidMemory, Box<dyn Error>> {
    states.iter().zip(first..).try_fold(start, |memory, (files, look)| {
        write_array(&rig.env.block_dir, "md0", *files)?;
        Ok(look_at_arrays(&rig.env, memory, SPOOL_BOUND, look * LOOK)?)
    })
}


fn looks(rig: &Rig, states: &[[Option<&str>; FILES]]) -> Result<RaidMemory, Box<dyn Error>> {
    looks_from(rig, RaidMemory::default(), 1, states)
}


fn measured_file(text: &str) -> ArrayFile {
    match text {
        "-" | "?" => ArrayFile::Absent,
        content => ArrayFile::Text(content.strip_suffix('$').unwrap_or(content).to_owned()),
    }
}


/// The verdict each measured state must have, by what the machine had done to the array.
fn expected(state: &str, array: &str) -> ArrayVerdict {
    match (state, array) {
        ("raid1 stopped", _) => ArrayVerdict::NotJudged,
        (_, "md127") if state.contains("container") || state.starts_with("ddf raid1") || state.starts_with("same") => ArrayVerdict::NotJudged,
        (_, "md_my-array.x" | "md7" | "md9") => ArrayVerdict::NotJudged,
        ("raid5 two disks gone, before a write" | "raid5 two disks gone, after a write", _) => ArrayVerdict::Degraded(Missing(TWO)),
        (_, "md126") if !state.contains("container") => ArrayVerdict::Degraded(Stopped),
        ("raid5: 1 of 3 disks at boot, after mdadm-last-resort", _) | ("330.02 s after the boot", "md11" | "md12") => ArrayVerdict::Degraded(Stopped),
        ("249.95 s after the boot", "md10" | "md11" | "md12") => ArrayVerdict::Degraded(Stopped),
        (_, "md0") if state.contains("incremental") || state.contains("before the last-resort") => ArrayVerdict::Degraded(Stopped),
        (_, "md0") if state.starts_with("raid0 member gone") => ArrayVerdict::Degraded(Broken),
        ("330.02 s after the boot", "md10") => ArrayVerdict::Degraded(Missing(1)),
        (_, "md0")
            if ["failed", "removed", "rebuild", "first build", "missing", "gone", "after mdadm", "without"]
                .iter()
                .any(|sign| state.contains(sign)) =>
        {
            ArrayVerdict::Degraded(Missing(1))
        }
        _ => ArrayVerdict::Healthy,
    }
}


#[test]
fn each_measured_state_has_its_verdict() -> TestResult {
    let mut rows = 0;
    for line in MEASURED.lines() {
        let fields: Vec<&str> = line.split('\t').collect();
        let [_, state, array, level, array_state, degraded, metadata_version] = fields.as_slice() else {
            Err(line)?
        };
        let files = ArrayFiles {
            level: measured_file(level),
            array_state: measured_file(array_state),
            degraded: measured_file(degraded),
            metadata_version: measured_file(metadata_version),
        };
        assert_eq!(verdict_of(&files), expected(state, array), "{line}");
        rows += 1;
    }
    assert_eq!(rows, MEASURED_ROWS);
    Ok(())
}


/// The verdict of one look at real files.
fn verdict(files: [Option<&str>; FILES]) -> Result<ArrayVerdict, Box<dyn Error>> {
    let rig = rig()?;
    write_array(&rig.env.block_dir, "md0", files)?;
    Ok(verdict_of(&agent_linux::raid::read_array(&rig.env, "md0")))
}


#[test]
fn an_empty_level_is_a_lost_array_or_the_container_of_a_bios_raid() -> TestResult {
    let empty = |metadata: Option<&'static str>| verdict([Some(""), Some("inactive\n"), None, metadata]);
    for metadata in ["external:imsm\n", "external:ddf\n", "external:imsm"] {
        assert_eq!(empty(Some(metadata))?, ArrayVerdict::NotJudged, "{metadata}");
    }
    let long = "external:imsm-imsm-imsm-imsm-imsm";
    assert_eq!(long.len(), FILE_CAP + 1);
    for metadata in [
        Some("1.2\n"),
        Some("0.90\n"),
        Some("none\n"),
        Some("external:/md127/0\n"),
        Some("external:-md127/0\n"),
        Some("external:\n"),
        Some(" external:imsm\n"),
        Some(""),
        Some(long),
        None,
    ] {
        assert_eq!(empty(metadata)?, ArrayVerdict::Degraded(Stopped), "{metadata:?}");
    }
    let imsm = Some("external:imsm\n");
    assert_eq!(
        verdict([Some("raid1\n"), Some("inactive\n"), None, imsm])?,
        ArrayVerdict::Degraded(Stopped)
    );
    assert_eq!(verdict([Some(""), Some("clean\n"), None, imsm])?, ArrayVerdict::Unread);
    assert_eq!(verdict([None, Some("inactive\n"), None, imsm])?, ArrayVerdict::Degraded(Stopped));
    Ok(())
}


#[test]
fn a_missing_disk_wins_over_a_word_that_is_not_known() -> TestResult {
    let degraded = |count: u16| ArrayVerdict::Degraded(Missing(count));
    let meta = Some("1.2\n");
    let long = "0".repeat(FILE_CAP + 1);
    for (files, expected) in [
        ([Some("raid5\n"), Some("no such word\n"), Some("1\n"), meta], degraded(1)),
        ([Some("raid5\n"), Some("broken\n"), Some("2\n"), meta], degraded(TWO)),
        ([Some("raid5\n"), None, Some("2\n"), None], degraded(TWO)),
        ([None, Some("clean\n"), Some("9999\n"), meta], degraded(WIDEST)),
        ([Some(""), Some("clean\n"), Some("1"), meta], degraded(1)),
        ([Some("raid0\n"), Some("broken\n"), None, meta], ArrayVerdict::Degraded(Broken)),
        ([Some("raid5\n"), Some("broken\n"), Some("0\n"), meta], ArrayVerdict::Degraded(Broken)),
        ([Some("raid5\n"), Some("inactive\n"), Some("2\n"), meta], ArrayVerdict::Degraded(Stopped)),
        ([None, Some("inactive\n"), None, meta], ArrayVerdict::Degraded(Stopped)),
        ([Some("raid1\n"), Some("clear\n"), Some("1\n"), meta], ArrayVerdict::NotJudged),
        ([None, Some("clear\n"), None, None], ArrayVerdict::NotJudged),
        ([Some("container\n"), Some("inactive\n"), None, meta], ArrayVerdict::NotJudged),
        ([Some("faulty\n"), Some("clean\n"), Some("1\n"), meta], ArrayVerdict::NotJudged),
        ([Some("5\n"), Some("inactive\n"), None, meta], ArrayVerdict::NotJudged),
        ([Some("raid1\n"), Some("clean\n"), None, meta], ArrayVerdict::Unread),
        ([Some("raid1\n"), Some("clean\n"), Some("-1\n"), meta], ArrayVerdict::Unread),
        ([Some("raid1\n"), Some("clean\n"), Some("99999\n"), meta], ArrayVerdict::Unread),
        ([Some("raid1\n"), Some("clean\n"), Some(""), meta], ArrayVerdict::Unread),
        ([Some("raid1\n"), Some("clean\n"), Some("1\n1\n"), meta], ArrayVerdict::Unread),
        ([Some("raid1\n"), Some("clean\n"), Some(long.as_str()), meta], ArrayVerdict::Unread),
        ([Some("raid0\n"), Some("clean\n"), Some("x\n"), meta], ArrayVerdict::Unread),
        ([Some("raid1\n"), Some("CLEAN\n"), Some("0\n"), meta], ArrayVerdict::Unread),
        ([Some("raid1\n"), None, Some("0\n"), meta], ArrayVerdict::Unread),
        ([Some("raid0\n"), None, None, meta], ArrayVerdict::Unread),
        ([None, Some("clean\n"), Some("0\n"), meta], ArrayVerdict::Unread),
        ([None, None, None, meta], ArrayVerdict::Unread),
        ([Some("linear\n"), Some("clean\n"), None, meta], ArrayVerdict::Healthy),
        ([Some("raid0\n"), Some("clean\n"), Some("0\n"), meta], ArrayVerdict::Healthy),
        ([Some("raid1\n"), Some("clean\n"), Some("0\n"), None], ArrayVerdict::Healthy),
        (GONE, ArrayVerdict::NotJudged),
    ] {
        assert_eq!(verdict(files)?, expected, "{files:?}");
    }
    for state in ["suspended", "readonly", "read-auto", "clean", "active", "write-pending", "active-idle"] {
        for level in ["raid1", "raid4", "raid5", "raid6", "raid10"] {
            assert_eq!(
                verdict([Some(level), Some(state), Some("0\n"), meta])?,
                ArrayVerdict::Healthy,
                "{state} {level}"
            );
        }
    }
    Ok(())
}


/// A pipe, a directory or bytes that are no text in place of a file: told, and nothing waits.
#[test]
fn a_file_that_is_not_one_is_unread() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let state = rig.env.block_dir.join("md0/md/array_state");
    write_array(&rig.env.block_dir, "md0", [Some("raid1\n"), None, Some("0\n"), Some("1.2\n")])?;
    let look = |kept: &str, make: &dyn Fn(&Path) -> io::Result<()>| -> Result<ArrayVerdict, Box<dyn Error>> {
        make(&state)?;
        let found = verdict_of(&agent_linux::raid::read_array(&rig.env, "md0"));
        fs::rename(&state, rig.dir.path().join(kept))?;
        Ok(found)
    };
    let pipe = look("pipe", &|path| Ok(mkfifoat(CWD, path, Mode::from_raw_mode(PIPE_MODE))?))?;
    let bytes = look("bytes", &|path| fs::write(path, b"cle\xffan\n"))?;
    let directory = look("directory", &|path| fs::create_dir(path))?;
    assert_eq!(
        [pipe, bytes, directory],
        [ArrayVerdict::Unread, ArrayVerdict::Unread, ArrayVerdict::Unread]
    );
    Ok(())
}


#[test]
fn the_number_of_missing_disks_is_one_to_four_digits() -> TestResult {
    for (text, number) in [
        ("0", Some(0)),
        ("0002", Some(TWO)),
        ("9999", Some(WIDEST)),
        ("00001", None),
        ("+1", None),
        (" 1", None),
        ("", None),
    ] {
        assert_eq!(parse_degraded(text), number, "{text:?}");
    }
    Ok(())
}


#[test]
fn only_the_names_of_arrays_are_read() -> TestResult {
    let longest = format!("md{}", "a".repeat(LONGEST_TAIL));
    for name in ["md0", "md127", "md_home", "mdadm", longest.as_str()] {
        assert!(is_array_name(name), "{name}");
    }
    let too_long = format!("{longest}a");
    for name in [
        "md0;id",
        "md",
        "sda",
        "mdadm-x",
        "md_my-array.x",
        "md0\u{1b}",
        "md0/..",
        "mdé",
        "MD0",
        "amd0",
        too_long.as_str(),
    ] {
        assert!(!is_array_name(name), "{name}");
    }
    Ok(())
}


/// One look may fall in an assembly; the second, five minutes later, is told.
#[test]
fn a_loss_is_told_at_the_second_look_in_a_row() -> TestResult {
    let _log = scoped_logging();
    let one = rig()?;
    looks(&one, &[WHOLE, ONE_LOST, WHOLE, ONE_LOST, WHOLE, WHOLE])?;
    assert!(told(&one.env)?.is_empty());
    let two = rig()?;
    looks(&two, &[ONE_LOST, ONE_LOST, ONE_LOST])?;
    assert_eq!(
        told(&two.env)?,
        [("raid_degraded".to_owned(), "array md0 runs with 1 disk missing".to_owned())]
    );
    let boot = rig()?;
    looks(&boot, &[NOT_STARTED, NOT_STARTED])?;
    assert_eq!(told(&boot.env)?, [("raid_degraded".to_owned(), "array md0 is not running".to_owned())]);
    let hidden = rig()?;
    looks(&hidden, &[ONE_LOST, UNREADABLE, ONE_LOST])?;
    assert_eq!(words(&hidden.env)?, ["raid_unread", "raid_degraded"]);
    Ok(())
}


#[test]
fn a_loss_that_lasts_is_told_once_a_day_and_one_that_grows_at_once() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let days = vec![ONE_LOST; usize::try_from(LOOKS_A_DAY)? + 1];
    let memory = looks(&rig, &days)?;
    assert_eq!(words(&rig.env)?.len(), 1);
    let again = looks_from(&rig, memory, LOOKS_A_DAY + 1 + 1, &[ONE_LOST, ONE_LOST])?;
    assert_eq!(words(&rig.env)?.len(), 1 + 1);
    let grown = looks_from(
        &rig,
        again,
        LOOKS_A_DAY + FOUR,
        &[TWO_LOST, TWO_LOST, ONE_LOST, ONE_LOST, TWO_LOST, NOT_STARTED, NOT_STARTED],
    )?;
    assert_eq!(
        told(&rig.env)?.into_iter().skip(1 + 1).map(|(_, text)| text).collect::<Vec<_>>(),
        [
            "array md0 runs with 2 disks missing",
            "array md0 runs with 2 disks missing",
            "array md0 is not running"
        ]
    );
    assert_eq!(grown.arrays.get("md0").and_then(|array| array.told).map(|(loss, _)| loss), Some(Stopped));
    Ok(())
}


#[test]
fn an_array_that_is_whole_again_is_told_once_and_its_next_loss_too() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    looks(&rig, &[WHOLE, ONE_LOST, ONE_LOST, WHOLE, WHOLE, ONE_LOST, ONE_LOST, WHOLE])?;
    assert_eq!(words(&rig.env)?, ["raid_degraded", "raid_healthy", "raid_degraded", "raid_healthy"]);
    assert_eq!(
        told(&rig.env)?.get(1).map(|(_, text)| text.as_str()),
        Some("array md0 has all its disks again")
    );
    Ok(())
}


#[test]
fn an_unread_array_is_told_once_and_never_closes_a_loss() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    looks(&rig, &[UNREADABLE, UNREADABLE, WHOLE, UNREADABLE, WHOLE])?;
    assert_eq!(told(&rig.env)?, [("raid_unread".to_owned(), "array md0 cannot be read".to_owned())]);
    let lost = self::rig()?;
    looks(&lost, &[ONE_LOST, ONE_LOST, UNREADABLE, ONE_LOST, WHOLE])?;
    assert_eq!(words(&lost.env)?, ["raid_degraded", "raid_unread", "raid_healthy"]);
    Ok(())
}


/// Stopped, removed or emptied: no line, and nothing is known of it when it comes back.
#[test]
fn an_array_that_disappears_is_forgotten_without_a_line() -> TestResult {
    let _log = scoped_logging();
    let cleared: [Option<&str>; FILES] = [Some(""), Some("clear\n"), None, Some("none\n")];
    for gone in [GONE, cleared] {
        let rig = rig()?;
        let memory = looks(&rig, &[ONE_LOST, ONE_LOST, gone])?;
        assert!(memory.arrays.is_empty());
        looks_from(&rig, memory, FIVE, &[ONE_LOST, WHOLE])?;
        assert_eq!(words(&rig.env)?, ["raid_degraded"]);
    }
    let rig = rig()?;
    let memory = looks(&rig, &[ONE_LOST, ONE_LOST])?;
    fs::remove_dir_all(rig.env.block_dir.join("md0"))?;
    let after = look_at_arrays(&rig.env, memory, SPOOL_BOUND, FIVE * LOOK)?;
    assert!(after.arrays.is_empty() && words(&rig.env)?.len() == 1);
    Ok(())
}


#[test]
fn a_full_spool_keeps_each_line_for_the_next_look() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let look = |memory: RaidMemory, files, bound: u64, now: u64| -> Result<RaidMemory, Box<dyn Error>> {
        write_array(&rig.env.block_dir, "md0", files)?;
        Ok(look_at_arrays(&rig.env, memory, bound, now * LOOK)?)
    };
    let refused = [ONE_LOST, ONE_LOST, ONE_LOST]
        .into_iter()
        .zip(1..)
        .try_fold(RaidMemory::default(), |memory, (files, now)| look(memory, files, 1, now))?;
    assert!(told(&rig.env)?.is_empty());
    let lost = look(refused, ONE_LOST, SPOOL_BOUND, FOUR)?;
    let whole_refused = look(lost, WHOLE, 1, FIVE)?;
    assert_eq!(words(&rig.env)?, ["raid_degraded"]);
    let whole = look(whole_refused, WHOLE, SPOOL_BOUND, FIVE + 1)?;
    assert_eq!(words(&rig.env)?, ["raid_degraded", "raid_healthy"]);
    let unread_refused = look(whole, UNREADABLE, 1, FIVE + FOUR)?;
    look(unread_refused, UNREADABLE, SPOOL_BOUND, TEN)?;
    assert_eq!(words(&rig.env)?, ["raid_degraded", "raid_healthy", "raid_unread"]);
    Ok(())
}


fn crowd(others: usize) -> Vec<OsString> {
    (0..others).map(|index| format!("sd{index}").into()).chain(["md0".into()]).collect()
}


fn list_past_the_cap(_directory: &Path, limit: usize) -> io::Result<Vec<OsString>> {
    Ok(crowd(ENTRIES_CAP).into_iter().take(limit).collect())
}


fn list_at_the_cap(_directory: &Path, limit: usize) -> io::Result<Vec<OsString>> {
    Ok(crowd(ENTRIES_CAP - 1).into_iter().take(limit).collect())
}


#[test]
fn more_entries_than_the_cap_are_told_once_with_the_number_read() -> TestResult {
    let mut rig = rig()?;
    write_array(&rig.env.block_dir, "md0", ONE_LOST)?;
    for (list, warned, kept) in [(list_past_the_cap as agent_linux::types::ListFn, 1, 0), (list_at_the_cap, 0, 1)] {
        rig.env.list = list;
        let mut arrays = usize::MAX;
        let logs = captured_logs(|| {
            let after = (1..=FOUR).try_fold(RaidMemory::default(), |memory, now| look_at_arrays(&rig.env, memory, SPOOL_BOUND, now));
            arrays = after.map_or(usize::MAX, |memory| memory.arrays.len());
        })?;
        assert_eq!(
            logs.matches("more block devices than the cap, the rest is not looked at read=4096")
                .count(),
            warned
        );
        assert_eq!(arrays, kept);
    }
    Ok(())
}


#[test]
fn the_first_64_arrays_are_watched_and_the_others_counted() -> TestResult {
    let rig = rig()?;
    (0..=ARRAYS_CAP).try_for_each(|index| write_array(&rig.env.block_dir, &format!("md{index:03}"), ONE_LOST))?;
    let mut memory = RaidMemory::default();
    let mut look = |now: u64| -> Result<String, Box<dyn Error>> {
        let mut after = Ok(RaidMemory::default());
        let logs = captured_logs(|| after = look_at_arrays(&rig.env, memory.clone(), SPOOL_BOUND, now * LOOK))?;
        memory = after?;
        Ok(logs)
    };
    let logs = [look(1)?, look(1 + 1)?].concat();
    assert_eq!(logs.matches("arrays past the cap, not watched omitted=1 read=64").count(), 1);
    let sentences = told(&rig.env)?;
    assert_eq!(sentences.len(), ARRAYS_CAP);
    assert!(!sentences.iter().any(|(_, text)| text.contains("md064")));
    fs::remove_dir_all(rig.env.block_dir.join("md000"))?;
    look(FOUR)?;
    assert!(!look(FIVE)?.contains("past the cap"));
    assert!(told(&rig.env)?.iter().any(|(_, text)| text.contains("md064")));
    Ok(())
}


fn refuse_to_say(_path: &Path) -> io::Result<bool> {
    Err(io::Error::from(io::ErrorKind::PermissionDenied))
}


/// The kernel takes names the grammar does not: counted once, never named; what only begins like an array is nothing.
#[test]
fn an_array_whose_name_is_not_accepted_is_counted_and_never_named() -> TestResult {
    let mut rig = rig()?;
    let bytes = OsString::from_vec(b"md\xff".to_vec());
    fs::create_dir_all(rig.env.block_dir.join(&bytes).join("md"))?;
    for name in ["md_my-array.x", "md0;id"] {
        write_array(&rig.env.block_dir, name, ONE_LOST)?;
    }
    for name in ["mdadm-x", "md", "sda"] {
        fs::create_dir(rig.env.block_dir.join(name))?;
    }
    write_array(&rig.env.block_dir, "xmd-1", ONE_LOST)?;
    for (exists, count) in [(path_exists as agent_linux::types::ExistsFn, "refused=3"), (refuse_to_say, "refused=5")] {
        rig.env.exists = exists;
        let mut after = Ok(RaidMemory::default());
        let logs = captured_logs(|| {
            after = (1..=FOUR).try_fold(RaidMemory::default(), |memory, now| {
                look_at_arrays(&rig.env, memory, SPOOL_BOUND, now * LOOK)
            });
        })?;
        assert!(after?.arrays.is_empty() && told(&rig.env)?.is_empty());
        assert_eq!(logs.matches("arrays whose name is not accepted, not watched").count(), 1);
        assert!(logs.contains(count), "{logs}");
        assert!(!logs.contains("my-array") && !logs.contains(";id"));
    }
    Ok(())
}


/// The entries of `/sys/block` are links to directories, and the files are found through them.
#[test]
fn an_array_is_read_through_the_link_of_the_kernel() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let devices = rig.dir.path().join("devices");
    write_array(&devices, "md0", ONE_LOST)?;
    write_array(&devices, "md-x", ONE_LOST)?;
    for name in ["md0", "md-x"] {
        std::os::unix::fs::symlink(devices.join(name), rig.env.block_dir.join(name))?;
    }
    let memory = (1..=FOUR).try_fold(RaidMemory::default(), |memory, now| {
        look_at_arrays(&rig.env, memory, SPOOL_BOUND, now * LOOK)
    })?;
    assert_eq!((memory.notes.refused, words(&rig.env)?.len()), (1, 1));
    Ok(())
}


#[test]
fn a_directory_that_cannot_be_listed_is_told_once_and_forgets_nothing() -> TestResult {
    let rig = rig()?;
    let absent = RaidEnv {
        block_dir: rig.dir.path().join("absent"),
        ..rig.env.clone()
    };
    let before = {
        let _log = scoped_logging();
        looks(&rig, &[ONE_LOST, ONE_LOST])?
    };
    let mut after = Ok(RaidMemory::default());
    let logs = captured_logs(|| {
        after = (FIVE..TEN).try_fold(before.clone(), |memory, now| look_at_arrays(&absent, memory, SPOOL_BOUND, now * LOOK));
    })?;
    assert_eq!(logs.matches("block devices not listed, no array is watched kind=NotFound").count(), 1);
    let kept = after?;
    assert_eq!(kept.arrays, before.arrays);
    assert_eq!(look_at_arrays(&rig.env, kept, SPOOL_BOUND, TEN * LOOK)?.notes.unlisted, None);
    assert_eq!(words(&rig.env)?.len(), 1);
    Ok(())
}


#[test]
fn a_line_passes_the_check_of_the_store() -> TestResult {
    for (word, action, message) in [
        (RaidWord::Degraded(Missing(1)), "raid_degraded", "array md0 runs with 1 disk missing"),
        (RaidWord::Degraded(Missing(TWO)), "raid_degraded", "array md0 runs with 2 disks missing"),
        (
            RaidWord::Degraded(Broken),
            "raid_degraded",
            "array md0 has lost a disk it cannot work without",
        ),
        (RaidWord::Degraded(Stopped), "raid_degraded", "array md0 is not running"),
        (RaidWord::Healthy, "raid_healthy", "array md0 has all its disks again"),
        (RaidWord::Unread, "raid_unread", "array md0 cannot be read"),
    ] {
        let line = raid_line("md0", word, "2026-12-27T10:00:00Z", Some("pc-1"));
        assert_eq!(
            serde_json::from_str::<Value>(&line)?,
            json!({
                "@timestamp": "2026-12-27T10:00:00Z",
                "ecs": {"version": core_audit::ecs::ECS_VERSION},
                "event": {"kind": "event", "category": ["host"], "type": ["info"], "dataset": "ostyr.disks", "action": action},
                "message": message,
                "host": {"name": "pc-1", "hostname": "pc-1"},
            })
        );
        assert!(siem_ingest::parse::check_message(line.as_bytes(), ENVELOPE_LIMIT).is_ok());
    }
    Ok(())
}


/// The production loop with a clock its pauses alone move; `turn` runs before each pause with the time it is.
async fn run_for(env: RaidEnv, seconds: u64, turn: impl Fn(u64) -> io::Result<()> + Send + Sync + 'static) -> Result<(), Box<dyn Error>> {
    let source: SharedSource = Arc::new(ArcSwap::from_pointee(SourceSettings::default()));
    let clock = Arc::new(AtomicU64::new(TEN));
    let moved = Arc::clone(&clock);
    let pause = move |delay: Duration| -> PauseFuture {
        let written = turn(moved.fetch_add(delay.as_secs(), Ordering::SeqCst) - TEN);
        assert!(written.is_ok());
        Box::pin(async {})
    };
    run_raid(&source, &Arc::new(env), seconds / (LOOK / FIVE) + 1, &pause, &move || {
        clock.load(Ordering::SeqCst)
    })
    .await?;
    Ok(())
}


#[tokio::test]
async fn the_first_look_comes_after_five_minutes_and_the_loss_at_ten() -> TestResult {
    let _log = scoped_logging();
    for (seconds, expected) in [(LOOK + LOOK - 1, 0), (LOOK + LOOK, 1), (DAY + LOOK, 1), (DAY + LOOK + LOOK, 1 + 1)] {
        let rig = rig()?;
        write_array(&rig.env.block_dir, "md0", ONE_LOST)?;
        run_for(rig.env.clone(), seconds, |_| Ok(())).await?;
        assert_eq!(words(&rig.env)?.len(), expected, "{seconds}");
    }
    assert_eq!(RAID_ROUND_SECONDS, LOOK);
    Ok(())
}


/// An array that is lost and whole in turn for a day: nothing at one look each, a word a change at two looks each.
#[tokio::test]
async fn an_array_that_swings_for_a_day_gives_at_most_a_line_a_change() -> TestResult {
    let _log = scoped_logging();
    for (held, expected) in [(1, 0), (1 + 1, LOOKS_A_DAY / (1 + 1))] {
        let rig = rig()?;
        write_array(&rig.env.block_dir, "md0", ONE_LOST)?;
        let block_dir = rig.env.block_dir.clone();
        run_for(rig.env.clone(), DAY, move |now| {
            let lost = (now / LOOK / held).is_multiple_of(1 + 1);
            write_array(&block_dir, "md0", if lost { ONE_LOST } else { WHOLE })
        })
        .await?;
        assert_eq!(u64::try_from(words(&rig.env)?.len())?, expected, "{held}");
    }
    Ok(())
}


fn refuse_thread(_name: &'static str, _job: Box<dyn FnOnce() + Send + 'static>) -> io::Result<()> {
    Err(io::Error::other("no threads"))
}


#[tokio::test]
async fn a_refused_thread_is_no_end_and_a_failing_spool_ends_the_agent() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    write_array(&rig.env.block_dir, "md0", ONE_LOST)?;
    let refused = RaidEnv {
        spawn: refuse_thread,
        ..rig.env.clone()
    };
    run_for(refused, DAY, |_| Ok(())).await?;
    assert!(told(&rig.env)?.is_empty());
    fs::create_dir(&rig.env.spool)?;
    assert!(run_for(rig.env.clone(), LOOK, |_| Ok(())).await.is_ok());
    assert!(run_for(rig.env.clone(), LOOK + LOOK, |_| Ok(())).await.is_err());
    Ok(())
}


const LEAP: u64 = 1_000;


const NANOS_PER_SECOND: u64 = 1_000_000_000;


/// Each nanosecond counts as a thousand seconds: a look is due at every poll.
fn leaping_clock() -> u64 {
    let now = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
    (now.tv_sec.unsigned_abs() * NANOS_PER_SECOND + now.tv_nsec.unsigned_abs()) * LEAP
}


#[tokio::test]
async fn the_running_agent_reads_the_arrays_of_its_block_directory() -> TestResult {
    let _log = scoped_logging();
    let dir = tempdir()?;
    let config = write_files(dir.path())?;
    let block_dir = dir.path().join("block");
    write_array(&block_dir, "md5", ONE_LOST)?;
    let injected = Injected {
        block_dir,
        monotonic: leaping_clock,
        smartctl: unused_root(),
        smart_runner: crate::disk_health::no_smartctl,
        ..production_injected(unused_root())
    };
    run_linux_with(&config, FIVE, &|_| Box::pin(async {}), no_systemctl, std::future::pending(), injected).await?;
    let found = lines(&dir.path().join("spool"))?;
    assert!(found
        .iter()
        .any(|line| line.contains("array md5 runs with 1 disk missing") && line.contains("\"ostyr.disks\"")));
    assert_eq!(production_injected(unused_root()).block_dir, PathBuf::from("/sys/block"));
    Ok(())
}
