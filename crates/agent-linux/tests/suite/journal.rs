use crate::support::{captured_logs, empty_all, fill_lane, fill_the_others, hold_spool, line_entry, scoped_logging, waiting_text};
use crate::types::TestResult;
use agent_channel::app::{reload_context, shared_log_audit};
use agent_channel::blocking::spawn_named;
use agent_channel::types::PauseFuture;
use agent_linux::cursor::open_state_dir;
use agent_linux::error::SourceError;
use agent_linux::journal::{
    chunk_limit, count_end, end_of, exit_code, feed, journal_arguments, journal_round, journal_spec, journal_spool_cap, load_cursor, note_faults,
    read_all, read_step, round_pause, run_journal, run_journalctl, signal_group, wait_exited, watch_group, Reading, JOURNALCTL_PATH,
    JOURNAL_DISABLED_RECHECK_SECONDS, JOURNAL_OUTPUT_FIELDS, JOURNAL_SPOOL_DIVISOR, MAX_JOURNAL_CHUNK_BYTES, TRAILER_PREFIX,
};
use agent_linux::lanes::JOURNAL_LANE;
use agent_linux::model::{
    JournalCounts, JournalEnd, JournalEntry, JournalEnv, JournalMemory, JournalRound, JournalSettings, JournalSpec, SourceSettings,
    DEFAULT_JOURNAL_DEADLINE_SECONDS, DEFAULT_JOURNAL_ENTRIES_PER_ROUND, DEFAULT_JOURNAL_INTERVAL_SECONDS, MAX_JOURNAL_DEADLINE_SECONDS,
    MAX_JOURNAL_ENTRIES_PER_ROUND, MAX_JOURNAL_INTERVAL_SECONDS, MIN_JOURNAL_DEADLINE_SECONDS, MIN_JOURNAL_INTERVAL_SECONDS,
};
use agent_linux::settings::{add_journal_subscriber, invalid_journal_settings, open_settings_engine};
use agent_linux::types::{JournalSink, SharedJournal, SharedSource};
use arc_swap::ArcSwap;
use core_audit::log::open_file_log;
use core_config::reload::{reload, ReloadOutcome};
use std::ffi::OsString;
use std::fs;
use std::io::{self, BufReader, Read};
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tempfile::{tempdir, TempDir};


const CURSOR_HEAD: &str = "s=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa;i=";


const CURSOR_TAIL: &str = ";b=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb;m=1;t=1;x=1";


const LONG_TAIL: &str = ";b=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb;m=ffffffffffffffff;t=ffffffffffffffff;x=ffffffffffffffff";


const BIG_SPOOL: u64 = 100_000_000;


const NOW: u64 = 4_000_000_000;


const LINE_LIMIT: usize = 1_000_000;


const SMALL_LINE_LIMIT: usize = 100;


const TWO: u64 = 2;


const LEN_TWO: usize = 2;


const THREE: u64 = 3;


const INVALID_FIRST: u8 = 0xff;


const INVALID_SECOND: u8 = 0xfe;


const FOUR: u64 = 4;


const SIXTEEN: u64 = 16;


const FIVE: u64 = 5;


const SEVEN: u64 = 7;


const WIDE_MESSAGE: usize = 4_000;


const WIDE_ENTRIES: u64 = 1_200;


const OLD_CURSOR_LENGTH_FLOOR: usize = 129;


const ONE_SECOND: Duration = Duration::from_secs(1);


const HANG_GUARD: Duration = Duration::from_secs(60);


const TWO_MIB: usize = 2_097_152;


const ROUND_COUNT: u64 = 1;


const ELAPSED: u64 = 20;


const WRONG_SETTING_COUNT: usize = 3;


const FAKE_CURSOR_DIGITS: u64 = 255;


/// Enough wide entries for more than twice `MAX_JOURNAL_CHUNK_BYTES`.
const THREE_CHUNK_ENTRIES: u64 = 3_000;


/// What a local user writes to stop the source: each line is short of every limit, all of them are more than the share.
const LONG_ENTRIES: u64 = 1_000;


const LONG_TEXT: usize = 2_300;


const ROOM: u64 = 2_000;


const FEW_ENTRIES: u64 = 30;


const SMALL_SPOOL: u64 = 640_000;


const HALF_DEFAULT_SHARE: u64 = 2_097_152;


const LARGEST_SPOOL: u64 = 268_435_456;


const OVER_SHARE: &str = "journal lines larger than the spool share passed";


const LOST_ENTRIES: &str = "journal round lost entries";


const UNUSABLE_FIELDS: &str = "journal round kept entries with unusable fields";


pub struct Rig {
    pub dir: TempDir,
    pub env: JournalEnv,
}


pub fn text_or_empty(path: &Path) -> io::Result<String> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(text),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(String::new()),
        Err(error) => Err(error),
    }
}


pub fn scripted(spec: &JournalSpec, sink: &mut JournalSink<'_>) -> Result<JournalEnd, SourceError> {
    let text = fs::read_to_string(&spec.program)?;
    let shown: Vec<String> = spec.arguments.iter().map(|argument| argument.to_string_lossy().into_owned()).collect();
    fs::write(spec.program.with_extension("args"), shown.join("\n"))?;
    let wanted = shown
        .iter()
        .find(|argument| argument.starts_with("--lines="))
        .map_or_else(String::new, Clone::clone);
    let mut history = text_or_empty(&spec.program.with_extension("history"))?;
    history.push_str(&format!("{wanted}\n"));
    fs::write(spec.program.with_extension("history"), history)?;
    let mut parts = text.lines();
    let first = parts.next().unwrap_or("");
    if first == "deadline-once" {
        fs::write(&spec.program, "exit0\n")?;
    }
    let end = match first {
        "deadline-once" => JournalEnd::Deadline,
        "exit0" => JournalEnd::Exited(Some(0)),
        "exit1" => JournalEnd::Exited(Some(1)),
        "signal" => JournalEnd::Exited(None),
        "deadline" => JournalEnd::Deadline,
        "capped" => JournalEnd::Capped,
        "spawn" => JournalEnd::SpawnFailed,
        _ => JournalEnd::ReadFailed,
    };
    let go_on = parts.filter(|line| !line.is_empty()).try_fold(true, |go, line| {
        if !go {
            Ok(false)
        } else if line == "partial" {
            sink(JournalEntry {
                too_long: true,
                ..JournalEntry::default()
            })
        } else if let Some(cursor) = line.strip_prefix("toolong ") {
            sink(JournalEntry {
                too_long: true,
                complete: true,
                cursor: Some(cursor.to_owned()),
                ..JournalEntry::default()
            })
        } else if line == "toolong" {
            sink(JournalEntry {
                too_long: true,
                complete: true,
                ..JournalEntry::default()
            })
        } else {
            sink(line_entry(line.as_bytes())?)
        }
    })?;
    Ok(if go_on { end } else { JournalEnd::Stopped })
}


pub fn cursor_of(index: u64) -> String {
    format!("{CURSOR_HEAD}{index:x}{CURSOR_TAIL}")
}


pub fn entry_with(index: u64, message: &str) -> String {
    format!(
        r#"{{"__CURSOR":"{}","__REALTIME_TIMESTAMP":"1797096084055697","_TRANSPORT":"syslog","MESSAGE":"{message}"}}"#,
        cursor_of(index)
    )
}


pub fn entry(index: u64) -> String {
    entry_with(index, "hello")
}


pub fn trailer(index: u64) -> String {
    format!("{TRAILER_PREFIX}{}", cursor_of(index))
}


/// That many bytes of the journal still wait in its lane, and the spool is held.
pub fn fill(rig: &Rig, bytes: u64) -> io::Result<()> {
    hold_spool(&rig.env.sending)?;
    fill_lane(&rig.env.spool, &JOURNAL_LANE, bytes)
}


fn long_entry(index: u64) -> String {
    let text = "m".repeat(LONG_TEXT);
    entry_of(index, &format!(r#""_TRANSPORT":"syslog","MESSAGE":"{index} {text}","_CMDLINE":"{text}""#))
}


fn long_round() -> Vec<String> {
    (1..=LONG_ENTRIES).map(long_entry).chain([trailer(LONG_ENTRIES)]).collect()
}


/// The number each stored message starts with, in the order of the lines.
pub fn numbers(text: &str) -> Result<Vec<u64>, Box<dyn std::error::Error>> {
    text.lines()
        .map(|line| {
            let event: serde_json::Value = serde_json::from_str(line)?;
            let message = event.get("message").and_then(serde_json::Value::as_str).ok_or("no message")?;
            Ok(message.split(' ').next().ok_or("no number")?.parse()?)
        })
        .collect()
}


/// The script from the line after the cursor asked for, as `journalctl` does; before each line `between` acts on the directory.
fn resumed(spec: &JournalSpec, sink: &mut JournalSink<'_>, between: fn(&Path) -> io::Result<()>) -> Result<JournalEnd, SourceError> {
    let text = fs::read_to_string(&spec.program)?;
    let after = spec
        .arguments
        .iter()
        .find_map(|argument| argument.to_str().and_then(|word| word.strip_prefix("--after-cursor=")));
    let seen = text
        .lines()
        .position(|line| line.starts_with('{') && after.is_some_and(|cursor| line.contains(cursor)));
    let first = seen.unwrap_or(0) + 1;
    let directory = spec.program.with_file_name("");
    let whole = text.lines().skip(first).try_fold(true, |go_on, line| {
        between(&directory)?;
        if go_on {
            sink(line_entry(line.as_bytes())?)
        } else {
            Ok::<bool, SourceError>(false)
        }
    })?;
    Ok(if whole { JournalEnd::Exited(Some(0)) } else { JournalEnd::Stopped })
}


fn nothing_between(_directory: &Path) -> io::Result<()> {
    Ok(())
}


fn resuming(spec: &JournalSpec, sink: &mut JournalSink<'_>) -> Result<JournalEnd, SourceError> {
    resumed(spec, sink, nothing_between)
}


/// What the channel does: everything in the spool leaves for the platform.
fn send(directory: &Path) -> io::Result<()> {
    let spool = directory.join("spool");
    let mut sent = text_or_empty(&directory.join("sent"))?;
    sent.push_str(&waiting_text(&spool)?);
    fs::write(directory.join("sent"), sent)?;
    empty_all(&spool)
}


fn with_a_sender(spec: &JournalSpec, sink: &mut JournalSink<'_>) -> Result<JournalEnd, SourceError> {
    resumed(spec, sink, send)
}


/// Once the first chunk is in the spool the lane fills up.
fn fill_after_the_first_chunk(directory: &Path) -> io::Result<()> {
    if directory.join("spool").exists() && !directory.join("full").exists() {
        fs::write(directory.join("full"), "")?;
        fill_lane(&directory.join("spool"), &JOURNAL_LANE, MAX_JOURNAL_CHUNK_BYTES as u64)?;
    }
    Ok(())
}


fn refused_after_the_first_chunk(spec: &JournalSpec, sink: &mut JournalSink<'_>) -> Result<JournalEnd, SourceError> {
    resumed(spec, sink, fill_after_the_first_chunk)
}


#[test]
fn a_thousand_long_lines_are_stored_in_one_round_while_the_channel_sends() -> TestResult {
    let mut rig = rig()?;
    rig.env.run = with_a_sender;
    script(&rig, "exit0", &long_round())?;
    let counts = round(&rig, journal_spool_cap(&SourceSettings::default()))?;
    assert_eq!((counts.spooled, counts.spool_full, counts.over_cap), (LONG_ENTRIES, 0, 0));
    assert_eq!(stored(&rig)?, Some(cursor_of(LONG_ENTRIES)));
    send(rig.dir.path())?;
    let sent = fs::read_to_string(rig.dir.path().join("sent"))?;
    assert_eq!(numbers(&sent)?, (1..=LONG_ENTRIES).collect::<Vec<u64>>());
    assert!(sent.len() > MAX_JOURNAL_CHUNK_BYTES);
    Ok(())
}


/// All the lines are more than the share, so with nobody sending the round stops at the share; the next one goes on from there.
#[test]
fn a_thousand_long_lines_that_nobody_sends_never_stop_the_source() -> TestResult {
    let mut rig = rig()?;
    rig.env.run = resuming;
    script(&rig, "exit0", &long_round())?;
    let cap = journal_spool_cap(&SourceSettings::default());
    hold_spool(&rig.env.sending)?;
    let first = round(&rig, cap)?;
    assert_eq!(first.spool_full, 1);
    assert!(first.spooled > LONG_ENTRIES / TWO && first.spooled < LONG_ENTRIES);
    assert!(waiting_text(&rig.env.spool)?.len() as u64 <= cap);
    assert_eq!(stored(&rig)?, Some(cursor_of(first.spooled)));
    let stuck = round(&rig, cap)?;
    assert_eq!((stuck.spooled, stuck.spool_full), (0, 1));
    assert_eq!(stored(&rig)?, Some(cursor_of(first.spooled)));
    send(rig.dir.path())?;
    let second = round(&rig, cap)?;
    assert_eq!((second.spooled, second.spool_full), (LONG_ENTRIES - first.spooled, 0));
    send(rig.dir.path())?;
    let sent = fs::read_to_string(rig.dir.path().join("sent"))?;
    assert_eq!(numbers(&sent)?, (1..=LONG_ENTRIES).collect::<Vec<u64>>());
    Ok(())
}


#[test]
fn a_refused_second_chunk_of_three_loses_and_doubles_nothing() -> TestResult {
    let mut rig = rig()?;
    rig.env.run = refused_after_the_first_chunk;
    script(&rig, "exit0", &long_round())?;
    let cap = journal_spool_cap(&SourceSettings::default());
    let first = round(&rig, cap)?;
    let kept = spooled(&rig)?.len() as u64;
    assert!(kept > 0 && kept < LONG_ENTRIES / TWO);
    assert_eq!((first.spooled, first.spool_full), (kept, 1));
    assert_eq!(stored(&rig)?, Some(cursor_of(kept)));
    rig.env.run = with_a_sender;
    let second = round(&rig, cap)?;
    assert_eq!((second.spooled, second.spool_full), (LONG_ENTRIES - kept, 0));
    send(rig.dir.path())?;
    let sent = fs::read_to_string(rig.dir.path().join("sent"))?;
    assert_eq!(numbers(&sent)?, (1..=LONG_ENTRIES).collect::<Vec<u64>>());
    Ok(())
}


/// The entry the spool had no room for is counted by the round that stores it, not by the one that refused it.
#[test]
fn a_line_left_for_the_next_round_is_not_counted_yet() -> TestResult {
    let mut rig = rig()?;
    rig.env.run = resuming;
    let text = "m".repeat(LONG_TEXT);
    let odd = entry_of(TWO, &format!(r#""_PID":"x","MESSAGE":"{text}""#));
    script(&rig, "exit0", &[entry(1), odd, trailer(TWO)])?;
    fill(&rig, ROOM + ROOM)?;
    let refused = round(&rig, ROOM + ROOM)?;
    assert_eq!((refused.spooled, refused.spool_full, refused.unusable), (0, 1, 0));
    assert_eq!(stored(&rig)?, None);
    fs::remove_file(&rig.env.sending)?;
    empty_all(&rig.env.spool)?;
    let kept = round(&rig, BIG_SPOOL)?;
    assert_eq!((kept.spooled, kept.unusable), (TWO, 1));
    Ok(())
}


#[test]
fn a_line_larger_than_the_share_is_passed_counted_and_told_and_the_next_one_is_stored() -> TestResult {
    let probe = rig()?;
    let wide = |index: u64| entry_with(index, &"w".repeat(WIDE_MESSAGE));
    script(&probe, "exit0", &[wide(TWO)])?;
    round(&probe, BIG_SPOOL)?;
    let bytes = fs::metadata(&probe.env.spool)?.len();
    for (cap, kept, over) in [(bytes, THREE, 0), (bytes - 1, TWO, 1)] {
        let mut rig = rig()?;
        rig.env.run = with_a_sender;
        script(&rig, "exit0", &[entry(1), wide(TWO), entry(THREE), trailer(THREE)])?;
        let mut ended = Ok(JournalCounts::default());
        let logs = captured_logs(|| ended = round(&rig, cap))?;
        let counts = ended?;
        assert_eq!((counts.spooled, counts.over_cap, counts.spool_full), (kept, over, 0), "{cap}");
        assert_eq!(logs.matches(OVER_SHARE).count() as u64, over, "{logs}");
        assert_eq!(logs.matches("over_cap=1").count() as u64, over);
        assert_eq!(stored(&rig)?, Some(cursor_of(THREE)));
    }
    let last = rig()?;
    script(&last, "deadline", &[entry(1), wide(TWO)])?;
    assert_eq!(round(&last, bytes - 1)?.over_cap, 1);
    assert_eq!(stored(&last)?, Some(cursor_of(TWO)));
    Ok(())
}


#[test]
fn a_line_of_exactly_the_batch_limit_is_stored_and_one_byte_more_is_not() -> TestResult {
    let probe = rig()?;
    script(&probe, "exit0", &[entry(1)])?;
    round(&probe, BIG_SPOOL)?;
    let width = usize::try_from(fs::metadata(&probe.env.spool)?.len())? - 1;
    for (line_limit, kept, oversized) in [(width, 1, 0), (width - 1, 0, 1)] {
        let mut rig = rig()?;
        rig.env.line_limit = line_limit;
        script(&rig, "exit0", &[entry(1), trailer(1)])?;
        let counts = round(&rig, BIG_SPOOL)?;
        assert_eq!((counts.spooled, counts.oversized), (kept, oversized), "{line_limit}");
        assert_eq!(stored(&rig)?, Some(cursor_of(1)));
    }
    Ok(())
}


/// The room left holds one line: a round that wrote the first line alone would store it.
#[test]
fn two_lines_of_exactly_the_chunk_limit_are_written_together() -> TestResult {
    let probe = rig()?;
    script(&probe, "exit0", &[entry(1)])?;
    round(&probe, BIG_SPOOL)?;
    let width = fs::metadata(&probe.env.spool)?.len();
    let cap = FOUR * width;
    assert_eq!(chunk_limit(cap), TWO * width);
    for (taken, kept, full) in [(TWO * width, TWO, 0), (THREE * width, 0, 1)] {
        let rig = rig()?;
        script(&rig, "exit0", &[entry(1), entry(TWO), trailer(TWO)])?;
        fill(&rig, taken)?;
        let counts = round(&rig, cap)?;
        assert_eq!((counts.spooled, counts.spool_full), (kept, full), "{taken}");
    }
    Ok(())
}


/// A quarter of the share is still waiting: only a chunk of at most half of it always finds room beside.
#[tokio::test]
async fn a_small_spool_with_lines_still_waiting_does_not_stop_the_source() -> TestResult {
    let _log = scoped_logging();
    let mut rig = rig()?;
    rig.env.run = resuming;
    script(&rig, "exit0", &(1..=FEW_ENTRIES).map(long_entry).collect::<Vec<String>>())?;
    let (journal, _default) = shared(enabled());
    let settings = SourceSettings {
        max_spool_bytes: SMALL_SPOOL,
        ..SourceSettings::default()
    };
    let share = journal_spool_cap(&settings);
    fill(&rig, share / FOUR)?;
    let kept = run_journal(
        &journal,
        &Arc::new(ArcSwap::from_pointee(settings)),
        &rig.env,
        ROUND_COUNT,
        &|_| immediate(ONE_SECOND),
        &clock_zero,
        &clock_now,
    )
    .await?;
    assert!(kept > 1 && kept < FEW_ENTRIES, "{kept}");
    assert_eq!(stored(&rig)?, Some(cursor_of(kept)));
    Ok(())
}


#[test]
fn two_chunks_fit_a_share_and_none_is_above_the_fixed_bound() -> TestResult {
    let share = |max_spool_bytes: u64| {
        journal_spool_cap(&SourceSettings {
            max_spool_bytes,
            ..SourceSettings::default()
        })
    };
    assert_eq!(chunk_limit(journal_spool_cap(&SourceSettings::default())), HALF_DEFAULT_SHARE);
    assert_eq!(chunk_limit(share(SMALL_SPOOL)), share(SMALL_SPOOL) / TWO);
    assert_eq!(chunk_limit(share(LARGEST_SPOOL)), MAX_JOURNAL_CHUNK_BYTES as u64);
    Ok(())
}


pub fn rig() -> Result<Rig, Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let state = open_state_dir(&dir.path().join("cursor"))?;
    let env = JournalEnv {
        program: dir.path().join("script"),
        spool: dir.path().join("spool"),
        sending: dir.path().join("spool.sending"),
        cursor_file: dir.path().join("cursor.journal-cursor"),
        state: Arc::new(state),
        lock: Default::default(),
        line_limit: LINE_LIMIT,
        run: scripted,
        spawn: spawn_named,
        host: None,
    };
    Ok(Rig { dir, env })
}


pub fn script(rig: &Rig, end: &str, lines: &[String]) -> io::Result<()> {
    fs::write(&rig.env.program, format!("{end}\n{}\n", lines.join("\n")))
}


pub fn enabled() -> JournalSettings {
    JournalSettings {
        enabled: true,
        ..JournalSettings::default()
    }
}


pub fn round(rig: &Rig, cap: u64) -> Result<JournalCounts, SourceError> {
    journal_round(&rig.env, &enabled(), cap, NOW, false)
}


pub fn stored(rig: &Rig) -> io::Result<Option<String>> {
    match fs::read_to_string(&rig.env.cursor_file) {
        Ok(text) => Ok(Some(text.trim_end().to_owned())),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}


pub fn spooled(rig: &Rig) -> io::Result<Vec<String>> {
    Ok(waiting_text(&rig.env.spool)?.lines().map(str::to_owned).collect())
}


fn arguments_of(rig: &Rig) -> io::Result<Vec<String>> {
    Ok(fs::read_to_string(rig.env.program.with_extension("args"))?
        .lines()
        .map(str::to_owned)
        .collect())
}


pub fn plant_cursor(rig: &Rig, text: &str) -> io::Result<()> {
    fs::write(&rig.env.cursor_file, text)
}


#[test]
fn a_first_run_without_a_cursor_reads_the_tail_and_stores_the_trailer() -> TestResult {
    let rig = rig()?;
    script(&rig, "exit0", &[entry(1), entry(TWO), trailer(TWO)])?;
    let counts = round(&rig, BIG_SPOOL)?;
    assert_eq!((counts.spooled, counts.refused, counts.seek_failed), (TWO, 0, 0));
    let spool = spooled(&rig)?;
    assert_eq!(spool.len(), LEN_TWO);
    assert!(spool.iter().all(|line| line.contains("\"dataset\":\"journald.syslog\"")));
    assert_eq!(stored(&rig)?, Some(cursor_of(TWO)));
    let arguments = arguments_of(&rig)?;
    assert!(arguments.iter().all(|argument| !argument.starts_with("--after-cursor")));
    assert!(arguments.contains(&format!("--lines={DEFAULT_JOURNAL_ENTRIES_PER_ROUND}")));
    assert!(arguments.contains(&"--show-cursor".to_owned()));
    assert!(arguments.contains(&JOURNAL_OUTPUT_FIELDS.to_owned()));
    Ok(())
}


#[test]
fn a_run_resumes_after_the_stored_cursor() -> TestResult {
    let rig = rig()?;
    plant_cursor(&rig, &format!("{}\n", cursor_of(1)))?;
    script(&rig, "exit0", &[entry(TWO), trailer(TWO)])?;
    let counts = round(&rig, BIG_SPOOL)?;
    assert_eq!((counts.spooled, counts.cursor_invalid), (1, 0));
    assert!(arguments_of(&rig)?.contains(&format!("--after-cursor={}", cursor_of(1))));
    assert_eq!(stored(&rig)?, Some(cursor_of(TWO)));
    Ok(())
}


#[test]
fn a_cursor_of_the_longest_real_length_is_read_back() -> TestResult {
    let rig = rig()?;
    let long = format!("{CURSOR_HEAD}ffffffff{LONG_TAIL}");
    assert!(long.len() >= OLD_CURSOR_LENGTH_FLOOR);
    plant_cursor(&rig, &format!("{long}\n"))?;
    assert_eq!(load_cursor(&rig.env, NOW), (Some(long), 0));
    Ok(())
}


#[test]
fn a_stored_text_that_is_not_a_cursor_is_set_aside_and_the_run_starts_fresh() -> TestResult {
    let rig = rig()?;
    plant_cursor(&rig, "--output=export\n")?;
    script(&rig, "exit0", &[entry(1), trailer(1)])?;
    let counts = round(&rig, BIG_SPOOL)?;
    assert_eq!((counts.cursor_invalid, counts.spooled), (1, 1));
    assert!(arguments_of(&rig)?.iter().all(|argument| !argument.starts_with("--after-cursor")));
    assert!(rig.dir.path().join(format!("cursor.journal-cursor.corrupt-{NOW}")).exists());
    assert_eq!(stored(&rig)?, Some(cursor_of(1)));
    Ok(())
}


#[test]
fn an_oversized_cursor_file_a_link_and_a_directory_are_each_set_aside() -> TestResult {
    let rig = rig()?;
    plant_cursor(&rig, &"a".repeat(WIDE_MESSAGE))?;
    assert_eq!(load_cursor(&rig.env, NOW), (None, 1));
    symlink(rig.dir.path().join("elsewhere"), &rig.env.cursor_file)?;
    assert_eq!(load_cursor(&rig.env, NOW + 1), (None, 1));
    fs::create_dir(&rig.env.cursor_file)?;
    assert_eq!(load_cursor(&rig.env, NOW + TWO), (None, 1));
    assert_eq!(load_cursor(&rig.env, NOW + THREE), (None, 0));
    Ok(())
}


#[test]
fn a_cursor_file_that_cannot_be_set_aside_is_logged_and_the_run_still_starts_fresh() -> TestResult {
    let rig = rig()?;
    plant_cursor(&rig, "garbage")?;
    fs::create_dir(rig.dir.path().join(format!("cursor.journal-cursor.corrupt-{NOW}")))?;
    fs::write(rig.dir.path().join(format!("cursor.journal-cursor.corrupt-{NOW}")).join("held"), "x")?;
    let logs = captured_logs(|| {
        assert_eq!(load_cursor(&rig.env, NOW), (None, 1));
    })?;
    assert!(logs.contains("not set aside"));
    assert!(!logs.contains("garbage"));
    Ok(())
}


#[test]
fn a_seek_failure_keeps_the_old_cursor_and_is_counted() -> TestResult {
    let rig = rig()?;
    plant_cursor(&rig, &format!("{}\n", cursor_of(1)))?;
    script(&rig, "exit1", &[])?;
    let counts = round(&rig, BIG_SPOOL)?;
    assert_eq!((counts.seek_failed, counts.exit_failed, counts.spooled), (1, 0, 0));
    assert_eq!(stored(&rig)?, Some(cursor_of(1)));
    Ok(())
}


#[test]
fn an_exit_zero_with_no_output_is_no_news_never_a_seek_failure() -> TestResult {
    let rig = rig()?;
    plant_cursor(&rig, &format!("{}\n", cursor_of(1)))?;
    script(&rig, "exit0", &[])?;
    let counts = round(&rig, BIG_SPOOL)?;
    assert_eq!(counts, JournalCounts::default());
    assert_eq!(stored(&rig)?, Some(cursor_of(1)));
    Ok(())
}


#[test]
fn a_failed_exit_after_lines_is_not_a_seek_failure_and_keeps_what_was_appended() -> TestResult {
    let rig = rig()?;
    script(&rig, "exit1", &[entry(1), trailer(1)])?;
    let counts = round(&rig, BIG_SPOOL)?;
    assert_eq!((counts.exit_failed, counts.seek_failed, counts.spooled), (1, 0, 1));
    assert_eq!(stored(&rig)?, Some(cursor_of(1)));
    Ok(())
}


#[test]
fn a_full_spool_keeps_the_cursor_and_writes_nothing() -> TestResult {
    let rig = rig()?;
    plant_cursor(&rig, &format!("{}\n", cursor_of(1)))?;
    script(&rig, "exit0", &[entry(TWO), entry(THREE), trailer(THREE)])?;
    fill(&rig, ROOM)?;
    let counts = round(&rig, ROOM)?;
    assert_eq!((counts.spool_full, counts.spooled), (1, 0));
    assert!(spooled(&rig)?.is_empty());
    assert_eq!(stored(&rig)?, Some(cursor_of(1)));
    Ok(())
}


#[test]
fn a_login_is_read_while_every_other_source_is_at_its_share() -> TestResult {
    let rig = rig()?;
    script(&rig, "exit0", &[entry(1), trailer(1)])?;
    fill_the_others(&rig.env.spool, &JOURNAL_LANE, SourceSettings::default().max_spool_bytes)?;
    let counts = round(&rig, journal_spool_cap(&SourceSettings::default()))?;
    assert_eq!((counts.spooled, counts.spool_full), (1, 0));
    Ok(())
}


#[test]
fn a_spool_that_cannot_be_written_ends_the_round_with_an_error_and_keeps_the_cursor() -> TestResult {
    let rig = rig()?;
    plant_cursor(&rig, &format!("{}\n", cursor_of(1)))?;
    fs::create_dir(&rig.env.spool)?;
    script(&rig, "exit0", &[entry(TWO), trailer(TWO)])?;
    assert!(round(&rig, BIG_SPOOL).is_err());
    assert_eq!(stored(&rig)?, Some(cursor_of(1)));
    Ok(())
}


#[test]
fn a_cursor_that_cannot_be_written_ends_the_round_with_an_error() -> TestResult {
    let rig = rig()?;
    fs::create_dir(rig.dir.path().join("cursor.journal-cursor.tmp"))?;
    script(&rig, "exit0", &[entry(1), trailer(1)])?;
    assert!(round(&rig, BIG_SPOOL).is_err());
    Ok(())
}


#[test]
fn the_cursor_moves_after_each_appended_chunk_and_stays_at_the_last_one_when_the_spool_fills() -> TestResult {
    let rig = rig()?;
    let message = "m".repeat(WIDE_MESSAGE);
    let lines: Vec<String> = (1..=WIDE_ENTRIES)
        .map(|index| entry_with(index, &message))
        .chain([trailer(WIDE_ENTRIES)])
        .collect();
    script(&rig, "exit0", &lines)?;
    let cap = MAX_JOURNAL_CHUNK_BYTES as u64 + MAX_JOURNAL_CHUNK_BYTES as u64 / SIXTEEN;
    hold_spool(&rig.env.sending)?;
    let counts = round(&rig, cap)?;
    let kept = spooled(&rig)?.len() as u64;
    assert!(kept > 0 && kept < WIDE_ENTRIES);
    assert_eq!((counts.spooled, counts.spool_full), (kept, 1));
    assert_eq!(stored(&rig)?, Some(cursor_of(kept)));
    Ok(())
}


#[test]
fn a_big_round_is_appended_in_chunks_and_every_entry_once() -> TestResult {
    let rig = rig()?;
    let message = "m".repeat(WIDE_MESSAGE);
    let lines: Vec<String> = (1..=WIDE_ENTRIES)
        .map(|index| entry_with(index, &message))
        .chain([trailer(WIDE_ENTRIES)])
        .collect();
    script(&rig, "exit0", &lines)?;
    let counts = round(&rig, BIG_SPOOL)?;
    assert_eq!((counts.spooled, counts.spool_full), (WIDE_ENTRIES, 0));
    assert_eq!(spooled(&rig)?.len() as u64, WIDE_ENTRIES);
    assert_eq!(stored(&rig)?, Some(cursor_of(WIDE_ENTRIES)));
    Ok(())
}


#[test]
fn an_entry_the_mapper_refuses_is_skipped_counted_and_the_cursor_passes_it() -> TestResult {
    let rig = rig()?;
    let bad = format!(r#"{{"__CURSOR":"{}","__REALTIME_TIMESTAMP":"nope","MESSAGE":"x"}}"#, cursor_of(TWO));
    script(&rig, "exit0", &[entry(1), bad, entry(THREE), trailer(THREE)])?;
    let counts = round(&rig, BIG_SPOOL)?;
    assert_eq!((counts.spooled, counts.refused), (TWO, 1));
    assert_eq!(stored(&rig)?, Some(cursor_of(THREE)));
    Ok(())
}


#[test]
fn a_run_ending_on_a_refused_entry_still_moves_the_cursor_past_it() -> TestResult {
    let rig = rig()?;
    let bad = format!(r#"{{"__CURSOR":"{}","__REALTIME_TIMESTAMP":"nope"}}"#, cursor_of(1));
    script(&rig, "deadline", &[bad])?;
    let counts = round(&rig, BIG_SPOOL)?;
    assert_eq!((counts.refused, counts.deadline, counts.spooled), (1, 1, 0));
    assert_eq!(stored(&rig)?, Some(cursor_of(1)));
    Ok(())
}


#[test]
fn a_line_over_the_cap_and_a_line_with_no_cursor_are_skipped_each_alone() -> TestResult {
    let rig = rig()?;
    let no_cursor = r#"{"__REALTIME_TIMESTAMP":"1797096084055697","MESSAGE":"x"}"#.to_owned();
    script(
        &rig,
        "exit0",
        &[
            "toolong".to_owned(),
            entry(1),
            no_cursor,
            "not json at all".to_owned(),
            entry(TWO),
            trailer(TWO),
        ],
    )?;
    let counts = round(&rig, BIG_SPOOL)?;
    assert_eq!((counts.spooled, counts.oversized, counts.no_cursor, counts.refused), (TWO, 1, THREE, 0));
    assert_eq!(stored(&rig)?, Some(cursor_of(TWO)));
    Ok(())
}


#[test]
fn an_unreadable_line_never_blinds_the_source_the_trailer_passes_it() -> TestResult {
    let rig = rig()?;
    script(&rig, "exit0", &["toolong".to_owned(), trailer(FIVE)])?;
    let counts = round(&rig, BIG_SPOOL)?;
    assert_eq!((counts.oversized, counts.spooled), (1, 0));
    assert_eq!(stored(&rig)?, Some(cursor_of(FIVE)));
    Ok(())
}


#[test]
fn a_line_that_is_not_utf8_is_refused_alone() -> TestResult {
    let mut round_state = JournalRound::default();
    let rig = rig()?;
    assert!(feed(
        &mut round_state,
        &rig.env,
        BIG_SPOOL,
        line_entry(&[INVALID_FIRST, INVALID_SECOND])?
    )?);
    assert_eq!(round_state.counts.refused, 1);
    Ok(())
}


#[test]
fn an_event_over_the_batch_limit_is_counted_oversized_and_skipped() -> TestResult {
    let mut rig = rig()?;
    rig.env.line_limit = SMALL_LINE_LIMIT;
    script(&rig, "exit0", &[entry(1), trailer(1)])?;
    let counts = round(&rig, BIG_SPOOL)?;
    assert_eq!((counts.oversized, counts.spooled), (1, 0));
    assert_eq!(stored(&rig)?, Some(cursor_of(1)));
    Ok(())
}


#[test]
fn a_trailer_forged_inside_a_message_is_a_json_line_and_never_the_trailer() -> TestResult {
    let rig = rig()?;
    let forged = entry_with(1, &format!("{TRAILER_PREFIX}{}", cursor_of(FAKE_CURSOR_DIGITS)));
    script(&rig, "exit0", &[forged])?;
    let counts = round(&rig, BIG_SPOOL)?;
    assert_eq!(counts.spooled, 1);
    assert_eq!(stored(&rig)?, Some(cursor_of(1)));
    Ok(())
}


#[test]
fn a_trailer_is_accepted_only_as_the_last_line_of_a_clean_exit_and_only_when_it_is_a_cursor() -> TestResult {
    let rig = rig()?;
    script(&rig, "exit0", &[entry(1), trailer(FIVE), entry(TWO)])?;
    round(&rig, BIG_SPOOL)?;
    assert_eq!(stored(&rig)?, Some(cursor_of(TWO)));
    script(&rig, "exit1", &[entry(THREE), trailer(SEVEN)])?;
    round(&rig, BIG_SPOOL)?;
    assert_eq!(stored(&rig)?, Some(cursor_of(THREE)));
    script(&rig, "deadline", &[entry(FOUR), trailer(SEVEN)])?;
    round(&rig, BIG_SPOOL)?;
    assert_eq!(stored(&rig)?, Some(cursor_of(FOUR)));
    script(&rig, "exit0", &[entry(FIVE), format!("{TRAILER_PREFIX}--output=export")])?;
    round(&rig, BIG_SPOOL)?;
    assert_eq!(stored(&rig)?, Some(cursor_of(FIVE)));
    Ok(())
}


#[test]
fn a_run_past_its_deadline_is_counted_and_keeps_the_cursor_of_what_was_appended() -> TestResult {
    let rig = rig()?;
    script(&rig, "deadline", &[entry(1), entry(TWO)])?;
    let counts = round(&rig, BIG_SPOOL)?;
    assert_eq!((counts.deadline, counts.spooled), (1, TWO));
    assert_eq!(stored(&rig)?, Some(cursor_of(TWO)));
    Ok(())
}


#[test]
fn an_overrun_a_spawn_failure_and_a_read_failure_are_each_counted() -> TestResult {
    let rig = rig()?;
    script(&rig, "capped", &[entry(1)])?;
    assert_eq!(round(&rig, BIG_SPOOL)?.overrun, 1);
    script(&rig, "spawn", &[])?;
    assert_eq!(round(&rig, BIG_SPOOL)?.spawn_failed, 1);
    script(&rig, "read", &[])?;
    assert_eq!(round(&rig, BIG_SPOOL)?.read_failed, 1);
    script(&rig, "signal", &[])?;
    assert_eq!(round(&rig, BIG_SPOOL)?.seek_failed, 1);
    Ok(())
}


#[test]
fn count_end_names_every_end() -> TestResult {
    let none = JournalCounts::default();
    assert_eq!(count_end(none, JournalEnd::Stopped, 0), none);
    assert_eq!(count_end(none, JournalEnd::Exited(Some(0)), 1), none);
    assert_eq!(count_end(none, JournalEnd::Exited(Some(1)), 0).seek_failed, 1);
    assert_eq!(count_end(none, JournalEnd::Exited(None), 1).exit_failed, 1);
    Ok(())
}


#[test]
fn a_faulty_state_is_logged_on_entry_and_exit_only_with_fixed_text() -> TestResult {
    let failing = JournalCounts {
        seek_failed: 1,
        spawn_failed: 1,
        ..JournalCounts::default()
    };
    let logs = captured_logs(|| {
        let first = note_faults(JournalMemory::default(), &failing);
        let second = note_faults(first, &failing);
        let third = note_faults(second, &JournalCounts::default());
        assert_eq!(third, JournalMemory::default());
    })?;
    assert_eq!(logs.matches("journal seek failed").count(), 1);
    assert_eq!(logs.matches("journalctl could not start").count(), 1);
    assert_eq!(logs.matches("journal seek works again").count(), 1);
    assert_eq!(logs.matches("journalctl starts again").count(), 1);
    Ok(())
}


#[test]
fn the_arguments_are_fixed_words_and_a_cursor_that_is_not_one_is_never_passed() -> TestResult {
    let words = |arguments: Vec<OsString>| -> Vec<String> { arguments.iter().map(|argument| argument.to_string_lossy().into_owned()).collect() };
    let fresh = words(journal_arguments(FIVE, None));
    assert_eq!(
        fresh,
        vec![
            "--no-pager",
            "--quiet",
            "--output=json",
            JOURNAL_OUTPUT_FIELDS,
            "--show-cursor",
            "--lines=5"
        ]
    );
    let resumed = words(journal_arguments(FIVE, Some(&cursor_of(1))));
    assert_eq!(resumed.len(), fresh.len() + 1);
    assert!(resumed.contains(&format!("--after-cursor={}", cursor_of(1))));
    let refused = words(journal_arguments(FIVE, Some("--file=/etc/shadow")));
    assert_eq!(refused, fresh);
    for forbidden in [
        "--all",
        "--merge",
        "--directory",
        "--file",
        "--user",
        "--machine",
        "--root",
        "--namespace",
        "-x",
        "--cursor-file",
    ] {
        assert!(resumed.iter().all(|argument| !argument.starts_with(forbidden)));
    }
    Ok(())
}


#[test]
fn the_spec_reads_one_line_past_the_entries_for_the_trailer_and_names_the_constant_program() -> TestResult {
    let settings = JournalSettings {
        max_entries_per_round: FIVE,
        deadline_seconds: THREE,
        ..enabled()
    };
    let spec = journal_spec(Path::new(JOURNALCTL_PATH), &settings, settings.max_entries_per_round, None);
    assert_eq!(
        (spec.max_lines, spec.deadline, spec.program),
        (FIVE as usize + 1, Duration::from_secs(THREE), PathBuf::from(JOURNALCTL_PATH))
    );
    assert_eq!(JOURNALCTL_PATH, "/usr/bin/journalctl");
    Ok(())
}


#[test]
fn the_settings_default_to_off_and_every_bound_is_named() -> TestResult {
    let defaults = JournalSettings::default();
    assert!(!defaults.enabled);
    assert_eq!(
        (defaults.interval_seconds, defaults.deadline_seconds, defaults.max_entries_per_round),
        (
            DEFAULT_JOURNAL_INTERVAL_SECONDS,
            DEFAULT_JOURNAL_DEADLINE_SECONDS,
            DEFAULT_JOURNAL_ENTRIES_PER_ROUND
        )
    );
    assert!(invalid_journal_settings(&defaults).is_empty());
    let low = JournalSettings {
        enabled: true,
        interval_seconds: MIN_JOURNAL_INTERVAL_SECONDS - 1,
        deadline_seconds: 0,
        max_entries_per_round: 0,
        ..JournalSettings::default()
    };
    assert_eq!(invalid_journal_settings(&low).len(), WRONG_SETTING_COUNT);
    let high = JournalSettings {
        enabled: true,
        interval_seconds: MAX_JOURNAL_INTERVAL_SECONDS + 1,
        deadline_seconds: MAX_JOURNAL_DEADLINE_SECONDS + 1,
        max_entries_per_round: MAX_JOURNAL_ENTRIES_PER_ROUND + 1,
        ..JournalSettings::default()
    };
    assert_eq!(invalid_journal_settings(&high).len(), WRONG_SETTING_COUNT);
    let ceilings = JournalSettings {
        enabled: true,
        interval_seconds: MAX_JOURNAL_INTERVAL_SECONDS,
        deadline_seconds: MAX_JOURNAL_DEADLINE_SECONDS,
        max_entries_per_round: MAX_JOURNAL_ENTRIES_PER_ROUND,
        ..JournalSettings::default()
    };
    assert!(invalid_journal_settings(&ceilings).is_empty());
    assert!(serde_json::from_str::<JournalSettings>(r#"{"program":"/bin/sh"}"#).is_err());
    Ok(())
}


#[test]
fn the_pause_and_the_spool_share_follow_the_settings() -> TestResult {
    assert_eq!(round_pause(&enabled(), ELAPSED), DEFAULT_JOURNAL_INTERVAL_SECONDS - ELAPSED);
    assert_eq!(round_pause(&enabled(), DEFAULT_JOURNAL_INTERVAL_SECONDS + 1), 0);
    assert_eq!(round_pause(&JournalSettings::default(), 0), JOURNAL_DISABLED_RECHECK_SECONDS);
    let source = SourceSettings::default();
    assert_eq!(journal_spool_cap(&source), source.max_spool_bytes / JOURNAL_SPOOL_DIVISOR);
    Ok(())
}


pub fn immediate(_delay: Duration) -> PauseFuture {
    Box::pin(async {})
}


fn clock_zero() -> u64 {
    0
}


fn clock_now() -> u64 {
    NOW
}


fn shared(settings: JournalSettings) -> (SharedJournal, SharedSource) {
    (
        Arc::new(ArcSwap::from_pointee(settings)),
        Arc::new(ArcSwap::from_pointee(SourceSettings::default())),
    )
}


#[tokio::test]
async fn a_disabled_source_reads_nothing_and_an_enabled_one_spools_each_round() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    script(&rig, "exit0", &[entry(1), trailer(1)])?;
    let (journal, source) = shared(JournalSettings::default());
    let spooled_count = run_journal(
        &journal,
        &source,
        &rig.env,
        ROUND_COUNT,
        &|_| immediate(ONE_SECOND),
        &clock_zero,
        &clock_now,
    )
    .await?;
    assert_eq!(spooled_count, 0);
    assert!(!rig.env.program.with_extension("args").exists());
    journal.store(Arc::new(enabled()));
    let spooled_enabled = run_journal(
        &journal,
        &source,
        &rig.env,
        ROUND_COUNT,
        &|_| immediate(ONE_SECOND),
        &clock_zero,
        &clock_now,
    )
    .await?;
    assert_eq!(spooled_enabled, 1);
    Ok(())
}


fn refuse_thread(_name: &'static str, _job: Box<dyn FnOnce() + Send + 'static>) -> io::Result<()> {
    Err(io::Error::other("no threads"))
}


#[tokio::test]
async fn a_round_whose_thread_cannot_start_is_logged_and_the_next_round_runs() -> TestResult {
    let _log = scoped_logging();
    let mut rig = rig()?;
    rig.env.spawn = refuse_thread;
    script(&rig, "exit0", &[entry(1), trailer(1)])?;
    let (journal, source) = shared(enabled());
    let spooled_count = run_journal(&journal, &source, &rig.env, FOUR, &|_| immediate(ONE_SECOND), &clock_zero, &clock_now).await?;
    assert_eq!(spooled_count, 0);
    assert!(spooled(&rig)?.is_empty());
    Ok(())
}


#[tokio::test]
async fn a_failing_spool_write_ends_the_loop_with_the_error() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    fs::create_dir(&rig.env.spool)?;
    script(&rig, "exit0", &[entry(1), trailer(1)])?;
    let (journal, source) = shared(enabled());
    let ended = run_journal(&journal, &source, &rig.env, FOUR, &|_| immediate(ONE_SECOND), &clock_zero, &clock_now).await;
    assert!(ended.is_err());
    Ok(())
}


#[tokio::test]
async fn a_lossy_round_is_logged_with_numbers_only() -> TestResult {
    let logs = captured_logs(|| {
        agent_linux::journal::log_counts(&JournalCounts {
            oversized: 1,
            ..JournalCounts::default()
        });
        agent_linux::journal::log_counts(&JournalCounts::default());
    })?;
    assert_eq!(logs.matches(LOST_ENTRIES).count(), 1);
    assert_eq!(logs.matches(UNUSABLE_FIELDS).count(), 0);
    assert!(!logs.contains("secret-marker"));
    let alone = captured_logs(|| {
        agent_linux::journal::log_counts(&JournalCounts {
            unusable: SEVEN,
            ..JournalCounts::default()
        });
    })?;
    assert_eq!((alone.matches(LOST_ENTRIES).count(), alone.matches(UNUSABLE_FIELDS).count()), (0, 1));
    assert!(alone.contains("WARN") && alone.contains("unusable=7"));
    let both = captured_logs(|| {
        agent_linux::journal::log_counts(&JournalCounts {
            refused: 1,
            unusable: TWO,
            ..JournalCounts::default()
        });
    })?;
    assert_eq!((both.matches(LOST_ENTRIES).count(), both.matches(UNUSABLE_FIELDS).count()), (1, 1));
    assert!(both.contains("refused=1") && both.contains("unusable=2"));
    Ok(())
}


/// An entry with the given extra members beside its cursor and its time.
pub fn entry_of(index: u64, members: &str) -> String {
    format!(
        r#"{{"__CURSOR":"{}","__REALTIME_TIMESTAMP":"1797096084055697",{members}}}"#,
        cursor_of(index)
    )
}


fn bad_priority(index: u64) -> String {
    entry_of(index, r#""PRIORITY":"secret-marker","MESSAGE":"kept""#)
}


/// Five unusable fields in one entry, a marker in each that can hold one.
fn five_bad_fields(index: u64) -> String {
    entry_of(
        index,
        concat!(
            r#""PRIORITY":"secret-marker","MESSAGE":{"secret-marker":1},"SYSLOG_IDENTIFIER":["secret-marker","b"],"#,
            r#""SYSLOG_PID":"secret-marker","SYSLOG_FACILITY":"secret-marker""#
        ),
    )
}


/// One round on this thread, with what it logged.
fn logged_round(rig: &Rig) -> Result<(Result<JournalCounts, SourceError>, String), Box<dyn std::error::Error>> {
    let mut ended = Ok(JournalCounts::default());
    let logs = captured_logs(|| ended = round(rig, BIG_SPOOL))?;
    Ok((ended, logs))
}


#[test]
fn each_unusable_shape_counts_its_event_once() -> TestResult {
    let rig = rig()?;
    let shapes = [
        r#""MESSAGE":null"#,
        r#""MESSAGE":["a","b","c"]"#,
        r#""MESSAGE":["a",null]"#,
        r#""MESSAGE":{"a":1}"#,
        r#""_PID":"x","MESSAGE":"m""#,
        r#""_EXE":["/bin/a","/bin/b"],"MESSAGE":"m""#,
    ];
    let lines: Vec<String> = (1..)
        .zip(shapes)
        .map(|(index, members)| entry_of(index, members))
        .chain([five_bad_fields(SEVEN), trailer(SEVEN)])
        .collect();
    script(&rig, "exit0", &lines)?;
    let (ended, logs) = logged_round(&rig)?;
    let counts = ended?;
    assert_eq!((counts.unusable, counts.spooled), (SEVEN, SEVEN));
    assert_eq!(spooled(&rig)?.iter().filter(|line| line.contains("journal_bad_")).count() as u64, SEVEN);
    assert_eq!(stored(&rig)?, Some(cursor_of(SEVEN)));
    assert_eq!((logs.lines().count(), logs.matches("unusable=7").count()), (1, 1));
    Ok(())
}


#[test]
fn a_label_value_or_another_label_is_never_unusable() -> TestResult {
    let rig = rig()?;
    let named = entry_of(
        1,
        r#""_COMM":"journal_bad_message","SYSLOG_IDENTIFIER":"journal_bad_message","journal_bad_message":"x","labels":{"journal_bad_pid":"x"},"MESSAGE":"\"journal_bad_message\"""#,
    );
    let coloured = entry_of(TWO, r#""MESSAGE":[27,91,51,49,109,104,105,27,91,48,109]"#);
    script(&rig, "exit0", &[named, coloured, trailer(TWO)])?;
    let (ended, logs) = logged_round(&rig)?;
    let counts = ended?;
    assert_eq!((counts.unusable, counts.spooled), (0, TWO));
    assert!(spooled(&rig)?.iter().any(|line| line.contains(r#""journal_comm":"journal_bad_message""#)));
    assert_eq!(logs, "");
    Ok(())
}


#[test]
fn an_entry_lost_whole_is_not_also_unusable() -> TestResult {
    let mut small = rig()?;
    small.env.line_limit = SMALL_LINE_LIMIT;
    script(&small, "exit0", &[bad_priority(1), trailer(1)])?;
    let oversized = round(&small, BIG_SPOOL)?;
    assert_eq!((oversized.oversized, oversized.unusable, oversized.spooled), (1, 0, 0));
    let other = rig()?;
    let no_cursor = r#"{"__REALTIME_TIMESTAMP":"1797096084055697","PRIORITY":"x"}"#.to_owned();
    let no_time = format!(r#"{{"__CURSOR":"{}","PRIORITY":"x"}}"#, cursor_of(1));
    script(&other, "exit0", &[no_cursor, no_time, trailer(1)])?;
    let counts = round(&other, BIG_SPOOL)?;
    assert_eq!((counts.no_cursor, counts.refused, counts.unusable), (1, 1, 0));
    Ok(())
}


#[test]
fn a_failed_round_logs_its_counts_before_its_error() -> TestResult {
    let mut rig = rig()?;
    fs::create_dir(&rig.env.spool)?;
    script(&rig, "exit0", &[bad_priority(1), trailer(1)])?;
    let (ended, logs) = logged_round(&rig)?;
    assert!(ended.is_err());
    assert_eq!((logs.lines().count(), logs.matches("unusable=1").count()), (1, 1));
    rig.env.spawn = run_inline;
    let (journal, source) = shared(enabled());
    let runtime = tokio::runtime::Builder::new_current_thread().build()?;
    let mut looped: Result<u64, SourceError> = Ok(0);
    let loop_logs = captured_logs(|| {
        looped = runtime.block_on(run_journal(
            &journal,
            &source,
            &rig.env,
            FOUR,
            &|_| immediate(ONE_SECOND),
            &clock_zero,
            &clock_now,
        ));
    })?;
    assert!(looped.is_err());
    let shown: Vec<&str> = loop_logs.lines().collect();
    assert_eq!(shown.len(), LEN_TWO);
    assert!(shown
        .first()
        .is_some_and(|line| line.contains("unusable=1") && line.contains(UNUSABLE_FIELDS)));
    assert!(shown
        .last()
        .is_some_and(|line| line.contains("journal events not spooled, the agent stops")));
    Ok(())
}


fn run_inline(_name: &'static str, job: Box<dyn FnOnce() + Send + 'static>) -> io::Result<()> {
    job();
    Ok(())
}


/// Feeds the script and moves the spool away for a directory as soon as it exists; the file `fed` says no line was refused.
fn spool_lost_after_its_first_chunk(spec: &JournalSpec, sink: &mut JournalSink<'_>) -> Result<JournalEnd, SourceError> {
    let spool = spec.program.with_file_name("spool");
    fs::read_to_string(&spec.program)?.lines().skip(1).try_for_each(|line| {
        sink(line_entry(line.as_bytes())?)?;
        if spool.is_file() {
            fs::rename(&spool, spec.program.with_file_name("first-chunk"))?;
            fs::create_dir(&spool)?;
        }
        Ok::<(), SourceError>(())
    })?;
    fs::write(spec.program.with_file_name("fed"), "")?;
    Ok(JournalEnd::Exited(Some(0)))
}


#[test]
fn the_counts_are_logged_once_the_round_is_settled() -> TestResult {
    let rig = rig()?;
    script(&rig, "deadline", &[bad_priority(1)])?;
    let (late, logs) = logged_round(&rig)?;
    assert_eq!(late.map(|counts| (counts.deadline, counts.unusable))?, (1, 1));
    assert_eq!(logs.lines().count(), LEN_TWO);
    assert!(logs
        .lines()
        .next()
        .is_some_and(|line| line.contains(LOST_ENTRIES) && line.contains("deadline=1")));
    assert!(logs
        .lines()
        .last()
        .is_some_and(|line| line.contains(UNUSABLE_FIELDS) && line.contains("unusable=1")));
    let mut full = Ok(JournalCounts::default());
    fill(&rig, ROOM)?;
    let full_logs = captured_logs(|| full = round(&rig, ROOM))?;
    assert_eq!(full.map(|counts| (counts.spool_full, counts.unusable))?, (1, 1));
    assert!(full_logs.contains("spool_full=1") && full_logs.contains("unusable=1"));
    Ok(())
}


#[test]
fn a_failed_second_chunk_reports_the_first() -> TestResult {
    let mut rig = rig()?;
    rig.env.run = spool_lost_after_its_first_chunk;
    let message = "m".repeat(WIDE_MESSAGE);
    let lines: Vec<String> = [bad_priority(1)]
        .into_iter()
        .chain((TWO..=THREE_CHUNK_ENTRIES).map(|index| entry_with(index, &message)))
        .collect();
    script(&rig, "exit0", &lines)?;
    let (ended, logs) = logged_round(&rig)?;
    assert!(ended.is_err());
    assert!(!rig.dir.path().join("fed").exists());
    let first = fs::read_to_string(rig.dir.path().join("first-chunk"))?.lines().count() as u64;
    assert_eq!(stored(&rig)?, Some(cursor_of(first)));
    assert_eq!((logs.lines().count(), logs.matches("unusable=1").count()), (1, 1));
    Ok(())
}


#[test]
fn a_round_never_logs_per_field_nor_the_entry() -> TestResult {
    let rig = rig()?;
    script(&rig, "exit0", &[five_bad_fields(1), trailer(1)])?;
    let (ended, logs) = logged_round(&rig)?;
    assert_eq!(ended?.unusable, 1);
    assert_eq!((logs.lines().count(), logs.matches("unusable=1").count()), (1, 1));
    let lowered = logs.to_ascii_lowercase();
    [
        "secret-marker",
        "priority",
        "message",
        "syslog",
        "facility",
        "array",
        "object",
        "text",
        "a journal field",
    ]
    .iter()
    .for_each(|word| assert!(!lowered.contains(word), "{word}: {logs}"));
    Ok(())
}


fn spec_for(program: &str, arguments: &[&str], max_lines: usize) -> JournalSpec {
    JournalSpec {
        program: PathBuf::from(program),
        arguments: arguments.iter().map(OsString::from).collect(),
        deadline: Duration::from_secs(HANG_GUARD.as_secs()),
        max_lines,
        max_line_bytes: ecs_normalise::stream::MAX_LINE_BYTES,
    }
}


fn collect(spec: &JournalSpec) -> Result<(JournalEnd, Vec<String>), SourceError> {
    let mut seen = Vec::new();
    let ended = run_journalctl(spec, &mut |raw| {
        seen.push(if raw.too_long {
            "<too long>".to_owned()
        } else {
            String::from_utf8_lossy(&raw.kept).into_owned()
        });
        Ok(true)
    })?;
    Ok((ended, seen))
}


#[test]
fn the_production_runner_delivers_lines_and_the_exit_code() -> TestResult {
    let (ended, seen) = collect(&spec_for("/usr/bin/printf", &["a\\nb\\n"], FIVE as usize))?;
    assert_eq!((ended, seen), (JournalEnd::Exited(Some(0)), vec!["a".to_owned(), "b".to_owned()]));
    let (failed, none) = collect(&spec_for("/usr/bin/false", &[], FIVE as usize))?;
    assert_eq!((failed, none.len()), (JournalEnd::Exited(Some(1)), 0));
    let (missing, _) = collect(&spec_for("/usr/bin/absent-journalctl-program", &[], FIVE as usize))?;
    assert_eq!(missing, JournalEnd::SpawnFailed);
    Ok(())
}


#[test]
fn a_child_that_never_ends_is_killed_at_its_deadline() -> TestResult {
    let mut spec = spec_for("/usr/bin/sleep", &["600"], FIVE as usize);
    spec.deadline = ONE_SECOND;
    let (ended, seen) = collect(&spec)?;
    assert_eq!((ended, seen.len()), (JournalEnd::Deadline, 0));
    Ok(())
}


#[test]
fn a_child_that_prints_forever_is_cut_after_the_cap_and_killed() -> TestResult {
    let (ended, seen) = collect(&spec_for("/usr/bin/yes", &[], THREE as usize))?;
    assert_eq!((ended, seen.len()), (JournalEnd::Capped, THREE as usize));
    Ok(())
}


#[test]
fn a_sink_that_stops_the_run_kills_the_child() -> TestResult {
    let ended = run_journalctl(&spec_for("/usr/bin/yes", &[], FIVE as usize), &mut |_raw| Ok(false))?;
    assert_eq!(ended, JournalEnd::Stopped);
    Ok(())
}


#[test]
fn a_sink_error_ends_the_run_and_is_returned() -> TestResult {
    let ended = run_journalctl(&spec_for("/usr/bin/yes", &[], FIVE as usize), &mut |_raw| {
        Err(SourceError::Settings("sink".to_owned()))
    });
    assert!(matches!(ended, Err(SourceError::Settings(_))));
    Ok(())
}


#[test]
fn a_two_mebibyte_line_is_one_oversized_line_and_the_next_line_is_read() -> TestResult {
    let program = tempdir()?;
    let big = program.path().join("big");
    fs::write(&big, format!("{}\nnext\n", "x".repeat(TWO_MIB)))?;
    let (ended, seen) = collect(&spec_for(
        "/usr/bin/cat",
        &[big.to_str().ok_or("temporary path is not UTF-8")?],
        FIVE as usize,
    ))?;
    assert_eq!(
        (ended, seen),
        (JournalEnd::Exited(Some(0)), vec!["<too long>".to_owned(), "next".to_owned()])
    );
    Ok(())
}


#[test]
fn the_child_environment_is_exactly_the_cleared_one_and_its_directory_is_the_root() -> TestResult {
    let (_, environment) = collect(&spec_for("/usr/bin/env", &[], FIVE as usize))?;
    let mut sorted = environment;
    sorted.sort();
    assert_eq!(sorted, vec!["LC_ALL=C".to_owned(), "PATH=/usr/sbin:/usr/bin:/sbin:/bin".to_owned()]);
    let (_, directory) = collect(&spec_for("/usr/bin/pwd", &[], FIVE as usize))?;
    assert_eq!(directory, vec!["/".to_owned()]);
    Ok(())
}


#[test]
fn the_error_output_of_the_child_is_discarded_and_never_logged() -> TestResult {
    let marker = format!("stderr-marker-{}", std::process::id());
    let missing = format!("/nonexistent/{marker}");
    let logs = captured_logs(|| {
        let ended = collect(&spec_for("/usr/bin/ls", &[&missing], FIVE as usize));
        assert!(matches!(ended, Ok((JournalEnd::Exited(Some(code)), _)) if code != 0));
    })?;
    assert!(!logs.contains(&marker));
    Ok(())
}


struct Failing;


impl Read for Failing {
    fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::other("read failed"))
    }
}


#[test]
fn a_read_error_ends_the_run_as_a_read_failure() -> TestResult {
    let spec = spec_for("/unused", &[], FIVE as usize);
    let mut reader = BufReader::new(Failing);
    let mut sink = |_raw: JournalEntry| Ok(true);
    assert_eq!(read_step(&mut reader, &spec, &mut sink, 0).ok(), Some(Reading::Failed));
    assert_eq!(read_all(&mut reader, &spec, &mut sink).ok(), Some(Reading::Failed));
    Ok(())
}


#[test]
fn a_reload_swaps_the_shared_journal_settings_and_an_invalid_one_keeps_the_old() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("agent-linux.yaml");
    let base = "agent_file: /a\nexport_path: /e\ncursor_file: /c\naudit_file: /l\n";
    fs::write(&path, base)?;
    let log = Arc::new(open_file_log(&dir.path().join("audit.log"))?);
    let context = reload_context(&path, "agent_linux", "tenant", "reload");
    let (mut engine, _shared, _sensor, _updates, _osquery, _metrics, _exec, _packages) =
        open_settings_engine(path.clone(), shared_log_audit(&log), context)?;
    let journal = add_journal_subscriber(&mut engine);
    assert!(!journal.load().enabled);
    fs::write(&path, format!("{base}journal:\n  enabled: true\n  max_entries_per_round: 7\n"))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    assert_eq!((journal.load().enabled, journal.load().max_entries_per_round), (true, SEVEN));
    fs::write(&path, format!("{base}journal:\n  enabled: true\n  max_entries_per_round: 0\n"))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { reason } if reason.contains("journal.max_entries_per_round")));
    assert_eq!(journal.load().max_entries_per_round, SEVEN);
    fs::write(&path, format!("{base}journal:\n  enabled: true\n  program: /bin/sh\n"))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { .. }));
    Ok(())
}


#[test]
fn a_spool_without_room_for_one_chunk_stops_inside_the_run_and_the_settle_writes_nothing_more() -> TestResult {
    let rig = rig()?;
    let message = "m".repeat(WIDE_MESSAGE);
    let lines: Vec<String> = (1..=WIDE_ENTRIES)
        .map(|index| entry_with(index, &message))
        .chain([trailer(WIDE_ENTRIES)])
        .collect();
    script(&rig, "exit0", &lines)?;
    let cap = MAX_JOURNAL_CHUNK_BYTES as u64 / SIXTEEN;
    fill(&rig, cap)?;
    let counts = round(&rig, cap)?;
    assert_eq!((counts.spooled, counts.spool_full), (0, 1));
    assert!(spooled(&rig)?.is_empty());
    assert_eq!(stored(&rig)?, None);
    Ok(())
}


#[test]
fn every_end_of_a_run_has_its_word() -> TestResult {
    assert_eq!(end_of(Reading::Eof, false, Some(0)), JournalEnd::Exited(Some(0)));
    assert_eq!(end_of(Reading::More, false, Some(1)), JournalEnd::Exited(Some(1)));
    assert_eq!(end_of(Reading::Capped, false, Some(0)), JournalEnd::Capped);
    assert_eq!(end_of(Reading::Stopped, false, None), JournalEnd::Stopped);
    assert_eq!(end_of(Reading::Failed, false, None), JournalEnd::ReadFailed);
    assert_eq!(end_of(Reading::Eof, true, None), JournalEnd::Deadline);
    Ok(())
}


#[test]
fn no_group_means_nothing_is_signalled_or_waited_for() -> TestResult {
    assert!(!signal_group(None));
    assert!(!wait_exited(None));
    Ok(())
}


#[test]
fn a_wait_that_failed_is_logged_with_its_error_and_the_exit_code_is_unknown() -> TestResult {
    let logs = captured_logs(|| {
        assert_eq!(exit_code(Err(io::Error::other("wait failed"))), None);
    })?;
    assert!(logs.contains("journal child not reaped"));
    assert_eq!(exit_code(Ok(std::process::ExitStatus::default())), Some(0));
    Ok(())
}


#[test]
fn the_watchdog_fires_only_when_the_deadline_comes_before_the_end_of_the_run() -> TestResult {
    let (done, alarm) = std::sync::mpsc::channel::<()>();
    let mut child = std::process::Command::new("/usr/bin/true").spawn()?;
    let group = rustix::process::Pid::from_child(&child);
    child.wait()?;
    assert!(watch_group(&alarm, Duration::ZERO, group));
    drop(done);
    assert!(!watch_group(&alarm, HANG_GUARD, group));
    Ok(())
}


#[test]
fn a_round_past_its_deadline_moves_the_cursor_past_every_oversized_line_it_finished_reading() -> TestResult {
    let rig = rig()?;
    script(
        &rig,
        "deadline",
        &[format!("toolong {}", cursor_of(1)), format!("toolong {}", cursor_of(TWO))],
    )?;
    let counts = round(&rig, BIG_SPOOL)?;
    assert_eq!((counts.deadline, counts.oversized, counts.no_cursor, counts.no_progress), (1, TWO, 0, 0));
    assert_eq!(stored(&rig)?, Some(cursor_of(TWO)));
    Ok(())
}


#[test]
fn a_deadline_round_with_no_complete_line_is_no_progress_and_stores_nothing() -> TestResult {
    let rig = rig()?;
    script(&rig, "deadline", &["partial".to_owned()])?;
    let counts = round(&rig, BIG_SPOOL)?;
    assert_eq!((counts.deadline, counts.oversized, counts.no_progress), (1, 1, 1));
    assert_eq!(stored(&rig)?, None);
    plant_cursor(&rig, &format!("{}\n", cursor_of(1)))?;
    assert_eq!(round(&rig, BIG_SPOOL)?.no_progress, 1);
    assert_eq!(stored(&rig)?, Some(cursor_of(1)));
    Ok(())
}


#[test]
fn an_idle_exit_zero_is_never_no_progress() -> TestResult {
    let rig = rig()?;
    script(&rig, "exit0", &[])?;
    assert_eq!(round(&rig, BIG_SPOOL)?.no_progress, 0);
    script(&rig, "exit0", &[trailer(1)])?;
    assert_eq!(round(&rig, BIG_SPOOL)?.no_progress, 0);
    script(&rig, "deadline", &[entry(TWO)])?;
    assert_eq!(round(&rig, BIG_SPOOL)?.no_progress, 0);
    Ok(())
}


#[test]
fn only_a_deadline_a_cap_or_a_read_failure_without_a_complete_line_is_no_progress() -> TestResult {
    let none = JournalCounts::default();
    let stalled = |end: JournalEnd, lines: usize| count_end(none, end, lines).no_progress;
    let stalling = [JournalEnd::Deadline, JournalEnd::Capped, JournalEnd::ReadFailed];
    assert_eq!(stalling.map(|end| stalled(end, 0)), [1, 1, 1]);
    assert_eq!(stalling.map(|end| stalled(end, 1)), [0, 0, 0]);
    let others = [
        JournalEnd::Stopped,
        JournalEnd::SpawnFailed,
        JournalEnd::Exited(Some(0)),
        JournalEnd::Exited(Some(1)),
    ];
    assert_eq!(others.map(|end| stalled(end, 0)), [0, 0, 0, 0]);
    Ok(())
}


#[test]
fn a_full_spool_after_an_oversized_line_stores_nothing_after_the_last_successful_flush() -> TestResult {
    let rig = rig()?;
    plant_cursor(&rig, &format!("{}\n", cursor_of(1)))?;
    script(&rig, "exit0", &[entry(TWO), format!("toolong {}", cursor_of(THREE)), trailer(THREE)])?;
    fill(&rig, ROOM)?;
    let counts = round(&rig, ROOM)?;
    assert_eq!((counts.spool_full, counts.spooled, counts.oversized), (1, 0, 1));
    assert_eq!(stored(&rig)?, Some(cursor_of(1)));
    Ok(())
}


#[test]
fn an_oversized_line_cut_by_the_end_of_the_run_stores_no_cursor() -> TestResult {
    let rig = rig()?;
    plant_cursor(&rig, &format!("{}\n", cursor_of(1)))?;
    script(&rig, "exit0", &["partial".to_owned()])?;
    let counts = round(&rig, BIG_SPOOL)?;
    assert_eq!((counts.oversized, counts.no_cursor, counts.no_progress), (1, 0, 0));
    assert_eq!(stored(&rig)?, Some(cursor_of(1)));
    Ok(())
}


#[test]
fn a_cut_line_that_is_not_oversized_is_counted_without_a_cursor() -> TestResult {
    let mut round_state = JournalRound::default();
    let rig = rig()?;
    assert!(feed(&mut round_state, &rig.env, BIG_SPOOL, JournalEntry::default())?);
    assert_eq!((round_state.counts.no_cursor, round_state.counts.oversized, round_state.lines), (1, 0, 0));
    assert_eq!(round_state.pending_cursor, None);
    Ok(())
}


#[test]
fn an_oversized_line_with_no_cursor_keeps_the_cursor_of_the_line_before_it() -> TestResult {
    let rig = rig()?;
    script(&rig, "deadline", &[entry(1), "toolong".to_owned()])?;
    let counts = round(&rig, BIG_SPOOL)?;
    assert_eq!((counts.oversized, counts.no_cursor, counts.spooled), (1, 1, 1));
    assert_eq!(stored(&rig)?, Some(cursor_of(1)));
    Ok(())
}


#[test]
fn a_refused_line_with_a_cursor_moves_it_and_a_refused_one_without_keeps_the_old() -> TestResult {
    let mut round_state = JournalRound::default();
    let rig = rig()?;
    round_state.pending_cursor = Some(cursor_of(1));
    let refused = JournalEntry {
        kept: vec![INVALID_FIRST],
        complete: true,
        cursor: Some(cursor_of(TWO)),
        ..JournalEntry::default()
    };
    assert!(feed(&mut round_state, &rig.env, BIG_SPOOL, refused)?);
    assert_eq!(round_state.pending_cursor, Some(cursor_of(TWO)));
    let bare = JournalEntry {
        kept: vec![INVALID_FIRST],
        complete: true,
        ..JournalEntry::default()
    };
    assert!(feed(&mut round_state, &rig.env, BIG_SPOOL, bare)?);
    assert_eq!((round_state.pending_cursor, round_state.counts.refused), (Some(cursor_of(TWO)), TWO));
    Ok(())
}


#[test]
fn a_stalled_round_asks_for_one_entry() -> TestResult {
    let rig = rig()?;
    script(&rig, "exit0", &[])?;
    journal_round(&rig.env, &enabled(), BIG_SPOOL, NOW, true)?;
    assert_eq!(fs::read_to_string(rig.env.program.with_extension("history"))?, "--lines=1\n");
    Ok(())
}


#[tokio::test]
async fn a_source_with_no_progress_reads_one_entry_until_a_round_makes_progress() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    script(&rig, "deadline-once", &[])?;
    let (journal, source) = shared(enabled());
    run_journal(&journal, &source, &rig.env, THREE, &|_| immediate(ONE_SECOND), &clock_zero, &clock_now).await?;
    let wanted = format!("--lines={DEFAULT_JOURNAL_ENTRIES_PER_ROUND}");
    assert_eq!(
        fs::read_to_string(rig.env.program.with_extension("history"))?,
        format!("{wanted}\n--lines=1\n{wanted}\n")
    );
    Ok(())
}


#[test]
fn the_no_progress_state_is_logged_on_entry_and_exit_only() -> TestResult {
    let stuck = JournalCounts {
        no_progress: 1,
        ..JournalCounts::default()
    };
    let logs = captured_logs(|| {
        let first = note_faults(JournalMemory::default(), &stuck);
        let second = note_faults(first, &stuck);
        assert!(second.no_progress);
        assert_eq!(note_faults(second, &JournalCounts::default()), JournalMemory::default());
    })?;
    assert_eq!(logs.matches("journal makes no progress").count(), 1);
    assert_eq!(logs.matches("journal makes progress again").count(), 1);
    Ok(())
}


#[test]
fn a_deadline_below_the_floor_is_refused_and_the_spool_share_is_a_sixteenth() -> TestResult {
    let below = JournalSettings {
        deadline_seconds: MIN_JOURNAL_DEADLINE_SECONDS - 1,
        ..enabled()
    };
    assert_eq!(invalid_journal_settings(&below).len(), 1);
    let floor = JournalSettings {
        deadline_seconds: MIN_JOURNAL_DEADLINE_SECONDS,
        ..enabled()
    };
    assert!(invalid_journal_settings(&floor).is_empty());
    assert_eq!(JOURNAL_SPOOL_DIVISOR, SIXTEEN);
    Ok(())
}


#[test]
fn a_passed_line_never_moves_the_cursor_before_the_waiting_line_is_written() -> TestResult {
    let wide = entry_with(TWO, &"w".repeat(WIDE_MESSAGE));
    for (line_limit, over_cap, oversized) in [(LINE_LIMIT, 1, 0), (ROOM as usize / LEN_TWO, 0, 1)] {
        let mut rig = rig()?;
        rig.env.line_limit = line_limit;
        script(&rig, "exit0", &[entry(1), wide.clone(), trailer(TWO)])?;
        fill(&rig, ROOM)?;
        let counts = round(&rig, ROOM)?;
        assert_eq!(
            (counts.over_cap, counts.oversized, counts.spool_full, counts.spooled),
            (over_cap, oversized, 1, 0)
        );
        assert_eq!(stored(&rig)?, None, "{line_limit}");
    }
    Ok(())
}


#[test]
fn an_oversized_event_that_ends_a_cut_round_is_passed() -> TestResult {
    let mut rig = rig()?;
    rig.env.line_limit = SMALL_LINE_LIMIT;
    script(&rig, "deadline", &[entry(1)])?;
    assert_eq!(round(&rig, BIG_SPOOL)?.oversized, 1);
    assert_eq!(stored(&rig)?, Some(cursor_of(1)));
    Ok(())
}


#[test]
fn the_size_of_a_chunk_starts_again_after_each_write() -> TestResult {
    let probe = rig()?;
    script(&probe, "exit0", &[entry(1)])?;
    round(&probe, BIG_SPOOL)?;
    let width = fs::metadata(&probe.env.spool)?.len();
    let rig = rig()?;
    script(&rig, "exit0", &(1..=FOUR).map(entry).collect::<Vec<String>>())?;
    fill(&rig, width)?;
    let counts = round(&rig, FOUR * width)?;
    assert_eq!((counts.spooled, counts.spool_full), (TWO, 1));
    assert_eq!(stored(&rig)?, Some(cursor_of(TWO)));
    Ok(())
}
