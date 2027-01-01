use crate::journal::{
    cursor_of, enabled, entry, entry_of, entry_with, fill, immediate, numbers, plant_cursor, rig, round, script, scripted, spooled, stored,
    text_or_empty, trailer, Rig,
};
use crate::support::{captured_logs, empty_all, hold_spool, line_entry, scoped_logging, waiting_text};
use crate::types::TestResult;
use agent_channel::types::PauseFuture;
use agent_linux::error::SourceError;
use agent_linux::exec_events::now_text;
use agent_linux::journal::{
    batches_of, cursor_place, entries_between, flush_chunk, is_full, journal_round, next_pace, run_journal, JOURNAL_CATCH_UP_ROUNDS,
    JOURNAL_DISABLED_RECHECK_SECONDS, JOURNAL_FULL_RETRY_SECONDS, TRAILER_PREFIX,
};
use agent_linux::lanes::gap_line;
use agent_linux::model::{CursorPlace, JournalCounts, JournalEnd, JournalPace, JournalRound, JournalSettings, JournalSpec, SourceSettings};
use agent_linux::types::{JournalSink, SharedJournal, SharedSource};
use arc_swap::ArcSwap;
use serde_json::Value;
use std::error::Error;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;


const INTERVAL: u64 = 300;


const NOW: u64 = 4_000_000_000;


const LIMIT: u64 = 1_000;


const BURST: u64 = 2_500;


const SMALL_LIMIT: u64 = 2;


const TWO: u64 = 2;


const THREE: u64 = 3;


const FOUR: u64 = 4;


const FIVE: u64 = 5;


const NINE: u64 = 9;


const TEN: u64 = 10;


const THIRTY: u64 = 30;


const HUNDRED: u64 = 100;


const FAR: u64 = 5_000;


const BIG_SPOOL: u64 = 100_000_000;


/// A share that two of the wide lines pass, so each is a chunk of its own.
const WIDE_SHARE: u64 = 10_000;


/// A share that one wide line passes, but half of it does not.
const ONE_LINE_SHARE: u64 = 6_000;


const WIDE_TEXT: usize = 4_000;


const SMALL_LINE_LIMIT: usize = 100;


const GAP_ROOM: u64 = 20;


const OTHER_SOURCE: &str = "s=cccccccccccccccccccccccccccccccc;i=9;b=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb;m=1;t=1;x=1";


const OTHER_BOOT: &str = "s=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa;i=9;b=dddddddddddddddddddddddddddddddd;m=1;t=1;x=1";


const OTHER_SOURCE_AND_BOOT: &str = "s=cccccccccccccccccccccccccccccccc;i=9;b=dddddddddddddddddddddddddddddddd;m=1;t=1;x=1";


const WIDE_NUMBER: &str = "s=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa;i=10000000000000000;b=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb;m=1;t=1;x=1";


const LARGEST_NUMBER: &str = "s=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa;i=ffffffffffffffff;b=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb;m=1;t=1;x=1";


/// The value of an argument of the run.
fn argument<'spec>(spec: &'spec JournalSpec, name: &str) -> Option<&'spec str> {
    spec.arguments
        .iter()
        .find_map(|argument| argument.to_str().and_then(|word| word.strip_prefix(name)))
}


fn note_round(spec: &JournalSpec) -> Result<(), SourceError> {
    let history = spec.program.with_extension("history");
    let mut rounds = text_or_empty(&history)?;
    rounds.push_str("round\n");
    fs::write(history, rounds)?;
    Ok(())
}


fn rounds_run(rig: &Rig) -> Result<u64, Box<dyn Error>> {
    Ok(text_or_empty(&rig.env.program.with_extension("history"))?.lines().count() as u64)
}


fn wanted(spec: &JournalSpec) -> usize {
    argument(spec, "--lines=").and_then(|text| text.parse().ok()).unwrap_or(0)
}


/// The next entries of the script after the cursor, as many as asked for, then the trailer: what `journalctl` prints.
pub fn paged(spec: &JournalSpec, sink: &mut JournalSink<'_>) -> Result<JournalEnd, SourceError> {
    note_round(spec)?;
    let text = fs::read_to_string(&spec.program)?;
    let after = argument(spec, "--after-cursor=");
    let lines: Vec<&str> = text.lines().skip(1).collect();
    let seen = lines.iter().position(|line| after.is_some_and(|cursor| line.contains(cursor)));
    let page: Vec<&str> = lines.into_iter().skip(seen.map_or(0, |index| index + 1)).take(wanted(spec)).collect();
    let whole = page
        .iter()
        .try_fold(true, |go_on, line| if go_on { sink(line_entry(line.as_bytes())?) } else { Ok(false) })?;
    let last = page.last().and_then(|line| line.split('"').find(|part| part.starts_with("s=")));
    let ended = last.or(after).map(|cursor| format!("{TRAILER_PREFIX}{cursor}"));
    if let Some(found) = ended.filter(|_| whole) {
        sink(line_entry(found.as_bytes())?)?;
    }
    Ok(if whole { JournalEnd::Exited(Some(0)) } else { JournalEnd::Stopped })
}


/// A journal that always holds as many entries as are asked for.
pub fn endless(spec: &JournalSpec, sink: &mut JournalSink<'_>) -> Result<JournalEnd, SourceError> {
    note_round(spec)?;
    let last = argument(spec, "--after-cursor=").and_then(cursor_place).map_or(0, |place| place.number);
    (last + 1..=last + wanted(spec) as u64).try_for_each(|index| sink(line_entry(entry(index).as_bytes())?).map(|_| ()))?;
    Ok(JournalEnd::Exited(Some(0)))
}


/// The endless journal, cut by the deadline once every entry asked for was read.
fn endless_and_late(spec: &JournalSpec, sink: &mut JournalSink<'_>) -> Result<JournalEnd, SourceError> {
    endless(spec, sink).map(|_| JournalEnd::Deadline)
}


/// A first run that ends at its deadline with nothing read, then the endless journal.
fn late_once_then_endless(spec: &JournalSpec, sink: &mut JournalSink<'_>) -> Result<JournalEnd, SourceError> {
    if spec.program.with_extension("history").exists() {
        endless(spec, sink)
    } else {
        note_round(spec).map(|()| JournalEnd::Deadline)
    }
}


/// As many entries as asked for, none with a cursor: the source cannot move.
fn motionless(spec: &JournalSpec, sink: &mut JournalSink<'_>) -> Result<JournalEnd, SourceError> {
    note_round(spec)?;
    (0..wanted(spec)).try_for_each(|_| sink(line_entry(b"{\"MESSAGE\":\"x\"}")?).map(|_| ()))?;
    Ok(JournalEnd::Exited(Some(0)))
}


/// The lines of the script, then an end without the last append: what a kill leaves.
fn killed(spec: &JournalSpec, sink: &mut JournalSink<'_>) -> Result<JournalEnd, SourceError> {
    scripted(spec, sink)?;
    Err(SourceError::Io(std::io::Error::other("killed")))
}


fn settings(limit: u64) -> JournalSettings {
    JournalSettings {
        interval_seconds: INTERVAL,
        max_entries_per_round: limit,
        ..enabled()
    }
}


fn shares(limit: u64, max_spool_bytes: u64) -> (SharedJournal, SharedSource) {
    (
        Arc::new(ArcSwap::from_pointee(settings(limit))),
        Arc::new(ArcSwap::from_pointee(SourceSettings {
            max_spool_bytes,
            ..SourceSettings::default()
        })),
    )
}


/// Each pause in seconds with the rounds run before it.
async fn pauses(rig: &Rig, limit: u64, max_runs: u64) -> Result<Vec<(u64, u64)>, Box<dyn Error>> {
    let (journal, source) = shares(limit, BIG_SPOOL);
    let seen: Arc<Mutex<Vec<(u64, u64)>>> = Arc::default();
    let (kept, history) = (Arc::clone(&seen), rig.env.program.with_extension("history"));
    let pause = move |delay: Duration| -> PauseFuture {
        let rounds = text_or_empty(&history).map_or(0, |text| text.lines().count() as u64);
        kept.lock().unwrap_or_else(PoisonError::into_inner).push((delay.as_secs(), rounds));
        immediate(delay)
    };
    run_journal(&journal, &source, &rig.env, max_runs, &pause, &|| 0, &|| NOW).await?;
    let found = seen.lock().map_err(|error| error.to_string())?.clone();
    Ok(found)
}


/// The missing entries each line of the spool tells, none for an event of the journal.
fn told(rig: &Rig) -> Result<Vec<Option<u64>>, Box<dyn Error>> {
    spooled(rig)?
        .iter()
        .map(|line| {
            let event: Value = serde_json::from_str(line)?;
            Ok(event.pointer("/ostyr/agent/source/missing").and_then(Value::as_u64))
        })
        .collect()
}


#[tokio::test]
async fn a_burst_is_read_in_rounds_that_follow_each_other_and_the_pause_comes_once() -> TestResult {
    let mut rig = rig()?;
    rig.env.run = paged;
    let lines: Vec<String> = (0..=BURST).map(|index| entry_with(index, &format!("{index} burst"))).collect();
    script(&rig, "exit0", &lines)?;
    plant_cursor(&rig, &cursor_of(0))?;
    assert_eq!(pauses(&rig, LIMIT, THREE).await?, [(INTERVAL, THREE)]);
    assert_eq!(numbers(&waiting_text(&rig.env.spool)?)?, (1..=BURST).collect::<Vec<u64>>());
    assert_eq!(stored(&rig)?, Some(cursor_of(BURST)));
    Ok(())
}


#[tokio::test]
async fn a_journal_without_end_gets_the_usual_pause_after_thirty_rounds() -> TestResult {
    assert_eq!((JOURNAL_CATCH_UP_ROUNDS, JOURNAL_FULL_RETRY_SECONDS), (THIRTY, TEN));
    let mut rig = rig()?;
    rig.env.run = endless;
    plant_cursor(&rig, &cursor_of(0))?;
    let thirty = JOURNAL_CATCH_UP_ROUNDS;
    assert_eq!(
        pauses(&rig, SMALL_LIMIT, thirty + thirty + 1).await?,
        [(INTERVAL, thirty), (INTERVAL, thirty + thirty)]
    );
    assert_eq!(stored(&rig)?, Some(cursor_of((thirty + thirty + 1) * SMALL_LIMIT)));
    Ok(())
}


/// A refused lane leaves entries behind for certain, so the source comes back soon, never at once, and that counts in the thirty.
#[tokio::test]
async fn a_refused_lane_is_tried_again_soon_and_never_without_end() -> TestResult {
    let _log = scoped_logging();
    let mut rig = rig()?;
    rig.env.run = endless;
    plant_cursor(&rig, &cursor_of(0))?;
    fill(&rig, BIG_SPOOL / agent_linux::journal::JOURNAL_SPOOL_DIVISOR)?;
    let mut expected: Vec<(u64, u64)> = (1..JOURNAL_CATCH_UP_ROUNDS).map(|rounds| (JOURNAL_FULL_RETRY_SECONDS, rounds)).collect();
    expected.push((INTERVAL, JOURNAL_CATCH_UP_ROUNDS));
    assert_eq!(pauses(&rig, SMALL_LIMIT, JOURNAL_CATCH_UP_ROUNDS).await?, expected);
    assert_eq!(stored(&rig)?, Some(cursor_of(0)));
    Ok(())
}


#[tokio::test]
async fn a_full_round_that_was_late_waits_for_the_interval() -> TestResult {
    let _log = scoped_logging();
    let mut rig = rig()?;
    rig.env.run = endless_and_late;
    plant_cursor(&rig, &cursor_of(0))?;
    assert_eq!(pauses(&rig, SMALL_LIMIT, TWO).await?, [(INTERVAL, 1), (INTERVAL, TWO)]);
    Ok(())
}


#[tokio::test]
async fn a_full_round_whose_cursor_does_not_move_waits_for_the_interval() -> TestResult {
    let _log = scoped_logging();
    let mut rig = rig()?;
    rig.env.run = motionless;
    plant_cursor(&rig, &cursor_of(0))?;
    assert_eq!(pauses(&rig, SMALL_LIMIT, TWO).await?, [(INTERVAL, 1), (INTERVAL, TWO)]);
    Ok(())
}


#[tokio::test]
async fn a_cursor_that_cannot_be_written_ends_the_source_in_the_middle_of_a_catch_up() -> TestResult {
    let _log = scoped_logging();
    let mut rig = rig()?;
    rig.env.run = endless;
    fs::create_dir(rig.dir.path().join("cursor.journal-cursor.tmp"))?;
    assert!(pauses(&rig, SMALL_LIMIT, THREE).await.is_err());
    assert_eq!(rounds_run(&rig)?, 1);
    Ok(())
}


/// The clock is read after each snapshot of the settings: its second look, at the end of the first round, turns the source off.
#[tokio::test]
async fn a_source_turned_off_between_two_rounds_of_a_catch_up_stops_there() -> TestResult {
    let mut rig = rig()?;
    rig.env.run = endless;
    let (journal, source) = shares(SMALL_LIMIT, BIG_SPOOL);
    let (looks, switched) = (AtomicU64::new(0), Arc::clone(&journal));
    let clock = move || {
        if looks.fetch_add(1, Ordering::SeqCst) == 1 {
            switched.store(Arc::new(JournalSettings::default()));
        }
        0
    };
    let seen: Arc<Mutex<Vec<u64>>> = Arc::default();
    let kept = Arc::clone(&seen);
    let pause = move |delay: Duration| -> PauseFuture {
        kept.lock().unwrap_or_else(PoisonError::into_inner).push(delay.as_secs());
        immediate(delay)
    };
    run_journal(&journal, &source, &rig.env, TWO, &pause, &clock, &|| NOW).await?;
    assert_eq!(rounds_run(&rig)?, 1);
    assert_eq!(*seen.lock().map_err(|error| error.to_string())?, [JOURNAL_DISABLED_RECHECK_SECONDS]);
    Ok(())
}


/// After a round with no progress one entry is asked for: getting it is not a full round, whatever the limit.
#[tokio::test]
async fn a_stalled_round_of_one_entry_is_never_full() -> TestResult {
    let _log = scoped_logging();
    for limit in [1, LIMIT] {
        let mut rig = rig()?;
        rig.env.run = late_once_then_endless;
        plant_cursor(&rig, &cursor_of(0))?;
        assert_eq!(pauses(&rig, limit, TWO).await?, [(INTERVAL, 1), (INTERVAL, TWO)]);
        assert_eq!(stored(&rig)?, Some(cursor_of(1)));
    }
    Ok(())
}


#[test]
fn a_round_is_full_only_when_every_entry_came_and_nothing_failed() -> TestResult {
    let full = JournalCounts {
        entries: LIMIT,
        moved: true,
        ..JournalCounts::default()
    };
    assert!(is_full(&settings(LIMIT), &full, false));
    assert!(!is_full(&settings(LIMIT), &full, true));
    assert!(!is_full(&settings(LIMIT + 1), &full, false));
    let faulty = [
        JournalCounts { moved: false, ..full },
        JournalCounts { spool_full: 1, ..full },
        JournalCounts { deadline: 1, ..full },
        JournalCounts { overrun: 1, ..full },
        JournalCounts { read_failed: 1, ..full },
        JournalCounts { exit_failed: 1, ..full },
        JournalCounts { seek_failed: 1, ..full },
        JournalCounts { spawn_failed: 1, ..full },
        JournalCounts { cursor_invalid: 1, ..full },
    ];
    assert!(faulty.iter().all(|counts| !is_full(&settings(LIMIT), counts, false)));
    Ok(())
}


#[test]
fn the_rounds_since_the_last_pause_are_counted_and_start_again_after_it() -> TestResult {
    assert_eq!(next_pace(0, true, false), (1, JournalPace::AtOnce));
    assert_eq!(next_pace(1, false, true), (TWO, JournalPace::Soon));
    assert_eq!(next_pace(TWO, false, false), (0, JournalPace::Interval));
    let last = JOURNAL_CATCH_UP_ROUNDS - 1;
    assert_eq!(next_pace(last - 1, true, false), (last, JournalPace::AtOnce));
    assert_eq!(next_pace(last, true, false), (0, JournalPace::Interval));
    assert_eq!(next_pace(last, false, true), (0, JournalPace::Interval));
    Ok(())
}


#[test]
fn the_entries_gone_before_the_first_one_are_told_ahead_of_it() -> TestResult {
    for (first, missing) in [(HUNDRED + 1, 0), (HUNDRED + TWO, 1), (FAR, FAR - HUNDRED - 1)] {
        let rig = rig()?;
        plant_cursor(&rig, &cursor_of(HUNDRED))?;
        script(&rig, "exit0", &[entry(first), trailer(first)])?;
        let counts = round(&rig, BIG_SPOOL)?;
        assert_eq!((counts.missing, counts.spooled, counts.seqnum_unknown), (missing, 1, 0));
        let expected: Vec<Option<u64>> = [Some(missing)].into_iter().filter(|found| *found != Some(0)).chain([None]).collect();
        assert_eq!(told(&rig)?, expected);
        assert_eq!(stored(&rig)?, Some(cursor_of(first)));
    }
    Ok(())
}


#[test]
fn the_line_of_a_hole_is_a_valid_event_with_the_name_the_count_and_the_host() -> TestResult {
    let line = gap_line("journal", FIVE, "2026-12-25T10:00:00Z", Some("pc-1"));
    assert!(siem_ingest::parse::check_message(line.as_bytes(), WIDE_TEXT).is_ok());
    let expected = serde_json::json!({
        "@timestamp": "2026-12-25T10:00:00Z",
        "ecs": {"version": core_audit::ecs::ECS_VERSION},
        "event": {"kind": "event", "category": ["host"], "type": ["info"], "dataset": "ostyr.agent.source", "action": "source_gap"},
        "host": {"name": "pc-1", "hostname": "pc-1"},
        "ostyr": {"agent": {"source": {"name": "journal", "missing": FIVE}}},
    });
    assert_eq!(serde_json::from_str::<Value>(&line)?, expected);
    let mut rig = rig()?;
    rig.env.host = Some("pc-1".to_owned());
    plant_cursor(&rig, &cursor_of(1))?;
    script(&rig, "exit0", &[entry(THREE)])?;
    round(&rig, BIG_SPOOL)?;
    let first: Value = serde_json::from_str(spooled(&rig)?.first().ok_or("no line")?)?;
    assert_eq!(first.pointer("/host/name").and_then(Value::as_str), Some("pc-1"));
    assert_eq!(first.pointer("/ostyr/agent/source/name").and_then(Value::as_str), Some("journal"));
    Ok(())
}


#[test]
fn two_holes_of_one_append_are_one_line_with_their_sum() -> TestResult {
    let rig = rig()?;
    script(&rig, "exit0", &[entry(1), entry(FOUR), entry(FIVE), entry(NINE), trailer(NINE)])?;
    let counts = round(&rig, BIG_SPOOL)?;
    assert_eq!((counts.missing, counts.spooled), (FIVE, FOUR));
    assert_eq!(told(&rig)?, [Some(FIVE), None, None, None, None]);
    Ok(())
}


/// An entry the agent reads and cannot use has its number read: it is not missing.
#[test]
fn an_entry_the_agent_itself_skips_is_not_missing() -> TestResult {
    let mut rig = rig()?;
    rig.env.line_limit = SMALL_LINE_LIMIT;
    let bad = format!(r#"{{"__CURSOR":"{}","__REALTIME_TIMESTAMP":"nope"}}"#, cursor_of(TWO));
    plant_cursor(&rig, &cursor_of(0))?;
    script(
        &rig,
        "exit0",
        &[entry(1), bad, format!("toolong {}", cursor_of(THREE)), entry(FOUR), trailer(FOUR)],
    )?;
    let counts = round(&rig, BIG_SPOOL)?;
    assert_eq!((counts.missing, counts.refused, counts.oversized), (0, 1, THREE));
    assert!(spooled(&rig)?.is_empty());
    assert_eq!(stored(&rig)?, Some(cursor_of(FOUR)));
    Ok(())
}


/// A line without a cursor has no number: the trailer passes it and it is counted as missing with those before it.
#[test]
fn the_entries_the_trailer_passes_are_told_too() -> TestResult {
    let rig = rig()?;
    plant_cursor(&rig, &cursor_of(1))?;
    script(&rig, "exit0", &[entry(TWO), "toolong".to_owned(), trailer(NINE)])?;
    let counts = round(&rig, BIG_SPOOL)?;
    assert_eq!((counts.missing, counts.no_cursor), (NINE - THREE, 1));
    assert_eq!(told(&rig)?, [Some(NINE - THREE), None]);
    assert_eq!(stored(&rig)?, Some(cursor_of(NINE)));
    Ok(())
}


#[test]
fn a_hole_followed_only_by_entries_that_cannot_be_used_is_told_before_the_cursor_moves() -> TestResult {
    let rig = rig()?;
    plant_cursor(&rig, &cursor_of(1))?;
    let bad = format!(r#"{{"__CURSOR":"{}","__REALTIME_TIMESTAMP":"nope"}}"#, cursor_of(FIVE));
    script(&rig, "exit0", &[bad, trailer(FIVE)])?;
    let counts = round(&rig, BIG_SPOOL)?;
    assert_eq!((counts.missing, counts.spooled, counts.refused), (THREE, 0, 1));
    assert_eq!(told(&rig)?, [Some(THREE)]);
    assert_eq!(stored(&rig)?, Some(cursor_of(FIVE)));
    Ok(())
}


/// The first chunk is one wide line; the second one waits when the kill comes: only its hole is still to be told.
#[test]
fn a_kill_after_the_first_chunk_leaves_its_hole_in_the_lane() -> TestResult {
    let mut rig = rig()?;
    rig.env.run = killed;
    plant_cursor(&rig, &cursor_of(1))?;
    let wide = |index: u64| entry_with(index, &"w".repeat(WIDE_TEXT));
    let lines = [wide(FIVE), wide(NINE), trailer(NINE)];
    script(&rig, "exit0", &lines)?;
    assert!(round(&rig, WIDE_SHARE).is_err());
    assert_eq!(told(&rig)?, [Some(THREE), None]);
    assert_eq!(stored(&rig)?, Some(cursor_of(FIVE)));
    rig.env.run = paged;
    script(&rig, "exit0", &[wide(FIVE), wide(NINE)])?;
    let counts = round(&rig, WIDE_SHARE)?;
    assert_eq!((counts.missing, counts.spooled), (THREE, 1));
    assert_eq!(told(&rig)?, [Some(THREE), None, Some(THREE), None]);
    Ok(())
}


#[test]
fn each_chunk_of_a_round_tells_its_own_hole_once() -> TestResult {
    let rig = rig()?;
    plant_cursor(&rig, &cursor_of(1))?;
    let wide = |index: u64| entry_with(index, &"w".repeat(WIDE_TEXT));
    script(&rig, "exit0", &[wide(THREE), wide(NINE), wide(TEN), trailer(TEN)])?;
    let counts = round(&rig, WIDE_SHARE)?;
    assert_eq!((counts.missing, counts.spooled), (1 + FIVE, THREE));
    assert_eq!(told(&rig)?, [Some(1), None, Some(FIVE), None, None]);
    Ok(())
}


/// The unusable entry has moved the waiting cursor when the wide line asks for a write: the hole goes out though no event waits.
#[test]
fn an_empty_chunk_never_moves_the_cursor_without_its_hole() -> TestResult {
    let mut rig = rig()?;
    rig.env.run = killed;
    plant_cursor(&rig, &cursor_of(1))?;
    let wide = entry_with(NINE, &"w".repeat(WIDE_TEXT));
    script(&rig, "exit0", &[format!("toolong {}", cursor_of(FIVE)), wide])?;
    assert!(round(&rig, ONE_LINE_SHARE).is_err());
    assert_eq!(told(&rig)?, [Some(THREE)]);
    assert_eq!(stored(&rig)?, Some(cursor_of(FIVE)));
    Ok(())
}


#[test]
fn a_refused_append_tells_nothing_and_the_next_round_tells_the_same_hole_once() -> TestResult {
    let mut rig = rig()?;
    rig.env.run = paged;
    plant_cursor(&rig, &cursor_of(1))?;
    script(&rig, "exit0", &[entry(FIVE)])?;
    fill(&rig, WIDE_SHARE)?;
    let refused = round(&rig, WIDE_SHARE)?;
    assert_eq!((refused.spool_full, refused.missing, refused.moved), (1, 0, false));
    assert!(spooled(&rig)?.is_empty());
    assert_eq!(stored(&rig)?, Some(cursor_of(1)));
    fs::remove_file(&rig.env.sending)?;
    empty_all(&rig.env.spool)?;
    let taken = round(&rig, WIDE_SHARE)?;
    assert_eq!((taken.spool_full, taken.missing, taken.moved), (0, THREE, true));
    assert_eq!(told(&rig)?, [Some(THREE), None]);
    assert_eq!(round(&rig, WIDE_SHARE)?.missing, 0);
    assert_eq!(told(&rig)?.len(), [entry(FIVE), entry(FIVE)].len());
    Ok(())
}


/// The event takes the whole share but a few bytes: with the line of the hole in the same batch it would be refused for ever.
#[test]
fn an_event_near_the_size_of_the_share_passes_beside_a_hole() -> TestResult {
    let probe = rig()?;
    script(&probe, "exit0", &[entry_with(FIVE, &"w".repeat(WIDE_TEXT))])?;
    round(&probe, BIG_SPOOL)?;
    let share = waiting_text(&probe.env.spool)?.len() as u64 + GAP_ROOM;
    let rig = rig()?;
    plant_cursor(&rig, &cursor_of(1))?;
    script(&rig, "exit0", &[entry_with(FIVE, &"w".repeat(WIDE_TEXT))])?;
    let counts = round(&rig, share)?;
    assert_eq!((counts.spooled, counts.missing, counts.spool_full), (1, THREE, 0));
    assert_eq!(told(&rig)?, [Some(THREE), None]);
    empty_all(&rig.env.spool)?;
    plant_cursor(&rig, &cursor_of(1))?;
    fill(&rig, share)?;
    let refused = round(&rig, share)?;
    assert_eq!((refused.spooled, refused.missing, refused.spool_full), (0, 0, 1));
    assert!(spooled(&rig)?.is_empty());
    assert_eq!(stored(&rig)?, Some(cursor_of(1)));
    Ok(())
}


/// The room left takes the short event and not the line of the hole: nothing is written, or the hole would never be told.
#[test]
fn a_hole_without_room_holds_back_the_events_that_follow_it() -> TestResult {
    let rig = rig()?;
    let share = gap_line("journal", THREE, &now_text(), None).len() as u64 + TEN;
    fill(&rig, share - GAP_ROOM)?;
    let event = "e".repeat(usize::try_from(GAP_ROOM - 1)?);
    let mut round = JournalRound {
        missing: THREE,
        chunk: vec![event],
        chunk_bytes: usize::try_from(GAP_ROOM)?,
        pending_cursor: Some(cursor_of(FIVE)),
        ..JournalRound::default()
    };
    assert!(!flush_chunk(&rig.env, &mut round, share)?);
    assert!(spooled(&rig)?.is_empty());
    assert_eq!((round.missing, round.counts.missing, round.chunk.len()), (THREE, 0, 1));
    assert_eq!(stored(&rig)?, None);
    empty_all(&rig.env.spool)?;
    fs::remove_file(&rig.env.sending)?;
    assert!(flush_chunk(&rig.env, &mut round, share)?);
    assert_eq!((round.missing, round.counts.missing, round.chunk.len()), (0, THREE, 0));
    Ok(())
}


#[test]
fn a_batch_is_cut_only_when_it_is_more_than_the_share() -> TestResult {
    let (gap, chunk) = ("gap".to_owned(), ["one".to_owned(), "two".to_owned()]);
    let bytes = (gap.len() * chunk.len() + gap.len() + chunk.len() + 1) as u64;
    let whole = vec![vec![gap.clone(), "one".to_owned(), "two".to_owned()]];
    assert_eq!(batches_of(Some(gap.clone()), &chunk, bytes), whole);
    assert_eq!(batches_of(Some(gap.clone()), &chunk, bytes - 1), vec![vec![gap], chunk.to_vec()]);
    assert_eq!(batches_of(None, &chunk, bytes), vec![chunk.to_vec()]);
    Ok(())
}


#[test]
fn numbers_that_cannot_be_compared_are_no_hole_and_are_counted_here_only() -> TestResult {
    for next in [OTHER_SOURCE_AND_BOOT.to_owned(), cursor_of(1), cursor_of(FOUR).replace("x=1", "x=2")] {
        let rig = rig()?;
        plant_cursor(&rig, &cursor_of(FOUR))?;
        let text = entry(FOUR).replace(&cursor_of(FOUR), &next);
        script(&rig, "exit0", &[text, format!("{TRAILER_PREFIX}{next}")])?;
        let counts = round(&rig, BIG_SPOOL)?;
        assert_eq!((counts.missing, counts.seqnum_unknown, counts.spooled), (0, 1, 1), "{next}");
        assert_eq!(told(&rig)?, [None]);
        assert_eq!(stored(&rig)?, Some(next));
    }
    Ok(())
}


#[test]
fn the_number_of_a_cursor_is_read_from_its_own_parts() -> TestResult {
    let place = CursorPlace {
        source: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        boot: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        number: FAR,
    };
    assert_eq!(cursor_place(&cursor_of(FAR)), Some(place));
    assert_eq!(cursor_place(LARGEST_NUMBER), Some(CursorPlace { number: u64::MAX, ..place }));
    let lacking = [WIDE_NUMBER, "s=aa;b=bb", "i=5;b=bb", "s=aa;i=5"];
    assert!(lacking.iter().all(|text| cursor_place(text).is_none()));
    assert_eq!(entries_between(&cursor_of(1), &cursor_of(TWO)), Some(0));
    assert_eq!(entries_between(&cursor_of(1), &cursor_of(FIVE)), Some(THREE));
    assert_eq!(entries_between(&cursor_of(0), LARGEST_NUMBER), Some(u64::MAX - 1));
    assert_eq!(entries_between(&cursor_of(TWO), &cursor_of(TWO)), None);
    assert_eq!(entries_between(&cursor_of(1), OTHER_SOURCE_AND_BOOT), None);
    Ok(())
}


/// Before systemd 254 the file of each user has a source of its own and one count for all of them; a file goes on with its own over a boot.
#[test]
fn a_hole_between_two_files_of_one_boot_or_two_boots_of_one_file_is_told() -> TestResult {
    for next in [OTHER_SOURCE, OTHER_BOOT] {
        let rig = rig()?;
        plant_cursor(&rig, &cursor_of(FOUR))?;
        script(&rig, "exit0", &[entry(FOUR).replace(&cursor_of(FOUR), next)])?;
        let counts = round(&rig, BIG_SPOOL)?;
        assert_eq!((counts.missing, counts.seqnum_unknown, counts.spooled), (FOUR, 0, 1), "{next}");
        assert_eq!(told(&rig)?, [Some(FOUR), None]);
    }
    Ok(())
}


/// Two holes that no 64-bit number holds together stay at the largest one.
#[test]
fn a_hole_never_wraps() -> TestResult {
    let rig = rig()?;
    plant_cursor(&rig, &cursor_of(0))?;
    let largest = entry(FOUR).replace(&cursor_of(FOUR), LARGEST_NUMBER);
    script(&rig, "exit0", &[largest.clone(), entry(1), largest])?;
    assert_eq!(round(&rig, BIG_SPOOL)?.missing, u64::MAX);
    assert_eq!(told(&rig)?.first(), Some(&Some(u64::MAX)));
    Ok(())
}


#[test]
fn a_first_run_and_a_cursor_set_aside_have_no_hole() -> TestResult {
    let _log = scoped_logging();
    for planted in [None, Some("not a cursor"), Some(WIDE_NUMBER)] {
        let rig = rig()?;
        planted.map(|text| plant_cursor(&rig, text)).transpose()?;
        script(&rig, "exit0", &[entry(FAR), trailer(FAR)])?;
        let counts = round(&rig, BIG_SPOOL)?;
        assert_eq!((counts.missing, counts.seqnum_unknown, counts.spooled), (0, 0, 1));
        assert_eq!(counts.cursor_invalid, u64::from(planted.is_some()));
        assert_eq!(told(&rig)?, [None]);
    }
    Ok(())
}


/// A sender writes any field but those that start with `_`: what looks like a number or a cursor in its message is only text.
#[test]
fn a_number_or_a_cursor_that_the_sender_writes_is_never_read() -> TestResult {
    let rig = rig()?;
    plant_cursor(&rig, &cursor_of(1))?;
    let forged = format!(
        r#""SEQNUM":"9000","MESSAGE":"__SEQNUM=9000 __CURSOR={} \"__CURSOR\":\"{}\"""#,
        cursor_of(FAR),
        cursor_of(FAR)
    );
    script(&rig, "exit0", &[entry_of(TWO, &forged), entry(THREE), trailer(THREE)])?;
    let counts = round(&rig, BIG_SPOOL)?;
    assert_eq!((counts.missing, counts.seqnum_unknown, counts.spooled), (0, 0, TWO));
    assert_eq!(stored(&rig)?, Some(cursor_of(THREE)));
    Ok(())
}


/// The thread of the round says the numbers itself, also when the run fails after an append.
#[test]
fn the_hole_and_the_unknown_numbers_are_logged_by_the_round() -> TestResult {
    let mut rig = rig()?;
    plant_cursor(&rig, &cursor_of(1))?;
    script(&rig, "exit0", &[entry(FIVE), entry(TWO), entry(THREE)])?;
    let mut outcomes = Vec::new();
    let logs = captured_logs(|| outcomes.push(round(&rig, BIG_SPOOL)))?;
    assert_eq!(logs.matches("journal entries gone before they were read").count(), 1);
    assert!(logs.contains("missing=3") && logs.contains("seqnum_unknown=1"));
    rig.env.run = endless;
    let none = captured_logs(|| outcomes.push(journal_round(&rig.env, &settings(SMALL_LIMIT), BIG_SPOOL, NOW, false)))?;
    assert_eq!(none, "");
    assert!(outcomes.iter().all(Result::is_ok));
    Ok(())
}


/// The share of the lane is what the held spool leaves: the hole is in the lane as its events are.
#[test]
fn a_hole_waits_in_the_lane_with_its_events() -> TestResult {
    let rig = rig()?;
    hold_spool(&rig.env.sending)?;
    plant_cursor(&rig, &cursor_of(1))?;
    script(&rig, "exit0", &[entry(FIVE), trailer(FIVE)])?;
    round(&rig, BIG_SPOOL)?;
    assert!(!Path::new(&rig.env.spool).exists());
    assert_eq!(told(&rig)?, [Some(THREE), None]);
    Ok(())
}
