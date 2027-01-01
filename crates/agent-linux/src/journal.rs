use crate::blocking::{on_thread, JOURNAL_SITE, JOURNAL_THREAD};
use crate::cursor::{open_state_file, read_state_text_capped, set_aside, write_state_text};
use crate::error::SourceError;
use crate::exec_events::now_text;
use crate::journal_scan::read_entry;
use crate::lanes::{append_lane, gap_line, JOURNAL_LANE};
use crate::model::{
    CursorPlace, JournalCounts, JournalEnd, JournalEntry, JournalEnv, JournalMemory, JournalPace, JournalRound, JournalScope, JournalSettings,
    JournalSpec, SourceSettings,
};
use crate::sensor::{kill_group, GroupKill};
use crate::types::{JournalSink, SharedJournal, SharedSource};
use agent_channel::types::{ClockFn, PauseFn};
use core_export::ecs::{to_json, EcsEvent};
use ecs_normalise::convert::Outcome;
use ecs_normalise::journald::{is_cursor, parse_journal, BAD_LABEL_PREFIX, MAX_CURSOR_BYTES};
use ecs_normalise::stream::MAX_LINE_BYTES;
use rustix::process::{waitid, Pid, WaitId, WaitIdOptions};
use std::ffi::OsString;
use std::io::BufReader;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError};
use std::sync::Arc;
use std::thread::Builder;
use std::time::Duration;


pub const JOURNALCTL_PATH: &str = "/usr/bin/journalctl";


pub const JOURNAL_CURSOR_SUFFIX: &str = ".journal-cursor";


/// The keys `ecs-normalise` maps; `journalctl` always adds `__CURSOR`, `__REALTIME_TIMESTAMP`, `__MONOTONIC_TIMESTAMP` and `_BOOT_ID`.
pub const JOURNAL_OUTPUT_FIELDS: &str = concat!(
    "--output-fields=_SOURCE_REALTIME_TIMESTAMP,_MACHINE_ID,_HOSTNAME,_TRANSPORT,_PID,_UID,_EXE,",
    "_CMDLINE,_COMM,_SYSTEMD_UNIT,PRIORITY,SYSLOG_IDENTIFIER,SYSLOG_PID,SYSLOG_FACILITY,MESSAGE,__SEQNUM"
);


pub const TRAILER_PREFIX: &str = "-- cursor: ";


pub const WORKING_DIRECTORY: &str = "/";


pub const MAX_JOURNAL_CHUNK_BYTES: usize = 4_194_304;


/// The journal may keep `max_spool_bytes / JOURNAL_SPOOL_DIVISOR` in its lane.
pub const JOURNAL_SPOOL_DIVISOR: u64 = 16;


/// The chunks that always fit in an empty share: a chunk as large as the share would be refused beside any other line, and for ever.
pub const JOURNAL_CHUNKS_PER_SHARE: u64 = 2;


/// A round that finds the source disabled looks again after this many seconds, so turning it on never waits for the interval.
pub const JOURNAL_DISABLED_RECHECK_SECONDS: u64 = 60;


/// The rounds that follow each other without the usual pause while the journal is ahead of the source.
pub const JOURNAL_CATCH_UP_ROUNDS: u64 = 30;


/// The pause after a refused lane, whose entries are still to be read.
pub const JOURNAL_FULL_RETRY_SECONDS: u64 = 10;


/// The units whose own words leave in `system`: process 1 and the journal, compared whole.
pub const SYSTEM_UNITS: [&str; 2] = ["init.scope", "systemd-journald.service"];


/// The two facilities of sign-ins and `sudo` (`auth` and `authpriv`), as the mapper writes them.
pub const SIGN_IN_FACILITIES: [&str; 2] = ["4", "10"];


/// The records of the audit and of the kernel name programs and files; journald gives every audit record facility 4.
pub const RECORD_DATASETS: [&str; 2] = ["journald.audit", "journald.kernel"];


const CURSOR_SOURCE: &str = "s=";


const CURSOR_NUMBER: &str = "i=";


const CURSOR_BOOT: &str = "b=";


const HEX_RADIX: u32 = 16;


pub const WATCHDOG_THREAD: &str = "journal-watch";


/// The arguments of one run, each its own word: the cursor is passed only when it matches the journal grammar, so it can never start with `-`.
pub fn journal_arguments(max_entries: u64, cursor: Option<&str>) -> Vec<OsString> {
    ["--no-pager", "--quiet", "--output=json", JOURNAL_OUTPUT_FIELDS, "--show-cursor"]
        .into_iter()
        .map(str::to_owned)
        .chain(cursor.filter(|text| is_cursor(text)).map(|text| format!("--after-cursor={text}")))
        .chain([format!("--lines={max_entries}")])
        .map(OsString::from)
        .collect()
}


/// One run's spec: at most the entries plus the trailer line.
pub fn journal_spec(program: &std::path::Path, settings: &JournalSettings, entries: u64, cursor: Option<&str>) -> JournalSpec {
    JournalSpec {
        program: program.to_path_buf(),
        arguments: journal_arguments(entries, cursor),
        deadline: Duration::from_secs(settings.deadline_seconds),
        max_lines: usize::try_from(entries).unwrap_or(usize::MAX).saturating_add(1),
        max_line_bytes: MAX_LINE_BYTES,
    }
}


/// The stored cursor, or none for a first run; a file that is not a journal cursor, a link, a FIFO or an oversized one is set aside and counted.
pub fn load_cursor(env: &JournalEnv, seconds: u64) -> (Option<String>, u64) {
    let read = open_state_file(&env.state, &env.cursor_file).and_then(|opened| {
        opened
            .map(|file| read_state_text_capped(file, &env.cursor_file, MAX_CURSOR_BYTES, SourceError::Cursor))
            .transpose()
    });
    match read {
        Ok(None) => (None, 0),
        Ok(Some(text)) if is_cursor(text.strip_suffix('\n').unwrap_or(&text)) => (Some(text.strip_suffix('\n').unwrap_or(&text).to_owned()), 0),
        Ok(Some(_)) | Err(_) => {
            tracing::warn!("journal cursor file refused, set aside");
            set_aside(&env.state, &env.cursor_file, seconds)
                .inspect_err(|error| tracing::warn!(%error, "journal cursor file not set aside"))
                .ok();
            (None, 1)
        }
    }
}


/// Writes the cursor through the held state directory, only when it differs from the one on disk.
pub fn save_cursor(env: &JournalEnv, round: &mut JournalRound) -> Result<(), SourceError> {
    match round.pending_cursor.clone().filter(|cursor| round.saved_cursor.as_ref() != Some(cursor)) {
        Some(cursor) => {
            write_state_text(&env.state, &env.cursor_file, &format!("{cursor}\n"))?;
            round.saved_cursor = Some(cursor);
            Ok(())
        }
        None => Ok(()),
    }
}


/// What a journal cursor names in its own `s=`, `b=` and `i=` parts; none when it lacks one or the number does not fit 64 bits (`is_cursor` admits at most 16 digits).
pub fn cursor_place(cursor: &str) -> Option<CursorPlace<'_>> {
    let part = |prefix: &str| cursor.split(';').find_map(|text| text.strip_prefix(prefix));
    Some(CursorPlace {
        source: part(CURSOR_SOURCE)?,
        boot: part(CURSOR_BOOT)?,
        number: u64::from_str_radix(part(CURSOR_NUMBER)?, HEX_RADIX).ok()?,
    })
}


/// The numbers journald gave between two cursors; none when they cannot be compared: neither the source nor the boot is the same, or the number does not rise.
pub fn entries_between(last: &str, next: &str) -> Option<u64> {
    let (before, after) = (cursor_place(last)?, cursor_place(next)?);
    after
        .number
        .checked_sub(before.number)
        .and_then(|distance| distance.checked_sub(1))
        .filter(|_| before.source == after.source || before.boot == after.boot)
}


/// Moves the waiting cursor to an entry that was read, and adds what is missing before it to the hole the next append tells.
pub fn pass_to(round: &mut JournalRound, cursor: String) {
    let last = round.pending_cursor.take().or_else(|| round.saved_cursor.clone());
    match last.filter(|text| *text != cursor).map(|text| entries_between(&text, &cursor)) {
        Some(Some(missing)) => round.missing = round.missing.saturating_add(missing),
        Some(None) => round.counts.seqnum_unknown += 1,
        None => {}
    }
    round.pending_cursor = Some(cursor);
}


/// What one append writes: the line of the hole first, in the batch of the events; apart only when both are more than the share, which would refuse them for ever.
pub fn batches_of(gap: Option<String>, chunk: &[String], cap: u64) -> Vec<Vec<String>> {
    let gap_bytes = gap.as_ref().map_or(0, |line| line.len() as u64 + 1);
    let bytes: u64 = chunk.iter().map(|line| line.len() as u64 + 1).sum();
    if gap_bytes.saturating_add(bytes) > cap {
        vec![gap.into_iter().collect(), chunk.to_vec()]
    } else {
        vec![gap.into_iter().chain(chunk.iter().cloned()).collect()]
    }
}


/// Appends the waiting lines, and the hole found since the last append, under the spool lock and the cap; the cursor moves only after `Ok(true)` (nothing to write counts as appended). `false` is a full lane.
pub fn flush_chunk(env: &JournalEnv, round: &mut JournalRound, cap: u64) -> Result<bool, SourceError> {
    let gap = (round.missing > 0).then(|| gap_line(JOURNAL_LANE.name, round.missing, &now_text(), env.host.as_deref()));
    let written = batches_of(gap, &round.chunk, cap).iter().try_fold(true, |accepted, batch| {
        Ok::<bool, SourceError>(accepted && (batch.is_empty() || append_lane(&env.lock, &env.spool, &env.sending, &JOURNAL_LANE, cap, batch)?))
    })?;
    if written {
        round.counts.spooled += round.chunk.len() as u64;
        round.counts.missing = round.counts.missing.saturating_add(round.missing);
        round.missing = 0;
        round.chunk.clear();
        round.chunk_bytes = 0;
        save_cursor(env, round)?;
    } else {
        round.counts.spool_full += 1;
        round.full = true;
    }
    Ok(written)
}


/// The bytes of one chunk at most, for a share of `cap` bytes; only a single line may be more.
pub fn chunk_limit(cap: u64) -> u64 {
    (MAX_JOURNAL_CHUNK_BYTES as u64).min(cap / JOURNAL_CHUNKS_PER_SHARE)
}


/// Keeps one event with its cursor: the waiting chunk is written before the line that would take it over its limit, and when the spool refuses it the line is left for the next round. A line no share or batch can hold is passed and counted.
pub fn keep_line(
    round: &mut JournalRound,
    env: &JournalEnv,
    cap: u64,
    (json, cursor): (String, String),
    unusable: bool,
) -> Result<bool, SourceError> {
    let added = json.len() + 1;
    if json.len() > env.line_limit {
        round.counts.oversized += 1;
        pass_to(round, cursor);
        Ok(true)
    } else if added as u64 > cap {
        round.counts.over_cap += 1;
        pass_to(round, cursor);
        Ok(true)
    } else {
        let due = (round.chunk_bytes + added) as u64 > chunk_limit(cap);
        let room = !due || flush_chunk(env, round, cap)?;
        if room {
            round.counts.unusable += u64::from(unusable);
            round.chunk_bytes += added;
            round.chunk.push(json);
            pass_to(round, cursor);
        }
        Ok(room)
    }
}


/// Whether an entry may leave the machine. In `system`: the two units, or a sign-in facility that is not on an audit or kernel record, whatever the program, the unit or the user.
pub fn in_scope(scope: JournalScope, event: &EcsEvent) -> bool {
    let holds = |label: &str, words: &[&str]| event.labels.get(label).is_some_and(|found| words.contains(&found.as_str()));
    let record = event.event.dataset.as_deref().is_some_and(|found| RECORD_DATASETS.contains(&found));
    scope == JournalScope::All || holds("journal_unit", &SYSTEM_UNITS) || (holds("journal_facility", &SIGN_IN_FACILITIES) && !record)
}


/// One entry: its scanned cursor is the only cursor source; a line with none, one the mapper refuses, one out of the scope and an event over the batch limit are each skipped and counted alone.
pub fn take_entry(round: &mut JournalRound, env: &JournalEnv, cap: u64, text: &str, cursor: Option<String>) -> Result<bool, SourceError> {
    match (cursor, parse_journal(text)) {
        (None, _) => {
            round.counts.no_cursor += 1;
            Ok(true)
        }
        (Some(found), Ok(Outcome::Event(event))) if !in_scope(round.scope, &event) => {
            pass_to(round, found);
            round.counts.out_of_scope += 1;
            Ok(true)
        }
        (Some(found), Ok(Outcome::Event(event))) => {
            let unusable = event.labels.keys().any(|key| key.starts_with(BAD_LABEL_PREFIX));
            keep_line(round, env, cap, (to_json(&event)?, found), unusable)
        }
        (Some(found), Ok(Outcome::Unknown(_)) | Err(_)) => {
            pass_to(round, found);
            round.counts.refused += 1;
            Ok(true)
        }
    }
}


/// A complete line of the run. The trailer is only remembered: any later line cancels it, and a JSON line starts with `{`, so no entry can forge it.
pub fn feed_complete(round: &mut JournalRound, env: &JournalEnv, cap: u64, entry: JournalEntry) -> Result<bool, SourceError> {
    round.lines += 1;
    round.trailer = None;
    if entry.too_long {
        round.counts.oversized += 1;
        round.counts.no_cursor += u64::from(entry.cursor.is_none());
        entry.cursor.into_iter().for_each(|cursor| pass_to(round, cursor));
        Ok(true)
    } else {
        match String::from_utf8(entry.kept) {
            Err(_) => {
                round.counts.refused += 1;
                entry.cursor.into_iter().for_each(|cursor| pass_to(round, cursor));
                Ok(true)
            }
            Ok(text) => match text.strip_prefix(TRAILER_PREFIX) {
                Some(rest) => {
                    round.trailer = Some(rest.to_owned());
                    Ok(true)
                }
                None => take_entry(round, env, cap, &text, entry.cursor),
            },
        }
    }
}


/// One line of the run. A line cut by the end of input or a kill is skipped and counted, never spooled and never a cursor.
pub fn feed(round: &mut JournalRound, env: &JournalEnv, cap: u64, entry: JournalEntry) -> Result<bool, SourceError> {
    if entry.complete {
        feed_complete(round, env, cap, entry)
    } else {
        round.trailer = None;
        round.counts.oversized += u64::from(entry.too_long);
        round.counts.no_cursor += u64::from(!entry.too_long);
        Ok(true)
    }
}


/// What the end of the run says: a non-zero exit before any line is a seek failure, after lines a failed exit; a deadline, cap or read failure with no complete line is no progress.
pub fn count_end(counts: JournalCounts, end: JournalEnd, lines: usize) -> JournalCounts {
    let stalled = u64::from(lines == 0 && matches!(end, JournalEnd::Deadline | JournalEnd::Capped | JournalEnd::ReadFailed));
    let counted = match end {
        JournalEnd::Exited(Some(0)) | JournalEnd::Stopped => counts,
        JournalEnd::Exited(_) if lines == 0 => JournalCounts { seek_failed: 1, ..counts },
        JournalEnd::Exited(_) => JournalCounts { exit_failed: 1, ..counts },
        JournalEnd::Deadline => JournalCounts { deadline: 1, ..counts },
        JournalEnd::Capped => JournalCounts { overrun: 1, ..counts },
        JournalEnd::SpawnFailed => JournalCounts { spawn_failed: 1, ..counts },
        JournalEnd::ReadFailed => JournalCounts { read_failed: 1, ..counts },
    };
    JournalCounts {
        no_progress: stalled,
        ..counted
    }
}


/// After the run, whatever its end: the waiting lines are appended (unless the lane was full) and the cursor of the last line read is stored; after a clean exit 0 whose last line was the trailer, that cursor.
pub fn settle_round(env: &JournalEnv, round: &mut JournalRound, cap: u64, end: JournalEnd) -> Result<(), SourceError> {
    round.counts.entries = (round.lines as u64).saturating_sub(u64::from(round.trailer.is_some()));
    if !round.full {
        let trailer = round
            .trailer
            .take()
            .filter(|cursor| is_cursor(cursor) && end == JournalEnd::Exited(Some(0)));
        trailer.into_iter().for_each(|cursor| pass_to(round, cursor));
        flush_chunk(env, round, cap)?;
    }
    round.counts = count_end(round.counts, end, round.lines);
    Ok(())
}


/// One round on the thread that runs it: the stored cursor, one `journalctl` run (one entry while the source is stalled), the chunks appended, the cursor stored after each append, the counts logged once whatever the end.
pub fn journal_round(env: &JournalEnv, settings: &JournalSettings, cap: u64, seconds: u64, stalled: bool) -> Result<JournalCounts, SourceError> {
    let (stored, invalid) = load_cursor(env, seconds);
    let entries = if stalled { 1 } else { settings.max_entries_per_round };
    let spec = journal_spec(&env.program, settings, entries, stored.as_deref());
    let mut round = JournalRound {
        scope: settings.scope,
        saved_cursor: stored.clone(),
        counts: JournalCounts {
            cursor_invalid: invalid,
            ..JournalCounts::default()
        },
        ..JournalRound::default()
    };
    let ended = (env.run)(&spec, &mut |entry| feed(&mut round, env, cap, entry));
    let settled = ended.and_then(|end| settle_round(env, &mut round, cap, end));
    round.counts.moved = round.saved_cursor != stored;
    log_counts(&round.counts);
    settled.map(|()| round.counts)
}


/// Whether the journal holds more than this round read: every entry asked for came, the cursor moved, and nothing was refused, cut or failed.
pub fn is_full(settings: &JournalSettings, counts: &JournalCounts, stalled: bool) -> bool {
    let faults = counts.spool_full
        + counts.deadline
        + counts.overrun
        + counts.read_failed
        + counts.exit_failed
        + counts.seek_failed
        + counts.spawn_failed
        + counts.cursor_invalid;
    !stalled && counts.moved && faults == 0 && counts.entries >= settings.max_entries_per_round
}


/// What follows a round, and the rounds made since the last usual pause: another one at once after a full one, soon after a refused lane, at most `JOURNAL_CATCH_UP_ROUNDS` in a row; else the interval.
pub fn next_pace(before: u64, full: bool, refused: bool) -> (u64, JournalPace) {
    let rounds = before + 1;
    match (rounds < JOURNAL_CATCH_UP_ROUNDS, full, refused) {
        (true, true, _) => (rounds, JournalPace::AtOnce),
        (true, false, true) => (rounds, JournalPace::Soon),
        _ => (0, JournalPace::Interval),
    }
}


/// A pause after a round: the recheck when disabled, else the interval minus the time the round took.
pub fn round_pause(settings: &JournalSettings, elapsed: u64) -> u64 {
    if settings.enabled {
        settings.interval_seconds.saturating_sub(elapsed)
    } else {
        JOURNAL_DISABLED_RECHECK_SECONDS
    }
}


/// The most this source may keep in its lane.
pub fn journal_spool_cap(settings: &SourceSettings) -> u64 {
    settings.max_spool_bytes / JOURNAL_SPOOL_DIVISOR
}


/// Logs the entry into and the exit from a faulty state once, with fixed text; the next memory is returned.
pub fn note_faults(memory: JournalMemory, counts: &JournalCounts) -> JournalMemory {
    let next = JournalMemory {
        seek_failed: counts.seek_failed > 0,
        spawn_failed: counts.spawn_failed > 0,
        no_progress: counts.no_progress > 0,
    };
    match (memory.seek_failed, next.seek_failed) {
        (false, true) => tracing::warn!("journal seek failed, cursor kept"),
        (true, false) => tracing::info!("journal seek works again"),
        _ => {}
    }
    match (memory.no_progress, next.no_progress) {
        (false, true) => tracing::warn!("journal makes no progress, reading one entry"),
        (true, false) => tracing::info!("journal makes progress again"),
        _ => {}
    }
    match (memory.spawn_failed, next.spawn_failed) {
        (false, true) => tracing::warn!("journalctl could not start"),
        (true, false) => tracing::info!("journalctl starts again"),
        _ => {}
    }
    next
}


/// The counts of a round, numbers only: one warning when it lost entries, one when lines were too large for the share, one when it kept entries with unusable fields, one line for what the scope left out.
pub fn log_counts(counts: &JournalCounts) {
    let lost = counts.refused
        + counts.oversized
        + counts.no_cursor
        + counts.spool_full
        + counts.deadline
        + counts.overrun
        + counts.read_failed
        + counts.no_progress;
    if lost + counts.cursor_invalid + counts.exit_failed > 0 {
        let (refused, oversized, no_cursor, spool_full) = (counts.refused, counts.oversized, counts.no_cursor, counts.spool_full);
        let (deadline, overrun) = (counts.deadline, counts.overrun);
        tracing::warn!(refused, oversized, no_cursor, spool_full, deadline, overrun, "journal round lost entries");
    }
    if counts.over_cap > 0 {
        let over_cap = counts.over_cap;
        tracing::warn!(over_cap, "journal lines larger than the spool share passed");
    }
    if counts.missing > 0 {
        let missing = counts.missing;
        tracing::warn!(missing, "journal entries gone before they were read");
    }
    if counts.seqnum_unknown > 0 {
        let seqnum_unknown = counts.seqnum_unknown;
        tracing::info!(seqnum_unknown, "journal numbers that cannot be compared");
    }
    if counts.unusable > 0 {
        let unusable = counts.unusable;
        tracing::warn!(unusable, "journal round kept entries with unusable fields");
    }
    if counts.out_of_scope > 0 {
        let out_of_scope = counts.out_of_scope;
        tracing::info!(out_of_scope, "journal entries out of the scope stay on this machine");
    }
}


/// Runs `max_runs` rounds, one settings snapshot each, without a pause while the journal is ahead; a disabled round reads nothing; a failing spool or cursor write ends the agent. Returns the lines spooled.
pub async fn run_journal(
    journal: &SharedJournal,
    source: &SharedSource,
    env: &JournalEnv,
    max_runs: u64,
    pause: &PauseFn,
    monotonic: &ClockFn,
    wall: &ClockFn,
) -> Result<u64, SourceError> {
    let mut spooled = 0;
    let mut memory = JournalMemory::default();
    let mut rounds = 0;
    for _ in 0..max_runs {
        let (settings, source_settings) = (journal.load_full(), source.load_full());
        let started = monotonic();
        let (mut full, mut refused) = (false, false);
        if settings.enabled {
            let (round_env, round_settings, cap, seconds) = (env.clone(), Arc::clone(&settings), journal_spool_cap(&source_settings), wall());
            let stalled = memory.no_progress;
            let counts = on_thread(env.spawn, JOURNAL_SITE, JOURNAL_THREAD, move || {
                journal_round(&round_env, &round_settings, cap, seconds, stalled)
            })
            .await
            .inspect_err(|error| tracing::warn!(%error, "journal round not started"))
            .ok()
            .transpose()
            .inspect_err(|error| tracing::error!(%error, "journal events not spooled, the agent stops"))?;
            spooled += counts.iter().map(|found| found.spooled).sum::<u64>();
            memory = counts.iter().fold(memory, note_faults);
            full = counts.iter().any(|found| is_full(&settings, found, stalled));
            refused = counts.iter().any(|found| found.spool_full > 0);
        }
        let (since_pause, pace) = next_pace(rounds, full, refused);
        rounds = since_pause;
        let usual = round_pause(&settings, monotonic().saturating_sub(started));
        match pace {
            JournalPace::AtOnce => {}
            JournalPace::Soon => pause(Duration::from_secs(usual.min(JOURNAL_FULL_RETRY_SECONDS))).await,
            JournalPace::Interval => pause(Duration::from_secs(usual)).await,
        }
    }
    Ok(spooled)
}


/// The state of the read loop of one run.
#[derive(Debug, PartialEq, Eq)]
pub enum Reading {
    More,
    Eof,
    Capped,
    Stopped,
    Failed,
}


/// Reads the next line: the one past `max_lines` ends the run `Capped` and is never delivered.
pub fn read_step(
    mut reader: &mut dyn std::io::BufRead,
    spec: &JournalSpec,
    sink: &mut JournalSink<'_>,
    index: usize,
) -> Result<Reading, SourceError> {
    match read_entry(&mut reader, usize::try_from(spec.max_line_bytes).unwrap_or(usize::MAX)) {
        Ok(None) => Ok(Reading::Eof),
        Ok(Some(_)) if index >= spec.max_lines => Ok(Reading::Capped),
        Ok(Some(raw)) => sink(raw).map(|go_on| if go_on { Reading::More } else { Reading::Stopped }),
        Err(_) => Ok(Reading::Failed),
    }
}


/// Reads until the end of input, the cap, a stop or an error; the range bounds the loop.
pub fn read_all(reader: &mut dyn std::io::BufRead, spec: &JournalSpec, sink: &mut JournalSink<'_>) -> Result<Reading, SourceError> {
    (0..=spec.max_lines).try_fold(Reading::More, |state, index| match state {
        Reading::More => read_step(reader, spec, sink, index),
        ended => Ok(ended),
    })
}


/// The child in its own process group, working directory `/`, the cleared environment of the other root children, standard error discarded.
pub fn spawn_journalctl(spec: &JournalSpec) -> std::io::Result<Child> {
    Command::new(&spec.program)
        .args(&spec.arguments)
        .current_dir(WORKING_DIRECTORY)
        .env_clear()
        .envs(crate::updates::child_environment())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
}


/// The production runner: `journalctl` under a watchdog thread that kills its whole group at the deadline; the read is by lines under the cap.
pub fn run_journalctl(spec: &JournalSpec, sink: &mut JournalSink<'_>) -> Result<JournalEnd, SourceError> {
    match spawn_journalctl(spec) {
        Err(_) => Ok(JournalEnd::SpawnFailed),
        Ok(child) => supervise(child, spec, sink),
    }
}


/// Signals the whole group of the child; a group already gone is expected and only counted for the debug line.
pub fn signal_group(group: Option<Pid>) -> bool {
    let delivered = group.is_some_and(|target| kill_group(target).is_ok());
    tracing::debug!(delivered, "journal group signalled");
    delivered
}


/// Blocks until the child has exited without reaping it, so its group number stays reserved while the watchdog may still signal it.
pub fn wait_exited(group: Option<Pid>) -> bool {
    let waited = group.map(|target| waitid(WaitId::Pid(target), WaitIdOptions::EXITED | WaitIdOptions::NOWAIT));
    waited.is_some_and(|result| result.is_ok())
}


/// The exit code of a reaped child; a wait that failed is logged and unknown.
pub fn exit_code(waited: std::io::Result<std::process::ExitStatus>) -> Option<i32> {
    match waited {
        Ok(status) => status.code(),
        Err(error) => {
            tracing::warn!(%error, "journal child not reaped");
            None
        }
    }
}


/// How the run ended, from what was read, whether the watchdog fired and the exit code.
pub fn end_of(reading: Reading, fired: bool, code: Option<i32>) -> JournalEnd {
    match reading {
        _ if fired => JournalEnd::Deadline,
        Reading::Eof | Reading::More => JournalEnd::Exited(code),
        Reading::Capped => JournalEnd::Capped,
        Reading::Stopped => JournalEnd::Stopped,
        Reading::Failed => JournalEnd::ReadFailed,
    }
}


/// The watchdog: waits for the end of the run, and signals the group when the deadline comes first; true when it did.
pub fn watch_group(alarm: &Receiver<()>, deadline: Duration, group: Pid) -> bool {
    let fired = alarm.recv_timeout(deadline) == Err(RecvTimeoutError::Timeout);
    if fired {
        signal_group(Some(group));
    }
    fired
}


/// Reads the child's output while a watchdog thread kills the whole group at the deadline. The child is reaped last, after the watchdog was joined, and only after it exited without being reaped (`waitid` with `WNOWAIT`), so the watchdog never signals a reusable group number.
pub fn supervise(mut child: Child, spec: &JournalSpec, sink: &mut JournalSink<'_>) -> Result<JournalEnd, SourceError> {
    let group = Pid::from_child(&child);
    let mut guard = GroupKill {
        group: Some(group),
        kill: kill_group,
    };
    let (done, alarm) = channel::<()>();
    let deadline = spec.deadline;
    let spawned = Builder::new()
        .name(WATCHDOG_THREAD.to_owned())
        .spawn(move || watch_group(&alarm, deadline, group));
    let watchdog = spawned?;
    let reading = child
        .stdout
        .take()
        .map(|pipe| read_all(&mut BufReader::new(pipe), spec, sink))
        .unwrap_or(Ok(Reading::Failed));
    if !matches!(reading, Ok(Reading::Eof)) {
        signal_group(Some(group));
    }
    wait_exited(Some(group));
    drop(done);
    let fired = matches!(watchdog.join(), Ok(true));
    let code = exit_code(child.wait());
    guard.group = None;
    reading.map(|state| end_of(state, fired, code))
}
