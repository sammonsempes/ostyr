//! Tells the platform when a software RAID of the kernel lost a disk or does not run: one look every five minutes at the files of `/sys/block`.

use crate::blocking::{on_thread, RAID_SITE, RAID_THREAD};
use crate::error::SourceError;
use crate::exec_events::{now_text, with_host};
use crate::model::{ArrayFile, ArrayFiles, ArrayLoss, ArrayMemory, ArrayVerdict, RaidEnv, RaidMemory, RaidNotes, RaidWord};
use crate::spool::append_within;
use crate::types::SharedSource;
use agent_channel::types::{ClockFn, PauseFn};
use core_audit::ecs::ECS_VERSION;
use serde_json::json;
use std::ffi::{OsStr, OsString};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::sync::Arc;
use std::time::Duration;


pub const BLOCK_DIR_PATH: &str = "/sys/block";


/// The clock is read this often; the arrays are looked at every `RAID_ROUND_SECONDS`, the first time after as long.
pub const RAID_POLL_SECONDS: u64 = 60;


pub const RAID_ROUND_SECONDS: u64 = 300;


/// `raid_degraded` is told again this often while it lasts.
pub const RAID_REPEAT_SECONDS: u64 = 86_400;


/// So many looks in a row say that an array lost a disk; one alone can fall in its assembly.
pub const LOOKS_DEGRADED: u32 = 2;


pub const MAX_BLOCK_ENTRIES: usize = 4_096;


pub const MAX_ARRAYS: usize = 64;


pub const MAX_ARRAY_FILE_BYTES: u64 = 32;


pub const MAX_ARRAY_NAME_TAIL: usize = 28;


pub const MAX_DEGRADED_DIGITS: usize = 4;


pub const ARRAY_PREFIX: &str = "md";


pub const RAID_DATASET: &str = "ostyr.disks";


/// The levels of an array that goes on without some of its disks: the kernel counts the missing ones.
pub const COUNTED_LEVELS: [&str; 5] = ["raid1", "raid4", "raid5", "raid6", "raid10"];


/// The levels that lose everything with one disk: they have no `degraded` file.
pub const UNCOUNTED_LEVELS: [&str; 2] = ["raid0", "linear"];


/// The states of an array that serves its data; `clear`, `inactive` and `broken` are judged apart.
pub const RUNNING_STATES: [&str; 7] = ["suspended", "readonly", "read-auto", "clean", "active", "write-pending", "active-idle"];


/// The name of an array: `md`, then 1 to 28 letters, digits or underscores.
pub fn is_array_name(name: &str) -> bool {
    name.strip_prefix(ARRAY_PREFIX)
        .is_some_and(|tail| (1..=MAX_ARRAY_NAME_TAIL).contains(&tail.len()) && tail.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'_'))
}


/// One bounded read; a file that cannot be read, or that is no text, is told apart from an absent one.
pub fn read_array_file(env: &RaidEnv, name: &str, file: &str) -> ArrayFile {
    let path = env.block_dir.join(name).join(ARRAY_PREFIX).join(file);
    match (env.read)(&path, MAX_ARRAY_FILE_BYTES) {
        Ok(None) => ArrayFile::Absent,
        Ok(Some(bytes)) => String::from_utf8(bytes).map_or(ArrayFile::Unusable, |text| {
            ArrayFile::Text(text.strip_suffix('\n').unwrap_or(&text).to_owned())
        }),
        Err(error) => {
            tracing::info!(%error, "file of an array not read");
            ArrayFile::Unusable
        }
    }
}


pub fn read_array(env: &RaidEnv, name: &str) -> ArrayFiles {
    ArrayFiles {
        level: read_array_file(env, name, "level"),
        array_state: read_array_file(env, name, "array_state"),
        degraded: read_array_file(env, name, "degraded"),
        metadata_version: read_array_file(env, name, "metadata_version"),
    }
}


pub fn text_of(file: &ArrayFile) -> Option<&str> {
    match file {
        ArrayFile::Text(text) => Some(text),
        ArrayFile::Absent | ArrayFile::Unusable => None,
    }
}


/// The number of missing disks: 1 to 4 digits, nothing else.
pub fn parse_degraded(text: &str) -> Option<u16> {
    let shaped = (1..=MAX_DEGRADED_DIGITS).contains(&text.len()) && text.bytes().all(|byte| byte.is_ascii_digit());
    shaped.then(|| text.parse().ok()).flatten()
}


/// The container of a BIOS RAID, healthy while `inactive` for ever: `external:imsm`, where a volume in it is `external:/md127/0`.
pub fn is_container(metadata_version: &str) -> bool {
    metadata_version
        .strip_prefix("external:")
        .and_then(|kind| kind.chars().next())
        .is_some_and(|first| first != '/' && first != '-')
}


/// An array without data of its own to lose: an empty device, a level that is no RAID, a container.
pub fn is_not_judged(files: &ArrayFiles) -> bool {
    let (level, state) = (text_of(&files.level), text_of(&files.array_state));
    let container = state == Some("inactive") && text_of(&files.metadata_version).is_some_and(is_container);
    let unjudged_level = match level {
        Some("") => container,
        Some(known) => !COUNTED_LEVELS.contains(&known) && !UNCOUNTED_LEVELS.contains(&known),
        None => false,
    };
    state == Some("clear") || unjudged_level
}


/// What an array lost, whatever the other files say: a state that is not known never hides a missing disk.
pub fn loss_of(files: &ArrayFiles) -> Option<ArrayLoss> {
    let missing = text_of(&files.degraded).and_then(parse_degraded).filter(|missing| *missing > 0);
    match (text_of(&files.array_state), missing) {
        (Some("inactive"), _) => Some(ArrayLoss::Stopped),
        (_, Some(count)) => Some(ArrayLoss::Missing(count)),
        (Some("broken"), None) => Some(ArrayLoss::Broken),
        _ => None,
    }
}


/// Whether every file holds a word the table knows, for an array that lost nothing.
pub fn is_healthy(files: &ArrayFiles) -> bool {
    let running = text_of(&files.array_state).is_some_and(|state| RUNNING_STATES.contains(&state));
    let is_one_of = |levels: &[&str]| text_of(&files.level).is_some_and(|level| levels.contains(&level));
    let uncounted = is_one_of(&UNCOUNTED_LEVELS);
    let whole = text_of(&files.degraded).and_then(parse_degraded) == Some(0) || (uncounted && files.degraded == ArrayFile::Absent);
    running && whole && (uncounted || is_one_of(&COUNTED_LEVELS))
}


/// The verdict of one look, the first case that applies.
pub fn verdict_of(files: &ArrayFiles) -> ArrayVerdict {
    let all = [&files.level, &files.array_state, &files.degraded, &files.metadata_version];
    if all.into_iter().all(|file| *file == ArrayFile::Absent) || is_not_judged(files) {
        ArrayVerdict::NotJudged
    } else if let Some(loss) = loss_of(files) {
        ArrayVerdict::Degraded(loss)
    } else if is_healthy(files) {
        ArrayVerdict::Healthy
    } else {
        ArrayVerdict::Unread
    }
}


/// The memory after a look, before anything is told; an unread look neither adds to the looks in a row nor ends them.
pub fn after_array_look(memory: ArrayMemory, verdict: ArrayVerdict) -> ArrayMemory {
    match verdict {
        ArrayVerdict::Degraded(loss) => ArrayMemory {
            looks: memory.looks.saturating_add(1),
            told: memory.told.map(|(known, told_at)| (known.min(loss), told_at)),
            ..memory
        },
        ArrayVerdict::Healthy => ArrayMemory { looks: 0, ..memory },
        ArrayVerdict::Unread | ArrayVerdict::NotJudged => memory,
    }
}


/// The word this look must tell: a loss seen twice, one that grew, a day of it; its end; an unread array once.
pub fn due_word(memory: &ArrayMemory, verdict: ArrayVerdict, now: u64) -> Option<RaidWord> {
    match (verdict, memory.told) {
        (ArrayVerdict::Degraded(loss), None) => (memory.looks >= LOOKS_DEGRADED).then_some(RaidWord::Degraded(loss)),
        (ArrayVerdict::Degraded(loss), Some((known, told_at))) => {
            (loss > known || now.saturating_sub(told_at) >= RAID_REPEAT_SECONDS).then_some(RaidWord::Degraded(loss))
        }
        (ArrayVerdict::Healthy, Some(_)) => Some(RaidWord::Healthy),
        (ArrayVerdict::Unread, _) => (!memory.unread_told).then_some(RaidWord::Unread),
        (ArrayVerdict::Healthy, None) | (ArrayVerdict::NotJudged, _) => None,
    }
}


/// The memory once the line of a word is queued.
pub fn after_raid_word(memory: ArrayMemory, word: RaidWord, now: u64) -> ArrayMemory {
    match word {
        RaidWord::Degraded(loss) => ArrayMemory {
            told: Some((loss, now)),
            ..memory
        },
        RaidWord::Healthy => ArrayMemory { told: None, ..memory },
        RaidWord::Unread => ArrayMemory { unread_told: true, ..memory },
    }
}


/// The word of a line, its `event.action`.
pub fn raid_action(word: RaidWord) -> &'static str {
    match word {
        RaidWord::Degraded(_) => "raid_degraded",
        RaidWord::Healthy => "raid_healthy",
        RaidWord::Unread => "raid_unread",
    }
}


pub fn raid_message(name: &str, word: RaidWord) -> String {
    match word {
        RaidWord::Degraded(ArrayLoss::Missing(1)) => format!("array {name} runs with 1 disk missing"),
        RaidWord::Degraded(ArrayLoss::Missing(count)) => format!("array {name} runs with {count} disks missing"),
        RaidWord::Degraded(ArrayLoss::Broken) => format!("array {name} has lost a disk it cannot work without"),
        RaidWord::Degraded(ArrayLoss::Stopped) => format!("array {name} is not running"),
        RaidWord::Healthy => format!("array {name} has all its disks again"),
        RaidWord::Unread => format!("array {name} cannot be read"),
    }
}


/// The line of a word: a checked name, a parsed number and fixed text, nothing copied from a file.
pub fn raid_line(name: &str, word: RaidWord, timestamp: &str, host: Option<&str>) -> String {
    let event = json!({
        "@timestamp": timestamp,
        "ecs": {"version": ECS_VERSION},
        "event": {"kind": "event", "category": ["host"], "type": ["info"], "dataset": RAID_DATASET, "action": raid_action(word)},
        "message": raid_message(name, word),
    });
    with_host(event, host).to_string()
}


/// Whether an entry that begins like an array holds the directory of one; an answer that fails counts as yes, to be told.
pub fn holds_array(env: &RaidEnv, entry: &OsStr) -> bool {
    (env.exists)(&env.block_dir.join(entry).join(ARRAY_PREFIX)).unwrap_or_else(|error| {
        tracing::info!(kind = ?error.kind(), "directory of an array not checked");
        true
    })
}


/// The names of the arrays to read, in order, and what the bounds and the grammar left out.
pub fn array_names(env: &RaidEnv) -> io::Result<(Vec<String>, RaidNotes)> {
    let entries: Vec<OsString> = (env.list)(&env.block_dir, MAX_BLOCK_ENTRIES + 1)?;
    let cut = entries.len() > MAX_BLOCK_ENTRIES;
    let (named, others): (Vec<&OsString>, Vec<&OsString>) = entries
        .iter()
        .take(MAX_BLOCK_ENTRIES)
        .filter(|entry| entry.as_bytes().starts_with(ARRAY_PREFIX.as_bytes()))
        .partition(|entry| entry.to_str().is_some_and(is_array_name));
    let refused = others.into_iter().filter(|entry| holds_array(env, entry)).count();
    let mut names: Vec<String> = named.into_iter().filter_map(|entry| entry.to_str()).map(str::to_owned).collect();
    names.sort();
    let omitted = names.len().saturating_sub(MAX_ARRAYS);
    names.truncate(MAX_ARRAYS);
    let notes = RaidNotes {
        unlisted: None,
        cut,
        omitted,
        refused,
    };
    Ok((names, notes))
}


/// One warning for each thing that changed since the last look: counts and fixed words, never a name.
pub fn tell_raid_notes(before: &RaidNotes, now: &RaidNotes) {
    if let Some(kind) = now.unlisted.filter(|_| now.unlisted != before.unlisted) {
        tracing::warn!(?kind, "block devices not listed, no array is watched");
    }
    if now.cut && !before.cut {
        tracing::warn!(read = MAX_BLOCK_ENTRIES, "more block devices than the cap, the rest is not looked at");
    }
    if now.omitted != before.omitted {
        tracing::warn!(omitted = now.omitted, read = MAX_ARRAYS, "arrays past the cap, not watched");
    }
    if now.refused != before.refused {
        tracing::warn!(refused = now.refused, "arrays whose name is not accepted, not watched");
    }
}


/// One look at one array, its line when one is due: queued first, remembered after.
pub fn look_at_array(env: &RaidEnv, name: &str, before: ArrayMemory, max_spool_bytes: u64, now: u64) -> io::Result<Option<ArrayMemory>> {
    let verdict = verdict_of(&read_array(env, name));
    let seen = after_array_look(before, verdict);
    let told = match due_word(&seen, verdict, now) {
        Some(word) => {
            let line = raid_line(name, word, &now_text(), env.host.as_deref());
            let queued = append_within(&env.lock, &env.spool, &env.sending, max_spool_bytes, &[line])?;
            let action = raid_action(word);
            tracing::warn!(name, action, queued, "state of an array");
            queued.then_some(word)
        }
        None => None,
    };
    let after = told.map_or(seen, |word| after_raid_word(seen, word, now));
    Ok((verdict != ArrayVerdict::NotJudged).then_some(after))
}


/// One look at every array: one that is gone or not judged is forgotten; a listing that fails forgets nothing.
pub fn look_at_arrays(env: &RaidEnv, memory: RaidMemory, max_spool_bytes: u64, now: u64) -> io::Result<RaidMemory> {
    let listed = array_names(env);
    let notes = listed.as_ref().map_or_else(
        |error| RaidNotes {
            unlisted: Some(error.kind()),
            ..memory.notes
        },
        |(_, found)| *found,
    );
    tell_raid_notes(&memory.notes, &notes);
    let arrays = match listed {
        Ok((names, _)) => names
            .into_iter()
            .map(|name| {
                let before = memory.arrays.get(&name).copied().unwrap_or(ArrayMemory::default());
                look_at_array(env, &name, before, max_spool_bytes, now).map(|after| after.map(|kept| (name, kept)))
            })
            .filter_map(Result::transpose)
            .collect::<io::Result<_>>()?,
        Err(_) => memory.arrays,
    };
    Ok(RaidMemory { arrays, notes })
}


/// Polls `max_polls` times and looks at the arrays every five minutes, the first time after five. A failing spool write ends the agent.
pub async fn run_raid(source: &SharedSource, env: &Arc<RaidEnv>, max_polls: u64, pause: &PauseFn, monotonic: &ClockFn) -> Result<(), SourceError> {
    let mut memory = RaidMemory::default();
    let mut looked_at = monotonic();
    for _ in 0..max_polls {
        let now = monotonic();
        if now.saturating_sub(looked_at) >= RAID_ROUND_SECONDS {
            let (shared, before, max_spool_bytes) = (Arc::clone(env), memory.clone(), source.load().max_spool_bytes);
            memory = on_thread(env.spawn, RAID_SITE, RAID_THREAD, move || {
                look_at_arrays(&shared, before, max_spool_bytes, now)
            })
            .await
            .inspect_err(|error| tracing::warn!(%error, "look at the arrays not started"))
            .ok()
            .transpose()
            .inspect_err(|error| tracing::error!(%error, "state of the arrays not spooled, the agent stops"))?
            .unwrap_or(memory);
            looked_at = now;
        }
        pause(Duration::from_secs(RAID_POLL_SECONDS)).await;
    }
    Ok(())
}
