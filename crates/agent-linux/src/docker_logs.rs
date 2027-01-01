use crate::blocking::{on_thread, DOCKER_SITE, DOCKER_THREAD};
use crate::docker_left_out::{
    count_out, count_unnamed, joined_unnamed, judge_followed, park, park_waiting, sort_waiting, warn_unnamed, DockerPlace, LeftOut,
};
use crate::error::SourceError;
use crate::lanes::{append_lane, DOCKER_LANE};
use crate::model::{DockerCounts, DockerEnv, DockerFollowed, DockerFound, DockerHeld, DockerLogsSettings, DockerNames, DockerRound, SourceSettings};
use crate::suricata::{owner_trusted, position, stamp_host, stored_after_open, tick_lines, UNSTORED};
use crate::types::{SharedDocker, SharedSource};
use agent_channel::types::{ClockFn, PauseFn};
use core_export::ecs::to_json;
use ecs_normalise::convert::Outcome;
use ecs_normalise::docker::{docker_event, DockerIdentity};
use ecs_normalise::error::DockerFault;
use ndr::error::NdrError;
use ndr::follow::{cursor_of, follow_tick_with, load_state, open_eve, resume, store_state};
use ndr::model::{Cursor, FollowCounts, Follower, Limits, Ticked};
use ndr::scan::validate_limits;
use rustix::fs::{fstat, open, openat, unlinkat, AtFlags, Dir, Mode, OFlags, Stat};
use rustix::io::Errno;
use rustix::process::geteuid;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;


pub const DOCKER_CURSOR_SUFFIX: &str = ".docker-cursor";


pub const DOCKER_TEMPORARY_SUFFIX: &str = ".tmp";


pub const DOCKER_LOG_SUFFIX: &str = "-json.log";


pub const DOCKER_RUNTIME: &str = "docker";


/// The directory handle of a followed container is reached through this path, so a swap of the directory by a symlink is never followed.
pub const PROC_FD_ROOT: &str = "/proc/self/fd";


/// Docker splits output at 16 KiB and JSON-escapes control bytes and markup as six bytes each, so a real line reaches about 98 KiB.
pub const DOCKER_LINE_BYTES: usize = 131_072;


pub const DOCKER_SPOOL_DIVISOR: u64 = 16;


pub const DOCKER_DISABLED_RECHECK_SECONDS: u64 = 60;


pub const DOCKER_ID_CHARS: usize = 64;


/// The characters of a container id a log line names, as `docker ps` prints them.
pub const DOCKER_SHORT_ID_CHARS: usize = 12;


/// The stored position of a container that has no cursor file (inode 0 names no file): its cursor is stored before any line is read, unlike an `UNSTORED` one.
pub const NO_CURSOR: (u64, u64, u64) = (0, 0, 0);


/// Entries read from the containers directory in one scan.
pub const MAX_DIR_ENTRIES: usize = 4_096;


/// Entries read from the state directory when the cursor files of vanished containers are looked for.
pub const MAX_STATE_ENTRIES: usize = 16_384;


/// Rounds a cursor file may stay with no container before it is removed, so a restarting container keeps its place.
pub const CURSOR_GRACE_ROUNDS: u32 = 6;


/// Rounds without growth after which a follower gives its slot to a container that waits.
pub const DOCKER_IDLE_RELEASE_ROUNDS: u32 = 6;


pub const DIR_FLAGS: OFlags = OFlags::RDONLY.union(OFlags::NOFOLLOW).union(OFlags::DIRECTORY).union(OFlags::CLOEXEC);


/// What the scan made of one directory entry.
#[derive(Debug)]
pub enum ScanEntry {
    Found(DockerFound),
    Refused,
}


/// The follower of one container between two ticks of a round, its counts so far, whether the round is over for it and the position last written to its cursor file.
#[derive(Debug)]
pub struct DockerProgress {
    pub follower: Follower,
    pub counts: DockerCounts,
    pub moved: bool,
    pub done: bool,
    pub full: bool,
    pub stored: (u64, u64, u64),
}


/// What every container of a round is judged and drained by: the settings, the containers directory, the spool share and the line budgets.
#[derive(Debug)]
pub struct RoundPlan<'round> {
    pub base: &'round str,
    pub settings: &'round DockerLogsSettings,
    pub place: &'round DockerPlace,
    pub cap: u64,
    pub budgets: &'round [usize],
}


/// The followers drained so far in a round, the cursors of the ones that turned out to be left out, the ones without a name, the counts and whether the spool share is full.
#[derive(Debug)]
pub struct DrainState {
    pub followers: BTreeMap<String, DockerFollowed>,
    pub parked: BTreeMap<String, Cursor>,
    pub unnamed: BTreeSet<String>,
    pub counts: DockerCounts,
    pub full: bool,
}


/// The place a container's cursor lives: file name and temporary name in the state directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CursorNames {
    pub name: String,
    pub temporary: String,
}


/// A container id: exactly 64 lowercase hexadecimal characters.
pub fn is_container_id(id: &str) -> bool {
    id.len() == DOCKER_ID_CHARS && id.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}


/// A directory or log file of a container is trusted when root or the agent owns it and it sits on the device of its parent directory (no mount crossing).
pub fn handle_trusted(owner: u32, effective: u32, device: u64, parent_device: u64) -> bool {
    owner_trusted(owner, effective) && device == parent_device
}


/// The follower bounds: ticks of `lines` lines, lines of at most `DOCKER_LINE_BYTES`.
pub fn docker_limits(lines: usize) -> Limits {
    Limits {
        max_lines_per_tick: lines,
        max_line_bytes: DOCKER_LINE_BYTES,
        ..Limits::default()
    }
}


/// The most this source may keep pending in the spool.
pub fn docker_spool_cap(settings: &SourceSettings) -> u64 {
    settings.max_spool_bytes / DOCKER_SPOOL_DIVISOR
}


/// A pause after a round: the recheck when disabled, else the interval minus the time the round took.
pub fn docker_pause(settings: &DockerLogsSettings, elapsed: u64) -> u64 {
    if settings.enabled {
        settings.interval_seconds.saturating_sub(elapsed)
    } else {
        DOCKER_DISABLED_RECHECK_SECONDS
    }
}


/// The lines one follower may read in a round: its fair share of `max_events_per_round`, at least one.
pub fn share_lines(settings: &DockerLogsSettings, followers: usize) -> usize {
    let share = (settings.max_events_per_round / (followers as u64).max(1)).max(1);
    usize::try_from(share).unwrap_or(usize::MAX)
}


/// The line budgets of the ticks one follower runs: whole ticks of `tick` lines and a last tick of the remainder, so the share is never passed.
pub fn tick_budgets(share: usize, tick: usize) -> Vec<usize> {
    (0..share.div_ceil(tick.max(1))).map(|index| tick.min(share - index * tick)).collect()
}


/// The first follower of a round: the round counter modulo the followers, so a follower held behind a full spool goes first within as many rounds as there are followers.
pub fn first_follower(rounds: u64, followers: usize) -> usize {
    usize::try_from(rounds % (followers as u64).max(1)).unwrap_or(0)
}


/// The cursor file names of one container: the name of `cursor_file`, a dot and the id.
pub fn cursor_names(base: &str, id: &str) -> CursorNames {
    CursorNames {
        name: format!("{base}.{id}"),
        temporary: format!("{base}.{id}{DOCKER_TEMPORARY_SUFFIX}"),
    }
}


/// The leaf of `cursor_file`, the prefix of every cursor file of this source.
pub fn cursor_base(env: &DockerEnv) -> Result<String, SourceError> {
    env.cursor_file
        .file_name()
        .and_then(|leaf| leaf.to_str())
        .map(str::to_owned)
        .ok_or_else(|| SourceError::Cursor(env.cursor_file.clone()))
}


/// The held state directory as a descriptor ndr can use.
pub fn state_fd(env: &DockerEnv) -> Result<OwnedFd, SourceError> {
    Ok(OwnedFd::from(env.state.handle.try_clone()?))
}


/// The path of a container's log through its held directory handle, never through the containers directory.
pub fn log_path(directory: &OwnedFd, id: &str) -> PathBuf {
    PathBuf::from(format!("{PROC_FD_ROOT}/{}/{id}{DOCKER_LOG_SUFFIX}", directory.as_raw_fd()))
}


/// Judges a log handle: root or the agent owns it and it is on the device of the directory `path` names.
pub fn judge_log(file: &File, path: &Path) -> Result<(), NdrError> {
    let meta = file.metadata()?;
    let directory = fs::metadata(path.with_file_name(""))?;
    if handle_trusted(meta.uid(), geteuid().as_raw(), meta.dev(), directory.dev()) {
        Ok(())
    } else {
        Err(NdrError::Eve(io::Error::from(Errno::ACCESS)))
    }
}


/// The open of a log path the follower uses for every successor: ndr's `open_eve` (no symlink, regular file, one link), then the owner and the device.
pub fn open_docker_log(path: &Path) -> Result<Option<File>, NdrError> {
    open_eve(path).and_then(|found| found.map(|file| judge_log(&file, path).map(|()| file)).transpose())
}


/// Opens one entry below the containers directory: no symlink, a directory, owned by a trusted user, on the device of its parent.
pub fn judge_dir(parent: &OwnedFd, parent_device: u64, effective: u32, id: &str) -> Option<(OwnedFd, Stat)> {
    openat(parent, id, DIR_FLAGS, Mode::empty())
        .and_then(|handle| fstat(&handle).map(|found| (handle, found)))
        .ok()
        .filter(|(_, found)| handle_trusted(found.st_uid, effective, found.st_dev, parent_device))
}


/// One listed name: an id that is judged, or a refusal (not an id, unreadable entry, not UTF-8).
pub fn scan_entry(parent: &OwnedFd, parent_device: u64, effective: u32, name: Option<&str>) -> ScanEntry {
    match name {
        Some(id) if is_container_id(id) => judge_dir(parent, parent_device, effective, id).map_or(ScanEntry::Refused, |(_, found)| {
            ScanEntry::Found(DockerFound {
                id: id.to_owned(),
                device: found.st_dev,
                modified: found.st_mtime,
            })
        }),
        _ => ScanEntry::Refused,
    }
}


/// The names of a directory, at most `max_entries` of them and whether more were left: `None` stands for an entry that could not be read or named.
pub fn list_names(directory: &OwnedFd, max_entries: usize) -> io::Result<(Vec<Option<String>>, bool)> {
    let mut names: Vec<Option<String>> = Dir::read_from(directory)?
        .map(|entry| entry.ok().map(|found| found.file_name().to_bytes().to_vec()))
        .filter(|name| name.as_deref().is_none_or(|bytes| bytes != b"." && bytes != b".."))
        .map(|name| name.and_then(|bytes| String::from_utf8(bytes).ok()))
        .take(max_entries + 1)
        .collect();
    let truncated = names.len() > max_entries;
    names.truncate(max_entries);
    Ok((names, truncated))
}


/// Folds the entries of the containers directory into the accepted containers and the counts.
pub fn scan_open(parent: &OwnedFd, effective: u32) -> (Vec<DockerFound>, DockerCounts) {
    match fstat(parent)
        .map(|found| found.st_dev)
        .map_err(io::Error::from)
        .and_then(|device| list_names(parent, MAX_DIR_ENTRIES).map(|(names, truncated)| (device, names, truncated)))
    {
        Ok((device, names, truncated)) => names.iter().fold(
            (
                Vec::new(),
                DockerCounts {
                    scan_truncated: u64::from(truncated),
                    ..DockerCounts::default()
                },
            ),
            |(mut kept, mut counts), name| {
                match scan_entry(parent, device, effective, name.as_deref()) {
                    ScanEntry::Found(found) => kept.push(found),
                    ScanEntry::Refused => counts.dir_refused += 1,
                }
                (kept, counts)
            },
        ),
        Err(error) => {
            tracing::warn!(%error, "docker containers directory not listed");
            (
                Vec::new(),
                DockerCounts {
                    dir_refused: 1,
                    ..DockerCounts::default()
                },
            )
        }
    }
}


/// Scans the containers directory once: opened without following a symlink, a missing one is counted.
pub fn scan_dir(settings: &DockerLogsSettings, effective: u32) -> (Vec<DockerFound>, DockerCounts, Option<OwnedFd>) {
    match open(&settings.containers_dir, DIR_FLAGS, Mode::empty()) {
        Ok(parent) => {
            let (found, counts) = scan_open(&parent, effective);
            (found, counts, Some(parent))
        }
        Err(Errno::NOENT) => (
            Vec::new(),
            DockerCounts {
                dir_missing: 1,
                ..DockerCounts::default()
            },
            None,
        ),
        Err(error) => {
            tracing::warn!(%error, "docker containers directory refused");
            (
                Vec::new(),
                DockerCounts {
                    dir_refused: 1,
                    ..DockerCounts::default()
                },
                None,
            )
        }
    }
}


/// The sum of two sets of counts.
pub fn add_counts(first: DockerCounts, second: DockerCounts) -> DockerCounts {
    DockerCounts {
        spooled: first.spooled + second.spooled,
        unparsed: first.unparsed + second.unparsed,
        too_long: first.too_long + second.too_long,
        malformed: first.malformed + second.malformed,
        oversized: first.oversized + second.oversized,
        over_cap: first.over_cap + second.over_cap,
        spool_full: first.spool_full + second.spool_full,
        dir_missing: first.dir_missing + second.dir_missing,
        dir_refused: first.dir_refused + second.dir_refused,
        scan_truncated: first.scan_truncated + second.scan_truncated,
        files_over_cap: first.files_over_cap + second.files_over_cap,
        excluded: first.excluded + second.excluded,
        excluded_unnamed: first.excluded_unnamed + second.excluded_unnamed,
        no_log: first.no_log + second.no_log,
        open_refused: first.open_refused + second.open_refused,
        cursor_invalid: first.cursor_invalid + second.cursor_invalid,
        cursor_failed: first.cursor_failed + second.cursor_failed,
        cursors_dropped: first.cursors_dropped + second.cursors_dropped,
        rotations: first.rotations + second.rotations,
        truncated: first.truncated + second.truncated,
        rotated_while_down: first.rotated_while_down + second.rotated_while_down,
        successors_refused: first.successors_refused + second.successors_refused,
        successors_missed: first.successors_missed + second.successors_missed,
        rotated_unread_bytes: first.rotated_unread_bytes + second.rotated_unread_bytes,
        missed_bytes: first.missed_bytes + second.missed_bytes,
        read_failed: first.read_failed + second.read_failed,
        names_unreadable: first.names_unreadable + second.names_unreadable,
        names_too_big: first.names_too_big + second.names_too_big,
        names_bad_json: first.names_bad_json + second.names_bad_json,
        names_mismatch: first.names_mismatch + second.names_mismatch,
        names_too_many_labels: first.names_too_many_labels + second.names_too_many_labels,
        names_refused: first.names_refused + second.names_refused,
    }
}


/// What the follower saw besides lines, as source counts.
pub fn follow_counts(counts: &FollowCounts) -> DockerCounts {
    DockerCounts {
        malformed: counts.malformed,
        truncated: counts.eve_truncated,
        rotated_while_down: counts.rotated_while_down,
        rotations: counts.rotations,
        successors_refused: counts.successors_refused,
        successors_missed: counts.successors_missed,
        rotated_unread_bytes: counts.rotated_unread_bytes,
        missed_bytes: counts.missed_bytes,
        ..DockerCounts::default()
    }
}


/// Maps each line of one container: a record becomes one spool line, a record over 64 KiB once Docker escaped it is `too_long`, any other refusal is `unparsed`.
pub fn classify(
    lines: &[String],
    id: &str,
    names: &DockerNames,
    line_limit: usize,
    host: Option<&str>,
) -> Result<(Vec<String>, DockerCounts), SourceError> {
    let identity = DockerIdentity {
        container_id: id.to_owned(),
        container_name: names.container.clone(),
        service_name: names.service.clone(),
        runtime: DOCKER_RUNTIME,
    };
    let mut kept = Vec::new();
    let mut counts = DockerCounts::default();
    for line in lines {
        match docker_event(line, &identity) {
            Ok(Outcome::Event(event)) => {
                let json = to_json(&stamp_host(*event, host))?;
                if json.len() > line_limit {
                    counts.oversized += 1;
                } else {
                    kept.push(json);
                }
            }
            Err(DockerFault::TooLong) => counts.too_long += 1,
            Ok(Outcome::Unknown(_)) | Err(_) => counts.unparsed += 1,
        }
    }
    Ok((kept, counts))
}


/// Names a container whose log is not the one its cursor describes, before any store replaces that cursor; the id is validated hexadecimal, a name is never logged.
pub fn warn_replaced(id: &str, seen: &FollowCounts) {
    let (rotated_while_down, truncated) = (seen.rotated_while_down, seen.eve_truncated);
    if rotated_while_down + truncated > 0 {
        let container: String = id.chars().take(DOCKER_SHORT_ID_CHARS).collect();
        tracing::warn!(container, rotated_while_down, truncated, "docker log replaced, unread lines may be lost");
    }
}


/// Opens a container's log at its first round or after it was released: the saved cursor when the bytes it fingerprints are there, else from the start. A refusal is counted, never fatal.
pub fn open_follower(
    env: &DockerEnv,
    base: &str,
    limits: &Limits,
    id: &str,
    dir: Arc<OwnedFd>,
) -> Result<(Option<DockerFollowed>, DockerCounts), SourceError> {
    let fd = state_fd(env)?;
    let names = cursor_names(base, id);
    let (saved, unreadable) = match load_state(&fd, &names.name) {
        Ok(cursor) => (cursor, 0),
        Err(_) => {
            tracing::warn!("docker cursor refused, reading from the start");
            (None, 1)
        }
    };
    let absent = saved.is_none() && unreadable == 0;
    let path = log_path(&dir, id);
    let (resumed, replaced) = match resume(&path, saved.as_ref(), limits) {
        Err(NdrError::CursorInvalid) => (resume(&path, None, limits), 1),
        other => (other, 0),
    };
    let (followed_names, name_counts) = (env.read_names)(&dir, id);
    let start = DockerCounts {
        cursor_invalid: unreadable + replaced,
        ..name_counts
    };
    let judged = resumed.and_then(|(follower, seen)| judge_log(&follower.file, &path).map(|()| (follower, seen)));
    Ok(match judged {
        Ok((follower, seen)) => {
            warn_replaced(id, &seen);
            let unused = unreadable + replaced + seen.rotated_while_down + seen.eve_truncated;
            let stored = if absent { NO_CURSOR } else { stored_after_open(&follower, unused) };
            (
                Some(DockerFollowed {
                    follower,
                    dir,
                    idle_rounds: 0,
                    names: followed_names,
                    stored,
                }),
                DockerCounts {
                    rotated_while_down: seen.rotated_while_down,
                    truncated: seen.eve_truncated,
                    ..start
                },
            )
        }
        Err(NdrError::EveMissing) => (None, DockerCounts { no_log: 1, ..start }),
        Err(error) => {
            tracing::debug!(%error, "docker log refused");
            (None, DockerCounts { open_refused: 1, ..start })
        }
    })
}


/// Stores a container's cursor through the held state directory; a failure is counted and logged, a restart replays from the older cursor.
pub fn store_cursor(env: &DockerEnv, base: &str, id: &str, follower: &Follower) -> Result<u64, SourceError> {
    let fd = state_fd(env)?;
    let names = cursor_names(base, id);
    let stored = cursor_of(follower)
        .map_err(NdrError::State)
        .and_then(|cursor| store_state(&fd, &names.temporary, &names.name, &cursor));
    Ok(u64::from(
        stored.inspect_err(|error| tracing::warn!(%error, "docker cursor not stored")).is_err(),
    ))
}


/// The state of a container before a round's first tick.
pub fn progress_at(followed: &DockerFollowed) -> DockerProgress {
    DockerProgress {
        follower: followed.follower.clone(),
        counts: DockerCounts::default(),
        moved: false,
        done: false,
        full: false,
        stored: followed.stored,
    }
}


/// Stores the cursor of the follower when its position is not the one last stored; a failure is counted and the stored position stays, so the next store retries.
pub fn store_position(env: &DockerEnv, base: &str, id: &str, progress: DockerProgress) -> Result<DockerProgress, SourceError> {
    let here = position(&progress.follower);
    if here == progress.stored {
        Ok(progress)
    } else {
        let failed = (env.store)(env, base, id, &progress.follower)?;
        Ok(DockerProgress {
            counts: DockerCounts {
                cursor_failed: progress.counts.cursor_failed + failed,
                ..progress.counts
            },
            stored: if failed == 0 { here } else { progress.stored },
            ..progress
        })
    }
}


/// Stores the cursor of every container that has none, before any line is read, so a crash in the first round leaves a trace of the log; one that fails becomes `UNSTORED` and is retried at the end of the round.
pub fn record_new(
    env: &DockerEnv,
    base: &str,
    followers: BTreeMap<String, DockerFollowed>,
) -> Result<(BTreeMap<String, DockerFollowed>, DockerCounts), SourceError> {
    followers
        .into_iter()
        .try_fold((BTreeMap::new(), DockerCounts::default()), |(mut recorded, counts), (id, followed)| {
            let (stored, seen) = if followed.stored == NO_CURSOR {
                let unrecorded = DockerProgress {
                    stored: UNSTORED,
                    ..progress_at(&followed)
                };
                let progress = store_position(env, base, &id, unrecorded)?;
                (progress.stored, progress.counts)
            } else {
                (followed.stored, DockerCounts::default())
            };
            recorded.insert(id, DockerFollowed { stored, ..followed });
            Ok((recorded, add_counts(counts, seen)))
        })
}


/// One tick's lines mapped and appended under the cap. A tick always fits an empty share (`tick_lines`), so a full spool leaves the follower where it was (the next round reads the tick again); lines that could never fit even an empty share (`over_cap`) are passed and counted.
pub fn commit(
    env: &DockerEnv,
    id: &str,
    names: &DockerNames,
    cap: u64,
    state: DockerProgress,
    ticked: Ticked,
) -> Result<DockerProgress, SourceError> {
    let (chunk, found) = classify(&ticked.lines, id, names, env.line_limit, env.host.as_deref())?;
    let advanced = position(&state.follower) != position(&ticked.follower);
    let over = chunk.iter().map(|line| line.len() as u64 + 1).sum::<u64>() > cap;
    let written = !over && (chunk.is_empty() || append_lane(&env.lock, &env.spool, &env.sending, &DOCKER_LANE, cap, &chunk)?);
    if written || over {
        let lines = chunk.len() as u64;
        let this_tick = DockerCounts {
            spooled: if written { lines } else { 0 },
            over_cap: if over { lines } else { 0 },
            ..add_counts(found, follow_counts(&ticked.counts))
        };
        Ok(DockerProgress {
            follower: ticked.follower,
            counts: add_counts(state.counts, this_tick),
            moved: state.moved || advanced,
            done: !advanced,
            full: false,
            stored: state.stored,
        })
    } else {
        Ok(DockerProgress {
            counts: DockerCounts {
                spool_full: state.counts.spool_full + 1,
                ..state.counts
            },
            done: true,
            full: true,
            ..state
        })
    }
}


/// One tick: a failed read ends the round for this container with the follower unchanged, counted and logged.
pub fn tick(
    env: &DockerEnv,
    followed: &DockerFollowed,
    id: &str,
    cap: u64,
    limits: &Limits,
    state: DockerProgress,
) -> Result<DockerProgress, SourceError> {
    let path = log_path(&followed.dir, id);
    match follow_tick_with(&path, &state.follower, limits, open_docker_log) {
        Ok(ticked) => commit(env, id, &followed.names, cap, state, ticked),
        Err(error) => {
            tracing::warn!(%error, "docker log not read");
            Ok(DockerProgress {
                counts: DockerCounts {
                    read_failed: state.counts.read_failed + 1,
                    ..state.counts
                },
                done: true,
                ..state
            })
        }
    }
}


/// One tick, then a store at once when it is the first to leave the start of a file whose cursor, at offset 0, has no fingerprint: Docker's rotation gives inode numbers back.
pub fn tick_marked(
    env: &DockerEnv,
    base: &str,
    followed: &DockerFollowed,
    id: &str,
    cap: u64,
    limits: &Limits,
    state: DockerProgress,
) -> Result<DockerProgress, SourceError> {
    let (_, stored_offset, _) = state.stored;
    let unmarked = state.follower.offset == 0 && stored_offset == 0 && state.stored != NO_CURSOR;
    let ticked = tick(env, followed, id, cap, limits, state)?;
    if unmarked && ticked.follower.offset > 0 {
        store_position(env, base, id, ticked)
    } else {
        Ok(ticked)
    }
}


/// The idle rounds after a round: reset by growth, kept by a full spool (nothing was read), else one more.
pub fn idle_after(before: u32, moved: bool, full: bool) -> u32 {
    if moved {
        0
    } else if full {
        before
    } else {
        before + 1
    }
}


/// Reads one container for its share of the round, then stores its cursor once unless it is the one already stored.
pub fn drain_one(
    env: &DockerEnv,
    base: &str,
    id: &str,
    cap: u64,
    budgets: &[usize],
    followed: DockerFollowed,
) -> Result<(DockerFollowed, DockerCounts, bool), SourceError> {
    let drained = budgets.iter().try_fold(progress_at(&followed), |state, budget| {
        if state.done {
            Ok(state)
        } else {
            tick_marked(env, base, &followed, id, cap, &docker_limits(*budget), state)
        }
    })?;
    let end = store_position(env, base, id, drained)?;
    let idle_rounds = idle_after(followed.idle_rounds, end.moved, end.full);
    Ok((
        DockerFollowed {
            follower: end.follower,
            idle_rounds,
            stored: end.stored,
            ..followed
        },
        end.counts,
        end.full,
    ))
}


/// Judges the next container by the names read just before its lines: one left out is parked at the end of its log, any other is drained unless the spool share is already full.
pub fn drain_next(env: &DockerEnv, plan: &RoundPlan, before: DrainState, entry: (String, DockerFollowed)) -> Result<DrainState, SourceError> {
    let (id, held) = entry;
    let (names, read, out) = judge_followed(env, plan.settings, plan.place, &id, &held);
    let followed = DockerFollowed { names, ..held };
    let mut state = DrainState {
        counts: add_counts(before.counts, read),
        ..before
    };
    match out {
        Some(reason) => {
            let (cursor, seen) = park(env, plan.base, &id, &followed.dir, None)?;
            state.counts = add_counts(state.counts, add_counts(count_out(reason), seen));
            state.unnamed.extend((reason == LeftOut::Unnamed).then(|| id.clone()));
            state.parked.extend(cursor.map(|stored| (id, stored)));
        }
        None if state.full => {
            state.followers.insert(id, followed);
        }
        None => {
            let (drained, counts, full) = drain_one(env, plan.base, &id, plan.cap, plan.budgets, followed)?;
            state.counts = add_counts(state.counts, counts);
            state.full = full;
            state.followers.insert(id, drained);
        }
    }
    Ok(state)
}


/// The containers that wait for a slot, oldest directory first so a flood never starves the first ones.
pub fn newcomers<'found>(found: &'found [DockerFound], followers: &BTreeMap<String, DockerFollowed>) -> Vec<&'found DockerFound> {
    let mut waiting: Vec<&DockerFound> = found.iter().filter(|container| !followers.contains_key(&container.id)).collect();
    waiting.sort_by(|first, second| (first.modified, &first.id).cmp(&(second.modified, &second.id)));
    waiting
}


/// Frees the slots a waiting container needs by releasing followers that have not grown for `DOCKER_IDLE_RELEASE_ROUNDS`; a follower that is growing is never evicted.
pub fn release_idle(followers: BTreeMap<String, DockerFollowed>, deficit: usize) -> BTreeMap<String, DockerFollowed> {
    let idle: Vec<String> = followers
        .iter()
        .filter(|(_, followed)| followed.idle_rounds >= DOCKER_IDLE_RELEASE_ROUNDS)
        .map(|(id, _)| id.clone())
        .take(deficit)
        .collect();
    followers.into_iter().filter(|(id, _)| !idle.contains(id)).collect()
}


/// Opens the directory of a container the scan accepted once more; `None` when it is gone or no longer trusted.
pub fn open_found(parent: Option<&OwnedFd>, container: &DockerFound) -> Option<Arc<OwnedFd>> {
    parent
        .and_then(|handle| judge_dir(handle, container.device, geteuid().as_raw(), &container.id))
        .map(|(handle, _)| Arc::new(handle))
}


/// Opens the waiting containers that fit under `max_files`; the rest are counted `files_over_cap`.
pub fn admit(
    env: &DockerEnv,
    base: &str,
    limits: &Limits,
    settings: &DockerLogsSettings,
    found: &[DockerFound],
    parent: Option<&OwnedFd>,
    followers: BTreeMap<String, DockerFollowed>,
) -> Result<(BTreeMap<String, DockerFollowed>, DockerCounts), SourceError> {
    let waiting = newcomers(found, &followers);
    let capacity = usize::try_from(settings.max_files).unwrap_or(usize::MAX);
    let deficit = waiting.len().saturating_sub(capacity.saturating_sub(followers.len()));
    let kept = release_idle(followers, deficit);
    let room = capacity.saturating_sub(kept.len());
    let over = waiting.len().saturating_sub(room);
    waiting.iter().take(room).try_fold(
        (
            kept,
            DockerCounts {
                files_over_cap: over as u64,
                ..DockerCounts::default()
            },
        ),
        |(mut followers_now, counts), container| {
            let (opened, seen) = match open_found(parent, container) {
                Some(dir) => open_follower(env, base, limits, &container.id, dir)?,
                None => (
                    None,
                    DockerCounts {
                        open_refused: 1,
                        ..DockerCounts::default()
                    },
                ),
            };
            if let Some(followed) = opened {
                followers_now.insert(container.id.clone(), followed);
            }
            Ok((followers_now, add_counts(counts, seen)))
        },
    )
}


/// The container ids that have a cursor file in the state directory, at most `MAX_STATE_ENTRIES` entries read.
pub fn cursor_ids(env: &DockerEnv, base: &str) -> Result<(BTreeSet<String>, u64), SourceError> {
    let fd = state_fd(env)?;
    let (names, truncated) = list_names(&fd, MAX_STATE_ENTRIES)?;
    let prefix = format!("{base}.");
    let ids = names
        .iter()
        .flatten()
        .filter_map(|name| name.strip_prefix(&prefix))
        .filter(|id| is_container_id(id))
        .map(str::to_owned)
        .collect();
    Ok((ids, u64::from(truncated)))
}


/// Removes a vanished container's cursor file and any temporary file; a failure other than absence is counted.
pub fn drop_cursor(env: &DockerEnv, base: &str, id: &str) -> Result<u64, SourceError> {
    let fd = state_fd(env)?;
    let names = cursor_names(base, id);
    let failed = [names.name, names.temporary]
        .iter()
        .filter(|name| match unlinkat(&fd, name.as_str(), AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => false,
            Err(error) => {
                tracing::warn!(%error, "docker cursor not removed");
                true
            }
        })
        .count();
    Ok(failed as u64)
}


/// Ages the cursor files of containers that are neither on disk nor followed: each round one more, removed at `CURSOR_GRACE_ROUNDS`.
pub fn age_cursors(
    env: &DockerEnv,
    base: &str,
    present: &BTreeSet<String>,
    followers: &BTreeMap<String, DockerFollowed>,
    before: &BTreeMap<String, u32>,
) -> Result<(BTreeMap<String, u32>, DockerCounts), SourceError> {
    let (listed, truncated) = cursor_ids(env, base)?;
    let aged: BTreeMap<String, u32> = listed
        .into_iter()
        .filter(|id| !present.contains(id) && !followers.contains_key(id))
        .map(|id| {
            let rounds = before.get(&id).map_or(1, |seen| seen + 1);
            (id, rounds)
        })
        .collect();
    let (due, waiting): (Vec<_>, Vec<_>) = aged.into_iter().partition(|(_, rounds)| *rounds >= CURSOR_GRACE_ROUNDS);
    let failed = due
        .iter()
        .try_fold(0, |sum, (id, _)| drop_cursor(env, base, id).map(|failures| sum + failures))?;
    Ok((
        waiting.into_iter().collect(),
        DockerCounts {
            scan_truncated: truncated,
            cursors_dropped: due.len() as u64 - failed.min(due.len() as u64),
            cursor_failed: failed,
            ..DockerCounts::default()
        },
    ))
}


/// What a first round starts from.
pub fn nothing_held(containers_dir: &Path) -> DockerHeld {
    DockerHeld {
        containers_dir: containers_dir.to_path_buf(),
        rounds: 0,
        followers: BTreeMap::new(),
        gone: BTreeMap::new(),
        parked: BTreeMap::new(),
        unnamed_rounds: 0,
        unnamed: BTreeMap::new(),
    }
}


/// One round on the thread that runs it: the scan, the containers left out (their cursors moved to the end), the followers (held, or opened from their saved cursors), a cursor for each new one, a fair share of ticks for each starting from a rotating follower, then the cursors of vanished containers aged.
pub fn docker_round(env: &DockerEnv, settings: &DockerLogsSettings, cap: u64, held: Option<DockerHeld>) -> Result<DockerRound, SourceError> {
    let open_limits = docker_limits(1);
    validate_limits(&open_limits)?;
    let base = cursor_base(env)?;
    let (found, scanned, parent) = scan_dir(settings, geteuid().as_raw());
    let place = DockerPlace {
        parent,
        missing: scanned.dir_missing > 0,
    };
    let prior = held
        .filter(|kept| kept.containers_dir == settings.containers_dir)
        .unwrap_or_else(|| nothing_held(&settings.containers_dir));
    let present: BTreeSet<String> = found.iter().map(|container| container.id.clone()).collect();
    let sorted = sort_waiting(env.read_names, settings, found, place.parent.as_ref(), &prior.followers);
    let (parked, parking) = park_waiting(env, &base, settings, place.parent.as_ref(), &sorted.out, prior.rounds, prior.parked)?;
    let (admitted, opened) = admit(env, &base, &open_limits, settings, &sorted.shown, place.parent.as_ref(), prior.followers)?;
    let (followers, recorded) = record_new(env, &base, admitted)?;
    let share = share_lines(settings, followers.len());
    let budgets = tick_budgets(share, tick_lines(cap, env.line_limit, share));
    let mut entries: Vec<(String, DockerFollowed)> = followers.into_iter().collect();
    let busy = !entries.is_empty() || !sorted.out.is_empty();
    let start = first_follower(prior.rounds, entries.len());
    entries.rotate_left(start);
    let begun = [scanned, sorted.counts, parking, opened, recorded]
        .into_iter()
        .fold(DockerCounts::default(), add_counts);
    let plan = RoundPlan {
        base: &base,
        settings,
        place: &place,
        cap,
        budgets: &budgets,
    };
    let drained = entries.into_iter().try_fold(
        DrainState {
            followers: BTreeMap::new(),
            parked,
            unnamed: sorted.unnamed,
            counts: begun,
            full: false,
        },
        |state, entry| drain_next(env, &plan, state, entry),
    )?;
    let staying: BTreeMap<String, DockerFollowed> = drained.followers.into_iter().filter(|(id, _)| present.contains(id)).collect();
    let (gone, aged) = age_cursors(env, &base, &present, &staying, &prior.gone)?;
    let counts = add_counts(drained.counts, aged);
    let unnamed_rounds = if counts.excluded_unnamed > 0 {
        prior.unnamed_rounds.saturating_add(1)
    } else {
        0
    };
    Ok(DockerRound {
        counts,
        held: DockerHeld {
            containers_dir: settings.containers_dir.clone(),
            rounds: prior.rounds.saturating_add(u64::from(busy)),
            followers: staying,
            gone,
            parked: drained.parked,
            unnamed_rounds,
            unnamed: count_unnamed(drained.unnamed, &prior.unnamed),
        },
    })
}


/// The counts of a round that lost something as warnings with numbers only (names unread are told by `warn_unnamed` when they leave a container out), and the totals as one info line.
pub fn log_counts(counts: &DockerCounts) {
    let lost = counts.unparsed
        + counts.too_long
        + counts.malformed
        + counts.oversized
        + counts.over_cap
        + counts.spool_full
        + counts.open_refused
        + counts.cursor_invalid
        + counts.cursor_failed
        + counts.successors_refused
        + counts.successors_missed
        + counts.read_failed
        + counts.dir_refused
        + counts.files_over_cap
        + counts.scan_truncated;
    if counts.rotated_unread_bytes > 0 || counts.missed_bytes > 0 {
        let (rotated_unread_bytes, missed_bytes) = (counts.rotated_unread_bytes, counts.missed_bytes);
        tracing::warn!(rotated_unread_bytes, missed_bytes, "docker logs lost, bytes never read");
    }
    let (rotated_while_down, truncated) = (counts.rotated_while_down, counts.truncated);
    if rotated_while_down + truncated > 0 {
        tracing::warn!(rotated_while_down, truncated, "docker logs replaced, unread lines may be lost");
    }
    if lost > 0 {
        let (unparsed, too_long, malformed, oversized, over_cap, spool_full) = (
            counts.unparsed,
            counts.too_long,
            counts.malformed,
            counts.oversized,
            counts.over_cap,
            counts.spool_full,
        );
        let (dir_refused, files_over_cap, scan_truncated, open_refused) =
            (counts.dir_refused, counts.files_over_cap, counts.scan_truncated, counts.open_refused);
        let (cursor_failed, successors_refused, successors_missed, read_failed) = (
            counts.cursor_failed,
            counts.successors_refused,
            counts.successors_missed,
            counts.read_failed,
        );
        tracing::warn!(unparsed, too_long, malformed, oversized, over_cap, spool_full, "docker round lost lines");
        tracing::warn!(dir_refused, files_over_cap, scan_truncated, open_refused, "docker refusals");
        tracing::warn!(cursor_failed, successors_refused, successors_missed, read_failed, "docker round faults");
    }
    let named = counts.names_unreadable + counts.names_too_big + counts.names_bad_json + counts.names_mismatch;
    if counts.excluded_unnamed == 0 && named + counts.names_too_many_labels + counts.names_refused > 0 {
        let (unreadable, too_big, bad_json) = (counts.names_unreadable, counts.names_too_big, counts.names_bad_json);
        let (mismatch, too_many_labels, refused) = (counts.names_mismatch, counts.names_too_many_labels, counts.names_refused);
        tracing::warn!(unreadable, too_big, bad_json, "docker names unread");
        tracing::warn!(mismatch, too_many_labels, refused, "docker names refused");
    }
    let (spooled, no_log, dropped) = (counts.spooled, counts.no_log, counts.cursors_dropped);
    let (excluded, excluded_unnamed) = (counts.excluded, counts.excluded_unnamed);
    if spooled + no_log + excluded + excluded_unnamed + dropped > 0 {
        tracing::info!(spooled, no_log, excluded, excluded_unnamed, dropped, "docker round totals");
    }
}


/// Runs `max_runs` rounds, one settings snapshot each; a disabled round reads nothing and releases every follower (the cursors stay); a failing spool write ends the agent. Returns the lines spooled.
pub async fn run_docker(
    docker: &SharedDocker,
    source: &SharedSource,
    env: &DockerEnv,
    max_runs: u64,
    pause: &PauseFn,
    monotonic: &ClockFn,
) -> Result<u64, SourceError> {
    let mut spooled = 0;
    let mut held: Option<DockerHeld> = None;
    for _ in 0..max_runs {
        let (settings, source_settings) = (docker.load_full(), source.load_full());
        let started = monotonic();
        let taken = held.take().filter(|_| settings.enabled);
        if settings.enabled {
            let (round_env, round_settings, cap) = (env.clone(), Arc::clone(&settings), docker_spool_cap(&source_settings));
            let round = on_thread(env.spawn, DOCKER_SITE, DOCKER_THREAD, move || {
                docker_round(&round_env, &round_settings, cap, taken)
            })
            .await
            .inspect_err(|error| tracing::warn!(%error, "docker round not started"))
            .ok()
            .transpose()
            .inspect_err(|error| tracing::error!(%error, "docker events not spooled, the agent stops"))?;
            round.iter().for_each(|done| {
                log_counts(&done.counts);
                warn_unnamed(done.held.unnamed_rounds, joined_unnamed(&done.held.unnamed), &done.counts);
            });
            spooled += round.iter().map(|done| done.counts.spooled).sum::<u64>();
            held = round.map(|done| done.held);
        }
        pause(Duration::from_secs(docker_pause(&settings, monotonic().saturating_sub(started)))).await;
    }
    Ok(spooled)
}
