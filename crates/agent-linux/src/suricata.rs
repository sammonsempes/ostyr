use crate::blocking::{on_thread, SURICATA_SITE, SURICATA_THREAD};
use crate::error::SourceError;
use crate::model::{SourceSettings, SuricataCounts, SuricataEnv, SuricataHeld, SuricataRound, SuricataSettings};
use crate::spool::append_within;
use crate::types::{SharedSource, SharedSuricata};
use agent_channel::types::{ClockFn, PauseFn};
use core_export::ecs::{to_json, EcsEvent, HostFields};
use ecs_normalise::convert::Outcome;
use ecs_normalise::suricata::parse_eve;
use ndr::error::NdrError;
use ndr::follow::{cursor_of, follow_tick_with, load_state, open_eve, resume, store_state};
use ndr::model::{FollowCounts, Follower, Limits, Ticked};
use ndr::scan::validate_limits;
use rustix::io::Errno;
use rustix::process::geteuid;
use std::fs::File;
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;


/// The one dataset spooled: the alerts, as `ecs-normalise` names them.
pub const ALERT_DATASET: &str = "suricata.alert";


pub const ANOMALY_KIND: &str = "suricata:anomaly";


pub const DROP_KIND: &str = "suricata:drop";


/// The cursor lives in the state directory under the name of `cursor_file`; its temporary file adds this suffix.
pub const SURICATA_TEMPORARY_SUFFIX: &str = ".tmp";


pub const SURICATA_CURSOR_SUFFIX: &str = ".suricata-cursor";


/// Lines read by one follower tick: a round of many lines is a series of ticks, each appended on its own and the cursor stored once at the end of the round, so memory stays at this many bounded lines.
pub const SURICATA_TICK_LINES: usize = 500;


/// A line over this size is refused before it is buffered (the follower skips it by chunks of 64 KiB).
pub const SURICATA_LINE_BYTES: usize = 65_536;


/// The EVE producer may keep at most `max_spool_bytes / SURICATA_SPOOL_DIVISOR` pending, like the journal's share.
pub const SURICATA_SPOOL_DIVISOR: u64 = 16;


/// A round that finds the source disabled looks again after this many seconds, so turning it on never waits for the interval.
pub const SURICATA_DISABLED_RECHECK_SECONDS: u64 = 60;


/// The position no follower has: a cursor that was refused or replaced is stored again at the end of the first round, a missing one at the open.
pub const UNSTORED: (u64, u64, u64) = (u64::MAX, u64::MAX, u64::MAX);


/// The file name of the cursor in the state directory and the one of its temporary file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StateNames {
    pub name: String,
    pub temporary: String,
}


/// The follower between two ticks of a round, the counts so far, whether the round is over and the position last written to the cursor file.
#[derive(Debug)]
pub struct SuricataProgress {
    pub follower: Follower,
    pub counts: SuricataCounts,
    pub done: bool,
    pub stored: (u64, u64, u64),
}


/// A follower opened or kept, with the position its cursor file holds.
#[derive(Debug)]
pub struct Opened {
    pub follower: Follower,
    pub stored: (u64, u64, u64),
}


/// The follower bounds: ticks of `lines` lines, lines of at most `SURICATA_LINE_BYTES`.
pub fn eve_limits(lines: usize) -> Limits {
    Limits {
        max_lines_per_tick: lines,
        max_line_bytes: SURICATA_LINE_BYTES,
        ..Limits::default()
    }
}


/// The lines of one tick: as many spool lines of at most `line_limit` bytes as fit an empty share of `cap` bytes, at most `share` and `SURICATA_TICK_LINES`, never fewer than one.
pub fn tick_lines(cap: u64, line_limit: usize, share: usize) -> usize {
    let fitting = usize::try_from(cap / (line_limit as u64 + 1)).unwrap_or(usize::MAX);
    fitting.min(share).clamp(1, SURICATA_TICK_LINES)
}


/// The agent's own uid and root are the only owners of an EVE file it follows.
pub fn owner_trusted(owner: u32, effective: u32) -> bool {
    owner == 0 || owner == effective
}


/// Judges the owner on the open handle; a foreign owner is a permission refusal that carries no text.
pub fn check_owner(file: &File, effective: u32) -> Result<(), NdrError> {
    let owner = file.metadata()?.uid();
    if owner_trusted(owner, effective) {
        Ok(())
    } else {
        Err(NdrError::Eve(io::Error::from(Errno::ACCESS)))
    }
}


/// The open of the path the follower uses for every successor: ndr's `open_eve` (no symlink, regular file, one link), then the owner.
pub fn open_owned_eve(path: &Path) -> Result<Option<File>, NdrError> {
    open_eve(path).and_then(|found| found.map(|file| check_owner(&file, geteuid().as_raw()).map(|()| file)).transpose())
}


/// The names of the cursor files in the state directory.
pub fn state_names(env: &SuricataEnv) -> Result<StateNames, SourceError> {
    let name = env
        .cursor_file
        .file_name()
        .and_then(|leaf| leaf.to_str())
        .ok_or_else(|| SourceError::Cursor(env.cursor_file.clone()))?;
    Ok(StateNames {
        name: name.to_owned(),
        temporary: format!("{name}{SURICATA_TEMPORARY_SUFFIX}"),
    })
}


/// The held state directory as a descriptor ndr can use.
pub fn state_fd(env: &SuricataEnv) -> Result<OwnedFd, SourceError> {
    Ok(OwnedFd::from(env.state.handle.try_clone()?))
}


/// The sum of two sets of counts.
pub fn add_counts(first: SuricataCounts, second: SuricataCounts) -> SuricataCounts {
    SuricataCounts {
        spooled: first.spooled + second.spooled,
        skipped_anomaly: first.skipped_anomaly + second.skipped_anomaly,
        skipped_drop: first.skipped_drop + second.skipped_drop,
        skipped_other: first.skipped_other + second.skipped_other,
        unparsed: first.unparsed + second.unparsed,
        malformed: first.malformed + second.malformed,
        oversized: first.oversized + second.oversized,
        over_cap: first.over_cap + second.over_cap,
        spool_full: first.spool_full + second.spool_full,
        open_refused: first.open_refused + second.open_refused,
        missing: first.missing + second.missing,
        cursor_invalid: first.cursor_invalid + second.cursor_invalid,
        cursor_failed: first.cursor_failed + second.cursor_failed,
        rotations: first.rotations + second.rotations,
        truncated: first.truncated + second.truncated,
        rotated_while_down: first.rotated_while_down + second.rotated_while_down,
        successors_refused: first.successors_refused + second.successors_refused,
        successors_missed: first.successors_missed + second.successors_missed,
        rotated_unread_bytes: first.rotated_unread_bytes + second.rotated_unread_bytes,
        missed_bytes: first.missed_bytes + second.missed_bytes,
        read_failed: first.read_failed + second.read_failed,
    }
}


/// What the follower saw besides lines, as source counts.
pub fn follow_counts(counts: &FollowCounts) -> SuricataCounts {
    SuricataCounts {
        malformed: counts.malformed,
        truncated: counts.eve_truncated,
        rotated_while_down: counts.rotated_while_down,
        rotations: counts.rotations,
        successors_refused: counts.successors_refused,
        successors_missed: counts.successors_missed,
        rotated_unread_bytes: counts.rotated_unread_bytes,
        missed_bytes: counts.missed_bytes,
        ..SuricataCounts::default()
    }
}


/// Counts a line the mapper does not turn into an event, by the kind it names; every kind but the two named ones is `skipped_other`.
pub fn note_skipped(counts: &mut SuricataCounts, kind: &str) {
    match kind {
        ANOMALY_KIND => counts.skipped_anomaly += 1,
        DROP_KIND => counts.skipped_drop += 1,
        _ => counts.skipped_other += 1,
    }
}


/// Sets `host.name` and `host.hostname` (agent-asserted) like the other sources; nothing when the host name is unknown.
pub fn stamp_host(event: EcsEvent, host: Option<&str>) -> EcsEvent {
    match host {
        Some(name) => EcsEvent {
            host: Some(HostFields {
                name: Some(name.to_owned()),
                hostname: Some(name.to_owned()),
                ..HostFields::default()
            }),
            ..event
        },
        None => event,
    }
}


/// Maps each line: an alert becomes one spool line, every other type is counted skipped, a line the mapper refuses is counted alone.
pub fn classify(lines: &[String], line_limit: usize, host: Option<&str>) -> Result<(Vec<String>, SuricataCounts), SourceError> {
    let mut kept = Vec::new();
    let mut counts = SuricataCounts::default();
    for line in lines {
        match parse_eve(line) {
            Ok(Outcome::Event(event)) if event.event.dataset.as_deref() == Some(ALERT_DATASET) => {
                let json = to_json(&stamp_host(*event, host))?;
                if json.len() > line_limit {
                    counts.oversized += 1;
                } else {
                    kept.push(json);
                }
            }
            Ok(Outcome::Event(_)) => counts.skipped_other += 1,
            Ok(Outcome::Unknown(kind)) => note_skipped(&mut counts, &kind),
            Err(_) => counts.unparsed += 1,
        }
    }
    Ok((kept, counts))
}


/// The place a follower has reached: file identity, offset and the bytes of an over-long line skipped so far.
pub fn position(follower: &Follower) -> (u64, u64, u64) {
    (follower.inode, follower.offset, follower.skip)
}


/// The most this source may keep pending in the spool.
pub fn suricata_spool_cap(settings: &SourceSettings) -> u64 {
    settings.max_spool_bytes / SURICATA_SPOOL_DIVISOR
}


/// A pause after a round: the recheck when disabled, else the interval minus the time the round took.
pub fn suricata_pause(settings: &SuricataSettings, elapsed: u64) -> u64 {
    if settings.enabled {
        settings.interval_seconds.saturating_sub(elapsed)
    } else {
        SURICATA_DISABLED_RECHECK_SECONDS
    }
}


/// The position the cursor file holds after an open: the follower's own when the cursor was used as is (`unused` is 0), else `UNSTORED`.
pub fn stored_after_open(follower: &Follower, unused: u64) -> (u64, u64, u64) {
    if unused > 0 {
        UNSTORED
    } else {
        position(follower)
    }
}


/// Opens the file at the first round, or after the path setting changed: the saved cursor when the bytes it fingerprints are there, else from the start. With no cursor file the cursor is stored before any line is read, so a crash in the first round leaves a trace of the file. A refusal is counted, never fatal.
pub fn open_followed(
    env: &SuricataEnv,
    settings: &SuricataSettings,
    limits: &Limits,
    names: &StateNames,
) -> Result<(Option<Opened>, SuricataCounts), SourceError> {
    let fd = state_fd(env)?;
    let (absent, saved, unreadable) = match load_state(&fd, &names.name) {
        Ok(found) => (found.is_none(), found, 0),
        Err(_) => {
            tracing::warn!("eve cursor refused, reading from the start");
            (false, None, 1)
        }
    };
    let (resumed, replaced) = match resume(&settings.eve_path, saved.as_ref(), limits) {
        Err(NdrError::CursorInvalid) => (resume(&settings.eve_path, None, limits), 1),
        other => (other, 0),
    };
    let base = SuricataCounts {
        cursor_invalid: unreadable + replaced,
        ..SuricataCounts::default()
    };
    let judged = resumed.and_then(|(follower, seen)| check_owner(&follower.file, geteuid().as_raw()).map(|()| (follower, seen)));
    Ok(match judged {
        Ok((follower, seen)) => {
            let unused = u64::from(absent) + unreadable + replaced + seen.rotated_while_down + seen.eve_truncated;
            let placed = SuricataProgress {
                stored: stored_after_open(&follower, unused),
                follower,
                counts: SuricataCounts {
                    rotated_while_down: seen.rotated_while_down,
                    truncated: seen.eve_truncated,
                    ..base
                },
                done: false,
            };
            let opened = if absent { store_position(env, names, placed)? } else { placed };
            (
                Some(Opened {
                    follower: opened.follower,
                    stored: opened.stored,
                }),
                opened.counts,
            )
        }
        Err(NdrError::EveMissing) => (None, SuricataCounts { missing: 1, ..base }),
        Err(error) => {
            tracing::debug!(%error, "eve file refused");
            (None, SuricataCounts { open_refused: 1, ..base })
        }
    })
}


/// The follower of this round: the held one while the path setting is unchanged, else a fresh open.
pub fn attach(
    env: &SuricataEnv,
    settings: &SuricataSettings,
    limits: &Limits,
    names: &StateNames,
    held: Option<SuricataHeld>,
) -> Result<(Option<Opened>, SuricataCounts), SourceError> {
    match held.filter(|kept| kept.path == settings.eve_path) {
        Some(kept) => Ok((
            Some(Opened {
                follower: kept.follower,
                stored: kept.stored,
            }),
            SuricataCounts::default(),
        )),
        None => open_followed(env, settings, limits, names),
    }
}


/// Stores the cursor of a follower through the held state directory; a failure is counted and logged, the follower keeps going and a restart replays from the older cursor.
pub fn store_cursor(env: &SuricataEnv, names: &StateNames, follower: &Follower) -> Result<u64, SourceError> {
    let fd = state_fd(env)?;
    let stored = cursor_of(follower)
        .map_err(NdrError::State)
        .and_then(|cursor| store_state(&fd, &names.temporary, &names.name, &cursor));
    Ok(u64::from(
        stored.inspect_err(|error| tracing::warn!(%error, "eve cursor not stored")).is_err(),
    ))
}


/// One tick's lines mapped and appended under the cap; a full spool leaves the follower where it was (nothing of the tick is counted, the next round reads it again); a line that could never fit even an empty share (`over_cap`) is passed and counted. The cursor is stored here only when the follower switched to another file; every other tick leaves it to the end of the round.
pub fn commit(env: &SuricataEnv, names: &StateNames, cap: u64, state: SuricataProgress, ticked: Ticked) -> Result<SuricataProgress, SourceError> {
    let (chunk, found) = classify(&ticked.lines, env.line_limit, env.host.as_deref())?;
    let moved = position(&state.follower) != position(&ticked.follower);
    let over = chunk.iter().map(|line| line.len() as u64 + 1).sum::<u64>() > cap;
    let written = !over && (chunk.is_empty() || append_within(&env.lock, &env.spool, &env.sending, cap, &chunk)?);
    if written || over {
        let lines = chunk.len() as u64;
        let this_tick = SuricataCounts {
            spooled: if written { lines } else { 0 },
            over_cap: if over { lines } else { 0 },
            ..add_counts(found, follow_counts(&ticked.counts))
        };
        let progress = SuricataProgress {
            follower: ticked.follower,
            counts: add_counts(state.counts, this_tick),
            done: !moved,
            stored: state.stored,
        };
        if state.follower.inode == progress.follower.inode {
            Ok(progress)
        } else {
            store_position(env, names, progress)
        }
    } else {
        Ok(SuricataProgress {
            counts: SuricataCounts {
                spool_full: state.counts.spool_full + 1,
                ..state.counts
            },
            done: true,
            ..state
        })
    }
}


/// Stores the cursor of the follower when its position is not the one last stored; a failure is counted and the stored position stays, so the next store retries.
pub fn store_position(env: &SuricataEnv, names: &StateNames, progress: SuricataProgress) -> Result<SuricataProgress, SourceError> {
    let here = position(&progress.follower);
    if here == progress.stored {
        Ok(progress)
    } else {
        let failed = (env.store)(env, names, &progress.follower)?;
        Ok(SuricataProgress {
            counts: SuricataCounts {
                cursor_failed: progress.counts.cursor_failed + failed,
                ..progress.counts
            },
            stored: if failed == 0 { here } else { progress.stored },
            ..progress
        })
    }
}


/// One tick: a failed read ends the round with the follower unchanged, counted and logged.
pub fn tick(
    env: &SuricataEnv,
    settings: &SuricataSettings,
    names: &StateNames,
    cap: u64,
    limits: &Limits,
    state: SuricataProgress,
) -> Result<SuricataProgress, SourceError> {
    match follow_tick_with(&settings.eve_path, &state.follower, limits, open_owned_eve) {
        Ok(ticked) => commit(env, names, cap, state, ticked),
        Err(error) => {
            tracing::warn!(%error, "eve file not read");
            Ok(SuricataProgress {
                counts: SuricataCounts {
                    read_failed: state.counts.read_failed + 1,
                    ..state.counts
                },
                done: true,
                ..state
            })
        }
    }
}


/// The ticks one round may run: `max_events_per_round` lines in ticks of `lines` lines.
pub fn round_ticks(settings: &SuricataSettings, lines: usize) -> u64 {
    settings.max_events_per_round.div_ceil(lines as u64)
}


/// The lines of one tick of this round, from the spool share, the spool line limit and the round's line budget.
pub fn round_tick_lines(env: &SuricataEnv, settings: &SuricataSettings, cap: u64) -> usize {
    tick_lines(cap, env.line_limit, usize::try_from(settings.max_events_per_round).unwrap_or(usize::MAX))
}


/// One round on the thread that runs it: the follower (held, or opened from the saved cursor), then ticks until the end of the file, the line budget, a full spool or a failed read.
pub fn suricata_round(env: &SuricataEnv, settings: &SuricataSettings, cap: u64, held: Option<SuricataHeld>) -> Result<SuricataRound, SourceError> {
    let lines = round_tick_lines(env, settings, cap);
    let limits = eve_limits(lines);
    validate_limits(&limits)?;
    let names = state_names(env)?;
    let (attached, opened) = attach(env, settings, &limits, &names, held)?;
    let first = attached.map(|open| SuricataProgress {
        follower: open.follower,
        counts: opened,
        done: false,
        stored: open.stored,
    });
    let finished = first
        .map(|start| {
            (0..round_ticks(settings, lines)).try_fold(start, |state, _| {
                if state.done {
                    Ok(state)
                } else {
                    tick(env, settings, &names, cap, &limits, state)
                }
            })
        })
        .transpose()?
        .map(|progress| store_position(env, &names, progress))
        .transpose()?;
    Ok(match finished {
        Some(progress) => SuricataRound {
            counts: progress.counts,
            held: Some(SuricataHeld {
                path: settings.eve_path.clone(),
                follower: progress.follower,
                stored: progress.stored,
            }),
        },
        None => SuricataRound { counts: opened, held: None },
    })
}


/// The counts of a round that lost something as one warning with numbers only, the lines too large for the share as another, and the skipped types as one info line.
pub fn log_counts(counts: &SuricataCounts) {
    let lost = counts.unparsed
        + counts.malformed
        + counts.oversized
        + counts.spool_full
        + counts.open_refused
        + counts.cursor_invalid
        + counts.cursor_failed
        + counts.successors_refused
        + counts.successors_missed
        + counts.read_failed;
    if counts.rotated_unread_bytes > 0 || counts.missed_bytes > 0 {
        let (rotated_unread_bytes, missed_bytes) = (counts.rotated_unread_bytes, counts.missed_bytes);
        tracing::warn!(rotated_unread_bytes, missed_bytes, "eve alerts lost, bytes never read");
    }
    let skipped = counts.skipped_anomaly + counts.skipped_drop + counts.skipped_other;
    if lost > 0 {
        let (unparsed, malformed, oversized, spool_full, cursor_failed) = (
            counts.unparsed,
            counts.malformed,
            counts.oversized,
            counts.spool_full,
            counts.cursor_failed,
        );
        let (open_refused, successors_refused, successors_missed, read_failed) = (
            counts.open_refused,
            counts.successors_refused,
            counts.successors_missed,
            counts.read_failed,
        );
        tracing::warn!(unparsed, malformed, oversized, spool_full, cursor_failed, "eve round lost lines");
        tracing::warn!(open_refused, successors_refused, successors_missed, read_failed, "eve round faults");
    }
    if counts.over_cap > 0 {
        let over_cap = counts.over_cap;
        tracing::warn!(over_cap, "eve lines larger than the spool share passed");
    }
    if skipped > 0 {
        let (anomaly, dropped, other) = (counts.skipped_anomaly, counts.skipped_drop, counts.skipped_other);
        tracing::info!(anomaly, dropped, other, "eve lines of other types skipped");
    }
}


/// Runs `max_runs` rounds, one settings snapshot each; a disabled round reads nothing and releases the file; a failing spool write ends the agent. Returns the lines spooled.
pub async fn run_suricata(
    suricata: &SharedSuricata,
    source: &SharedSource,
    env: &SuricataEnv,
    max_runs: u64,
    pause: &PauseFn,
    monotonic: &ClockFn,
) -> Result<u64, SourceError> {
    let mut spooled = 0;
    let mut held: Option<SuricataHeld> = None;
    for _ in 0..max_runs {
        let (settings, source_settings) = (suricata.load_full(), source.load_full());
        let started = monotonic();
        let taken = held.take().filter(|_| settings.enabled);
        if settings.enabled {
            let (round_env, round_settings, cap) = (env.clone(), Arc::clone(&settings), suricata_spool_cap(&source_settings));
            let round = on_thread(env.spawn, SURICATA_SITE, SURICATA_THREAD, move || {
                suricata_round(&round_env, &round_settings, cap, taken)
            })
            .await
            .inspect_err(|error| tracing::warn!(%error, "eve round not started"))
            .ok()
            .transpose()
            .inspect_err(|error| tracing::error!(%error, "eve events not spooled, the agent stops"))?;
            round.iter().for_each(|done| log_counts(&done.counts));
            spooled += round.iter().map(|done| done.counts.spooled).sum::<u64>();
            held = round.and_then(|done| done.held);
        }
        pause(Duration::from_secs(suricata_pause(&settings, monotonic().saturating_sub(started)))).await;
    }
    Ok(spooled)
}
