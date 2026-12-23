use crate::error::KeaLineError;
use crate::forward::file_bytes;
use crate::kea_cursor::{cursor_of, format_cursor, head_digest, read_cursor_file, same_place};
use crate::kea_model::{
    CursorRecord, Drain, KeaCounts, KeaIo, KeaLimits, KeaRuntime, LeaseFollower, LOWEST_SINCE, MAX_PENDING_EVENTS, MAX_STEPS_PER_ROUND,
    SINCE_HELD_WARN_POLLS, SINCE_MARGIN_SECONDS,
};
use crate::types::{DirHandle, ResumeFn};
use agent_channel::spool::{append_back, suffixed, SENDING_SUFFIX};
use core_export::collector_line::{check_collector_line, CollectorKind};
use core_export::ecs::to_json;
use dhcp_kea::error::KeaError;
use dhcp_kea::follow::{poll, resume_follow, Counts, FollowState, Limits};
use dhcp_kea::row::Converted;
use std::io;
use std::path::{Path, PathBuf};
use tracing::{info, warn};


const NO_FILE_IDENTITY: (u64, u64) = (0, 0);


/// The outbox line of one lease: the event as JSON, accepted by the contract the agent applies when it drains the outbox.
pub fn event_line(converted: &Converted) -> Result<String, KeaLineError> {
    let line = to_json(&converted.event)?;
    check_collector_line(CollectorKind::KeaLease, line.as_bytes())?;
    Ok(line)
}


/// The lines the contract accepts; a refused event is dropped alone and counted.
pub fn lines_of(converted: &[Converted], extra: &mut KeaCounts) -> Vec<String> {
    converted
        .iter()
        .filter_map(|lease| match event_line(lease) {
            Ok(line) => Some(line),
            Err(_) => {
                extra.refused_contract += 1;
                None
            }
        })
        .collect()
}


/// The production append: one locked write through the agent channel.
pub fn append_lines(lines: &[String], spool: &Path) -> io::Result<bool> {
    append_back(lines.iter().cloned().map(Ok), spool)
}


fn rewind(path: &Path, resume: ResumeFn) -> FollowState {
    match resume(path, NO_FILE_IDENTITY, 0) {
        Ok(Some(state)) => state,
        Ok(None) => FollowState::default(),
        Err(error) => {
            warn!(%error, "the lease file cannot be opened for a restart");
            FollowState::default()
        }
    }
}


fn digest_matches(state: &FollowState, stored: &str) -> bool {
    state
        .open
        .as_ref()
        .map(head_digest)
        .and_then(|digest| digest.ok())
        .is_some_and(|digest| digest == stored)
}


fn restore_state(path: &Path, stored: &CursorRecord, resume: ResumeFn) -> (FollowState, bool) {
    match resume(path, stored.identity, stored.offset) {
        Ok(Some(state)) if state.cursor_reset => (state, false),
        Ok(Some(state)) if digest_matches(&state, &stored.digest) => (state, true),
        Ok(Some(_)) => {
            info!("the lease file head differs from the cursor, the file is read from its header");
            (rewind(path, resume), false)
        }
        Ok(None) => (FollowState::default(), false),
        Err(error) => {
            warn!(%error, "the lease cursor cannot be restored");
            (FollowState::default(), false)
        }
    }
}


/// A follower at its stored cursor (or from the header), with `started` the restored cursor's `since` or `LOWEST_SINCE`.
pub fn start_follower(path: PathBuf, names: (String, String), dir: &DirHandle, now: i64) -> LeaseFollower {
    start_follower_with(path, names, dir, now, resume_follow)
}


/// `start_follower` with the restore function injected.
pub fn start_follower_with(path: PathBuf, names: (String, String), dir: &DirHandle, now: i64, resume: ResumeFn) -> LeaseFollower {
    let (cursor_name, cursor_temporary) = names;
    let stored = read_cursor_file(dir, &cursor_name).filter(|record| record.since <= now);
    let (state, restored) = stored
        .as_ref()
        .map_or((FollowState::default(), false), |record| restore_state(&path, record, resume));
    LeaseFollower {
        started: stored.as_ref().filter(|_| restored).map_or(LOWEST_SINCE, |record| record.since),
        written: stored.filter(|_| restored),
        path,
        cursor_name,
        cursor_temporary,
        state,
        counts: Counts::default(),
        extra: KeaCounts::default(),
        pending: Vec::new(),
        awaiting: None,
        paused: false,
        held_polls: 0,
        held_warned: false,
    }
}


/// One poll: the new events become `pending`, the cursor to write becomes `awaiting`; a refused path is counted and the follow goes on.
pub fn poll_follower(follower: &mut LeaseFollower, limits: &KeaLimits, now: i64) {
    let mut converted = Vec::new();
    let read_limits = Limits {
        max_lines: limits.lines_per_poll,
        started: follower.started,
        ..Limits::default()
    };
    match poll(&follower.path, &mut follower.state, &read_limits, &mut follower.counts, &mut converted) {
        Ok(()) => {}
        Err(KeaError::NotRegular) => {
            follower.counts.refused += 1;
            warn!("the lease path is not a regular file and is refused");
        }
        Err(error) => {
            follower.extra.read_failures += 1;
            warn!(%error, "the lease file cannot be read");
        }
    }
    let caught_up = follower.state.caught_up;
    note_hold(follower, caught_up);
    let since = if caught_up {
        now.saturating_sub(SINCE_MARGIN_SECONDS).max(LOWEST_SINCE)
    } else {
        follower.started
    };
    follower.pending = lines_of(&converted, &mut follower.extra);
    follower.awaiting = cursor_of(&follower.state, since);
}


fn note_hold(follower: &mut LeaseFollower, caught_up: bool) {
    if caught_up {
        if follower.held_warned {
            info!("the lease reader caught up, the cursor since advances again");
        }
        follower.held_polls = 0;
        follower.held_warned = false;
    } else {
        follower.extra.since_held += 1;
        follower.held_polls += 1;
        if follower.held_polls > SINCE_HELD_WARN_POLLS && !follower.held_warned {
            follower.held_warned = true;
            warn!("the lease reader has not caught up for many polls, a restart replays the unfinished pass");
        }
    }
}


fn batch_len(lines: &[String], max_bytes: usize) -> usize {
    lines
        .iter()
        .scan(0usize, |used, line| {
            *used = used.saturating_add(line.len() + 1);
            (*used <= max_bytes).then_some(())
        })
        .count()
        .max(1)
        .min(lines.len())
}


/// The bytes waiting in the outbox: the file and the one the agent is sending.
pub fn outbox_bytes(spool: &Path) -> io::Result<u64> {
    Ok(file_bytes(spool)?.saturating_add(file_bytes(&suffixed(spool, SENDING_SUFFIX))?))
}


fn append_batch(follower: &mut LeaseFollower, spool: &Path, io: &KeaIo, limits: &KeaLimits) -> io::Result<Drain> {
    let count = batch_len(&follower.pending, limits.batch_bytes);
    let batch = follower.pending.get(..count).unwrap_or(&[]);
    let bytes = batch.iter().map(|line| line.len() as u64 + 1).sum::<u64>();
    if outbox_bytes(spool)?.saturating_add(bytes) > limits.outbox_bytes {
        Ok(Drain::Full)
    } else {
        (io.append)(batch, spool)?;
        follower.extra.appended += count as u64;
        follower.pending.drain(..count);
        Ok(Drain::Done)
    }
}


/// Appends `pending` in batches of at most `batch_bytes`; a full outbox stops it with nothing dropped.
pub fn drain_pending(follower: &mut LeaseFollower, spool: &Path, io: &KeaIo, limits: &KeaLimits) -> io::Result<Drain> {
    (0..MAX_PENDING_EVENTS).try_fold(Drain::Done, |state, _| match state {
        Drain::Done if !follower.pending.is_empty() => append_batch(follower, spool, io, limits),
        other => Ok(other),
    })
}


fn since_is_fresh(written: &CursorRecord, record: &CursorRecord) -> bool {
    record.since >= written.since && record.since - written.since < SINCE_MARGIN_SECONDS
}


/// Writes the awaiting cursor once `pending` is empty; true when nothing awaits any more.
pub fn commit_cursor(follower: &mut LeaseFollower, dir: &DirHandle, io: &KeaIo) -> bool {
    match follower.awaiting.take() {
        None => true,
        Some(record)
            if follower
                .written
                .as_ref()
                .is_some_and(|written| same_place(written, &record) && since_is_fresh(written, &record)) =>
        {
            true
        }
        Some(record) => match (io.write_cursor)(dir, &follower.cursor_temporary, &follower.cursor_name, &format_cursor(&record)) {
            Ok(()) => {
                follower.written = Some(record);
                true
            }
            Err(error) => {
                follower.extra.cursor_failures += 1;
                follower.awaiting = Some(record);
                warn!(kind = ?error.kind(), "the lease cursor cannot be written, the batch is repeated after a restart");
                false
            }
        },
    }
}


fn note_pause(follower: &mut LeaseFollower, full: bool) {
    if full && !follower.paused {
        follower.extra.outbox_pauses += 1;
        warn!("the outbox is full, the lease reader is paused and nothing is dropped");
    }
    if !full && follower.paused {
        info!("the outbox has room again, the lease reader resumes");
    }
    follower.paused = full;
}


fn settle(follower: &mut LeaseFollower, dir: &DirHandle, spool: &Path, io: &KeaIo, limits: &KeaLimits) -> bool {
    match drain_pending(follower, spool, io, limits) {
        Ok(Drain::Done) => {
            note_pause(follower, false);
            commit_cursor(follower, dir, io)
        }
        Ok(Drain::Full) => {
            note_pause(follower, true);
            false
        }
        Err(error) => {
            follower.extra.append_failures += 1;
            warn!(kind = ?error.kind(), "the outbox cannot be written, the events stay pending");
            false
        }
    }
}


/// One step: settle what is pending, and only when nothing is pending or awaiting poll once more and settle that; returns the events appended.
pub fn follow_step(follower: &mut LeaseFollower, dir: &DirHandle, spool: &Path, io: &KeaIo, limits: &KeaLimits, now: i64) -> u64 {
    let before = follower.extra.appended;
    if settle(follower, dir, spool, io, limits) {
        poll_follower(follower, limits, now);
        settle(follower, dir, spool, io, limits);
    }
    follower.extra.appended - before
}


/// A round: each follower steps until a step appends nothing, at most `MAX_STEPS_PER_ROUND` times.
pub fn kea_round(runtime: &mut KeaRuntime, io: &KeaIo, limits: &KeaLimits, now: i64) {
    runtime.followers.iter_mut().for_each(|follower| {
        (0..MAX_STEPS_PER_ROUND)
            .find_map(|_| (follow_step(follower, &runtime.state_dir, &runtime.agent.spool_path, io, limits, now) == 0).then_some(()));
    });
}


/// The counts of one follower as fixed names and numbers, never a lease row.
pub fn counts_summary(follower: &LeaseFollower) -> String {
    let counts = &follower.counts;
    let extra = &follower.extra;
    format!(
        "processed={} duplicate={} refused={} restarts={} recovered={} unrecovered={} beyond_seen={} appended={} refused_contract={} outbox_pauses={} cursor_failures={} append_failures={} read_failures={} since_held={} malformed=[{}]",
        counts.processed,
        counts.duplicate,
        counts.refused,
        counts.restarts,
        counts.recovered,
        counts.unrecovered,
        counts.beyond_seen,
        extra.appended,
        extra.refused_contract,
        extra.outbox_pauses,
        extra.cursor_failures,
        extra.append_failures,
        extra.read_failures,
        extra.since_held,
        dhcp_kea::follow::malformed_summary(counts)
    )
}


/// One line per follower with its counts.
pub fn log_counts(runtime: &KeaRuntime) {
    runtime.followers.iter().for_each(|follower| {
        let summary = counts_summary(follower);
        info!(summary, "lease follower counts");
    });
}
