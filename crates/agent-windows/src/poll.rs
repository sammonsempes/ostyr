use crate::created::query_created;
use crate::cursor::{read_cursor, write_cursor};
use crate::error::PollError;
use crate::health::{judge_channel, note_health, note_not_run};
use crate::item::{handle_item, settle};
use crate::lines::gap_line;
use crate::model::{
    Batch, Channel, ChannelHealth, ChannelState, CursorState, Drained, GapReason, HealthReading, Item, ItemContext, Newest, Plan, PollEnv,
    PollTotals, RunEnd, RunRequest, Settled, Stream, CHANNEL_NOT_FOUND_EXIT, EMPTY_POLLS,
};
use crate::newest::query_newest;
use crate::recreated::{check_cursor, creation_to_store, untold};
use crate::room::{fits, note_pause, pending_bytes, refused_bytes};
use crate::stream::{feed_bytes, flawed, partial_item};
use crate::types::Found;
use agent_channel::spool::{append_locked, pause_between_lock_attempts};
use time::OffsetDateTime;
use tracing::{debug, warn};


const BATCH_FACTOR: u32 = 2;


pub fn query_args(channel: &Channel, after: u64, newest: u64, count: u32) -> Vec<String> {
    vec![
        "qe".to_string(),
        channel.name.to_string(),
        format!("/q:*[System[(EventRecordID>{after} and EventRecordID<={newest})]]"),
        format!("/c:{count}"),
        "/rd:false".to_string(),
        "/f:xml".to_string(),
        "/uni:true".to_string(),
    ]
}


pub fn count_cleared(channel: &Channel, totals: &mut PollTotals) {
    totals.log_cleared += 1;
    let name = channel.name;
    warn!(channel = name, "windows event log was cleared or turned over");
}


pub fn plan(cursor: &CursorState, channel: &Channel, newest: u64, totals: &mut PollTotals, stamp: OffsetDateTime) -> Plan {
    match cursor {
        CursorState::Valid { record_id, .. } if *record_id <= newest => Plan {
            after: *record_id,
            cursor: Some(*record_id),
            lines: Vec::new(),
        },
        CursorState::Valid { .. } => {
            totals.cursor_ahead += 1;
            let name = channel.name;
            warn!(channel = name, "windows event cursor is ahead of the log, replaying");
            Plan {
                after: 0,
                cursor: None,
                lines: vec![gap_line(channel, GapReason::CursorAhead, None, stamp)],
            }
        }
        CursorState::Cleared { record_id, .. } => Plan {
            after: *record_id,
            cursor: Some(*record_id),
            lines: {
                count_cleared(channel, totals);
                vec![gap_line(channel, GapReason::LogCleared, None, stamp)]
            },
        },
        CursorState::Recreated => {
            totals.log_recreated += 1;
            let name = channel.name;
            warn!(channel = name, "windows event log was recreated, replaying");
            Plan {
                after: 0,
                cursor: None,
                lines: vec![gap_line(channel, GapReason::LogRecreated, None, stamp)],
            }
        }
        CursorState::Invalid => {
            totals.cursor_invalid += 1;
            let name = channel.name;
            warn!(channel = name, "windows event cursor is invalid, replaying");
            Plan {
                after: 0,
                cursor: None,
                lines: vec![gap_line(channel, GapReason::CursorInvalid, None, stamp)],
            }
        }
        CursorState::Missing => Plan {
            after: 0,
            cursor: None,
            lines: Vec::new(),
        },
    }
}


pub fn note_end(end: RunEnd, batch: &mut Batch, stream: &Stream, channel: &Channel, stamp: OffsetDateTime) {
    match end {
        RunEnd::Done if flawed(stream) => {
            batch.lead.push(gap_line(channel, GapReason::Utf16, None, stamp));
            batch.totals.utf16 += 1;
        }
        RunEnd::Failed(code) => {
            batch.totals.channel_absent += u64::from(code == Some(CHANNEL_NOT_FOUND_EXIT));
            batch.totals.query_failed += u64::from(code != Some(CHANNEL_NOT_FOUND_EXIT));
            batch.lead.clear();
            batch.pending.clear();
            batch.forged = None;
        }
        _ => {}
    }
}


pub fn settle_end(
    end: RunEnd,
    batch: &mut Batch,
    stream: &mut Stream,
    target: (&mut ChannelState, &Channel, OffsetDateTime),
    max_batch: u32,
) -> Option<Item> {
    let (state, channel, stamp) = target;
    note_end(end, batch, stream, channel, stamp);
    let drained = match end {
        RunEnd::Capped => Some(Drained::Capped),
        RunEnd::Deadline => Some(Drained::Deadline),
        _ => None,
    };
    match drained {
        Some(Drained::Capped) => batch.totals.output_capped += 1,
        Some(Drained::Deadline) => batch.totals.deadline += 1,
        _ => state.batch = state.batch.saturating_mul(BATCH_FACTOR).min(max_batch),
    }
    let stalled = drained.is_some() && batch.seen == 0;
    let single = stalled && state.batch == 1;
    if stalled && !single {
        state.batch = (state.batch / BATCH_FACTOR).max(1);
        batch.totals.batch_halved += 1;
    }
    partial_item(stream).filter(|_| single)
}


/// An absent or unreadable channel is quiet once the platform was told, and only when this poll's own newest query explains the count.
pub fn explained(newest: Option<Newest>, reported: Option<ChannelHealth>) -> (bool, bool) {
    let absent = newest == Some(Newest::Absent) && reported == Some(ChannelHealth::Absent);
    let refused = matches!(newest, Some(Newest::Refused(_) | Newest::Late | Newest::Failed));
    (absent, refused && reported == Some(ChannelHealth::Unreadable))
}


pub fn log_totals(channel: &Channel, totals: &PollTotals, newest: Option<Newest>, reported: Option<ChannelHealth>) {
    let (absent, unreadable) = explained(newest, reported);
    let quiet = PollTotals {
        spooled: 0,
        spool_full: 0,
        full_batches: 0,
        unknown: 0,
        channel_absent: if absent { 0 } else { totals.channel_absent },
        query_failed: if unreadable { 0 } else { totals.query_failed },
        ..totals.clone()
    } == PollTotals::default();
    let name = channel.name;
    let counts = format!("{totals:?}");
    if quiet {
        debug!(channel = name, counts = %counts, "windows event poll");
    } else {
        warn!(channel = name, counts = %counts, "windows event poll skipped or refused events");
    }
}


pub fn finalize(env: &PollEnv<'_>, channel: &Channel, settled: &Settled, created: Option<&str>) -> Result<(), PollError> {
    append_locked(
        settled.lines.iter().cloned().map(Ok),
        env.spool,
        env.lock_attempts,
        &mut pause_between_lock_attempts,
    )
    .map_err(PollError::Spool)?;
    if let Some((record_id, time)) = &settled.last {
        write_cursor(env.state_dir, channel, *record_id, time, created).map_err(PollError::Cursor)?;
    }
    Ok(())
}


/// The clock is read once, first: every line of the poll carries that time.
pub fn run_main(
    env: &mut PollEnv<'_>,
    channel: &Channel,
    state: &mut ChannelState,
    totals: &mut PollTotals,
    found: Found<'_>,
) -> Result<bool, PollError> {
    let (cursor, newest, created) = found;
    let stamp = (env.now)();
    let before = totals.clone();
    let planned = plan(cursor, channel, newest, totals, stamp);
    let caught_up = planned.after >= newest;
    let args = query_args(channel, planned.after, newest, state.batch);
    let request = RunRequest {
        program: env.program,
        args: &args,
        max_bytes: env.max_output_bytes,
        deadline_seconds: env.deadline_seconds,
        environment: None,
        stop: None,
    };
    let context = ItemContext {
        channel,
        encode: env.encode,
        line_limit: env.line_limit,
    };
    let mut stream = Stream::default();
    let mut batch = Batch {
        lead: planned.lines,
        after: planned.after,
        newest,
        limit: state.batch,
        cursor: planned.cursor,
        totals: std::mem::take(totals),
        ..Batch::default()
    };
    let end = if caught_up {
        RunEnd::Done
    } else {
        (env.run)(&request, &mut |chunk| {
            feed_bytes(&mut stream, chunk, &mut |item| handle_item(&mut batch, &context, env.seen, &item));
        })?
    };
    let full = batch.forged.is_none() && u32::try_from(batch.pending.len()) == Ok(batch.limit);
    batch.totals.full_batches += u64::from(full);
    let partial = settle_end(end, &mut batch, &mut stream, (state, channel, stamp), env.max_batch);
    partial.iter().for_each(|item| handle_item(&mut batch, &context, env.seen, item));
    let settled = settle(&mut batch, channel, stamp);
    let pending = pending_bytes(env.spool).map_err(PollError::SpoolSize)?;
    let room = fits(pending, &settled.lines, env.max_spool_bytes);
    let refused = refused_bytes(&settled.lines);
    let first_refusal = !room && state.paused_polls == 0;
    let limit = env.max_spool_bytes;
    if first_refusal {
        warn!(pending, refused, limit, "spool batch does not fit, reading paused");
    }
    *totals = if room { std::mem::take(&mut batch.totals) } else { before };
    totals.spool_full += u64::from(!room);
    state.batch = if room { state.batch } else { (batch.limit / BATCH_FACTOR).max(1) };
    if room {
        finalize(env, channel, &settled, created)?;
        let written = matches!(cursor, CursorState::Cleared { .. }) && !settled.lines.is_empty();
        state.cleared_told = settled.last.is_none() && (state.cleared_told || written);
    }
    Ok(room && settled.refetch)
}


/// A log that was read and now answers empty, `EMPTY_POLLS` polls in a row, was cleared; `cleared_told` moves only once the line is in the spool.
pub fn note_empty(
    env: &PollEnv<'_>,
    channel: &Channel,
    state: &mut ChannelState,
    cursor: &CursorState,
    totals: &mut PollTotals,
) -> Result<(), PollError> {
    let certain = state.empty_polls >= EMPTY_POLLS && !state.cleared_told;
    if certain && matches!(cursor, CursorState::Valid { .. }) {
        let lines = [gap_line(channel, GapReason::LogCleared, None, (env.now)())];
        let pending = pending_bytes(env.spool).map_err(PollError::SpoolSize)?;
        if fits(pending, &lines, env.max_spool_bytes) {
            append_locked(lines.into_iter().map(Ok), env.spool, env.lock_attempts, &mut pause_between_lock_attempts).map_err(PollError::Spool)?;
            count_cleared(channel, totals);
            state.cleared_told = true;
        } else {
            debug!(pending, "no room for the cleared log line");
        }
    }
    Ok(())
}


/// A clear stays told only while the oldest record is the one after the cursor.
pub fn settle_told(checked: CursorState, state: &mut ChannelState) -> CursorState {
    state.cleared_told = state.cleared_told && matches!(checked, CursorState::Cleared { .. });
    untold(checked, state.cleared_told)
}


/// Whether the poll must be done again at one event, and what its newest query answered.
pub fn poll_once(env: &mut PollEnv<'_>, channel: &Channel, state: &mut ChannelState, totals: &mut PollTotals) -> Result<(bool, Newest), PollError> {
    let cursor = read_cursor(env.state_dir, channel).map_err(PollError::CursorRead)?;
    let newest = query_newest(env, channel, totals)?;
    let failed = matches!(newest, Newest::Refused(_) | Newest::Late | Newest::Stopped | Newest::Failed);
    totals.channel_absent += u64::from(newest == Newest::Absent);
    totals.query_failed += u64::from(failed);
    state.empty_polls = if newest == Newest::Empty {
        state.empty_polls.saturating_add(1)
    } else {
        0
    };
    let refetch = match newest {
        Newest::Id(id) => {
            let created = query_created(env, channel, totals)?;
            match check_cursor(env, channel, cursor, (id, created.as_deref()), totals)? {
                Some(found) => {
                    let checked = settle_told(found, state);
                    let stored = creation_to_store(&checked, id, created.as_deref());
                    run_main(env, channel, state, totals, (&checked, id, stored.as_deref()))?
                }
                None => false,
            }
        }
        Newest::Empty => {
            note_empty(env, channel, state, &cursor, totals)?;
            false
        }
        _ => false,
    };
    Ok((refetch, newest))
}


/// The answer of the last newest query.
pub fn poll_unless_full(env: &mut PollEnv<'_>, channel: &Channel, state: &mut ChannelState, totals: &mut PollTotals) -> Result<Newest, PollError> {
    let (refetch, first) = poll_once(env, channel, state, totals)?;
    if refetch {
        state.batch = 1;
        poll_once(env, channel, state, totals).map(|(_, last)| last)
    } else {
        Ok(first)
    }
}


/// The poll, then its verdict on the channel; a poll the spool had no room for gives none.
pub fn poll_and_judge(
    env: &mut PollEnv<'_>,
    channel: &Channel,
    state: &mut ChannelState,
    totals: &mut PollTotals,
) -> Result<(Newest, Option<HealthReading>), PollError> {
    let newest = poll_unless_full(env, channel, state, totals)?;
    let reading = if totals.spool_full == 0 {
        judge_channel(env, channel, state, newest)?
    } else {
        None
    };
    Ok((newest, reading))
}


pub fn poll_channel(env: &mut PollEnv<'_>, channel: &Channel, state: &mut ChannelState) -> Result<PollTotals, PollError> {
    let mut totals = PollTotals::default();
    state.batch = state.batch.min(env.max_batch);
    let pending = pending_bytes(env.spool).map_err(PollError::SpoolSize)?;
    let newest = if pending >= env.max_spool_bytes {
        totals.spool_full += 1;
        None
    } else {
        let judged = poll_and_judge(env, channel, state, &mut totals);
        if matches!(judged, Err(PollError::Run(_))) {
            note_not_run(env, channel, state);
        }
        let (newest, reading) = judged?;
        reading.map_or(Ok(()), |found| note_health(env, channel, state, &found))?;
        Some(newest)
    };
    note_pause(state, totals.spool_full > 0, pending, env.max_spool_bytes);
    log_totals(channel, &totals, newest, state.reported);
    Ok(totals)
}
