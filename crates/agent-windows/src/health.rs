//! Whether a channel can tell anything: `wevtutil gl` where the newest query cannot say, and one spooled line per change.

use crate::error::PollError;
use crate::lines::{channel_line, health_name, health_reason_text, HEALTH_UNKNOWN};
use crate::metrics::computer_name;
use crate::model::{
    Channel, ChannelHealth, ChannelState, HealthReading, HealthReason, Newest, PollEnv, RunEnd, RunRequest, CHANNEL_NOT_FOUND_EXIT,
    CONFIG_OUTPUT_BYTES, DEADLINE_POLLS,
};
use crate::room::{fits, pending_bytes};
use agent_channel::spool::{append_locked, pause_between_lock_attempts};
use tracing::{debug, info, warn};


pub const CHANNEL_TAG: &str = "<channel ";


pub const ENABLED_ATTRIBUTE: &str = " enabled=\"";


pub fn answered(health: ChannelHealth) -> HealthReading {
    HealthReading {
        health,
        reason: None,
        late: false,
    }
}


pub fn unreadable(reason: HealthReason, late: bool) -> HealthReading {
    HealthReading {
        health: ChannelHealth::Unreadable,
        reason: Some(reason),
        late,
    }
}


pub fn config_args(channel: &Channel) -> Vec<String> {
    vec!["gl".to_string(), channel.name.to_string(), "/f:xml".to_string()]
}


/// The `enabled` value of the channel tag: exactly `true` or `false`, else nothing.
pub fn parse_enabled(output: &[u8]) -> Option<bool> {
    let text = String::from_utf8_lossy(output);
    let (_, tag) = text.split_once(CHANNEL_TAG)?;
    let (_, rest) = tag.split_once(ENABLED_ATTRIBUTE)?;
    let (value, _) = rest.split_once('"')?;
    match value {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}


/// A run the service stop ended gives no verdict.
pub fn classify_config(end: RunEnd, output: &[u8]) -> Option<HealthReading> {
    match end {
        RunEnd::Failed(None) => None,
        RunEnd::Failed(Some(CHANNEL_NOT_FOUND_EXIT)) => Some(answered(ChannelHealth::Absent)),
        RunEnd::Done => Some(match parse_enabled(output) {
            Some(true) => answered(ChannelHealth::Enabled),
            Some(false) => answered(ChannelHealth::Disabled),
            None => unreadable(HealthReason::Config, false),
        }),
        RunEnd::Deadline => Some(unreadable(HealthReason::Config, true)),
        RunEnd::Capped | RunEnd::Failed(Some(_)) => Some(unreadable(HealthReason::Config, false)),
    }
}


pub fn query_config(env: &mut PollEnv<'_>, channel: &Channel) -> Result<Option<HealthReading>, PollError> {
    let args = config_args(channel);
    let request = RunRequest {
        program: env.program,
        args: &args,
        max_bytes: CONFIG_OUTPUT_BYTES,
        deadline_seconds: env.deadline_seconds,
        environment: None,
        stop: None,
    };
    let mut output = Vec::new();
    let end = (env.run)(&request, &mut |chunk| output.extend_from_slice(chunk))?;
    Ok(classify_config(end, &output))
}


/// A channel that answered with the same newest record as the last poll, or that is not reported enabled, is asked for its configuration.
pub fn judge_readable(env: &mut PollEnv<'_>, channel: &Channel, state: &mut ChannelState, newest: u64) -> Result<Option<HealthReading>, PollError> {
    let quiet = state.last_newest == Some(newest);
    let settled = state.reported == Some(ChannelHealth::Enabled);
    state.last_newest = Some(newest);
    if quiet || !settled {
        query_config(env, channel)
    } else {
        Ok(Some(answered(ChannelHealth::Enabled)))
    }
}


/// The one verdict of a poll, from its last newest query.
pub fn judge_channel(env: &mut PollEnv<'_>, channel: &Channel, state: &mut ChannelState, newest: Newest) -> Result<Option<HealthReading>, PollError> {
    match newest {
        Newest::Id(id) => judge_readable(env, channel, state, id),
        Newest::Empty => judge_readable(env, channel, state, 0),
        Newest::Absent => Ok(Some(answered(ChannelHealth::Absent))),
        Newest::Refused(code) => Ok(Some(unreadable(HealthReason::Exit(code), false))),
        Newest::Late => Ok(Some(unreadable(HealthReason::NoAnswer, true))),
        Newest::Failed => Ok(Some(unreadable(HealthReason::NoAnswer, false))),
        Newest::Stopped => Ok(None),
    }
}


pub fn log_change(channel: &Channel, reading: &HealthReading, previous: &str) {
    let name = channel.name;
    let state = health_name(reading.health);
    let reason = reading.reason.map_or_else(String::new, health_reason_text);
    if reading.health == ChannelHealth::Enabled {
        info!(channel = name, state, previous, reason, "windows event channel state");
    } else {
        warn!(channel = name, state, previous, reason, "windows event channel state");
    }
}


/// One line for a change; `reported` moves only once the line is in the spool, so a line without room is tried again at the next poll.
pub fn report_change(env: &PollEnv<'_>, channel: &Channel, state: &mut ChannelState, reading: &HealthReading) -> Result<(), PollError> {
    let previous = state.reported.map_or(HEALTH_UNKNOWN, health_name);
    let stamp = (env.now)();
    let lines = [channel_line(channel, reading, previous, computer_name().as_deref(), stamp)];
    let pending = pending_bytes(env.spool).map_err(PollError::SpoolSize)?;
    if fits(pending, &lines, env.max_spool_bytes) {
        append_locked(lines.into_iter().map(Ok), env.spool, env.lock_attempts, &mut pause_between_lock_attempts).map_err(PollError::Spool)?;
        log_change(channel, reading, previous);
        state.reported = Some(reading.health);
    } else {
        debug!(pending, "no room for the channel state line");
    }
    Ok(())
}


/// Tells the platform a state it was not told yet; one that rests on a deadline waits for `DEADLINE_POLLS` polls in a row.
pub fn note_health(env: &PollEnv<'_>, channel: &Channel, state: &mut ChannelState, reading: &HealthReading) -> Result<(), PollError> {
    state.late_polls = if reading.late { state.late_polls.saturating_add(1) } else { 0 };
    let certain = !reading.late || state.late_polls >= DEADLINE_POLLS;
    if certain && state.reported != Some(reading.health) {
        report_change(env, channel, state, reading)
    } else {
        Ok(())
    }
}


/// The log tool could not run at all; the caller still returns that error, so a line that cannot be written is only logged.
pub fn note_not_run(env: &PollEnv<'_>, channel: &Channel, state: &mut ChannelState) {
    if let Err(error) = note_health(env, channel, state, &unreadable(HealthReason::NotRun, false)) {
        let category = error.to_string();
        warn!(category, "windows event channel state not written");
    }
}
