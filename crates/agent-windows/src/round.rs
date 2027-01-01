use crate::cycle::poll_repeat;
use crate::defender_run::defender_once;
use crate::deploy_slot::try_winget;
use crate::error::PollError;
use crate::metrics::{computer_name, MetricsHooks};
use crate::metrics_round::run_metrics_step;
use crate::model::{ChannelState, PollEnv, PollTotals};
use crate::room::{fits, pending_bytes, refused_bytes};
use crate::serve::monotonic_millis;
use crate::settings::{channels_of, observation, Observed, Settings};
use crate::types::WingetLock;
use crate::winget_find::{FindError, Located};
use crate::winget_round::{note_deferred, note_resumed, spool_software, spool_winget, Deferral};
use agent_channel::spool::{append_locked, pause_between_lock_attempts};
use core_config::reload::{current_config, reload, ReloadEngine, ReloadOutcome};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use sys_windows::host_metrics::CpuTimes;
use tracing::{info, warn};


/// How long a Defender first read as off waits before the reading that is sent.
pub const DEFENDER_AGAIN_MILLIS: u64 = 120_000;


/// The last Defender reading of the rounds: whether it was off, and when one that is not sent was read (`None`: nothing waits).
#[derive(Debug, Clone, Copy)]
pub struct DefenderSeen {
    pub off: bool,
    pub held_at: Option<u64>,
    pub clock: fn() -> u64,
}


impl Default for DefenderSeen {
    fn default() -> Self {
        Self {
            off: false,
            held_at: None,
            clock: monotonic_millis,
        }
    }
}


/// What lives between rounds: batch states, defender wait (`None`: never ran), room refusal flag.
#[derive(Debug, Default)]
pub struct RoundState {
    pub channels: BTreeMap<&'static str, ChannelState>,
    pub defender_waited: Option<u64>,
    pub defender_blocked: bool,
    pub defender_seen: DefenderSeen,
    pub winget: Option<WingetHooks>,
    pub winget_waited: Option<u64>,
    pub winget_blocked: bool,
    pub software_blocked: bool,
    pub winget_lock: WingetLock,
    pub winget_deferral: Deferral,
    pub metrics: Option<MetricsHooks>,
    pub metrics_waited: Option<u64>,
    pub metrics_blocked: bool,
    pub metrics_cpu: Option<CpuTimes>,
}


/// The winget lookup and the run id source; `None` in `RoundState` disables the winget run.
#[derive(Debug, Clone, Copy)]
pub struct WingetHooks {
    pub locate: fn() -> Result<Located, FindError>,
    pub run_id: fn() -> u64,
}


#[derive(Debug, Default)]
pub struct RoundReport {
    pub polled: Vec<(&'static str, Vec<PollTotals>)>,
    pub defender: bool,
    pub defender_spool_full: u64,
    pub winget: bool,
    pub metrics: bool,
}


pub fn apply_settings(env: &mut PollEnv<'_>, settings: &Settings) {
    env.max_output_bytes = settings.max_output_bytes;
    env.deadline_seconds = settings.deadline_seconds;
    env.max_spool_bytes = settings.max_spool_bytes;
    env.max_batch = settings.batch;
}


pub fn defender_due(waited: Option<u64>, interval_seconds: u64) -> bool {
    waited.is_none_or(|seconds| seconds >= interval_seconds)
}


pub fn next_waited(waited: Option<u64>, ran: bool, poll_interval_seconds: u64) -> u64 {
    let base = if ran { 0 } else { waited.unwrap_or(0) };
    base.saturating_add(poll_interval_seconds)
}


/// While a reading waits only its second one is due, once the delay has passed.
pub fn defender_reading_due(seen: &DefenderSeen, waited: Option<u64>, interval_seconds: u64) -> bool {
    seen.held_at.map_or_else(
        || defender_due(waited, interval_seconds),
        |held_at| (seen.clock)().saturating_sub(held_at) >= DEFENDER_AGAIN_MILLIS,
    )
}


/// What became of the defender in a round: not run for want of spool room, run and kept for a second reading, run but its line refused, or run and appended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DefenderStep {
    NoRoom,
    Held,
    Refused,
    Appended,
}


/// Room is checked before PowerShell runs (pending spool below the cap); a reading that turns off is not sent, the one after it always is.
pub fn spool_defender_line(env: &mut PollEnv<'_>, blocked: &mut bool, seen: &mut DefenderSeen) -> Result<DefenderStep, PollError> {
    let limit = env.max_spool_bytes;
    let before = pending_bytes(env.spool).map_err(PollError::SpoolSize)?;
    if before >= limit {
        if !*blocked {
            warn!(pending = before, limit, "spool full, defender not run");
        }
        *blocked = true;
        Ok(DefenderStep::NoRoom)
    } else {
        let reading = defender_once(&mut *env.run, computer_name().as_deref(), env.now);
        if reading.off && !seen.off && seen.held_at.is_none() {
            seen.held_at = Some((seen.clock)());
            info!("defender read as off, read again before it is sent");
            Ok(DefenderStep::Held)
        } else {
            let step = append_defender_line(env, blocked, reading.line)?;
            seen.off = reading.off;
            seen.held_at = None;
            Ok(step)
        }
    }
}


/// Room is checked again with the line; one warn per episode.
pub fn append_defender_line(env: &PollEnv<'_>, blocked: &mut bool, line: String) -> Result<DefenderStep, PollError> {
    let limit = env.max_spool_bytes;
    let pending = pending_bytes(env.spool).map_err(PollError::SpoolSize)?;
    let lines = [line];
    let room = fits(pending, &lines, limit);
    let refused = refused_bytes(&lines);
    if !room && !*blocked {
        warn!(pending, refused, limit, "spool full, defender line refused");
    }
    *blocked = !room;
    let [spooled] = lines;
    if room {
        append_locked(
            std::iter::once(Ok(spooled)),
            env.spool,
            env.lock_attempts,
            &mut pause_between_lock_attempts,
        )
        .map(|_| DefenderStep::Appended)
        .map_err(PollError::Spool)
    } else {
        Ok(DefenderStep::Refused)
    }
}


/// One round over ONE settings snapshot, taken first and used for every channel, the defender run and the wait; the wait is not called on an error.
pub fn run_round(
    engine: &ReloadEngine<Settings>,
    env: &mut PollEnv<'_>,
    round: &mut RoundState,
    wait: &mut dyn FnMut(u64),
) -> Result<RoundReport, PollError> {
    let snapshot = current_config(engine);
    apply_settings(env, &snapshot);
    let mut kept = None;
    let ended = run_steps(env, round, &snapshot, &mut kept);
    let report = match (kept, ended) {
        (Some(first), Ok(_)) => Err(first),
        (Some(first), Err(later)) => Err(keep_first(Some(first), later)),
        (None, outcome) => outcome,
    }?;
    wait(snapshot.poll_interval_seconds);
    Ok(report)
}


/// An error of one log leaves the others to be read; one of the spool ends the round, since each append can wait for its lock.
pub fn is_log_error(error: &PollError) -> bool {
    matches!(error, PollError::Run(_) | PollError::Cursor(_) | PollError::CursorRead(_))
}


/// The first error of a round is its result; a further one is logged.
pub fn keep_first(kept: Option<PollError>, error: PollError) -> PollError {
    match kept {
        Some(first) => {
            let category = error.to_string();
            warn!(category, "a further error in the round");
            first
        }
        None => error,
    }
}


/// Every selected log once; the error of a log is put in `kept` and the next one is read.
pub fn poll_logs(
    env: &mut PollEnv<'_>,
    round: &mut RoundState,
    snapshot: &Settings,
    kept: &mut Option<PollError>,
) -> Result<Vec<(&'static str, Vec<PollTotals>)>, PollError> {
    channels_of(snapshot).iter().try_fold(Vec::new(), |mut polled, channel| {
        let state = round.channels.entry(channel.key).or_default();
        match poll_repeat(env, channel, state) {
            Ok(totals) => {
                polled.push((channel.key, totals));
                Ok(polled)
            }
            Err(error) if is_log_error(&error) => {
                *kept = Some(keep_first(kept.take(), error));
                Ok(polled)
            }
            Err(error) => Err(error),
        }
    })
}


/// The logs, then the defender, winget and metrics steps, which run whatever error a log gave.
pub fn run_steps(env: &mut PollEnv<'_>, round: &mut RoundState, snapshot: &Settings, kept: &mut Option<PollError>) -> Result<RoundReport, PollError> {
    let polled = poll_logs(env, round, snapshot, kept)?;
    let defender = defender_reading_due(&round.defender_seen, round.defender_waited, snapshot.defender_interval_seconds);
    let step = if defender {
        Some(spool_defender_line(env, &mut round.defender_blocked, &mut round.defender_seen)?)
    } else {
        None
    };
    let ran = step.is_some_and(|found| found != DefenderStep::NoRoom);
    round.defender_waited = match step {
        Some(DefenderStep::NoRoom) => round.defender_waited,
        _ => Some(next_waited(round.defender_waited, ran, snapshot.poll_interval_seconds)),
    };
    let winget = run_winget_step(env, round, snapshot)?;
    let metrics = run_metrics_step(env, round, snapshot)?;
    Ok(RoundReport {
        winget,
        metrics,
        polled,
        defender: ran,
        defender_spool_full: u64::from(matches!(step, Some(DefenderStep::NoRoom | DefenderStep::Refused))),
    })
}


/// The winget run of the round, when it is enabled and due; its wait is kept like the defender's. `true` when it ran. While a deploy holds the winget lock the step is skipped, never waited for, and stays due.
pub fn run_winget_step(env: &mut PollEnv<'_>, round: &mut RoundState, snapshot: &Settings) -> Result<bool, PollError> {
    match round.winget {
        Some(hooks) if defender_due(round.winget_waited, snapshot.updates_interval_seconds) => {
            let lock = Arc::clone(&round.winget_lock);
            let held = try_winget(&lock);
            if held.is_some() {
                note_resumed(env, &mut round.winget_deferral);
                run_due_winget(env, round, &hooks, snapshot.poll_interval_seconds)
            } else {
                note_deferred(env, &mut round.winget_deferral);
                Ok(false)
            }
        }
        Some(_) => {
            round.winget_waited = Some(next_waited(round.winget_waited, false, snapshot.poll_interval_seconds));
            Ok(false)
        }
        None => Ok(false),
    }
}


/// The update run, then the list run unless the spool had no room; the caller holds the winget lock.
pub fn run_due_winget(env: &mut PollEnv<'_>, round: &mut RoundState, hooks: &WingetHooks, poll_interval_seconds: u64) -> Result<bool, PollError> {
    let step = spool_winget(env, hooks, &mut round.winget_blocked)?;
    let ran = step != DefenderStep::NoRoom;
    if ran {
        spool_software(env, hooks, &mut round.software_blocked)?;
        round.winget_waited = Some(next_waited(round.winget_waited, true, poll_interval_seconds));
    }
    Ok(ran)
}


/// Reloads once; a refusal caused by the file itself (never the audit) is remembered with the bytes the loader read.
pub fn reload_once_per_refusal(engine: &ReloadEngine<Settings>, observed: &Mutex<Observed>) {
    let outcome = reload(engine);
    let mut state = observation(observed);
    if matches!(outcome, ReloadOutcome::Refused { .. }) && state.file_fault {
        state.refused = state.bytes.clone();
    }
}


/// Each round first reloads the file (an invalid one is refused, logged and audited by core-config once, the old snapshot stays), then runs.
pub fn run_rounds(
    engine: &ReloadEngine<Settings>,
    observed: &Mutex<Observed>,
    max_rounds: u32,
    env: &mut PollEnv<'_>,
    round: &mut RoundState,
    wait: &mut dyn FnMut(u64),
) -> Result<Vec<RoundReport>, PollError> {
    (0..max_rounds)
        .map(|_| {
            reload_once_per_refusal(engine, observed);
            run_round(engine, env, round, wait)
        })
        .collect()
}
