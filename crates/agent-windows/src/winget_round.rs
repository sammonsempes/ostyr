//! The winget run inside a round: room is checked before the run and again with its lines, then everything is appended in one write.

use crate::envelope::{own_line, OwnLine};
use crate::error::PollError;
use crate::model::PollEnv;
use crate::room::{fits, pending_bytes, refused_bytes};
use crate::round::{DefenderStep, WingetHooks};
use crate::software::{software_full_line, software_lines};
use crate::types::LinesFn;
use crate::winget::{spool_full_line, winget_lines};
use agent_channel::spool::{append_locked, pause_between_lock_attempts};
use serde_json::{json, Map, Value};
use std::time::{SystemTime, UNIX_EPOCH};
use tracing::warn;


/// The run id: seconds since the epoch at the run (runs are at least an hour apart); a clock before the epoch gives 0 and a warn.
pub fn run_id_from(now: SystemTime) -> u64 {
    now.duration_since(UNIX_EPOCH).map_or_else(
        |_| {
            warn!("system clock is before the epoch, run id 0");
            0
        },
        |elapsed| elapsed.as_secs(),
    )
}


pub fn current_run_id() -> u64 {
    run_id_from(SystemTime::now())
}


/// The lines that go to the spool: the run, or the `spool_full` summary alone when the run does not fit; `None` when even that does not.
pub fn lines_that_fit(lines: Vec<String>, run_id: u64, pending: u64, limit: u64) -> Option<Vec<String>> {
    lines_or_replacement(lines, spool_full_line(run_id), pending, limit)
}


pub fn lines_or_replacement(lines: Vec<String>, replacement: String, pending: u64, limit: u64) -> Option<Vec<String>> {
    [lines, vec![replacement]].into_iter().find(|candidate| fits(pending, candidate, limit))
}


/// Room is checked before winget runs (pending spool below the cap) and again with the lines; one warn per episode.
pub fn spool_winget(env: &mut PollEnv<'_>, hooks: &WingetHooks, blocked: &mut bool) -> Result<DefenderStep, PollError> {
    spool_run(env, hooks, blocked, winget_lines, spool_full_line)
}


/// The list run, with its own append and its own refusal flag.
pub fn spool_software(env: &mut PollEnv<'_>, hooks: &WingetHooks, blocked: &mut bool) -> Result<DefenderStep, PollError> {
    spool_run(env, hooks, blocked, software_lines, software_full_line)
}


pub fn spool_run(
    env: &mut PollEnv<'_>,
    hooks: &WingetHooks,
    blocked: &mut bool,
    lines_of: LinesFn,
    full_of: fn(u64) -> String,
) -> Result<DefenderStep, PollError> {
    let limit = env.max_spool_bytes;
    let before = pending_bytes(env.spool).map_err(PollError::SpoolSize)?;
    if before >= limit {
        if !*blocked {
            warn!(pending = before, limit, "spool full, winget not run");
        }
        *blocked = true;
        Ok(DefenderStep::NoRoom)
    } else {
        let run_id = (hooks.run_id)();
        let located = (hooks.locate)();
        let run = lines_of(&mut *env.run, &located, run_id, env.line_limit);
        let pending = pending_bytes(env.spool).map_err(PollError::SpoolSize)?;
        let refused = refused_bytes(&run.lines);
        let chosen = lines_or_replacement(run.lines, full_of(run_id), pending, limit);
        if chosen.is_none() && !*blocked {
            warn!(pending, refused, limit, "spool full, winget lines refused");
        }
        *blocked = chosen.is_none();
        match chosen {
            Some(lines) => append_locked(lines.into_iter().map(Ok), env.spool, env.lock_attempts, &mut pause_between_lock_attempts)
                .map(|_| DefenderStep::Appended)
                .map_err(PollError::Spool),
            None => Ok(DefenderStep::Refused),
        }
    }
}


pub const DATASET_WINGET: &str = "ostyr.agent.winget";


/// The `agent.sensor.name` of the deferral lines: those columns exist on the platform, which drops a field without one.
pub const SENSOR_WINGET: &str = "winget";


pub const STATE_DEFERRED: &str = "deferred";


pub const STATE_RESUMED: &str = "resumed";


/// Why the winget step of a round was skipped: a deploy holds the winget lock.
pub const REASON_DEPLOY_RUNNING: &str = "deploy_running";


/// The rounds in a row whose due winget step was skipped, and whether the platform was told of the first.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Deferral {
    pub rounds: u64,
    pub told: bool,
}


/// The `agent.sensor` fields of a deferral line, `suppressed` being the rounds skipped so far.
pub fn deferral_fields(state: &'static str, rounds: u64) -> Map<String, Value> {
    let sensor = json!({"name": SENSOR_WINGET, "state": state, "reason": REASON_DEPLOY_RUNNING, "suppressed": rounds});
    Map::from_iter([("agent".to_owned(), json!({"sensor": sensor}))])
}


/// Appends one deferral line; the answer says whether it was written, and a refusal never fails the round.
pub fn spool_deferral(env: &PollEnv<'_>, state: &'static str, rounds: u64) -> bool {
    let lines = [own_line(OwnLine::AgentWinget, (env.now)(), deferral_fields(state, rounds))];
    let written = pending_bytes(env.spool).and_then(|pending| {
        if fits(pending, &lines, env.max_spool_bytes) {
            append_locked(lines.into_iter().map(Ok), env.spool, env.lock_attempts, &mut pause_between_lock_attempts).map(|_appended| true)
        } else {
            Ok(false)
        }
    });
    written.unwrap_or_else(|error| {
        warn!(kind = ?error.kind(), state, "winget deferral line not written");
        false
    })
}


/// Counts one skipped winget step; the first one is reported, and tried again in the next round while its line cannot be written.
pub fn note_deferred(env: &PollEnv<'_>, deferral: &mut Deferral) {
    deferral.rounds = deferral.rounds.saturating_add(1);
    if deferral.rounds == 1 {
        warn!("winget step skipped, a deploy is running winget");
    }
    if !deferral.told {
        deferral.told = spool_deferral(env, STATE_DEFERRED, deferral.rounds);
    }
}


/// Reports that the winget step runs again and how many rounds skipped it; the count is kept while its line cannot be written.
pub fn note_resumed(env: &PollEnv<'_>, deferral: &mut Deferral) {
    if deferral.rounds > 0 && spool_deferral(env, STATE_RESUMED, deferral.rounds) {
        *deferral = Deferral::default();
    }
}
