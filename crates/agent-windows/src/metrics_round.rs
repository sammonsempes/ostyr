//! The host-metrics step of a round: room is checked before the readers run and again with the line, one warn per episode.

use crate::error::PollError;
use crate::metrics::{busy_ratio, metrics_line, read_sample, MetricsHooks};
use crate::model::PollEnv;
use crate::room::{fits, pending_bytes, refused_bytes};
use crate::round::{defender_due, next_waited, DefenderStep, RoundState};
use crate::settings::{MetricsSettings, Settings};
use agent_channel::spool::{append_locked, pause_between_lock_attempts};
use sys_windows::host_metrics::CpuTimes;
use tracing::warn;


/// One sample appended as one line; the CPU counters of this sample are kept for the next ratio.
pub fn spool_metrics(
    env: &mut PollEnv<'_>,
    hooks: &MetricsHooks,
    settings: &MetricsSettings,
    previous: &mut Option<CpuTimes>,
    blocked: &mut bool,
) -> Result<DefenderStep, PollError> {
    let limit = env.max_spool_bytes;
    let before = pending_bytes(env.spool).map_err(PollError::SpoolSize)?;
    if before >= limit {
        if !*blocked {
            warn!(pending = before, limit, "spool full, host metrics not read");
        }
        *blocked = true;
        Ok(DefenderStep::NoRoom)
    } else {
        let sample = read_sample(hooks, settings);
        let name = (hooks.computer_name)();
        let line = metrics_line(&sample, name.as_deref(), busy_ratio(*previous, sample.cpu));
        *previous = sample.cpu;
        let lines = [line];
        let within = lines.iter().all(|found| found.len() <= env.line_limit);
        let room = within && fits(before, &lines, limit);
        let refused = refused_bytes(&lines);
        if !room && !*blocked {
            warn!(pending = before, refused, limit, within, "host metrics line refused");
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
}


/// The metrics run of the round, when the hooks are wired, the section is enabled and it is due; a disabled round forgets the wait and the counters so a re-enable samples at once. `true` when it ran.
pub fn run_metrics_step(env: &mut PollEnv<'_>, round: &mut RoundState, snapshot: &Settings) -> Result<bool, PollError> {
    match round.metrics {
        Some(hooks) if snapshot.metrics.enabled => {
            if defender_due(round.metrics_waited, snapshot.metrics.interval_seconds) {
                let step = spool_metrics(env, &hooks, &snapshot.metrics, &mut round.metrics_cpu, &mut round.metrics_blocked)?;
                let ran = step != DefenderStep::NoRoom;
                if ran {
                    round.metrics_waited = Some(next_waited(round.metrics_waited, true, snapshot.poll_interval_seconds));
                }
                Ok(ran)
            } else {
                round.metrics_waited = Some(next_waited(round.metrics_waited, false, snapshot.poll_interval_seconds));
                Ok(false)
            }
        }
        Some(_) => {
            round.metrics_waited = None;
            round.metrics_cpu = None;
            Ok(false)
        }
        None => Ok(false),
    }
}
