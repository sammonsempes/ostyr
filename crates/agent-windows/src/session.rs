//! The channel session beside the rounds: agent runs in cycles, and the race that ends them.

use crate::serve::Stop;
use crate::types::{CyclesFn, SessionPause};
use agent_channel::agent_app::{run_agent, AgentFile, ResetMemory};
use agent_channel::error::BlockingError;
use agent_channel::model::Executors;
use agent_channel::relay::HoldDown;
use agent_channel::spool_dirs::SpoolDirs;
use agent_channel::types::{PauseFn, PauseFuture};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tracing::warn;


/// Pause between two agent runs; a run ends when its streams end, the next one claims the events spooled meanwhile.
pub const AGENT_CYCLE_SECONDS: u64 = 5;


/// Longest cause text that is logged.
pub const MAX_FAILURE_CHARS: usize = 200;


/// Start of the visible cut marker a logged cause carries when it was longer than `MAX_FAILURE_CHARS`.
pub const FAILURE_CUT_MARKER: &str = "...[cut";


/// The production pause: a real sleep.
pub fn sleep_pause(delay: Duration) -> PauseFuture {
    Box::pin(tokio::time::sleep(delay))
}


/// How the session paces itself: the pause and the number of cycles before it ends like the round cap.
#[derive(Clone, Copy)]
pub struct SessionConfig {
    pub pause: SessionPause,
    pub max_cycles: u64,
    pub cycles: CyclesFn,
}


/// The production session: `run_cycles`.
pub fn boxed_cycles<'a>(
    agent: &'a AgentFile,
    checked: &'a SpoolDirs,
    executors: &'a Executors<'a>,
    session: &'a SessionConfig,
) -> Pin<Box<dyn Future<Output = u64> + 'a>> {
    Box::pin(run_cycles(agent, checked, executors, session))
}


/// What ended the service body.
#[derive(Debug)]
pub enum Ended {
    Interrupted(std::io::Result<()>),
    Rounds(Result<Stop, BlockingError>),
    SessionEnded(u64),
}


/// The refusal of a run is logged once per distinct cause, never once per cycle; the logged text is cut at `MAX_FAILURE_CHARS` and then says how many characters were omitted.
pub fn note_failure(last: &mut Option<String>, failure: &str) -> bool {
    let cut: String = failure.chars().take(MAX_FAILURE_CHARS).collect();
    let fresh = last.as_deref() != Some(cut.as_str());
    let omitted = failure.chars().count().saturating_sub(MAX_FAILURE_CHARS);
    let logged = if omitted > 0 {
        format!("{cut}{FAILURE_CUT_MARKER}, {omitted} characters omitted]")
    } else {
        cut.clone()
    };
    if fresh {
        warn!(failure = logged, "agent run failed");
        *last = Some(cut);
    }
    fresh
}


/// One run's result: a success clears the remembered cause, a failure is noted once per distinct cause. Returns 1 for a success.
pub fn settle_run(result: Result<(), String>, last: &mut Option<String>) -> u64 {
    match result {
        Ok(()) => {
            *last = None;
            1
        }
        Err(failure) => {
            note_failure(last, &failure);
            0
        }
    }
}


/// One agent run over the platform's judged readers (`run_agent`, never a plain reader); the failure is its text.
pub async fn run_once(
    agent: &AgentFile,
    checked: &SpoolDirs,
    executors: &Executors<'_>,
    pause: &PauseFn,
    hold: &HoldDown,
    memory: &Arc<ResetMemory>,
) -> Result<(), String> {
    run_agent(agent, checked, pause, executors, hold, memory)
        .await
        .map(drop)
        .map_err(|failure| failure.to_string())
}


/// Runs the agent `max_cycles` times with the same executors; a failed run is logged and the next one starts after the pause. Returns the runs that succeeded.
pub async fn run_cycles(agent: &AgentFile, checked: &SpoolDirs, executors: &Executors<'_>, session: &SessionConfig) -> u64 {
    let hold = HoldDown::default();
    let hold_ref = &hold;
    let pause = &session.pause;
    cycle_runs(session.max_cycles, pause, |memory| async move {
        run_once(agent, checked, executors, pause, hold_ref, &memory).await
    })
    .await
}


/// The loop of `run_cycles`: one `ResetMemory` for the whole process, handed to every run; returns the runs that succeeded.
pub async fn cycle_runs<Run, Outcome>(max_cycles: u64, pause: &PauseFn, run: Run) -> u64
where
    Run: Fn(Arc<ResetMemory>) -> Outcome,
    Outcome: Future<Output = Result<(), String>>,
{
    let memory = Arc::new(ResetMemory::default());
    let mut succeeded = 0;
    let mut last = None;
    for _ in 0..max_cycles {
        let result = run(Arc::clone(&memory)).await;
        succeeded += settle_run(result, &mut last);
        pause(Duration::from_secs(AGENT_CYCLE_SECONDS)).await;
    }
    succeeded
}


/// Raises the stop flag the moment the future resolves, before the race that holds it drops the other futures (and so the executors).
pub async fn then_stop<Output>(future: impl Future<Output = Output>, stopping: &AtomicBool) -> Output {
    let output = future.await;
    stopping.store(true, Ordering::SeqCst);
    output
}


/// The first of: the interrupt, the rounds worker ending, the session ending (its future is dropped here, whatever the order).
pub async fn race(
    interrupt: impl Future<Output = std::io::Result<()>>,
    rounds: impl Future<Output = Result<Stop, BlockingError>>,
    session: impl Future<Output = u64>,
) -> Ended {
    tokio::select! {
        biased;
        waited = interrupt => Ended::Interrupted(waited),
        done = rounds => Ended::Rounds(done),
        cycles = session => Ended::SessionEnded(cycles),
    }
}
