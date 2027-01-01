use crate::blocking::{blocking_error, on_thread, CURSOR_SITE, CURSOR_THREAD, POLL_SITE, POLL_THREAD};
use crate::cursor::{open_state_dir, read_cursor};
use crate::error::SourceError;
use crate::follow::poll;
use crate::model::{Cursor, Follower, Paths, Report, SourceSettings, StateDir, Totals};
use crate::types::{SharedFollower, SharedSource};
use agent_channel::blocking::start_on_thread;
use agent_channel::error::BlockingError;
use agent_channel::types::{PauseFn, SpawnFn};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;


/// The pause after a poll that found no export file.
pub const MISSING_EXPORT_PAUSE_SECONDS: u64 = 30;


/// The pause after a poll: `poll_millis`, and at least `MISSING_EXPORT_PAUSE_SECONDS` when this poll found no export file.
pub fn poll_pause(outcome: &Result<Report, SourceError>, poll_millis: u64) -> Duration {
    let usual = Duration::from_millis(poll_millis);
    match outcome {
        Ok(report) if report.missing => usual.max(Duration::from_secs(MISSING_EXPORT_PAUSE_SECONDS)),
        _ => usual,
    }
}


/// Adds one poll to the totals; a failed poll is logged and counted, the next poll tries again, and a missing export file is logged once per absence.
pub fn tally(totals: Totals, outcome: Result<Report, SourceError>) -> Totals {
    match outcome {
        Ok(report) => {
            if report.missing && !totals.waiting {
                tracing::warn!("export file not found, waiting for it");
            }
            if totals.refused {
                tracing::info!("export polls run again");
            }
            Totals {
                polls: totals.polls + 1,
                spooled: totals.spooled + report.spooled,
                malformed: totals.malformed + report.malformed,
                unknown: totals.unknown + report.unknown,
                oversized: totals.oversized + report.oversized,
                fim: totals.fim + report.fim,
                collapsed: totals.collapsed + report.collapsed,
                dedup_table_full: totals.dedup_table_full + report.dedup_table_full,
                rotations: totals.rotations + u64::from(report.rotated),
                waiting: report.missing,
                refused: false,
                ..totals
            }
        }
        Err(error) => {
            let refused = matches!(error, SourceError::Blocking { .. });
            if refused && !totals.refused {
                tracing::warn!(%error, "export poll could not start, retrying every poll");
            } else if !refused {
                tracing::warn!(%error, "export poll failed");
            }
            Totals {
                polls: totals.polls + 1,
                failures: totals.failures + 1,
                refused,
                ..totals
            }
        }
    }
}


/// One poll on its own thread, so file reads never stall the async tasks (the agent keepalive); the follower stays behind its lock, so a refused start loses nothing. A refused start is a failed poll; a lost result or a poisoned lock ends the source.
pub async fn poll_blocking(
    follower: SharedFollower,
    state: Arc<StateDir>,
    paths: Paths,
    settings: Arc<SourceSettings>,
    line_limit: usize,
) -> Result<Result<Report, SourceError>, SourceError> {
    let spawn = paths.spawn;
    let started = start_on_thread(spawn, POLL_THREAD, move || {
        follower
            .lock()
            .inspect_err(|error| tracing::error!(%error, "export follower lock poisoned"))
            .ok()
            .map(|mut held| poll(&mut held, &state, &paths, &settings, line_limit))
    });
    match started {
        Err(source) => Ok(Err(blocking_error(POLL_SITE, source))),
        Ok(pending) => pending
            .await
            .map_err(|source| blocking_error(POLL_SITE, source))?
            .ok_or_else(|| blocking_error(POLL_SITE, BlockingError::Lost)),
    }
}


/// The start checks and the cursor read, on their own thread: a hostile state directory must not stall the async tasks.
pub async fn load_cursor_blocking(spawn: SpawnFn, cursor_file: PathBuf) -> Result<(StateDir, Cursor), SourceError> {
    on_thread(spawn, CURSOR_SITE, CURSOR_THREAD, move || {
        let state = open_state_dir(&cursor_file)?;
        let cursor = read_cursor(&state, &cursor_file)?;
        Ok((state, cursor))
    })
    .await?
}


/// Polls `max_polls` times, reading the settings snapshot afresh each time so a reload applies to the next poll; `pause` is injected.
pub async fn run_source(shared: &SharedSource, paths: &Paths, line_limit: usize, max_polls: u64, pause: &PauseFn) -> Result<Totals, SourceError> {
    let (opened, cursor) = load_cursor_blocking(paths.spawn, paths.cursor_file.clone()).await?;
    let state = Arc::new(opened);
    let follower = Arc::new(Mutex::new(Follower {
        cursor,
        ..Follower::default()
    }));
    let mut totals = Totals::default();
    for _ in 0..max_polls {
        let settings = shared.load_full();
        let outcome = poll_blocking(
            Arc::clone(&follower),
            Arc::clone(&state),
            paths.clone(),
            Arc::clone(&settings),
            line_limit,
        )
        .await?;
        let delay = poll_pause(&outcome, settings.poll_millis);
        totals = tally(totals, outcome);
        pause(delay).await;
    }
    Ok(totals)
}
