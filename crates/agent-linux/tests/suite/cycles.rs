use crate::types::TestResult;
use agent_channel::agent_app::ResetMemory;
use agent_channel::types::PauseFuture;
use agent_linux::app::{cycle_runs, AGENT_CYCLE_SECONDS};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;


const RUNS: u64 = 3;


const FAILING_RUN: usize = 2;


const PAIR: usize = 2;


#[tokio::test]
async fn every_cycle_gets_the_one_reset_memory_made_before_the_first_run() -> TestResult {
    let seen: Arc<Mutex<Vec<Arc<ResetMemory>>>> = Arc::new(Mutex::new(Vec::new()));
    let pauses: Arc<Mutex<Vec<Duration>>> = Arc::new(Mutex::new(Vec::new()));
    let recorded_pauses = Arc::clone(&pauses);
    let pause = move |delay: Duration| -> PauseFuture {
        recorded_pauses.lock().unwrap_or_else(PoisonError::into_inner).push(delay);
        Box::pin(async {})
    };
    let shared = Arc::clone(&seen);
    let succeeded = cycle_runs(RUNS, &pause, move |memory| {
        let cycle_seen = Arc::clone(&shared);
        async move {
            let mut kept = cycle_seen.lock().unwrap_or_else(PoisonError::into_inner);
            kept.push(memory);
            kept.len() != FAILING_RUN
        }
    })
    .await;
    assert_eq!(succeeded, RUNS - 1);
    let memories = seen.lock().map_err(|error| error.to_string())?;
    assert_eq!(memories.len(), usize::try_from(RUNS)?);
    assert!(memories
        .windows(PAIR)
        .all(|pair| matches!(pair, [first, second] if Arc::ptr_eq(first, second))));
    let waited = pauses.lock().map_err(|error| error.to_string())?.clone();
    assert_eq!(waited, vec![Duration::from_secs(AGENT_CYCLE_SECONDS); usize::try_from(RUNS)?]);
    Ok(())
}
