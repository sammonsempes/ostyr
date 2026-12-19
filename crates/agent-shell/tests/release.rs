#![cfg(unix)]

use agent_shell::spawn::spawn_pty;
use futures_util::StreamExt;
use std::path::Path;
use std::time::Duration;


const WARM_THREADS: usize = 3;


const SESSIONS: usize = 20;


const POLL_ATTEMPTS: usize = 600;


const POLL_PAUSE: Duration = Duration::from_millis(50);


fn count_entries(directory: &str) -> usize {
    std::fs::read_dir(directory).map_or(usize::MAX, |entries| entries.filter(|entry| entry.is_ok()).count())
}


fn counts() -> (usize, usize) {
    (count_entries("/proc/self/fd"), count_entries("/proc/self/task"))
}


fn run_session(runtime: &tokio::runtime::Runtime, directory: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let args = vec!["-c".to_owned(), "true".to_owned()];
    let mut handle = spawn_pty("/bin/sh", &args, &[], directory)?;
    runtime.block_on(handle.output.by_ref().for_each(|_chunk| std::future::ready(())));
    drop(handle);
    Ok(())
}


fn settled(baseline: (usize, usize)) -> bool {
    (0..POLL_ATTEMPTS).any(|_attempt| {
        let (descriptors, threads) = counts();
        let done = descriptors <= baseline.0 && threads <= baseline.1;
        if !done {
            std::thread::sleep(POLL_PAUSE);
        }
        done
    })
}


#[test]
fn ended_sessions_release_their_threads_and_descriptors() -> Result<(), Box<dyn std::error::Error>> {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let directory = tempfile::tempdir()?;
    run_session(&runtime, directory.path())?;
    let baseline = (0..POLL_ATTEMPTS)
        .find_map(|_attempt| {
            std::thread::sleep(POLL_PAUSE);
            let current = counts();
            (current.1 <= WARM_THREADS).then_some(current)
        })
        .unwrap_or_else(counts);
    (0..SESSIONS).try_for_each(|_session| run_session(&runtime, directory.path()))?;
    let released = settled(baseline);
    let after = counts();
    assert!(
        released,
        "baseline fd={} threads={} after fd={} threads={}",
        baseline.0, baseline.1, after.0, after.1
    );
    Ok(())
}
