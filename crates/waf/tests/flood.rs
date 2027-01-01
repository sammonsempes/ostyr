#![cfg(target_os = "linux")]

use signal_hook::consts::{SIGHUP, SIGTERM};
use signal_hook::low_level::raise;
use std::error::Error;
use std::sync::atomic::Ordering;
use std::thread::sleep;
use std::time::Duration;
use waf::limits::SIGNAL_QUEUE;
use waf::serve::signal_source;


const HANG_GUARD: Duration = Duration::from_secs(120);


const POLL_STEP: Duration = Duration::from_millis(10);


const POLL_ATTEMPTS: usize = 6_000;


const EXTRA_HANGUPS: usize = 4;


#[test]
fn a_stop_behind_more_hangups_than_the_queue_holds_raises_the_flag_before_anything_is_read() -> Result<(), Box<dyn Error>> {
    let feed = signal_source()?;
    (0..SIGNAL_QUEUE + EXTRA_HANGUPS).try_for_each(|_| {
        raise(SIGHUP)?;
        sleep(POLL_STEP);
        Ok::<(), Box<dyn Error>>(())
    })?;
    assert!(!feed.stopping.load(Ordering::SeqCst));
    raise(SIGTERM)?;
    let raised = (0..POLL_ATTEMPTS).any(|_| {
        let seen = feed.stopping.load(Ordering::SeqCst);
        if !seen {
            sleep(POLL_STEP);
        }
        seen
    });
    assert!(raised);
    let hangups_before_the_stop = std::iter::repeat_with(|| feed.events.recv_timeout(HANG_GUARD))
        .take(SIGNAL_QUEUE + EXTRA_HANGUPS + 1)
        .map_while(Result::ok)
        .position(|signal| signal == SIGTERM);
    assert!(hangups_before_the_stop.is_some_and(|count| count <= SIGNAL_QUEUE));
    Ok(())
}
