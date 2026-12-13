#![cfg(target_os = "linux")]


#[path = "common/refused_site.rs"]
mod refused_site;
#[path = "common/types.rs"]
mod types;


use cert_inventory::serve::start_with_reload_spawn;
use core_config::thread::ThreadRefused;
use refused_site::{at_once, instant, refuse, write_site, OS_MARKER};
use std::fs;
use std::io;
use std::path::Path;
use std::time::Duration;
use tempfile::tempdir;
use types::TestResult;


const RELOAD_THREAD: &str = "cert-reload";


const ESRCH: i32 = 3;


const MAX_POLLS: usize = 3000;


const POLL_PAUSE: Duration = Duration::from_millis(10);


fn comm_of(path: &Path) -> io::Result<String> {
    fs::read_to_string(path.join("comm")).or_else(|error| {
        if error.raw_os_error() == Some(ESRCH) || error.kind() == io::ErrorKind::NotFound {
            Ok(String::new())
        } else {
            Err(error)
        }
    })
}


fn reload_threads() -> io::Result<usize> {
    let names = fs::read_dir("/proc/self/task")?
        .map(|entry| entry.and_then(|task| comm_of(&task.path())))
        .collect::<io::Result<Vec<_>>>()?;
    Ok(names.iter().filter(|name| name.trim() == RELOAD_THREAD).count())
}


fn left_after_polling() -> io::Result<usize> {
    let gone = (0..MAX_POLLS).find_map(|_| {
        let count = reload_threads();
        if matches!(count, Ok(0)) {
            Some(count)
        } else {
            std::thread::sleep(POLL_PAUSE);
            None
        }
    });
    gone.unwrap_or_else(reload_threads)
}


async fn refused_start(base: &Path) -> Result<ThreadRefused, Box<dyn std::error::Error>> {
    let settings_file = write_site(base)?;
    let error = start_with_reload_spawn(&settings_file, 1, at_once, instant, refuse)
        .await
        .err()
        .ok_or("expected a refusal")?;
    let refused = error
        .downcast::<ThreadRefused>()
        .map_err(|other| format!("not a ThreadRefused: {other}"))?;
    Ok(*refused)
}


#[tokio::test(flavor = "multi_thread")]
async fn no_reload_thread_is_left_after_a_refused_start() -> TestResult {
    assert_eq!(reload_threads()?, 0);
    let dir = tempdir()?;
    let refused = refused_start(dir.path()).await?;
    assert_eq!(refused.thread, RELOAD_THREAD);
    assert_eq!(refused.kind, io::ErrorKind::WouldBlock);
    assert!(!format!("{refused} {refused:?}").contains(OS_MARKER));
    assert_eq!(left_after_polling()?, 0, "a cert-reload thread outlived the refused start");
    Ok(())
}
