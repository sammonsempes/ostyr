#![cfg(unix)]


mod common;
#[path = "support/site.rs"]
mod site;


use common::types::TestResult;
use core_config::types::ReloadBody;
use site::{start_clickhouse, write_site};
use sla_report::serve::{early_reload, serving_spawning, ReloadSpawns};
use std::fs;
use std::io;
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::thread::{sleep, JoinHandle};
use std::time::Duration;
use tempfile::tempdir;


const NOW: u64 = 1_792_976_400;


const SETTLE_POLLS: usize = 100;


const SETTLE_POLL: Duration = Duration::from_millis(10);


const EAGAIN: i32 = 11;


fn refuse(_body: ReloadBody) -> io::Result<JoinHandle<()>> {
    Err(io::Error::from_raw_os_error(EAGAIN))
}


fn no_rows(_request: &str) -> String {
    String::new()
}


fn no_wait(_duration: Duration, _stop: &AtomicBool) {}


fn open_descriptors() -> io::Result<usize> {
    Ok(fs::read_dir("/proc/self/fd")?.count())
}


fn settled_descriptors() -> io::Result<usize> {
    let first = open_descriptors()?;
    (0..SETTLE_POLLS).try_fold(first, |previous, _| {
        sleep(SETTLE_POLL);
        open_descriptors().map(|now| if now < previous { now } else { previous })
    })
}


fn refused_start(settings_file: &Path) -> Result<bool, Box<dyn std::error::Error>> {
    let spawns = ReloadSpawns {
        settings: refuse,
        reports: refuse,
    };
    Ok(serving_spawning(settings_file, 1, early_reload()?, &spawns, &|| NOW, &no_wait).is_err())
}


#[test]
fn a_refused_start_leaves_no_signal_registration_open() -> TestResult {
    let directory = tempdir()?;
    let stub = start_clickhouse(no_rows)?;
    let site = write_site(directory.path(), stub.port, "reports: []\n")?;
    assert!(refused_start(&site.settings_file)?);
    let before = settled_descriptors()?;
    assert!(refused_start(&site.settings_file)?);
    assert_eq!(settled_descriptors()?, before);
    assert!(stub.requests.lock().map_err(|_| "poisoned")?.is_empty());
    Ok(())
}
