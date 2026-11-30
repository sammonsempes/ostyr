#![cfg(unix)]


mod common;
#[path = "support/site.rs"]
mod site;


use common::types::TestResult;
use signal_hook::consts::SIGHUP;
use signal_hook::low_level::raise;
use site::{start_clickhouse, write_site};
use sla_report::serve::{early_reload, serving};
use std::sync::atomic::AtomicBool;
use std::time::Duration;
use tempfile::tempdir;


const NOW: u64 = 1_792_976_400;


const ONE_ROUND: u64 = 1;


const REPORTS: &str = "reports: []\n";


fn no_rows(_request: &str) -> String {
    String::new()
}


fn no_wait(_duration: Duration, _stop: &AtomicBool) {}


#[test]
fn a_sighup_before_serving_does_not_end_the_process() -> TestResult {
    let directory = tempdir()?;
    let stub = start_clickhouse(no_rows)?;
    let site = write_site(directory.path(), stub.port, REPORTS)?;
    let early = early_reload()?;
    raise(SIGHUP)?;
    let (end, stopped) = serving(&site.settings_file, ONE_ROUND, early, &|| NOW, &no_wait)?;
    assert_eq!((end.rounds, stopped), (ONE_ROUND, false));
    assert!(stub.requests.lock().map_err(|_| "poisoned")?.is_empty());
    Ok(())
}
