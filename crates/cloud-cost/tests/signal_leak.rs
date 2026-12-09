#![cfg(unix)]


#[path = "common/rig.rs"]
mod rig_support;
#[path = "common/types.rs"]
mod types;


use cloud_cost::serve::{early_reload, keep_reloads};
use cloud_cost::service::{load_service, open_live};
use core_audit::log::{append, genesis_log};
use core_config::types::ReloadBody;
use rig_support::{at, rig};
use std::fs;
use std::io;
use std::sync::Arc;
use std::thread::JoinHandle;
use types::TestResult;


const EAGAIN: i32 = 11;


const INTERVAL: u64 = 60;


fn refuse(_body: ReloadBody) -> io::Result<JoinHandle<()>> {
    Err(io::Error::from_raw_os_error(EAGAIN))
}


fn open_descriptors() -> io::Result<usize> {
    Ok(fs::read_dir("/proc/self/fd")?.count())
}


#[test]
fn a_refused_reload_thread_leaves_no_signal_registration_open() -> TestResult {
    let site = rig("http://127.0.0.1:9", "http://127.0.0.1:9", INTERVAL)?;
    let service = at(&site, "service.yaml");
    let baseline = load_service(&service)?;
    let engine = Arc::new(open_live(&service, baseline, Box::new(|entry| append(&genesis_log(io::sink()), entry)))?);
    let refusal = || -> Result<bool, Box<dyn std::error::Error>> {
        let early = early_reload()?;
        Ok(keep_reloads(early, &engine, refuse, Box::new(|| ())).is_err())
    };
    assert!(refusal()?);
    let before = open_descriptors()?;
    assert!(refusal()?);
    assert_eq!(open_descriptors()?, before);
    Ok(())
}
