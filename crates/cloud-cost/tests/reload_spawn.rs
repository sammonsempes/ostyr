#![cfg(unix)]


#[path = "common/logging.rs"]
mod logging;
#[path = "common/rig.rs"]
mod rig_support;
#[path = "common/s3.rs"]
mod s3;
#[path = "common/site.rs"]
mod site_support;
#[path = "common/types.rs"]
mod types;


use cloud_cost::error::ReloadThreadError;
use cloud_cost::serve::{early_reload, keep_reloads, start_spawning, Finish, RunControl, Tools, PRODUCTION_SPAWN};
use cloud_cost::service::{load_service, open_live};
use core_audit::log::genesis_log;
use core_config::types::ReloadBody;
use logging::captured;
use rig_support::{at, rig};
use s3::http;
use site_support::{count, site, statements};
use std::fs;
use std::io::{self, ErrorKind};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;
use types::TestResult;


const EAGAIN: i32 = 11;


const INTERVAL: u64 = 60;


const ONE_ROUND: usize = 1;


const NOW_MS: u64 = 1_768_867_200_000;


const MAX_POLLS: usize = 2_000;


const POLL_PAUSE: Duration = Duration::from_millis(5);


const COMM_PREFIX: &str = "core-config-rel";


fn refuse(_body: ReloadBody) -> io::Result<JoinHandle<()>> {
    Err(io::Error::from_raw_os_error(EAGAIN))
}


fn reload_threads() -> io::Result<usize> {
    let names = fs::read_dir("/proc/self/task")?
        .map(|task| task.map(|entry| fs::read_to_string(entry.path().join("comm"))))
        .map(|read| read.and_then(|comm| comm.or_else(vanished_thread)))
        .collect::<io::Result<Vec<String>>>()?;
    Ok(names.iter().filter(|comm| comm.trim_end() == COMM_PREFIX).count())
}


fn a_refused_reload_thread_stops_the_watcher_and_is_a_named_error() -> TestResult {
    logging::anchor();
    let site = rig("http://127.0.0.1:9", "http://127.0.0.1:9", INTERVAL)?;
    let service = at(&site, "service.yaml");
    let baseline = load_service(&service)?;
    let engine = Arc::new(open_live(
        &service,
        baseline,
        Box::new(|entry| core_audit::log::append(&genesis_log(io::sink()), entry)),
    )?);
    let watch_stopped = Arc::new(AtomicBool::new(false));
    let watch_flag = Arc::clone(&watch_stopped);
    let early = early_reload()?;
    let (outcome, text) = captured(|| keep_reloads(early, &engine, refuse, Box::new(move || watch_flag.store(true, Ordering::SeqCst))));
    let refused = outcome.err().ok_or("the spawn was not refused")?;
    assert!(watch_stopped.load(Ordering::SeqCst));
    assert_eq!(refused.source.kind(), ErrorKind::WouldBlock);
    assert_eq!(Arc::strong_count(&engine), 1);
    assert_eq!(settled_reload_threads()?, 0);
    assert!(text.contains("reload thread refused") && text.contains("core-config-reload"));
    let shown = format!("{refused} {refused:?} {}", refused.source);
    assert!(!shown.contains(&EAGAIN.to_string()) && !shown.contains("temporarily") && !shown.contains("os error"));
    assert!(refused.source.raw_os_error().is_none() && !text.contains("temporarily"));
    Ok(())
}


fn an_accepted_reload_thread_keeps_the_watcher_until_the_stop() -> TestResult {
    logging::anchor();
    let site = rig("http://127.0.0.1:9", "http://127.0.0.1:9", INTERVAL)?;
    let service = at(&site, "service.yaml");
    let baseline = load_service(&service)?;
    let engine = Arc::new(open_live(
        &service,
        baseline,
        Box::new(|entry| core_audit::log::append(&genesis_log(io::sink()), entry)),
    )?);
    let watch_stopped = Arc::new(AtomicBool::new(false));
    let watch_flag = Arc::clone(&watch_stopped);
    let kept = keep_reloads(
        early_reload()?,
        &engine,
        PRODUCTION_SPAWN,
        Box::new(move || watch_flag.store(true, Ordering::SeqCst)),
    )?;
    assert!(!watch_stopped.load(Ordering::SeqCst));
    assert!(cloud_cost::serve::stop_reloads(kept, &engine));
    assert!(watch_stopped.load(Ordering::SeqCst));
    Ok(())
}


fn the_production_start_maps_a_refusal_before_any_store_work() -> TestResult {
    logging::anchor();
    let mut fake_site = site("")?;
    let load = |_config: &_, _export: &_, _version: u64, _elapsed: &dyn Fn() -> Duration| Ok(cloud_cost::load::LoadOutcome::default());
    let read = |_config: &_, _tenant: &str, _query: &cloud_cost::read::DailyQuery| Ok(Vec::new());
    let now = || NOW_MS;
    let tools = Tools {
        http: &http,
        load: &load,
        read: &read,
        now_ms: &now,
        sleep: &|_slice: Duration| (),
    };
    let stop = AtomicBool::new(false);
    let file = at(&fake_site.rig, "service.yaml");
    let control = RunControl {
        rounds: ONE_ROUND,
        stop: &stop,
    };
    let refused = start_spawning(load_service, &file, &control, &tools, refuse)
        .err()
        .ok_or("the start was not refused")?;
    let named = refused.downcast::<ReloadThreadError>().map_err(|other| other.to_string())?;
    assert_eq!(named.to_string(), "the reload thread was refused");
    assert_eq!(count(&statements(&mut fake_site), "cloud_cost"), 0);
    let finish = start_spawning(load_service, &file, &control, &tools, PRODUCTION_SPAWN)?;
    assert_eq!(finish, Finish::RoundCap);
    Ok(())
}


#[test]
fn the_reload_thread_scenarios_run_in_turn_so_the_process_wide_count_is_ours() -> TestResult {
    a_refused_reload_thread_stops_the_watcher_and_is_a_named_error()?;
    an_accepted_reload_thread_keeps_the_watcher_until_the_stop()?;
    the_production_start_maps_a_refusal_before_any_store_work()
}


#[test]
fn reload_on_stream_is_gone_from_the_crate_source() -> TestResult {
    let sources = fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/src"))?
        .map(|entry| entry.map(|file| file.path()))
        .collect::<io::Result<Vec<_>>>()?;
    let texts = sources
        .iter()
        .filter(|path| path.extension().is_some_and(|extension| extension == "rs"))
        .map(fs::read_to_string)
        .collect::<io::Result<Vec<_>>>()?;
    assert!(!texts.is_empty());
    assert!(texts.iter().all(|text| !text.contains("reload_on_stream")));
    Ok(())
}


fn settled_reload_threads() -> io::Result<usize> {
    let gone = (0..MAX_POLLS).find_map(|_| match reload_threads() {
        Ok(0) => Some(Ok(0)),
        Ok(_) => {
            thread::sleep(POLL_PAUSE);
            None
        }
        Err(error) => Some(Err(error)),
    });
    gone.unwrap_or_else(reload_threads)
}


fn vanished_thread(error: io::Error) -> io::Result<String> {
    if error.kind() == ErrorKind::NotFound {
        Ok(String::new())
    } else {
        Err(error)
    }
}
