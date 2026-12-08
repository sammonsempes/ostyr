#![cfg(unix)]


#[path = "common/types.rs"]
mod types;


use core_audit::log::open_file_log;
use core_config::reload::current_config;
use core_config::types::ReloadBody;
use dhcp_kea::error::ReloadStartError;
use dhcp_kea::serve::{load_settings, open_known, open_service_settings_from, open_sources, reload_audit, KnownDevices, ServiceSettings};
use dhcp_kea::signals::{early_reloads, signal_stoppers, stop_all, Reloaders, KNOWN_WORD, SETTINGS_WORD};
use std::error::Error;
use std::fs;
use std::io;
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::thread::{sleep, Builder, JoinHandle};
use std::time::Duration;
use tempfile::tempdir;
use types::TestResult;


const FIRST_NAME: &str = "f074b6-first";


const EAGAIN: i32 = 11;


const ESRCH: i32 = 3;


const NAME_POLLS: usize = 200_000;


const NAME_POLL_PAUSE: Duration = Duration::from_millis(1);


const OS_TEXT: &str = "Resource temporarily unavailable";


const MIN_INTERVAL: u64 = 10;


const TWO: usize = 2;


fn threads_named(name: &str) -> io::Result<usize> {
    let names = fs::read_dir("/proc/self/task")?
        .map(|task| task.map(|entry| fs::read_to_string(entry.path().join("comm"))))
        .map(|read| read.and_then(|comm| comm.or_else(vanished_thread)))
        .collect::<io::Result<Vec<String>>>()?;
    Ok(names.iter().filter(|comm| comm.trim_end() == name).count())
}


fn vanished_thread(error: io::Error) -> io::Result<String> {
    if error.kind() == io::ErrorKind::NotFound || error.raw_os_error() == Some(ESRCH) {
        Ok(String::new())
    } else {
        Err(error)
    }
}


fn poll_until(wanted: usize) -> io::Result<()> {
    let reached = (0..NAME_POLLS).try_fold(false, |seen, _| {
        if seen {
            Ok(seen)
        } else {
            sleep(NAME_POLL_PAUSE);
            threads_named(FIRST_NAME).map(|count| count == wanted)
        }
    })?;
    if reached {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("the thread count never reached {wanted}"),
        ))
    }
}


fn refuse(_body: ReloadBody) -> io::Result<JoinHandle<()>> {
    Err(io::Error::from_raw_os_error(EAGAIN))
}


fn spawn_first(body: ReloadBody) -> io::Result<JoinHandle<()>> {
    let thread = Builder::new().name(FIRST_NAME.to_string()).spawn(body)?;
    poll_until(1)?;
    Ok(thread)
}


fn refuse_seeing_first(_body: ReloadBody) -> io::Result<JoinHandle<()>> {
    poll_until(1)?;
    Err(io::Error::from_raw_os_error(EAGAIN))
}


fn accept_after_first(body: ReloadBody) -> io::Result<JoinHandle<()>> {
    if threads_named(FIRST_NAME)? == 0 {
        spawn_first(body)
    } else {
        Builder::new().name("f074b6-second".to_string()).spawn(body)
    }
}


struct Engines {
    settings: Arc<core_config::reload::ReloadEngine<ServiceSettings>>,
    known: Arc<core_config::reload::ReloadEngine<KnownDevices>>,
    settings_file: std::path::PathBuf,
    start_known: std::path::PathBuf,
}


fn engines(dir: &Path) -> Result<Engines, Box<dyn Error>> {
    fs::write(dir.join("leases.csv"), "")?;
    fs::write(dir.join("known.txt"), "aa:bb:cc:dd:ee:01\n\n")?;
    let settings_file = dir.join("dhcp.yaml");
    fs::write(
        &settings_file,
        format!(
            "tenant: acme\npg_settings: {}\nlease_file: {}\nknown_file: {}\naudit_file: {}\ninterval_seconds: {MIN_INTERVAL}\n\
             statement_deadline_seconds: 30\n",
            dir.join("pg.yaml").display(),
            dir.join("leases.csv").display(),
            dir.join("known.txt").display(),
            dir.join("audit.log").display(),
        ),
    )?;
    let stopping = Arc::new(AtomicBool::new(false));
    let baseline = load_settings(&settings_file)?;
    let log = Arc::new(open_file_log(&baseline.audit_file)?);
    let settings = open_service_settings_from(&settings_file, baseline, reload_audit(&log, &stopping))?;
    let start_known = current_config(&settings).known_file.clone();
    let known = open_known(&start_known, reload_audit(&log, &stopping))?;
    Ok(Engines {
        settings: Arc::new(settings),
        known: Arc::new(known),
        settings_file,
        start_known,
    })
}


fn refusal_of(result: Result<Vec<dhcp_kea::types::Stopper>, ReloadStartError>) -> Result<ReloadStartError, Box<dyn Error>> {
    Ok(result.err().ok_or("the refusal was swallowed")?)
}


fn assert_no_os_text(refused: &ReloadStartError) {
    let shown = format!("{refused} {refused:?}");
    assert!(!shown.contains(OS_TEXT) && !shown.contains("os error"), "{shown}");
    let source = Error::source(refused).map_or_else(String::new, ToString::to_string);
    assert!(!source.contains(OS_TEXT) && !source.contains("os error"), "{source}");
}


fn a_refused_first_thread_is_the_settings_error_and_starts_nothing() -> TestResult {
    let dir = tempdir()?;
    let built = engines(dir.path())?;
    let refused = refusal_of(signal_stoppers(early_reloads()?, built.settings, built.known, refuse))?;
    assert_eq!(refused.engine, SETTINGS_WORD);
    assert_eq!(refused.to_string(), "the settings reload thread could not be started");
    assert_eq!(
        Error::source(&refused)
            .and_then(|source| source.downcast_ref::<io::Error>())
            .map(io::Error::kind),
        Some(io::ErrorKind::WouldBlock)
    );
    assert_no_os_text(&refused);
    assert_eq!(threads_named(FIRST_NAME)?, 0);
    Ok(())
}


fn a_refused_second_thread_is_the_known_error_and_the_first_is_joined() -> TestResult {
    let dir = tempdir()?;
    let built = engines(dir.path())?;
    let refused = refusal_of(signal_stoppers(early_reloads()?, built.settings, built.known, refuse_after_first))?;
    assert_eq!(refused.engine, KNOWN_WORD);
    assert_eq!(refused.to_string(), "the known reload thread could not be started");
    assert_no_os_text(&refused);
    poll_until(0)?;
    Ok(())
}


fn refuse_after_first(body: ReloadBody) -> io::Result<JoinHandle<()>> {
    if threads_named(FIRST_NAME)? == 0 {
        spawn_first(body)
    } else {
        refuse_seeing_first(body)
    }
}


fn both_accepted_threads_run_and_stop_together() -> TestResult {
    let dir = tempdir()?;
    let built = engines(dir.path())?;
    let stoppers = signal_stoppers(early_reloads()?, built.settings, built.known, accept_after_first)?;
    assert_eq!(stoppers.len(), TWO);
    poll_until(1)?;
    assert!(stop_all(stoppers));
    poll_until(0)?;
    Ok(())
}


#[test]
fn open_sources_maps_the_refusal_and_dropping_the_sources_stops_the_watchers() -> TestResult {
    let dir = tempdir()?;
    let built = engines(dir.path())?;
    let mut sources = Reloaders::default();
    let refused = open_sources(
        &mut sources,
        early_reloads()?,
        (&built.settings, &built.known),
        (&built.settings_file, &built.start_known),
        refuse,
    )
    .err()
    .ok_or("the refusal was swallowed")?;
    let named = refused.downcast_ref::<ReloadStartError>().ok_or("not the named start error")?;
    assert_eq!(named.engine, SETTINGS_WORD);
    assert_eq!(sources.stoppers.len(), TWO);
    drop(sources);
    Ok(())
}


#[test]
fn the_reload_threads_are_started_through_the_injected_spawn_only() -> TestResult {
    let signals = fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/signals.rs"))?;
    assert!(!signals.contains("reload_on_stream"));
    assert!(signals.contains("start_reload_thread(early.reload, engine, spawn)"));
    Ok(())
}


#[test]
fn the_named_thread_scenarios_run_in_turn() -> TestResult {
    a_refused_first_thread_is_the_settings_error_and_starts_nothing()?;
    a_refused_second_thread_is_the_known_error_and_the_first_is_joined()?;
    both_accepted_threads_run_and_stop_together()?;
    Ok(())
}
