#![cfg(unix)]


use crate::agent;
use crate::session_common as session;
use crate::types;
use agent::install_agent_file;
use agent_channel::spool_dirs::accept_any_entries;
use agent_windows::agent_file::platform_openers;
use agent_windows::defender::POWERSHELL_PATH;
use agent_windows::error::RunError;
use agent_windows::lock::take_lock;
use agent_windows::metrics::MetricsHooks;
use agent_windows::model::{RunEnd, RunRequest, KNOWN_CHANNELS, WEVTUTIL_PATH};
use agent_windows::serve::{
    error_line, exit_code, install_logging, start, start_site, start_site_locked, wait_or_stop, ServeError, StartError, CREATING_OPENS,
    EXIT_ROUND_CAP,
};
use agent_windows::serve::{serve_rounds, Stop};
use agent_windows::settings::SettingsError;
use agent_windows::types::{InterruptWait, RunFn, SharedGauge, WingetLock};
use serde_json::Value;
use session::idle_session;
use siem_ingest::parse::check_message;
use std::fs;
use std::future::{pending, ready};
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::channel;
use std::time::Duration;
use tempfile::tempdir;
use time::OffsetDateTime;
use types::TestResult;


const OWNER_ONLY: u32 = 0o700;


const OPEN_TO_ALL: u32 = 0o777;


const DEFENDER_WINGET_SOFTWARE_LINES: usize = 3;


const WINGET_SUMMARIES: usize = 2;


const LINE_LIMIT: usize = 524_288;


const YEAR_2026: i64 = 1_767_225_600;


const TWO_ROUNDS: u64 = 2;


const MANY_ROUNDS: u64 = 1_000_000;


const LONG_PAUSE_SECONDS: u64 = 3_600;


const SPOOL_POLL: Duration = Duration::from_millis(5);


const SPOOL_POLL_CAP: u32 = 1_000_000;


const HANG_GUARD: Duration = Duration::from_secs(120);


const GOOD: &str = "audit_file: audit-log\n";


struct Site {
    state: PathBuf,
    spool: PathBuf,
}


/// An empty answer to every query, and no verdict on a channel's configuration.
fn empty_output(request: &RunRequest<'_>, _sink: &mut dyn FnMut(&[u8])) -> Result<RunEnd, RunError> {
    let config = request.args.first().is_some_and(|name| name == "gl");
    Ok(if config { RunEnd::Failed(None) } else { RunEnd::Done })
}


fn instantly(_seconds: u64) -> Duration {
    Duration::ZERO
}


fn one_hour(_seconds: u64) -> Duration {
    Duration::from_secs(LONG_PAUSE_SECONDS)
}


async fn spooled_lines_reach(spool: PathBuf, wanted: usize) -> io::Result<()> {
    let mut attempts = 0;
    while fs::read_to_string(&spool).map_or(0, |text| text.lines().count()) < wanted && attempts < SPOOL_POLL_CAP {
        tokio::time::sleep(SPOOL_POLL).await;
        attempts += 1;
    }
    Ok(())
}


fn site(root: &Path, settings: Option<&str>) -> Result<Site, Box<dyn std::error::Error>> {
    let state = root.join("state");
    let spool_dir = root.join("spool");
    [&state, &spool_dir].iter().try_for_each(|directory| {
        fs::create_dir(directory)?;
        fs::set_permissions(directory, fs::Permissions::from_mode(OWNER_ONLY))
    })?;
    settings.map_or(Ok(()), |text| fs::write(state.join("settings.yaml"), text))?;
    install_agent_file(&state, &spool_dir.join("spool"))?;
    Ok(Site {
        state,
        spool: spool_dir.join("spool"),
    })
}


fn refused_start(settings: Option<&str>) -> Result<StartError, Box<dyn std::error::Error>> {
    let root = tempdir()?;
    let made = site(root.path(), settings)?;
    Ok(start_site(&made.state, &made.spool, accept_any_entries)
        .err()
        .ok_or("the start was accepted")?)
}


#[test]
fn a_good_site_starts_and_the_audit_file_is_made() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path(), Some(GOOD))?;
    start_site(&made.state, &made.spool, accept_any_entries)?;
    assert!(made.state.join("audit-log").is_file());
    Ok(())
}


#[test]
fn the_start_empties_a_stale_staged_update_under_the_lock() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path(), Some(GOOD))?;
    let stage = made.state.join("update").join("stage");
    fs::create_dir_all(&stage)?;
    fs::write(stage.join("leftover.exe"), "x")?;
    let started = start_site(&made.state, &made.spool, accept_any_entries)?;
    assert!(fs::read_dir(&stage)?.next().is_none());
    drop(started);
    Ok(())
}


#[test]
fn every_refusal_at_the_start_is_named() -> TestResult {
    assert!(matches!(refused_start(None)?, StartError::Read(_)));
    assert!(matches!(
        refused_start(Some("batch: 7\n"))?,
        StartError::Invalid(SettingsError::NoAuditFile)
    ));
    assert!(matches!(
        refused_start(Some("audit_file: nul\n"))?,
        StartError::Invalid(SettingsError::BadAuditFile)
    ));
    assert!(matches!(
        refused_start(Some("audit_file: audit\nbatch: 0\n"))?,
        StartError::Invalid(SettingsError::Range { field: "batch" })
    ));
    assert!(matches!(refused_start(Some("audit_file: 'x'\n"))?, StartError::Read(_)));
    Ok(())
}


#[test]
fn an_audit_name_that_is_a_directory_is_refused() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path(), Some(GOOD))?;
    fs::create_dir(made.state.join("audit-log"))?;
    assert!(matches!(
        start_site(&made.state, &made.spool, accept_any_entries).err(),
        Some(StartError::Audit(_))
    ));
    Ok(())
}


#[test]
fn a_state_directory_open_to_all_or_missing_is_refused() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path(), Some(GOOD))?;
    fs::set_permissions(&made.state, fs::Permissions::from_mode(OPEN_TO_ALL))?;
    assert!(matches!(
        start_site(&made.state, &made.spool, accept_any_entries).err(),
        Some(StartError::StateDir(_))
    ));
    assert!(matches!(
        start_site(&root.path().join("absent"), &made.spool, accept_any_entries).err(),
        Some(StartError::StateDir(_))
    ));
    Ok(())
}


#[test]
fn a_state_directory_that_is_a_link_is_refused() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path(), Some(GOOD))?;
    let link = root.path().join("link");
    std::os::unix::fs::symlink(&made.state, &link)?;
    assert!(matches!(
        start_site(&link, &made.spool, accept_any_entries).err(),
        Some(StartError::StateDir(_))
    ));
    Ok(())
}


#[test]
fn a_spool_directory_open_to_all_is_refused() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path(), Some(GOOD))?;
    let parent = made.spool.parent().ok_or("no parent")?;
    fs::set_permissions(parent, fs::Permissions::from_mode(OPEN_TO_ALL))?;
    assert!(matches!(
        start_site(&made.state, &made.spool, accept_any_entries).err(),
        Some(StartError::SpoolDir(_))
    ));
    Ok(())
}


struct Ran {
    made: Site,
    _root: tempfile::TempDir,
    result: Result<(), ServeError>,
}


fn at_cap(settings: Option<&str>, interrupt: InterruptWait) -> Result<Ran, Box<dyn std::error::Error>> {
    let root = tempdir()?;
    let made = site(root.path(), settings)?;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_time().build()?;
    let result = runtime.block_on(start(
        &made.state,
        &made.spool,
        (TWO_ROUNDS, idle_session()),
        empty_output,
        instantly,
        accept_any_entries,
        interrupt,
    ));
    Ok(Ran { made, _root: root, result })
}


#[test]
fn the_round_cap_is_a_named_error_with_its_own_exit_code() -> TestResult {
    let ran = at_cap(Some(GOOD), Box::pin(pending()))?;
    let (made, result) = (&ran.made, &ran.result);
    assert!(matches!(result, Err(ServeError::RoundCap)));
    assert_eq!(exit_code(result), ExitCode::from(EXIT_ROUND_CAP));
    let spooled = fs::read_to_string(&made.spool)?;
    assert_eq!(spooled.lines().count(), DEFENDER_WINGET_SOFTWARE_LINES, "{spooled}");
    assert!(spooled.contains("defender_unavailable"), "{spooled}");
    assert!(spooled.contains("windowsapps_unreadable"), "{spooled}");
    assert!(
        spooled.contains("ostyr.updates.summary") && spooled.contains("ostyr.software.summary"),
        "{spooled}"
    );
    let summaries: Vec<&str> = spooled.lines().filter(|line| line.contains(".summary\"")).collect();
    assert_eq!(summaries.len(), WINGET_SUMMARIES, "{spooled}");
    summaries.iter().try_for_each(|line| -> TestResult {
        let taken = check_message(line.as_bytes(), LINE_LIMIT)?;
        let parsed: Value = serde_json::from_str(line)?;
        let run_id = ["/ostyr/update/run_id", "/ostyr/software/run_id"]
            .iter()
            .find_map(|pointer| parsed.pointer(pointer).and_then(Value::as_i64))
            .ok_or("no run id")?;
        assert!(run_id > YEAR_2026, "the production run id is the clock: {line}");
        assert_eq!(taken.unix_timestamp(), run_id, "{line}");
        Ok(())
    })?;
    Ok(())
}


#[test]
fn a_failed_round_is_logged_and_retried_until_the_cap() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path(), Some(GOOD))?;
    fs::create_dir(&made.spool)?;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_time().build()?;
    let result = runtime.block_on(start(
        &made.state,
        &made.spool,
        (TWO_ROUNDS, idle_session()),
        empty_output,
        instantly,
        accept_any_entries,
        Box::pin(pending()),
    ));
    assert!(matches!(result, Err(ServeError::RoundCap)));
    Ok(())
}


#[test]
fn an_interrupt_ends_the_rounds_cleanly() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path(), Some(GOOD))?;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_time().build()?;
    let interrupt: InterruptWait = Box::pin(spooled_lines_reach(made.spool.clone(), DEFENDER_WINGET_SOFTWARE_LINES));
    let guarded = async {
        tokio::time::timeout(
            HANG_GUARD,
            start(
                &made.state,
                &made.spool,
                (MANY_ROUNDS, idle_session()),
                empty_output,
                one_hour,
                accept_any_entries,
                interrupt,
            ),
        )
        .await
    };
    let outcome = runtime.block_on(guarded);
    runtime.shutdown_background();
    let result = outcome?;
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(exit_code(&result), ExitCode::SUCCESS);
    let spooled = fs::read_to_string(&made.spool)?;
    assert_eq!(
        spooled.lines().count(),
        DEFENDER_WINGET_SOFTWARE_LINES,
        "the round in flight finished its spool write: {spooled}"
    );
    Ok(())
}


#[test]
fn a_failing_interrupt_wait_is_named() -> TestResult {
    let Ran { result, .. } = at_cap(Some(GOOD), Box::pin(ready(Err(io::Error::other("no signal")))))?;
    assert!(matches!(result, Err(ServeError::Interrupt(_))));
    assert_eq!(exit_code(&result), ExitCode::FAILURE);
    Ok(())
}


#[test]
fn a_bad_start_is_a_start_error_in_one_line() -> TestResult {
    let Ran { result, .. } = at_cap(None, Box::pin(pending()))?;
    let error = result.err().ok_or("started")?;
    assert!(matches!(error, ServeError::Start(StartError::Read(_))));
    let line = error_line(&error);
    assert!(line.starts_with("cannot start: settings file refused"), "{line}");
    assert!(!line.contains('\n'));
    Ok(())
}


#[test]
fn the_wait_ends_at_once_on_a_message_or_a_dropped_sender_and_not_on_a_timeout() -> TestResult {
    let (sender, receiver) = channel::<()>();
    assert!(!wait_or_stop(&receiver, instantly, 1));
    sender.send(())?;
    assert!(wait_or_stop(&receiver, instantly, 1));
    drop(sender);
    assert!(wait_or_stop(&receiver, instantly, 1));
    Ok(())
}


#[test]
fn logging_installs_once() -> TestResult {
    let first = install_logging();
    let second = install_logging();
    assert!(first.is_ok());
    assert!(matches!(second, Err(ServeError::Logging(_))));
    Ok(())
}


#[test]
fn a_lock_taken_by_the_caller_is_kept_by_the_started_site_and_no_second_one_is_taken() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path(), Some(GOOD))?;
    let lock = take_lock(&made.state)?;
    let started = start_site_locked(
        &made.state,
        &made.spool,
        accept_any_entries,
        (&platform_openers(), &CREATING_OPENS),
        Some(lock),
    )?;
    let second = start_site(&made.state, &made.spool, accept_any_entries).err().ok_or("two holders")?;
    assert!(matches!(second, StartError::Lock(_)), "{second:?}");
    drop(started);
    start_site(&made.state, &made.spool, accept_any_entries)?;
    Ok(())
}


fn cpu_reading() -> io::Result<sys_windows::host_metrics::CpuTimes> {
    Err(io::Error::from(io::ErrorKind::Unsupported))
}


fn memory_reading() -> io::Result<sys_windows::host_metrics::MemoryStatus> {
    Err(io::Error::from(io::ErrorKind::Unsupported))
}


fn uptime_reading() -> u64 {
    1
}


fn drive_reading(_root: &str) -> io::Result<u32> {
    Err(io::Error::from(io::ErrorKind::NotFound))
}


fn disk_reading(_root: &str) -> io::Result<sys_windows::host_metrics::DiskSpace> {
    Err(io::Error::from(io::ErrorKind::NotFound))
}


fn computer_reading() -> Option<String> {
    Some("PC-02".to_owned())
}


fn injected_hooks() -> Option<MetricsHooks> {
    Some(MetricsHooks {
        cpu: cpu_reading,
        memory: memory_reading,
        uptime_milliseconds: uptime_reading,
        drive_type: drive_reading,
        disk_space: disk_reading,
        computer_name: computer_reading,
    })
}


#[test]
fn serve_rounds_runs_the_metrics_hooks_it_is_given_in_its_rounds() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path(), Some(GOOD))?;
    let started = start_site(&made.state, &made.spool, accept_any_entries)?;
    let (_keep, receiver) = channel::<()>();
    let stopping = AtomicBool::new(false);
    let ended = serve_rounds(
        &started,
        (&made.state, &made.spool),
        (1, empty_output, instantly),
        (&receiver, &stopping),
        (None, injected_hooks, &WingetLock::default()),
    );
    assert_eq!(ended, Stop::RoundCap);
    let spooled = fs::read_to_string(&made.spool)?;
    assert!(spooled.contains("ostyr.host_metrics"), "{spooled}");
    Ok(())
}


const DEFENDER_ANSWER: &[u8] = br#"{"status":{"AMServiceEnabled":true,"RealTimeProtectionEnabled":true},"preference":null}"#;


const LOST_WRITES: u64 = 4;


fn answers_as_defender(request: &RunRequest<'_>, sink: &mut dyn FnMut(&[u8])) -> Result<RunEnd, RunError> {
    if request.program == POWERSHELL_PATH {
        sink(DEFENDER_ANSWER);
    }
    Ok(RunEnd::Done)
}


fn defender_fails(request: &RunRequest<'_>, _sink: &mut dyn FnMut(&[u8])) -> Result<RunEnd, RunError> {
    Ok(if request.program == POWERSHELL_PATH {
        RunEnd::Failed(Some(1))
    } else {
        RunEnd::Done
    })
}


fn no_hooks() -> Option<MetricsHooks> {
    None
}


fn line_of_one_round(run: RunFn, dataset: &str, stopped: bool) -> Result<Value, Box<dyn std::error::Error>> {
    let root = tempdir()?;
    let made = site(root.path(), Some(GOOD))?;
    let started = start_site(&made.state, &made.spool, accept_any_entries)?;
    let (_keep, receiver) = channel::<()>();
    let stopping = AtomicBool::new(stopped);
    let gauge = SharedGauge::default();
    gauge.lost.store(LOST_WRITES, Ordering::SeqCst);
    let before = OffsetDateTime::now_utc();
    serve_rounds(
        &started,
        (&made.state, &made.spool),
        (1, run, instantly),
        (&receiver, &stopping),
        (Some(&gauge), no_hooks, &WingetLock::default()),
    );
    let after = OffsetDateTime::now_utc();
    let spooled = fs::read_to_string(&made.spool)?;
    let wanted = format!("\"dataset\":\"{dataset}\"");
    let lines: Vec<&str> = spooled.lines().filter(|line| line.contains(&wanted)).collect();
    assert_eq!(lines.len(), 1, "{spooled}");
    let line = lines.first().ok_or("no line")?;
    let taken = check_message(line.as_bytes(), LINE_LIMIT)?;
    assert!(before <= taken && taken <= after, "{before} {taken} {after}");
    Ok(serde_json::from_str(line)?)
}


#[test]
fn the_rounds_spool_defender_and_log_lines_the_platform_accepts_with_the_time_of_the_clock() -> TestResult {
    let good = line_of_one_round(answers_as_defender, "ostyr.windows.defender", false)?;
    assert_eq!(good.pointer("/ostyr/defender/service"), Some(&Value::from("on")));
    assert_eq!(good.pointer("/ostyr/defender/real_time"), Some(&Value::from("on")));
    assert_eq!(good.pointer("/ostyr/defender/antivirus"), Some(&Value::from("unknown")));
    let failed = line_of_one_round(defender_fails, "ostyr.windows.defender", false)?;
    assert_eq!(failed.pointer("/ostyr/defender/refused"), Some(&Value::from("exit_nonzero")));
    assert_eq!(failed.pointer("/ostyr/defender/service"), Some(&Value::from("unknown")));
    let lost = line_of_one_round(answers_as_defender, "ostyr.agent.log", false)?;
    assert_eq!(lost.pointer("/agent/log_lost"), Some(&Value::from(LOST_WRITES)));
    Ok(())
}


#[test]
fn a_stop_during_the_defender_step_is_no_exit_code_not_a_defender_fault() -> TestResult {
    let stopped = line_of_one_round(answers_as_defender, "ostyr.windows.defender", true)?;
    assert_eq!(stopped.pointer("/ostyr/defender/refused"), Some(&Value::from("no_exit_code")));
    Ok(())
}


fn answers_defender_off(request: &RunRequest<'_>, sink: &mut dyn FnMut(&[u8])) -> Result<RunEnd, RunError> {
    if request.program == POWERSHELL_PATH {
        sink(br#"{"status":{"AMServiceEnabled":false},"preference":null}"#);
    }
    Ok(RunEnd::Done)
}


#[test]
fn a_stop_before_the_second_reading_sends_nothing_and_the_next_start_begins_again() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path(), Some(GOOD))?;
    (0..TWO_ROUNDS).try_for_each(|_| -> TestResult {
        let started = start_site(&made.state, &made.spool, accept_any_entries)?;
        let (stop, receiver) = channel::<()>();
        stop.send(())?;
        let ended = serve_rounds(
            &started,
            (&made.state, &made.spool),
            (MANY_ROUNDS, answers_defender_off, one_hour),
            (&receiver, &AtomicBool::new(false)),
            (None, no_hooks, &WingetLock::default()),
        );
        assert_eq!(ended, Stop::Interrupted);
        let spooled = fs::read_to_string(&made.spool)?;
        assert!(spooled.contains("ostyr.updates.summary"), "{spooled}");
        assert!(!spooled.contains("ostyr.windows.defender"), "{spooled}");
        Ok(())
    })
}


const CONFIG_BYTES: usize = 65_536;


const CONFIG_SECONDS: u64 = 30;


const THREE_ROUNDS: u64 = 3;


const HELD: &str = "{\"held\":1}\n{\"held\":2}\n";


/// Every channel is empty and disabled; a configuration asked in any other form than the tool's gets no usable answer.
fn every_channel_disabled(request: &RunRequest<'_>, sink: &mut dyn FnMut(&[u8])) -> Result<RunEnd, RunError> {
    let words: Vec<&str> = request.args.iter().map(String::as_str).collect();
    let bounded = request.program == WEVTUTIL_PATH && request.max_bytes == CONFIG_BYTES && request.deadline_seconds == CONFIG_SECONDS;
    Ok(match words.as_slice() {
        ["gl", name, "/f:xml"] if bounded => {
            sink(format!("<channel name=\"{name}\" enabled=\"false\" type=\"Operational\">").as_bytes());
            RunEnd::Done
        }
        ["gl", ..] => RunEnd::Failed(Some(1)),
        _ => RunEnd::Done,
    })
}


fn rounds_of(made: &Site, stopped: bool) -> Result<(OffsetDateTime, OffsetDateTime), Box<dyn std::error::Error>> {
    let started = start_site(&made.state, &made.spool, accept_any_entries)?;
    let (_keep, receiver) = channel::<()>();
    let stopping = AtomicBool::new(stopped);
    let before = OffsetDateTime::now_utc();
    serve_rounds(
        &started,
        (&made.state, &made.spool),
        (THREE_ROUNDS, every_channel_disabled, instantly),
        (&receiver, &stopping),
        (None, no_hooks, &WingetLock::default()),
    );
    Ok((before, OffsetDateTime::now_utc()))
}


fn channel_lines(text: &str) -> Vec<&str> {
    text.lines().filter(|line| line.contains("\"dataset\":\"ostyr.agent.channel\"")).collect()
}


#[test]
fn the_rounds_tell_the_state_of_each_channel_once_per_start_after_what_the_spool_holds() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path(), Some(GOOD))?;
    fs::write(&made.spool, HELD)?;
    let (before, after) = rounds_of(&made, false)?;
    let first = fs::read_to_string(&made.spool)?;
    assert!(first.starts_with(HELD), "{first}");
    let told = channel_lines(&first);
    assert_eq!(told.len(), KNOWN_CHANNELS.len(), "{first}");
    told.iter().zip(KNOWN_CHANNELS).try_for_each(|(line, channel)| -> TestResult {
        let taken = check_message(line.as_bytes(), LINE_LIMIT)?;
        assert!(before <= taken && taken <= after, "{before} {taken} {after}");
        let parsed: Value = serde_json::from_str(line)?;
        let wanted = serde_json::json!({"name": channel.key, "state": "disabled", "previous": "unknown"});
        assert_eq!(parsed.pointer("/agent/sensor"), Some(&wanted));
        Ok(())
    })?;
    rounds_of(&made, false)?;
    let second = fs::read_to_string(&made.spool)?;
    let added = second.strip_prefix(&first).ok_or("the second start rewrote the spool")?;
    assert_eq!(channel_lines(added).len(), KNOWN_CHANNELS.len(), "{added}");
    Ok(())
}


#[test]
fn a_stop_seen_before_the_first_query_tells_no_state() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path(), Some(GOOD))?;
    rounds_of(&made, true)?;
    let spooled = fs::read_to_string(&made.spool)?;
    assert!(channel_lines(&spooled).is_empty(), "{spooled}");
    Ok(())
}
