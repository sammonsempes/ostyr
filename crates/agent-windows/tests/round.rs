#[path = "common/engine.rs"]
mod engine;
#[path = "common/types.rs"]
mod types;


use agent_windows::defender::POWERSHELL_PATH;
use agent_windows::error::{PollError, RunError};
use agent_windows::metrics::{computer_name, host_fields, MetricsHooks};
use agent_windows::model::{
    PollEnv, RunEnd, RunRequest, CHANNEL_NOT_FOUND_EXIT, CONFIG_OUTPUT_BYTES, DEFENDER_CHANNEL, KNOWN_CHANNELS, LOCK_ATTEMPTS, MAX_EVENTS_PER_POLL,
    SECURITY, SYSMON, WEVTUTIL_PATH,
};
use agent_windows::round::{
    append_defender_line, apply_settings, defender_due, next_waited, reload_once_per_refusal, run_round, run_rounds, spool_defender_line,
    DefenderSeen, DefenderStep, RoundReport, RoundState,
};
use agent_windows::settings::{observation, Settings, MIN_OUTPUT_BYTES, MIN_SPOOL_BYTES, SETTINGS_FILE};
use agent_windows::types::{Runner, SharedObserved};
use core_config::reload::{current_config, reload, ReloadEngine};
use core_export::ecs::to_json;
use ecs_normalise::types::SeenIds;
use serde_json::{json, Value};
use siem_ingest::parse::check_message;
use std::cell::{Cell, RefCell};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use time::OffsetDateTime;
use types::TestResult;


static LOGGING: LazyLock<bool> =
    LazyLock::new(|| tracing::subscriber::set_global_default(tracing_subscriber::fmt().with_writer(std::io::sink).finish()).is_ok());


const TIME: &str = "2026-11-03T10:00:00.1234567Z";


const BOM: [u8; 2] = [0xFF, 0xFE];


const LINE_LIMIT: usize = 524_288;


const OLD_DEADLINE: u64 = 20;


const NEW_DEADLINE: u64 = 7;


const OLD_OUTPUT: usize = 4_194_304;


const NEW_BATCH: u32 = 3;


const BATCH_SEVEN: u32 = 7;


const BATCH_EIGHT: u32 = 8;


const SHORT_LOG: u64 = 5;


const LONG_LOG: u64 = 50;


const LONGER_LOG: u64 = 200;


const POLL_SECONDS: u64 = 100;


const DEFENDER_SECONDS: u64 = 300;


const DEFAULT_POLL: u64 = 10;


const BOTH: usize = 2;


const BOTH_U64: u64 = 2;


const FIVE_ROUNDS: u32 = 5;


const THREE_ROUNDS: u32 = 3;


const TWO_ROUNDS: u32 = 2;


const LAST_ROUND: usize = 2;


const ENV_DEADLINE: u64 = 9;


const QUERY_INDEX: usize = 2;


const COUNT_INDEX: usize = 3;


const SLOW_POLL: u64 = 300;


const OVER_CAP_FILL: usize = 2_097_152;


const GUARD_STEPS: u32 = 1_200;


const GUARD_STEP: Duration = Duration::from_millis(100);


const DEFENDER_TARGET: &str = "defender";


#[derive(Debug, Clone, PartialEq, Eq)]
struct Logged {
    round: usize,
    target: String,
    deadline: u64,
    max_bytes: usize,
    count: Option<String>,
    config: bool,
}


struct Lab {
    directory: tempfile::TempDir,
    path: PathBuf,
    spool: PathBuf,
    state: PathBuf,
    observed: SharedObserved,
}


fn lab(file: &str) -> Result<Lab, Box<dyn std::error::Error>> {
    LazyLock::force(&LOGGING);
    let directory = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let state = directory.path().join("state");
    fs::create_dir_all(&state)?;
    let spool_dir = directory.path().join("spool-dir");
    fs::create_dir_all(&spool_dir)?;
    let path = state.join(SETTINGS_FILE);
    fs::write(&path, file)?;
    Ok(Lab {
        spool: spool_dir.join("spool"),
        directory,
        path,
        state,
        observed: SharedObserved::default(),
    })
}


fn security(record: u64) -> String {
    format!(
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Security-Auditing'/>\
         <EventID>4625</EventID><TimeCreated SystemTime='{TIME}'/><EventRecordID>{record}</EventRecordID><Channel>Security</Channel>\
         <Computer>WIN-01</Computer></System><EventData><Data Name='TargetUserName'>bob</Data><Data Name='Status'>0xC000006D</Data>\
         <Data Name='IpAddress'>10.0.0.9</Data></EventData></Event>"
    )
}


fn wide(text: &str) -> Vec<u8> {
    BOM.into_iter().chain(text.encode_utf16().flat_map(u16::to_le_bytes)).collect()
}


fn numbers(query: &str) -> (u64, u64) {
    let digits: Vec<u64> = query
        .split(|found: char| !found.is_ascii_digit())
        .filter(|part| !part.is_empty())
        .filter_map(|part| part.parse().ok())
        .collect();
    (digits.first().copied().unwrap_or(0), digits.get(1).copied().unwrap_or(0))
}


fn serve(newest: u64, request: &RunRequest<'_>) -> String {
    let query = request.args.get(QUERY_INDEX).cloned().unwrap_or_else(String::new);
    let count: u64 = request
        .args
        .get(COUNT_INDEX)
        .map_or(1, |found| found.trim_start_matches("/c:").parse().unwrap_or(1));
    if request.program == POWERSHELL_PATH || request.args.get(1).is_some_and(|name| name == SYSMON.name) {
        String::new()
    } else if request.args.iter().any(|arg| arg == "/rd:true") {
        security(newest)
    } else if query.contains("EventRecordID=") {
        security(numbers(&query).0)
    } else {
        let (after, upper) = numbers(&query);
        (after + 1..=upper.min(after + count)).map(security).collect()
    }
}


/// An empty answer to every query, and no verdict on a channel's configuration.
fn end_of(request: &RunRequest<'_>) -> RunEnd {
    if is_config(request) {
        RunEnd::Failed(None)
    } else {
        RunEnd::Done
    }
}


fn is_config(request: &RunRequest<'_>) -> bool {
    request.args.first().is_some_and(|name| name == "gl")
}


fn logged(round: usize, request: &RunRequest<'_>) -> Logged {
    let target = if request.program == POWERSHELL_PATH {
        DEFENDER_TARGET.to_owned()
    } else {
        request.args.get(1).cloned().unwrap_or_else(String::new)
    };
    Logged {
        round,
        target,
        deadline: request.deadline_seconds,
        max_bytes: request.max_bytes,
        count: request.args.iter().find(|arg| arg.starts_with("/c:")).cloned(),
        config: is_config(request),
    }
}


struct Hooks<'a> {
    newest: &'a Cell<u64>,
    on_request: &'a mut dyn FnMut(usize, &RunRequest<'_>),
    after_round: &'a mut dyn FnMut(usize),
    fail_security: bool,
}


struct Outcome {
    reports: Result<Vec<RoundReport>, PollError>,
    log: Vec<Logged>,
    waits: Vec<u64>,
    round: RoundState,
}


fn drive(lab: &Lab, engine: &ReloadEngine<Settings>, rounds: u32, hooks: Hooks<'_>) -> Outcome {
    drive_in(lab, engine, rounds, hooks, RoundState::default())
}


fn drive_in(lab: &Lab, engine: &ReloadEngine<Settings>, rounds: u32, hooks: Hooks<'_>, previous: RoundState) -> Outcome {
    let round_index = Cell::new(0usize);
    let log: RefCell<Vec<Logged>> = RefCell::new(Vec::new());
    let Hooks {
        newest,
        on_request,
        after_round,
        fail_security,
    } = hooks;
    let mut run = |request: &RunRequest<'_>, sink: &mut dyn FnMut(&[u8])| -> Result<RunEnd, RunError> {
        log.borrow_mut().push(logged(round_index.get(), request));
        on_request(round_index.get(), request);
        sink(&wide(&serve(newest.get(), request)));
        if fail_security && request.args.get(1).is_some_and(|name| name == SECURITY.name) {
            Err(RunError::Reader)
        } else {
            Ok(end_of(request))
        }
    };
    let mut seen = SeenIds::new();
    let mut env = PollEnv {
        run: &mut run,
        encode: to_json,
        program: WEVTUTIL_PATH,
        state_dir: &lab.state,
        spool: &lab.spool,
        line_limit: LINE_LIMIT,
        lock_attempts: LOCK_ATTEMPTS,
        max_output_bytes: OLD_OUTPUT,
        deadline_seconds: 1,
        max_spool_bytes: 1,
        max_batch: 1,
        seen: &mut seen,
        now: || OffsetDateTime::UNIX_EPOCH,
    };
    let mut round = previous;
    let mut waits: Vec<u64> = Vec::new();
    let reports = run_rounds(engine, &lab.observed, rounds, &mut env, &mut round, &mut |seconds| {
        waits.push(seconds);
        after_round(round_index.get());
        round_index.set(round_index.get() + 1);
    });
    Outcome {
        reports,
        log: log.into_inner(),
        waits,
        round,
    }
}


fn quiet() -> (Cell<u64>, impl FnMut(usize, &RunRequest<'_>), impl FnMut(usize)) {
    (Cell::new(SHORT_LOG), |_: usize, _: &RunRequest<'_>| (), |_: usize| ())
}


fn targets(outcome: &Outcome, round: usize) -> Vec<String> {
    outcome
        .log
        .iter()
        .filter(|entry| entry.round == round)
        .map(|entry| entry.target.clone())
        .collect()
}


fn open(lab: &Lab) -> Result<(ReloadEngine<Settings>, Arc<AtomicUsize>), Box<dyn std::error::Error>> {
    let denied = Arc::new(AtomicUsize::new(0));
    Ok((engine::open_at(&lab.path, Arc::clone(&denied), Arc::clone(&lab.observed))?, denied))
}


fn spool_text(lab: &Lab) -> String {
    fs::read_to_string(&lab.spool).unwrap_or_else(|_| String::new())
}


fn put(path: &Path, text: &str) {
    assert!(fs::write(path, text).is_ok());
}


#[test]
fn a_round_polls_both_channels_runs_the_defender_once_and_waits_once() -> TestResult {
    let lab = lab("poll_interval_seconds: 10\n")?;
    let (engine, _) = open(&lab)?;
    let (newest, mut on_request, mut after_round) = quiet();
    let outcome = drive(
        &lab,
        &engine,
        1,
        Hooks {
            newest: &newest,
            on_request: &mut on_request,
            after_round: &mut after_round,
            fail_security: false,
        },
    );
    let reports = outcome.reports.as_ref().map_err(|error| error.to_string())?;
    let report = reports.first().ok_or("no report")?;
    assert_eq!(
        report.polled.iter().map(|(key, _)| *key).collect::<Vec<_>>(),
        vec!["sysmon", "security", "defender"]
    );
    assert!(report.defender);
    assert_eq!(outcome.waits, vec![DEFAULT_POLL]);
    assert_eq!(targets(&outcome, 0).first().map(String::as_str), Some(SYSMON.name));
    assert!(targets(&outcome, 0).iter().any(|target| target == DEFENDER_TARGET));
    assert_eq!(spool_text(&lab).matches("ostyr.windows.defender").count(), 1);
    assert_eq!(outcome.round.channels.len(), BOTH + 1);
    Ok(())
}


#[test]
fn the_defender_runs_when_its_interval_has_passed_in_poll_seconds() -> TestResult {
    let lab = lab(&format!(
        "poll_interval_seconds: {POLL_SECONDS}\ndefender_interval_seconds: {DEFENDER_SECONDS}\nchannels: [sysmon]\n"
    ))?;
    let (engine, _) = open(&lab)?;
    let (newest, mut on_request, mut after_round) = quiet();
    let outcome = drive(
        &lab,
        &engine,
        FIVE_ROUNDS,
        Hooks {
            newest: &newest,
            on_request: &mut on_request,
            after_round: &mut after_round,
            fail_security: false,
        },
    );
    let flags: Vec<bool> = outcome.reports?.iter().map(|report| report.defender).collect();
    assert_eq!(flags, vec![true, false, false, true, false]);
    assert_eq!(outcome.waits, vec![POLL_SECONDS; usize::try_from(FIVE_ROUNDS)?]);
    assert_eq!(spool_text(&lab).matches("ostyr.windows.defender").count(), BOTH);
    assert!(defender_due(None, DEFENDER_SECONDS));
    assert!(!defender_due(Some(DEFENDER_SECONDS - 1), DEFENDER_SECONDS));
    assert!(defender_due(Some(DEFENDER_SECONDS), DEFENDER_SECONDS));
    assert_eq!(next_waited(None, false, POLL_SECONDS), POLL_SECONDS);
    assert_eq!(next_waited(Some(POLL_SECONDS), false, POLL_SECONDS), BOTH_U64 * POLL_SECONDS);
    assert_eq!(next_waited(Some(POLL_SECONDS), true, POLL_SECONDS), POLL_SECONDS);
    assert_eq!(next_waited(Some(u64::MAX), false, POLL_SECONDS), u64::MAX);
    Ok(())
}


#[test]
fn a_channel_removed_live_is_no_longer_polled() -> TestResult {
    let lab = lab(&format!("deadline_seconds: {OLD_DEADLINE}\n"))?;
    let (engine, _) = open(&lab)?;
    let newest = Cell::new(SHORT_LOG);
    let path = lab.path.clone();
    let mut on_request = |_: usize, _: &RunRequest<'_>| ();
    let mut after_round = |round: usize| {
        if round == 0 {
            put(&path, &format!("deadline_seconds: {OLD_DEADLINE}\nchannels: [security]\n"));
        }
    };
    let outcome = drive(
        &lab,
        &engine,
        TWO_ROUNDS,
        Hooks {
            newest: &newest,
            on_request: &mut on_request,
            after_round: &mut after_round,
            fail_security: false,
        },
    );
    outcome.reports.as_ref().map_err(|error| error.to_string())?;
    assert!(targets(&outcome, 0).iter().any(|target| target == SYSMON.name));
    assert!(!targets(&outcome, 1).iter().any(|target| target == SYSMON.name));
    assert!(targets(&outcome, 1).iter().any(|target| target == SECURITY.name));
    Ok(())
}


#[test]
fn a_bad_value_keeps_the_old_snapshot_and_a_good_change_applies() -> TestResult {
    let lab = lab(&format!("deadline_seconds: {OLD_DEADLINE}\nchannels: [security]\n"))?;
    let (engine, denied) = open(&lab)?;
    let newest = Cell::new(SHORT_LOG);
    let path = lab.path.clone();
    let mut on_request = |_: usize, _: &RunRequest<'_>| ();
    let mut after_round = |round: usize| match round {
        0 => {
            newest.set(LONG_LOG);
            put(&path, "deadline_seconds: 0\nchannels: [security]\n");
        }
        1 => {
            newest.set(LONGER_LOG);
            put(
                &path,
                &format!("deadline_seconds: {NEW_DEADLINE}\nchannels: [security]\nbatch: {NEW_BATCH}\nmax_output_bytes: {MIN_OUTPUT_BYTES}\n"),
            );
        }
        _ => (),
    };
    let outcome = drive(
        &lab,
        &engine,
        THREE_ROUNDS,
        Hooks {
            newest: &newest,
            on_request: &mut on_request,
            after_round: &mut after_round,
            fail_security: false,
        },
    );
    outcome.reports.as_ref().map_err(|error| error.to_string())?;
    let deadlines = |round: usize| -> Vec<u64> {
        outcome
            .log
            .iter()
            .filter(|entry| entry.round == round && entry.target != DEFENDER_TARGET)
            .map(|entry| entry.deadline)
            .collect()
    };
    assert!(deadlines(0).iter().chain(deadlines(1).iter()).all(|deadline| *deadline == OLD_DEADLINE));
    assert_eq!(denied.load(Ordering::SeqCst), 1);
    assert!(deadlines(LAST_ROUND).iter().all(|deadline| *deadline == NEW_DEADLINE));
    let counts = |round: usize| -> Vec<Option<String>> {
        outcome
            .log
            .iter()
            .filter(|entry| entry.round == round)
            .map(|entry| entry.count.clone())
            .collect()
    };
    let wanted = Some(format!("/c:{NEW_BATCH}"));
    assert!(counts(LAST_ROUND).contains(&wanted));
    assert!(!counts(1).contains(&wanted));
    assert!(outcome
        .log
        .iter()
        .filter(|entry| entry.round == LAST_ROUND && entry.target != DEFENDER_TARGET && !entry.config)
        .all(|entry| entry.max_bytes == MIN_OUTPUT_BYTES));
    assert!(outcome
        .log
        .iter()
        .filter(|entry| entry.config)
        .all(|entry| entry.max_bytes == CONFIG_OUTPUT_BYTES));
    assert!(outcome.log.iter().any(|entry| entry.config && entry.round == LAST_ROUND));
    assert_eq!(outcome.round.channels.get("security").map(|state| state.batch), Some(NEW_BATCH));
    assert_eq!(current_config(&engine).deadline_seconds, NEW_DEADLINE);
    Ok(())
}


#[test]
fn a_round_reads_one_snapshot_even_when_the_file_is_swapped_in_the_middle() -> TestResult {
    let lab = lab(&format!("deadline_seconds: {OLD_DEADLINE}\nbatch: 200\n"))?;
    let (engine, _) = open(&lab)?;
    let newest = Cell::new(LONG_LOG);
    let path = lab.path.clone();
    let swapped = Cell::new(false);
    let mut on_request = |round: usize, request: &RunRequest<'_>| {
        if round == 0 && !swapped.get() && request.args.get(1).is_some_and(|name| name == SYSMON.name) {
            swapped.set(true);
            put(
                &path,
                &format!("deadline_seconds: {NEW_DEADLINE}\nchannels: [sysmon]\nbatch: {NEW_BATCH}\n"),
            );
            reload(&engine);
        }
    };
    let mut after_round = |_: usize| ();
    let outcome = drive(
        &lab,
        &engine,
        TWO_ROUNDS,
        Hooks {
            newest: &newest,
            on_request: &mut on_request,
            after_round: &mut after_round,
            fail_security: false,
        },
    );
    outcome.reports.as_ref().map_err(|error| error.to_string())?;
    assert!(swapped.get());
    assert_eq!(current_config(&engine).deadline_seconds, NEW_DEADLINE);
    let first: Vec<&Logged> = outcome
        .log
        .iter()
        .filter(|entry| entry.round == 0 && entry.target != DEFENDER_TARGET)
        .collect();
    assert!(first.iter().any(|entry| entry.target == SECURITY.name));
    assert!(first.iter().all(|entry| entry.deadline == OLD_DEADLINE));
    let wanted = Some("/c:200".to_owned());
    assert!(first.iter().any(|entry| entry.count == wanted));
    let second = targets(&outcome, 1);
    assert!(second.iter().all(|target| target != SECURITY.name));
    assert!(outcome
        .log
        .iter()
        .filter(|entry| entry.round == 1 && entry.target != DEFENDER_TARGET)
        .all(|entry| entry.deadline == NEW_DEADLINE));
    Ok(())
}


#[test]
fn a_failing_poll_gives_its_error_without_the_wait_and_the_defender_is_still_run() -> TestResult {
    let lab = lab("poll_interval_seconds: 10\n")?;
    let (engine, _) = open(&lab)?;
    let (newest, mut on_request, mut after_round) = quiet();
    let outcome = drive(
        &lab,
        &engine,
        1,
        Hooks {
            newest: &newest,
            on_request: &mut on_request,
            after_round: &mut after_round,
            fail_security: true,
        },
    );
    assert!(matches!(outcome.reports, Err(PollError::Run(_))));
    assert!(outcome.waits.is_empty());
    assert_eq!(targets(&outcome, 0).iter().filter(|target| *target == DEFENDER_TARGET).count(), 1);
    Ok(())
}


#[test]
fn a_defender_line_that_cannot_be_spooled_ends_the_round_without_the_wait() -> TestResult {
    let lab = lab("channels: [sysmon]\n")?;
    let (engine, _) = open(&lab)?;
    let newest = Cell::new(SHORT_LOG);
    let spool_dir = lab.directory.path().join("spool-dir");
    let mut on_request = |_: usize, request: &RunRequest<'_>| {
        if request.program == POWERSHELL_PATH {
            assert!(fs::remove_dir_all(&spool_dir).is_ok());
        }
    };
    let mut after_round = |_: usize| ();
    let outcome = drive(
        &lab,
        &engine,
        1,
        Hooks {
            newest: &newest,
            on_request: &mut on_request,
            after_round: &mut after_round,
            fail_security: false,
        },
    );
    assert!(matches!(outcome.reports, Err(PollError::Spool(_))));
    assert!(outcome.waits.is_empty());
    Ok(())
}


#[test]
fn run_round_applies_the_snapshot_to_the_environment() -> TestResult {
    let lab = lab(&format!(
        "channels: [sysmon]\nbatch: {NEW_BATCH}\ndeadline_seconds: {ENV_DEADLINE}\nmax_spool_bytes: {MIN_SPOOL_BYTES}\n"
    ))?;
    let (engine, _) = open(&lab)?;
    let mut run = |request: &RunRequest<'_>, _: &mut dyn FnMut(&[u8])| -> Result<RunEnd, RunError> { Ok(end_of(request)) };
    let mut seen = SeenIds::new();
    let mut env = PollEnv {
        run: &mut run,
        encode: to_json,
        program: WEVTUTIL_PATH,
        state_dir: &lab.state,
        spool: &lab.spool,
        line_limit: LINE_LIMIT,
        lock_attempts: LOCK_ATTEMPTS,
        max_output_bytes: 1,
        deadline_seconds: 1,
        max_spool_bytes: 1,
        max_batch: MAX_EVENTS_PER_POLL,
        seen: &mut seen,
        now: || OffsetDateTime::UNIX_EPOCH,
    };
    let mut round = RoundState::default();
    let report = run_round(&engine, &mut env, &mut round, &mut |_| ())?;
    assert_eq!(report.polled.len(), 1);
    assert_eq!(
        (env.max_batch, env.deadline_seconds, env.max_spool_bytes),
        (NEW_BATCH, ENV_DEADLINE, MIN_SPOOL_BYTES)
    );
    apply_settings(&mut env, &Settings::default());
    assert_eq!(env.max_batch, MAX_EVENTS_PER_POLL);
    Ok(())
}


#[test]
fn a_defender_line_is_refused_when_the_spool_is_already_over_the_cap() -> TestResult {
    let lab = lab(&format!(
        "channels: [sysmon]\npoll_interval_seconds: {SLOW_POLL}\ndefender_interval_seconds: {DEFENDER_SECONDS}\nmax_spool_bytes: {MIN_SPOOL_BYTES}\n"
    ))?;
    let (engine, _) = open(&lab)?;
    let full = "x\n".repeat(OVER_CAP_FILL / BOTH);
    fs::write(&lab.spool, &full)?;
    let (newest, mut on_request, mut after_round) = quiet();
    let outcome = drive(
        &lab,
        &engine,
        FIVE_ROUNDS,
        Hooks {
            newest: &newest,
            on_request: &mut on_request,
            after_round: &mut after_round,
            fail_security: false,
        },
    );
    let reports = outcome.reports?;
    assert_eq!(reports.len(), usize::try_from(FIVE_ROUNDS)?);
    assert!(reports.iter().all(|report| !report.defender && report.defender_spool_full == 1));
    assert!(outcome.log.iter().all(|entry| entry.target != DEFENDER_TARGET));
    assert!(reports
        .iter()
        .all(|report| report.polled.iter().all(|(_, totals)| totals.iter().all(|polled| polled.spool_full == 1))));
    assert_eq!(spool_text(&lab), full);
    assert!(outcome.round.defender_blocked);
    Ok(())
}


#[test]
fn the_defender_line_fits_again_once_the_spool_has_room() -> TestResult {
    let lab = lab("channels: [sysmon]\n")?;
    let mut run = |request: &RunRequest<'_>, _: &mut dyn FnMut(&[u8])| -> Result<RunEnd, RunError> { Ok(end_of(request)) };
    let mut seen = SeenIds::new();
    let mut env = PollEnv {
        run: &mut run,
        encode: to_json,
        program: WEVTUTIL_PATH,
        state_dir: &lab.state,
        spool: &lab.spool,
        line_limit: LINE_LIMIT,
        lock_attempts: LOCK_ATTEMPTS,
        max_output_bytes: 1,
        deadline_seconds: 1,
        max_spool_bytes: MIN_SPOOL_BYTES,
        max_batch: MAX_EVENTS_PER_POLL,
        seen: &mut seen,
        now: || OffsetDateTime::UNIX_EPOCH,
    };
    fs::write(&lab.spool, "x\n".repeat(OVER_CAP_FILL / BOTH))?;
    let mut blocked = false;
    assert_eq!(
        spool_defender_line(&mut env, &mut blocked, &mut DefenderSeen::default())?,
        DefenderStep::NoRoom
    );
    assert!(blocked);
    assert_eq!(
        spool_defender_line(&mut env, &mut blocked, &mut DefenderSeen::default())?,
        DefenderStep::NoRoom
    );
    assert!(blocked);
    fs::remove_file(&lab.spool)?;
    assert_eq!(
        spool_defender_line(&mut env, &mut blocked, &mut DefenderSeen::default())?,
        DefenderStep::Appended
    );
    assert!(!blocked);
    assert_eq!(spool_text(&lab).matches("ostyr.windows.defender").count(), 1);
    Ok(())
}


#[test]
fn a_bad_file_kept_for_five_rounds_is_refused_and_audited_once() -> TestResult {
    let lab = lab("channels: [sysmon]\n")?;
    let (engine, denied) = open(&lab)?;
    put(&lab.path, "batch: 0x1f4\n");
    let (newest, mut on_request, mut after_round) = quiet();
    let outcome = drive(
        &lab,
        &engine,
        FIVE_ROUNDS,
        Hooks {
            newest: &newest,
            on_request: &mut on_request,
            after_round: &mut after_round,
            fail_security: false,
        },
    );
    outcome.reports.as_ref().map_err(|error| error.to_string())?;
    assert_eq!(denied.load(Ordering::SeqCst), 1);
    assert!(observation(&lab.observed).refused.is_some());
    assert_eq!(current_config(&engine).batch, MAX_EVENTS_PER_POLL);
    put(&lab.path, "batch: 0x1f5\n");
    let again = drive_in(
        &lab,
        &engine,
        TWO_ROUNDS,
        Hooks {
            newest: &newest,
            on_request: &mut on_request,
            after_round: &mut after_round,
            fail_security: false,
        },
        outcome.round,
    );
    again.reports.as_ref().map_err(|error| error.to_string())?;
    assert_eq!(denied.load(Ordering::SeqCst), BOTH);
    put(&lab.path, &format!("batch: {NEW_BATCH}\n"));
    let fixed = drive_in(
        &lab,
        &engine,
        1,
        Hooks {
            newest: &newest,
            on_request: &mut on_request,
            after_round: &mut after_round,
            fail_security: false,
        },
        again.round,
    );
    fixed.reports.as_ref().map_err(|error| error.to_string())?;
    assert!(observation(&lab.observed).refused.is_none());
    assert_eq!(current_config(&engine).batch, NEW_BATCH);
    assert_eq!(denied.load(Ordering::SeqCst), BOTH);
    Ok(())
}


#[test]
fn an_unreadable_settings_file_is_refused_once_per_distinct_error() -> TestResult {
    let lab = lab("channels: [sysmon]\n")?;
    let (engine, denied) = open(&lab)?;
    fs::remove_file(&lab.path)?;
    (0..THREE_ROUNDS).for_each(|_| reload_once_per_refusal(&engine, &lab.observed));
    assert!(matches!(observation(&lab.observed).refused, Some(Err(_))));
    assert_eq!(denied.load(Ordering::SeqCst), 1);
    Ok(())
}


#[test]
fn a_spool_whose_size_cannot_be_read_ends_the_defender_line_with_an_error() -> TestResult {
    let lab = lab("channels: [sysmon]\n")?;
    let mut run = |request: &RunRequest<'_>, _: &mut dyn FnMut(&[u8])| -> Result<RunEnd, RunError> { Ok(end_of(request)) };
    let mut seen = SeenIds::new();
    let spool = PathBuf::from("spool\0bad");
    let mut env = PollEnv {
        run: &mut run,
        encode: to_json,
        program: WEVTUTIL_PATH,
        state_dir: &lab.state,
        spool: &spool,
        line_limit: LINE_LIMIT,
        lock_attempts: LOCK_ATTEMPTS,
        max_output_bytes: 1,
        deadline_seconds: 1,
        max_spool_bytes: MIN_SPOOL_BYTES,
        max_batch: MAX_EVENTS_PER_POLL,
        seen: &mut seen,
        now: || OffsetDateTime::UNIX_EPOCH,
    };
    let mut blocked = false;
    assert!(matches!(
        spool_defender_line(&mut env, &mut blocked, &mut DefenderSeen::default()),
        Err(PollError::SpoolSize(_))
    ));
    Ok(())
}


#[test]
fn a_good_file_refused_by_a_failing_audit_is_applied_once_the_audit_recovers() -> TestResult {
    let lab = lab("channels: [sysmon]\n")?;
    let denied = Arc::new(AtomicUsize::new(0));
    let audit_down = Arc::new(AtomicBool::new(false));
    let engine = engine::open_with(&lab.path, Arc::clone(&denied), Arc::clone(&lab.observed), Arc::clone(&audit_down))?;
    audit_down.store(true, Ordering::SeqCst);
    put(&lab.path, &format!("batch: {NEW_BATCH}\n"));
    (0..THREE_ROUNDS).for_each(|_| reload_once_per_refusal(&engine, &lab.observed));
    assert!(observation(&lab.observed).refused.is_none());
    assert_eq!(current_config(&engine).batch, MAX_EVENTS_PER_POLL);
    audit_down.store(false, Ordering::SeqCst);
    reload_once_per_refusal(&engine, &lab.observed);
    assert_eq!(current_config(&engine).batch, NEW_BATCH);
    assert_eq!(denied.load(Ordering::SeqCst), 0);
    Ok(())
}


#[test]
fn an_empty_settings_file_is_refused_and_remembered() -> TestResult {
    let lab = lab(&format!("batch: {BATCH_SEVEN}\n"))?;
    let (engine, denied) = open(&lab)?;
    put(&lab.path, "");
    (0..THREE_ROUNDS).for_each(|_| reload_once_per_refusal(&engine, &lab.observed));
    assert_eq!(current_config(&engine).batch, BATCH_SEVEN);
    assert_eq!(denied.load(Ordering::SeqCst), 1);
    assert!(observation(&lab.observed).refused.is_some());
    Ok(())
}


#[test]
fn a_file_that_returns_to_the_refused_bytes_is_not_audited_again() -> TestResult {
    let lab = lab(&format!("batch: {BATCH_SEVEN}\n"))?;
    let (engine, denied) = open(&lab)?;
    put(&lab.path, "batch: 0\n");
    reload_once_per_refusal(&engine, &lab.observed);
    put(&lab.path, &format!("batch: {BATCH_EIGHT}\n"));
    reload_once_per_refusal(&engine, &lab.observed);
    assert_eq!(current_config(&engine).batch, BATCH_EIGHT);
    put(&lab.path, "batch: 0\n");
    reload_once_per_refusal(&engine, &lab.observed);
    assert_eq!(denied.load(Ordering::SeqCst), BOTH);
    assert_eq!(current_config(&engine).batch, BATCH_EIGHT);
    Ok(())
}


#[test]
fn a_bad_file_that_comes_back_after_the_good_one_is_audited_again() -> TestResult {
    let lab = lab(&format!("batch: {BATCH_SEVEN}\n"))?;
    let (engine, denied) = open(&lab)?;
    put(&lab.path, "batch: 0\n");
    reload_once_per_refusal(&engine, &lab.observed);
    assert_eq!(denied.load(Ordering::SeqCst), 1);
    put(&lab.path, &format!("batch: {BATCH_SEVEN}\n"));
    reload_once_per_refusal(&engine, &lab.observed);
    assert!(observation(&lab.observed).refused.is_none());
    put(&lab.path, "batch: 0\n");
    reload_once_per_refusal(&engine, &lab.observed);
    assert_eq!(denied.load(Ordering::SeqCst), BOTH);
    assert_eq!(current_config(&engine).batch, BATCH_SEVEN);
    Ok(())
}


fn defender_env<'a>(lab: &'a Lab, run: Runner<'a>, seen: &'a mut SeenIds) -> PollEnv<'a> {
    PollEnv {
        run,
        encode: to_json,
        program: WEVTUTIL_PATH,
        state_dir: &lab.state,
        spool: &lab.spool,
        line_limit: LINE_LIMIT,
        lock_attempts: LOCK_ATTEMPTS,
        max_output_bytes: 1,
        deadline_seconds: 1,
        max_spool_bytes: MIN_SPOOL_BYTES,
        max_batch: MAX_EVENTS_PER_POLL,
        seen,
        now: || OffsetDateTime::UNIX_EPOCH,
    }
}


#[test]
fn the_defender_is_not_run_without_room_and_its_wait_is_kept() -> TestResult {
    let lab = lab("channels: [sysmon]\n")?;
    let runs = Cell::new(0usize);
    let mut run = |_: &RunRequest<'_>, _: &mut dyn FnMut(&[u8])| -> Result<RunEnd, RunError> {
        runs.set(runs.get() + 1);
        Ok(RunEnd::Done)
    };
    let mut seen = SeenIds::new();
    let mut env = defender_env(&lab, &mut run, &mut seen);
    let full = usize::try_from(MIN_SPOOL_BYTES)?;
    fs::write(&lab.spool, vec![b'x'; full])?;
    let mut blocked = false;
    assert_eq!(
        spool_defender_line(&mut env, &mut blocked, &mut DefenderSeen::default())?,
        DefenderStep::NoRoom
    );
    assert_eq!(runs.get(), 0);
    assert_eq!(next_waited(Some(DEFENDER_SECONDS), false, DEFAULT_POLL), DEFENDER_SECONDS + DEFAULT_POLL);
    Ok(())
}


#[test]
fn a_round_without_room_does_not_reset_the_defender_wait_and_retries() -> TestResult {
    let lab = lab(&format!(
        "channels: [sysmon]\ndefender_interval_seconds: {DEFENDER_SECONDS}\nmax_spool_bytes: {MIN_SPOOL_BYTES}\n"
    ))?;
    let (engine, _) = open(&lab)?;
    fs::write(&lab.spool, vec![b'x'; usize::try_from(MIN_SPOOL_BYTES)?])?;
    let runs = Cell::new(0usize);
    let mut run = |request: &RunRequest<'_>, _: &mut dyn FnMut(&[u8])| -> Result<RunEnd, RunError> {
        if request.program == POWERSHELL_PATH {
            runs.set(runs.get() + 1);
        }
        Ok(end_of(request))
    };
    let mut seen = SeenIds::new();
    let mut env = defender_env(&lab, &mut run, &mut seen);
    let mut round = RoundState::default();
    let first = run_round(&engine, &mut env, &mut round, &mut |_| ())?;
    assert_eq!((first.defender, first.defender_spool_full, round.defender_waited), (false, 1, None));
    assert!(defender_due(round.defender_waited, DEFENDER_SECONDS));
    fs::remove_file(&lab.spool)?;
    let second = run_round(&engine, &mut env, &mut round, &mut |_| ())?;
    assert!(second.defender);
    assert_eq!(round.defender_waited, Some(DEFAULT_POLL));
    assert_eq!(runs.get(), 1);
    Ok(())
}


#[test]
fn a_line_that_does_not_fit_the_room_left_is_refused_after_the_run() -> TestResult {
    let lab = lab("channels: [sysmon]\n")?;
    let mut run = |request: &RunRequest<'_>, _: &mut dyn FnMut(&[u8])| -> Result<RunEnd, RunError> { Ok(end_of(request)) };
    let mut seen = SeenIds::new();
    let mut env = defender_env(&lab, &mut run, &mut seen);
    fs::write(&lab.spool, vec![b'x'; usize::try_from(MIN_SPOOL_BYTES)? - 1])?;
    let mut blocked = false;
    assert_eq!(
        spool_defender_line(&mut env, &mut blocked, &mut DefenderSeen::default())?,
        DefenderStep::Refused
    );
    assert!(blocked);
    assert_eq!(
        spool_defender_line(&mut env, &mut blocked, &mut DefenderSeen::default())?,
        DefenderStep::Refused
    );
    assert!(blocked);
    Ok(())
}


/// This test binary run again; it is killed and reaped when the test ends first.
struct Again(Child);


impl Drop for Again {
    fn drop(&mut self) {
        if let Err(error) = self.0.kill() {
            tracing::warn!(%error, "cannot stop the test child");
        }
        if let Err(error) = self.0.wait() {
            tracing::warn!(%error, "cannot stop the test child");
        }
    }
}


#[test]
fn the_defender_line_of_a_round_has_the_host_keys_of_this_computer() -> TestResult {
    let lab = lab("channels: [sysmon]\n")?;
    let mut run = |request: &RunRequest<'_>, _: &mut dyn FnMut(&[u8])| -> Result<RunEnd, RunError> { Ok(end_of(request)) };
    let mut seen = SeenIds::new();
    let mut env = defender_env(&lab, &mut run, &mut seen);
    assert_eq!(
        spool_defender_line(&mut env, &mut false, &mut DefenderSeen::default())?,
        DefenderStep::Appended
    );
    let line: Value = serde_json::from_str(spool_text(&lab).trim_end())?;
    assert_eq!(line.get("host"), Some(&Value::Object(host_fields(computer_name().as_deref()))));
    assert_eq!(line.pointer("/event/category"), Some(&json!(["host"])));
    Ok(())
}


#[test]
fn the_defender_line_of_a_round_names_a_computer_that_has_a_name() -> TestResult {
    run_again("the_defender_line_of_a_round_has_the_host_keys_of_this_computer")
}


/// One test of this binary, alone, on a computer that has a name.
fn run_again(test: &str) -> TestResult {
    let child = Command::new(std::env::current_exe()?)
        .args(["--exact", test])
        .env("COMPUTERNAME", "WIN-R02G15")
        .stdout(Stdio::null())
        .spawn()?;
    let mut again = Again(child);
    let ended = (0..GUARD_STEPS).find_map(|_| {
        std::thread::sleep(GUARD_STEP);
        again.0.try_wait().transpose()
    });
    assert!(ended.ok_or("hang guard: the child did not end")??.success());
    Ok(())
}


const HOST_METRICS_DATASET: &str = "ostyr.host_metrics";


fn cpu_reading() -> std::io::Result<sys_windows::host_metrics::CpuTimes> {
    Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
}


fn memory_reading() -> std::io::Result<sys_windows::host_metrics::MemoryStatus> {
    Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
}


fn uptime_reading() -> u64 {
    1
}


fn drive_reading(_root: &str) -> std::io::Result<u32> {
    Err(std::io::Error::from(std::io::ErrorKind::NotFound))
}


fn disk_reading(_root: &str) -> std::io::Result<sys_windows::host_metrics::DiskSpace> {
    Err(std::io::Error::from(std::io::ErrorKind::NotFound))
}


fn computer_reading() -> Option<String> {
    Some("PC-02".to_owned())
}


fn injected_hooks() -> MetricsHooks {
    MetricsHooks {
        cpu: cpu_reading,
        memory: memory_reading,
        uptime_milliseconds: uptime_reading,
        drive_type: drive_reading,
        disk_space: disk_reading,
        computer_name: computer_reading,
    }
}


#[test]
fn run_round_spools_a_host_metrics_line_through_the_injected_hooks() -> TestResult {
    let lab = lab("channels: [sysmon]\n")?;
    let (engine, _) = open(&lab)?;
    let mut run = |request: &RunRequest<'_>, _: &mut dyn FnMut(&[u8])| -> Result<RunEnd, RunError> { Ok(end_of(request)) };
    let mut seen = SeenIds::new();
    let mut env = defender_env(&lab, &mut run, &mut seen);
    let mut round = RoundState {
        metrics: Some(injected_hooks()),
        ..RoundState::default()
    };
    let report = run_round(&engine, &mut env, &mut round, &mut |_| ())?;
    assert!(report.metrics);
    assert!(spool_text(&lab).contains(HOST_METRICS_DATASET), "{}", spool_text(&lab));
    let bare = run_round(&engine, &mut env, &mut RoundState::default(), &mut |_| ())?;
    assert!(!bare.metrics);
    Ok(())
}


const CREATED: &str = "2026-10-01T08:00:00.000Z";


const READ: u64 = 500;


const ONE_AFTER: u64 = 501;


const TWO_AFTER: u64 = 502;


const THREE_AFTER: u64 = 503;


const NO_LOG: (u64, u64) = (1, 0);


const THREE_LINES: usize = 3;


const FIVE: usize = 5;


/// One Windows log: the oldest and newest record (none when the oldest is above), and how its main query ends.
#[derive(Debug, Clone, Copy)]
struct FakeLog {
    records: (u64, u64),
    main: RunEnd,
    fails: bool,
}


/// The three logs of a computer and what was asked, in order.
struct Computer {
    logs: RefCell<Vec<(&'static str, FakeLog)>>,
    asked: RefCell<Vec<String>>,
}


fn computer(records: (u64, u64)) -> Computer {
    let log = FakeLog {
        records,
        main: RunEnd::Done,
        fails: false,
    };
    Computer {
        logs: RefCell::new(KNOWN_CHANNELS.iter().map(|channel| (channel.name, log)).collect()),
        asked: RefCell::new(Vec::new()),
    }
}


fn change(computer: &Computer, name: &str, edit: impl Fn(&mut FakeLog)) {
    computer
        .logs
        .borrow_mut()
        .iter_mut()
        .filter(|(channel, _)| *channel == name)
        .for_each(|(_, log)| edit(log));
}


fn holds(computer: &Computer, oldest: u64, newest: u64) {
    change(computer, SECURITY.name, |log| log.records = (oldest, newest));
}


fn records(range: std::ops::RangeInclusive<u64>, count: u64) -> String {
    range.take(usize::try_from(count).unwrap_or(0)).map(security).collect()
}


fn answer(computer: &Computer, request: &RunRequest<'_>) -> Result<(Vec<u8>, RunEnd), RunError> {
    let name = request.args.get(1).cloned().unwrap_or_else(String::new);
    let target = if request.program == POWERSHELL_PATH {
        DEFENDER_TARGET.to_owned()
    } else {
        name.clone()
    };
    computer.asked.borrow_mut().push(target);
    let found = computer.logs.borrow().iter().find(|(channel, _)| *channel == name).map(|(_, log)| *log);
    let query = request.args.get(QUERY_INDEX).cloned().unwrap_or_else(String::new);
    match (found, request.args.first().map(String::as_str)) {
        (None, _) => Ok((Vec::new(), RunEnd::Done)),
        (Some(log), _) if log.fails => Err(RunError::Reader),
        (_, Some("gl")) => Ok((Vec::new(), RunEnd::Failed(None))),
        (_, Some("gli")) => Ok((format!("creationTime: {CREATED}\r\n").into_bytes(), RunEnd::Done)),
        (Some(log), _) => Ok(events(&log, &query, request)),
    }
}


fn events(log: &FakeLog, query: &str, request: &RunRequest<'_>) -> (Vec<u8>, RunEnd) {
    let (oldest, newest) = log.records;
    let (first, upper) = numbers(query);
    let count: u64 = request
        .args
        .get(COUNT_INDEX)
        .map_or(1, |found| found.trim_start_matches("/c:").parse().unwrap_or(1));
    if request.args.iter().any(|arg| arg == "/rd:true") {
        (wide(&records(newest.max(oldest)..=newest, 1)), RunEnd::Done)
    } else if query.contains("EventRecordID=") {
        (wide(&records(first.max(oldest)..=first.min(newest), 1)), RunEnd::Done)
    } else if query.contains("EventRecordID>0)") {
        (wide(&records(oldest..=newest, 1)), RunEnd::Done)
    } else if log.main == RunEnd::Done {
        (wide(&records((first + 1).max(oldest)..=upper.min(newest), count)), RunEnd::Done)
    } else {
        (Vec::new(), log.main)
    }
}


/// One round of the production entry point over the logs of the computer.
fn round_on(lab: &Lab, engine: &ReloadEngine<Settings>, computer: &Computer, round: &mut RoundState) -> Result<RoundReport, PollError> {
    let mut run = |request: &RunRequest<'_>, sink: &mut dyn FnMut(&[u8])| -> Result<RunEnd, RunError> {
        let (bytes, end) = answer(computer, request)?;
        sink(&bytes);
        Ok(end)
    };
    let mut seen = SeenIds::new();
    let mut env = defender_env(lab, &mut run, &mut seen);
    run_round(engine, &mut env, round, &mut |_| ())
}


fn set_cursor(lab: &Lab, name: &str, record: u64) -> TestResult {
    Ok(fs::write(lab.state.join(name), format!("{record} {TIME} {CREATED}\n"))?)
}


fn cursor_id(lab: &Lab, name: &str) -> Option<String> {
    let text = fs::read_to_string(lab.state.join(name)).ok()?;
    text.split(' ').next().map(str::to_owned)
}


/// The reasons of the gap lines, and `event` for each event, in the order of the spool.
fn told(lab: &Lab) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    spool_text(lab)
        .lines()
        .filter(|line| line.contains("agent.event_gap") || line.contains("\"4625\""))
        .map(|line| {
            let parsed: Value = serde_json::from_str(line)?;
            let reason = parsed.pointer("/agent/event_gap/reason").and_then(Value::as_str);
            Ok(reason.unwrap_or("event").to_owned())
        })
        .collect()
}


struct Site {
    lab: Lab,
    engine: ReloadEngine<Settings>,
    computer: Computer,
    round: RoundState,
}


/// The Security log alone, with its records 1 to 500 all read.
fn read_site(settings: &str) -> Result<Site, Box<dyn std::error::Error>> {
    let lab = lab(&format!("channels: [security]\n{settings}"))?;
    let (engine, _) = open(&lab)?;
    set_cursor(&lab, SECURITY.cursor_file, READ)?;
    Ok(Site {
        lab,
        engine,
        computer: computer((1, READ)),
        round: RoundState::default(),
    })
}


fn rounds(site: &mut Site, count: usize) -> TestResult {
    (0..count).try_for_each(|_| -> TestResult {
        round_on(&site.lab, &site.engine, &site.computer, &mut site.round)?;
        Ok(())
    })
}


#[test]
fn a_cleared_log_that_stays_empty_is_told_once_for_each_clear() -> TestResult {
    let mut site = read_site("")?;
    rounds(&mut site, BOTH)?;
    assert!(told(&site.lab)?.is_empty());
    let (oldest, newest) = NO_LOG;
    holds(&site.computer, oldest, newest);
    rounds(&mut site, 1)?;
    assert!(told(&site.lab)?.is_empty(), "one empty answer is not enough");
    rounds(&mut site, 1)?;
    assert_eq!(told(&site.lab)?, vec!["log_cleared"]);
    rounds(&mut site, FIVE)?;
    assert_eq!(told(&site.lab)?, vec!["log_cleared"]);
    assert_eq!(cursor_id(&site.lab, SECURITY.cursor_file).as_deref(), Some("500"));
    holds(&site.computer, ONE_AFTER, ONE_AFTER);
    rounds(&mut site, BOTH)?;
    assert_eq!(told(&site.lab)?, vec!["log_cleared", "event"], "the same clear is not told again");
    holds(&site.computer, oldest, newest);
    rounds(&mut site, FIVE)?;
    assert_eq!(told(&site.lab)?, vec!["log_cleared", "event", "log_cleared"]);
    Ok(())
}


#[test]
fn an_empty_log_that_was_never_read_says_nothing() -> TestResult {
    let mut site = read_site("")?;
    fs::remove_file(site.lab.state.join(SECURITY.cursor_file))?;
    holds(&site.computer, 1, 0);
    rounds(&mut site, FIVE)?;
    fs::write(site.lab.state.join(SECURITY.cursor_file), "no cursor")?;
    rounds(&mut site, FIVE)?;
    assert!(told(&site.lab)?.is_empty());
    Ok(())
}


#[test]
fn empty_answers_that_do_not_follow_each_other_are_no_clear_and_do_not_hide_the_next_one() -> TestResult {
    let mut site = read_site("")?;
    (0..BOTH).try_for_each(|_| -> TestResult {
        holds(&site.computer, 1, 0);
        rounds(&mut site, 1)?;
        holds(&site.computer, 1, READ);
        rounds(&mut site, 1)
    })?;
    assert!(told(&site.lab)?.is_empty());
    holds(&site.computer, 1, 0);
    rounds(&mut site, BOTH)?;
    holds(&site.computer, 1, READ);
    rounds(&mut site, 1)?;
    holds(&site.computer, 1, 0);
    rounds(&mut site, BOTH)?;
    assert_eq!(told(&site.lab)?, vec!["log_cleared", "log_cleared"]);
    Ok(())
}


#[test]
fn a_clear_without_room_in_the_spool_is_told_at_the_next_round() -> TestResult {
    let mut site = read_site(&format!("max_spool_bytes: {MIN_SPOOL_BYTES}\n"))?;
    let filled = vec![b'x'; usize::try_from(MIN_SPOOL_BYTES)? - 1];
    fs::write(&site.lab.spool, &filled)?;
    holds(&site.computer, 1, 0);
    rounds(&mut site, FIVE)?;
    assert_eq!(fs::read(&site.lab.spool)?, filled);
    fs::remove_file(&site.lab.spool)?;
    rounds(&mut site, BOTH)?;
    assert_eq!(told(&site.lab)?, vec!["log_cleared"]);
    Ok(())
}


#[test]
fn a_cleared_log_that_already_holds_the_next_event_is_told_with_it() -> TestResult {
    let mut site = read_site("")?;
    holds(&site.computer, ONE_AFTER, TWO_AFTER);
    rounds(&mut site, 1)?;
    assert_eq!(told(&site.lab)?, vec!["log_cleared", "event", "event"]);
    assert_eq!(cursor_id(&site.lab, SECURITY.cursor_file).as_deref(), Some("502"));
    rounds(&mut site, BOTH)?;
    assert_eq!(told(&site.lab)?.len(), THREE_LINES);
    holds(&site.computer, THREE_AFTER, THREE_AFTER);
    rounds(&mut site, BOTH)?;
    assert_eq!(told(&site.lab)?, vec!["log_cleared", "event", "event", "log_cleared", "event"]);
    Ok(())
}


#[test]
fn two_clears_in_two_rounds_are_two_lines_and_a_third_that_stays_empty_is_one_more() -> TestResult {
    let mut site = read_site("")?;
    holds(&site.computer, ONE_AFTER, ONE_AFTER);
    rounds(&mut site, 1)?;
    holds(&site.computer, TWO_AFTER, TWO_AFTER);
    rounds(&mut site, 1)?;
    assert_eq!(told(&site.lab)?, vec!["log_cleared", "event", "log_cleared", "event"]);
    let (oldest, newest) = NO_LOG;
    holds(&site.computer, oldest, newest);
    rounds(&mut site, FIVE)?;
    assert_eq!(told(&site.lab)?, vec!["log_cleared", "event", "log_cleared", "event", "log_cleared"]);
    Ok(())
}


/// How many clears each of the next rounds counts.
fn clears_by_round(site: &mut Site, count: usize) -> Result<Vec<u64>, PollError> {
    (0..count)
        .map(|_| {
            let report = round_on(&site.lab, &site.engine, &site.computer, &mut site.round)?;
            Ok(report.polled.iter().flat_map(|(_, polls)| polls).map(|totals| totals.log_cleared).sum())
        })
        .collect()
}


#[test]
fn each_clear_is_counted_once_in_the_round_that_tells_it() -> TestResult {
    let mut site = read_site("")?;
    holds(&site.computer, ONE_AFTER, ONE_AFTER);
    assert_eq!(clears_by_round(&mut site, THREE_LINES)?, vec![1, 0, 0]);
    let (oldest, newest) = NO_LOG;
    holds(&site.computer, oldest, newest);
    assert_eq!(clears_by_round(&mut site, THREE_LINES)?, vec![0, 1, 0]);
    Ok(())
}


#[test]
fn a_later_oldest_record_is_a_hole_and_a_present_one_says_nothing() -> TestResult {
    let mut holed = read_site("")?;
    holds(&holed.computer, TWO_AFTER, TWO_AFTER);
    rounds(&mut holed, BOTH)?;
    assert_eq!(told(&holed.lab)?, vec!["hole", "event"]);
    let mut present = read_site("")?;
    holds(&present.computer, READ, ONE_AFTER);
    rounds(&mut present, BOTH)?;
    assert_eq!(told(&present.lab)?, vec!["event"]);
    Ok(())
}


#[test]
fn a_clear_told_with_its_event_waits_for_room_with_it() -> TestResult {
    let mut site = read_site(&format!("max_spool_bytes: {MIN_SPOOL_BYTES}\n"))?;
    let filled = vec![b'x'; usize::try_from(MIN_SPOOL_BYTES)? - 1];
    fs::write(&site.lab.spool, &filled)?;
    holds(&site.computer, ONE_AFTER, ONE_AFTER);
    rounds(&mut site, BOTH)?;
    assert_eq!(fs::read(&site.lab.spool)?, filled);
    assert_eq!(cursor_id(&site.lab, SECURITY.cursor_file).as_deref(), Some("500"));
    fs::remove_file(&site.lab.spool)?;
    rounds(&mut site, BOTH)?;
    assert_eq!(told(&site.lab)?, vec!["log_cleared", "event"]);
    Ok(())
}


#[test]
fn a_clear_whose_events_cannot_be_read_is_told_once_and_never_lost() -> TestResult {
    let main = |site: &Site, end: RunEnd| change(&site.computer, SECURITY.name, |log| log.main = end);
    let mut late = read_site("")?;
    holds(&late.computer, ONE_AFTER, ONE_AFTER);
    main(&late, RunEnd::Deadline);
    rounds(&mut late, FIVE)?;
    assert_eq!(told(&late.lab)?, vec!["log_cleared"]);
    main(&late, RunEnd::Done);
    rounds(&mut late, BOTH)?;
    assert_eq!(told(&late.lab)?, vec!["log_cleared", "event"]);
    let mut refused = read_site("")?;
    holds(&refused.computer, ONE_AFTER, ONE_AFTER);
    main(&refused, RunEnd::Failed(Some(CHANNEL_NOT_FOUND_EXIT)));
    rounds(&mut refused, BOTH)?;
    assert!(told(&refused.lab)?.is_empty());
    main(&refused, RunEnd::Done);
    rounds(&mut refused, BOTH)?;
    assert_eq!(told(&refused.lab)?, vec!["log_cleared", "event"]);
    Ok(())
}


#[test]
fn the_line_of_a_clear_can_be_selected_by_category_and_folded_by_host() -> TestResult {
    let mut site = read_site("")?;
    holds(&site.computer, 1, 0);
    rounds(&mut site, BOTH)?;
    let spooled = spool_text(&site.lab);
    let text = spooled.lines().find(|line| line.contains("log_cleared")).ok_or("no line")?;
    assert_eq!(check_message(text.as_bytes(), LINE_LIMIT)?, OffsetDateTime::UNIX_EPOCH);
    let wanted = json!({
        "@timestamp": "1970-01-01T00:00:00Z",
        "ecs": {"version": "8.11"},
        "event": {"kind": "agent.event_gap", "category": ["host"], "type": ["info"], "dataset": "ostyr.agent.event_gap"},
        "host": host_fields(computer_name().as_deref()),
        "agent": {"event_gap": {"channel": "Security", "reason": "log_cleared", "first_missing": null, "last_missing": null, "count": null}},
    });
    assert_eq!(serde_json::from_str::<Value>(text)?, wanted);
    Ok(())
}


#[test]
fn the_line_of_a_clear_names_a_computer_that_has_a_name() -> TestResult {
    run_again("the_line_of_a_clear_can_be_selected_by_category_and_folded_by_host")
}


/// The three logs, each with record 500 read and 501 to read.
fn three_logs() -> Result<Site, Box<dyn std::error::Error>> {
    let lab = lab("poll_interval_seconds: 10\n")?;
    let (engine, _) = open(&lab)?;
    KNOWN_CHANNELS
        .iter()
        .try_for_each(|channel| set_cursor(&lab, channel.cursor_file, READ))?;
    let site = Site {
        lab,
        engine,
        computer: computer((1, ONE_AFTER)),
        round: RoundState::default(),
    };
    Ok(site)
}


/// A directory in the place of the cursor file: it cannot be read.
fn break_cursor(site: &Site, name: &str) -> TestResult {
    let path = site.lab.state.join(name);
    fs::remove_file(&path)?;
    Ok(fs::create_dir(path)?)
}


#[test]
fn a_log_that_fails_leaves_the_others_and_the_steps_after_them_to_run() -> TestResult {
    KNOWN_CHANNELS.iter().try_for_each(|failing| -> TestResult {
        [true, false].into_iter().try_for_each(|on_cursor| -> TestResult {
            let mut site = three_logs()?;
            site.round.metrics = Some(injected_hooks());
            if on_cursor {
                break_cursor(&site, failing.cursor_file)?;
            } else {
                change(&site.computer, failing.name, |log| log.fails = true);
            }
            let ended = round_on(&site.lab, &site.engine, &site.computer, &mut site.round);
            assert_eq!(matches!(ended, Err(PollError::CursorRead(_))), on_cursor, "{}", failing.key);
            assert_eq!(matches!(ended, Err(PollError::Run(_))), !on_cursor, "{}", failing.key);
            KNOWN_CHANNELS.iter().filter(|channel| channel.key != failing.key).for_each(|channel| {
                assert_eq!(cursor_id(&site.lab, channel.cursor_file).as_deref(), Some("501"), "{}", failing.key);
            });
            let spooled = spool_text(&site.lab);
            assert_eq!(spooled.matches("ostyr.windows.defender").count(), 1, "{}", failing.key);
            assert_eq!(spooled.matches(HOST_METRICS_DATASET).count(), 1, "{}", failing.key);
            assert_eq!(site.round.defender_waited, Some(DEFAULT_POLL));
            Ok(())
        })
    })
}


#[test]
fn the_first_of_two_errors_is_the_one_of_the_round() -> TestResult {
    let mut site = three_logs()?;
    break_cursor(&site, SYSMON.cursor_file)?;
    change(&site.computer, DEFENDER_CHANNEL.name, |log| log.fails = true);
    let ended = round_on(&site.lab, &site.engine, &site.computer, &mut site.round);
    assert!(matches!(ended, Err(PollError::CursorRead(_))), "{ended:?}");
    let mut other = three_logs()?;
    change(&other.computer, SYSMON.name, |log| log.fails = true);
    break_cursor(&other, DEFENDER_CHANNEL.cursor_file)?;
    let swapped = round_on(&other.lab, &other.engine, &other.computer, &mut other.round);
    assert!(matches!(swapped, Err(PollError::Run(_))), "{swapped:?}");
    Ok(())
}


#[test]
fn an_error_of_the_spool_ends_the_round_at_once() -> TestResult {
    let mut site = three_logs()?;
    fs::remove_dir(site.lab.directory.path().join("spool-dir"))?;
    let ended = round_on(&site.lab, &site.engine, &site.computer, &mut site.round);
    assert!(matches!(ended, Err(PollError::Spool(_))), "{ended:?}");
    assert!(site.computer.asked.borrow().iter().all(|target| target == SYSMON.name));
    let mut after = three_logs()?;
    fs::remove_dir(after.lab.directory.path().join("spool-dir"))?;
    break_cursor(&after, SYSMON.cursor_file)?;
    let first = round_on(&after.lab, &after.engine, &after.computer, &mut after.round);
    assert!(matches!(first, Err(PollError::CursorRead(_))), "{first:?}");
    let asked = after.computer.asked.borrow();
    assert!(asked.iter().any(|target| target == SECURITY.name));
    assert!(!asked.iter().any(|target| target == DEFENDER_CHANNEL.name || target == DEFENDER_TARGET));
    Ok(())
}


#[test]
fn a_clear_that_cannot_be_written_is_an_error_and_is_told_later() -> TestResult {
    let mut site = read_site("")?;
    holds(&site.computer, 1, 0);
    rounds(&mut site, 1)?;
    fs::remove_file(&site.lab.spool)?;
    let spool_dir = site.lab.directory.path().join("spool-dir");
    fs::remove_dir_all(&spool_dir)?;
    let ended = round_on(&site.lab, &site.engine, &site.computer, &mut site.round);
    assert!(matches!(ended, Err(PollError::Spool(_))), "{ended:?}");
    fs::create_dir(&spool_dir)?;
    rounds(&mut site, BOTH)?;
    assert_eq!(told(&site.lab)?, vec!["log_cleared"]);
    Ok(())
}


const PROTECTED: &str = r#"{"status":{"AMServiceEnabled":true,"AntivirusEnabled":true,"RealTimeProtectionEnabled":true},"preference":null}"#;


const SERVICE_OFF: &str = r#"{"status":{"AMServiceEnabled":false,"AntivirusEnabled":true,"RealTimeProtectionEnabled":true},"preference":null}"#;


const ANTIVIRUS_OFF: &str = r#"{"status":{"AMServiceEnabled":true,"AntivirusEnabled":false,"RealTimeProtectionEnabled":true},"preference":null}"#;


const REAL_TIME_OFF: &str = r#"{"status":{"AMServiceEnabled":true,"AntivirusEnabled":true,"RealTimeProtectionEnabled":false},"preference":null}"#;


const BEHAVIOR_OFF: &str = r#"{"status":{"AMServiceEnabled":true,"BehaviorMonitorEnabled":false},"preference":null}"#;


const UNREADABLE: &str = "";


const START: u64 = 5_000;


const JUST_BEFORE: u64 = START + 119_999;


const TWO_MINUTES_LATER: u64 = START + 120_000;


/// One round: the time of its clock and what Defender answers.
#[derive(Clone, Copy)]
struct Step(fn() -> u64, &'static str);


/// A clock that stands still.
fn at<const MILLIS: u64>() -> u64 {
    MILLIS
}


struct DefenderSite {
    lab: Lab,
    engine: ReloadEngine<Settings>,
    round: RoundState,
}


/// Every round is a whole Defender interval after the one before.
fn defender_site() -> Result<DefenderSite, Box<dyn std::error::Error>> {
    let lab = lab(&format!(
        "channels: [sysmon]\npoll_interval_seconds: {DEFENDER_SECONDS}\ndefender_interval_seconds: {DEFENDER_SECONDS}\nmax_spool_bytes: {MIN_SPOOL_BYTES}\n"
    ))?;
    let (engine, _) = open(&lab)?;
    Ok(DefenderSite {
        lab,
        engine,
        round: RoundState::default(),
    })
}


/// The protection a Defender line tells: `on`, `off`, or the reason of a refused reading.
fn protection(line: &str) -> Result<String, Box<dyn std::error::Error>> {
    let parsed: Value = serde_json::from_str(line)?;
    let state = parsed.pointer("/ostyr/defender").ok_or("no state")?;
    let word = |name: &str| state.get(name).and_then(Value::as_str);
    let off = ["service", "antivirus", "real_time"].iter().any(|name| word(name) == Some("off"));
    Ok(word("refused").unwrap_or(if off { "off" } else { "on" }).to_owned())
}


/// One round at a time of the clock: whether Defender was read, and what the lines it added tell.
fn defender_round(site: &mut DefenderSite, Step(clock, answer): Step) -> Result<(bool, Vec<String>), Box<dyn std::error::Error>> {
    let before = spool_text(&site.lab).len();
    let reads = Cell::new(0usize);
    let mut run = |request: &RunRequest<'_>, sink: &mut dyn FnMut(&[u8])| -> Result<RunEnd, RunError> {
        if request.program == POWERSHELL_PATH {
            reads.set(reads.get() + 1);
            sink(answer.as_bytes());
        }
        Ok(end_of(request))
    };
    let mut seen = SeenIds::new();
    let mut env = defender_env(&site.lab, &mut run, &mut seen);
    site.round.defender_seen.clock = clock;
    let report = run_round(&site.engine, &mut env, &mut site.round, &mut |_| ())?;
    assert_eq!((report.defender, report.defender_spool_full), (reads.get() == 1, 0));
    assert!(reads.get() <= 1);
    let added = spool_text(&site.lab).split_off(before);
    let told: Result<Vec<String>, _> = added
        .lines()
        .filter(|line| line.contains("ostyr.windows.defender"))
        .map(protection)
        .collect();
    Ok((report.defender, told?))
}


/// Each round as `read:<what was sent>`, `-` when Defender was not read.
fn defender_story(steps: &[Step]) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let mut site = defender_site()?;
    steps
        .iter()
        .map(|step| {
            let (read, told) = defender_round(&mut site, *step)?;
            Ok(if read { format!("read:{}", told.join(",")) } else { "-".to_owned() })
        })
        .collect()
}


#[test]
fn a_defender_off_at_the_start_and_on_two_minutes_later_gives_one_line_on() -> TestResult {
    [SERVICE_OFF, ANTIVIRUS_OFF, REAL_TIME_OFF].iter().try_for_each(|off| -> TestResult {
        let story = defender_story(&[
            Step(at::<START>, off),
            Step(at::<JUST_BEFORE>, PROTECTED),
            Step(at::<TWO_MINUTES_LATER>, PROTECTED),
        ])?;
        assert_eq!(story, vec!["read:", "-", "read:on"], "{off}");
        Ok(())
    })
}


#[test]
fn a_defender_that_stays_off_is_read_twice_then_sent_at_each_round() -> TestResult {
    let story = defender_story(&[
        Step(at::<START>, REAL_TIME_OFF),
        Step(at::<JUST_BEFORE>, REAL_TIME_OFF),
        Step(at::<TWO_MINUTES_LATER>, REAL_TIME_OFF),
        Step(at::<TWO_MINUTES_LATER>, REAL_TIME_OFF),
        Step(at::<TWO_MINUTES_LATER>, SERVICE_OFF),
    ])?;
    assert_eq!(story, vec!["read:", "-", "read:off", "read:off", "read:off"]);
    Ok(())
}


#[test]
fn each_change_to_off_is_read_twice_and_a_change_to_on_is_sent_at_once() -> TestResult {
    let story = defender_story(&[
        Step(at::<START>, PROTECTED),
        Step(at::<START>, SERVICE_OFF),
        Step(at::<TWO_MINUTES_LATER>, SERVICE_OFF),
        Step(at::<START>, PROTECTED),
        Step(at::<START>, SERVICE_OFF),
        Step(at::<TWO_MINUTES_LATER>, SERVICE_OFF),
    ])?;
    assert_eq!(story, vec!["read:on", "read:", "read:off", "read:on", "read:", "read:off"]);
    Ok(())
}


#[test]
fn an_unreadable_defender_is_sent_at_once_and_is_not_off() -> TestResult {
    let gone = "read:defender_unavailable";
    let story = defender_story(&[
        Step(at::<START>, UNREADABLE),
        Step(at::<START>, UNREADABLE),
        Step(at::<START>, SERVICE_OFF),
        Step(at::<TWO_MINUTES_LATER>, UNREADABLE),
        Step(at::<START>, SERVICE_OFF),
        Step(at::<TWO_MINUTES_LATER>, SERVICE_OFF),
        Step(at::<START>, UNREADABLE),
    ])?;
    assert_eq!(story, vec![gone, gone, "read:", gone, "read:", "read:off", gone]);
    Ok(())
}


#[test]
fn another_protection_off_alone_is_sent_at_once() -> TestResult {
    assert_eq!(defender_story(&[Step(at::<START>, BEHAVIOR_OFF)])?, vec!["read:on"]);
    Ok(())
}


#[test]
fn the_production_clock_of_the_second_reading_is_the_monotonic_one() -> TestResult {
    let seen = RoundState::default().defender_seen;
    assert!(std::ptr::fn_addr_eq(seen.clock, agent_windows::serve::monotonic_millis as fn() -> u64));
    assert_eq!((seen.off, seen.held_at), (false, None));
    Ok(())
}


/// The second reading of a site at the end of its delay, with the given bytes already in the spool.
fn second_reading(site: &mut DefenderSite, filled: usize) -> Result<Result<RoundReport, PollError>, Box<dyn std::error::Error>> {
    fs::write(&site.lab.spool, vec![b'x'; filled])?;
    let mut run = |request: &RunRequest<'_>, sink: &mut dyn FnMut(&[u8])| -> Result<RunEnd, RunError> {
        if request.program == POWERSHELL_PATH {
            sink(SERVICE_OFF.as_bytes());
        }
        Ok(end_of(request))
    };
    let mut seen = SeenIds::new();
    let mut env = defender_env(&site.lab, &mut run, &mut seen);
    site.round.defender_seen.clock = at::<TWO_MINUTES_LATER>;
    Ok(run_round(&site.engine, &mut env, &mut site.round, &mut |_| ()))
}


#[test]
fn a_second_reading_without_room_waits_for_it() -> TestResult {
    let mut site = defender_site()?;
    assert_eq!(defender_round(&mut site, Step(at::<START>, SERVICE_OFF))?, (true, Vec::new()));
    let report = second_reading(&mut site, usize::try_from(MIN_SPOOL_BYTES)?)??;
    assert_eq!((report.defender, report.defender_spool_full), (false, 1));
    assert_eq!(site.round.defender_seen.held_at, Some(START));
    fs::remove_file(&site.lab.spool)?;
    let sent = defender_round(&mut site, Step(at::<TWO_MINUTES_LATER>, SERVICE_OFF))?;
    assert_eq!(sent, (true, vec!["off".to_owned()]));
    Ok(())
}


#[test]
fn a_second_reading_whose_line_is_refused_counts_as_the_last_one() -> TestResult {
    let mut site = defender_site()?;
    defender_round(&mut site, Step(at::<START>, SERVICE_OFF))?;
    let report = second_reading(&mut site, usize::try_from(MIN_SPOOL_BYTES)? - 1)??;
    assert_eq!((report.defender, report.defender_spool_full), (true, 1));
    fs::remove_file(&site.lab.spool)?;
    let sent = defender_round(&mut site, Step(at::<TWO_MINUTES_LATER>, SERVICE_OFF))?;
    assert_eq!(sent, (true, vec!["off".to_owned()]));
    Ok(())
}


#[test]
fn a_second_reading_that_cannot_be_written_is_read_again_at_the_next_round() -> TestResult {
    let mut site = defender_site()?;
    defender_round(&mut site, Step(at::<START>, SERVICE_OFF))?;
    let step = Cell::new(0usize);
    let spool_dir = site.lab.directory.path().join("spool-dir");
    let mut run = |request: &RunRequest<'_>, sink: &mut dyn FnMut(&[u8])| -> Result<RunEnd, RunError> {
        if request.program == POWERSHELL_PATH {
            step.set(step.get() + 1);
            sink(SERVICE_OFF.as_bytes());
            assert!(fs::remove_dir_all(&spool_dir).is_ok());
        }
        Ok(end_of(request))
    };
    let mut seen = SeenIds::new();
    let mut env = defender_env(&site.lab, &mut run, &mut seen);
    site.round.defender_seen.clock = at::<TWO_MINUTES_LATER>;
    let failed = run_round(&site.engine, &mut env, &mut site.round, &mut |_| ());
    assert!(matches!(failed, Err(PollError::Spool(_))));
    assert_eq!((step.get(), site.round.defender_seen.held_at), (1, Some(START)));
    fs::create_dir_all(&spool_dir)?;
    let sent = defender_round(&mut site, Step(at::<TWO_MINUTES_LATER>, SERVICE_OFF))?;
    assert_eq!(sent, (true, vec!["off".to_owned()]));
    Ok(())
}


/// The step of one line and the warnings it wrote.
fn appended(lab: &Lab, blocked: &mut bool) -> Result<(DefenderStep, usize), Box<dyn std::error::Error>> {
    let log = lab.state.join("captured.log");
    let subscriber = tracing_subscriber::fmt().with_writer(fs::File::create(&log)?).finish();
    let mut run = |request: &RunRequest<'_>, _: &mut dyn FnMut(&[u8])| -> Result<RunEnd, RunError> { Ok(end_of(request)) };
    let mut seen = SeenIds::new();
    let env = defender_env(lab, &mut run, &mut seen);
    let step = tracing::subscriber::with_default(subscriber, || append_defender_line(&env, blocked, "x".to_owned()))?;
    Ok((step, fs::read_to_string(&log)?.matches("spool full, defender line refused").count()))
}


#[test]
fn a_refused_line_is_warned_of_once_until_there_is_room_again() -> TestResult {
    let lab = lab("channels: [sysmon]\n")?;
    let full = vec![b'x'; usize::try_from(MIN_SPOOL_BYTES)?];
    let mut blocked = false;
    fs::write(&lab.spool, &full)?;
    assert_eq!(appended(&lab, &mut blocked)?, (DefenderStep::Refused, 1));
    assert_eq!(appended(&lab, &mut blocked)?, (DefenderStep::Refused, 0));
    fs::remove_file(&lab.spool)?;
    assert_eq!(appended(&lab, &mut blocked)?, (DefenderStep::Appended, 0));
    fs::write(&lab.spool, &full)?;
    assert_eq!(appended(&lab, &mut blocked)?, (DefenderStep::Refused, 1));
    Ok(())
}
