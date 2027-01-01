use crate::deploy_child::{child_arguments, PREAMBLE};
use crate::support::{captured_logs_at, LEN_THREE, LEN_TWO};
use crate::types::TestResult;
use agent_command::deploy::{DEPLOY_MAX_RUN_SECONDS, MAX_SETTLE_SECONDS};
use agent_linux::deploy_run::{
    cap_of, end_of_step, is_ready, output_waits, pipe_error, run_deploy_step, run_deploy_step_with, take_read, wait_error, Capture, CaptureMode,
    DeployRunEnv, DeploySpec, StepEnd, StepResult, APT_LOCK_TIMEOUT_SECONDS, DEPLOY_INSTALL_SECONDS, DRAIN_GRACE_SECONDS, MUTATING_CAP_BYTES,
    PROBE_CAP_BYTES, PROBE_DEADLINE_SECONDS,
};
use agent_linux::error::{DeployRunError, OsqueryError};
use agent_linux::sensor::kill_group;
use agent_linux::types::PolicyClockFn;
use rustix::io::Errno;
use rustix::process::{geteuid, kill_process, waitid, Pid, Signal, WaitId, WaitIdOptions};
use secrecy::ExposeSecret;
use std::error::Error;
use std::ffi::OsString;
use std::fs;
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::channel;
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use tempfile::{tempdir_in, TempDir};


/// This test program itself, run again as the child of `deploy_child`.
static HELPER: LazyLock<String> =
    LazyLock::new(|| std::env::current_exe().map_or_else(|_| "/unknown".to_owned(), |path| path.to_string_lossy().into_owned()));


const NO_ENVIRONMENT: &[(&str, &str)] = &[];


const STEP_DEADLINE: Duration = Duration::from_secs(900);


const DEADLINE_MILLIS: u64 = 900_000;


const GRACE_MILLIS: u64 = 5_000;


const HANG_GUARD: Duration = Duration::from_secs(120);


const PRESCRIBED_SECONDS: (u64, u64, u64, u64) = (900, 120, 30, 5);


const PRESCRIBED_CAPS: (usize, usize) = (65_536, 65_536);


const CAP: usize = 1_000;


const FLOOD_BYTES: u64 = 3_000_000;


const APT_FAILURE: i32 = 100;


const SIGTERM: i32 = 15;


const MARKER: &str = "DEPLOY-OUTPUT-MARKER";


const GONE_POLLS: u64 = 3_000;


const GONE_POLL_MILLIS: u64 = 10;


const LOOKS_AT_EXIT: u64 = 10;


const LAST_PROGRAM_ENDED: &str = " (perl) Z ";


const GROUP_WRITABLE: u32 = 0o775;


fn scratch() -> std::io::Result<TempDir> {
    tempdir_in(env!("CARGO_TARGET_TMPDIR"))
}


fn spec(program: &'static str, arguments: &[&str]) -> DeploySpec {
    DeploySpec {
        program,
        arguments: arguments.iter().map(OsString::from).collect(),
        environment: NO_ENVIRONMENT,
        directory: PathBuf::from(env!("CARGO_TARGET_TMPDIR")),
        deadline: STEP_DEADLINE,
    }
}


fn child_spec(mode: &[&str]) -> DeploySpec {
    let arguments = child_arguments(mode);
    spec(&HELPER, &arguments.iter().map(String::as_str).collect::<Vec<_>>())
}


fn paused_clock() -> PolicyClockFn {
    Box::new(|| 0)
}


fn test_env(clock: PolicyClockFn) -> DeployRunEnv {
    DeployRunEnv {
        kill: kill_group,
        clock,
        trusted_uid: geteuid().as_raw(),
    }
}


/// Runs the work on its own thread: work that never returns fails the test instead of hanging it.
fn within_hang_guard<Done: Send + 'static>(work: impl FnOnce() -> Done + Send + 'static) -> Result<Done, Box<dyn Error>> {
    let (sender, receiver) = channel();
    std::thread::spawn(move || sender.send(work()).is_ok());
    receiver
        .recv_timeout(HANG_GUARD)
        .map_err(|_| "hang guard: the step never returned".into())
}


fn guarded(step: DeploySpec, mode: CaptureMode, env: DeployRunEnv) -> Result<Result<StepResult, DeployRunError>, Box<dyn Error>> {
    within_hang_guard(move || run_deploy_step_with(&step, mode, &env))
}


fn run_paused(arguments: &[&str], mode: CaptureMode) -> Result<Result<StepResult, DeployRunError>, Box<dyn Error>> {
    guarded(child_spec(arguments), mode, test_env(paused_clock()))
}


fn text_of(result: &StepResult) -> Result<String, std::string::FromUtf8Error> {
    String::from_utf8(result.head.expose_secret().to_vec())
}


/// What the child itself printed, after the harness's own first lines.
fn child_text(result: &StepResult) -> Result<String, Box<dyn Error>> {
    Ok(text_of(result)?.strip_prefix(PREAMBLE).ok_or("no harness preamble")?.to_owned())
}


fn text(path: &Path) -> Result<String, Box<dyn Error>> {
    Ok(path.to_str().ok_or("path is not text")?.to_owned())
}


fn state_letter(pid_file: &Path) -> Option<char> {
    let pid = fs::read_to_string(pid_file).ok()?;
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    stat.rsplit_once(") ")?.1.chars().next()
}


fn is_running(pid_file: &Path) -> bool {
    state_letter(pid_file).is_some_and(|letter| letter != 'Z')
}


fn ends(pid_file: &Path) -> bool {
    (0..GONE_POLLS).any(|_| {
        let gone = !is_running(pid_file);
        if !gone {
            std::thread::sleep(Duration::from_millis(GONE_POLL_MILLIS));
        }
        gone
    })
}


/// Kills the process named by a pid file when the test ends, whatever its outcome.
struct Reaper(PathBuf);


impl Drop for Reaper {
    fn drop(&mut self) {
        let named = fs::read_to_string(&self.0).ok().and_then(|pid| pid.parse().ok()).and_then(Pid::from_raw);
        named
            .map(|pid| kill_process(pid, Signal::KILL))
            .into_iter()
            .filter_map(Result::err)
            .for_each(|error| tracing::debug!(%error, "holder already gone"));
    }
}


/// True once the child has become its last program and ended: during its `exec` the first thread is a zombie too, but the process has not ended.
fn has_ended(pid_file: &Path) -> bool {
    let pid = fs::read_to_string(pid_file).ok();
    pid.and_then(|number| fs::read_to_string(format!("/proc/{number}/stat")).ok())
        .is_some_and(|stat| stat.contains(LAST_PROGRAM_ENDED))
}


/// Zero until the direct child is a zombie, then 1 for `LOOKS_AT_EXIT` looks, then exactly the grace later.
fn clock_after_exit(own_file: PathBuf) -> PolicyClockFn {
    let looks = AtomicU64::new(0);
    Box::new(move || {
        let ended = has_ended(&own_file);
        let look = if ended { looks.fetch_add(1, Ordering::SeqCst) } else { 0 };
        match ended {
            false => 0,
            true if look < LOOKS_AT_EXIT => 1,
            true => GRACE_MILLIS + 1,
        }
    })
}


/// Zero until the file exists, then exactly the deadline.
fn clock_at_deadline(file: PathBuf) -> PolicyClockFn {
    Box::new(move || if file.exists() { DEADLINE_MILLIS } else { 0 })
}


#[test]
fn the_deadlines_and_caps_are_the_prescribed_ones() -> TestResult {
    assert_eq!(
        (
            DEPLOY_INSTALL_SECONDS,
            APT_LOCK_TIMEOUT_SECONDS,
            PROBE_DEADLINE_SECONDS,
            DRAIN_GRACE_SECONDS
        ),
        PRESCRIBED_SECONDS
    );
    assert_eq!((PROBE_CAP_BYTES, MUTATING_CAP_BYTES), PRESCRIBED_CAPS);
    let lock_wait = APT_LOCK_TIMEOUT_SECONDS + DRAIN_GRACE_SECONDS;
    assert!(lock_wait < DEPLOY_INSTALL_SECONDS);
    let install_and_rollback = [DEPLOY_INSTALL_SECONDS, DRAIN_GRACE_SECONDS, u64::from(MAX_SETTLE_SECONDS)]
        .iter()
        .chain([DEPLOY_INSTALL_SECONDS, DRAIN_GRACE_SECONDS].iter())
        .sum::<u64>();
    assert!(install_and_rollback <= DEPLOY_MAX_RUN_SECONDS);
    Ok(())
}


#[test]
fn an_exit_code_is_returned_whatever_its_value_with_both_outputs() -> TestResult {
    let clean = run_paused(&["print", "0", "out", "err"], CaptureMode::Mutating(CAP))??;
    assert_eq!((clean.exit, clean.dropped, clean.pipe_held), (0, 0, false));
    assert_eq!(child_text(&clean)?, "outerr");
    let failed = run_paused(&["print", "100", "E: ", "no"], CaptureMode::Probe(CAP))??;
    assert_eq!((failed.exit, failed.dropped, failed.pipe_held), (APT_FAILURE, 0, false));
    assert_eq!(child_text(&failed)?, "E: no");
    Ok(())
}


#[test]
fn the_child_gets_exactly_the_environment_the_directory_and_no_input() -> TestResult {
    let dir = scratch()?;
    let directory = dir.path().canonicalize()?;
    let step = DeploySpec {
        environment: &[("LC_ALL", "C"), ("PATH", "/usr/bin")],
        directory: directory.clone(),
        ..child_spec(&["describe"])
    };
    let result = guarded(step, CaptureMode::Probe(PROBE_CAP_BYTES), test_env(paused_clock()))??;
    let seen = child_text(&result)?;
    let expected = format!("cwd={}\nstdin=0\nleader=true\nenv:LC_ALL=C\nenv:PATH=/usr/bin\n", directory.display());
    let mut lines: Vec<&str> = seen.lines().collect();
    let mut wanted: Vec<&str> = expected.lines().collect();
    lines.sort_unstable();
    wanted.sort_unstable();
    assert_eq!(lines, wanted);
    Ok(())
}


#[test]
fn a_child_ended_by_a_signal_has_no_exit_code() -> TestResult {
    let ended = run_paused(&["signal"], CaptureMode::Mutating(CAP))?;
    assert!(matches!(ended, Err(DeployRunError::Signalled(SIGTERM))));
    Ok(())
}


#[test]
fn a_mutating_step_over_the_cap_keeps_the_head_counts_the_rest_and_finishes() -> TestResult {
    let dir = scratch()?;
    let marker = dir.path().join("finished");
    let arguments = ["flood", &FLOOD_BYTES.to_string(), &text(&marker)?];
    let result = run_paused(&arguments, CaptureMode::Mutating(CAP))??;
    assert_eq!((result.exit, result.pipe_held), (0, false));
    let whole_head = format!("{PREAMBLE}{}", "x".repeat(CAP - PREAMBLE.len()));
    assert_eq!(text_of(&result)?, whole_head);
    assert_eq!(result.dropped, FLOOD_BYTES + u64::try_from(PREAMBLE.len())? - u64::try_from(CAP)?);
    assert_eq!(fs::read_to_string(marker)?, "finished");
    Ok(())
}


#[test]
fn a_probe_over_the_cap_is_killed_before_it_finishes() -> TestResult {
    let dir = scratch()?;
    let marker = dir.path().join("finished");
    let arguments = ["flood", &u64::MAX.to_string(), &text(&marker)?];
    let refused = run_paused(&arguments, CaptureMode::Probe(CAP))?;
    assert!(matches!(refused, Err(DeployRunError::TooLarge(CAP))));
    assert!(!marker.exists());
    let exact = ["flood", &(CAP - PREAMBLE.len()).to_string(), &text(&marker)?];
    let full = run_paused(&exact, CaptureMode::Probe(CAP))??;
    assert_eq!((full.exit, full.dropped, full.head.expose_secret().len()), (0, 0, CAP));
    Ok(())
}


#[test]
fn the_deadline_kills_the_child_and_the_grandchild_that_holds_the_pipe() -> TestResult {
    let dir = scratch()?;
    let holder = dir.path().join("holder");
    let _reaper = Reaper(holder.clone());
    let env = test_env(clock_at_deadline(holder.clone()));
    let ended = guarded(child_spec(&["stay", &text(&holder)?]), CaptureMode::Mutating(CAP), env)?;
    assert!(matches!(ended, Err(DeployRunError::Deadline)));
    assert!(ends(&holder));
    Ok(())
}


#[test]
fn a_child_that_ignores_sigterm_ends_at_the_deadline_even_when_the_group_kill_fails() -> TestResult {
    let dir = scratch()?;
    let own = dir.path().join("own");
    let _reaper = Reaper(own.clone());
    let env = DeployRunEnv {
        kill: |_group| Err(Errno::PERM),
        ..test_env(clock_at_deadline(own.clone()))
    };
    let step = child_spec(&["stubborn", &text(&own)?]);
    let ended = guarded(step, CaptureMode::Mutating(CAP), env)?;
    assert!(matches!(ended, Err(DeployRunError::Deadline)));
    assert!(ends(&own));
    Ok(())
}


fn left_behind(place: &str, act: &str, mode: CaptureMode) -> Result<(StepResult, TempDir, Reaper), Box<dyn Error>> {
    let dir = scratch()?;
    let holder = dir.path().join("holder");
    let own = dir.path().join("own");
    let reaper = Reaper(holder.clone());
    let step = child_spec(&["leave", place, act, &text(&holder)?, &text(&own)?]);
    let result = guarded(step, mode, test_env(clock_after_exit(own)))??;
    Ok((result, dir, reaper))
}


#[test]
fn a_finished_child_whose_group_still_holds_the_pipe_is_a_success_and_the_group_is_killed() -> TestResult {
    for mode in [CaptureMode::Mutating(CAP), CaptureMode::Probe(CAP)] {
        let (result, _dir, reaper) = left_behind("group", "quiet", mode)?;
        assert_eq!((result.exit, result.dropped, result.pipe_held), (0, 0, true));
        assert!(ends(&reaper.0));
    }
    Ok(())
}


#[test]
fn a_holder_in_another_session_outlives_the_run_which_returns_after_the_grace() -> TestResult {
    let (result, _dir, reaper) = left_behind("session", "quiet", CaptureMode::Mutating(CAP))?;
    assert_eq!((result.exit, result.pipe_held), (0, true));
    assert!(is_running(&reaper.0));
    Ok(())
}


#[test]
fn a_grandchild_that_never_stops_writing_cannot_outlast_the_grace() -> TestResult {
    let (result, _dir, reaper) = left_behind("group", "flood", CaptureMode::Mutating(CAP))?;
    assert_eq!((result.exit, result.pipe_held), (0, true));
    assert_eq!(result.head.expose_secret().len(), CAP);
    assert!(ends(&reaper.0));
    Ok(())
}


/// Always fails, so that the runner logs which: `EXIST` while the group leader is an unreaped zombie, `NOENT` for any other state.
fn witnessed_kill(group: Pid) -> rustix::io::Result<()> {
    let options = WaitIdOptions::EXITED | WaitIdOptions::NOWAIT | WaitIdOptions::NOHANG;
    let reserved = matches!(waitid(WaitId::Pid(group), options), Ok(Some(_)));
    Err(if reserved { Errno::EXIST } else { Errno::NOENT })
}


#[test]
fn the_group_is_signalled_once_while_the_ended_child_is_still_a_zombie() -> TestResult {
    let (captured, exits) = within_hang_guard(|| {
        let mut exits = Vec::new();
        let captured = captured_logs_at(tracing::Level::WARN, || {
            let env = DeployRunEnv {
                kill: witnessed_kill,
                ..test_env(paused_clock())
            };
            let result = run_deploy_step_with(&child_spec(&["print", "0", "", ""]), CaptureMode::Mutating(CAP), &env);
            exits.push(result.map(|step| step.exit));
        });
        (captured.map_err(|error| error.to_string()), exits)
    })?;
    let logs = captured?;
    assert_eq!(exits, [Ok(0)]);
    assert_eq!(logs.matches("deploy process group not killed").count(), 1);
    assert!(logs.contains(&format!("errno={}", Errno::EXIST)), "{logs}");
    Ok(())
}


#[test]
fn a_symlinked_a_group_writable_and_a_foreign_program_are_refused_and_never_run() -> TestResult {
    let dir = scratch()?;
    let marker = dir.path().join("ran");
    let link = dir.path().join("link");
    symlink(HELPER.as_str(), &link)?;
    let copy = dir.path().join("writable");
    fs::copy(HELPER.as_str(), &copy)?;
    fs::set_permissions(&copy, fs::Permissions::from_mode(GROUP_WRITABLE))?;
    let words = child_arguments(&["flood", "1", &text(&marker)?]);
    let arguments: Vec<&str> = words.iter().map(String::as_str).collect();
    let through_link = guarded(
        spec(text(&link)?.leak(), &arguments),
        CaptureMode::Mutating(CAP),
        test_env(paused_clock()),
    )?;
    assert!(matches!(
        through_link,
        Err(DeployRunError::Program(OsqueryError::Spawn(kind))) if kind == std::io::Error::from(Errno::LOOP).kind()
    ));
    let writable = guarded(
        spec(text(&copy)?.leak(), &arguments),
        CaptureMode::Mutating(CAP),
        test_env(paused_clock()),
    )?;
    assert!(matches!(writable, Err(DeployRunError::Program(OsqueryError::Untrusted(_)))));
    let foreign = DeployRunEnv {
        trusted_uid: geteuid().as_raw() + 1,
        ..test_env(paused_clock())
    };
    let refused = guarded(spec(&HELPER, &arguments), CaptureMode::Mutating(CAP), foreign)?;
    assert!(matches!(refused, Err(DeployRunError::Program(OsqueryError::Untrusted(_)))));
    assert!(!marker.exists());
    Ok(())
}


#[test]
fn a_missing_directory_is_a_named_start_failure_after_the_clock_started() -> TestResult {
    let looks = Arc::new(AtomicU64::new(0));
    let counted = Arc::clone(&looks);
    let clock: PolicyClockFn = Box::new(move || counted.fetch_add(1, Ordering::SeqCst));
    let step = DeploySpec {
        directory: PathBuf::from("/nonexistent-r02d3a"),
        ..child_spec(&["describe"])
    };
    let refused = guarded(step, CaptureMode::Probe(CAP), test_env(clock))?;
    assert!(matches!(refused, Err(DeployRunError::Spawn(ErrorKind::NotFound))));
    assert_eq!(looks.load(Ordering::SeqCst), 1);
    Ok(())
}


#[test]
fn the_production_runner_runs_a_program_that_root_owns() -> TestResult {
    let real = within_hang_guard(|| {
        run_deploy_step(
            &spec("/usr/bin/dpkg-query", &["--version"]),
            CaptureMode::Probe(PROBE_CAP_BYTES),
            kill_group,
        )
    })??;
    assert_eq!(real.exit, 0);
    assert!(text_of(&real)?.contains("dpkg-query"));
    Ok(())
}


#[test]
fn the_production_deadline_runs_on_a_clock_that_moves() -> TestResult {
    let step = DeploySpec {
        deadline: Duration::from_millis(1),
        ..spec("/usr/bin/perl", &["-e", "sleep 600"])
    };
    let (sender, receiver) = channel();
    std::thread::spawn(move || sender.send(run_deploy_step(&step, CaptureMode::Mutating(CAP), kill_group)).is_ok());
    let ended = receiver.recv_timeout(HANG_GUARD).map_err(|_| "hang guard: the step never returned")?;
    assert!(matches!(ended, Err(DeployRunError::Deadline)));
    Ok(())
}


#[test]
fn no_output_byte_reaches_a_debug_text_an_error_or_a_log() -> TestResult {
    let (captured, mut seen, mut failures) = within_hang_guard(|| {
        let mut seen = Vec::new();
        let mut failures = Vec::new();
        let captured = captured_logs_at(tracing::Level::TRACE, || {
            let env = test_env(paused_clock());
            let printed = child_spec(&["print", "7", MARKER, MARKER]);
            seen.push(run_deploy_step_with(&printed, CaptureMode::Mutating(CAP), &env));
            failures.push(run_deploy_step_with(&printed, CaptureMode::Probe(1), &env));
        });
        (captured.map_err(|error| error.to_string()), seen, failures)
    })?;
    let logs = captured?;
    let result = seen.pop().ok_or("no result")??;
    assert!(text_of(&result)?.contains(MARKER));
    let shown = format!("{result:?}");
    assert!(shown.contains("exit: 7") && shown.contains("dropped: 0") && shown.contains("pipe_held: false"));
    let numbers = format!("{:?}", MARKER.as_bytes());
    let inner = numbers.trim_matches(['[', ']']);
    let error = failures.pop().ok_or("no failure")?.err().ok_or("the probe passed")?;
    let cause = error.source().map(|first| format!("{first} {first:?} {:?}", first.source()));
    let everything = format!("{shown} {error} {error:?} {cause:?} {logs}");
    assert!(!everything.contains(MARKER) && !everything.contains(inner));
    Ok(())
}


#[test]
fn every_error_names_its_cause_in_fixed_text() -> TestResult {
    let errors = [
        (DeployRunError::Program(OsqueryError::Untrusted("why")), true),
        (DeployRunError::Pipe(ErrorKind::Other), false),
        (DeployRunError::Spawn(ErrorKind::NotFound), false),
        (DeployRunError::Wait(ErrorKind::Other), false),
        (DeployRunError::Deadline, false),
        (DeployRunError::TooLarge(CAP), false),
        (DeployRunError::Signalled(SIGTERM), false),
    ];
    for (error, has_source) in errors {
        assert_eq!(error.source().is_some(), has_source, "{error}");
    }
    assert_eq!(pipe_error(ErrorKind::OutOfMemory.into()), DeployRunError::Pipe(ErrorKind::OutOfMemory));
    assert_eq!(wait_error(ErrorKind::NotFound.into()), DeployRunError::Wait(ErrorKind::NotFound));
    Ok(())
}


fn capture(open: bool, dropped: u64) -> Capture {
    Capture {
        head: Vec::new(),
        dropped,
        open,
    }
}


#[test]
fn the_end_of_a_step_follows_the_child_first_and_the_deadline_only_while_it_runs() -> TestResult {
    let mutating = CaptureMode::Mutating(CAP);
    let probe = CaptureMode::Probe(CAP);
    let judge = |mode, taken: &Capture, elapsed, since_exit| end_of_step(mode, taken, elapsed, since_exit, DEADLINE_MILLIS);
    let held = Some(StepEnd::Exited { pipe_held: true });
    let ended = Some(StepEnd::Exited { pipe_held: false });
    for mode in [mutating, probe] {
        assert_eq!(judge(mode, &capture(true, 0), DEADLINE_MILLIS - 1, None), None);
        assert_eq!(judge(mode, &capture(false, 0), DEADLINE_MILLIS - 1, None), None);
        assert_eq!(judge(mode, &capture(false, 0), DEADLINE_MILLIS, None), Some(StepEnd::Deadline));
        assert_eq!(judge(mode, &capture(false, 0), DEADLINE_MILLIS, Some(0)), ended);
        assert_eq!(judge(mode, &capture(true, 0), DEADLINE_MILLIS, Some(GRACE_MILLIS - 1)), None);
        assert_eq!(judge(mode, &capture(true, 0), 0, Some(GRACE_MILLIS)), held);
        assert_eq!(cap_of(mode), CAP);
    }
    assert_eq!(judge(probe, &capture(true, 1), 0, None), Some(StepEnd::TooLarge));
    assert_eq!(judge(probe, &capture(false, 1), 0, Some(0)), Some(StepEnd::TooLarge));
    assert_eq!(judge(mutating, &capture(true, 1), 0, None), None);
    assert_eq!(judge(mutating, &capture(false, 1), 0, Some(0)), ended);
    Ok(())
}


#[test]
fn an_interrupted_read_is_tried_again_and_a_failed_one_ends_the_capture_only() -> TestResult {
    let mut taken = capture(true, 0);
    take_read(&mut taken, LEN_TWO, b"abcdef", Ok(LEN_THREE));
    assert!((taken.head.as_slice(), taken.dropped, taken.open) == (b"ab".as_slice(), 1, true));
    take_read(&mut taken, LEN_TWO, b"abcdef", Err(ErrorKind::Interrupted.into()));
    assert!(taken.open);
    let logs = captured_logs_at(tracing::Level::WARN, || {
        take_read(&mut taken, LEN_TWO, b"abcdef", Err(ErrorKind::Other.into()))
    })?;
    assert!(logs.contains("deploy output lost"));
    assert!((taken.head.as_slice(), taken.dropped, taken.open) == (b"ab".as_slice(), 1, false));
    let mut finished = capture(true, 0);
    take_read(&mut finished, LEN_TWO, b"abcdef", Ok(0));
    assert!((finished.head.len(), finished.dropped, finished.open) == (0, 0, false));
    Ok(())
}


#[test]
fn output_is_seen_when_it_is_there_and_never_after_the_end_of_the_pipe() -> TestResult {
    let (reader, mut writer) = std::io::pipe()?;
    assert!(!output_waits(&reader, true));
    writer.write_all(b"x")?;
    assert!(output_waits(&reader, true));
    assert!(!output_waits(&reader, false));
    assert!(!is_ready(Err(Errno::INTR)));
    assert!(!is_ready(Ok(0)));
    assert!(is_ready(Ok(1)));
    Ok(())
}
