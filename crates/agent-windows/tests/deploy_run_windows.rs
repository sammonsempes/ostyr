#![cfg(windows)]

#[path = "common/types.rs"]
mod types;


use agent_windows::deploy_run::{
    deploy_environment, end_job, look_at, run_deploy_step, run_deploy_step_with, CaptureMode, DeployStep, Look, StepEnd, StepResult,
};
use agent_windows::error::DeployRunError;
use secrecy::ExposeSecret;
use std::cell::Cell;
use std::collections::BTreeSet;
use std::fs::OpenOptions;
use std::os::windows::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use sys_windows::job_spawn::{child_process_ids, spawn_in_job, JobOutput};
use types::TestResult;


const CMD: &str = r"C:\Windows\System32\cmd.exe";


const PATH_ENTRY: &str = r"C:\Windows\System32";


const GENEROUS: u64 = 60;


const CAP: usize = 65_536;


const SMALL: usize = 64;


const WINGET_EXIT: u32 = 0x8A15_0014;


const EXIT_AS_CMD_WRITES_IT: &str = "exit -1978335212";


const FLOOD: &str = "(for /l %i in (1,1,5000) do @echo xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx) & exit 7";


const FLOOD_EXIT: u32 = 7;


const SILENT: &str = "for /l %i in (1,1,2000000000) do @rem";


/// Never `rem` before a bracket: on Windows it takes the bracket and the rest of the line with it, under Wine it does not.
const SLOW_TO_WRITE: &str = "(for /l %i in (1,1,20000) do @set x=1) & echo x";


const SHARED_WITH_NOBODY: u32 = 0;


const RELEASE_POLLS: u32 = 2_000;


const RELEASE_POLL: Duration = Duration::from_millis(5);


const LOOKS_BEFORE: u32 = 3;


/// Past the deadline of these steps, before the one of an install.
const FAR: u64 = 100_000;


/// Past every deadline: ends a run that missed its own.
const TOO_FAR: u64 = 100_000_000;


/// Looks a run gets to end at `FAR`.
const LOOKS_AT_FAR: u32 = 12;


const LATE_IN_THE_SERVICE: u64 = 10_000_000_000;


const LONG_SECONDS: u64 = 10_000_000;


/// The injected clock moves this much per look: a few looks reach the tree bound, none the long deadline.
const TICK: u64 = 20_000;


/// A slow clock that still ends a run whose tree never goes away.
const SLOW_TICK: u64 = 20;


const CHILDREN: usize = 5;


const SHELL_START: &str = r"C:\Windows\System32\rundll32.exe shell32.dll,ShellExec_RunDLL";


const LEFT_WORKING: &str = "(for /l %i in (1,1,5000) do @set x=1)";


/// What `cmd.exe` sets for itself, then what Wine adds to every process.
const NOT_FROM_THE_AGENT: [&str; 5] = ["COMSPEC", "PATHEXT", "PROMPT", "WINE", "PROCESSOR_ARCHITECTURE"];


fn run_with(program: &str, line: &str, mode: CaptureMode, stop: &AtomicBool, clock: Option<&dyn Fn() -> u64>) -> Result<StepResult, DeployRunError> {
    run_for(GENEROUS, (program, line), mode, stop, clock)
}


fn run_for(
    deadline_seconds: u64,
    command: (&str, &str),
    mode: CaptureMode,
    stop: &AtomicBool,
    clock: Option<&dyn Fn() -> u64>,
) -> Result<StepResult, DeployRunError> {
    let (program, line) = command;
    let arguments = ["/c".to_owned(), line.to_owned()];
    let step = DeployStep {
        program,
        arguments: &arguments,
        vclibs_dir: PATH_ENTRY,
        deadline_seconds,
    };
    match clock {
        Some(injected) => run_deploy_step_with(&step, mode, stop, injected),
        None => run_deploy_step(&step, mode, stop),
    }
}


fn run(line: &str, mode: CaptureMode) -> Result<StepResult, DeployRunError> {
    run_with(CMD, line, mode, &AtomicBool::new(false), None)
}


#[test]
fn a_winget_exit_code_is_read_as_the_u32_it_is() -> TestResult {
    let result = run(EXIT_AS_CMD_WRITES_IT, CaptureMode::Mutating(CAP))?;
    assert_eq!((result.exit, result.dropped, result.pipe_held), (WINGET_EXIT, 0, false));
    Ok(())
}


#[test]
fn the_child_sees_the_six_pairs_and_nothing_of_the_agent() -> TestResult {
    let result = run("set", CaptureMode::Probe(CAP))?;
    let text = String::from_utf8(result.head.expose_secret().to_vec())?;
    let given = [
        "PATH=C:\\Windows\\System32",
        "SystemRoot=C:\\Windows",
        "windir=C:\\Windows",
        "SystemDrive=C:",
        "TEMP=C:\\Windows\\SystemTemp",
        "TMP=C:\\Windows\\SystemTemp",
    ];
    let seen: BTreeSet<String> = text
        .lines()
        .filter(|line| !NOT_FROM_THE_AGENT.iter().any(|name| line.starts_with(name)))
        .map(str::to_ascii_lowercase)
        .collect();
    assert_eq!(seen, given.iter().map(|pair| pair.to_ascii_lowercase()).collect());
    Ok(())
}


#[test]
fn a_mutating_child_past_the_cap_finishes_and_a_probe_is_refused() -> TestResult {
    let result = run(FLOOD, CaptureMode::Mutating(SMALL))?;
    assert_eq!((result.exit, result.head.expose_secret().len()), (FLOOD_EXIT, SMALL));
    assert!(result.dropped > u64::try_from(CAP)?);
    assert!(matches!(run(FLOOD, CaptureMode::Probe(SMALL)), Err(DeployRunError::TooLarge(SMALL))));
    Ok(())
}


#[test]
fn a_silent_child_ends_at_the_deadline_of_the_injected_clock() -> TestResult {
    let looks = Cell::new(0);
    let clock = || {
        looks.set(looks.get() + 1);
        if looks.get() <= LOOKS_BEFORE {
            LATE_IN_THE_SERVICE
        } else if looks.get() <= LOOKS_AT_FAR {
            LATE_IN_THE_SERVICE + FAR
        } else {
            LATE_IN_THE_SERVICE + TOO_FAR
        }
    };
    let ended = run_with(CMD, SILENT, CaptureMode::Mutating(CAP), &AtomicBool::new(false), Some(&clock));
    assert!(matches!(ended, Err(DeployRunError::Deadline)), "{ended:?}");
    assert!(looks.get() <= LOOKS_AT_FAR, "the deadline is not the one of the step");
    Ok(())
}


#[test]
fn a_stop_ends_a_running_step_and_a_stop_before_it_starts_nothing() -> TestResult {
    let stop = AtomicBool::new(false);
    let looks = Cell::new(0);
    let clock = || {
        looks.set(looks.get() + 1);
        stop.store(looks.get() > LOOKS_BEFORE, Ordering::SeqCst);
        0
    };
    let ended = run_with(CMD, SILENT, CaptureMode::Mutating(CAP), &stop, Some(&clock));
    assert!(matches!(ended, Err(DeployRunError::Stopped)), "{ended:?}");
    let refused = run_with("no such program", "", CaptureMode::Mutating(CAP), &AtomicBool::new(true), None);
    assert!(matches!(refused, Err(DeployRunError::Stopped)), "{refused:?}");
    Ok(())
}


#[test]
fn a_program_that_cannot_start_is_a_job_error() -> TestResult {
    let absent = run_with(
        r"C:\Windows\System32\absent-program.exe",
        "",
        CaptureMode::Mutating(CAP),
        &AtomicBool::new(false),
        None,
    );
    assert!(matches!(absent, Err(DeployRunError::Job(_))), "{absent:?}");
    Ok(())
}


#[test]
fn a_look_waits_for_the_output_of_a_child_that_is_slow_to_write() -> TestResult {
    let JobOutput { child: _child, output } = spawn_in_job(CMD, &["/c", SLOW_TO_WRITE], &deploy_environment(PATH_ENTRY), PATH_ENTRY)?;
    let mut buffer = [0; SMALL];
    assert!(matches!(look_at(&output, &mut buffer, Duration::from_secs(GENEROUS))?, Look::Bytes(_)));
    Ok(())
}


/// The child has started its own child, which holds a file: an open that shares it with nobody fails while one of them lives.
#[test]
fn a_deadline_ends_the_whole_tree() -> TestResult {
    let directory = tempfile::tempdir()?;
    let held = directory.path().join("held");
    let line = format!("{CMD} /c {SILENT} > {}", held.display());
    let clock = || LATE_IN_THE_SERVICE + if held.exists() { TOO_FAR } else { 0 };
    let ended = run_with(CMD, &line, CaptureMode::Mutating(CAP), &AtomicBool::new(false), Some(&clock));
    assert!(matches!(ended, Err(DeployRunError::Deadline)), "{ended:?}");
    assert!(released(&held), "hang guard: the child of the child still holds its file");
    Ok(())
}


fn released(held: &Path) -> bool {
    (0..RELEASE_POLLS).any(|_| {
        std::thread::sleep(RELEASE_POLL);
        OpenOptions::new().write(true).share_mode(SHARED_WITH_NOBODY).open(held).is_ok()
    })
}


#[test]
fn a_child_starts_in_system32() -> TestResult {
    let result = run("cd", CaptureMode::Probe(CAP))?;
    let directory = String::from_utf8(result.head.expose_secret().to_vec())?;
    assert_eq!(directory.trim().to_ascii_lowercase(), PATH_ENTRY.to_ascii_lowercase());
    Ok(())
}


#[test]
fn a_step_started_late_in_the_life_of_the_service_has_its_whole_deadline() -> TestResult {
    let clock = || LATE_IN_THE_SERVICE;
    let result = run_with(CMD, "exit 7", CaptureMode::Mutating(CAP), &AtomicBool::new(false), Some(&clock))?;
    assert_eq!((result.exit, result.tree_running), (FLOOD_EXIT, false));
    Ok(())
}


/// A program that ends at once and leaves its own child at work, as an uninstaller does; the child does not hold the pipe. No quote: the job escapes it in a way `cmd.exe` does not read.
fn leaving(work: &str, output: &Path) -> String {
    format!("start /b {CMD} /c {work} > {} & exit 7", output.display())
}


#[test]
fn a_mutating_step_lets_what_its_program_left_finish() -> TestResult {
    let directory = tempfile::tempdir()?;
    let done = directory.path().join("done");
    let line = leaving(&format!("{LEFT_WORKING} ^& echo x^> {}", done.display()), &directory.path().join("held"));
    let looks = Cell::new(LATE_IN_THE_SERVICE);
    let clock = || looks.replace(looks.get() + SLOW_TICK);
    let result = run_with(CMD, &line, CaptureMode::Mutating(CAP), &AtomicBool::new(false), Some(&clock))?;
    assert_eq!((result.exit, result.tree_running), (FLOOD_EXIT, false));
    assert!(done.exists(), "the child was cut");
    Ok(())
}


#[test]
fn what_never_ends_is_told_and_ended_at_the_bound_and_a_probe_does_not_wait() -> TestResult {
    let directory = tempfile::tempdir()?;
    let held = directory.path().join("held");
    let line = leaving(SILENT, &held);
    let looks = Cell::new(LATE_IN_THE_SERVICE);
    let clock = || looks.replace(looks.get() + TICK);
    let result = run_for(
        LONG_SECONDS,
        (CMD, &line),
        CaptureMode::Mutating(CAP),
        &AtomicBool::new(false),
        Some(&clock),
    )?;
    assert_eq!((result.exit, result.tree_running), (FLOOD_EXIT, true));
    assert!(released(&held), "hang guard: the child left behind still holds its file");
    let probed = run_for(LONG_SECONDS, (CMD, &line), CaptureMode::Probe(CAP), &AtomicBool::new(false), Some(&clock))?;
    assert_eq!((probed.exit, probed.tree_running), (FLOOD_EXIT, false));
    assert!(released(&held), "hang guard: the child left by the probe still holds its file");
    Ok(())
}


/// Started through the shell, as winget starts an uninstaller, the children do not hold the pipe: its end says nothing about them.
#[test]
fn the_end_of_a_job_waits_for_the_end_of_its_tree() -> TestResult {
    let line = format!("for /l %j in (1,1,{CHILDREN}) do @{SHELL_START} {CMD} /c {SILENT}");
    let JobOutput { child, output } = spawn_in_job(CMD, &["/c", &line], &deploy_environment(PATH_ENTRY), PATH_ENTRY)?;
    let started = (0..RELEASE_POLLS).any(|_| {
        std::thread::sleep(RELEASE_POLL);
        child_process_ids(&child).is_ok_and(|ids| ids.len() > CHILDREN)
    });
    assert!(started, "hang guard: the tree never started");
    let look = look_at(&output, &mut [0; SMALL], Duration::from_secs(GENEROUS))?;
    assert_eq!(look, Look::End);
    end_job(&child, &output, StepEnd::Deadline);
    assert_eq!(child_process_ids(&child)?, Vec::<u32>::new());
    Ok(())
}
