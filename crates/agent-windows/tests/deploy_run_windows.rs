#![cfg(windows)]

#[path = "common/types.rs"]
mod types;


use agent_windows::deploy_run::{deploy_environment, look_at, run_deploy_step, run_deploy_step_with, CaptureMode, DeployStep, Look, StepResult};
use agent_windows::error::DeployRunError;
use secrecy::ExposeSecret;
use std::cell::Cell;
use std::collections::BTreeSet;
use std::fs::OpenOptions;
use std::os::windows::fs::OpenOptionsExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use sys_windows::job_spawn::{spawn_in_job, JobOutput};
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


const SLOW_TO_WRITE: &str = "(for /l %i in (1,1,20000) do @rem) & echo x";


const SHARED_WITH_NOBODY: u32 = 0;


const RELEASE_POLLS: u32 = 2_000;


const RELEASE_POLL: Duration = Duration::from_millis(5);


const LOOKS_BEFORE: u32 = 3;


const FAR: u64 = 1_000_000;


/// What `cmd.exe` sets for itself, then what Wine adds to every process.
const NOT_FROM_THE_AGENT: [&str; 5] = ["COMSPEC", "PATHEXT", "PROMPT", "WINE", "PROCESSOR_ARCHITECTURE"];


fn run_with(program: &str, line: &str, mode: CaptureMode, stop: &AtomicBool, clock: Option<&dyn Fn() -> u64>) -> Result<StepResult, DeployRunError> {
    let arguments = ["/c".to_owned(), line.to_owned()];
    let step = DeployStep {
        program,
        arguments: &arguments,
        vclibs_dir: PATH_ENTRY,
        deadline_seconds: GENEROUS,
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
        if looks.get() > LOOKS_BEFORE {
            FAR
        } else {
            0
        }
    };
    let ended = run_with(CMD, SILENT, CaptureMode::Mutating(CAP), &AtomicBool::new(false), Some(&clock));
    assert!(matches!(ended, Err(DeployRunError::Deadline)), "{ended:?}");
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
    let clock = || if held.exists() { FAR } else { 0 };
    let ended = run_with(CMD, &line, CaptureMode::Mutating(CAP), &AtomicBool::new(false), Some(&clock));
    assert!(matches!(ended, Err(DeployRunError::Deadline)), "{ended:?}");
    let released = (0..RELEASE_POLLS).any(|_| {
        std::thread::sleep(RELEASE_POLL);
        OpenOptions::new().write(true).share_mode(SHARED_WITH_NOBODY).open(&held).is_ok()
    });
    assert!(released, "hang guard: the child of the child still holds its file");
    Ok(())
}
