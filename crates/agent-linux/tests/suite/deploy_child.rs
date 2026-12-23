//! The child process of the deploy runner tests: this same test program, run again for one test with its mode as extra words.
use crate::types::TestResult;
use std::io::{Read, Write};
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::time::Duration;


/// What the test harness prints before the child's own first byte.
pub const PREAMBLE: &str = "\nrunning 1 test\n";


const CHILD_TEST: &str = "deploy_child::the_child_process_of_the_deploy_runner_tests";


const HARNESS_ARGUMENTS: [&str; 6] = ["--exact", CHILD_TEST, "--quiet", "--nocapture", "--test-threads=1", MODE_FOLLOWS];


const MODE_FOLLOWS: &str = "--";


const LONGEST_LIFE_SECONDS: u64 = 600;


const POLL_MILLIS: u64 = 10;


const FILE_POLLS: u64 = 6_000;


fn write_own_pid(path: &str) -> std::io::Result<()> {
    let staged = format!("{path}.new");
    std::fs::write(&staged, std::process::id().to_string())?;
    std::fs::rename(&staged, path)
}


fn wait_for_file(path: &str) -> bool {
    (0..FILE_POLLS).any(|_| {
        let present = std::path::Path::new(path).exists();
        if !present {
            std::thread::sleep(Duration::from_millis(POLL_MILLIS));
        }
        present
    })
}


fn flood(bytes: u64) -> std::io::Result<()> {
    std::io::copy(&mut std::io::repeat(b'x').take(bytes), &mut std::io::stdout()).map(|_written| ())
}


fn print_and_exit(code: &str, out: &str, err: &str) -> Result<u8, Box<dyn std::error::Error>> {
    std::io::stdout().write_all(out.as_bytes())?;
    std::io::stdout().flush()?;
    std::io::stderr().write_all(err.as_bytes())?;
    Ok(code.parse()?)
}


fn describe() -> Result<u8, Box<dyn std::error::Error>> {
    let mut input = Vec::new();
    let read = std::io::stdin().read_to_end(&mut input)?;
    let leader = rustix::process::getpgrp() == rustix::process::getpid();
    let mut out = std::io::stdout();
    writeln!(out, "cwd={}", std::env::current_dir()?.display())?;
    writeln!(out, "stdin={read}")?;
    writeln!(out, "leader={leader}")?;
    let given = std::fs::read("/proc/self/environ")?;
    given
        .split(|byte| *byte == 0)
        .filter(|variable| !variable.is_empty())
        .try_for_each(|variable| writeln!(out, "env:{}", String::from_utf8_lossy(variable)))?;
    Ok(0)
}


fn flood_then_mark(bytes: &str, marker: &str) -> Result<u8, Box<dyn std::error::Error>> {
    flood(bytes.parse()?)?;
    std::fs::write(marker, "finished")?;
    Ok(0)
}


fn die_by_signal() -> Result<u8, Box<dyn std::error::Error>> {
    rustix::process::kill_process(rustix::process::getpid(), rustix::process::Signal::TERM)?;
    std::thread::sleep(Duration::from_secs(LONGEST_LIFE_SECONDS));
    Ok(1)
}


fn ignore_sigterm(pid_file: &str) -> Result<u8, Box<dyn std::error::Error>> {
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build()?;
    let _entered = runtime.enter();
    let _handler = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    write_own_pid(pid_file)?;
    std::thread::sleep(Duration::from_secs(LONGEST_LIFE_SECONDS));
    Ok(1)
}


fn start_holder(place: &str, act: &str, pid_file: &str) -> Result<(), Box<dyn std::error::Error>> {
    Command::new(std::env::current_exe()?)
        .args(child_arguments(&["held", place, act, pid_file]))
        .spawn()?;
    wait_for_file(pid_file).then_some(()).ok_or_else(|| "the holder never started".into())
}


fn be_held(place: &str, act: &str, pid_file: &str) -> Result<u8, Box<dyn std::error::Error>> {
    if place == "session" {
        rustix::process::setsid()?;
    }
    write_own_pid(pid_file)?;
    if act == "flood" {
        flood(u64::MAX)?;
    }
    std::thread::sleep(Duration::from_secs(LONGEST_LIFE_SECONDS));
    Ok(1)
}


fn leave_holder(place: &str, act: &str, pid_file: &str, own_file: &str) -> Result<u8, Box<dyn std::error::Error>> {
    start_holder(place, act, pid_file)?;
    write_own_pid(own_file)?;
    Ok(0)
}


fn stay_with_holder(pid_file: &str) -> Result<u8, Box<dyn std::error::Error>> {
    start_holder("group", "quiet", pid_file)?;
    std::thread::sleep(Duration::from_secs(LONGEST_LIFE_SECONDS));
    Ok(1)
}


/// The arguments that make this test program behave as the child in the given mode.
pub fn child_arguments(mode: &[&str]) -> Vec<String> {
    HARNESS_ARGUMENTS.iter().chain(mode).map(|word| (*word).to_owned()).collect()
}


fn run_mode(words: &[&str]) -> Result<u8, Box<dyn std::error::Error>> {
    match words {
        ["print", code, out, err] => print_and_exit(code, out, err),
        ["describe"] => describe(),
        ["flood", bytes, marker] => flood_then_mark(bytes, marker),
        ["signal"] => die_by_signal(),
        ["stubborn", pid_file] => ignore_sigterm(pid_file),
        ["held", place, act, pid_file] => be_held(place, act, pid_file),
        ["leave", place, act, pid_file, own_file] => leave_holder(place, act, pid_file, own_file),
        ["stay", pid_file] => stay_with_holder(pid_file),
        _ => Err("unknown mode".into()),
    }
}


/// Ends this process with the code and without the harness's closing lines: it becomes a program that only exits.
fn end_with(code: u8) -> TestResult {
    std::io::stdout().flush()?;
    Err(Command::new("/usr/bin/perl").args(["-e", "exit shift", &code.to_string()]).exec().into())
}


#[test]
fn the_child_process_of_the_deploy_runner_tests() -> TestResult {
    let arguments: Vec<String> = std::env::args().skip_while(|word| word != MODE_FOLLOWS).skip(1).collect();
    let words: Vec<&str> = arguments.iter().map(String::as_str).collect();
    if words.is_empty() {
        Ok(())
    } else {
        end_with(run_mode(&words)?)
    }
}
