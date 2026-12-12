#![cfg(unix)]


#[path = "common/types.rs"]
mod types;


use rustix::fs::OFlags;
use std::fs::OpenOptions;
use std::io::{PipeReader, PipeWriter, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::sync::mpsc;
use std::time::Duration;
use types::TestResult;


const PROGRAM: &str = env!("CARGO_BIN_EXE_ostyr-posture");


const UNPRIVILEGED_BASE: u32 = 3_000_000_000;


const ARMED_POLLS: u32 = 30_000;


const POLL_PAUSE: Duration = Duration::from_millis(1);


const EXIT_GUARD: Duration = Duration::from_secs(120);


const PIPE_PAGE: usize = 4_096;


const FILL_CAP: usize = 4_096;


const SIGTERM_BIT: u64 = 1 << 14;


const SIGINT_BIT: u64 = 1 << 1;


const HEX_RADIX: u32 = 16;


fn settings_file() -> Result<(tempfile::TempDir, PathBuf), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let file = directory.path().join("posture.yaml");
    std::fs::write(&file, "tenant: lab\n")?;
    Ok((directory, file))
}


fn run_with(arguments: &[&std::path::Path]) -> Result<Output, Box<dyn std::error::Error>> {
    Ok(Command::new(PROGRAM)
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .output()?)
}


fn refused_with(output: &Output, marker: &str) -> TestResult {
    let text = String::from_utf8(output.stderr.clone())?;
    assert!(!output.status.success(), "{text}");
    assert!(text.contains(marker), "{text}");
    Ok(())
}


#[test]
fn a_command_line_other_than_one_settings_file_prints_the_usage() -> TestResult {
    refused_with(&run_with(&[])?, "usage: ostyr-posture <settings.yaml>")?;
    let (_directory, file) = settings_file()?;
    refused_with(&run_with(&[&file, &file])?, "usage: ostyr-posture <settings.yaml>")
}


#[test]
fn a_root_process_is_refused_before_anything_is_read() -> TestResult {
    let (directory, file) = settings_file()?;
    if rustix::process::geteuid().is_root() {
        refused_with(&run_with(&[&file])?, "user id 0")?;
        assert_eq!(std::fs::read_dir(directory.path())?.count(), 1, "a refused process wrote a file");
    }
    Ok(())
}


struct Reaped(Child);


impl Drop for Reaped {
    fn drop(&mut self) {
        if let Err(refused) = self.0.kill() {
            tracing::warn!(error = %refused, "the test child could not be killed");
        }
        if let Err(refused) = self.0.wait() {
            tracing::warn!(error = %refused, "the test child could not be reaped");
        }
    }
}


fn caught_signals(pid: u32) -> Option<u64> {
    std::fs::read_to_string(format!("/proc/{pid}/status"))
        .ok()?
        .lines()
        .find_map(|line| line.strip_prefix("SigCgt:"))
        .and_then(|hex| u64::from_str_radix(hex.trim(), HEX_RADIX).ok())
}


fn both_stop_signals_caught(pid: u32) -> bool {
    (0..ARMED_POLLS).any(|_| {
        let armed = caught_signals(pid).is_some_and(|bits| bits & (SIGTERM_BIT | SIGINT_BIT) == SIGTERM_BIT | SIGINT_BIT);
        if !armed {
            std::thread::sleep(POLL_PAUSE);
        }
        armed
    })
}


fn full_pipe() -> Result<(PipeReader, PipeWriter), Box<dyn std::error::Error>> {
    let (reader, writer) = std::io::pipe()?;
    let mut filler = OpenOptions::new()
        .write(true)
        .custom_flags(i32::try_from(OFlags::NONBLOCK.bits())?)
        .open(format!("/proc/self/fd/{}", writer.as_raw_fd()))?;
    let page = [u8::MIN; PIPE_PAGE];
    let full = (0..FILL_CAP).find_map(|_| filler.write(&page).err());
    assert_eq!(
        full.map(|refusal| refusal.kind()),
        Some(std::io::ErrorKind::WouldBlock),
        "the pipe never filled"
    );
    Ok((reader, writer))
}


#[test]
fn a_stop_signal_during_the_start_ends_with_a_named_refusal_not_a_signal_death() -> TestResult {
    if rustix::process::geteuid().is_root() {
        stop_during_the_start()
    } else {
        tracing::warn!("skipped: the unprivileged uid is reached through setpriv, which needs root");
        Ok(())
    }
}


fn stop_during_the_start() -> TestResult {
    let uid = (UNPRIVILEGED_BASE + std::process::id()).to_string();
    let (mut reader, writer) = full_pipe()?;
    let child = Command::new("setpriv")
        .args(["--reuid", &uid, "--regid", &uid, "--clear-groups", PROGRAM, "/nonexistent/posture.yaml"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(writer))
        .spawn()?;
    let mut reaped = Reaped(child);
    let pid = reaped.0.id();
    assert!(both_stop_signals_caught(pid), "the stop signals were never armed");
    let target = rustix::process::Pid::from_raw(i32::try_from(pid)?).ok_or("no pid")?;
    rustix::process::kill_process(target, rustix::process::Signal::TERM)?;
    assert!(reaped.0.try_wait()?.is_none(), "the process ended before its refusal could be written");
    let (done_sender, done) = mpsc::channel::<Vec<u8>>();
    let drain = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        let read = reader.read_to_end(&mut bytes);
        assert!(done_sender.send(if read.is_ok() { bytes } else { Vec::new() }).is_ok());
    });
    let written = done.recv_timeout(EXIT_GUARD)?;
    assert!(drain.join().is_ok());
    let status = reaped.0.wait()?;
    let text = String::from_utf8_lossy(&written).into_owned();
    assert_eq!(status.code(), Some(1), "{status:?} {text}");
    assert!(text.contains("settings"), "{text}");
    Ok(())
}
