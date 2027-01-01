//! Runs the SOPS tool as a bounded child: a cleared environment, the file on stdin, one deadline (Linux only).

use crate::sops::{SopsFailure, MAX_CONCURRENT_SOPS};
use crate::sops_file::read_capped;
use crate::trusted_program::{open_trusted_program, same_program, TrustedProgramError};
use secrecy::SecretString;
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{channel, SendError, Sender};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;


pub const SOPS_PROGRAM: &str = "/usr/bin/sops";


pub const EMPTY_HOME: &str = "/var/empty";


pub const SOPS_DEADLINE: Duration = Duration::from_secs(30);


pub const MAX_STDOUT_BYTES: usize = 65_536;


pub const PIPE_COUNT: usize = 3;


pub const WAIT_POLL: Duration = Duration::from_millis(5);


pub const MAX_WAIT_POLLS: u32 = 1_000_000;


/// The program, the empty home directory and the deadline; production uses the constants, tests inject their own.
#[derive(Debug, Clone)]
pub struct SopsRun {
    pub program: PathBuf,
    pub home: PathBuf,
    pub deadline: Duration,
}


/// What one pipe thread reports.
#[derive(Debug)]
pub enum Piece {
    Stdin(io::Result<()>),
    Stdout(io::Result<(Zeroizing<Vec<u8>>, bool)>),
    Stderr(io::Result<u64>),
}


#[derive(Debug, Default)]
pub struct Gathered {
    pub stdout: Zeroizing<Vec<u8>>,
    pub stdin_failed: bool,
}


/// Holds one run in flight; the count goes down when it drops.
#[derive(Debug)]
pub struct Permit(pub Arc<AtomicUsize>);


impl Drop for Permit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}


/// The child is killed and reaped when the guard drops, on every path.
#[derive(Debug)]
pub struct ChildGuard(pub Child);


impl Drop for ChildGuard {
    fn drop(&mut self) {
        note_failure("kill sops", self.0.kill());
        note_failure("reap sops", self.0.wait().map(drop));
    }
}


pub fn note_failure(step: &'static str, result: io::Result<()>) {
    if let Err(error) = result {
        let kind = error.kind();
        tracing::warn!(step, ?kind, "sops child cleanup failed");
    }
}


pub fn production_run() -> SopsRun {
    SopsRun {
        program: PathBuf::from(SOPS_PROGRAM),
        home: PathBuf::from(EMPTY_HOME),
        deadline: SOPS_DEADLINE,
    }
}


pub fn acquire(running: &Arc<AtomicUsize>) -> Result<Permit, SopsFailure> {
    let before = running.fetch_add(1, Ordering::SeqCst);
    let permit = Permit(Arc::clone(running));
    if before >= MAX_CONCURRENT_SOPS {
        Err(SopsFailure::Busy)
    } else {
        Ok(permit)
    }
}


pub fn program_failure(error: TrustedProgramError) -> SopsFailure {
    match error {
        TrustedProgramError::Refused(reason) => SopsFailure::ToolRefused(reason),
        TrustedProgramError::Io(source) => SopsFailure::Io {
            step: "sops program",
            kind: source.kind(),
        },
    }
}


pub const GROUP_OTHER_WRITE: u32 = 0o022;


/// The home the tool is given must be a real empty directory of root or the service user, never written by group or other; no fallback to another home.
pub fn check_home(home: &Path, uid: u32) -> Result<(), SopsFailure> {
    let io_failure = |source: io::Error| SopsFailure::Io {
        step: "sops home",
        kind: source.kind(),
    };
    let metadata = fs::symlink_metadata(home).map_err(io_failure)?;
    let empty = fs::read_dir(home).map_err(io_failure)?.next().is_none();
    if !metadata.is_dir() {
        Err(SopsFailure::ToolRefused("home is not a directory"))
    } else if metadata.uid() != 0 && metadata.uid() != uid {
        Err(SopsFailure::ToolRefused("home has another owner"))
    } else if metadata.mode() & GROUP_OTHER_WRITE != 0 {
        Err(SopsFailure::ToolRefused("home is writable by group or others"))
    } else if !empty {
        Err(SopsFailure::ToolRefused("home is not empty"))
    } else {
        Ok(())
    }
}


pub fn ensure_same(same: bool) -> Result<(), SopsFailure> {
    same.then_some(()).ok_or(SopsFailure::ToolRefused("program changed after it was judged"))
}


pub fn take_pipe<Pipe>(pipe: Option<Pipe>) -> Result<Pipe, SopsFailure> {
    pipe.ok_or(SopsFailure::Io {
        step: "sops pipe",
        kind: io::ErrorKind::NotFound,
    })
}


pub fn gather_step(state: Gathered, piece: Piece) -> Result<Gathered, SopsFailure> {
    match piece {
        Piece::Stdin(result) => Ok(Gathered {
            stdin_failed: result.is_err(),
            ..state
        }),
        Piece::Stdout(Ok((stdout, false))) => Ok(Gathered { stdout, ..state }),
        Piece::Stdout(Ok((_, true))) => Err(SopsFailure::TooLarge),
        Piece::Stdout(Err(source)) => Err(SopsFailure::Io {
            step: "sops stdout",
            kind: source.kind(),
        }),
        Piece::Stderr(Ok(_)) => Ok(state),
        Piece::Stderr(Err(source)) => Err(SopsFailure::Io {
            step: "sops stderr",
            kind: source.kind(),
        }),
    }
}


/// Polls until the child exited, the poll failed or the deadline passed.
pub fn wait_exit(poll: &mut dyn FnMut() -> io::Result<Option<ExitStatus>>, deadline: Instant) -> Result<ExitStatus, SopsFailure> {
    (0..MAX_WAIT_POLLS)
        .find_map(|_| match poll() {
            Ok(Some(status)) => Some(Ok(status)),
            Ok(None) if Instant::now() >= deadline => Some(Err(SopsFailure::Timeout)),
            Ok(None) => {
                thread::sleep(WAIT_POLL);
                None
            }
            Err(source) => Some(Err(SopsFailure::Io {
                step: "sops wait",
                kind: source.kind(),
            })),
        })
        .unwrap_or(Err(SopsFailure::Timeout))
}


pub fn build_command(run: &SopsRun, identity: &str, extract: &str) -> Command {
    let mut command = Command::new(&run.program);
    command
        .env_clear()
        .env("SOPS_AGE_KEY", identity)
        .env("HOME", &run.home)
        .env("XDG_CONFIG_HOME", &run.home)
        .current_dir("/")
        .args([
            "decrypt",
            "--input-type",
            "yaml",
            "--output-type",
            "yaml",
            "--extract",
            extract,
            "/dev/stdin",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}


/// Spawns the child and its three pipe threads and collects their reports before `deadline`.
pub fn run_child(command: &mut Command, input: Vec<u8>, deadline: Instant) -> Result<(Gathered, ExitStatus), SopsFailure> {
    let mut guard = ChildGuard(command.spawn().map_err(|source| SopsFailure::Spawn(source.kind()))?);
    let mut stdin = take_pipe(guard.0.stdin.take())?;
    let mut stdout = take_pipe(guard.0.stdout.take())?;
    let mut stderr = take_pipe(guard.0.stderr.take())?;
    let (sender, receiver) = channel::<Piece>();
    let stdin_sender: Sender<Piece> = sender.clone();
    let stdout_sender: Sender<Piece> = sender.clone();
    thread::spawn(move || -> Result<(), SendError<Piece>> { stdin_sender.send(Piece::Stdin(stdin.write_all(&input))) });
    thread::spawn(move || -> Result<(), SendError<Piece>> { stdout_sender.send(Piece::Stdout(read_capped(&mut stdout, MAX_STDOUT_BYTES))) });
    thread::spawn(move || -> Result<(), SendError<Piece>> { sender.send(Piece::Stderr(io::copy(&mut stderr, &mut io::sink()))) });
    let gathered = (0..PIPE_COUNT).try_fold(Gathered::default(), |state, _| {
        let piece = receiver
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .map_err(|_| SopsFailure::Timeout)?;
        gather_step(state, piece)
    })?;
    let status = wait_exit(&mut || guard.0.try_wait(), deadline)?;
    Ok((gathered, status))
}


/// Judges the program, spawns it by path right after the identity check and returns the extracted value, verbatim.
pub fn decrypt(run: &SopsRun, identity: &str, extract: &str, input: &[u8]) -> Result<SecretString, SopsFailure> {
    let uid = rustix::process::geteuid().as_raw();
    check_home(&run.home, uid)?;
    let handle = open_trusted_program(&run.program, uid).map_err(program_failure)?;
    ensure_same(same_program(&handle, &run.program, uid).map_err(program_failure)?)?;
    let mut command = build_command(run, identity, extract);
    let (gathered, status) = run_child(&mut command, input.to_vec(), Instant::now() + run.deadline)?;
    if status.success() && !gathered.stdin_failed {
        let text = std::str::from_utf8(&gathered.stdout).map_err(|_| SopsFailure::NotUtf8)?;
        if text.is_empty() {
            Err(SopsFailure::Empty)
        } else {
            Ok(SecretString::from(text))
        }
    } else {
        Err(SopsFailure::Decrypt { exit: status.code() })
    }
}
