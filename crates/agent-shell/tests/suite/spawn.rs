use crate::cgroup::{host_in, tree};
use crate::support::{default_order, private_tempdir};
use crate::types::TestResult;
use agent_channel::shell_client::forward_resize;
use agent_shell::account::ShellAccount;
use agent_shell::model::PtyHandle;
use agent_shell::spawn::{
    apply_size, join_args, missing_program, pump_output, read_chunk, serve_resizes, shell_args, shell_environment, spawn_fn, spawn_pty, spawn_shell,
    write_input, ShellPrograms, BASH_PATH, JOIN_SCRIPT, OUTPUT_CHUNK_BYTES, SETPRIV_PATH, SHELL_PROGRAMS,
};
use futures_util::StreamExt;
use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::sync_channel;
use std::sync::Mutex;
use std::time::Duration;
use tokio::sync::mpsc;


const ACCOUNT_UID: u32 = 1001;


const ACCOUNT_GID: u32 = 1002;


const NOBODY: u32 = 65534;


const SHELL: &str = "/bin/sh";


const ECHO_ARGS: [&str; 2] = ["-c", "echo \"$FOO:${HOME-unset}:$(pwd)\""];


const READ_ARGS: [&str; 2] = ["-c", "read line; echo got-$line"];


const ENV_PROGRAM: &str = "/usr/bin/env";


const SPILL_FACTOR: usize = 2;


const ZEROS: usize = 20_000;


const ZEROS_ARGS: [&str; 3] = ["-c", "20000", "/dev/zero"];


const JOIN_PREFIX: usize = 6;


fn account_in(home: &Path) -> ShellAccount {
    ShellAccount {
        uid: ACCOUNT_UID,
        gid: ACCOUNT_GID,
        home: home.to_path_buf(),
    }
}


fn texts(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| (*item).to_owned()).collect()
}


struct Failing {
    errno: Option<i32>,
}


impl Read for Failing {
    fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
        Err(self.errno.map_or_else(|| io::Error::other("broken"), io::Error::from_raw_os_error))
    }
}


impl Write for Failing {
    fn write(&mut self, _buffer: &[u8]) -> io::Result<usize> {
        Err(io::Error::other("broken"))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


async fn transcript(handle: PtyHandle) -> Vec<u8> {
    let PtyHandle { output, input, exit, .. } = handle;
    drop(input);
    exit.await;
    output
        .filter_map(|chunk| std::future::ready(chunk.ok()))
        .collect::<Vec<_>>()
        .await
        .concat()
}


#[test]
fn the_arguments_are_the_fixed_privilege_drop_and_limits() -> TestResult {
    let account = account_in(Path::new("/home/ostyr-shell"));
    assert_eq!(
        shell_args(&account, &SHELL_PROGRAMS),
        texts(&[
            "--reuid=1001",
            "--regid=1002",
            "--clear-groups",
            "--no-new-privs",
            "--inh-caps=-all",
            "--bounding-set=-all",
            "--",
            "/usr/bin/prlimit",
            "--nproc=256",
            "--core=0",
            "--",
            "/bin/bash",
            "--noprofile",
            "--norc",
            "-i",
        ])
    );
    assert_eq!(SHELL_PROGRAMS.setpriv, "/usr/bin/setpriv");
    Ok(())
}


#[test]
fn the_environment_is_exactly_the_seven_variables() -> TestResult {
    let account = account_in(Path::new("/home/ostyr-shell"));
    let environment = shell_environment(&account, "session-1");
    let expected: Vec<(String, String)> = [
        ("TERM", "xterm-256color"),
        ("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"),
        ("SHELL", "/bin/bash"),
        ("HOME", "/home/ostyr-shell"),
        ("LANG", "C.UTF-8"),
        ("HISTFILE", "/dev/null"),
        ("OSTYR_SESSION", "session-1"),
    ]
    .iter()
    .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
    .collect();
    assert_eq!(environment, expected);
    Ok(())
}


#[test]
fn a_missing_program_is_named() -> TestResult {
    assert_eq!(missing_program(&SHELL_PROGRAMS), None);
    let broken = ShellPrograms {
        setpriv: SHELL,
        prlimit: "/nonexistent/prlimit",
        bash: SHELL,
    };
    assert_eq!(missing_program(&broken), Some("/nonexistent/prlimit"));
    let directory = private_tempdir()?;
    let account = account_in(directory.path());
    let cgroups = tree()?;
    let refused = spawn_shell(&account, "session-1", &broken, &host_in(cgroups.path())).err();
    assert_eq!(refused.as_ref().map(io::Error::kind), Some(io::ErrorKind::NotFound));
    assert_eq!(
        refused.map(|error| error.to_string()),
        Some("shell program missing: /nonexistent/prlimit".to_owned())
    );
    Ok(())
}


#[test]
fn a_chunk_is_read_until_the_end_or_the_closed_pty() -> TestResult {
    let mut buffer = vec![u8::MIN; OUTPUT_CHUNK_BYTES];
    let mut data: &[u8] = b"abc";
    assert_eq!(read_chunk(&mut data, &mut buffer).transpose()?, Some(b"abc".to_vec()));
    assert!(read_chunk(&mut data, &mut buffer).is_none());
    let mut closed = Failing { errno: Some(libc::EIO) };
    assert!(read_chunk(&mut closed, &mut buffer).is_none());
    let mut other = Failing { errno: None };
    assert!(matches!(read_chunk(&mut other, &mut buffer), Some(Err(_))));
    Ok(())
}


#[test]
fn the_output_is_cut_in_chunks_and_stops_when_the_receiver_is_gone() -> TestResult {
    let big = vec![b'x'; OUTPUT_CHUNK_BYTES * SPILL_FACTOR];
    let (sender, mut receiver) = mpsc::channel(SPILL_FACTOR);
    pump_output(&mut big.as_slice(), &sender);
    drop(sender);
    let lengths: Vec<usize> = std::iter::from_fn(|| receiver.blocking_recv())
        .map(|chunk| chunk.map(|bytes| bytes.len()))
        .collect::<io::Result<_>>()?;
    assert_eq!(lengths, vec![OUTPUT_CHUNK_BYTES, OUTPUT_CHUNK_BYTES]);
    let (gone, closed) = mpsc::channel(1);
    drop(closed);
    pump_output(&mut big.as_slice(), &gone);
    Ok(())
}


#[test]
fn the_input_is_written_until_the_queue_closes_or_a_write_fails() -> TestResult {
    let (sender, mut receiver) = mpsc::channel(SPILL_FACTOR);
    sender.try_send(b"ab".to_vec())?;
    sender.try_send(b"cd".to_vec())?;
    drop(sender);
    let mut written = Vec::new();
    write_input(&mut written, &mut receiver)?;
    assert_eq!(written, b"abcd");
    let (again, mut queued) = mpsc::channel(1);
    again.try_send(b"x".to_vec())?;
    assert!(write_input(&mut Failing { errno: None }, &mut queued).is_err());
    Ok(())
}


#[tokio::test]
async fn a_program_runs_on_a_pty_with_a_cleared_environment_and_the_given_directory() -> TestResult {
    let directory = private_tempdir()?;
    let real = std::fs::canonicalize(directory.path())?;
    let handle = spawn_pty(SHELL, &texts(&ECHO_ARGS), &[("FOO".to_owned(), "bar".to_owned())], &real)?;
    let output = String::from_utf8(transcript(handle).await)?;
    assert!(output.contains(&format!("bar:unset:{}", real.display())), "{output}");
    Ok(())
}


/// What the fake PTY of the session tests imitates: reads of 1 to `OUTPUT_CHUNK_BYTES`, still readable after the exit, then an end that stays one.
#[tokio::test]
async fn the_real_output_comes_in_small_reads_and_ends_after_the_exit() -> TestResult {
    let directory = tempfile::tempdir()?;
    let PtyHandle { mut output, exit, input, .. } = spawn_pty("/usr/bin/head", &texts(&ZEROS_ARGS), &[], directory.path())?;
    exit.await;
    let reads = output.by_ref().collect::<Vec<_>>().await.into_iter().collect::<io::Result<Vec<_>>>()?;
    assert!(reads.iter().all(|read| (1..=OUTPUT_CHUNK_BYTES).contains(&read.len())));
    assert_eq!(reads.concat(), vec![u8::MIN; ZEROS]);
    assert!(output.next().await.is_none());
    drop(input);
    Ok(())
}


#[tokio::test]
async fn the_input_reaches_the_program() -> TestResult {
    let directory = private_tempdir()?;
    let handle = spawn_pty(SHELL, &texts(&READ_ARGS), &[], directory.path())?;
    handle.input.send(b"abc\n".to_vec()).await?;
    let output = String::from_utf8(transcript(handle).await)?;
    assert!(output.contains("got-abc"), "{output}");
    Ok(())
}


#[test]
fn a_program_that_cannot_start_is_an_error() -> TestResult {
    let directory = private_tempdir()?;
    assert!(spawn_pty("/nonexistent/program", &[], &[], directory.path()).is_err());
    Ok(())
}


#[tokio::test]
async fn the_shell_of_an_order_starts_through_the_blocking_pool_and_ends_on_exit() -> TestResult {
    let directory = private_tempdir()?;
    let account = ShellAccount {
        uid: NOBODY,
        gid: NOBODY,
        home: directory.path().to_path_buf(),
    };
    let cgroups = tree()?;
    let host = host_in(cgroups.path());
    let direct = spawn_shell(&account, "direct-1", &SHELL_PROGRAMS, &host)?;
    direct.input.send(b"exit\n".to_vec()).await?;
    transcript(direct).await;
    let spawn = spawn_fn(account, host);
    let pooled = spawn(&default_order()?).await?;
    pooled.input.send(b"exit\n".to_vec()).await?;
    transcript(pooled).await;
    Ok(())
}


#[tokio::test]
async fn the_variables_that_reach_the_program_are_exactly_the_documented_ones() -> TestResult {
    let directory = private_tempdir()?;
    let real = std::fs::canonicalize(directory.path())?;
    let account = account_in(&real);
    let handle = spawn_pty(ENV_PROGRAM, &[], &shell_environment(&account, "session-1"), &real)?;
    let output = String::from_utf8(transcript(handle).await)?;
    let mut seen: Vec<&str> = output.lines().map(str::trim_end).filter(|line| !line.is_empty()).collect();
    seen.sort_unstable();
    let home = format!("HOME={}", real.display());
    assert_eq!(
        seen,
        vec![
            "HISTFILE=/dev/null",
            home.as_str(),
            "LANG=C.UTF-8",
            "OSTYR_SESSION=session-1",
            "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "SHELL=/bin/bash",
            "TERM=xterm-256color",
        ]
    );
    Ok(())
}


#[test]
fn the_join_script_runs_setpriv_after_the_join_and_the_arguments_carry_the_path() -> TestResult {
    let account = account_in(Path::new("/home/ostyr-shell"));
    assert!(JOIN_SCRIPT.contains(SETPRIV_PATH));
    assert!(JOIN_SCRIPT.starts_with("echo $$ > \"$1\" && shift && exec "));
    let args = join_args(&account, &SHELL_PROGRAMS, "/sys/fs/cgroup/agent/shell-s/cgroup.procs");
    assert_eq!(
        args.iter().take(JOIN_PREFIX).map(String::as_str).collect::<Vec<_>>(),
        vec![
            "--noprofile",
            "--norc",
            "-c",
            JOIN_SCRIPT,
            "ostyr-shell-join",
            "/sys/fs/cgroup/agent/shell-s/cgroup.procs"
        ]
    );
    assert_eq!(
        args.iter().skip(JOIN_PREFIX).cloned().collect::<Vec<_>>(),
        shell_args(&account, &SHELL_PROGRAMS)
    );
    Ok(())
}


#[tokio::test]
async fn the_shell_is_in_its_cgroup_before_it_runs_as_the_account() -> TestResult {
    let directory = private_tempdir()?;
    let account = ShellAccount {
        uid: NOBODY,
        gid: NOBODY,
        home: directory.path().to_path_buf(),
    };
    let cgroups = tree()?;
    let handle = spawn_shell(&account, "session-1", &SHELL_PROGRAMS, &host_in(cgroups.path()))?;
    handle.input.send(b"echo pid-$$-uid-$(id -u)\nexit\n".to_vec()).await?;
    let output = String::from_utf8(transcript(handle).await)?;
    let joined = std::fs::read_to_string(cgroups.path().join("root/agent/shell-session-1/cgroup.procs"))?;
    assert!(output.contains(&format!("pid-{}-uid-{NOBODY}", joined.trim())), "{output} {joined}");
    Ok(())
}


#[tokio::test]
async fn a_failed_join_ends_the_session_before_any_account_code_runs() -> TestResult {
    let directory = private_tempdir()?;
    let account = account_in(directory.path());
    let args = join_args(&account, &SHELL_PROGRAMS, "/nonexistent/directory/cgroup.procs");
    let handle = spawn_pty(BASH_PATH, &args, &[], directory.path())?;
    handle.input.send(b"echo ran-$((6*7))\nexit\n".to_vec()).await?;
    let output = String::from_utf8(transcript(handle).await)?;
    assert!(output.contains("No such file or directory"), "{output}");
    assert!(!output.contains("ran-42"), "{output}");
    Ok(())
}


#[test]
fn a_host_without_cgroup_v2_refuses_the_shell_by_name() -> TestResult {
    let directory = private_tempdir()?;
    let account = account_in(directory.path());
    let cgroups = tree()?;
    let absent = agent_shell::cgroup::CgroupHost {
        root: cgroups.path().join("absent"),
        ..host_in(cgroups.path())
    };
    let refused = spawn_shell(&account, "session-1", &SHELL_PROGRAMS, &absent).err().ok_or("spawned")?;
    assert!(refused.to_string().contains("cgroup"), "{refused}");
    Ok(())
}


const WAIT_RESIZED: &str =
    "i=0; while [ $i -lt 400 ] && [ \"$(stty size)\" != \"43 132\" ]; do sleep 0.05; i=$((i+1)); done; echo size-$(stty size)-end";


const SIZE_ARGS_PREFIX: &str = "-c";


const PTY_PATH: [(&str, &str); 1] = [("PATH", "/usr/bin:/bin")];


const HANG_GUARD_SECONDS: u64 = 120;


const WIDE: u16 = 132;


const TALL: u16 = 43;


const FLOOD: u16 = 50;


fn path_environment() -> Vec<(String, String)> {
    PTY_PATH.iter().map(|(key, value)| ((*key).to_owned(), (*value).to_owned())).collect()
}


async fn size_seen_by(handle: PtyHandle) -> Result<String, Box<dyn std::error::Error>> {
    let seen = tokio::time::timeout(Duration::from_secs(HANG_GUARD_SECONDS), transcript(handle)).await?;
    Ok(String::from_utf8(seen)?)
}


#[tokio::test]
async fn a_resize_reaches_the_pty_of_its_own_session_only() -> TestResult {
    let directory = private_tempdir()?;
    let resized = spawn_pty(SHELL, &texts(&[SIZE_ARGS_PREFIX, WAIT_RESIZED]), &path_environment(), directory.path())?;
    let untouched = spawn_pty(
        SHELL,
        &texts(&[SIZE_ARGS_PREFIX, "echo size-$(stty size)-end"]),
        &path_environment(),
        directory.path(),
    )?;
    forward_resize(&resized.resize, WIDE, TALL);
    let output = size_seen_by(resized).await?;
    assert!(output.contains("size-43 132-end"), "{output}");
    let other = size_seen_by(untouched).await?;
    assert!(other.contains("size-24 80-end"), "{other}");
    Ok(())
}


#[tokio::test]
async fn a_flood_of_resizes_followed_by_one_size_ends_on_that_size() -> TestResult {
    let directory = private_tempdir()?;
    let handle = spawn_pty(SHELL, &texts(&[SIZE_ARGS_PREFIX, WAIT_RESIZED]), &path_environment(), directory.path())?;
    (1..=FLOOD).for_each(|turn| forward_resize(&handle.resize, turn, turn));
    forward_resize(&handle.resize, WIDE, TALL);
    let output = size_seen_by(handle).await?;
    assert!(output.contains("size-43 132-end"), "{output}");
    Ok(())
}


#[test]
fn only_the_latest_size_is_applied_per_wake_and_a_pause_follows_each() -> TestResult {
    let (wake, wakes) = sync_channel(1);
    let latest = Mutex::new(None);
    let mut applied = Vec::new();
    *latest.lock().map_err(|_poisoned| "poisoned")? = Some((1, 1));
    wake.send(())?;
    drop(wake);
    serve_resizes(&wakes, &latest, &mut |size| applied.push(size), &mut |_window| {});
    assert_eq!(applied, vec![(1, 1)]);
    assert_eq!(*latest.lock().map_err(|_poisoned| "poisoned")?, None);
    Ok(())
}


#[test]
fn each_applied_size_is_followed_by_one_tenth_of_a_second() -> TestResult {
    let (wake, wakes) = sync_channel(1);
    let latest = Mutex::new(Some((1, 1)));
    wake.send(())?;
    drop(wake);
    let mut windows = Vec::new();
    serve_resizes(&wakes, &latest, &mut |_size| {}, &mut |window| windows.push(window));
    assert_eq!(windows, vec![Duration::from_millis(PAUSE_MILLIS)]);
    Ok(())
}


const PAUSE_MILLIS: u64 = 100;


#[test]
fn a_wake_with_an_empty_slot_applies_nothing_and_a_gone_sender_ends_the_loop() -> TestResult {
    let (wake, wakes) = sync_channel(1);
    let latest = Mutex::new(None);
    let mut applied = Vec::new();
    wake.send(())?;
    drop(wake);
    serve_resizes(&wakes, &latest, &mut |size| applied.push(size), &mut |_window| {});
    assert!(applied.is_empty());
    Ok(())
}


#[test]
fn a_resize_that_fails_is_counted_and_never_raised() -> TestResult {
    let failures = AtomicU64::new(0);
    let mut seen = Vec::new();
    apply_size(
        &mut |size| {
            seen.push((size.cols, size.rows));
            Err(io::Error::other("the pty is gone"))
        },
        &failures,
        (WIDE, TALL),
    );
    assert_eq!(seen, vec![(WIDE, TALL)]);
    assert_eq!(failures.load(Ordering::Relaxed), 1);
    apply_size(&mut |_size| Ok(()), &failures, (1, 1));
    assert_eq!(failures.load(Ordering::Relaxed), 1);
    Ok(())
}
