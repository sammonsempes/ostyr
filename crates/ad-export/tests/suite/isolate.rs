use crate::types::TestResult;
use ad_export::error::ChildError;
use ad_export::isolate::{
    check_programs, require_waitable, run_frame, run_frame_with, run_isolated, sigchld_ignored, spawn_child, Isolation, Limits, PRLIMIT_PROGRAM,
    PROC_STATUS, REPLY_MAX_BYTES,
};
use ad_export::request::{encode_frame, Reply, Request};
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;
use tempfile::TempDir;


const PRIVATE_MODE: u32 = 0o700;


const LONG_DEADLINE_SECONDS: u64 = 120;


const SHORT_DEADLINE_SECONDS: u64 = 1;


const HOUR_MILLIS: u64 = 3_600_000;


const GIGABYTE: u64 = 1_073_741_824;


const FLOOD_BYTES: u64 = 1_048_576;


const SMALL_CAP: usize = 16;


const EXIT_CODE: u8 = 3;


const POLLS: u64 = 1_000;


const POLL_MILLIS: u64 = 10;


const BIG_TEXT: usize = 140_000;


const CHILD_SCRIPT: &[u8] = b"child.sh";


const HANG_GUARD_SECONDS: u64 = 120;


const ECHO_REPLY_BYTES: usize = 12;


fn real() -> Result<Isolation, io::Error> {
    Ok(Isolation {
        prlimit: PathBuf::from(PRLIMIT_PROGRAM),
        program: PathBuf::from(env!("CARGO_BIN_EXE_ad_export")),
    })
}


fn generous() -> Limits {
    Limits {
        deadline: Duration::from_secs(LONG_DEADLINE_SECONDS),
        reply_bytes: REPLY_MAX_BYTES,
    }
}


fn short() -> Limits {
    Limits {
        deadline: Duration::from_secs(SHORT_DEADLINE_SECONDS),
        reply_bytes: REPLY_MAX_BYTES,
    }
}


fn guarded(job: impl FnOnce() -> Result<Reply, ChildError> + Send + 'static) -> Result<Result<Reply, ChildError>, Box<dyn std::error::Error>> {
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || sender.send(job()));
    Ok(receiver.recv_timeout(Duration::from_secs(HANG_GUARD_SECONDS))?)
}


fn guarded_isolated(isolation: &Isolation, limits: &Limits, request: &Request) -> Result<Result<Reply, ChildError>, Box<dyn std::error::Error>> {
    let (held_isolation, held_limits, held_request) = (isolation.clone(), *limits, request.clone());
    guarded(move || run_isolated(&held_isolation, &held_limits, &held_request))
}


fn guarded_frame(isolation: &Isolation, limits: &Limits, frame: &[u8]) -> Result<Result<Reply, ChildError>, Box<dyn std::error::Error>> {
    let (held_isolation, held_limits, held_frame) = (isolation.clone(), *limits, frame.to_vec());
    guarded(move || run_frame(&held_isolation, &held_limits, &held_frame))
}


fn echo(text: &str) -> Request {
    Request::Echo { text: text.to_owned() }
}


fn expect_echo_works() -> TestResult {
    let reply = guarded_isolated(&real()?, &generous(), &echo("after"))?;
    assert_eq!(reply, Ok(Reply { text: "after".to_owned() }));
    Ok(())
}


fn work_dir() -> Result<TempDir, Box<dyn std::error::Error>> {
    let exe = PathBuf::from(env!("CARGO_BIN_EXE_ad_export"));
    let parent = exe.parent().ok_or("no parent")?;
    Ok(tempfile::Builder::new()
        .permissions(PermissionsExt::from_mode(PRIVATE_MODE))
        .tempdir_in(parent)?)
}


fn install_file(dir: &Path, name: &str, content: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let staged = dir.join(format!("{name}.staged"));
    let target = dir.join(name);
    fs::write(&staged, content)?;
    let status = Command::new("install").arg("-m").arg("755").arg(&staged).arg(&target).status()?;
    assert!(status.success());
    Ok(target)
}


fn fake(dir: &Path, body: &str) -> Result<Isolation, Box<dyn std::error::Error>> {
    Ok(Isolation {
        prlimit: PathBuf::from(PRLIMIT_PROGRAM),
        program: install_file(dir, "child.sh", &format!("#!/bin/sh\n{body}\n"))?,
    })
}


fn frame_of(request: &Request) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    Ok(encode_frame(request, serde_json::to_vec)?)
}


fn gone_now(pid: &str) -> bool {
    match fs::read_to_string(format!("/proc/{pid}/stat")) {
        Err(error) => error.kind() == io::ErrorKind::NotFound,
        Ok(text) => text.rsplit(')').next().is_some_and(|rest| rest.trim_start().starts_with('Z')),
    }
}


fn assert_gone(pid: &str) {
    let gone = (0..POLLS).any(|_| {
        let done = gone_now(pid);
        if !done {
            thread::sleep(Duration::from_millis(POLL_MILLIS));
        }
        done
    });
    assert!(gone, "process {pid} is still running");
}


pub struct KillMarked {
    pub marker: PathBuf,
}


impl Drop for KillMarked {
    fn drop(&mut self) {
        if let Ok(text) = fs::read_to_string(&self.marker) {
            let pid = text.trim().to_owned();
            let ours =
                fs::read(format!("/proc/{pid}/cmdline")).is_ok_and(|command| command.windows(CHILD_SCRIPT.len()).any(|part| part == CHILD_SCRIPT));
            let killed = if ours {
                Command::new("kill").arg("-KILL").arg(&pid).status().map(|status| status.code())
            } else {
                Ok(None)
            };
            tracing::debug!(pid, ?killed, "a marked test child was killed on drop");
        }
    }
}


fn read_marker(path: &Path) -> Result<String, Box<dyn std::error::Error>> {
    let found = (0..POLLS).find_map(|_| match fs::read_to_string(path) {
        Ok(text) if text.ends_with('\n') => Some(text.trim().to_owned()),
        _ => {
            thread::sleep(Duration::from_millis(POLL_MILLIS));
            None
        }
    });
    Ok(found.ok_or("the child never wrote its marker")?)
}


fn marker_of(isolation: &Isolation, suffix: &str) -> PathBuf {
    PathBuf::from(format!("{}.{suffix}", isolation.program.display()))
}


#[test]
fn the_real_child_echoes() -> TestResult {
    expect_echo_works()
}


#[test]
fn a_child_that_overflows_its_stack_fails_and_the_next_one_works() -> TestResult {
    assert_eq!(guarded_isolated(&real()?, &generous(), &Request::Overflow)?, Err(ChildError::Failed));
    expect_echo_works()
}


#[test]
fn a_child_that_allocates_past_its_address_space_fails_and_the_next_one_works() -> TestResult {
    assert_eq!(
        guarded_isolated(&real()?, &generous(), &Request::Memory { bytes: GIGABYTE })?,
        Err(ChildError::Failed)
    );
    expect_echo_works()
}


#[test]
fn a_child_that_panics_fails_and_the_next_one_works() -> TestResult {
    assert_eq!(guarded_isolated(&real()?, &generous(), &Request::Panic)?, Err(ChildError::Failed));
    expect_echo_works()
}


#[test]
fn a_child_that_exits_non_zero_fails_and_the_next_one_works() -> TestResult {
    assert_eq!(
        guarded_isolated(&real()?, &generous(), &Request::Exit { code: EXIT_CODE })?,
        Err(ChildError::Failed)
    );
    expect_echo_works()
}


#[test]
fn a_child_that_replies_garbage_fails_and_the_next_one_works() -> TestResult {
    assert_eq!(guarded_isolated(&real()?, &generous(), &Request::Garbage)?, Err(ChildError::Failed));
    expect_echo_works()
}


#[test]
fn a_child_that_hangs_times_out_and_the_next_one_works() -> TestResult {
    assert_eq!(
        guarded_isolated(
            &real()?,
            &short(),
            &Request::Hang {
                millis: HOUR_MILLIS,
                note: String::new()
            }
        )?,
        Err(ChildError::Timeout)
    );
    expect_echo_works()
}


#[test]
fn a_child_that_writes_past_the_stdout_cap_fails_and_the_next_one_works() -> TestResult {
    let capped = Limits {
        reply_bytes: SMALL_CAP,
        ..generous()
    };
    assert_eq!(
        guarded_isolated(&real()?, &capped, &Request::Flood { bytes: FLOOD_BYTES })?,
        Err(ChildError::Failed)
    );
    expect_echo_works()
}


#[test]
fn the_reply_cap_is_exact() -> TestResult {
    let exact = Limits {
        reply_bytes: ECHO_REPLY_BYTES,
        ..generous()
    };
    let under = Limits {
        reply_bytes: ECHO_REPLY_BYTES - 1,
        ..generous()
    };
    assert_eq!(guarded_isolated(&real()?, &exact, &echo("x"))?, Ok(Reply { text: "x".to_owned() }));
    let dir = work_dir()?;
    let unmeasured = fake(
        dir.path(),
        &format!(
            "export LLVM_PROFILE_FILE={}/unmeasured-%p.profraw\nexec {} \"$@\"",
            dir.path().display(),
            env!("CARGO_BIN_EXE_ad_export")
        ),
    )?;
    assert_eq!(guarded_isolated(&unmeasured, &under, &echo("x"))?, Err(ChildError::Failed));
    Ok(())
}


#[test]
fn an_oversized_request_is_refused_before_any_program_check_or_spawn() -> TestResult {
    let missing = Isolation {
        prlimit: PathBuf::from("/nonexistent/prlimit"),
        program: PathBuf::from("/nonexistent/program"),
    };
    assert_eq!(
        guarded_isolated(&missing, &generous(), &echo(&"a".repeat(BIG_TEXT)))?,
        Err(ChildError::Failed)
    );
    assert_eq!(guarded_isolated(&missing, &generous(), &echo("a"))?, Err(ChildError::Program));
    Ok(())
}


#[test]
fn a_symlinked_program_is_refused() -> TestResult {
    let dir = work_dir()?;
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_ad_export"), &link)?;
    let isolation = Isolation {
        prlimit: PathBuf::from(PRLIMIT_PROGRAM),
        program: link,
    };
    assert_eq!(guarded_isolated(&isolation, &generous(), &echo("a"))?, Err(ChildError::Program));
    Ok(())
}


#[test]
fn a_program_that_cannot_be_executed_is_a_failure() -> TestResult {
    let dir = work_dir()?;
    let broken = install_file(dir.path(), "broken", "this is not a program\n")?;
    let isolation = Isolation {
        prlimit: broken,
        program: PathBuf::from(env!("CARGO_BIN_EXE_ad_export")),
    };
    assert_eq!(guarded_isolated(&isolation, &generous(), &echo("a"))?, Err(ChildError::Failed));
    Ok(())
}


#[test]
fn a_child_that_ignores_sigterm_is_killed_and_reaped_at_the_deadline() -> TestResult {
    let dir = work_dir()?;
    let isolation = fake(dir.path(), "trap '' TERM\necho $$ > \"$0.pid\"\nfor i in $(seq 1 150); do sleep 1; done")?;
    let _kill_on_drop = KillMarked {
        marker: marker_of(&isolation, "pid"),
    };
    assert_eq!(guarded_frame(&isolation, &short(), &frame_of(&echo("a"))?)?, Err(ChildError::Timeout));
    assert_gone(&read_marker(&marker_of(&isolation, "pid"))?);
    Ok(())
}


#[test]
fn a_child_that_closes_stdout_and_keeps_running_times_out_and_is_killed() -> TestResult {
    let dir = work_dir()?;
    let isolation = fake(dir.path(), "exec >&-\necho $$ > \"$0.pid\"\nsleep 3600")?;
    assert_eq!(guarded_frame(&isolation, &short(), &frame_of(&echo("a"))?)?, Err(ChildError::Timeout));
    assert_gone(&read_marker(&marker_of(&isolation, "pid"))?);
    Ok(())
}


#[test]
fn a_background_process_holding_the_pipe_is_swept_on_timeout() -> TestResult {
    let dir = work_dir()?;
    let isolation = fake(dir.path(), "sleep 3600 &\necho $! > \"$0.bg\"\nwait")?;
    assert_eq!(guarded_frame(&isolation, &short(), &frame_of(&echo("a"))?)?, Err(ChildError::Timeout));
    assert_gone(&read_marker(&marker_of(&isolation, "bg"))?);
    Ok(())
}


#[test]
fn a_background_process_left_after_a_good_reply_is_swept() -> TestResult {
    let dir = work_dir()?;
    let body = "sleep 3600 </dev/null >/dev/null 2>&1 &\necho $! > \"$0.bg\"\necho '{\"text\":\"fine\"}'";
    let isolation = fake(dir.path(), body)?;
    assert_eq!(
        guarded_frame(&isolation, &generous(), &frame_of(&echo("a"))?)?,
        Ok(Reply { text: "fine".to_owned() })
    );
    assert_gone(&read_marker(&marker_of(&isolation, "bg"))?);
    Ok(())
}


#[test]
fn a_non_zero_exit_is_a_failure_even_with_a_good_reply() -> TestResult {
    let dir = work_dir()?;
    let isolation = fake(dir.path(), "echo '{\"text\":\"fine\"}'\nexit 3")?;
    assert_eq!(guarded_frame(&isolation, &generous(), &frame_of(&echo("a"))?)?, Err(ChildError::Failed));
    Ok(())
}


fn guarded_unit(job: fn() -> TestResult) -> TestResult {
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || sender.send(job().map_err(|error| error.to_string())));
    receiver.recv_timeout(Duration::from_secs(HANG_GUARD_SECONDS))??;
    Ok(())
}


#[test]
fn the_request_is_in_no_command_line_or_environment_and_a_dropped_guard_leaves_no_process() -> TestResult {
    guarded_unit(request_stays_private)
}


fn request_stays_private() -> TestResult {
    let dir = work_dir()?;
    let isolation = fake(dir.path(), "echo $$ > \"$0.pid\"\nsleep 3600")?;
    let marker = format!("REQUESTMARKER{}", std::process::id());
    let (guard, stdout) = spawn_child(&isolation, &frame_of(&echo(&marker))?)?;
    let pid = read_marker(&marker_of(&isolation, "pid"))?;
    assert_eq!(pid, guard.child.id().to_string());
    let command_line = fs::read(format!("/proc/{pid}/cmdline"))?;
    let environment = fs::read(format!("/proc/{pid}/environ"))?;
    assert!(!String::from_utf8_lossy(&command_line).contains(&marker));
    assert!(!String::from_utf8_lossy(&environment).contains(&marker));
    assert!(!command_line.is_empty());
    drop(stdout);
    drop(guard);
    assert!(!Path::new(&format!("/proc/{pid}")).exists());
    Ok(())
}


const PIPE_BUFFER_BYTES: usize = 65_536;


const BIG_FRAME_BYTES: usize = 100_000;


#[test]
fn a_child_that_never_reads_its_stdin_ends_at_the_deadline_not_in_a_blocked_write() -> TestResult {
    let dir = work_dir()?;
    let isolation = fake(dir.path(), "exec sleep 3600")?;
    let frame = frame_of(&echo(&"x".repeat(BIG_FRAME_BYTES)))?;
    assert!(frame.len() > PIPE_BUFFER_BYTES);
    let reply = guarded_frame(&isolation, &short(), &frame)?;
    assert_eq!(reply, Err(ChildError::Timeout));
    Ok(())
}


#[test]
fn sigchld_ignored_is_refused_and_a_normal_status_file_is_not() -> TestResult {
    let dir = work_dir()?;
    let set = dir.path().join("set");
    let clear = dir.path().join("clear");
    let none = dir.path().join("none");
    let bad = dir.path().join("bad");
    fs::write(&set, "Name:\tx\nSigIgn:\t0000000000010000\n")?;
    fs::write(&clear, "SigIgn:\t0000000000000001\n")?;
    fs::write(&none, "Name:\tx\n")?;
    fs::write(&bad, "SigIgn:\tzz\n")?;
    assert_eq!(sigchld_ignored(&set), Ok(true));
    assert_eq!(sigchld_ignored(&clear), Ok(false));
    assert_eq!(sigchld_ignored(&none), Err(ChildError::Unwaitable));
    assert_eq!(sigchld_ignored(&bad), Err(ChildError::Unwaitable));
    assert_eq!(sigchld_ignored(&dir.path().join("absent")), Err(ChildError::Unwaitable));
    assert_eq!(sigchld_ignored(Path::new(PROC_STATUS)), Ok(false));
    assert_eq!(require_waitable(&clear), Ok(()));
    assert_eq!(require_waitable(&set), Err(ChildError::Unwaitable));
    let marker = dir.path().join("spawned");
    let isolation = fake(dir.path(), &format!("echo x > {}", marker.display()))?;
    let refused = run_frame_with(&set, &isolation, &generous(), &frame_of(&echo("x"))?);
    assert_eq!(refused, Err(ChildError::Unwaitable));
    assert!(!marker.exists());
    Ok(())
}


#[test]
fn a_binary_run_with_sigchld_ignored_reports_child_unwaitable() -> TestResult {
    let output = Command::new("/usr/bin/env")
        .arg("--ignore-signal=CHLD")
        .arg(env!("CARGO_BIN_EXE_ad_export"))
        .arg("echo")
        .arg("hello")
        .output()?;
    assert_eq!(String::from_utf8(output.stdout)?.trim(), "child_unwaitable");
    assert!(!output.status.success());
    let normal = Command::new(env!("CARGO_BIN_EXE_ad_export")).arg("echo").arg("hello").output()?;
    assert_eq!(String::from_utf8(normal.stdout)?.trim(), "ok hello");
    Ok(())
}


#[test]
fn the_start_check_accepts_the_real_programs_and_refuses_a_missing_one() -> TestResult {
    let good = Isolation {
        prlimit: PathBuf::from(PRLIMIT_PROGRAM),
        program: PathBuf::from(env!("CARGO_BIN_EXE_ad_export")),
    };
    assert_eq!(check_programs(&good), Ok(()));
    let no_prlimit = Isolation {
        prlimit: PathBuf::from("/nonexistent/prlimit"),
        ..good.clone()
    };
    assert_eq!(check_programs(&no_prlimit), Err(ChildError::Program));
    let no_program = Isolation {
        program: PathBuf::from("/nonexistent/program"),
        ..good
    };
    assert_eq!(check_programs(&no_program), Err(ChildError::Program));
    Ok(())
}
