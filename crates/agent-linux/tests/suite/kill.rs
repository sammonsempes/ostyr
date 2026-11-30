use crate::types::TestResult;
use agent_command::model::BOOT_ID_LENGTH;
use agent_linux::kill::{
    attempt, check_boot_id, check_namespace, checked_pid, classify, components, deliver, ensure_running, exited_within, fetch, judge, kill_entry,
    load_own_cgroup, open_pidfd, open_target, parse_cgroup, parse_stat, pid_namespace_inode, pidfd_readable, production_kill_env, read_boot_id_file,
    read_capped, read_capped_between, read_cgroup, read_proc_file, read_self_cgroup_file, read_stat, refusal, send_kill, within, KillEnv, KillNotes,
    KillTarget, ProcError, Refusal, StatFields, INIT_PID_NAMESPACE_INODE, KILL_POLLS, KILL_POLL_MILLIS, MAX_BOOT_ID_BYTES, MAX_CGROUP_BYTES,
    MAX_STAT_BYTES, PF_KTHREAD, WORD_AGENT_PROCESS, WORD_BOOT_CHANGED, WORD_BOOT_UNKNOWN, WORD_CGROUP_UNKNOWN, WORD_CHANGED, WORD_GONE,
    WORD_INVALID_PID, WORD_KERNEL_THREAD, WORD_KILLED, WORD_NAMESPACE, WORD_NOT_A_PROCESS, WORD_NOT_EXITED, WORD_NO_PROCESS, WORD_PIDFD_FAILED,
    WORD_PIDFD_UNSUPPORTED, WORD_PROTECTED_PID, WORD_SIGNAL_FAILED, WORD_STAT_UNREADABLE, WORD_WAIT_FAILED,
};
use core_audit::model::Outcome;
use rustix::io::Errno;
use rustix::process::Pid;
use std::fs::{self, File};
use std::io;
use std::os::fd::OwnedFd;
use std::process::{Child, Command};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;


const BOOT: &str = "0a1b2c3d-4e5f-6789-abcd-ef0123456789";


const OTHER_BOOT: &str = "ffffffff-4e5f-6789-abcd-ef0123456789";


const OWN: &str = "/system.slice/ostyr-agent.service";


const SECOND_PID: i32 = 2;


const MIDDLE_FIELDS: usize = 12;


const NON_UTF8_BYTE: u8 = 0xff;


const SECOND_SEQUENCE: u64 = 2;


const THIRD_SEQUENCE: u64 = 3;


const STAT_PROBE_CAP: usize = 1;


const SPARE_PID: i32 = i32::MAX;


const SOME_TICKS: u64 = 4242;


const LONG_COMPONENTS: usize = 16;


const LONG_COMPONENT_BYTES: usize = 255;


const THIRD_POLL: usize = 3;


const OVER_ID_BYTES: usize = 38;


const ERRNO_EPERM: i32 = 1;


const ERRNO_EIO: i32 = 5;


const ERRNO_NAMETOOLONG: i32 = 36;


const SLEEP_SECONDS: &str = "300";


struct Sleeper(Child);


impl Drop for Sleeper {
    fn drop(&mut self) {
        self.0.kill().inspect_err(|error| tracing::debug!(%error, "sleeper already gone")).ok();
        self.0.wait().inspect_err(|error| tracing::debug!(%error, "sleeper not reaped")).ok();
    }
}


fn sleeper() -> io::Result<Sleeper> {
    Command::new("sleep").arg(SLEEP_SECONDS).spawn().map(Sleeper)
}


fn pid_of(child: &Sleeper) -> Result<Pid, Box<dyn std::error::Error>> {
    Ok(Pid::from_raw(i32::try_from(child.0.id())?).ok_or("zero pid")?)
}


fn boot_bytes(text: &str) -> Result<[u8; BOOT_ID_LENGTH], Box<dyn std::error::Error>> {
    Ok(<[u8; BOOT_ID_LENGTH]>::try_from(text.as_bytes())?)
}


fn boot_file(_cap: usize) -> io::Result<Vec<u8>> {
    Ok(format!("{BOOT}\n").into_bytes())
}


fn init_namespace() -> io::Result<u64> {
    Ok(INIT_PID_NAMESPACE_INODE)
}


fn base_env(own: Option<&str>) -> KillEnv {
    KillEnv {
        read_boot_id: boot_file,
        namespace: init_namespace,
        open: open_pidfd,
        read_proc: read_proc_file,
        readable: Box::new(pidfd_readable),
        send: send_kill,
        own_cgroup: own.map(str::to_owned),
    }
}


fn target_of(child: &Sleeper) -> Result<KillTarget, Box<dyn std::error::Error>> {
    let pid = pid_of(child)?;
    let stat = parse_stat(&read_proc_file(pid, "stat", MAX_STAT_BYTES)?).ok_or("stat")?;
    Ok(KillTarget {
        pid: pid.as_raw_nonzero().get(),
        start_ticks: stat.start_ticks,
        boot_id: boot_bytes(BOOT)?,
    })
}


fn stat_line(comm: &[u8], flags: u64, start_ticks: u64) -> Vec<u8> {
    let tokens: Vec<String> = ["S", "1", "1", "1", "0", "-1"]
        .iter()
        .map(|token| (*token).to_owned())
        .chain([flags.to_string()])
        .chain((0..MIDDLE_FIELDS).map(|_field| "0".to_owned()))
        .chain([start_ticks.to_string(), "0".to_owned()])
        .collect();
    [b"42 (".as_slice(), comm, b") ".as_slice(), tokens.join(" ").as_bytes()].concat()
}


fn kthread_proc(pid: Pid, name: &str, cap: usize) -> io::Result<Vec<u8>> {
    if name == "stat" {
        Ok(stat_line(b"kworker", PF_KTHREAD, SOME_TICKS))
    } else {
        read_proc_file(pid, name, cap)
    }
}


fn dev_null() -> io::Result<OwnedFd> {
    File::open("/dev/null").map(OwnedFd::from)
}


fn counting(counter: &Arc<AtomicUsize>, answers: fn(usize) -> Result<bool, Errno>) -> KillEnv {
    let seen = Arc::clone(counter);
    KillEnv {
        readable: Box::new(move |_fd| answers(seen.fetch_add(1, Ordering::SeqCst) + 1)),
        send: |_fd| Ok(()),
        ..base_env(Some(OWN))
    }
}


fn never_readable(_call: usize) -> Result<bool, Errno> {
    Ok(false)
}


fn readable_on_third(call: usize) -> Result<bool, Errno> {
    Ok(call == THIRD_POLL)
}


fn fails_at_once(_call: usize) -> Result<bool, Errno> {
    Err(Errno::IO)
}


fn valid_pid(raw: i32) -> Result<Pid, Box<dyn std::error::Error>> {
    Ok(Pid::from_raw(raw).ok_or("zero pid")?)
}


fn word_of<Done: std::fmt::Debug>(result: Result<Done, Refusal>) -> Result<&'static str, Box<dyn std::error::Error>> {
    Ok(result.err().ok_or("expected a refusal")?.word)
}


#[test]
fn the_pid_grammar_refuses_invalid_zero_and_one() -> TestResult {
    assert_eq!(word_of(checked_pid(-1))?, WORD_INVALID_PID);
    assert_eq!(word_of(checked_pid(0))?, WORD_PROTECTED_PID);
    assert_eq!(word_of(checked_pid(1))?, WORD_PROTECTED_PID);
    assert_eq!(checked_pid(SECOND_PID).ok().map(|pid| pid.as_raw_nonzero().get()), Some(SECOND_PID));
    assert_eq!(
        refusal(WORD_GONE),
        Refusal {
            word: WORD_GONE,
            errno: None
        }
    );
    Ok(())
}


fn boot_with_newline(_cap: usize) -> io::Result<Vec<u8>> {
    Ok(format!("{BOOT}\n").into_bytes())
}


fn boot_without_newline(_cap: usize) -> io::Result<Vec<u8>> {
    Ok(BOOT.as_bytes().to_vec())
}


fn boot_other(_cap: usize) -> io::Result<Vec<u8>> {
    Ok(OTHER_BOOT.as_bytes().to_vec())
}


fn boot_unreadable(_cap: usize) -> io::Result<Vec<u8>> {
    Err(io::Error::from_raw_os_error(ERRNO_EIO))
}


fn boot_too_long(_cap: usize) -> io::Result<Vec<u8>> {
    Ok(vec![b'a'; OVER_ID_BYTES])
}


fn boot_not_utf8(_cap: usize) -> io::Result<Vec<u8>> {
    Ok(vec![NON_UTF8_BYTE; BOOT_ID_LENGTH])
}


fn boot_uppercase(_cap: usize) -> io::Result<Vec<u8>> {
    Ok(BOOT.to_ascii_uppercase().into_bytes())
}


fn boot_two_newlines(_cap: usize) -> io::Result<Vec<u8>> {
    Ok(format!("{BOOT}\n\n").into_bytes())
}


#[test]
fn the_boot_id_is_one_capped_read_judged_by_the_shared_grammar() -> TestResult {
    let expected = boot_bytes(BOOT)?;
    let with = |read: agent_linux::types::ReadBootIdFn| {
        check_boot_id(
            &KillEnv {
                read_boot_id: read,
                ..base_env(None)
            },
            &expected,
        )
    };
    assert_eq!(with(boot_with_newline), Ok(()));
    assert_eq!(with(boot_without_newline), Ok(()));
    assert_eq!(word_of(with(boot_other))?, WORD_BOOT_CHANGED);
    [boot_unreadable, boot_too_long, boot_not_utf8, boot_uppercase, boot_two_newlines]
        .into_iter()
        .try_for_each(|read| {
            assert_eq!(word_of(with(read))?, WORD_BOOT_UNKNOWN);
            Ok::<(), Box<dyn std::error::Error>>(())
        })?;
    let real = read_boot_id_file(MAX_BOOT_ID_BYTES)?;
    assert!(real.len() <= MAX_BOOT_ID_BYTES);
    Ok(())
}


fn init_other() -> io::Result<u64> {
    Ok(INIT_PID_NAMESPACE_INODE + 1)
}


fn namespace_unreadable() -> io::Result<u64> {
    Err(io::Error::from_raw_os_error(ERRNO_EIO))
}


#[test]
fn only_the_initial_pid_namespace_may_kill() -> TestResult {
    assert_eq!(check_namespace(&base_env(None)), Ok(()));
    assert_eq!(
        word_of(check_namespace(&KillEnv {
            namespace: init_other,
            ..base_env(None)
        }))?,
        WORD_NAMESPACE
    );
    assert_eq!(
        word_of(check_namespace(&KillEnv {
            namespace: namespace_unreadable,
            ..base_env(None)
        }))?,
        WORD_NAMESPACE
    );
    assert_eq!(
        pid_namespace_inode()?,
        fs::metadata("/proc/self/ns/pid").map(|meta| std::os::unix::fs::MetadataExt::ino(&meta))?
    );
    Ok(())
}


fn open_gone(_pid: Pid) -> Result<OwnedFd, Errno> {
    Err(Errno::SRCH)
}


fn open_thread(_pid: Pid) -> Result<OwnedFd, Errno> {
    Err(Errno::INVAL)
}


fn open_thread_newer_kernel(_pid: Pid) -> Result<OwnedFd, Errno> {
    Err(Errno::NOENT)
}


fn open_missing_syscall(_pid: Pid) -> Result<OwnedFd, Errno> {
    Err(Errno::NOSYS)
}


fn open_denied(_pid: Pid) -> Result<OwnedFd, Errno> {
    Err(Errno::PERM)
}


#[test]
fn every_pidfd_open_failure_has_its_word() -> TestResult {
    let pid = valid_pid(SECOND_PID)?;
    let with = |open: agent_linux::types::OpenPidfdFn| open_target(&KillEnv { open, ..base_env(None) }, pid);
    assert_eq!(word_of(with(open_gone))?, WORD_NO_PROCESS);
    assert_eq!(word_of(with(open_thread))?, WORD_NOT_A_PROCESS);
    assert_eq!(word_of(with(open_thread_newer_kernel))?, WORD_NOT_A_PROCESS);
    assert_eq!(word_of(with(open_missing_syscall))?, WORD_PIDFD_UNSUPPORTED);
    let denied = with(open_denied).err().ok_or("refusal")?;
    assert_eq!((denied.word, denied.errno), (WORD_PIDFD_FAILED, Some(ERRNO_EPERM)));
    Ok(())
}


#[test]
fn a_thread_id_is_not_a_process() -> TestResult {
    let (tid_sender, tid_receiver) = std::sync::mpsc::channel();
    let (stop_sender, stop_receiver) = std::sync::mpsc::channel::<()>();
    let thread = std::thread::spawn(move || {
        tid_sender
            .send(fs::read_link("/proc/thread-self").map(|link| link.to_string_lossy().into_owned()))
            .inspect_err(|error| tracing::debug!(%error, "tid receiver gone"))
            .ok();
        stop_receiver.recv().inspect_err(|error| tracing::debug!(%error, "stop sender gone")).ok();
    });
    let link = tid_receiver.recv()??;
    let tid: i32 = link.rsplit('/').next().ok_or("tid")?.parse()?;
    let word_found = open_target(&base_env(None), valid_pid(tid)?)
        .err()
        .map(|refused| refused.word)
        .ok_or("refusal")?;
    stop_sender.send(())?;
    thread.join().map_err(|_panic| "thread panicked")?;
    assert_eq!(word_found, WORD_NOT_A_PROCESS);
    Ok(())
}


#[test]
fn the_stat_fields_are_counted_after_the_last_bracket_whatever_the_name_holds() -> TestResult {
    let fields = StatFields {
        flags: PF_KTHREAD,
        start_ticks: SOME_TICKS,
    };
    assert_eq!(parse_stat(&stat_line(b"sleep", PF_KTHREAD, SOME_TICKS)), Some(fields));
    assert_eq!(parse_stat(&stat_line(b") Z 1 2 3", PF_KTHREAD, SOME_TICKS)), Some(fields));
    assert_eq!(parse_stat(&stat_line(b"\xff\xfe) Z 1", PF_KTHREAD, SOME_TICKS)), Some(fields));
    assert_eq!(parse_stat(&stat_line(b"a b", 0, 1)), Some(StatFields { flags: 0, start_ticks: 1 }));
    assert_eq!(parse_stat(b"42 (sleep"), None);
    assert_eq!(parse_stat(b"42 (sleep) S 1 1"), None);
    assert_eq!(parse_stat(b"42 (sleep) S 1 1 1 0 -1 x 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0"), None);
    assert_eq!(parse_stat(b"42 (sleep) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 0 0 0 0 y 0"), None);
    assert_eq!(parse_stat(b"42 (sleep) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 0 0 0 0"), None);
    assert_eq!(parse_stat(b"42 (sleep)\xff S"), None);
    Ok(())
}


fn proc_gone_raw(_pid: Pid, _name: &str, _cap: usize) -> io::Result<Vec<u8>> {
    Err(io::Error::from_raw_os_error(Errno::NOENT.raw_os_error()))
}


fn proc_esrch(_pid: Pid, _name: &str, _cap: usize) -> io::Result<Vec<u8>> {
    Err(io::Error::from_raw_os_error(Errno::SRCH.raw_os_error()))
}


fn proc_name_too_long(_pid: Pid, _name: &str, _cap: usize) -> io::Result<Vec<u8>> {
    Err(io::Error::from_raw_os_error(ERRNO_NAMETOOLONG))
}


fn proc_io_error(_pid: Pid, _name: &str, _cap: usize) -> io::Result<Vec<u8>> {
    Err(io::Error::from_raw_os_error(ERRNO_EIO))
}


fn proc_oversized(_pid: Pid, _name: &str, cap: usize) -> io::Result<Vec<u8>> {
    Ok(vec![b'a'; cap + 1])
}


fn proc_junk(_pid: Pid, _name: &str, _cap: usize) -> io::Result<Vec<u8>> {
    Ok(b"junk".to_vec())
}


fn with_proc(read_proc: agent_linux::types::ReadProcFn) -> KillEnv {
    KillEnv {
        read_proc,
        ..base_env(Some(OWN))
    }
}


#[test]
fn a_proc_read_failure_is_classified_and_an_oversized_read_is_unreadable() -> TestResult {
    let pid = valid_pid(SECOND_PID)?;
    assert_eq!(classify(&io::Error::from_raw_os_error(Errno::NOENT.raw_os_error())), ProcError::Gone);
    assert_eq!(classify(&io::Error::from_raw_os_error(Errno::SRCH.raw_os_error())), ProcError::Gone);
    assert_eq!(classify(&io::Error::from_raw_os_error(ERRNO_NAMETOOLONG)), ProcError::NameTooLong);
    assert_eq!(classify(&io::Error::from_raw_os_error(ERRNO_EIO)), ProcError::Unreadable);
    assert_eq!(classify(&io::Error::from(io::ErrorKind::Other)), ProcError::Unreadable);
    assert_eq!(fetch(&with_proc(proc_gone_raw), pid, "stat", MAX_STAT_BYTES), Err(ProcError::Gone));
    assert_eq!(fetch(&with_proc(proc_oversized), pid, "stat", MAX_STAT_BYTES), Err(ProcError::Unreadable));
    assert_eq!(fetch(&with_proc(proc_junk), pid, "stat", MAX_STAT_BYTES), Ok(b"junk".to_vec()));
    assert_eq!(word_of(read_stat(&with_proc(proc_gone_raw), pid))?, WORD_GONE);
    assert_eq!(word_of(read_stat(&with_proc(proc_esrch), pid))?, WORD_GONE);
    assert_eq!(word_of(read_stat(&with_proc(proc_name_too_long), pid))?, WORD_STAT_UNREADABLE);
    assert_eq!(word_of(read_stat(&with_proc(proc_io_error), pid))?, WORD_STAT_UNREADABLE);
    assert_eq!(word_of(read_stat(&with_proc(proc_oversized), pid))?, WORD_STAT_UNREADABLE);
    assert_eq!(word_of(read_stat(&with_proc(proc_junk), pid))?, WORD_STAT_UNREADABLE);
    Ok(())
}


#[test]
fn a_cgroup_file_must_be_exactly_one_v2_line() -> TestResult {
    assert_eq!(parse_cgroup(b"0::/a/b\n"), Some(b"/a/b".as_slice()));
    assert_eq!(parse_cgroup(b"0::/\n"), Some(b"/".as_slice()));
    assert_eq!(parse_cgroup(b"0::/a/b"), None);
    assert_eq!(parse_cgroup(b"1:cpu:/a\n"), None);
    assert_eq!(parse_cgroup(b"0::/a\n1:name=systemd:/b\n"), None);
    assert_eq!(parse_cgroup(b"1:name=systemd:/b\n0::/a\n"), None);
    assert_eq!(parse_cgroup(b"0::a\n"), None);
    assert_eq!(parse_cgroup(b""), None);
    Ok(())
}


fn proc_cgroup_ok(_pid: Pid, _name: &str, _cap: usize) -> io::Result<Vec<u8>> {
    Ok(b"0::/user.slice/\xff\xfe/x\n".to_vec())
}


fn proc_cgroup_v1(_pid: Pid, _name: &str, _cap: usize) -> io::Result<Vec<u8>> {
    Ok(b"12:cpu:/a\n0::/a\n".to_vec())
}


#[test]
fn the_target_cgroup_is_read_as_bytes_and_a_too_long_name_is_noted() -> TestResult {
    let pid = valid_pid(SECOND_PID)?;
    let mut notes = KillNotes::default();
    assert_eq!(
        read_cgroup(&with_proc(proc_cgroup_ok), pid, &mut notes),
        Ok(Some(b"/user.slice/\xff\xfe/x".to_vec()))
    );
    assert_eq!(notes.cgroup, None);
    assert_eq!(read_cgroup(&with_proc(proc_name_too_long), pid, &mut notes), Ok(None));
    assert_eq!(notes.cgroup, Some("name_too_long"));
    assert_eq!(word_of(read_cgroup(&with_proc(proc_gone_raw), pid, &mut notes))?, WORD_GONE);
    assert_eq!(word_of(read_cgroup(&with_proc(proc_io_error), pid, &mut notes))?, WORD_CGROUP_UNKNOWN);
    assert_eq!(word_of(read_cgroup(&with_proc(proc_oversized), pid, &mut notes))?, WORD_CGROUP_UNKNOWN);
    assert_eq!(word_of(read_cgroup(&with_proc(proc_cgroup_v1), pid, &mut notes))?, WORD_CGROUP_UNKNOWN);
    assert_eq!(MAX_CGROUP_BYTES, agent_linux::kill::PATH_MAX + "0::\n".len());
    Ok(())
}


#[test]
fn the_cgroup_is_compared_by_component_never_by_text_prefix() -> TestResult {
    assert_eq!(components(b"//a//b/"), vec![b"a".as_slice(), b"b".as_slice()]);
    assert!(within(b"/a/b", b"/a/b"));
    assert!(within(b"/a/b/c/d", b"/a/b"));
    assert!(!within(b"/a/b2", b"/a/b"));
    assert!(!within(b"/a", b"/a/b"));
    assert!(!within(b"/x/a/b", b"/a/b"));
    assert!(within(b"/anything", b"/"));
    assert!(within(b"/", b"/"));
    assert!(!within(b"/a/\xff", b"/a/b"));
    assert!(within(b"/a/\xff/z", b"/a/\xff"));
    Ok(())
}


fn readable_now(_fd: &OwnedFd) -> Result<bool, Errno> {
    Ok(true)
}


fn running_now(_fd: &OwnedFd) -> Result<bool, Errno> {
    Ok(false)
}


fn poll_fails(_fd: &OwnedFd) -> Result<bool, Errno> {
    Err(Errno::BADF)
}


#[test]
fn a_readable_pidfd_is_gone_and_a_poll_failure_is_named() -> TestResult {
    let fd = dev_null()?;
    let with = |poll: fn(&OwnedFd) -> Result<bool, Errno>| {
        ensure_running(
            &KillEnv {
                readable: Box::new(poll),
                ..base_env(None)
            },
            &fd,
        )
    };
    assert_eq!(with(running_now), Ok(()));
    assert_eq!(word_of(with(readable_now))?, WORD_GONE);
    let failed = with(poll_fails).err().ok_or("refusal")?;
    assert_eq!((failed.word, failed.errno), (WORD_WAIT_FAILED, Some(Errno::BADF.raw_os_error())));
    Ok(())
}


#[test]
fn the_judgement_goes_kernel_thread_then_agent_cgroup_then_start_time() -> TestResult {
    let normal = StatFields {
        flags: 0,
        start_ticks: SOME_TICKS,
    };
    let kernel = StatFields {
        flags: PF_KTHREAD | 1,
        start_ticks: SOME_TICKS,
    };
    let env = base_env(Some(OWN));
    let unknown = base_env(None);
    assert_eq!(judge(&env, &normal, Some(b"/user.slice"), SOME_TICKS), Ok(()));
    assert_eq!(judge(&env, &normal, None, SOME_TICKS), Ok(()));
    assert_eq!(word_of(judge(&env, &kernel, None, SOME_TICKS))?, WORD_KERNEL_THREAD);
    assert_eq!(word_of(judge(&unknown, &kernel, None, SOME_TICKS))?, WORD_KERNEL_THREAD);
    assert_eq!(word_of(judge(&unknown, &normal, None, SOME_TICKS))?, WORD_CGROUP_UNKNOWN);
    assert_eq!(word_of(judge(&env, &normal, Some(OWN.as_bytes()), SOME_TICKS))?, WORD_AGENT_PROCESS);
    assert_eq!(
        word_of(judge(&env, &normal, Some(b"/system.slice/ostyr-agent.service/shell-1"), SOME_TICKS))?,
        WORD_AGENT_PROCESS
    );
    assert_eq!(judge(&env, &normal, Some(b"/system.slice/ostyr-agent.service2"), SOME_TICKS), Ok(()));
    assert_eq!(word_of(judge(&env, &normal, Some(b"/user.slice"), SOME_TICKS + 1))?, WORD_CHANGED);
    assert_eq!(
        word_of(judge(&base_env(Some("/")), &normal, Some(b"/anything"), SOME_TICKS))?,
        WORD_AGENT_PROCESS
    );
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_process_that_never_exits_is_polled_exactly_the_bound_with_a_pause_between_polls() -> TestResult {
    let counter = Arc::new(AtomicUsize::new(0));
    let env = counting(&counter, never_readable);
    let child = sleeper()?;
    let pidfd = open_pidfd(pid_of(&child)?)?;
    let started = tokio::time::Instant::now();
    assert_eq!(deliver(&env, pidfd).await, Ok(WORD_NOT_EXITED));
    assert_eq!(counter.load(Ordering::SeqCst) as u64, KILL_POLLS);
    assert_eq!(started.elapsed(), Duration::from_millis((KILL_POLLS - 1) * KILL_POLL_MILLIS));
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_pidfd_readable_on_the_third_poll_is_killed_after_three_polls() -> TestResult {
    let counter = Arc::new(AtomicUsize::new(0));
    let env = counting(&counter, readable_on_third);
    let fd = dev_null()?;
    let started = tokio::time::Instant::now();
    assert_eq!(exited_within(&env, &fd).await, Ok(true));
    assert_eq!(counter.load(Ordering::SeqCst), THIRD_POLL);
    assert_eq!(started.elapsed(), Duration::from_millis((THIRD_POLL as u64 - 1) * KILL_POLL_MILLIS));
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_poll_error_on_the_first_call_is_wait_failed_after_one_poll() -> TestResult {
    let counter = Arc::new(AtomicUsize::new(0));
    let env = counting(&counter, fails_at_once);
    let fd = dev_null()?;
    let failed = exited_within(&env, &fd).await.err().ok_or("refusal")?;
    assert_eq!((failed.word, failed.errno), (WORD_WAIT_FAILED, Some(Errno::IO.raw_os_error())));
    assert_eq!(counter.load(Ordering::SeqCst), 1);
    Ok(())
}


fn send_gone(_fd: &OwnedFd) -> Result<(), Errno> {
    Err(Errno::SRCH)
}


fn send_denied(_fd: &OwnedFd) -> Result<(), Errno> {
    Err(Errno::PERM)
}


#[tokio::test]
async fn a_send_failure_is_never_killed_and_never_waits() -> TestResult {
    let gone_fd = dev_null()?;
    assert_eq!(
        word_of(
            deliver(
                &KillEnv {
                    send: send_gone,
                    ..base_env(None)
                },
                gone_fd
            )
            .await
        )?,
        WORD_GONE
    );
    let fd = dev_null()?;
    let counter = Arc::new(AtomicUsize::new(0));
    let env = KillEnv {
        send: send_denied,
        ..counting(&counter, never_readable)
    };
    let failed = deliver(&env, fd).await.err().ok_or("refusal")?;
    assert_eq!((failed.word, failed.errno), (WORD_SIGNAL_FAILED, Some(ERRNO_EPERM)));
    assert_eq!(counter.load(Ordering::SeqCst), 0);
    Ok(())
}


#[tokio::test]
async fn a_real_sleep_is_killed_and_its_pidfd_becomes_readable() -> TestResult {
    let child = sleeper()?;
    let target = target_of(&child)?;
    let env = base_env(Some(OWN));
    let mut notes = KillNotes::default();
    assert_eq!(attempt(&env, &target, &mut notes).await, Ok(WORD_KILLED));
    assert_eq!(notes.start_ticks, Some(target.start_ticks));
    Ok(())
}


#[tokio::test]
async fn each_refusal_of_an_attempt_leaves_the_target_alive() -> TestResult {
    let child = sleeper()?;
    let target = target_of(&child)?;
    let run = |env: KillEnv, aimed: KillTarget| async move {
        let mut notes = KillNotes::default();
        let result = attempt(&env, &aimed, &mut notes).await;
        (result.err().map(|refused| refused.word), notes)
    };
    assert_eq!(run(base_env(Some(OWN)), KillTarget { pid: -1, ..target }).await.0, Some(WORD_INVALID_PID));
    assert_eq!(
        run(base_env(Some(OWN)), KillTarget { pid: 1, ..target }).await.0,
        Some(WORD_PROTECTED_PID)
    );
    assert_eq!(
        run(
            base_env(Some(OWN)),
            KillTarget {
                boot_id: boot_bytes(OTHER_BOOT)?,
                ..target
            }
        )
        .await
        .0,
        Some(WORD_BOOT_CHANGED)
    );
    assert_eq!(
        run(
            KillEnv {
                namespace: init_other,
                ..base_env(Some(OWN))
            },
            target
        )
        .await
        .0,
        Some(WORD_NAMESPACE)
    );
    assert_eq!(
        run(base_env(Some(OWN)), KillTarget { pid: SPARE_PID, ..target }).await.0,
        Some(WORD_NO_PROCESS)
    );
    assert_eq!(run(base_env(None), target).await.0, Some(WORD_CGROUP_UNKNOWN));
    assert_eq!(
        run(
            KillEnv {
                read_proc: proc_gone_raw,
                ..base_env(Some(OWN))
            },
            target
        )
        .await
        .0,
        Some(WORD_GONE)
    );
    assert_eq!(
        run(
            KillEnv {
                read_proc: kthread_proc,
                ..base_env(Some(OWN))
            },
            target
        )
        .await,
        (
            Some(WORD_KERNEL_THREAD),
            KillNotes {
                start_ticks: Some(SOME_TICKS),
                cgroup: None
            }
        )
    );
    let (word, notes) = run(
        base_env(Some(OWN)),
        KillTarget {
            start_ticks: target.start_ticks + 1,
            ..target
        },
    )
    .await;
    assert_eq!((word, notes.start_ticks), (Some(WORD_CHANGED), Some(target.start_ticks)));
    let own_group = String::from_utf8(
        parse_cgroup(&read_proc_file(pid_of(&child)?, "cgroup", MAX_CGROUP_BYTES)?)
            .ok_or("cgroup")?
            .to_vec(),
    )?;
    assert_eq!(run(base_env(Some(&own_group)), target).await.0, Some(WORD_AGENT_PROCESS));
    assert_eq!(
        run(
            KillEnv {
                readable: Box::new(readable_now),
                ..base_env(Some(OWN))
            },
            target
        )
        .await
        .0,
        Some(WORD_GONE)
    );
    assert_eq!(ensure_running(&base_env(None), &open_pidfd(pid_of(&child)?)?), Ok(()));
    Ok(())
}


#[test]
fn the_audit_record_holds_fixed_words_numbers_and_the_pid_only() -> TestResult {
    let target = KillTarget {
        pid: SPARE_PID,
        start_ticks: SOME_TICKS,
        boot_id: boot_bytes(BOOT)?,
    };
    let notes = KillNotes {
        start_ticks: Some(SOME_TICKS),
        cgroup: Some("name_too_long"),
    };
    let killed = kill_entry("t1", 1, &target, &Ok(WORD_KILLED), &notes);
    assert_eq!(killed.outcome, Outcome::Success);
    assert_eq!(killed.action, "command.kill");
    assert_eq!(killed.target, "sequence 1");
    assert_eq!(killed.justification, Some(SPARE_PID.to_string()));
    assert_eq!(killed.parameters.get("result").map(String::as_str), Some("killed"));
    assert_eq!(killed.parameters.get("reason"), None);
    assert_eq!(killed.parameters.get("start_ticks").map(String::as_str), Some("4242"));
    assert_eq!(killed.parameters.get("cgroup").map(String::as_str), Some("name_too_long"));
    let unfinished = kill_entry("t1", SECOND_SEQUENCE, &target, &Ok(WORD_NOT_EXITED), &KillNotes::default());
    assert_eq!(unfinished.outcome, Outcome::Failure);
    assert_eq!(unfinished.parameters.get("reason").map(String::as_str), Some(WORD_NOT_EXITED));
    assert_eq!(unfinished.parameters.get("result").map(String::as_str), Some("failed"));
    assert_eq!(unfinished.parameters.get("start_ticks"), None);
    let refused = kill_entry(
        "t1",
        THIRD_SEQUENCE,
        &target,
        &Err(Refusal {
            word: WORD_SIGNAL_FAILED,
            errno: Some(ERRNO_EPERM),
        }),
        &KillNotes::default(),
    );
    assert_eq!(refused.outcome, Outcome::Failure);
    assert_eq!(refused.parameters.get("reason").map(String::as_str), Some(WORD_SIGNAL_FAILED));
    assert_eq!(refused.parameters.get("errno").map(String::as_str), Some("1"));
    assert!(!format!("{refused:?}").contains(BOOT));
    Ok(())
}


fn own_ok() -> io::Result<Vec<u8>> {
    Ok(format!("0::{OWN}\n").into_bytes())
}


fn own_unreadable() -> io::Result<Vec<u8>> {
    Err(io::Error::from_raw_os_error(ERRNO_EIO))
}


fn own_not_utf8() -> io::Result<Vec<u8>> {
    Ok(b"0::/\xff\n".to_vec())
}


fn own_v1() -> io::Result<Vec<u8>> {
    Ok(b"12:cpu:/a\n0::/a\n".to_vec())
}


fn own_too_long() -> io::Result<Vec<u8>> {
    let component = "a".repeat(LONG_COMPONENT_BYTES);
    let path = vec![component; LONG_COMPONENTS].join("/");
    Ok(format!("0::/{path}\n").into_bytes())
}


#[test]
fn the_own_cgroup_is_known_only_when_it_is_one_short_enough_v2_line() -> TestResult {
    assert_eq!(load_own_cgroup(own_ok), Some(OWN.to_owned()));
    assert_eq!(load_own_cgroup(own_unreadable), None);
    assert_eq!(load_own_cgroup(own_not_utf8), None);
    assert_eq!(load_own_cgroup(own_v1), None);
    assert_eq!(load_own_cgroup(own_too_long), None);
    assert_eq!(production_kill_env(own_ok).own_cgroup, Some(OWN.to_owned()));
    assert_eq!(production_kill_env(own_unreadable).own_cgroup, None);
    assert!(!read_self_cgroup_file()?.is_empty());
    Ok(())
}


#[test]
fn the_production_calls_read_the_real_host() -> TestResult {
    let env = production_kill_env(read_self_cgroup_file);
    assert!((env.read_boot_id)(MAX_BOOT_ID_BYTES)?.len() <= MAX_BOOT_ID_BYTES);
    assert!((env.namespace)().is_ok());
    let fd = dev_null()?;
    assert_eq!((env.readable)(&fd), Ok(true));
    assert_eq!(
        read_capped(std::path::Path::new("/proc/self/stat"), STAT_PROBE_CAP)?.len(),
        STAT_PROBE_CAP + 1
    );
    assert!(read_proc_file(Pid::from_raw(i32::try_from(std::process::id())?).ok_or("pid")?, "stat", MAX_STAT_BYTES)?.len() > STAT_PROBE_CAP + 1);
    Ok(())
}


const OPEN_GUARD: Duration = Duration::from_secs(30);


const BIG_FILE_BYTES: usize = 2000;


const ROOMY_CAP: usize = 3000;


const SMALL_CAP: usize = 1999;


fn read_capped_guarded(path: std::path::PathBuf, cap: usize) -> Result<io::Result<Vec<u8>>, std::sync::mpsc::RecvTimeoutError> {
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || sender.send(read_capped(&path, cap)));
    receiver.recv_timeout(OPEN_GUARD)
}


#[test]
fn a_fifo_with_no_writer_is_refused_without_waiting() -> TestResult {
    let dir = tempfile::tempdir()?;
    let fifo = dir.path().join("scheduled");
    assert!(Command::new("mkfifo").arg(&fifo).status()?.success());
    let refused = read_capped_guarded(fifo, MAX_CGROUP_BYTES)?;
    assert_eq!(refused.err().map(|error| error.kind()), Some(io::ErrorKind::InvalidInput));
    Ok(())
}


#[test]
fn a_symlink_a_directory_and_a_device_are_refused() -> TestResult {
    let dir = tempfile::tempdir()?;
    fs::write(dir.path().join("real"), b"x")?;
    std::os::unix::fs::symlink(dir.path().join("real"), dir.path().join("link"))?;
    assert_eq!(
        read_capped_guarded(dir.path().join("link"), MAX_CGROUP_BYTES)?
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::InvalidInput)
    );
    assert_eq!(
        read_capped_guarded(dir.path().to_path_buf(), MAX_CGROUP_BYTES)?
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::InvalidInput)
    );
    assert_eq!(
        read_capped_guarded("/dev/zero".into(), MAX_CGROUP_BYTES)?.err().map(|error| error.kind()),
        Some(io::ErrorKind::InvalidInput)
    );
    Ok(())
}


const DEAD_DEVICE_MAJOR: &str = "250";


const ANCHOR_ID: (u64, u64) = (1, 2);


const OTHER_INODE: (u64, u64) = (1, 3);


const OTHER_DEVICE: (u64, u64) = (3, 2);


#[test]
fn a_reopened_file_must_be_the_anchored_one() -> TestResult {
    agent_linux::kill::same_file(ANCHOR_ID, ANCHOR_ID)?;
    assert_eq!(
        agent_linux::kill::same_file(ANCHOR_ID, OTHER_INODE).err().map(|error| error.kind()),
        Some(io::ErrorKind::InvalidInput)
    );
    assert!(agent_linux::kill::same_file(ANCHOR_ID, OTHER_DEVICE).is_err());
    Ok(())
}


#[test]
fn a_device_with_no_driver_is_refused_before_any_read_open() -> TestResult {
    let dir = tempfile::tempdir()?;
    let node = dir.path().join("dead");
    assert!(Command::new("mknod").arg(&node).args(["c", DEAD_DEVICE_MAJOR, "0"]).status()?.success());
    assert_eq!(
        read_capped_guarded(node, MAX_CGROUP_BYTES)?.err().map(|error| error.kind()),
        Some(io::ErrorKind::InvalidInput)
    );
    Ok(())
}


#[test]
fn a_regular_file_is_read_to_the_cap_plus_one() -> TestResult {
    let dir = tempfile::tempdir()?;
    fs::write(dir.path().join("big"), vec![b'a'; BIG_FILE_BYTES])?;
    assert_eq!(read_capped_guarded(dir.path().join("big"), SMALL_CAP)??.len(), SMALL_CAP + 1);
    assert_eq!(read_capped_guarded(dir.path().join("big"), ROOMY_CAP)??.len(), BIG_FILE_BYTES);
    Ok(())
}


fn swap_sibling_in(path: &std::path::Path) -> io::Result<()> {
    let mut sibling = path.as_os_str().to_os_string();
    sibling.push(".swap");
    fs::rename(sibling, path)
}


fn keep_in_place(_path: &std::path::Path) -> io::Result<()> {
    Ok(())
}


#[test]
fn a_regular_file_swapped_for_another_in_the_window_is_refused() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("scheduled");
    fs::write(&path, b"first")?;
    fs::write(dir.path().join("scheduled.swap"), b"second")?;
    let refused = read_capped_between(&path, MAX_CGROUP_BYTES, swap_sibling_in);
    assert_eq!(refused.err().map(|error| error.kind()), Some(io::ErrorKind::InvalidInput));
    assert_eq!(read_capped_between(&path, MAX_CGROUP_BYTES, keep_in_place)?, b"second");
    Ok(())
}


const CHILD_ENV: &str = "AGENT_LINUX_T1078_NOCTTY_CHILD";


const CHILD_TEST: &str = "kill::a_pty_swapped_in_never_becomes_the_controlling_terminal";


const TTY_NR_AFTER_PAREN: usize = 4;


const SETSID_PROGRAM: &str = "/usr/bin/setsid";


const UNSHARE_PROGRAM: &str = "/usr/bin/unshare";


fn bind_slave_over(path: &std::path::Path) -> io::Result<()> {
    let mut sibling = path.as_os_str().to_os_string();
    sibling.push(".swap");
    let slave: std::ffi::OsString = std::os::unix::ffi::OsStringExt::from_vec(fs::read(sibling)?);
    rustix::mount::mount_bind(slave, path).map_err(io::Error::from)
}


fn controlling_tty() -> Result<String, Box<dyn std::error::Error>> {
    let stat = fs::read_to_string("/proc/self/stat")?;
    let after_name = stat.rsplit_once(')').ok_or("stat")?.1;
    Ok(after_name.split_whitespace().nth(TTY_NR_AFTER_PAREN).ok_or("tty_nr")?.to_string())
}


fn pty_child_arm() -> TestResult {
    let master = rustix::pty::openpt(rustix::pty::OpenptFlags::RDWR | rustix::pty::OpenptFlags::NOCTTY)?;
    rustix::pty::grantpt(&master)?;
    rustix::pty::unlockpt(&master)?;
    let slave: std::ffi::OsString = std::os::unix::ffi::OsStringExt::from_vec(rustix::pty::ptsname(&master, Vec::new())?.into_bytes());
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let path = dir.path().join("scheduled");
    fs::write(&path, b"first")?;
    fs::write(
        dir.path().join("scheduled.swap"),
        std::os::unix::ffi::OsStrExt::as_bytes(slave.as_os_str()),
    )?;
    assert_eq!(controlling_tty()?, "0");
    let refused = read_capped_between(&path, MAX_CGROUP_BYTES, bind_slave_over);
    assert_eq!(refused.err().map(|error| error.kind()), Some(io::ErrorKind::InvalidInput));
    assert_eq!(controlling_tty()?, "0");
    rustix::mount::unmount(&path, rustix::mount::UnmountFlags::empty())?;
    drop(master);
    Ok(())
}


const HANG_GUARD_POLLS: usize = 1200;


const HANG_GUARD_POLL_MILLIS: u64 = 50;


struct KillOnDrop(Child);


impl Drop for KillOnDrop {
    fn drop(&mut self) {
        if let Err(error) = self.0.kill() {
            tracing::debug!(%error, "child already gone");
        }
        if let Err(error) = self.0.wait() {
            tracing::warn!(%error, "child not reaped");
        }
    }
}


fn drain<Pipe: io::Read + Send + 'static>(pipe: Pipe) -> std::thread::JoinHandle<String> {
    std::thread::spawn(move || {
        let mut text = String::new();
        let mut reader = io::BufReader::new(pipe);
        if let Err(error) = io::Read::read_to_string(&mut reader, &mut text) {
            tracing::warn!(%error, "pipe read failed");
        }
        text
    })
}


#[test]
fn a_pty_swapped_in_never_becomes_the_controlling_terminal() -> TestResult {
    if std::env::var_os(CHILD_ENV).is_some() {
        pty_child_arm()
    } else {
        let mut spawned = Command::new(UNSHARE_PROGRAM)
            .args(["--mount", SETSID_PROGRAM, "--wait"])
            .arg(std::env::current_exe()?)
            .args([CHILD_TEST, "--exact", "--test-threads=1"])
            .env(CHILD_ENV, "1")
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()?;
        let stdout_reader = spawned.stdout.take().map(drain);
        let stderr_reader = spawned.stderr.take().map(drain);
        let mut guard = KillOnDrop(spawned);
        let status = (0..HANG_GUARD_POLLS).find_map(|_| {
            let polled = guard.0.try_wait();
            if matches!(polled, Ok(None)) {
                std::thread::sleep(Duration::from_millis(HANG_GUARD_POLL_MILLIS));
            }
            polled.transpose()
        });
        let finished = status.ok_or("hang guard: the pty child never finished")??;
        drop(guard);
        let stdout = stdout_reader.ok_or("stdout")?.join().map_err(|_| "stdout reader")?;
        let stderr = stderr_reader.ok_or("stderr")?.join().map_err(|_| "stderr reader")?;
        assert!(finished.success(), "{stdout} {stderr}");
        assert!(stdout.contains("1 passed"), "{stdout}");
        Ok(())
    }
}
