use crate::types::TestResult;
use agent_command::desktop_claim::Grant;
use agent_linux::desktop_handoff::{
    chown_file, create_handoff, expire_handoff, expire_unread, finish_handoff, open_user_directory, read_first_line, read_session_line, stat_fd,
    valid_handoff_uid, write_handoff, write_handoff_with, write_lines, Expiry, Hooks, HANDOFF_NAME, MAX_HANDOFF_BYTES, PRODUCTION_HOOKS,
};
use agent_linux::error::HandoffError;
use rustix::fs::{chown, Uid};
use rustix::process::getuid;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::Path;


const SESSION: &str = "0123456789abcdef0123456789abcdef";


const OTHER_SESSION: &str = "fedcba9876543210fedcba9876543210";


const PASSWORD: &str = "00112233445566778899aabbccddeeff";


const TOKEN: &str = "Zm9vLWJhci1iYXo_dG9rZW4";


const OWNER_ONLY: u32 = 0o700;


const MODE_MASK: u32 = 0o7777;


const FILE_ONLY: u32 = 0o600;


const WORLD_READABLE: u32 = 0o755;


const READ_ONLY_DIR: u32 = 0o500;


const GROUP_WRITABLE: u32 = 0o770;


const STICKY: u32 = 0o1700;


const HANDOFF_WRITES: usize = 6;


const LONG_PATH: usize = 300;


const OVER_TOKEN: usize = 513;


const TOKEN_MAX: usize = 512;


struct Failing {
    good_writes: usize,
}


impl Write for Failing {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.good_writes == 0 {
            Err(io::Error::other("sink failed"))
        } else {
            self.good_writes -= 1;
            Ok(bytes.len())
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


fn grant(token: &str, password: &str) -> Grant {
    Grant {
        device_token: token.to_string().into(),
        password: password.to_string().into(),
    }
}


fn good() -> Grant {
    grant(TOKEN, PASSWORD)
}


fn user_uid() -> u32 {
    getuid().as_raw()
}


fn user_directory(root: &Path, uid: u32, mode: u32) -> TestResult {
    let path = root.join(uid.to_string());
    fs::create_dir(&path)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(mode))?;
    Ok(())
}


fn entry(root: &Path, uid: u32) -> std::path::PathBuf {
    root.join(uid.to_string()).join(HANDOFF_NAME)
}


fn ready() -> Result<(tempfile::TempDir, u32), Box<dyn std::error::Error>> {
    let root = tempfile::tempdir()?;
    let uid = user_uid();
    user_directory(root.path(), uid, OWNER_ONLY)?;
    Ok((root, uid))
}


fn with_chown(chown: agent_linux::types::ChownFn) -> Hooks {
    Hooks { chown, ..PRODUCTION_HOOKS }
}


fn failing_stat(_fd: std::os::fd::BorrowedFd<'_>) -> Result<rustix::fs::Stat, rustix::io::Errno> {
    Err(rustix::io::Errno::IO)
}


fn failing_unlink(_directory: &OwnedFd) -> Result<(), rustix::io::Errno> {
    Err(rustix::io::Errno::IO)
}


fn gone_unlink(_directory: &OwnedFd) -> Result<(), rustix::io::Errno> {
    Err(rustix::io::Errno::NOENT)
}


fn failing_read(_file: File) -> io::Result<Vec<u8>> {
    Err(io::Error::other("read failed"))
}


fn ok_chown(_file: &File, _uid: u32) -> Result<(), HandoffError> {
    Ok(())
}


fn failing_chown(_file: &File, _uid: u32) -> Result<(), HandoffError> {
    Err(HandoffError::Field)
}


fn empty_only_chown(file: &File, _uid: u32) -> Result<(), HandoffError> {
    if file.metadata()?.len() == 0 {
        Ok(())
    } else {
        Err(HandoffError::Field)
    }
}


#[test]
fn a_write_creates_the_three_line_file_owned_by_the_user_at_0600() -> TestResult {
    let (root, uid) = ready()?;
    write_handoff_with(root.path(), uid, SESSION, &good(), &PRODUCTION_HOOKS)?;
    let path = entry(root.path(), uid);
    let meta = fs::metadata(&path)?;
    assert_eq!(fs::read_to_string(&path)?, format!("{SESSION}\n{TOKEN}\n{PASSWORD}\n"));
    assert_eq!(meta.permissions().mode() & MODE_MASK, FILE_ONLY);
    assert_eq!(meta.uid(), uid);
    assert!(MAX_HANDOFF_BYTES >= meta.len() as usize);
    Ok(())
}


#[test]
fn a_second_write_is_busy_and_keeps_the_first_file() -> TestResult {
    let (root, uid) = ready()?;
    write_handoff_with(root.path(), uid, SESSION, &good(), &PRODUCTION_HOOKS)?;
    let second = write_handoff_with(root.path(), uid, OTHER_SESSION, &good(), &PRODUCTION_HOOKS);
    assert!(matches!(second, Err(HandoffError::Busy)));
    assert!(fs::read_to_string(entry(root.path(), uid))?.starts_with(SESSION));
    Ok(())
}


#[test]
fn a_planted_symlink_is_busy_and_nothing_is_written_through_it() -> TestResult {
    let (root, uid) = ready()?;
    let target = root.path().join("victim");
    fs::write(&target, "keep")?;
    symlink(&target, entry(root.path(), uid))?;
    assert!(matches!(
        write_handoff_with(root.path(), uid, SESSION, &good(), &PRODUCTION_HOOKS),
        Err(HandoffError::Busy)
    ));
    assert_eq!(fs::read_to_string(&target)?, "keep");
    Ok(())
}


#[test]
fn a_planted_file_or_dangling_symlink_is_busy() -> TestResult {
    let (root, uid) = ready()?;
    fs::write(entry(root.path(), uid), "planted")?;
    assert!(matches!(
        write_handoff_with(root.path(), uid, SESSION, &good(), &PRODUCTION_HOOKS),
        Err(HandoffError::Busy)
    ));
    assert_eq!(fs::read_to_string(entry(root.path(), uid))?, "planted");
    fs::remove_file(entry(root.path(), uid))?;
    symlink(root.path().join("absent"), entry(root.path(), uid))?;
    assert!(matches!(
        write_handoff_with(root.path(), uid, SESSION, &good(), &PRODUCTION_HOOKS),
        Err(HandoffError::Busy)
    ));
    assert!(!root.path().join("absent").exists());
    Ok(())
}


#[test]
fn the_directory_must_be_the_users_at_exactly_0700() -> TestResult {
    let root = tempfile::tempdir()?;
    let uid = user_uid();
    user_directory(root.path(), uid, WORLD_READABLE)?;
    assert!(matches!(
        write_handoff_with(root.path(), uid, SESSION, &good(), &with_chown(ok_chown)),
        Err(HandoffError::Directory)
    ));
    fs::set_permissions(root.path().join(uid.to_string()), fs::Permissions::from_mode(READ_ONLY_DIR))?;
    assert!(matches!(
        write_handoff_with(root.path(), uid, SESSION, &good(), &with_chown(ok_chown)),
        Err(HandoffError::Directory)
    ));
    fs::set_permissions(root.path().join(uid.to_string()), fs::Permissions::from_mode(GROUP_WRITABLE))?;
    assert!(matches!(
        write_handoff_with(root.path(), uid, SESSION, &good(), &with_chown(ok_chown)),
        Err(HandoffError::Directory)
    ));
    fs::set_permissions(root.path().join(uid.to_string()), fs::Permissions::from_mode(STICKY))?;
    assert!(matches!(
        write_handoff_with(root.path(), uid, SESSION, &good(), &with_chown(ok_chown)),
        Err(HandoffError::Directory)
    ));
    Ok(())
}


#[test]
fn a_directory_of_another_owner_is_refused() -> TestResult {
    let root = tempfile::tempdir()?;
    let other = user_uid() + 1;
    user_directory(root.path(), other, OWNER_ONLY)?;
    assert!(matches!(
        write_handoff_with(root.path(), other, SESSION, &good(), &with_chown(ok_chown)),
        Err(HandoffError::Directory)
    ));
    assert!(matches!(
        expire_unread(root.path(), other, SESSION, &PRODUCTION_HOOKS),
        Err(HandoffError::Directory)
    ));
    assert!(fs::read_dir(root.path().join(other.to_string()))?.next().is_none());
    Ok(())
}


#[test]
fn a_symlink_or_a_file_in_place_of_the_directory_is_refused_and_a_missing_one_is_no_session() -> TestResult {
    let root = tempfile::tempdir()?;
    let uid = user_uid();
    assert!(matches!(
        write_handoff_with(root.path(), uid, SESSION, &good(), &PRODUCTION_HOOKS),
        Err(HandoffError::NoSession)
    ));
    let real = root.path().join("real");
    fs::create_dir(&real)?;
    symlink(&real, root.path().join(uid.to_string()))?;
    assert!(matches!(
        write_handoff_with(root.path(), uid, SESSION, &good(), &with_chown(ok_chown)),
        Err(HandoffError::Directory)
    ));
    assert!(fs::read_dir(&real)?.next().is_none());
    fs::remove_file(root.path().join(uid.to_string()))?;
    fs::write(root.path().join(uid.to_string()), "x")?;
    assert!(matches!(
        write_handoff_with(root.path(), uid, SESSION, &good(), &with_chown(ok_chown)),
        Err(HandoffError::Directory)
    ));
    Ok(())
}


#[test]
fn another_open_error_on_the_directory_is_carried_as_an_errno() -> TestResult {
    let long = Path::new("/").join("a".repeat(LONG_PATH));
    assert!(matches!(open_user_directory(&long, user_uid(), stat_fd), Err(HandoffError::Errno(_))));
    Ok(())
}


#[test]
fn a_user_id_of_zero_or_the_no_change_value_is_refused_before_any_io() -> TestResult {
    let root = tempfile::tempdir()?;
    user_directory(root.path(), 0, OWNER_ONLY)?;
    for uid in [0, u32::MAX] {
        assert!(matches!(write_handoff(root.path(), uid, SESSION, &good()), Err(HandoffError::Uid)));
        assert!(matches!(expire_handoff(root.path(), uid, SESSION), Err(HandoffError::Uid)));
        assert!(!entry(root.path(), 0).exists());
    }
    assert!(valid_handoff_uid(1) && valid_handoff_uid(u32::MAX - 1));
    assert!(!valid_handoff_uid(0) && !valid_handoff_uid(u32::MAX));
    Ok(())
}


#[test]
fn a_field_outside_its_grammar_is_refused_before_the_file_exists() -> TestResult {
    let (root, uid) = ready()?;
    let long = "a".repeat(OVER_TOKEN);
    let cases = [
        (SESSION, good()),
        ("0123", good()),
        ("0123456789ABCDEF0123456789ABCDEF", good()),
        (SESSION, grant("tok\nen", PASSWORD)),
        (SESSION, grant("tok\0en", PASSWORD)),
        (SESSION, grant(&long, PASSWORD)),
        (SESSION, grant("a=b", PASSWORD)),
        (SESSION, grant("a+b", PASSWORD)),
        (SESSION, grant("", PASSWORD)),
        (SESSION, grant(TOKEN, "00112233445566778899aabbccddeef\n")),
        (SESSION, grant(TOKEN, "short")),
        (SESSION, grant(TOKEN, "00112233445566778899AABBCCDDEEFF")),
    ];
    let outcomes: Vec<bool> = cases
        .iter()
        .skip(1)
        .map(|(session, secret)| {
            matches!(
                write_handoff_with(root.path(), uid, session, secret, &PRODUCTION_HOOKS),
                Err(HandoffError::Field)
            )
        })
        .collect();
    assert!(outcomes.iter().all(|refused| *refused));
    assert!(!entry(root.path(), uid).exists());
    Ok(())
}


#[test]
fn a_failure_after_the_create_removes_the_file() -> TestResult {
    let (root, uid) = ready()?;
    assert!(matches!(
        write_handoff_with(root.path(), uid, SESSION, &good(), &with_chown(failing_chown)),
        Err(HandoffError::Field)
    ));
    assert!(!entry(root.path(), uid).exists());
    write_handoff_with(root.path(), uid, SESSION, &good(), &PRODUCTION_HOOKS)?;
    Ok(())
}


#[test]
fn the_owner_is_changed_before_the_first_byte_is_written() -> TestResult {
    let (root, uid) = ready()?;
    write_handoff_with(root.path(), uid, SESSION, &good(), &with_chown(empty_only_chown))?;
    assert_eq!(
        fs::read_to_string(entry(root.path(), uid))?.len(),
        MAX_HANDOFF_BYTES - TOKEN_MAX + TOKEN.len()
    );
    Ok(())
}


#[test]
fn a_write_failure_is_an_io_error_and_a_sync_failure_too() -> TestResult {
    for good_writes in 0..HANDOFF_WRITES {
        assert!(matches!(
            write_lines(&mut Failing { good_writes }, SESSION, &good()),
            Err(HandoffError::Io(_))
        ));
    }
    assert!(write_lines(&mut Failing { good_writes: HANDOFF_WRITES }, SESSION, &good()).is_ok());
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("readonly");
    fs::write(&path, "")?;
    let readonly = File::open(&path)?;
    assert!(matches!(
        finish_handoff(&readonly, 1, SESSION, &good(), ok_chown),
        Err(HandoffError::Io(_))
    ));
    let (read_end, write_end) = std::os::unix::net::UnixStream::pair()?;
    let pipe = File::from(OwnedFd::from(write_end));
    assert!(matches!(finish_handoff(&pipe, 1, SESSION, &good(), ok_chown), Err(HandoffError::Io(_))));
    drop(read_end);
    Ok(())
}


#[test]
fn the_real_chown_succeeds_on_self_and_refuses_the_no_change_value() -> TestResult {
    let dir = tempfile::tempdir()?;
    let file = File::create(dir.path().join("f"))?;
    chown_file(&file, user_uid())?;
    assert!(matches!(chown_file(&file, u32::MAX), Err(HandoffError::Uid)));
    Ok(())
}


#[test]
fn create_and_read_report_a_system_call_error_on_a_bad_directory_handle() -> TestResult {
    let dir = tempfile::tempdir()?;
    fs::write(dir.path().join("f"), "")?;
    let not_a_directory = OwnedFd::from(File::open(dir.path().join("f"))?);
    assert!(matches!(create_handoff(&not_a_directory), Err(HandoffError::Errno(_))));
    assert!(matches!(
        read_first_line(&not_a_directory, 1, &PRODUCTION_HOOKS),
        Err(HandoffError::Errno(_))
    ));
    Ok(())
}


#[test]
fn expiry_removes_the_file_of_the_same_session_only() -> TestResult {
    let (root, uid) = ready()?;
    assert_eq!(expire_unread(root.path(), uid, SESSION, &PRODUCTION_HOOKS)?, Expiry::Absent);
    write_handoff_with(root.path(), uid, SESSION, &good(), &PRODUCTION_HOOKS)?;
    assert_eq!(expire_unread(root.path(), uid, OTHER_SESSION, &PRODUCTION_HOOKS)?, Expiry::OtherSession);
    assert!(entry(root.path(), uid).exists());
    assert_eq!(expire_unread(root.path(), uid, SESSION, &PRODUCTION_HOOKS)?, Expiry::Removed);
    assert!(!entry(root.path(), uid).exists());
    Ok(())
}


#[test]
fn expiry_refuses_a_bad_session_id_and_a_short_file_is_another_session() -> TestResult {
    let (root, uid) = ready()?;
    assert!(matches!(
        expire_unread(root.path(), uid, "nope", &PRODUCTION_HOOKS),
        Err(HandoffError::Field)
    ));
    fs::write(entry(root.path(), uid), "ab")?;
    if getuid().as_raw() == 0 {
        chown(entry(root.path(), uid), Some(Uid::from_raw(uid)), None)?;
    }
    assert_eq!(expire_unread(root.path(), uid, SESSION, &PRODUCTION_HOOKS)?, Expiry::OtherSession);
    assert!(entry(root.path(), uid).exists());
    Ok(())
}


#[test]
fn expiry_never_follows_a_symlink_and_never_hangs_on_a_fifo() -> TestResult {
    let (root, uid) = ready()?;
    let target = root.path().join("victim");
    fs::write(&target, format!("{SESSION}\n"))?;
    symlink(&target, entry(root.path(), uid))?;
    assert!(matches!(
        expire_unread(root.path(), uid, SESSION, &PRODUCTION_HOOKS),
        Err(HandoffError::NotOurs)
    ));
    assert!(target.exists());
    fs::remove_file(entry(root.path(), uid))?;
    rustix::fs::mknodat(
        rustix::fs::CWD,
        entry(root.path(), uid),
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(FILE_ONLY),
        0,
    )?;
    assert!(matches!(
        expire_unread(root.path(), uid, SESSION, &PRODUCTION_HOOKS),
        Err(HandoffError::NotOurs)
    ));
    assert!(entry(root.path(), uid).exists());
    Ok(())
}


#[test]
fn expiry_refuses_a_hard_linked_file_and_a_directory() -> TestResult {
    let (root, uid) = ready()?;
    write_handoff_with(root.path(), uid, SESSION, &good(), &PRODUCTION_HOOKS)?;
    let extra = root.path().join("extra-link");
    fs::hard_link(entry(root.path(), uid), &extra)?;
    assert!(matches!(
        expire_unread(root.path(), uid, SESSION, &PRODUCTION_HOOKS),
        Err(HandoffError::NotOurs)
    ));
    assert!(entry(root.path(), uid).exists());
    fs::remove_file(entry(root.path(), uid))?;
    fs::create_dir(entry(root.path(), uid))?;
    assert!(matches!(
        expire_unread(root.path(), uid, SESSION, &PRODUCTION_HOOKS),
        Err(HandoffError::NotOurs)
    ));
    Ok(())
}


#[test]
fn expiry_refuses_a_file_of_another_owner() -> TestResult {
    if getuid().as_raw() == 0 {
        let (root, uid) = ready()?;
        write_handoff_with(root.path(), uid, SESSION, &good(), &PRODUCTION_HOOKS)?;
        fs::set_permissions(entry(root.path(), uid), fs::Permissions::from_mode(WORLD_READABLE))?;
        chown(entry(root.path(), uid), Some(Uid::from_raw(uid + 1)), None)?;
        assert!(matches!(
            expire_unread(root.path(), uid, SESSION, &PRODUCTION_HOOKS),
            Err(HandoffError::NotOurs)
        ));
    }
    Ok(())
}


#[test]
fn expiry_without_a_directory_is_no_session() -> TestResult {
    let root = tempfile::tempdir()?;
    assert!(matches!(
        expire_unread(root.path(), user_uid(), SESSION, &PRODUCTION_HOOKS),
        Err(HandoffError::NoSession)
    ));
    Ok(())
}


#[test]
fn no_error_or_input_debug_shows_a_secret() -> TestResult {
    let (root, uid) = ready()?;
    let secret = grant("MARKERTOKEN\n", "MARKERPASS");
    let error = write_handoff_with(root.path(), uid, SESSION, &secret, &PRODUCTION_HOOKS)
        .err()
        .ok_or("expected an error")?;
    let shown = format!("{error} {error:?}");
    assert!(!shown.contains("MARKER"));
    let planted = OpenOptions::new().write(true).create_new(true).open(entry(root.path(), uid))?;
    drop(planted);
    let busy = write_handoff_with(root.path(), uid, SESSION, &good(), &PRODUCTION_HOOKS)
        .err()
        .ok_or("expected busy")?;
    assert!(!format!("{busy} {busy:?}").contains(TOKEN));
    Ok(())
}


#[test]
fn the_public_functions_check_the_range_then_look_for_the_directory() -> TestResult {
    let root = tempfile::tempdir()?;
    assert!(matches!(write_handoff(root.path(), 1, SESSION, &good()), Err(HandoffError::NoSession)));
    assert!(matches!(expire_handoff(root.path(), 1, SESSION), Err(HandoffError::NoSession)));
    Ok(())
}


#[test]
fn a_failed_cleanup_does_not_hide_the_first_error() -> TestResult {
    let (root, uid) = ready()?;
    let hooks = Hooks {
        chown: failing_chown,
        unlink: failing_unlink,
        ..PRODUCTION_HOOKS
    };
    assert!(matches!(
        write_handoff_with(root.path(), uid, SESSION, &good(), &hooks),
        Err(HandoffError::Field)
    ));
    assert!(entry(root.path(), uid).exists());
    Ok(())
}


#[test]
fn a_failing_stat_is_an_errno_on_the_directory_and_on_the_entry() -> TestResult {
    let (root, uid) = ready()?;
    let hooks = Hooks {
        stat: failing_stat,
        ..PRODUCTION_HOOKS
    };
    assert!(matches!(
        write_handoff_with(root.path(), uid, SESSION, &good(), &hooks),
        Err(HandoffError::Errno(_))
    ));
    write_handoff_with(root.path(), uid, SESSION, &good(), &PRODUCTION_HOOKS)?;
    let directory = open_user_directory(root.path(), uid, stat_fd)?;
    assert!(matches!(read_first_line(&directory, uid, &hooks), Err(HandoffError::Errno(_))));
    Ok(())
}


#[test]
fn a_failing_read_or_unlink_is_an_error_and_a_vanished_entry_is_absent() -> TestResult {
    let (root, uid) = ready()?;
    write_handoff_with(root.path(), uid, SESSION, &good(), &PRODUCTION_HOOKS)?;
    let reading = Hooks {
        read: failing_read,
        ..PRODUCTION_HOOKS
    };
    assert!(matches!(expire_unread(root.path(), uid, SESSION, &reading), Err(HandoffError::Io(_))));
    let failing = Hooks {
        unlink: failing_unlink,
        ..PRODUCTION_HOOKS
    };
    assert!(matches!(expire_unread(root.path(), uid, SESSION, &failing), Err(HandoffError::Errno(_))));
    let gone = Hooks {
        unlink: gone_unlink,
        ..PRODUCTION_HOOKS
    };
    assert_eq!(expire_unread(root.path(), uid, SESSION, &gone)?, Expiry::Absent);
    assert!(entry(root.path(), uid).exists());
    Ok(())
}


#[test]
fn the_real_reader_and_chown_report_their_errors() -> TestResult {
    let dir = tempfile::tempdir()?;
    assert!(read_session_line(File::open(dir.path())?).is_err());
    let hostname = File::open("/proc/sys/kernel/hostname")?;
    assert!(matches!(chown_file(&hostname, 1), Err(HandoffError::Errno(_))));
    Ok(())
}


const MAPPED_UID: u32 = 1001;


const CHILD_ENV: &str = "AGENT_LINUX_RD3B_S4A_CHOWN_CHILD";


const CHILD_TEST: &str = "desktop_handoff::the_public_write_hands_the_file_to_another_uid";


const UNSHARE_PROGRAM: &str = "/usr/bin/unshare";


const HANG_GUARD_POLLS: usize = 1200;


const HANG_GUARD_POLL_MILLIS: u64 = 50;


struct KillOnDrop(std::process::Child);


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
        if let Err(error) = io::Read::read_to_string(&mut io::BufReader::new(pipe), &mut text) {
            tracing::warn!(%error, "pipe read failed");
        }
        text
    })
}


fn mapped_uid_child_arm() -> TestResult {
    let root = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    user_directory(root.path(), MAPPED_UID, OWNER_ONLY)?;
    chown(root.path().join(MAPPED_UID.to_string()), Some(Uid::from_raw(MAPPED_UID)), None)?;
    write_handoff(root.path(), MAPPED_UID, SESSION, &good())?;
    let meta = fs::metadata(entry(root.path(), MAPPED_UID))?;
    assert_eq!(meta.uid(), MAPPED_UID);
    assert_eq!(meta.permissions().mode() & MODE_MASK, FILE_ONLY);
    Ok(())
}


#[test]
fn the_public_write_hands_the_file_to_another_uid() -> TestResult {
    if std::env::var_os(CHILD_ENV).is_some() {
        mapped_uid_child_arm()
    } else {
        let mut spawned = std::process::Command::new(UNSHARE_PROGRAM)
            .args(["--user", "--map-users=all", "--map-groups=all"])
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
                std::thread::sleep(std::time::Duration::from_millis(HANG_GUARD_POLL_MILLIS));
            }
            polled.transpose()
        });
        let finished = status.ok_or("hang guard: the uid child never finished")??;
        drop(guard);
        let stdout = stdout_reader.ok_or("stdout")?.join().map_err(|_| "stdout reader")?;
        let stderr = stderr_reader.ok_or("stderr")?.join().map_err(|_| "stderr reader")?;
        assert!(finished.success(), "{stdout} {stderr}");
        assert!(stdout.contains("1 passed"), "{stdout}");
        Ok(())
    }
}
