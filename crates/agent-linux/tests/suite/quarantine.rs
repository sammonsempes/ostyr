use crate::support::scoped_logging;
use crate::types::TestResult;
use agent_channel::app::shared_log_audit;
use agent_linux::cursor::open_state_dir;
use agent_linux::model::StateDir;
use agent_linux::quarantine::{
    admit_directory, build_protected, cgroup_pids, check_filesystem, count_running, default_limits, discard, drops_entry, ensure_free_entry,
    entry_of, fault, identities, identity_of, judge_leaf, mapped_files, meta_text, no_step, open_directory, open_leaf, open_vault,
    production_quarantine_env, put_back, quarantine, quarantine_record, read_verified, remove_original, rename_fault, rollback, run_quarantine,
    settle_quarantine, split_path, stat_identity, store, sync_vault, vault_room, vault_trusted, walk, write_synced, Done, Fault, Protected,
    QuarantineEnv, QuarantineLimits, QuarantineTarget, Step, Stored, ALLOWED_FILESYSTEMS, MAX_CGROUP_PROCS_BYTES, WORD_CHANGED,
    WORD_CHANGED_NOT_RESTORED, WORD_COPIED_NOT_REMOVED, WORD_DIGEST, WORD_DISK_LOW, WORD_ENTRY_EXISTS, WORD_HARD_LINKED, WORD_INVALID, WORD_IO,
    WORD_MOUNT_POINT, WORD_NOT_DIRECTORY, WORD_NOT_REGULAR, WORD_NO_SUCH_FILE, WORD_OTHER_LINK, WORD_PROTECTED, WORD_PROTECTED_UNKNOWN,
    WORD_SIZE_CHANGED, WORD_STAGING_TAKEN, WORD_STORE_FULL, WORD_STORE_WRITE, WORD_SYMLINK, WORD_UNSUPPORTED_FS, WORD_VAULT_UNTRUSTED, WORD_WORKER,
};
use core_audit::log::open_file_log;
use core_audit::model::Outcome;
use core_config::types::SharedAuditFn;
use rustix::fs::{linkat, mknodat, openat, unlinkat, AtFlags, FileType, Mode, OFlags, CWD};
use rustix::io::Errno;
use sha2::{Digest, Sha256};
use std::fs::{self, File, Permissions};
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use tempfile::{Builder, TempDir};


const CONTENT: &[u8] = b"quarantine me";


const SEQUENCE: u64 = 7;


const PRIVATE_DIRECTORY: u32 = 0o700;


const OPEN_DIRECTORY: u32 = 0o755;


const PLAIN_FILE: u32 = 0o644;


const SETUID_FILE: u32 = 0o4755;


const PERMISSION_BITS: u32 = 0o7777;


const READ_ONLY: u32 = 0o400;


const OWNER_WRITE: u32 = 0o200;


const FOREIGN_OWNER: u32 = 65_534;


const TWO: usize = 2;


const THREE: usize = 3;


const PID_A: u32 = 77;


const PID_B: u32 = 78;


const PID_C: u32 = 56;


const PID_D: u32 = 55;


const ENTRY_TWELVE: u64 = 12;


const FIRST_PID: u32 = 12;


const SECOND_PID: u32 = 34;


const BAD_BYTES: [u8; 2] = [0xff, 0xfe];


const PROCFS_MAGIC: u64 = 0x9fa0;


const NINE: u64 = 9;


const FIVE: u64 = 5;


const SHORT_SIZE: u64 = 4;


const BIG_SIZE: u64 = 1_000;


const HUGE: u64 = u64::MAX;


const SLEEP_SECONDS: &str = "60";


const NAME_MAX_PLUS: usize = 300;


struct Rig {
    dir: TempDir,
    state: StateDir,
    env: QuarantineEnv,
    work: PathBuf,
}


struct Reaped(Child);


impl Drop for Reaped {
    fn drop(&mut self) {
        self.0.kill().inspect_err(|error| tracing::warn!(%error, "test child not killed")).ok();
        self.0.wait().inspect_err(|error| tracing::warn!(%error, "test child not reaped")).ok();
    }
}


fn test_limits() -> QuarantineLimits {
    QuarantineLimits {
        min_free_bytes: 0,
        ..default_limits()
    }
}


fn test_env(proc_root: PathBuf) -> QuarantineEnv {
    QuarantineEnv {
        pids: Vec::new(),
        proc_root,
        limits: test_limits(),
        ..production_quarantine_env(Vec::new(), None)
    }
}


fn rig() -> Result<Rig, Box<dyn std::error::Error>> {
    let dir = Builder::new().prefix("q-").tempdir()?;
    let state_dir = dir.path().join("state");
    fs::create_dir(&state_dir)?;
    fs::set_permissions(&state_dir, Permissions::from_mode(PRIVATE_DIRECTORY))?;
    let work = dir.path().join("work");
    fs::create_dir(&work)?;
    fs::set_permissions(&work, Permissions::from_mode(OPEN_DIRECTORY))?;
    let proc_root = dir.path().join("proc");
    fs::create_dir(&proc_root)?;
    let state = open_state_dir(&state_dir.join("cursor"))?;
    Ok(Rig {
        env: test_env(proc_root),
        dir,
        state,
        work,
    })
}


fn target_for(path: &Path, bytes: &[u8]) -> Result<QuarantineTarget, Box<dyn std::error::Error>> {
    Ok(QuarantineTarget {
        path: path.to_str().ok_or("path is not UTF-8")?.to_owned(),
        sha256: format!("{:x}", Sha256::digest(bytes)),
        size: bytes.len() as u64,
    })
}


fn put(rig: &Rig, name: &str, bytes: &[u8]) -> Result<(PathBuf, QuarantineTarget), Box<dyn std::error::Error>> {
    let path = rig.work.join(name);
    fs::write(&path, bytes)?;
    fs::set_permissions(&path, Permissions::from_mode(PLAIN_FILE))?;
    let target = target_for(&path, bytes)?;
    Ok((path, target))
}


fn word(result: Result<Done, Fault>) -> Option<&'static str> {
    result.err().map(|failed| failed.word)
}


fn vault_of(rig: &Rig) -> PathBuf {
    rig.dir.path().join("state").join("quarantine")
}


fn root_fd(path: &Path) -> Result<OwnedFd, Box<dyn std::error::Error>> {
    Ok(rustix::fs::open(path, OFlags::RDONLY | OFlags::DIRECTORY, Mode::empty())?)
}


fn swap_leaf(step: Step, parent: &OwnedFd, name: &str) {
    if step == Step::BeforeRename {
        unlinkat(parent, name, AtFlags::empty())
            .and_then(|()| openat(parent, name, OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL, Mode::RUSR))
            .inspect_err(|error| tracing::warn!(%error, "swap failed"))
            .ok();
    }
}


fn swap_and_occupy(step: Step, parent: &OwnedFd, name: &str) {
    swap_leaf(step, parent, name);
    if step == Step::AfterRename {
        openat(parent, "leaf", OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL, Mode::RUSR)
            .inspect_err(|error| tracing::warn!(%error, "occupy failed"))
            .ok();
    }
}


fn link_leaf(step: Step, parent: &OwnedFd, name: &str) {
    if step == Step::BeforeRename {
        linkat(parent, name, parent, "extra-link", AtFlags::empty())
            .inspect_err(|error| tracing::warn!(%error, "link failed"))
            .ok();
    }
}


fn tamper_leaf(step: Step, parent: &OwnedFd, name: &str) {
    if step == Step::AfterRead {
        openat(parent, name, OFlags::WRONLY | OFlags::TRUNC, Mode::empty())
            .map_err(io::Error::from)
            .and_then(|fd| write_synced(&File::from(fd), b"tampered after the read"))
            .inspect_err(|error| tracing::warn!(%error, "tamper failed"))
            .ok();
    }
}


fn remove_leaf(step: Step, parent: &OwnedFd, name: &str) {
    if step == Step::BeforeRename {
        unlinkat(parent, name, AtFlags::empty())
            .inspect_err(|error| tracing::warn!(%error, "remove failed"))
            .ok();
    }
}


fn remove_staged(step: Step, parent: &OwnedFd, name: &str) {
    if step == Step::AfterRename {
        unlinkat(parent, name, AtFlags::empty())
            .inspect_err(|error| tracing::warn!(%error, "remove staged failed"))
            .ok();
    }
}


fn failing_meta_write(file: &File, bytes: &[u8]) -> io::Result<()> {
    if file.metadata()?.mode() & OWNER_WRITE == 0 {
        write_synced(file, bytes)
    } else {
        Err(io::Error::from(io::ErrorKind::Other))
    }
}


fn failing_write(_file: &File, _bytes: &[u8]) -> io::Result<()> {
    Err(io::Error::from(io::ErrorKind::Other))
}


fn failing_sync(_directory: &OwnedFd) -> io::Result<()> {
    Err(io::Error::from(io::ErrorKind::Other))
}


#[test]
fn faults_keep_one_fixed_word_and_the_errno() -> TestResult {
    assert_eq!(Fault::from(Errno::NOENT).word, WORD_NO_SUCH_FILE);
    assert_eq!(Fault::from(Errno::EXIST).word, WORD_ENTRY_EXISTS);
    assert_eq!(Fault::from(Errno::NOSPC).word, WORD_IO);
    assert_eq!(Fault::from(Errno::NOSPC).errno, Some(Errno::NOSPC.raw_os_error()));
    assert_eq!(Fault::from(io::Error::from(io::ErrorKind::Other)), fault(WORD_IO));
    assert_eq!(
        Fault::from(io::Error::from_raw_os_error(Errno::NOENT.raw_os_error())).word,
        WORD_NO_SUCH_FILE
    );
    Ok(())
}


#[tokio::test]
async fn a_cancelled_blocking_task_is_the_worker_word() -> TestResult {
    let handle = tokio::spawn(std::future::pending::<()>());
    handle.abort();
    let joined = handle.await;
    assert_eq!(joined.map_err(Fault::from).err().map(|failed| failed.word), Some(WORD_WORKER));
    Ok(())
}


#[test]
fn the_helpers_write_sync_and_step() -> TestResult {
    let rig = rig()?;
    let file = File::create(rig.work.join("w"))?;
    write_synced(&file, CONTENT)?;
    assert_eq!(fs::read(rig.work.join("w"))?, CONTENT);
    let vault = root_fd(&rig.work)?;
    sync_vault(&vault)?;
    no_step(Step::BeforeRename, &vault, "x");
    let (read_end, _write_end) = std::io::pipe()?;
    assert!(sync_vault(&OwnedFd::from(read_end)).is_err());
    Ok(())
}


#[test]
fn the_environment_names_the_cgroup_procs_file_only_when_the_cgroup_is_known() -> TestResult {
    let known = production_quarantine_env(Vec::new(), Some("/system.slice/ostyr.service"));
    assert_eq!(
        known.cgroup_procs,
        Some(PathBuf::from("/sys/fs/cgroup/system.slice/ostyr.service/cgroup.procs"))
    );
    assert!(known.pids.contains(&std::process::id()));
    assert_eq!(production_quarantine_env(Vec::new(), None).cgroup_procs, None);
    Ok(())
}


#[test]
fn identities_skip_a_missing_path_and_refuse_any_other_failure() -> TestResult {
    let rig = rig()?;
    let (path, _target) = put(&rig, "f", CONTENT)?;
    let looped = rig.work.join("loop");
    symlink(&looped, &looped)?;
    assert!(stat_identity(&path)?.is_some());
    assert_eq!(stat_identity(&rig.work.join("absent"))?, None);
    assert_eq!(stat_identity(&looped).err().map(|failed| failed.word), Some(WORD_PROTECTED_UNKNOWN));
    assert_eq!(identities(&[path.clone(), rig.work.join("absent")])?.len(), 1);
    assert!(identities(&[looped]).is_err());
    Ok(())
}


#[test]
fn mapped_files_are_the_targets_of_the_map_files_entries() -> TestResult {
    let rig = rig()?;
    let (path, _target) = put(&rig, "lib", CONTENT)?;
    let maps = rig.env.proc_root.join(PID_A.to_string()).join("map_files");
    fs::create_dir_all(&maps)?;
    symlink(&path, maps.join("a-b"))?;
    symlink(&path, maps.join("c-d"))?;
    assert_eq!(mapped_files(&rig.env.proc_root, PID_A, THREE)?.len(), TWO);
    assert_eq!(
        mapped_files(&rig.env.proc_root, PID_A, 1).err().map(|failed| failed.word),
        Some(WORD_PROTECTED_UNKNOWN)
    );
    assert_eq!(mapped_files(&rig.env.proc_root, NINE as u32, THREE)?, Vec::new());
    fs::create_dir_all(rig.env.proc_root.join(PID_B.to_string()))?;
    fs::write(rig.env.proc_root.join(PID_B.to_string()).join("map_files"), b"")?;
    assert_eq!(
        mapped_files(&rig.env.proc_root, PID_B, THREE).err().map(|failed| failed.word),
        Some(WORD_PROTECTED_UNKNOWN)
    );
    Ok(())
}


#[test]
fn the_cgroup_pids_are_read_under_a_cap_and_a_bad_file_fails_closed() -> TestResult {
    let rig = rig()?;
    let procs = rig.work.join("cgroup.procs");
    let mut env = rig.env.clone();
    assert_eq!(cgroup_pids(&env)?, Vec::<u32>::new());
    env.cgroup_procs = Some(procs.clone());
    assert_eq!(cgroup_pids(&env).err().map(|failed| failed.word), Some(WORD_PROTECTED_UNKNOWN));
    fs::write(&procs, "12\n34\n")?;
    assert_eq!(cgroup_pids(&env)?, vec![FIRST_PID, SECOND_PID]);
    fs::write(&procs, "12\nnot a pid\n")?;
    assert_eq!(cgroup_pids(&env).err().map(|failed| failed.word), Some(WORD_PROTECTED_UNKNOWN));
    fs::write(&procs, "1\n".repeat(MAX_CGROUP_PROCS_BYTES as usize))?;
    assert_eq!(cgroup_pids(&env).err().map(|failed| failed.word), Some(WORD_PROTECTED_UNKNOWN));
    Ok(())
}


#[test]
fn the_protected_set_holds_the_state_directory_the_files_and_the_mappings_and_is_capped() -> TestResult {
    let rig = rig()?;
    let (path, _target) = put(&rig, "keep", CONTENT)?;
    let (lib, _lib_target) = put(&rig, "lib", CONTENT)?;
    let maps = rig.env.proc_root.join(PID_D.to_string()).join("map_files");
    fs::create_dir_all(&maps)?;
    symlink(&lib, maps.join("a-b"))?;
    let procs = rig.work.join("cgroup.procs");
    fs::write(&procs, "55\n")?;
    let mut env = rig.env.clone();
    env.files = vec![path.clone()];
    env.directories = vec![rig.work.clone(), rig.work.join("absent")];
    env.pids = vec![PID_C];
    env.cgroup_procs = Some(procs);
    let found = build_protected(&env, &rig.state)?;
    assert_eq!(found.files.len(), TWO);
    assert_eq!(found.directories.len(), TWO);
    env.limits.max_processes = 1;
    assert_eq!(
        build_protected(&env, &rig.state).err().map(|failed| failed.word),
        Some(WORD_PROTECTED_UNKNOWN)
    );
    env.limits.max_processes = THREE;
    env.limits.max_mappings = 0;
    assert_eq!(
        build_protected(&env, &rig.state).err().map(|failed| failed.word),
        Some(WORD_PROTECTED_UNKNOWN)
    );
    Ok(())
}


#[test]
fn only_an_allowed_filesystem_is_touched_and_the_refusal_names_the_magic() -> TestResult {
    let rig = rig()?;
    let allowed = File::open(&rig.work)?;
    check_filesystem(&allowed)?;
    let procfs = File::open("/proc/self")?;
    let refused = check_filesystem(&procfs).err();
    assert_eq!(refused.map(|failed| failed.word), Some(WORD_UNSUPPORTED_FS));
    assert!(refused
        .and_then(|failed| failed.magic)
        .is_some_and(|magic| !ALLOWED_FILESYSTEMS.contains(&magic)));
    let (path, target) = (
        PathBuf::from("/proc/version"),
        QuarantineTarget {
            path: "/proc/version".to_owned(),
            sha256: format!("{:x}", Sha256::digest(CONTENT)),
            size: SHORT_SIZE,
        },
    );
    assert!(path.exists());
    assert_eq!(word(quarantine(&rig.env, &rig.state, &target)), Some(WORD_UNSUPPORTED_FS));
    Ok(())
}


#[test]
fn the_walk_refuses_a_link_a_file_and_a_missing_directory_and_a_protected_one() -> TestResult {
    let rig = rig()?;
    let (_path, _target) = put(&rig, "file", CONTENT)?;
    let real = rig.work.join("real");
    fs::create_dir(&real)?;
    symlink(&real, rig.work.join("link"))?;
    let work = rig.work.to_str().ok_or("path")?.to_owned();
    let through = |component: &str| -> Result<Option<&'static str>, Box<dyn std::error::Error>> {
        let parts: Vec<&str> = work.trim_start_matches('/').split('/').chain(std::iter::once(component)).collect();
        Ok(walk(&parts, &[]).err().map(|failed| failed.word))
    };
    assert_eq!(through("link")?, Some(WORD_SYMLINK));
    assert_eq!(through("file")?, Some(WORD_NOT_DIRECTORY));
    assert_eq!(through("absent")?, Some(WORD_NO_SUCH_FILE));
    assert!(through(&"x".repeat(NAME_MAX_PLUS))?.is_some());
    assert_eq!(through("real")?, None);
    let protected = vec![identity_of(&rustix::fs::fstat(&File::open(&real)?)?)];
    let parts: Vec<&str> = work.trim_start_matches('/').split('/').chain(std::iter::once("real")).collect();
    assert_eq!(walk(&parts, &protected).err().map(|failed| failed.word), Some(WORD_PROTECTED));
    let root = root_fd(Path::new("/"))?;
    assert!(open_directory(&root, "etc").is_ok());
    assert_eq!(
        admit_directory(root_fd(&real)?, &protected).err().map(|failed| failed.word),
        Some(WORD_PROTECTED)
    );
    Ok(())
}


#[test]
fn a_path_splits_into_directories_and_a_leaf() -> TestResult {
    assert_eq!(split_path("/a/b/c")?, (vec!["a", "b"], "c"));
    assert_eq!(split_path("/c")?, (Vec::<&str>::new(), "c"));
    Ok(())
}


#[test]
fn the_leaf_is_judged_on_its_handle() -> TestResult {
    let rig = rig()?;
    let (path, _target) = put(&rig, "leaf", CONTENT)?;
    let parent = root_fd(&rig.work)?;
    let size = CONTENT.len() as u64;
    let parent_device = rustix::fs::fstat(&parent)?.st_dev;
    let (handle, stat) = open_leaf(&parent, "leaf", parent_device, size, &[])?;
    assert_eq!(rustix::fs::fstat(&handle)?.st_ino, stat.st_ino);
    let id = identity_of(&stat);
    assert_eq!(
        open_leaf(&parent, "leaf", parent_device, size, &[id]).err().map(|failed| failed.word),
        Some(WORD_PROTECTED)
    );
    assert_eq!(
        judge_leaf(&stat, size, parent_device + 1, &[]).err().map(|failed| failed.word),
        Some(WORD_MOUNT_POINT)
    );
    assert_eq!(
        judge_leaf(&stat, size + 1, parent_device, &[]).err().map(|failed| failed.word),
        Some(WORD_SIZE_CHANGED)
    );
    fs::hard_link(&path, rig.work.join("second"))?;
    assert_eq!(
        open_leaf(&parent, "leaf", parent_device, size, &[]).err().map(|failed| failed.word),
        Some(WORD_HARD_LINKED)
    );
    symlink(&path, rig.work.join("symlink"))?;
    assert_eq!(
        open_leaf(&parent, "symlink", parent_device, size, &[]).err().map(|failed| failed.word),
        Some(WORD_SYMLINK)
    );
    mknodat(CWD, rig.work.join("fifo"), FileType::Fifo, Mode::RUSR | Mode::WUSR, 0)?;
    assert_eq!(
        open_leaf(&parent, "fifo", parent_device, size, &[]).err().map(|failed| failed.word),
        Some(WORD_NOT_REGULAR)
    );
    assert_eq!(
        open_leaf(&parent, "absent", parent_device, size, &[]).err().map(|failed| failed.word),
        Some(WORD_NO_SUCH_FILE)
    );
    Ok(())
}


#[test]
fn the_read_keeps_exactly_the_bytes_whose_digest_was_signed() -> TestResult {
    let rig = rig()?;
    let (path, target) = put(&rig, "r", CONTENT)?;
    assert_eq!(read_verified(&File::open(&path)?, &target)?, CONTENT);
    let longer = QuarantineTarget {
        size: target.size - 1,
        ..target.clone()
    };
    assert_eq!(
        read_verified(&File::open(&path)?, &longer).err().map(|failed| failed.word),
        Some(WORD_SIZE_CHANGED)
    );
    let shorter = QuarantineTarget {
        size: target.size + 1,
        ..target.clone()
    };
    assert_eq!(
        read_verified(&File::open(&path)?, &shorter).err().map(|failed| failed.word),
        Some(WORD_SIZE_CHANGED)
    );
    let other = QuarantineTarget {
        sha256: format!("{:x}", Sha256::digest(b"other")),
        ..target
    };
    assert_eq!(
        read_verified(&File::open(&path)?, &other).err().map(|failed| failed.word),
        Some(WORD_DIGEST)
    );
    Ok(())
}


#[test]
fn the_record_and_the_entry_names_follow_a_fixed_grammar() -> TestResult {
    let rig = rig()?;
    let (path, target) = put(&rig, "m", CONTENT)?;
    let stat = rustix::fs::fstat(&File::open(&path)?)?;
    let parent = rustix::fs::fstat(&File::open(&rig.work)?)?;
    let text = meta_text(&target, &stat, &parent, SEQUENCE as i64);
    assert!(text.starts_with("ostyr-quarantine-v1\nsize=13\nsha256="));
    assert!(text.contains("\nmode=100644\n"));
    assert!(text.contains("\ntime=7\n"));
    assert!(text.ends_with(&format!("\npath={}\n", target.path)));
    assert_eq!(entry_of(b"12.bin"), Some(ENTRY_TWELVE));
    assert_eq!(entry_of(b"12.meta"), Some(ENTRY_TWELVE));
    assert_eq!(entry_of(b"12.tmp"), None);
    assert_eq!(entry_of(b"x.bin"), None);
    assert_eq!(entry_of(b"nodot"), None);
    assert_eq!(entry_of(&BAD_BYTES), None);
    Ok(())
}


#[test]
fn the_vault_is_created_private_and_refused_when_open_or_foreign() -> TestResult {
    let rig = rig()?;
    open_vault(&rig.state)?;
    assert_eq!(fs::metadata(vault_of(&rig))?.permissions().mode() & PERMISSION_BITS, PRIVATE_DIRECTORY);
    open_vault(&rig.state)?;
    fs::set_permissions(vault_of(&rig), Permissions::from_mode(OPEN_DIRECTORY))?;
    assert_eq!(open_vault(&rig.state).err().map(|failed| failed.word), Some(WORD_VAULT_UNTRUSTED));
    std::os::unix::fs::chown(vault_of(&rig), Some(FOREIGN_OWNER), None)?;
    assert_eq!(open_vault(&rig.state).err().map(|failed| failed.word), Some(WORD_VAULT_UNTRUSTED));
    assert!(vault_trusted(0, 0, PRIVATE_DIRECTORY));
    assert!(!vault_trusted(FOREIGN_OWNER, 0, PRIVATE_DIRECTORY));
    assert!(!vault_trusted(0, 0, OPEN_DIRECTORY));
    Ok(())
}


#[test]
fn a_state_directory_that_is_gone_cannot_hold_a_vault() -> TestResult {
    let rig = rig()?;
    fs::remove_dir(rig.dir.path().join("state"))?;
    assert_eq!(open_vault(&rig.state).err().map(|failed| failed.word), Some(WORD_NO_SUCH_FILE));
    Ok(())
}


#[test]
fn the_vault_room_counts_every_name_the_bytes_and_the_free_space() -> TestResult {
    let rig = rig()?;
    let vault = open_vault(&rig.state)?;
    let limits = QuarantineLimits {
        max_entries: THREE,
        max_total_bytes: BIG_SIZE,
        ..test_limits()
    };
    assert_eq!(vault_room(&vault, &limits, 1)?.entry, 1);
    fs::write(vault_of(&rig).join("4.bin"), CONTENT)?;
    fs::write(vault_of(&rig).join("4.meta"), CONTENT)?;
    assert_eq!(vault_room(&vault, &limits, 1)?.entry, FIVE);
    assert_eq!(
        vault_room(&vault, &limits, BIG_SIZE).err().map(|failed| failed.word),
        Some(WORD_STORE_FULL)
    );
    let hungry = QuarantineLimits {
        min_free_bytes: HUGE,
        ..limits
    };
    assert_eq!(vault_room(&vault, &hungry, 1).err().map(|failed| failed.word), Some(WORD_DISK_LOW));
    fs::write(vault_of(&rig).join("5.bin"), CONTENT)?;
    fs::write(vault_of(&rig).join("6.bin"), CONTENT)?;
    assert_eq!(vault_room(&vault, &limits, 1).err().map(|failed| failed.word), Some(WORD_STORE_FULL));
    Ok(())
}


#[test]
fn orphan_names_count_against_the_name_budget() -> TestResult {
    let rig = rig()?;
    let vault = open_vault(&rig.state)?;
    let limits = QuarantineLimits {
        max_entries: 1,
        ..test_limits()
    };
    (0..THREE + TWO).try_for_each(|index| fs::write(vault_of(&rig).join(format!("orphan-{index}")), b""))?;
    assert_eq!(vault_room(&vault, &limits, 1).err().map(|failed| failed.word), Some(WORD_STORE_FULL));
    Ok(())
}


#[test]
fn the_last_entry_number_is_never_wrapped() -> TestResult {
    let rig = rig()?;
    let vault = open_vault(&rig.state)?;
    fs::write(vault_of(&rig).join(format!("{HUGE}.bin")), b"")?;
    assert_eq!(
        vault_room(&vault, &test_limits(), 1).err().map(|failed| failed.word),
        Some(WORD_STORE_FULL)
    );
    Ok(())
}


#[test]
fn a_taken_entry_number_is_refused_before_anything_is_opened() -> TestResult {
    let rig = rig()?;
    let vault = open_vault(&rig.state)?;
    ensure_free_entry(&vault, 1)?;
    fs::write(vault_of(&rig).join("1.meta"), b"")?;
    assert_eq!(ensure_free_entry(&vault, 1).err().map(|failed| failed.word), Some(WORD_ENTRY_EXISTS));
    fs::remove_file(vault_of(&rig).join("1.meta"))?;
    symlink("/nowhere", vault_of(&rig).join("1.bin"))?;
    assert_eq!(ensure_free_entry(&vault, 1).err().map(|failed| failed.word), Some(WORD_ENTRY_EXISTS));
    Ok(())
}


#[test]
fn the_store_writes_both_files_with_their_modes_and_rolls_back_a_failed_write() -> TestResult {
    let rig = rig()?;
    let vault = open_vault(&rig.state)?;
    let stored = store(&rig.env, &vault, 1, CONTENT, "meta text")?;
    assert_eq!(stored.entry, 1);
    assert_eq!(fs::read(vault_of(&rig).join("1.bin"))?, CONTENT);
    assert_eq!(fs::read(vault_of(&rig).join("1.meta"))?, b"meta text");
    assert_eq!(
        fs::metadata(vault_of(&rig).join("1.bin"))?.permissions().mode() & PERMISSION_BITS,
        READ_ONLY
    );
    assert_eq!(
        store(&rig.env, &vault, 1, CONTENT, "x").err().map(|failed| failed.word),
        Some(WORD_ENTRY_EXISTS)
    );
    rollback(&vault, &stored)?;
    assert!(!vault_of(&rig).join("1.bin").exists());
    assert!(!vault_of(&rig).join("1.meta").exists());
    let broken = QuarantineEnv {
        write: failing_write,
        ..rig.env.clone()
    };
    assert_eq!(
        store(&broken, &vault, 1, CONTENT, "x").err().map(|failed| failed.word),
        Some(WORD_STORE_WRITE)
    );
    assert!(!vault_of(&rig).join("1.bin").exists());
    let meta_broken = QuarantineEnv {
        write: failing_meta_write,
        ..rig.env.clone()
    };
    assert_eq!(
        store(&meta_broken, &vault, 1, CONTENT, "x").err().map(|failed| failed.word),
        Some(WORD_STORE_WRITE)
    );
    assert!(!vault_of(&rig).join("1.bin").exists());
    assert!(!vault_of(&rig).join("1.meta").exists());
    let unsynced = QuarantineEnv {
        sync_dir: failing_sync,
        ..rig.env.clone()
    };
    assert_eq!(
        store(&unsynced, &vault, 1, CONTENT, "x").err().map(|failed| failed.word),
        Some(WORD_STORE_WRITE)
    );
    assert!(!vault_of(&rig).join("1.meta").exists());
    Ok(())
}


#[test]
fn a_discard_removes_only_the_file_this_order_created() -> TestResult {
    let rig = rig()?;
    let vault = open_vault(&rig.state)?;
    fs::write(vault_of(&rig).join("a"), b"1")?;
    let created = identity_of(&rustix::fs::fstat(&File::open(vault_of(&rig).join("a"))?)?);
    fs::write(vault_of(&rig).join("b"), b"2")?;
    fs::remove_file(vault_of(&rig).join("a"))?;
    fs::rename(vault_of(&rig).join("b"), vault_of(&rig).join("a"))?;
    discard(&vault, "a", created)?;
    assert!(vault_of(&rig).join("a").exists());
    let current = identity_of(&rustix::fs::fstat(&File::open(vault_of(&rig).join("a"))?)?);
    discard(&vault, "a", current)?;
    assert!(!vault_of(&rig).join("a").exists());
    assert_eq!(discard(&vault, "a", current).err().map(|failed| failed.word), Some(WORD_NO_SUCH_FILE));
    let stored = Stored {
        entry: 1,
        bin: current,
        meta: current,
    };
    assert!(rollback(&vault, &stored).is_err());
    Ok(())
}


#[test]
fn the_rename_errors_map_to_fixed_words() -> TestResult {
    assert_eq!(rename_fault(Errno::EXIST).word, WORD_STAGING_TAKEN);
    assert_eq!(rename_fault(Errno::BUSY).word, WORD_MOUNT_POINT);
    let other = rename_fault(Errno::ROFS);
    assert_eq!((other.word, other.errno), (WORD_COPIED_NOT_REMOVED, Some(Errno::ROFS.raw_os_error())));
    assert!(drops_entry(WORD_STAGING_TAKEN) && drops_entry(WORD_MOUNT_POINT) && drops_entry(WORD_CHANGED));
    assert!(!drops_entry(WORD_COPIED_NOT_REMOVED) && !drops_entry(WORD_OTHER_LINK) && !drops_entry(WORD_CHANGED_NOT_RESTORED));
    Ok(())
}


#[test]
fn a_file_put_back_never_replaces_another() -> TestResult {
    let rig = rig()?;
    fs::write(rig.work.join("staged"), b"s")?;
    let parent = root_fd(&rig.work)?;
    assert_eq!(put_back(&parent, "staged", "name").err().map(|failed| failed.word), Some(WORD_CHANGED));
    assert!(rig.work.join("name").exists());
    fs::write(rig.work.join("staged"), b"s2")?;
    assert_eq!(
        put_back(&parent, "staged", "name").err().map(|failed| failed.word),
        Some(WORD_CHANGED_NOT_RESTORED)
    );
    assert_eq!(fs::read(rig.work.join("name"))?, b"s");
    Ok(())
}


#[test]
fn a_quarantine_moves_exactly_the_file_into_the_vault() -> TestResult {
    let rig = rig()?;
    let (path, target) = put(&rig, "evil", CONTENT)?;
    fs::set_permissions(&path, Permissions::from_mode(SETUID_FILE))?;
    let done = quarantine(&rig.env, &rig.state, &target).map_err(|failed| failed.word)?;
    assert_eq!((done.entry, done.still_running), (1, 0));
    assert!(!path.exists());
    assert!(!rig.work.join(".ostyr-q-1").exists());
    assert_eq!(fs::read(vault_of(&rig).join("1.bin"))?, CONTENT);
    assert_eq!(
        fs::metadata(vault_of(&rig).join("1.bin"))?.permissions().mode() & PERMISSION_BITS,
        READ_ONLY
    );
    let meta = fs::read_to_string(vault_of(&rig).join("1.meta"))?;
    assert!(meta.contains("\nmode=104755\n"));
    assert!(meta.contains(&format!("\nsha256={}\n", target.sha256)));
    assert!(meta.ends_with(&format!("\npath={}\n", target.path)));
    let (_second, second_target) = put(&rig, "evil2", b"two")?;
    assert_eq!(
        quarantine(&rig.env, &rig.state, &second_target).map_err(|failed| failed.word)?.entry,
        TWO as u64
    );
    Ok(())
}


#[test]
fn a_request_that_is_not_valid_is_refused_before_any_io() -> TestResult {
    let rig = rig()?;
    let (path, target) = put(&rig, "keep", CONTENT)?;
    let bad = QuarantineTarget {
        sha256: "XYZ".to_owned(),
        ..target
    };
    assert_eq!(word(quarantine(&rig.env, &rig.state, &bad)), Some(WORD_INVALID));
    assert!(path.exists());
    assert!(!vault_of(&rig).exists());
    Ok(())
}


#[test]
fn every_refusal_leaves_the_original_and_the_vault_untouched() -> TestResult {
    let rig = rig()?;
    let (path, target) = put(&rig, "keep", CONTENT)?;
    let wrong_digest = QuarantineTarget {
        sha256: format!("{:x}", Sha256::digest(b"0123456789abc")),
        ..target.clone()
    };
    assert_eq!(word(quarantine(&rig.env, &rig.state, &wrong_digest)), Some(WORD_DIGEST));
    let wrong_size = QuarantineTarget {
        size: target.size + 1,
        ..target.clone()
    };
    assert_eq!(word(quarantine(&rig.env, &rig.state, &wrong_size)), Some(WORD_SIZE_CHANGED));
    let mut protected = rig.env.clone();
    protected.files = vec![path.clone()];
    assert_eq!(word(quarantine(&protected, &rig.state, &target)), Some(WORD_PROTECTED));
    let mut crossing = rig.env.clone();
    crossing.directories = vec![rig.work.clone()];
    assert_eq!(word(quarantine(&crossing, &rig.state, &target)), Some(WORD_PROTECTED));
    let mut state_dir = rig.env.clone();
    state_dir.directories = Vec::new();
    let inside = rig.dir.path().join("state").join("inside");
    fs::write(&inside, CONTENT)?;
    let inside_target = target_for(&inside, CONTENT)?;
    assert_eq!(word(quarantine(&state_dir, &rig.state, &inside_target)), Some(WORD_PROTECTED));
    fs::hard_link(&path, rig.work.join("alias"))?;
    assert_eq!(word(quarantine(&rig.env, &rig.state, &target)), Some(WORD_HARD_LINKED));
    fs::remove_file(rig.work.join("alias"))?;
    mknodat(CWD, rig.work.join("fifo"), FileType::Fifo, Mode::RUSR | Mode::WUSR, 0)?;
    let fifo = QuarantineTarget {
        path: rig.work.join("fifo").to_str().ok_or("path")?.to_owned(),
        ..target.clone()
    };
    assert_eq!(word(quarantine(&rig.env, &rig.state, &fifo)), Some(WORD_NOT_REGULAR));
    let missing = QuarantineTarget {
        path: rig.work.join("missing").to_str().ok_or("path")?.to_owned(),
        ..target.clone()
    };
    assert_eq!(word(quarantine(&rig.env, &rig.state, &missing)), Some(WORD_NO_SUCH_FILE));
    assert!(path.exists());
    let leftovers: Vec<_> = fs::read_dir(vault_of(&rig))?.collect();
    assert!(leftovers.is_empty());
    Ok(())
}


#[test]
fn a_link_in_the_middle_of_the_path_is_refused() -> TestResult {
    let rig = rig()?;
    let real = rig.work.join("real");
    fs::create_dir(&real)?;
    fs::write(real.join("f"), CONTENT)?;
    symlink(&real, rig.work.join("link"))?;
    let through = target_for(&rig.work.join("link").join("f"), CONTENT)?;
    assert_eq!(word(quarantine(&rig.env, &rig.state, &through)), Some(WORD_SYMLINK));
    assert!(real.join("f").exists());
    Ok(())
}


#[test]
fn a_file_swapped_after_the_read_is_put_back_and_the_entry_removed() -> TestResult {
    let rig = rig()?;
    let (path, target) = put(&rig, "leaf", CONTENT)?;
    let mut env = rig.env.clone();
    env.step = swap_leaf;
    assert_eq!(word(quarantine(&env, &rig.state, &target)), Some(WORD_CHANGED));
    assert!(path.exists());
    assert_eq!(fs::read(&path)?, b"");
    assert!(fs::read_dir(vault_of(&rig))?.next().is_none());
    assert!(!rig.work.join(".ostyr-q-1").exists());
    Ok(())
}


#[test]
fn a_swapped_file_that_cannot_be_put_back_keeps_the_entry() -> TestResult {
    let rig = rig()?;
    let (_path, target) = put(&rig, "leaf", CONTENT)?;
    let mut env = rig.env.clone();
    env.step = swap_and_occupy;
    let failed = quarantine(&env, &rig.state, &target).err();
    assert_eq!(failed.map(|found| found.word), Some(WORD_CHANGED_NOT_RESTORED));
    assert_eq!(failed.and_then(|found| found.entry), Some(1));
    assert!(vault_of(&rig).join("1.bin").exists());
    Ok(())
}


#[test]
fn a_link_added_after_the_open_is_reported_and_the_entry_kept() -> TestResult {
    let rig = rig()?;
    let (_path, target) = put(&rig, "leaf", CONTENT)?;
    let mut env = rig.env.clone();
    env.step = link_leaf;
    let failed = quarantine(&env, &rig.state, &target).err();
    assert_eq!(failed.map(|found| found.word), Some(WORD_OTHER_LINK));
    assert_eq!(failed.and_then(|found| found.entry), Some(1));
    assert!(vault_of(&rig).join("1.bin").exists());
    assert!(rig.work.join("extra-link").exists());
    Ok(())
}


#[test]
fn a_pre_created_staging_name_refuses_and_removes_the_entry() -> TestResult {
    let rig = rig()?;
    let (path, target) = put(&rig, "leaf", CONTENT)?;
    fs::create_dir(rig.work.join(".ostyr-q-1"))?;
    assert_eq!(word(quarantine(&rig.env, &rig.state, &target)), Some(WORD_STAGING_TAKEN));
    assert!(path.exists());
    assert!(fs::read_dir(vault_of(&rig))?.next().is_none());
    Ok(())
}


#[test]
fn a_file_that_vanishes_before_the_rename_keeps_the_entry_with_the_errno() -> TestResult {
    let rig = rig()?;
    let (_path, target) = put(&rig, "leaf", CONTENT)?;
    let mut env = rig.env.clone();
    env.step = remove_leaf;
    let failed = quarantine(&env, &rig.state, &target).err();
    assert_eq!(failed.map(|found| found.word), Some(WORD_COPIED_NOT_REMOVED));
    assert_eq!(failed.and_then(|found| found.errno), Some(Errno::NOENT.raw_os_error()));
    assert_eq!(failed.and_then(|found| found.entry), Some(1));
    Ok(())
}


#[test]
fn a_staged_name_that_vanishes_is_a_loud_failure_with_the_entry_kept() -> TestResult {
    let rig = rig()?;
    let (_path, target) = put(&rig, "leaf", CONTENT)?;
    let mut env = rig.env.clone();
    env.step = remove_staged;
    let failed = quarantine(&env, &rig.state, &target).err();
    assert_eq!(failed.map(|found| found.word), Some(WORD_NO_SUCH_FILE));
    assert_eq!(failed.and_then(|found| found.entry), Some(1));
    Ok(())
}


#[test]
fn a_vault_that_is_open_to_others_refuses_the_order() -> TestResult {
    let rig = rig()?;
    let (path, target) = put(&rig, "leaf", CONTENT)?;
    open_vault(&rig.state)?;
    fs::set_permissions(vault_of(&rig), Permissions::from_mode(OPEN_DIRECTORY))?;
    assert_eq!(word(quarantine(&rig.env, &rig.state, &target)), Some(WORD_VAULT_UNTRUSTED));
    assert!(path.exists());
    Ok(())
}


#[test]
fn a_taken_entry_number_is_refused_by_the_entry_step_itself() -> TestResult {
    let rig = rig()?;
    let (path, target) = put(&rig, "leaf", CONTENT)?;
    let vault = open_vault(&rig.state)?;
    fs::write(vault_of(&rig).join("1.bin"), b"")?;
    let protected = Protected::default();
    let refused = agent_linux::quarantine::quarantine_entry(&rig.env, &vault, &protected, 1, &target);
    assert_eq!(word(refused), Some(WORD_ENTRY_EXISTS));
    assert!(path.exists());
    Ok(())
}


fn spawn_copy(rig: &Rig) -> Result<(Reaped, QuarantineTarget, PathBuf), Box<dyn std::error::Error>> {
    let copy = rig.work.join("sleep");
    let status = Command::new("/usr/bin/install")
        .arg("-m")
        .arg("755")
        .arg("/usr/bin/sleep")
        .arg(&copy)
        .status()?;
    assert!(status.success());
    let bytes = fs::read(&copy)?;
    let child = Command::new(&copy)
        .arg(SLEEP_SECONDS)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    Ok((Reaped(child), target_for(&copy, &bytes)?, copy))
}


#[test]
fn a_running_file_is_quarantined_and_counted() -> TestResult {
    let rig = rig()?;
    let (child, target, copy) = spawn_copy(&rig)?;
    let mut env = rig.env.clone();
    env.proc_root = PathBuf::from("/proc");
    let done = quarantine(&env, &rig.state, &target).map_err(|failed| failed.word)?;
    assert_eq!(done.still_running, 1);
    assert!(!copy.exists());
    drop(child);
    Ok(())
}


#[test]
fn a_file_mapped_by_a_protected_process_is_refused() -> TestResult {
    let rig = rig()?;
    let (child, target, copy) = spawn_copy(&rig)?;
    let mut env = rig.env.clone();
    env.proc_root = PathBuf::from("/proc");
    env.pids = vec![child.0.id()];
    assert_eq!(word(quarantine(&env, &rig.state, &target)), Some(WORD_PROTECTED));
    assert!(copy.exists());
    Ok(())
}


#[test]
fn the_process_scan_is_capped_and_a_missing_proc_is_an_error() -> TestResult {
    let rig = rig()?;
    let (_path, _target) = put(&rig, "x", CONTENT)?;
    let id = (HUGE, HUGE);
    let mut env = rig.env.clone();
    env.proc_root = PathBuf::from("/proc");
    env.limits.max_scan = 1;
    assert_eq!(count_running(&env, id)?, 0);
    env.proc_root = rig.dir.path().join("missing");
    assert!(count_running(&env, id).is_err());
    let procs = rig.dir.path().join("proc");
    fs::create_dir_all(procs.join("12"))?;
    fs::create_dir_all(procs.join("self"))?;
    env.proc_root = procs;
    assert_eq!(count_running(&env, id)?, 0);
    Ok(())
}


#[test]
fn remove_original_needs_the_same_identity_it_was_given() -> TestResult {
    let rig = rig()?;
    let (path, _target) = put(&rig, "leaf", CONTENT)?;
    let parent = root_fd(&rig.work)?;
    let file = File::open(&path)?;
    let id = identity_of(&rustix::fs::fstat(&file)?);
    let wrong = (id.0, id.1 + 1);
    let failed = remove_original(&rig.env, &parent, "leaf", &file, wrong, 1).err();
    assert_eq!(failed.map(|found| found.word), Some(WORD_CHANGED));
    assert!(path.exists());
    assert_eq!(remove_original(&rig.env, &parent, "leaf", &file, id, 1)?, 0);
    assert!(!path.exists());
    Ok(())
}


fn audit_of(rig: &Rig) -> Result<(Box<SharedAuditFn>, PathBuf), Box<dyn std::error::Error>> {
    let log_path = rig.dir.path().join("audit");
    let log = Arc::new(open_file_log(&log_path)?);
    Ok((shared_log_audit(&log), log_path))
}


#[test]
fn the_audit_record_holds_fixed_words_and_the_path_only_as_a_parameter() -> TestResult {
    let done = quarantine_record(
        "t1",
        SEQUENCE,
        "/p/a",
        &Ok(Done {
            entry: FIVE,
            still_running: TWO,
        }),
    );
    assert_eq!(done.outcome, Outcome::Success);
    assert_eq!(done.justification.as_deref(), Some("5"));
    assert_eq!(done.parameters.get("result").map(String::as_str), Some("quarantined"));
    assert_eq!(done.parameters.get("still_running").map(String::as_str), Some("2"));
    assert_eq!(done.parameters.get("path").map(String::as_str), Some("/p/a"));
    assert_eq!(done.action, "command.quarantine");
    assert_eq!(done.target, "sequence 7");
    let failed = quarantine_record(
        "t1",
        SEQUENCE,
        "/p/b",
        &Err(Fault {
            word: WORD_UNSUPPORTED_FS,
            errno: Some(1),
            magic: Some(PROCFS_MAGIC),
            entry: Some(NINE),
        }),
    );
    assert_eq!(failed.outcome, Outcome::Failure);
    assert_eq!(failed.justification, None);
    assert_eq!(failed.parameters.get("reason").map(String::as_str), Some("unsupported_filesystem"));
    assert_eq!(failed.parameters.get("errno").map(String::as_str), Some("1"));
    assert_eq!(failed.parameters.get("fs_magic").map(String::as_str), Some("9fa0"));
    assert_eq!(failed.parameters.get("entry").map(String::as_str), Some("9"));
    let plain = quarantine_record("t1", SEQUENCE, "/p/c", &Err(fault(WORD_INVALID)));
    assert_eq!(plain.parameters.len(), TWO + 1);
    Ok(())
}


#[tokio::test]
async fn the_worker_side_runs_on_the_blocking_pool_and_audits_the_outcome() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let (path, target) = put(&rig, "leaf", CONTENT)?;
    let (audit, log_path) = audit_of(&rig)?;
    settle_quarantine(&rig.env, &rig.state, "t1", &*audit, SEQUENCE, target.clone()).await;
    assert!(!path.exists());
    let text = fs::read_to_string(&log_path)?;
    assert!(text.contains("command.quarantine") && text.contains("quarantined"));
    settle_quarantine(&rig.env, &rig.state, "t1", &*audit, SEQUENCE, target).await;
    assert!(fs::read_to_string(&log_path)?.contains("no_such_file"));
    let failing: Box<SharedAuditFn> = Box::new(|_| Err(core_audit::error::AuditError::LogPoisoned));
    let (_other, other_target) = put(&rig, "again", CONTENT)?;
    settle_quarantine(&rig.env, &rig.state, "t1", &*failing, SEQUENCE, other_target.clone()).await;
    assert_eq!(
        run_quarantine(&rig.env, &rig.state, &other_target).await.err().map(|failed| failed.word),
        Some(WORD_NO_SUCH_FILE)
    );
    Ok(())
}


#[test]
fn a_leaf_on_a_filesystem_outside_the_allowlist_is_refused_even_under_its_own_parent() -> TestResult {
    let proc_directory = root_fd(Path::new("/proc"))?;
    let stat = rustix::fs::statat(&proc_directory, "version", AtFlags::empty())?;
    let refused = open_leaf(&proc_directory, "version", stat.st_dev, 0, &[]).err();
    assert_eq!(refused.map(|failed| failed.word), Some(WORD_UNSUPPORTED_FS));
    let sysfs = File::open("/sys")?;
    assert_eq!(check_filesystem(&sysfs).err().map(|failed| failed.word), Some(WORD_UNSUPPORTED_FS));
    Ok(())
}


#[test]
fn the_vault_keeps_the_bytes_that_were_hashed_even_when_the_file_changes_after_the_read() -> TestResult {
    let rig = rig()?;
    let (_path, target) = put(&rig, "leaf", CONTENT)?;
    let mut env = rig.env.clone();
    env.step = tamper_leaf;
    quarantine(&env, &rig.state, &target).map_err(|failed| failed.word)?;
    let stored = fs::read(vault_of(&rig).join("1.bin"))?;
    assert_eq!(format!("{:x}", Sha256::digest(&stored)), target.sha256);
    assert_eq!(stored, CONTENT);
    Ok(())
}
