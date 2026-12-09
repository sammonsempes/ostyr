use crate::support::{dead_sink, dead_ticket, scoped_logging};
use crate::types::{LoggedAudit, TestResult};
use agent_channel::app::shared_log_audit;
use agent_channel::model::CommandKind;
use agent_linux::cursor::open_state_dir;
use agent_linux::model::StateDir;
use agent_linux::quarantine::{
    admit_directory, build_protected, cgroup_pids, check_filesystem, check_mount_type, claim_slot, count_running, default_limits, deliver,
    descend_fault, discard, discard_leaf, drops_entry, ensure_free_entry, enter_directory, entry_of, fault, fill_random, identities, identity_of,
    judge_leaf, judge_pin, mapped_files, meta_text, mount_id, mount_id_in, mount_type, mount_type_in, next_line, no_step, open_beneath, open_fault,
    open_leaf, open_vault, pin, pinned_identity, printable_type, production_quarantine_env, put_back, quarantine, quarantine_record,
    quarantine_started_record, read_verified, remove_original, rename_fault, rollback, run_count, run_on_order_thread, run_quarantine,
    running_record, settle_quarantine, spawn_named, spawn_order, split_path, staged_is_original, staging_name, stat_identity, store, sync_vault,
    type_of_line, unavailable_fault, unavailable_record, vault_room, vault_trusted, walk, write_synced, Done, Fault, Protected, QuarantineEnv,
    QuarantineLimits, QuarantineTarget, Step, Stored, ALLOWED_FILESYSTEMS, COUNT_THREAD_NAME, MAX_CGROUP_PROCS_BYTES, ORDER_THREAD_NAME,
    STAGING_ATTEMPTS, STAGING_PREFIX, STAGING_RANDOM_BYTES, WORD_CHANGED, WORD_CHANGED_NOT_RESTORED, WORD_COPIED_NOT_REMOVED, WORD_DIGEST,
    WORD_DISK_LOW, WORD_ENTRY_EXISTS, WORD_HARD_LINKED, WORD_INVALID, WORD_IO, WORD_MOUNT_POINT, WORD_MOUNT_TABLE, WORD_NOT_DIRECTORY,
    WORD_NOT_REGULAR, WORD_NO_SUCH_FILE, WORD_OPENAT2_UNSUPPORTED, WORD_OTHER_LINK, WORD_PROTECTED, WORD_PROTECTED_UNKNOWN, WORD_SIZE_CHANGED,
    WORD_STAGING_TAKEN, WORD_STORE_FULL, WORD_STORE_WRITE, WORD_SYMLINK, WORD_UNSUPPORTED_FS, WORD_VAULT_UNTRUSTED, WORD_WORKER_LOST,
    WORD_WORKER_UNAVAILABLE,
};
use core_audit::log::open_file_log;
use core_audit::model::Outcome;
use core_config::types::SharedAuditFn;
use rustix::fs::{linkat, mknodat, openat, renameat, symlinkat, unlinkat, AtFlags, FileType, Mode, OFlags, CWD};
use rustix::io::Errno;
use sha2::{Digest, Sha256};
use std::fs::{self, File, Permissions};
use std::io::{self, BufReader, Cursor, Read};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, LazyLock};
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


const HANG_STEPS: usize = 10_000;


const HANG_SECONDS: u64 = 30;


const ONE_MILLI: u64 = 1;


const MOUNT_EXT4: u64 = 22;


const MOUNT_FUSE: u64 = 40;


const MOUNT_FDINFO: u64 = 29;


const CAP_LINES: usize = 3;


const CAP_LINE_BYTES: u64 = 16;


const MAX_LINE: u64 = 4_096;


const LONG_TYPE: usize = 80;


const TYPE_CUT: usize = 32;


const MOUNT_TABLE: &str = "22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n40 22 0:30 /sub /mnt/a\\040b rw - fuse.sshfs host:/ rw,user_id=0\n";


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


fn quiet_audit() -> Arc<SharedAuditFn> {
    Arc::new(|_| Err(core_audit::error::AuditError::LogPoisoned))
}


fn leaf_in(parent: &OwnedFd, name: &str, parent_device: u64, size: u64, protected: &[(u64, u64)]) -> Result<(File, rustix::fs::Stat), Fault> {
    let mount = mount_id(&pin(parent, ".")?)?;
    open_leaf(&test_env(PathBuf::new()), parent, mount, name, parent_device, size, protected)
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
        ..production_quarantine_env(Vec::new(), None, quiet_audit())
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
    let known = production_quarantine_env(Vec::new(), Some("/system.slice/ostyr.service"), quiet_audit());
    assert_eq!(
        known.cgroup_procs,
        Some(PathBuf::from("/sys/fs/cgroup/system.slice/ostyr.service/cgroup.procs"))
    );
    assert!(known.pids.contains(&std::process::id()));
    assert_eq!(production_quarantine_env(Vec::new(), None, quiet_audit()).cgroup_procs, None);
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
    assert_eq!(refused.as_ref().map(|failed| failed.word), Some(WORD_UNSUPPORTED_FS));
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
        Ok(walk(mount_type, &parts, &[]).err().map(|failed| failed.word))
    };
    assert_eq!(through("link")?, Some(WORD_SYMLINK));
    assert_eq!(through("file")?, Some(WORD_NOT_DIRECTORY));
    assert_eq!(through("absent")?, Some(WORD_NO_SUCH_FILE));
    assert!(through(&"x".repeat(NAME_MAX_PLUS))?.is_some());
    assert_eq!(through("real")?, None);
    let protected = vec![identity_of(&rustix::fs::fstat(&File::open(&real)?)?)];
    let parts: Vec<&str> = work.trim_start_matches('/').split('/').chain(std::iter::once("real")).collect();
    assert_eq!(walk(mount_type, &parts, &protected).err().map(|failed| failed.word), Some(WORD_PROTECTED));
    let root = root_fd(Path::new("/"))?;
    assert!(enter_directory(mount_type, &root, "etc", None, &[]).is_ok());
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
    let (handle, stat) = leaf_in(&parent, "leaf", parent_device, size, &[])?;
    assert_eq!(rustix::fs::fstat(&handle)?.st_ino, stat.st_ino);
    let id = identity_of(&stat);
    assert_eq!(
        leaf_in(&parent, "leaf", parent_device, size, &[id]).err().map(|failed| failed.word),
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
        leaf_in(&parent, "leaf", parent_device, size, &[]).err().map(|failed| failed.word),
        Some(WORD_HARD_LINKED)
    );
    symlink(&path, rig.work.join("symlink"))?;
    assert_eq!(
        leaf_in(&parent, "symlink", parent_device, size, &[]).err().map(|failed| failed.word),
        Some(WORD_SYMLINK)
    );
    mknodat(CWD, rig.work.join("fifo"), FileType::Fifo, Mode::RUSR | Mode::WUSR, 0)?;
    assert_eq!(
        leaf_in(&parent, "fifo", parent_device, size, &[]).err().map(|failed| failed.word),
        Some(WORD_NOT_REGULAR)
    );
    assert_eq!(
        leaf_in(&parent, "absent", parent_device, size, &[]).err().map(|failed| failed.word),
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
    assert_eq!(done.entry, 1);
    assert!(!path.exists());
    assert!(staging_leftovers(&rig)?.is_empty());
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
    assert!(staging_leftovers(&rig)?.is_empty());
    Ok(())
}


#[test]
fn a_swapped_file_that_cannot_be_put_back_keeps_the_entry() -> TestResult {
    let rig = rig()?;
    let (_path, target) = put(&rig, "leaf", CONTENT)?;
    let mut env = rig.env.clone();
    env.step = swap_and_occupy;
    let failed = quarantine(&env, &rig.state, &target).err();
    assert_eq!(failed.as_ref().map(|found| found.word), Some(WORD_CHANGED_NOT_RESTORED));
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
    assert_eq!(failed.as_ref().map(|found| found.word), Some(WORD_OTHER_LINK));
    assert_eq!(failed.and_then(|found| found.entry), Some(1));
    assert!(vault_of(&rig).join("1.bin").exists());
    assert!(rig.work.join("extra-link").exists());
    Ok(())
}


const TAKEN_ZEROS: &str = ".ostyr-q-1-0000000000000000";


const TAKEN_ONES: &str = ".ostyr-q-1-0101010101010101";


const MANY_NAMES: usize = 1_000;


const SUFFIX_HIGH: u8 = 0xab;


const SUFFIX_LOW: u8 = 0x01;


fn staging_leftovers(rig: &Rig) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let names = fs::read_dir(&rig.work)?
        .map(|entry| entry.map(|found| found.file_name().to_string_lossy().into_owned()))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(names.into_iter().filter(|name| name.starts_with(STAGING_PREFIX)).collect())
}


fn zeros_fill(_attempt: usize, buffer: &mut [u8]) -> io::Result<()> {
    buffer.fill(0);
    Ok(())
}


fn ones_after_one_fill(attempt: usize, buffer: &mut [u8]) -> io::Result<()> {
    buffer.fill(u8::from(attempt >= 1));
    Ok(())
}


fn ones_after_cap_fill(attempt: usize, buffer: &mut [u8]) -> io::Result<()> {
    buffer.fill(u8::from(attempt >= STAGING_ATTEMPTS));
    Ok(())
}


fn failing_fill(_attempt: usize, _buffer: &mut [u8]) -> io::Result<()> {
    Err(io::Error::from(io::ErrorKind::Other))
}


fn refusing_spawn(_work: Box<dyn FnOnce() + Send + 'static>) -> io::Result<()> {
    Err(io::Error::from(io::ErrorKind::WouldBlock))
}


#[test]
fn a_name_taken_on_every_attempt_refuses_and_removes_the_entry() -> TestResult {
    let rig = rig()?;
    let (path, target) = put(&rig, "leaf", CONTENT)?;
    fs::create_dir(rig.work.join(TAKEN_ZEROS))?;
    let mut env = rig.env.clone();
    env.fill = zeros_fill;
    assert_eq!(word(quarantine(&env, &rig.state, &target)), Some(WORD_STAGING_TAKEN));
    assert!(path.exists());
    assert!(fs::read_dir(vault_of(&rig))?.next().is_none());
    Ok(())
}


#[test]
fn a_second_attempt_takes_a_fresh_name_when_the_first_is_taken() -> TestResult {
    let rig = rig()?;
    let (path, target) = put(&rig, "leaf", CONTENT)?;
    fs::create_dir(rig.work.join(TAKEN_ZEROS))?;
    let mut env = rig.env.clone();
    env.fill = ones_after_one_fill;
    assert!(quarantine(&env, &rig.state, &target).is_ok());
    assert!(!path.exists());
    assert!(rig.work.join(TAKEN_ZEROS).is_dir());
    assert!(!rig.work.join(TAKEN_ONES).exists());
    Ok(())
}


#[test]
fn the_attempts_stop_at_the_cap() -> TestResult {
    let rig = rig()?;
    let (path, target) = put(&rig, "leaf", CONTENT)?;
    fs::create_dir(rig.work.join(TAKEN_ZEROS))?;
    let mut env = rig.env.clone();
    env.fill = ones_after_cap_fill;
    assert_eq!(word(quarantine(&env, &rig.state, &target)), Some(WORD_STAGING_TAKEN));
    assert!(path.exists());
    Ok(())
}


#[test]
fn a_failing_random_source_is_a_named_refusal_with_the_original_in_place() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let (path, target) = put(&rig, "leaf", CONTENT)?;
    let mut env = rig.env.clone();
    env.fill = failing_fill;
    assert_eq!(word(quarantine(&env, &rig.state, &target)), Some(WORD_STAGING_TAKEN));
    assert!(path.exists());
    Ok(())
}


#[test]
fn a_thousand_pre_created_staging_names_do_not_stop_a_quarantine() -> TestResult {
    let rig = rig()?;
    let (path, target) = put(&rig, "leaf", CONTENT)?;
    (0..MANY_NAMES).try_for_each(|number| fs::create_dir(rig.work.join(format!("{STAGING_PREFIX}{number}"))))?;
    assert!(quarantine(&rig.env, &rig.state, &target).is_ok());
    assert!(!path.exists());
    assert_eq!(staging_leftovers(&rig)?.len(), MANY_NAMES);
    Ok(())
}


#[test]
fn the_staging_name_is_the_entry_and_sixteen_lowercase_hex_digits() -> TestResult {
    assert_eq!(staging_name(FIVE, &[SUFFIX_HIGH, SUFFIX_LOW]), ".ostyr-q-5-ab01");
    let mut first = [u8::default(); STAGING_RANDOM_BYTES];
    let mut second = [u8::default(); STAGING_RANDOM_BYTES];
    fill_random(0, &mut first)?;
    fill_random(0, &mut second)?;
    assert_ne!(first, second);
    assert_eq!(staging_name(1, &first).len(), STAGING_PREFIX.len() + TWO + STAGING_RANDOM_BYTES * TWO);
    Ok(())
}


#[test]
fn the_count_work_runs_on_a_named_thread() -> TestResult {
    let (sender, receiver) = std::sync::mpsc::channel();
    spawn_named(Box::new(move || {
        sender
            .send(std::thread::current().name().map(str::to_owned))
            .unwrap_or_else(|error| tracing::error!(%error, "receiver gone"));
    }))?;
    let name = receiver.recv_timeout(std::time::Duration::from_secs(HANG_SECONDS))?;
    assert_eq!(name.as_deref(), Some(COUNT_THREAD_NAME));
    Ok(())
}


#[tokio::test]
async fn a_count_thread_that_cannot_start_frees_the_slot_and_audits_unavailable() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let (audit, running, log_path) = logged(&rig)?;
    let mut env = rig.env.clone();
    env.spawn = refusing_spawn;
    env.running_audit = running;
    let (path, target) = put(&rig, "leaf", CONTENT)?;
    settle_quarantine(
        &env,
        &rig.state,
        "t1",
        &*audit,
        SEQUENCE,
        target,
        &dead_ticket(&dead_sink(), CommandKind::Quarantine),
    )
    .await;
    assert!(!path.exists());
    let text = fs::read_to_string(&log_path)?;
    assert!(text.contains("quarantined") && text.contains("started"));
    assert!(text.contains("command.quarantine.running") && text.contains("unavailable") && text.contains("WouldBlock"));
    assert!(claim_slot(&env.count_slot).is_some());
    let record = unavailable_record("t1", SEQUENCE, 1, io::ErrorKind::WouldBlock);
    assert_eq!(record.parameters.get("count").map(String::as_str), Some("unavailable"));
    Ok(())
}


#[tokio::test]
async fn a_failing_audit_of_the_unavailable_record_is_logged_not_fatal() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let (audit, _running, _log_path) = logged(&rig)?;
    let mut env = rig.env.clone();
    env.spawn = refusing_spawn;
    env.running_audit = Arc::new(Box::new(|_| Err(core_audit::error::AuditError::LogPoisoned)));
    let (_path, target) = put(&rig, "leaf", CONTENT)?;
    settle_quarantine(
        &env,
        &rig.state,
        "t1",
        &*audit,
        SEQUENCE,
        target,
        &dead_ticket(&dead_sink(), CommandKind::Quarantine),
    )
    .await;
    assert!(claim_slot(&env.count_slot).is_some());
    Ok(())
}


#[test]
fn a_file_that_vanishes_before_the_rename_keeps_the_entry_with_the_errno() -> TestResult {
    let rig = rig()?;
    let (_path, target) = put(&rig, "leaf", CONTENT)?;
    let mut env = rig.env.clone();
    env.step = remove_leaf;
    let failed = quarantine(&env, &rig.state, &target).err();
    assert_eq!(failed.as_ref().map(|found| found.word), Some(WORD_COPIED_NOT_REMOVED));
    assert_eq!(failed.as_ref().and_then(|found| found.errno), Some(Errno::NOENT.raw_os_error()));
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
    assert_eq!(failed.as_ref().map(|found| found.word), Some(WORD_NO_SUCH_FILE));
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
    assert_eq!(count_running(&env, done.id)?, 1);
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
    let mount = mount_id(&pin(&parent, ".")?)?;
    let failed = remove_original(&rig.env, &parent, mount, "leaf", &file, wrong, 1).err();
    assert_eq!(failed.as_ref().map(|found| found.word), Some(WORD_CHANGED));
    assert!(path.exists());
    remove_original(&rig.env, &parent, mount, "leaf", &file, id, 1)?;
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
            id: (TWO as u64, NINE),
        }),
        "started",
    );
    assert_eq!(done.outcome, Outcome::Success);
    assert_eq!(done.justification.as_deref(), Some("5"));
    assert_eq!(done.parameters.get("result").map(String::as_str), Some("quarantined"));
    assert_eq!(done.parameters.get("count").map(String::as_str), Some("started"));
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
            fs_type: Some("fuse.sshfs".to_owned()),
        }),
        "busy",
    );
    assert_eq!(failed.parameters.get("fs_type").map(String::as_str), Some("fuse.sshfs"));
    assert_eq!(failed.outcome, Outcome::Failure);
    assert_eq!(failed.justification, None);
    assert_eq!(failed.parameters.get("reason").map(String::as_str), Some("unsupported_filesystem"));
    assert_eq!(failed.parameters.get("errno").map(String::as_str), Some("1"));
    assert_eq!(failed.parameters.get("fs_magic").map(String::as_str), Some("9fa0"));
    assert_eq!(failed.parameters.get("entry").map(String::as_str), Some("9"));
    let plain = quarantine_record("t1", SEQUENCE, "/p/c", &Err(fault(WORD_INVALID)), "busy");
    assert_eq!(plain.parameters.len(), TWO + 1);
    Ok(())
}


#[tokio::test]
async fn the_worker_side_runs_on_the_blocking_pool_and_audits_the_outcome() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let (path, target) = put(&rig, "leaf", CONTENT)?;
    let (audit, log_path) = audit_of(&rig)?;
    settle_quarantine(
        &rig.env,
        &rig.state,
        "t1",
        &*audit,
        SEQUENCE,
        target.clone(),
        &dead_ticket(&dead_sink(), CommandKind::Quarantine),
    )
    .await;
    assert!(!path.exists());
    let text = fs::read_to_string(&log_path)?;
    assert!(text.contains("command.quarantine") && text.contains("quarantined"));
    settle_quarantine(
        &rig.env,
        &rig.state,
        "t1",
        &*audit,
        SEQUENCE,
        target,
        &dead_ticket(&dead_sink(), CommandKind::Quarantine),
    )
    .await;
    assert!(fs::read_to_string(&log_path)?.contains("no_such_file"));
    let failing: Box<SharedAuditFn> = Box::new(|_| Err(core_audit::error::AuditError::LogPoisoned));
    let (other, other_target) = put(&rig, "again", CONTENT)?;
    settle_quarantine(
        &rig.env,
        &rig.state,
        "t1",
        &*failing,
        SEQUENCE,
        other_target.clone(),
        &dead_ticket(&dead_sink(), CommandKind::Quarantine),
    )
    .await;
    assert!(other.exists());
    assert!(run_quarantine(&rig.env, &rig.state, &other_target).await.is_ok());
    Ok(())
}


#[test]
fn a_leaf_on_a_filesystem_outside_the_allowlist_is_refused_even_under_its_own_parent() -> TestResult {
    let proc_directory = root_fd(Path::new("/proc"))?;
    let stat = rustix::fs::statat(&proc_directory, "version", AtFlags::empty())?;
    let refused = leaf_in(&proc_directory, "version", stat.st_dev, 0, &[]).err();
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


fn ext4_everywhere(_id: u64) -> Result<String, Fault> {
    Ok("ext4".to_owned())
}


fn sshfs_everywhere(_id: u64) -> Result<String, Fault> {
    Ok("fuse.sshfs".to_owned())
}


fn unreadable_table(_id: u64) -> Result<String, Fault> {
    Err(fault(WORD_MOUNT_TABLE))
}


fn work_parts(rig: &Rig) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    Ok(rig
        .work
        .to_str()
        .ok_or("path")?
        .trim_start_matches('/')
        .split('/')
        .map(str::to_owned)
        .collect())
}


struct FailingRead;


impl Read for FailingRead {
    fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::from_raw_os_error(Errno::IO.raw_os_error()))
    }
}


#[test]
fn a_mount_table_names_the_type_of_one_mount_id() -> TestResult {
    let kind = |id: u64| mount_type_in(BufReader::new(Cursor::new(MOUNT_TABLE)), id, CAP_LINES, MAX_LINE);
    assert_eq!(kind(MOUNT_EXT4).map_err(|failed| failed.word)?, "ext4");
    assert_eq!(kind(MOUNT_FUSE).map_err(|failed| failed.word)?, "fuse.sshfs");
    assert_eq!(kind(NINE).err().map(|failed| failed.word), Some(WORD_MOUNT_TABLE));
    let tiny_lines = mount_type_in(BufReader::new(Cursor::new(MOUNT_TABLE)), MOUNT_FUSE, 1, MAX_LINE);
    assert_eq!(tiny_lines.err().map(|failed| failed.word), Some(WORD_MOUNT_TABLE));
    let long_line = mount_type_in(BufReader::new(Cursor::new(MOUNT_TABLE)), MOUNT_EXT4, CAP_LINES, CAP_LINE_BYTES);
    assert_eq!(long_line.err().map(|failed| failed.word), Some(WORD_MOUNT_TABLE));
    let no_separator = mount_type_in(BufReader::new(Cursor::new("22 1 8:1 / / rw\n")), MOUNT_EXT4, CAP_LINES, MAX_LINE);
    assert_eq!(no_separator.err().map(|failed| failed.word), Some(WORD_MOUNT_TABLE));
    let not_a_number = mount_type_in(
        BufReader::new(Cursor::new("x 1 8:1 / / rw - ext4 a b\n")),
        MOUNT_EXT4,
        CAP_LINES,
        MAX_LINE,
    );
    assert_eq!(not_a_number.err().map(|failed| failed.word), Some(WORD_MOUNT_TABLE));
    let broken = mount_type_in(BufReader::new(FailingRead), MOUNT_EXT4, CAP_LINES, MAX_LINE);
    assert_eq!(broken.err().map(|failed| failed.word), Some(WORD_MOUNT_TABLE));
    assert_eq!(type_of_line("", 1), None);
    let mut reader = BufReader::new(Cursor::new("a\nb"));
    assert_eq!(next_line(&mut reader, CAP_LINE_BYTES)?.as_deref(), Some("a\n"));
    assert_eq!(next_line(&mut reader, CAP_LINE_BYTES)?.as_deref(), Some("b"));
    assert_eq!(next_line(&mut reader, CAP_LINE_BYTES)?, None);
    Ok(())
}


#[test]
fn the_real_table_knows_the_mount_of_a_pinned_handle() -> TestResult {
    let rig = rig()?;
    let parent = root_fd(&rig.work)?;
    let id = mount_id(&pin(&parent, ".")?)?;
    let kind = mount_type(id).map_err(|failed| failed.word)?;
    assert!(!kind.is_empty());
    assert_eq!(mount_type(u64::MAX).err().map(|failed| failed.word), Some(WORD_MOUNT_TABLE));
    assert_eq!(mount_id_in("pos:\t0\nmnt_id:\t29\n").map_err(|failed| failed.word)?, MOUNT_FDINFO);
    assert_eq!(mount_id_in("pos:\t0\n").err().map(|failed| failed.word), Some(WORD_MOUNT_TABLE));
    assert_eq!(mount_id_in("mnt_id:\tx\n").err().map(|failed| failed.word), Some(WORD_MOUNT_TABLE));
    Ok(())
}


#[test]
fn a_type_text_in_a_refusal_is_printable_ascii_and_short() -> TestResult {
    let hostile = format!("fuse.\u{1b}[31m\u{e9}{}", "x".repeat(LONG_TYPE));
    let text = printable_type(&hostile);
    assert!(text.len() <= TYPE_CUT && text.chars().all(|found| found.is_ascii_graphic()));
    assert!(text.starts_with("fuse.[31m"));
    assert!(check_mount_type(ext4_everywhere, 1).is_ok());
    let refused = check_mount_type(sshfs_everywhere, 1).err();
    assert_eq!(refused.as_ref().map(|failed| failed.word), Some(WORD_UNSUPPORTED_FS));
    assert_eq!(refused.and_then(|failed| failed.fs_type).as_deref(), Some("fuse.sshfs"));
    assert_eq!(
        check_mount_type(unreadable_table, 1).err().map(|failed| failed.word),
        Some(WORD_MOUNT_TABLE)
    );
    Ok(())
}


#[test]
fn a_filesystem_the_table_calls_ext4_is_still_refused_by_its_own_magic() -> TestResult {
    let refused = walk(ext4_everywhere, &["dev", "pts"], &[]).err().ok_or("devpts was admitted")?;
    assert_eq!(refused.word, WORD_UNSUPPORTED_FS);
    assert!(refused.magic.is_some_and(|magic| !ALLOWED_FILESYSTEMS.contains(&magic)));
    assert_eq!(refused.fs_type, None);
    Ok(())
}


#[test]
fn a_mount_the_table_calls_fuse_is_refused_by_type_before_anything_below_it_is_opened() -> TestResult {
    let rig = rig()?;
    let (path, target) = put(&rig, "leaf", CONTENT)?;
    let parts = work_parts(&rig)?;
    let names: Vec<&str> = parts.iter().map(String::as_str).collect();
    let refused = walk(sshfs_everywhere, &names, &[]).err().ok_or("admitted")?;
    assert_eq!(
        (refused.word, refused.fs_type.as_deref(), refused.magic),
        (WORD_UNSUPPORTED_FS, Some("fuse.sshfs"), None)
    );
    let mut env = rig.env.clone();
    env.mount_type = sshfs_everywhere;
    let failed = quarantine(&env, &rig.state, &target).err().ok_or("admitted")?;
    assert_eq!((failed.word, failed.fs_type.as_deref()), (WORD_UNSUPPORTED_FS, Some("fuse.sshfs")));
    assert!(path.exists());
    env.mount_type = unreadable_table;
    assert_eq!(word(quarantine(&env, &rig.state, &target)), Some(WORD_MOUNT_TABLE));
    let parent = root_fd(&rig.work)?;
    let parent_device = rustix::fs::fstat(&parent)?.st_dev;
    env.mount_type = sshfs_everywhere;
    let wrong_mount = open_leaf(&env, &parent, 0, "leaf", parent_device, CONTENT.len() as u64, &[]).err();
    assert_eq!(wrong_mount.and_then(|refusal| refusal.fs_type).as_deref(), Some("fuse.sshfs"));
    assert!(path.exists());
    Ok(())
}


fn proc_is_sshfs(id: u64) -> Result<String, Fault> {
    mount_type(id).map(|kind| if kind == "proc" { "fuse.sshfs".to_owned() } else { "ext4".to_owned() })
}


#[test]
fn a_mount_below_the_root_is_typed_by_its_own_mount_id() -> TestResult {
    let refused = walk(proc_is_sshfs, &["proc"], &[]).err().ok_or("procfs was admitted")?;
    assert_eq!((refused.word, refused.fs_type.as_deref()), (WORD_UNSUPPORTED_FS, Some("fuse.sshfs")));
    Ok(())
}


static SWAP_BASE: LazyLock<PathBuf> = LazyLock::new(|| std::env::temp_dir().join(format!("q-swap-{}", std::process::id())));


fn swap_directory_name(_id: u64) -> Result<String, Fault> {
    let base: &Path = &SWAP_BASE;
    fs::rename(base.join("victim"), base.join("moved"))
        .and_then(|()| fs::rename(base.join("decoy"), base.join("victim")))
        .map_err(|error| {
            tracing::warn!(%error, "directory swap failed");
            fault(WORD_IO)
        })?;
    Ok("ext4".to_owned())
}


#[test]
fn the_walk_stays_on_the_pinned_directory_when_its_name_is_swapped_after_the_judgement() -> TestResult {
    let base: &Path = &SWAP_BASE;
    fs::create_dir_all(base.join("victim"))?;
    fs::create_dir(base.join("decoy"))?;
    let victim_inode = fs::metadata(base.join("victim"))?.ino();
    let decoy_inode = fs::metadata(base.join("decoy"))?.ino();
    let parent = root_fd(base)?;
    let entered = enter_directory(swap_directory_name, &parent, "victim", None, &[]);
    let swapped = base.join("moved").is_dir() && fs::metadata(base.join("victim"))?.ino() == decoy_inode;
    fs::remove_dir_all(base)?;
    let (_handle, id, _mount) = entered.map_err(|failed| failed.word)?;
    assert!(swapped);
    assert_eq!(id.1, victim_inode);
    Ok(())
}


static SYMLINK_BASE: LazyLock<PathBuf> = LazyLock::new(|| std::env::temp_dir().join(format!("q-link-swap-{}", std::process::id())));


fn swap_link_for_directory(_id: u64) -> Result<String, Fault> {
    let base: &Path = &SYMLINK_BASE;
    fs::rename(base.join("victim"), base.join("moved"))
        .and_then(|()| fs::rename(base.join("decoy"), base.join("victim")))
        .map_err(|error| {
            tracing::warn!(%error, "link swap failed");
            fault(WORD_IO)
        })?;
    Ok("ext4".to_owned())
}


#[test]
fn a_failed_descent_judges_the_pinned_link_not_the_name_swapped_after_the_pin() -> TestResult {
    let base: &Path = &SYMLINK_BASE;
    fs::create_dir_all(base.join("decoy"))?;
    std::os::unix::fs::symlink(base.join("decoy"), base.join("victim"))?;
    let parent = root_fd(base)?;
    let entered = enter_directory(swap_link_for_directory, &parent, "victim", None, &[]);
    let swapped = base.join("victim").is_dir() && fs::symlink_metadata(base.join("moved"))?.file_type().is_symlink();
    fs::remove_dir_all(base)?;
    let refused = entered.err().ok_or("the pinned link was entered")?;
    assert!(swapped);
    assert_eq!(refused.word, WORD_SYMLINK);
    Ok(())
}


fn held_count(env: &QuarantineEnv, _id: (u64, u64)) -> Result<usize, Fault> {
    (0..HANG_STEPS).find(|_| {
        let released = env.proc_root.join("release").exists();
        if !released {
            std::thread::sleep(std::time::Duration::from_millis(ONE_MILLI));
        }
        released
    });
    fs::write(env.proc_root.join("finished"), b"")?;
    Ok(0)
}


fn failing_count(_env: &QuarantineEnv, _id: (u64, u64)) -> Result<usize, Fault> {
    Err(fault(WORD_IO))
}


fn wait_for_text(path: &Path, needle: &str, occurrences: usize) -> Result<String, Box<dyn std::error::Error>> {
    let found = (0..HANG_STEPS).find_map(|_| {
        let text = fs::read_to_string(path).unwrap_or_else(|error| {
            tracing::warn!(%error, "audit not readable yet");
            String::new()
        });
        if text.matches(needle).count() >= occurrences {
            Some(text)
        } else {
            std::thread::sleep(std::time::Duration::from_millis(ONE_MILLI));
            None
        }
    });
    found.ok_or_else(|| format!("hang guard: {needle} never appeared").into())
}


fn logged(rig: &Rig) -> Result<LoggedAudit, Box<dyn std::error::Error>> {
    let log_path = rig.dir.path().join("audit");
    let log = Arc::new(open_file_log(&log_path)?);
    Ok((shared_log_audit(&log), Arc::from(shared_log_audit(&log)), log_path))
}


#[tokio::test]
async fn the_count_runs_off_the_worker_and_a_second_order_never_waits_for_it() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let (audit, running, log_path) = logged(&rig)?;
    let mut env = rig.env.clone();
    env.count = held_count;
    env.running_audit = running;
    let (first, first_target) = put(&rig, "first", CONTENT)?;
    settle_quarantine(
        &env,
        &rig.state,
        "t1",
        &*audit,
        SEQUENCE,
        first_target,
        &dead_ticket(&dead_sink(), CommandKind::Quarantine),
    )
    .await;
    let after_first = fs::read_to_string(&log_path)?;
    assert!(after_first.contains("quarantined") && after_first.contains("started"));
    assert!(!env.proc_root.join("finished").exists());
    assert!(!first.exists());
    let (second, second_target) = put(&rig, "second", CONTENT)?;
    settle_quarantine(
        &env,
        &rig.state,
        "t1",
        &*audit,
        SEQUENCE + 1,
        second_target,
        &dead_ticket(&dead_sink(), CommandKind::Quarantine),
    )
    .await;
    assert!(!second.exists());
    assert!(!env.proc_root.join("finished").exists());
    let after_second = fs::read_to_string(&log_path)?;
    assert!(after_second.contains("busy") && !after_second.contains("command.quarantine.running"));
    fs::write(env.proc_root.join("release"), b"")?;
    let text = wait_for_text(&log_path, "command.quarantine.running", 1)?;
    assert!(text.contains("still_running"));
    let slot_free = (0..HANG_STEPS).any(|_| {
        let free = !env.count_slot.load(std::sync::atomic::Ordering::Acquire);
        if !free {
            std::thread::sleep(std::time::Duration::from_millis(ONE_MILLI));
        }
        free
    });
    assert!(slot_free);
    let (third, third_target) = put(&rig, "third", CONTENT)?;
    settle_quarantine(
        &env,
        &rig.state,
        "t1",
        &*audit,
        SEQUENCE + TWO as u64,
        third_target,
        &dead_ticket(&dead_sink(), CommandKind::Quarantine),
    )
    .await;
    assert!(!third.exists());
    let last = wait_for_text(&log_path, "command.quarantine.running", TWO)?;
    assert!(last.matches("started").count() >= TWO);
    Ok(())
}


#[tokio::test]
async fn a_failed_count_is_its_own_record_and_a_failed_order_starts_none() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let (audit, running, log_path) = logged(&rig)?;
    let mut env = rig.env.clone();
    env.count = failing_count;
    env.running_audit = running;
    let (_path, target) = put(&rig, "leaf", CONTENT)?;
    settle_quarantine(
        &env,
        &rig.state,
        "t1",
        &*audit,
        SEQUENCE,
        target.clone(),
        &dead_ticket(&dead_sink(), CommandKind::Quarantine),
    )
    .await;
    let text = wait_for_text(&log_path, "command.quarantine.running", 1)?;
    assert!(text.contains("io_failed"));
    settle_quarantine(
        &env,
        &rig.state,
        "t1",
        &*audit,
        SEQUENCE + 1,
        target,
        &dead_ticket(&dead_sink(), CommandKind::Quarantine),
    )
    .await;
    assert!(fs::read_to_string(&log_path)?.contains("no_such_file"));
    assert_eq!(fs::read_to_string(&log_path)?.matches("command.quarantine.running").count(), 1);
    let record = running_record("t1", SEQUENCE, FIVE, &Ok(TWO));
    assert_eq!(record.parameters.get("still_running").map(String::as_str), Some("2"));
    let slot = Arc::new(AtomicBool::new(false));
    let held = claim_slot(&slot);
    assert!(held.is_some() && claim_slot(&slot).is_none());
    drop(held);
    assert!(claim_slot(&slot).is_some());
    Ok(())
}


#[test]
fn the_descent_faults_split_a_link_a_file_and_any_other_errno() -> TestResult {
    let rig = rig()?;
    let (_path, _target) = put(&rig, "file", CONTENT)?;
    symlink(&rig.work, rig.work.join("link"))?;
    let parent = root_fd(&rig.work)?;
    let found = |name: &str| rustix::fs::statat(&parent, name, AtFlags::SYMLINK_NOFOLLOW);
    assert_eq!(descend_fault(found("link"), Errno::NOTDIR).word, WORD_SYMLINK);
    assert_eq!(descend_fault(found("file"), Errno::NOTDIR).word, WORD_NOT_DIRECTORY);
    assert_eq!(descend_fault(found("absent"), Errno::NOTDIR).word, WORD_NO_SUCH_FILE);
    assert_eq!(descend_fault(found("file"), Errno::ACCESS).word, WORD_IO);
    Ok(())
}


#[test]
fn a_count_thread_whose_audit_fails_still_releases_its_slot() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let slot = claim_slot(&rig.env.count_slot).ok_or("slot busy")?;
    run_count(rig.env.clone(), "t1".to_owned(), SEQUENCE, Done { entry: 1, id: (0, 0) }, slot);
    assert!(claim_slot(&rig.env.count_slot).is_some());
    Ok(())
}


fn swap_for_same_bytes(step: Step, parent: &OwnedFd, name: &str) {
    if step == Step::AfterPin {
        openat(
            parent,
            "swap-tmp",
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(io::Error::from)
        .and_then(|fd| write_synced(&File::from(fd), CONTENT))
        .and_then(|()| renameat(parent, "swap-tmp", parent, name).map_err(io::Error::from))
        .inspect_err(|error| tracing::warn!(%error, "same-bytes swap failed"))
        .ok();
    }
}


fn swap_for_symlink(step: Step, parent: &OwnedFd, name: &str) {
    if step == Step::AfterPin {
        unlinkat(parent, name, AtFlags::empty())
            .and_then(|()| symlinkat("/etc/hostname", parent, name))
            .inspect_err(|error| tracing::warn!(%error, "symlink swap failed"))
            .ok();
    }
}


fn swap_for_fifo(step: Step, parent: &OwnedFd, name: &str) {
    if step == Step::AfterPin {
        unlinkat(parent, name, AtFlags::empty())
            .and_then(|()| mknodat(parent, name, FileType::Fifo, Mode::RUSR | Mode::WUSR, 0))
            .inspect_err(|error| tracing::warn!(%error, "fifo swap failed"))
            .ok();
    }
}


fn exdev_open(_parent: &OwnedFd, _name: &str) -> rustix::io::Result<OwnedFd> {
    Err(Errno::XDEV)
}


fn enosys_open(_parent: &OwnedFd, _name: &str) -> rustix::io::Result<OwnedFd> {
    Err(Errno::NOSYS)
}


fn guarded(env: &QuarantineEnv, state: &StateDir, target: &QuarantineTarget) -> Result<Result<Done, Fault>, Box<dyn std::error::Error>> {
    let (sender, receiver) = std::sync::mpsc::channel();
    let owned_env = env.clone();
    let owned_state = StateDir {
        handle: state.handle.try_clone()?,
    };
    let owned_target = target.clone();
    std::thread::Builder::new().name("f007-order".to_owned()).spawn(move || {
        sender
            .send(quarantine(&owned_env, &owned_state, &owned_target))
            .unwrap_or_else(|error| tracing::error!(%error, "receiver gone"));
    })?;
    Ok(receiver.recv_timeout(std::time::Duration::from_secs(HANG_SECONDS))?)
}


fn vault_is_empty(rig: &Rig) -> Result<bool, Box<dyn std::error::Error>> {
    Ok(fs::read_dir(vault_of(rig))?.next().is_none())
}


#[test]
fn a_mount_crossed_by_the_open_is_a_mount_point_with_its_errno_and_nothing_is_stored() -> TestResult {
    let rig = rig()?;
    let (path, target) = put(&rig, "leaf", CONTENT)?;
    let mut env = rig.env.clone();
    env.open_leaf = exdev_open;
    let failed = quarantine(&env, &rig.state, &target).err().ok_or("admitted")?;
    assert_eq!((failed.word, failed.errno), (WORD_MOUNT_POINT, Some(Errno::XDEV.raw_os_error())));
    assert!(path.exists());
    assert!(vault_is_empty(&rig)?);
    Ok(())
}


#[test]
fn a_kernel_without_openat2_refuses_by_name_and_never_opens_by_name() -> TestResult {
    let rig = rig()?;
    let (path, target) = put(&rig, "leaf", CONTENT)?;
    let mut env = rig.env.clone();
    env.open_leaf = enosys_open;
    let failed = quarantine(&env, &rig.state, &target).err().ok_or("admitted")?;
    assert_eq!((failed.word, failed.errno), (WORD_OPENAT2_UNSUPPORTED, None));
    assert!(path.exists());
    assert!(vault_is_empty(&rig)?);
    Ok(())
}


#[test]
fn the_open_fault_words_split_a_mount_a_link_a_missing_kernel_call_and_any_other_errno() -> TestResult {
    assert_eq!(open_fault(Errno::XDEV).word, WORD_MOUNT_POINT);
    assert_eq!(open_fault(Errno::LOOP).word, WORD_SYMLINK);
    assert_eq!(open_fault(Errno::NOSYS).word, WORD_OPENAT2_UNSUPPORTED);
    assert_eq!(open_fault(Errno::NXIO).word, WORD_IO);
    assert_eq!(open_fault(Errno::NOENT).word, WORD_NO_SUCH_FILE);
    Ok(())
}


#[test]
fn the_production_open_refuses_a_mount_a_link_and_opens_a_plain_file() -> TestResult {
    let rig = rig()?;
    let (_path, _target) = put(&rig, "leaf", CONTENT)?;
    symlink("leaf", rig.work.join("link"))?;
    let root = root_fd(Path::new("/"))?;
    assert_eq!(open_beneath(&root, "proc").err(), Some(Errno::XDEV));
    let work = root_fd(&rig.work)?;
    assert_eq!(open_beneath(&work, "link").err(), Some(Errno::LOOP));
    let mut text = String::new();
    File::from(open_beneath(&work, "leaf")?).read_to_string(&mut text)?;
    assert_eq!(text.as_bytes(), CONTENT);
    Ok(())
}


#[test]
fn a_file_swapped_for_one_with_the_same_bytes_after_the_pin_is_changed() -> TestResult {
    let rig = rig()?;
    let (path, target) = put(&rig, "leaf", CONTENT)?;
    let mut env = rig.env.clone();
    env.step = swap_for_same_bytes;
    let failed = guarded(&env, &rig.state, &target)?.err().ok_or("admitted")?;
    assert_eq!(failed.word, WORD_CHANGED);
    assert_eq!(fs::read(&path)?, CONTENT);
    assert!(vault_is_empty(&rig)?);
    Ok(())
}


#[test]
fn a_link_or_a_fifo_swapped_in_after_the_pin_is_refused_without_a_hang() -> TestResult {
    let rig = rig()?;
    let (_path, target) = put(&rig, "leaf", CONTENT)?;
    let mut env = rig.env.clone();
    env.step = swap_for_symlink;
    assert_eq!(guarded(&env, &rig.state, &target)?.err().map(|failed| failed.word), Some(WORD_SYMLINK));
    let (_other, other_target) = put(&rig, "second", CONTENT)?;
    env.step = swap_for_fifo;
    assert_eq!(
        guarded(&env, &rig.state, &other_target)?.err().map(|failed| failed.word),
        Some(WORD_CHANGED)
    );
    assert!(vault_is_empty(&rig)?);
    Ok(())
}


#[test]
fn a_leaf_on_another_mount_is_a_mount_point_before_any_stat_of_it() -> TestResult {
    let root = root_fd(Path::new("/"))?;
    let parent_mount = mount_id(&pin(&root, ".")?)?;
    let mut env = test_env(PathBuf::new());
    env.mount_type = ext4_everywhere;
    let refused = open_leaf(&env, &root, parent_mount, "proc", 0, 0, &[]).err().ok_or("admitted")?;
    assert_eq!(refused.word, WORD_MOUNT_POINT);
    assert_eq!(
        judge_pin(&env, &pin(&root, "proc")?, parent_mount).err().map(|failed| failed.word),
        Some(WORD_MOUNT_POINT)
    );
    assert_eq!(
        pinned_identity(&pin(&root, "proc")?, parent_mount).err().map(|failed| failed.word),
        Some(WORD_MOUNT_POINT)
    );
    Ok(())
}


#[test]
fn a_pinned_identity_is_read_on_the_parents_mount_and_the_staged_verdicts_split() -> TestResult {
    let rig = rig()?;
    let (path, _target) = put(&rig, "leaf", CONTENT)?;
    let work = root_fd(&rig.work)?;
    let parent_mount = mount_id(&pin(&work, ".")?)?;
    let id = identity_of(&rustix::fs::fstat(File::open(&path)?)?);
    assert_eq!(pinned_identity(&pin(&work, "leaf")?, parent_mount)?, id);
    assert!(staged_is_original(Ok(id), id)?);
    assert!(!staged_is_original(Ok((id.0, id.1 + 1)), id)?);
    assert!(!staged_is_original(Err(fault(WORD_MOUNT_POINT)), id)?);
    assert_eq!(staged_is_original(Err(fault(WORD_IO)), id).err().map(|failed| failed.word), Some(WORD_IO));
    Ok(())
}


#[test]
fn a_restored_name_is_discarded_only_when_it_is_ours_and_not_a_mount() -> TestResult {
    let rig = rig()?;
    let (path, _target) = put(&rig, "leaf", CONTENT)?;
    let work = root_fd(&rig.work)?;
    let id = identity_of(&rustix::fs::fstat(File::open(&path)?)?);
    discard_leaf(&work, "leaf", (id.0, id.1 + 1))?;
    assert!(path.exists());
    discard_leaf(&work, "leaf", id)?;
    assert!(!path.exists());
    assert_eq!(discard_leaf(&work, "leaf", id).err().map(|failed| failed.word), Some(WORD_NO_SUCH_FILE));
    let root = root_fd(Path::new("/"))?;
    assert_eq!(discard_leaf(&root, "proc", id).err().map(|failed| failed.word), Some(WORD_MOUNT_POINT));
    Ok(())
}


fn dropping_spawn(_work: Box<dyn FnOnce() + Send + 'static>) -> io::Result<()> {
    Ok(())
}


fn unwinding_step(_step: Step, _parent: &OwnedFd, _name: &str) {
    std::panic::resume_unwind(Box::new(ORDER_THREAD_NAME));
}


async fn guard<Output>(future: impl std::future::Future<Output = Output>) -> Result<Output, Box<dyn std::error::Error>> {
    Ok(tokio::time::timeout(std::time::Duration::from_secs(HANG_SECONDS), future).await?)
}


#[tokio::test]
async fn the_intent_record_precedes_the_outcome_with_the_same_sequence() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let (path, target) = put(&rig, "leaf", CONTENT)?;
    let (audit, log_path) = audit_of(&rig)?;
    guard(settle_quarantine(
        &rig.env,
        &rig.state,
        "t1",
        &*audit,
        SEQUENCE,
        target,
        &dead_ticket(&dead_sink(), CommandKind::Quarantine),
    ))
    .await?;
    assert!(!path.exists());
    let text = fs::read_to_string(&log_path)?;
    let started = text.find("command.quarantine.started");
    let outcome = text.find("quarantined");
    assert!(started.is_some() && outcome.is_some() && started < outcome);
    let record = quarantine_started_record("t1", SEQUENCE, "/p");
    assert_eq!(record.request_id, format!("command-quarantine-started-{SEQUENCE}"));
    assert_eq!(record.outcome, Outcome::Success);
    assert_eq!(record.justification, None);
    Ok(())
}


#[tokio::test]
async fn an_intent_that_cannot_be_written_leaves_the_file_and_writes_no_outcome() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let (path, target) = put(&rig, "leaf", CONTENT)?;
    let (audit, running, log_path) = logged(&rig)?;
    let mut env = rig.env.clone();
    env.running_audit = running;
    let failing: Box<SharedAuditFn> = Box::new(|_| Err(core_audit::error::AuditError::LogPoisoned));
    guard(settle_quarantine(
        &env,
        &rig.state,
        "t1",
        &*failing,
        SEQUENCE,
        target,
        &dead_ticket(&dead_sink(), CommandKind::Quarantine),
    ))
    .await?;
    assert!(path.exists());
    assert!(!vault_of(&rig).exists());
    assert!(fs::read_to_string(&log_path)?.is_empty());
    drop(audit);
    Ok(())
}


#[tokio::test]
async fn an_order_thread_that_cannot_start_audits_worker_unavailable_and_keeps_the_file() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let (path, target) = put(&rig, "leaf", CONTENT)?;
    let (audit, log_path) = audit_of(&rig)?;
    let mut env = rig.env.clone();
    env.order_spawn = refusing_spawn;
    guard(settle_quarantine(
        &env,
        &rig.state,
        "t1",
        &*audit,
        SEQUENCE,
        target,
        &dead_ticket(&dead_sink(), CommandKind::Quarantine),
    ))
    .await?;
    assert!(path.exists());
    assert!(!vault_of(&rig).exists());
    let text = fs::read_to_string(&log_path)?;
    assert!(text.contains("command.quarantine.started") && text.contains(WORD_WORKER_UNAVAILABLE));
    assert!(!text.contains("quarantined"));
    let refused = unavailable_fault(&io::Error::from_raw_os_error(Errno::AGAIN.raw_os_error()));
    assert_eq!(refused.word, WORD_WORKER_UNAVAILABLE);
    assert_eq!(refused.errno, Some(Errno::AGAIN.raw_os_error()));
    Ok(())
}


#[tokio::test]
async fn an_order_closure_dropped_unrun_is_worker_lost() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let (path, target) = put(&rig, "leaf", CONTENT)?;
    let (audit, log_path) = audit_of(&rig)?;
    let mut env = rig.env.clone();
    env.order_spawn = dropping_spawn;
    guard(settle_quarantine(
        &env,
        &rig.state,
        "t1",
        &*audit,
        SEQUENCE,
        target,
        &dead_ticket(&dead_sink(), CommandKind::Quarantine),
    ))
    .await?;
    assert!(path.exists());
    let text = fs::read_to_string(&log_path)?;
    assert!(text.contains(WORD_WORKER_LOST) && !text.contains("quarantined"));
    Ok(())
}


#[tokio::test]
async fn an_order_that_unwinds_is_worker_lost_with_no_entry() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let (_path, target) = put(&rig, "leaf", CONTENT)?;
    let (audit, log_path) = audit_of(&rig)?;
    let mut env = rig.env.clone();
    env.step = unwinding_step;
    guard(settle_quarantine(
        &env,
        &rig.state,
        "t1",
        &*audit,
        SEQUENCE,
        target,
        &dead_ticket(&dead_sink(), CommandKind::Quarantine),
    ))
    .await?;
    let text = fs::read_to_string(&log_path)?;
    assert!(text.contains("command.quarantine.started") && text.contains(WORD_WORKER_LOST));
    assert!(!text.contains("quarantined") && !text.contains("\"entry\""));
    Ok(())
}


#[tokio::test]
async fn the_order_runs_on_the_named_order_thread_and_its_result_comes_back() -> TestResult {
    let named = guard(run_on_order_thread(spawn_order, || std::thread::current().name().map(str::to_owned))).await??;
    assert_eq!(named.as_deref(), Some(ORDER_THREAD_NAME));
    Ok(())
}


#[test]
fn a_result_nobody_awaits_is_logged_not_fatal() -> TestResult {
    let _logging = scoped_logging();
    let (sender, receiver) = tokio::sync::oneshot::channel();
    drop(receiver);
    deliver(sender, STAGING_ATTEMPTS);
    Ok(())
}


#[test]
fn the_staging_attempts_are_four() -> TestResult {
    assert_eq!(STAGING_ATTEMPTS, TWO * TWO);
    Ok(())
}


#[tokio::test]
async fn an_outcome_that_cannot_be_audited_after_the_intent_is_logged_not_fatal() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let (path, target) = put(&rig, "leaf", CONTENT)?;
    let (real, log_path) = audit_of(&rig)?;
    let first = std::sync::atomic::AtomicBool::new(true);
    let intent_only: Box<SharedAuditFn> = Box::new(move |entry| {
        if first.swap(false, std::sync::atomic::Ordering::SeqCst) {
            real(entry)
        } else {
            Err(core_audit::error::AuditError::LogPoisoned)
        }
    });
    guard(settle_quarantine(
        &rig.env,
        &rig.state,
        "t1",
        &*intent_only,
        SEQUENCE,
        target,
        &dead_ticket(&dead_sink(), CommandKind::Quarantine),
    ))
    .await?;
    assert!(!path.exists());
    let text = fs::read_to_string(&log_path)?;
    assert!(text.contains("command.quarantine.started") && !text.contains("quarantined"));
    Ok(())
}
