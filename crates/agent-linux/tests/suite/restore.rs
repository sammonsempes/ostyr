use crate::support::{dead_sink, dead_ticket, scoped_logging};
use crate::types::TestResult;
use agent_channel::app::shared_log_audit;
use agent_channel::model::CommandKind;
use agent_linux::cursor::open_state_dir;
use agent_linux::model::StateDir;
use agent_linux::quarantine::{
    default_limits, fault, open_unnamed, production_quarantine_env, quarantine, QuarantineEnv, QuarantineLimits, QuarantineTarget, Step, WORD_DIGEST,
    WORD_INVALID, WORD_IO, WORD_NO_SUCH_FILE, WORD_PROTECTED, WORD_UNSUPPORTED_FS, WORD_WORKER_LOST, WORD_WORKER_UNAVAILABLE,
};
use agent_linux::restore::{
    acl_absent, create_back, ensure_parent_unchanged, ensure_target_free, judge_vault_file, kept_fault, open_vault_file, parse_meta, restore,
    restore_record, restore_started_record, settle_restore, strip_acl, verify_kept, Meta, RestoreTarget, Restored, MAX_META_BYTES,
    WORD_ENTRY_CORRUPT, WORD_ENTRY_KEPT, WORD_MODE_NOT_KEPT, WORD_NO_SUCH_ENTRY, WORD_PARENT_CHANGED, WORD_RESTORE_WRITE, WORD_SETID_UNSUPPORTED,
    WORD_TARGET_EXISTS,
};
use core_audit::log::open_file_log;
use core_audit::model::Outcome;
use core_config::types::SharedAuditFn;
use rustix::fs::{fstat, getxattr, linkat, mknodat, openat, setxattr, unlinkat, AtFlags, FileType, Mode, OFlags, XattrFlags};
use sha2::{Digest, Sha256};
use std::fs::{self, File, Permissions};
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{chown, symlink, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::mpsc;
use std::sync::Arc;
use std::time::Duration;
use tempfile::{Builder, TempDir};


const CONTENT: &[u8] = b"restore me";


const SEQUENCE: u64 = 9;


const PLAIN_FILE: u32 = 0o644;


const OWNER_WRITE: u32 = 0o600;


const LONG_NAME: usize = 300;


const BAD_BYTES: [u8; 2] = [0xff, 0xfe];


const RECORDED_MODE: u32 = 0o104_755;


const RECORDED_PARENT_MODE: u32 = 0o40_755;


const TWO: u32 = 2;


const THREE: u32 = 3;


const FOUR: u64 = 4;


const BIG_CAP: u64 = 1_000;


const PROCFS_MAGIC: u64 = 0x9fa0;


const PRIVATE_DIRECTORY: u32 = 0o700;


const OPEN_DIRECTORY: u32 = 0o755;


const SETUID_FILE: u32 = 0o4755;


const PERMISSION_BITS: u32 = 0o7777;


const FOREIGN_OWNER: u32 = 65_534;


const OTHER_GROUP: u32 = 65_533;


const MISSING_ENTRY: u64 = 99;


const NAME_TOO_LONG: i32 = 36;


const READ_ONLY_FILESYSTEM: i32 = 30;


const BAD_DESCRIPTOR: i32 = 9;


const SETGID_FILE: u32 = 0o2755;


const REGULAR_FILE_TYPE: u32 = 0o100_000;


const ACL_VERSION: u32 = 2;


const ACL_USER_OBJ: u16 = 0x01;


const ACL_USER: u16 = 0x02;


const ACL_GROUP_OBJ: u16 = 0x04;


const ACL_MASK: u16 = 0x10;


const ACL_OTHER: u16 = 0x20;


const ACL_ALL: u16 = 7;


const ACL_READ_EXECUTE: u16 = 5;


const ACL_NO_ID: u32 = u32::MAX;


const ACL_DEFAULT_XATTR: &str = "system.posix_acl_default";


const ACL_ACCESS_XATTR: &str = "system.posix_acl_access";


const XATTR_BUFFER: usize = 256;


const HANG_GUARD: Duration = Duration::from_secs(30);


const HUGE_META_BYTES: u64 = 1_073_741_824;


const META_CHILD: &str = "T948B_META_CHILD";


const META_ADDRESS_SPACE: &str = "--as=700000000";


const CHILD_GUARD_SECONDS: &str = "300";


struct Rig {
    dir: TempDir,
    state: StateDir,
    env: QuarantineEnv,
    work: PathBuf,
}


fn quiet_audit() -> Arc<SharedAuditFn> {
    Arc::new(|_| Err(core_audit::error::AuditError::LogPoisoned))
}


fn rig() -> Result<Rig, Box<dyn std::error::Error>> {
    let dir = Builder::new().prefix("r-").tempdir()?;
    let state_dir = dir.path().join("state");
    fs::create_dir(&state_dir)?;
    fs::set_permissions(&state_dir, Permissions::from_mode(PRIVATE_DIRECTORY))?;
    let work = dir.path().join("work");
    fs::create_dir(&work)?;
    fs::set_permissions(&work, Permissions::from_mode(OPEN_DIRECTORY))?;
    let proc_root = dir.path().join("proc");
    fs::create_dir(&proc_root)?;
    let state = open_state_dir(&state_dir.join("cursor"))?;
    let env = QuarantineEnv {
        pids: Vec::new(),
        proc_root,
        limits: QuarantineLimits {
            min_free_bytes: 0,
            ..default_limits()
        },
        ..production_quarantine_env(Vec::new(), None, quiet_audit())
    };
    Ok(Rig { dir, state, env, work })
}


fn vault(rig: &Rig) -> PathBuf {
    rig.dir.path().join("state").join("quarantine")
}


fn sha(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}


fn order(entry: u64, bytes: &[u8]) -> RestoreTarget {
    RestoreTarget { entry, sha256: sha(bytes) }
}


fn stored(rig: &Rig, name: &str, mode: u32) -> Result<(PathBuf, u64), Box<dyn std::error::Error>> {
    let path = rig.work.join(name);
    fs::write(&path, CONTENT)?;
    fs::set_permissions(&path, Permissions::from_mode(mode))?;
    chown(&path, None, Some(OTHER_GROUP))?;
    fs::set_permissions(&path, Permissions::from_mode(mode))?;
    let target = QuarantineTarget {
        path: path.to_str().ok_or("path")?.to_owned(),
        sha256: sha(CONTENT),
        size: CONTENT.len() as u64,
    };
    let done = quarantine(&rig.env, &rig.state, &target)?;
    assert!(!path.exists());
    Ok((path, done.entry))
}


fn word_of(result: Result<Restored, agent_linux::quarantine::Fault>) -> &'static str {
    result.err().map_or("restored", |failed| failed.word)
}


fn failing_write(_file: &File, _bytes: &[u8]) -> io::Result<()> {
    Err(io::Error::from(io::ErrorKind::Other))
}


fn occupy_before(step: Step, parent: &OwnedFd, name: &str) {
    if step == Step::BeforeCreate {
        openat(parent, name, OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL, Mode::RUSR)
            .map_err(io::Error::from)
            .and_then(|fd| agent_linux::quarantine::write_synced(&File::from(fd), b"occupant"))
            .inspect_err(|error| tracing::warn!(%error, "occupy failed"))
            .ok();
    }
}


fn swap_after_create(step: Step, parent: &OwnedFd, name: &str) {
    if step == Step::AfterCreate {
        unlinkat(parent, name, AtFlags::empty())
            .map_err(io::Error::from)
            .and_then(|()| openat(parent, name, OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL, Mode::RUSR | Mode::WUSR).map_err(io::Error::from))
            .and_then(|fd| agent_linux::quarantine::write_synced(&File::from(fd), b"other"))
            .inspect_err(|error| tracing::warn!(%error, "swap failed"))
            .ok();
    }
}


#[test]
fn a_quarantined_file_is_restored_with_its_bytes_owner_and_mode_and_the_entry_goes() -> TestResult {
    let rig = rig()?;
    let (path, entry) = stored(&rig, "leaf", SETUID_FILE)?;
    let done = restore(&rig.env, &rig.state, &order(entry, CONTENT))?;
    assert_eq!(done.entry, entry);
    assert_eq!(done.path, path.to_str().ok_or("path")?);
    assert_eq!(fs::read(&path)?, CONTENT);
    let found = fs::metadata(&path)?;
    assert_eq!(found.mode() & PERMISSION_BITS, SETUID_FILE);
    assert_eq!((found.uid(), found.gid()), (rustix::process::geteuid().as_raw(), OTHER_GROUP));
    assert_eq!(fs::read_dir(vault(&rig))?.count(), 0);
    assert_eq!(word_of(restore(&rig.env, &rig.state, &order(entry, CONTENT))), WORD_NO_SUCH_ENTRY);
    Ok(())
}


#[test]
fn a_missing_entry_an_invalid_order_and_an_orphan_bin_are_refused_by_name() -> TestResult {
    let rig = rig()?;
    assert_eq!(word_of(restore(&rig.env, &rig.state, &order(MISSING_ENTRY, CONTENT))), WORD_NO_SUCH_ENTRY);
    assert_eq!(word_of(restore(&rig.env, &rig.state, &order(0, CONTENT))), WORD_INVALID);
    let (_path, entry) = stored(&rig, "leaf", PLAIN_FILE)?;
    fs::remove_file(vault(&rig).join(format!("{entry}.meta")))?;
    assert_eq!(word_of(restore(&rig.env, &rig.state, &order(entry, CONTENT))), WORD_NO_SUCH_ENTRY);
    Ok(())
}


#[test]
fn an_edited_bin_of_the_same_size_and_a_different_command_digest_restore_nothing() -> TestResult {
    let rig = rig()?;
    let (path, entry) = stored(&rig, "leaf", PLAIN_FILE)?;
    assert_eq!(word_of(restore(&rig.env, &rig.state, &order(entry, b"another one"))), WORD_DIGEST);
    assert!(!path.exists());
    let bin = vault(&rig).join(format!("{entry}.bin"));
    rewrite(&bin, b"restore ME")?;
    assert_eq!(word_of(restore(&rig.env, &rig.state, &order(entry, CONTENT))), WORD_DIGEST);
    assert!(!path.exists());
    assert!(bin.exists());
    assert_eq!(word_of(restore(&rig.env, &rig.state, &order(entry, b"restore ME"))), WORD_DIGEST);
    assert!(!path.exists());
    assert!(bin.exists());
    Ok(())
}


#[test]
fn a_bin_grown_truncated_or_missing_is_corrupt_before_any_read() -> TestResult {
    let rig = rig()?;
    let (path, entry) = stored(&rig, "leaf", PLAIN_FILE)?;
    let bin = vault(&rig).join(format!("{entry}.bin"));
    rewrite(&bin, b"restore me!")?;
    assert_eq!(word_of(restore(&rig.env, &rig.state, &order(entry, CONTENT))), WORD_ENTRY_CORRUPT);
    rewrite(&bin, b"restore m")?;
    assert_eq!(word_of(restore(&rig.env, &rig.state, &order(entry, CONTENT))), WORD_ENTRY_CORRUPT);
    fs::remove_file(&bin)?;
    assert_eq!(word_of(restore(&rig.env, &rig.state, &order(entry, CONTENT))), WORD_ENTRY_CORRUPT);
    assert!(!path.exists());
    Ok(())
}


fn guarded_word(rig: &Rig, target: &RestoreTarget) -> Result<&'static str, Box<dyn std::error::Error>> {
    let (sender, receiver) = mpsc::channel();
    let env = rig.env.clone();
    let state = StateDir {
        handle: rig.state.handle.try_clone()?,
    };
    let owned = target.clone();
    std::thread::spawn(move || {
        sender
            .send(word_of(restore(&env, &state, &owned)))
            .inspect_err(|error| tracing::warn!(%error, "guarded restore result lost"))
            .ok();
    });
    receiver
        .recv_timeout(HANG_GUARD)
        .map_err(|_| "hang guard: the restore did not end".into())
}


fn rewrite(path: &Path, bytes: &[u8]) -> io::Result<()> {
    fs::set_permissions(path, Permissions::from_mode(OWNER_WRITE))?;
    fs::write(path, bytes)
}


fn replace_with_symlink(rig: &Rig, name: &str) -> io::Result<()> {
    let target = rig.dir.path().join("decoy");
    fs::write(&target, CONTENT)?;
    fs::remove_file(vault(rig).join(name))?;
    symlink(&target, vault(rig).join(name))
}


#[test]
fn a_meta_or_bin_that_is_a_link_a_fifo_a_second_link_or_foreign_is_corrupt() -> TestResult {
    let rig = rig()?;
    let (path, entry) = stored(&rig, "leaf", PLAIN_FILE)?;
    let meta_name = format!("{entry}.meta");
    let bin_name = format!("{entry}.bin");
    let meta_path = vault(&rig).join(&meta_name);
    let bin_path = vault(&rig).join(&bin_name);
    let meta_text = fs::read(&meta_path)?;
    let bin_bytes = fs::read(&bin_path)?;
    let expected = order(entry, CONTENT);
    let check = |name: &str| -> TestResult {
        assert_eq!(guarded_word(&rig, &expected)?, WORD_ENTRY_CORRUPT, "{name}");
        assert!(!path.exists(), "{name}");
        Ok(())
    };
    let vault_fd = rustix::fs::open(vault(&rig), OFlags::RDONLY | OFlags::DIRECTORY, Mode::empty())?;
    [(meta_name.as_str(), &meta_text, &meta_path), (bin_name.as_str(), &bin_bytes, &bin_path)]
        .iter()
        .try_for_each(|(name, original, full)| -> TestResult {
            replace_with_symlink(&rig, name)?;
            check("symlink")?;
            fs::remove_file(full)?;
            mknodat(&vault_fd, *name, FileType::Fifo, Mode::RUSR | Mode::WUSR, 0)?;
            check("fifo")?;
            fs::remove_file(full)?;
            fs::write(full, original.as_slice())?;
            fs::hard_link(full, rig.dir.path().join("second-link"))?;
            check("hard link")?;
            fs::remove_file(rig.dir.path().join("second-link"))?;
            chown(full, Some(FOREIGN_OWNER), None)?;
            check("foreign owner")?;
            chown(full, Some(0), None)?;
            Ok(())
        })?;
    assert_eq!(word_of(restore(&rig.env, &rig.state, &expected)), "restored");
    Ok(())
}


#[test]
fn a_huge_or_malformed_meta_is_corrupt() -> TestResult {
    let rig = rig()?;
    let (path, entry) = stored(&rig, "leaf", PLAIN_FILE)?;
    let meta_path = vault(&rig).join(format!("{entry}.meta"));
    let good = fs::read_to_string(&meta_path)?;
    let expected = order(entry, CONTENT);
    let huge = format!("{good}{}", "x".repeat(usize::try_from(MAX_META_BYTES)?));
    let bad_text = good.replace("size=10", "size=11");
    let cases: Vec<Vec<u8>> = vec![huge.into_bytes(), BAD_BYTES.to_vec(), bad_text.into_bytes(), Vec::new()];
    cases.iter().try_for_each(|bytes| -> TestResult {
        fs::write(&meta_path, bytes)?;
        assert_eq!(word_of(restore(&rig.env, &rig.state, &expected)), WORD_ENTRY_CORRUPT);
        Ok(())
    })?;
    assert!(!path.exists());
    Ok(())
}


#[test]
fn the_record_grammar_is_fixed_and_validated_again() -> TestResult {
    let digest = sha(CONTENT);
    let good =
        format!("ostyr-quarantine-v1\nsize=10\nsha256={digest}\nmode=104755\nuid=1\ngid=2\nparent_uid=3\nparent_mode=40755\ntime=5\npath=/tmp/a\n");
    let parsed = parse_meta(&good).ok_or("parse")?;
    assert_eq!(
        parsed,
        Meta {
            size: CONTENT.len() as u64,
            sha256: digest.clone(),
            mode: RECORDED_MODE,
            uid: 1,
            gid: TWO,
            parent_uid: THREE,
            parent_mode: RECORDED_PARENT_MODE,
            path: "/tmp/a".to_owned()
        }
    );
    let broken = [
        good.replace("ostyr-quarantine-v1", "other"),
        good.replace("mode=104755", "mode=40755"),
        good.replace("mode=104755", "mode=zz"),
        good.replace("path=/tmp/a", "path=relative"),
        good.replace("size=10", "size=ten"),
        good.replace("time=5", "time=x"),
        good.replace("uid=1\ngid=2", "gid=2\nuid=1"),
        format!("{good}extra=1\n"),
        good.trim_end().to_owned(),
        good.replace(&digest, &digest.to_uppercase()),
    ];
    broken.iter().for_each(|text| assert!(parse_meta(text).is_none(), "{text}"));
    Ok(())
}


#[test]
fn the_vault_file_judgement_names_each_fact() -> TestResult {
    let rig = rig()?;
    let (_path, entry) = stored(&rig, "leaf", PLAIN_FILE)?;
    let vault_fd = rustix::fs::open(vault(&rig), OFlags::RDONLY | OFlags::DIRECTORY, Mode::empty())?;
    let found = open_vault_file(&vault_fd, &format!("{entry}.bin"), CONTENT.len() as u64)?;
    assert_eq!(found.size, CONTENT.len() as u64);
    let stat = fstat(&found.file)?;
    let euid = rustix::process::geteuid().as_raw();
    assert_eq!(judge_vault_file(&stat, euid, CONTENT.len() as u64).ok(), Some(CONTENT.len() as u64));
    assert_eq!(
        judge_vault_file(&stat, euid + 1, CONTENT.len() as u64).err().map(|failed| failed.word),
        Some(WORD_ENTRY_CORRUPT)
    );
    assert_eq!(judge_vault_file(&stat, euid, 1).err().map(|failed| failed.word), Some(WORD_ENTRY_CORRUPT));
    let missing = open_vault_file(&vault_fd, "nothing", 1).err();
    assert_eq!(missing.map(|failed| failed.word), Some(WORD_NO_SUCH_FILE));
    linkat(&vault_fd, format!("{entry}.bin"), &vault_fd, "twin", AtFlags::empty())?;
    assert_eq!(
        open_vault_file(&vault_fd, "twin", BIG_CAP).err().map(|failed| failed.word),
        Some(WORD_ENTRY_CORRUPT)
    );
    assert_eq!(FileType::from_raw_mode(stat.st_mode), FileType::RegularFile);
    Ok(())
}


#[test]
fn a_name_that_exists_as_anything_is_never_overwritten() -> TestResult {
    let rig = rig()?;
    let (path, entry) = stored(&rig, "leaf", PLAIN_FILE)?;
    fs::write(&path, b"mine")?;
    assert_eq!(word_of(restore(&rig.env, &rig.state, &order(entry, CONTENT))), WORD_TARGET_EXISTS);
    assert_eq!(fs::read(&path)?, b"mine");
    fs::remove_file(&path)?;
    symlink(rig.dir.path().join("nowhere"), &path)?;
    assert_eq!(word_of(restore(&rig.env, &rig.state, &order(entry, CONTENT))), WORD_TARGET_EXISTS);
    assert!(fs::symlink_metadata(&path)?.file_type().is_symlink());
    fs::remove_file(&path)?;
    fs::create_dir(&path)?;
    assert_eq!(word_of(restore(&rig.env, &rig.state, &order(entry, CONTENT))), WORD_TARGET_EXISTS);
    let parent = rustix::fs::open(&rig.work, OFlags::RDONLY | OFlags::DIRECTORY, Mode::empty())?;
    assert!(ensure_target_free(&parent, "leaf").is_err());
    assert!(ensure_target_free(&parent, "free").is_ok());
    assert!(vault(&rig).join(format!("{entry}.bin")).exists());
    Ok(())
}


#[test]
fn a_name_taken_between_the_check_and_the_create_is_target_exists_and_stays() -> TestResult {
    let mut rig = rig()?;
    let (path, entry) = stored(&rig, "leaf", PLAIN_FILE)?;
    rig.env.step = occupy_before;
    assert_eq!(word_of(restore(&rig.env, &rig.state, &order(entry, CONTENT))), WORD_TARGET_EXISTS);
    assert_eq!(fs::read(&path)?, b"occupant");
    assert!(vault(&rig).join(format!("{entry}.meta")).exists());
    Ok(())
}


#[test]
fn a_parent_with_another_owner_or_mode_is_refused_and_nothing_is_created() -> TestResult {
    let rig = rig()?;
    let (path, entry) = stored(&rig, "leaf", PLAIN_FILE)?;
    fs::set_permissions(&rig.work, Permissions::from_mode(PRIVATE_DIRECTORY))?;
    assert_eq!(word_of(restore(&rig.env, &rig.state, &order(entry, CONTENT))), WORD_PARENT_CHANGED);
    fs::set_permissions(&rig.work, Permissions::from_mode(OPEN_DIRECTORY))?;
    chown(&rig.work, Some(FOREIGN_OWNER), None)?;
    assert_eq!(word_of(restore(&rig.env, &rig.state, &order(entry, CONTENT))), WORD_PARENT_CHANGED);
    assert!(!path.exists());
    chown(&rig.work, Some(0), None)?;
    assert_eq!(word_of(restore(&rig.env, &rig.state, &order(entry, CONTENT))), "restored");
    let parent = rustix::fs::open(&rig.work, OFlags::RDONLY | OFlags::DIRECTORY, Mode::empty())?;
    let wrong = Meta {
        size: 0,
        sha256: String::new(),
        mode: 0,
        uid: 0,
        gid: 0,
        parent_uid: 0,
        parent_mode: 0,
        path: String::new(),
    };
    assert_eq!(
        ensure_parent_unchanged(&parent, &wrong).err().map(|failed| failed.word),
        Some(WORD_PARENT_CHANGED)
    );
    Ok(())
}


#[test]
fn a_missing_parent_and_a_foreign_filesystem_type_create_nothing() -> TestResult {
    let mut rig = rig()?;
    let (path, entry) = stored(&rig, "leaf", PLAIN_FILE)?;
    rig.env.mount_type = |_id| Ok("fuse.sshfs".to_owned());
    let refused = restore(&rig.env, &rig.state, &order(entry, CONTENT)).err().ok_or("refused")?;
    assert_eq!(refused.word, WORD_UNSUPPORTED_FS);
    assert_eq!(refused.fs_type.as_deref(), Some("fuse.sshfs"));
    assert!(!path.exists());
    rig.env.mount_type = agent_linux::quarantine::mount_type;
    fs::remove_dir(&rig.work)?;
    assert_eq!(word_of(restore(&rig.env, &rig.state, &order(entry, CONTENT))), WORD_NO_SUCH_FILE);
    Ok(())
}


#[test]
fn a_failed_write_leaves_no_partial_file_and_keeps_the_entry() -> TestResult {
    let mut rig = rig()?;
    let (path, entry) = stored(&rig, "leaf", PLAIN_FILE)?;
    rig.env.write = failing_write;
    assert_eq!(word_of(restore(&rig.env, &rig.state, &order(entry, CONTENT))), WORD_RESTORE_WRITE);
    assert!(!path.exists());
    assert!(vault(&rig).join(format!("{entry}.bin")).exists());
    assert!(vault(&rig).join(format!("{entry}.meta")).exists());
    Ok(())
}


#[test]
fn a_linked_file_replaced_before_its_removal_is_never_unlinked() -> TestResult {
    let mut rig = rig()?;
    let (path, entry) = stored(&rig, "leaf", PLAIN_FILE)?;
    rig.env.sync_dir = failing_sync;
    rig.env.step = swap_after_create;
    assert_eq!(word_of(restore(&rig.env, &rig.state, &order(entry, CONTENT))), WORD_RESTORE_WRITE);
    assert_eq!(fs::read(&path)?, b"other");
    Ok(())
}


#[test]
fn a_named_fallback_file_replaced_before_its_removal_is_never_unlinked() -> TestResult {
    let mut rig = rig()?;
    let (path, entry) = stored(&rig, "leaf", PLAIN_FILE)?;
    rig.env.unnamed = unnamed_notsup;
    rig.env.write = failing_write;
    rig.env.step = swap_after_create;
    assert_eq!(word_of(restore(&rig.env, &rig.state, &order(entry, CONTENT))), WORD_RESTORE_WRITE);
    assert_eq!(fs::read(&path)?, b"other");
    Ok(())
}


fn remove_after_create(step: Step, parent: &OwnedFd, name: &str) {
    if step == Step::AfterCreate {
        unlinkat(parent, name, AtFlags::empty())
            .inspect_err(|error| tracing::warn!(%error, "remove failed"))
            .ok();
    }
}


fn blank_meta() -> Meta {
    Meta {
        size: 0,
        sha256: String::new(),
        mode: 0,
        uid: 0,
        gid: 0,
        parent_uid: 0,
        parent_mode: 0,
        path: String::new(),
    }
}


#[test]
fn a_linked_file_that_vanished_is_reported_as_a_write_failure_and_the_removal_failure_is_logged() -> TestResult {
    let _logging = scoped_logging();
    let mut rig = rig()?;
    let (path, entry) = stored(&rig, "leaf", PLAIN_FILE)?;
    rig.env.sync_dir = failing_sync;
    rig.env.step = remove_after_create;
    assert_eq!(word_of(restore(&rig.env, &rig.state, &order(entry, CONTENT))), WORD_RESTORE_WRITE);
    assert!(!path.exists());
    Ok(())
}


#[test]
fn a_named_fallback_file_that_vanished_is_reported_as_a_write_failure_and_the_removal_failure_is_logged() -> TestResult {
    let _logging = scoped_logging();
    let mut rig = rig()?;
    let (path, entry) = stored(&rig, "leaf", PLAIN_FILE)?;
    rig.env.unnamed = unnamed_notsup;
    rig.env.sync_dir = failing_sync;
    rig.env.step = remove_after_create;
    assert_eq!(word_of(restore(&rig.env, &rig.state, &order(entry, CONTENT))), WORD_RESTORE_WRITE);
    assert!(!path.exists());
    Ok(())
}


#[test]
fn a_name_the_system_cannot_use_is_an_io_failure_at_the_pin_and_at_the_create() -> TestResult {
    let rig = rig()?;
    let parent = rustix::fs::open(&rig.work, OFlags::RDONLY | OFlags::DIRECTORY, Mode::empty())?;
    let long_name = "x".repeat(LONG_NAME);
    assert_eq!(ensure_target_free(&parent, &long_name).err().map(|failed| failed.word), Some(WORD_IO));
    let refused = create_back(&rig.env, &parent, &long_name, CONTENT, &blank_meta())
        .err()
        .ok_or("refused")?;
    assert_eq!((refused.word, refused.errno), (WORD_RESTORE_WRITE, Some(NAME_TOO_LONG)));
    let named = QuarantineEnv {
        unnamed: unnamed_notsup,
        ..rig.env.clone()
    };
    let refused_named = create_back(&named, &parent, &long_name, CONTENT, &blank_meta()).err().ok_or("refused")?;
    assert_eq!((refused_named.word, refused_named.errno), (WORD_RESTORE_WRITE, Some(NAME_TOO_LONG)));
    Ok(())
}


#[test]
fn the_kept_entry_word_and_the_audit_record_hold_fixed_words() -> TestResult {
    let kept = kept_fault(fault(WORD_DIGEST));
    assert_eq!(kept.word, WORD_ENTRY_KEPT);
    let done = restore_record(
        "t1",
        SEQUENCE,
        THREE.into(),
        &Ok(Restored {
            entry: THREE.into(),
            path: "/p/a".to_owned(),
        }),
    );
    assert_eq!(done.outcome, Outcome::Success);
    assert_eq!(done.action, "command.restore_quarantine");
    assert_eq!(done.justification.as_deref(), Some("3"));
    assert_eq!(done.parameters.get("result").map(String::as_str), Some("restored"));
    assert_eq!(done.parameters.get("path").map(String::as_str), Some("/p/a"));
    let failed = restore_record(
        "t1",
        SEQUENCE,
        FOUR,
        &Err(agent_linux::quarantine::Fault {
            word: WORD_UNSUPPORTED_FS,
            errno: Some(1),
            magic: Some(PROCFS_MAGIC),
            entry: None,
            fs_type: Some("fuse".to_owned()),
        }),
    );
    assert_eq!(failed.outcome, Outcome::Failure);
    assert_eq!(failed.parameters.get("reason").map(String::as_str), Some("unsupported_filesystem"));
    assert_eq!(failed.parameters.get("errno").map(String::as_str), Some("1"));
    assert_eq!(failed.parameters.get("fs_magic").map(String::as_str), Some("9fa0"));
    assert_eq!(failed.parameters.get("fs_type").map(String::as_str), Some("fuse"));
    assert!(!failed.parameters.contains_key("path"));
    Ok(())
}


#[tokio::test]
async fn the_blocking_side_restores_and_the_audit_names_the_outcome() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let (path, entry) = stored(&rig, "leaf", PLAIN_FILE)?;
    let log_path = rig.dir.path().join("audit");
    let log = Arc::new(open_file_log(&log_path)?);
    let audit = shared_log_audit(&log);
    settle_restore(
        &rig.env,
        &rig.state,
        "t1",
        &*audit,
        SEQUENCE,
        order(entry, CONTENT),
        &dead_ticket(&dead_sink(), CommandKind::RestoreQuarantine),
    )
    .await;
    assert!(path.exists());
    settle_restore(
        &rig.env,
        &rig.state,
        "t1",
        &*audit,
        SEQUENCE,
        order(entry, CONTENT),
        &dead_ticket(&dead_sink(), CommandKind::RestoreQuarantine),
    )
    .await;
    let text = fs::read_to_string(&log_path)?;
    assert!(text.contains("command.restore_quarantine") && text.contains("restored") && text.contains("no_such_entry"));
    Ok(())
}


fn forge_path(rig: &Rig, entry: u64, original: &str, forged: &Path) -> io::Result<()> {
    let meta_path = vault(rig).join(format!("{entry}.meta"));
    let text = fs::read_to_string(&meta_path)?;
    let line = format!("path={original}\n");
    fs::write(&meta_path, text.replace(&line, &format!("path={}\n", forged.display())))
}


#[test]
fn a_record_naming_the_state_directory_the_vault_or_a_system_directory_is_protected() -> TestResult {
    let mut rig = rig()?;
    let (path, entry) = stored(&rig, "leaf", PLAIN_FILE)?;
    let original = path.to_str().ok_or("path")?.to_owned();
    let system = rig.work.join("system");
    fs::create_dir(&system)?;
    fs::set_permissions(&system, Permissions::from_mode(OPEN_DIRECTORY))?;
    rig.env.directories = vec![system.clone()];
    let state_dir = rig.dir.path().join("state");
    let forged = [state_dir.join("forged"), vault(&rig).join("999.bin"), system.join("forged")];
    forged.iter().try_for_each(|target| -> TestResult {
        forge_path(&rig, entry, &original, target)?;
        assert_eq!(
            word_of(restore(&rig.env, &rig.state, &order(entry, CONTENT))),
            WORD_PROTECTED,
            "{}",
            target.display()
        );
        assert!(!target.exists(), "{}", target.display());
        forge_path(&rig, entry, target.to_str().ok_or("path")?, &path)?;
        Ok(())
    })?;
    assert_eq!(word_of(restore(&rig.env, &rig.state, &order(entry, CONTENT))), "restored");
    Ok(())
}


fn sparse_meta_is_corrupt() -> TestResult {
    let rig = rig()?;
    let (path, entry) = stored(&rig, "leaf", PLAIN_FILE)?;
    fs::OpenOptions::new()
        .write(true)
        .open(vault(&rig).join(format!("{entry}.meta")))?
        .set_len(HUGE_META_BYTES)?;
    assert_eq!(word_of(restore(&rig.env, &rig.state, &order(entry, CONTENT))), WORD_ENTRY_CORRUPT);
    assert!(!path.exists());
    Ok(())
}


#[test]
fn memory_limited_child_refuses_the_sparse_meta() -> TestResult {
    std::env::var(META_CHILD).map_or(Ok(()), |_marker| sparse_meta_is_corrupt())
}


#[test]
fn a_one_gib_sparse_meta_is_refused_without_reading_it_under_an_address_space_limit() -> TestResult {
    let output = Command::new("timeout")
        .args([CHILD_GUARD_SECONDS, "prlimit", META_ADDRESS_SPACE, "--"])
        .arg(std::env::current_exe()?)
        .args(["--exact", "restore::memory_limited_child_refuses_the_sparse_meta", "--test-threads=1"])
        .env(META_CHILD, "1")
        .output()?;
    assert!(
        output.status.success(),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"), "the child test did not run");
    Ok(())
}


fn failing_sync(_parent: &OwnedFd) -> io::Result<()> {
    Err(io::Error::from(io::ErrorKind::Other))
}


fn noop_write(_file: &File, _bytes: &[u8]) -> io::Result<()> {
    Ok(())
}


fn unnamed_notsup(_parent: &OwnedFd) -> rustix::io::Result<OwnedFd> {
    Err(rustix::io::Errno::OPNOTSUPP)
}


fn unnamed_isdir(_parent: &OwnedFd) -> rustix::io::Result<OwnedFd> {
    Err(rustix::io::Errno::ISDIR)
}


fn unnamed_rofs(_parent: &OwnedFd) -> rustix::io::Result<OwnedFd> {
    Err(rustix::io::Errno::ROFS)
}


fn unnamed_path_descriptor(parent: &OwnedFd) -> rustix::io::Result<OwnedFd> {
    openat(parent, ".", OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC, Mode::empty())
}


fn unnamed_named_file(parent: &OwnedFd) -> rustix::io::Result<OwnedFd> {
    openat(
        parent,
        "decoy",
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )
}


fn mark_name_state(step: Step, parent: &OwnedFd, name: &str) {
    if step == Step::BeforeLink {
        let marker = if openat(parent, name, OFlags::PATH | OFlags::NOFOLLOW, Mode::empty()).is_ok() {
            "named"
        } else {
            "nameless"
        };
        openat(
            parent,
            format!("{name}.{marker}"),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL,
            Mode::RUSR,
        )
        .inspect_err(|error| tracing::warn!(%error, "marker failed"))
        .ok();
    }
}


fn recorded(mode: u32) -> Meta {
    Meta {
        mode: REGULAR_FILE_TYPE | mode,
        uid: rustix::process::geteuid().as_raw(),
        gid: rustix::process::getegid().as_raw(),
        ..blank_meta()
    }
}


fn acl_entry(tag: u16, permissions: u16, id: u32) -> Vec<u8> {
    [
        tag.to_le_bytes().as_slice(),
        permissions.to_le_bytes().as_slice(),
        id.to_le_bytes().as_slice(),
    ]
    .concat()
}


fn default_acl_naming(user: u32) -> Vec<u8> {
    [
        ACL_VERSION.to_le_bytes().to_vec(),
        acl_entry(ACL_USER_OBJ, ACL_ALL, ACL_NO_ID),
        acl_entry(ACL_USER, ACL_ALL, user),
        acl_entry(ACL_GROUP_OBJ, ACL_READ_EXECUTE, ACL_NO_ID),
        acl_entry(ACL_MASK, ACL_ALL, ACL_NO_ID),
        acl_entry(ACL_OTHER, ACL_READ_EXECUTE, ACL_NO_ID),
    ]
    .concat()
}


fn names_in(directory: &Path) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let mut names = fs::read_dir(directory)?
        .map(|found| found.map(|item| item.file_name().to_string_lossy().into_owned()))
        .collect::<Result<Vec<_>, _>>()?;
    names.sort();
    Ok(names)
}


#[test]
fn the_file_has_no_name_until_its_owner_group_and_mode_are_final() -> TestResult {
    let mut rig = rig()?;
    let (path, entry) = stored(&rig, "leaf", SETGID_FILE)?;
    rig.env.step = mark_name_state;
    assert_eq!(word_of(restore(&rig.env, &rig.state, &order(entry, CONTENT))), "restored");
    assert_eq!(names_in(&rig.work)?, ["leaf", "leaf.nameless"]);
    let found = fs::metadata(&path)?;
    assert_eq!(found.mode() & PERMISSION_BITS, SETGID_FILE);
    assert_eq!(found.gid(), OTHER_GROUP);
    assert_eq!(fs::read(&path)?, CONTENT);
    Ok(())
}


#[test]
fn a_default_acl_of_the_parent_leaves_no_access_acl_on_the_restored_file() -> TestResult {
    let rig = rig()?;
    let (path, entry) = stored(&rig, "leaf", PLAIN_FILE)?;
    setxattr(&rig.work, ACL_DEFAULT_XATTR, &default_acl_naming(FOREIGN_OWNER), XattrFlags::empty())?;
    assert_eq!(word_of(restore(&rig.env, &rig.state, &order(entry, CONTENT))), "restored");
    let mut buffer = [u8::default(); XATTR_BUFFER];
    assert_eq!(getxattr(&path, ACL_ACCESS_XATTR, &mut buffer).err(), Some(rustix::io::Errno::NODATA));
    assert_eq!(fs::metadata(&path)?.mode() & PERMISSION_BITS, PLAIN_FILE);
    assert_eq!(names_in(&rig.work)?, ["leaf"]);
    Ok(())
}


#[test]
fn the_acl_strip_accepts_an_absent_acl_and_a_filesystem_without_acls_and_names_any_other_errno() -> TestResult {
    let rig = rig()?;
    let plain = File::create(rig.work.join("plain"))?;
    strip_acl(&plain)?;
    assert!(acl_absent(rustix::io::Errno::NODATA) && acl_absent(rustix::io::Errno::OPNOTSUPP) && !acl_absent(rustix::io::Errno::BADF));
    strip_acl(&File::open("/proc/self/status")?)?;
    let parent = rustix::fs::open(&rig.work, OFlags::PATH | OFlags::DIRECTORY, Mode::empty())?;
    let refused = strip_acl(&File::from(parent)).err().and_then(|error| error.raw_os_error());
    assert_eq!(refused, Some(BAD_DESCRIPTOR));
    Ok(())
}


#[test]
fn an_acl_strip_failing_with_another_errno_creates_no_name_and_is_audited_with_it() -> TestResult {
    let mut rig = rig()?;
    let (path, entry) = stored(&rig, "leaf", PLAIN_FILE)?;
    rig.env.unnamed = unnamed_path_descriptor;
    rig.env.write = noop_write;
    let refused = restore(&rig.env, &rig.state, &order(entry, CONTENT)).err().ok_or("refused")?;
    assert_eq!((refused.word, refused.errno), (WORD_RESTORE_WRITE, Some(BAD_DESCRIPTOR)));
    assert!(!path.exists());
    assert!(vault(&rig).join(format!("{entry}.meta")).exists());
    Ok(())
}


#[test]
fn a_file_that_is_not_as_recorded_is_refused_before_any_link_by_name() -> TestResult {
    let rig = rig()?;
    let parent = rustix::fs::open(&rig.work, OFlags::RDONLY | OFlags::DIRECTORY, Mode::empty())?;
    let unnamed = File::from(open_unnamed(&parent)?);
    let word = |meta: &Meta| verify_kept(&unnamed, meta).err().map(|failed| failed.word);
    assert_eq!(word(&recorded(OWNER_WRITE)), None);
    assert_eq!(word(&recorded(PLAIN_FILE)), Some(WORD_MODE_NOT_KEPT));
    assert_eq!(
        word(&Meta {
            uid: FOREIGN_OWNER,
            ..recorded(OWNER_WRITE)
        }),
        Some(WORD_MODE_NOT_KEPT)
    );
    assert_eq!(
        word(&Meta {
            gid: FOREIGN_OWNER,
            ..recorded(OWNER_WRITE)
        }),
        Some(WORD_MODE_NOT_KEPT)
    );
    let named = File::create(rig.work.join("named"))?;
    fs::set_permissions(rig.work.join("named"), Permissions::from_mode(OWNER_WRITE))?;
    assert_eq!(
        verify_kept(&named, &recorded(OWNER_WRITE)).err().map(|failed| failed.word),
        Some(WORD_MODE_NOT_KEPT)
    );
    Ok(())
}


#[test]
fn a_file_that_already_has_a_name_is_never_linked_again() -> TestResult {
    let mut rig = rig()?;
    let (path, entry) = stored(&rig, "leaf", PLAIN_FILE)?;
    rig.env.unnamed = unnamed_named_file;
    assert_eq!(word_of(restore(&rig.env, &rig.state, &order(entry, CONTENT))), WORD_MODE_NOT_KEPT);
    assert!(!path.exists());
    assert_eq!(names_in(&rig.work)?, ["decoy"]);
    assert!(vault(&rig).join(format!("{entry}.bin")).exists());
    Ok(())
}


#[test]
fn a_filesystem_without_unnamed_files_restores_a_plain_record_by_name() -> TestResult {
    let mut rig = rig()?;
    let (path, entry) = stored(&rig, "leaf", PLAIN_FILE)?;
    rig.env.unnamed = unnamed_notsup;
    assert_eq!(word_of(restore(&rig.env, &rig.state, &order(entry, CONTENT))), "restored");
    assert_eq!(fs::read(&path)?, CONTENT);
    assert_eq!(fs::metadata(&path)?.mode() & PERMISSION_BITS, PLAIN_FILE);
    let (second, again) = stored(&rig, "second", PLAIN_FILE)?;
    rig.env.unnamed = unnamed_isdir;
    assert_eq!(word_of(restore(&rig.env, &rig.state, &order(again, CONTENT))), "restored");
    assert_eq!(fs::read(&second)?, CONTENT);
    Ok(())
}


#[test]
fn a_filesystem_without_unnamed_files_refuses_a_set_id_record_before_creating_anything() -> TestResult {
    let mut rig = rig()?;
    let setuid = stored(&rig, "uid", SETUID_FILE)?;
    let setgid = stored(&rig, "gid", SETGID_FILE)?;
    rig.env.unnamed = unnamed_notsup;
    [setuid, setgid].iter().try_for_each(|(path, entry)| -> TestResult {
        assert_eq!(word_of(restore(&rig.env, &rig.state, &order(*entry, CONTENT))), WORD_SETID_UNSUPPORTED);
        assert!(!path.exists());
        assert!(vault(&rig).join(format!("{entry}.meta")).exists());
        Ok(())
    })?;
    assert_eq!(names_in(&rig.work)?, Vec::<String>::new());
    Ok(())
}


#[test]
fn any_other_errno_of_the_unnamed_open_is_a_write_failure_never_the_fallback() -> TestResult {
    let mut rig = rig()?;
    let (path, entry) = stored(&rig, "leaf", PLAIN_FILE)?;
    rig.env.unnamed = unnamed_rofs;
    let refused = restore(&rig.env, &rig.state, &order(entry, CONTENT)).err().ok_or("refused")?;
    assert_eq!((refused.word, refused.errno), (WORD_RESTORE_WRITE, Some(READ_ONLY_FILESYSTEM)));
    assert!(!path.exists());
    assert!(vault(&rig).join(format!("{entry}.meta")).exists());
    Ok(())
}


#[test]
fn a_name_taken_before_the_fallback_create_is_target_exists_and_stays() -> TestResult {
    let mut rig = rig()?;
    let (path, entry) = stored(&rig, "leaf", PLAIN_FILE)?;
    rig.env.unnamed = unnamed_notsup;
    rig.env.step = occupy_before;
    assert_eq!(word_of(restore(&rig.env, &rig.state, &order(entry, CONTENT))), WORD_TARGET_EXISTS);
    assert_eq!(fs::read(&path)?, b"occupant");
    Ok(())
}


fn refusing_order(_work: Box<dyn FnOnce() + Send + 'static>) -> io::Result<()> {
    Err(io::Error::from(io::ErrorKind::WouldBlock))
}


fn dropping_order(_work: Box<dyn FnOnce() + Send + 'static>) -> io::Result<()> {
    Ok(())
}


fn unwinding_step(_step: Step, _parent: &OwnedFd, _name: &str) {
    std::panic::resume_unwind(Box::new(WORD_WORKER_LOST));
}


async fn guard<Output>(future: impl std::future::Future<Output = Output>) -> Result<Output, Box<dyn std::error::Error>> {
    Ok(tokio::time::timeout(Duration::from_secs(HANG_SECONDS), future).await?)
}


const HANG_SECONDS: u64 = 30;


fn logged_audit(rig: &Rig) -> Result<(Box<SharedAuditFn>, PathBuf), Box<dyn std::error::Error>> {
    let log_path = rig.dir.path().join("audit");
    let log = Arc::new(open_file_log(&log_path)?);
    Ok((shared_log_audit(&log), log_path))
}


#[tokio::test]
async fn the_restore_intent_precedes_the_outcome_with_the_same_sequence() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let (path, entry) = stored(&rig, "leaf", PLAIN_FILE)?;
    let (audit, log_path) = logged_audit(&rig)?;
    guard(settle_restore(
        &rig.env,
        &rig.state,
        "t1",
        &*audit,
        SEQUENCE,
        order(entry, CONTENT),
        &dead_ticket(&dead_sink(), CommandKind::RestoreQuarantine),
    ))
    .await?;
    assert!(path.exists());
    let text = fs::read_to_string(&log_path)?;
    let started = text.find("command.restore_quarantine.started");
    let outcome = text.find("restored");
    assert!(started.is_some() && outcome.is_some() && started < outcome);
    assert!(text.contains("command-restore_quarantine-started-9") && text.contains("command-restore_quarantine-9"));
    assert_eq!(restore_started_record("t1", SEQUENCE, entry).justification, Some(entry.to_string()));
    Ok(())
}


#[tokio::test]
async fn a_restore_intent_that_cannot_be_written_leaves_the_vault_alone() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let (path, entry) = stored(&rig, "leaf", PLAIN_FILE)?;
    let failing: Box<SharedAuditFn> = Box::new(|_| Err(core_audit::error::AuditError::LogPoisoned));
    guard(settle_restore(
        &rig.env,
        &rig.state,
        "t1",
        &*failing,
        SEQUENCE,
        order(entry, CONTENT),
        &dead_ticket(&dead_sink(), CommandKind::RestoreQuarantine),
    ))
    .await?;
    assert!(!path.exists());
    assert!(vault(&rig).join(format!("{entry}.meta")).exists());
    Ok(())
}


#[tokio::test]
async fn a_restore_thread_that_cannot_start_audits_worker_unavailable_and_keeps_the_vault() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let (path, entry) = stored(&rig, "leaf", PLAIN_FILE)?;
    let (audit, log_path) = logged_audit(&rig)?;
    let mut env = rig.env.clone();
    env.order_spawn = refusing_order;
    guard(settle_restore(
        &env,
        &rig.state,
        "t1",
        &*audit,
        SEQUENCE,
        order(entry, CONTENT),
        &dead_ticket(&dead_sink(), CommandKind::RestoreQuarantine),
    ))
    .await?;
    assert!(!path.exists());
    assert!(vault(&rig).join(format!("{entry}.meta")).exists());
    let text = fs::read_to_string(&log_path)?;
    assert!(text.contains("command.restore_quarantine.started") && text.contains(WORD_WORKER_UNAVAILABLE) && !text.contains("restored"));
    Ok(())
}


#[tokio::test]
async fn a_restore_closure_dropped_unrun_is_worker_lost() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let (_path, entry) = stored(&rig, "leaf", PLAIN_FILE)?;
    let (audit, log_path) = logged_audit(&rig)?;
    let mut env = rig.env.clone();
    env.order_spawn = dropping_order;
    guard(settle_restore(
        &env,
        &rig.state,
        "t1",
        &*audit,
        SEQUENCE,
        order(entry, CONTENT),
        &dead_ticket(&dead_sink(), CommandKind::RestoreQuarantine),
    ))
    .await?;
    assert!(fs::read_to_string(&log_path)?.contains(WORD_WORKER_LOST));
    Ok(())
}


#[tokio::test]
async fn a_restore_that_unwinds_is_worker_lost() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let (_path, entry) = stored(&rig, "leaf", PLAIN_FILE)?;
    let (audit, log_path) = logged_audit(&rig)?;
    let mut env = rig.env.clone();
    env.step = unwinding_step;
    guard(settle_restore(
        &env,
        &rig.state,
        "t1",
        &*audit,
        SEQUENCE,
        order(entry, CONTENT),
        &dead_ticket(&dead_sink(), CommandKind::RestoreQuarantine),
    ))
    .await?;
    let text = fs::read_to_string(&log_path)?;
    assert!(text.contains("command.restore_quarantine.started") && text.contains(WORD_WORKER_LOST) && !text.contains("restored"));
    Ok(())
}


#[tokio::test]
async fn a_restore_outcome_that_cannot_be_audited_after_the_intent_is_logged_not_fatal() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let (path, entry) = stored(&rig, "leaf", PLAIN_FILE)?;
    let (real, log_path) = logged_audit(&rig)?;
    let first = std::sync::atomic::AtomicBool::new(true);
    let intent_only: Box<SharedAuditFn> = Box::new(move |record| {
        if first.swap(false, std::sync::atomic::Ordering::SeqCst) {
            real(record)
        } else {
            Err(core_audit::error::AuditError::LogPoisoned)
        }
    });
    guard(settle_restore(
        &rig.env,
        &rig.state,
        "t1",
        &*intent_only,
        SEQUENCE,
        order(entry, CONTENT),
        &dead_ticket(&dead_sink(), CommandKind::RestoreQuarantine),
    ))
    .await?;
    assert!(path.exists());
    let text = fs::read_to_string(&log_path)?;
    assert!(text.contains("command.restore_quarantine.started") && !text.contains("restored"));
    Ok(())
}
