use crate::model::StateDir;
use crate::quarantine::{
    command_entry, discard, fault, identity_of, open_vault, pin, protected_directories, split_path, walk, Fault, QuarantineEnv, Step, WORD_DIGEST,
    WORD_INVALID, WORD_NO_SUCH_FILE,
};
use crate::types::FileId;
use agent_command::action::{validate_quarantine, validate_restore};
use core_audit::model::{NewEntry, Outcome};
use rustix::fs::{fstat, openat, FileType, Mode, OFlags, Stat};
use rustix::io::Errno;
use sha2::{Digest, Sha256};
use std::fs::{File, Permissions};
use std::io::{self, Read};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{fchown, PermissionsExt};


pub const MAX_META_BYTES: u64 = 8_192;


pub const PERMISSION_MASK: u32 = 0o7_777;


pub const FILE_TYPE_SHIFT: u32 = 12;


pub const REGULAR_TYPE: u32 = 0o10;


pub const OCTAL: u32 = 8;


pub const META_FIELDS: usize = 9;


pub const RESTORE_ACTION: &str = "command.restore_quarantine";


pub const WORD_RESTORED: &str = "restored";


pub const WORD_NO_SUCH_ENTRY: &str = "no_such_entry";


pub const WORD_ENTRY_CORRUPT: &str = "entry_corrupt";


pub const WORD_TARGET_EXISTS: &str = "target_exists";


pub const WORD_PARENT_CHANGED: &str = "parent_changed";


pub const WORD_RESTORE_WRITE: &str = "restore_write_failed";


pub const WORD_ENTRY_KEPT: &str = "restored_entry_not_removed";


/// A verified restore order: the entry number and the digest the platform signed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoreTarget {
    pub entry: u64,
    pub sha256: String,
}


/// A done restore: the entry and the original path it was put back at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Restored {
    pub entry: u64,
    pub path: String,
}


/// The record of an entry, parsed from its fixed grammar.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Meta {
    pub size: u64,
    pub sha256: String,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub parent_uid: u32,
    pub parent_mode: u32,
    pub path: String,
}


/// A vault file opened for reading: the handle, its identity and its size as judged on the handle.
#[derive(Debug)]
pub struct VaultFile {
    pub file: File,
    pub id: FileId,
    pub size: u64,
}


pub fn corrupt() -> Fault {
    fault(WORD_ENTRY_CORRUPT)
}


/// A failure after the file was restored: the entry could not be removed, which the audit names apart.
pub fn kept_fault(failed: Fault) -> Fault {
    Fault {
        word: WORD_ENTRY_KEPT,
        ..failed
    }
}


/// The value of the next `key=value` line.
pub fn field<'text>(lines: &mut std::str::Split<'text, char>, key: &str) -> Option<&'text str> {
    lines.next()?.strip_prefix(key)?.strip_prefix('=')
}


/// The record in its fixed order and nothing else; the path is validated again with the digest and the size.
pub fn parse_meta(text: &str) -> Option<Meta> {
    let mut lines = text.split('\n');
    (lines.next()? == crate::quarantine::META_MAGIC).then_some(())?;
    let size = field(&mut lines, "size")?.parse::<u64>().ok()?;
    let sha256 = field(&mut lines, "sha256")?.to_owned();
    let mode = u32::from_str_radix(field(&mut lines, "mode")?, OCTAL).ok()?;
    let uid = field(&mut lines, "uid")?.parse::<u32>().ok()?;
    let gid = field(&mut lines, "gid")?.parse::<u32>().ok()?;
    let parent_uid = field(&mut lines, "parent_uid")?.parse::<u32>().ok()?;
    let parent_mode = u32::from_str_radix(field(&mut lines, "parent_mode")?, OCTAL).ok()?;
    field(&mut lines, "time")?.parse::<i64>().ok()?;
    let path = field(&mut lines, "path")?.to_owned();
    let regular = mode >> FILE_TYPE_SHIFT == REGULAR_TYPE;
    let ended = lines.next() == Some("") && lines.next().is_none();
    let valid = validate_quarantine(&path, &sha256, size).is_ok();
    (regular && ended && valid).then_some(Meta {
        size,
        sha256,
        mode,
        uid,
        gid,
        parent_uid,
        parent_mode,
        path,
    })
}


/// The facts of an opened vault file: regular, owned by the process user, one link, within the cap.
pub fn judge_vault_file(stat: &Stat, process_uid: u32, cap: u64) -> Result<u64, Fault> {
    let size = u64::try_from(stat.st_size).unwrap_or(u64::MAX);
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile || stat.st_uid != process_uid || stat.st_nlink != 1 || size > cap {
        Err(corrupt())
    } else {
        Ok(size)
    }
}


/// Opens a vault name without following and without blocking, and judges the handle; a missing name is `no_such_file`, a link `entry_corrupt`.
pub fn open_vault_file(vault: &OwnedFd, name: &str, cap: u64) -> Result<VaultFile, Fault> {
    let file = File::from(
        openat(
            vault,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|errno| if errno == Errno::LOOP { corrupt() } else { errno.into() })?,
    );
    let stat = fstat(&file)?;
    let size = judge_vault_file(&stat, rustix::process::geteuid().as_raw(), cap)?;
    Ok(VaultFile {
        file,
        id: identity_of(&stat),
        size,
    })
}


/// At most `size + 1` bytes: the caller compares what was read with what was judged.
pub fn read_capped(found: &VaultFile) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    (&found.file).take(found.size + 1).read_to_end(&mut bytes)?;
    Ok(bytes)
}


/// The `.meta` of the entry, read under its cap; a missing one is `no_such_entry`.
pub fn read_meta(vault: &OwnedFd, entry: u64) -> Result<(Meta, FileId), Fault> {
    let found = open_vault_file(vault, &format!("{entry}.meta"), MAX_META_BYTES).map_err(|failed| {
        if failed.word == WORD_NO_SUCH_FILE {
            fault(WORD_NO_SUCH_ENTRY)
        } else {
            failed
        }
    })?;
    let bytes = read_capped(&found)?;
    let text = String::from_utf8(bytes).map_err(|_| corrupt())?;
    parse_meta(&text).map(|meta| (meta, found.id)).ok_or_else(corrupt)
}


/// The `.bin` of the entry: its size must equal the record's before any byte is read, and its digest must equal the record's and the command's.
pub fn read_bin(vault: &OwnedFd, entry: u64, meta: &Meta, target: &RestoreTarget) -> Result<(Vec<u8>, FileId), Fault> {
    let found =
        open_vault_file(vault, &format!("{entry}.bin"), meta.size).map_err(
            |failed| {
                if failed.word == WORD_NO_SUCH_FILE {
                    corrupt()
                } else {
                    failed
                }
            },
        )?;
    if found.size != meta.size {
        Err(corrupt())?;
    }
    let bytes = read_capped(&found)?;
    let computed = format!("{:x}", Sha256::digest(&bytes));
    if computed == meta.sha256 && computed == target.sha256 {
        Ok((bytes, found.id))
    } else {
        Err(fault(WORD_DIGEST))
    }
}


/// The name must be free: a pin by `O_PATH` sees any file, link or mount point without reading it.
pub fn ensure_target_free(parent: &OwnedFd, leaf: &str) -> Result<(), Fault> {
    match pin(parent, leaf) {
        Ok(_found) => Err(fault(WORD_TARGET_EXISTS)),
        Err(failed) if failed.word == WORD_NO_SUCH_FILE => Ok(()),
        Err(failed) => Err(failed),
    }
}


/// The recorded owner and mode of the parent: another owner or mode means the directory is not the one the file left.
pub fn ensure_parent_unchanged(parent: &OwnedFd, meta: &Meta) -> Result<(), Fault> {
    let found = fstat(parent)?;
    if found.st_uid == meta.parent_uid && found.st_mode == meta.parent_mode {
        Ok(())
    } else {
        Err(fault(WORD_PARENT_CHANGED))
    }
}


/// Write, sync, `fchown`, then `fchmod` last (a chown clears the setuid bits), then sync the parent.
pub fn write_back(env: &QuarantineEnv, parent: &OwnedFd, file: &File, bytes: &[u8], meta: &Meta) -> io::Result<()> {
    (env.write)(file, bytes)?;
    fchown(file, Some(meta.uid), Some(meta.gid))?;
    file.set_permissions(Permissions::from_mode(meta.mode & PERMISSION_MASK))?;
    (env.sync_dir)(parent)
}


pub fn log_discard(failed: &Fault) {
    let word = failed.word;
    tracing::error!(word, "partial restored file not removed");
}


/// Creates the file `O_EXCL` without following, writes it, and removes it again (after an identity check) when anything fails.
pub fn create_back(env: &QuarantineEnv, parent: &OwnedFd, leaf: &str, bytes: &[u8], meta: &Meta) -> Result<(), Fault> {
    (env.step)(Step::BeforeCreate, parent, leaf);
    let created = File::from(
        openat(
            parent,
            leaf,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(|errno| {
            if errno == Errno::EXIST {
                fault(WORD_TARGET_EXISTS)
            } else {
                errno.into()
            }
        })?,
    );
    let id = identity_of(&fstat(&created)?);
    (env.step)(Step::AfterCreate, parent, leaf);
    write_back(env, parent, &created, bytes, meta).map_err(|_| {
        discard(parent, leaf, id).inspect_err(log_discard).ok();
        fault(WORD_RESTORE_WRITE)
    })
}


/// Removes the two files of the entry, each only while it is still the file that was read, then syncs the vault.
pub fn remove_entry(env: &QuarantineEnv, vault: &OwnedFd, entry: u64, meta_id: FileId, bin_id: FileId) -> Result<(), Fault> {
    discard(vault, &format!("{entry}.meta"), meta_id)?;
    discard(vault, &format!("{entry}.bin"), bin_id)?;
    Ok((env.sync_dir)(vault)?)
}


/// One order after the vault is open: the record, the bytes, the parent walk, the create and the removal of the entry.
pub fn restore_entry(env: &QuarantineEnv, vault: &OwnedFd, protected: &[FileId], target: &RestoreTarget) -> Result<Restored, Fault> {
    let (meta, meta_id) = read_meta(vault, target.entry)?;
    let (bytes, bin_id) = read_bin(vault, target.entry, &meta, target)?;
    let (directories, leaf) = split_path(&meta.path)?;
    let (parent, _parent_id, _parent_mount) = walk(env.mount_type, &directories, protected)?;
    ensure_parent_unchanged(&parent, &meta)?;
    ensure_target_free(&parent, leaf)?;
    create_back(env, &parent, leaf, &bytes, &meta)?;
    remove_entry(env, vault, target.entry, meta_id, bin_id).map_err(kept_fault)?;
    Ok(Restored {
        entry: target.entry,
        path: meta.path,
    })
}


/// The whole order on the blocking side.
pub fn restore(env: &QuarantineEnv, state: &StateDir, target: &RestoreTarget) -> Result<Restored, Fault> {
    validate_restore(target.entry, &target.sha256).map_err(|_| fault(WORD_INVALID))?;
    let protected = protected_directories(env, state)?;
    let vault = open_vault(state)?;
    restore_entry(env, &vault, &protected, target)
}


/// Runs the order on the blocking pool with its own copies, so the worker never blocks the channel.
pub async fn run_restore(env: &QuarantineEnv, state: &StateDir, target: &RestoreTarget) -> Result<Restored, Fault> {
    let owned_env = env.clone();
    let owned_state = StateDir {
        handle: state.handle.try_clone()?,
    };
    let owned_target = target.clone();
    tokio::task::spawn_blocking(move || restore(&owned_env, &owned_state, &owned_target)).await?
}


/// The record: the entry number as justification, fixed words and numbers, the restored path only through the audit's own escaping.
pub fn restore_record(tenant: &str, sequence: u64, entry: u64, result: &Result<Restored, Fault>) -> NewEntry {
    let (outcome, parameters) = match result {
        Ok(done) => (Outcome::Success, vec![("result", WORD_RESTORED.to_owned()), ("path", done.path.clone())]),
        Err(failed) => (
            Outcome::Failure,
            std::iter::once(("result", "failed".to_owned()))
                .chain(std::iter::once(("reason", failed.word.to_owned())))
                .chain(failed.errno.map(|code| ("errno", code.to_string())))
                .chain(failed.magic.map(|magic| ("fs_magic", format!("{magic:x}"))))
                .chain(failed.fs_type.clone().map(|kind| ("fs_type", kind)))
                .collect(),
        ),
    };
    command_entry(tenant, sequence, RESTORE_ACTION, outcome, Some(entry.to_string()), parameters)
}


/// Runs a restore and audits it.
pub async fn settle_restore(
    env: &QuarantineEnv,
    state: &StateDir,
    tenant: &str,
    audit: &core_config::types::SharedAuditFn,
    sequence: u64,
    target: RestoreTarget,
) {
    let result = run_restore(env, state, &target).await;
    let word = result.as_ref().map_or_else(|failed| failed.word, |_done| WORD_RESTORED);
    tracing::info!(sequence, word, "restore settled");
    audit(restore_record(tenant, sequence, target.entry, &result))
        .inspect_err(|error| tracing::error!(%error, "command audit failed"))
        .ok();
}
