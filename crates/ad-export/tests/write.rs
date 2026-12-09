#![cfg(target_os = "linux")]
#[path = "common/types.rs"]
mod types;


use ad_export::collect::{Collected, SearchCounts};
use ad_export::error::WriteError;
use ad_export::settings::{AdExportSettings, TenantEntry};
use ad_export::target::{
    check_rivals, dir_errno, id_at, leaf_of, open_target, plan_targets, protected_id, rival_clash, target_id, temp_guard, Dir, FileId, Target,
};
use ad_export::write::{
    clear_temp, fix_mode, group_fix, mode_errno, temp_name, write_snapshot, write_with, Steps, CREATE_MODE, REAL_STEPS, SNAPSHOT_MODE,
};
use ad_posture::limits::Limits;
use ad_posture::snapshot::{seal_digest, split_seal};
use attack_paths::snapshot::{check_bytes, SnapshotPolicy};
use core_config::secret::SecretRef;
use rustix::fs::{linkat, mknodat, openat, statat, symlinkat, unlinkat, AtFlags, FileType, Mode, OFlags, CWD};
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Barrier, LazyLock};
use std::thread;
use time::{Date, Month, OffsetDateTime};
use tracing::Dispatch;
use types::TestResult;


const MAX_AGE: u32 = 172_800;


const WRITES: usize = 100;


const READS: usize = 1_000;


const LEAF_FIT: usize = 200;


const LEAF_OVER: usize = 201;


const LEAF_LONG: usize = 300;


const NO_GROUP_WRITE: u32 = 0o750;


const GROUP_WRITABLE: u32 = 0o770;


const SAMPLE_YEAR: i32 = 2026;


const SAMPLE_DAY: u8 = 9;


const SAMPLE_HOUR: u8 = 1;


const PAIR: usize = 2;


const SIX: usize = 6;


const OTHER_GID: u32 = 2;


const TRIPLE: usize = 3;


const FIVE: usize = 5;


const TEN: usize = 10;


const ROTATION: usize = 7;


const MODE_BITS: u32 = 0o7777;


const INTERVAL: u64 = 3600;


const DEADLINE: u64 = 60;


const OLD: &[u8] = b"OLD SNAPSHOT BYTES";


pub static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| {
    Dispatch::new(
        tracing_subscriber::fmt()
            .with_writer(io::sink)
            .with_max_level(tracing::Level::TRACE)
            .finish(),
    )
});


pub fn logged<Output>(action: impl FnOnce() -> Output) -> Output {
    LazyLock::force(&ANCHOR);
    tracing::dispatcher::with_default(&ANCHOR, action)
}


pub fn now() -> Result<OffsetDateTime, Box<dyn std::error::Error>> {
    Ok(Date::from_calendar_date(SAMPLE_YEAR, Month::December, SAMPLE_DAY)?
        .with_hms(SAMPLE_HOUR, 0, 0)?
        .assume_utc())
}


pub fn collected_of(count: usize) -> Collected {
    Collected {
        entries: (0..count).map(|index| format!("{{\"n\":{index}}}").into_bytes()).collect(),
        counts: SearchCounts::default(),
    }
}


pub fn euid() -> u32 {
    rustix::process::geteuid().as_raw()
}


pub fn names(dir: &Path) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let mut found = fs::read_dir(dir)?
        .map(|entry| entry.map(|item| item.file_name().to_string_lossy().into_owned()))
        .collect::<Result<Vec<_>, _>>()?;
    found.sort();
    Ok(found)
}


pub fn target_in(dir: &Path, leaf: &str) -> Result<Target, WriteError> {
    open_target(&dir.join(leaf), euid())
}


pub fn old_file(dir: &Path) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let path = dir.join("snap.json");
    fs::write(&path, OLD)?;
    Ok(path)
}


pub fn denied() -> io::Error {
    io::Error::from(io::ErrorKind::PermissionDenied)
}


pub fn unlink_denied(_dir: &OwnedFd, _name: &str) -> io::Result<()> {
    Err(denied())
}


pub fn unlink_denied_when_present(dir: &OwnedFd, name: &str) -> io::Result<()> {
    match statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(_) => Err(denied()),
        Err(_) => Ok(()),
    }
}


pub fn create_denied(_dir: &OwnedFd, _name: &str) -> io::Result<File> {
    Err(denied())
}


pub fn chmod_denied(_file: &File, _group: Option<u32>) -> io::Result<()> {
    Err(denied())
}


pub fn chmod_wants_group(_file: &File, group: Option<u32>) -> io::Result<()> {
    group.map(|_| ()).ok_or_else(denied)
}


pub fn chmod_wants_no_group(_file: &File, group: Option<u32>) -> io::Result<()> {
    group.map_or(Ok(()), |_| Err(denied()))
}


pub fn write_half(file: &mut File, bytes: &[u8]) -> io::Result<()> {
    io::Write::write_all(file, bytes.get(..bytes.len() / PAIR).unwrap_or(OLD))?;
    Err(io::Error::from(io::ErrorKind::StorageFull))
}


pub fn sync_denied(_file: &File) -> io::Result<()> {
    Err(denied())
}


pub fn rename_denied(_dir: &OwnedFd, _from: &str, _to: &str) -> io::Result<()> {
    Err(denied())
}


pub fn rename_when_complete(dir: &OwnedFd, from: &str, to: &str) -> io::Result<()> {
    let mut file = File::from(openat(dir, from, OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty())?);
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    let complete = split_seal(&bytes).is_some_and(|(body, digits)| seal_digest(body).as_bytes() == digits);
    complete.then_some(()).ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))?;
    (REAL_STEPS.rename)(dir, from, to)
}


pub fn sync_dir_denied(_dir: &OwnedFd) -> io::Result<()> {
    Err(denied())
}


pub fn policy(now: OffsetDateTime) -> SnapshotPolicy {
    SnapshotPolicy {
        require_seal: true,
        max_age_seconds: MAX_AGE,
        now,
    }
}


pub fn mode_of(path: &Path) -> Result<u32, Box<dyn std::error::Error>> {
    Ok(fs::metadata(path)?.permissions().mode() & MODE_BITS)
}


#[test]
fn a_write_round_trips_with_mode_0640_and_leaves_no_temporary() -> TestResult {
    let dir = tempfile::tempdir()?;
    let target = target_in(dir.path(), "snap.json")?;
    let written = write_snapshot(&collected_of(PAIR), now()?, &target)?;
    let bytes = fs::read(dir.path().join("snap.json"))?;
    assert_eq!(u64::try_from(bytes.len())?, written.bytes);
    check_bytes(&bytes, &Limits::default(), &policy(now()?))?;
    assert_eq!(mode_of(&dir.path().join("snap.json"))?, SNAPSHOT_MODE);
    assert_eq!(names(dir.path())?, vec!["snap.json".to_owned()]);
    Ok(())
}


#[test]
fn two_writes_in_a_row_replace_and_never_append() -> TestResult {
    let dir = tempfile::tempdir()?;
    let target = target_in(dir.path(), "snap.json")?;
    write_snapshot(&collected_of(FIVE), now()?, &target)?;
    let second = target_in(dir.path(), "snap.json")?;
    write_snapshot(&collected_of(1), now()?, &second)?;
    let bytes = fs::read(dir.path().join("snap.json"))?;
    let verified = check_bytes(&bytes, &Limits::default(), &policy(now()?))?;
    assert!(!verified.seal_absent);
    assert!(bytes.windows(b"\"count\":1,".len()).any(|window| window == b"\"count\":1,"));
    assert_eq!(bytes.iter().filter(|byte| **byte == b'{').count(), PAIR);
    Ok(())
}


#[test]
fn a_reader_during_many_writes_sees_only_complete_valid_files() -> TestResult {
    let dir = tempfile::tempdir()?;
    let target = target_in(dir.path(), "snap.json")?;
    write_snapshot(&collected_of(1), now()?, &target)?;
    let path = dir.path().join("snap.json");
    let start = Barrier::new(PAIR);
    let clock = now()?;
    let (invalid, failed) = thread::scope(|scope| {
        let reader = scope.spawn(|| {
            start.wait();
            (0..READS)
                .filter(|_| {
                    fs::read(&path)
                        .map_err(|_| ())
                        .and_then(|bytes| check_bytes(&bytes, &Limits::default(), &policy(clock)).map(|_| ()).map_err(|_| ()))
                        .is_err()
                })
                .count()
        });
        let writer = scope.spawn(|| {
            start.wait();
            (0..WRITES)
                .filter(|round| write_snapshot(&collected_of(round % ROTATION + 1), clock, &target).is_err())
                .count()
        });
        (reader.join().unwrap_or(READS), writer.join().unwrap_or(WRITES))
    });
    assert_eq!((invalid, failed), (0, 0));
    Ok(())
}


#[test]
fn each_failing_step_keeps_the_old_file_and_leaves_no_temporary() -> TestResult {
    let cases: [(Steps, WriteError); SIX] = [
        (
            Steps {
                chmod: chmod_denied,
                ..REAL_STEPS
            },
            WriteError::ModeFailed(io::ErrorKind::PermissionDenied),
        ),
        (
            Steps {
                write: write_half,
                ..REAL_STEPS
            },
            WriteError::WriteFailed(io::ErrorKind::StorageFull),
        ),
        (
            Steps {
                sync: sync_denied,
                ..REAL_STEPS
            },
            WriteError::SyncFailed(io::ErrorKind::PermissionDenied),
        ),
        (
            Steps {
                rename: rename_denied,
                ..REAL_STEPS
            },
            WriteError::RenameFailed(io::ErrorKind::PermissionDenied),
        ),
        (
            Steps {
                create: create_denied,
                ..REAL_STEPS
            },
            WriteError::TempRefused(io::ErrorKind::PermissionDenied),
        ),
        (
            Steps {
                unlink: unlink_denied,
                ..REAL_STEPS
            },
            WriteError::TempRefused(io::ErrorKind::PermissionDenied),
        ),
    ];
    cases.iter().try_for_each(|(steps, expected)| {
        let dir = tempfile::tempdir()?;
        let path = old_file(dir.path())?;
        let target = target_in(dir.path(), "snap.json")?;
        let result = write_with(&collected_of(PAIR), now()?, &target, steps, Limits::default().max_bytes);
        assert_eq!(result, Err(*expected));
        assert_eq!(fs::read(&path)?, OLD);
        assert_eq!(names(dir.path())?, vec!["snap.json".to_owned()]);
        Ok::<(), Box<dyn std::error::Error>>(())
    })
}


#[test]
fn a_directory_sync_failure_leaves_the_new_complete_file_in_place() -> TestResult {
    let dir = tempfile::tempdir()?;
    old_file(dir.path())?;
    let target = target_in(dir.path(), "snap.json")?;
    let steps = Steps {
        sync_dir: sync_dir_denied,
        ..REAL_STEPS
    };
    let clock = now()?;
    let result = logged(|| write_with(&collected_of(PAIR), clock, &target, &steps, Limits::default().max_bytes));
    assert_eq!(result, Err(WriteError::DirSyncFailed(io::ErrorKind::PermissionDenied)));
    check_bytes(&fs::read(dir.path().join("snap.json"))?, &Limits::default(), &policy(now()?))?;
    assert_eq!(names(dir.path())?, vec!["snap.json".to_owned()]);
    Ok(())
}


#[test]
fn the_file_is_complete_before_the_rename() -> TestResult {
    let dir = tempfile::tempdir()?;
    let target = target_in(dir.path(), "snap.json")?;
    let steps = Steps {
        rename: rename_when_complete,
        ..REAL_STEPS
    };
    write_with(&collected_of(TRIPLE), now()?, &target, &steps, Limits::default().max_bytes)?;
    check_bytes(&fs::read(dir.path().join("snap.json"))?, &Limits::default(), &policy(now()?))?;
    Ok(())
}


#[test]
fn a_temporary_that_cannot_be_removed_after_a_failure_is_left_and_the_next_write_clears_it() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = old_file(dir.path())?;
    let target = target_in(dir.path(), "snap.json")?;
    let steps = Steps {
        sync: sync_denied,
        unlink: unlink_denied_when_present,
        ..REAL_STEPS
    };
    let clock = now()?;
    let result = logged(|| write_with(&collected_of(PAIR), clock, &target, &steps, Limits::default().max_bytes));
    assert_eq!(result, Err(WriteError::SyncFailed(io::ErrorKind::PermissionDenied)));
    assert_eq!(fs::read(&path)?, OLD);
    assert_eq!(names(dir.path())?, vec![".snap.json.ostyr-tmp".to_owned(), "snap.json".to_owned()]);
    write_snapshot(&collected_of(PAIR), now()?, &target)?;
    assert_eq!(names(dir.path())?, vec!["snap.json".to_owned()]);
    Ok(())
}


#[test]
fn a_leftover_temporary_from_a_killed_run_is_cleared_at_the_next_write() -> TestResult {
    let dir = tempfile::tempdir()?;
    fs::write(dir.path().join(temp_name("snap.json")), b"half written")?;
    let target = target_in(dir.path(), "snap.json")?;
    write_snapshot(&collected_of(PAIR), now()?, &target)?;
    assert_eq!(names(dir.path())?, vec!["snap.json".to_owned()]);
    check_bytes(&fs::read(dir.path().join("snap.json"))?, &Limits::default(), &policy(now()?))?;
    Ok(())
}


#[test]
fn a_directory_at_the_temporary_name_is_refused_and_the_old_file_stays() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = old_file(dir.path())?;
    fs::create_dir(dir.path().join(temp_name("snap.json")))?;
    let target = target_in(dir.path(), "snap.json")?;
    let result = write_snapshot(&collected_of(PAIR), now()?, &target);
    assert!(matches!(result, Err(WriteError::TempRefused(_))));
    assert_eq!(fs::read(&path)?, OLD);
    Ok(())
}


#[test]
fn a_missing_temporary_is_fine_and_clear_temp_reports_other_errors() -> TestResult {
    let dir = tempfile::tempdir()?;
    let target = target_in(dir.path(), "snap.json")?;
    clear_temp(&target, &temp_name("snap.json"), &REAL_STEPS)?;
    let refusing = Steps {
        unlink: unlink_denied,
        ..REAL_STEPS
    };
    assert_eq!(
        clear_temp(&target, &temp_name("snap.json"), &refusing),
        Err(WriteError::TempRefused(io::ErrorKind::PermissionDenied))
    );
    Ok(())
}


#[test]
fn the_group_is_fixed_only_when_it_differs() -> TestResult {
    assert_eq!(group_fix(1, 1), None);
    assert_eq!(group_fix(1, OTHER_GID), Some(OTHER_GID));
    let dir = tempfile::tempdir()?;
    let old = old_file(dir.path())?;
    let real = target_in(dir.path(), "snap.json")?;
    let other = Target {
        dir: Dir {
            fd: real.dir.fd,
            gid: real.dir.gid + 1,
        },
        leaf: real.leaf,
        dir_id: real.dir_id,
        existing: real.existing,
        index: 0,
        rivals: Vec::new(),
        protected: Vec::new(),
    };
    let wants = Steps {
        chmod: chmod_wants_group,
        ..REAL_STEPS
    };
    write_with(&collected_of(1), now()?, &other, &wants, Limits::default().max_bytes)?;
    assert_ne!(fs::read(&old)?, OLD);
    let refuses = Steps {
        chmod: chmod_wants_no_group,
        ..REAL_STEPS
    };
    let same = Target {
        dir: Dir {
            fd: other.dir.fd,
            gid: real.dir.gid,
        },
        leaf: other.leaf,
        dir_id: other.dir_id,
        existing: other.existing,
        index: 0,
        rivals: Vec::new(),
        protected: Vec::new(),
    };
    write_with(&collected_of(1), now()?, &same, &refuses, Limits::default().max_bytes)?;
    Ok(())
}


#[test]
fn the_real_mode_step_accepts_the_files_own_group() -> TestResult {
    let dir = tempfile::tempdir()?;
    let file = File::create(dir.path().join("x"))?;
    let gid = rustix::fs::fstat(&file)?.st_gid;
    fix_mode(&file, Some(gid))?;
    fix_mode(&file, None)?;
    assert_eq!(mode_of(&dir.path().join("x"))?, SNAPSHOT_MODE);
    Ok(())
}


#[test]
fn a_symlink_at_the_final_name_is_refused_and_its_target_untouched() -> TestResult {
    let dir = tempfile::tempdir()?;
    let victim = dir.path().join("victim");
    fs::write(&victim, OLD)?;
    symlink(&victim, dir.path().join("snap.json"))?;
    assert!(matches!(target_in(dir.path(), "snap.json"), Err(WriteError::BadTarget)));
    assert_eq!(fs::read(&victim)?, OLD);
    Ok(())
}


#[test]
fn a_symlink_planted_after_the_check_is_refused_at_write() -> TestResult {
    let dir = tempfile::tempdir()?;
    let target = target_in(dir.path(), "snap.json")?;
    let victim = dir.path().join("victim");
    fs::write(&victim, OLD)?;
    symlink(&victim, dir.path().join("snap.json"))?;
    assert_eq!(write_snapshot(&collected_of(1), now()?, &target), Err(WriteError::BadTarget));
    assert_eq!(fs::read(&victim)?, OLD);
    assert_eq!(names(dir.path())?, vec!["snap.json".to_owned(), "victim".to_owned()]);
    Ok(())
}


#[test]
fn a_fifo_and_a_directory_at_the_final_name_are_refused() -> TestResult {
    let dir = tempfile::tempdir()?;
    let fifo_dir = tempfile::tempdir()?;
    mknodat(
        CWD,
        fifo_dir.path().join("snap.json").as_path(),
        FileType::Fifo,
        Mode::from_raw_mode(SNAPSHOT_MODE),
        0,
    )?;
    assert!(matches!(target_in(fifo_dir.path(), "snap.json"), Err(WriteError::BadTarget)));
    fs::create_dir(dir.path().join("snap.json"))?;
    assert!(matches!(target_in(dir.path(), "snap.json"), Err(WriteError::BadTarget)));
    Ok(())
}


#[test]
fn a_hard_linked_final_name_is_replaced_and_the_other_name_keeps_its_bytes() -> TestResult {
    let dir = tempfile::tempdir()?;
    let other = dir.path().join("other");
    fs::write(&other, OLD)?;
    fs::hard_link(&other, dir.path().join("snap.json"))?;
    let target = target_in(dir.path(), "snap.json")?;
    write_snapshot(&collected_of(1), now()?, &target)?;
    assert_eq!(fs::read(&other)?, OLD);
    check_bytes(&fs::read(dir.path().join("snap.json"))?, &Limits::default(), &policy(now()?))?;
    Ok(())
}


#[test]
fn a_group_writable_directory_is_refused() -> TestResult {
    let dir = tempfile::tempdir()?;
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(GROUP_WRITABLE))?;
    assert!(matches!(target_in(dir.path(), "snap.json"), Err(WriteError::DirRefused(_))));
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(NO_GROUP_WRITE))?;
    assert!(target_in(dir.path(), "snap.json").is_ok());
    Ok(())
}


#[test]
fn a_missing_a_relative_and_a_symlinked_parent_are_refused() -> TestResult {
    let dir = tempfile::tempdir()?;
    assert!(matches!(
        open_target(&dir.path().join("none/snap.json"), euid()),
        Err(WriteError::DirFailed(io::ErrorKind::NotFound))
    ));
    assert!(matches!(open_target(Path::new("snap.json"), euid()), Err(WriteError::DirRefused(_))));
    let real = dir.path().join("real");
    fs::create_dir(&real)?;
    symlink(&real, dir.path().join("link"))?;
    assert!(matches!(
        open_target(&dir.path().join("link/snap.json"), euid()),
        Err(WriteError::DirFailed(_))
    ));
    Ok(())
}


#[test]
fn the_leaf_grammar() -> TestResult {
    assert_eq!(leaf_of(Path::new("/")), Err(WriteError::BadTarget));
    assert_eq!(leaf_of(Path::new("/a/.snap")), Err(WriteError::BadTarget));
    assert_eq!(leaf_of(Path::new(std::ffi::OsStr::from_bytes(b"/a/\xff"))), Err(WriteError::BadTarget));
    assert_eq!(leaf_of(Path::new(&format!("/a/{}", "x".repeat(LEAF_OVER)))), Err(WriteError::BadTarget));
    let fit = "x".repeat(LEAF_FIT);
    assert_eq!(leaf_of(Path::new(&format!("/a/{fit}"))), Ok(fit.as_str()));
    let dir = tempfile::tempdir()?;
    assert!(target_in(dir.path(), &fit).is_ok());
    Ok(())
}


#[test]
fn a_target_identity_is_absent_regular_or_refused() -> TestResult {
    let dir = tempfile::tempdir()?;
    let handle = open_target(&dir.path().join("snap.json"), euid())?.dir.fd;
    assert_eq!(target_id(&handle, "snap.json"), Ok(None));
    assert_eq!(target_id(&handle, &"a".repeat(LEAF_LONG)), Err(WriteError::BadTarget));
    fs::write(dir.path().join("snap.json"), OLD)?;
    assert!(target_id(&handle, "snap.json")?.is_some());
    Ok(())
}


#[test]
fn the_cap_is_refused_before_any_file_is_created() -> TestResult {
    let dir = tempfile::tempdir()?;
    let target = target_in(dir.path(), "snap.json")?;
    let result = write_with(&collected_of(TRIPLE), now()?, &target, &REAL_STEPS, 1);
    assert_eq!(result, Err(WriteError::OverCap));
    assert!(names(dir.path())?.is_empty());
    let bad = Collected {
        entries: vec![b"{},{}".to_vec()],
        counts: SearchCounts::default(),
    };
    assert_eq!(write_snapshot(&bad, now()?, &target), Err(WriteError::BadEntry));
    assert!(names(dir.path())?.is_empty());
    Ok(())
}


pub fn tenant(snapshot: &Path, ca: &Path) -> TenantEntry {
    TenantEntry {
        name: "t".to_owned(),
        snapshot_file: snapshot.display().to_string(),
        ldaps_url: "ldaps://dc.example".to_owned(),
        bind_dn: "CN=x".to_owned(),
        base_dn: "DC=x".to_owned(),
        ca_file: ca.display().to_string(),
        bind_password: SecretRef("sops:a.yaml#k".to_owned()),
    }
}


pub fn settings_of(tenants: Vec<TenantEntry>, audit: &Path, age: &Path) -> AdExportSettings {
    AdExportSettings {
        audit_file: audit.display().to_string(),
        secrets_dir: "/s".to_owned(),
        age_key_file: age.display().to_string(),
        interval_seconds: INTERVAL,
        deadline_seconds: DEADLINE,
        tenants,
    }
}


#[test]
fn two_tenants_on_one_file_are_both_refused_and_the_third_runs() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let ca = root.join("ca.pem");
    fs::write(&ca, b"ca")?;
    let tenants = vec![
        tenant(&root.join("a.json"), &ca),
        tenant(&root.join("a.json"), &ca),
        tenant(&root.join("c.json"), &ca),
    ];
    let plan = plan_targets(
        &settings_of(tenants, &root.join("audit"), &root.join("age")),
        &root.join("settings.yaml"),
        euid(),
    );
    assert!(matches!(plan.first(), Some(Err(WriteError::Collision(0)))));
    assert!(matches!(plan.get(1), Some(Err(WriteError::Collision(1)))));
    assert!(matches!(plan.get(PAIR), Some(Ok(_))));
    Ok(())
}


#[test]
fn a_hard_link_between_two_tenants_files_refuses_both() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let ca = root.join("ca.pem");
    fs::write(&ca, b"ca")?;
    fs::write(root.join("a.json"), OLD)?;
    fs::hard_link(root.join("a.json"), root.join("b.json"))?;
    let tenants = vec![tenant(&root.join("a.json"), &ca), tenant(&root.join("b.json"), &ca)];
    let plan = plan_targets(
        &settings_of(tenants, &root.join("audit"), &root.join("age")),
        &root.join("settings.yaml"),
        euid(),
    );
    assert!(matches!(plan.first(), Some(Err(WriteError::Collision(0)))));
    assert!(matches!(plan.get(1), Some(Err(WriteError::Collision(1)))));
    Ok(())
}


#[test]
fn a_snapshot_that_is_a_protected_file_is_refused_for_each_kind() -> TestResult {
    let kinds = ["ca", "audit", "age", "settings"];
    kinds.iter().try_for_each(|kind| {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let protected = root.join("protected");
        fs::write(&protected, b"p")?;
        fs::hard_link(&protected, root.join("snap.json"))?;
        let other = root.join("other");
        fs::write(&other, b"o")?;
        let pick = |name: &str| if *kind == name { protected.clone() } else { other.clone() };
        let settings = settings_of(vec![tenant(&root.join("snap.json"), &pick("ca"))], &pick("audit"), &pick("age"));
        let plan = plan_targets(&settings, &pick("settings"), euid());
        assert!(matches!(plan.first(), Some(Err(WriteError::Collision(0)))), "{kind}");
        Ok::<(), Box<dyn std::error::Error>>(())
    })
}


#[test]
fn distinct_files_and_unreadable_protected_paths_pass_and_a_dot_leaf_is_refused_alone() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let missing = root.join("missing");
    let tenants = vec![tenant(&root.join("a.json"), &missing), tenant(&root.join(".b.json"), &missing)];
    let plan = logged(|| plan_targets(&settings_of(tenants, &missing, &missing), &missing, euid()));
    assert!(matches!(plan.first(), Some(Ok(_))));
    assert!(matches!(plan.get(1), Some(Err(WriteError::BadTarget))));
    assert_eq!(protected_id(&missing.display().to_string()), None);
    Ok(())
}


#[test]
fn every_error_has_fixed_text_without_a_path() -> TestResult {
    let kind = io::ErrorKind::PermissionDenied;
    let all = [
        WriteError::BadEntry,
        WriteError::OverCap,
        WriteError::BadClock,
        WriteError::BadTarget,
        WriteError::DirRefused("reason"),
        WriteError::DirFailed(kind),
        WriteError::Collision(PAIR),
        WriteError::TempRefused(kind),
        WriteError::TempSwapped,
        WriteError::TempProtected,
        WriteError::ModeFailed(kind),
        WriteError::WriteFailed(kind),
        WriteError::SyncFailed(kind),
        WriteError::RenameFailed(kind),
        WriteError::DirSyncFailed(kind),
    ];
    let texts: Vec<String> = all.iter().map(ToString::to_string).collect();
    assert!(texts.iter().all(|text| !text.contains('/')));
    assert_eq!(texts.len(), all.len());
    Ok(())
}


pub fn create_then_swap_for_symlink(dir: &OwnedFd, name: &str) -> io::Result<File> {
    let file = (REAL_STEPS.create)(dir, name)?;
    unlinkat(dir, name, AtFlags::empty())?;
    symlinkat("victim", dir, name)?;
    Ok(file)
}


pub fn create_then_swap_for_file(dir: &OwnedFd, name: &str) -> io::Result<File> {
    let file = (REAL_STEPS.create)(dir, name)?;
    unlinkat(dir, name, AtFlags::empty())?;
    drop(File::from(openat(
        dir,
        name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL,
        Mode::from_raw_mode(CREATE_MODE),
    )?));
    Ok(file)
}


pub fn create_then_link_rival_temp(dir: &OwnedFd, name: &str) -> io::Result<File> {
    let file = (REAL_STEPS.create)(dir, name)?;
    linkat(dir, name, dir, ".A.json.ostyr-tmp", AtFlags::empty())?;
    Ok(file)
}


pub fn create_then_link_rival_final(dir: &OwnedFd, name: &str) -> io::Result<File> {
    let file = (REAL_STEPS.create)(dir, name)?;
    linkat(dir, name, dir, "A.json", AtFlags::empty())?;
    Ok(file)
}


pub fn pair_plan(root: &Path) -> Result<Vec<Result<Target, WriteError>>, Box<dyn std::error::Error>> {
    let ca = root.join("ca.pem");
    fs::write(&ca, b"ca")?;
    let tenants = vec![tenant(&root.join("a.json"), &ca), tenant(&root.join("A.json"), &ca)];
    Ok(plan_targets(
        &settings_of(tenants, &root.join("audit"), &root.join("age")),
        &root.join("settings.yaml"),
        euid(),
    ))
}


pub fn first_of(plan: &[Result<Target, WriteError>]) -> Result<&Target, Box<dyn std::error::Error>> {
    Ok(plan.first().ok_or("no target")?.as_ref().map_err(|error| *error)?)
}


#[test]
fn a_temporary_replaced_before_the_rename_is_refused_and_the_final_name_stays() -> TestResult {
    let doubles: [fn(&OwnedFd, &str) -> io::Result<File>; PAIR] = [create_then_swap_for_symlink, create_then_swap_for_file];
    doubles.iter().try_for_each(|create| {
        let dir = tempfile::tempdir()?;
        let path = old_file(dir.path())?;
        fs::write(dir.path().join("victim"), OLD)?;
        let target = target_in(dir.path(), "snap.json")?;
        let steps = Steps {
            create: *create,
            ..REAL_STEPS
        };
        let result = write_with(&collected_of(PAIR), now()?, &target, &steps, Limits::default().max_bytes);
        assert_eq!(result, Err(WriteError::TempSwapped));
        assert_eq!(fs::read(&path)?, OLD);
        assert!(!fs::symlink_metadata(&path)?.file_type().is_symlink());
        assert_eq!(fs::read(dir.path().join("victim"))?, OLD);
        assert_eq!(names(dir.path())?, vec!["snap.json".to_owned(), "victim".to_owned()]);
        Ok::<(), Box<dyn std::error::Error>>(())
    })
}


#[test]
fn a_protected_file_at_the_temporary_name_is_refused_at_plan_and_at_write() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let audit = root.join("audit");
    fs::write(&audit, b"audit log")?;
    let ca = root.join("ca.pem");
    fs::write(&ca, b"ca")?;
    let settings = settings_of(vec![tenant(&root.join("snap.json"), &ca)], &audit, &root.join("age"));
    let plan = plan_targets(&settings, &root.join("settings.yaml"), euid());
    let target = first_of(&plan)?;
    fs::hard_link(&audit, root.join(temp_name("snap.json")))?;
    assert_eq!(write_snapshot(&collected_of(1), now()?, target), Err(WriteError::TempProtected));
    assert_eq!(fs::read(&audit)?, b"audit log");
    assert!(root.join(temp_name("snap.json")).exists());
    let refused = plan_targets(&settings, &root.join("settings.yaml"), euid());
    assert!(matches!(refused.first(), Some(Err(WriteError::TempProtected))));
    assert_eq!(fs::read(&audit)?, b"audit log");
    Ok(())
}


#[test]
fn leaves_of_two_tenants_that_resolve_to_one_file_are_refused_before_the_rename() -> TestResult {
    let doubles: [fn(&OwnedFd, &str) -> io::Result<File>; PAIR] = [create_then_link_rival_temp, create_then_link_rival_final];
    doubles.iter().try_for_each(|create| {
        let dir = tempfile::tempdir()?;
        let plan = pair_plan(dir.path())?;
        assert!(plan.iter().all(Result::is_ok));
        let steps = Steps {
            create: *create,
            ..REAL_STEPS
        };
        let result = write_with(&collected_of(1), now()?, first_of(&plan)?, &steps, Limits::default().max_bytes);
        assert_eq!(result, Err(WriteError::Collision(0)));
        assert!(!dir.path().join("a.json").exists());
        Ok::<(), Box<dyn std::error::Error>>(())
    })
}


#[test]
fn a_rival_leaf_that_became_the_same_existing_file_is_refused_at_write() -> TestResult {
    let dir = tempfile::tempdir()?;
    fs::write(dir.path().join("a.json"), OLD)?;
    let plan = pair_plan(dir.path())?;
    fs::hard_link(dir.path().join("a.json"), dir.path().join("A.json"))?;
    assert_eq!(write_snapshot(&collected_of(1), now()?, first_of(&plan)?), Err(WriteError::Collision(0)));
    assert_eq!(fs::read(dir.path().join("a.json"))?, OLD);
    Ok(())
}


#[test]
fn two_distinct_leaves_in_one_directory_both_write() -> TestResult {
    let dir = tempfile::tempdir()?;
    let plan = pair_plan(dir.path())?;
    let moment = now()?;
    plan.iter().try_for_each(|result| {
        write_snapshot(&collected_of(1), moment, result.as_ref().map_err(|error| *error)?)?;
        Ok::<(), Box<dyn std::error::Error>>(())
    })?;
    assert_eq!(names(dir.path())?, vec!["A.json".to_owned(), "a.json".to_owned(), "ca.pem".to_owned()]);
    Ok(())
}


#[test]
fn a_name_the_filesystem_refuses_is_a_named_dir_failure_not_absent() -> TestResult {
    let dir = tempfile::tempdir()?;
    let target = target_in(dir.path(), "snap.json")?;
    let long = "x".repeat(LEAF_LONG);
    assert!(matches!(id_at(&target.dir.fd, &long), Err(WriteError::DirFailed(_))));
    assert_eq!(id_at(&target.dir.fd, "absent")?, None);
    Ok(())
}


#[test]
fn a_failing_lookup_in_a_guard_or_a_rival_check_is_a_named_dir_failure() -> TestResult {
    let dir = tempfile::tempdir()?;
    let mut target = target_in(dir.path(), "snap.json")?;
    let own = FileId { device: 0, inode: 0 };
    let long = "x".repeat(LEAF_LONG);
    let fits_alone = "y".repeat(LEAF_FIT + FIVE * TEN);
    assert!(matches!(temp_guard(&target.dir.fd, &fits_alone, &[]), Err(WriteError::DirFailed(_))));
    assert!(matches!(rival_clash(&target.dir.fd, &long, own, "other"), Err(WriteError::DirFailed(_))));
    assert!(matches!(
        rival_clash(&target.dir.fd, "snap.json", own, &long),
        Err(WriteError::DirFailed(_))
    ));
    assert!(matches!(
        rival_clash(&target.dir.fd, "snap.json", own, &fits_alone),
        Err(WriteError::DirFailed(_))
    ));
    target.rivals = vec![long];
    assert!(matches!(check_rivals(&target, own), Err(WriteError::DirFailed(_))));
    Ok(())
}


#[test]
fn an_errno_maps_to_a_fixed_error_kind() -> TestResult {
    assert_eq!(
        dir_errno(rustix::io::Errno::IO),
        WriteError::DirFailed(io::Error::from(rustix::io::Errno::IO).kind())
    );
    assert_eq!(
        mode_errno(rustix::io::Errno::IO),
        WriteError::ModeFailed(io::Error::from(rustix::io::Errno::IO).kind())
    );
    Ok(())
}


#[test]
fn the_same_leaf_in_two_directories_is_not_a_collision() -> TestResult {
    let first = tempfile::tempdir()?;
    let second = tempfile::tempdir()?;
    let ca = first.path().join("ca.pem");
    fs::write(&ca, b"ca")?;
    let tenants = vec![tenant(&first.path().join("a.json"), &ca), tenant(&second.path().join("a.json"), &ca)];
    let plan = plan_targets(&settings_of(tenants, &first.path().join("audit"), &first.path().join("age")), &ca, euid());
    assert!(plan.iter().all(Result::is_ok));
    Ok(())
}
