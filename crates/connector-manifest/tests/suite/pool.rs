use crate::common::types::{Failure, TestResult};
use crate::pool_support::{env, hold_lease, marker_exists, pool_of, runner_gid, set_mode, Env, OPEN, SEM_HEADER, SHM_HEADER};
use crate::support::run_base;
use connector_manifest::error::ConnectorError;
use connector_manifest::pool::{
    account_ids, allocate, check_proc_mount, check_range, dirty_reason, keys_hold, marker_present, open_pool, process_uids, processes_hold,
    quarantine, rows_hold, scan_proc, system_pool_config, tables_hold, try_uid, Attempt, Lease, Pool, ProcScan, MAX_ACCOUNT_FILE_BYTES,
    MAX_IPC_BYTES, POOL_BASE_UID, POOL_SIZE,
};
use std::fs;
use std::fs::File;
use std::os::fd::OwnedFd;
use std::path::Path;
use std::thread::sleep;
use std::time::Duration;
use tempfile::TempDir;


const BASE_OFFSET: u32 = 100;


fn base_uid() -> u32 {
    run_base(BASE_OFFSET)
}


const TABLE_SIZE: u32 = 4;


const TWO_UIDS: u32 = 2;


const SETTLE_ATTEMPTS: u32 = 1_000;


const SETTLE_PAUSE: Duration = Duration::from_millis(10);


const THREE_UIDS: u32 = 3;


const UNUSED_UID: u32 = 61_999;


const PINNED_BASE: u32 = 59_000;


const PINNED_SIZE: u32 = 64;


const PINNED_PROC_ENTRIES: usize = 262_144;


const FOREIGN_UID: u32 = 1;


const FOREIGN_GID: u32 = 2;


const FOREIGN_CUID: u32 = 3;


const FOREIGN_CGID: u32 = 4;


const MIXED_UIDS: [u32; 4] = [1, 2, 3, 4];


const ID_POSITIONS: [usize; 2] = [2, 3];


const ID_VALUES: [u64; 2] = [7, 8];


const NOT_UTF8: [u8; 2] = [0xff, 0xfe];


const OVERLAP_BEFORE: u32 = 100;


const OVERLAP_LENGTH: u32 = 200;


const TOUCHING_LENGTH: u32 = 10;


const SECOND_PAST_BASE_OFFSET: u32 = 102;


fn second_past_base() -> u32 {
    run_base(SECOND_PAST_BASE_OFFSET)
}


const THIRD_PAST_BASE_OFFSET: u32 = 103;


fn third_past_base() -> u32 {
    run_base(THIRD_PAST_BASE_OFFSET)
}


const OTHER_UID: u32 = 4_242;


const SHM_FILLER: &str = "0 0 644 4096 1 0 0";


const SEM_FILLER: &str = "0 0 600 1";


const TRAILER: &str = "0 0 0 0 0";


const KEY_LINE: &str = " 1 1/1 1/200 9/20000";


fn status_text(uid: u32) -> String {
    format!("Name:\tx\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\nGid:\t{uid}\t{uid}\t{uid}\t{uid}\n")
}


fn fake_proc(entries: &[(&str, Option<String>)]) -> Result<TempDir, Failure> {
    let root = tempfile::tempdir()?;
    entries.iter().try_for_each(|(name, status)| -> Result<(), Failure> {
        fs::create_dir(root.path().join(name))?;
        status
            .as_ref()
            .map_or(Ok(()), |text| fs::write(root.path().join(name).join("status"), text))?;
        Ok(())
    })?;
    Ok(root)
}


fn with_proc(env: &mut Env, entries: &[(&str, Option<String>)]) -> Result<TempDir, Failure> {
    let root = fake_proc(entries)?;
    env.config.proc_root = root.path().to_path_buf();
    Ok(root)
}


fn dummy_lease(uid: u32) -> Result<Lease, Failure> {
    Ok(Lease {
        uid,
        gid: uid,
        file: OwnedFd::from(File::open("/dev/null")?),
    })
}


fn shm_row(uid: u32, gid: u32, creator_uid: u32, creator_gid: u32) -> String {
    format!("{SHM_FILLER} {uid} {gid} {creator_uid} {creator_gid} {TRAILER}")
}


#[test]
fn two_allocations_get_two_distinct_uids_in_order() -> TestResult {
    let environment = env(base_uid(), TABLE_SIZE)?;
    let pool = pool_of(&environment)?;
    let first = allocate(&pool)?;
    let second = allocate(&pool)?;
    assert_eq!((first.uid, first.gid), (base_uid(), base_uid()));
    assert_eq!((second.uid, second.gid), (base_uid() + 1, base_uid() + 1));
    Ok(())
}


/// Polls `allocate` (hang guard, not a speed bound) until `settled` accepts the answer: a released lock may be held briefly by a parallel fork.
fn allocate_settled(pool: &Pool, settled: fn(&Result<Lease, ConnectorError>) -> bool) -> Result<Lease, ConnectorError> {
    (0..SETTLE_ATTEMPTS)
        .find_map(|_attempt| {
            let answer = allocate(pool);
            if settled(&answer) {
                Some(answer)
            } else {
                sleep(SETTLE_PAUSE);
                None
            }
        })
        .unwrap_or_else(|| allocate(pool))
}


fn is_free(answer: &Result<Lease, ConnectorError>) -> bool {
    answer.is_ok()
}


fn is_not_both_busy(answer: &Result<Lease, ConnectorError>) -> bool {
    !matches!(answer, Err(ConnectorError::PoolExhausted { busy: TWO_UIDS, .. }))
}


#[test]
fn a_pool_without_a_free_uid_is_exhausted_by_name_and_a_drop_frees_one() -> TestResult {
    let environment = env(base_uid(), TWO_UIDS)?;
    let pool = pool_of(&environment)?;
    let first = allocate(&pool)?;
    let second = allocate(&pool)?;
    assert!(matches!(
        allocate(&pool),
        Err(ConnectorError::PoolExhausted {
            size: TWO_UIDS,
            busy: TWO_UIDS,
            quarantined: 0
        })
    ));
    drop(first);
    let kept = allocate_settled(&pool, is_free)?;
    assert_eq!(kept.uid, base_uid());
    quarantine(&pool, base_uid() + 1, "test", "pkg", "1.0.0")?;
    drop(second);
    assert!(matches!(
        allocate_settled(&pool, is_not_both_busy),
        Err(ConnectorError::PoolExhausted {
            size: TWO_UIDS,
            busy: 1,
            quarantined: 1
        })
    ));
    Ok(())
}


#[test]
fn a_holder_killed_with_sigkill_frees_its_lease_at_once() -> TestResult {
    let environment = env(base_uid(), TWO_UIDS)?;
    let pool = pool_of(&environment)?;
    let mut holder = hold_lease(&environment.config.lease_dir.join(base_uid().to_string()))?;
    let beside = allocate(&pool)?;
    assert_eq!(beside.uid, base_uid() + 1, "the held uid is skipped");
    drop(beside);
    holder.kill()?;
    holder.wait()?;
    assert_eq!(allocate(&pool)?.uid, base_uid(), "the kernel released the lock with the process");
    Ok(())
}


#[test]
fn a_quarantined_uid_is_skipped_and_the_marker_survives_a_new_pool() -> TestResult {
    let environment = env(base_uid(), THREE_UIDS)?;
    let pool = pool_of(&environment)?;
    quarantine(&pool, base_uid(), "test", "pkg", "1.0.0")?;
    assert!(marker_exists(&environment, base_uid()));
    assert_eq!(allocate(&pool)?.uid, base_uid() + 1);
    let reopened = pool_of(&environment)?;
    assert_eq!(allocate(&reopened)?.uid, base_uid() + 1);
    Ok(())
}


#[test]
fn a_live_process_of_the_uid_makes_it_busy_and_a_cut_scan_is_not_busy() -> TestResult {
    let mut environment = env(base_uid(), THREE_UIDS)?;
    let _proc = with_proc(&mut environment, &[("10", Some(status_text(base_uid())))])?;
    let pool = pool_of(&environment)?;
    assert_eq!(allocate(&pool)?.uid, base_uid() + 1);
    let mut cut = env(base_uid(), THREE_UIDS)?;
    cut.config.max_proc_entries = 1;
    let _cut_proc = with_proc(&mut cut, &[("10", Some(status_text(OTHER_UID))), ("11", Some(status_text(OTHER_UID)))])?;
    assert_eq!(allocate(&pool_of(&cut)?)?.uid, base_uid(), "a cut scan is logged, the uid stays free");
    Ok(())
}


#[test]
fn a_scan_that_cannot_run_is_an_error() -> TestResult {
    let mut environment = env(base_uid(), THREE_UIDS)?;
    environment.config.proc_root = environment.dir.path().join("missing");
    assert!(matches!(allocate(&pool_of(&environment)?), Err(ConnectorError::Pipe(_))));
    Ok(())
}


#[test]
fn the_scan_reads_every_uid_field_and_tolerates_a_vanished_entry() -> TestResult {
    let root = fake_proc(&[
        (
            "10",
            Some(format!("Name:\tx\nUid:\t{}\n", MIXED_UIDS.map(|id| id.to_string()).join("\t"))),
        ),
        ("11", None),
        ("self", None),
        ("12", Some(status_text(OTHER_UID))),
    ])?;
    fs::write(root.path().join("notes"), "x")?;
    let ProcScan { uids, cut } = scan_proc(root.path(), usize::MAX)?;
    assert_eq!(uids.into_iter().collect::<Vec<u32>>(), {
        let mut expected = MIXED_UIDS.to_vec();
        expected.push(OTHER_UID);
        expected
    });
    assert!(!cut);
    assert!(scan_proc(root.path(), 1)?.cut);
    Ok(())
}


#[test]
fn a_status_without_four_uid_numbers_is_an_error() -> TestResult {
    assert!(process_uids("").is_ok_and(|ids| ids.is_empty()));
    assert!(process_uids("Name:\tx\n").is_err());
    assert!(process_uids("Uid:\t1\t2\n").is_err());
    assert!(process_uids("Uid:\ta\tb\tc\td\n").is_err());
    assert!(process_uids("Uid:\t1\t2\t3\t4\t5\n").is_err());
    let root = fake_proc(&[("10", Some("Name:\tx\n".to_owned()))])?;
    assert!(scan_proc(root.path(), usize::MAX).is_err());
    Ok(())
}


fn refused_with(environment: &Env) -> Result<ConnectorError, Failure> {
    open_pool(environment.config.clone(), 0, runner_gid())
        .err()
        .ok_or_else(|| "the pool opened".into())
}


#[test]
fn an_account_holding_a_pool_id_refuses_the_pool_by_name() -> TestResult {
    let environment = env(base_uid(), TABLE_SIZE)?;
    fs::write(
        environment.dir.path().join("passwd"),
        format!("{}svc:x:{}:{}::/:/bin/false\n", crate::pool_support::PASSWD, base_uid() + 1, FOREIGN_GID),
    )?;
    assert!(matches!(refused_with(&environment)?, ConnectorError::PoolRangeTaken { uid } if uid == base_uid() + 1));
    fs::write(
        environment.dir.path().join("passwd"),
        format!(
            "{}svc:x:{}:{}::/:/bin/false\n",
            crate::pool_support::PASSWD,
            FOREIGN_UID,
            second_past_base()
        ),
    )?;
    assert!(matches!(refused_with(&environment)?, ConnectorError::PoolRangeTaken { uid } if uid == second_past_base()));
    fs::write(environment.dir.path().join("passwd"), crate::pool_support::PASSWD)?;
    fs::write(
        environment.dir.path().join("group"),
        format!("{}svc:x:{}:\n", crate::pool_support::GROUP, third_past_base()),
    )?;
    assert!(matches!(refused_with(&environment)?, ConnectorError::PoolRangeTaken { uid } if uid == third_past_base()));
    fs::write(
        environment.dir.path().join("group"),
        format!("{}svc:x:{}:\n", crate::pool_support::GROUP, base_uid() + TABLE_SIZE),
    )?;
    assert!(
        open_pool(environment.config.clone(), 0, runner_gid()).is_ok(),
        "an id just past the range is allowed"
    );
    Ok(())
}


#[test]
fn a_malformed_account_line_refuses_the_pool() -> TestResult {
    let environment = env(base_uid(), TABLE_SIZE)?;
    let passwd = environment.dir.path().join("passwd");
    ["garbage\n", "a:x:abc:1\n", "a:x:1:abc\n", "\n", "+::::::\n"]
        .iter()
        .try_for_each(|line| -> TestResult {
            fs::write(&passwd, format!("{}{line}", crate::pool_support::PASSWD))?;
            assert!(
                matches!(refused_with(&environment)?, ConnectorError::Invalid { field: "account file" }),
                "{line:?}"
            );
            Ok(())
        })?;
    fs::write(&passwd, crate::pool_support::PASSWD)?;
    let group = environment.dir.path().join("group");
    fs::write(&group, format!("{}g:x\n", crate::pool_support::GROUP))?;
    assert!(matches!(refused_with(&environment)?, ConnectorError::Invalid { field: "account file" }));
    assert_eq!(account_ids("a:b:7:8\n", &ID_POSITIONS)?, ID_VALUES);
    Ok(())
}


#[test]
fn an_oversized_binary_or_missing_account_file_refuses_the_pool() -> TestResult {
    let environment = env(base_uid(), TABLE_SIZE)?;
    let passwd = environment.dir.path().join("passwd");
    fs::write(&passwd, vec![b'a'; MAX_ACCOUNT_FILE_BYTES as usize + 1])?;
    assert!(matches!(refused_with(&environment)?, ConnectorError::FileTooLarge { .. }));
    fs::write(&passwd, NOT_UTF8)?;
    assert!(matches!(refused_with(&environment)?, ConnectorError::Invalid { field: "account file" }));
    fs::remove_file(&passwd)?;
    assert!(matches!(refused_with(&environment)?, ConnectorError::Io { .. }));
    fs::write(&passwd, crate::pool_support::PASSWD)?;
    fs::remove_file(environment.dir.path().join("group"))?;
    assert!(matches!(refused_with(&environment)?, ConnectorError::Io { .. }));
    fs::write(environment.dir.path().join("group"), crate::pool_support::GROUP)?;
    fs::remove_file(environment.dir.path().join("mountinfo"))?;
    assert!(matches!(refused_with(&environment)?, ConnectorError::Io { .. }));
    Ok(())
}


#[test]
fn subordinate_id_ranges_that_overlap_the_pool_refuse_it() -> TestResult {
    let environment = env(base_uid(), TABLE_SIZE)?;
    ["subuid", "subgid"].iter().try_for_each(|name| -> TestResult {
        let path = environment.dir.path().join(name);
        fs::write(&path, format!("alice:{}:{}\n", base_uid() - OVERLAP_BEFORE, OVERLAP_LENGTH))?;
        assert!(matches!(refused_with(&environment)?, ConnectorError::PoolRangeTaken { uid } if uid == base_uid()));
        fs::write(&path, format!("bob:{}:{}\n", FOREIGN_UID, base_uid()))?;
        assert!(matches!(refused_with(&environment)?, ConnectorError::PoolRangeTaken { .. }));
        fs::write(&path, format!("carol:{}:{}\n", base_uid() + 1, 1))?;
        assert!(matches!(refused_with(&environment)?, ConnectorError::PoolRangeTaken { uid } if uid == base_uid() + 1));
        fs::write(
            &path,
            format!(
                "dave:{}:{}\nerin:{}:{}\n",
                base_uid() - OVERLAP_BEFORE,
                OVERLAP_BEFORE,
                base_uid() + TABLE_SIZE,
                TOUCHING_LENGTH
            ),
        )?;
        assert!(
            open_pool(environment.config.clone(), 0, runner_gid()).is_ok(),
            "ranges touching the pool without overlap are allowed"
        );
        ["a:b", "a:x:1", "a:1:x", "a:1:2:3"].iter().try_for_each(|line| -> TestResult {
            fs::write(&path, format!("{line}\n"))?;
            assert!(
                matches!(refused_with(&environment)?, ConnectorError::Invalid { field: "subid file" }),
                "{line:?}"
            );
            Ok(())
        })?;
        fs::remove_file(&path)?;
        assert!(
            open_pool(environment.config.clone(), 0, runner_gid()).is_ok(),
            "a missing subid file is an empty one"
        );
        fs::write(&path, "").map_err(Failure::from)
    })?;
    let mut elsewhere = env(base_uid(), TABLE_SIZE)?;
    elsewhere.config.subuid = environment.dir.path().join("passwd").join("below");
    assert!(matches!(refused_with(&elsewhere)?, ConnectorError::Io { .. }));
    Ok(())
}


#[test]
fn an_unsound_range_is_refused_before_anything_is_read() -> TestResult {
    let environment = env(base_uid(), TABLE_SIZE)?;
    let try_range = |base: u32, size: u32, uid: u32, gid: u32| {
        let mut config = environment.config.clone();
        config.base = base;
        config.size = size;
        open_pool(config, uid, gid)
    };
    assert!(matches!(try_range(0, TABLE_SIZE, 1, 1), Err(ConnectorError::Invalid { field: "pool" })));
    assert!(matches!(try_range(base_uid(), 0, 1, 1), Err(ConnectorError::Invalid { field: "pool" })));
    assert!(matches!(
        try_range(u32::MAX, TWO_UIDS, 1, 1),
        Err(ConnectorError::Invalid { field: "pool" })
    ));
    assert!(matches!(
        try_range(base_uid(), TABLE_SIZE, base_uid() + 1, 1),
        Err(ConnectorError::Invalid { field: "pool" })
    ));
    assert!(matches!(
        try_range(base_uid(), TABLE_SIZE, 1, base_uid()),
        Err(ConnectorError::Invalid { field: "pool" })
    ));
    assert!(check_range(&environment.config, base_uid() + TABLE_SIZE, base_uid() - 1).is_ok());
    Ok(())
}


#[test]
fn a_proc_mounted_with_hidepid_refuses_the_pool() -> TestResult {
    let line = |options: &str| format!("25 29 0:23 / /proc rw,nosuid shared:12 - proc proc rw{options}\n");
    ["1", "2", "4", "noaccess", "invisible", "ptraceable"]
        .iter()
        .try_for_each(|value| -> TestResult {
            assert!(
                matches!(check_proc_mount(&line(&format!(",hidepid={value}"))), Err(ConnectorError::ProcHidden)),
                "{value}"
            );
            Ok(())
        })?;
    assert!(check_proc_mount(&line(",hidepid=0")).is_ok());
    assert!(check_proc_mount(&line(",hidepid=off")).is_ok());
    assert!(check_proc_mount(&line("")).is_ok());
    assert!(
        check_proc_mount("26 29 0:24 / /mnt rw - tmpfs tmpfs rw,hidepid=2\n").is_ok(),
        "only /proc counts"
    );
    assert!(check_proc_mount("short line\n").is_ok());
    let environment = env(base_uid(), TABLE_SIZE)?;
    fs::write(environment.dir.path().join("mountinfo"), line(",hidepid=invisible"))?;
    assert!(matches!(refused_with(&environment)?, ConnectorError::ProcHidden));
    Ok(())
}


#[test]
fn the_lease_directory_must_be_the_runners_private_directory() -> TestResult {
    let environment = env(base_uid(), TABLE_SIZE)?;
    set_mode(&environment.config.lease_dir, OPEN)?;
    assert!(matches!(
        refused_with(&environment)?,
        ConnectorError::Invalid { field: "lease directory" }
    ));
    let mut missing = env(base_uid(), TABLE_SIZE)?;
    missing.config.lease_dir = missing.dir.path().join("absent");
    assert!(matches!(refused_with(&missing)?, ConnectorError::WorkDir(_)));
    Ok(())
}


#[test]
fn the_work_root_must_be_a_private_tmpfs_of_the_runner() -> TestResult {
    let mut environment = env(base_uid(), TABLE_SIZE)?;
    let on_disk = tempfile::tempdir_in(std::env::current_dir()?)?;
    set_mode(on_disk.path(), crate::pool_support::PRIVATE)?;
    environment.config.work_root = on_disk.path().to_path_buf();
    assert!(matches!(refused_with(&environment)?, ConnectorError::ScratchNotTmpfs));
    let open = env(base_uid(), TABLE_SIZE)?;
    set_mode(open.work.path(), OPEN)?;
    assert!(matches!(refused_with(&open)?, ConnectorError::Invalid { field: "work root" }));
    let mut absent = env(base_uid(), TABLE_SIZE)?;
    absent.config.work_root = absent.work.path().join("absent");
    assert!(matches!(refused_with(&absent)?, ConnectorError::WorkDir(_)));
    Ok(())
}


#[test]
fn the_production_configuration_is_pinned() -> TestResult {
    let config = system_pool_config();
    assert_eq!(
        (config.base, config.size, POOL_BASE_UID, POOL_SIZE),
        (PINNED_BASE, PINNED_SIZE, PINNED_BASE, PINNED_SIZE)
    );
    assert_eq!(config.lease_dir, Path::new("/run/ostyr-connector/leases"));
    assert_eq!(config.work_root, Path::new("/run/ostyr-connector/work"));
    assert_eq!(config.max_proc_entries, PINNED_PROC_ENTRIES);
    assert_eq!(
        [
            &config.passwd,
            &config.group,
            &config.subuid,
            &config.subgid,
            &config.mountinfo,
            &config.proc_root,
            &config.sysvipc_dir,
            &config.key_users
        ]
        .map(|path| path.display().to_string()),
        [
            "/etc/passwd",
            "/etc/group",
            "/etc/subuid",
            "/etc/subgid",
            "/proc/self/mountinfo",
            "/proc",
            "/proc/sysvipc",
            "/proc/key-users"
        ]
    );
    assert!(
        !tables_hold(&config, UNUSED_UID, UNUSED_UID),
        "the real SysV tables parse and hold nothing of an unused uid"
    );
    assert!(
        !keys_hold(&config, UNUSED_UID),
        "the real key users parse and hold nothing of an unused uid"
    );
    assert!(!processes_hold(&config, UNUSED_UID), "the real process table parses");
    Ok(())
}


#[test]
fn a_pool_over_a_file_instead_of_a_directory_fails_every_operation() -> TestResult {
    let environment = env(base_uid(), TABLE_SIZE)?;
    let real = pool_of(&environment)?;
    let broken = Pool {
        config: environment.config.clone(),
        leases: OwnedFd::from(File::open("/dev/null")?),
        work: real.work,
    };
    assert!(allocate(&broken).is_err());
    assert!(try_uid(&broken, base_uid(), &ProcScan::default()).is_err());
    assert!(marker_present(&broken, base_uid()).is_err());
    assert!(quarantine(&broken, base_uid(), "test", "pkg", "1.0.0").is_err());
    Ok(())
}


#[test]
fn a_busy_attempt_is_reported_without_a_lease() -> TestResult {
    let environment = env(base_uid(), TABLE_SIZE)?;
    let pool = pool_of(&environment)?;
    let taken = try_uid(&pool, base_uid(), &ProcScan::default())?;
    assert!(matches!(taken, Attempt::Taken(ref lease) if lease.uid == base_uid()));
    assert!(matches!(try_uid(&pool, base_uid(), &ProcScan::default())?, Attempt::Busy));
    drop(taken);
    let busy_scan = ProcScan {
        uids: [base_uid()].into(),
        cut: false,
    };
    assert!(matches!(try_uid(&pool, base_uid(), &busy_scan)?, Attempt::Busy));
    Ok(())
}


#[test]
fn a_row_names_the_run_user_by_any_of_its_four_id_columns() -> TestResult {
    let table = |row: &str| format!("{SHM_HEADER}{row}\n");
    assert!(
        rows_hold(
            &table(&shm_row(base_uid(), FOREIGN_GID, FOREIGN_CUID, FOREIGN_CGID)),
            base_uid(),
            base_uid()
        ),
        "owner uid"
    );
    assert!(
        rows_hold(
            &table(&shm_row(FOREIGN_UID, FOREIGN_GID, base_uid(), FOREIGN_CGID)),
            base_uid(),
            base_uid()
        ),
        "creator uid"
    );
    assert!(
        rows_hold(
            &table(&shm_row(FOREIGN_UID, base_uid(), FOREIGN_CUID, FOREIGN_CGID)),
            base_uid(),
            base_uid()
        ),
        "owner gid"
    );
    assert!(
        rows_hold(
            &table(&shm_row(FOREIGN_UID, FOREIGN_GID, FOREIGN_CUID, base_uid())),
            base_uid(),
            base_uid()
        ),
        "creator gid"
    );
    assert!(
        !rows_hold(
            &table(&shm_row(FOREIGN_UID, FOREIGN_GID, FOREIGN_CUID, FOREIGN_CGID)),
            base_uid(),
            base_uid()
        ),
        "another user's object"
    );
    assert!(!rows_hold(SHM_HEADER, base_uid(), base_uid()), "an empty table");
    assert!(
        rows_hold(&table(&format!("{SHM_FILLER} x 2 3 4 {TRAILER}")), base_uid(), base_uid()),
        "an id that is not a number counts"
    );
    assert!(
        rows_hold(&table(&format!("{SHM_FILLER} 1 2")), base_uid(), base_uid()),
        "a row too short counts"
    );
    assert!(
        rows_hold("key shmid perms uid gid\n1 2 3 4 5\n", base_uid(), base_uid()),
        "a header without the creator columns cannot be judged"
    );
    assert!(rows_hold("", base_uid(), base_uid()), "no header cannot be judged");
    let semaphores = format!("{SEM_HEADER}{SEM_FILLER} 1 2 {base} 4 {TRAILER}\n", base = base_uid());
    assert!(
        rows_hold(&semaphores, base_uid(), base_uid()),
        "the semaphore table has its own column order"
    );
    Ok(())
}


#[test]
fn a_sysv_object_of_the_uid_is_found_in_every_table_and_an_unreadable_table_counts() -> TestResult {
    let environment = env(base_uid(), TABLE_SIZE)?;
    let ipc = &environment.config.sysvipc_dir;
    assert!(!tables_hold(&environment.config, base_uid(), base_uid()));
    fs::write(
        ipc.join("shm"),
        format!("{SHM_HEADER}{}\n", shm_row(base_uid(), FOREIGN_GID, FOREIGN_CUID, FOREIGN_CGID)),
    )?;
    assert!(tables_hold(&environment.config, base_uid(), base_uid()));
    fs::write(ipc.join("shm"), SHM_HEADER)?;
    fs::write(
        ipc.join("sem"),
        format!("{SEM_HEADER}{SEM_FILLER} 1 2 3 {base} {TRAILER}\n", base = base_uid()),
    )?;
    assert!(tables_hold(&environment.config, base_uid(), base_uid()));
    fs::write(ipc.join("sem"), SEM_HEADER)?;
    fs::write(ipc.join("msg"), vec![b'a'; MAX_IPC_BYTES as usize + 1])?;
    assert!(tables_hold(&environment.config, base_uid(), base_uid()), "an over-cap table counts");
    fs::write(ipc.join("msg"), NOT_UTF8)?;
    assert!(tables_hold(&environment.config, base_uid(), base_uid()), "an unparsable table counts");
    fs::remove_file(ipc.join("msg"))?;
    assert!(tables_hold(&environment.config, base_uid(), base_uid()), "a missing table counts");
    Ok(())
}


#[test]
fn a_kernel_key_user_line_of_the_uid_is_found_and_an_unreadable_file_counts() -> TestResult {
    let environment = env(base_uid(), TABLE_SIZE)?;
    let keys = &environment.config.key_users;
    assert!(!keys_hold(&environment.config, base_uid()));
    fs::write(keys, format!("    0:     63 62/62\n  {base}:{KEY_LINE}\n", base = base_uid()))?;
    assert!(keys_hold(&environment.config, base_uid()));
    assert!(!keys_hold(&environment.config, base_uid() + 1));
    fs::write(keys, "garbage line\n")?;
    assert!(keys_hold(&environment.config, base_uid()), "a line that is not `<uid>:` counts");
    fs::write(keys, format!("{base}x:{KEY_LINE}\n", base = base_uid()))?;
    assert!(keys_hold(&environment.config, base_uid()), "a number with a suffix counts");
    fs::write(keys, NOT_UTF8)?;
    assert!(keys_hold(&environment.config, base_uid()), "an unparsable file counts");
    fs::remove_file(keys)?;
    assert!(keys_hold(&environment.config, base_uid()), "a missing file counts");
    Ok(())
}


#[test]
fn a_process_of_the_uid_a_cut_scan_or_a_failed_scan_makes_the_uid_busy() -> TestResult {
    let mut environment = env(base_uid(), TABLE_SIZE)?;
    let _proc = with_proc(&mut environment, &[("10", Some(status_text(OTHER_UID)))])?;
    assert!(!processes_hold(&environment.config, base_uid()));
    assert!(processes_hold(&environment.config, OTHER_UID));
    environment.config.max_proc_entries = 0;
    assert!(processes_hold(&environment.config, base_uid()), "a cut scan cannot clear the uid");
    environment.config.proc_root = environment.dir.path().join("missing");
    assert!(processes_hold(&environment.config, base_uid()), "a failed scan cannot clear the uid");
    Ok(())
}


#[test]
fn the_release_check_names_the_first_reason_a_uid_is_dirty() -> TestResult {
    let mut environment = env(base_uid(), TABLE_SIZE)?;
    let _proc = with_proc(&mut environment, &[("10", Some(status_text(OTHER_UID)))])?;
    let lease = dummy_lease(base_uid())?;
    let pool = pool_of(&environment)?;
    assert_eq!(dirty_reason(&pool, &lease, true, false), None);
    assert_eq!(dirty_reason(&pool, &lease, false, false), Some("scratch cleanup failed"));
    assert_eq!(dirty_reason(&pool, &lease, true, true), Some("kill rounds failed"));
    fs::write(
        environment.config.sysvipc_dir.join("shm"),
        format!("{SHM_HEADER}{}\n", shm_row(base_uid(), FOREIGN_GID, FOREIGN_CUID, FOREIGN_CGID)),
    )?;
    assert_eq!(dirty_reason(&pool, &lease, true, false), Some("SysV IPC objects"));
    fs::write(environment.config.sysvipc_dir.join("shm"), SHM_HEADER)?;
    fs::write(&environment.config.key_users, format!("{base}:{KEY_LINE}\n", base = base_uid()))?;
    assert_eq!(dirty_reason(&pool, &lease, true, false), Some("kernel keys"));
    fs::write(&environment.config.key_users, "")?;
    assert_eq!(
        dirty_reason(&pool, &dummy_lease(OTHER_UID)?, true, false),
        Some("processes of the uid remain")
    );
    Ok(())
}
