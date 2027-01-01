#![cfg(unix)]


mod common;


use common::types::TestResult;
use core_pg::scope::{tenant_of, tenant_scope, TenantScope};
use remote_shell::error::StoreError;
use remote_shell::recorder::{recorder_finish, recorder_send};
use remote_shell::recorder_model::{FinishReport, RecorderError, RecorderSlots, WriteReport};
use remote_shell::recording::{Limits, DEFAULT_MAX_RECORDING_BYTES};
use remote_shell::recording_files::{open_recording_dir, recording_name};
use remote_shell::recording_files_model::{FilesError, RecordingDir, RecordingUsage, StartFault, RECORDING_BUDGET_BYTES_PER_TENANT};
use remote_shell::recording_start::{
    check_budget, open_recording, open_recording_with, recording_used, reserve_recording, sync_recording, RECORDING_USED_SQL,
};
use remote_shell::store_model::{Cell, Param, Statement};
use remote_shell::types::{Job, Row, SpawnFn};
use std::cell::Cell as Counter;
use std::fs::{self, File, Permissions};
use std::future::{ready, Ready};
use std::io::{self, ErrorKind};
use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tempfile::TempDir;


const ID: &str = "0123456789abcdef0123456789abcdef";


const OTHER_ID: &str = "fedcba9876543210fedcba9876543210";


const TENANT: &str = "acme";


const PRIVATE: u32 = 0o700;


const HANG_GUARD: Duration = Duration::from_secs(30);


const SLOTS: usize = 2;


const SESSIONS_IN_BUDGET: u64 = 64;


const TWO_SESSIONS: u64 = 2;


const PARAM_MAX: usize = 0;


const PARAM_ID: usize = 1;


#[derive(Clone)]
struct Session {
    tenant: &'static str,
    id: &'static str,
    open: bool,
    file_bytes: Option<u64>,
    deleted: bool,
}


fn open_row(tenant: &'static str, id: &'static str) -> Session {
    Session {
        tenant,
        id,
        open: true,
        file_bytes: None,
        deleted: false,
    }
}


fn closed_row(file_bytes: Option<u64>) -> Session {
    Session {
        open: false,
        file_bytes,
        ..open_row(TENANT, "closed")
    }
}


/// Answers the budget statement as its text says: a predicate dropped from the SQL is dropped here too.
fn usage_row(rows: &[Session], tenant: &str, statement: &Statement) -> Result<Row, StoreError> {
    let bad = StoreError::BadRow { column: "params" };
    let (Some(Param::Int(most)), Some(Param::Text(id))) = (statement.params.get(PARAM_MAX), statement.params.get(PARAM_ID)) else {
        Err(bad)?
    };
    let scoped = statement.sql.contains("WHERE tenant = $1 AND");
    let kept_only = statement.sql.contains("recording_deleted_at IS NULL");
    let on_disk = statement.sql.contains("coalesce(recording_file_bytes, 0)");
    let by_id = statement.sql.contains("closed_at IS NULL AND session_id = $3");
    let reserved = statement
        .sql
        .contains("(count(*) FILTER (WHERE closed_at IS NULL))::numeric * $2::bigint");
    let seen: Vec<&Session> = rows
        .iter()
        .filter(|row| (!scoped || row.tenant == tenant) && (!kept_only || !row.deleted))
        .collect();
    let used: i64 = seen
        .iter()
        .map(|row| match (row.open, reserved) {
            (true, true) => *most,
            (true, false) => 0,
            (false, _) => row.file_bytes.filter(|_bytes| on_disk).unwrap_or(0) as i64,
        })
        .fold(0, i64::saturating_add);
    let own = seen.iter().filter(|row| row.open && (!by_id || row.id == id)).count();
    Ok(vec![Cell::Int(used), Cell::Int(own as i64)])
}


fn register(rows: Vec<Session>) -> impl FnMut(&TenantScope, Statement) -> Ready<Result<Vec<Row>, StoreError>> {
    move |scope, statement| ready(usage_row(&rows, tenant_of(scope), &statement).map(|row| vec![row]))
}


fn slots() -> RecorderSlots {
    RecorderSlots {
        held: Arc::new(Mutex::new(0)),
        cap: SLOTS,
    }
}


fn held(slots: &RecorderSlots) -> usize {
    *slots.held.lock().unwrap_or_else(PoisonError::into_inner)
}


fn recordings() -> Result<(TempDir, RecordingDir), Box<dyn std::error::Error>> {
    let root = TempDir::new()?;
    fs::set_permissions(root.path(), Permissions::from_mode(PRIVATE))?;
    let dir = open_recording_dir(root.path())?;
    Ok((root, dir))
}


fn files(root: &TempDir) -> io::Result<usize> {
    Ok(fs::read_dir(root.path())?.count())
}


#[tokio::test]
async fn a_session_takes_its_slot_and_budget_then_its_file_and_gives_the_slot_back_at_the_end() -> TestResult {
    let (root, dir) = recordings()?;
    let slots = slots();
    let mut exec = register(vec![open_row(TENANT, ID)]);
    let reserved = reserve_recording(&mut exec, &tenant_scope(TENANT)?, &slots, ID, &Limits::default()).await?;
    assert_eq!((held(&slots), files(&root)?), (1, 0));
    let recording = open_recording(&dir, reserved)?;
    recorder_send(&recording.recorder, b"abc".to_vec(), HANG_GUARD)?;
    assert_eq!(fs::read(root.path().join(recording_name(ID)?))?, b"abc");
    let report = WriteReport {
        bytes_written: b"abc".len() as u64,
        error: None,
    };
    assert_eq!(recorder_finish(recording.recorder, HANG_GUARD), FinishReport::Finished(report));
    assert_eq!(held(&slots), 0);
    Ok(())
}


#[tokio::test]
async fn no_free_slot_or_a_bad_id_is_refused_before_the_register_is_read() -> TestResult {
    let calls = Counter::new(0);
    let mut exec = |_scope: &TenantScope, _statement: Statement| {
        calls.set(calls.get() + 1);
        ready(Err::<Vec<Row>, StoreError>(StoreError::BadCursor))
    };
    let scope = tenant_scope(TENANT)?;
    let none_free = RecorderSlots { cap: 0, ..slots() };
    let refused = reserve_recording(&mut exec, &scope, &none_free, ID, &Limits::default()).await;
    assert!(matches!(refused.err(), Some(StartFault::Recorder(RecorderError::TooMany))));
    let slots = slots();
    let hostile = reserve_recording(&mut exec, &scope, &slots, "a/../../x", &Limits::default()).await;
    assert!(matches!(hostile.err(), Some(StartFault::Files(FilesError::BadSessionId))));
    assert_eq!(calls.get(), 0);
    let failed = reserve_recording(&mut exec, &scope, &slots, ID, &Limits::default()).await;
    assert!(matches!(failed.err(), Some(StartFault::Store(StoreError::BadCursor))));
    assert_eq!((calls.get(), held(&slots)), (1, 0));
    Ok(())
}


#[tokio::test]
async fn the_budget_refuses_strictly_above_its_limit_and_only_that_tenant() -> TestResult {
    let room = RECORDING_BUDGET_BYTES_PER_TENANT - DEFAULT_MAX_RECORDING_BYTES;
    let scope = tenant_scope(TENANT)?;
    for (stored, admitted) in [(room - 1, true), (room, true), (room + 1, false)] {
        let slots = slots();
        let mut exec = register(vec![
            open_row(TENANT, ID),
            closed_row(Some(stored)),
            closed_row(None),
            open_row("globex", OTHER_ID),
        ]);
        let outcome = reserve_recording(&mut exec, &scope, &slots, ID, &Limits::default()).await;
        assert_eq!(outcome.is_ok(), admitted, "{stored}");
        if let Err(refusal) = outcome {
            let budget = RECORDING_BUDGET_BYTES_PER_TENANT;
            assert!(matches!(refusal, StartFault::BudgetFull { used, budget: allowed } if used == budget + 1 && allowed == budget));
            assert_eq!(held(&slots), 0);
        }
        assert!(
            reserve_recording(&mut exec, &tenant_scope("globex")?, &slots, OTHER_ID, &Limits::default())
                .await
                .is_ok()
        );
    }
    Ok(())
}


#[tokio::test]
async fn open_sessions_reserve_their_worst_case_and_a_deleted_file_stops_counting() -> TestResult {
    let scope = tenant_scope(TENANT)?;
    let limits = Limits::default();
    let both = vec![open_row(TENANT, ID), open_row(TENANT, OTHER_ID)];
    for id in [ID, OTHER_ID] {
        let usage = recording_used(&mut register(both.clone()), &scope, id, &limits).await?;
        assert_eq!(usage.used, DEFAULT_MAX_RECORDING_BYTES * TWO_SESSIONS);
        assert!(usage.session_open);
    }
    let deleted = Session {
        deleted: true,
        ..closed_row(Some(RECORDING_BUDGET_BYTES_PER_TENANT))
    };
    let after = recording_used(&mut register(vec![open_row(TENANT, ID), deleted]), &scope, ID, &limits).await?;
    assert_eq!(after.used, DEFAULT_MAX_RECORDING_BYTES);
    assert_eq!(RECORDING_BUDGET_BYTES_PER_TENANT, SESSIONS_IN_BUDGET * DEFAULT_MAX_RECORDING_BYTES);
    Ok(())
}


#[tokio::test]
async fn a_session_without_its_own_open_row_never_gets_a_file() -> TestResult {
    let slots = slots();
    let closed = Session { id: ID, ..closed_row(None) };
    let beside_another = vec![closed.clone(), open_row(TENANT, OTHER_ID)];
    for rows in [
        Vec::new(),
        vec![closed],
        beside_another,
        vec![open_row("globex", ID)],
        vec![open_row(TENANT, OTHER_ID)],
    ] {
        let outcome = reserve_recording(&mut register(rows), &tenant_scope(TENANT)?, &slots, ID, &Limits::default()).await;
        assert!(matches!(outcome.err(), Some(StartFault::NotOpen)));
        assert_eq!(held(&slots), 0);
    }
    let usage = RecordingUsage { used: 1, session_open: true };
    assert!(check_budget(usage, 1).is_ok());
    Ok(())
}


#[tokio::test]
async fn an_answer_of_the_wrong_shape_and_a_limit_out_of_range_are_errors() -> TestResult {
    let scope = tenant_scope(TENANT)?;
    let limits = Limits::default();
    let answers: Vec<Vec<Row>> = vec![
        Vec::new(),
        vec![vec![Cell::Null, Cell::Int(1)]],
        vec![vec![Cell::Int(-1), Cell::Int(1)]],
        vec![vec![Cell::Int(1)]],
    ];
    for answer in answers {
        let mut exec = |_scope: &TenantScope, _statement: Statement| ready(Ok(answer.clone()));
        assert!(matches!(
            recording_used(&mut exec, &scope, ID, &limits).await,
            Err(StoreError::BadRow { .. })
        ));
    }
    let huge = Limits {
        max_recording_bytes: u64::MAX,
        ..limits
    };
    assert!(matches!(
        recording_used(&mut register(Vec::new()), &scope, ID, &huge).await,
        Err(StoreError::OutOfRange { .. })
    ));
    assert!(RECORDING_USED_SQL.contains("tenant = $1"));
    Ok(())
}


#[tokio::test]
async fn a_second_start_of_one_session_is_refused_and_the_first_file_is_intact() -> TestResult {
    let (root, dir) = recordings()?;
    let slots = slots();
    let scope = tenant_scope(TENANT)?;
    let mut exec = register(vec![open_row(TENANT, ID)]);
    let first = reserve_recording(&mut exec, &scope, &slots, ID, &Limits::default()).await?;
    let second = reserve_recording(&mut exec, &scope, &slots, ID, &Limits::default()).await?;
    let recording = open_recording(&dir, first)?;
    recorder_send(&recording.recorder, b"first".to_vec(), HANG_GUARD)?;
    let refused = open_recording(&dir, second).err();
    assert!(matches!(refused, Some(StartFault::Files(FilesError::AlreadyRecorded))));
    assert_eq!(held(&slots), 1);
    assert_eq!(fs::read(root.path().join(recording_name(ID)?))?, b"first");
    recorder_finish(recording.recorder, HANG_GUARD);
    Ok(())
}


fn refuse_job(job: Job) -> io::Result<()> {
    drop(job);
    Err(ErrorKind::WouldBlock.into())
}


#[tokio::test]
async fn a_refused_thread_gives_back_the_slot_and_the_empty_file() -> TestResult {
    let (root, dir) = recordings()?;
    let slots = slots();
    let mut exec = register(vec![open_row(TENANT, ID)]);
    let reserved = reserve_recording(&mut exec, &tenant_scope(TENANT)?, &slots, ID, &Limits::default()).await?;
    let refused = open_recording_with(refuse_job, &dir, reserved).err();
    assert!(matches!(refused, Some(StartFault::Recorder(RecorderError::Spawn(ErrorKind::WouldBlock)))));
    assert_eq!((held(&slots), files(&root)?), (0, 0));
    Ok(())
}


/// A socket refuses `fsync`: the hook reports the file's error and the directory's.
#[test]
fn the_durability_hook_syncs_the_file_and_its_directory() -> TestResult {
    let root = TempDir::new()?;
    let good = File::create(root.path().join("file"))?;
    let entry = File::open(root.path())?;
    let (left, _right) = UnixStream::pair()?;
    let unsyncable = File::from(OwnedFd::from(left));
    assert!(sync_recording(&good, &entry).is_ok());
    assert!(sync_recording(&unsyncable, &entry).is_err());
    assert!(sync_recording(&good, &unsyncable).is_err());
    Ok(())
}


#[cfg(target_os = "linux")]
mod failing_sync {
    use super::*;
    use seccompiler::{apply_filter, BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter, SeccompRule};
    use std::path::PathBuf;
    use std::thread;

    const FILE_CASE: &str = "sync-of-the-file";

    const DIRECTORY_CASE: &str = "sync-of-the-directory";

    const FD_ARGUMENT: u8 = 0;

    fn open_descriptor(suffix: &PathBuf) -> io::Result<u64> {
        fs::read_dir("/proc/self/fd")?
            .filter_map(Result::ok)
            .find(|entry| fs::read_link(entry.path()).is_ok_and(|target| target.ends_with(suffix)))
            .and_then(|entry| entry.file_name().to_str().and_then(|name| name.parse().ok()))
            .ok_or_else(|| ErrorKind::NotFound.into())
    }

    fn refuse_fsync_of(descriptor: u64) -> Result<BpfProgram, Box<dyn std::error::Error>> {
        let of_that_file = SeccompCondition::new(FD_ARGUMENT, SeccompCmpArgLen::Dword, SeccompCmpOp::Eq, descriptor)?;
        let rules = [(libc::SYS_fsync, vec![SeccompRule::new(vec![of_that_file])?])].into_iter().collect();
        let refusal = SeccompAction::Errno(libc::ENOSPC.unsigned_abs());
        let filter = SeccompFilter::new(rules, SeccompAction::Allow, refusal, std::env::consts::ARCH.try_into()?)?;
        Ok(filter.try_into()?)
    }

    /// The filter is loaded on the recorder thread only, so no other test sees it.
    fn spawn_refusing(job: Job, suffix: PathBuf) -> io::Result<()> {
        let program = refuse_fsync_of(open_descriptor(&suffix)?).map_err(|error| io::Error::other(error.to_string()))?;
        thread::Builder::new()
            .spawn(move || {
                if apply_filter(&program).is_ok() {
                    job();
                }
            })
            .map(|_handle| ())
    }

    fn spawn_refusing_the_file(job: Job) -> io::Result<()> {
        spawn_refusing(job, PathBuf::from(FILE_CASE).join(recording_name(ID).map_err(io::Error::other)?))
    }

    fn spawn_refusing_the_directory(job: Job) -> io::Result<()> {
        spawn_refusing(job, PathBuf::from(DIRECTORY_CASE))
    }

    async fn close_report(case: &str, spawn: SpawnFn) -> Result<FinishReport, Box<dyn std::error::Error>> {
        let root = TempDir::new()?;
        let path = root.path().join(case);
        fs::create_dir(&path)?;
        fs::set_permissions(&path, Permissions::from_mode(PRIVATE))?;
        let dir = open_recording_dir(&path)?;
        let mut exec = register(vec![open_row(TENANT, ID)]);
        let reserved = reserve_recording(&mut exec, &tenant_scope(TENANT)?, &slots(), ID, &Limits::default()).await?;
        let recording = open_recording_with(spawn, &dir, reserved)?;
        recorder_send(&recording.recorder, b"abc".to_vec(), HANG_GUARD)?;
        Ok(recorder_finish(recording.recorder, HANG_GUARD))
    }

    #[tokio::test]
    async fn the_close_of_a_recording_syncs_its_file_and_reports_a_refused_sync() -> TestResult {
        let report = WriteReport {
            bytes_written: b"abc".len() as u64,
            error: Some(ErrorKind::StorageFull),
        };
        assert_eq!(close_report(FILE_CASE, spawn_refusing_the_file).await?, FinishReport::Finished(report));
        Ok(())
    }

    #[tokio::test]
    async fn the_close_of_a_recording_syncs_its_directory_and_reports_a_refused_sync() -> TestResult {
        let report = WriteReport {
            bytes_written: b"abc".len() as u64,
            error: Some(ErrorKind::StorageFull),
        };
        assert_eq!(
            close_report(DIRECTORY_CASE, spawn_refusing_the_directory).await?,
            FinishReport::Finished(report)
        );
        Ok(())
    }
}


/// The fake above reads fragments of the statement, so text added after them would be invisible: the whole text is pinned.
#[test]
fn the_budget_statement_is_pinned_whole() -> TestResult {
    assert_eq!(
        RECORDING_USED_SQL,
        "SELECT least(coalesce(sum(coalesce(recording_file_bytes, 0)) FILTER (WHERE closed_at IS NOT NULL), 0) \
         + (count(*) FILTER (WHERE closed_at IS NULL))::numeric * $2::bigint, 9223372036854775807)::bigint, \
         count(*) FILTER (WHERE closed_at IS NULL AND session_id = $3) \
         FROM remote_shell_sessions WHERE tenant = $1 AND recording_deleted_at IS NULL"
    );
    Ok(())
}
