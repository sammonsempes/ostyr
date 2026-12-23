#![cfg(target_os = "linux")]


mod common;


use common::types::{TestError, TestResult};
use core_audit::log::{new_log, no_sync, AuditLog};
use core_audit::model::{ActorKind, Outcome, Record, GENESIS_HASH};
use core_pg::scope::{tenant_of, tenant_scope, TenantScope};
use remote_shell::error::StoreError;
use remote_shell::recording::{new_writer, Header, Limits};
use remote_shell::recording_files::{open_recording_dir, recording_entries, recording_name};
use remote_shell::recording_files_model::{EntryState, FilesError, RecordingDir};
use remote_shell::retention::{entry_word, sweep_recordings, DUE_SQL, KEPT_IDS_SQL, MARK_DELETED_SQL, RETENTION_AUDIT_KEYS, UNKNOWN_BYTES};
use remote_shell::retention_model::{
    RetentionReport, SweepError, SweepOutcome, SweepParts, MAX_DIR_ENTRIES, ORPHAN_LOOKUP_IDS, RECORDING_RETENTION_DAYS, RETENTION_BATCH,
    RETENTION_SWEEP_SECONDS,
};
use remote_shell::store_model::{Cell, Param, Statement};
use remote_shell::types::{Row, Seconds, StoreFuture, SweepGate};
use rustix::fs::{mknodat, FileType, Mode, CWD};
use seccompiler::{apply_filter, BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter, SeccompRule};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions, Permissions};
use std::future::ready;
use std::io::{self, ErrorKind, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, UNIX_EPOCH};
use tempfile::TempDir;


const ID: &str = "0123456789abcdef0123456789abcdef";


const OTHER_ID: &str = "fedcba9876543210fedcba9876543210";


const THIRD_ID: &str = "00000000000000000000000000000003";


const TENANT: &str = "acme";


const OTHER_TENANT: &str = "globex";


const PRIVATE: u32 = 0o700;


const DAY: Seconds = 86_400;


const YEAR: Seconds = 365 * DAY;


const NOW: Seconds = 1_800_000_000;


const CUTOFF: Seconds = NOW - 90 * DAY;


const HOUR: u64 = 3_600;


const NINETY: i64 = 90;


const SIZE: i64 = 77;


const VICTIM: &[u8] = b"victim";


const HEX_CHARS: usize = 32;


const FLAGS_ARGUMENT: u8 = 2;


/// The header's version byte: after the length, the kind, the previous hash, the sequence and the time.
const VERSION_AT: usize = 53;


const BATCH: usize = 500;


const STRAYS: usize = 4_321;


const ENTRIES: usize = 100_000;


const IDS: usize = 1_000;


/// The dispatcher every test registers first: a callsite is then never cached as unwanted before the capture below.
static LOGGING: LazyLock<bool> =
    LazyLock::new(|| tracing::subscriber::set_global_default(tracing_subscriber::fmt().with_writer(io::sink).finish()).is_ok());


#[derive(Clone, Default)]
struct Captured {
    text: Arc<Mutex<Vec<u8>>>,
}


impl Write for Captured {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        locked(&self.text).write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


#[derive(Clone, Debug, PartialEq)]
struct Session {
    tenant: String,
    id: String,
    closed_at: Option<Seconds>,
    file_bytes: Option<i64>,
    deleted_at: Option<Seconds>,
}


/// The register: it applies the parameters it was given, and its faults are switched on by a test.
#[derive(Default)]
struct Register {
    rows: Mutex<Vec<Session>>,
    asked: AtomicUsize,
    /// Answers the due statement with every row of the tenant, as a statement that lost its filters would.
    unfiltered: AtomicBool,
    /// Another sweep marks each row just before this one does.
    raced: AtomicBool,
    unread_first: AtomicBool,
    failing: Mutex<Vec<(String, &'static str)>>,
    /// Whether the row's file was still there when its mark was asked.
    file_at_mark: Mutex<Vec<bool>>,
    recordings: PathBuf,
    gate: Arc<SweepGate>,
    gate_was_free: AtomicBool,
}


struct Bench {
    root: TempDir,
    dir: RecordingDir,
    register: Arc<Register>,
}


fn locked<Value>(mutex: &Mutex<Value>) -> MutexGuard<'_, Value> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}


fn closed(tenant: &str, id: &str, closed_at: Seconds) -> Session {
    Session {
        tenant: tenant.to_owned(),
        id: id.to_owned(),
        closed_at: Some(closed_at),
        file_bytes: Some(SIZE),
        deleted_at: None,
    }
}


fn bench(rows: Vec<Session>) -> Result<Bench, TestError> {
    assert!(*LOGGING);
    let root = TempDir::new()?;
    let recordings = root.path().join("rec");
    fs::create_dir(&recordings)?;
    fs::set_permissions(&recordings, Permissions::from_mode(PRIVATE))?;
    Ok(Bench {
        dir: open_recording_dir(&recordings)?,
        root,
        register: Arc::new(Register {
            rows: Mutex::new(rows),
            recordings,
            ..Register::default()
        }),
    })
}


fn path_of(bench: &Bench, id: &str) -> Result<PathBuf, TestError> {
    Ok(bench.register.recordings.join(recording_name(id)?))
}


fn record_opened(bench: &Bench, tenant: &str, header_id: &str, id: &str, opened_at: Seconds) -> TestResult {
    let header = Header {
        session_id: header_id.to_owned(),
        tenant: tenant.to_owned(),
        requester: "alice".to_owned(),
        asset: "host-1".to_owned(),
        ticket: "INC-1".to_owned(),
        opened_at,
    };
    let mut file = File::create(path_of(bench, id)?)?;
    new_writer(&mut file, &header, Limits::default())?;
    Ok(())
}


fn record_as(bench: &Bench, tenant: &str, header_id: &str, id: &str) -> TestResult {
    record_opened(bench, tenant, header_id, id, CUTOFF - DAY)
}


/// The file was last written this long before the cutoff.
fn written_before_cutoff(bench: &Bench, id: &str, before: Duration) -> TestResult {
    let cutoff = UNIX_EPOCH + Duration::from_secs(CUTOFF.unsigned_abs());
    File::open(path_of(bench, id)?)?.set_modified(cutoff - before)?;
    Ok(())
}


fn record(bench: &Bench, tenant: &str, id: &str) -> TestResult {
    record_as(bench, tenant, id, id)
}


fn exists(bench: &Bench, id: &str) -> Result<bool, TestError> {
    Ok(fs::symlink_metadata(path_of(bench, id)?).is_ok())
}


fn is_hex_id(text: &str) -> bool {
    text.len() == HEX_CHARS && text.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}


fn due_rows(register: &Register, tenant: &str, params: &[Param]) -> Result<Vec<Row>, StoreError> {
    let [Param::Int(cutoff), Param::Int(limit)] = params else {
        Err(StoreError::BadRow { column: "params" })?
    };
    let all = register.unfiltered.load(Ordering::SeqCst);
    let mut found: Vec<Session> = locked(&register.rows)
        .iter()
        .filter(|row| row.tenant == tenant)
        .filter(|row| all || (row.deleted_at.is_none() && row.closed_at.is_some_and(|at| at < *cutoff) && is_hex_id(&row.id)))
        .cloned()
        .collect();
    found.sort_by(|left, right| (left.closed_at, &left.id).cmp(&(right.closed_at, &right.id)));
    let mut answer: Vec<Row> = found
        .iter()
        .take(usize::try_from(*limit).unwrap_or(0))
        .map(|row| {
            vec![
                Cell::Text(row.id.clone()),
                row.closed_at.map_or(Cell::Null, Cell::Int),
                row.file_bytes.map_or(Cell::Null, Cell::Int),
            ]
        })
        .collect();
    if let Some(first) = answer.first_mut().filter(|_row| register.unread_first.load(Ordering::SeqCst)) {
        *first = vec![Cell::Unreadable, Cell::Null, Cell::Null];
    }
    Ok(answer)
}


fn mark(register: &Register, tenant: &str, params: &[Param]) -> Result<Vec<Row>, StoreError> {
    let [Param::Text(id), Param::Int(at), Param::Int(closed_at)] = params else {
        Err(StoreError::BadRow { column: "params" })?
    };
    let path = register.recordings.join(format!("{id}.rec"));
    locked(&register.file_at_mark).push(fs::symlink_metadata(path).is_ok());
    let raced = register.raced.load(Ordering::SeqCst);
    let mut rows = locked(&register.rows);
    let row = rows
        .iter_mut()
        .find(|row| row.tenant == tenant && row.id == *id && row.closed_at == Some(*closed_at) && row.deleted_at.is_none());
    Ok(row.map_or_else(Vec::new, |found| {
        found.deleted_at = Some(*at);
        if raced {
            Vec::new()
        } else {
            vec![vec![Cell::Text(id.clone())]]
        }
    }))
}


fn kept(register: &Register, tenant: &str, params: &[Param]) -> Result<Vec<Row>, StoreError> {
    let [Param::Text(joined)] = params else {
        Err(StoreError::BadRow { column: "params" })?
    };
    let asked: Vec<&str> = joined.split(',').collect();
    assert!(asked.len() <= ORPHAN_LOOKUP_IDS);
    let rows = locked(&register.rows);
    let of_tenant: BTreeMap<&str, bool> = rows
        .iter()
        .filter(|row| row.tenant == tenant)
        .map(|row| (row.id.as_str(), row.deleted_at.is_none()))
        .collect();
    Ok(asked
        .iter()
        .filter(|id| of_tenant.get(**id) == Some(&true))
        .map(|id| vec![Cell::Text((*id).to_owned())])
        .collect())
}


fn answer(register: &Register, tenant: &str, wanted: &Statement) -> Result<Vec<Row>, StoreError> {
    register.asked.fetch_add(1, Ordering::SeqCst);
    if register.gate.try_lock().is_ok() {
        register.gate_was_free.store(true, Ordering::SeqCst);
    }
    if locked(&register.failing).contains(&(tenant.to_owned(), wanted.sql)) {
        Err(StoreError::BadCursor)
    } else if wanted.sql == DUE_SQL {
        due_rows(register, tenant, &wanted.params)
    } else if wanted.sql == MARK_DELETED_SQL {
        mark(register, tenant, &wanted.params)
    } else if wanted.sql == KEPT_IDS_SQL {
        kept(register, tenant, &wanted.params)
    } else {
        Err(StoreError::BadRow { column: "statement" })
    }
}


fn audit_path(bench: &Bench) -> PathBuf {
    bench.root.path().join("audit.log")
}


fn audit_with(bench: &Bench, sync: fn(&mut File) -> io::Result<()>) -> Result<AuditLog<File>, TestError> {
    let file = OpenOptions::new().create(true).append(true).open(audit_path(bench))?;
    Ok(new_log(file, GENESIS_HASH, sync))
}


fn records(bench: &Bench) -> Result<Vec<Record>, TestError> {
    let text = fs::read_to_string(audit_path(bench))?;
    Ok(text.lines().map(serde_json::from_str).collect::<Result<_, _>>()?)
}


fn runtime() -> io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread().build()
}


fn scopes(tenants: &[&str]) -> Result<Vec<TenantScope>, TestError> {
    Ok(tenants.iter().map(|tenant| tenant_scope(tenant)).collect::<Result<_, _>>()?)
}


fn run_sweep(
    runtime: &tokio::runtime::Runtime,
    bench: &Bench,
    audit: &AuditLog<File>,
    tenants: &[TenantScope],
    now: Seconds,
) -> Result<SweepOutcome, SweepError> {
    let register = Arc::clone(&bench.register);
    let mut exec = move |scope: &TenantScope, wanted: Statement| -> StoreFuture { Box::pin(ready(answer(&register, tenant_of(scope), &wanted))) };
    let parts = SweepParts {
        gate: &bench.register.gate,
        dir: &bench.dir,
        exec: &mut exec,
        audit,
    };
    runtime.block_on(sweep_recordings(parts, tenants, now))
}


fn sweep(bench: &Bench, tenants: &[&str], now: Seconds) -> Result<Result<SweepOutcome, SweepError>, TestError> {
    Ok(run_sweep(&runtime()?, bench, &audit_with(bench, no_sync)?, &scopes(tenants)?, now))
}


fn first_report(outcome: &SweepOutcome) -> Result<RetentionReport, TestError> {
    let swept = outcome.tenants.first().ok_or("no tenant")?;
    swept.result.as_ref().copied().map_err(|error| error.to_string().into())
}


fn report_at(bench: &Bench, now: Seconds) -> Result<RetentionReport, TestError> {
    first_report(&sweep(bench, &[TENANT], now)??)
}


fn deleted_at(bench: &Bench, tenant: &str, id: &str) -> Option<Seconds> {
    locked(&bench.register.rows)
        .iter()
        .find(|row| row.tenant == tenant && row.id == id)
        .and_then(|row| row.deleted_at)
}


fn deleted(count: u64) -> RetentionReport {
    RetentionReport {
        deleted: count,
        ..RetentionReport::default()
    }
}


#[test]
fn a_recording_is_deleted_marked_and_audited_once_its_ninety_days_are_over() -> TestResult {
    assert_eq!((RECORDING_RETENTION_DAYS, RETENTION_SWEEP_SECONDS), (NINETY, HOUR));
    let bench = bench(vec![
        closed(TENANT, ID, CUTOFF - 1),
        closed(TENANT, OTHER_ID, CUTOFF),
        Session {
            closed_at: None,
            ..closed(TENANT, THIRD_ID, 0)
        },
    ])?;
    for id in [ID, OTHER_ID, THIRD_ID] {
        record(&bench, TENANT, id)?;
    }
    let outcome = sweep(&bench, &[TENANT], NOW)??;
    assert_eq!((first_report(&outcome)?, outcome.orphans?), (deleted(1), 0));
    assert_eq!(
        (exists(&bench, ID)?, exists(&bench, OTHER_ID)?, exists(&bench, THIRD_ID)?),
        (false, true, true)
    );
    assert_eq!((deleted_at(&bench, TENANT, ID), deleted_at(&bench, TENANT, OTHER_ID)), (Some(NOW), None));
    assert_eq!(*locked(&bench.register.file_at_mark), vec![false]);
    let audited = records(&bench)?;
    let [only] = audited.as_slice() else { Err("not one record")? };
    let parameters: BTreeMap<String, String> = [
        ("shell_id", ID),
        ("bytes", "77"),
        ("reason", "retention"),
        ("entry", "recording"),
        ("attempt", "1800000000"),
    ]
    .into_iter()
    .map(|(key, value)| (key.to_owned(), value.to_owned()))
    .collect();
    assert_eq!(parameters.len(), RETENTION_AUDIT_KEYS.len());
    let expected = Record {
        timestamp: "2027-01-15T08:00:00Z".to_owned(),
        actor_kind: ActorKind::System,
        actor_id: "remote_shell.retention".to_owned(),
        tenant: TENANT.to_owned(),
        module: "remote_shell.retention".to_owned(),
        action: "shell.recording_deleted".to_owned(),
        target: ID.to_owned(),
        outcome: Outcome::Success,
        request_id: "shell.recording_deleted".to_owned(),
        justification: None,
        parameters,
        previous_hash: GENESIS_HASH.to_owned(),
        hash: only.hash.clone(),
    };
    assert_eq!(*only, expected);
    assert_eq!(report_at(&bench, NOW + 1)?, deleted(1));
    assert_eq!(report_at(&bench, NOW + 1)?, RetentionReport::default());
    assert_eq!(records(&bench)?.len(), audited.len() + 1);
    Ok(())
}


/// The three statements on a real PostgreSQL: `tests/retention-live.sh`.
#[test]
fn every_statement_is_pinned_whole() -> TestResult {
    assert_eq!(
        DUE_SQL,
        "SELECT session_id, closed_at, recording_file_bytes FROM remote_shell_sessions WHERE tenant = $1 AND closed_at < $2 \
         AND recording_deleted_at IS NULL AND session_id ~ '^[0-9a-f]{32}$' ORDER BY closed_at, session_id LIMIT $3"
    );
    assert_eq!(
        MARK_DELETED_SQL,
        "UPDATE remote_shell_sessions SET recording_deleted_at = $3 WHERE tenant = $1 AND session_id = $2 AND closed_at = $4 \
         AND recording_deleted_at IS NULL RETURNING session_id"
    );
    assert_eq!(
        KEPT_IDS_SQL,
        "SELECT wanted.id FROM unnest(string_to_array($2, ',')) AS wanted(id) WHERE (SELECT s.recording_deleted_at IS NULL \
         FROM remote_shell_sessions s WHERE s.tenant = $1 AND s.session_id = wanted.id)"
    );
    Ok(())
}


#[test]
fn a_recording_with_no_hash_or_no_size_and_a_cut_file_are_deleted_too() -> TestResult {
    let unsized_row = Session {
        file_bytes: None,
        ..closed(TENANT, ID, CUTOFF - 1)
    };
    let bench = bench(vec![unsized_row, closed(TENANT, OTHER_ID, CUTOFF - 1)])?;
    fs::write(path_of(&bench, ID)?, b"")?;
    record(&bench, TENANT, OTHER_ID)?;
    let whole = fs::read(path_of(&bench, OTHER_ID)?)?;
    fs::write(path_of(&bench, OTHER_ID)?, whole.get(..whole.len() - 1).ok_or("short")?)?;
    for id in [ID, OTHER_ID] {
        written_before_cutoff(&bench, id, Duration::from_secs(1))?;
    }
    assert_eq!(report_at(&bench, NOW)?, deleted([ID, OTHER_ID].len() as u64));
    let audited = records(&bench)?;
    let words: Vec<Option<&String>> = audited.iter().map(|entry| entry.parameters.get("entry")).collect();
    assert_eq!(words, vec![Some(&"no_header".to_owned()); words.len()]);
    assert!(audited
        .iter()
        .any(|entry| entry.parameters.get("bytes").is_some_and(|text| text == UNKNOWN_BYTES)));
    Ok(())
}


fn too_recent(count: u64) -> RetentionReport {
    RetentionReport {
        too_recent: count,
        ..RetentionReport::default()
    }
}


/// The file's own time says the opposite of the header's each time: only the header counts when it is valid.
#[test]
fn a_valid_header_is_deleted_only_when_its_session_opened_before_the_cutoff() -> TestResult {
    let bench = bench(vec![closed(TENANT, ID, CUTOFF - 1), closed(TENANT, OTHER_ID, CUTOFF - 1)])?;
    record_opened(&bench, TENANT, ID, ID, CUTOFF - 1)?;
    written_before_cutoff(&bench, ID, Duration::ZERO)?;
    record_opened(&bench, TENANT, OTHER_ID, OTHER_ID, CUTOFF)?;
    written_before_cutoff(&bench, OTHER_ID, Duration::from_secs(HOUR))?;
    let mixed = RetentionReport { deleted: 1, ..too_recent(1) };
    assert_eq!(report_at(&bench, NOW)?, mixed);
    assert_eq!((exists(&bench, ID)?, deleted_at(&bench, TENANT, ID)), (false, Some(NOW)));
    assert_eq!((exists(&bench, OTHER_ID)?, deleted_at(&bench, TENANT, OTHER_ID)), (true, None));
    assert_eq!(records(&bench)?.len(), 1);
    assert_eq!(report_at(&bench, NOW + 1)?, deleted(1));
    assert!(!exists(&bench, OTHER_ID)?);
    Ok(())
}


/// The row is another tenant's, old and closed: it proves nothing about a file that names nobody.
#[test]
fn a_file_with_no_valid_header_is_deleted_only_when_last_written_before_the_cutoff() -> TestResult {
    let source = bench(Vec::new())?;
    record(&source, OTHER_TENANT, ID)?;
    let whole = fs::read(path_of(&source, ID)?)?;
    let cut = whole.get(..whole.len() - 1).ok_or("short")?.to_vec();
    let mut damaged = whole.clone();
    let version = damaged.get_mut(VERSION_AT).ok_or("short")?;
    *version = !*version;
    for (name, left) in [("cut", cut), ("damaged", damaged), ("empty", Vec::new())] {
        let bench = bench(vec![closed(TENANT, ID, CUTOFF - DAY)])?;
        let path = path_of(&bench, ID)?;
        fs::write(&path, &left)?;
        written_before_cutoff(&bench, ID, Duration::ZERO)?;
        assert_eq!(report_at(&bench, NOW)?, too_recent(1), "{name}");
        assert_eq!((fs::read(&path)?, deleted_at(&bench, TENANT, ID)), (left, None), "{name}");
        assert!(records(&bench)?.is_empty(), "{name}");
        written_before_cutoff(&bench, ID, Duration::from_nanos(1))?;
        assert_eq!(report_at(&bench, NOW)?, deleted(1), "{name}");
        assert_eq!((exists(&bench, ID)?, deleted_at(&bench, TENANT, ID)), (false, Some(NOW)), "{name}");
        let word = records(&bench)?.first().and_then(|entry| entry.parameters.get("entry").cloned());
        assert_eq!(word.as_deref(), Some("no_header"), "{name}");
    }
    Ok(())
}


#[test]
fn a_file_already_gone_marks_its_row() -> TestResult {
    let bench = bench(vec![closed(TENANT, ID, CUTOFF - 1)])?;
    let gone = RetentionReport {
        already_gone: 1,
        ..RetentionReport::default()
    };
    assert_eq!(report_at(&bench, NOW)?, gone);
    assert_eq!(deleted_at(&bench, TENANT, ID), Some(NOW));
    assert_eq!(
        records(&bench)?.first().ok_or("no record")?.parameters.get("entry"),
        Some(&"absent".to_owned())
    );
    Ok(())
}


fn beside(log: &File) -> io::Result<PathBuf> {
    let path = fs::read_link(format!("/proc/self/fd/{}", log.as_raw_fd()))?;
    let root = path.parent().ok_or(ErrorKind::NotFound)?;
    Ok(root.join("rec").join(format!("{ID}.rec")))
}


/// Runs once the record is written: the moment between the audit and the unlink.
fn take_the_file_away(log: &mut File) -> io::Result<()> {
    fs::remove_file(beside(log)?)
}


fn put_a_file_there(log: &mut File) -> io::Result<()> {
    fs::write(beside(log)?, VICTIM)
}


#[test]
fn a_file_another_sweep_took_after_the_audit_is_already_gone() -> TestResult {
    let bench = bench(vec![closed(TENANT, ID, CUTOFF - 1)])?;
    record(&bench, TENANT, ID)?;
    let audit = audit_with(&bench, take_the_file_away)?;
    let outcome = run_sweep(&runtime()?, &bench, &audit, &scopes(&[TENANT])?, NOW)?;
    assert_eq!(first_report(&outcome)?.already_gone, 1);
    assert_eq!(deleted_at(&bench, TENANT, ID), Some(NOW));
    Ok(())
}


#[test]
fn a_file_made_after_the_name_was_found_free_is_never_deleted() -> TestResult {
    let bench = bench(vec![closed(TENANT, ID, CUTOFF - 1)])?;
    let audit = audit_with(&bench, put_a_file_there)?;
    let outcome = run_sweep(&runtime()?, &bench, &audit, &scopes(&[TENANT])?, NOW)?;
    assert_eq!(first_report(&outcome)?.already_gone, 1);
    assert_eq!(fs::read(path_of(&bench, ID)?)?, VICTIM);
    assert_eq!(outcome.orphans?, 1);
    Ok(())
}


#[test]
fn a_failed_audit_keeps_the_file_and_the_row_for_the_next_tick() -> TestResult {
    let bench = bench(vec![closed(TENANT, ID, CUTOFF - 1)])?;
    record(&bench, TENANT, ID)?;
    fs::write(audit_path(&bench), b"")?;
    let read_only = new_log(File::open(audit_path(&bench))?, GENESIS_HASH, no_sync);
    let outcome = run_sweep(&runtime()?, &bench, &read_only, &scopes(&[TENANT])?, NOW)?;
    let refused = RetentionReport {
        audit_failed: 1,
        ..RetentionReport::default()
    };
    assert_eq!(first_report(&outcome)?, refused);
    assert_eq!((exists(&bench, ID)?, deleted_at(&bench, TENANT, ID)), (true, None));
    assert!(records(&bench)?.is_empty());
    assert_eq!(report_at(&bench, NOW)?, deleted(1));
    Ok(())
}


/// With no rule the call is always refused; with some, when one of them matches.
fn refuse_call(call: i64, when: Vec<SeccompRule>) -> Result<BpfProgram, TestError> {
    let refusal = SeccompAction::Errno(libc::EIO.unsigned_abs());
    let rules = [(call, when)].into_iter().collect();
    let filter = SeccompFilter::new(rules, SeccompAction::Allow, refusal, std::env::consts::ARCH.try_into()?)?;
    Ok(filter.try_into()?)
}


/// The production path with a disk that fails: the kernel answers `EIO` to one system call.
fn sweep_refusing(bench: &Bench, call: i64) -> Result<SweepOutcome, TestError> {
    sweep_under(bench, &refuse_call(call, Vec::new())?)
}


/// One tick on its own thread: the filter is seen by no other test.
fn sweep_under(bench: &Bench, program: &BpfProgram) -> Result<SweepOutcome, TestError> {
    let (audit, tenants, own_runtime) = (audit_with(bench, no_sync)?, scopes(&[TENANT])?, runtime()?);
    let swept = thread::scope(|scope| {
        scope
            .spawn(|| {
                apply_filter(program)
                    .map_err(|error| error.to_string())
                    .and_then(|()| run_sweep(&own_runtime, bench, &audit, &tenants, NOW).map_err(|error| error.to_string()))
            })
            .join()
    });
    Ok(swept.map_err(|_panic| "the sweep panicked")??)
}


#[test]
fn a_failed_open_read_stat_or_unlink_leaves_the_file_and_the_row_for_the_next_tick() -> TestResult {
    let calls = [(libc::SYS_openat, 0), (libc::SYS_read, 0), (libc::SYS_statx, 0), (libc::SYS_unlinkat, 1)];
    for (call, audited) in calls {
        let bench = bench(vec![closed(TENANT, ID, CUTOFF - 1)])?;
        record(&bench, TENANT, ID)?;
        let failed = RetentionReport {
            failed: 1,
            ..RetentionReport::default()
        };
        assert_eq!(first_report(&sweep_refusing(&bench, call)?)?, failed, "{call}");
        assert_eq!((exists(&bench, ID)?, deleted_at(&bench, TENANT, ID)), (true, None), "{call}");
        assert_eq!(records(&bench)?.len(), audited, "{call}");
        assert_eq!(report_at(&bench, NOW)?, deleted(1), "{call}");
        assert_eq!(records(&bench)?.len(), audited + 1, "{call}");
    }
    Ok(())
}


/// The kernel refuses an open that lacks any of the three flags: a link followed, a pipe waited for, a handle left to a child.
#[test]
fn the_entry_is_opened_with_every_guarding_flag() -> TestResult {
    let lacks = |flag: i32| {
        SeccompCondition::new(
            FLAGS_ARGUMENT,
            SeccompCmpArgLen::Dword,
            SeccompCmpOp::MaskedEq(u64::from(flag.unsigned_abs())),
            0,
        )
    };
    let rules = [libc::O_NOFOLLOW, libc::O_NONBLOCK, libc::O_CLOEXEC]
        .into_iter()
        .map(|flag| lacks(flag).and_then(|condition| SeccompRule::new(vec![condition])))
        .collect::<Result<Vec<SeccompRule>, _>>()?;
    let bench = bench(vec![closed(TENANT, ID, CUTOFF - 1)])?;
    record(&bench, TENANT, ID)?;
    let outcome = sweep_under(&bench, &refuse_call(libc::SYS_openat, rules)?)?;
    assert_eq!(first_report(&outcome)?, deleted(1));
    Ok(())
}


#[test]
fn an_unlink_that_is_not_yet_on_disk_never_marks_the_row() -> TestResult {
    let bench = bench(vec![closed(TENANT, ID, CUTOFF - 1)])?;
    record(&bench, TENANT, ID)?;
    assert_eq!(first_report(&sweep_refusing(&bench, libc::SYS_fsync)?)?.failed, 1);
    assert_eq!((exists(&bench, ID)?, deleted_at(&bench, TENANT, ID)), (false, None));
    assert_eq!(first_report(&sweep_refusing(&bench, libc::SYS_fsync)?)?.failed, 1);
    assert_eq!(report_at(&bench, NOW)?.already_gone, 1);
    assert_eq!(deleted_at(&bench, TENANT, ID), Some(NOW));
    Ok(())
}


#[test]
fn a_directory_that_cannot_be_listed_is_named() -> TestResult {
    let bench = bench(Vec::new())?;
    let outcome = sweep_refusing(&bench, libc::SYS_getdents64)?;
    assert!(matches!(outcome.orphans, Err(SweepError::Files(FilesError::List(_)))));
    let unopened = sweep_refusing(&bench, libc::SYS_openat)?;
    assert!(matches!(unopened.orphans, Err(SweepError::Files(FilesError::List(_)))));
    Ok(())
}


#[test]
fn one_tick_takes_the_oldest_rows_up_to_the_batch_and_leaves_the_rest() -> TestResult {
    assert_eq!(RETENTION_BATCH, BATCH);
    let rows: Vec<Session> = (0..=RETENTION_BATCH)
        .map(|number| closed(TENANT, &format!("{number:032x}"), CUTOFF - 1 - number as i64))
        .collect();
    let bench = bench(rows)?;
    let newest = format!("{:032x}", 0);
    let first = report_at(&bench, NOW)?;
    assert_eq!((first.already_gone, first.full_batch), (RETENTION_BATCH as u64, true));
    assert_eq!(deleted_at(&bench, TENANT, &newest), None);
    let second = report_at(&bench, NOW)?;
    assert_eq!((second.already_gone, second.full_batch), (1, false));
    assert_eq!(deleted_at(&bench, TENANT, &newest), Some(NOW));
    Ok(())
}


#[test]
fn an_id_no_file_can_have_deletes_nothing_even_when_the_register_gives_it() -> TestResult {
    let hostile = "a/../../victim";
    let bench = bench(vec![closed(TENANT, hostile, CUTOFF - 1), closed(TENANT, ID, CUTOFF - 1)])?;
    let victim = bench.root.path().join("victim.rec");
    fs::write(&victim, VICTIM)?;
    fs::create_dir(bench.register.recordings.join("a"))?;
    record(&bench, TENANT, ID)?;
    bench.register.unfiltered.store(true, Ordering::SeqCst);
    let mixed = RetentionReport { bad_id: 1, ..deleted(1) };
    assert_eq!(report_at(&bench, NOW)?, mixed);
    assert_eq!((fs::read(&victim)?, deleted_at(&bench, TENANT, hostile)), (VICTIM.to_vec(), None));
    assert_eq!(records(&bench)?.len(), 1);
    bench.register.unfiltered.store(false, Ordering::SeqCst);
    assert_eq!(report_at(&bench, NOW)?, RetentionReport::default());
    Ok(())
}


#[test]
fn a_row_never_deletes_the_file_of_another_tenant_or_session() -> TestResult {
    let bench = bench(vec![closed(OTHER_TENANT, ID, CUTOFF - DAY), closed(TENANT, ID, CUTOFF)])?;
    record(&bench, TENANT, ID)?;
    let foreign = RetentionReport {
        foreign: 1,
        ..RetentionReport::default()
    };
    let outcome = sweep(&bench, &[OTHER_TENANT, TENANT], NOW)??;
    assert_eq!(first_report(&outcome)?, foreign);
    assert_eq!((exists(&bench, ID)?, deleted_at(&bench, OTHER_TENANT, ID)), (true, None));
    assert!(records(&bench)?.is_empty());
    sweep(&bench, &[OTHER_TENANT, TENANT], NOW + 1)??;
    assert_eq!((exists(&bench, ID)?, deleted_at(&bench, TENANT, ID)), (false, Some(NOW + 1)));
    let after = sweep(&bench, &[OTHER_TENANT, TENANT], NOW + 1)??;
    assert_eq!(first_report(&after)?.already_gone, 1);
    record_as(&bench, TENANT, OTHER_ID, THIRD_ID)?;
    locked(&bench.register.rows).push(closed(TENANT, THIRD_ID, CUTOFF - 1));
    assert_eq!(report_at(&bench, NOW)?, foreign);
    assert!(exists(&bench, THIRD_ID)?);
    Ok(())
}


#[test]
fn a_link_a_pipe_and_a_socket_are_taken_away_alone_and_named() -> TestResult {
    let bench = bench(vec![
        closed(TENANT, ID, CUTOFF - 1),
        closed(TENANT, OTHER_ID, CUTOFF - 1),
        closed(TENANT, THIRD_ID, CUTOFF - 1),
    ])?;
    let victim = bench.root.path().join("victim");
    fs::write(&victim, VICTIM)?;
    symlink(&victim, path_of(&bench, ID)?)?;
    let _pipe = plant_pipe(&bench, OTHER_ID)?;
    mknodat(CWD, path_of(&bench, THIRD_ID)?, FileType::Socket, Mode::RUSR | Mode::WUSR, 0)?;
    let named = RetentionReport {
        not_regular: [ID, OTHER_ID, THIRD_ID].len() as u64,
        ..RetentionReport::default()
    };
    let outcome = sweep(&bench, &[TENANT], NOW)??;
    assert_eq!((first_report(&outcome)?, outcome.orphans?), (named, 0));
    assert_eq!(fs::read(&victim)?, VICTIM);
    assert!(records(&bench)?
        .iter()
        .all(|entry| entry.parameters.get("entry").is_some_and(|word| word == "not_regular")));
    Ok(())
}


#[test]
fn a_directory_in_the_place_of_a_file_is_a_failure_and_no_deletion_is_audited() -> TestResult {
    let bench = bench(vec![closed(TENANT, ID, CUTOFF - 1)])?;
    fs::create_dir(path_of(&bench, ID)?)?;
    assert_eq!(report_at(&bench, NOW)?.failed, 1);
    assert_eq!((exists(&bench, ID)?, deleted_at(&bench, TENANT, ID)), (true, None));
    assert!(records(&bench)?.is_empty());
    Ok(())
}


#[test]
fn a_clock_the_audit_cannot_hold_is_refused_before_any_statement() -> TestResult {
    let bench = bench(vec![closed(TENANT, ID, CUTOFF - 1)])?;
    for now in [i64::MIN, -1, i64::MAX] {
        assert!(matches!(sweep(&bench, &[TENANT], now)?, Err(SweepError::Clock)), "{now}");
    }
    assert_eq!(bench.register.asked.load(Ordering::SeqCst), 0);
    assert_eq!(report_at(&bench, 0)?, RetentionReport::default());
    Ok(())
}


#[test]
fn a_clock_set_forward_then_back_and_a_row_closed_in_the_future() -> TestResult {
    let bench = bench(vec![closed(TENANT, ID, NOW), closed(TENANT, OTHER_ID, NOW + YEAR)])?;
    record(&bench, TENANT, ID)?;
    record(&bench, TENANT, OTHER_ID)?;
    assert_eq!(report_at(&bench, NOW - YEAR)?, RetentionReport::default());
    assert_eq!(report_at(&bench, NOW + YEAR)?, deleted(1));
    assert_eq!(report_at(&bench, NOW)?, RetentionReport::default());
    assert_eq!((exists(&bench, ID)?, exists(&bench, OTHER_ID)?), (false, true));
    bench.register.unfiltered.store(true, Ordering::SeqCst);
    let outcome = sweep(&bench, &[TENANT], NOW)??;
    assert!(matches!(
        outcome.tenants.first().map(|swept| &swept.result),
        Some(Err(SweepError::NotDue))
    ));
    assert!(exists(&bench, OTHER_ID)?);
    Ok(())
}


#[test]
fn a_row_at_the_cutoff_refuses_the_batch_before_any_deletion() -> TestResult {
    let bench = bench(vec![closed(TENANT, ID, CUTOFF - 1), closed(TENANT, OTHER_ID, CUTOFF)])?;
    record(&bench, TENANT, ID)?;
    bench.register.unfiltered.store(true, Ordering::SeqCst);
    let outcome = sweep(&bench, &[TENANT], NOW)??;
    assert!(matches!(
        outcome.tenants.first().map(|swept| &swept.result),
        Some(Err(SweepError::NotDue))
    ));
    assert!(exists(&bench, ID)? && records(&bench)?.is_empty());
    Ok(())
}


#[test]
fn a_tick_that_meets_a_running_one_is_refused_and_the_gate_is_free_after_it() -> TestResult {
    let bench = bench(vec![closed(TENANT, ID, CUTOFF - 1)])?;
    let running = bench.register.gate.try_lock()?;
    assert!(matches!(sweep(&bench, &[TENANT], NOW)?, Err(SweepError::Busy)));
    assert_eq!(bench.register.asked.load(Ordering::SeqCst), 0);
    drop(running);
    assert_eq!(report_at(&bench, NOW)?.already_gone, 1);
    assert!(bench.register.asked.load(Ordering::SeqCst) > 0);
    assert!(!bench.register.gate_was_free.load(Ordering::SeqCst));
    assert!(bench.register.gate.try_lock().is_ok());
    Ok(())
}


#[test]
fn a_row_another_process_marked_first_is_named() -> TestResult {
    let bench = bench(vec![closed(TENANT, ID, CUTOFF - 1)])?;
    record(&bench, TENANT, ID)?;
    bench.register.raced.store(true, Ordering::SeqCst);
    let second = RetentionReport {
        already_marked: 1,
        ..RetentionReport::default()
    };
    assert_eq!(report_at(&bench, NOW)?, second);
    Ok(())
}


#[test]
fn a_failed_statement_stops_its_tenant_only_and_a_failed_mark_is_tried_again() -> TestResult {
    let bench = bench(vec![closed(TENANT, ID, CUTOFF - 1), closed(OTHER_TENANT, OTHER_ID, CUTOFF - 1)])?;
    record(&bench, TENANT, ID)?;
    record(&bench, OTHER_TENANT, OTHER_ID)?;
    *locked(&bench.register.failing) = vec![
        (TENANT.to_owned(), DUE_SQL),
        (OTHER_TENANT.to_owned(), MARK_DELETED_SQL),
        (TENANT.to_owned(), KEPT_IDS_SQL),
    ];
    let outcome = sweep(&bench, &[TENANT, OTHER_TENANT], NOW)??;
    let [first, second] = outcome.tenants.as_slice() else {
        Err("two tenants")?
    };
    assert_eq!((first.tenant.as_str(), second.tenant.as_str()), (TENANT, OTHER_TENANT));
    assert!(matches!(first.result, Err(SweepError::Store(StoreError::BadCursor))));
    assert_eq!(second.result.as_ref().map_err(|error| error.to_string())?.failed, 1);
    assert!(matches!(outcome.orphans, Err(SweepError::Store(StoreError::BadCursor))));
    locked(&bench.register.failing).clear();
    let again = sweep(&bench, &[OTHER_TENANT, TENANT], NOW)??;
    assert_eq!(first_report(&again)?.already_gone, 1);
    assert_eq!(deleted_at(&bench, TENANT, ID), Some(NOW));
    Ok(())
}


#[test]
fn a_row_that_does_not_decode_is_a_failure_and_the_next_ones_are_swept() -> TestResult {
    let bench = bench(vec![closed(TENANT, OTHER_ID, CUTOFF - DAY), closed(TENANT, ID, CUTOFF - 1)])?;
    record(&bench, TENANT, ID)?;
    bench.register.unread_first.store(true, Ordering::SeqCst);
    let mixed = RetentionReport { failed: 1, ..deleted(1) };
    assert_eq!(report_at(&bench, NOW)?, mixed);
    assert_eq!(deleted_at(&bench, TENANT, OTHER_ID), None);
    Ok(())
}


#[test]
fn what_no_sweep_will_delete_is_counted_and_never_touched() -> TestResult {
    let marked = Session {
        deleted_at: Some(CUTOFF),
        ..closed(TENANT, OTHER_ID, CUTOFF - 1)
    };
    let bench = bench(vec![closed(TENANT, ID, NOW), marked, closed(OTHER_TENANT, THIRD_ID, NOW)])?;
    for id in [ID, OTHER_ID, THIRD_ID] {
        record(&bench, TENANT, id)?;
    }
    let strays = ["notes.txt", "ABCDEF.rec", "0123.rec"];
    for name in strays {
        fs::write(bench.register.recordings.join(name), b"")?;
    }
    let both = sweep(&bench, &[TENANT, OTHER_TENANT], NOW)??;
    assert_eq!(both.orphans?, strays.len() + 1);
    let one = sweep(&bench, &[TENANT], NOW)??;
    assert_eq!(one.orphans?, strays.len() + [OTHER_ID, THIRD_ID].len());
    assert_eq!(
        fs::read_dir(&bench.register.recordings)?.count(),
        strays.len() + [ID, OTHER_ID, THIRD_ID].len()
    );
    Ok(())
}


#[test]
fn a_directory_is_read_up_to_its_cap_and_one_entry_more_is_named() -> TestResult {
    assert_eq!((MAX_DIR_ENTRIES, ORPHAN_LOOKUP_IDS), (ENTRIES, IDS));
    let rows: Vec<Session> = (0..MAX_DIR_ENTRIES)
        .map(|number| closed(TENANT, &format!("{number:032x}"), NOW))
        .collect();
    let bench = bench(rows)?;
    for number in 0..MAX_DIR_ENTRIES {
        File::create(bench.register.recordings.join(format!("{number:032x}.rec")))?;
    }
    assert_eq!(sweep(&bench, &[TENANT], NOW)??.orphans?, 0);
    assert_eq!(bench.register.asked.load(Ordering::SeqCst), 1 + MAX_DIR_ENTRIES / ORPHAN_LOOKUP_IDS);
    File::create(bench.register.recordings.join("one-more"))?;
    let over = sweep(&bench, &[TENANT], NOW)??.orphans;
    assert!(matches!(over, Err(SweepError::Files(FilesError::DirTooLarge { cap: MAX_DIR_ENTRIES }))));
    assert!(recording_entries(&bench.dir, usize::MAX).is_ok());
    Ok(())
}


/// A pipe held open at both ends: a sweep that opened it without `O_NONBLOCK` hangs no test, and the flags test names it.
fn plant_pipe(bench: &Bench, id: &str) -> Result<File, TestError> {
    let path = path_of(bench, id)?;
    mknodat(CWD, &path, FileType::Fifo, Mode::RUSR | Mode::WUSR, 0)?;
    Ok(OpenOptions::new().read(true).write(true).open(path)?)
}


/// The log lines that hold every given part.
fn lines_with(captured: &Captured, parts: &[&str]) -> usize {
    String::from_utf8_lossy(&locked(&captured.text))
        .lines()
        .filter(|line| parts.iter().all(|part| line.contains(part)))
        .count()
}


fn was_logged(captured: &Captured, parts: &[&str]) -> bool {
    lines_with(captured, parts) > 0
}


#[test]
fn a_tick_logs_its_counts_and_whatever_it_could_not_delete() -> TestResult {
    let (planted, stuck) = ("a0000000000000000000000000000001", "a0000000000000000000000000000002");
    let (foreign, recent) = ("a0000000000000000000000000000003", "a0000000000000000000000000000004");
    let rows = [planted, stuck, foreign, recent].map(|id| closed("loud", id, CUTOFF - 1));
    let bench = bench(rows.to_vec())?;
    record(&bench, TENANT, foreign)?;
    record_opened(&bench, "loud", recent, recent, CUTOFF)?;
    let _pipe = plant_pipe(&bench, planted)?;
    fs::create_dir(path_of(&bench, stuck)?)?;
    for number in 0..STRAYS {
        fs::write(bench.register.recordings.join(format!("stray-{number}")), b"")?;
    }
    *locked(&bench.register.failing) = vec![("mute".to_owned(), DUE_SQL)];
    let captured = Captured::default();
    let writer = captured.clone();
    let subscriber = tracing_subscriber::fmt().with_ansi(false).with_writer(move || writer.clone()).finish();
    let _capturing = tracing::subscriber::set_default(subscriber);
    sweep(&bench, &["loud", "mute"], NOW)??;
    assert!(was_logged(&captured, &["ERROR", planted, "recording_replaced=\"NotRegular\""]));
    assert_eq!(lines_with(&captured, &["ERROR", foreign, "recording_replaced=\"Foreign\""]), 1);
    assert_eq!(lines_with(&captured, &["ERROR", recent, "recording_replaced=\"TooRecent\""]), 1);
    assert!(was_logged(&captured, &["ERROR", stuck, "recording_kept=", "IsADirectory"]));
    assert!(was_logged(
        &captured,
        &[
            "INFO",
            "tenant=\"loud\"",
            "recording_sweep=",
            "not_regular: 1",
            "foreign: 1",
            "too_recent: 1",
            " failed: 1"
        ]
    ));
    assert!(was_logged(&captured, &["ERROR", "tenant=\"mute\"", "recording_sweep_failed="]));
    assert!(was_logged(&captured, &["WARN", &format!("recording_orphans={STRAYS}")]));
    *locked(&bench.register.failing) = vec![("mute".to_owned(), KEPT_IDS_SQL)];
    sweep(&bench, &["mute"], NOW)??;
    assert!(was_logged(&captured, &["ERROR", "recording_orphans_unknown="]));
    Ok(())
}


#[test]
fn each_entry_has_its_own_word_in_the_audit() -> TestResult {
    let states = [
        EntryState::Absent,
        EntryState::Own,
        EntryState::NoHeader,
        EntryState::NotRegular,
        EntryState::Foreign,
        EntryState::TooRecent,
    ];
    let words: Vec<&str> = states.into_iter().map(entry_word).collect();
    assert_eq!(words, vec!["absent", "recording", "no_header", "not_regular", "foreign", "too_recent"]);
    Ok(())
}


#[test]
fn no_refusal_repeats_an_id_or_a_path() -> TestResult {
    let bench = bench(vec![closed(TENANT, ID, CUTOFF - 1)])?;
    let texts = [
        SweepError::Busy.to_string(),
        SweepError::Clock.to_string(),
        SweepError::NotDue.to_string(),
        FilesError::Read(ErrorKind::Other).to_string(),
        FilesError::Sync(ErrorKind::Other).to_string(),
        FilesError::List(ErrorKind::Other).to_string(),
        FilesError::DirTooLarge { cap: 1 }.to_string(),
    ];
    let root = bench.root.path().display().to_string();
    assert!(texts.iter().all(|text| !text.contains(ID) && !text.contains(&root)));
    Ok(())
}
