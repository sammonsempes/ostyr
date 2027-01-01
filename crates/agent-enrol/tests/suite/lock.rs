use crate::binary::{guarded_start, Guarded};
use crate::cli::{arguments, files, Files};
use crate::support::{drain, fill_pattern, rig, rig_with, Rig, Script, CODE, TENANT};
use agent_enrol::cli::issue_entry;
use agent_enrol::cli::{lock_file, open_audit_file, open_racing, pause_between_tries, run_deps, Deps, DECLARED_KEYS};
use agent_enrol::error::CliError;
use agent_enrol::store::INSERT_SQL;
use agent_enrol::types::{AppendFn, OpenFn};
use core_audit::error::AuditError;
use core_audit::log::{append_declared, continue_log, open_file_log, AuditLog};
use core_audit::model::{NewEntry, Record};
use core_audit::verify::verify;
use pg_fake::fake::Reply;
use std::error::Error;
use std::fs::{File, OpenOptions, TryLockError};
use std::io::{self, BufReader, ErrorKind, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender};
use std::sync::{Mutex, OnceLock};
use std::thread::{spawn, yield_now, JoinHandle};
use std::time::Duration;
use tokio::runtime::Runtime;


const HANG_GUARD: Duration = Duration::from_secs(60);


const PATIENT_ATTEMPTS: u32 = 100_000;


const FIVE_MINUTES: u32 = 5;


const O_PATH: i32 = 0o10_000_000;


const CHILDREN: usize = 8;


const TWO_RECORDS: usize = 2;


const PRINTED_LINES: usize = 3;


const BUSY_TEXT: &str = "the audit log is busy";


static PROBE_PATH: OnceLock<PathBuf> = OnceLock::new();


fn io_failure(text: &str) -> AuditError {
    AuditError::Io(io::Error::other(text.to_owned()))
}


fn looking_append(log: &AuditLog<File>, entry: NewEntry, keys: &[&str]) -> Result<Record, AuditError> {
    let path = PROBE_PATH.get().ok_or_else(|| io_failure("no probe path"))?;
    let probe = OpenOptions::new().append(true).open(path)?;
    let exclusive = probe.try_lock();
    let shared = probe.try_lock_shared();
    if matches!(exclusive, Err(TryLockError::WouldBlock)) && matches!(shared, Err(TryLockError::WouldBlock)) {
        append_declared(log, entry, keys)
    } else {
        Err(io_failure("the lock was not held while appending"))
    }
}


fn failing_append(_log: &AuditLog<File>, _entry: NewEntry, _keys: &[&str]) -> Result<Record, AuditError> {
    Err(io_failure("append refused"))
}


fn racing_open(path: &Path) -> Result<File, CliError> {
    if path.exists() {
        open_audit_file(path)
    } else {
        open_audit_file(path)?;
        Err(CliError::Audit(AuditError::Io(io::Error::from(ErrorKind::AlreadyExists))))
    }
}


fn refusing_open(_path: &Path) -> Result<File, CliError> {
    Err(CliError::Audit(AuditError::Io(io::Error::from(ErrorKind::PermissionDenied))))
}


fn deps_with<'pause>(pause: &'pause mut dyn FnMut(), attempts: u32, open: OpenFn, append: AppendFn<File>) -> Deps<'pause> {
    Deps {
        fill: fill_pattern,
        open,
        append,
        lock_attempts: attempts,
        pause,
    }
}


fn issue_arguments(files: &Files) -> Vec<String> {
    arguments(files, &["issue-code", TENANT])
}


fn count_records(path: &Path) -> Result<usize, Box<dyn Error>> {
    Ok(verify(BufReader::new(File::open(path)?), None)?.records)
}


fn watchdog_for(releaser: File) -> (Sender<()>, JoinHandle<()>) {
    let (disarm, armed) = channel::<()>();
    let watchdog = spawn(move || {
        if armed.recv_timeout(HANG_GUARD) == Err(RecvTimeoutError::Timeout) {
            if let Err(error) = releaser.unlock() {
                tracing::debug!(%error, "the hang guard could not release the lock");
            }
        }
    });
    (disarm, watchdog)
}


fn no_new_connection(rig: &mut Rig) -> bool {
    std::iter::from_fn(|| rig.fake.passwords.try_recv().ok()).count() == 0
}


#[tokio::test]
async fn a_held_lock_refuses_before_any_database_connection_and_a_released_one_lets_the_run_pass() -> Result<(), Box<dyn Error>> {
    let mut rig = rig().await?;
    let files = files(&rig)?;
    let connections_before = std::iter::from_fn(|| rig.fake.passwords.try_recv().ok()).count();
    assert_eq!(connections_before, 1);
    drain(&mut rig.fake.statements);
    let held = open_audit_file(&files.audit)?;
    held.try_lock()?;
    let (disarm, watchdog) = watchdog_for(held.try_clone()?);
    let mut pauses = 0u32;
    let mut count = || pauses += 1;
    let mut out = Vec::new();
    let result = run_deps(
        &issue_arguments(&files),
        &mut out,
        &mut deps_with(&mut count, 1, open_audit_file, append_declared::<File>),
    )
    .await;
    assert!(matches!(result, Err(CliError::AuditLockBusy)));
    assert_eq!(pauses, 1);
    assert!(out.is_empty());
    assert!(no_new_connection(&mut rig));
    assert_eq!(drain(&mut rig.fake.statements), Vec::<String>::new());
    assert_eq!(count_records(&files.audit)?, 0);
    disarm.send(())?;
    watchdog.join().map_err(|_panic| "the watchdog panicked")?;
    held.unlock()?;
    let mut waited = yield_now;
    let mut printed = Vec::new();
    run_deps(
        &issue_arguments(&files),
        &mut printed,
        &mut deps_with(&mut waited, PATIENT_ATTEMPTS, open_audit_file, append_declared::<File>),
    )
    .await?;
    assert!(String::from_utf8_lossy(&printed).contains(CODE));
    assert_eq!(count_records(&files.audit)?, 1);
    Ok(())
}


#[tokio::test]
async fn the_lock_is_still_held_while_the_record_is_appended() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    let files = files(&rig)?;
    PROBE_PATH.set(files.audit.clone()).map_err(|_taken| "the probe path was already set")?;
    let mut waited = yield_now;
    let mut out = Vec::new();
    run_deps(
        &issue_arguments(&files),
        &mut out,
        &mut deps_with(&mut waited, PATIENT_ATTEMPTS, open_audit_file, looking_append),
    )
    .await?;
    assert_eq!(count_records(&files.audit)?, 1);
    Ok(())
}


#[tokio::test]
async fn a_failing_append_releases_the_lock_and_prints_nothing() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    let files = files(&rig)?;
    let mut waited = yield_now;
    let mut out = Vec::new();
    let result = run_deps(
        &issue_arguments(&files),
        &mut out,
        &mut deps_with(&mut waited, PATIENT_ATTEMPTS, open_audit_file, failing_append),
    )
    .await;
    assert!(matches!(result, Err(CliError::Audit(_))));
    assert!(out.is_empty());
    let probe = open_audit_file(&files.audit)?;
    probe.try_lock()?;
    Ok(())
}


#[tokio::test]
async fn the_chain_is_verified_after_the_lock_so_a_record_added_while_waiting_is_chained_onto() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    let files = files(&rig)?;
    let other = continue_log(open_audit_file(&files.audit)?)?;
    let held = open_audit_file(&files.audit)?;
    held.try_lock()?;
    let (disarm, watchdog) = watchdog_for(held.try_clone()?);
    let mut failure: Option<String> = None;
    let mut calls = 0u32;
    let mut pause = || {
        calls += 1;
        if calls == 1 {
            let appended = append_declared(&other, issue_entry(TENANT, FIVE_MINUTES), &DECLARED_KEYS);
            let released = held.unlock();
            failure = appended
                .err()
                .map(|error| error.to_string())
                .or(released.err().map(|error| error.to_string()));
        }
    };
    let mut out = Vec::new();
    run_deps(
        &issue_arguments(&files),
        &mut out,
        &mut deps_with(&mut pause, PATIENT_ATTEMPTS, open_audit_file, append_declared::<File>),
    )
    .await?;
    disarm.send(())?;
    watchdog.join().map_err(|_panic| "the watchdog panicked")?;
    assert_eq!(failure, None);
    assert_eq!(calls, 1);
    assert_eq!(count_records(&files.audit)?, TWO_RECORDS);
    Ok(())
}


#[tokio::test]
async fn a_lost_creation_race_is_retried_once_and_another_refusal_is_not() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    let files = files(&rig)?;
    let mut waited = yield_now;
    let mut out = Vec::new();
    run_deps(
        &issue_arguments(&files),
        &mut out,
        &mut deps_with(&mut waited, PATIENT_ATTEMPTS, racing_open, append_declared::<File>),
    )
    .await?;
    assert_eq!(count_records(&files.audit)?, 1);
    let refused = open_racing(&files.audit, refusing_open);
    assert!(matches!(refused, Err(CliError::Audit(AuditError::Io(error))) if error.kind() == ErrorKind::PermissionDenied));
    Ok(())
}


#[test]
fn a_lock_that_fails_for_another_reason_is_its_own_error_and_no_attempt_is_busy() -> Result<(), Box<dyn Error>> {
    let path = OpenOptions::new().read(true).custom_flags(O_PATH).open("/dev/null")?;
    let mut never = || {};
    assert!(matches!(lock_file(&path, 1, &mut never), Err(CliError::Lock(_))));
    assert!(matches!(lock_file(&path, 0, &mut never), Err(CliError::AuditLockBusy)));
    Ok(())
}


#[test]
fn the_production_pause_returns() -> Result<(), Box<dyn Error>> {
    pause_between_tries();
    Ok(())
}


struct Gate {
    reached: Mutex<Sender<()>>,
    release: Mutex<Receiver<()>>,
}


fn hold_insert(gate: &Gate, script: &Script, sql: &str) -> Reply {
    if sql == INSERT_SQL {
        if let Err(error) = crate::support::locked(&gate.reached).send(()) {
            tracing::debug!(%error, "nobody waits for the insert");
        }
        if let Err(error) = crate::support::locked(&gate.release).recv_timeout(HANG_GUARD) {
            tracing::debug!(%error, "the insert was never released");
        }
    }
    crate::support::answer(script, sql)
}


fn child_arguments(files: &Files) -> Vec<String> {
    issue_arguments(files)
}


fn start_child(files: &Files) -> Result<Guarded, Box<dyn Error>> {
    let words = child_arguments(files);
    let slices: Vec<&str> = words.iter().map(String::as_str).collect();
    guarded_start(&slices)
}


fn finish_child(mut child: Guarded) -> Result<(Option<i32>, String, String), Box<dyn Error>> {
    let mut printed = String::new();
    child.child.stdout.take().ok_or("no stdout")?.read_to_string(&mut printed)?;
    let mut text = String::new();
    child.child.stderr.take().ok_or("no stderr")?.read_to_string(&mut text)?;
    Ok((child.child.wait()?.code(), printed, text))
}


#[test]
fn the_lock_is_held_across_the_database_call_exclusively() -> Result<(), Box<dyn Error>> {
    let runtime = Runtime::new()?;
    let (reached_sender, reached) = channel();
    let (release, release_receiver) = channel();
    let gate = Gate {
        reached: Mutex::new(reached_sender),
        release: Mutex::new(release_receiver),
    };
    let rig = runtime.block_on(rig_with(move |script, sql| hold_insert(&gate, script, sql)))?;
    let files = files(&rig)?;
    let child = start_child(&files)?;
    reached.recv_timeout(HANG_GUARD)?;
    let probe = open_audit_file(&files.audit)?;
    assert!(matches!(probe.try_lock(), Err(TryLockError::WouldBlock)));
    assert!(matches!(probe.try_lock_shared(), Err(TryLockError::WouldBlock)));
    release.send(())?;
    let (code, printed, text) = finish_child(child)?;
    assert_eq!(code, Some(0), "{text}");
    assert_eq!(printed.lines().count(), PRINTED_LINES);
    assert!(probe.try_lock().is_ok());
    Ok(())
}


#[test]
fn eight_concurrent_children_chain_one_record_per_success_and_the_others_are_busy_with_nothing_printed() -> Result<(), Box<dyn Error>> {
    let runtime = Runtime::new()?;
    let rig = runtime.block_on(rig())?;
    let files = files(&rig)?;
    let children = (0..CHILDREN).map(|_child| start_child(&files)).collect::<Result<Vec<_>, _>>()?;
    let results = children.into_iter().map(finish_child).collect::<Result<Vec<_>, _>>()?;
    let successes = results.iter().filter(|(code, _, _)| *code == Some(0)).count();
    results.iter().for_each(|(code, printed, text)| match code {
        Some(0) => assert_eq!(printed.lines().count(), PRINTED_LINES, "{text}"),
        _other => {
            assert_eq!(*code, Some(1), "{text}");
            assert!(text.contains(BUSY_TEXT), "{text}");
            assert_eq!(printed, "");
        }
    });
    assert!(successes >= 1);
    assert_eq!(count_records(&files.audit)?, successes);
    Ok(())
}


#[test]
fn the_real_binary_gives_up_on_a_lock_held_forever_with_the_busy_error_and_prints_nothing() -> Result<(), Box<dyn Error>> {
    let runtime = Runtime::new()?;
    let mut rig = runtime.block_on(rig())?;
    let files = files(&rig)?;
    drain(&mut rig.fake.statements);
    let held = open_audit_file(&files.audit)?;
    held.try_lock()?;
    let (disarm, watchdog) = watchdog_for(held.try_clone()?);
    let (code, printed, text) = finish_child(start_child(&files)?)?;
    assert_eq!(code, Some(1), "{text}");
    assert!(text.contains(BUSY_TEXT), "{text}");
    assert_eq!(printed, "");
    assert_eq!(drain(&mut rig.fake.statements), Vec::<String>::new());
    disarm.send(())?;
    watchdog.join().map_err(|_panic| "the watchdog panicked")?;
    held.unlock()?;
    assert_eq!(count_records(&files.audit)?, 0);
    Ok(())
}


#[tokio::test]
async fn a_cli_pointed_at_the_log_of_a_living_service_is_busy_and_writes_nothing() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    let files = files(&rig)?;
    let service = open_file_log(&files.audit)?;
    let mut waited = yield_now;
    let mut out = Vec::new();
    let refused = run_deps(
        &issue_arguments(&files),
        &mut out,
        &mut deps_with(&mut waited, PATIENT_ATTEMPTS, open_audit_file, append_declared::<File>),
    )
    .await;
    assert!(matches!(refused, Err(CliError::AuditLockBusy)));
    assert!(out.is_empty());
    append_declared(&service, issue_entry(TENANT, FIVE_MINUTES), &DECLARED_KEYS)?;
    assert_eq!(count_records(&files.audit)?, 1);
    Ok(())
}
