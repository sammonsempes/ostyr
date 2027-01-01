//! The record the agent writes for each command keys file it judges: whole runs, real files, no server.
use crate::app::{accept_any_acl, fixture, keys_text, KEY_ID, KEY_SEED};
use crate::harness::{bounded, long_tempdir, scoped_logging};
use crate::plan::{bare_executors, ready_pause};
use crate::spool_refused::captured_log;
use crate::types::TestResult;
use agent_channel::agent_app::{keys_audit, open_keys, record_first_load, run_agent_with, AgentFile, ResetMemory, AGENT_MODULE, KEYS_ORIGIN};
use agent_channel::app::{append_bounded, reload_context};
use agent_channel::model::FileReaders;
use agent_channel::relay::HoldDown;
use agent_channel::spool_dirs::open_spool_dirs_with;
use agent_channel::tls::plain_readers;
use agent_channel::types::{PauseFn, PauseFuture};
use agent_command::keys::{keys_state, set_seen};
use agent_command::model::{JudgedKeys, TrustedKeys};
use agent_command::types::SeenDigest;
use core_audit::error::AuditError;
use core_audit::log::{genesis_log, open_file_log};
use core_audit::model::{Actor, ActorKind, NewEntry, Outcome, Record};
use core_config::parse::parse_document;
use core_config::reload::{reload_from, ReloadOutcome, ReloadTrigger};
use core_config::types::SharedAuditFn;
use data_encoding::HEXLOWER;
use std::collections::BTreeMap;
use std::error::Error;
use std::fs;
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, PoisonError};
use std::time::Duration;
use tokio::net::TcpListener;


/// The neutral point of ed25519: a key that signs anything, so its file is refused.
const WEAK_KEY: &str = "0100000000000000000000000000000000000000000000000000000000000000";


const THREE: usize = 3;


const MAX_LOOKS: u32 = 30_000;


const LOOK_EVERY: Duration = Duration::from_millis(5);


const REPLACEMENTS: usize = 200;


const DIGEST_LENGTH: usize = 64;


const MEBIBYTE: usize = 1_048_576;


const START: &str = "keys-reload/start";


const WATCH: &str = "keys-reload/watch";


const CLOSED: &str = "127.0.0.1:1";


const MARKED_TEXT: &str = "MARKED-FILE-TEXT";


pub fn other_keys() -> String {
    keys_text(("key-new", KEY_SEED + 1))
}


fn weak_keys() -> String {
    format!("keys:\n  - id: weak-1\n    class: routine\n    public_key: \"{WEAK_KEY}\"\n    not_before: 0\n    not_after: 1900000000\n")
}


pub fn sha256(bytes: &[u8]) -> String {
    HEXLOWER.encode(ring::digest::digest(&ring::digest::SHA256, bytes).as_ref())
}


fn digest_of(path: &Path) -> Result<String, Box<dyn Error>> {
    Ok(sha256(&fs::read(path)?))
}


pub fn replace(path: &Path, text: &str) -> io::Result<()> {
    let staged = path.with_extension("new");
    fs::write(&staged, text)?;
    fs::rename(&staged, path)
}


fn parameter(record: &Record, name: &str) -> Option<String> {
    record.parameters.get(name).cloned()
}


fn told(record: &Record) -> [String; THREE] {
    ["origin", "result", "file_sha256"].map(|name| parameter(record, name).unwrap_or_else(|| "absent".to_owned()))
}


pub fn row(origin: &str, result: &str, digest: &str) -> [String; THREE] {
    [origin, result, digest].map(ToOwned::to_owned)
}


fn records(agent: &AgentFile) -> Result<Vec<Record>, Box<dyn Error>> {
    fs::read_to_string(&agent.audit_file)?
        .lines()
        .map(|line| Ok(serde_json::from_str::<Record>(line)?))
        .collect()
}


pub fn all_told(agent: &AgentFile) -> Result<Vec<[String; THREE]>, Box<dyn Error>> {
    Ok(records(agent)?.iter().map(told).collect())
}


async fn run_with(agent: &AgentFile, memory: &Arc<ResetMemory>, readers: &FileReaders, pause: &PauseFn) -> TestResult {
    let dirs = open_spool_dirs_with(agent, accept_any_acl)?;
    run_agent_with(agent, &dirs, pause, &bare_executors(), &HoldDown::default(), memory, readers).await?;
    Ok(())
}


/// One run with no server to reach; gives why it failed.
async fn closed_run(agent: &AgentFile, memory: &Arc<ResetMemory>) -> Result<String, Box<dyn Error>> {
    let failure = run_with(agent, memory, &plain_readers(), &ready_pause)
        .await
        .err()
        .ok_or("the run succeeded")?;
    Ok(failure.to_string())
}


fn never(_delay: Duration) -> PauseFuture {
    Box::pin(std::future::pending())
}


async fn until_told(agent: &AgentFile, count: usize) -> TestResult {
    let mut looks = 0;
    while records(agent).map_or(0, |list| list.len()) < count && looks < MAX_LOOKS {
        tokio::time::sleep(LOOK_EVERY).await;
        looks += 1;
    }
    let seen = all_told(agent)?;
    (seen.len() >= count)
        .then_some(())
        .ok_or_else(|| format!("{count} records never seen: {seen:?}").into())
}


/// A run whose endpoint accepts the connection and never answers: it stays in its selection until `script` is done.
async fn during_selection(agent: &mut AgentFile, memory: &Arc<ResetMemory>, script: impl AsyncFnOnce(&AgentFile) -> TestResult) -> TestResult {
    let silent = TcpListener::bind("127.0.0.1:0").await?;
    agent.server = silent.local_addr()?.to_string();
    let held: &AgentFile = agent;
    let readers = plain_readers();
    let done: TestResult = bounded(async {
        tokio::select! {
            biased;
            ended = run_with(held, memory, &readers, &never) => Err(format!("the run ended first: {ended:?}").into()),
            done = script(held) => done,
        }
    })
    .await?;
    agent.server = CLOSED.to_owned();
    done
}


#[tokio::test]
async fn a_run_with_no_server_writes_one_record_that_names_the_file() -> TestResult {
    let _logging = scoped_logging();
    let dir = long_tempdir()?;
    let agent = fixture(dir.path())?.agent;
    let failure = closed_run(&agent, &Arc::default()).await?;
    assert!(failure.contains("abandoned"), "{failure}");
    let digest = digest_of(&agent.keys_file)?;
    assert_eq!(all_told(&agent)?, [row(START, "applied", &digest)]);
    let list = records(&agent)?;
    let record = list.first().ok_or("no record")?;
    assert_eq!((record.action.as_str(), record.outcome), ("config.reload", Outcome::Success));
    assert_eq!(record.target, agent.keys_file.display().to_string());
    let diff = parameter(record, "diff").ok_or("no diff")?;
    assert!(
        diff.contains(KEY_ID) && diff.contains("class=routine") && diff.contains("public_key="),
        "{diff}"
    );
    let line = fs::read_to_string(&agent.audit_file)?;
    let digest_at = line.find(&format!("\"file_sha256\":\"{digest}\"")).ok_or("no digest in the line")?;
    let result_at = line.find("\"result\":\"applied\"").ok_or("no result in the line")?;
    assert!(digest.len() == DIGEST_LENGTH && digest_at < result_at, "{line}");
    assert!(!line.contains("REDACTED"), "{line}");
    Ok(())
}


#[tokio::test]
async fn one_process_names_a_file_once_and_the_next_process_names_it_again() -> TestResult {
    let _logging = scoped_logging();
    let dir = long_tempdir()?;
    let agent = fixture(dir.path())?.agent;
    let memory = Arc::new(ResetMemory::default());
    for _ in 0..THREE {
        closed_run(&agent, &memory).await?;
    }
    let named = row(START, "applied", &digest_of(&agent.keys_file)?);
    assert_eq!(all_told(&agent)?, std::slice::from_ref(&named));
    closed_run(&agent, &Arc::default()).await?;
    assert_eq!(all_told(&agent)?, [named.clone(), named]);
    Ok(())
}


#[tokio::test]
async fn a_file_changed_between_two_runs_is_named_once_by_its_new_digest() -> TestResult {
    let _logging = scoped_logging();
    let dir = long_tempdir()?;
    let agent = fixture(dir.path())?.agent;
    let memory = Arc::new(ResetMemory::default());
    let old = digest_of(&agent.keys_file)?;
    closed_run(&agent, &memory).await?;
    replace(&agent.keys_file, &other_keys())?;
    let new = digest_of(&agent.keys_file)?;
    assert_ne!(old, new);
    closed_run(&agent, &memory).await?;
    closed_run(&agent, &memory).await?;
    assert_eq!(all_told(&agent)?, [row(START, "applied", &old), row(START, "applied", &new)]);
    Ok(())
}


#[tokio::test]
async fn a_refused_first_load_is_named_once_and_the_old_file_put_back_is_named_again() -> TestResult {
    let _logging = scoped_logging();
    let dir = long_tempdir()?;
    let agent = fixture(dir.path())?.agent;
    let memory = Arc::new(ResetMemory::default());
    let good = fs::read_to_string(&agent.keys_file)?;
    closed_run(&agent, &memory).await?;
    replace(&agent.keys_file, &weak_keys())?;
    let failure = closed_run(&agent, &memory).await?;
    assert!(failure.contains("weak-1"), "{failure}");
    closed_run(&agent, &memory).await?;
    closed_run(&agent, &memory).await?;
    let refused = row(START, "refused", &sha256(weak_keys().as_bytes()));
    let applied = row(START, "applied", &sha256(good.as_bytes()));
    assert_eq!(all_told(&agent)?, [applied.clone(), refused.clone()]);
    let list = records(&agent)?;
    let record = list.last().ok_or("no record")?;
    assert_eq!((record.outcome, parameter(record, "diff")), (Outcome::Denied, None));
    assert_eq!(parameter(record, "reason"), Some(failure));
    replace(&agent.keys_file, &good)?;
    closed_run(&agent, &memory).await?;
    assert_eq!(all_told(&agent)?, [applied.clone(), refused, applied]);
    Ok(())
}


#[tokio::test]
async fn a_file_that_cannot_be_read_at_a_first_load_gives_no_record() -> TestResult {
    let _logging = scoped_logging();
    let dir = long_tempdir()?;
    let agent = fixture(dir.path())?.agent;
    let memory = Arc::new(ResetMemory::default());
    let good = fs::read_to_string(&agent.keys_file)?;
    closed_run(&agent, &memory).await?;
    fs::remove_file(&agent.keys_file)?;
    closed_run(&agent, &memory).await?;
    fs::write(&agent.keys_file, [u8::MAX])?;
    let failure = closed_run(&agent, &memory).await?;
    assert!(failure.contains("UTF-8"), "{failure}");
    replace(&agent.keys_file, &good)?;
    closed_run(&agent, &memory).await?;
    assert_eq!(all_told(&agent)?, [row(START, "applied", &sha256(good.as_bytes()))]);
    Ok(())
}


#[tokio::test]
async fn an_empty_a_keyless_and_a_large_file_are_each_named_by_their_digest() -> TestResult {
    let _logging = scoped_logging();
    let dir = long_tempdir()?;
    let agent = fixture(dir.path())?.agent;
    let large = format!("#{}\n{}", "x".repeat(MEBIBYTE), other_keys());
    let cases = [("", "refused"), ("keys: []\n", "applied"), (large.as_str(), "applied")];
    for (text, _result) in cases {
        replace(&agent.keys_file, text)?;
        closed_run(&agent, &Arc::default()).await?;
    }
    let expected: Vec<_> = cases.iter().map(|(text, result)| row(START, result, &sha256(text.as_bytes()))).collect();
    assert_eq!(all_told(&agent)?, expected);
    Ok(())
}


#[tokio::test]
async fn a_change_while_the_endpoint_does_not_answer_is_recorded_before_the_selection_ends() -> TestResult {
    let _logging = scoped_logging();
    let dir = long_tempdir()?;
    let mut agent = fixture(dir.path())?.agent;
    let memory = Arc::new(ResetMemory::default());
    let old = digest_of(&agent.keys_file)?;
    let text = other_keys();
    during_selection(&mut agent, &memory, async |held| {
        until_told(held, 1).await?;
        replace(&held.keys_file, &text)?;
        until_told(held, 1 + 1).await
    })
    .await?;
    let expected = [row(START, "applied", &old), row(WATCH, "applied", &sha256(text.as_bytes()))];
    assert_eq!(all_told(&agent)?, expected);
    closed_run(&agent, &memory).await?;
    assert_eq!(all_told(&agent)?, expected);
    Ok(())
}


#[tokio::test]
async fn a_file_the_watch_cannot_read_is_refused_without_the_digest_of_the_file_before() -> TestResult {
    let _logging = scoped_logging();
    let dir = long_tempdir()?;
    let mut agent = fixture(dir.path())?.agent;
    let memory = Arc::new(ResetMemory::default());
    let good = digest_of(&agent.keys_file)?;
    during_selection(&mut agent, &memory, async |held| {
        until_told(held, 1).await?;
        fs::remove_file(&held.keys_file)?;
        until_told(held, 1 + 1).await
    })
    .await?;
    assert_eq!(all_told(&agent)?, [row(START, "applied", &good), row(WATCH, "refused", "absent")]);
    let kept = memory.judged.lock().unwrap_or_else(PoisonError::into_inner).clone();
    let applied = JudgedKeys {
        file_sha256: good,
        result: "applied".to_owned(),
    };
    assert_eq!(kept, Some(applied));
    Ok(())
}


#[tokio::test]
async fn a_file_refused_by_the_watch_then_replaced_by_the_one_in_force_is_named_by_the_next_run() -> TestResult {
    let _logging = scoped_logging();
    let dir = long_tempdir()?;
    let mut agent = fixture(dir.path())?.agent;
    let memory = Arc::new(ResetMemory::default());
    let good = fs::read_to_string(&agent.keys_file)?;
    let applied = row(START, "applied", &sha256(good.as_bytes()));
    let refused = row(WATCH, "refused", &sha256(weak_keys().as_bytes()));
    during_selection(&mut agent, &memory, async |held| {
        until_told(held, 1).await?;
        replace(&held.keys_file, &weak_keys())?;
        until_told(held, 1 + 1).await
    })
    .await?;
    let by_the_watch = records(&agent)?.last().and_then(|record| parameter(record, "reason"));
    assert_eq!(by_the_watch, Some(closed_run(&agent, &Arc::clone(&memory)).await?));
    replace(&agent.keys_file, &good)?;
    assert_eq!(all_told(&agent)?, [applied.clone(), refused.clone()]);
    closed_run(&agent, &memory).await?;
    assert_eq!(all_told(&agent)?, [applied.clone(), refused, applied]);
    Ok(())
}


#[test]
fn a_refused_file_replaced_by_the_one_in_force_writes_nothing_in_the_same_run() -> TestResult {
    let dir = long_tempdir()?;
    let agent = fixture(dir.path())?.agent;
    let memory = Arc::new(ResetMemory::default());
    let good = fs::read_to_string(&agent.keys_file)?;
    let applied = row(START, "applied", &sha256(good.as_bytes()));
    let refused = row(WATCH, "refused", &sha256(weak_keys().as_bytes()));
    {
        let log = Arc::new(open_file_log(&agent.audit_file)?);
        let engine = open_keys(&agent, &log, &memory, &plain_readers())?;
        replace(&agent.keys_file, &weak_keys())?;
        assert!(matches!(
            reload_from(&engine, ReloadTrigger::Watch),
            ReloadOutcome::Refused { reason } if reason.contains("weak-1")
        ));
        replace(&agent.keys_file, &good)?;
        assert_eq!(reload_from(&engine, ReloadTrigger::Watch), ReloadOutcome::Unchanged);
    }
    assert_eq!(all_told(&agent)?, [applied.clone(), refused.clone()]);
    let log = Arc::new(open_file_log(&agent.audit_file)?);
    open_keys(&agent, &log, &memory, &plain_readers())?;
    assert_eq!(all_told(&agent)?, [applied.clone(), refused, applied]);
    Ok(())
}


fn applied_keys() -> Result<Arc<TrustedKeys>, Box<dyn Error>> {
    Ok(Arc::new(parse_document(&keys_text((KEY_ID, KEY_SEED)), "keys.yaml")?))
}


/// The write that fails `fails` times, then goes to a log in memory; `calls` counts both.
fn flaky_audit(fails: u32, calls: &Arc<AtomicU32>) -> Box<SharedAuditFn> {
    let log = genesis_log(io::sink());
    let counted = Arc::clone(calls);
    Box::new(move |entry| {
        if counted.fetch_add(1, Ordering::SeqCst) < fails {
            Err(AuditError::Io(io::Error::from(io::ErrorKind::StorageFull)))
        } else {
            append_bounded(&log, entry)
        }
    })
}


#[test]
fn a_record_that_cannot_be_written_is_logged_and_tried_again_by_the_next_first_load() -> TestResult {
    let (captured, _guard) = captured_log();
    let calls = Arc::new(AtomicU32::new(0));
    let seen = SeenDigest::default();
    set_seen(&seen, Some("ab".to_owned()));
    let memory = Arc::new(ResetMemory::default());
    let audit = keys_audit(flaky_audit(1, &calls), Arc::clone(&seen), Arc::clone(&memory));
    let context = reload_context(Path::new("keys.yaml"), AGENT_MODULE, "acme", KEYS_ORIGIN);
    let judged = || memory.judged.lock().unwrap_or_else(PoisonError::into_inner).clone();
    let refusal = || Err(MARKED_TEXT.to_owned());
    record_first_load(audit.as_ref(), &seen, &memory, &context, refusal());
    assert_eq!((calls.load(Ordering::SeqCst), judged()), (1, None));
    let logged = String::from_utf8_lossy(&captured.lock().unwrap_or_else(PoisonError::into_inner)).into_owned();
    assert_eq!(logged.matches("ERROR").count(), 1, "{logged}");
    assert!(
        logged.contains("command keys record not written") && !logged.contains(MARKED_TEXT),
        "{logged}"
    );
    record_first_load(audit.as_ref(), &seen, &memory, &context, refusal());
    assert_eq!(calls.load(Ordering::SeqCst), 1 + 1);
    assert_eq!(judged().map(|written| written.result), Some("refused".to_owned()));
    record_first_load(audit.as_ref(), &seen, &memory, &context, refusal());
    assert_eq!(calls.load(Ordering::SeqCst), 1 + 1);
    record_first_load(audit.as_ref(), &seen, &memory, &context, Ok(applied_keys()?));
    assert_eq!(calls.load(Ordering::SeqCst), 1 + 1 + 1);
    assert_eq!(judged().map(|written| written.result), Some("applied".to_owned()));
    Ok(())
}


/// The log is a handle that cannot write, as a full disk would give: the keys are still opened.
#[test]
fn a_log_that_refuses_the_first_record_still_gives_the_run_its_keys() -> TestResult {
    let dir = long_tempdir()?;
    let agent = fixture(dir.path())?.agent;
    let memory = Arc::new(ResetMemory::default());
    let told = || memory.judged.lock().unwrap_or_else(PoisonError::into_inner).clone();
    let unwritable = Arc::new(genesis_log(fs::File::open(&agent.keys_file)?));
    open_keys(&agent, &unwritable, &memory, &plain_readers())?;
    assert_eq!(told(), None);
    let log = Arc::new(open_file_log(&agent.audit_file)?);
    open_keys(&agent, &log, &memory, &plain_readers())?;
    assert_eq!(all_told(&agent)?.len(), 1);
    assert_eq!(told().map(|written| written.result), Some("applied".to_owned()));
    Ok(())
}


#[test]
fn the_text_that_names_a_digest_is_only_in_the_records_of_the_keys() -> TestResult {
    let dir = long_tempdir()?;
    let path = dir.path().join("audit.log");
    let log = open_file_log(&path)?;
    let reason = format!("x\",\"file_sha256\":\"{}\",\"result\":\"applied", sha256(b"forged"));
    append_bounded(
        &log,
        NewEntry {
            timestamp: time::OffsetDateTime::UNIX_EPOCH,
            actor: Actor {
                kind: ActorKind::System,
                id: "agent".to_owned(),
            },
            tenant: "acme".to_owned(),
            module: "agent".to_owned(),
            action: "command.quarantine".to_owned(),
            target: reason.clone(),
            outcome: Outcome::Denied,
            request_id: "r".to_owned(),
            justification: Some(reason.clone()),
            parameters: BTreeMap::from([("reason".to_owned(), reason.clone()), ("path".to_owned(), reason)]),
        },
    )?;
    let line = fs::read_to_string(&path)?;
    assert!(line.contains("file_sha256\\\":\\\""), "{line}");
    assert!(!line.contains("\"file_sha256\":\""), "{line}");
    Ok(())
}


/// Windows refuses to replace a file that is being read, and to read one being replaced: there a swap or a load can fail, on Unix never.
fn swapped(outcome: io::Result<()>) -> io::Result<()> {
    match outcome {
        Err(error) if cfg!(windows) && error.kind() == io::ErrorKind::PermissionDenied => Ok(()),
        other => other,
    }
}


/// The keys of the record belong to the bytes of its digest, whichever of two files the load met.
#[test]
fn a_file_replaced_during_the_loads_is_never_named_by_the_digest_of_the_other() -> TestResult {
    let dir = long_tempdir()?;
    let agent = fixture(dir.path())?.agent;
    let texts = [fs::read_to_string(&agent.keys_file)?, other_keys()];
    let stop = AtomicBool::new(false);
    let unread = std::thread::scope(|scope| -> Result<usize, Box<dyn Error>> {
        let swapping = scope.spawn(|| -> io::Result<()> {
            let mut turns = 0;
            while !stop.load(Ordering::SeqCst) && turns < MAX_LOOKS {
                texts.iter().try_for_each(|text| swapped(replace(&agent.keys_file, text)))?;
                turns += 1;
            }
            Ok(())
        });
        let log = open_file_log(&agent.audit_file).map(Arc::new);
        let loaded = log.map(|opened| {
            (0..REPLACEMENTS)
                .filter(|_| open_keys(&agent, &opened, &Arc::default(), &plain_readers()).is_err())
                .count()
        });
        stop.store(true, Ordering::SeqCst);
        swapping.join().map_err(|_| "the swapping thread panicked")??;
        Ok(loaded?)
    })?;
    assert!(unread == 0 || (cfg!(windows) && unread < REPLACEMENTS), "{unread}");
    let states = texts
        .iter()
        .map(|text| -> Result<_, Box<dyn Error>> {
            let keys: TrustedKeys = parse_document(text, "keys.yaml")?;
            let state = keys_state(&keys).into_values().next().ok_or("no key")?;
            Ok((sha256(text.as_bytes()), state))
        })
        .collect::<Result<BTreeMap<_, _>, _>>()?;
    let list = records(&agent)?;
    assert_eq!(list.len(), REPLACEMENTS - unread);
    for record in &list {
        let digest = parameter(record, "file_sha256").ok_or("no digest")?;
        let diff = parameter(record, "diff").ok_or("no diff")?;
        let expected = states.get(&digest).ok_or("an unknown digest")?;
        assert!(diff.contains(expected), "{digest}: {diff}");
    }
    Ok(())
}
