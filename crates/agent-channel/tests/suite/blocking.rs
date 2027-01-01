use crate::app::{accept_any_acl, command, fixture, Fixture};
use crate::harness::{bounded, long_tempdir, scoped_logging, TEST_VERSION};
use crate::types::TestResult;
use agent_channel::agent_app::{execute_fn, join_worker, run_agent_with, start_worker};
use agent_channel::blocking::{await_started, note_delivery, spawn_named, start_on_thread, started, CLAIM_SITE, SETTLE_SITE};
use agent_channel::error::{AppError, BlockingError};
use agent_channel::model::{Delivered, Executors, FileReaders};
use agent_channel::relay::HoldDown;
use agent_channel::server_app::{bind_server, file_sources, run_server};
use agent_channel::session::settle_on_thread;
use agent_channel::spool::{claim_spool, suffixed, SENDING_SUFFIX};
use agent_channel::spool_dirs::open_spool_dirs_with;
use agent_channel::tls::plain_readers;
use std::fs;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::sync::oneshot;


const REFUSED_OS_ERROR: i32 = 11;


const VALUE: u32 = 7;


const COMMANDS_QUEUED: usize = 2;


const SECOND_COMMAND: u64 = 2;


fn refuse(_name: &'static str, _job: Box<dyn FnOnce() + Send + 'static>) -> io::Result<()> {
    Err(io::Error::from_raw_os_error(REFUSED_OS_ERROR))
}


fn drop_job(_name: &'static str, _job: Box<dyn FnOnce() + Send + 'static>) -> io::Result<()> {
    Ok(())
}


fn refused_error() -> BlockingError {
    BlockingError::Unavailable {
        kind: io::Error::from_raw_os_error(REFUSED_OS_ERROR).kind(),
        code: Some(REFUSED_OS_ERROR),
    }
}


#[tokio::test]
async fn the_value_comes_back_from_a_thread_named_for_its_site() -> TestResult {
    let pending = start_on_thread(spawn_named, "claim-spool", || (VALUE, std::thread::current().name().map(str::to_owned)))?;
    let (value, name) = bounded(pending).await??;
    assert_eq!((value, name.as_deref()), (VALUE, Some("claim-spool")));
    Ok(())
}


#[tokio::test]
async fn a_refused_spawn_is_unavailable_and_the_work_never_runs() -> TestResult {
    let ran = Arc::new(AtomicBool::new(false));
    let seen = Arc::clone(&ran);
    let refusal = start_on_thread(refuse, "claim-spool", move || seen.store(true, Ordering::SeqCst)).err();
    assert_eq!(refusal, Some(refused_error()));
    assert!(!ran.load(Ordering::SeqCst));
    assert_eq!(
        started(Err(io::Error::from(io::ErrorKind::OutOfMemory))),
        Err(BlockingError::Unavailable {
            kind: io::ErrorKind::OutOfMemory,
            code: None
        })
    );
    assert_eq!(started(Ok(())), Ok(()));
    Ok(())
}


#[tokio::test]
async fn a_job_dropped_without_running_is_lost_never_unavailable() -> TestResult {
    let pending = start_on_thread(drop_job, "claim-spool", || VALUE)?;
    assert_eq!(bounded(pending).await?, Err(BlockingError::Lost));
    Ok(())
}


#[tokio::test]
async fn a_closure_that_unwinds_is_lost_and_the_caller_does_not_panic() -> TestResult {
    let pending = start_on_thread(spawn_named, "claim-spool", || -> u32 { std::panic::resume_unwind(Box::new(VALUE)) })?;
    assert_eq!(bounded(pending).await?, Err(BlockingError::Lost));
    Ok(())
}


#[tokio::test]
async fn a_thread_starts_at_once_without_the_future_being_polled() -> TestResult {
    let (sender, receiver) = oneshot::channel();
    let pending = start_on_thread(spawn_named, "claim-spool", move || sender.send(VALUE))?;
    assert_eq!(bounded(receiver).await??, VALUE);
    drop(pending);
    Ok(())
}


#[test]
fn a_result_nobody_reads_is_noted_and_a_read_one_is_not() -> TestResult {
    note_delivery(false);
    note_delivery(true);
    Ok(())
}


#[tokio::test]
async fn the_named_error_carries_its_site_and_no_os_text() -> TestResult {
    let refusal = await_started::<u32>(CLAIM_SITE, start_on_thread(refuse, "claim-spool", || VALUE))
        .await
        .err()
        .ok_or("no refusal")?;
    assert!(matches!(&refusal, AppError::Blocking { site, source } if *site == CLAIM_SITE && *source == refused_error()));
    let source_text = std::error::Error::source(&refusal).ok_or("no source")?.to_string();
    let text = format!("{refusal} {refusal:?} {source_text}");
    let refused = io::Error::from_raw_os_error(REFUSED_OS_ERROR);
    let kind_text = format!("{:?}", refused.kind());
    let full_message = refused.to_string();
    let os_message = full_message.split(" (os error").next().ok_or("no message")?;
    assert!(text.contains(&kind_text) && text.contains(&REFUSED_OS_ERROR.to_string()));
    assert!(!text.contains(os_message));
    Ok(())
}


async fn settle_with(spawn: agent_channel::types::SpawnFn) -> Result<AppError, Box<dyn std::error::Error>> {
    let _logging = scoped_logging();
    let dir = long_tempdir()?;
    let Fixture { agent, .. } = fixture(dir.path())?;
    let spool = claim_spool(&agent)?;
    let worker = start_worker(&agent.executed_file)?;
    let execute = execute_fn(worker.sender);
    assert_eq!(execute(command(1)), Ok(()));
    assert_eq!(execute(command(SECOND_COMMAND)), Ok(()));
    drop(execute);
    let delivered = Delivered {
        acknowledged: spool.batches.iter().map(|batch| batch.sequence).collect(),
        rejected: Vec::new(),
    };
    let settled = settle_on_thread(&agent, &spool, Ok(delivered), spawn).await;
    let refusal = bounded(join_worker(settled, worker.handle))
        .await?
        .err()
        .ok_or("the settle was not refused")?;
    assert_eq!(fs::read_to_string(&agent.executed_file)?.lines().count(), COMMANDS_QUEUED);
    assert!(suffixed(&agent.spool_file, SENDING_SUFFIX).exists());
    Ok(refusal)
}


#[tokio::test]
async fn a_settle_thread_that_cannot_start_leaves_the_claim_and_still_awaits_the_worker() -> TestResult {
    let refusal = settle_with(refuse).await?;
    assert!(matches!(refusal, AppError::Blocking { site, source } if site == SETTLE_SITE && source == refused_error()));
    Ok(())
}


#[tokio::test]
async fn a_settle_job_dropped_is_lost_and_the_claim_stays() -> TestResult {
    let refusal = settle_with(drop_job).await?;
    assert!(matches!(refusal, AppError::Blocking { site, source } if site == SETTLE_SITE && source == BlockingError::Lost));
    Ok(())
}


async fn claim_with(spawn: agent_channel::types::SpawnFn) -> Result<AppError, Box<dyn std::error::Error>> {
    let _logging = scoped_logging();
    let dir = long_tempdir()?;
    let Fixture { server, mut agent } = fixture(dir.path())?;
    let listener = bind_server(&server).await?;
    agent.server = listener.local_addr()?.to_string();
    let (stop, stopped) = oneshot::channel::<()>();
    let handle = tokio::spawn(run_server(
        server.clone(),
        listener,
        None,
        Box::pin(async move {
            if let Err(error) = stopped.await {
                tracing::warn!(%error, "stop sender dropped");
            }
        }),
        file_sources(&server)?,
        None,
    ));
    let dirs = open_spool_dirs_with(&agent, accept_any_acl)?;
    let readers = FileReaders { spawn, ..plain_readers() };
    let outcome = bounded(run_agent_with(
        &agent,
        &dirs,
        &|_delay| Box::pin(std::future::ready(())),
        &Executors {
            version: TEST_VERSION,
            ..Executors::default()
        },
        &HoldDown::default(),
        &Arc::default(),
        &readers,
    ))
    .await?;
    stop.send(()).map_err(|()| "server already stopped")?;
    bounded(handle).await???;
    assert!(agent.spool_file.exists());
    assert!(!suffixed(&agent.spool_file, SENDING_SUFFIX).exists());
    let refusal = outcome.err().ok_or("the claim was not refused")?;
    Ok(refusal)
}


#[tokio::test]
async fn a_claim_thread_that_cannot_start_ends_the_run_with_a_named_error_and_claims_nothing() -> TestResult {
    let refusal = claim_with(refuse).await?;
    assert!(matches!(refusal, AppError::Blocking { site, source } if site == CLAIM_SITE && source == refused_error()));
    Ok(())
}


#[tokio::test]
async fn a_claim_job_dropped_is_lost_and_claims_nothing() -> TestResult {
    let refusal = claim_with(drop_job).await?;
    assert!(matches!(refusal, AppError::Blocking { site, source } if site == CLAIM_SITE && source == BlockingError::Lost));
    Ok(())
}
