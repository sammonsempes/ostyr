#![cfg(unix)]


#[path = "common/types.rs"]
mod types;


use core_pg::error::PgError;
use std::fs;
use std::future::{pending, ready};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, SystemTime};
use tempfile::tempdir;
use tracing::dispatcher::with_default;
use tracing::Dispatch;
use types::TestResult;
use virt_inventory::cmdb_sync::SyncReport;
use virt_inventory::error::{FetchError, ParseError, ReadOnlyError, RoundError, SyncError};
use virt_inventory::heartbeat::{
    conclude_round, health_of, initial_heartbeat, log_health, next_pause, pause_beating, touch_heartbeat, Health, Heartbeat, NOT_READ_YET,
};
use virt_inventory::model::{RoundReport, Skipped};
use virt_inventory::types::{InterruptWait, WaitFuture};


const A_DAY: Duration = Duration::from_secs(86_400);


const FRESH_AFTER: Duration = Duration::from_secs(172_800);


const OWNER_ONLY: u32 = 0o600;


const SIXTY: u64 = 60;


const FIVE_MINUTES: u64 = 300;


const A_DAY_SECONDS: u64 = 86_400;


const TWICE: usize = 2;


const TOKEN_MARKER: &str = "TOKEN-MARKER-7f3a";


static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(tracing_subscriber::fmt().with_writer(io::sink).finish()));


struct CaptureWriter(Arc<Mutex<Vec<u8>>>);


impl Write for CaptureWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().map_err(|_| io::Error::other("poisoned")).map(|mut buffer| {
            buffer.extend_from_slice(bytes);
            bytes.len()
        })
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


fn capture() -> (Dispatch, Arc<Mutex<Vec<u8>>>) {
    LazyLock::force(&ANCHOR);
    let captured = Arc::<Mutex<Vec<u8>>>::default();
    let sink = Arc::clone(&captured);
    let dispatch = Dispatch::new(
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || CaptureWriter(Arc::clone(&sink)))
            .finish(),
    );
    (dispatch, captured)
}


fn text_of(captured: &Arc<Mutex<Vec<u8>>>) -> Result<String, Box<dyn std::error::Error>> {
    let buffer = captured.lock().map_err(|_| "poisoned")?;
    Ok(String::from_utf8_lossy(&buffer).into_owned())
}


fn good() -> Result<RoundReport, RoundError> {
    Ok(RoundReport {
        sync: SyncReport::default(),
        skipped: Skipped::default(),
    })
}


fn refused() -> Result<RoundReport, RoundError> {
    Err(RoundError::Fetch(FetchError::WritableCredential(ReadOnlyError::HasWriteRights {
        privileges: vec![TOKEN_MARKER.to_owned()],
        omitted: 0,
    })))
}


fn age(path: &Path) -> TestResult {
    fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(OWNER_ONLY)
        .open(path)?
        .set_modified(SystemTime::UNIX_EPOCH + A_DAY)?;
    Ok(())
}


fn fresh(path: &Path) -> bool {
    fs::metadata(path)
        .and_then(|metadata| metadata.modified())
        .is_ok_and(|time| time > SystemTime::UNIX_EPOCH + FRESH_AFTER)
}


fn beating(path: &Path) -> Heartbeat {
    initial_heartbeat(Some(path.to_path_buf()))
}


fn at_once(_duration: Duration) -> WaitFuture {
    Box::pin(ready(()))
}


#[test]
fn the_initial_health_is_unhealthy_and_nothing_is_touched_before_a_first_ok_round() -> TestResult {
    let dir = tempdir()?;
    let beat = dir.path().join("beat");
    age(&beat)?;
    let mut heartbeat = beating(&beat);
    assert_eq!(heartbeat.health, Health::Unhealthy(NOT_READ_YET.to_owned()));
    touch_heartbeat(&mut heartbeat);
    assert!(!fresh(&beat));
    Ok(())
}


#[test]
fn an_ok_round_touches_and_a_refused_round_never_does() -> TestResult {
    let dir = tempdir()?;
    let beat = dir.path().join("beat");
    age(&beat)?;
    let mut heartbeat = beating(&beat);
    conclude_round(&mut heartbeat, &refused());
    assert!(!fresh(&beat));
    conclude_round(&mut heartbeat, &good());
    assert_eq!(heartbeat.health, Health::Healthy);
    assert!(fresh(&beat));
    assert_eq!(fs::metadata(&beat)?.len(), 0);
    Ok(())
}


#[test]
fn an_ok_round_then_a_refused_one_gives_no_touch_in_the_next_pause() -> TestResult {
    let dir = tempdir()?;
    let beat = dir.path().join("beat");
    let mut heartbeat = beating(&beat);
    conclude_round(&mut heartbeat, &good());
    assert!(fresh(&beat));
    age(&beat)?;
    conclude_round(&mut heartbeat, &refused());
    assert!(matches!(heartbeat.health, Health::Unhealthy(_)));
    let runtime = tokio::runtime::Builder::new_current_thread().enable_time().build()?;
    let mut never: InterruptWait = Box::pin(pending());
    let stopped = runtime.block_on(pause_beating(at_once, Duration::from_secs(FIVE_MINUTES), &mut never, &mut heartbeat))?;
    assert!(!stopped);
    assert!(!fresh(&beat));
    Ok(())
}


#[test]
fn a_healthy_pause_touches_and_an_interrupt_ends_it_untouched() -> TestResult {
    let dir = tempdir()?;
    let beat = dir.path().join("beat");
    let mut heartbeat = beating(&beat);
    conclude_round(&mut heartbeat, &good());
    age(&beat)?;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_time().build()?;
    let mut stop: InterruptWait = Box::pin(ready(Ok(())));
    assert!(runtime.block_on(pause_beating(at_once, Duration::from_secs(A_DAY_SECONDS), &mut stop, &mut heartbeat))?);
    assert!(!fresh(&beat));
    let mut never: InterruptWait = Box::pin(pending());
    assert!(!runtime.block_on(pause_beating(at_once, Duration::from_secs(SIXTY), &mut never, &mut heartbeat))?);
    assert!(fresh(&beat));
    let mut broken: InterruptWait = Box::pin(ready(Err(io::Error::other("no signal"))));
    assert!(runtime
        .block_on(pause_beating(at_once, Duration::from_secs(SIXTY), &mut broken, &mut heartbeat))
        .is_err());
    Ok(())
}


#[test]
fn every_round_error_is_unhealthy_with_its_fixed_class() -> TestResult {
    let pg = RoundError::Pg(PgError::NotRegular {
        file: TOKEN_MARKER.to_owned(),
    });
    let sync = RoundError::Sync(SyncError::BadIdentity { field: "node" });
    let parse = RoundError::Fetch(FetchError::Permissions(ParseError::BadPermission));
    assert_eq!(health_of(&good()), Health::Healthy);
    assert_eq!(health_of(&Err(pg)), Health::Unhealthy("store_unreachable".to_owned()));
    assert_eq!(health_of(&Err(sync)), Health::Unhealthy("sync_failed".to_owned()));
    assert_eq!(health_of(&Err(parse)), Health::Unhealthy("permissions_bad_permission".to_owned()));
    assert_eq!(health_of(&refused()), Health::Unhealthy("not_read_only".to_owned()));
    assert_eq!(
        health_of(&Err(RoundError::Fetch(FetchError::Timeout))),
        Health::Unhealthy("fetch_settings".to_owned())
    );
    Ok(())
}


#[test]
fn the_wait_after_an_unhealthy_round_is_capped_at_five_minutes() -> TestResult {
    let bad = Health::Unhealthy("transport".to_owned());
    let day = Duration::from_secs(A_DAY_SECONDS);
    assert_eq!(next_pause(&bad, day), Duration::from_secs(FIVE_MINUTES));
    assert_eq!(next_pause(&bad, Duration::from_secs(SIXTY)), Duration::from_secs(SIXTY));
    assert_eq!(next_pause(&Health::Healthy, day), day);
    Ok(())
}


#[test]
fn one_line_per_change_of_health_or_class_and_no_secret_in_it() -> TestResult {
    let (dispatch, captured) = capture();
    let mut heartbeat = initial_heartbeat(None);
    with_default(&dispatch, || {
        [
            good(),
            good(),
            refused(),
            refused(),
            Err(RoundError::Fetch(FetchError::Timeout)),
            good(),
            good(),
        ]
        .iter()
        .for_each(|result| conclude_round(&mut heartbeat, result));
        log_health(&Health::Healthy, &Health::Healthy);
    });
    let text = text_of(&captured)?;
    assert_eq!(text.matches("virt-inventory healthy").count(), TWICE, "{text}");
    assert_eq!(text.matches("virt-inventory unhealthy").count(), TWICE, "{text}");
    assert!(text.contains("not_read_only") && text.contains("fetch_settings"), "{text}");
    assert!(!text.contains(TOKEN_MARKER), "{text}");
    Ok(())
}
