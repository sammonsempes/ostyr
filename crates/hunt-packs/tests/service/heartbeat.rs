use crate::types::TestResult;
use crate::{drive, drive_beating, rig, write_hunt, Rig, START};
use core_config::heartbeat::{HeartbeatState, HEARTBEAT_PERIOD_SECONDS};
use hunt_packs::heartbeat::{pause_beating, remove_stale_heartbeat, touch_heartbeat, Heartbeat, MAX_PAUSE_STEPS};
use hunt_packs::settings::MAX_TICK_SECONDS;
use hunt_packs::types::SleepFuture;
use std::cell::RefCell;
use std::fs;
use std::future::{pending, ready};
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::rc::Rc;
use std::sync::{Arc, LazyLock, Mutex};
use tokio::sync::watch;
use tracing::dispatcher::{set_default, Dispatch};


const THREE_STEPS: usize = 3;


const LONG_TICK: u64 = 150;


const LAST_STEP: i64 = 30;


const ROUNDS: u64 = 3;


const PERIODS_BEFORE_LAST: u64 = 2;


const TOUCHES_PER_ROUND: u64 = 2;


const OWNER_ONLY: u32 = 0o600;


static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(tracing_subscriber::fmt().with_writer(io::sink).finish()));


#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);


impl io::Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().map_err(|_| io::Error::other("poisoned"))?.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


fn beating(path: &Path) -> Heartbeat {
    Heartbeat {
        path: Some(path.to_path_buf()),
        state: HeartbeatState::default(),
    }
}


fn private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    fs::write(path, bytes)?;
    fs::set_permissions(path, fs::Permissions::from_mode(OWNER_ONLY))
}


fn present(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}


fn never_wakes(_seconds: u64) -> SleepFuture {
    Box::pin(pending())
}


fn at_once(_seconds: u64) -> SleepFuture {
    Box::pin(ready(()))
}


#[tokio::test]
async fn a_completed_round_touches_before_its_pause_and_a_stopped_pause_adds_nothing() -> TestResult {
    let rig = rig()?;
    let beat = rig.dir.path().join("beat");
    let mut heartbeat = beating(&beat);
    let seen = Rc::new(RefCell::new(Vec::new()));
    let record = Rc::clone(&seen);
    let watched = beat.clone();
    let mut on_sleep = move |_index: usize, stopper: &Rig| -> io::Result<()> {
        record.borrow_mut().push(present(&watched));
        fs::remove_file(&watched)?;
        stopper.stop_tx.send(true).map_err(io::Error::other)
    };
    let report = drive_beating(&rig, ROUNDS, false, &mut on_sleep, &mut heartbeat).await?;
    assert_eq!(report.rounds, 1);
    assert_eq!(*seen.borrow(), vec![true], "the round end did not touch before the pause");
    assert!(!present(&beat), "a stopped pause touched: {:?} {:?}", heartbeat, seen);
    assert_eq!(heartbeat.state, HeartbeatState::default());
    Ok(())
}


#[tokio::test]
async fn a_long_pause_is_cut_into_heartbeat_periods_and_each_one_touches() -> TestResult {
    let rig = rig()?;
    write_hunt(&rig, "/nonexistent/pg.yaml", LONG_TICK, "[a, b]")?;
    let beat = rig.dir.path().join("beat");
    let mut heartbeat = beating(&beat);
    let seen = Rc::new(RefCell::new(Vec::new()));
    let record = Rc::clone(&seen);
    let watched = beat.clone();
    let mut on_sleep = move |_index: usize, _rig: &Rig| -> io::Result<()> {
        record.borrow_mut().push(present(&watched));
        fs::remove_file(&watched)
    };
    let report = drive_beating(&rig, 1, false, &mut on_sleep, &mut heartbeat).await?;
    assert_eq!(report.rounds, 1);
    assert_eq!(seen.borrow().len(), THREE_STEPS);
    assert!(seen.borrow().iter().all(|touched| *touched), "{:?}", seen.borrow());
    assert_eq!(
        rig.wall.get(),
        START + i64::try_from(PERIODS_BEFORE_LAST * HEARTBEAT_PERIOD_SECONDS)? + LAST_STEP
    );
    assert!(present(&beat), "the last step did not touch");
    Ok(())
}


#[tokio::test]
async fn no_heartbeat_path_touches_nothing_and_a_failing_path_is_counted_and_logged_once() -> TestResult {
    let rig = rig()?;
    let report = drive(&rig, ROUNDS, false, &mut |_index, _rig| Ok(())).await?;
    assert_eq!(report.rounds, ROUNDS);
    let missing = rig.dir.path().join("missing/beat");
    let mut heartbeat = beating(&missing);
    let writer = Captured::default();
    let sink = writer.clone();
    LazyLock::force(&ANCHOR);
    let dispatch = Dispatch::new(tracing_subscriber::fmt().with_ansi(false).with_writer(move || sink.clone()).finish());
    let guard = set_default(&dispatch);
    let beaten = drive_beating(&rig, ROUNDS, false, &mut |_index, _rig| Ok(()), &mut heartbeat).await?;
    drop(guard);
    assert_eq!(beaten.rounds, ROUNDS);
    assert_eq!(heartbeat.state.failures, TOUCHES_PER_ROUND * ROUNDS);
    assert!(heartbeat.state.failing);
    let text = String::from_utf8(writer.0.lock().map_err(|_| "poisoned")?.clone())?;
    assert_eq!(text.matches("heartbeat touch failing").count(), 1, "{text}");
    assert!(!text.contains("missing"), "{text}");
    Ok(())
}


#[tokio::test]
async fn a_dropped_stop_sender_ends_the_pause_and_a_zero_pause_never_sleeps() -> TestResult {
    let dir = tempfile::tempdir()?;
    let beat = dir.path().join("beat");
    let mut heartbeat = beating(&beat);
    let (sender, mut receiver) = watch::channel(false);
    drop(sender);
    assert!(pause_beating(&mut never_wakes, &mut receiver, LONG_TICK, &mut heartbeat).await);
    assert!(!present(&beat));
    let (_kept, mut open) = watch::channel(false);
    assert!(!pause_beating(&mut never_wakes, &mut open, 0, &mut heartbeat).await);
    assert!(!pause_beating(&mut at_once, &mut open, 1, &mut heartbeat).await);
    assert!(present(&beat));
    Ok(())
}


#[tokio::test]
async fn the_longest_tick_needs_one_step_per_period_and_never_more() -> TestResult {
    let dir = tempfile::tempdir()?;
    let mut heartbeat = beating(&dir.path().join("missing/beat"));
    let (_kept, mut open) = watch::channel(false);
    assert!(!pause_beating(&mut at_once, &mut open, MAX_TICK_SECONDS, &mut heartbeat).await);
    assert_eq!(heartbeat.state.failures, MAX_PAUSE_STEPS);
    assert_eq!(MAX_PAUSE_STEPS, MAX_TICK_SECONDS / HEARTBEAT_PERIOD_SECONDS);
    Ok(())
}


#[test]
fn a_stale_file_is_removed_and_a_refused_one_is_named_and_kept() -> TestResult {
    let dir = tempfile::tempdir()?;
    let beat = dir.path().join("beat");
    let (settings, pg, audit) = (dir.path().join("hunt.yaml"), dir.path().join("pg.yaml"), dir.path().join("audit.log"));
    assert!(remove_stale_heartbeat(None, &settings, &pg, &audit).is_ok());
    private(&beat, b"")?;
    assert!(remove_stale_heartbeat(Some(&beat), &settings, &pg, &audit).is_ok());
    assert!(!present(&beat));
    assert!(remove_stale_heartbeat(Some(&beat), &settings, &pg, &audit).is_ok());
    private(&beat, b"data")?;
    assert!(remove_stale_heartbeat(Some(&beat), &settings, &pg, &audit).is_err());
    assert!(present(&beat));
    let mut unused = Heartbeat::default();
    touch_heartbeat(&mut unused);
    assert_eq!(unused.state, HeartbeatState::default());
    Ok(())
}


const SHARED_TEXT: &str = "heartbeat file is the same file as another file of the service";


#[test]
fn a_heartbeat_hard_linked_to_the_postgres_settings_is_refused_and_the_file_kept() -> TestResult {
    let dir = tempfile::tempdir()?;
    let (settings, pg, audit) = (dir.path().join("hunt.yaml"), dir.path().join("pg.yaml"), dir.path().join("audit.log"));
    private(&pg, b"")?;
    let beat = dir.path().join("beat");
    fs::hard_link(&pg, &beat)?;
    let refused = remove_stale_heartbeat(Some(&beat), &settings, &pg, &audit)
        .err()
        .map(|error| error.to_string());
    assert_eq!(refused.as_deref(), Some(SHARED_TEXT));
    assert!(present(&pg));
    assert!(present(&beat));
    Ok(())
}


#[test]
fn a_heartbeat_hard_linked_to_the_audit_or_settings_file_is_refused_and_the_file_kept() -> TestResult {
    let dir = tempfile::tempdir()?;
    let (settings, pg, audit) = (dir.path().join("hunt.yaml"), dir.path().join("pg.yaml"), dir.path().join("audit.log"));
    private(&audit, b"")?;
    private(&settings, b"")?;
    let beat = dir.path().join("beat");
    fs::hard_link(&audit, &beat)?;
    let refused_audit = remove_stale_heartbeat(Some(&beat), &settings, &pg, &audit)
        .err()
        .map(|error| error.to_string());
    assert_eq!(refused_audit.as_deref(), Some(SHARED_TEXT));
    fs::remove_file(&beat)?;
    fs::hard_link(&settings, &beat)?;
    let refused_settings = remove_stale_heartbeat(Some(&beat), &settings, &pg, &audit)
        .err()
        .map(|error| error.to_string());
    assert_eq!(refused_settings.as_deref(), Some(SHARED_TEXT));
    assert!(present(&audit));
    assert!(present(&settings));
    Ok(())
}


#[test]
fn a_heartbeat_below_a_symlinked_directory_is_refused_as_not_a_directory_and_the_file_kept() -> TestResult {
    let dir = tempfile::tempdir()?;
    let (settings, pg) = (dir.path().join("hunt.yaml"), dir.path().join("pg.yaml"));
    let real = dir.path().join("real");
    fs::create_dir(&real)?;
    let audit = real.join("audit.log");
    private(&audit, b"")?;
    let alias = dir.path().join("alias");
    std::os::unix::fs::symlink(&real, &alias)?;
    let beat = alias.join("audit.log");
    let refused = remove_stale_heartbeat(Some(&beat), &settings, &pg, &audit)
        .err()
        .map(|error| error.to_string());
    assert_eq!(refused.as_deref(), Some("heartbeat file io failed: not a directory"));
    assert!(present(&audit));
    Ok(())
}
