use crate::types::TestResult;
use crate::{drive, drive_beating, rig, write_hunt, Rig, START};
use core_config::heartbeat::{
    round_start, round_verdict, unreached_only, HeartbeatState, StoreName, Verdict, VerdictState, HEARTBEAT_PERIOD_SECONDS, UNREACHED_RETRY_SECONDS,
};
use core_pg::error::PgError;
use hunt_packs::heartbeat::{
    begin_round, clickhouse_answer, note_clickhouse, note_pg, pause_beating, pause_seconds, remove_stale_heartbeat, touch_heartbeat, Heartbeat,
    MAX_PAUSE_STEPS,
};
use hunt_packs::run::{HuntOutcome, PackRefusal, RunError};
use hunt_packs::settings::MAX_TICK_SECONDS;
use hunt_packs::types::SleepFuture;
use hunt_stats::error::StatsError;
use siem_ingest::error::InsertClass;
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
        verdict: VerdictState::default(),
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


const TWO_ROUNDS: u64 = 2;


const BOTH_TENANTS: &str = "[a, b]";


const RETRY_STEPS: usize = (UNREACHED_RETRY_SECONDS / HEARTBEAT_PERIOD_SECONDS) as usize;


const LONGEST_TICK: u64 = 3_600;


const SECOND_ROUND_FIRST_STEP: usize = RETRY_STEPS;


const JUMP: i64 = 86_400;


fn unreached(store: StoreName) -> Verdict {
    unreached_only(store)
}


fn watcher(beat: &Path, seen: &Rc<RefCell<Vec<bool>>>) -> impl FnMut(usize, &Rig) -> io::Result<()> {
    let record = Rc::clone(seen);
    let watched = beat.to_path_buf();
    move |_index, _rig| {
        record.borrow_mut().push(present(&watched));
        if present(&watched) {
            fs::remove_file(&watched)
        } else {
            Ok(())
        }
    }
}


#[tokio::test]
async fn a_round_whose_statements_all_failed_pauses_the_heartbeat_and_retries_within_the_cap() -> TestResult {
    let rig = rig()?;
    write_hunt(&rig, "/nonexistent/pg.yaml", LONGEST_TICK, BOTH_TENANTS)?;
    rig.pg_down.set(true);
    let beat = rig.dir.path().join("beat");
    let mut heartbeat = beating(&beat);
    let seen = Rc::new(RefCell::new(Vec::new()));
    let mut on_sleep = watcher(&beat, &seen);
    let report = drive_beating(&rig, 1, false, &mut on_sleep, &mut heartbeat).await?;
    assert_eq!(report.rounds, 1);
    assert_eq!(heartbeat.verdict.verdict, unreached(StoreName::Pg));
    assert_eq!(heartbeat.verdict.changes, 1);
    assert_eq!(seen.borrow().len(), RETRY_STEPS, "the pause was not cut to the retry cap");
    assert!(
        seen.borrow().iter().all(|touched| !*touched),
        "an unreached pause touched: {:?}",
        seen.borrow()
    );
    assert!(!present(&beat));
    Ok(())
}


#[tokio::test]
async fn the_next_reached_round_touches_again_and_the_verdict_changes_back_once() -> TestResult {
    let rig = rig()?;
    write_hunt(&rig, "/nonexistent/pg.yaml", LONGEST_TICK, BOTH_TENANTS)?;
    rig.pg_down.set(true);
    let beat = rig.dir.path().join("beat");
    let mut heartbeat = beating(&beat);
    let seen = Rc::new(RefCell::new(Vec::new()));
    let mut watch = watcher(&beat, &seen);
    let mut on_sleep = |index: usize, stage: &Rig| -> io::Result<()> {
        stage.pg_down.set(false);
        watch(index, stage)
    };
    let report = drive_beating(&rig, TWO_ROUNDS, false, &mut on_sleep, &mut heartbeat).await?;
    assert_eq!(report.rounds, TWO_ROUNDS);
    assert_eq!(heartbeat.verdict.verdict, Verdict::Reached);
    assert_eq!(heartbeat.verdict.changes, TWO_ROUNDS);
    let steps = seen.borrow();
    assert!(steps.iter().take(SECOND_ROUND_FIRST_STEP).all(|touched| !*touched), "{steps:?}");
    assert_eq!(
        steps.get(SECOND_ROUND_FIRST_STEP),
        Some(&true),
        "the reached round did not touch: {steps:?}"
    );
    Ok(())
}


#[tokio::test]
async fn a_reached_round_followed_by_an_unreached_one_leaves_the_second_untouched() -> TestResult {
    let rig = rig()?;
    let beat = rig.dir.path().join("beat");
    let mut heartbeat = beating(&beat);
    let seen = Rc::new(RefCell::new(Vec::new()));
    let mut watch = watcher(&beat, &seen);
    let mut on_sleep = |index: usize, stage: &Rig| -> io::Result<()> {
        stage.pg_down.set(true);
        watch(index, stage)
    };
    let report = drive_beating(&rig, TWO_ROUNDS, false, &mut on_sleep, &mut heartbeat).await?;
    assert_eq!(report.rounds, TWO_ROUNDS);
    assert_eq!(heartbeat.verdict.verdict, unreached(StoreName::Pg));
    let steps = seen.borrow();
    assert_eq!(steps.first(), Some(&true), "the reached round did not touch: {steps:?}");
    assert!(!present(&beat), "the unreached round touched: {steps:?}");
    Ok(())
}


#[tokio::test]
async fn a_round_the_clock_skipped_keeps_the_unreached_verdict() -> TestResult {
    let rig = rig()?;
    rig.pg_down.set(true);
    let beat = rig.dir.path().join("beat");
    let mut heartbeat = beating(&beat);
    let seen = Rc::new(RefCell::new(Vec::new()));
    let mut watch = watcher(&beat, &seen);
    let mut on_sleep = |index: usize, stage: &Rig| -> io::Result<()> {
        stage.pg_down.set(false);
        stage.wall.set(stage.wall.get() + JUMP);
        watch(index, stage)
    };
    let report = drive_beating(&rig, TWO_ROUNDS, false, &mut on_sleep, &mut heartbeat).await?;
    assert_eq!(report.clock_jumps, 1);
    assert_eq!(heartbeat.verdict.verdict, unreached(StoreName::Pg));
    assert_eq!(heartbeat.verdict.changes, 1);
    assert!(seen.borrow().iter().all(|touched| !*touched), "{:?}", seen.borrow());
    assert!(!present(&beat));
    Ok(())
}


#[tokio::test]
async fn a_clickhouse_that_answered_no_run_makes_the_round_unreached_even_with_postgres_up() -> TestResult {
    let rig = rig()?;
    rig.ch_down.set(true);
    let beat = rig.dir.path().join("beat");
    let mut heartbeat = beating(&beat);
    let seen = Rc::new(RefCell::new(Vec::new()));
    let mut on_sleep = watcher(&beat, &seen);
    drive_beating(&rig, 1, false, &mut on_sleep, &mut heartbeat).await?;
    assert_eq!(heartbeat.verdict.verdict, unreached(StoreName::ClickHouse));
    assert!(!present(&beat));
    Ok(())
}


#[test]
fn one_failed_call_among_answered_ones_still_reads_as_reached_and_only_failures_read_as_unreached() -> TestResult {
    let record = Mutex::new(round_start());
    note_pg(&record, &Err::<(), ()>(()));
    let failed_only = *record.lock().map_err(|_| "poisoned")?;
    assert_eq!(round_verdict(&failed_only, Verdict::Reached), unreached(StoreName::Pg));
    note_pg(&record, &Ok::<(), ()>(()));
    let mixed = *record.lock().map_err(|_| "poisoned")?;
    assert_eq!(round_verdict(&mixed, unreached(StoreName::Pg)), Verdict::Reached);
    begin_round(&record);
    let cleared = *record.lock().map_err(|_| "poisoned")?;
    assert_eq!(round_verdict(&cleared, unreached(StoreName::Pg)), unreached(StoreName::Pg));
    Ok(())
}


const SLOW_SECONDS: u64 = 60;


const SHORT_DEADLINE_MS: u64 = 30_000;


#[test]
fn each_run_error_is_classified_as_not_sent_answered_or_unanswered() -> TestResult {
    let outcome = HuntOutcome {
        matches: 0,
        finding: false,
        bound: None,
        entities: None,
    };
    assert_eq!(clickhouse_answer(&Ok(outcome)), Some(true));
    let not_sent = [
        RunError::UnsupportedSource,
        RunError::Tenant(PgError::InvalidTenant),
        RunError::NoByteLimit,
        RunError::PackSettings,
        RunError::Window,
        RunError::PackOutlivesDeadline {
            max_seconds: SLOW_SECONDS,
            timeout_ms: SHORT_DEADLINE_MS,
        },
    ];
    assert!(not_sent.into_iter().all(|error| clickhouse_answer(&Err(error)).is_none()));
    let answered = [
        RunError::Answered(InsertClass::Unavailable),
        RunError::Answered(InsertClass::ParseError),
        RunError::PackRefused(PackRefusal::Query),
        RunError::PackRefused(PackRefusal::Cost),
        RunError::Malformed,
        RunError::BadRows,
        RunError::Stats(StatsError::IntervalOverflow),
    ];
    assert!(answered.into_iter().all(|error| clickhouse_answer(&Err(error)) == Some(true)));
    let unanswered = [
        RunError::Failed(InsertClass::Unavailable),
        RunError::Failed(InsertClass::Unauthorized),
        RunError::ReaderProfileChanged(1),
        RunError::Body(io::Error::other("cut")),
    ];
    assert!(unanswered.into_iter().all(|error| clickhouse_answer(&Err(error)) == Some(false)));
    let record = Mutex::new(round_start());
    note_clickhouse(&record, &Err(RunError::PackSettings));
    let untouched = *record.lock().map_err(|_| "poisoned")?;
    assert_eq!(round_verdict(&untouched, Verdict::Reached), Verdict::Reached);
    let outlived = || {
        Err(RunError::PackOutlivesDeadline {
            max_seconds: SLOW_SECONDS,
            timeout_ms: SHORT_DEADLINE_MS,
        })
    };
    note_clickhouse(&record, &outlived());
    let still = *record.lock().map_err(|_| "poisoned")?;
    assert_eq!(round_verdict(&still, Verdict::Reached), Verdict::Reached);
    assert_eq!(round_verdict(&still, unreached(StoreName::ClickHouse)), unreached(StoreName::ClickHouse));
    note_clickhouse(&record, &Err(RunError::PackRefused(PackRefusal::Query)));
    let refused = *record.lock().map_err(|_| "poisoned")?;
    assert_eq!(round_verdict(&refused, unreached(StoreName::ClickHouse)), Verdict::Reached);
    Ok(())
}


#[test]
fn the_pause_after_an_unreached_round_is_capped_and_after_a_reached_one_is_not() -> TestResult {
    let mut heartbeat = Heartbeat::default();
    assert_eq!(pause_seconds(&heartbeat, LONGEST_TICK), LONGEST_TICK);
    heartbeat.verdict.verdict = unreached(StoreName::Pg);
    assert_eq!(pause_seconds(&heartbeat, LONGEST_TICK), UNREACHED_RETRY_SECONDS);
    assert_eq!(pause_seconds(&heartbeat, 1), 1);
    Ok(())
}
