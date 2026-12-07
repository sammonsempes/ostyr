#![cfg(unix)]


mod common;


use common::types::TestResult;
use core_config::heartbeat::{record_call, round_start, HeartbeatState, RoundRecord, StoreName, Verdict, VerdictState, UNREACHED_RETRY_SECONDS};
use core_pg::error::PgError;
use core_pg::scope::tenant_scope;
use metric_alerts::fetch::{FetchError, SeriesData};
use metric_alerts::model::RuleFile;
use metric_alerts::service::{note_fetch, pass_verdict, recording_executor, serve, Heartbeat, Live, PassReport, ServiceSettings};
use metric_alerts::types::{InterruptWait, PassFuture, Timestamp, Waits};
use std::fs;
use std::future::{pending, ready};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};
use tempfile::tempdir;


const OWNER_ONLY: u32 = 0o600;


const A_DAY: Duration = Duration::from_secs(86_400);


const FRESH_AFTER: Duration = Duration::from_secs(172_800);


const HANG_GUARD: Duration = Duration::from_secs(60);


const FIRST_READING: u64 = 1_700_000_000;


const ROUND_SECONDS: u64 = 3_600;


const PERIOD_SECONDS: u64 = 60;


const TENANT_CAP: usize = 5;


const TWO_CHANGES: u64 = 2;


const FOUR_ROUNDS: u64 = 4;


const THREE_ROUNDS: u64 = 3;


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


fn live() -> Result<Live, Box<dyn std::error::Error>> {
    let settings = ServiceSettings {
        fetch_settings: "/x/fetch.yaml".into(),
        rules_file: "/x/rules.yaml".into(),
        pg_settings: "/x/pg.yaml".into(),
        tenants: vec!["a".to_owned()],
        round_seconds: ROUND_SECONDS,
        max_tenants: TENANT_CAP,
        audit_file: "/x/audit.log".into(),
        heartbeat_file: None,
    };
    Ok(Live {
        settings: Arc::new(settings),
        rules: Arc::new(RuleFile { rules: Vec::new() }),
        stop: Arc::new(AtomicBool::new(false)),
    })
}


fn beating(path: &Path) -> Heartbeat {
    Heartbeat {
        path: Some(path.to_path_buf()),
        state: HeartbeatState::default(),
        verdict: VerdictState::default(),
    }
}


fn never() -> InterruptWait {
    Box::pin(pending())
}


fn report_of(calls: &[(StoreName, bool)]) -> PassReport {
    let record: RoundRecord = calls.iter().fold(round_start(), |mut record, (store, ok)| {
        record_call(&mut record, *store, *ok);
        record
    });
    PassReport {
        record: Some(record),
        ..PassReport::default()
    }
}


fn counting_wait(waits: &Waits) -> impl Fn(Duration) -> Pin<Box<dyn std::future::Future<Output = ()>>> + '_ {
    move |duration| {
        if let Ok(mut seen) = waits.lock() {
            seen.push(duration);
        }
        Box::pin(ready(()))
    }
}


fn waits_total(waits: &Waits) -> Result<(usize, Duration), Box<dyn std::error::Error>> {
    let seen = waits.lock().map_err(|_poisoned| "poisoned")?;
    Ok((seen.len(), seen.iter().sum()))
}


fn scripted(script: Vec<PassReport>, seen: &Arc<Mutex<Vec<bool>>>, beat: &Path) -> impl FnMut(Live, Timestamp) -> PassFuture {
    let remaining = Arc::new(Mutex::new(script));
    let (observed, path) = (Arc::clone(seen), beat.to_path_buf());
    move |_live: Live, _at: Timestamp| -> PassFuture {
        if let Ok(mut list) = observed.lock() {
            list.push(fresh(&path));
        }
        let aged = age(&path).is_ok();
        let next = remaining
            .lock()
            .ok()
            .and_then(|mut list| (aged && !list.is_empty()).then(|| list.remove(0)));
        Box::pin(ready(next.unwrap_or(PassReport {
            record: None,
            ..PassReport::default()
        })))
    }
}


fn rising_clock(start: u64, step: u64) -> impl Fn() -> u64 {
    let reading = Arc::new(Mutex::new(start));
    move || {
        reading.lock().map_or(0, |mut value| {
            *value += step;
            *value
        })
    }
}


#[tokio::test]
async fn the_heartbeat_follows_the_pass_verdict_and_a_pass_with_no_call_keeps_it() -> TestResult {
    let dir = tempdir()?;
    let beat = dir.path().join("beat");
    age(&beat)?;
    let seen = Arc::default();
    let mut pass = scripted(
        vec![
            report_of(&[(StoreName::ClickHouse, true), (StoreName::Pg, true)]),
            report_of(&[(StoreName::ClickHouse, false)]),
            PassReport::default(),
            report_of(&[(StoreName::Pg, true)]),
        ],
        &seen,
        &beat,
    );
    let template = live()?;
    let snapshot = || template.clone();
    let now = rising_clock(FIRST_READING, 1);
    let waits: Waits = Arc::default();
    let mut interrupt = never();
    let mut heartbeat = beating(&beat);
    let end = tokio::time::timeout(
        HANG_GUARD,
        serve(
            FOUR_ROUNDS,
            &snapshot,
            &now,
            &mut pass,
            &counting_wait(&waits),
            &mut interrupt,
            &mut heartbeat,
        ),
    )
    .await??;
    assert_eq!(end.rounds, FOUR_ROUNDS);
    assert_eq!(*seen.lock().map_err(|_poisoned| "poisoned")?, vec![false, true, false, false]);
    assert!(fresh(&beat));
    assert_eq!(heartbeat.verdict.verdict, Verdict::Reached);
    assert_eq!(heartbeat.verdict.changes, TWO_CHANGES);
    Ok(())
}


#[tokio::test]
async fn an_unreached_pass_pauses_the_file_and_caps_the_wait_at_the_retry() -> TestResult {
    let dir = tempdir()?;
    let beat = dir.path().join("beat");
    age(&beat)?;
    let seen = Arc::default();
    let mut pass = scripted(vec![report_of(&[(StoreName::Pg, false)])], &seen, &beat);
    let template = live()?;
    let snapshot = || template.clone();
    let now = rising_clock(FIRST_READING, 1);
    let waits: Waits = Arc::default();
    let mut interrupt = never();
    let mut heartbeat = beating(&beat);
    tokio::time::timeout(
        HANG_GUARD,
        serve(1, &snapshot, &now, &mut pass, &counting_wait(&waits), &mut interrupt, &mut heartbeat),
    )
    .await??;
    assert!(!fresh(&beat), "the wait touched while a store was unreached");
    assert_eq!(heartbeat.verdict.verdict, Verdict::Unreached { store: StoreName::Pg });
    assert_eq!(
        waits_total(&waits)?,
        (
            (UNREACHED_RETRY_SECONDS / PERIOD_SECONDS) as usize,
            Duration::from_secs(UNREACHED_RETRY_SECONDS)
        )
    );
    let reached_waits: Waits = Arc::default();
    let mut again = scripted(vec![report_of(&[(StoreName::Pg, true)])], &seen, &beat);
    let mut fresh_heartbeat = beating(&beat);
    tokio::time::timeout(
        HANG_GUARD,
        serve(
            1,
            &snapshot,
            &now,
            &mut again,
            &counting_wait(&reached_waits),
            &mut never(),
            &mut fresh_heartbeat,
        ),
    )
    .await??;
    assert_eq!(waits_total(&reached_waits)?.1, Duration::from_secs(ROUND_SECONDS));
    Ok(())
}


#[tokio::test]
async fn a_clock_skipped_round_makes_no_call_and_keeps_the_verdict() -> TestResult {
    let dir = tempdir()?;
    let beat = dir.path().join("beat");
    age(&beat)?;
    let seen = Arc::default();
    let mut pass = scripted(vec![report_of(&[(StoreName::ClickHouse, false)])], &seen, &beat);
    let template = live()?;
    let snapshot = || template.clone();
    let frozen = || FIRST_READING;
    let waits: Waits = Arc::default();
    let mut interrupt = never();
    let mut heartbeat = beating(&beat);
    let end = tokio::time::timeout(
        HANG_GUARD,
        serve(
            THREE_ROUNDS,
            &snapshot,
            &frozen,
            &mut pass,
            &counting_wait(&waits),
            &mut interrupt,
            &mut heartbeat,
        ),
    )
    .await??;
    assert_eq!(end.clock_skips, THREE_ROUNDS - 1);
    assert!(!fresh(&beat), "a skipped round touched the file");
    assert_eq!(
        heartbeat.verdict.verdict,
        Verdict::Unreached {
            store: StoreName::ClickHouse
        }
    );
    assert_eq!(heartbeat.verdict.changes, 1);
    assert_eq!(waits_total(&waits)?.1, Duration::from_secs(UNREACHED_RETRY_SECONDS * THREE_ROUNDS));
    Ok(())
}


#[test]
fn the_pass_verdict_reads_the_record_and_keeps_the_previous_one_without_a_call() -> TestResult {
    let before = Verdict::Unreached { store: StoreName::Pg };
    assert_eq!(pass_verdict(&PassReport::default(), before), before);
    assert_eq!(pass_verdict(&report_of(&[]), before), before);
    assert_eq!(pass_verdict(&report_of(&[(StoreName::Pg, true)]), before), Verdict::Reached);
    assert_eq!(
        pass_verdict(&report_of(&[(StoreName::ClickHouse, false)]), Verdict::Reached),
        Verdict::Unreached {
            store: StoreName::ClickHouse
        }
    );
    Ok(())
}


#[tokio::test]
async fn every_postgresql_statement_result_is_recorded_whatever_the_answer() -> TestResult {
    let scope = tenant_scope("a")?;
    let record = Mutex::new(round_start());
    let failing = recording_executor(
        |_scope, _sql, _params| Box::pin(ready(Err(PgError::ClientDeadline { seconds: 1 }))),
        &record,
    );
    assert!(failing(scope.clone(), "SELECT 1", Vec::new()).await.is_err());
    let after_failure = *record.lock().map_err(|_poisoned| "poisoned")?;
    assert_eq!(
        pass_verdict(
            &PassReport {
                record: Some(after_failure),
                ..PassReport::default()
            },
            Verdict::Reached
        ),
        Verdict::Unreached { store: StoreName::Pg }
    );
    let working = recording_executor(|_scope, _sql, _params| Box::pin(ready(Ok(Vec::new()))), &record);
    assert!(working(scope, "SELECT 1", Vec::new()).await.is_ok());
    let after_success = *record.lock().map_err(|_poisoned| "poisoned")?;
    assert_eq!(
        pass_verdict(
            &PassReport {
                record: Some(after_success),
                ..PassReport::default()
            },
            Verdict::Reached
        ),
        Verdict::Reached
    );
    Ok(())
}


#[test]
fn every_clickhouse_fetch_result_is_recorded_and_passed_on_unchanged() -> TestResult {
    let record = Mutex::new(round_start());
    let refused = note_fetch(&record, Err(FetchError::Stopped));
    assert!(matches!(refused, Err(FetchError::Stopped)));
    let after_failure = *record.lock().map_err(|_poisoned| "poisoned")?;
    assert_eq!(
        pass_verdict(
            &PassReport {
                record: Some(after_failure),
                ..PassReport::default()
            },
            Verdict::Reached
        ),
        Verdict::Unreached {
            store: StoreName::ClickHouse
        }
    );
    let answered = note_fetch(&record, Ok(SeriesData::default()));
    assert_eq!(answered?, SeriesData::default());
    let after_success = *record.lock().map_err(|_poisoned| "poisoned")?;
    assert_eq!(
        pass_verdict(
            &PassReport {
                record: Some(after_success),
                ..PassReport::default()
            },
            Verdict::Reached
        ),
        Verdict::Reached
    );
    Ok(())
}
