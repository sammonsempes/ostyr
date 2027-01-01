#![cfg(unix)]
use core_audit::error::AuditError;
use core_audit::log::{append, genesis_log};
use core_audit::model::NewEntry;
use core_config::heartbeat::{beat_if_reached, unreached_only, HeartbeatState, StoreName, Verdict, HEARTBEAT_PERIOD_SECONDS};
use siem_ingest::batcher::new_batcher;
use siem_ingest::error::{InsertClass, InsertError};
use siem_ingest::heartbeat::{
    pulse_due, pulse_once, real_now, recording_fetch, recording_sink, BeatReport, Beating, Pulse, HEARTBEAT_PERIOD_MS, LOSS_HOLD_MS,
};
use siem_ingest::model::{Delivery, LoopReport, PullCounts, Wiring};
use siem_ingest::pipeline::{new_pipeline, run_loop_beating};
use siem_ingest::settings::open_settings;
use std::fs;
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime};
use tempfile::tempdir;
use time::OffsetDateTime;


const THREE: u64 = 3;


const TWO: u64 = 2;


const FIVE_CYCLES: usize = 5;


const THREE_CYCLES: usize = 3;


const MILLIS: u64 = 1000;


const RETRY_CAP_SECONDS: u64 = 300;


const HALF_HOUR_MS: u64 = 1_800_000;


const HOLD_CYCLES: usize = 30;


const HALF_PERIOD_MS: u64 = HEARTBEAT_PERIOD_MS / 2;


const LONG_BACKOFF_MS: u64 = 500_000;


const REMAINDER_BACKOFF_MS: u64 = 121_000;


const START: i64 = 1_800_000_000;


const EVENT: &str = r#"{"@timestamp":"2026-01-01T00:00:00Z","ecs":{"version":"8.11"},"event":{"kind":"event"}}"#;


const BAD_EVENT: &str = r#"{"@timestamp":"#;


#[derive(Clone, Copy)]
enum Mode {
    Ok,
    Fail,
    Poison,
}


struct Run {
    report: LoopReport,
    beats: BeatReport,
    seen: Vec<bool>,
    sleeps: Vec<Duration>,
    sent: usize,
}


fn held<Item>(mutex: &Mutex<Item>) -> MutexGuard<'_, Item> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}


fn yaml(backoff_ms: u64) -> String {
    format!("max_batch_messages: 1\nretry_attempts: 1\nbackoff_initial_ms: {backoff_ms}\nbackoff_max_ms: {backoff_ms}\n")
}


fn delivery(payload: &str) -> Delivery {
    Delivery {
        subject: "events.a".to_owned(),
        payload: payload.as_bytes().to_vec(),
        token: 1,
        message_ids: Vec::new(),
        stored_nanos: None,
        stream_sequence: None,
    }
}


struct Scenario {
    plan: &'static [&'static str],
    sends: &'static [Mode],
    step_ms: u64,
    backoff_ms: u64,
    dead_fails: bool,
    losses: &'static [usize],
}


fn scenario(plan: &'static [&'static str], sends: &'static [Mode]) -> Scenario {
    Scenario {
        plan,
        sends,
        step_ms: 0,
        backoff_ms: LONG_BACKOFF_MS,
        dead_fails: false,
        losses: &[],
    }
}


fn drive(scene: &Scenario, heartbeat: &Path) -> Result<Run, Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let settings = dir.path().join("ingest.yaml");
    fs::write(&settings, yaml(scene.backoff_ms))?;
    let log = genesis_log(io::sink());
    let engine = Arc::new(open_settings(
        settings,
        Box::new(move |entry: NewEntry| -> Result<_, AuditError> { append(&log, entry) }),
    )?);
    let record = Arc::new(Mutex::new(core_config::heartbeat::round_start()));
    let clock = Arc::new(AtomicU64::new(0));
    let sent = Arc::new(AtomicUsize::new(0));
    let sink_count = Arc::clone(&sent);
    let modes = scene.sends;
    let sink = move |_tenant: &str, _documents: &[siem_ingest::model::Document]| -> Result<(), core_config::types::BoxError> {
        let index = sink_count.fetch_add(1, Ordering::SeqCst);
        match modes.get(index).or_else(|| modes.last()).copied().unwrap_or(Mode::Ok) {
            Mode::Ok => Ok(()),
            Mode::Fail => Err("clickhouse down".into()),
            Mode::Poison => Err(Box::new(InsertError::Class(InsertClass::ParseError))),
        }
    };
    let sleeps: Arc<Mutex<Vec<Duration>>> = Arc::default();
    let seen: Arc<Mutex<Vec<bool>>> = Arc::default();
    let sleep_log = Arc::clone(&sleeps);
    let sleep_clock = Arc::clone(&clock);
    let sleep_seen = Arc::clone(&seen);
    let watched = heartbeat.to_path_buf();
    let batcher = new_batcher(
        Arc::clone(&engine),
        recording_sink(Box::new(sink), Arc::clone(&record)),
        Box::new(|| OffsetDateTime::from_unix_timestamp(START).unwrap_or(OffsetDateTime::UNIX_EPOCH)),
        Box::new(move |delay| {
            held(&sleep_log).push(delay);
            sleep_clock.fetch_add(u64::try_from(delay.as_millis()).unwrap_or(u64::MAX), Ordering::SeqCst);
            held(&sleep_seen).push(watched.exists());
        }),
    );
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&calls);
    let plan = scene.plan;
    let dead_fails = scene.dead_fails;
    let losses = scene.losses;
    let pulls: Arc<PullCounts> = Arc::default();
    let fetch_pulls = Arc::clone(&pulls);
    let wiring = Wiring {
        fetch: recording_fetch(
            Box::new(move |_max| {
                let cycle = counter.fetch_add(1, Ordering::SeqCst);
                fetch_pulls.lost.store(u64::from(losses.contains(&cycle)), Ordering::SeqCst);
                match plan.get(cycle).copied() {
                    Some("down") => Err("the bus is down".into()),
                    Some("event") => Ok(vec![delivery(EVENT)]),
                    Some("bad") => Ok(vec![delivery(BAD_EVENT)]),
                    _ => Ok(Vec::new()),
                }
            }),
            Arc::clone(&record),
        ),
        ack: Box::new(|_, _| Ok(())),
        dead_letter: Box::new(move |_, _, _| if dead_fails { Err("publish refused".into()) } else { Ok(()) }),
        progress: Arc::new(|| Ok(())),
        pulls,
    };
    let mut pipeline = new_pipeline(batcher, wiring);
    let beat_clock = Arc::clone(&clock);
    let now = move || (beat_clock.load(Ordering::SeqCst), SystemTime::now());
    let beating = Beating {
        path: Some(heartbeat),
        now: &now,
        touch: beat_if_reached,
        record: &record,
    };
    let stop_seen = Arc::clone(&seen);
    let stop_watched = heartbeat.to_path_buf();
    let stop_clock = Arc::clone(&clock);
    let step_ms = scene.step_ms;
    let plan_len = plan.len();
    let stop = move || {
        held(&stop_seen).push(stop_watched.exists());
        stop_clock.fetch_add(step_ms, Ordering::SeqCst);
        calls.load(Ordering::SeqCst) >= plan_len
    };
    let (report, beats) = run_loop_beating(&mut pipeline, &stop, u64::MAX, &beating);
    let seen_out = held(&seen).clone();
    let sleeps_out = held(&sleeps).clone();
    Ok(Run {
        report,
        beats,
        seen: seen_out,
        sleeps: sleeps_out,
        sent: sent.load(Ordering::SeqCst),
    })
}


#[test]
fn nothing_is_touched_before_the_first_cycle_or_while_a_store_is_unreached() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let file = dir.path().join("beat");
    let run = drive(&scenario(&["down", "event", "event", "empty"], &[Mode::Fail]), &file)?;
    assert!(run.seen.iter().all(|exists| !exists), "{:?}", run.seen);
    assert_eq!(run.beats.touches, 0);
    assert_eq!(run.beats.verdict_changes, TWO);
    assert_eq!(run.sent, usize::try_from(TWO)?);
    assert_eq!(run.report.fetch_failures, 1);
    assert!(!file.exists());
    Ok(())
}


#[test]
fn an_unreached_round_waits_at_most_the_retry_cap_in_steps_of_one_period() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let file = dir.path().join("beat");
    let run = drive(&scenario(&["down"], &[]), &file)?;
    let total: Duration = run.sleeps.iter().sum();
    assert_eq!(total, Duration::from_secs(RETRY_CAP_SECONDS));
    assert!(run.sleeps.iter().all(|step| *step <= Duration::from_secs(HEARTBEAT_PERIOD_SECONDS)));
    assert_eq!(run.sleeps.len(), usize::try_from(RETRY_CAP_SECONDS / HEARTBEAT_PERIOD_SECONDS)?);
    assert!(run.seen.iter().all(|exists| !exists));
    Ok(())
}


#[test]
fn a_reached_round_with_a_long_pause_beats_between_the_steps_and_the_steps_add_up() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let file = dir.path().join("beat");
    let scene = Scenario {
        backoff_ms: REMAINDER_BACKOFF_MS,
        dead_fails: true,
        ..scenario(&["bad"], &[])
    };
    let run = drive(&scene, &file)?;
    let period = Duration::from_secs(HEARTBEAT_PERIOD_SECONDS);
    assert_eq!(run.sleeps, vec![period, period, Duration::from_secs(1)]);
    assert_eq!(run.sleeps.iter().sum::<Duration>(), Duration::from_millis(REMAINDER_BACKOFF_MS));
    assert_eq!(run.report.dead_letter_backoffs, 1);
    assert_eq!(run.beats.touches, THREE);
    assert_eq!(run.seen.first(), Some(&false));
    assert_eq!(run.seen.get(1), Some(&true));
    Ok(())
}


#[test]
fn a_clickhouse_that_answers_after_a_failure_brings_the_file_back() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let file = dir.path().join("beat");
    let run = drive(&scenario(&["event", "event"], &[Mode::Fail, Mode::Ok]), &file)?;
    assert_eq!(run.seen, vec![false, false, true]);
    assert_eq!((run.sent, run.beats.verdict_changes), (usize::try_from(TWO)?, TWO));
    Ok(())
}


#[test]
fn a_store_that_answered_in_an_earlier_round_does_not_excuse_a_failing_one() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let file = dir.path().join("beat");
    let scene = Scenario {
        step_ms: HEARTBEAT_PERIOD_MS,
        ..scenario(&["event", "event", "event"], &[Mode::Ok, Mode::Fail, Mode::Fail])
    };
    let run = drive(&scene, &file)?;
    assert_eq!(run.seen, vec![false, true, true, true]);
    assert_eq!(run.beats.touches, 1);
    assert_eq!(run.beats.verdict_changes, 1);
    Ok(())
}


#[test]
fn a_malformed_event_never_makes_the_service_unhealthy() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let file = dir.path().join("beat");
    let run = drive(&scenario(&["bad", "bad"], &[Mode::Fail]), &file)?;
    assert_eq!(run.seen, vec![false, true, true]);
    assert_eq!((run.sent, run.beats.verdict_changes, run.report.dead_lettered), (0, 0, TWO));
    Ok(())
}


#[test]
fn a_clickhouse_parse_refusal_is_a_data_verdict_and_never_unhealthy() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let file = dir.path().join("beat");
    let run = drive(&scenario(&["event", "event"], &[Mode::Poison]), &file)?;
    assert_eq!(run.seen, vec![false, true, true]);
    assert_eq!(run.beats.verdict_changes, 0);
    Ok(())
}


#[test]
fn a_parse_refusal_proves_nothing_about_a_store_that_was_unreached() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let file = dir.path().join("beat");
    let run = drive(&scenario(&["event", "event"], &[Mode::Fail, Mode::Poison]), &file)?;
    assert!(run.seen.iter().all(|exists| !exists), "{:?}", run.seen);
    assert_eq!(run.beats.verdict_changes, 1);
    Ok(())
}


#[test]
fn the_file_is_touched_once_per_period_at_the_cycle_boundary() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let file = dir.path().join("beat");
    let scene = Scenario {
        step_ms: HALF_PERIOD_MS,
        ..scenario(&["empty"; FIVE_CYCLES], &[])
    };
    let run = drive(&scene, &file)?;
    assert_eq!(run.beats.touches, THREE);
    Ok(())
}


/// The touches of a loop of `cycles` idle rounds, one a minute from the first minute on, with a loss found in the named rounds.
fn touches_with(plan: &'static [&'static str], losses: &'static [usize]) -> Result<u64, Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let scene = Scenario {
        step_ms: HEARTBEAT_PERIOD_MS,
        losses,
        ..scenario(plan, &[])
    };
    Ok(drive(&scene, &dir.path().join("beat"))?.beats.touches)
}


#[test]
fn a_loss_holds_the_file_for_half_an_hour_and_then_the_touch_comes_back() -> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(LOSS_HOLD_MS, HALF_HOUR_MS);
    assert_eq!(touches_with(&["empty"; FIVE_CYCLES], &[])?, FIVE_CYCLES as u64);
    assert_eq!(touches_with(&["empty"; HOLD_CYCLES], &[0])?, 0);
    assert_eq!(touches_with(&["empty"; HOLD_CYCLES + 1], &[0])?, 1);
    assert_eq!(touches_with(&["empty"; HOLD_CYCLES + FIVE_CYCLES], &[0])?, FIVE_CYCLES as u64);
    assert_eq!(touches_with(&["empty"; HOLD_CYCLES + 1], &[1])?, 1);
    assert_eq!(touches_with(&["empty"; HOLD_CYCLES + 1 + 1], &[1])?, TWO);
    Ok(())
}


#[test]
fn a_second_loss_moves_the_end_of_the_hold() -> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(touches_with(&["empty"; HOLD_CYCLES + FIVE_CYCLES], &[0, FIVE_CYCLES])?, 0);
    assert_eq!(touches_with(&["empty"; HOLD_CYCLES + FIVE_CYCLES + 1], &[0, FIVE_CYCLES])?, 1);
    Ok(())
}


#[test]
fn a_failing_touch_never_stops_the_loop() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let file = dir.path().join("beat");
    fs::write(&file, "not empty")?;
    let scene = Scenario {
        step_ms: HEARTBEAT_PERIOD_MS,
        ..scenario(&["empty"; THREE_CYCLES], &[])
    };
    let run = drive(&scene, &file)?;
    assert_eq!((run.report.cycles, run.beats.touches, run.beats.touch_failures), (THREE, THREE, THREE));
    assert_eq!(fs::read_to_string(&file)?, "not empty");
    Ok(())
}


#[test]
fn a_loop_without_a_heartbeat_file_touches_nothing() -> Result<(), Box<dyn std::error::Error>> {
    let counter = AtomicU64::new(0);
    let now = || (counter.fetch_add(1, Ordering::SeqCst), SystemTime::now());
    let record = Arc::new(Mutex::new(core_config::heartbeat::round_start()));
    let beating = Beating {
        path: None,
        now: &now,
        touch: beat_if_reached,
        record: &record,
    };
    let pulse = pulse_once(Pulse::default(), &beating, Verdict::Reached);
    assert_eq!(pulse, Pulse::default());
    assert_eq!(counter.load(Ordering::SeqCst), 1);
    Ok(())
}


#[test]
fn an_unreached_boundary_does_not_spend_the_period() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let file = dir.path().join("beat");
    let now = || (0, SystemTime::now());
    let record = Arc::new(Mutex::new(core_config::heartbeat::round_start()));
    let beating = Beating {
        path: Some(&file),
        now: &now,
        touch: beat_if_reached,
        record: &record,
    };
    let unreached = pulse_once(Pulse::default(), &beating, unreached_only(StoreName::Nats));
    assert_eq!(unreached, Pulse::default());
    assert!(!file.exists());
    let reached = pulse_once(unreached, &beating, Verdict::Reached);
    assert_eq!((reached.touches, reached.last_ms), (1, Some(0)));
    assert!(file.exists());
    fs::remove_file(&file)?;
    assert_eq!(pulse_once(reached, &beating, Verdict::Reached), reached);
    assert!(!file.exists());
    assert_eq!(reached.state, HeartbeatState::default());
    Ok(())
}


#[test]
fn the_period_is_the_core_config_cadence() -> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(HEARTBEAT_PERIOD_MS, HEARTBEAT_PERIOD_SECONDS * MILLIS);
    assert!(pulse_due(None, 0));
    assert!(!pulse_due(Some(0), HEARTBEAT_PERIOD_MS - 1));
    assert!(pulse_due(Some(0), HEARTBEAT_PERIOD_MS));
    assert!(!pulse_due(Some(HEARTBEAT_PERIOD_MS), 0));
    let (first, _) = real_now();
    let (second, _) = real_now();
    assert!(second >= first);
    Ok(())
}
