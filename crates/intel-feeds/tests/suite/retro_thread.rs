#![cfg(unix)]


use crate::engine::{engine_for, feeds_text};
use crate::retro_ignore::logged_during;
use crate::types::TestResult;
use core_config::heartbeat::HeartbeatState;
use core_pg::settings::PgSettings;
use intel_feeds::heartbeat::{heartbeat_for, touch_if_healthy, Health, Heartbeat};
use intel_feeds::limits::{MAX_INTERVAL_SECONDS, MAX_ROUNDS};
use intel_feeds::retro_schedule::WAIT_SLICE_SECONDS;
use intel_feeds::retro_thread::{
    first_state, log_retro_change, production_retro_edges, retro_health, retro_label, stop_retro, Pulse, RetroEdges, RetroHealth, RetroInputs,
    RetroThread, MAX_RETRO_PASSES, RETRO_STALL_SECONDS,
};
use std::fs;
use std::sync::mpsc::{channel, Sender};
use std::sync::{Arc, Mutex};
use std::thread::{current, sleep, spawn};
use std::time::Duration;
use tempfile::tempdir;
use time::macros::datetime;
use time::OffsetDateTime;


const NOW: OffsetDateTime = datetime!(2026-11-03 12:00:00 UTC);


const STALL_SECONDS: u64 = 780;


const POLL: Duration = Duration::from_millis(5);


const CHANGES: usize = 2;


const HANG_GUARD: Duration = Duration::from_secs(60);


const MAX_POLLS: usize = 12_000;


const STATES: [(RetroHealth, &str, bool); 6] = [
    (RetroHealth::Absent, "absent", true),
    (RetroHealth::NoRoundYet, "no_round_yet", true),
    (RetroHealth::Good, "good", true),
    (RetroHealth::Failed, "retro_failed", false),
    (RetroHealth::Stuck, "retro_stuck", false),
    (RetroHealth::Ended, "retro_ended", false),
];


/// A thread that ends when the sender is dropped.
fn thread_with(last: RetroHealth, stamped: Duration) -> (RetroThread, Sender<()>) {
    let (sender, receiver) = channel::<()>();
    let handle = spawn(move || receiver.into_iter().for_each(drop));
    let pulse = Arc::new(Mutex::new(Pulse { stamped, last }));
    (RetroThread { handle, pulse }, sender)
}


fn finished(retro: &RetroThread) -> bool {
    (0..MAX_POLLS).any(|_| {
        retro.handle.is_finished() || {
            sleep(POLL);
            false
        }
    })
}


#[test]
fn the_schedule_lasts_as_long_as_the_feed_loop_at_its_longest_interval() -> TestResult {
    const { assert!(MAX_RETRO_PASSES * WAIT_SLICE_SECONDS == MAX_ROUNDS * MAX_INTERVAL_SECONDS) };
    assert_eq!(RETRO_STALL_SECONDS, STALL_SECONDS);
    Ok(())
}


#[test]
fn the_health_is_the_end_of_the_thread_then_its_stall_then_its_last_round() -> TestResult {
    let bound = Duration::from_secs(STALL_SECONDS);
    let past = bound + Duration::from_millis(1);
    assert_eq!(retro_health(None, past), RetroHealth::Absent);
    [RetroHealth::NoRoundYet, RetroHealth::Good, RetroHealth::Failed]
        .into_iter()
        .try_for_each(|last| {
            let (retro, sender) = thread_with(last, Duration::ZERO);
            assert_eq!(retro_health(Some(&retro), bound), last);
            assert_eq!(retro_health(Some(&retro), past), RetroHealth::Stuck);
            drop(sender);
            assert!(finished(&retro));
            assert_eq!(retro_health(Some(&retro), Duration::ZERO), RetroHealth::Ended);
            assert_eq!(retro_health(Some(&retro), past), RetroHealth::Ended);
            stop_retro(retro);
            Ok(())
        })
}


#[test]
fn only_a_retro_that_is_absent_new_or_good_lets_a_healthy_service_touch() -> TestResult {
    STATES.iter().try_for_each(|(retro, label, allowed)| {
        let dir = tempdir()?;
        let path = dir.path().join("beat");
        let mut heartbeat = Heartbeat {
            health: Health::Healthy,
            retro: *retro,
            ..heartbeat_for(Some(path.clone()))
        };
        assert_eq!(retro_label(*retro), *label);
        touch_if_healthy(&mut heartbeat);
        assert_eq!(path.exists(), *allowed, "{label}");
        assert_eq!(heartbeat.touch, HeartbeatState::default(), "{label}");
        Ok(())
    })
}


#[test]
fn a_change_is_one_line_a_warning_when_it_holds_the_heartbeat_and_a_repeat_is_none() -> TestResult {
    let text = logged_during(&|| {
        log_retro_change(RetroHealth::Good, RetroHealth::Good);
        log_retro_change(RetroHealth::Failed, RetroHealth::Failed);
        log_retro_change(RetroHealth::Good, RetroHealth::Failed);
        log_retro_change(RetroHealth::Failed, RetroHealth::Good);
    })?;
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), CHANGES, "{text}");
    assert!(lines
        .first()
        .is_some_and(|line| line.contains("WARN") && line.contains("to=\"retro_failed\"")));
    assert!(lines.last().is_some_and(|line| line.contains("INFO") && line.contains("to=\"good\"")));
    Ok(())
}


#[test]
fn the_production_uptime_only_grows_and_its_wait_ends_on_an_unpark() -> TestResult {
    let (sender, ended) = channel();
    let waiting = spawn(move || {
        let edges = production_retro_edges();
        let first = (edges.uptime)();
        current().unpark();
        (edges.park)(Duration::from_secs(MAX_INTERVAL_SECONDS));
        sender.send((edges.uptime)() >= first)
    });
    assert!(ended.recv_timeout(HANG_GUARD)?);
    waiting.join().map_err(|_| "the waiting thread panicked")??;
    Ok(())
}


#[test]
fn a_saved_end_starts_the_schedule_with_the_tenant_it_belongs_to() -> TestResult {
    let dir = tempdir()?;
    let (feeds, state_file) = (dir.path().join("feeds.yaml"), dir.path().join("retro.state"));
    fs::write(&feeds, feeds_text(""))?;
    fs::write(&state_file, format!("tenant-a {}", NOW.unix_timestamp()))?;
    let state = first_state(&RetroInputs {
        engine: Arc::new(engine_for(&feeds)?),
        pg: PgSettings {
            host: "127.0.0.1".to_owned(),
            port: 1,
            database: "ostyr".to_owned(),
            user: "intel".to_owned(),
            password_file: "pg.pw".to_owned(),
            ca_file: "ca.pem".to_owned(),
            connect_timeout_secs: 1,
            statement_timeout_secs: 1,
        },
        state_file,
        tenant: "tenant-a".to_owned(),
        stopped: Arc::new(Mutex::new(false)),
        edges: RetroEdges {
            clock: Arc::new(|| NOW),
            ..production_retro_edges()
        },
    });
    assert_eq!((state.tenant.as_deref(), state.previous_end), (Some("tenant-a"), Some(NOW)));
    Ok(())
}
