#![cfg(unix)]

#[path = "retro_cursor/types.rs"]
mod types;


use detection::error::RetroError;
use detection::model::AlertRecord;
use detection::retro::{RetroOutcome, RetroQuery};
use detection::retro_cursor::RetroCursors;
use detection::retro_round::{retro_round, RetroState, RoundInput, RoundIo, REFUSED_RETRY_SECONDS};
use detection::retro_rules::RetroRule;
use detection::retro_thread::log_end;
use siem_ingest::error::InsertClass;
use std::io::{self, Write};
use std::sync::{Arc, LazyLock, Mutex};
use stream_correlation::level::Level;
use time::OffsetDateTime;
use tracing::dispatcher::{with_default, Dispatch};
use types::TestResult;


const NOW: i64 = 1_793_664_000;


const ROUNDS: i64 = 6;


const FIVE: u64 = 5;


const POWERS_OF_TWO: usize = 3;


static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(tracing_subscriber::fmt().with_writer(io::sink).finish()));


#[derive(Clone)]
struct Capture(Arc<Mutex<Vec<u8>>>);


impl Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().map_err(|_| io::Error::other("poisoned"))?.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


fn rule() -> RetroRule {
    RetroRule {
        rule_id: "retro:secret-rule".to_owned(),
        loss_id: "retro.loss:secret-rule".to_owned(),
        title: "secret-rule".to_owned(),
        level: Level::Medium,
        source: "secret-rule".to_owned(),
        fingerprint: "fp-secret-rule-0123456789".to_owned(),
    }
}


fn refused(_query: &RetroQuery) -> Result<RetroOutcome, RetroError> {
    Err(RetroError::Refused(InsertClass::ParseError))
}


fn never() -> bool {
    false
}


fn captured_logs(action: impl FnOnce()) -> Result<String, Box<dyn std::error::Error>> {
    LazyLock::force(&ANCHOR);
    let captured = Arc::new(Mutex::new(Vec::new()));
    let writer = Capture(Arc::clone(&captured));
    let dispatch = Dispatch::new(tracing_subscriber::fmt().with_ansi(false).with_writer(move || writer.clone()).finish());
    with_default(&dispatch, action);
    let logs = String::from_utf8(captured.lock().map_err(|poisoned| poisoned.to_string())?.clone())?;
    Ok(logs)
}


#[test]
fn a_refused_rule_is_logged_at_the_powers_of_two_only_and_a_thread_that_ends_early_is_named() -> TestResult {
    let rules = [rule()];
    let tenants = ["t0".to_owned()];
    let insert = |_tenant: &str, records: &[AlertRecord]| Ok(records.len());
    let save = |_cursors: &RetroCursors| Ok(());
    let logs = captured_logs(|| {
        (0..ROUNDS).fold(RetroState::default(), |state, round| {
            let input = RoundInput {
                rules: &rules,
                tenants: &tenants,
                now: OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(NOW + round * REFUSED_RETRY_SECONDS),
            };
            let io = RoundIo {
                read: &refused,
                insert: &insert,
                save: &save,
                stop: &never,
            };
            retro_round(&input, &io, state).0
        });
    })?;
    assert_eq!(logs.matches("retro rule refused by the reader").count(), POWERS_OF_TWO, "{logs}");
    assert!(logs.contains("count=1") && logs.contains("count=2") && logs.contains("count=4"), "{logs}");
    assert!(!logs.contains("count=3") && !logs.contains("count=5"), "{logs}");
    assert!(!logs.contains("secret-rule") && !logs.contains("t0"), "{logs}");
    let ended = captured_logs(|| log_end(FIVE, false))?;
    assert!(ended.contains("retro thread ended before any stop") && ended.contains("WARN"), "{ended}");
    let stopped = captured_logs(|| log_end(FIVE, true))?;
    assert!(stopped.contains("retro loop ended") && !stopped.contains("WARN"), "{stopped}");
    Ok(())
}
