#[path = "support/lean.rs"]
mod lean;
#[path = "support/limits.rs"]
mod limits;
#[path = "support/logging.rs"]
mod logging;
#[path = "support/sink.rs"]
mod sink;
#[path = "support/types.rs"]
mod types;


use core_api::model::ApiState;
use core_api::oidc::{count_callback_failure, LOCKOUT_LINE};
use core_api::routes::TABLE_FULL_LINE;
use core_api::types::SharedState;
use core_api::zitadel_flow::{count_account_failure, pair_key};
use core_audit::log::{new_log, sync_file};
use core_audit::model::GENESIS_HASH;
use lean::{audit_lines, lean_with, Lean};
use limits::with_limits;
use logging::capture_dispatch;
use sink::{captured, locked_lines, warned, LOCKED_TEXT};
use std::fs::File;
use std::io::{self, Write};
use std::sync::{Arc, Mutex, PoisonError, TryLockError};
use time::{Duration, OffsetDateTime};
use tracing::dispatcher::with_default;
use tracing_subscriber::fmt::writer::BoxMakeWriter;
use types::{TestError, TestResult};


const HOUSE: &str = "192.0.2.7";


const OTHER_HOUSE: &str = "2001:db8:0:1::";


const SOURCE_LIMIT: usize = 20;


const ACCOUNT_LIMIT: usize = 5;


const TWO_LOCKS: usize = 2;


const THREE_LOCKS: usize = 3;


const FROZEN_DAY: i64 = 20_000;


const QUARTER_HOUR_SECONDS: i64 = 900;


const TABLE_FULL_TEXT: &str = "failure tracking table is full, login refused";


struct LockProbe {
    state: SharedState,
    seen: Arc<Mutex<Vec<bool>>>,
}


impl Write for LockProbe {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if String::from_utf8_lossy(bytes).contains(LOCKED_TEXT) {
            let free = !matches!(self.state.auth.try_lock(), Err(TryLockError::WouldBlock));
            self.seen.lock().unwrap_or_else(PoisonError::into_inner).push(free);
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


fn frozen() -> OffsetDateTime {
    OffsetDateTime::UNIX_EPOCH + Duration::days(FROZEN_DAY)
}


fn lock_over() -> OffsetDateTime {
    frozen() + Duration::seconds(QUARTER_HOUR_SECONDS)
}


fn lean_frozen() -> Result<Lean, TestError> {
    lean_with(|state| Ok(ApiState { clock: frozen, ..state }))
}


fn after_the_lock(lean: &mut Lean) -> TestResult {
    Arc::get_mut(&mut lean.state).ok_or("the state is shared")?.clock = lock_over;
    Ok(())
}


fn refuse_source(state: &ApiState, source: &str, times: usize) -> String {
    captured(|| (0..times).for_each(|_| count_callback_failure(state, "r", source)))
}


fn refuse_account(state: &ApiState, name: &str, times: usize) -> String {
    captured(|| (0..times).for_each(|_| count_account_failure(state, "r", HOUSE, &pair_key(name, HOUSE))))
}


fn audited_lockouts(lean: &Lean, scope: &str) -> Result<usize, TestError> {
    Ok(audit_lines(lean)?
        .iter()
        .filter(|line| line.pointer("/action").and_then(serde_json::Value::as_str) == Some("auth.lockout"))
        .filter(|line| line.pointer("/parameters/scope").and_then(serde_json::Value::as_str) == Some(scope))
        .count())
}


#[test]
fn the_twentieth_refusal_of_an_address_writes_the_one_line_of_its_lock() -> TestResult {
    let lean = lean_frozen()?;
    assert!(locked_lines(&refuse_source(&lean.state, HOUSE, SOURCE_LIMIT - 1))?.is_empty());
    assert_eq!(locked_lines(&refuse_source(&lean.state, HOUSE, 1))?, [warned("source", HOUSE)]);
    assert_eq!(audited_lockouts(&lean, "source")?, 1);
    assert!(refuse_source(&lean.state, HOUSE, SOURCE_LIMIT - 1).is_empty());
    assert_eq!(audited_lockouts(&lean, "source")?, 1);
    assert!(refuse_source(&lean.state, HOUSE, 1).is_empty());
    assert_eq!(audited_lockouts(&lean, "source")?, TWO_LOCKS);
    assert!(refuse_source(&lean.state, HOUSE, SOURCE_LIMIT).is_empty());
    assert_eq!(audited_lockouts(&lean, "source")?, THREE_LOCKS);
    Ok(())
}


#[test]
fn twenty_new_refusals_after_the_lock_write_a_second_line() -> TestResult {
    let mut lean = lean_frozen()?;
    assert_eq!(locked_lines(&refuse_source(&lean.state, HOUSE, SOURCE_LIMIT))?.len(), 1);
    after_the_lock(&mut lean)?;
    assert!(refuse_source(&lean.state, HOUSE, SOURCE_LIMIT - 1).is_empty());
    assert_eq!(locked_lines(&refuse_source(&lean.state, HOUSE, 1))?, [warned("source", HOUSE)]);
    assert_eq!(audited_lockouts(&lean, "source")?, TWO_LOCKS);
    Ok(())
}


#[test]
fn an_account_key_writes_one_line_for_each_uninterrupted_lock() -> TestResult {
    let mut lean = lean_frozen()?;
    assert!(refuse_account(&lean.state, "alice", ACCOUNT_LIMIT - 1).is_empty());
    assert_eq!(locked_lines(&refuse_account(&lean.state, "alice", 1))?, [warned("account", HOUSE)]);
    assert!(refuse_account(&lean.state, "alice", ACCOUNT_LIMIT * TWO_LOCKS).is_empty());
    assert_eq!(audited_lockouts(&lean, "account")?, THREE_LOCKS);
    after_the_lock(&mut lean)?;
    assert!(refuse_account(&lean.state, "alice", ACCOUNT_LIMIT - 1).is_empty());
    assert_eq!(locked_lines(&refuse_account(&lean.state, "alice", 1))?, [warned("account", HOUSE)]);
    Ok(())
}


#[test]
fn two_addresses_write_two_lines_each_with_its_own() -> TestResult {
    let lean = lean_frozen()?;
    let text = captured(|| {
        (0..SOURCE_LIMIT).for_each(|_| {
            count_callback_failure(&lean.state, "r", HOUSE);
            count_callback_failure(&lean.state, "r", OTHER_HOUSE);
        });
    });
    assert_eq!(locked_lines(&text)?, [warned("source", HOUSE), warned("source", OTHER_HOUSE)]);
    Ok(())
}


#[test]
fn the_line_is_written_when_the_audit_cannot_be() -> TestResult {
    let lean = lean_with(|state| {
        Ok(ApiState {
            clock: frozen,
            audit: new_log(File::open("/dev/null")?, GENESIS_HASH, sync_file),
            ..state
        })
    })?;
    let source = refuse_source(&lean.state, HOUSE, SOURCE_LIMIT);
    assert!(source.contains("lockout audit record failed"));
    assert_eq!(locked_lines(&source)?, [warned("source", HOUSE)]);
    let account = refuse_account(&lean.state, "alice", ACCOUNT_LIMIT);
    assert!(account.contains("lockout audit record failed"));
    assert_eq!(locked_lines(&account)?, [warned("account", HOUSE)]);
    Ok(())
}


#[test]
fn the_line_is_written_once_the_auth_lock_is_free() -> TestResult {
    let lean = lean_frozen()?;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (state, record) = (lean.state.clone(), seen.clone());
    let dispatch = capture_dispatch(BoxMakeWriter::new(move || LockProbe {
        state: state.clone(),
        seen: record.clone(),
    }));
    with_default(&dispatch, || {
        (0..SOURCE_LIMIT).for_each(|_| count_callback_failure(&lean.state, "r", HOUSE));
        (0..ACCOUNT_LIMIT).for_each(|_| count_account_failure(&lean.state, "r", HOUSE, &pair_key("alice", HOUSE)));
    });
    assert_eq!(*seen.lock().unwrap_or_else(PoisonError::into_inner), [true, true]);
    Ok(())
}


#[test]
fn a_full_table_locks_nothing_and_says_so_with_its_own_text() -> TestResult {
    let lean = lean_with(|state| Ok(with_limits(state, |limits| limits.max_attempts = 0)))?;
    let text = refuse_source(&lean.state, HOUSE, SOURCE_LIMIT);
    assert!(locked_lines(&text)?.is_empty());
    assert_eq!(text.lines().filter(|line| line.contains(TABLE_FULL_TEXT)).count(), SOURCE_LIMIT);
    Ok(())
}


#[test]
fn the_texts_another_program_reads_are_pinned() -> TestResult {
    assert_eq!(LOCKOUT_LINE, LOCKED_TEXT);
    assert_eq!(TABLE_FULL_LINE, TABLE_FULL_TEXT);
    Ok(())
}
