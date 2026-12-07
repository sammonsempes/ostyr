#![cfg(unix)]


#[path = "common/types.rs"]
mod types;


use core_config::heartbeat::{
    beat_if_reached, next_verdict, next_wait, record_call, record_result, round_start, round_verdict, store_label, unreached_only, verdict_flags,
    verdict_of_flags, HeartbeatState, StoreName, Verdict, VerdictState, STORE_COUNT, UNREACHED_RETRY_SECONDS,
};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::time::{Duration, SystemTime};
use tempfile::tempdir;
use types::TestResult;


const LIVE_DAY_SECONDS: u64 = 86_400;


const LIVE_SHORT_SECONDS: u64 = 30;


const PRIVATE_DIRECTORY_MODE: u32 = 0o700;


const TWO_CHANGES: u64 = 2;


fn unreached(store: StoreName) -> Verdict {
    unreached_only(store)
}


#[test]
fn a_cleared_round_has_no_call() -> TestResult {
    let record = round_start();
    assert!(record.stores.iter().all(|slot| !slot.called && !slot.ok));
    Ok(())
}


#[test]
fn an_err_call_is_called_but_not_ok() -> TestResult {
    let mut record = round_start();
    record_call(&mut record, StoreName::Pg, false);
    assert_eq!(round_verdict(&record, Verdict::Reached), unreached(StoreName::Pg));
    Ok(())
}


#[test]
fn one_ok_among_errors_reads_as_reached() -> TestResult {
    let mut record = round_start();
    record_call(&mut record, StoreName::ClickHouse, false);
    record_call(&mut record, StoreName::ClickHouse, true);
    record_call(&mut record, StoreName::ClickHouse, false);
    assert_eq!(round_verdict(&record, Verdict::Reached), Verdict::Reached);
    assert_eq!(round_verdict(&record, unreached(StoreName::ClickHouse)), Verdict::Reached);
    Ok(())
}


#[test]
fn no_call_keeps_the_previous_verdict() -> TestResult {
    let record = round_start();
    assert_eq!(round_verdict(&record, unreached(StoreName::Nats)), unreached(StoreName::Nats));
    assert_eq!(round_verdict(&record, Verdict::Reached), Verdict::Reached);
    Ok(())
}


#[test]
fn the_first_unreached_store_in_enum_order_is_named() -> TestResult {
    let mut record = round_start();
    record_call(&mut record, StoreName::Nats, false);
    record_call(&mut record, StoreName::ClickHouse, false);
    record_call(&mut record, StoreName::Pg, true);
    let verdict = round_verdict(&record, Verdict::Reached);
    assert_eq!(verdict_flags(verdict), [false, true, true]);
    assert!(matches!(
        verdict,
        Verdict::Unreached {
            store: StoreName::ClickHouse,
            ..
        }
    ));
    Ok(())
}


#[test]
fn the_result_wrapper_counts_ok_and_err_apart() -> TestResult {
    let mut failing = round_start();
    let refused: Result<u8, String> = Err("refused".to_string());
    record_result(&mut failing, StoreName::Nats, &refused);
    assert_eq!(round_verdict(&failing, Verdict::Reached), unreached(StoreName::Nats));
    let mut serving = round_start();
    let answered: Result<u8, String> = Ok(1);
    record_result(&mut serving, StoreName::Nats, &answered);
    assert_eq!(round_verdict(&serving, unreached(StoreName::Nats)), Verdict::Reached);
    assert_eq!(round_verdict(&serving, unreached(StoreName::Pg)), unreached(StoreName::Pg));
    Ok(())
}


#[test]
fn two_tenants_one_deadline_one_ok_stays_reached() -> TestResult {
    let mut record = round_start();
    let deadline: Result<(), ()> = Err(());
    let answered: Result<(), ()> = Ok(());
    record_result(&mut record, StoreName::Pg, &deadline);
    record_result(&mut record, StoreName::Pg, &answered);
    assert_eq!(round_verdict(&record, Verdict::Reached), Verdict::Reached);
    Ok(())
}


#[test]
fn a_touch_happens_only_while_reached() -> TestResult {
    let directory = tempdir()?;
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(PRIVATE_DIRECTORY_MODE))?;
    let path = directory.path().join("beat");
    let state = HeartbeatState::default();
    let kept = beat_if_reached(&path, SystemTime::now(), state, unreached(StoreName::Pg));
    assert_eq!(kept, state);
    assert!(!path.exists());
    beat_if_reached(&path, SystemTime::now(), state, Verdict::Reached);
    assert!(path.exists());
    Ok(())
}


#[test]
fn a_verdict_change_is_counted_once_not_per_round() -> TestResult {
    let start = VerdictState::default();
    assert_eq!(start.verdict, Verdict::Reached);
    let same = next_verdict(start, Verdict::Reached);
    assert_eq!(same.changes, 0);
    let down = next_verdict(same, unreached(StoreName::Pg));
    let still_down = next_verdict(down, unreached(StoreName::Pg));
    assert_eq!((down.changes, still_down.changes), (1, 1));
    let up = next_verdict(still_down, Verdict::Reached);
    assert_eq!((up.verdict, up.changes), (Verdict::Reached, TWO_CHANGES));
    Ok(())
}


#[test]
fn the_wait_is_capped_only_when_unreached() -> TestResult {
    let day = Duration::from_secs(LIVE_DAY_SECONDS);
    let short = Duration::from_secs(LIVE_SHORT_SECONDS);
    let cap = Duration::from_secs(UNREACHED_RETRY_SECONDS);
    assert_eq!(next_wait(Verdict::Reached, day), day);
    assert_eq!(next_wait(unreached(StoreName::Pg), day), cap);
    assert_eq!(next_wait(unreached(StoreName::Pg), short), short);
    Ok(())
}


#[test]
fn each_store_has_a_fixed_label() -> TestResult {
    assert_eq!(store_label(StoreName::Pg), "pg");
    assert_eq!(store_label(StoreName::ClickHouse), "clickhouse");
    assert_eq!(store_label(StoreName::Nats), "nats");
    Ok(())
}


fn round_of(calls: &[(StoreName, bool)]) -> core_config::heartbeat::RoundRecord {
    let mut record = round_start();
    calls.iter().for_each(|(store, ok)| record_call(&mut record, *store, *ok));
    record
}


#[test]
fn flags_round_trip_through_the_verdict() -> TestResult {
    assert_eq!(verdict_flags(Verdict::Reached), [false; STORE_COUNT]);
    assert_eq!(verdict_of_flags([false; STORE_COUNT]), Verdict::Reached);
    let both = verdict_of_flags([false, true, true]);
    assert_eq!(verdict_flags(both), [false, true, true]);
    assert!(matches!(
        both,
        Verdict::Unreached {
            store: StoreName::ClickHouse,
            ..
        }
    ));
    Ok(())
}


#[test]
fn a_called_store_with_no_ok_is_flagged_and_names_the_first() -> TestResult {
    let verdict = round_verdict(&round_of(&[(StoreName::Nats, false)]), unreached(StoreName::ClickHouse));
    assert_eq!(verdict_flags(verdict), [false, true, true]);
    assert_eq!(verdict, verdict_of_flags([false, true, true]));
    assert!(matches!(
        verdict,
        Verdict::Unreached {
            store: StoreName::ClickHouse,
            ..
        }
    ));
    Ok(())
}


#[test]
fn a_store_not_called_keeps_its_flag() -> TestResult {
    let verdict = round_verdict(&round_of(&[(StoreName::Nats, true)]), unreached(StoreName::ClickHouse));
    assert_eq!(verdict, unreached(StoreName::ClickHouse));
    let silent = round_verdict(&round_of(&[(StoreName::Nats, true)]), unreached(StoreName::Nats));
    assert_eq!(silent, Verdict::Reached);
    let named = round_verdict(&round_of(&[(StoreName::ClickHouse, true)]), unreached(StoreName::Nats));
    assert_eq!(named, unreached(StoreName::Nats));
    Ok(())
}


#[test]
fn a_called_store_with_an_ok_clears_only_its_own_flag() -> TestResult {
    let two_down = verdict_of_flags([false, true, true]);
    let verdict = round_verdict(&round_of(&[(StoreName::ClickHouse, true)]), two_down);
    assert_eq!(verdict, unreached(StoreName::Nats));
    let other = round_verdict(&round_of(&[(StoreName::Nats, true)]), two_down);
    assert_eq!(other, unreached(StoreName::ClickHouse));
    Ok(())
}


#[test]
fn the_attack_sequence_keeps_clickhouse_flagged_until_its_own_ok() -> TestResult {
    let first = round_verdict(&round_of(&[(StoreName::ClickHouse, false)]), Verdict::Reached);
    assert_eq!(first, unreached(StoreName::ClickHouse));
    let second = round_verdict(&round_of(&[(StoreName::Nats, false)]), first);
    assert_eq!(verdict_flags(second), [false, true, true]);
    let third = round_verdict(&round_of(&[(StoreName::Nats, true)]), second);
    assert_eq!(third, unreached(StoreName::ClickHouse));
    let fourth = round_verdict(&round_of(&[(StoreName::ClickHouse, true)]), third);
    assert_eq!(fourth, Verdict::Reached);
    Ok(())
}


#[test]
fn a_flag_change_is_counted_and_a_swap_of_flagged_stores_too() -> TestResult {
    let down = next_verdict(VerdictState::default(), unreached(StoreName::Pg));
    let swapped = next_verdict(down, unreached(StoreName::Nats));
    assert_eq!(swapped.changes, TWO_CHANGES);
    let more = next_verdict(swapped, verdict_of_flags([false, true, true]));
    assert_eq!(more.changes, TWO_CHANGES + 1);
    Ok(())
}
