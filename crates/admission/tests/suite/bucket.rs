use crate::TestResult;
use admission::bucket::{examined_count, key_count, new_bucket_table, take_token};
use admission::model::{Taken, PRUNE_CAP};
use std::net::IpAddr;


const RATE: u32 = 1;


const BURST: u32 = 2;


const MAX_KEYS: usize = 2;


const SECOND_MILLIS: u64 = 1000;


const REFILL_SECONDS: u64 = 2;


fn ip(text: &str) -> Result<IpAddr, std::net::AddrParseError> {
    text.parse()
}


#[test]
fn the_burst_is_allowed_then_the_key_is_limited_with_a_retry_delay() -> TestResult {
    let table = new_bucket_table(MAX_KEYS);
    let key = ip("192.0.2.1")?;
    assert_eq!(take_token(&table, key, 0, RATE, BURST), Taken::Allowed);
    assert_eq!(take_token(&table, key, 0, RATE, BURST), Taken::Allowed);
    assert_eq!(take_token(&table, key, 0, RATE, BURST), Taken::Limited { retry_after_seconds: 1 });
    assert_eq!(take_token(&table, key, SECOND_MILLIS, RATE, BURST), Taken::Allowed);
    Ok(())
}


#[test]
fn a_zero_rate_still_gives_a_retry_delay() -> TestResult {
    let table = new_bucket_table(MAX_KEYS);
    let key = ip("192.0.2.1")?;
    assert_eq!(take_token(&table, key, 0, 0, 1), Taken::Allowed);
    assert_eq!(take_token(&table, key, 0, 0, 1), Taken::Limited { retry_after_seconds: 1 });
    Ok(())
}


#[test]
fn a_new_key_is_refused_at_the_cap_and_no_held_key_is_evicted() -> TestResult {
    let table = new_bucket_table(MAX_KEYS);
    let first = ip("192.0.2.1")?;
    let second = ip("192.0.2.2")?;
    let third = ip("192.0.2.3")?;
    assert_eq!(take_token(&table, first, 0, RATE, BURST), Taken::Allowed);
    assert_eq!(take_token(&table, first, 0, RATE, BURST), Taken::Allowed);
    assert_eq!(take_token(&table, second, 0, RATE, BURST), Taken::Allowed);
    assert_eq!(take_token(&table, third, 0, RATE, BURST), Taken::TableFull);
    assert_eq!(key_count(&table), MAX_KEYS);
    assert_eq!(take_token(&table, first, 0, RATE, BURST), Taken::Limited { retry_after_seconds: 1 });
    assert_eq!(take_token(&table, third, 0, RATE, BURST), Taken::TableFull);
    Ok(())
}


#[test]
fn a_held_key_is_served_when_the_table_is_full() -> TestResult {
    let table = new_bucket_table(1);
    let key = ip("192.0.2.1")?;
    assert_eq!(take_token(&table, key, 0, RATE, BURST), Taken::Allowed);
    assert_eq!(take_token(&table, key, 0, RATE, BURST), Taken::Allowed);
    assert_eq!(take_token(&table, key, 0, RATE, BURST), Taken::Limited { retry_after_seconds: 1 });
    Ok(())
}


#[test]
fn buckets_refilled_to_the_burst_make_room_for_a_new_key() -> TestResult {
    let table = new_bucket_table(1);
    let old = ip("192.0.2.1")?;
    let new = ip("192.0.2.2")?;
    assert_eq!(take_token(&table, old, 0, RATE, BURST), Taken::Allowed);
    assert_eq!(take_token(&table, new, 0, RATE, BURST), Taken::TableFull);
    assert_eq!(take_token(&table, new, SECOND_MILLIS * REFILL_SECONDS, RATE, BURST), Taken::Allowed);
    assert_eq!(key_count(&table), 1);
    Ok(())
}


const CAP_MULTIPLE: usize = 2;


const FIRST_OCTET: u8 = 192;


const SECOND_OCTET_NET: u8 = 2;


const REFUSALS: u64 = 10_000;


const RAISED_BURST: u32 = 10;


const RAISED_RATE: u32 = 1000;


const REFILL_MILLIS_AT_RAISED_RATE: u64 = 2;


#[test]
fn refusals_with_no_bucket_due_examine_nothing() -> TestResult {
    let table = new_bucket_table(MAX_KEYS);
    assert_eq!(take_token(&table, ip("192.0.2.1")?, 0, RATE, BURST), Taken::Allowed);
    assert_eq!(take_token(&table, ip("192.0.2.2")?, 0, RATE, BURST), Taken::Allowed);
    let flood = ip("192.0.2.9")?;
    let refused = (0..REFUSALS)
        .filter(|_| take_token(&table, flood, 1, RATE, BURST) == Taken::TableFull)
        .count();
    assert_eq!(u64::try_from(refused)?, REFUSALS);
    assert_eq!(examined_count(&table), 0);
    Ok(())
}


#[test]
fn a_bucket_is_freed_at_the_exact_instant_it_refills() -> TestResult {
    let table = new_bucket_table(1);
    let held = ip("192.0.2.1")?;
    let other = ip("192.0.2.2")?;
    assert_eq!(take_token(&table, held, 0, RATE, BURST), Taken::Allowed);
    assert_eq!(take_token(&table, other, SECOND_MILLIS - 1, RATE, BURST), Taken::TableFull);
    assert_eq!(examined_count(&table), 0);
    assert_eq!(take_token(&table, other, SECOND_MILLIS, RATE, BURST), Taken::Allowed);
    assert_eq!(examined_count(&table), 1);
    assert_eq!(key_count(&table), 1);
    Ok(())
}


#[test]
fn a_touched_bucket_is_indexed_once_at_its_new_instant() -> TestResult {
    let table = new_bucket_table(1);
    let held = ip("192.0.2.1")?;
    let other = ip("192.0.2.2")?;
    assert_eq!(take_token(&table, held, 0, RATE, BURST), Taken::Allowed);
    assert_eq!(take_token(&table, held, 0, RATE, BURST), Taken::Allowed);
    assert_eq!(take_token(&table, other, SECOND_MILLIS, RATE, BURST), Taken::TableFull);
    assert_eq!(examined_count(&table), 0);
    assert_eq!(take_token(&table, other, SECOND_MILLIS * REFILL_SECONDS, RATE, BURST), Taken::Allowed);
    assert_eq!(examined_count(&table), 1);
    Ok(())
}


#[test]
fn a_raised_burst_reindexes_so_a_no_longer_full_bucket_is_held() -> TestResult {
    let table = new_bucket_table(1);
    let held = ip("192.0.2.1")?;
    let other = ip("192.0.2.2")?;
    assert_eq!(take_token(&table, held, 0, RATE, BURST), Taken::Allowed);
    let at = SECOND_MILLIS * REFILL_SECONDS;
    assert_eq!(take_token(&table, other, at, RATE, RAISED_BURST), Taken::TableFull);
    assert_eq!(examined_count(&table), 0);
    assert_eq!(key_count(&table), 1);
    Ok(())
}


#[test]
fn a_rate_raised_from_zero_frees_at_the_instant_the_base_code_would() -> TestResult {
    let table = new_bucket_table(1);
    let held = ip("192.0.2.1")?;
    let other = ip("192.0.2.2")?;
    assert_eq!(take_token(&table, held, 0, 0, BURST), Taken::Allowed);
    assert_eq!(take_token(&table, held, 0, 0, BURST), Taken::Allowed);
    assert_eq!(take_token(&table, other, 0, 0, BURST), Taken::TableFull);
    assert_eq!(
        take_token(&table, other, SECOND_MILLIS * REFILL_SECONDS - 1, RATE, BURST),
        Taken::TableFull
    );
    assert_eq!(take_token(&table, other, SECOND_MILLIS * REFILL_SECONDS, RATE, BURST), Taken::Allowed);
    Ok(())
}


#[test]
fn a_raised_rate_frees_at_the_new_instant() -> TestResult {
    let table = new_bucket_table(1);
    let held = ip("192.0.2.1")?;
    let other = ip("192.0.2.2")?;
    assert_eq!(take_token(&table, held, 0, RATE, BURST), Taken::Allowed);
    assert_eq!(take_token(&table, held, 0, RATE, BURST), Taken::Allowed);
    assert_eq!(take_token(&table, other, 1, RAISED_RATE, BURST), Taken::TableFull);
    assert_eq!(
        take_token(&table, other, REFILL_MILLIS_AT_RAISED_RATE, RAISED_RATE, BURST),
        Taken::Allowed
    );
    Ok(())
}


#[test]
fn a_lowered_burst_frees_a_bucket_that_is_now_full() -> TestResult {
    let table = new_bucket_table(1);
    let held = ip("192.0.2.1")?;
    let other = ip("192.0.2.2")?;
    assert_eq!(take_token(&table, held, 0, RATE, BURST), Taken::Allowed);
    assert_eq!(take_token(&table, other, 0, RATE, BURST), Taken::TableFull);
    assert_eq!(take_token(&table, other, 0, RATE, 1), Taken::Allowed);
    assert_eq!(examined_count(&table), 1);
    Ok(())
}


#[test]
fn a_prune_pops_at_most_the_cap_per_call() -> TestResult {
    let keys = PRUNE_CAP * CAP_MULTIPLE + 1;
    let table = new_bucket_table(keys);
    (0..keys).try_for_each(|i| -> TestResult {
        let key = IpAddr::from([FIRST_OCTET, 0, SECOND_OCTET_NET, u8::try_from(i)?]);
        assert_eq!(take_token(&table, key, 0, RATE, BURST), Taken::Allowed);
        Ok(())
    })?;
    let cap = u64::try_from(PRUNE_CAP)?;
    assert_eq!(take_token(&table, ip("198.51.100.1")?, SECOND_MILLIS, RATE, BURST), Taken::Allowed);
    assert_eq!(examined_count(&table), cap);
    assert_eq!(key_count(&table), keys - PRUNE_CAP + 1);
    Ok(())
}


#[test]
fn a_zero_rate_never_frees_an_empty_bucket() -> TestResult {
    let table = new_bucket_table(1);
    assert_eq!(take_token(&table, ip("192.0.2.1")?, 0, 0, 1), Taken::Allowed);
    let other = ip("192.0.2.2")?;
    assert_eq!(take_token(&table, other, u64::MAX, 0, 1), Taken::TableFull);
    assert_eq!(take_token(&table, other, u64::MAX, 0, 1), Taken::TableFull);
    assert_eq!(examined_count(&table), 0);
    Ok(())
}


#[test]
fn a_zero_burst_bucket_is_full_at_once() -> TestResult {
    let table = new_bucket_table(1);
    assert_eq!(
        take_token(&table, ip("192.0.2.1")?, 0, RATE, 0),
        Taken::Limited { retry_after_seconds: 1 }
    );
    assert_eq!(
        take_token(&table, ip("192.0.2.2")?, 0, RATE, 0),
        Taken::Limited { retry_after_seconds: 1 }
    );
    assert_eq!(examined_count(&table), 1);
    assert_eq!(key_count(&table), 1);
    Ok(())
}


#[test]
fn a_zero_rate_zero_burst_bucket_is_full_at_once() -> TestResult {
    let table = new_bucket_table(1);
    assert_eq!(take_token(&table, ip("192.0.2.1")?, 0, 0, 0), Taken::Limited { retry_after_seconds: 1 });
    assert_eq!(take_token(&table, ip("192.0.2.2")?, 0, 0, 0), Taken::Limited { retry_after_seconds: 1 });
    assert_eq!(examined_count(&table), 1);
    Ok(())
}


#[test]
fn a_backwards_clock_stalls_the_entries_in_the_future() -> TestResult {
    let table = new_bucket_table(1);
    let other = ip("192.0.2.2")?;
    assert_eq!(
        take_token(&table, ip("192.0.2.1")?, SECOND_MILLIS * REFILL_SECONDS, RATE, BURST),
        Taken::Allowed
    );
    assert_eq!(take_token(&table, other, 0, RATE, BURST), Taken::TableFull);
    assert_eq!(examined_count(&table), 0);
    assert_eq!(
        take_token(&table, other, SECOND_MILLIS * (REFILL_SECONDS + 1), RATE, BURST),
        Taken::Allowed
    );
    Ok(())
}
