use crate::TestResult;
use admission::bucket::{key_count, new_bucket_table, take_token};
use admission::model::Taken;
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
