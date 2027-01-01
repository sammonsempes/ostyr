use crate::common::types::TestResult;
use remote_desktop::admission::{gauges, new_pool, source_of, take_permit};
use remote_desktop::gate_model::PoolRefusal;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};


const FIRST: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);


const DOC_HIGH: u16 = 0x2001;


const DOC_LOW: u16 = 0xdb8;


const SECOND_ID: u16 = 2;


const TWO: usize = 2;


const FOUR: usize = 4;


const SECOND: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);


fn v6(last: u16, prefix_tail: u16) -> IpAddr {
    IpAddr::V6(Ipv6Addr::new(DOC_HIGH, DOC_LOW, 0, prefix_tail, 0, 0, 0, last))
}


#[test]
fn a_mapped_ipv4_address_counts_as_ipv4_and_ipv6_counts_per_slash_64() -> TestResult {
    let mapped = IpAddr::V6(FIRST.to_ipv6_mapped());
    assert_eq!(source_of(mapped), IpAddr::V4(FIRST));
    assert_eq!(source_of(v6(1, 0)), source_of(v6(SECOND_ID, 0)));
    assert_ne!(source_of(v6(1, 0)), source_of(v6(1, 1)));
    Ok(())
}


#[test]
fn the_total_and_the_source_caps_refuse_and_a_drop_releases() -> TestResult {
    let pool = new_pool(TWO, 1);
    let first = take_permit(&pool, IpAddr::V4(FIRST))?;
    assert_eq!(take_permit(&pool, IpAddr::V6(FIRST.to_ipv6_mapped())).err(), Some(PoolRefusal::Source));
    let second = take_permit(&pool, IpAddr::V4(SECOND))?;
    assert_eq!(take_permit(&pool, v6(1, 0)).err(), Some(PoolRefusal::Total));
    assert_eq!(gauges(&pool), (TWO, TWO));
    drop(first);
    assert_eq!(gauges(&pool), (1, 1));
    let again = take_permit(&pool, IpAddr::V4(FIRST))?;
    drop(second);
    drop(again);
    assert_eq!(gauges(&pool), (0, 0));
    Ok(())
}


#[test]
fn a_source_holding_two_slots_keeps_its_entry_until_the_last_drop() -> TestResult {
    let pool = new_pool(FOUR, TWO);
    let first = take_permit(&pool, IpAddr::V4(FIRST))?;
    let second = take_permit(&pool, IpAddr::V4(FIRST))?;
    drop(first);
    assert_eq!(gauges(&pool), (1, 1));
    drop(second);
    assert_eq!(gauges(&pool), (0, 0));
    Ok(())
}
