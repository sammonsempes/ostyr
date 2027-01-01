use crate::TestResult;
use admission::cap::{held_counts, new_gate, take_permit};
use admission::model::Refusal;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;


const TOTAL: usize = 3;


const PER_SOURCE: usize = 2;


fn ip(text: &str) -> Result<IpAddr, std::net::AddrParseError> {
    text.parse()
}


#[test]
fn both_caps_hold_and_a_drop_frees_the_slot() -> TestResult {
    let gate = new_gate(Arc::new(|_| {}));
    let first = take_permit(&gate, ip("192.0.2.1")?, TOTAL, PER_SOURCE)?;
    let second = take_permit(&gate, ip("192.0.2.1")?, TOTAL, PER_SOURCE)?;
    assert_eq!(take_permit(&gate, ip("192.0.2.1")?, TOTAL, PER_SOURCE).err(), Some(Refusal::Source));
    let other = take_permit(&gate, ip("192.0.2.2")?, TOTAL, PER_SOURCE)?;
    assert_eq!(take_permit(&gate, ip("192.0.2.3")?, TOTAL, PER_SOURCE).err(), Some(Refusal::Total));
    assert_eq!(held_counts(&gate), (TOTAL, PER_SOURCE));
    drop(first);
    assert_eq!(held_counts(&gate), (PER_SOURCE, PER_SOURCE));
    drop(second);
    assert_eq!(held_counts(&gate), (1, 1));
    drop(other);
    assert_eq!(held_counts(&gate), (0, 0));
    Ok(())
}


#[test]
fn a_mapped_address_counts_with_its_ipv4_source() -> TestResult {
    let gate = new_gate(Arc::new(|_| {}));
    let direct = take_permit(&gate, ip("192.0.2.9")?, TOTAL, 1)?;
    assert_eq!(take_permit(&gate, ip("::ffff:192.0.2.9")?, TOTAL, 1).err(), Some(Refusal::Source));
    drop(direct);
    Ok(())
}


#[test]
fn one_slash_64_shares_one_source_cap() -> TestResult {
    let gate = new_gate(Arc::new(|_| {}));
    let first = take_permit(&gate, ip("2001:db8:0:1::1")?, TOTAL, 1)?;
    assert_eq!(take_permit(&gate, ip("2001:db8:0:1::2")?, TOTAL, 1).err(), Some(Refusal::Source));
    drop(first);
    Ok(())
}


#[test]
fn a_lowered_cap_refuses_new_holders_and_keeps_live_ones() -> TestResult {
    let gate = new_gate(Arc::new(|_| {}));
    let live = take_permit(&gate, ip("192.0.2.1")?, TOTAL, PER_SOURCE)?;
    let also = take_permit(&gate, ip("192.0.2.2")?, TOTAL, PER_SOURCE)?;
    assert_eq!(take_permit(&gate, ip("192.0.2.3")?, 1, 1).err(), Some(Refusal::Total));
    assert_eq!(held_counts(&gate), (PER_SOURCE, PER_SOURCE));
    drop((live, also));
    Ok(())
}


#[test]
fn the_notification_carries_the_total_on_take_and_release() -> TestResult {
    let seen = Arc::new(AtomicUsize::new(usize::MAX));
    let sink = Arc::clone(&seen);
    let gate = new_gate(Arc::new(move |total| sink.store(total, Ordering::SeqCst)));
    let permit = take_permit(&gate, ip("192.0.2.1")?, TOTAL, PER_SOURCE)?;
    assert_eq!(seen.load(Ordering::SeqCst), 1);
    drop(permit);
    assert_eq!(seen.load(Ordering::SeqCst), 0);
    Ok(())
}


#[test]
fn a_refusal_names_its_cap() -> TestResult {
    assert_eq!(Refusal::Total.to_string(), "the total connection cap is reached");
    assert_eq!(Refusal::Source.to_string(), "the per-source connection cap is reached");
    Ok(())
}
