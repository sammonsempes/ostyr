use agent_enrol::admission::{admit_claim, count_refusal, new_admission, warn_due, Busy};
use agent_enrol::limits::ENROL_DB_PERMITS;
use std::error::Error;
use std::net::IpAddr;


const FIRST: &str = "203.0.113.1";


const SECOND: &str = "203.0.113.2";


const SAME_SLASH_64_A: &str = "2001:db8:1:2::1";


const SAME_SLASH_64_B: &str = "2001:db8:1:2:ffff::9";


const OTHER_SLASH_64: &str = "2001:db8:1:3::1";


const MAPPED: &str = "::ffff:203.0.113.1";


const EXPECTED_PERMITS: usize = 8;


const FEW_PERMITS: usize = 2;


const WARN_COUNTS: [u64; 5] = [1, 2, 4, 8, 1_024];


const QUIET_COUNTS: [u64; 4] = [3, 5, 6, 1_023];


fn ip(text: &str) -> Result<IpAddr, Box<dyn Error>> {
    Ok(text.parse()?)
}


#[test]
fn a_second_claim_from_one_source_is_refused_until_the_first_ends() -> Result<(), Box<dyn Error>> {
    let admission = new_admission(ENROL_DB_PERMITS);
    let slot = admit_claim(&admission, ip(FIRST)?).map_err(|_| "first refused")?;
    assert_eq!(admit_claim(&admission, ip(FIRST)?).err(), Some(Busy::Source));
    assert_eq!(admit_claim(&admission, ip(MAPPED)?).err(), Some(Busy::Source));
    assert!(admit_claim(&admission, ip(SECOND)?).is_ok());
    drop(slot);
    assert!(admit_claim(&admission, ip(FIRST)?).is_ok());
    Ok(())
}


#[test]
fn an_ipv6_slash_64_is_one_source() -> Result<(), Box<dyn Error>> {
    let admission = new_admission(ENROL_DB_PERMITS);
    let _slot = admit_claim(&admission, ip(SAME_SLASH_64_A)?).map_err(|_| "first refused")?;
    assert_eq!(admit_claim(&admission, ip(SAME_SLASH_64_B)?).err(), Some(Busy::Source));
    assert!(admit_claim(&admission, ip(OTHER_SLASH_64)?).is_ok());
    Ok(())
}


#[test]
fn the_global_cap_refuses_and_frees_the_source_it_reserved() -> Result<(), Box<dyn Error>> {
    let admission = new_admission(FEW_PERMITS);
    let first = admit_claim(&admission, ip(FIRST)?).map_err(|_| "first refused")?;
    let _second = admit_claim(&admission, ip(SECOND)?).map_err(|_| "second refused")?;
    let third = ip("203.0.113.3")?;
    assert_eq!(admit_claim(&admission, third).err(), Some(Busy::Database));
    assert_eq!(admit_claim(&admission, third).err(), Some(Busy::Database));
    drop(first);
    assert!(admit_claim(&admission, third).is_ok());
    Ok(())
}


#[test]
fn the_default_permit_count_is_eight() -> Result<(), Box<dyn Error>> {
    assert_eq!(ENROL_DB_PERMITS, EXPECTED_PERMITS);
    let admission = new_admission(ENROL_DB_PERMITS);
    let slots = (1..=ENROL_DB_PERMITS)
        .map(|index| admit_claim(&admission, ip(&format!("198.51.100.{index}"))?).map_err(|_| "refused".into()))
        .collect::<Result<Vec<_>, Box<dyn Error>>>()?;
    assert_eq!(slots.len(), ENROL_DB_PERMITS);
    assert_eq!(admit_claim(&admission, ip("198.51.100.200")?).err(), Some(Busy::Database));
    Ok(())
}


#[test]
fn refusals_are_counted_and_warned_at_powers_of_two() -> Result<(), Box<dyn Error>> {
    assert!(WARN_COUNTS.iter().all(|count| warn_due(*count)));
    assert!(QUIET_COUNTS.iter().all(|count| !warn_due(*count)));
    let mut counter = u64::MAX;
    count_refusal(&mut counter, "test");
    assert_eq!(counter, u64::MAX);
    let mut small = 0;
    count_refusal(&mut small, "test");
    assert_eq!(small, 1);
    let admission = new_admission(1);
    let _slot = admit_claim(&admission, ip(FIRST)?).map_err(|_| "refused")?;
    assert!(admit_claim(&admission, ip(FIRST)?).is_err());
    assert!(admit_claim(&admission, ip(SECOND)?).is_err());
    let state = admission.state.lock().map_err(|_| "poisoned")?;
    assert_eq!((state.refused_source, state.refused_database), (1, 1));
    Ok(())
}
