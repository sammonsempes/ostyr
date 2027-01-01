use core_api::middleware::rate_key;
use passkey_enrol::limits::{
    DIGEST_BYTES, ENROL_DB_PERMITS, ENROL_FINISH_MAX, ENROL_FINISH_PER_SOURCE, ENROL_PENDING_MAX, ENROL_PENDING_PER_TENANT, ENROL_STARTS_PER_SOURCE,
};
use passkey_enrol::registry::{
    admit_claim, attach, confirm, new_admission, pending, remove, reserve, warn_due, Busy, Ceremony, Refusal, Registry, Reservation,
};
use passkey_enrol::registry::{admit_finish, new_finish_admission, take_ceremony, Admission, ClaimSlot, FinishAdmission, FinishBusy};
use passkey_enrol::store::Claim;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};


const HOLD: Duration = Duration::from_secs(HOLD_SECONDS);


const BASE: u32 = 0x0a00_0000;


const FAR: usize = 900;


const THREE: u64 = 3;


const TWICE: u64 = 2;


const OTHER: usize = 2;


const HOLD_SECONDS: u64 = 300;


const FOUR_WARNS: [u64; 4] = [1, 2, 4, 8];


const WARN_RANGE_END: u64 = 9;


fn ip(last: usize) -> IpAddr {
    IpAddr::V4(Ipv4Addr::from(u32::try_from(last).map_or(BASE, |offset| BASE + offset)))
}


fn fill(registry: &Registry, now: Instant, count: usize, tenant_of: impl Fn(usize) -> String) -> Vec<Reservation> {
    (0..count)
        .filter_map(|i| reserve(registry, now, ip(i + FAR), &tenant_of(i), HOLD).ok())
        .collect()
}


fn locked_finish(admission: &FinishAdmission) -> std::sync::MutexGuard<'_, passkey_enrol::registry::FinishState> {
    admission.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}


const THREE_ENTRIES: usize = 3;


const DOC_PREFIX: u16 = 0x2001;


const DOC_NET: u16 = 0xdb8;


const FAR_HOST: u16 = 999;


#[test]
fn a_ceremony_is_taken_once_by_its_id_and_an_expired_or_unknown_id_gives_nothing() -> Result<(), String> {
    let registry = Registry::default();
    let now = Instant::now();
    let held = reserve(&registry, now, ip(1), "t1", HOLD).map_err(|refusal| format!("{refusal:?}"))?;
    attach(&held, ceremony("first"));
    confirm(held);
    let late = reserve(&registry, now, ip(OTHER), "t1", HOLD).map_err(|refusal| format!("{refusal:?}"))?;
    attach(&late, ceremony("late"));
    confirm(late);
    let bare = reserve(&registry, now, ip(FAR), "t1", HOLD).map_err(|refusal| format!("{refusal:?}"))?;
    confirm(bare);
    assert!(take_ceremony(&registry, now, "unknown").is_none());
    assert_eq!(pending(&registry, now), THREE_ENTRIES);
    assert!(take_ceremony(&registry, now + HOLD + HOLD, "late").is_none());
    assert_eq!(pending(&registry, now), OTHER);
    assert_eq!(
        take_ceremony(&registry, now, "first").map(|taken| taken.ceremony_id),
        Some("first".to_owned())
    );
    assert!(take_ceremony(&registry, now, "first").is_none());
    assert_eq!(pending(&registry, now), 1);
    Ok(())
}


#[test]
fn the_finish_admission_caps_a_folded_source_then_the_global_permits() -> Result<(), String> {
    let admission = new_finish_admission(ENROL_FINISH_MAX);
    let first = admit_finish(&admission, ip(1)).map_err(|busy| format!("{busy:?}"))?;
    let second = admit_finish(&admission, ip(1)).map_err(|busy| format!("{busy:?}"))?;
    assert_eq!(admit_finish(&admission, ip(1)).err(), Some(FinishBusy::Source));
    assert_eq!(locked_finish(&admission).refused_source, 1);
    let mapped = IpAddr::V6(Ipv4Addr::from(BASE + 1).to_ipv6_mapped());
    assert_eq!(admit_finish(&admission, mapped).err(), Some(FinishBusy::Source));
    let other = admit_finish(&admission, ip(OTHER)).map_err(|busy| format!("{busy:?}"))?;
    drop(first);
    let again = admit_finish(&admission, ip(1)).map_err(|busy| format!("{busy:?}"))?;
    drop((second, other, again));
    assert!(locked_finish(&admission).per_source.is_empty());
    let one_prefix = |last: u16| IpAddr::V6(Ipv6Addr::new(DOC_PREFIX, DOC_NET, 0, 0, 0, 0, 0, last));
    let held: Vec<_> = (0..ENROL_FINISH_PER_SOURCE)
        .map(|i| admit_finish(&admission, one_prefix(u16::try_from(i).unwrap_or(0))))
        .collect();
    assert!(held.iter().all(Result::is_ok));
    assert_eq!(admit_finish(&admission, one_prefix(FAR_HOST)).err(), Some(FinishBusy::Source));
    drop(held);
    let small = new_finish_admission(1);
    let only = admit_finish(&small, ip(1)).map_err(|busy| format!("{busy:?}"))?;
    assert_eq!(admit_finish(&small, ip(OTHER)).err(), Some(FinishBusy::Global));
    assert_eq!(locked_finish(&small).refused_global, 1);
    drop(only);
    assert!(admit_finish(&small, ip(OTHER)).is_ok());
    Ok(())
}


#[test]
fn source_cap_refuses_the_fifth_and_other_sources_pass() -> Result<(), String> {
    let registry = Registry::default();
    let now = Instant::now();
    let held: Vec<_> = (0..ENROL_STARTS_PER_SOURCE)
        .filter_map(|_| reserve(&registry, now, ip(1), "t1", HOLD).ok())
        .collect();
    assert_eq!(held.len(), ENROL_STARTS_PER_SOURCE);
    assert_eq!(reserve(&registry, now, ip(1), "t1", HOLD).err(), Some(Refusal::Source));
    assert!(reserve(&registry, now, ip(OTHER), "t1", HOLD).is_ok());
    Ok(())
}


#[test]
fn tenant_cap_refuses_across_sources() -> Result<(), String> {
    let registry = Registry::default();
    let now = Instant::now();
    let held = fill(&registry, now, ENROL_PENDING_PER_TENANT, |_| "t1".to_owned());
    assert_eq!(held.len(), ENROL_PENDING_PER_TENANT);
    assert_eq!(reserve(&registry, now, ip(FAR), "t1", HOLD).err(), Some(Refusal::Tenant));
    assert!(reserve(&registry, now, ip(FAR), "t2", HOLD).is_ok());
    let state = registry.state.lock().map_err(|_| "lock".to_owned())?;
    assert_eq!((state.refused.tenant, state.refused.source, state.refused.global), (1, 0, 0));
    Ok(())
}


#[test]
fn global_cap_refuses_across_tenants() -> Result<(), String> {
    let registry = Registry::default();
    let now = Instant::now();
    let held = fill(&registry, now, ENROL_PENDING_MAX, |i| format!("t{i}"));
    assert_eq!(held.len(), ENROL_PENDING_MAX);
    assert_eq!(reserve(&registry, now, ip(FAR), "other", HOLD).err(), Some(Refusal::Global));
    Ok(())
}


#[test]
fn expired_entries_are_not_counted() -> Result<(), String> {
    let registry = Registry::default();
    let now = Instant::now();
    let held: Vec<_> = (0..ENROL_STARTS_PER_SOURCE)
        .map(|_| reserve(&registry, now, ip(1), "t1", HOLD).map(confirm))
        .collect();
    assert!(held.iter().all(Result::is_ok));
    assert_eq!(reserve(&registry, now, ip(1), "t1", HOLD).err(), Some(Refusal::Source));
    let later = now + HOLD;
    assert_eq!(pending(&registry, later), 0);
    assert_eq!(pending(&registry, now), ENROL_STARTS_PER_SOURCE);
    assert!(reserve(&registry, later, ip(1), "t1", HOLD).is_ok());
    Ok(())
}


#[test]
fn dropped_reservation_is_released_and_confirmed_one_is_kept() -> Result<(), String> {
    let registry = Registry::default();
    let now = Instant::now();
    let first = reserve(&registry, now, ip(1), "t1", HOLD).map_err(|_| "first".to_owned())?;
    assert_eq!(pending(&registry, now), 1);
    drop(first);
    assert_eq!(pending(&registry, now), 0);
    let second = reserve(&registry, now, ip(1), "t1", HOLD).map_err(|_| "second".to_owned())?;
    let id = confirm(second);
    assert_eq!(pending(&registry, now), 1);
    assert!(remove(&registry, id));
    assert!(!remove(&registry, id));
    assert_eq!(pending(&registry, now), 0);
    Ok(())
}


#[test]
fn drop_releases_only_its_own_slot() -> Result<(), String> {
    let registry = Registry::default();
    let now = Instant::now();
    let first = reserve(&registry, now, ip(1), "t1", HOLD).map_err(|_| "first".to_owned())?;
    let second = reserve(&registry, now, ip(OTHER), "t1", HOLD).map_err(|_| "second".to_owned())?;
    drop(first);
    assert_eq!(pending(&registry, now), 1);
    drop(second);
    assert_eq!(pending(&registry, now), 0);
    Ok(())
}


#[test]
fn refusals_are_counted_per_cap() -> Result<(), String> {
    let registry = Registry::default();
    let now = Instant::now();
    let held = fill(&registry, now, ENROL_PENDING_MAX, |i| format!("t{i}"));
    assert_eq!(held.len(), ENROL_PENDING_MAX);
    let refused = (0..THREE).filter(|_| reserve(&registry, now, ip(FAR), "other", HOLD).is_err()).count();
    assert_eq!(u64::try_from(refused), Ok(THREE));
    let state = registry.state.lock().map_err(|_| "lock".to_owned())?;
    assert_eq!(state.refused.global, THREE);
    Ok(())
}


#[test]
fn per_cap_counters_move_independently() -> Result<(), String> {
    let registry = Registry::default();
    let now = Instant::now();
    let held: Vec<_> = (0..ENROL_STARTS_PER_SOURCE)
        .filter_map(|_| reserve(&registry, now, ip(1), "t1", HOLD).ok())
        .collect();
    assert_eq!(held.len(), ENROL_STARTS_PER_SOURCE);
    assert!(reserve(&registry, now, ip(1), "t1", HOLD).is_err());
    let others = fill(&registry, now, ENROL_PENDING_PER_TENANT, |_| "t1".to_owned());
    assert!(!others.is_empty());
    let state = registry.state.lock().map_err(|_| "lock".to_owned())?;
    assert_eq!(state.refused.source, 1);
    Ok(())
}


#[test]
fn warns_at_powers_of_two_only() -> Result<(), String> {
    let due: Vec<u64> = (1..=WARN_RANGE_END).filter(|count| warn_due(*count)).collect();
    assert_eq!(due, FOUR_WARNS.to_vec());
    assert!(!warn_due(0));
    Ok(())
}


#[test]
fn claim_admission_is_one_per_source_and_released_on_drop() -> Result<(), String> {
    let admission = new_admission(ENROL_DB_PERMITS);
    let slot = admit_claim(&admission, ip(1)).map_err(|_| "first".to_owned())?;
    assert_eq!(admit_claim(&admission, ip(1)).err(), Some(Busy::Source));
    assert!(admit_claim(&admission, ip(OTHER)).is_ok());
    drop(slot);
    assert!(admit_claim(&admission, ip(1)).is_ok());
    Ok(())
}


#[test]
fn claim_admission_refuses_past_the_permits_and_frees_the_source() -> Result<(), String> {
    let admission = new_admission(ENROL_DB_PERMITS);
    let slots: Vec<_> = (0..ENROL_DB_PERMITS).filter_map(|i| admit_claim(&admission, ip(i)).ok()).collect();
    assert_eq!(slots.len(), ENROL_DB_PERMITS);
    assert_eq!(admit_claim(&admission, ip(FAR)).err(), Some(Busy::Database));
    {
        let state = admission.state.lock().map_err(|_| "lock".to_owned())?;
        assert!(!state.in_flight.contains(&ip(FAR)));
        assert_eq!(state.refused_database, 1);
    }
    drop(slots);
    assert!(admit_claim(&admission, ip(FAR)).is_ok());
    assert_eq!(admission.permits.available_permits(), ENROL_DB_PERMITS);
    Ok(())
}


#[test]
fn source_refusals_are_counted() -> Result<(), String> {
    let admission = new_admission(ENROL_DB_PERMITS);
    let slot = admit_claim(&admission, ip(1)).map_err(|_| "first".to_owned())?;
    assert!(admit_claim(&admission, ip(1)).is_err());
    assert!(admit_claim(&admission, ip(1)).is_err());
    let state = admission.state.lock().map_err(|_| "lock".to_owned())?;
    assert_eq!(state.refused_source, TWICE);
    drop(state);
    drop(slot);
    assert_eq!(admission.permits.available_permits(), ENROL_DB_PERMITS);
    Ok(())
}


const V6_PREFIX: u128 = 0x2001_0db8_0000_0001_0000_0000_0000_0000;


const MAPPED: u32 = 0xc000_0207;


fn v6(low: usize) -> IpAddr {
    IpAddr::V6(Ipv6Addr::from(u128::try_from(low).map_or(V6_PREFIX, |offset| V6_PREFIX + offset)))
}


fn mapped() -> IpAddr {
    IpAddr::V6(Ipv4Addr::from(MAPPED).to_ipv6_mapped())
}


#[test]
fn one_ipv6_prefix_shares_the_source_cap() -> Result<(), String> {
    let registry = Registry::default();
    let now = Instant::now();
    let held: Vec<_> = (0..ENROL_STARTS_PER_SOURCE)
        .filter_map(|i| reserve(&registry, now, v6(i), "t1", HOLD).ok())
        .collect();
    assert_eq!(held.len(), ENROL_STARTS_PER_SOURCE);
    assert_eq!(reserve(&registry, now, v6(FAR), "t1", HOLD).err(), Some(Refusal::Source));
    Ok(())
}


#[test]
fn a_mapped_address_is_its_ipv4_source() -> Result<(), String> {
    let registry = Registry::default();
    let now = Instant::now();
    let plain = IpAddr::V4(Ipv4Addr::from(MAPPED));
    let held: Vec<_> = (0..ENROL_STARTS_PER_SOURCE)
        .filter_map(|_| reserve(&registry, now, plain, "t1", HOLD).ok())
        .collect();
    assert_eq!(held.len(), ENROL_STARTS_PER_SOURCE);
    assert_eq!(reserve(&registry, now, mapped(), "t1", HOLD).err(), Some(Refusal::Source));
    Ok(())
}


#[test]
fn one_ipv6_prefix_has_one_claim_in_flight() -> Result<(), String> {
    let admission = new_admission(ENROL_DB_PERMITS);
    let slot = admit_claim(&admission, v6(1)).map_err(|_| "first".to_owned())?;
    assert_eq!(admit_claim(&admission, v6(FAR)).err(), Some(Busy::Source));
    drop(slot);
    assert!(admit_claim(&admission, v6(FAR)).is_ok());
    Ok(())
}


#[test]
fn a_mapped_address_shares_the_claim_slot_of_its_ipv4() -> Result<(), String> {
    let admission = new_admission(ENROL_DB_PERMITS);
    let slot = admit_claim(&admission, IpAddr::V4(Ipv4Addr::from(MAPPED))).map_err(|_| "first".to_owned())?;
    assert_eq!(admit_claim(&admission, mapped()).err(), Some(Busy::Source));
    drop(slot);
    Ok(())
}


fn held_slots(admission: &Admission) -> Vec<ClaimSlot> {
    (0..ENROL_DB_PERMITS).filter_map(|i| admit_claim(admission, ip(i)).ok()).collect()
}


#[test]
fn a_database_refusal_frees_the_folded_ipv6_prefix() -> Result<(), String> {
    let admission = new_admission(ENROL_DB_PERMITS);
    let mut slots = held_slots(&admission);
    assert_eq!(slots.len(), ENROL_DB_PERMITS);
    assert_eq!(admit_claim(&admission, v6(FAR)).err(), Some(Busy::Database));
    {
        let state = admission.state.lock().map_err(|_| "lock".to_owned())?;
        assert!(!state.in_flight.contains(&rate_key(v6(FAR))));
    }
    slots.pop();
    assert!(admit_claim(&admission, v6(1)).is_ok());
    Ok(())
}


#[test]
fn a_database_refusal_frees_the_ipv4_behind_a_mapped_address() -> Result<(), String> {
    let admission = new_admission(ENROL_DB_PERMITS);
    let mut slots = held_slots(&admission);
    assert_eq!(admit_claim(&admission, mapped()).err(), Some(Busy::Database));
    {
        let state = admission.state.lock().map_err(|_| "lock".to_owned())?;
        assert!(!state.in_flight.contains(&IpAddr::V4(Ipv4Addr::from(MAPPED))));
    }
    slots.pop();
    assert!(admit_claim(&admission, IpAddr::V4(Ipv4Addr::from(MAPPED))).is_ok());
    Ok(())
}


#[test]
fn a_ceremony_is_attached_to_its_reserved_entry_and_a_pruned_entry_takes_nothing() -> Result<(), String> {
    let registry = Registry::default();
    let now = Instant::now();
    let reservation = reserve(&registry, now, ip(1), "t1", HOLD).map_err(|refusal| format!("{refusal:?}"))?;
    attach(&reservation, ceremony("first"));
    let kept = |held: &Registry| {
        let state = held.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        state
            .entries
            .iter()
            .filter_map(|entry| entry.ceremony.as_ref().map(|found| found.ceremony_id.clone()))
            .collect::<Vec<_>>()
    };
    assert_eq!(kept(&registry), vec!["first".to_owned()]);
    assert!(remove(&registry, confirm(reservation)));
    let lost = reserve(&registry, now, ip(1), "t1", HOLD).map_err(|refusal| format!("{refusal:?}"))?;
    assert!(remove(&registry, lost.id));
    attach(&lost, ceremony("second"));
    assert!(kept(&registry).is_empty());
    Ok(())
}


fn ceremony(id: &str) -> Ceremony {
    Ceremony {
        ceremony_id: id.to_owned(),
        claim: Claim {
            tenant: "t1".to_owned(),
            user_id: "1".to_owned(),
            digest: secrecy::SecretBox::new(Box::new([0; DIGEST_BYTES])),
            generation: 1,
        },
        passkey_id: "2".to_owned(),
        challenge: "c".to_owned(),
        rp_id: "r".to_owned(),
        rp_origin: "o".to_owned(),
        organisation_id: "3".to_owned(),
    }
}
