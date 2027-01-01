use crate::types::TestResult;
use alerts::store::{ALERT_CAP_WINDOW_SECONDS, MAX_NEW_ALERTS_PER_RULE_WINDOW};
use site_collector::canary_dedupe::{admit, canary_key, prune};
use site_collector::canary_model::{
    Admit, CanaryKey, CanaryOrigin, CanaryRecord, DedupeTable, KeyState, CANARY_DEDUPE_MS, CANARY_MAX_EVENTS_PER_WINDOW, CANARY_MAX_SOURCES,
    CANARY_SUMMARY_MS,
};
use std::net::{IpAddr, Ipv4Addr};


const MILLIS_PER_SECOND: u64 = 1_000;


const PEER_PORT: u16 = 40_000;


const LOGTYPE: u32 = 4_002;


const STORM: u64 = 1_000;


const STORM_STEP_MS: u64 = 60;


const HUNDRED_PEERS: u32 = 100;


const MANY_PEERS: u32 = 5_000;


const START_MS: u64 = 500_000;


const FIRST_PEER: u32 = 0x0a00_0001;


fn peer(index: u32) -> IpAddr {
    Ipv4Addr::from(FIRST_PEER + index).into()
}


fn record(source: IpAddr, service: &'static str, username: Option<&str>, credential: Option<&str>) -> CanaryRecord {
    CanaryRecord {
        source,
        source_port: PEER_PORT,
        destination_port: PEER_PORT,
        logtype: LOGTYPE,
        service,
        username: username.map(str::to_owned),
        credential: credential.map(str::to_owned),
        detail: None,
    }
}


fn login_key(index: u32) -> CanaryKey {
    canary_key(&record(peer(index), "ssh", Some("u"), Some("p")))
}


fn full_table(seen_ms: u64) -> DedupeTable {
    let state = KeyState {
        emitted_ms: seen_ms,
        seen_ms,
        repeats: 1,
    };
    DedupeTable {
        keys: (0..MANY_PEERS).take(CANARY_MAX_SOURCES).map(|index| (login_key(index), state)).collect(),
        ..DedupeTable::default()
    }
}


#[test]
fn a_key_is_the_peer_and_whether_it_gave_credentials_and_the_service_alone_over_udp() -> TestResult {
    let source = CanaryOrigin::Source(peer(0));
    let cases = [
        (record(peer(0), "ssh", None, None), source, false),
        (record(peer(0), "telnet", None, None), source, false),
        (record(peer(0), "ssh", Some("u"), None), source, true),
        (record(peer(0), "redis", None, Some("p")), source, true),
        (record(peer(0), "other", None, None), source, false),
        (record(peer(0), "snmp", None, Some("public")), CanaryOrigin::Service("snmp"), true),
        (record(peer(1), "snmp", None, None), CanaryOrigin::Service("snmp"), false),
    ];
    cases
        .into_iter()
        .for_each(|(hit, origin, credentials)| assert_eq!(canary_key(&hit), CanaryKey { origin, credentials }));
    Ok(())
}


#[test]
fn a_storm_from_one_peer_is_one_event_and_the_next_window_carries_the_count() -> TestResult {
    let mut table = DedupeTable::default();
    let admitted = (0..STORM)
        .map(|index| admit(&mut table, login_key(0), START_MS + (index * STORM_STEP_MS).min(CANARY_DEDUPE_MS - 1)))
        .collect::<Vec<_>>();
    assert_eq!(admitted.first(), Some(&Admit::Emit { repeats: 0 }));
    assert!(admitted.iter().skip(1).all(|verdict| *verdict == Admit::Fold));
    let after = START_MS + CANARY_DEDUPE_MS;
    prune(&mut table, after);
    assert_eq!(admit(&mut table, login_key(0), after), Admit::Emit { repeats: STORM - 1 });
    assert_eq!(admit(&mut table, login_key(0), after), Admit::Fold);
    let later = after + CANARY_DEDUPE_MS;
    assert_eq!(admit(&mut table, login_key(0), later), Admit::Emit { repeats: 1 });
    Ok(())
}


#[test]
fn a_bare_connection_never_hides_the_login_that_follows() -> TestResult {
    let mut table = DedupeTable::default();
    let bare = canary_key(&record(peer(0), "ssh", None, None));
    assert_eq!(admit(&mut table, bare, START_MS), Admit::Emit { repeats: 0 });
    assert_eq!(admit(&mut table, login_key(0), START_MS), Admit::Emit { repeats: 0 });
    assert_eq!(admit(&mut table, bare, START_MS), Admit::Fold);
    assert_eq!(admit(&mut table, login_key(0), START_MS), Admit::Fold);
    Ok(())
}


#[test]
fn a_window_gives_its_events_then_counts_and_the_next_one_starts_over() -> TestResult {
    let mut table = DedupeTable::default();
    let mut emitted_at = |now_ms: u64| {
        (0..HUNDRED_PEERS)
            .filter(|index| admit(&mut table, login_key(*index), now_ms) != Admit::Capped)
            .count() as u64
    };
    assert_eq!(emitted_at(START_MS), CANARY_MAX_EVENTS_PER_WINDOW);
    assert_eq!(emitted_at(START_MS + CANARY_DEDUPE_MS), CANARY_MAX_EVENTS_PER_WINDOW);
    let last = START_MS + CANARY_DEDUPE_MS + CANARY_DEDUPE_MS - 1;
    assert_eq!(admit(&mut table, login_key(HUNDRED_PEERS), last), Admit::Capped);
    assert_eq!(admit(&mut table, login_key(HUNDRED_PEERS), last + 1), Admit::Emit { repeats: 0 });
    Ok(())
}


#[test]
fn a_capped_hit_does_not_forget_what_its_key_has_folded() -> TestResult {
    let mut table = DedupeTable::default();
    assert_eq!(admit(&mut table, login_key(0), 0), Admit::Emit { repeats: 0 });
    assert_eq!(admit(&mut table, login_key(0), CANARY_DEDUPE_MS - 1), Admit::Fold);
    table.window_ms = CANARY_DEDUPE_MS;
    table.emitted = CANARY_MAX_EVENTS_PER_WINDOW;
    assert_eq!(admit(&mut table, login_key(0), CANARY_DEDUPE_MS), Admit::Capped);
    assert_eq!(
        admit(&mut table, login_key(0), CANARY_DEDUPE_MS + CANARY_DEDUPE_MS),
        Admit::Emit { repeats: 1 }
    );
    Ok(())
}


#[test]
fn a_full_table_still_gives_an_event_for_a_new_peer_and_never_grows() -> TestResult {
    let mut table = full_table(START_MS);
    assert_eq!(table.keys.len(), CANARY_MAX_SOURCES);
    let stranger = login_key(MANY_PEERS);
    assert_eq!(admit(&mut table, stranger, START_MS), Admit::Emit { repeats: 0 });
    assert_eq!(admit(&mut table, stranger, START_MS), Admit::Emit { repeats: 0 });
    assert_eq!(table.keys.len(), CANARY_MAX_SOURCES);
    assert_eq!(admit(&mut table, login_key(0), START_MS + CANARY_DEDUPE_MS), Admit::Emit { repeats: 1 });
    assert_eq!(table.keys.len(), CANARY_MAX_SOURCES);
    Ok(())
}


#[test]
fn a_key_is_forgotten_once_it_was_not_seen_for_a_window() -> TestResult {
    let mut table = full_table(START_MS);
    prune(&mut table, START_MS + CANARY_DEDUPE_MS - 1);
    assert_eq!(table.keys.len(), CANARY_MAX_SOURCES);
    assert_eq!(admit(&mut table, login_key(0), START_MS + CANARY_DEDUPE_MS - 1), Admit::Fold);
    prune(&mut table, START_MS + CANARY_DEDUPE_MS);
    assert_eq!(table.keys.keys().copied().collect::<Vec<_>>(), vec![login_key(0)]);
    Ok(())
}


#[test]
fn a_clock_that_steps_back_repeats_no_event_and_the_count_of_repeats_saturates() -> TestResult {
    let mut table = DedupeTable::default();
    assert_eq!(admit(&mut table, login_key(0), START_MS), Admit::Emit { repeats: 0 });
    prune(&mut table, 0);
    assert_eq!(admit(&mut table, login_key(0), 0), Admit::Fold);
    let state = table.keys.get_mut(&login_key(0)).ok_or("no key")?;
    assert_eq!((state.emitted_ms, state.seen_ms, state.repeats), (START_MS, START_MS, 1));
    state.repeats = u64::MAX;
    assert_eq!(admit(&mut table, login_key(0), START_MS), Admit::Fold);
    assert_eq!(
        admit(&mut table, login_key(0), START_MS + CANARY_DEDUPE_MS),
        Admit::Emit { repeats: u64::MAX }
    );
    Ok(())
}


#[test]
fn an_hour_of_full_windows_stays_under_the_alerts_one_rule_may_raise() -> TestResult {
    let hour = ALERT_CAP_WINDOW_SECONDS * MILLIS_PER_SECOND;
    let hits = (hour / CANARY_DEDUPE_MS + 1) * CANARY_MAX_EVENTS_PER_WINDOW;
    let summaries = hour / CANARY_SUMMARY_MS + 1;
    assert_eq!(
        [hits, summaries].into_iter().find(|raised| *raised >= MAX_NEW_ALERTS_PER_RULE_WINDOW),
        None
    );
    Ok(())
}
