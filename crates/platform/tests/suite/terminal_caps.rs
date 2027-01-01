use crate::types::TestResult;
use platform::terminal_bridge::claim_row;
use platform::terminal_caps::{
    admit_terminal, asked_to_stop, close_unrecorded, held, held_sources, join, live_count, new_table, reserve, session_sides, start_recording,
    stop_table, CapLimits, CapRefusal, CapTable, JoinRefusal, LiveKey, Reservation, SessionTerms, SourcePermit, SourceRefusal, SourceTable,
    ATTEMPT_WINDOW, MAX_SESSIONS_PER_SUBJECT, MAX_SESSIONS_PER_TENANT, MAX_SHELL_SESSIONS, STATE_CLOSING, STATE_JOINED, STATE_RECORDED,
    STATE_WAITING, TERMINAL_ATTEMPTS_PER_MINUTE, TERMINAL_SOCKETS_PER_SOURCE,
};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};
use tokio::time::timeout;


const HANG_GUARD: Duration = Duration::from_secs(300);


const TWO: usize = 2;


const THREE: usize = 3;


const FOUR: usize = 4;


const EIGHT: usize = 8;


const SIXTY_FOUR: usize = 64;


const SMALL: CapLimits = CapLimits {
    per_subject: TWO,
    per_tenant: THREE,
    global: FOUR,
};


fn key(tenant: &str, subject: &str, session: &str) -> LiveKey {
    LiveKey {
        tenant: tenant.to_owned(),
        subject: subject.to_owned(),
        session: session.to_owned(),
    }
}


const SIGNED_SECONDS: u64 = 600;


const SESSION_NOW: u64 = 1_234;


pub fn terms() -> SessionTerms {
    SessionTerms {
        max_seconds: SIGNED_SECONDS,
        clock: Arc::new(|| SESSION_NOW),
    }
}


fn take(table: &Arc<CapTable>, tenant: &str, subject: &str, session: &str) -> Result<Arc<Reservation>, CapRefusal> {
    let (_agent, client) = session_sides();
    reserve(table, key(tenant, subject, session), terms(), client)
}


#[test]
fn the_production_limits_are_the_documented_ones() -> TestResult {
    let limits = CapLimits::default();
    assert_eq!((limits.per_subject, limits.per_tenant, limits.global), (TWO, EIGHT, SIXTY_FOUR));
    assert_eq!(
        (MAX_SESSIONS_PER_SUBJECT, MAX_SESSIONS_PER_TENANT, MAX_SHELL_SESSIONS),
        (TWO, EIGHT, SIXTY_FOUR)
    );
    Ok(())
}


#[test]
fn each_cap_refuses_by_its_own_word_and_a_drop_frees_the_slot() -> TestResult {
    let table = new_table(SMALL);
    let first = take(&table, "a", "alice", "s1")?;
    let _second = take(&table, "a", "alice", "s2")?;
    assert_eq!(take(&table, "a", "alice", "s3").err(), Some(CapRefusal::SubjectFull));
    let _other_subject = take(&table, "a", "bob", "s3")?;
    assert_eq!(take(&table, "a", "carol", "s4").err(), Some(CapRefusal::TenantFull));
    let _other_tenant = take(&table, "b", "alice", "s1")?;
    assert_eq!(live_count(&table), FOUR);
    assert_eq!(take(&table, "c", "dave", "s9").err(), Some(CapRefusal::GlobalFull));
    drop(first);
    assert_eq!(live_count(&table), THREE);
    let _again = take(&table, "a", "alice", "s5")?;
    Ok(())
}


#[test]
fn a_session_id_is_one_bridge_per_tenant_and_another_tenant_may_reuse_it() -> TestResult {
    let table = new_table(SMALL);
    let _held = take(&table, "a", "alice", "s1")?;
    assert_eq!(take(&table, "a", "bob", "s1").err(), Some(CapRefusal::SessionBusy));
    let _other = take(&table, "b", "bob", "s1")?;
    Ok(())
}


#[test]
fn the_words_of_the_refusals_are_fixed() -> TestResult {
    let words: Vec<String> = [
        CapRefusal::SessionBusy,
        CapRefusal::SubjectFull,
        CapRefusal::TenantFull,
        CapRefusal::GlobalFull,
        CapRefusal::Stopping,
    ]
    .iter()
    .map(ToString::to_string)
    .collect();
    assert_eq!(words, ["session_busy", "subject_full", "tenant_full", "global_full", "platform_stopping"]);
    let joins: Vec<String> = [JoinRefusal::Unknown, JoinRefusal::Taken, JoinRefusal::Closing, JoinRefusal::Stopping]
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(joins, ["no_bridge", "already_joined", "bridge_closing", "platform_stopping"]);
    Ok(())
}


#[test]
fn a_browser_joins_once_and_a_closing_bridge_refuses_it() -> TestResult {
    let table = new_table(SMALL);
    assert_eq!(join(&table, "a", "s1").err(), Some(JoinRefusal::Unknown));
    let waiting = take(&table, "a", "alice", "s1")?;
    assert_eq!(waiting.state.load(Ordering::SeqCst), STATE_WAITING);
    assert_eq!(join(&table, "b", "s1").err(), Some(JoinRefusal::Unknown));
    assert_eq!(join(&table, "a", "other").err(), Some(JoinRefusal::Unknown));
    let joined = join(&table, "a", "s1")?;
    assert_eq!((joined.tenant.as_str(), joined.session.as_str()), ("a", "s1"));
    assert_eq!(
        (joined.requester.as_str(), joined.max_seconds, (joined.clock)()),
        ("alice", SIGNED_SECONDS, SESSION_NOW)
    );
    assert!(Arc::ptr_eq(&joined.reservation, &waiting));
    assert!(Arc::ptr_eq(&joined.state, &waiting.state));
    assert_eq!(waiting.state.load(Ordering::SeqCst), STATE_JOINED);
    assert_eq!(join(&table, "a", "s1").err(), Some(JoinRefusal::Taken));
    assert!(start_recording(&joined.state));
    assert_eq!(join(&table, "a", "s1").err(), Some(JoinRefusal::Taken));
    let closing = take(&table, "a", "alice", "s2")?;
    closing.state.store(STATE_CLOSING, Ordering::SeqCst);
    assert_eq!(join(&table, "a", "s2").err(), Some(JoinRefusal::Closing));
    Ok(())
}


#[test]
fn a_bridge_whose_halves_or_slot_are_gone_is_refused_even_while_the_state_is_waiting() -> TestResult {
    let table = new_table(SMALL);
    let _taken = take(&table, "a", "alice", "s1")?;
    held(&table).entries.iter_mut().for_each(|entry| entry.client = None);
    assert_eq!(join(&table, "a", "s1").err(), Some(JoinRefusal::Taken));
    let _ended = take(&table, "a", "alice", "s2")?;
    held(&table).entries.iter_mut().for_each(|entry| entry.reservation = Weak::new());
    assert_eq!(join(&table, "a", "s2").err(), Some(JoinRefusal::Unknown));
    Ok(())
}


#[test]
fn the_slot_is_held_until_the_bridge_and_its_recorder_are_both_gone() -> TestResult {
    let table = new_table(SMALL);
    for recorder_last in [true, false] {
        let bridge = take(&table, "a", "alice", "s1")?;
        let joined = join(&table, "a", "s1")?;
        let last = if recorder_last {
            drop(bridge);
            joined.reservation
        } else {
            drop(joined);
            bridge
        };
        assert_eq!(live_count(&table), 1);
        assert_eq!(take(&table, "a", "alice", "s1").err(), Some(CapRefusal::SessionBusy));
        drop(last);
        assert_eq!(live_count(&table), 0);
    }
    Ok(())
}


/// After the stop nothing is bridged and nothing is joined, whatever the session; what lives keeps its slot until its own end.
#[test]
fn no_bridge_and_no_join_after_the_stop() -> TestResult {
    let table = new_table(SMALL);
    let waiting = take(&table, "a", "alice", "s1")?;
    assert_eq!(stop_table(&table), Some(1));
    assert_eq!(take(&table, "a", "alice", "s2").err(), Some(CapRefusal::Stopping));
    assert_eq!(join(&table, "a", "s1").err(), Some(JoinRefusal::Stopping));
    assert_eq!(join(&table, "a", "s2").err(), Some(JoinRefusal::Stopping));
    assert_eq!((live_count(&table), waiting.state.load(Ordering::SeqCst)), (1, STATE_WAITING));
    assert_eq!(stop_table(&table), None);
    drop(waiting);
    assert_eq!((live_count(&table), *table.count.borrow()), (0, 0));
    assert_eq!(take(&table, "a", "alice", "s2").err(), Some(CapRefusal::Stopping));
    Ok(())
}


/// A receiver outlives its table only in a test: its bridge has nobody left to stop it later, so it ends too.
#[tokio::test]
async fn a_table_that_is_gone_counts_as_stopped() -> TestResult {
    let table = new_table(SMALL);
    let mut stop = table.stop.subscribe();
    drop(table);
    timeout(HANG_GUARD, asked_to_stop(&mut stop)).await?;
    Ok(())
}


#[test]
fn the_recorder_and_the_abandon_timer_never_both_win() -> TestResult {
    let recorded = AtomicU8::new(STATE_JOINED);
    assert!(start_recording(&recorded));
    assert_eq!(close_unrecorded(&recorded), Err(STATE_RECORDED));
    assert!(!claim_row(&recorded));
    assert!(!start_recording(&recorded));
    assert_eq!(recorded.load(Ordering::SeqCst), STATE_RECORDED);
    for unrecorded in [STATE_WAITING, STATE_JOINED] {
        let closing = AtomicU8::new(unrecorded);
        assert_eq!(close_unrecorded(&closing), Ok(unrecorded));
        assert!(!start_recording(&closing));
        assert_eq!(close_unrecorded(&closing), Err(STATE_CLOSING));
        assert!(claim_row(&closing));
        assert_eq!(closing.load(Ordering::SeqCst), STATE_CLOSING);
        assert!(claim_row(&AtomicU8::new(unrecorded)));
    }
    let waiting = AtomicU8::new(STATE_WAITING);
    assert!(!start_recording(&waiting));
    assert_eq!(waiting.load(Ordering::SeqCst), STATE_WAITING);
    Ok(())
}


const TWENTY: u32 = 20;


const MINUTE: Duration = Duration::from_secs(60);


const NANO: Duration = Duration::from_nanos(1);


const ROOMY: usize = 100;


const ONE: &str = "192.0.2.1";


const OTHER: &str = "192.0.2.2";


const THIRD: &str = "192.0.2.3";


fn enter(
    table: &Arc<SourceTable>,
    max_sources: usize,
    source: &str,
    now: Instant,
) -> Result<Result<SourcePermit, SourceRefusal>, std::net::AddrParseError> {
    Ok(admit_terminal(table, max_sources, source.parse::<IpAddr>()?, now))
}


/// Attempts that each give their socket back at once.
fn attempts(table: &Arc<SourceTable>, source: &str, now: Instant, count: u32) -> TestResult {
    for _attempt in 0..count {
        drop(enter(table, ROOMY, source, now)??);
    }
    Ok(())
}


#[test]
fn the_limits_of_a_source_are_the_documented_ones() -> TestResult {
    assert_eq!(
        (TERMINAL_ATTEMPTS_PER_MINUTE, ATTEMPT_WINDOW, TERMINAL_SOCKETS_PER_SOURCE),
        (TWENTY, MINUTE, EIGHT)
    );
    Ok(())
}


#[test]
fn the_twenty_first_attempt_of_a_minute_is_refused_and_the_others_are_not() -> TestResult {
    let table = Arc::new(SourceTable::default());
    let now = Instant::now();
    attempts(&table, ONE, now, TWENTY)?;
    assert_eq!(enter(&table, ROOMY, ONE, now + MINUTE - NANO)?.err(), Some(SourceRefusal::Attempts));
    assert!(enter(&table, ROOMY, OTHER, now)?.is_ok());
    attempts(&table, ONE, now + MINUTE, TWENTY)?;
    assert_eq!(enter(&table, ROOMY, ONE, now + MINUTE)?.err(), Some(SourceRefusal::Attempts));
    Ok(())
}


#[test]
fn an_instant_read_before_the_window_began_is_inside_it() -> TestResult {
    let table = Arc::new(SourceTable::default());
    let now = Instant::now();
    attempts(&table, ONE, now + MINUTE, TWENTY)?;
    assert_eq!(enter(&table, ROOMY, ONE, now)?.err(), Some(SourceRefusal::Attempts));
    Ok(())
}


#[test]
fn a_source_holds_eight_sockets_and_a_refusal_for_them_counts_as_an_attempt() -> TestResult {
    let table = Arc::new(SourceTable::default());
    let now = Instant::now();
    let mut held_places = (0..EIGHT)
        .map(|_place| enter(&table, ROOMY, ONE, now)?.map_err(Into::into))
        .collect::<Result<Vec<SourcePermit>, crate::types::TestError>>()?;
    for _attempt in EIGHT..usize::try_from(TWENTY)? {
        assert_eq!(enter(&table, ROOMY, ONE, now)?.err(), Some(SourceRefusal::Sockets));
    }
    assert_eq!(enter(&table, ROOMY, ONE, now)?.err(), Some(SourceRefusal::Attempts));
    assert!(enter(&table, ROOMY, OTHER, now)?.is_ok());
    assert_eq!(enter(&table, ROOMY, ONE, now + MINUTE)?.err(), Some(SourceRefusal::Sockets));
    drop(held_places.pop());
    let _again = enter(&table, ROOMY, ONE, now + MINUTE)??;
    assert_eq!(enter(&table, ROOMY, ONE, now + MINUTE)?.err(), Some(SourceRefusal::Sockets));
    Ok(())
}


#[test]
fn a_full_source_table_refuses_new_sources_only() -> TestResult {
    let table = Arc::new(SourceTable::default());
    let now = Instant::now();
    let place = enter(&table, TWO, ONE, now)??;
    drop(enter(&table, TWO, OTHER, now)??);
    assert_eq!(enter(&table, TWO, THIRD, now + MINUTE - NANO)?.err(), Some(SourceRefusal::Table));
    assert!(enter(&table, TWO, ONE, now)?.is_ok());
    assert!(enter(&table, TWO, OTHER, now)?.is_ok());
    assert_eq!(held_sources(&table).len(), TWO);
    assert!(enter(&table, TWO, THIRD, now + MINUTE)?.is_ok());
    let kept = held_sources(&table).keys().map(ToString::to_string).collect::<Vec<String>>();
    assert_eq!(kept, [ONE, THIRD]);
    let after = now + MINUTE + MINUTE;
    let _third = enter(&table, TWO, THIRD, after)??;
    assert_eq!(enter(&table, TWO, OTHER, after + MINUTE)?.err(), Some(SourceRefusal::Table));
    drop(place);
    assert!(enter(&table, TWO, OTHER, after + MINUTE)?.is_ok());
    Ok(())
}


#[test]
fn a_new_source_enters_the_last_place_without_a_clean_up() -> TestResult {
    let table = Arc::new(SourceTable::default());
    let now = Instant::now();
    drop(enter(&table, TWO, ONE, now)??);
    drop(enter(&table, TWO, OTHER, now + MINUTE)??);
    assert_eq!(held_sources(&table).len(), TWO);
    Ok(())
}


#[test]
fn a_flood_from_one_address_leaves_the_others_their_places() -> TestResult {
    const FLOOD: usize = 1_000;
    let table = Arc::new(SourceTable::default());
    let now = Instant::now();
    let places = (0..FLOOD)
        .map(|_attempt| enter(&table, TWO, ONE, now))
        .collect::<Result<Vec<Result<SourcePermit, SourceRefusal>>, _>>()?;
    assert_eq!(places.iter().flatten().count(), EIGHT);
    assert!(enter(&table, TWO, OTHER, now)?.is_ok());
    assert_eq!(held_sources(&table).len(), TWO);
    Ok(())
}


#[test]
fn a_permit_whose_source_is_gone_from_the_table_frees_nothing() -> TestResult {
    let table = Arc::new(SourceTable::default());
    let place = enter(&table, ROOMY, ONE, Instant::now())??;
    held_sources(&table).clear();
    drop(place);
    assert!(held_sources(&table).is_empty());
    Ok(())
}


#[test]
fn an_address_block_is_one_source_and_a_mapped_address_is_its_own() -> TestResult {
    let table = Arc::new(SourceTable::default());
    let now = Instant::now();
    attempts(&table, "2001:db8::1", now, TWENTY)?;
    assert_eq!(enter(&table, ROOMY, "2001:db8::ffff:2", now)?.err(), Some(SourceRefusal::Attempts));
    assert!(enter(&table, ROOMY, "2001:db8:0:1::1", now)?.is_ok());
    attempts(&table, ONE, now, TWENTY)?;
    assert_eq!(enter(&table, ROOMY, "::ffff:192.0.2.1", now)?.err(), Some(SourceRefusal::Attempts));
    Ok(())
}


#[test]
fn threads_of_one_source_never_pass_its_sockets() -> TestResult {
    let table = Arc::new(SourceTable::default());
    let now = Instant::now();
    let runs = (0..TWENTY)
        .map(|_thread| {
            let shared = Arc::clone(&table);
            std::thread::spawn(move || admit_terminal(&shared, ROOMY, IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), now).ok())
        })
        .collect::<Vec<_>>();
    let places = runs
        .into_iter()
        .filter_map(|run| run.join().ok().flatten())
        .collect::<Vec<SourcePermit>>();
    assert_eq!(places.len(), EIGHT);
    drop(places);
    assert!(held_sources(&table).values().all(|entry| entry.sockets == 0));
    Ok(())
}
