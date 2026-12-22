use crate::types::TestResult;
use platform::terminal_caps::{
    held, join, live_count, new_table, reserve, CapLimits, CapRefusal, CapTable, JoinRefusal, LiveKey, Reservation, MAX_SESSIONS_PER_SUBJECT,
    MAX_SESSIONS_PER_TENANT, MAX_SHELL_SESSIONS, STATE_CLOSING, STATE_JOINED, STATE_WAITING,
};
use remote_shell::frames_model::AgentItem;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tokio::sync::mpsc::channel;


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


fn take(table: &Arc<CapTable>, tenant: &str, subject: &str, session: &str) -> Result<Reservation, CapRefusal> {
    let (_sender, receiver) = channel::<AgentItem>(1);
    reserve(table, key(tenant, subject, session), receiver)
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
    ]
    .iter()
    .map(ToString::to_string)
    .collect();
    assert_eq!(words, ["session_busy", "subject_full", "tenant_full", "global_full"]);
    let joins: Vec<String> = [JoinRefusal::Unknown, JoinRefusal::Taken, JoinRefusal::Closing]
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(joins, ["no_bridge", "already_joined", "bridge_closing"]);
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
    assert!(join(&table, "a", "s1").is_ok());
    assert_eq!(waiting.state.load(Ordering::SeqCst), STATE_JOINED);
    assert_eq!(join(&table, "a", "s1").err(), Some(JoinRefusal::Taken));
    let closing = take(&table, "a", "alice", "s2")?;
    closing.state.store(STATE_CLOSING, Ordering::SeqCst);
    assert_eq!(join(&table, "a", "s2").err(), Some(JoinRefusal::Closing));
    Ok(())
}


#[test]
fn a_taken_items_queue_is_refused_even_while_the_state_is_waiting() -> TestResult {
    let table = new_table(SMALL);
    let _waiting = take(&table, "a", "alice", "s1")?;
    held(&table).iter_mut().for_each(|entry| entry.items = None);
    assert_eq!(join(&table, "a", "s1").err(), Some(JoinRefusal::Taken));
    Ok(())
}
