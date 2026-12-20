mod types;


use data_encoding::BASE64URL_NOPAD;
use remote_shell::attach_ticket::{
    digest_of_bytes, new_table, os_random, production_table, ticket_count, ticket_digest, ticket_fill, ticket_redeem, ticket_release, ticket_reserve,
};
use remote_shell::attach_ticket_model::{Binding, TicketLimits, TicketTable, MAX_LIVE_TICKETS, TICKET_BYTES, TICKET_CHARS, TICKET_SECONDS};
use remote_shell::error::TicketError;
use remote_shell::types::Seconds;
use std::error::Error;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Barrier;
use types::TestResult;


const LIVE_CAP: usize = 4;


const SUBJECT_CAP: usize = 2;


const WIDE: usize = 8;


const WIDER: usize = 16;


const THREE: usize = 3;


const SHORT_BY_TWO: usize = TICKET_CHARS - 2;


const NOW: Seconds = 1_000;


const SMALL_TTL: Seconds = 5;


const RESERVE_WINDOW: Seconds = 8;


const EXPIRED_BATCH: usize = 70;


const PRUNE_BOUND: usize = 64;


const RACERS: usize = 8;


fn binding(tenant: &str, subject: &str, session: &str) -> Binding {
    Binding {
        tenant: tenant.to_owned(),
        subject: subject.to_owned(),
        session_id: session.to_owned(),
    }
}


fn alice() -> Binding {
    binding("acme", "alice", "s1")
}


fn limits(max_live: usize, max_per_subject: usize) -> TicketLimits {
    TicketLimits {
        ttl_seconds: SMALL_TTL,
        reserve_seconds: RESERVE_WINDOW,
        max_live,
        max_per_subject,
    }
}


fn table(max_live: usize, max_per_subject: usize) -> TicketTable {
    new_table(limits(max_live, max_per_subject), os_random)
}


fn live_ticket(table: &TicketTable, who: &Binding, now: Seconds) -> Result<String, Box<dyn Error>> {
    let reserved = ticket_reserve(table, who, now)?;
    ticket_fill(table, &reserved.digest, now)?;
    Ok(reserved.ticket)
}


fn failing_random(_bytes: &mut [u8]) -> Result<(), getrandom::Error> {
    Err(getrandom::Error::UNSUPPORTED)
}


fn principal(who: &Binding) -> Option<(&str, &str)> {
    Some((who.tenant.as_str(), who.subject.as_str()))
}


#[test]
fn a_ticket_is_43_base64url_characters_of_32_random_bytes_and_two_differ() -> TestResult {
    let table = production_table();
    let first = ticket_reserve(&table, &alice(), NOW)?;
    let second = ticket_reserve(&table, &binding("acme", "bob", "s2"), NOW)?;
    assert_eq!(first.ticket.len(), TICKET_CHARS);
    assert!(first
        .ticket
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'));
    assert_ne!(first.ticket, second.ticket);
    assert_eq!(BASE64URL_NOPAD.decode(first.ticket.as_bytes())?.len(), TICKET_BYTES);
    assert_eq!(ticket_digest(&first.ticket), Some(first.digest));
    Ok(())
}


#[test]
fn a_reserved_slot_redeems_as_nothing_until_it_is_filled_then_once() -> TestResult {
    let table = table(LIVE_CAP, SUBJECT_CAP);
    let reserved = ticket_reserve(&table, &alice(), NOW)?;
    assert!(matches!(
        ticket_redeem(&table, &reserved.ticket, principal(&alice()), NOW),
        Err(TicketError::Refused)
    ));
    let again = ticket_reserve(&table, &alice(), NOW)?;
    ticket_fill(&table, &again.digest, NOW)?;
    assert_eq!(ticket_redeem(&table, &again.ticket, principal(&alice()), NOW)?, alice());
    assert!(matches!(
        ticket_redeem(&table, &again.ticket, principal(&alice()), NOW),
        Err(TicketError::Refused)
    ));
    assert_eq!(ticket_count(&table), 0);
    Ok(())
}


#[test]
fn two_concurrent_redeems_of_one_ticket_admit_exactly_one() -> TestResult {
    let table = table(LIVE_CAP, SUBJECT_CAP);
    let ticket = live_ticket(&table, &alice(), NOW)?;
    let start = Barrier::new(RACERS);
    let wins = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        (0..RACERS).for_each(|_racer| {
            scope.spawn(|| {
                start.wait();
                let outcome = ticket_redeem(&table, &ticket, principal(&alice()), NOW);
                if outcome.is_ok() {
                    wins.fetch_add(1, Ordering::SeqCst);
                }
            });
        });
    });
    assert_eq!(wins.load(Ordering::SeqCst), 1);
    Ok(())
}


#[test]
fn the_ticket_lives_ttl_seconds_from_the_fill_and_not_one_more() -> TestResult {
    let table = table(WIDE, WIDE);
    let before = live_ticket(&table, &alice(), NOW)?;
    assert!(ticket_redeem(&table, &before, principal(&alice()), NOW + SMALL_TTL - 1).is_ok());
    let at = live_ticket(&table, &alice(), NOW)?;
    assert!(matches!(
        ticket_redeem(&table, &at, principal(&alice()), NOW + SMALL_TTL),
        Err(TicketError::Refused)
    ));
    let default_ttl = production_table();
    let thirty = live_ticket(&default_ttl, &alice(), NOW)?;
    assert!(matches!(
        ticket_redeem(&default_ttl, &thirty, principal(&alice()), NOW + TICKET_SECONDS + 1),
        Err(TicketError::Refused)
    ));
    Ok(())
}


#[test]
fn the_fill_restarts_the_clock_and_an_unfilled_slot_is_pruned_after_the_reserve_window() -> TestResult {
    let table = table(WIDE, WIDE);
    let reserved = ticket_reserve(&table, &alice(), NOW)?;
    ticket_fill(&table, &reserved.digest, NOW + RESERVE_WINDOW - 1)?;
    assert!(ticket_redeem(&table, &reserved.ticket, principal(&alice()), NOW + RESERVE_WINDOW).is_ok());
    let late = ticket_reserve(&table, &alice(), NOW)?;
    assert!(matches!(ticket_fill(&table, &late.digest, NOW + RESERVE_WINDOW), Err(TicketError::Gone)));
    assert_eq!(ticket_count(&table), 0);
    Ok(())
}


#[test]
fn a_full_table_refuses_and_a_release_or_an_expiry_gives_the_room_back() -> TestResult {
    let table = table(SUBJECT_CAP, SUBJECT_CAP);
    let first = live_ticket(&table, &binding("acme", "alice", "s1"), NOW)?;
    let second = ticket_reserve(&table, &binding("acme", "bob", "s2"), NOW)?;
    assert!(matches!(
        ticket_reserve(&table, &binding("acme", "carol", "s3"), NOW).err(),
        Some(TicketError::Busy)
    ));
    ticket_release(&table, &second.digest);
    ticket_release(&table, &second.digest);
    let third = ticket_reserve(&table, &binding("acme", "carol", "s3"), NOW)?;
    ticket_fill(&table, &third.digest, NOW)?;
    assert!(ticket_reserve(&table, &binding("acme", "dave", "s4"), NOW + SMALL_TTL).is_ok());
    assert!(ticket_redeem(&table, &first, principal(&alice()), NOW + SMALL_TTL).is_err());
    Ok(())
}


#[test]
fn the_per_subject_cap_is_keyed_by_tenant_and_subject() -> TestResult {
    let table = table(WIDER, SUBJECT_CAP);
    let alice_acme = binding("acme", "alice", "s");
    let first = live_ticket(&table, &alice_acme, NOW)?;
    live_ticket(&table, &alice_acme, NOW)?;
    assert!(matches!(ticket_reserve(&table, &alice_acme, NOW).err(), Some(TicketError::Busy)));
    live_ticket(&table, &binding("acme", "bob", "s"), NOW)?;
    live_ticket(&table, &binding("globex", "alice", "s"), NOW)?;
    assert_eq!(ticket_redeem(&table, &first, principal(&alice_acme), NOW)?, alice_acme);
    live_ticket(&table, &alice_acme, NOW)?;
    Ok(())
}


#[test]
fn the_prune_runs_before_the_cap_check_and_does_at_most_the_bound_of_work() -> TestResult {
    let table = table(EXPIRED_BATCH + 1, EXPIRED_BATCH + 1);
    let mut tickets = (0..EXPIRED_BATCH)
        .map(|_number| live_ticket(&table, &alice(), NOW))
        .collect::<Result<Vec<_>, _>>()?;
    tickets.sort_by_key(|ticket| ticket_digest(ticket));
    let later = NOW + SMALL_TTL;
    let survivor = tickets.last().ok_or("no ticket")?;
    assert!(matches!(
        ticket_redeem(&table, survivor, principal(&alice()), later),
        Err(TicketError::Refused)
    ));
    assert_eq!(ticket_count(&table), EXPIRED_BATCH - PRUNE_BOUND - 1);
    let full = new_table(limits(EXPIRED_BATCH, EXPIRED_BATCH), os_random);
    (0..EXPIRED_BATCH).try_for_each(|_number| live_ticket(&full, &alice(), NOW).map(|_ticket| ()))?;
    assert!(ticket_reserve(&full, &alice(), later).is_ok());
    Ok(())
}


#[test]
fn another_tenant_another_subject_or_no_principal_is_refused_and_burns_the_ticket() -> TestResult {
    let table = table(WIDE, WIDE);
    let cases: [Option<(&str, &str)>; THREE] = [Some(("globex", "alice")), Some(("acme", "bob")), None];
    for other in cases {
        let ticket = live_ticket(&table, &alice(), NOW)?;
        assert!(matches!(ticket_redeem(&table, &ticket, other, NOW), Err(TicketError::Refused)));
        assert!(matches!(
            ticket_redeem(&table, &ticket, principal(&alice()), NOW),
            Err(TicketError::Refused)
        ));
    }
    Ok(())
}


#[test]
fn a_text_that_is_not_exactly_a_canonical_ticket_is_refused_before_hashing_and_burns_nothing() -> TestResult {
    let table = table(WIDE, WIDE);
    let ticket = live_ticket(&table, &alice(), NOW)?;
    let body = ticket.get(..TICKET_CHARS - 1).ok_or("short")?;
    let noncanonical = format!("{body}B");
    let bad = [
        String::new(),
        ticket.get(..TICKET_CHARS - 1).ok_or("short")?.to_owned(),
        format!("{ticket}A"),
        format!("{body}="),
        format!("{body}+"),
        format!("{body}/"),
        format!("{}é", ticket.get(..SHORT_BY_TWO).ok_or("short")?),
        noncanonical,
    ];
    for text in &bad {
        assert!(
            matches!(ticket_redeem(&table, text, principal(&alice()), NOW), Err(TicketError::Refused)),
            "{text}"
        );
    }
    assert_eq!(ticket_count(&table), 1);
    assert!(ticket_redeem(&table, &ticket, principal(&alice()), NOW).is_ok());
    Ok(())
}


#[test]
fn the_table_keeps_only_the_digest_and_no_error_repeats_a_ticket() -> TestResult {
    let table = table(WIDE, WIDE);
    let ticket = live_ticket(&table, &alice(), NOW)?;
    let bytes = BASE64URL_NOPAD.decode(ticket.as_bytes())?;
    let shown = format!("{table:?}");
    assert!(!shown.contains(&ticket));
    assert!(!shown.contains(&format!("{bytes:?}")));
    assert!(shown.contains(&format!("{:?}", digest_of_bytes(&bytes))));
    let refused = ticket_redeem(&table, &ticket, principal(&binding("x", "y", "z")), NOW)
        .err()
        .ok_or("accepted")?;
    let texts = [refused.to_string(), format!("{refused:?}"), format!("{refused:#?}")];
    texts
        .iter()
        .for_each(|text| assert!(!text.contains(&ticket) && !text.contains("alice") && !text.contains("acme")));
    assert_eq!(refused.to_string(), "the ticket is refused");
    assert!(refused.source().is_none());
    Ok(())
}


#[test]
fn a_failed_random_source_is_a_named_error_with_its_cause_and_leaves_the_table_empty() -> TestResult {
    let table = new_table(limits(LIVE_CAP, SUBJECT_CAP), failing_random);
    let error = ticket_reserve(&table, &alice(), NOW).err().ok_or("drew")?;
    assert!(matches!(error, TicketError::Random(_)));
    assert!(error.source().is_some());
    assert_eq!(error.to_string(), "the ticket could not be drawn");
    assert_eq!(ticket_count(&table), 0);
    assert_eq!(TicketError::Busy.to_string(), "too many tickets are live");
    assert_eq!(TicketError::Gone.to_string(), "the ticket slot is gone");
    Ok(())
}


#[test]
fn a_restart_is_an_empty_table_and_the_old_ticket_is_refused() -> TestResult {
    let before = production_table();
    let ticket = live_ticket(&before, &alice(), NOW)?;
    let after = production_table();
    assert_eq!(ticket_count(&after), 0);
    assert!(matches!(
        ticket_redeem(&after, &ticket, principal(&alice()), NOW),
        Err(TicketError::Refused)
    ));
    assert_eq!(TicketLimits::default().max_live, MAX_LIVE_TICKETS);
    Ok(())
}


#[test]
fn a_poisoned_lock_still_serves_the_table() -> TestResult {
    let table = table(LIVE_CAP, SUBJECT_CAP);
    let _unwound = std::thread::scope(|scope| {
        scope
            .spawn(|| {
                let _held = table.state.lock();
                std::panic::resume_unwind(Box::new("poison"));
            })
            .join()
    });
    assert!(table.state.is_poisoned());
    assert!(live_ticket(&table, &alice(), NOW).is_ok());
    Ok(())
}


const FLOOD: usize = 10_000;


const SUBJECTS: usize = 400;


#[test]
fn ten_thousand_opens_never_hold_more_than_the_caps_and_other_users_are_served() -> TestResult {
    let table = production_table();
    let mallory = binding("acme", "mallory", "s");
    let admitted = (0..FLOOD).filter(|_attempt| ticket_reserve(&table, &mallory, NOW).is_ok()).count();
    assert_eq!(admitted, SUBJECT_CAP);
    assert!(ticket_reserve(&table, &alice(), NOW).is_ok());
    let spread = (0..SUBJECTS)
        .filter(|number| ticket_reserve(&table, &binding("acme", &format!("user-{number}"), "s"), NOW).is_ok())
        .count();
    assert_eq!(ticket_count(&table), MAX_LIVE_TICKETS);
    assert_eq!(spread + THREE, MAX_LIVE_TICKETS);
    assert!(ticket_reserve(&table, &binding("acme", "late", "s"), NOW + 1).is_err());
    assert!(ticket_reserve(
        &table,
        &binding("acme", "later", "s"),
        NOW + remote_shell::attach_ticket_model::RESERVE_SECONDS
    )
    .is_ok());
    Ok(())
}
