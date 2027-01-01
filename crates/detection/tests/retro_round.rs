#[path = "retro_cursor/types.rs"]
mod types;


use detection::error::{CursorError, RetroError, SinkError, StepError};
use detection::model::AlertRecord;
use detection::retro::{RetroEvent, RetroIds, RetroOutcome, RetroQuery};
use detection::retro_cursor::{CursorEntry, RetroCursors};
use detection::retro_round::{
    is_loss, live_pairs, pairs, refusal_pending, retro_round, step_error_kind, tagged, Refusal, RetroState, RoundInput, RoundIo,
    LOSS_ALERT_INTERVAL_SECONDS, MAX_RETRO_ALERTS_PER_ROUND, REFUSED_RETRY_SECONDS, RETRO_STEPS_PER_ROUND, SUPPRESSED_FIELD,
};
use detection::retro_rules::RetroRule;
use siem_ingest::error::InsertClass;
use std::cell::{Cell, RefCell};
use std::sync::atomic::{AtomicUsize, Ordering};
use stream_correlation::level::Level;
use time::OffsetDateTime;
use types::TestResult;


const TWO: usize = 2;


const THREE: usize = 3;


const FOUR: usize = 4;


const FIVE_SECONDS: i64 = 5;


const EIGHT: usize = 8;


const SIXTY: i64 = 60;


const THOUSAND: i64 = 1000;


const NONE: usize = 0;


const BEYOND_U32: i64 = 4_294_967_296;


const NOW: i64 = 1_793_664_000;


const HORIZON: i64 = NOW - 7 * 86_400;


fn rule(name: &str) -> RetroRule {
    RetroRule {
        rule_id: format!("retro:{name}"),
        loss_id: format!("retro.loss:{name}"),
        title: name.to_owned(),
        level: Level::Medium,
        source: name.to_owned(),
        fingerprint: format!("fp-{name}-0123456789"),
    }
}


fn names(prefix: &str, count: usize) -> Vec<String> {
    (0..count).map(|number| format!("{prefix}{number}")).collect()
}


fn rules(count: usize) -> Vec<RetroRule> {
    names("r", count).iter().map(|name| rule(name)).collect()
}


fn event(identity: &str, event_ms: i64) -> RetroEvent {
    RetroEvent {
        identity: identity.to_owned(),
        event_ms,
        event_time: "2026-11-02T00:00:00Z".to_owned(),
        id_chars: 0,
        host_name: None,
        host_chars: 0,
        user_name: None,
        user_chars: 0,
    }
}


fn complete(count: usize) -> Result<RetroOutcome, RetroError> {
    let events: Vec<RetroEvent> = (0..count).map(|number| event(&format!("e{number}"), (HORIZON + 1) * THOUSAND)).collect();
    Ok(RetroOutcome::Complete(RetroIds {
        rows: count,
        events,
        refused: 0,
    }))
}


fn empty(_query: &RetroQuery) -> Result<RetroOutcome, RetroError> {
    complete(0)
}


fn input<'a>(rules: &'a [RetroRule], tenants: &'a [String], at: i64) -> Result<RoundInput<'a>, Box<dyn std::error::Error>> {
    Ok(RoundInput {
        rules,
        tenants,
        now: OffsetDateTime::from_unix_timestamp(at)?,
    })
}


struct Probe {
    reads: RefCell<Vec<(String, String)>>,
    stored: RefCell<Vec<AlertRecord>>,
    saves: Cell<usize>,
}


fn probe() -> Probe {
    Probe {
        reads: RefCell::new(Vec::new()),
        stored: RefCell::new(Vec::new()),
        saves: Cell::new(0),
    }
}


fn run(
    input: &RoundInput<'_>,
    probe: &Probe,
    script: &dyn Fn(&RetroQuery) -> Result<RetroOutcome, RetroError>,
    state: RetroState,
    stop: &dyn Fn() -> bool,
) -> (RetroState, detection::retro_round::RoundReport) {
    let read = |query: &RetroQuery| {
        probe.reads.borrow_mut().push((query.tenant.clone(), query.rule_text.clone()));
        script(query)
    };
    let insert = |_tenant: &str, records: &[AlertRecord]| {
        probe.stored.borrow_mut().extend_from_slice(records);
        Ok(records.len())
    };
    let save = |_cursors: &RetroCursors| {
        probe.saves.set(probe.saves.get() + 1);
        Ok(())
    };
    retro_round(
        input,
        &RoundIo {
            read: &read,
            insert: &insert,
            save: &save,
            stop,
        },
        state,
    )
}


fn never() -> bool {
    false
}


#[test]
fn no_rule_or_no_tenant_runs_no_step_and_keeps_the_position() -> TestResult {
    let tenants = names("t", TWO);
    let none: Vec<RetroRule> = Vec::new();
    let spy = probe();
    let (state, report) = run(&input(&none, &tenants, NOW)?, &spy, &empty, RetroState::default(), &never);
    assert_eq!((report.visited, report.steps, state.position), (0, 0, 0));
    let no_tenants: Vec<String> = Vec::new();
    let some = rules(TWO);
    let (again, second) = run(&input(&some, &no_tenants, NOW)?, &spy, &empty, state, &never);
    assert_eq!((second.visited, again.position), (0, 0));
    assert!(spy.reads.borrow().is_empty());
    Ok(())
}


#[test]
fn a_round_runs_at_most_the_step_budget_and_the_next_round_continues_where_it_stopped() -> TestResult {
    let tenants = names("t", THREE);
    let all = rules(FOUR);
    let spy = probe();
    let round = input(&all, &tenants, NOW)?;
    let (first, report) = run(&round, &spy, &empty, RetroState::default(), &never);
    assert_eq!(report.visited, RETRO_STEPS_PER_ROUND);
    assert_eq!(first.position, RETRO_STEPS_PER_ROUND);
    let (second, _) = run(&round, &spy, &empty, first, &never);
    assert_eq!(second.position, RETRO_STEPS_PER_ROUND * TWO);
    let seen: std::collections::BTreeSet<(String, String)> = spy.reads.borrow().iter().cloned().collect();
    assert_eq!(seen.len(), tenants.len() * all.len());
    assert_eq!(spy.reads.borrow().len(), RETRO_STEPS_PER_ROUND * TWO);
    Ok(())
}


#[test]
fn consecutive_steps_serve_different_tenants() -> TestResult {
    let tenants = names("t", TWO);
    let all = rules(FOUR);
    let spy = probe();
    run(&input(&all, &tenants, NOW)?, &spy, &empty, RetroState::default(), &never);
    let order: Vec<String> = spy.reads.borrow().iter().map(|(tenant, _)| tenant.clone()).collect();
    assert_eq!(order.first(), Some(&"t0".to_owned()));
    assert_eq!(order.get(1), Some(&"t1".to_owned()));
    assert_eq!(pairs(&input(&all, &tenants, NOW)?).count(), EIGHT);
    assert_eq!(live_pairs(&input(&all, &tenants, NOW)?).len(), EIGHT);
    Ok(())
}


#[test]
fn a_second_tenant_is_served_while_the_first_floods() -> TestResult {
    let tenants = names("t", TWO);
    let all = rules(1);
    let spy = probe();
    let flood = |query: &RetroQuery| {
        if query.tenant == "t0" {
            Ok(RetroOutcome::RowCap {
                found: RetroIds {
                    events: vec![event("e", (HORIZON + FIVE_SECONDS) * THOUSAND)],
                    refused: 0,
                    rows: TWO,
                },
                cap: 1,
            })
        } else {
            complete(1)
        }
    };
    let (state, _) = run(&input(&all, &tenants, NOW)?, &spy, &flood, RetroState::default(), &never);
    let stored: Vec<String> = spy.stored.borrow().iter().map(|record| record.tenant.clone()).collect();
    assert!(stored.contains(&"t1".to_owned()));
    assert!(stored.contains(&"t0".to_owned()));
    assert_eq!(state.cursors.entries.len(), TWO);
    Ok(())
}


#[test]
fn a_tenant_over_its_alert_budget_is_skipped_for_the_rest_of_the_round_and_another_is_not() -> TestResult {
    let tenants = names("t", TWO);
    let all = rules(FOUR);
    let spy = probe();
    let flood = |query: &RetroQuery| {
        if query.tenant == "t0" {
            complete(MAX_RETRO_ALERTS_PER_ROUND + 1)
        } else {
            complete(1)
        }
    };
    let (_, report) = run(&input(&all, &tenants, NOW)?, &spy, &flood, RetroState::default(), &never);
    assert!(report.budget_skipped > 0);
    let from_t0 = spy.reads.borrow().iter().filter(|(tenant, _)| tenant == "t0").count();
    let from_t1 = spy.reads.borrow().iter().filter(|(tenant, _)| tenant == "t1").count();
    assert_eq!(from_t0, 1);
    assert_eq!(from_t1, FOUR);
    assert_eq!(report.visited, RETRO_STEPS_PER_ROUND);
    Ok(())
}


#[test]
fn a_stop_asked_before_a_step_runs_no_step_and_one_asked_after_a_step_runs_exactly_that_one() -> TestResult {
    let tenants = names("t", TWO);
    let all = rules(FOUR);
    let spy = probe();
    let (state, report) = run(&input(&all, &tenants, NOW)?, &spy, &empty, RetroState::default(), &|| true);
    assert!(report.stopped);
    assert!(spy.reads.borrow().is_empty());
    assert_eq!(state.position, 0);
    let reads = AtomicUsize::new(0);
    let read = |_query: &RetroQuery| {
        reads.fetch_add(1, Ordering::SeqCst);
        complete(0)
    };
    let insert = |_tenant: &str, records: &[AlertRecord]| Ok(records.len());
    let save = |_cursors: &RetroCursors| Ok(());
    let stop = || reads.load(Ordering::SeqCst) >= 1;
    let (after, stopped_report) = retro_round(
        &input(&all, &tenants, NOW)?,
        &RoundIo {
            read: &read,
            insert: &insert,
            save: &save,
            stop: &stop,
        },
        RetroState::default(),
    );
    assert!(stopped_report.stopped);
    assert_eq!((stopped_report.visited, reads.load(Ordering::SeqCst), after.position), (1, 1, 1));
    Ok(())
}


#[test]
fn steps_run_one_at_a_time() -> TestResult {
    let tenants = names("t", THREE);
    let all = rules(THREE);
    let active = Cell::new(NONE);
    let widest = Cell::new(NONE);
    let spy = probe();
    let script = |_query: &RetroQuery| {
        active.set(active.get() + 1);
        widest.set(widest.get().max(active.get()));
        let outcome = complete(1);
        active.set(active.get() - 1);
        outcome
    };
    run(&input(&all, &tenants, NOW)?, &spy, &script, RetroState::default(), &never);
    assert_eq!(widest.get(), 1);
    assert_eq!(spy.reads.borrow().len(), RETRO_STEPS_PER_ROUND);
    Ok(())
}


fn lossy(_query: &RetroQuery) -> Result<RetroOutcome, RetroError> {
    Ok(RetroOutcome::RowCap {
        found: RetroIds {
            events: vec![event("e", HORIZON * THOUSAND)],
            refused: 0,
            rows: TWO,
        },
        cap: 1,
    })
}


#[test]
fn a_repeated_loss_alert_is_stored_once_per_interval_and_counted_when_held_back() -> TestResult {
    let tenants = names("t", 1);
    let all = rules(1);
    let spy = probe();
    let (first, one) = run(&input(&all, &tenants, NOW)?, &spy, &lossy, RetroState::default(), &never);
    assert_eq!(one.suppressed_losses, 0);
    assert_eq!(spy.stored.borrow().iter().filter(|record| is_loss(record)).count(), 1);
    let (second, held) = run(&input(&all, &tenants, NOW + SIXTY)?, &spy, &lossy, first, &never);
    assert_eq!(held.suppressed_losses, TWO);
    assert_eq!(spy.stored.borrow().iter().filter(|record| is_loss(record)).count(), 1);
    let (_, later) = run(&input(&all, &tenants, NOW + LOSS_ALERT_INTERVAL_SECONDS)?, &spy, &lossy, second, &never);
    assert_eq!(later.suppressed_losses, 0);
    assert_eq!(spy.stored.borrow().iter().filter(|record| is_loss(record)).count(), THREE);
    Ok(())
}


#[test]
fn the_cursors_and_loss_times_of_pairs_no_longer_live_are_pruned() -> TestResult {
    let tenants = names("t", 1);
    let all = rules(1);
    let spy = probe();
    let mut state = RetroState::default();
    state.cursors.entries.push(CursorEntry {
        tenant: "gone".to_owned(),
        fingerprint: "old".to_owned(),
        next: NOW,
        step: SIXTY,
    });
    state.last_loss.insert(("gone".to_owned(), "old".to_owned()), NOW);
    let (kept, _) = run(&input(&all, &tenants, NOW)?, &spy, &empty, state, &never);
    assert!(kept.cursors.entries.iter().all(|entry| entry.tenant != "gone"));
    assert!(kept.last_loss.is_empty());
    Ok(())
}


#[test]
fn a_cursor_outside_u32_is_repaired_for_its_rule_alone() -> TestResult {
    let tenants = names("t", THREE);
    let all = rules(1);
    let spy = probe();
    let fingerprint = rule("r0").fingerprint;
    let mut state = RetroState::default();
    state.cursors.entries = vec![
        CursorEntry {
            tenant: "t0".to_owned(),
            fingerprint: fingerprint.clone(),
            next: -1,
            step: SIXTY,
        },
        CursorEntry {
            tenant: "t1".to_owned(),
            fingerprint,
            next: BEYOND_U32,
            step: SIXTY,
        },
    ];
    let (done, report) = run(&input(&all, &tenants, NOW)?, &spy, &empty, state, &never);
    assert_eq!((report.steps, report.errors), (THREE, 0));
    assert!(done.cursors.entries.iter().all(|entry| entry.next >= HORIZON && entry.next <= NOW));
    Ok(())
}


#[test]
fn a_failing_step_is_counted_by_kind_and_the_cursor_stays() -> TestResult {
    let tenants = names("t", 1);
    let all = rules(1);
    let spy = probe();
    let broken = |_query: &RetroQuery| Err(RetroError::MalformedReply);
    let (state, report) = run(&input(&all, &tenants, NOW)?, &spy, &broken, RetroState::default(), &never);
    assert_eq!((report.errors, report.steps), (1, 0));
    assert!(state.cursors.entries.is_empty());
    let read = |_query: &RetroQuery| complete(1);
    let insert_fails = |_tenant: &str, _records: &[AlertRecord]| Err(SinkError::WrongStore);
    let save_fails = |_cursors: &RetroCursors| Err(CursorError::Corrupt);
    let saves = |_cursors: &RetroCursors| Ok(());
    let inserts = |_tenant: &str, records: &[AlertRecord]| Ok(records.len());
    let round = input(&all, &tenants, NOW)?;
    let (_, failed_insert) = retro_round(
        &round,
        &RoundIo {
            read: &read,
            insert: &insert_fails,
            save: &saves,
            stop: &never,
        },
        RetroState::default(),
    );
    let (_, failed_save) = retro_round(
        &round,
        &RoundIo {
            read: &read,
            insert: &inserts,
            save: &save_fails,
            stop: &never,
        },
        RetroState::default(),
    );
    assert_eq!((failed_insert.errors, failed_save.errors), (1, 1));
    assert_eq!(step_error_kind(&StepError::Read(RetroError::MalformedReply)), "read");
    assert_eq!(step_error_kind(&StepError::Insert(SinkError::WrongStore)), "insert");
    assert_eq!(step_error_kind(&StepError::Save(CursorError::Corrupt)), "save");
    Ok(())
}


fn refused(_query: &RetroQuery) -> Result<RetroOutcome, RetroError> {
    Err(RetroError::Refused(InsertClass::ParseError))
}


fn refusal_of(state: &RetroState) -> Option<Refusal> {
    state.refused.values().next().copied()
}


#[test]
fn a_refused_rule_is_retried_once_per_interval_never_counts_as_backlog_and_never_blocks_the_other_rule() -> TestResult {
    let tenants = names("t", 1);
    let all = rules(TWO);
    let spy = probe();
    let only_first = |query: &RetroQuery| if query.rule_text == "r0" { refused(query) } else { complete(1) };
    let (first, report) = run(&input(&all, &tenants, NOW)?, &spy, &only_first, RetroState::default(), &never);
    assert_eq!((report.refused, report.refused_skipped, report.steps, report.errors), (1, 0, 1, 0));
    assert_eq!(refusal_of(&first), Some(Refusal { count: 1, last: NOW }));
    let reads_after_first = spy.reads.borrow().len();
    assert_eq!(reads_after_first, TWO);
    let (second, held) = run(&input(&all, &tenants, NOW + FIVE_SECONDS)?, &spy, &only_first, first, &never);
    assert_eq!((held.refused, held.refused_skipped), (0, 1));
    assert_eq!(spy.reads.borrow().len(), reads_after_first + 1);
    let (third, again) = run(&input(&all, &tenants, NOW + REFUSED_RETRY_SECONDS)?, &spy, &only_first, second, &never);
    assert_eq!((again.refused, again.refused_skipped), (1, 0));
    assert_eq!(
        refusal_of(&third),
        Some(Refusal {
            count: TWO as u64,
            last: NOW + REFUSED_RETRY_SECONDS
        })
    );
    Ok(())
}


#[test]
fn a_round_whose_only_work_was_refused_reads_no_window() -> TestResult {
    let tenants = names("t", 1);
    let all = rules(1);
    let spy = probe();
    let (state, report) = run(&input(&all, &tenants, NOW)?, &spy, &refused, RetroState::default(), &never);
    assert_eq!((report.refused, report.steps, report.longest_window), (1, 0, 0));
    assert!(state.cursors.entries.is_empty());
    assert_eq!(spy.saves.get(), 0);
    Ok(())
}


#[test]
fn a_refusal_ends_when_the_rule_is_read_again_and_a_clock_stepped_back_never_holds_it() -> TestResult {
    let tenants = names("t", 1);
    let all = rules(1);
    let spy = probe();
    let (held, _) = run(&input(&all, &tenants, NOW)?, &spy, &refused, RetroState::default(), &never);
    assert!(refusal_pending(&held, &("t0".to_owned(), rule("r0").fingerprint), NOW + 1));
    let (back, report) = run(&input(&all, &tenants, NOW - SIXTY * SIXTY)?, &spy, &refused, held.clone(), &never);
    assert_eq!((report.refused, report.refused_skipped), (1, 0));
    assert_eq!(refusal_of(&back).map(|refusal| refusal.count), Some(TWO as u64));
    let (cleared, good) = run(&input(&all, &tenants, NOW + REFUSED_RETRY_SECONDS)?, &spy, &empty, held, &never);
    assert_eq!((good.steps, good.refused), (1, 0));
    assert!(cleared.refused.is_empty());
    Ok(())
}


#[test]
fn the_refusals_of_pairs_no_longer_live_are_pruned() -> TestResult {
    let tenants = names("t", 1);
    let all = rules(1);
    let spy = probe();
    let mut state = RetroState::default();
    state
        .refused
        .insert(("gone".to_owned(), "old".to_owned()), Refusal { count: 1, last: NOW });
    state.suppressed.insert(("gone".to_owned(), "old".to_owned()), 1);
    let (kept, _) = run(&input(&all, &tenants, NOW)?, &spy, &empty, state, &never);
    assert!(kept.refused.is_empty() && kept.suppressed.is_empty());
    Ok(())
}


#[test]
fn a_loss_alert_stored_after_dropped_ones_carries_their_count_and_the_count_starts_again() -> TestResult {
    let tenants = names("t", 1);
    let all = rules(1);
    let spy = probe();
    let (first, _) = run(&input(&all, &tenants, NOW)?, &spy, &lossy, RetroState::default(), &never);
    assert!(spy.stored.borrow().iter().all(|record| !record.group.contains_key(SUPPRESSED_FIELD)));
    let (second, held) = run(&input(&all, &tenants, NOW + SIXTY)?, &spy, &lossy, first, &never);
    assert_eq!(held.suppressed_losses, TWO);
    assert_eq!(second.suppressed.values().copied().collect::<Vec<_>>(), vec![TWO]);
    let before = spy.stored.borrow().len();
    let (third, _) = run(&input(&all, &tenants, NOW + LOSS_ALERT_INTERVAL_SECONDS)?, &spy, &lossy, second, &never);
    let stored = spy.stored.borrow();
    let tags: Vec<Option<&String>> = stored
        .iter()
        .skip(before)
        .filter(|record| is_loss(record))
        .map(|record| record.group.get(SUPPRESSED_FIELD))
        .collect();
    assert_eq!(tags.len(), TWO);
    assert!(tags.iter().all(|tag| *tag == Some(&TWO.to_string())));
    assert!(third.suppressed.is_empty());
    let plain = stored.iter().find(|record| !is_loss(record));
    let untouched = plain.map(|record| tagged(record, TWO));
    assert_eq!(untouched.as_ref(), plain);
    Ok(())
}
