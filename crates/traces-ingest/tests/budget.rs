mod common;


use common::types::TestResult;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};
use traces_ingest::budget::{
    admit, allowed_rows, generation_of, give_back, limited_requests, limited_rows, nanos_of, since, take, SpanBudget, WindowState,
};
use traces_ingest::model::Limits;


const BUDGET: u64 = 10;


const WINDOW: u64 = 60;


const FLOOD: usize = 25;


const OVER: usize = 15;


const SMALL: usize = 3;


const FOUR: usize = 4;


const SIX: usize = 6;


const SEVEN: usize = 7;


const HOT: usize = 100;


const NEXT_WINDOW: u64 = 61;


const INSIDE: u64 = 59;


const LATER: u64 = 62;


const TWO_WINDOWS: u64 = 120;


const AFTER: u64 = 121;


const SHORT_WINDOW: u64 = 30;


const MIDDLE: u64 = 40;


const THREADS: usize = 16;


const PER_THREAD: usize = 5;


const TWICE: u64 = 2;


const THRICE: u64 = 3;


fn limits(budget: u64, window: u64) -> Limits {
    Limits {
        max_spans_per_window: budget,
        window_seconds: window,
        ..Limits::default()
    }
}


fn at(seconds: u64) -> impl Fn() -> Duration {
    move || Duration::from_secs(seconds)
}


fn used(budget: &SpanBudget) -> Result<u64, Box<dyn std::error::Error>> {
    Ok(budget.state.lock().map_err(|_| "poisoned")?.used)
}


#[test]
fn spans_past_the_budget_are_limited_and_the_window_restarts_on_time() -> TestResult {
    let budget = SpanBudget::default();
    let small = limits(BUDGET, WINDOW);
    let first = admit(&budget, &small, &at(0), FLOOD);
    assert_eq!(
        (allowed_rows(&first), limited_rows(&first), limited_requests(&first)),
        (BUDGET as usize, OVER, 1)
    );
    let same = admit(&budget, &small, &at(INSIDE), SMALL);
    assert_eq!((allowed_rows(&same), limited_rows(&same), limited_requests(&same)), (0, SMALL, TWICE));
    let third = admit(&budget, &small, &at(INSIDE), 1);
    assert_eq!((allowed_rows(&third), limited_rows(&third), limited_requests(&third)), (0, 1, THRICE));
    let fresh = admit(&budget, &small, &at(WINDOW), FOUR);
    assert_eq!((allowed_rows(&fresh), limited_rows(&fresh), limited_requests(&fresh)), (FOUR, 0, THRICE));
    let rest = admit(&budget, &small, &at(WINDOW), SEVEN);
    assert_eq!((allowed_rows(&rest), limited_rows(&rest)), (SIX, 1));
    Ok(())
}


#[test]
fn the_boundary_reproduction_stores_at_most_the_budget_per_window() -> TestResult {
    let budget = SpanBudget::default();
    let small = limits(BUDGET, WINDOW);
    let sizes = BUDGET as usize;
    let first = admit(&budget, &small, &at(0), sizes);
    let second = admit(&budget, &small, &at(NEXT_WINDOW), sizes);
    let third = admit(&budget, &small, &at(NEXT_WINDOW), sizes);
    let fourth = admit(&budget, &small, &at(LATER), sizes);
    assert_eq!(
        (allowed_rows(&first), allowed_rows(&second), allowed_rows(&third), allowed_rows(&fourth)),
        (sizes, sizes, 0, 0)
    );
    assert_eq!(generation_of(&first) + 1, generation_of(&second));
    assert_eq!(generation_of(&second), generation_of(&fourth));
    Ok(())
}


#[test]
fn a_reading_below_the_window_start_never_reopens_the_window() -> TestResult {
    let budget = SpanBudget::default();
    let small = limits(BUDGET, WINDOW);
    let sizes = BUDGET as usize;
    let readings = [0, NEXT_WINDOW, INSIDE, LATER];
    let stored: Vec<usize> = readings
        .iter()
        .map(|second| allowed_rows(&admit(&budget, &small, &at(*second), sizes)))
        .collect();
    assert_eq!(stored, vec![sizes, sizes, 0, 0]);
    Ok(())
}


#[test]
fn requests_in_one_window_share_one_budget_in_any_order() -> TestResult {
    let budget = SpanBudget::default();
    let small = limits(BUDGET, WINDOW);
    let late = admit(&budget, &small, &at(INSIDE), SIX);
    let early = admit(&budget, &small, &at(INSIDE), SIX);
    assert_eq!((allowed_rows(&late), allowed_rows(&early)), (SIX, FOUR));
    assert_eq!(used(&budget)?, BUDGET);
    Ok(())
}


#[test]
fn the_window_opens_exactly_at_start_plus_length() -> TestResult {
    let budget = SpanBudget::default();
    let small = limits(BUDGET, WINDOW);
    let first = admit(&budget, &small, &at(0), BUDGET as usize);
    let last_second = admit(&budget, &small, &at(INSIDE), 1);
    let boundary = admit(&budget, &small, &at(WINDOW), 1);
    assert_eq!(
        (generation_of(&first), generation_of(&last_second), generation_of(&boundary)),
        (1, 1, TWICE)
    );
    assert_eq!((allowed_rows(&last_second), allowed_rows(&boundary)), (0, 1));
    Ok(())
}


#[test]
fn a_give_back_inside_its_window_restores_exactly_what_it_took() -> TestResult {
    let budget = SpanBudget::default();
    let small = limits(BUDGET, WINDOW);
    let first = admit(&budget, &small, &at(0), FOUR);
    let second = admit(&budget, &small, &at(0), SIX);
    assert_eq!(used(&budget)?, BUDGET);
    assert_eq!(give_back(&budget, first, 1), 0);
    assert_eq!(used(&budget)?, BUDGET - 1);
    assert_eq!(give_back(&budget, second, SIX), 0);
    assert_eq!(used(&budget)?, FOUR as u64 - 1);
    Ok(())
}


#[test]
fn a_give_back_larger_than_the_charge_restores_only_the_charge() -> TestResult {
    let budget = SpanBudget::default();
    let small = limits(BUDGET, WINDOW);
    let first = admit(&budget, &small, &at(0), FOUR);
    let _other = admit(&budget, &small, &at(0), SIX);
    assert_eq!(give_back(&budget, first, HOT), 0);
    assert_eq!(used(&budget)?, SIX as u64);
    Ok(())
}


#[test]
fn a_give_back_across_a_boundary_is_dropped_and_counted() -> TestResult {
    let budget = SpanBudget::default();
    let small = limits(BUDGET, WINDOW);
    let old = admit(&budget, &small, &at(INSIDE), BUDGET as usize);
    let current = admit(&budget, &small, &at(TWO_WINDOWS), BUDGET as usize);
    assert_eq!(give_back(&budget, old, BUDGET as usize), BUDGET);
    assert_eq!(used(&budget)?, BUDGET);
    let after = admit(&budget, &small, &at(AFTER), BUDGET as usize);
    assert_eq!((allowed_rows(&current), allowed_rows(&after)), (BUDGET as usize, 0));
    let state = budget.state.lock().map_err(|_| "poisoned")?;
    assert_eq!((state.give_back_expired, state.expired_events), (BUDGET, 1));
    Ok(())
}


#[test]
fn a_give_back_after_many_windows_is_dropped_each_time() -> TestResult {
    let budget = SpanBudget::default();
    let small = limits(BUDGET, WINDOW);
    let old = admit(&budget, &small, &at(0), FOUR);
    let mut windows = (1..=SEVEN as u64).map(|window| admit(&budget, &small, &at(window * WINDOW), SMALL));
    assert!(windows.all(|admission| allowed_rows(&admission) == SMALL));
    assert_eq!(give_back(&budget, old, FOUR), FOUR as u64);
    assert_eq!(used(&budget)?, SMALL as u64);
    Ok(())
}


#[test]
fn a_zero_give_back_across_a_boundary_counts_nothing() -> TestResult {
    let budget = SpanBudget::default();
    let small = limits(BUDGET, WINDOW);
    let old = admit(&budget, &small, &at(0), FOUR);
    let _next = admit(&budget, &small, &at(WINDOW), FOUR);
    assert_eq!(give_back(&budget, old, 0), 0);
    assert_eq!(budget.state.lock().map_err(|_| "poisoned")?.expired_events, 0);
    Ok(())
}


#[test]
fn a_window_length_reload_never_resets_or_freezes_the_budget() -> TestResult {
    let budget = SpanBudget::default();
    let long = limits(BUDGET, WINDOW);
    let short = limits(BUDGET, SHORT_WINDOW);
    let steps = [
        (&long, 0, FOUR),
        (&short, MIDDLE, FOUR),
        (&long, MIDDLE + 1, FOUR),
        (&short, MIDDLE + TWICE, FOUR),
    ];
    let total: usize = steps
        .iter()
        .map(|(snapshot, second, wanted)| allowed_rows(&admit(&budget, snapshot, &at(*second), *wanted)))
        .sum();
    assert_eq!(total, BUDGET as usize);
    let reopened = admit(&budget, &short, &at(WINDOW), 1);
    assert_eq!(allowed_rows(&reopened), 1);
    let fresh = SpanBudget::default();
    assert_eq!(allowed_rows(&admit(&fresh, &short, &at(0), BUDGET as usize)), BUDGET as usize);
    assert_eq!(allowed_rows(&admit(&fresh, &long, &at(SHORT_WINDOW), 1)), 1);
    Ok(())
}


#[test]
fn the_cap_compared_is_the_admitting_requests_own() -> TestResult {
    let budget = SpanBudget::default();
    let tight = limits(FOUR as u64, WINDOW);
    let roomy = limits(BUDGET, WINDOW);
    assert_eq!(allowed_rows(&admit(&budget, &tight, &at(0), SIX)), FOUR);
    assert_eq!(allowed_rows(&admit(&budget, &roomy, &at(0), SEVEN)), SIX);
    Ok(())
}


#[test]
fn sixteen_threads_around_a_boundary_stay_within_the_budget_of_each_window() -> TestResult {
    let budget = SpanBudget::default();
    let seconds = AtomicU64::new(INSIDE);
    let barrier = Barrier::new(THREADS);
    let stored = AtomicUsize::new(0);
    let small = limits(BUDGET, WINDOW);
    let clock = || Duration::from_secs(seconds.load(Ordering::SeqCst));
    let joined = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..THREADS)
            .map(|_| {
                scope.spawn(|| {
                    barrier.wait();
                    stored.fetch_add(allowed_rows(&admit(&budget, &small, &clock, PER_THREAD)), Ordering::SeqCst);
                    barrier.wait();
                    seconds.store(WINDOW + INSIDE, Ordering::SeqCst);
                    barrier.wait();
                    stored.fetch_add(allowed_rows(&admit(&budget, &small, &clock, PER_THREAD)), Ordering::SeqCst);
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().map_err(|_| "thread panicked"))
            .collect::<Result<Vec<_>, _>>()
    })?;
    assert_eq!(joined.len(), THREADS);
    assert_eq!(stored.load(Ordering::SeqCst), TWICE as usize * BUDGET as usize);
    Ok(())
}


#[test]
fn a_budget_larger_than_the_request_admits_all_and_counts_no_cut() -> TestResult {
    let mut state = WindowState::default();
    let taken = take(&mut state, &limits(u64::MAX, u64::MAX), 0, SEVEN);
    assert_eq!(
        (allowed_rows(&taken), limited_rows(&taken), limited_requests(&taken), state.used),
        (SEVEN, 0, 0, SEVEN as u64)
    );
    Ok(())
}


#[test]
fn the_monotonic_reading_saturates_and_the_real_clock_never_steps_back() -> TestResult {
    assert_eq!(nanos_of(&|| Duration::MAX), u64::MAX);
    let origin = Instant::now();
    let first = since(origin);
    assert!(since(origin) >= first);
    Ok(())
}


#[test]
fn a_poisoned_lock_still_serves_the_plain_numbers() -> TestResult {
    let budget = Arc::new(SpanBudget::default());
    let poisoning = Arc::clone(&budget);
    let outcome = std::thread::spawn(move || {
        let _guard = poisoning.state.lock();
        std::panic::resume_unwind(Box::new("poison the lock"))
    })
    .join();
    assert!(outcome.is_err());
    assert!(budget.state.is_poisoned());
    let admission = admit(&budget, &limits(BUDGET, WINDOW), &at(0), FOUR);
    assert_eq!(allowed_rows(&admission), FOUR);
    assert_eq!(give_back(&budget, admission, FOUR), 0);
    Ok(())
}
