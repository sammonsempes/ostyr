mod common;


use common::types::TestResult;
use std::sync::Arc;
use traces_ingest::budget::{admit, take, SpanBudget, WindowState};
use traces_ingest::model::Limits;


const NOW: u64 = 1_700_000_000_000_000_000;


const NANOS: u64 = 1_000_000_000;


const DAY: u64 = 86_400 * NANOS;


const HALF_DAY: u64 = 43_200 * NANOS;


const BUDGET: u64 = 10;


const WINDOW: u64 = 5;


const FLOOD: usize = 25;


const OVER: usize = 15;


const SMALL: usize = 3;


const FOUR: usize = 4;


const SEVEN: usize = 7;


const SIX: usize = 6;


const TWICE: u64 = 2;


const THRICE: u64 = 3;


fn limits(budget: u64, window: u64) -> Limits {
    Limits {
        max_spans_per_window: budget,
        window_seconds: window,
        ..Limits::default()
    }
}


#[test]
fn spans_past_the_budget_are_limited_and_the_window_restarts_on_time() -> TestResult {
    let budget = SpanBudget::default();
    let small = limits(BUDGET, WINDOW);
    let inside = NOW + (WINDOW - 1) * NANOS;
    let first = admit(&budget, &small, NOW, FLOOD);
    assert_eq!((first.allowed, first.limited, first.limited_requests), (BUDGET as usize, OVER, 1));
    let same = admit(&budget, &small, inside, SMALL);
    assert_eq!((same.allowed, same.limited, same.limited_requests), (0, SMALL, TWICE));
    let third = admit(&budget, &small, inside, 1);
    assert_eq!((third.allowed, third.limited, third.limited_requests), (0, 1, THRICE));
    let fresh = admit(&budget, &small, NOW + WINDOW * NANOS, FOUR);
    assert_eq!((fresh.allowed, fresh.limited, fresh.limited_requests), (FOUR, 0, THRICE));
    let rest = admit(&budget, &small, NOW + WINDOW * NANOS, SEVEN);
    assert_eq!((rest.allowed, rest.limited), (SIX, 1));
    Ok(())
}


#[test]
fn a_clock_stepping_back_restarts_the_window_and_a_zero_request_costs_nothing() -> TestResult {
    let budget = SpanBudget::default();
    let small = limits(BUDGET, WINDOW);
    assert_eq!(admit(&budget, &small, NOW + DAY, BUDGET as usize).limited, 0);
    assert_eq!(admit(&budget, &small, NOW + HALF_DAY, FOUR).allowed, FOUR);
    assert_eq!(admit(&budget, &small, NOW + HALF_DAY, SIX).allowed, SIX);
    assert_eq!(admit(&budget, &small, NOW + HALF_DAY, 1).allowed, 0);
    let none = admit(&budget, &small, NOW, 0);
    assert_eq!((none.allowed, none.limited), (0, 0));
    Ok(())
}


#[test]
fn a_budget_larger_than_the_request_admits_all_and_counts_no_cut() -> TestResult {
    let mut state = WindowState::default();
    let taken = take(&mut state, &limits(u64::MAX, u64::MAX), NOW, SEVEN);
    assert_eq!(
        (taken.allowed, taken.limited, taken.limited_requests, state.used),
        (SEVEN, 0, 0, SEVEN as u64)
    );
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
    assert_eq!(admit(&budget, &limits(BUDGET, WINDOW), NOW, FOUR).allowed, FOUR);
    Ok(())
}
