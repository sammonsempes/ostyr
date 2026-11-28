use crate::model::Limits;
use crate::types::MonotonicFn;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};


pub const NANOS_PER_SECOND: u64 = 1_000_000_000;


/// The open window (`generation` 0 means none yet), its spans and the counters; plain numbers, so a poisoned lock is still readable.
#[derive(Debug, Default)]
pub struct WindowState {
    pub start_nanos: u64,
    pub length_nanos: u64,
    pub used: u64,
    pub generation: u64,
    pub limited_requests: u64,
    pub give_back_expired: u64,
    pub expired_events: u64,
}


/// The process-wide span budget of the one tenant this process serves, shared by every sender.
#[derive(Debug, Default)]
pub struct SpanBudget {
    pub state: Mutex<WindowState>,
}


#[doc = "What a request got: rows that fit, rows cut, requests cut so far, and the window charged (one give-back, by value); only `admit` builds it.\n\n```compile_fail,E0451\nlet _forged = traces_ingest::budget::Admission {\n    allowed: 1,\n    limited: 0,\n    limited_requests: 0,\n    generation: 1,\n};\n```\n"]
#[derive(Debug, PartialEq, Eq)]
pub struct Admission {
    allowed: usize,
    limited: usize,
    limited_requests: u64,
    generation: u64,
}


/// The rows of the request that fit the budget.
pub fn allowed_rows(admission: &Admission) -> usize {
    admission.allowed
}


/// The rows of the request cut by the budget.
pub fn limited_rows(admission: &Admission) -> usize {
    admission.limited
}


/// The number of requests cut so far, this one included.
pub fn limited_requests(admission: &Admission) -> u64 {
    admission.limited_requests
}


/// The window this admission charged.
pub fn generation_of(admission: &Admission) -> u64 {
    admission.generation
}


/// What a request is processed with besides its settings: sampling, budget, the wall clock that stamps spans and the monotonic window clock.
#[derive(Clone, Copy)]
pub struct Context<'a> {
    pub sampling: &'a crate::sampling::Sampling,
    pub budget: &'a SpanBudget,
    pub now_nanos: u64,
    pub monotonic: &'a MonotonicFn<'a>,
}


/// The time since `origin` on the monotonic clock; never a subtraction that can fail.
pub fn since(origin: Instant) -> Duration {
    Instant::now().saturating_duration_since(origin)
}


/// A monotonic reading in nanoseconds, saturating.
pub fn nanos_of(monotonic: &MonotonicFn) -> u64 {
    u64::try_from(monotonic().as_nanos()).unwrap_or(u64::MAX)
}


/// A new window opens when none exists or the open one has run its own length; its length is fixed then, from the opening request's limits.
pub fn take(state: &mut WindowState, limits: &Limits, elapsed_nanos: u64, wanted: usize) -> Admission {
    let open = state.generation > 0 && elapsed_nanos < state.start_nanos.saturating_add(state.length_nanos);
    if !open {
        state.start_nanos = elapsed_nanos;
        state.length_nanos = limits.window_seconds.saturating_mul(NANOS_PER_SECOND);
        state.used = 0;
        state.generation = state.generation.saturating_add(1);
    }
    let remaining = limits.max_spans_per_window.saturating_sub(state.used);
    let allowed = usize::try_from(remaining).map_or(wanted, |room| room.min(wanted));
    state.used = state.used.saturating_add(u64::try_from(allowed).unwrap_or(u64::MAX));
    let limited = wanted - allowed;
    state.limited_requests = state.limited_requests.saturating_add(u64::from(limited > 0));
    Admission {
        allowed,
        limited,
        limited_requests: state.limited_requests,
        generation: state.generation,
    }
}


/// A warning at the first cut request and at each power of two after it.
pub fn note_limited(admission: &Admission) {
    let requests = admission.limited_requests;
    let due = admission.limited > 0 && requests.is_power_of_two();
    if due {
        tracing::warn!(requests, "traces span budget reached, spans rejected");
    }
}


/// Takes `wanted` spans on the snapshot's limits, reading the monotonic clock under the lock; the rows past the budget are the caller's to drop.
pub fn admit(budget: &SpanBudget, limits: &Limits, monotonic: &MonotonicFn, wanted: usize) -> Admission {
    let admission = {
        let mut state = budget.state.lock().unwrap_or_else(PoisonError::into_inner);
        let elapsed_nanos = nanos_of(monotonic);
        take(&mut state, limits, elapsed_nanos, wanted)
    };
    note_limited(&admission);
    admission
}


/// A warning at the first expired give-back and at each power of two after it.
pub fn note_expired(expired: u64, events: u64) {
    let due = expired > 0 && events.is_power_of_two();
    if due {
        tracing::warn!(events, expired, "traces span give-back dropped, its window had ended");
    }
}


/// Gives back at most the rows the admission charged, only while its window is the open one; returns the rows dropped because it had ended.
pub fn give_back(budget: &SpanBudget, admission: Admission, rows: usize) -> u64 {
    let returned = u64::try_from(rows.min(admission.allowed)).unwrap_or(u64::MAX);
    let (expired, events) = {
        let mut state = budget.state.lock().unwrap_or_else(PoisonError::into_inner);
        let live = state.generation == admission.generation;
        let (restored, expired) = if live { (returned, 0) } else { (0, returned) };
        state.used = state.used.saturating_sub(restored);
        state.give_back_expired = state.give_back_expired.saturating_add(expired);
        state.expired_events = state.expired_events.saturating_add(u64::from(expired > 0));
        (expired, state.expired_events)
    };
    note_expired(expired, events);
    expired
}
