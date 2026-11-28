use crate::model::Limits;
use std::sync::{Mutex, PoisonError};


pub const NANOS_PER_SECOND: u64 = 1_000_000_000;


/// The spans admitted in the current window and the requests that were cut; plain numbers, so a poisoned lock is still readable.
#[derive(Debug, Default)]
pub struct WindowState {
    pub start_nanos: Option<u64>,
    pub used: u64,
    pub limited_requests: u64,
}


/// The process-wide span budget of the one tenant this process serves, shared by every sender.
#[derive(Debug, Default)]
pub struct SpanBudget {
    pub state: Mutex<WindowState>,
}


/// How many rows of a request fit in the window, how many do not, and how many requests were cut so far.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Admission {
    pub allowed: usize,
    pub limited: usize,
    pub limited_requests: u64,
}


/// What a request is processed with besides its settings: the sampling, the budget and the injected clock.
#[derive(Debug, Clone, Copy)]
pub struct Context<'a> {
    pub sampling: &'a crate::sampling::Sampling,
    pub budget: &'a SpanBudget,
    pub now_nanos: u64,
}


/// The window restarts at `now` once `window_seconds` have passed since its start (a clock stepped back before the start also restarts it).
pub fn take(state: &mut WindowState, limits: &Limits, now_nanos: u64, wanted: usize) -> Admission {
    let window_nanos = limits.window_seconds.saturating_mul(NANOS_PER_SECOND);
    let current = state
        .start_nanos
        .is_some_and(|start| now_nanos >= start && now_nanos - start < window_nanos);
    if !current {
        state.start_nanos = Some(now_nanos);
        state.used = 0;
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


/// Takes `wanted` spans from the budget on the snapshot's limits; the rows past it are the caller's to drop.
pub fn admit(budget: &SpanBudget, limits: &Limits, now_nanos: u64, wanted: usize) -> Admission {
    let admission = {
        let mut state = budget.state.lock().unwrap_or_else(PoisonError::into_inner);
        take(&mut state, limits, now_nanos, wanted)
    };
    note_limited(&admission);
    admission
}


/// Gives back rows that were charged but not stored (unsent batches, refused rows), so a retry in the same window is not cut for them.
pub fn give_back(budget: &SpanBudget, rows: usize) {
    let mut state = budget.state.lock().unwrap_or_else(PoisonError::into_inner);
    state.used = state.used.saturating_sub(u64::try_from(rows).unwrap_or(u64::MAX));
}
