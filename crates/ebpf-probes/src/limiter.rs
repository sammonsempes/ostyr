//! Per-second budget of one probe and its shares by user, driven by an injected monotonic clock value.

use crate::types::UidFn;
use std::collections::BTreeMap;


pub const MAX_EXEC_EVENTS_PER_SECOND: u32 = 1000;


/// The part of the exec budget all users but root share: root always keeps the rest.
pub const MAX_NON_ROOT_EXEC_EVENTS_PER_SECOND: u32 = 750;


/// The part of the exec budget one user but root can take (the crate rules file holds the measure).
pub const MAX_USER_EXEC_EVENTS_PER_SECOND: u32 = 700;


pub const ROOT_UID: u32 = 0;


pub const MAX_FILE_EVENTS_PER_SECOND: u32 = 1000;


pub const NANOS_PER_SECOND: u64 = 1_000_000_000;


/// The shares of a budget: how the uid of a record is read, and the most records one window admits from all users but root and from any one of them.
#[derive(Clone, Copy, Debug)]
pub struct UserShares<Item> {
    pub uid_of: UidFn<Item>,
    pub all_users: u32,
    pub one_user: u32,
}


/// `by_uid` counts what the current window admitted from each user but root, so it never holds more entries than `UserShares::all_users`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Limiter {
    pub window_start_ns: u64,
    pub admitted: u32,
    pub admitted_users: u32,
    pub by_uid: BTreeMap<u32, u32>,
    pub dropped: u64,
}


fn open_window(limiter: &mut Limiter, now_ns: u64) {
    let window_over = now_ns.saturating_sub(limiter.window_start_ns) >= NANOS_PER_SECOND;
    if window_over {
        limiter.window_start_ns = now_ns;
        limiter.admitted = 0;
        limiter.admitted_users = 0;
        limiter.by_uid.clear();
    }
}


fn settle(limiter: &mut Limiter, allowed: bool) -> bool {
    if allowed {
        limiter.admitted = limiter.admitted.saturating_add(1);
    } else {
        limiter.dropped = limiter.dropped.saturating_add(1);
    }
    allowed
}


/// Admits one event when the budget `per_second` of the current one-second window allows it; a clock that steps backwards never opens a window.
pub fn admit(limiter: &mut Limiter, now_ns: u64, per_second: u32) -> bool {
    open_window(limiter, now_ns);
    let allowed = limiter.admitted < per_second;
    settle(limiter, allowed)
}


/// Admits one event of `uid` as `admit` does, and for a user but root only within the shares; root is held to the whole budget alone.
pub fn admit_user<Item>(limiter: &mut Limiter, now_ns: u64, uid: u32, per_second: u32, shares: &UserShares<Item>) -> bool {
    open_window(limiter, now_ns);
    let is_user = uid != ROOT_UID;
    let taken = limiter.by_uid.get(&uid).copied().unwrap_or(0);
    let within_share = !is_user || (limiter.admitted_users < shares.all_users && taken < shares.one_user);
    let allowed = limiter.admitted < per_second && within_share;
    if allowed && is_user {
        limiter.admitted_users = limiter.admitted_users.saturating_add(1);
        limiter.by_uid.insert(uid, taken.saturating_add(1));
    }
    settle(limiter, allowed)
}


/// Returns the number of events dropped since the last call and resets it.
pub fn take_dropped(limiter: &mut Limiter) -> u64 {
    std::mem::take(&mut limiter.dropped)
}
