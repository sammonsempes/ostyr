//! What one certificate may cost the event stream in a minute, so one stolen machine cannot push everyone's events off it.


use crate::error::GatewayError;
use crate::model::{AgentCosts, Refusals};
use agent_channel::model::Identity;
use std::collections::HashSet;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::time::Instant;
use tracing::{debug, warn};


/// What the smallest line costs: a small event takes the readers as long as one of this size.
pub const COST_FLOOR: usize = 2048;


/// The one window of every identity.
pub const COST_WINDOW: Duration = Duration::from_secs(60);


/// Agents named in a warning per summary interval; the summary gives the number of the others.
pub const MAX_WARNED_AGENTS: usize = 64;


/// No code holding the lock can panic, so a poisoned lock still guards consistent data.
pub fn lock_costs(costs: &Mutex<AgentCosts>) -> MutexGuard<'_, AgentCosts> {
    costs.lock().unwrap_or_else(PoisonError::into_inner)
}


/// The largest of what was received and decoded, what is written to the stream, and the floor.
pub fn line_cost(received: usize, written: usize) -> u64 {
    received.max(written).max(COST_FLOOR) as u64
}


/// Empties the table and opens the next window once this one has run its time.
pub fn roll_window(costs: &mut AgentCosts, now: Instant) {
    if costs.opened.is_none_or(|opened| now.duration_since(opened) >= COST_WINDOW) {
        costs.opened = Some(now);
        costs.spent.clear();
    }
}


/// Refuses an identity that has spent its budget; one with any room left may send one more batch, whatever it costs.
pub fn check_room(costs: &mut AgentCosts, identity: &Identity, max: u64, now: Instant) -> Result<(), GatewayError> {
    roll_window(costs, now);
    if costs.spent.get(identity).is_some_and(|spent| *spent >= max) {
        Err(GatewayError::OverBudget { max })
    } else {
        Ok(())
    }
}


/// Checks and pays under the caller's one lock: a refused batch pays nothing.
pub fn pay(costs: &mut AgentCosts, identity: &Identity, cost: u64, max: u64, now: Instant) -> Result<(), GatewayError> {
    check_room(costs, identity, max, now)?;
    let spent = costs.spent.entry(identity.clone()).or_insert(0);
    *spent = spent.saturating_add(cost);
    Ok(())
}


/// No code holding the lock can panic, so a poisoned lock still guards consistent data.
pub fn lock_named(refusals: &Refusals) -> MutexGuard<'_, HashSet<Identity>> {
    refusals.budget_warned.lock().unwrap_or_else(PoisonError::into_inner)
}


/// One warning per agent and summary interval, for the first `MAX_WARNED_AGENTS`; the set holds at most the issued certificates.
pub fn warn_over_budget(refusals: &Refusals, identity: &Identity, budget: u64) {
    let mut warned = lock_named(refusals);
    if warned.insert(identity.clone()) && warned.len() <= MAX_WARNED_AGENTS {
        warn!(tenant = %identity.tenant, agent = %identity.agent_id, budget, "agent over its budget of the minute, its events wait in its spool");
    } else {
        debug!("agent over its budget, already told or counted by the next summary");
    }
}


/// At each summary: the number of agents over their budget that no warning named, then every name is forgotten.
pub fn log_unnamed(refusals: &Refusals) {
    let unnamed = std::mem::take(&mut *lock_named(refusals)).len().saturating_sub(MAX_WARNED_AGENTS);
    if unnamed > 0 {
        warn!(unnamed, "more agents over their budget since the last summary than were named");
    }
}
