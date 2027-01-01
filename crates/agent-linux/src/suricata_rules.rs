//! Tells the platform when the rules of Suricata are old: one look an hour at the date the daily refresh leaves behind.

use crate::blocking::{on_thread, RULES_SITE, RULES_THREAD};
use crate::error::SourceError;
use crate::exec_events::{now_text, with_host};
use crate::model::{RulesEnv, RulesMemory, RulesState};
use crate::spool::append_within;
use crate::trusted::read_trusted_capped;
use crate::types::{SharedSource, SharedSuricata};
use agent_channel::types::{ClockFn, PauseFn};
use core_audit::ecs::ECS_VERSION;
use serde_json::json;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;


/// Written by the job of `suricata.sh` after a refresh whose rules were loaded: seconds since 1970 and a line feed.
pub const RULES_DATE_PATH: &str = "/var/lib/ostyr-suricata-rules/updated";


pub const RULES_DATE_BYTES: u64 = 32;


/// The setting is read this often; the file is looked at every `RULES_LOOK_SECONDS`.
pub const RULES_POLL_SECONDS: u64 = 60;


pub const RULES_LOOK_SECONDS: u64 = 3_600;


pub const RULES_OLD_SECONDS: u64 = 604_800;


/// A date further in the future than this says nothing.
pub const RULES_FUTURE_SECONDS: u64 = 86_400;


/// `old` and `unknown` are told again this often while they last.
pub const RULES_REPEAT_SECONDS: u64 = 86_400;


/// `unknown` waits this long before the first line after a start: the first refresh may still be running.
pub const RULES_HOLD_SECONDS: u64 = 3_600;


pub const RULES_DATASET: &str = "ostyr.suricata_rules";


/// The word of a state, the `event.action` of its line.
pub fn rules_action(state: RulesState) -> &'static str {
    match state {
        RulesState::Fresh => "rules_fresh",
        RulesState::Old => "rules_old",
        RulesState::Unknown => "rules_unknown",
    }
}


/// The date of the file: digits and at most one line feed, nothing else.
pub fn parse_date(bytes: &[u8]) -> Option<u64> {
    let digits = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    std::str::from_utf8(digits)
        .ok()
        .filter(|text| text.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|text| text.parse().ok())
}


/// One bounded read of the file, judged on its handle; a refusal is logged without a byte of the file.
pub fn read_date(path: &Path) -> Option<u64> {
    read_trusted_capped(path, RULES_DATE_BYTES)
        .inspect_err(|error| tracing::info!(%error, "date of the Suricata rules not read"))
        .ok()
        .and_then(|bytes| parse_date(&bytes))
}


pub fn state_at(date: Option<u64>, wall: u64) -> RulesState {
    match date {
        Some(updated) if wall.saturating_sub(updated) > RULES_OLD_SECONDS => RulesState::Old,
        Some(updated) if updated <= wall.saturating_add(RULES_FUTURE_SECONDS) => RulesState::Fresh,
        _ => RulesState::Unknown,
    }
}


/// Whether this look sends a line: a change of state, a day of `old` or `unknown`, and at first `old` at once or `unknown` after its hold.
pub fn is_told(memory: &RulesMemory, state: RulesState, now: u64) -> bool {
    match (memory.told, state) {
        (Some((known, told_at)), _) if known == state => state != RulesState::Fresh && now.saturating_sub(told_at) >= RULES_REPEAT_SECONDS,
        (Some(_), _) | (None, RulesState::Old) => true,
        (None, RulesState::Fresh) => false,
        (None, RulesState::Unknown) => memory.unknown_since.is_some_and(|since| now.saturating_sub(since) >= RULES_HOLD_SECONDS),
    }
}


/// The memory after a look: a state is remembered once its line is queued, or when it is a first `fresh`, which has none.
pub fn remembered(memory: RulesMemory, state: RulesState, queued: bool, now: u64) -> RulesMemory {
    let silent = memory.told.is_none() && state == RulesState::Fresh;
    RulesMemory {
        looked_at: Some(now),
        unknown_since: (state == RulesState::Unknown).then_some(memory.unknown_since.unwrap_or(now)),
        told: if queued || silent { Some((state, now)) } else { memory.told },
    }
}


/// The line of a state: fixed words only, nothing of the file.
pub fn rules_line(state: RulesState, timestamp: &str, host: Option<&str>) -> String {
    let event = json!({
        "@timestamp": timestamp,
        "ecs": {"version": ECS_VERSION},
        "event": {"kind": "event", "category": ["host"], "type": ["info"], "dataset": RULES_DATASET, "action": rules_action(state)},
    });
    with_host(event, host).to_string()
}


/// One look on its own thread: read, decide, queue the line under the whole bound of the spool, then remember.
pub fn look(env: &RulesEnv, memory: RulesMemory, max_spool_bytes: u64, now: u64, wall: u64) -> Result<RulesMemory, SourceError> {
    let state = state_at(read_date(&env.path), wall);
    let action = rules_action(state);
    let queued = if is_told(&memory, state, now) {
        let line = rules_line(state, &now_text(), env.host.as_deref());
        let written = append_within(&env.lock, &env.spool, &env.sending, max_spool_bytes, &[line])?;
        tracing::warn!(action, written, "state of the Suricata rules");
        written
    } else {
        false
    };
    Ok(remembered(memory, state, queued, now))
}


/// Polls `max_polls` times: with the `suricata` section on, one look an hour; off, nothing is read and what was known is forgotten. A failing spool write ends the agent.
pub async fn run_rules(
    suricata: &SharedSuricata,
    source: &SharedSource,
    env: &Arc<RulesEnv>,
    max_polls: u64,
    pause: &PauseFn,
    monotonic: &ClockFn,
    wall: &ClockFn,
) -> Result<(), SourceError> {
    let mut memory = RulesMemory::default();
    for _ in 0..max_polls {
        let now = monotonic();
        let enabled = suricata.load().enabled;
        let due = memory.looked_at.is_none_or(|looked| now.saturating_sub(looked) >= RULES_LOOK_SECONDS);
        if !enabled {
            memory = RulesMemory::default();
        } else if due {
            let (shared, max_spool_bytes, wall_now) = (Arc::clone(env), source.load().max_spool_bytes, wall());
            memory = on_thread(env.spawn, RULES_SITE, RULES_THREAD, move || {
                look(&shared, memory, max_spool_bytes, now, wall_now)
            })
            .await
            .inspect_err(|error| tracing::warn!(%error, "look at the Suricata rules not started"))
            .ok()
            .transpose()
            .inspect_err(|error| tracing::error!(%error, "state of the Suricata rules not spooled, the agent stops"))?
            .unwrap_or(memory);
        }
        pause(Duration::from_secs(RULES_POLL_SECONDS)).await;
    }
    Ok(())
}
