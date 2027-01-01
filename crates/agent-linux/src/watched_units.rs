//! Tells the platform when Suricata, or a unit the owner names, stays stopped: one look a minute, and what the last looks have in common.

use crate::blocking::{on_thread, WATCH_UNITS_SITE, WATCH_UNITS_THREAD};
use crate::error::SourceError;
use crate::exec_events::{now_text, with_host};
use crate::model::{LinuxFile, UnitAnswer, UnitLook, UnitMemory, UnitState, UnitsEnv, WatchedUnit, SYSTEMCTL_PATH};
use crate::spool::append_within;
use crate::types::{SharedSource, SharedUnits, UnitMemories};
use agent_channel::types::{ClockFn, PauseFn};
use core_audit::ecs::ECS_VERSION;
use serde_json::json;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;


pub const MAX_WATCHED_UNITS: usize = 16;


pub const MAX_UNIT_BYTES: usize = 128;


/// The value of `suricata.unit` that says "not watched".
pub const NO_UNIT: &str = "none";


pub const UNITS_LOOK_SECONDS: u64 = 60;


/// `stopped` and `unknown` are told again this often while they last.
pub const UNITS_REPEAT_SECONDS: u64 = 86_400;


/// So many looks not running among the last `LOOKS_KEPT` say `stopped`.
pub const LOOKS_DOWN: u32 = 5;


/// So many looks in a row say `running`, or `unknown`.
pub const LOOKS_IN_A_ROW: u32 = 5;


pub const LOOKS_KEPT: u32 = 15;


pub const MAX_WORD_BYTES: usize = 32;


pub const UNITS_DATASET: &str = "ostyr.watched_unit";


pub const LOAD_KEY: &str = "LoadState";


pub const ACTIVE_KEY: &str = "ActiveState";


pub const TYPE_KEY: &str = "Type";


pub const TIMER_SUFFIX: &str = ".timer";


pub const SERVICE_SUFFIX: &str = ".service";


/// The name of a unit: a short list of bytes, no path, no option, a service or a timer.
pub fn is_unit_name(name: &str) -> bool {
    name.len() <= MAX_UNIT_BYTES
        && !name.starts_with(['-', '.'])
        && (name.ends_with(SERVICE_SUFFIX) || name.ends_with(TIMER_SUFFIX))
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'@' | b'.' | b'_' | b':' | b'-'))
}


/// The keys refused, a unit by its position and never by its text.
pub fn invalid_watched_units(file: &LinuxFile) -> Vec<String> {
    let units = &file.watched_units;
    let suricata = &file.suricata.unit;
    let refused_unit = (suricata != NO_UNIT && !is_unit_name(suricata)).then(|| "suricata.unit".to_owned());
    if units.len() > MAX_WATCHED_UNITS {
        refused_unit.into_iter().chain(["watched_units".to_owned()]).collect()
    } else {
        let refused = units
            .iter()
            .enumerate()
            .filter(|(index, name)| !is_unit_name(name) || *name == suricata || units.iter().take(*index).any(|before| before == *name))
            .map(|(index, _)| format!("watched_units[{index}]"));
        refused_unit.into_iter().chain(refused).collect()
    }
}


/// What the settings watch: the unit of Suricata while its section is on, then the units of the list.
pub fn units_of(file: &LinuxFile) -> Vec<WatchedUnit> {
    let suricata = (file.suricata.enabled && file.suricata.unit != NO_UNIT).then(|| WatchedUnit {
        name: file.suricata.unit.clone(),
        suricata: true,
    });
    let named = file.watched_units.iter().map(|name| WatchedUnit {
        name: name.clone(),
        suricata: false,
    });
    suricata.into_iter().chain(named).collect()
}


pub fn look_arguments(name: &str) -> Vec<String> {
    ["show", "--property=LoadState", "--property=ActiveState", "--property=Type", "--", name]
        .map(str::to_owned)
        .to_vec()
}


/// Whether a unit in this state runs; `None` for a word this table does not know.
pub fn is_running(active_state: &str) -> Option<bool> {
    match active_state {
        "active" | "reloading" | "refreshing" => Some(true),
        "inactive" | "failed" | "deactivating" | "activating" | "maintenance" => Some(false),
        _ => None,
    }
}


/// A value of `systemctl show` as systemd writes them: empty, or lower case letters and hyphens.
pub fn is_word(value: &str) -> bool {
    value.len() <= MAX_WORD_BYTES && value.bytes().all(|byte| byte.is_ascii_lowercase() || byte == b'-')
}


/// The answer for a unit when it holds exactly the keys asked, each once: a timer has no `Type`.
pub fn parse_answer(name: &str, text: &str) -> Option<UnitAnswer> {
    let lines: Vec<(&str, &str)> = text
        .strip_suffix('\n')?
        .split('\n')
        .map(|line| line.split_once('='))
        .collect::<Option<_>>()?;
    let keys: &[&str] = if name.ends_with(TIMER_SUFFIX) {
        &[LOAD_KEY, ACTIVE_KEY]
    } else {
        &[LOAD_KEY, ACTIVE_KEY, TYPE_KEY]
    };
    let value = |key: &str| lines.iter().find(|(found, _)| *found == key).map(|(_, value)| *value);
    let whole = lines.len() == keys.len() && keys.iter().all(|key| value(key).is_some_and(is_word));
    let running = value(ACTIVE_KEY).and_then(is_running)?;
    whole.then(|| UnitAnswer {
        running,
        oneshot: value(TYPE_KEY) == Some("oneshot"),
    })
}


/// What one look says: a service that runs and ends, like a backup, is no stopped service between two runs.
pub fn look_of(answer: Option<UnitAnswer>) -> UnitLook {
    match answer {
        None => UnitLook::Unknown,
        Some(UnitAnswer { running: true, .. }) => UnitLook::Running,
        Some(UnitAnswer { oneshot: true, .. }) => UnitLook::Ended,
        Some(_) => UnitLook::Down,
    }
}


/// The memory after a look; an unknown look or an ended job neither adds to the last looks nor clears them.
pub fn after_look(memory: UnitMemory, look: UnitLook) -> UnitMemory {
    let push = |down: u32| (memory.looks << 1 | down) & ((1 << LOOKS_KEPT) - 1);
    match look {
        UnitLook::Running => UnitMemory {
            looks: push(0),
            running: memory.running.saturating_add(1),
            unknown: 0,
            ..memory
        },
        UnitLook::Down => UnitMemory {
            looks: push(1),
            running: 0,
            unknown: 0,
            ..memory
        },
        UnitLook::Ended => UnitMemory { unknown: 0, ..memory },
        UnitLook::Unknown => UnitMemory {
            unknown: memory.unknown.saturating_add(1),
            ..memory
        },
    }
}


/// The state the last looks show; between two states, the one told last still holds.
pub fn state_of(memory: &UnitMemory) -> Option<UnitState> {
    let told = memory.told.map(|(state, _)| state);
    let was_other = told.is_some_and(|state| state != UnitState::Running);
    if memory.unknown >= LOOKS_IN_A_ROW {
        Some(UnitState::Unknown)
    } else if was_other && memory.running >= LOOKS_IN_A_ROW {
        Some(UnitState::Running)
    } else if memory.looks.count_ones() >= LOOKS_DOWN {
        Some(UnitState::Stopped)
    } else {
        told
    }
}


/// Whether a state must be told: a change, or a day since the last line of one that is repeated.
pub fn is_due<State: PartialEq>(told: Option<(State, u64)>, state: State, repeated: bool, now: u64) -> bool {
    told.is_none_or(|(known, told_at)| known != state || (repeated && now.saturating_sub(told_at) >= UNITS_REPEAT_SECONDS))
}


/// The state this look must tell: a change, or a day of `stopped` or `unknown`.
pub fn due_state(memory: &UnitMemory, now: u64) -> Option<UnitState> {
    state_of(memory).filter(|state| is_due(memory.told, *state, *state != UnitState::Running, now))
}


/// The memory once the line is queued; after `running` the looks before it say nothing more.
pub fn after_telling(memory: UnitMemory, state: UnitState, now: u64) -> UnitMemory {
    UnitMemory {
        looks: if state == UnitState::Running { 0 } else { memory.looks },
        told: Some((state, now)),
        ..memory
    }
}


/// The word of a state, the `event.action` of its line.
pub fn unit_action(suricata: bool, state: UnitState) -> &'static str {
    match (suricata, state) {
        (true, UnitState::Stopped) => "suricata_stopped",
        (true, UnitState::Running) => "suricata_running",
        (true, UnitState::Unknown) => "suricata_unknown",
        (false, UnitState::Stopped) => "watched_unit_stopped",
        (false, UnitState::Running) => "watched_unit_running",
        (false, UnitState::Unknown) => "watched_unit_unknown",
    }
}


/// The line of a state: fixed words and the name from the settings, nothing of what the program answered.
pub fn unit_line(unit: &WatchedUnit, state: UnitState, timestamp: &str, host: Option<&str>) -> String {
    let action = unit_action(unit.suricata, state);
    let event = json!({
        "@timestamp": timestamp,
        "ecs": {"version": ECS_VERSION},
        "event": {"kind": "event", "category": ["host"], "type": ["info"], "dataset": UNITS_DATASET, "action": action},
        "service": {"name": unit.name},
    });
    with_host(event, host).to_string()
}


/// Queues one line under the whole bound of the spool, on its own thread; false when there is no room or no thread.
pub async fn queue_line(env: &Arc<UnitsEnv>, line: String, max_spool_bytes: u64) -> Result<bool, SourceError> {
    let shared = Arc::clone(env);
    on_thread(env.spawn, WATCH_UNITS_SITE, WATCH_UNITS_THREAD, move || {
        append_within(&shared.lock, &shared.spool, &shared.sending, max_spool_bytes, &[line])
    })
    .await
    .inspect_err(|error| tracing::warn!(%error, "line of a watched unit not queued"))
    .ok()
    .transpose()
    .map(|queued| queued.unwrap_or(false))
    .inspect_err(|error| tracing::error!(%error, "state of a watched unit not spooled, the agent stops"))
    .map_err(SourceError::from)
}


/// One look at one unit, and its line when one is due: queued first, remembered after.
pub async fn look_at(env: &Arc<UnitsEnv>, unit: &WatchedUnit, memory: UnitMemory, max_spool_bytes: u64, now: u64) -> Result<UnitMemory, SourceError> {
    let name = unit.name.as_str();
    let answer = (env.run)(PathBuf::from(SYSTEMCTL_PATH), look_arguments(name))
        .await
        .inspect_err(|error| tracing::warn!(%error, name, "watched unit not read"))
        .ok()
        .and_then(|text| parse_answer(name, &text));
    let look = look_of(answer);
    if look == UnitLook::Ended && !memory.hinted {
        tracing::warn!(name, "a job that runs and ends is not watched, watch its timer instead");
    }
    let seen = UnitMemory {
        hinted: memory.hinted || look == UnitLook::Ended,
        ..after_look(memory, look)
    };
    let queued = match due_state(&seen, now) {
        Some(state) => {
            let action = unit_action(unit.suricata, state);
            let written = queue_line(env, unit_line(unit, state, &now_text(), env.host.as_deref()), max_spool_bytes).await?;
            tracing::warn!(name, action, written, "state of a watched unit");
            written.then_some(state)
        }
        None => None,
    };
    Ok(queued.map_or(seen, |state| after_telling(seen, state, now)))
}


/// Looks `max_rounds` times at every unit of the settings, one after the other, a minute from start to start; a unit that left them is forgotten. A failing spool write ends the agent.
pub async fn run_units(
    units: &SharedUnits,
    source: &SharedSource,
    env: &Arc<UnitsEnv>,
    max_rounds: u64,
    pause: &PauseFn,
    monotonic: &ClockFn,
) -> Result<(), SourceError> {
    let mut memories = UnitMemories::new();
    for _ in 0..max_rounds {
        let started = monotonic();
        let (watched, max_spool_bytes) = (units.load_full(), source.load().max_spool_bytes);
        memories.retain(|unit, _| watched.contains(unit));
        for unit in watched.iter() {
            let before = memories.get(unit).copied().unwrap_or(UnitMemory::default());
            let after = look_at(env, unit, before, max_spool_bytes, monotonic()).await?;
            memories.insert(unit.clone(), after);
        }
        let spent = monotonic().saturating_sub(started);
        pause(Duration::from_secs(UNITS_LOOK_SECONDS.saturating_sub(spent))).await;
    }
    Ok(())
}
