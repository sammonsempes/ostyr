use crate::canary_model::{
    Admit, CanaryKey, CanaryOrigin, CanaryRecord, DedupeTable, KeyState, CANARY_DEDUPE_MS, CANARY_MAX_EVENTS_PER_WINDOW, CANARY_MAX_SOURCES,
    UDP_SERVICES,
};
use crate::types::Millis;


/// The key of a hit: a line with credentials never folds into a bare connection of the same peer.
pub fn canary_key(record: &CanaryRecord) -> CanaryKey {
    CanaryKey {
        origin: UDP_SERVICES
            .iter()
            .find(|service| **service == record.service)
            .map_or(CanaryOrigin::Source(record.source), |service| CanaryOrigin::Service(service)),
        credentials: record.username.is_some() || record.credential.is_some(),
    }
}


/// Forgets the keys not seen for a whole window; what they folded is already in the summary.
pub fn prune(table: &mut DedupeTable, now_ms: Millis) {
    table.keys.retain(|_, state| now_ms.saturating_sub(state.seen_ms) < CANARY_DEDUPE_MS);
}


/// Whether a hit is an event, a repeat of one, or over the events of this window.
pub fn admit(table: &mut DedupeTable, key: CanaryKey, now_ms: Millis) -> Admit {
    match table
        .keys
        .get_mut(&key)
        .filter(|state| now_ms.saturating_sub(state.emitted_ms) < CANARY_DEDUPE_MS)
    {
        Some(state) => {
            state.repeats = state.repeats.saturating_add(1);
            state.seen_ms = now_ms.max(state.seen_ms);
            Admit::Fold
        }
        None => emit_or_cap(table, key, now_ms),
    }
}


fn emit_or_cap(table: &mut DedupeTable, key: CanaryKey, now_ms: Millis) -> Admit {
    if now_ms.saturating_sub(table.window_ms) >= CANARY_DEDUPE_MS {
        table.window_ms = now_ms;
        table.emitted = 0;
    }
    if table.emitted >= CANARY_MAX_EVENTS_PER_WINDOW {
        Admit::Capped
    } else {
        table.emitted += 1;
        let repeats = table.keys.remove(&key).map_or(0, |state| state.repeats);
        if table.keys.len() < CANARY_MAX_SOURCES {
            table.keys.insert(
                key,
                KeyState {
                    emitted_ms: now_ms,
                    seen_ms: now_ms,
                    repeats: 0,
                },
            );
        }
        Admit::Emit { repeats }
    }
}
