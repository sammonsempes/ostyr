use crate::model::{Gate, GateState, Permit, Refusal};
use crate::source::source_key;
use crate::types::NotifyFn;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};


pub fn new_gate(on_change: NotifyFn) -> Arc<Gate> {
    Arc::new(Gate {
        state: Mutex::new(GateState::default()),
        on_change,
    })
}


/// Checks both caps and takes the slot under one lock; a lowered cap never cuts live holders, it only refuses new ones.
pub fn take_permit(gate: &Arc<Gate>, peer: IpAddr, max_total: usize, max_source: usize) -> Result<Permit, Refusal> {
    let source = source_key(peer);
    let mut state = gate.state.lock().unwrap_or_else(PoisonError::into_inner);
    let held = state.sources.get(&source).copied().unwrap_or(0);
    if state.total >= max_total {
        Err(Refusal::Total)
    } else if held >= max_source {
        Err(Refusal::Source)
    } else {
        state.total += 1;
        state.sources.insert(source, held + 1);
        (gate.on_change)(state.total);
        Ok(Permit {
            gate: Arc::clone(gate),
            source,
        })
    }
}


/// Holders and distinct sources now.
pub fn held_counts(gate: &Gate) -> (usize, usize) {
    let state = gate.state.lock().unwrap_or_else(PoisonError::into_inner);
    (state.total, state.sources.len())
}


impl Drop for Permit {
    fn drop(&mut self) {
        let mut state = self.gate.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.total = state.total.saturating_sub(1);
        let remaining = state.sources.get(&self.source).copied().unwrap_or(0).saturating_sub(1);
        if remaining == 0 {
            state.sources.remove(&self.source);
        } else {
            state.sources.insert(self.source, remaining);
        }
        (self.gate.on_change)(state.total);
    }
}
