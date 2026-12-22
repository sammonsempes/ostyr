use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::Duration;


pub const HANG_GUARD: Duration = Duration::from_secs(30);


pub struct Gate {
    open: Mutex<bool>,
    changed: Condvar,
}


pub fn new_gate() -> Arc<Gate> {
    Arc::new(Gate {
        open: Mutex::new(false),
        changed: Condvar::new(),
    })
}


pub fn open_gate(gate: &Gate) {
    *gate.open.lock().unwrap_or_else(PoisonError::into_inner) = true;
    gate.changed.notify_all();
}


/// Waits for the gate with a hang guard; the answer is whether it opened, never how long it took.
pub fn wait_gate(gate: &Gate) -> bool {
    let guard = gate.open.lock().unwrap_or_else(PoisonError::into_inner);
    let (opened, _timeout) = gate
        .changed
        .wait_timeout_while(guard, HANG_GUARD, |open| !*open)
        .unwrap_or_else(PoisonError::into_inner);
    *opened
}
