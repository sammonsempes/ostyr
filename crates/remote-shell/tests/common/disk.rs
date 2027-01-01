use super::gate::{wait_gate, Gate};
use std::io::{self, Write};
use std::ops::Range;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};


/// What the disk does at its Nth write or flush, counted from 0.
#[derive(Default)]
pub struct Plan {
    pub failing_writes: Range<usize>,
    pub failing_flushes: Range<usize>,
    pub blocked_write: Option<(usize, Arc<Gate>)>,
    pub blocked_flush: Option<(usize, Arc<Gate>)>,
}


#[derive(Default)]
pub struct DiskState {
    pub plan: Plan,
    pub bytes: Mutex<Vec<u8>>,
    pub writes: AtomicUsize,
    pub flushes: AtomicUsize,
}


pub struct Disk {
    pub state: Arc<DiskState>,
    pub error_text: &'static str,
}


fn hold(blocked: Option<&(usize, Arc<Gate>)>, number: usize) {
    if let Some((_at, gate)) = blocked.filter(|(at, _gate)| *at == number) {
        wait_gate(gate);
    }
}


impl Write for Disk {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        let number = self.state.writes.fetch_add(1, Ordering::SeqCst);
        hold(self.state.plan.blocked_write.as_ref(), number);
        if self.state.plan.failing_writes.contains(&number) {
            Err(io::Error::other(self.error_text))
        } else {
            self.state.bytes.lock().unwrap_or_else(PoisonError::into_inner).extend_from_slice(buffer);
            Ok(buffer.len())
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        let number = self.state.flushes.fetch_add(1, Ordering::SeqCst);
        hold(self.state.plan.blocked_flush.as_ref(), number);
        if self.state.plan.failing_flushes.contains(&number) {
            Err(io::Error::other(self.error_text))
        } else {
            Ok(())
        }
    }
}


pub fn disk_with(plan: Plan) -> Arc<DiskState> {
    Arc::new(DiskState {
        plan,
        ..DiskState::default()
    })
}


pub fn stored(state: &DiskState) -> Vec<u8> {
    state.bytes.lock().unwrap_or_else(PoisonError::into_inner).clone()
}
