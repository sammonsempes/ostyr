use crate::deadline::run_bounded;
use crate::isolation_types::{IsolationError, PortRangeFault, PortRanges};
use crate::port_range::{bounded_fault, ranges_from_rows};
use crate::types::{RangeWorkers, SettingRow, SpawnFn, WorkerClaim};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;


/// The limit on one port range read: the whole worker, `Next` inside it has its own shorter one.
pub const PORT_RANGE_DEADLINE: Duration = Duration::from_secs(10);


/// A worker pool with no slot taken and at most `cap` reads in flight.
pub fn range_workers(cap: usize) -> RangeWorkers {
    RangeWorkers {
        slots: Arc::new(AtomicUsize::new(0)),
        cap,
    }
}


/// Takes a slot, or `None` when `cap` reads are already in flight; the slot comes back when the claim is dropped.
pub fn claim_worker(workers: &RangeWorkers) -> Option<WorkerClaim> {
    workers
        .slots
        .try_update(Ordering::SeqCst, Ordering::SeqCst, |taken| (taken < workers.cap).then_some(taken + 1))
        .ok()
        .map(|_taken| WorkerClaim {
            slots: Arc::clone(&workers.slots),
        })
}


/// Reads the range through `work` on a bounded worker that holds a slot until it ends: at the cap nothing starts (`Busy`), a late worker keeps its slot.
pub fn read_capped(
    deadline: Duration,
    workers: &RangeWorkers,
    spawn: SpawnFn,
    work: Box<dyn FnOnce() -> Result<Vec<SettingRow>, IsolationError> + Send>,
) -> Result<PortRanges, IsolationError> {
    let claim = claim_worker(workers).ok_or(IsolationError::PortRange(PortRangeFault::Busy))?;
    let held = Box::new(move || {
        let answer = work();
        drop(claim);
        answer
    });
    let rows = run_bounded(deadline, spawn, held).map_err(bounded_fault)??;
    ranges_from_rows(&rows)
}
