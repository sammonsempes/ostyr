use ad_export::audit::{Audit, DECLARED_KEYS};
use core_audit::log::{append_declared, genesis_log};
use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering};


/// Runs the action with a real audit log on the writer; answers its result and the count of failed appends.
pub fn audited<Output, Writer: Write>(writer: Writer, action: impl FnOnce(&Audit) -> Output) -> (Output, u64) {
    let log = genesis_log(writer);
    let append = |entry| append_declared(&log, entry, &DECLARED_KEYS);
    let failures = AtomicU64::new(0);
    let audit = Audit {
        append: &append,
        failures: &failures,
    };
    let output = action(&audit);
    (output, failures.load(Ordering::SeqCst))
}
