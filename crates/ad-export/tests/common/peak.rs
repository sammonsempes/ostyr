use ad_export::isolate::CHILD_ARGUMENT;
use std::fs;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;


pub const POLL_MILLIS: u64 = 2;


pub const MAX_POLLS: usize = 10_000_000;


/// The largest `VmHWM` in KiB among the children of `own` that run the exporter's child argument.
pub fn child_peak_kib(own: u32) -> Option<u64> {
    let marker = CHILD_ARGUMENT.as_bytes();
    fs::read_dir("/proc")
        .ok()?
        .flatten()
        .filter_map(|process| {
            let path = process.path();
            let status = fs::read_to_string(path.join("status")).ok()?;
            let command = fs::read(path.join("cmdline")).ok()?;
            let parent = status.lines().find_map(|line| line.strip_prefix("PPid:"))?.trim().parse::<u32>().ok()?;
            let ours = parent == own && command.windows(marker.len()).any(|window| window == marker);
            let peak = status
                .lines()
                .find_map(|line| line.strip_prefix("VmHWM:"))?
                .split_whitespace()
                .next()?
                .parse::<u64>()
                .ok()?;
            ours.then_some(peak)
        })
        .max()
}


/// Samples the child's peak until `stop` is set.
pub struct Watcher {
    pub stop: Arc<AtomicBool>,
    pub seen: Arc<AtomicU64>,
    pub thread: JoinHandle<()>,
}


pub fn watch() -> Watcher {
    let stop = Arc::new(AtomicBool::new(false));
    let seen = Arc::new(AtomicU64::new(0));
    let (flag, best) = (stop.clone(), seen.clone());
    let own = std::process::id();
    let thread = thread::spawn(move || {
        (0..MAX_POLLS).for_each(|_| {
            if !flag.load(Ordering::Relaxed) {
                best.fetch_max(child_peak_kib(own).unwrap_or(0), Ordering::Relaxed);
                thread::sleep(Duration::from_millis(POLL_MILLIS));
            }
        });
    });
    Watcher { stop, seen, thread }
}


/// Stops the sampling and returns the peak seen in KiB.
pub fn finish(watcher: Watcher) -> Result<u64, Box<dyn std::error::Error>> {
    watcher.stop.store(true, Ordering::Relaxed);
    watcher.thread.join().map_err(|_| "watcher panicked")?;
    Ok(watcher.seen.load(Ordering::Relaxed))
}
