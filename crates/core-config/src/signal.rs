use crate::reload::{reload, ReloadEngine};
use crate::types::{ReloadBody, SpawnFn};
use signal_hook::consts::SIGHUP;
use signal_hook::iterator::{Handle, Signals};
use std::io;
use std::os::raw::c_int;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;
use tracing::{debug, info, warn};


/// The bound `Drop` waits for the reload thread, in polls of `DROP_JOIN_INTERVAL`.
pub const DROP_JOIN_POLLS: u32 = 100;


const DROP_JOIN_INTERVAL: Duration = Duration::from_millis(10);


/// The reload thread's stop switch: `stop_signals` joins it unbounded, dropping the guard joins it for a bounded time and logs a timeout.
pub struct SignalGuard {
    pub handle: Handle,
    pub thread: Option<JoinHandle<()>>,
    pub in_flight: Arc<AtomicBool>,
    pub drop_join_polls: u32,
}


/// Stores false in the flag when dropped, so a panicking reload never leaves it set.
pub struct ClearOnDrop(pub Arc<AtomicBool>);


impl Drop for ClearOnDrop {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}


/// The SIGHUP stream a service registers synchronously before any read, queued until the engine exists.
pub struct EarlySignals {
    pub reload: Signals,
}


impl Drop for SignalGuard {
    fn drop(&mut self) {
        let polls = self.drop_join_polls;
        let joined = close_and_join(self, polls, DROP_JOIN_INTERVAL);
        if !joined {
            warn!("signal thread still running after the drop bound");
        }
    }
}


/// Closes the stream and joins the reload thread for at most `max_polls` intervals, as `Drop` does with its constants; true when it ended cleanly.
pub fn close_and_join(guard: &mut SignalGuard, max_polls: u32, interval: Duration) -> bool {
    guard.handle.close();
    guard.thread.take().is_none_or(|thread| join_bounded(thread, max_polls, interval))
}


/// True while the reload thread is inside a reload.
pub fn reload_in_flight(guard: &SignalGuard) -> bool {
    guard.in_flight.load(Ordering::SeqCst)
}


/// A guard that only closes its stream: it has no reload thread, so dropping it joins nothing.
pub fn stream_only_guard(handle: Handle) -> SignalGuard {
    SignalGuard {
        handle,
        thread: None,
        in_flight: Arc::default(),
        drop_join_polls: DROP_JOIN_POLLS,
    }
}


/// Waits for the thread at most `max_polls` intervals; true when it ended cleanly.
pub fn join_bounded(thread: JoinHandle<()>, max_polls: u32, interval: Duration) -> bool {
    let finished = (0..max_polls).any(|_| {
        thread.is_finished() || {
            thread::sleep(interval);
            false
        }
    }) || thread.is_finished();
    finished && thread.join().is_ok()
}


/// Closes the stream and waits until the reload thread, and any reload it runs, is over; true when it ended cleanly.
pub fn stop_signals(mut guard: SignalGuard) -> bool {
    guard.handle.close();
    let in_flight = reload_in_flight(&guard);
    info!(in_flight, "stopping the reload thread, a reload in flight finishes first");
    let joined = guard.thread.take().is_none_or(|thread| thread.join().is_ok());
    debug!(joined, "signal thread stopped");
    joined
}


/// Registers SIGHUP now (SIGINT and SIGTERM keep their default action until a service arms them): call it first in `main`, before any file read.
pub fn early_signals() -> io::Result<EarlySignals> {
    Ok(EarlySignals {
        reload: Signals::new([SIGHUP])?,
    })
}


/// Handles the signals queued since `early_signals` and the later ones: at most one reload per pending signal (signal-hook collapses repeats).
pub fn reload_on_stream<Config: Send + Sync + 'static>(stream: Signals, engine: Arc<ReloadEngine<Config>>) -> SignalGuard {
    let handle = stream.handle();
    let in_flight = Arc::new(AtomicBool::new(false));
    let thread = thread::spawn(reload_body(stream, engine, Arc::clone(&in_flight)));
    SignalGuard {
        handle,
        thread: Some(thread),
        in_flight,
        drop_join_polls: DROP_JOIN_POLLS,
    }
}


/// Reloads once per received signal (`SIGHUP` in practice); a refused thread is an error and leaves no handler registered.
pub fn reload_on_signals<Config: Send + Sync + 'static>(engine: Arc<ReloadEngine<Config>>, signals: &[c_int]) -> io::Result<SignalGuard> {
    reload_on_signals_with(engine, signals, spawn_named)
}


/// `reload_on_signals` with the thread spawn injected, so a test refuses it.
pub fn reload_on_signals_with<Config: Send + Sync + 'static>(
    engine: Arc<ReloadEngine<Config>>,
    signals: &[c_int],
    spawn: SpawnFn,
) -> io::Result<SignalGuard> {
    Signals::new(signals).and_then(|stream| start_reload_thread(stream, engine, spawn))
}


/// The fixed name of the reload thread.
pub const RELOAD_THREAD_NAME: &str = "core-config-reload";


/// The fixed text of the error for a refused reload thread: it never holds OS text.
pub const SPAWN_REFUSED_TEXT: &str = "the reload thread was refused";


/// The loop the reload thread runs: one reload per received signal.
pub fn reload_body<Config: Send + Sync + 'static>(mut stream: Signals, engine: Arc<ReloadEngine<Config>>, in_flight: Arc<AtomicBool>) -> ReloadBody {
    Box::new(move || {
        stream.forever().for_each(|signal| {
            in_flight.store(true, Ordering::SeqCst);
            let clear = ClearOnDrop(Arc::clone(&in_flight));
            let outcome = reload(&engine);
            drop(clear);
            debug!(signal, ?outcome, "reload after signal");
        });
    })
}


/// Spawns the reload thread under its fixed name.
pub fn spawn_named(body: ReloadBody) -> io::Result<JoinHandle<()>> {
    thread::Builder::new().name(RELOAD_THREAD_NAME.to_string()).spawn(body)
}


/// Starts the reload thread through `spawn`; a refusal closes the stream and keeps only the error kind, with the OS number logged.
pub fn start_reload_thread<Config: Send + Sync + 'static>(
    stream: Signals,
    engine: Arc<ReloadEngine<Config>>,
    spawn: SpawnFn,
) -> io::Result<SignalGuard> {
    let handle = stream.handle();
    let in_flight = Arc::new(AtomicBool::new(false));
    let body = reload_body(stream, engine, Arc::clone(&in_flight));
    spawn(body)
        .map(|thread| SignalGuard {
            handle: handle.clone(),
            thread: Some(thread),
            in_flight,
            drop_join_polls: DROP_JOIN_POLLS,
        })
        .map_err(|refused| {
            handle.close();
            let os_error = refused.raw_os_error();
            warn!(?os_error, "the reload thread was refused");
            io::Error::new(refused.kind(), SPAWN_REFUSED_TEXT)
        })
}
