use crate::agent_dir::open_agent_spool;
use crate::error::{DropsUnavailable, ForwardError, ServeError};
use crate::forward::{forward_error_kind, forward_pass, write_cursor};
use crate::forward_model::{ForwardLimits, ForwardReport, MAX_AGENT_SPOOL_BYTES};
use crate::heartbeat::{classify, heartbeat_tick, prepare_heartbeat};
use crate::kernel_drops::{log_kernel_drops, socket_drops, socket_pending, start_mark};
use crate::listen::{drain_queue, open_runtime, receive_buffer_len, receive_cycle};
use crate::listen_model::{Bound, ListenerSettings, ListenerStats, Runtime, SharedSocket, MAX_CYCLES};
use crate::listen_settings::{open_listener_engine_from, service_paths};
use crate::serve_model::{
    AdmissionDrops, HeartbeatTrack, Hooks, KernelMark, ServiceEvent, SocketDrops, SpoolDrops, TickMarks, ACTOR_ID, ADMISSION_LOSSES, DEBOUNCE_MILLIS,
    EVENT_POLL, FIRST_YEAR, FORWARD_INTERVAL_MS, MAX_DRAIN_READS, MAX_EVENTS, MODULE_NAME, PROGRAM, SECONDS_PER_YEAR, SEGMENT_BYTES, TOTAL_BYTES,
};
use crate::spool::{open_spool, spool_stats, sync_range};
use crate::spool_model::{Spool, SpoolConfig};
use crate::types::{AuditOpenFn, CursorWriter, DropsFn, EventFn, HookFn, Millis, NonblockingFn, NowFn, PendingFn, SyncFn, UnixMillis, UnixMillisFn};
use core_audit::log::{append_declared, open_file_log};
use core_audit::tenant::AUDIT_TENANT;
use core_config::load::load_file;
use core_config::reload::{current_config, reload, ReloadContext, ReloadEngine, RELOAD_DECLARED_KEYS};
use core_config::signal::{SignalGuard, DROP_JOIN_POLLS};
use core_config::types::SharedAuditFn;
use core_config::watch::{stop_watcher, watch_files};
use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
use signal_hook::iterator::Signals;
use std::error::Error;
use std::io::{self, Write};
use std::net::UdpSocket;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, RecvTimeoutError};
use std::sync::{Arc, PoisonError};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use time::OffsetDateTime;
use tracing::{debug, error, info, warn};


pub fn parse_args(args: &[String]) -> Result<PathBuf, ServeError> {
    match args {
        [settings] => Ok(PathBuf::from(settings)),
        _ => Err(ServeError::Usage),
    }
}


pub fn current_year() -> i32 {
    let seconds = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |elapsed| elapsed.as_secs());
    FIRST_YEAR + i32::try_from(seconds / SECONDS_PER_YEAR).unwrap_or(0)
}


/// The wall clock in unix milliseconds, none before the epoch or past `u64`.
pub fn unix_millis_now() -> Option<UnixMillis> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| UnixMillis::try_from(elapsed.as_millis()).ok())
}


pub fn forward_due(now: Millis, last: Option<Millis>) -> bool {
    last.is_none_or(|at| now.saturating_sub(at) >= FORWARD_INTERVAL_MS)
}


/// One line per forward pass that did anything; a failure names only fixed words, never a frame value.
pub fn log_forward(outcome: &Result<ForwardReport, ForwardError>, templates: &str) {
    match outcome {
        Ok(report) if *report == ForwardReport::default() => {}
        Ok(report) => {
            let ForwardReport {
                forwarded,
                refused_full,
                time_substituted,
                unframed,
                no_receipt,
                ..
            } = *report;
            let problems = report.skipped_unparsable + report.skipped_unknown_version + refused_full;
            if problems > 0 {
                warn!(forwarded, problems, refused_full, templates, "forward pass with skipped records");
            } else {
                info!(forwarded, time_substituted, unframed, no_receipt, templates, "forward pass");
            }
        }
        Err(failure) => {
            let kind = forward_error_kind(failure);
            error!(kind, "forward failed");
        }
    }
}


pub fn drops_of(spool: &Spool) -> SpoolDrops {
    let stats = spool_stats(spool);
    SpoolDrops {
        low: stats.dropped_low,
        high: stats.dropped_high,
        missing_segments: stats.missing_segments,
        unlink_failures: stats.unlink_failures,
    }
}


/// A spool that dropped records or lost segments since the last pass says so by name, whatever the forwarder did.
pub fn log_spool_drops(previous: SpoolDrops, current: SpoolDrops) {
    let low = current.low.saturating_sub(previous.low);
    let high = current.high.saturating_sub(previous.high);
    let missing_segments = current.missing_segments.saturating_sub(previous.missing_segments);
    let unlink_failures = current.unlink_failures.saturating_sub(previous.unlink_failures);
    if low.saturating_add(high) > 0 {
        warn!(low, high, "the spool is full: records were dropped");
    }
    if missing_segments.saturating_add(unlink_failures) > 0 {
        warn!(missing_segments, unlink_failures, "the spool lost track of segments");
    }
}


pub fn admission_drops(previous: &ListenerStats, current: &ListenerStats) -> AdmissionDrops {
    AdmissionDrops {
        losses: ADMISSION_LOSSES
            .iter()
            .map(|(name, count_of)| (*name, count_of(current).saturating_sub(count_of(previous))))
            .collect(),
    }
}


/// Datagrams and flow records the admission refused since the last pass, one line naming each reason; `dropped_undeclared_rate` is the undeclared sources' shared bucket.
pub fn log_admission_drops(listen: &str, drops: &AdmissionDrops) {
    let total = drops.losses.iter().fold(0u64, |sum, (_name, count)| sum.saturating_add(*count));
    if total > 0 {
        warn!(listen, %drops, "datagrams and records dropped by admission");
    }
}


/// Every forward interval: the forward pass when the agent spool is set, then the spool, admission and kernel loss deltas.
pub fn forward_tick(runtime: &mut Runtime, agent_spool: Option<&Path>, max_records: usize, marks: &mut TickMarks, listener: (&Arc<Bound>, DropsFn)) {
    forward_tick_with(runtime, agent_spool, max_records, marks, listener, (write_cursor, sync_range));
}


/// `forward_tick` with the cursor writer and the sync injected; the health of the pass lands in `marks.health`.
pub fn forward_tick_with(
    runtime: &mut Runtime,
    agent_spool: Option<&Path>,
    max_records: usize,
    marks: &mut TickMarks,
    listener: (&Arc<Bound>, DropsFn),
    io: (CursorWriter, SyncFn),
) {
    if let Some(path) = agent_spool {
        let limits = ForwardLimits {
            kind: runtime.applied.kind,
            max_records,
            agent_spool_max_bytes: MAX_AGENT_SPOOL_BYTES,
        };
        let outcome = forward_pass(&mut runtime.spool, path, &limits, OffsetDateTime::now_utc(), io.0, io.1);
        let templates = format!("{:?}", runtime.templates.stats);
        log_forward(&outcome, &templates);
        marks.health = classify(&outcome, runtime.stats.receive_errors, marks.stats.receive_errors);
    }
    log_losses(runtime, marks, listener);
}


/// The spool, admission and kernel loss deltas since the previous call; the kernel total of the process lifetime grows with each.
pub fn log_losses(runtime: &Runtime, marks: &mut TickMarks, listener: (&Arc<Bound>, DropsFn)) {
    let drops = drops_of(&runtime.spool);
    log_spool_drops(marks.spool, drops);
    marks.spool = drops;
    let admission = admission_drops(&marks.stats, &runtime.stats);
    log_admission_drops(&runtime.applied.listen, &admission);
    marks.stats = runtime.stats.clone();
    let (current, read_drops) = listener;
    name_kernel_losses(current, marks, &read_drops(&current.socket));
}


/// Names the kernel drops of one socket not named yet and adds them to the process total.
pub fn name_kernel_losses(bound: &Bound, marks: &mut TickMarks, counted: &Result<SocketDrops, DropsUnavailable>) {
    let (mark, lost) = log_kernel_drops(bound, marks.kernel, counted);
    marks.kernel_total = marks.kernel_total.saturating_add(lost);
    marks.kernel = mark;
}


/// Reads what the kernel queued at the stop; a socket that cannot go non-blocking is not read, so the stop stays bounded.
pub fn drain_at_stop(runtime: &mut Runtime, shared: &SharedSocket, hooks: (NonblockingFn, PendingFn), clocks: (&NowFn, UnixMillisFn), max: usize) {
    let (set_nonblocking, pending_of) = hooks;
    let bound = shared.bound.load_full();
    match set_nonblocking(&bound.socket, true) {
        Ok(()) => {
            let mut buffer = vec![0u8; receive_buffer_len(runtime.applied.kind)];
            let mut recv = |target: &mut [u8]| bound.socket.recv_from(target);
            let reads = drain_queue(runtime, &mut buffer, &mut recv, clocks, &current_year, max);
            if reads >= max {
                let pending =
                    pending_of(&bound.socket).map_or_else(|failure| format!("unknown ({})", error_chain(&failure)), |bytes| bytes.to_string());
                warn!(reads, pending_bytes = %pending, "the stop drain reached its cap: datagrams still queued are lost");
            }
        }
        Err(error) => warn!(%error, "the stop drain is skipped: the socket cannot go non-blocking"),
    }
}


/// Milliseconds since `started`, the clock of the receive loop and of the drain after it.
pub fn elapsed_millis(started: Instant) -> Millis {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}


/// Receives and forwards until `shutdown` is raised; a cycle in flight, forward included, always runs to its end.
pub fn receive_and_forward(
    runtime: &mut Runtime,
    engine: &ReloadEngine<ListenerSettings>,
    shared: &SharedSocket,
    shutdown: &AtomicBool,
    targets: (Option<&Path>, Option<&Path>),
    before_forward: &HookFn,
    start: (KernelMark, Instant),
) -> TickMarks {
    let (agent_spool, heartbeat) = targets;
    let (kernel_start, started) = start;
    let now = || elapsed_millis(started);
    let mut buffer = vec![0u8; receive_buffer_len(runtime.applied.kind)];
    let mut recv = |target: &mut [u8]| shared.bound.load().socket.recv_from(target);
    let mut last_forward: Option<Millis> = None;
    let mut track = HeartbeatTrack::default();
    let mut marks = TickMarks {
        kernel: kernel_start,
        ..TickMarks::default()
    };
    (0..MAX_CYCLES).take_while(|_| !shutdown.load(Ordering::Relaxed)).for_each(|_| {
        receive_cycle(runtime, engine, &mut buffer, &mut recv, (&now, unix_millis_now), &current_year);
        if forward_due(now(), last_forward) {
            before_forward();
            let current = shared.bound.load_full();
            forward_tick(
                runtime,
                agent_spool,
                current_config(engine).forward_batch_records,
                &mut marks,
                (&current, socket_drops),
            );
            heartbeat
                .into_iter()
                .for_each(|path| heartbeat_tick(&mut track, path, marks.health, (now(), SystemTime::now())));
            last_forward = Some(now());
        }
    });
    marks
}


/// Serves events from the injected source: a reload runs here, a stop ends the wait.
pub fn wait_for_stop(engine: &ReloadEngine<ListenerSettings>, events: &EventFn) {
    (0..MAX_EVENTS)
        .map(|_| events(EVENT_POLL))
        .inspect(|event| {
            if *event == ServiceEvent::Reload {
                let outcome = reload(engine);
                debug!(?outcome, "reload on signal");
            }
        })
        .find(|event| *event == ServiceEvent::Stop);
}


/// Counts the events that arrived after the stop: each is ignored, the round and any reload in flight are never cut.
pub fn ignored_events(events: &EventFn) -> usize {
    (0..MAX_EVENTS)
        .map(|_| events(Duration::ZERO))
        .take_while(|event| *event != ServiceEvent::Idle)
        .count()
}


/// The audit target is the absolute path, so a record names one file whatever the working directory.
pub fn absolute_target(settings_file: &Path) -> PathBuf {
    std::path::absolute(settings_file).unwrap_or_else(|error| {
        warn!(%error, "the settings path cannot be made absolute");
        settings_file.to_path_buf()
    })
}


pub fn service_context(settings_file: &Path) -> ReloadContext {
    ReloadContext {
        actor_id: ACTOR_ID.to_owned(),
        tenant: AUDIT_TENANT.to_owned(),
        module: MODULE_NAME.to_owned(),
        target: absolute_target(settings_file).display().to_string(),
        origin: format!("{ACTOR_ID}-reload"),
    }
}


/// The counters line written once at exit: the kernel drops named over the process lifetime, or that reporting was not available.
pub fn log_exit(runtime: &Runtime, kernel_total: Option<u64>, ignored: usize) {
    let stats = format!("{:?}", runtime.stats);
    let spool = format!("{:?}", spool_stats(&runtime.spool));
    let templates = format!("{:?}", runtime.templates.stats);
    match kernel_total {
        Some(total) => info!(stats, spool, templates, kernel_total = total, ignored, "site collector stopped"),
        None => info!(stats, spool, templates, kernel_reporting = false, ignored, "site collector stopped"),
    }
    if ignored > 0 {
        warn!(ignored, "interrupts received while stopping were ignored");
    }
}


/// Starts the service from its one argument and serves until the event source reports a stop.
pub fn run_service(args: &[String], events: &EventFn, hooks: &Hooks) -> Result<ListenerStats, ServeError> {
    let settings_path = parse_args(args)?;
    let first: ListenerSettings = load_file(&settings_path)?;
    let paths = service_paths(&first)?;
    let agent_spool = paths.agent_spool_file.as_deref().map(open_agent_spool).transpose()?;
    let heartbeat = prepare_heartbeat(&settings_path, &paths)?;
    let audit = (hooks.open_audit)(&paths.audit_file)?;
    let (opened, shared) = open_listener_engine_from(first, settings_path.clone(), audit, service_context(&settings_path))?;
    let engine = Arc::new(opened);
    let spool = open_spool(
        &paths.spool_dir,
        SpoolConfig {
            segment_max_bytes: SEGMENT_BYTES,
            total_max_bytes: TOTAL_BYTES,
        },
    )?;
    let mut runtime = open_runtime(current_config(&engine), spool)?;
    let watch = watch_files(
        Arc::clone(&engine),
        std::slice::from_ref(&settings_path),
        Duration::from_millis(DEBOUNCE_MILLIS),
    )?;
    let listen = current_config(&engine).listen.clone();
    let kernel_start = start_mark(&listen, &shared.bound.load().socket, socket_drops);
    let kernel_reporting = matches!(kernel_start, KernelMark::Counted(_));
    let forwarding = agent_spool.is_some();
    if forwarding {
        info!(listen, forwarding, kernel_reporting, "site collector started");
    } else {
        warn!(listen, forwarding, kernel_reporting, "no agent_spool_file: nothing is forwarded");
    }
    let shutdown = AtomicBool::new(false);
    let started = Instant::now();
    let spool_file = agent_spool.as_ref().map(|judged| judged.spool_path.as_path());
    let finished = thread::scope(|scope| {
        let worker = scope.spawn(|| {
            let marks = receive_and_forward(
                &mut runtime,
                &engine,
                &shared,
                &shutdown,
                (spool_file, heartbeat.as_deref()),
                hooks.before_forward,
                (kernel_start, started),
            );
            (runtime, marks)
        });
        let until_dead = |interval: Duration| if worker.is_finished() { ServiceEvent::Stop } else { events(interval) };
        wait_for_stop(&engine, &until_dead);
        shutdown.store(true, Ordering::Relaxed);
        (hooks.draining)();
        stop_watcher(watch);
        let _gate = engine.gate.lock().unwrap_or_else(PoisonError::into_inner);
        (hooks.drained)(&engine.gate);
        worker.join().map_err(|_| ServeError::WorkerPanicked)
    })?;
    let (mut stopped, mut marks) = finished;
    drain_at_stop(
        &mut stopped,
        &shared,
        (UdpSocket::set_nonblocking, socket_pending),
        (&|| elapsed_millis(started), unix_millis_now),
        MAX_DRAIN_READS,
    );
    log_losses(&stopped, &mut marks, (&shared.bound.load_full(), socket_drops));
    let kernel_total =
        matches!(marks.kernel, KernelMark::Counted(_)).then_some(marks.kernel_total.saturating_add(shared.swap_lost.load(Ordering::SeqCst)));
    log_exit(&stopped, kernel_total, ignored_events(events));
    Ok(stopped.stats)
}


pub fn open_audit_file(path: &Path) -> Result<Box<SharedAuditFn>, ServeError> {
    let log = open_file_log(path)?;
    Ok(Box::new(move |entry| append_declared(&log, entry, &RELOAD_DECLARED_KEYS)))
}


/// Every signal is registered before the first load: a SIGHUP is a reload, SIGINT and SIGTERM a stop.
pub fn signal_events() -> io::Result<(Box<EventFn<'static>>, SignalGuard)> {
    let mut stream = Signals::new([SIGINT, SIGTERM, SIGHUP])?;
    let handle = stream.handle();
    let (sender, receiver) = channel();
    thread::spawn(move || {
        stream.forever().for_each(|signal| {
            let sent = sender.send(signal).is_ok();
            debug!(signal, sent, "signal");
        });
    });
    let events = move |interval: Duration| match receiver.recv_timeout(interval) {
        Ok(SIGHUP) => ServiceEvent::Reload,
        Ok(_) | Err(RecvTimeoutError::Disconnected) => ServiceEvent::Stop,
        Err(RecvTimeoutError::Timeout) => ServiceEvent::Idle,
    };
    let guard = SignalGuard {
        handle,
        thread: None,
        in_flight: Arc::default(),
        drop_join_polls: DROP_JOIN_POLLS,
    };
    Ok((Box::new(events), guard))
}


pub fn error_chain(failure: &dyn Error) -> String {
    std::iter::successors(Some(failure), |current| (*current).source())
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(": ")
}


pub fn run_main(args: &[String]) -> Result<ListenerStats, ServeError> {
    let (events, _guard) = signal_events()?;
    let before_forward = || ();
    let draining = || info!("stop requested, finishing the round and any reload in flight");
    let open_audit: &AuditOpenFn = &open_audit_file;
    run_service(
        args,
        &*events,
        &Hooks {
            before_forward: &before_forward,
            draining: &draining,
            open_audit,
            drained: &|_gate| (),
        },
    )
}


/// The one-line error on the given writer; a failing writer is logged, never swallowed.
pub fn report_failure(out: &mut dyn Write, failure: &ServeError) {
    if let Err(write_error) = writeln!(out, "{PROGRAM}: {}", error_chain(failure)) {
        error!(%write_error, "cannot write the error line");
    }
}


pub fn exit_code(outcome: Result<ListenerStats, ServeError>) -> ExitCode {
    match outcome {
        Ok(_) => ExitCode::SUCCESS,
        Err(failure) => {
            report_failure(&mut io::stderr(), &failure);
            ExitCode::FAILURE
        }
    }
}


pub fn main_exit(args: Vec<String>) -> ExitCode {
    let subscriber = tracing_subscriber::fmt().with_writer(io::stderr).with_ansi(false).finish();
    let installed = tracing::subscriber::set_global_default(subscriber).is_ok();
    debug!(installed, "log subscriber");
    exit_code(run_main(&args))
}
