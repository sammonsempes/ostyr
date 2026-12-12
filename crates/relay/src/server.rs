use crate::admission::{admit, gauges, new_admission};
use crate::copy::relay_halves;
use crate::header::proxy_header;
use crate::model::{Accepted, Beating, Bounds, Counters, End, Event, Halves, Options, Permit, Refusal, RelaySettings, Sampling, Server, Summary};
use crate::samples::{dispatch_window, target_of};
use crate::types::{AcceptFn, ConnectFn, ConnectFuture, NodelayFn, SharedStop, ShutdownSignal};
use core_config::heartbeat::beat;
use core_config::reload::{current_config, ReloadEngine};
use futures_util::{stream, FutureExt, StreamExt};
use rustix::io::Errno;
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::time::{interval, interval_at, sleep, timeout, Instant, MissedTickBehavior};


pub const RESOURCE_ERRNOS: [i32; 4] = [
    Errno::MFILE.raw_os_error(),
    Errno::NFILE.raw_os_error(),
    Errno::NOBUFS.raw_os_error(),
    Errno::NOMEM.raw_os_error(),
];


pub fn bounds_of(settings: &RelaySettings) -> Bounds {
    Bounds {
        connect: Duration::from_secs(settings.connect_timeout_seconds),
        idle: Duration::from_secs(settings.idle_seconds),
        lifetime: Duration::from_secs(settings.max_lifetime_seconds),
    }
}


/// Descriptor, buffer or memory exhaustion: the next accept would fail the same way, so the loop pauses first.
pub fn is_resource_error(error: &io::Error) -> bool {
    error.raw_os_error().is_some_and(|code| RESOURCE_ERRNOS.contains(&code))
}


pub fn bump(counter: &AtomicU64) {
    counter.fetch_add(1, Ordering::Relaxed);
}


pub fn record(counters: &Counters, end: End) {
    match end {
        End::Completed => bump(&counters.completed),
        End::CopyError => bump(&counters.copy_error),
        End::Idle => bump(&counters.idle_end),
        End::Lifetime => bump(&counters.lifetime_end),
        End::Cut => bump(&counters.shutdown_cut),
        End::ConnectFailed => {
            bump(&counters.window_upstream_failed);
            bump(&counters.connect_failed);
        }
        End::ConnectTimeout => {
            bump(&counters.window_upstream_failed);
            bump(&counters.connect_timeout);
        }
        End::HeaderFailed => {
            bump(&counters.window_upstream_failed);
            bump(&counters.header_failed);
        }
    }
}


/// Writes the PROXY header with one `write_all` under the connect timeout; a failure or a stall closes both sockets.
pub async fn write_header(mut upstream: Halves, header: &[u8], limit: Duration) -> Result<Halves, End> {
    match timeout(limit, upstream.write.write_all(header)).await {
        Ok(Ok(())) => Ok(upstream),
        Ok(Err(_)) | Err(_) => Err(End::HeaderFailed),
    }
}


/// Connects upstream under the connect timeout, writes the PROXY header first, then copies until the connection ends.
pub async fn relay_connection(server: &Server, client: Halves, header: &[u8], settings: &RelaySettings) -> End {
    let bounds = bounds_of(settings);
    match timeout(bounds.connect, (server.connect)(settings.upstream)).await {
        Err(_elapsed) => End::ConnectTimeout,
        Ok(Err(_error)) => End::ConnectFailed,
        Ok(Ok(upstream)) => match write_header(upstream, header, bounds.connect).await {
            Ok(ready) => {
                bump(&server.counters.window_upstream_ok);
                relay_halves(client, ready, &bounds, server.cut.subscribe()).await
            }
            Err(end) => end,
        },
    }
}


/// The permit is released after `relay_connection` returned, so both sockets are closed first.
pub async fn serve_connection(server: Arc<Server>, client: Halves, header: Vec<u8>, permit: Permit, settings: Arc<RelaySettings>) {
    let end = relay_connection(&server, client, &header, &settings).await;
    record(&server.counters, end);
    drop(permit);
}


/// Takes the settings snapshot of this connection, then refuses it over a cap or spawns its task.
pub fn admit_connection(server: &Arc<Server>, accepted: Accepted) {
    let addresses = accepted.peer.and_then(|peer| accepted.local.map(|local| (peer, local)));
    match addresses {
        Err(_error) => bump(&server.counters.peer_unknown),
        Ok((address, local)) => {
            let settings = current_config(&server.engine);
            match admit(
                &server.admission,
                address.ip(),
                settings.max_connections,
                settings.max_connections_per_source,
            ) {
                Err(Refusal::Total) => bump(&server.counters.refused_total),
                Err(Refusal::Source) => bump(&server.counters.refused_source),
                Ok(permit) => {
                    tokio::spawn(serve_connection(
                        Arc::clone(server),
                        accepted.halves,
                        proxy_header(address, local),
                        permit,
                        settings,
                    ));
                }
            }
        }
    }
}


/// Every accept error is counted; only a resource error pauses, so a descriptor shortage cannot spin.
pub async fn handle_accepted(server: &Arc<Server>, result: io::Result<Accepted>, pause: Duration) {
    match result {
        Err(error) => {
            bump(&server.counters.accept_error);
            if is_resource_error(&error) {
                sleep(pause).await;
            }
        }
        Ok(accepted) => admit_connection(server, accepted),
    }
}


/// Whether the window's upstream connects reached the server: a success wins, a failure alone loses, no attempt keeps `previous`.
pub fn window_reached(ok: u64, failed: u64, previous: bool) -> bool {
    if ok > 0 {
        true
    } else if failed > 0 {
        false
    } else {
        previous
    }
}


/// Logs a change of the upstream verdict once, in fixed words.
pub fn log_verdict(previous: bool, reached: bool) {
    if previous && !reached {
        tracing::warn!("upstream unreached, heartbeat paused");
    } else if reached && !previous {
        tracing::info!("upstream reached, heartbeat resumed");
    }
}


fn take(counter: &AtomicU64) -> u64 {
    counter.swap(0, Ordering::Relaxed)
}


/// One tick: adopts the window verdict, then touches the heartbeat file only while it is reached.
pub fn heartbeat_tick(server: &Server, beating: Beating, now: SystemTime) -> Beating {
    let ok = take(&server.counters.window_upstream_ok);
    let failed = take(&server.counters.window_upstream_failed);
    let reached = window_reached(ok, failed, beating.reached);
    log_verdict(beating.reached, reached);
    let state = match (&server.heartbeat, reached) {
        (Some(path), true) => beat(path, now, beating.state),
        _ => beating.state,
    };
    Beating { reached, state }
}


/// Accepts until `stop` completes, with a heartbeat tick merged into the same stream; a pending accept is dropped then.
pub async fn accept_loop(server: Arc<Server>, accept: AcceptFn, stop: SharedStop, pause: Duration, heartbeat_every: Duration) {
    let accepting = &accept;
    let accepts = stream::unfold((), |()| async move { Some((Event::Accept(accepting().await), ())) });
    let mut ticker = interval(heartbeat_every);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let ticks = stream::unfold(ticker, |mut waiting| async move {
        waiting.tick().await;
        Some((Event::Tick, waiting))
    });
    let served = &server;
    stream::select(accepts, ticks)
        .take_until(stop)
        .fold(Beating::default(), |beating, event| async move {
            match event {
                Event::Accept(result) => {
                    handle_accepted(served, result, pause).await;
                    beating
                }
                Event::Tick => heartbeat_tick(served, beating, SystemTime::now()),
            }
        })
        .await;
}


/// The counts of the window ending now (reset to zero) and the gauges.
pub fn take_summary(server: &Server) -> Summary {
    let (live, sources) = gauges(&server.admission);
    Summary {
        refused_total: take(&server.counters.refused_total),
        refused_source: take(&server.counters.refused_source),
        connect_failed: take(&server.counters.connect_failed),
        connect_timeout: take(&server.counters.connect_timeout),
        header_failed: take(&server.counters.header_failed),
        idle_end: take(&server.counters.idle_end),
        lifetime_end: take(&server.counters.lifetime_end),
        copy_error: take(&server.counters.copy_error),
        accept_error: take(&server.counters.accept_error),
        peer_unknown: take(&server.counters.peer_unknown),
        completed: take(&server.counters.completed),
        shutdown_cut: take(&server.counters.shutdown_cut),
        live,
        sources,
    }
}


/// One line per window, counts and gauges only, never an address.
pub async fn summary_loop(server: Arc<Server>, every: Duration, stop: SharedStop) {
    stream::unfold(interval_at(Instant::now() + every, every), |mut ticker| async move {
        ticker.tick().await;
        Some(((), ticker))
    })
    .take_until(stop)
    .for_each(|()| async {
        let summary = take_summary(&server);
        tracing::info!(?summary, "relay summary per window");
        dispatch_window(&server, &summary);
    })
    .await;
}


/// Waits for the live connections to end for `grace`, then cuts the rest; returns how many were cut.
pub async fn drain(server: &Server, grace: Duration) -> usize {
    let mut live = server.admission.live.subscribe();
    if timeout(grace, live.wait_for(|count| *count == 0)).await.is_ok() {
        0
    } else {
        let remaining = *live.borrow();
        server.cut.send_replace(true);
        let settled = timeout(grace, live.wait_for(|count| *count == 0)).await.is_ok();
        if !settled {
            tracing::warn!(remaining, "connections still open after the cut");
        }
        remaining
    }
}


/// Serves until `stop` completes, then drains; returns the number of connections cut.
pub async fn run_relay(
    accept: AcceptFn,
    connect: ConnectFn,
    engine: Arc<ReloadEngine<RelaySettings>>,
    stop: ShutdownSignal,
    options: Options,
    heartbeat: Option<PathBuf>,
    sampling: Sampling,
) -> usize {
    let (cut, _first_receiver) = watch::channel(false);
    let server = Arc::new(Server {
        sampling,
        engine,
        admission: new_admission(),
        counters: Counters::default(),
        connect,
        cut,
        heartbeat,
    });
    let stopped = stop.shared();
    tokio::spawn(summary_loop(Arc::clone(&server), options.summary_every, stopped.clone()));
    let enabled = target_of(&current_config(&server.engine)).is_some();
    if !enabled {
        tracing::info!("samples disabled: no spool_dir");
    }
    accept_loop(Arc::clone(&server), accept, stopped, options.accept_pause, options.heartbeat_every).await;
    let cut_count = drain(&server, options.shutdown_grace).await;
    let last = take_summary(&server);
    dispatch_window(&server, &last);
    cut_count
}


pub fn enable_nodelay(stream: &TcpStream) -> io::Result<()> {
    stream.set_nodelay(true)
}


/// Splits a TCP stream into boxed halves and reads both addresses; a socket that refuses `TCP_NODELAY` is dead and is an error (counted by its caller).
pub fn split_stream(stream: TcpStream, nodelay: NodelayFn) -> io::Result<Accepted> {
    let peer = stream.peer_addr();
    let local = stream.local_addr();
    nodelay(&stream)?;
    let (read, write) = stream.into_split();
    Ok(Accepted {
        halves: Halves {
            read: Box::new(read),
            write: Box::new(write),
        },
        peer,
        local,
    })
}


pub fn tcp_accept(listener: TcpListener) -> AcceptFn {
    let shared = Arc::new(listener);
    Box::new(move || {
        let listening = Arc::clone(&shared);
        Box::pin(async move { split_stream(listening.accept().await?.0, enable_nodelay) })
    })
}


pub fn tcp_connect() -> ConnectFn {
    Box::new(|address: SocketAddr| -> ConnectFuture {
        Box::pin(async move { Ok(split_stream(TcpStream::connect(address).await?, enable_nodelay)?.halves) })
    })
}
