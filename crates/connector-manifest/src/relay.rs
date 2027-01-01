use std::io::{self, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;


pub const RELAY_LISTEN: &str = "127.0.0.1:3128";


pub const MAX_RELAY_CONNECTIONS: usize = 32;


pub const MAX_RELAY_ACCEPTS: usize = 100_000;


pub const SELF_EXECUTABLE: &str = "/proc/self/exe";


pub const START_MODE: &str = "start";


pub const SERVE_MODE: &str = "serve";


pub const FAILURE_EXIT: u8 = 1;


pub const USAGE_EXIT: u8 = 2;


/// The chosen mode of the relay binary.
#[derive(Debug, PartialEq, Eq)]
pub enum Mode {
    Start { listen: String, socket: PathBuf },
    Serve { socket: PathBuf, accepts: usize },
}


pub fn parse_mode(arguments: &[String]) -> Option<Mode> {
    match arguments {
        [mode, listen, socket] if mode == START_MODE => Some(Mode::Start {
            listen: listen.clone(),
            socket: PathBuf::from(socket),
        }),
        [mode, socket] if mode == SERVE_MODE => Some(Mode::Serve {
            socket: PathBuf::from(socket),
            accepts: MAX_RELAY_ACCEPTS,
        }),
        [mode, socket, accepts] if mode == SERVE_MODE => accepts.parse().ok().map(|count| Mode::Serve {
            socket: PathBuf::from(socket),
            accepts: count,
        }),
        _ => None,
    }
}


/// Binds the listener and starts a `serve` copy of this binary that owns it as its stdin, then returns so the gate can go on.
pub fn start_relay(listen: &str, socket: &Path) -> io::Result<()> {
    let listener = TcpListener::bind(listen)?;
    let inherited = listener.as_fd().try_clone_to_owned()?;
    Command::new(SELF_EXECUTABLE)
        .arg(SERVE_MODE)
        .arg(socket)
        .stdin(Stdio::from(inherited))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map(drop)
}


pub fn tcp_to_unix(from: &TcpStream, to: &UnixStream) -> io::Result<()> {
    let mut source = from;
    let mut sink = to;
    let copied = io::copy(&mut source, &mut sink).map(drop);
    note(to.shutdown(Shutdown::Write));
    copied
}


pub fn unix_to_tcp(from: &UnixStream, to: &TcpStream) -> io::Result<()> {
    let mut source = from;
    let mut sink = to;
    let copied = io::copy(&mut source, &mut sink).map(drop);
    note(to.shutdown(Shutdown::Write));
    copied
}


pub fn note(result: io::Result<()>) {
    if let Err(error) = result {
        log::debug!("a relay socket was already closed: {:?}", error.kind());
    }
}


/// Bytes both ways between the connector's connection and the proxy socket; the relay holds no list and parses nothing.
pub fn bridge(connector: TcpStream, socket: &Path) -> io::Result<()> {
    let proxy = Arc::new(UnixStream::connect(socket)?);
    let client = Arc::new(connector);
    let (back_proxy, back_client) = (Arc::clone(&proxy), Arc::clone(&client));
    let back = thread::spawn(move || unix_to_tcp(&back_proxy, &back_client));
    let forward = tcp_to_unix(&client, &proxy);
    let returned = back.join().unwrap_or(Ok(()));
    forward.and(returned)
}


pub struct Slot {
    pub live: Arc<AtomicUsize>,
}


impl Drop for Slot {
    fn drop(&mut self) {
        self.live.fetch_sub(1, Ordering::SeqCst);
    }
}


pub fn serve_connection(connector: TcpStream, socket: &Path, slot: Slot) {
    if let Err(error) = bridge(connector, socket) {
        log::debug!("a relayed connection ended: {:?}", error.kind());
    }
    drop(slot);
}


pub fn serve_one(connector: io::Result<TcpStream>, socket: &Path, live: &Arc<AtomicUsize>) -> Option<thread::JoinHandle<()>> {
    match connector {
        Ok(stream) if live.fetch_add(1, Ordering::SeqCst) < MAX_RELAY_CONNECTIONS => {
            let slot = Slot { live: Arc::clone(live) };
            let path = socket.to_path_buf();
            Some(thread::spawn(move || serve_connection(stream, &path, slot)))
        }
        Ok(stream) => {
            live.fetch_sub(1, Ordering::SeqCst);
            note(stream.shutdown(Shutdown::Both));
            None
        }
        Err(error) => {
            log::debug!("a relay accept failed: {:?}", error.kind());
            None
        }
    }
}


/// Joins the bridges that already ended and keeps the running ones, so the retained set never grows past the live bridges plus the unreaped.
pub fn prune(handles: Vec<thread::JoinHandle<()>>) -> Vec<thread::JoinHandle<()>> {
    handles
        .into_iter()
        .filter_map(|handle| {
            if handle.is_finished() {
                note_join(handle.join());
                None
            } else {
                Some(handle)
            }
        })
        .collect()
}


pub fn note_join(result: thread::Result<()>) {
    let panicked = result.is_err();
    log::debug!("a relay bridge ended, panicked: {panicked}");
}


/// The listener comes from stdin; at most 32 connections are bridged at once; after `accepts` connections the relay waits for its bridges and ends.
pub fn serve_relay(listener: &TcpListener, socket: &Path, accepts: usize) {
    serve_relay_observed(listener, socket, accepts, &AtomicUsize::new(0));
}


/// `serve_relay` that records in `peak` the most bridge handles it ever held at once.
pub fn serve_relay_observed(listener: &TcpListener, socket: &Path, accepts: usize, peak: &AtomicUsize) {
    let live = Arc::new(AtomicUsize::new(0));
    let handles = listener.incoming().take(accepts).fold(Vec::new(), |held, connector| {
        let mut kept = prune(held);
        kept.extend(serve_one(connector, socket, &live));
        peak.fetch_max(kept.len(), Ordering::SeqCst);
        kept
    });
    handles.into_iter().for_each(|handle| note_join(handle.join()));
    log::debug!("the relay ended after its accepts");
}


pub fn run_mode(mode: Mode) -> io::Result<()> {
    match mode {
        Mode::Start { listen, socket } => start_relay(&listen, &socket),
        Mode::Serve { socket, accepts } => {
            let inherited: OwnedFd = io::stdin().as_fd().try_clone_to_owned()?;
            serve_relay(&TcpListener::from(inherited), &socket, accepts);
            Ok(())
        }
    }
}


/// The relay binary: a failure is one line on stderr and a non-zero exit, so the gate never starts the connector without its relay.
pub fn relay_exit(arguments: &[String], stderr: &mut dyn Write) -> ExitCode {
    match parse_mode(arguments).map(run_mode) {
        Some(Ok(())) => ExitCode::SUCCESS,
        Some(Err(error)) => {
            report(stderr, &format!("ostyr-egress-relay: {:?}", error.kind()));
            ExitCode::from(FAILURE_EXIT)
        }
        None => {
            report(stderr, "usage: ostyr-egress-relay start <listen> <socket> | serve <socket>");
            ExitCode::from(USAGE_EXIT)
        }
    }
}


pub fn report(stderr: &mut dyn Write, line: &str) {
    if writeln!(stderr, "{line}").is_err() {
        log::warn!("the relay could not report its failure");
    }
}
