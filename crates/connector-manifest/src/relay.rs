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


/// The listener comes from stdin; at most 32 connections are bridged at once; after `accepts` connections the relay waits for its bridges and ends.
pub fn serve_relay(listener: &TcpListener, socket: &Path, accepts: usize) {
    let live = Arc::new(AtomicUsize::new(0));
    let handles: Vec<thread::JoinHandle<()>> = listener
        .incoming()
        .take(accepts)
        .filter_map(|connector| serve_one(connector, socket, &live))
        .collect();
    let panicked = handles.into_iter().map(|handle| handle.join()).filter(Result::is_err).count();
    log::debug!("the relay ended after its accepts, {panicked} bridges panicked");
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
