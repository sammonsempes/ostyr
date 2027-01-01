use crate::common::types::Failure;
use connector_manifest::egress::parse_entry;
use connector_manifest::proxy::{default_limits, serve_egress, std_spawn, EgressHost, EgressLimits, EgressPolicy, EgressServer};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;
use tempfile::TempDir;


pub const HANG_GUARD: Duration = Duration::from_secs(30);


pub const ECHO_LIMIT: usize = 64;


pub const SHM: &str = "/dev/shm";


pub const PUBLIC: &str = "93.184.216.34";


pub const OTHER_PUBLIC: &str = "8.8.8.8";


pub const READ_CHUNK: usize = 4_096;


pub const HTTPS: u16 = 443;


pub const ALTERNATE: u16 = 8443;


pub const PUBLIC_NET: u8 = 8;


pub const DNS_ANSWER: IpAddr = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));


/// A local server that echoes every connection until its client closes; dropping it stops and joins it.
pub struct Echo {
    pub address: SocketAddr,
    pub stop: Arc<AtomicBool>,
    pub handle: Option<JoinHandle<()>>,
}


impl Drop for Echo {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Err(error) = TcpStream::connect(self.address) {
            tracing::debug!("the echo server could not be woken: {error}");
        }
        if let Some(handle) = self.handle.take() {
            if handle.join().is_err() {
                tracing::debug!("the echo server panicked");
            }
        }
    }
}


pub fn echo_server() -> Result<Echo, Failure> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    let stop = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&stop);
    let handle = std::thread::spawn(move || {
        listener
            .incoming()
            .take(ECHO_LIMIT)
            .take_while(|_| !flag.load(Ordering::SeqCst))
            .filter_map(Result::ok)
            .for_each(|stream| {
                std::thread::spawn(move || {
                    let mut source = &stream;
                    let mut sink = &stream;
                    if let Err(error) = io::copy(&mut source, &mut sink) {
                        tracing::debug!("an echo connection ended: {:?}", error.kind());
                    }
                });
            });
    });
    Ok(Echo {
        address,
        stop,
        handle: Some(handle),
    })
}


pub fn address(text: &str) -> Result<IpAddr, Failure> {
    Ok(IpAddr::from_str(text)?)
}


/// A running proxy over a private socket, an echo upstream, a scripted resolver and a recording connector.
pub struct Harness {
    pub server: EgressServer,
    pub path: PathBuf,
    pub resolves: Arc<Mutex<Vec<String>>>,
    pub connects: Arc<Mutex<Vec<SocketAddr>>>,
    pub _echo: Echo,
    pub _directory: TempDir,
}


pub fn policy(entries: &[&str]) -> Result<EgressPolicy, Failure> {
    let parsed: Option<Vec<_>> = entries.iter().map(|text| parse_entry(text)).collect();
    Ok(EgressPolicy {
        entries: parsed.ok_or("a bad entry in the test policy")?,
        lifted: Vec::new(),
        own: Vec::new(),
    })
}


/// `answers[n]` is the reply of the n-th lookup (the last one repeats); `fail_connects` makes the first connects fail.
pub fn harness(policy: EgressPolicy, answers: Vec<Vec<IpAddr>>, fail_connects: usize, limits: EgressLimits) -> Result<Harness, Failure> {
    let echo = echo_server()?;
    let target = echo.address;
    let resolves = Arc::new(Mutex::new(Vec::new()));
    let connects = Arc::new(Mutex::new(Vec::new()));
    let (seen_names, seen_addresses) = (Arc::clone(&resolves), Arc::clone(&connects));
    let lookups = Arc::new(AtomicUsize::new(0));
    let attempts = Arc::new(AtomicUsize::new(0));
    let host = EgressHost {
        resolve: Arc::new(move |name: &str| {
            seen_names.lock().map_err(|_| io::Error::other("poisoned"))?.push(name.to_owned());
            let index = lookups.fetch_add(1, Ordering::SeqCst).min(answers.len().saturating_sub(1));
            answers.get(index).cloned().ok_or_else(|| io::Error::other("no answer"))
        }),
        connect: Arc::new(move |requested: SocketAddr, _limit: Duration| {
            seen_addresses.lock().map_err(|_| io::Error::other("poisoned"))?.push(requested);
            if attempts.fetch_add(1, Ordering::SeqCst) < fail_connects {
                Err(io::Error::from(io::ErrorKind::ConnectionRefused))
            } else {
                TcpStream::connect(target)
            }
        }),
        spawn: std_spawn,
    };
    let directory = tempfile::tempdir_in(SHM)?;
    let path = directory.path().join("p.sock");
    let server = serve_egress(UnixListener::bind(&path)?, policy, host, limits)?;
    Ok(Harness {
        server,
        path,
        resolves,
        connects,
        _echo: echo,
        _directory: directory,
    })
}


pub fn standard(entries: &[&str], answers: &[&str]) -> Result<Harness, Failure> {
    let list: Result<Vec<IpAddr>, Failure> = answers.iter().map(|text| address(text)).collect();
    harness(policy(entries)?, vec![list?], 0, default_limits())
}


pub fn client(path: &PathBuf) -> Result<UnixStream, Failure> {
    let stream = UnixStream::connect(path)?;
    stream.set_read_timeout(Some(HANG_GUARD))?;
    Ok(stream)
}


/// Everything the server sends until it closes the connection.
pub fn read_to_close(stream: &mut UnixStream) -> Result<String, Failure> {
    let mut bytes = Vec::new();
    stream.read_to_end(&mut bytes)?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}


/// The same, where a close that left unread bytes behind (a reset) also counts as closed.
pub fn read_until_closed(stream: &mut UnixStream) -> Result<String, Failure> {
    match read_to_close(stream) {
        Err(error)
            if error
                .downcast_ref::<io::Error>()
                .is_some_and(|inner| inner.kind() == io::ErrorKind::ConnectionReset) =>
        {
            Ok(String::new())
        }
        other => other,
    }
}


/// One request on its own connection, answered and closed by the server.
pub fn refused(path: &PathBuf, request: &str) -> Result<String, Failure> {
    let mut stream = client(path)?;
    stream.write_all(request.as_bytes())?;
    read_to_close(&mut stream)
}


pub fn connect_line(host: &str, port: u16) -> String {
    format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n")
}


/// Reads the status head of a reply and returns it; the connection stays open.
pub fn read_status(stream: &mut UnixStream) -> Result<String, Failure> {
    let mut seen = Vec::new();
    let mut chunk = [0u8; 1];
    (0..READ_CHUNK).try_for_each(|_| -> Result<(), Failure> {
        if !seen.ends_with(b"\r\n\r\n") {
            let count = stream.read(&mut chunk)?;
            assert_eq!(count, 1, "the connection closed before the status head ended");
            seen.extend_from_slice(&chunk);
        }
        Ok(())
    })?;
    Ok(String::from_utf8_lossy(&seen).into_owned())
}


/// An established tunnel to the echo server: the 200 head is already read.
pub fn tunnel(path: &PathBuf, host: &str, port: u16) -> Result<UnixStream, Failure> {
    let mut stream = client(path)?;
    stream.write_all(connect_line(host, port).as_bytes())?;
    let status = read_status(&mut stream)?;
    assert!(status.starts_with("HTTP/1.1 200"), "{status}");
    Ok(stream)
}


/// Runs a test body on its own thread with a hang guard, so a body stuck under a mutant fails instead of hanging; the thread asserts nothing that must signal the end.
pub fn guarded(body: fn() -> crate::common::types::TestResult) -> crate::common::types::TestResult {
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let outcome = body().map_err(|error| error.to_string());
        if sender.send(outcome).is_err() {
            tracing::debug!("the guarded test had already given up");
        }
    });
    let outcome = receiver
        .recv_timeout(HANG_GUARD)
        .map_err(|error| format!("the guarded test did not finish: {error}"))?;
    Ok(outcome?)
}
