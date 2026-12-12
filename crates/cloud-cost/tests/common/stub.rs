use crate::accept::accept_bounded;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender};
use std::sync::Arc;
use std::thread::{sleep, spawn, JoinHandle};
use std::time::Duration;


const HEADER_END: &str = "\r\n\r\n";


const CHUNK: usize = 4096;


const MAX_READS: usize = 10_000;


const ZERO: u8 = 0;


const MAX_POLLS: usize = 120_000;


const POLL_INTERVAL: Duration = Duration::from_millis(1);


const READ_LIMIT: Duration = Duration::from_secs(30);


const HOLD_LIMIT: Duration = Duration::from_secs(60);


const DEFAULT_STATUS: &str = "200 OK";


fn read_request(stream: &mut TcpStream) -> io::Result<String> {
    let mut received = Vec::new();
    let mut chunk = [ZERO; CHUNK];
    let mut expected = usize::MAX;
    let mut reads = 0;
    let mut ended = false;
    while received.len() < expected && !ended && reads < MAX_READS {
        reads += 1;
        let count = stream.read(&mut chunk)?;
        ended = count == 0;
        received.extend_from_slice(chunk.get(..count).unwrap_or(&[]));
        let text = String::from_utf8_lossy(&received).to_lowercase();
        expected = text.find(HEADER_END).map_or(usize::MAX, |end| {
            let length = text
                .lines()
                .find_map(|line| line.strip_prefix("content-length: "))
                .and_then(|value| value.trim().parse::<usize>().ok())
                .unwrap_or(0);
            end + HEADER_END.len() + length
        });
    }
    let whole = received.is_empty() || received.len() >= expected;
    whole
        .then(|| String::from_utf8_lossy(&received).into_owned())
        .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))
}


/// A scripted server: the thread serves until `stop` is set, then returns every request it saw.
pub struct Server {
    pub handle: JoinHandle<io::Result<Vec<String>>>,
    pub stop: Arc<AtomicBool>,
}


const GENERATION_MARK: &str = "param_source=";


const NO_GENERATION: &str = "0\n";


const CUT_MARK: &str = "cut";


const CUT_BODY: &str = "1";


/// A scripted entry is `status` or `status|body`; the generation query of a load gets `0` unless the entry gives a body.
fn answer(stream: &mut TcpStream, entry: &str) -> io::Result<String> {
    let request = read_request(stream)?;
    let (status, scripted) = entry.split_once('|').unwrap_or((entry, ""));
    let first_line = request.lines().next().unwrap_or("");
    let body = if scripted.is_empty() && first_line.contains(GENERATION_MARK) {
        NO_GENERATION
    } else {
        scripted
    };
    let (shown, declared) = if body == CUT_MARK { (CUT_BODY, CHUNK) } else { (body, body.len()) };
    let response = format!("HTTP/1.1 {status}\r\nContent-Length: {declared}\r\nConnection: close\r\n\r\n{shown}");
    if !request.is_empty() {
        stream.write_all(response.as_bytes())?;
    }
    Ok(request)
}


fn poll_once(listener: &TcpListener, statuses: &[&'static str], seen: &mut Vec<String>) -> io::Result<()> {
    match listener.accept() {
        Ok((mut stream, _)) => {
            stream.set_nonblocking(false)?;
            stream.set_read_timeout(Some(READ_LIMIT))?;
            let status = statuses.get(seen.len()).copied().unwrap_or(DEFAULT_STATUS);
            let request = answer(&mut stream, status)?;
            if !request.is_empty() {
                seen.push(request);
            }
            Ok(())
        }
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
            sleep(POLL_INTERVAL);
            Ok(())
        }
        Err(error) => Err(error),
    }
}


/// Answers each connection with the next scripted status line (then `200 OK`) until stopped; a failed connection is kept for `finish` and never ends the server.
pub fn serve(listener: TcpListener, statuses: Vec<&'static str>) -> Server {
    let stop = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&stop);
    let handle = spawn(move || {
        listener.set_nonblocking(true)?;
        let mut seen = Vec::new();
        let mut failure = None;
        let mut polls = 0;
        while !flag.load(Ordering::SeqCst) && polls < MAX_POLLS {
            polls += 1;
            if let Err(error) = poll_once(&listener, &statuses, &mut seen) {
                failure.get_or_insert(error);
                sleep(POLL_INTERVAL);
            }
        }
        failure.map_or(Ok(seen), Err)
    });
    Server { handle, stop }
}


/// Stops the server once the client is done and returns the requests it saw.
pub fn finish(server: Server) -> io::Result<Vec<String>> {
    server.stop.store(true, Ordering::SeqCst);
    server.handle.join().map_err(|_| io::Error::other("server thread panicked"))?
}


/// Accepts one connection (bounded), reads the request, signals `ready`, then holds it open until `release` fires (bounded).
pub fn stall(listener: TcpListener, ready: Sender<()>, release: Receiver<()>) -> JoinHandle<io::Result<()>> {
    spawn(move || {
        let mut stream = accept_bounded(&listener)?;
        let read = read_request(&mut stream);
        ready.send(()).map_err(io::Error::other)?;
        read?;
        release.recv_timeout(HOLD_LIMIT).map_err(io::Error::other)
    })
}
