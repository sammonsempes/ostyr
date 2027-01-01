use crate::stub::{accept_guarded, answer_check, read_request, serve_check};
use std::io::{self, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc::{channel, Receiver, Sender, TryRecvError};
use std::thread::{sleep, spawn, JoinHandle};
use std::time::Duration;


pub const HANG_GUARD: Duration = Duration::from_secs(30);


const POLL: Duration = Duration::from_millis(5);


const MAX_POLLS: usize = 6_000;


const FILLER: u8 = b'7';


const MAX_CHUNKS: usize = 4096;


const BLOCK: usize = 65_536;


/// Accepts one connection, reads the request and holds it open until `release` fires; a client that never connected ends it cleanly.
pub fn stall(listener: TcpListener, release: Receiver<()>) -> JoinHandle<io::Result<()>> {
    spawn(move || peer_hung_up(hold(&listener, &release)))
}


fn hold(listener: &TcpListener, release: &Receiver<()>) -> io::Result<()> {
    match held_connection(listener, release)? {
        None => Ok(()),
        Some(mut stream) => {
            read_request(&mut stream)?;
            release.recv().map_err(io::Error::other)
        }
    }
}


fn held_connection(listener: &TcpListener, release: &Receiver<()>) -> io::Result<Option<TcpStream>> {
    let first = accept_until_release(listener, release)?;
    let answered = first.map(|mut stream| answer_check(&mut stream)).transpose()?;
    answered.map(|_| accept_until_release(listener, release)).transpose().map(Option::flatten)
}


fn accept_until_release(listener: &TcpListener, release: &Receiver<()>) -> io::Result<Option<TcpStream>> {
    listener.set_nonblocking(true)?;
    (0..MAX_POLLS).find_map(|_| poll_once(listener, release)).unwrap_or(Ok(None))
}


fn poll_once(listener: &TcpListener, release: &Receiver<()>) -> Option<io::Result<Option<TcpStream>>> {
    match listener.accept() {
        Ok((stream, _)) => Some(stream.set_nonblocking(false).map(|()| Some(stream))),
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
            let released = !matches!(release.try_recv(), Err(TryRecvError::Empty));
            sleep(POLL);
            released.then_some(Ok(None))
        }
        Err(error) => Some(Err(error)),
    }
}


/// Joins a server thread under a hang guard; the join result travels on a channel and nothing asserts inside the joining thread.
pub fn join_guarded(server: JoinHandle<io::Result<()>>) -> Result<(), String> {
    let (sender, receiver) = channel();
    let joiner = spawn(move || {
        sender.send(
            server
                .join()
                .map_err(|_| String::from("server panicked"))
                .and_then(|done| done.map_err(|error| error.to_string())),
        )
    });
    let outcome = receiver.recv_timeout(HANG_GUARD).map_err(|error| error.to_string())?;
    joiner
        .join()
        .map_err(|_| String::from("joiner panicked"))?
        .map_err(|error| error.to_string())?;
    outcome
}


/// Releases a held server and joins it; a server that already ended (its peer hung up first) is a clean end, logged.
pub fn release_and_join(release: &Sender<()>, server: JoinHandle<io::Result<()>>) -> Result<(), String> {
    release
        .send(())
        .unwrap_or_else(|_| tracing::debug!("the held server ended before its release"));
    join_guarded(server)
}


fn peer_hung_up(outcome: io::Result<()>) -> io::Result<()> {
    outcome.or_else(|error| match error.kind() {
        io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted | io::ErrorKind::UnexpectedEof => Ok(()),
        _ => Err(error),
    })
}


/// Sends the headers of a long reply and one row, then holds the connection until `release` fires.
pub fn half_reply(listener: TcpListener, release: Receiver<()>) -> JoinHandle<io::Result<()>> {
    spawn(move || peer_hung_up(hold_half(&listener, &release)))
}


fn hold_half(listener: &TcpListener, release: &Receiver<()>) -> io::Result<()> {
    match held_connection(listener, release)? {
        None => Ok(()),
        Some(mut stream) => {
            read_request(&mut stream)?;
            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\nConnection: close\r\n\r\n1\t1\n")?;
            release.recv().map_err(io::Error::other)
        }
    }
}


/// Streams a body without end (`Connection: close`) until the client hangs up; returns the chunks written.
pub fn endless(listener: TcpListener) -> JoinHandle<io::Result<usize>> {
    spawn(move || {
        serve_check(&listener)?;
        let mut stream = accept_guarded(&listener)?;
        read_request(&mut stream)?;
        stream.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n")?;
        let block = vec![FILLER; BLOCK];
        Ok((0..MAX_CHUNKS).take_while(|_| stream.write_all(&block).is_ok()).count())
    })
}
