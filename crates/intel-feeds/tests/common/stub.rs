use crate::guard::{accept_guarded, READ_GUARD};
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc::Receiver;
use std::thread::{spawn, JoinHandle};


const HEADER_END: &str = "\r\n\r\n";


const CHUNK: usize = 4096;


const MAX_READS: usize = 10_000;


const ZERO: u8 = 0;


fn read_request(stream: &mut TcpStream) -> io::Result<String> {
    let mut received = Vec::new();
    let mut chunk = [ZERO; CHUNK];
    let mut expected = usize::MAX;
    let mut reads = 0;
    while received.len() < expected && reads < MAX_READS {
        reads += 1;
        let count = stream.read(&mut chunk)?;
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
        if count == 0 {
            expected = 0;
        }
    }
    Ok(String::from_utf8_lossy(&received).into_owned())
}


/// Answers one connection per scripted status line, in order, and returns every request it saw.
pub fn serve(listener: TcpListener, statuses: Vec<&'static str>) -> JoinHandle<io::Result<Vec<String>>> {
    serve_bodies(listener, statuses.into_iter().map(|status| (status, Vec::new())).collect())
}


/// Like `serve`, with a body for each reply.
pub fn serve_bodies(listener: TcpListener, replies: Vec<(&'static str, Vec<u8>)>) -> JoinHandle<io::Result<Vec<String>>> {
    spawn(move || {
        replies.into_iter().try_fold(Vec::new(), |mut seen, (status, body)| {
            let mut stream = accept_guarded(&listener)?;
            seen.push(read_request(&mut stream)?);
            let head = format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
            stream.write_all(head.as_bytes())?;
            stream.write_all(&body)?;
            Ok(seen)
        })
    })
}


/// Accepts one connection, reads the request and holds it open until `release` fires.
pub fn stall(listener: TcpListener, release: Receiver<()>) -> JoinHandle<io::Result<()>> {
    spawn(move || {
        let mut stream = accept_guarded(&listener)?;
        read_request(&mut stream)?;
        release
            .recv_timeout(READ_GUARD)
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "hang guard: the release signal never came"))
    })
}
