use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread::{spawn, JoinHandle};


const HEADER_END: &str = "\r\n\r\n";


const CHUNK: usize = 4096;


const MAX_READS: usize = 10_000;


const ZERO: u8 = 0;


const MAX_ACCEPTS: usize = 64;


/// Reads one request; the flag is false when the peer closed before the headers and the whole `Content-Length` body arrived.
pub fn read_checked(stream: &mut TcpStream) -> io::Result<(String, bool)> {
    let mut received = Vec::new();
    let mut chunk = [ZERO; CHUNK];
    let mut expected = usize::MAX;
    let mut reads = 0;
    let mut eof = false;
    while received.len() < expected && reads < MAX_READS && !eof {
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
        eof = count == 0;
    }
    let complete = received.len() >= expected;
    Ok((String::from_utf8_lossy(&received).into_owned(), complete))
}


pub fn read_request(stream: &mut TcpStream) -> io::Result<String> {
    read_checked(stream).map(|(request, _)| request)
}


/// A stray connection that closes or resets before a whole request is skipped, so it cannot use up a scripted answer.
pub fn accept_complete(listener: &TcpListener) -> io::Result<(TcpStream, String)> {
    (0..MAX_ACCEPTS)
        .try_fold(None, |found, _| match found {
            Some(done) => Ok::<_, io::Error>(Some(done)),
            None => {
                let (mut stream, _) = listener.accept()?;
                match read_checked(&mut stream) {
                    Ok((request, true)) => Ok(Some((stream, request))),
                    Ok((_, false)) => Ok(None),
                    Err(error) if error.kind() == io::ErrorKind::ConnectionReset => Ok(None),
                    Err(error) => Err(error),
                }
            }
        })?
        .ok_or_else(|| io::Error::other("no complete request"))
}


/// Answers one connection per scripted status line, in order, and returns every request it saw.
pub fn serve(listener: TcpListener, statuses: Vec<&'static str>) -> JoinHandle<io::Result<Vec<String>>> {
    spawn(move || {
        statuses.into_iter().try_fold(Vec::new(), |mut seen, status| {
            let (mut stream, request) = accept_complete(&listener)?;
            seen.push(request);
            let response = format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            stream.write_all(response.as_bytes())?;
            Ok(seen)
        })
    })
}
