use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread::{sleep, spawn, JoinHandle};
use std::time::Duration;


const HEADER_END: &str = "\r\n\r\n";


const CHUNK: usize = 4096;


const MAX_READS: usize = 10_000;


const ZERO: u8 = 0;


const ACCEPT_POLL: Duration = Duration::from_millis(5);


const MAX_ACCEPT_POLLS: usize = 6_000;


pub const CLEAN_NAMES: [&str; 19] = [
    "readonly",
    "max_result_rows",
    "timeout_overflow_mode",
    "timeout_overflow_mode_leaf",
    "read_overflow_mode",
    "read_overflow_mode_leaf",
    "group_by_overflow_mode",
    "result_overflow_mode",
    "sort_overflow_mode",
    "set_overflow_mode",
    "distinct_overflow_mode",
    "join_overflow_mode",
    "transfer_overflow_mode",
    "limit",
    "offset",
    "additional_result_filter",
    "filter",
    "additional_table_filters",
    "date_time_output_format",
];


/// Accepts one connection under a hang guard: a client that never comes fails the test instead of hanging it.
pub fn accept_guarded(listener: &TcpListener) -> io::Result<TcpStream> {
    listener.set_nonblocking(true)?;
    let accepted = (0..MAX_ACCEPT_POLLS).find_map(|_| match listener.accept() {
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
            sleep(ACCEPT_POLL);
            None
        }
        other => Some(other),
    });
    listener.set_nonblocking(false)?;
    let (stream, _) = accepted.unwrap_or_else(|| Err(io::Error::from(io::ErrorKind::TimedOut)))?;
    stream.set_nonblocking(false)?;
    Ok(stream)
}


/// Answers the settings check of a read with a profile that changed nothing outside the pins; returns the check request.
pub fn serve_check(listener: &TcpListener) -> io::Result<String> {
    let mut stream = accept_guarded(listener)?;
    answer_check(&mut stream)
}


/// Reads the settings check from an accepted connection and answers it with a clean profile; returns the request.
pub fn answer_check(stream: &mut TcpStream) -> io::Result<String> {
    let seen = read_request(stream)?;
    let body = format!("{}\n", CLEAN_NAMES.join("\n"));
    let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
    stream.write_all(head.as_bytes())?;
    stream.write_all(body.as_bytes())?;
    Ok(seen)
}


pub fn read_request(stream: &mut TcpStream) -> io::Result<String> {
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


/// Answers one connection with a status, extra header lines and a body; returns the request it saw.
pub fn reply(listener: TcpListener, status: &'static str, extra: &'static str, body: Vec<u8>) -> JoinHandle<io::Result<String>> {
    spawn(move || {
        serve_check(&listener)?;
        let mut stream = accept_guarded(&listener)?;
        let seen = read_request(&mut stream)?;
        let head = format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\n{extra}Connection: close\r\n\r\n", body.len());
        stream.write_all(head.as_bytes())?;
        stream.write_all(&body)?;
        Ok(seen)
    })
}
