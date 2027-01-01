use rustls::{ServerConfig, ServerConnection, StreamOwned};
use std::error::Error;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::thread::{sleep, spawn, JoinHandle};
use std::time::Duration;


const ACCEPT_ATTEMPTS: u32 = 200;


const ACCEPT_POLL_MILLIS: u64 = 50;


const STREAM_TIMEOUT_SECONDS: u64 = 10;


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seen {
    pub request_line: String,
    pub authorization: String,
    pub title: String,
    pub content_type: String,
    pub body: String,
}


pub struct Sink {
    pub port: u16,
    pub seen: JoinHandle<io::Result<Vec<Seen>>>,
}


/// Accepts one connection, polling a non-blocking listener at most `ACCEPT_ATTEMPTS` times: a guard that fires is a named error.
pub fn accept_capped(listener: &TcpListener) -> io::Result<TcpStream> {
    listener.set_nonblocking(true)?;
    let tcp = (0..ACCEPT_ATTEMPTS)
        .find_map(|_| match listener.accept() {
            Ok((tcp, _peer)) => Some(Ok(tcp)),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                sleep(Duration::from_millis(ACCEPT_POLL_MILLIS));
                None
            }
            Err(error) => Some(Err(error)),
        })
        .unwrap_or_else(|| {
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "hang guard: the stub never received a connection",
            ))
        })?;
    tcp.set_nonblocking(false)?;
    tcp.set_read_timeout(Some(Duration::from_secs(STREAM_TIMEOUT_SECONDS)))?;
    Ok(tcp)
}


pub fn serve_one<Stream: Read + Write>(stream: Stream, status: u16, location: &str) -> io::Result<Seen> {
    let mut reader = BufReader::new(stream);
    let headers = reader
        .by_ref()
        .lines()
        .take_while(|line| line.as_ref().is_ok_and(|text| !text.is_empty()))
        .collect::<io::Result<Vec<_>>>()?;
    let header = |name: &str| {
        headers
            .iter()
            .find_map(|line| {
                line.split_once(':')
                    .filter(|(key, _value)| key.eq_ignore_ascii_case(name))
                    .map(|(_key, value)| value.trim().to_string())
            })
            .unwrap_or_else(|| "".to_owned())
    };
    let length = header("content-length").parse::<usize>().map_err(io::Error::other)?;
    let mut body = vec![u8::MIN; length];
    reader.read_exact(&mut body)?;
    let response = format!("HTTP/1.1 {status} X\r\nlocation: {location}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
    reader.get_mut().write_all(response.as_bytes())?;
    reader.get_mut().flush()?;
    Ok(Seen {
        request_line: headers.first().cloned().ok_or_else(|| io::Error::other("no request line"))?,
        authorization: header("authorization"),
        title: header("title"),
        content_type: header("content-type"),
        body: String::from_utf8_lossy(&body).into_owned(),
    })
}


/// One TLS connection per entry of `replies` (status, location header).
pub fn spawn_sink(config: Arc<ServerConfig>, replies: Vec<(u16, String)>) -> Result<Sink, Box<dyn Error>> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let seen = spawn(move || {
        replies
            .iter()
            .map(|(status, location)| {
                let tcp = accept_capped(&listener)?;
                let connection = ServerConnection::new(config.clone()).map_err(io::Error::other)?;
                serve_one(StreamOwned::new(connection, tcp), *status, location)
            })
            .collect()
    });
    Ok(Sink { port, seen })
}
