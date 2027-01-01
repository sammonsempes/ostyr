use core_clickhouse::client::{new_agent, post_statement, read_ca, read_secret, Statement, MAX_CA_BYTES, MAX_PASSWORD_BYTES};
use core_clickhouse::error::{InsertClass, InsertError};
use socket2::{Domain, Socket, Type};
use std::error::Error;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::thread::{spawn, JoinHandle};
use std::time::Duration;


const HEADER_END: &[u8] = b"\r\n\r\n";


const CHUNK: usize = 1024;


const MAX_READS: usize = 64;


const STALL_MS: u64 = 100;


const HANG_GUARD_MS: u64 = 120_000;


const MARKER: &str = "PEERMARKER-7f3a91";


const MAX_CHAIN: usize = 16;


const ZERO: u8 = 0;


const PARSE_CODE: u32 = 190;


const CODE_PARSE: &str = "190";


fn request_complete(seen: &[u8]) -> bool {
    seen.windows(HEADER_END.len())
        .position(|window| window == HEADER_END)
        .is_some_and(|position| {
            let head = String::from_utf8_lossy(seen.get(..position).unwrap_or(&[])).to_ascii_lowercase();
            let length = head
                .lines()
                .find_map(|line| line.strip_prefix("content-length:"))
                .map_or(0, |value| value.trim().parse::<usize>().unwrap_or(0));
            seen.len() >= position + HEADER_END.len() + length
        })
}


fn read_request(stream: &mut TcpStream) -> io::Result<String> {
    stream.set_read_timeout(Some(Duration::from_millis(HANG_GUARD_MS)))?;
    let mut seen = Vec::new();
    let mut chunk = [ZERO; CHUNK];
    (0..MAX_READS).try_for_each(|_| {
        let ended = request_complete(&seen);
        if ended {
            Ok(())
        } else {
            let count = stream.read(&mut chunk)?;
            seen.extend_from_slice(chunk.get(..count).ok_or(io::ErrorKind::InvalidData)?);
            Ok::<(), io::Error>(())
        }
    })?;
    Ok(String::from_utf8_lossy(&seen).to_ascii_lowercase())
}


fn next_cause<'a>(cause: &&'a (dyn Error + 'a)) -> Option<&'a (dyn Error + 'a)> {
    (*cause).source()
}


fn serve(listener: TcpListener, status: &'static str, headers: String) -> JoinHandle<io::Result<String>> {
    spawn(move || {
        let (mut stream, _) = listener.accept()?;
        let request = read_request(&mut stream)?;
        write!(stream, "HTTP/1.1 {status}\r\n{headers}Content-Length: 0\r\nConnection: close\r\n\r\n")?;
        Ok(request)
    })
}


fn loopback() -> Result<(TcpListener, String), Box<dyn Error>> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let url = format!("http://{}/", listener.local_addr()?);
    Ok((listener, url))
}


fn post(url: &str, timeout_ms: u64) -> Result<core_clickhouse::client::Posted, InsertClass> {
    let agent = new_agent(None, false).map_err(|_| InsertClass::Rejected)?;
    let params = [("query", "SELECT 1"), ("database", "ostyr")];
    let statement = Statement {
        agent: &agent,
        url,
        params: &params,
        user: "reader",
        key: "secret",
        timeout: Duration::from_millis(timeout_ms),
    };
    post_statement(&statement, b"body".to_vec())
}


#[test]
fn a_success_sends_the_headers_and_the_parameters() -> Result<(), Box<dyn Error>> {
    let (listener, url) = loopback()?;
    let server = serve(listener, "200 OK", String::new());
    let posted = post(&url, HANG_GUARD_MS).map_err(|class| format!("{class:?}"))?;
    let request = server.join().map_err(|_| "server thread panicked")??;
    assert!(posted.class.is_none());
    assert!(posted.code.is_none());
    assert!(request.contains("query=select"));
    assert!(request.contains("database=ostyr"));
    assert!(request.contains("x-clickhouse-user: reader"));
    assert!(request.contains("x-clickhouse-key: secret"));
    Ok(())
}


#[test]
fn a_refusal_is_classified_by_status_and_code_only() -> Result<(), Box<dyn Error>> {
    let (listener, url) = loopback()?;
    let headers = format!("X-ClickHouse-Exception-Code: {CODE_PARSE}\r\n");
    let server = serve(listener, "400 Bad Request", headers);
    let posted = post(&url, HANG_GUARD_MS).map_err(|class| format!("{class:?}"))?;
    server.join().map_err(|_| "server thread panicked")??;
    assert_eq!(posted.class, Some(InsertClass::ParseError));
    assert_eq!(posted.code, Some(PARSE_CODE));
    Ok(())
}


#[test]
fn a_closed_port_is_unavailable() -> Result<(), Box<dyn Error>> {
    let socket = Socket::new(Domain::IPV4, Type::STREAM, None)?;
    socket.bind(&SocketAddr::from((Ipv4Addr::LOCALHOST, 0)).into())?;
    let port = socket.local_addr()?.as_socket().ok_or("no socket address")?.port();
    let failure = post(&format!("http://127.0.0.1:{port}/"), HANG_GUARD_MS).err();
    assert_eq!(failure, Some(InsertClass::Unavailable));
    Ok(())
}


#[test]
fn a_silent_server_ends_at_the_deadline() -> Result<(), Box<dyn Error>> {
    let (listener, url) = loopback()?;
    let failure = post(&url, STALL_MS).err();
    assert_eq!(failure, Some(InsertClass::Timeout));
    drop(listener);
    Ok(())
}


#[test]
fn a_secret_and_a_ca_over_the_cap_are_refused() -> Result<(), Box<dyn Error>> {
    let big_secret = vec![b'a'; usize::try_from(MAX_PASSWORD_BYTES)? + 1];
    let big_ca = vec![b'a'; usize::try_from(MAX_CA_BYTES)? + 1];
    assert!(matches!(read_secret(big_secret.as_slice()), Err(InsertError::CredentialsTooLarge)));
    assert!(matches!(read_ca(big_ca.as_slice()), Err(InsertError::CaTooLarge)));
    assert_eq!(read_secret(&b"pw\r\n"[..])?, "pw");
    Ok(())
}


#[test]
fn no_peer_text_enters_an_error() -> Result<(), Box<dyn Error>> {
    let pem = format!("-----BEGIN CERTIFICATE-----\n{MARKER}\n-----END CERTIFICATE-----\n");
    let failure = new_agent(Some(pem.as_bytes()), false).err().ok_or("a bad CA was accepted")?;
    let chain = std::iter::successors(Some(&failure as &dyn Error), next_cause);
    let text: String = chain.take(MAX_CHAIN).map(|cause| format!("{cause} {cause:?}")).collect();
    assert!(!text.contains(MARKER));
    Ok(())
}
