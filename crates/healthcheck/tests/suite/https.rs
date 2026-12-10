use super::tls::{pki, reply_with, serve, serve_raw, Pki, Running, HANG_GUARD};
use healthcheck::https::{
    arm, check_https, classify_line, drain, drive, finish, io_outcome, line_end, load_roots, new_connection, probe_https, read_step, reader_result,
    remaining, request_text, status_code, time_left, write_step,
};
use healthcheck::model::{HttpsRequest, Outcome};
use healthcheck::parse::parse_server_name;
use rustls::{ClientConnection, ServerConnection, StreamOwned};
use socket2::{Domain, SockAddr, Socket, Type};
use std::error::Error;
use std::io::{self, ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::mpsc::channel;
use std::time::{Duration, Instant};


const NAME: &str = "platform";


const SHORT_DEADLINE: Duration = Duration::from_millis(100);


const LONG_DEADLINE: Duration = Duration::from_secs(30);


const OVERSIZE: usize = 200;


const TOO_BIG: usize = 70_000;


const TOO_MANY: usize = 17;


const ONE_SECOND: Duration = Duration::from_secs(1);


const NOT_FOUND: u16 = 404;


const TOO_MANY_REQUESTS: u16 = 429;


const UNAVAILABLE: u16 = 503;


const SEVEN: u16 = 7;


const TWO: usize = 2;


const DRIVE_STEPS: usize = 64;


const HELLO_BYTES: usize = 4096;


const MARKER: &str = "MARKER-REASON";


fn request(address: SocketAddr, ca_file: PathBuf, name: &str, deadline: Duration) -> Result<HttpsRequest, Box<dyn Error>> {
    Ok(HttpsRequest {
        address,
        server_name: parse_server_name(name)?,
        ca_file,
        path: "/health".to_owned(),
        deadline,
    })
}


fn ca_file(directory: &Path, pem: &str) -> Result<PathBuf, Box<dyn Error>> {
    let path = directory.join("ca.pem");
    std::fs::write(&path, pem)?;
    Ok(path)
}


fn probe_against(
    served: &Pki,
    trusted: &str,
    name: &str,
    action: impl FnOnce(&mut StreamOwned<ServerConnection, TcpStream>) -> io::Result<()> + Send + 'static,
) -> Result<(Outcome, Running), Box<dyn Error>> {
    let directory = tempfile::tempdir()?;
    let running = serve(served.config.clone(), action)?;
    let outcome = check_https(&request(running.address, ca_file(directory.path(), trusted)?, name, LONG_DEADLINE)?);
    Ok((outcome, running))
}


fn ok_reply() -> Vec<u8> {
    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec()
}


#[test]
fn a_200_is_ok_and_the_request_is_the_expected_get() -> Result<(), Box<dyn Error>> {
    let served = pki(&[NAME], Vec::new())?;
    let (outcome, running) = probe_against(&served, &served.ca_pem, NAME, reply_with(ok_reply()))?;
    assert_eq!(outcome, Outcome::Ok);
    assert_eq!(
        running.requests.recv_timeout(HANG_GUARD)?,
        "GET /health HTTP/1.1\r\nHost: platform\r\nConnection: close\r\n\r\n"
    );
    Ok(())
}


#[test]
fn http_one_zero_and_a_bare_status_line_are_ok() -> Result<(), Box<dyn Error>> {
    let served = pki(&[NAME], vec![b"http/1.1".to_vec()])?;
    let (zero, _) = probe_against(&served, &served.ca_pem, NAME, reply_with(b"HTTP/1.0 200\r\n\r\n".to_vec()))?;
    assert_eq!(zero, Outcome::Ok);
    Ok(())
}


#[test]
fn a_404_prints_its_code_and_never_the_reason() -> Result<(), Box<dyn Error>> {
    let served = pki(&[NAME], Vec::new())?;
    let (outcome, _) = probe_against(
        &served,
        &served.ca_pem,
        NAME,
        reply_with(format!("HTTP/1.1 404 {MARKER}\r\n\r\n").into_bytes()),
    )?;
    assert_eq!(outcome, Outcome::Status(NOT_FOUND));
    assert_eq!(outcome.to_string(), "status 404");
    assert!(!outcome.to_string().contains(MARKER));
    Ok(())
}


#[test]
fn a_429_is_not_healthy() -> Result<(), Box<dyn Error>> {
    let served = pki(&[NAME], Vec::new())?;
    let (outcome, _) = probe_against(&served, &served.ca_pem, NAME, reply_with(b"HTTP/1.1 429 Too Many\r\n\r\n".to_vec()))?;
    assert_eq!(outcome, Outcome::Status(TOO_MANY_REQUESTS));
    Ok(())
}


#[test]
fn a_wrong_ca_a_wrong_name_and_an_h2_only_server_are_tls() -> Result<(), Box<dyn Error>> {
    let served = pki(&[NAME], Vec::new())?;
    let other = pki(&[NAME], Vec::new())?;
    let (wrong_ca, _) = probe_against(&served, &other.ca_pem, NAME, reply_with(ok_reply()))?;
    assert_eq!(wrong_ca, Outcome::Tls);
    let (wrong_name, _) = probe_against(&served, &served.ca_pem, "elsewhere", reply_with(ok_reply()))?;
    assert_eq!(wrong_name, Outcome::Tls);
    let h2 = pki(&[NAME], vec![b"h2".to_vec()])?;
    let (refused_protocol, _) = probe_against(&h2, &h2.ca_pem, NAME, reply_with(ok_reply()))?;
    assert_eq!(refused_protocol, Outcome::Tls);
    Ok(())
}


#[test]
fn an_oversize_status_line_is_a_bad_reply_while_the_server_holds_the_connection() -> Result<(), Box<dyn Error>> {
    let served = pki(&[NAME], Vec::new())?;
    let (release, held) = channel::<()>();
    let (outcome, _) = probe_against(&served, &served.ca_pem, NAME, move |stream| {
        stream.write_all(&[b'A'; OVERSIZE])?;
        stream.flush()?;
        held.recv_timeout(HANG_GUARD).map_err(io::Error::other)
    })?;
    release.send(())?;
    assert_eq!(outcome, Outcome::BadReply);
    Ok(())
}


#[test]
fn a_crlf_past_the_line_cap_in_one_record_is_a_bad_reply() -> Result<(), Box<dyn Error>> {
    let served = pki(&[NAME], Vec::new())?;
    let mut reply = b"HTTP/1.1 200 ".to_vec();
    reply.extend_from_slice(&[b'A'; OVERSIZE]);
    reply.extend_from_slice(b"\r\n\r\n");
    let (outcome, _) = probe_against(&served, &served.ca_pem, NAME, reply_with(reply))?;
    assert_eq!(outcome, Outcome::BadReply);
    Ok(())
}


#[test]
fn malformed_status_lines_are_bad_replies() -> Result<(), Box<dyn Error>> {
    let served = pki(&[NAME], Vec::new())?;
    let (long_code, _) = probe_against(&served, &served.ca_pem, NAME, reply_with(b"HTTP/1.1 2000\r\n\r\n".to_vec()))?;
    assert_eq!(long_code, Outcome::BadReply);
    Ok(())
}


#[test]
fn the_server_closing_after_the_request_is_a_bad_reply() -> Result<(), Box<dyn Error>> {
    let served = pki(&[NAME], Vec::new())?;
    let (outcome, _) = probe_against(&served, &served.ca_pem, NAME, |_| Ok(()))?;
    assert_eq!(outcome, Outcome::BadReply);
    Ok(())
}


#[test]
fn a_close_notify_without_a_line_is_a_bad_reply() -> Result<(), Box<dyn Error>> {
    let served = pki(&[NAME], Vec::new())?;
    let (outcome, _) = probe_against(&served, &served.ca_pem, NAME, |stream| {
        stream.conn.send_close_notify();
        stream.flush()
    })?;
    assert_eq!(outcome, Outcome::BadReply);
    Ok(())
}


#[test]
fn the_server_closing_during_the_handshake_is_tls() -> Result<(), Box<dyn Error>> {
    let directory = tempfile::tempdir()?;
    let served = pki(&[NAME], Vec::new())?;
    let address = serve_raw(|mut tcp| std::io::Read::read(&mut tcp, &mut [u8::MIN; HELLO_BYTES]).map(drop))?;
    let outcome = check_https(&request(address, ca_file(directory.path(), &served.ca_pem)?, NAME, LONG_DEADLINE)?);
    assert_eq!(outcome, Outcome::Tls);
    Ok(())
}


#[test]
fn a_silent_server_is_a_timeout_and_the_deadline_is_one_for_everything() -> Result<(), Box<dyn Error>> {
    let directory = tempfile::tempdir()?;
    let served = pki(&[NAME], Vec::new())?;
    let (release, held) = channel::<()>();
    let address = serve_raw(move |_tcp| held.recv_timeout(HANG_GUARD).map_err(io::Error::other))?;
    let outcome = check_https(&request(address, ca_file(directory.path(), &served.ca_pem)?, NAME, SHORT_DEADLINE)?);
    release.send(())?;
    assert_eq!(outcome, Outcome::Timeout);
    Ok(())
}


#[test]
fn a_refused_connect_is_refused() -> Result<(), Box<dyn Error>> {
    let directory = tempfile::tempdir()?;
    let served = pki(&[NAME], Vec::new())?;
    let socket = Socket::new(Domain::IPV4, Type::STREAM, None)?;
    socket.bind(&SockAddr::from(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))))?;
    let address = socket.local_addr()?.as_socket().ok_or_else(|| io::Error::from(ErrorKind::InvalidInput))?;
    let outcome = check_https(&request(address, ca_file(directory.path(), &served.ca_pem)?, NAME, LONG_DEADLINE)?);
    assert_eq!(outcome, Outcome::Refused);
    Ok(())
}


#[test]
fn a_spent_deadline_is_a_timeout_before_any_connect() -> Result<(), Box<dyn Error>> {
    let directory = tempfile::tempdir()?;
    let served = pki(&[NAME], Vec::new())?;
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, 1));
    let sent = request(address, ca_file(directory.path(), &served.ca_pem)?, NAME, LONG_DEADLINE)?;
    assert_eq!(probe_against_now(&sent), Err(Outcome::Timeout));
    assert_eq!(time_left(Instant::now()), Err(Outcome::Timeout));
    Ok(())
}


fn probe_against_now(sent: &HttpsRequest) -> Result<Outcome, Outcome> {
    probe_https(sent, Instant::now(), 1)
}


#[test]
fn the_step_cap_ends_the_drive_as_a_timeout() -> Result<(), Box<dyn Error>> {
    let directory = tempfile::tempdir()?;
    let served = pki(&[NAME], Vec::new())?;
    let running = serve(served.config.clone(), reply_with(ok_reply()))?;
    let sent = request(running.address, ca_file(directory.path(), &served.ca_pem)?, NAME, LONG_DEADLINE)?;
    assert_eq!(probe_https(&sent, Instant::now() + LONG_DEADLINE, 1), Ok(Outcome::Timeout));
    Ok(())
}


#[test]
fn remaining_is_none_at_or_past_the_deadline() -> Result<(), Box<dyn Error>> {
    let now = Instant::now();
    assert_eq!(remaining(now, now), None);
    assert_eq!(remaining(now, now + ONE_SECOND), None);
    assert_eq!(remaining(now + ONE_SECOND, now), Some(ONE_SECOND));
    Ok(())
}


#[test]
fn status_lines_classify_exactly() -> Result<(), Box<dyn Error>> {
    assert_eq!(classify_line(b"HTTP/1.1 200"), Outcome::Ok);
    assert_eq!(classify_line(b"HTTP/1.0 200 OK"), Outcome::Ok);
    assert_eq!(classify_line(b"HTTP/1.1 503 Down"), Outcome::Status(UNAVAILABLE));
    assert_eq!(classify_line(b"HTTP/1.1 2000"), Outcome::BadReply);
    assert_eq!(classify_line(b"HTTP/1.1 20"), Outcome::BadReply);
    assert_eq!(classify_line(b"HTTP/1.1 2x0"), Outcome::BadReply);
    assert_eq!(classify_line(b"HTTP/1.1  200"), Outcome::BadReply);
    assert_eq!(classify_line(b"HTTP/2 200"), Outcome::BadReply);
    assert_eq!(classify_line(b"HTTP/1.2 200"), Outcome::BadReply);
    assert_eq!(classify_line(b""), Outcome::BadReply);
    assert_eq!(status_code(b"HTTP/1.1 007"), Some(SEVEN));
    assert_eq!(Outcome::Status(SEVEN).to_string(), "status 007");
    Ok(())
}


#[test]
fn finish_separates_a_line_a_full_buffer_and_a_cap() -> Result<(), Box<dyn Error>> {
    assert_eq!(finish(b"HTTP/1.1 200\r\nrest"), Outcome::Ok);
    assert_eq!(finish(&[b'A'; OVERSIZE]), Outcome::BadReply);
    assert_eq!(finish(b"HTTP/1.1"), Outcome::Timeout);
    assert_eq!(line_end(b"ab\r\n"), Some(TWO));
    assert_eq!(line_end(b"ab\r"), None);
    Ok(())
}


#[test]
fn reader_and_io_errors_reduce_to_kinds() -> Result<(), Box<dyn Error>> {
    assert_eq!(reader_result(ErrorKind::WouldBlock), Ok(()));
    assert_eq!(reader_result(ErrorKind::UnexpectedEof), Err(Outcome::BadReply));
    assert_eq!(reader_result(ErrorKind::InvalidData), Err(Outcome::Failed(ErrorKind::InvalidData)));
    assert_eq!(io_outcome(io::Error::from(ErrorKind::TimedOut)), Outcome::Timeout);
    assert_eq!(request_text("/x", "h"), "GET /x HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n");
    Ok(())
}


fn client_for(pem: &str) -> Result<ClientConnection, Box<dyn Error>> {
    let directory = tempfile::tempdir()?;
    let roots = load_roots(&ca_file(directory.path(), pem)?).map_err(|outcome| io::Error::other(outcome.to_string()))?;
    Ok(new_connection(roots, parse_server_name(NAME)?).map_err(|outcome| io::Error::other(outcome.to_string()))?)
}


#[test]
fn drive_arm_and_drain_work_on_a_live_socket() -> Result<(), Box<dyn Error>> {
    let served = pki(&[NAME], Vec::new())?;
    let running = serve(served.config.clone(), reply_with(ok_reply()))?;
    let mut tcp = TcpStream::connect(running.address)?;
    let mut connection = client_for(&served.ca_pem)?;
    arm(&tcp, Instant::now() + LONG_DEADLINE).map_err(|outcome| io::Error::other(outcome.to_string()))?;
    assert_eq!(arm(&tcp, Instant::now()), Err(Outcome::Timeout));
    connection.writer().write_all(request_text("/health", NAME).as_bytes())?;
    assert_eq!(
        drive(&mut connection, &mut tcp, Instant::now() + LONG_DEADLINE, DRIVE_STEPS),
        Ok(Outcome::Ok)
    );
    let mut line = Vec::new();
    assert_eq!(drain(&mut connection, &mut line), Ok(()));
    Ok(())
}


#[test]
fn the_ca_file_is_read_once_capped_and_certificates_only() -> Result<(), Box<dyn Error>> {
    let directory = tempfile::tempdir()?;
    let served = pki(&[NAME], Vec::new())?;
    let write = |content: &str| ca_file(directory.path(), content);
    assert!(load_roots(&write(&served.ca_pem)?).is_ok());
    assert!(load_roots(&write(&served.ca_pem.repeat(TOO_MANY - 1))?).is_ok());
    let refused = [
        String::new(),
        served.key_pem.clone(),
        served.ca_pem.replace("CERTIFICATE", "PUBLIC KEY"),
        format!("{}{}", served.ca_pem, served.key_pem),
        served.ca_pem.repeat(TOO_MANY),
        "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n".to_owned(),
        "-----BEGIN CERTIFICATE-----\nAAAA\n".to_owned(),
        " ".repeat(TOO_BIG),
    ];
    let results = refused
        .iter()
        .map(|content| write(content).map(|path| load_roots(&path).map(|_| ())))
        .collect::<Result<Vec<_>, _>>()?;
    assert!(results.iter().all(|result| *result == Err(Outcome::Ca)));
    assert_eq!(load_roots(&directory.path().join("absent")).map(|_| ()), Err(Outcome::Ca));
    assert_eq!(load_roots(Path::new("/dev/zero")).map(|_| ()), Err(Outcome::Ca));
    assert_eq!(load_roots(directory.path()).map(|_| ()), Err(Outcome::Ca));
    Ok(())
}


#[test]
fn a_fifo_as_ca_file_is_refused_without_blocking() -> Result<(), Box<dyn Error>> {
    let directory = tempfile::tempdir()?;
    let fifo = directory.path().join("fifo");
    assert!(Command::new("mkfifo").arg(&fifo).status()?.success());
    assert_eq!(load_roots(&fifo).map(|_| ()), Err(Outcome::Ca));
    Ok(())
}


struct Flaky {
    inner: TcpStream,
    interrupt_next: bool,
}


fn interrupt_every_other_call(flaky: &mut Flaky) -> io::Result<()> {
    flaky.interrupt_next = !flaky.interrupt_next;
    if flaky.interrupt_next {
        Err(io::Error::from(ErrorKind::Interrupted))
    } else {
        Ok(())
    }
}


impl Read for Flaky {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        interrupt_every_other_call(self)?;
        self.inner.read(buffer)
    }
}


impl Write for Flaky {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        interrupt_every_other_call(self)?;
        self.inner.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}


struct Failing(ErrorKind);


impl Read for Failing {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::from(self.0))
    }
}


impl Write for Failing {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(io::Error::from(self.0))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


#[test]
fn an_interrupted_call_is_retried_and_the_429_still_arrives() -> Result<(), Box<dyn Error>> {
    let served = pki(&[NAME], Vec::new())?;
    let running = serve(served.config.clone(), reply_with(b"HTTP/1.1 429 Too Many\r\n\r\n".to_vec()))?;
    let inner = TcpStream::connect(running.address)?;
    arm(&inner, Instant::now() + LONG_DEADLINE).map_err(|outcome| io::Error::other(outcome.to_string()))?;
    let mut flaky = Flaky {
        inner,
        interrupt_next: false,
    };
    let mut connection = client_for(&served.ca_pem)?;
    connection.writer().write_all(request_text("/health", NAME).as_bytes())?;
    let mut line = Vec::new();
    let mut steps = 0;
    while line_end(&line).is_none() && steps < DRIVE_STEPS {
        let stepped = if connection.wants_write() {
            write_step(&mut connection, &mut flaky)
        } else {
            read_step(&mut connection, &mut flaky)
        };
        assert_eq!(stepped, Ok(()));
        assert_eq!(drain(&mut connection, &mut line), Ok(()));
        steps += 1;
    }
    assert_eq!(finish(&line), Outcome::Status(TOO_MANY_REQUESTS));
    Ok(())
}


#[test]
fn an_always_interrupted_socket_makes_no_progress_and_the_step_cap_ends_it() -> Result<(), Box<dyn Error>> {
    let served = pki(&[NAME], Vec::new())?;
    let mut connection = client_for(&served.ca_pem)?;
    let mut line = Vec::new();
    let results = (0..DRIVE_STEPS)
        .map(|_| {
            read_step(&mut connection, &mut Failing(ErrorKind::Interrupted))
                .and_then(|()| write_step(&mut connection, &mut Failing(ErrorKind::Interrupted)))
                .and_then(|()| drain(&mut connection, &mut line))
        })
        .collect::<Vec<_>>();
    assert!(results.iter().all(|result| *result == Ok(())));
    assert!(connection.wants_write());
    assert_eq!(finish(&line), Outcome::Timeout);
    Ok(())
}


#[test]
fn another_error_kind_still_fails_with_its_kind() -> Result<(), Box<dyn Error>> {
    let served = pki(&[NAME], Vec::new())?;
    let mut connection = client_for(&served.ca_pem)?;
    assert_eq!(
        read_step(&mut connection, &mut Failing(ErrorKind::InvalidData)),
        Err(Outcome::Failed(ErrorKind::InvalidData))
    );
    assert_eq!(
        write_step(&mut connection, &mut Failing(ErrorKind::InvalidData)),
        Err(Outcome::Failed(ErrorKind::InvalidData))
    );
    Ok(())
}
