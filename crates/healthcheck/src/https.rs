//! The `https` probe: one GET over TLS against a CA file, one fixed line out, never peer text.

use crate::limits::{ALPN_HTTP11, CA_MAX_BYTES, CA_MAX_CERTIFICATES, DECIMAL_BASE_U16, IO_STEPS_MAX, REPLY_LINE_MAX, STATUS_DIGITS, STATUS_HEALTHY};
use crate::model::{HttpsRequest, Outcome};
use crate::probe::classify_connect;
use crate::types::Probe;
use core_config::parse::read_bytes_capped;
use rustls::crypto::ring::default_provider;
use rustls::{ClientConfig, ClientConnection, RootCertStore};
use rustls_pki_types::pem::{PemObject, SectionKind};
use rustls_pki_types::{CertificateDer, ServerName};
use std::io::{self, ErrorKind, Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};


const CRLF: &[u8] = b"\r\n";


const STATUS_PREFIXES: [&[u8]; 2] = [b"HTTP/1.1 ", b"HTTP/1.0 "];


/// Runs the whole probe under one absolute deadline and reduces every result to an `Outcome`.
pub fn check_https(request: &HttpsRequest) -> Outcome {
    let deadline = Instant::now() + request.deadline;
    match probe_https(request, deadline, IO_STEPS_MAX) {
        Ok(outcome) | Err(outcome) => outcome,
    }
}


/// The CA file, then connect, handshake, GET and the status line, with at most `max_steps` I/O steps.
pub fn probe_https(request: &HttpsRequest, deadline: Instant, max_steps: usize) -> Probe<Outcome> {
    let roots = load_roots(&request.ca_file)?;
    let mut connection = new_connection(roots, request.server_name.clone())?;
    let left = time_left(deadline)?;
    let mut tcp = TcpStream::connect_timeout(&request.address, left).map_err(io_outcome)?;
    let text = request_text(&request.path, &request.server_name.to_str());
    connection.writer().write_all(text.as_bytes()).map_err(io_outcome)?;
    drive(&mut connection, &mut tcp, deadline, max_steps)
}


/// The GET text; `path` and `host` are already validated, so no CR or LF can enter.
pub fn request_text(path: &str, host: &str) -> String {
    format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n")
}


/// Reads the CA file once, capped, and keeps only CERTIFICATE sections (1 to 16); any other outcome is `Ca`.
pub fn load_roots(ca_file: &Path) -> Probe<RootCertStore> {
    let bytes = read_bytes_capped(ca_file, CA_MAX_BYTES).map_err(|_| Outcome::Ca)?;
    let sections = <(SectionKind, Vec<u8>)>::pem_slice_iter(&bytes)
        .take(CA_MAX_CERTIFICATES + 1)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| Outcome::Ca)?;
    let only_certificates = sections.iter().all(|(kind, _)| *kind == SectionKind::Certificate);
    let counted = !sections.is_empty() && sections.len() <= CA_MAX_CERTIFICATES;
    let mut roots = RootCertStore::empty();
    (only_certificates && counted).then_some(()).ok_or(Outcome::Ca)?;
    sections
        .into_iter()
        .try_for_each(|(_, der)| roots.add(CertificateDer::from(der)))
        .map_err(|_| Outcome::Ca)?;
    Ok(roots)
}


/// TLS 1.2 or 1.3 against these roots only, no client certificate, ALPN `http/1.1`.
pub fn new_connection(roots: RootCertStore, name: ServerName<'static>) -> Probe<ClientConnection> {
    let mut config = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(tls_error)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![ALPN_HTTP11.to_vec()];
    ClientConnection::new(Arc::new(config), name).map_err(tls_error)
}


/// Any rustls error is the fixed `tls` line, never its text.
pub fn tls_error(_: rustls::Error) -> Outcome {
    Outcome::Tls
}


/// An I/O error reduces to its kind.
pub fn io_outcome(error: io::Error) -> Outcome {
    classify_connect(error.kind())
}


/// What is left before the deadline; none when it has passed or is reached.
pub fn remaining(deadline: Instant, now: Instant) -> Option<Duration> {
    deadline.checked_duration_since(now).filter(|left| !left.is_zero())
}


pub fn time_left(deadline: Instant) -> Probe<Duration> {
    remaining(deadline, Instant::now()).ok_or(Outcome::Timeout)
}


/// Sets both socket timeouts to the time left; zero left is `timeout`.
pub fn arm(tcp: &TcpStream, deadline: Instant) -> Probe<()> {
    let left = time_left(deadline)?;
    tcp.set_read_timeout(Some(left))
        .and_then(|()| tcp.set_write_timeout(Some(left)))
        .map_err(io_outcome)
}


/// Steps the connection until the first CRLF, a full line buffer or the step cap.
pub fn drive(connection: &mut ClientConnection, tcp: &mut TcpStream, deadline: Instant, max_steps: usize) -> Probe<Outcome> {
    let mut line = Vec::new();
    let mut steps = 0;
    while line_end(&line).is_none() && line.len() < REPLY_LINE_MAX && steps < max_steps {
        step(connection, tcp, deadline)?;
        drain(connection, &mut line)?;
        steps += 1;
    }
    Ok(finish(&line))
}


/// One bounded I/O step: pending TLS bytes out first, else one read and the record processing.
pub fn step(connection: &mut ClientConnection, tcp: &mut TcpStream, deadline: Instant) -> Probe<()> {
    arm(tcp, deadline)?;
    if connection.wants_write() {
        write_step(connection, tcp)
    } else {
        read_step(connection, tcp)
    }
}


/// Pending TLS bytes out; a plain `Interrupted` is no progress, the driver retries inside its step cap.
pub fn write_step(connection: &mut ClientConnection, writer: &mut dyn Write) -> Probe<()> {
    match connection.write_tls(writer) {
        Ok(_) => Ok(()),
        Err(error) => interrupted_or_failed(error),
    }
}


/// End of stream is `tls` while handshaking and `bad reply` after; a plain `Interrupted` is no progress.
pub fn read_step(connection: &mut ClientConnection, reader: &mut dyn Read) -> Probe<()> {
    let end_of_stream = if connection.is_handshaking() { Outcome::Tls } else { Outcome::BadReply };
    match connection.read_tls(reader) {
        Ok(0) => Err(end_of_stream),
        Ok(_) => connection.process_new_packets().map(drop).map_err(tls_error),
        Err(error) => interrupted_or_failed(error),
    }
}


/// `Interrupted` is retried; every other kind is its `Outcome`.
pub fn interrupted_or_failed(error: io::Error) -> Probe<()> {
    match error.kind() {
        ErrorKind::Interrupted => Ok(()),
        _ => Err(io_outcome(error)),
    }
}


/// Moves the decrypted bytes available now into `line`, never past `REPLY_LINE_MAX`.
pub fn drain(connection: &mut ClientConnection, line: &mut Vec<u8>) -> Probe<()> {
    let room = (REPLY_LINE_MAX - line.len()) as u64;
    match connection.reader().take(room).read_to_end(line) {
        Ok(_) => Ok(()),
        Err(error) => reader_result(error.kind()),
    }
}


/// No decrypted byte yet is fine; a TCP end without close_notify is a bad reply; anything else fails with its kind.
pub fn reader_result(kind: ErrorKind) -> Probe<()> {
    match kind {
        ErrorKind::WouldBlock => Ok(()),
        ErrorKind::UnexpectedEof => Err(Outcome::BadReply),
        other => Err(Outcome::Failed(other)),
    }
}


pub fn line_end(bytes: &[u8]) -> Option<usize> {
    bytes.windows(CRLF.len()).position(|pair| pair == CRLF)
}


/// A status line when a CRLF was found, `bad reply` when the buffer filled, `timeout` when the steps ran out.
pub fn finish(line: &[u8]) -> Outcome {
    match line_end(line) {
        Some(end) => classify_line(line.split_at(end).0),
        None if line.len() >= REPLY_LINE_MAX => Outcome::BadReply,
        None => Outcome::Timeout,
    }
}


/// Healthy iff `HTTP/1.[01] 200`; any other well-formed code is `status`, anything else `bad reply`.
pub fn classify_line(line: &[u8]) -> Outcome {
    match status_code(line) {
        Some(STATUS_HEALTHY) => Outcome::Ok,
        Some(code) => Outcome::Status(code),
        None => Outcome::BadReply,
    }
}


/// Three ASCII digits after the version and one space, then the end of the line or a space.
pub fn status_code(line: &[u8]) -> Option<u16> {
    let rest = STATUS_PREFIXES.iter().find_map(|prefix| line.strip_prefix(*prefix))?;
    let digits = rest.get(..STATUS_DIGITS)?;
    let delimited = rest.get(STATUS_DIGITS).is_none_or(|byte| *byte == b' ');
    let numeric = digits.iter().all(u8::is_ascii_digit);
    (delimited && numeric).then(|| {
        digits
            .iter()
            .fold(0, |accumulated, digit| accumulated * DECIMAL_BASE_U16 + u16::from(digit - b'0'))
    })
}
