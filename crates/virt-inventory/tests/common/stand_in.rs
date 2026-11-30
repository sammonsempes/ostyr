use rcgen::{generate_simple_self_signed, CertifiedKey};
use rustls::crypto::ring::default_provider;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use std::error::Error;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc::{Receiver, Sender};
use std::sync::Arc;
use std::thread::{sleep, spawn, JoinHandle};
use std::time::Duration;


pub const SERVER_NAME: &str = "localhost";


const BLOCK: usize = 65_536;


const MAX_BLOCKS: usize = 4096;


const MAX_POLLS: usize = 6000;


const POLL: Duration = Duration::from_millis(10);


const FILLER: u8 = b'7';


const MAX_REQUEST_BODY: u64 = 1_048_576;


/// The stand-in announces the request on `arrived`, then holds the answer until `release` receives.
pub struct Hold {
    pub arrived: Sender<()>,
    pub release: Receiver<()>,
}


pub struct Reply {
    pub status: u16,
    pub extra: &'static str,
    pub body: Vec<u8>,
    pub endless: bool,
    pub hold: Option<Hold>,
}


pub struct Seen {
    pub request_line: String,
    pub credential: Option<String>,
    pub headers: Vec<String>,
    pub body: Vec<u8>,
}


pub struct StandIn {
    pub port: u16,
    pub ca_pem: String,
    pub seen: JoinHandle<io::Result<Vec<Seen>>>,
}


pub fn reply(status: u16, body: &[u8]) -> Reply {
    Reply {
        status,
        extra: "",
        body: body.to_vec(),
        endless: false,
        hold: None,
    }
}


fn headers_of<Stream: Read + Write>(reader: &mut BufReader<Stream>) -> io::Result<Vec<String>> {
    reader
        .by_ref()
        .lines()
        .take_while(|line| line.as_ref().is_ok_and(|text| !text.is_empty()))
        .collect()
}


fn write_reply<Stream: Write>(stream: &mut Stream, reply: &Reply) -> io::Result<()> {
    if reply.endless {
        stream.write_all(format!("HTTP/1.1 {} X\r\n{}connection: close\r\n\r\n", reply.status, reply.extra).as_bytes())?;
        let block = vec![FILLER; BLOCK];
        (0..MAX_BLOCKS).take_while(|_| stream.write_all(&block).is_ok()).count();
        Ok(())
    } else {
        let head = format!(
            "HTTP/1.1 {} X\r\n{}content-length: {}\r\nconnection: close\r\n\r\n",
            reply.status,
            reply.extra,
            reply.body.len()
        );
        stream.write_all(head.as_bytes())?;
        stream.write_all(&reply.body)?;
        stream.flush()
    }
}


fn header_value(headers: &[String], name: &str) -> Option<String> {
    headers.iter().find_map(|line| {
        line.split_once(": ")
            .filter(|(header, _)| header.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.to_owned())
    })
}


fn body_of<Stream: Read + Write>(reader: &mut BufReader<Stream>, headers: &[String]) -> io::Result<Vec<u8>> {
    let length = header_value(headers, "content-length")
        .map(|text| text.parse::<u64>())
        .transpose()
        .map_err(io::Error::other)?
        .unwrap_or(0);
    let mut body = Vec::new();
    Read::take(reader.by_ref(), length.min(MAX_REQUEST_BODY)).read_to_end(&mut body)?;
    Ok(body)
}


fn accept_guarded(listener: &TcpListener) -> io::Result<TcpStream> {
    (0..MAX_POLLS)
        .find_map(|_| match listener.accept() {
            Ok((tcp, _peer)) => Some(tcp.set_nonblocking(false).map(|()| tcp)),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                sleep(POLL);
                None
            }
            Err(error) => Some(Err(error)),
        })
        .unwrap_or_else(|| Err(io::Error::other("no connection arrived: hang guard")))
}


fn drain<Stream: Read>(stream: &mut Stream) -> io::Result<()> {
    io::copy(stream, &mut io::sink()).map(|_| ()).or_else(|error| {
        if matches!(
            error.kind(),
            io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted | io::ErrorKind::BrokenPipe
        ) {
            Ok(())
        } else {
            Err(error)
        }
    })
}


fn serve_one<Stream: Read + Write>(stream: Stream, reply: &Reply) -> io::Result<Seen> {
    let mut reader = BufReader::new(stream);
    let headers = headers_of(&mut reader)?;
    let body = body_of(&mut reader, &headers)?;
    if let Some(hold) = &reply.hold {
        hold.arrived.send(()).map_err(io::Error::other)?;
        hold.release.recv().map_err(io::Error::other)?;
    }
    write_reply(reader.get_mut(), reply)?;
    if !reply.endless {
        drain(reader.get_mut())?;
    }
    Ok(Seen {
        request_line: headers.first().cloned().ok_or_else(|| io::Error::other("no request line"))?,
        credential: header_value(&headers, "authorization").or_else(|| header_value(&headers, "vmware-api-session-id")),
        headers,
        body,
    })
}


/// Serves one TLS connection per reply, blocking on each accept; the join returns what each request carried.
pub fn spawn_stand_in(replies: Vec<Reply>) -> Result<StandIn, Box<dyn Error>> {
    let CertifiedKey { cert, signing_key } = generate_simple_self_signed(vec![SERVER_NAME.to_string()])?;
    let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(signing_key.serialize_der()));
    let tls = Arc::new(
        ServerConfig::builder_with_provider(Arc::new(default_provider()))
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(vec![cert.der().clone()], key)?,
    );
    let listener = TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let port = listener.local_addr()?.port();
    let seen = spawn(move || {
        replies
            .iter()
            .map(|reply| {
                let tcp = accept_guarded(&listener)?;
                serve_one(
                    StreamOwned::new(ServerConnection::new(tls.clone()).map_err(io::Error::other)?, tcp),
                    reply,
                )
            })
            .collect()
    });
    Ok(StandIn {
        port,
        ca_pem: cert.pem(),
        seen,
    })
}
