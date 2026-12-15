use rcgen::{date_time_ymd, BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use rustls::crypto::ring::default_provider;
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::error::Error;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread::{spawn, JoinHandle};
use std::time::Duration;


pub const HOST: &str = "localhost";


const TRICKLE_BYTES: usize = 1000;


const CHUNK: usize = 1024;


const END_OF_HEAD: &[u8] = b"\r\n\r\n";


const MAX_REQUEST_BYTES: usize = 8192;


pub enum Behaviour {
    Reply(Vec<u8>),
    Hang,
    Trickle(Vec<u8>, Duration),
}


pub struct Pki {
    pub config: Arc<ServerConfig>,
    pub leaf_der: Vec<u8>,
    pub ca_der: Vec<u8>,
    pub ca_pem: String,
}


pub struct Served {
    pub address: SocketAddr,
    pub heads: Arc<Mutex<Vec<String>>>,
    handle: JoinHandle<Vec<String>>,
}


fn server_config(leaf: CertificateDer<'static>, key: Vec<u8>) -> Result<Arc<ServerConfig>, Box<dyn Error>> {
    let config = ServerConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(vec![leaf], PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key)))?;
    Ok(Arc::new(config))
}


pub fn self_signed() -> Result<Pki, Box<dyn Error>> {
    let generated = rcgen::generate_simple_self_signed(vec![HOST.to_owned()])?;
    let leaf_der = generated.cert.der().to_vec();
    Ok(Pki {
        config: server_config(generated.cert.der().clone(), generated.signing_key.serialize_der())?,
        ca_der: leaf_der.clone(),
        ca_pem: generated.cert.pem(),
        leaf_der,
    })
}


pub fn ca_signed() -> Result<Pki, Box<dyn Error>> {
    ca_signed_for(&[HOST], None)
}


/// A lab-CA leaf for the given names (an IP literal becomes an IP SAN), valid from 1 January of the first year to 1 January of the last when given.
pub fn ca_signed_for(names: &[&str], years: Option<(i32, i32)>) -> Result<Pki, Box<dyn Error>> {
    let mut ca_params = CertificateParams::new(Vec::new())?;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate()?;
    let ca = ca_params.self_signed(&ca_key)?;
    let issuer = Issuer::new(ca_params, ca_key);
    let leaf_key = KeyPair::generate()?;
    let mut leaf_params = CertificateParams::new(names.iter().map(|name| (*name).to_owned()).collect::<Vec<_>>())?;
    if let Some((first_year, last_year)) = years {
        leaf_params.not_before = date_time_ymd(first_year, 1, 1);
        leaf_params.not_after = date_time_ymd(last_year, 1, 1);
    }
    let leaf = leaf_params.signed_by(&leaf_key, &issuer)?;
    Ok(Pki {
        config: server_config(leaf.der().clone(), leaf_key.serialize_der())?,
        leaf_der: leaf.der().to_vec(),
        ca_der: ca.der().to_vec(),
        ca_pem: ca.pem(),
    })
}


fn read_head<Source: Read>(stream: &mut Source, heads: &Mutex<Vec<String>>) -> io::Result<String> {
    let mut head = Vec::new();
    let mut buffer = [0u8; CHUNK];
    let mut ended = false;
    while !ended && !head.ends_with(END_OF_HEAD) && head.len() < MAX_REQUEST_BYTES {
        let count = stream.read(&mut buffer)?;
        head.extend_from_slice(buffer.get(..count).ok_or(io::ErrorKind::InvalidData)?);
        ended = count == 0;
    }
    let text = String::from_utf8_lossy(&head).into_owned();
    heads.lock().map_err(|_| io::Error::other("poisoned"))?.push(text.clone());
    Ok(text.lines().next().unwrap_or("").to_string())
}


fn answer<Duplex: Read + Write>(mut stream: Duplex, behaviour: &Behaviour, heads: &Mutex<Vec<String>>) -> io::Result<String> {
    let line = match behaviour {
        Behaviour::Reply(bytes) => {
            let line = read_head(&mut stream, heads)?;
            stream.write_all(bytes)?;
            stream.flush()?;
            line
        }
        Behaviour::Trickle(head, interval) => {
            let line = read_head(&mut stream, heads)?;
            stream.write_all(head)?;
            let sent = std::iter::repeat_n(b'x', TRICKLE_BYTES).try_for_each(|byte| {
                std::thread::sleep(*interval);
                stream.write_all(&[byte]).and_then(|()| stream.flush())
            });
            tracing::debug!(?sent, "trickle ended");
            line
        }
        Behaviour::Hang => {
            io::copy(&mut stream, &mut io::sink())?;
            String::from("hung")
        }
    };
    Ok(line)
}


fn handle(stream: TcpStream, tls: Option<&Arc<ServerConfig>>, behaviour: &Behaviour, heads: &Mutex<Vec<String>>) -> io::Result<String> {
    match tls {
        Some(config) => answer(
            StreamOwned::new(ServerConnection::new(config.clone()).map_err(io::Error::other)?, stream),
            behaviour,
            heads,
        ),
        None => answer(stream, behaviour, heads),
    }
}


pub fn serve(tls: Option<Arc<ServerConfig>>, behaviour: Behaviour, connections: usize) -> io::Result<Served> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    let heads = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&heads);
    let handle = spawn(move || {
        (0..connections)
            .map(|_| match listener.accept() {
                Ok((stream, _)) => handle(stream, tls.as_ref(), &behaviour, &seen).unwrap_or_else(|error| format!("error: {error}")),
                Err(error) => format!("accept error: {error}"),
            })
            .collect()
    });
    Ok(Served { address, heads, handle })
}


/// Connects once so a server thread still in `accept` (the client gave up before connecting) returns, then joins it.
pub fn finish(served: Served) -> Result<Vec<String>, Box<dyn Error>> {
    if let Err(error) = TcpStream::connect(served.address) {
        tracing::debug!(%error, "wake connect refused, the server thread already ended");
    }
    served.handle.join().map_err(|_| "the server thread panicked".into())
}
