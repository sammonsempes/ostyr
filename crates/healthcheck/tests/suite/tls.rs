use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, SanType};
use rustls::crypto::ring::default_provider;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use std::error::Error;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;
use std::thread::spawn;
use std::time::Duration;


pub const HANG_GUARD: Duration = Duration::from_secs(20);


const REQUEST_END: &[u8] = b"\r\n\r\n";


const CHUNK_BYTES: usize = 1024;


const MAX_READS: usize = 64;


pub struct Pki {
    pub ca_pem: String,
    pub key_pem: String,
    pub config: Arc<ServerConfig>,
}


pub struct Running {
    pub address: SocketAddr,
    pub requests: Receiver<String>,
}


pub fn pki(names: &[&str], protocols: Vec<Vec<u8>>) -> Result<Pki, Box<dyn Error>> {
    let ca_key = KeyPair::generate()?;
    let mut ca_params = CertificateParams::new(Vec::<String>::new())?;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = ca_params.self_signed(&ca_key)?;
    let key = KeyPair::generate()?;
    let mut params = CertificateParams::new(Vec::<String>::new())?;
    params.subject_alt_names = names
        .iter()
        .map(|name| (*name).try_into().map(SanType::DnsName))
        .collect::<Result<Vec<_>, _>>()?;
    let certificate = params.signed_by(&key, &Issuer::new(ca_params, ca_key))?;
    let private = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(key.serialize_der()));
    let mut config = ServerConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(vec![certificate.der().clone()], private)?;
    config.alpn_protocols = protocols;
    Ok(Pki {
        ca_pem: ca.pem(),
        key_pem: key.serialize_pem(),
        config: Arc::new(config),
    })
}


pub fn read_request(stream: &mut StreamOwned<ServerConnection, TcpStream>) -> io::Result<String> {
    let mut collected = Vec::new();
    let mut chunk = [u8::MIN; CHUNK_BYTES];
    let mut reads = 0;
    while !collected.ends_with(REQUEST_END) && reads < MAX_READS {
        let count = stream.read(&mut chunk)?;
        (count > 0).then_some(()).ok_or(io::Error::from(io::ErrorKind::UnexpectedEof))?;
        collected.extend(chunk.iter().take(count));
        reads += 1;
    }
    Ok(String::from_utf8_lossy(&collected).into_owned())
}


pub fn reply_with(bytes: Vec<u8>) -> impl FnOnce(&mut StreamOwned<ServerConnection, TcpStream>) -> io::Result<()> + Send + 'static {
    move |stream| {
        stream.write_all(&bytes)?;
        stream.flush()
    }
}


pub fn serve<Action>(config: Arc<ServerConfig>, action: Action) -> Result<Running, Box<dyn Error>>
where
    Action: FnOnce(&mut StreamOwned<ServerConnection, TcpStream>) -> io::Result<()> + Send + 'static,
{
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let address = listener.local_addr()?;
    let (sender, requests): (Sender<String>, Receiver<String>) = channel();
    spawn(move || {
        let (tcp, _peer) = listener.accept()?;
        tcp.set_read_timeout(Some(HANG_GUARD))?;
        tcp.set_write_timeout(Some(HANG_GUARD))?;
        let mut stream = StreamOwned::new(ServerConnection::new(config).map_err(io::Error::other)?, tcp);
        let text = read_request(&mut stream)?;
        sender.send(text).map_err(io::Error::other)?;
        action(&mut stream)
    });
    Ok(Running { address, requests })
}


pub fn serve_raw<Action>(action: Action) -> Result<SocketAddr, Box<dyn Error>>
where
    Action: FnOnce(TcpStream) -> io::Result<()> + Send + 'static,
{
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let address = listener.local_addr()?;
    spawn(move || {
        let (tcp, _peer) = listener.accept()?;
        tcp.set_read_timeout(Some(HANG_GUARD))?;
        action(tcp)
    });
    Ok(address)
}
