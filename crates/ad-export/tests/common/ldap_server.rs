use rcgen::{date_time_ymd, BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, KeyUsagePurpose, SanType};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;
use std::error::Error;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{sink, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::sleep;
use tokio_rustls::TlsAcceptor;
use tracing::debug;


pub const REQUEST_ID_INDEX: usize = 4;


pub const READ_BYTES: usize = 4_096;


pub const ACCEPTS: usize = 4;


pub const SEQUENCE_TAG: u8 = 0x30;


pub const BIND_MESSAGE_ID: [u8; 2] = [0x02, 0x01];


pub const BIND_RESPONSE_TAG: u8 = 0x61;


pub const RESULT_FIXED_BYTES: u8 = 7;


pub const ENVELOPE_FIXED_BYTES: u8 = 12;


pub const RESULT_CODE_TAG: [u8; 2] = [0x0a, 0x01];


pub const EMPTY_MATCHED: [u8; 2] = [0x04, 0x00];


pub const OCTET_STRING_TAG: u8 = 0x04;


pub const DRIP_HEADER: [u8; 6] = [0x30, 0x84, 0x7f, 0xff, 0xff, 0xff];


pub const DRIP_STEP: Duration = Duration::from_millis(50);


pub const DRIP_STEPS: usize = 200;


pub const EXPIRED_LAST_DAY: u8 = 2;


pub const BIND_PARTS: usize = 9;


pub const EXPIRED_YEAR: i32 = 2001;


pub const NOT_TLS: &[u8] = b"this is not tls";


pub const NESTED_HEADER: [u8; 2] = [0x30, 0x84];


pub const EMPTY_SEQUENCE: [u8; 2] = [0x30, 0x00];


pub const NESTING_STEP: u32 = 6;


pub struct Pki {
    pub ca_pem: String,
    pub ca_der: Vec<u8>,
    pub server: Arc<ServerConfig>,
}


pub enum Behaviour {
    Bind(u8, String),
    Silent,
    CloseAfterHandshake,
    HandshakeThenSilent,
    Raw(Vec<u8>),
    Drip,
}


pub struct Server {
    pub port: u16,
    pub seen: mpsc::UnboundedReceiver<Vec<u8>>,
    pub tasks: Vec<JoinHandle<()>>,
}


impl Drop for Server {
    fn drop(&mut self) {
        self.tasks.iter().for_each(JoinHandle::abort);
    }
}


pub fn authority() -> CertificateParams {
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params
}


/// A CA and a server certificate for `sans`, signed by it; `expired` backdates its validity.
pub fn make_pki(sans: Vec<SanType>, expired: bool) -> Result<Pki, Box<dyn Error>> {
    let ca_key = KeyPair::generate()?;
    let ca_params = authority();
    let ca_certificate = ca_params.self_signed(&ca_key)?;
    let issuer = Issuer::new(ca_params, ca_key);
    let server_key = KeyPair::generate()?;
    let mut server_params = CertificateParams::new(Vec::<String>::new())?;
    server_params.subject_alt_names = sans;
    if expired {
        server_params.not_before = date_time_ymd(EXPIRED_YEAR, 1, 1);
        server_params.not_after = date_time_ymd(EXPIRED_YEAR, 1, EXPIRED_LAST_DAY);
    }
    let server_certificate = server_params.signed_by(&server_key, &issuer)?;
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(server_key.serialize_der()));
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(vec![CertificateDer::from(server_certificate.der().to_vec())], key)?;
    Ok(Pki {
        ca_pem: ca_certificate.pem(),
        ca_der: ca_certificate.der().to_vec(),
        server: Arc::new(server),
    })
}


pub fn loopback_pki() -> Result<Pki, Box<dyn Error>> {
    make_pki(vec![SanType::IpAddress(Ipv4Addr::LOCALHOST.into())], false)
}


/// An LDAP BindResponse for message `id`, result code `code` and diagnostic text `diagnostic` (at most 255 bytes).
pub fn bind_response(id: u8, code: u8, diagnostic: &str) -> io::Result<Vec<u8>> {
    let length = u8::try_from(diagnostic.len()).map_err(io::Error::other)?;
    let parts: [&[u8]; BIND_PARTS] = [
        &[SEQUENCE_TAG, ENVELOPE_FIXED_BYTES + length],
        &BIND_MESSAGE_ID,
        &[id],
        &[BIND_RESPONSE_TAG, RESULT_FIXED_BYTES + length],
        &RESULT_CODE_TAG,
        &[code],
        &EMPTY_MATCHED,
        &[OCTET_STRING_TAG, length],
        diagnostic.as_bytes(),
    ];
    Ok(parts.concat())
}


pub async fn bind_listeners() -> io::Result<Vec<TcpListener>> {
    let first = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let port = first.local_addr()?.port();
    let second = TcpListener::bind(SocketAddr::from((Ipv6Addr::LOCALHOST, port))).await;
    Ok(std::iter::once(first).chain(second.ok()).collect())
}


pub async fn read_once(stream: &mut (impl AsyncReadExt + Unpin)) -> io::Result<Vec<u8>> {
    let mut buffer = vec![0u8; READ_BYTES];
    let count = stream.read(&mut buffer).await?;
    buffer.truncate(count);
    Ok(buffer)
}


pub fn report(seen: &mpsc::UnboundedSender<Vec<u8>>, bytes: Vec<u8>) -> io::Result<()> {
    seen.send(bytes).map_err(io::Error::other)
}


pub async fn behave(
    mut stream: impl AsyncReadExt + AsyncWriteExt + Unpin,
    behaviour: Behaviour,
    seen: mpsc::UnboundedSender<Vec<u8>>,
) -> io::Result<()> {
    match behaviour {
        Behaviour::Bind(code, diagnostic) => {
            let request = read_once(&mut stream).await?;
            let id = request.get(REQUEST_ID_INDEX).copied().unwrap_or(1);
            report(&seen, request)?;
            stream.write_all(&bind_response(id, code, &diagnostic)?).await?;
            stream.flush().await?;
        }
        Behaviour::Raw(bytes) => {
            report(&seen, read_once(&mut stream).await?)?;
            stream.write_all(&bytes).await?;
            stream.flush().await?;
        }
        Behaviour::Drip => {
            report(&seen, read_once(&mut stream).await?)?;
            stream.write_all(&DRIP_HEADER).await?;
            for _ in 0..DRIP_STEPS {
                stream.write_all(&[0]).await?;
                stream.flush().await?;
                sleep(DRIP_STEP).await;
            }
        }
        Behaviour::Silent | Behaviour::HandshakeThenSilent | Behaviour::CloseAfterHandshake => {}
    }
    tokio::io::copy(&mut stream, &mut sink()).await.map(|_| ())
}


/// One accepted connection: TLS first when `tls` is set, then `behaviour`; without TLS the first bytes the client sent are reported and answered with plain text.
pub async fn serve_one(
    stream: TcpStream,
    tls: Option<Arc<ServerConfig>>,
    behaviour: Behaviour,
    seen: mpsc::UnboundedSender<Vec<u8>>,
) -> io::Result<()> {
    match (tls, behaviour) {
        (_, Behaviour::Silent) => {
            let mut held = stream;
            tokio::io::copy(&mut held, &mut sink()).await.map(|_| ())
        }
        (None, _) => {
            let mut plain = stream;
            report(&seen, read_once(&mut plain).await?)?;
            plain.write_all(NOT_TLS).await?;
            tokio::io::copy(&mut plain, &mut sink()).await.map(|_| ())
        }
        (Some(config), Behaviour::CloseAfterHandshake) => TlsAcceptor::from(config).accept(stream).await.map(drop),
        (Some(config), other) => behave(TlsAcceptor::from(config).accept(stream).await?, other, seen).await,
    }
}


pub fn note(result: io::Result<()>) {
    if let Err(error) = result {
        let kind = format!("{:?}", error.kind());
        debug!(kind, "a test server connection ended");
    }
}


/// Listens on loopback (v4, and v6 on the same port when the host has it) and serves up to `ACCEPTS` connections with `behaviour`.
pub async fn start(tls: Option<Arc<ServerConfig>>, behaviour: impl Fn() -> Behaviour + Clone + Send + 'static) -> io::Result<Server> {
    let listeners = bind_listeners().await?;
    let port = listeners
        .first()
        .map(TcpListener::local_addr)
        .transpose()?
        .map_or(0, |address| address.port());
    let (sender, receiver) = mpsc::unbounded_channel();
    let tasks = listeners
        .into_iter()
        .map(|listener| {
            let (task_tls, task_behaviour, task_sender) = (tls.clone(), behaviour.clone(), sender.clone());
            tokio::spawn(async move {
                for _ in 0..ACCEPTS {
                    let accepted = listener.accept().await.map(|(stream, _)| stream);
                    match accepted {
                        Ok(stream) => {
                            let (held_tls, behave, reporter) = (task_tls.clone(), task_behaviour(), task_sender.clone());
                            tokio::spawn(async move { note(serve_one(stream, held_tls, behave, reporter).await) });
                        }
                        Err(error) => note(Err(error)),
                    }
                }
            })
        })
        .collect();
    Ok(Server { port, seen: receiver, tasks })
}


/// `depth` nested definite-length SEQUENCEs around an empty one: the shape that overflows a recursive BER parser.
pub fn nested_sequence(depth: usize) -> Vec<u8> {
    let mut bytes = Vec::new();
    (1..=depth).rev().for_each(|level| {
        bytes.extend_from_slice(&NESTED_HEADER);
        bytes.extend_from_slice(&(EMPTY_SEQUENCE.len() as u32 + NESTING_STEP * (level as u32 - 1)).to_be_bytes());
    });
    bytes.extend_from_slice(&EMPTY_SEQUENCE);
    bytes
}
