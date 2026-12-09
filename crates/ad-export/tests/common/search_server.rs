use crate::search_types::Handler;
use ldap3::asn1::{parse_tag, parse_uint, StructureTag};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, KeyUsagePurpose, SanType};
use rustix::net::sockopt::set_socket_linger;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;
use std::error::Error;
use std::io;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio::time::sleep;
use tokio_rustls::TlsAcceptor;


pub const TAG_SEQUENCE: u8 = 0x30;


pub const TAG_SET: u8 = 0x31;


pub const TAG_INTEGER: u8 = 0x02;


pub const TAG_ENUMERATED: u8 = 0x0a;


pub const TAG_OCTETS: u8 = 0x04;


pub const TAG_CONTROLS: u8 = 0xa0;


pub const TAG_BIND_RESPONSE: u8 = 0x61;


pub const TAG_ENTRY: u8 = 0x64;


pub const TAG_ENTRY_PRIMITIVE: u8 = 0x44;


pub const TAG_DONE: u8 = 0x65;


pub const TAG_REFERENCE: u8 = 0x73;


pub const TAG_INTERMEDIATE: u8 = 0x79;


pub const OP_BIND: u64 = 0;


pub const OP_UNBIND: u64 = 2;


pub const OP_SEARCH: u64 = 3;


pub const LONG_FORM: u8 = 0x80;


pub const LENGTH_MASK: u8 = 0x7f;


pub const SHORT_LIMIT: usize = 0x7f;


pub const BYTE_BITS: usize = 8;


pub const BYTE_MASK: usize = 0xff;


pub const HIGH_BIT: u8 = 0x80;


pub const PAGED_OID: &str = "1.2.840.113556.1.4.319";


pub const MAX_MESSAGES: usize = 1_000_000;


pub const SEARCH_BASE: usize = 0;


pub const SEARCH_SCOPE: usize = 1;


pub const SEARCH_ATTRIBUTES: usize = 7;


pub const MESSAGE_ID: usize = 0;


pub const MESSAGE_OP: usize = 1;


pub const MESSAGE_CONTROLS: usize = 2;


pub const LENGTH_HEADER: usize = 2;


pub struct Pki {
    pub ca_pem: String,
    pub ca_der: Vec<u8>,
    pub server: Arc<ServerConfig>,
}


/// A CA and a loopback server certificate signed by it.
pub fn loopback_pki() -> Result<Pki, Box<dyn Error>> {
    let ca_key = KeyPair::generate()?;
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_certificate = ca_params.self_signed(&ca_key)?;
    let issuer = Issuer::new(ca_params, ca_key);
    let server_key = KeyPair::generate()?;
    let mut server_params = CertificateParams::new(Vec::<String>::new())?;
    server_params.subject_alt_names = vec![SanType::IpAddress(Ipv4Addr::LOCALHOST.into())];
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


pub fn length_bytes(length: usize) -> Vec<u8> {
    if length <= SHORT_LIMIT {
        vec![length as u8]
    } else {
        let significant: Vec<u8> = length.to_be_bytes().iter().copied().skip_while(|byte| *byte == 0).collect();
        std::iter::once(LONG_FORM | significant.len() as u8).chain(significant).collect()
    }
}


pub fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut bytes = vec![tag];
    bytes.extend(length_bytes(body.len()));
    bytes.extend_from_slice(body);
    bytes
}


pub fn integer(number: u64) -> Vec<u8> {
    let mut digits: Vec<u8> = number.to_be_bytes().iter().copied().skip_while(|byte| *byte == 0).collect();
    if digits.first().is_none_or(|first| first & HIGH_BIT != 0) {
        digits.insert(0, 0);
    }
    tlv(TAG_INTEGER, &digits)
}


pub fn octets(bytes: &[u8]) -> Vec<u8> {
    tlv(TAG_OCTETS, bytes)
}


pub fn result_body(code: u8) -> Vec<u8> {
    [tlv(TAG_ENUMERATED, &[code]), octets(b""), octets(b"")].concat()
}


pub fn message(id: u64, operation: &[u8], controls: &[u8]) -> Vec<u8> {
    tlv(TAG_SEQUENCE, &[integer(id), operation.to_vec(), controls.to_vec()].concat())
}


pub fn paged_control(size: i64, cookie: &[u8]) -> Vec<u8> {
    let value = tlv(TAG_SEQUENCE, &[integer(size as u64), octets(cookie)].concat());
    let control = tlv(TAG_SEQUENCE, &[octets(PAGED_OID.as_bytes()), octets(&value)].concat());
    tlv(TAG_CONTROLS, &control)
}


/// A SearchResultEntry for message `id`; each attribute is a name and its values.
pub fn entry_message(id: u64, dn: &[u8], attributes: &[(Vec<u8>, Vec<Vec<u8>>)]) -> Vec<u8> {
    let list: Vec<u8> = attributes
        .iter()
        .flat_map(|(name, values)| {
            let set: Vec<u8> = values.iter().flat_map(|value| octets(value)).collect();
            tlv(TAG_SEQUENCE, &[octets(name), tlv(TAG_SET, &set)].concat())
        })
        .collect();
    message(id, &tlv(TAG_ENTRY, &[octets(dn), tlv(TAG_SEQUENCE, &list)].concat()), &[])
}


pub fn reference_message(id: u64, uri: &str) -> Vec<u8> {
    message(id, &tlv(TAG_REFERENCE, &octets(uri.as_bytes())), &[])
}


pub fn intermediate_message(id: u64) -> Vec<u8> {
    message(id, &tlv(TAG_INTERMEDIATE, &[]), &[])
}


/// A SearchResultDone with result `code`, carrying one paged control with `cookie` unless `controls` is given.
pub fn done_message(id: u64, code: u8, controls: &[u8]) -> Vec<u8> {
    message(id, &tlv(TAG_DONE, &result_body(code)), controls)
}


pub fn done_paged(id: u64, code: u8, cookie: &[u8]) -> Vec<u8> {
    done_message(id, code, &paged_control(0, cookie))
}


/// What a search request asked for.
#[derive(Debug, Clone)]
pub struct Query {
    pub id: u64,
    pub base: String,
    pub scope: u64,
    pub attributes: Vec<String>,
    pub cookie: Option<Vec<u8>>,
    pub critical: bool,
    pub controls: usize,
}


/// What the server does next.
pub enum Step {
    Send(Vec<u8>),
    Sleep(Duration),
    Close,
    Stream(usize),
    Reset,
}


pub const STREAM_CHUNK_BYTES: usize = 65_536;


pub fn constructed(tag: StructureTag) -> Result<Vec<StructureTag>, Box<dyn Error>> {
    tag.expect_constructed()
        .ok_or_else(|| Box::<dyn Error>::from("a primitive where a constructed tag was expected"))
}


pub fn primitive(tag: StructureTag) -> Result<Vec<u8>, Box<dyn Error>> {
    tag.expect_primitive()
        .ok_or_else(|| Box::<dyn Error>::from("a constructed tag where a primitive was expected"))
}


pub fn number_of(tag: StructureTag) -> Result<u64, Box<dyn Error>> {
    let bytes = primitive(tag)?;
    let (_, number) = parse_uint(&bytes).map_err(|_| "bad integer")?;
    Ok(number)
}


/// The paged cookie, whether the control was critical and how many controls came.
pub struct ControlSummary {
    pub cookie: Option<Vec<u8>>,
    pub critical: bool,
    pub count: usize,
}


pub fn parse_controls(tag: StructureTag) -> Result<ControlSummary, Box<dyn Error>> {
    let controls = constructed(tag)?;
    let count = controls.len();
    let mut cookie = None;
    let mut critical = false;
    for control in controls {
        let parts = constructed(control)?;
        let mut iterator = parts.into_iter();
        let oid = primitive(iterator.next().ok_or("no oid")?)?;
        let rest: Vec<StructureTag> = iterator.collect();
        critical = rest.len() > 1;
        let value = primitive(rest.into_iter().last().ok_or("no value")?)?;
        if oid == PAGED_OID.as_bytes() {
            let (_, inner) = parse_tag(&value).map_err(|_| "bad control value")?;
            let mut fields = constructed(inner)?.into_iter();
            fields.next();
            cookie = Some(primitive(fields.next().ok_or("no cookie")?)?);
        }
    }
    Ok(ControlSummary { cookie, critical, count })
}


/// The request in `bytes` as (message id, operation id, search query when it is one).
pub fn parse_request(bytes: &[u8]) -> Result<(u64, u64, Option<Query>), Box<dyn Error>> {
    let (_, tag) = parse_tag(bytes).map_err(|_| "bad message")?;
    let parts = constructed(tag)?;
    let id = number_of(parts.get(MESSAGE_ID).cloned().ok_or("no id")?)?;
    let operation = parts.get(MESSAGE_OP).cloned().ok_or("no operation")?;
    let operation_id = operation.id;
    let summary = match parts.get(MESSAGE_CONTROLS).cloned() {
        Some(controls_tag) => parse_controls(controls_tag)?,
        None => ControlSummary {
            cookie: None,
            critical: false,
            count: 0,
        },
    };
    let query = if operation_id == OP_SEARCH {
        let fields = constructed(operation)?;
        let base = String::from_utf8(primitive(fields.get(SEARCH_BASE).cloned().ok_or("no base")?)?)?;
        let scope = number_of(fields.get(SEARCH_SCOPE).cloned().ok_or("no scope")?)?;
        let attributes = constructed(fields.get(SEARCH_ATTRIBUTES).cloned().ok_or("no attributes")?)?
            .into_iter()
            .map(|attribute| Ok(String::from_utf8(primitive(attribute)?)?))
            .collect::<Result<Vec<_>, Box<dyn Error>>>()?;
        Some(Query {
            id,
            base,
            scope,
            attributes,
            cookie: summary.cookie,
            critical: summary.critical,
            controls: summary.count,
        })
    } else {
        None
    };
    Ok((id, operation_id, query))
}


pub async fn read_message(stream: &mut (impl AsyncReadExt + Unpin)) -> io::Result<Vec<u8>> {
    let mut header = vec![0u8; LENGTH_HEADER];
    stream.read_exact(&mut header).await?;
    let second = header.get(1).copied().unwrap_or(0);
    let length_size = usize::from(second & LENGTH_MASK);
    let mut extra = vec![0u8; if second & LONG_FORM == 0 { 0 } else { length_size }];
    stream.read_exact(&mut extra).await?;
    let length = if second & LONG_FORM == 0 {
        usize::from(second)
    } else {
        extra
            .iter()
            .fold(0usize, |total, byte| (total << BYTE_BITS) | (usize::from(*byte) & BYTE_MASK))
    };
    let mut body = vec![0u8; length];
    stream.read_exact(&mut body).await?;
    Ok([header, extra, body].concat())
}


pub async fn stream_bytes(stream: &mut (impl AsyncWriteExt + Unpin), total: usize) -> io::Result<()> {
    let chunk = vec![0u8; STREAM_CHUNK_BYTES];
    for _ in 0..total.div_ceil(STREAM_CHUNK_BYTES) {
        stream.write_all(&chunk).await?;
    }
    Ok(())
}


pub async fn play(stream: &mut (impl AsyncWriteExt + Unpin), steps: Vec<Step>) -> io::Result<bool> {
    let mut open = true;
    for step in steps {
        if open {
            match step {
                Step::Send(bytes) => stream.write_all(&bytes).await?,
                Step::Sleep(pause) => sleep(pause).await,
                Step::Stream(total) => stream_bytes(stream, total).await?,
                Step::Close | Step::Reset => open = false,
            }
        }
    }
    stream.flush().await?;
    Ok(open)
}


pub async fn converse(stream: TcpStream, tls: Arc<ServerConfig>, handler: Handler) -> io::Result<()> {
    let mut secured = TlsAcceptor::from(tls).accept(stream).await?;
    let mut open = true;
    for _ in 0..MAX_MESSAGES {
        if open {
            let bytes = read_message(&mut secured).await?;
            let (id, operation, query) = parse_request(&bytes).map_err(|error| io::Error::other(error.to_string()))?;
            let steps = match (operation, query) {
                (OP_BIND, _) => vec![Step::Send(message(id, &tlv(TAG_BIND_RESPONSE, &result_body(0)), &[]))],
                (OP_UNBIND, _) => vec![Step::Close],
                (_, Some(search)) => handler(&search),
                _ => Vec::new(),
            };
            let reset = steps.iter().any(|step| matches!(step, Step::Reset));
            open = play(&mut secured, steps).await?;
            if reset {
                set_socket_linger(secured.get_ref().0, Some(Duration::ZERO)).map_err(io::Error::from)?;
            }
        }
    }
    Ok(())
}


pub struct Directory {
    pub port: u16,
    pub task: JoinHandle<()>,
}


impl Drop for Directory {
    fn drop(&mut self) {
        self.task.abort();
    }
}


/// Listens on loopback and serves every connection with `handler` after the TLS handshake.
pub async fn serve(tls: Arc<ServerConfig>, handler: Handler) -> io::Result<Directory> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let port = listener.local_addr()?.port();
    let task = tokio::spawn(async move {
        for _ in 0..MAX_MESSAGES {
            if let Ok((stream, _)) = listener.accept().await {
                let (held_tls, held_handler) = (tls.clone(), handler.clone());
                tokio::spawn(async move {
                    let ended = converse(stream, held_tls, held_handler).await;
                    tracing::debug!(ended = ended.is_ok(), "a test directory connection ended");
                });
            }
        }
    });
    Ok(Directory { port, task })
}
