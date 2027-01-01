use ldap3::asn1::{parse_tag, parse_uint, StructureTag};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, KeyUsagePurpose, SanType};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;
use std::error::Error;
use std::io;
use std::net::Ipv4Addr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;


const TAG_SEQUENCE: u8 = 0x30;


const TAG_SET: u8 = 0x31;


const TAG_INTEGER: u8 = 0x02;


const TAG_ENUMERATED: u8 = 0x0a;


const TAG_OCTETS: u8 = 0x04;


const TAG_CONTROLS: u8 = 0xa0;


const TAG_BIND_RESPONSE: u8 = 0x61;


const TAG_ENTRY: u8 = 0x64;


const TAG_DONE: u8 = 0x65;


const OP_BIND: u64 = 0;


const OP_SEARCH: u64 = 3;


const LONG_FORM: u8 = 0x80;


const LENGTH_MASK: u8 = 0x7f;


const SHORT_LIMIT: usize = 0x7f;


const HIGH_BIT: u8 = 0x80;


const BYTE_BITS: usize = 8;


const MAX_MESSAGES: usize = 1_000_000;


const LENGTH_HEADER: usize = 2;


const MESSAGE_OPERATION: usize = 1;


const MESSAGE_CONTROLS: usize = 2;


const PAGED_OID: &[u8] = b"1.2.840.113556.1.4.319";


pub struct Pki {
    pub ca_der: Vec<u8>,
    pub server: Arc<ServerConfig>,
}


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
        ca_der: ca_certificate.der().to_vec(),
        server: Arc::new(server),
    })
}


fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let length = body.len();
    let mut bytes = vec![tag];
    if length <= SHORT_LIMIT {
        bytes.push(length as u8);
    } else {
        let significant: Vec<u8> = length.to_be_bytes().iter().copied().skip_while(|byte| *byte == 0).collect();
        bytes.push(LONG_FORM | significant.len() as u8);
        bytes.extend(significant);
    }
    bytes.extend_from_slice(body);
    bytes
}


fn integer(number: u64) -> Vec<u8> {
    let mut digits: Vec<u8> = number.to_be_bytes().iter().copied().skip_while(|byte| *byte == 0).collect();
    if digits.first().is_none_or(|first| first & HIGH_BIT != 0) {
        digits.insert(0, 0);
    }
    tlv(TAG_INTEGER, &digits)
}


fn octets(bytes: &[u8]) -> Vec<u8> {
    tlv(TAG_OCTETS, bytes)
}


fn message(id: u64, operation: &[u8], controls: &[u8]) -> Vec<u8> {
    tlv(TAG_SEQUENCE, &[integer(id), operation.to_vec(), controls.to_vec()].concat())
}


/// A SearchResultEntry with one attribute of one value.
pub fn entry_bytes(id: u64, dn: &[u8], attribute: &str, value: &[u8]) -> Vec<u8> {
    let attributes = tlv(TAG_SEQUENCE, &[octets(attribute.as_bytes()), tlv(TAG_SET, &octets(value))].concat());
    message(id, &tlv(TAG_ENTRY, &[octets(dn), tlv(TAG_SEQUENCE, &attributes)].concat()), &[])
}


/// A SearchResultDone with result 0 and a paged control carrying `cookie`.
pub fn done_bytes(id: u64, cookie: &[u8]) -> Vec<u8> {
    let value = tlv(TAG_SEQUENCE, &[integer(0), octets(cookie)].concat());
    let control = tlv(TAG_SEQUENCE, &[octets(PAGED_OID), octets(&value)].concat());
    let result = [tlv(TAG_ENUMERATED, &[0]), octets(b""), octets(b"")].concat();
    message(id, &tlv(TAG_DONE, &result), &tlv(TAG_CONTROLS, &control))
}


fn bind_bytes(id: u64) -> Vec<u8> {
    let result = [tlv(TAG_ENUMERATED, &[0]), octets(b""), octets(b"")].concat();
    message(id, &tlv(TAG_BIND_RESPONSE, &result), &[])
}


async fn read_message(stream: &mut (impl AsyncReadExt + Unpin)) -> io::Result<Vec<u8>> {
    let mut header = vec![0u8; LENGTH_HEADER];
    stream.read_exact(&mut header).await?;
    let second = header.get(1).copied().unwrap_or(0);
    let long = second & LONG_FORM != 0;
    let mut extra = vec![0u8; if long { usize::from(second & LENGTH_MASK) } else { 0 }];
    stream.read_exact(&mut extra).await?;
    let length = if long {
        extra.iter().fold(0usize, |total, byte| (total << BYTE_BITS) | usize::from(*byte))
    } else {
        usize::from(second)
    };
    let mut body = vec![0u8; length];
    stream.read_exact(&mut body).await?;
    Ok([header, extra, body].concat())
}


fn page_of(controls: StructureTag) -> Result<usize, Box<dyn Error>> {
    let control = controls
        .expect_constructed()
        .ok_or("bad controls")?
        .into_iter()
        .next()
        .ok_or("no control")?;
    let value = control
        .expect_constructed()
        .ok_or("bad control")?
        .into_iter()
        .last()
        .ok_or("no value")?
        .expect_primitive()
        .ok_or("bad value")?;
    let (_, inner) = parse_tag(&value).map_err(|_| "bad value")?;
    let cookie = inner
        .expect_constructed()
        .ok_or("bad value")?
        .into_iter()
        .nth(1)
        .ok_or("no cookie")?
        .expect_primitive()
        .ok_or("bad cookie")?;
    Ok(cookie.iter().fold(0usize, |total, byte| (total << BYTE_BITS) | usize::from(*byte)))
}


/// The message id, the operation id and the page the cookie names (two bytes, big endian; none is page 0).
fn read_request(bytes: &[u8]) -> Result<(u64, u64, usize), Box<dyn Error>> {
    let (_, tag) = parse_tag(bytes).map_err(|_| "bad message")?;
    let parts = tag.expect_constructed().ok_or("primitive message")?;
    let id_bytes = parts.first().cloned().ok_or("no id")?.expect_primitive().ok_or("bad id")?;
    let (_, id) = parse_uint(&id_bytes).map_err(|_| "bad id")?;
    let operation = parts.get(MESSAGE_OPERATION).ok_or("no operation")?.id;
    let page = parts.get(MESSAGE_CONTROLS).cloned().map(page_of).transpose()?.unwrap_or(0);
    Ok((id, operation, page))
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


async fn converse(stream: tokio::net::TcpStream, tls: Arc<ServerConfig>, page: fn(u64, usize) -> Vec<u8>) -> io::Result<()> {
    let mut secured = TlsAcceptor::from(tls).accept(stream).await?;
    for _ in 0..MAX_MESSAGES {
        let bytes = read_message(&mut secured).await?;
        let (id, operation, index) = read_request(&bytes).map_err(|error| io::Error::other(error.to_string()))?;
        if operation == OP_BIND {
            secured.write_all(&bind_bytes(id)).await?;
        } else if operation == OP_SEARCH {
            secured.write_all(&page(id, index)).await?;
        }
        secured.flush().await?;
    }
    Ok(())
}


/// Serves each page as `page(message id, page index)`; the cookie of page `n` is `n + 1` in two bytes, written by the page function itself.
pub async fn serve(tls: Arc<ServerConfig>, page: fn(u64, usize) -> Vec<u8>) -> io::Result<Directory> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let port = listener.local_addr()?.port();
    let task = tokio::spawn(async move {
        for _ in 0..MAX_MESSAGES {
            if let Ok((stream, _)) = listener.accept().await {
                let held = tls.clone();
                tokio::spawn(async move {
                    let ended = converse(stream, held, page).await;
                    tracing::debug!(ended = ended.is_ok(), "a memory test connection ended");
                });
            }
        }
    });
    Ok(Directory { port, task })
}
