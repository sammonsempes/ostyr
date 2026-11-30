use crate::types::{Handler, Hold, Log};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use rcgen::{BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair};
use rustls::crypto::ring::default_provider;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig, ServerConnection, StreamOwned};
use serde_json::{json, Value};
use std::error::Error;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::thread::spawn;
use std::time::Duration;


pub const HANG_GUARD: Duration = Duration::from_secs(60);


pub const SERVER_NAME: &str = "localhost";


pub const MAX_CONNECTIONS: usize = 400;


pub const OK: u16 = 200;


pub const CREATED: u16 = 201;


pub const NOT_FOUND: u16 = 404;


pub const FOUND: u16 = 302;


pub const TOKEN: &str = "tok-SECRET.4711.abcdef";


#[derive(Debug, Clone)]
pub struct Seen {
    pub method: String,
    pub target: String,
    pub authorization: String,
    pub body: String,
}


pub struct Answer {
    pub status: u16,
    pub location: Option<String>,
    pub body: Vec<u8>,
    pub declared: Option<usize>,
    pub hold: Option<Hold>,
}


pub struct Material {
    pub ca_pem: String,
    pub other_ca_pem: String,
    pub client_cert_pem: String,
    pub client_key_pem: String,
    pub server: Arc<ServerConfig>,
}


pub struct Stub {
    pub port: u16,
    pub log: Log,
}


pub fn answer(status: u16, body: String) -> Answer {
    Answer {
        status,
        location: None,
        body: body.into_bytes(),
        declared: None,
        hold: None,
    }
}


pub fn encoded(pem: &str) -> String {
    STANDARD.encode(pem)
}


pub struct Authority {
    pub params: CertificateParams,
    pub key: KeyPair,
    pub pem: String,
    pub der: rustls::pki_types::CertificateDer<'static>,
}


pub fn authority(name: &str) -> Result<Authority, Box<dyn Error>> {
    let key = KeyPair::generate()?;
    let mut params = CertificateParams::new(Vec::<String>::new())?;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.distinguished_name.push(DnType::CommonName, name);
    let certificate = params.self_signed(&key)?;
    Ok(Authority {
        pem: certificate.pem(),
        der: certificate.der().clone(),
        params,
        key,
    })
}


/// A CA, a server certificate for `localhost` and a client certificate under it; a second unrelated CA PEM for bundle tests.
pub fn material(require_client: bool) -> Result<Material, Box<dyn Error>> {
    let ca = authority("posture test ca")?;
    let other = authority("posture other ca")?;
    let issuer = Issuer::from_params(&ca.params, &ca.key);
    let server_key = KeyPair::generate()?;
    let server_cert = CertificateParams::new(vec![SERVER_NAME.to_string()])?.signed_by(&server_key, &issuer)?;
    let client_key = KeyPair::generate()?;
    let mut client_params = CertificateParams::new(Vec::<String>::new())?;
    client_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let client_cert = client_params.signed_by(&client_key, &issuer)?;
    let mut roots = RootCertStore::empty();
    roots.add(ca.der.clone())?;
    let provider = Arc::new(default_provider());
    let versions = ServerConfig::builder_with_provider(Arc::clone(&provider)).with_safe_default_protocol_versions()?;
    let builder = if require_client {
        versions.with_client_cert_verifier(WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider).build()?)
    } else {
        versions.with_no_client_auth()
    };
    let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(server_key.serialize_der()));
    let server = builder.with_single_cert(vec![server_cert.der().clone()], key)?;
    Ok(Material {
        ca_pem: ca.pem,
        other_ca_pem: other.pem,
        client_cert_pem: client_cert.pem(),
        client_key_pem: client_key.serialize_pem(),
        server: Arc::new(server),
    })
}


pub fn read_head<Stream: Read>(reader: &mut BufReader<Stream>) -> io::Result<Vec<String>> {
    reader
        .by_ref()
        .lines()
        .take_while(|line| line.as_ref().is_ok_and(|text| !text.is_empty()))
        .collect::<io::Result<Vec<_>>>()
}


pub fn header_of(head: &[String], name: &str) -> String {
    head.iter()
        .find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case(name).then(|| value.trim().to_owned())
        })
        .unwrap_or_else(String::new)
}


pub fn serve_one<Stream: Read + Write>(stream: Stream, handler: &Handler, log: &Log) -> io::Result<()> {
    let mut reader = BufReader::new(stream);
    let head = read_head(&mut reader)?;
    let length = header_of(&head, "content-length").parse::<usize>().unwrap_or(0);
    let mut body = vec![0; length];
    reader.read_exact(&mut body)?;
    let mut first = head
        .first()
        .map(|line| line.split(' '))
        .ok_or_else(|| io::Error::other("empty request"))?;
    let seen = Seen {
        method: first.next().unwrap_or("").to_owned(),
        target: first.next().unwrap_or("").to_owned(),
        authorization: header_of(&head, "authorization"),
        body: String::from_utf8_lossy(&body).into_owned(),
    };
    let reply = handler(&seen);
    log.lock().map_err(|_| io::Error::other("poisoned"))?.push(seen);
    let location = reply.location.map_or_else(String::new, |target| format!("Location: {target}\r\n"));
    let response_head = format!(
        "HTTP/1.1 {} X\r\nContent-Length: {}\r\n{location}Connection: close\r\n\r\n",
        reply.status,
        reply.declared.unwrap_or(reply.body.len())
    );
    let writer = reader.get_mut();
    writer.write_all(response_head.as_bytes())?;
    writer.write_all(&reply.body)?;
    writer.flush()?;
    if let Some(hold) = reply.hold {
        let held = hold.lock().map_err(|_| io::Error::other("poisoned"))?.recv_timeout(HANG_GUARD);
        tracing::debug!(?held, "the held answer left");
    }
    Ok(())
}


/// A blocking accept loop over TLS, one request per connection; the thread ends with the test process.
pub fn start(config: Arc<ServerConfig>, handler: Handler) -> Result<Stub, Box<dyn Error>> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let log: Log = Arc::default();
    let shared = Arc::clone(&log);
    spawn(move || {
        (0..MAX_CONNECTIONS).for_each(|_| {
            let outcome = listener.accept().and_then(|(tcp, _)| {
                let connection = ServerConnection::new(Arc::clone(&config)).map_err(io::Error::other)?;
                serve_one(StreamOwned::new(connection, tcp), &handler, &shared)
            });
            if let Err(error) = outcome {
                tracing::debug!("stub connection ended: {error}");
            }
        });
    });
    Ok(Stub { port, log })
}


pub fn seen_of(stub: &Stub) -> Result<Vec<Seen>, Box<dyn Error>> {
    Ok(stub.log.lock().map_err(|_| "poisoned")?.clone())
}


/// The question of a SelfSubjectAccessReview: verb, group, resource.
pub fn review_of(seen: &Seen) -> Option<(String, String, String)> {
    let value = serde_json::from_str::<Value>(&seen.body).ok()?;
    let verb = value.pointer("/spec/resourceAttributes/verb")?.as_str()?.to_owned();
    let group = value.pointer("/spec/resourceAttributes/group")?.as_str()?.to_owned();
    let resource = value.pointer("/spec/resourceAttributes/resource")?.as_str()?.to_owned();
    Some((verb, group, resource))
}


pub fn namespaces_answer(names: &[&str]) -> Answer {
    let items = names.iter().map(|name| json!({"metadata": {"name": name}})).collect::<Vec<_>>();
    answer(OK, json!({"kind": "NamespaceList", "metadata": {}, "items": items}).to_string())
}


pub fn rules_answer(rules: &Value) -> Answer {
    answer(
        CREATED,
        json!({"status": {"resourceRules": rules, "nonResourceRules": [], "incomplete": false}}).to_string(),
    )
}


pub fn view_rules() -> Value {
    json!([{"verbs": ["get", "list", "watch"], "apiGroups": [""], "resources": ["pods", "nodes"]}])
}


pub fn edit_rules() -> Value {
    json!([{"verbs": ["get", "list", "watch", "patch"], "apiGroups": [""], "resources": ["pods"]}])
}


pub fn review_answer(allowed: bool) -> Answer {
    answer(CREATED, json!({"status": {"allowed": allowed}}).to_string())
}


/// A read-only cluster: one namespace pair, view rules, every probe denied; `rules` replaces the rules answer.
pub fn cluster(rules: Value) -> Handler {
    Arc::new(move |seen: &Seen| {
        if seen.target.starts_with("/api/v1/namespaces") {
            namespaces_answer(&["default", "kube-system"])
        } else if seen.target.contains("selfsubjectrulesreviews") {
            rules_answer(&rules)
        } else if seen.target.contains("selfsubjectaccessreviews") {
            review_answer(false)
        } else {
            answer(NOT_FOUND, String::new())
        }
    })
}


pub fn token_user() -> String {
    format!("token: {TOKEN}")
}


pub fn certificate_user(material: &Material) -> String {
    format!(
        "client-certificate-data: {}\n    client-key-data: {}",
        encoded(&material.client_cert_pem),
        encoded(&material.client_key_pem)
    )
}


/// A one-cluster kubeconfig; `user` is the body of the user entry (later lines indented by 4 spaces).
pub fn kubeconfig(server: &str, ca_pem: &str, user: &str, context: &str) -> String {
    format!(
        "apiVersion: v1\nkind: Config\nclusters:\n- name: c\n  cluster:\n    server: {server}\n    certificate-authority-data: {}\n\
users:\n- name: u\n  user:\n    {user}\n\
contexts:\n- name: {context}\n  context:\n    cluster: c\n    user: u\ncurrent-context: {context}\n",
        encoded(ca_pem)
    )
}
