use crate::types::TestError;
use axum::extract::ws::rejection::WebSocketUpgradeRejection;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get};
use axum::Router;
use axum_server::tls_rustls::{from_tcp_rustls, RustlsConfig};
use futures_util::StreamExt;
use rcgen::string::Ia5String;
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, SanType};
use rustls::crypto::ring::default_provider;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use std::future::ready;
use std::io::{self, copy, sink, BufRead, BufReader, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::spawn;
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;


/// Hang guard only, never a speed bound.
pub const GUARD: Duration = Duration::from_secs(60);


/// More than any test asks for: an open gate.
pub const OPEN: usize = 10_000;


pub const RAW_CONNECTIONS: usize = 64;


pub const RAW_HEAD_LINES: usize = 100;


pub const KEY_HEADER: &str = "sec-websocket-key: ";


/// The place of the right accept key in the head of a raw answer.
pub const ACCEPT_MARK: &str = "{accept}";


/// A CA and one server certificate of it for 127.0.0.1.
pub struct Authority {
    pub ca_pem: String,
    pub config: Arc<ServerConfig>,
}


pub fn authority_with(names: Vec<SanType>) -> Result<Authority, TestError> {
    let ca_key = KeyPair::generate()?;
    let mut ca_params = CertificateParams::new(Vec::<String>::new())?;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = ca_params.self_signed(&ca_key)?;
    let key = KeyPair::generate()?;
    let mut params = CertificateParams::new(Vec::<String>::new())?;
    params.subject_alt_names = names;
    let certificate = params.signed_by(&key, &Issuer::new(ca_params, ca_key))?;
    let private = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(key.serialize_der()));
    let config = ServerConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(vec![certificate.der().clone()], private)?;
    Ok(Authority {
        ca_pem: ca.pem(),
        config: Arc::new(config),
    })
}


pub fn authority() -> Result<Authority, TestError> {
    authority_with(vec![SanType::IpAddress(Ipv4Addr::LOCALHOST.into())])
}


/// A certificate that does not name the server, but does name `name`.
pub fn authority_for(name: &str) -> Result<Authority, TestError> {
    authority_with(vec![SanType::DnsName(Ia5String::try_from(name)?)])
}


#[derive(Clone)]
pub enum Reply {
    Echo,
    Status(StatusCode),
    Redirect(String),
}


pub struct Seen {
    pub target: String,
    pub headers: HeaderMap,
    pub peer: SocketAddr,
}


/// The stub's memory: every request of any path, two gates a request waits at, and what the terminals said and how many ended.
pub struct Watch {
    pub reply: Reply,
    pub seen: Mutex<Vec<Seen>>,
    pub dials: Semaphore,
    pub dial_gate: Semaphore,
    pub pages: Semaphore,
    pub page_gate: Semaphore,
    pub heard: Mutex<Vec<Vec<u8>>>,
    pub ends: Semaphore,
}


pub struct Platform {
    pub base: String,
    pub watch: Arc<Watch>,
}


async fn echo(socket: WebSocket, watch: Arc<Watch>) {
    let (sink_half, stream_half) = socket.split();
    let back = stream_half
        .inspect(|message| {
            if let Ok(Message::Binary(bytes)) = message {
                watch.heard.lock().unwrap_or_else(PoisonError::into_inner).push(bytes.to_vec());
            }
        })
        .take_while(|message| ready(matches!(message, Ok(Message::Binary(_)))))
        .forward(sink_half)
        .await;
    watch.ends.add_permits(1);
    tracing::debug!(ended = back.is_ok(), "echo");
}


async fn terminal(State(watch): State<Arc<Watch>>, upgrade: Result<WebSocketUpgrade, WebSocketUpgradeRejection>) -> Response {
    watch.dials.add_permits(1);
    let passed = watch.dial_gate.acquire().await.map(tokio::sync::SemaphorePermit::forget).is_ok();
    match (&watch.reply, upgrade.ok().filter(|_socket| passed)) {
        (Reply::Echo, Some(socket)) => {
            let noted = Arc::clone(&watch);
            socket.on_upgrade(move |opened| echo(opened, noted))
        }
        (Reply::Status(status), _) => (*status, "a body").into_response(),
        (Reply::Redirect(to), _) => (StatusCode::FOUND, [("location", to.clone())]).into_response(),
        (Reply::Echo, None) => StatusCode::BAD_REQUEST.into_response(),
    }
}


async fn page(State(watch): State<Arc<Watch>>) -> StatusCode {
    watch.pages.add_permits(1);
    let passed = watch.page_gate.acquire().await.map(tokio::sync::SemaphorePermit::forget).is_ok();
    tracing::debug!(passed, "page");
    StatusCode::NOT_FOUND
}


async fn record(
    State(watch): State<Arc<Watch>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    request: Request,
    next: axum::middleware::Next,
) -> Response {
    watch.seen.lock().unwrap_or_else(PoisonError::into_inner).push(Seen {
        target: request.uri().to_string(),
        headers: request.headers().clone(),
        peer,
    });
    next.run(request).await
}


/// A real axum `ws` server over TLS on `GET /terminal/ws`; any other path is a page.
pub fn start_platform(authority: &Authority, reply: Reply, dial_gate: usize, page_gate: usize) -> Result<Platform, TestError> {
    let watch = Arc::new(Watch {
        reply,
        seen: Mutex::default(),
        dials: Semaphore::new(0),
        dial_gate: Semaphore::new(dial_gate),
        pages: Semaphore::new(0),
        page_gate: Semaphore::new(page_gate),
        heard: Mutex::default(),
        ends: Semaphore::new(0),
    });
    let router = Router::new()
        .route("/terminal/ws", get(terminal))
        .fallback(any(page))
        .layer(axum::middleware::from_fn_with_state(watch.clone(), record))
        .with_state(watch.clone());
    let listener = TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let base = format!("https://{}/", listener.local_addr()?);
    let server = from_tcp_rustls(listener, RustlsConfig::from_config(authority.config.clone()))?;
    tokio::spawn(async move {
        let ended = server.serve(router.into_make_service_with_connect_info::<SocketAddr>()).await;
        tracing::debug!(clean = ended.is_ok(), "stub platform");
    });
    Ok(Platform { base, watch })
}


/// Waits until the stub counted `count` arrivals.
pub async fn arrivals(counter: &Semaphore, count: u32) -> Result<(), TestError> {
    timeout(GUARD, counter.acquire_many(count)).await??.forget();
    Ok(())
}


/// What a raw server writes in one piece after the request head, then a chunk again and again until the client leaves.
#[derive(Clone, Default)]
pub struct Script {
    pub head: String,
    pub after: Vec<u8>,
    pub again: (Vec<u8>, usize),
}


pub struct Raw {
    pub base: String,
    /// Connections accepted.
    pub accepted: Arc<AtomicUsize>,
    /// Request heads read to their end.
    pub asked: Arc<AtomicUsize>,
}


fn play(stream: TcpStream, config: &Arc<ServerConfig>, script: &Script, asked: &AtomicUsize) -> io::Result<()> {
    stream.set_read_timeout(Some(GUARD))?;
    stream.set_write_timeout(Some(GUARD))?;
    let connection = ServerConnection::new(Arc::clone(config)).map_err(io::Error::other)?;
    let mut tls = StreamOwned::new(connection, stream);
    let head = BufReader::with_capacity(1, &mut tls)
        .lines()
        .take(RAW_HEAD_LINES)
        .take_while(|line| line.as_ref().map_or(true, |text| !text.is_empty()))
        .collect::<io::Result<Vec<_>>>()?;
    asked.fetch_add(1, Ordering::SeqCst);
    let key = head.iter().find_map(|line| line.strip_prefix(KEY_HEADER)).unwrap_or("");
    let mut answer = script.head.replace(ACCEPT_MARK, &derive_accept_key(key.as_bytes())).into_bytes();
    answer.extend_from_slice(&script.after);
    tls.write_all(&answer)?;
    tls.flush()?;
    let (chunk, times) = &script.again;
    (0..*times).try_for_each(|_time| tls.write_all(chunk))?;
    copy(&mut tls, &mut sink()).map(|_bytes| ())
}


/// A TLS server that speaks no HTTP of its own: it reads a head and plays its script.
pub fn start_raw(authority: &Authority, script: Script) -> Result<Raw, TestError> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let base = format!("https://{}/", listener.local_addr()?);
    let accepted = Arc::new(AtomicUsize::new(0));
    let asked = Arc::new(AtomicUsize::new(0));
    let (config, counted, heads) = (authority.config.clone(), accepted.clone(), asked.clone());
    spawn(move || {
        listener.incoming().take(RAW_CONNECTIONS).for_each(|incoming| {
            counted.fetch_add(1, Ordering::SeqCst);
            let outcome = incoming.and_then(|stream| play(stream, &config, &script, &heads));
            tracing::debug!(clean = outcome.is_ok(), "raw platform");
        });
    });
    Ok(Raw { base, accepted, asked })
}
