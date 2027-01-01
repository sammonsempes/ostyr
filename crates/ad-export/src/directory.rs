//! Connect and bind to a tenant's directory: the child's async work (`open_session`) and the parent's isolated entry point (`connect_and_bind`).

use crate::error::ChildError;
use crate::isolate::{run_frame, Isolation, Limits};
use crate::outcome::{outcome_from_label, ConnectOutcome, OK_LABEL};
use crate::request::{encode_bind_frame, BindRequest, Reply, PASSWORD_MAX_BYTES};
use crate::settings::{is_ldaps_url, TenantEntry, LDAPS_PREFIX};
use crate::tls::{client_config, read_ca};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ldap3::result::LdapError;
use ldap3::{Ldap, LdapConnAsync, LdapConnSettings, LdapResult, StdStream};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use std::io;
use std::path::Path;
use std::time::Duration;
use tokio::net::{lookup_host, TcpStream};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tracing::debug;


pub const CONNECT_SECONDS: u64 = 10;


pub const TLS_SECONDS: u64 = 10;


pub const BIND_SECONDS: u64 = 10;


pub const TOTAL_SECONDS: u64 = 30;


pub const PARENT_GRACE_SECONDS: u64 = 5;


pub const LDAPS_PORT: u16 = 636;


pub const BIND_REPLY_MAX_BYTES: usize = 1_024;


pub const INVALID_CREDENTIALS: u32 = 49;


/// The waits of one connect and bind: each phase has its own, and the total covers everything including a slow drip.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Deadlines {
    pub connect: Duration,
    pub tls: Duration,
    pub bind: Duration,
    pub total: Duration,
}


impl Default for Deadlines {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(CONNECT_SECONDS),
            tls: Duration::from_secs(TLS_SECONDS),
            bind: Duration::from_secs(BIND_SECONDS),
            total: Duration::from_secs(TOTAL_SECONDS),
        }
    }
}


/// A bound connection: dropping it aborts the drive task, which closes the socket.
pub struct Session {
    pub ldap: Ldap,
    pub drive: JoinHandle<bool>,
}


impl Drop for Session {
    fn drop(&mut self) {
        self.drive.abort();
    }
}


/// The host and port of an `ldaps://` URL that the settings grammar accepts; anything else is `bad_url`.
pub fn target_of(url: &str) -> Result<(String, u16), ConnectOutcome> {
    let authority = url
        .strip_prefix(LDAPS_PREFIX)
        .filter(|_| is_ldaps_url(url))
        .ok_or(ConnectOutcome::BadUrl)?;
    let (host, port) = authority.split_once(':').map_or((authority, None), |(host, port)| (host, Some(port)));
    let number = port.map_or(Ok(LDAPS_PORT), str::parse::<u16>).or(Err(ConnectOutcome::BadUrl))?;
    Ok((host.to_owned(), number))
}


/// `refused` for a refusal, `unreachable` for everything else that stops a connection from opening.
pub fn connect_kind(kind: io::ErrorKind) -> ConnectOutcome {
    match kind {
        io::ErrorKind::ConnectionRefused => ConnectOutcome::Refused,
        _ => ConnectOutcome::Unreachable,
    }
}


/// Resolves the host and connects to its first address, both under the caller's deadline.
pub async fn dial(host: &str, port: u16) -> Result<TcpStream, ConnectOutcome> {
    let mut addresses = lookup_host((host, port)).await.map_err(|error| connect_kind(error.kind()))?;
    let address = addresses.next().ok_or(ConnectOutcome::Unreachable)?;
    TcpStream::connect(address).await.map_err(|error| connect_kind(error.kind()))
}


/// A failure while the connection and TLS are set up: only the enum shape is read, never its text.
pub fn connect_failure(error: &LdapError) -> ConnectOutcome {
    match error {
        LdapError::Timeout { .. } => ConnectOutcome::Timeout,
        LdapError::Io { source } => {
            source
                .get_ref()
                .and_then(|inner| inner.downcast_ref::<rustls::Error>())
                .map_or(ConnectOutcome::TlsFailed, |tls| match tls {
                    rustls::Error::InvalidCertificate(_) => ConnectOutcome::TlsUntrusted,
                    _ => ConnectOutcome::TlsFailed,
                })
        }
        LdapError::Rustls { .. } | LdapError::DNSName { .. } => ConnectOutcome::TlsFailed,
        _ => ConnectOutcome::Protocol,
    }
}


/// A failure of the bind round trip: a deadline, else a malformed or missing answer.
pub fn bind_failure(error: &LdapError) -> ConnectOutcome {
    match error {
        LdapError::Timeout { .. } => ConnectOutcome::Timeout,
        _ => ConnectOutcome::Protocol,
    }
}


/// Only result code 0 is a bound session; 49 is a credential refusal, anything else another refusal. `text` and `matched` are never read.
pub fn judge_bind(code: u32) -> Result<(), ConnectOutcome> {
    match code {
        0 => Ok(()),
        INVALID_CREDENTIALS => Err(ConnectOutcome::BindDenied),
        _ => Err(ConnectOutcome::BindOther),
    }
}


/// The CA certificates a request carries, each base64 DER; a bad one is `ca_refused`.
pub fn decode_ca(encoded: &[String]) -> Result<Vec<Vec<u8>>, ConnectOutcome> {
    encoded
        .iter()
        .map(|text| STANDARD.decode(text).or(Err(ConnectOutcome::CaRefused)))
        .collect()
}


async fn bind_once(ldap: &mut Ldap, dn: &str, password: SecretString, limit: Duration) -> Result<LdapResult, LdapError> {
    ldap.with_timeout(limit);
    ldap.simple_bind(dn, password.expose_secret()).await
}


/// Dials, verifies the certificate against the pinned CA, binds once and returns the session; the password is dropped when the bind returns.
pub async fn open_session(request: &BindRequest, password: SecretString) -> Result<Session, ConnectOutcome> {
    let (host, port) = target_of(&request.url)?;
    (!request.dn.is_empty() && !password.expose_secret().is_empty())
        .then_some(())
        .ok_or(ConnectOutcome::BadCredential)?;
    let config = client_config(&decode_ca(&request.ca)?)?;
    let stream = timeout(request.deadlines.connect, dial(&host, port))
        .await
        .or(Err(ConnectOutcome::Timeout))??;
    let settings = LdapConnSettings::new()
        .set_config(config)
        .set_std_stream(StdStream::Tcp(stream.into_std().or(Err(ConnectOutcome::Unreachable))?))
        .set_conn_timeout(request.deadlines.tls);
    let (connection, ldap) = LdapConnAsync::with_settings(settings, &request.url)
        .await
        .map_err(|error| connect_failure(&error))?;
    let drive = tokio::spawn(async move { connection.drive().await.is_ok() });
    let mut session = Session { ldap, drive };
    let result = bind_once(&mut session.ldap, &request.dn, password, request.deadlines.bind)
        .await
        .map_err(|error| bind_failure(&error))?;
    judge_bind(result.rc)?;
    Ok(session)
}


/// Unbinds under the limit and drops the session; the outcome is logged, a failed unbind never changes the bind result.
pub async fn end_session(mut session: Session, limit: Duration) {
    session.ldap.with_timeout(limit);
    let unbound = session.ldap.unbind().await.is_ok();
    debug!(unbound, "the session was ended");
}


/// The child's whole async job: connect, bind, unbind, all under the total deadline; the reply text is `ok` or the outcome's label.
pub async fn bind_text(request: &BindRequest, password: SecretString) -> String {
    let work = async {
        let session = open_session(request, password).await?;
        end_session(session, request.deadlines.bind).await;
        Ok::<(), ConnectOutcome>(())
    };
    let outcome = timeout(request.deadlines.total, work).await.unwrap_or(Err(ConnectOutcome::Timeout));
    outcome.map_or_else(|failure| failure.to_string(), |()| OK_LABEL.to_owned())
}


/// What a child reply means: `ok`, a known label, or (anything else, bytes a child should never write) `child_failed`.
pub fn reply_outcome(reply: &Reply) -> Result<(), ConnectOutcome> {
    match outcome_from_label(&reply.text) {
        Some(outcome) => Err(outcome),
        None if reply.text == OK_LABEL => Ok(()),
        None => Err(ConnectOutcome::ChildFailed),
    }
}


/// The outcome a failed child run is reported as.
pub fn child_outcome(error: ChildError) -> ConnectOutcome {
    match error {
        ChildError::Failed => ConnectOutcome::ChildFailed,
        ChildError::Timeout => ConnectOutcome::Timeout,
        ChildError::Program => ConnectOutcome::ProgramRefused,
        ChildError::Unwaitable => ConnectOutcome::ChildUnwaitable,
    }
}


/// The request for one tenant: URL and credential checked, the CA file read once and its certificates verified, before any child starts.
pub fn bind_request(entry: &TenantEntry, password: &SecretString, deadlines: &Deadlines) -> Result<BindRequest, ConnectOutcome> {
    target_of(&entry.ldaps_url)?;
    let length = password.expose_secret().len();
    (!entry.bind_dn.is_empty() && (1..=PASSWORD_MAX_BYTES).contains(&length))
        .then_some(())
        .ok_or(ConnectOutcome::BadCredential)?;
    let certificates = read_ca(Path::new(&entry.ca_file))?;
    client_config(&certificates)?;
    Ok(BindRequest {
        url: entry.ldaps_url.clone(),
        dn: entry.bind_dn.clone(),
        ca: certificates.iter().map(|der| STANDARD.encode(der)).collect(),
        deadlines: *deadlines,
    })
}


/// Connects and binds one tenant in an isolated child; the session lives and ends in the child, so the parent learns only the outcome.
pub fn connect_and_bind(isolation: &Isolation, entry: &TenantEntry, password: &SecretString, deadlines: &Deadlines) -> Result<(), ConnectOutcome> {
    let request = bind_request(entry, password, deadlines)?;
    let frame = encode_bind_frame(&request, password.expose_secret(), serde_json::to_vec).or(Err(ConnectOutcome::ChildFailed))?;
    let limits = Limits {
        deadline: deadlines.total + Duration::from_secs(PARENT_GRACE_SECONDS),
        reply_bytes: BIND_REPLY_MAX_BYTES,
    };
    let reply = run_frame(isolation, &limits, &frame).map_err(child_outcome)?;
    reply_outcome(&reply)
}
