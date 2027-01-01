use crate::settings::{validate_connection, validated_statement, MetricsSettings, SettingsError, MAX_CA_BYTES};
use crate::types::ElapsedFn;
use core_pg::error::PgError;
use core_pg::password::{read_limited, read_password};
use siem_ingest::clickhouse::{classify_reply, classify_transport, exception_code, new_agent, KEY_HEADER, USER_HEADER};
use siem_ingest::error::{InsertClass, InsertError};
use siem_ingest::settings::is_loopback_http;
use std::io::ErrorKind;
use std::str::Utf8Error;
use std::time::Duration;
use thiserror::Error;
use tracing::warn;
use ureq::Agent;
use zeroize::Zeroizing;


#[derive(Debug, Error)]
pub enum SendError {
    #[error(transparent)]
    Settings(#[from] SettingsError),
    #[error("the ClickHouse password file could not be used")]
    Password(#[source] PgError),
    #[error("the ClickHouse password is not valid UTF-8")]
    PasswordEncoding(#[source] Utf8Error),
    #[error("the ClickHouse CA file could not be used")]
    CaFile(#[source] PgError),
    #[error(transparent)]
    Agent(#[from] InsertError),
    #[error("batch refused: {}", class_text(*.0))]
    Failed(InsertClass),
    #[error("batch not sent: {}", class_text(*.0))]
    NotSent(InsertClass),
    #[error("batch refused: {TEXT_CREDENTIALS}")]
    Credentials,
    #[error("batch refused: {TEXT_GRANT}")]
    Grant,
}


/// ClickHouse exception code 516, authentication failed: a wrong password, or a credentialed source behind a view (rows may be stored).
pub const CREDENTIALS_CODE: u32 = 516;


/// ClickHouse exception code 497, access denied: a missing grant, which a run-time view source can raise after the raw rows are written.
pub const GRANT_CODE: u32 = 497;


pub const TEXT_CREDENTIALS: &str = "the server refused the credentials, or a credentialed source behind a view";


pub const TEXT_GRANT: &str = "the server denied a grant";


/// Fixed text per class: the server's message, the URL and the body never reach a log.
pub fn class_text(class: InsertClass) -> &'static str {
    match class {
        InsertClass::ParseError => "the server could not parse the rows",
        InsertClass::Unavailable | InsertClass::TooManyParts => "the server is unavailable",
        InsertClass::Timeout => "the deadline passed",
        InsertClass::Unauthorized => "the server denied access, the cause is unknown",
        InsertClass::Rejected => "the server rejected the insert",
    }
}


/// Splits `Unauthorized` on the numeric exception code to choose the log reason only; every split stays outcome unknown.
pub fn failure_of(class: InsertClass, code: Option<u32>) -> SendError {
    match (class, code) {
        (InsertClass::Unauthorized, Some(CREDENTIALS_CODE)) => SendError::Credentials,
        (InsertClass::Unauthorized, Some(GRANT_CODE)) => SendError::Grant,
        _ => SendError::Failed(class),
    }
}


/// True unless the failure provably came before the request left: only then can the rows have reached the server.
pub fn was_sent(error: &SendError) -> bool {
    !matches!(error, SendError::NotSent(_))
}


/// A transport error that provably precedes the request: no address, no connection, a refused connect. A TLS or I/O error mid-request is not one.
pub fn before_send(error: &ureq::Error) -> bool {
    match error {
        ureq::Error::HostNotFound | ureq::Error::ConnectionFailed => true,
        ureq::Error::Io(cause) => cause.kind() == ErrorKind::ConnectionRefused,
        _ => false,
    }
}


/// The fixed log text of a refused batch, `None` for an error that is not one.
pub fn failure_reason(error: &SendError) -> Option<&'static str> {
    match error {
        SendError::Failed(class) | SendError::NotSent(class) => Some(class_text(*class)),
        SendError::Credentials => Some(TEXT_CREDENTIALS),
        SendError::Grant => Some(TEXT_GRANT),
        _ => None,
    }
}


/// One request under what is left of the global deadline; a spent deadline sends nothing. The server's own message is never read.
pub fn post_batch(agent: &Agent, settings: &MetricsSettings, statement: &str, password: &str, body: &[u8], remaining: Duration) -> Option<SendError> {
    if remaining.is_zero() {
        Some(SendError::NotSent(InsertClass::Timeout))
    } else {
        let reply = agent
            .post(&settings.url)
            .query("query", statement)
            .header(USER_HEADER, &settings.user)
            .header(KEY_HEADER, password)
            .config()
            .timeout_global(Some(remaining))
            .http_status_as_error(false)
            .build()
            .send(body);
        match reply {
            Ok(response) => {
                let code = exception_code(response.headers());
                classify_reply(response.status(), code).map(|class| failure_of(class, code))
            }
            Err(error) if before_send(&error) => Some(SendError::NotSent(InsertClass::Unavailable)),
            Err(error) => Some(SendError::Failed(classify_transport(&error))),
        }
    }
}


/// Reads the password and CA through checked handles; every call shares the one `timeout_ms` deadline; a failure is logged with its fixed text.
pub fn clickhouse_sender<'a>(
    settings: &'a MetricsSettings,
    elapsed: &'a ElapsedFn<'a>,
) -> Result<impl FnMut(&[u8]) -> Result<(), SendError> + 'a, SendError> {
    let statement = validated_statement(settings)?;
    statement_sender(settings, statement, elapsed)
}


/// The same sender for another INSERT statement of the caller; the connection settings are validated here, the statement is the caller's.
pub fn statement_sender<'a>(
    settings: &'a MetricsSettings,
    statement: String,
    elapsed: &'a ElapsedFn<'a>,
) -> Result<impl FnMut(&[u8]) -> Result<(), SendError> + 'a, SendError> {
    validate_connection(settings)?;
    let password = read_password(&settings.password_file).map_err(SendError::Password)?;
    let key = Zeroizing::new(std::str::from_utf8(&password).map_err(SendError::PasswordEncoding)?.to_owned());
    let pem = settings
        .ca_file
        .as_deref()
        .map(|path| read_limited(path, MAX_CA_BYTES).map_err(SendError::CaFile))
        .transpose()?;
    let agent = new_agent(pem.as_deref().map(Vec::as_slice), !is_loopback_http(&settings.url))?;
    let budget = Duration::from_millis(settings.timeout_ms);
    Ok(move |body: &[u8]| {
        let failure = post_batch(&agent, settings, &statement, &key, body, budget.saturating_sub(elapsed()));
        failure.map_or(Ok(()), |error| {
            failure_reason(&error).iter().for_each(|text| warn!("metrics insert failed: {text}"));
            Err(error)
        })
    })
}
