use crate::error::{InsertClass, InsertError};
use core_config::secret_file::{open_secret, SecretFileError};
use std::io::Read;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use ureq::http::{HeaderMap, Response, StatusCode};
use ureq::tls::{Certificate, RootCerts, TlsConfig};
use ureq::{Agent, Body};


pub const MAX_PASSWORD_BYTES: u64 = 4096;


pub const MAX_CA_BYTES: u64 = 65_536;


pub const EXCEPTION_CODE_HEADER: &str = "X-ClickHouse-Exception-Code";


pub const USER_HEADER: &str = "X-ClickHouse-User";


pub const KEY_HEADER: &str = "X-ClickHouse-Key";


pub const TOO_MANY_PARTS_CODE: u32 = 252;


pub const PARSE_CODES: [u32; 24] = [
    6, 25, 26, 27, 38, 41, 53, 69, 70, 72, 117, 128, 130, 131, 190, 321, 349, 376, 407, 441, 467, 675, 676, 691,
];


/// Bundled web roots without a CA file, only that CA with one; no redirect, no environment proxy, https only when asked.
pub fn new_agent(ca_pem: Option<&[u8]>, https_only: bool) -> Result<Agent, InsertError> {
    let builder = Agent::config_builder()
        .http_status_as_error(false)
        .max_redirects(0)
        .https_only(https_only)
        .proxy(None);
    let configured = match ca_pem {
        Some(pem) => {
            let certificate = Certificate::from_pem(pem).map_err(InsertError::CaInvalid)?;
            let tls = TlsConfig::builder().root_certs(RootCerts::Specific(Arc::new(vec![certificate]))).build();
            builder.tls_config(tls)
        }
        None => builder,
    };
    Ok(Agent::new_with_config(configured.build()))
}


/// Reads at most `MAX_PASSWORD_BYTES`; the trailing newline of a secret file is dropped.
pub fn read_secret<Source: Read>(reader: Source) -> Result<String, InsertError> {
    let mut text = String::new();
    reader
        .take(MAX_PASSWORD_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(InsertError::Credentials)?;
    if text.len() as u64 > MAX_PASSWORD_BYTES {
        Err(InsertError::CredentialsTooLarge)
    } else {
        Ok(text.trim_end_matches(['\r', '\n']).to_owned())
    }
}


/// Reads at most `MAX_CA_BYTES`.
pub fn read_ca<Source: Read>(reader: Source) -> Result<Vec<u8>, InsertError> {
    let mut bytes = Vec::new();
    reader.take(MAX_CA_BYTES + 1).read_to_end(&mut bytes).map_err(InsertError::CaFile)?;
    if bytes.len() as u64 > MAX_CA_BYTES {
        Err(InsertError::CaTooLarge)
    } else {
        Ok(bytes)
    }
}


/// A failed open keeps its `Credentials` form; a refused check names the file and the check.
pub fn credentials_failure(error: SecretFileError) -> InsertError {
    match error {
        SecretFileError::Io { source, .. } => InsertError::Credentials(source),
        other => InsertError::CredentialsFile(other),
    }
}


pub fn read_password(path: &Path) -> Result<String, InsertError> {
    read_secret(open_secret(path).map_err(credentials_failure)?)
}


/// The server's own message is never read: only the status and the numeric exception code pick the class.
pub fn failure_class(status: StatusCode, exception_code: Option<u32>) -> InsertClass {
    if exception_code.is_some_and(|code| PARSE_CODES.contains(&code)) {
        InsertClass::ParseError
    } else if exception_code == Some(TOO_MANY_PARTS_CODE) {
        InsertClass::TooManyParts
    } else if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
        InsertClass::Unauthorized
    } else if status == StatusCode::REQUEST_TIMEOUT || status == StatusCode::GATEWAY_TIMEOUT {
        InsertClass::Timeout
    } else if status.is_server_error() || status == StatusCode::TOO_MANY_REQUESTS {
        InsertClass::Unavailable
    } else {
        InsertClass::Rejected
    }
}


pub fn classify_reply(status: StatusCode, exception_code: Option<u32>) -> Option<InsertClass> {
    (!status.is_success()).then(|| failure_class(status, exception_code))
}


pub fn classify_transport(error: &ureq::Error) -> InsertClass {
    if matches!(error, ureq::Error::Timeout(_)) {
        InsertClass::Timeout
    } else {
        InsertClass::Unavailable
    }
}


/// A missing or non-numeric header means no usable code: the class then comes from the status alone.
pub fn exception_code(headers: &HeaderMap) -> Option<u32> {
    headers
        .get(EXCEPTION_CODE_HEADER)
        .and_then(|value| value.to_str().ok())
        .and_then(|text| text.trim().parse().ok())
}


/// One statement to post: the agent, the URL with its query parameters, the credentials and the global deadline.
pub struct Statement<'a> {
    pub agent: &'a Agent,
    pub url: &'a str,
    pub params: &'a [(&'a str, &'a str)],
    pub user: &'a str,
    pub key: &'a str,
    pub timeout: Duration,
}


/// A reply that arrived: the response, the class of a refusal (`None` for success) and the numeric exception code.
pub struct Posted {
    pub response: Response<Body>,
    pub class: Option<InsertClass>,
    pub code: Option<u32>,
}


/// One POST with the user and key headers and a global deadline; a transport failure is a class, a reply is classified by status and code only.
pub fn post_statement(statement: &Statement<'_>, body: Vec<u8>) -> Result<Posted, InsertClass> {
    let request = statement
        .params
        .iter()
        .fold(statement.agent.post(statement.url), |built, (name, value)| built.query(*name, *value))
        .header(USER_HEADER, statement.user)
        .header(KEY_HEADER, statement.key)
        .config()
        .timeout_global(Some(statement.timeout))
        .http_status_as_error(false)
        .build();
    request.send(body).map_err(|error| classify_transport(&error)).map(|response| {
        let code = exception_code(response.headers());
        let class = classify_reply(response.status(), code);
        Posted { response, class, code }
    })
}
