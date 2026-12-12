//! The SNMP credential file of one plan entry: opened as a secret, capped, strict ASCII YAML, every value in a wiped buffer.

use crate::model::PlanEntry;
use crate::snmp_error::CredentialError;
use core_config::parse::parse_document;
use core_config::secret_file::{open_secret, SecretFileError};
use core_config::strict::{refuse_features, refuse_forbidden_bytes, Rules};
use serde::{Deserialize, Deserializer};
use std::io::Read;
use std::path::Path;
use zeroize::Zeroizing;


pub const MAX_CREDENTIAL_BYTES: usize = 4096;


pub const READ_LIMIT: u64 = 4097;


pub const MAX_USERNAME_BYTES: usize = 32;


pub const MIN_PASSWORD_BYTES: usize = 8;


pub const MAX_PASSWORD_BYTES: usize = 128;


pub const LABEL: &str = "credentials";


pub const RULES: Rules<'static> = Rules {
    list_key: "none",
    invalid_text: "invalid",
    allow_flow: false,
    show_line: false,
};


/// No `Debug`: the three values never reach a log or an error.
pub struct Credentials {
    pub username: Zeroizing<String>,
    pub auth_password: Zeroizing<String>,
    pub priv_password: Zeroizing<String>,
}


#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawCredentials {
    #[serde(deserialize_with = "wiped")]
    pub username: Zeroizing<String>,
    #[serde(deserialize_with = "wiped")]
    pub auth_password: Zeroizing<String>,
    #[serde(deserialize_with = "wiped")]
    pub priv_password: Zeroizing<String>,
}


pub fn wiped<'de, Source: Deserializer<'de>>(source: Source) -> Result<Zeroizing<String>, Source::Error> {
    String::deserialize(source).map(Zeroizing::new)
}


pub fn username_ok(value: &str) -> bool {
    (1..=MAX_USERNAME_BYTES).contains(&value.len()) && value.bytes().all(username_byte)
}


pub fn username_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'_' || byte == b'-'
}


pub fn password_ok(value: &str) -> bool {
    (MIN_PASSWORD_BYTES..=MAX_PASSWORD_BYTES).contains(&value.len()) && value.bytes().all(|byte| (b' '..=b'~').contains(&byte))
}


/// Text to credentials: byte allowlist, no YAML feature, exact keys, value grammar; every refusal is `Grammar`.
pub fn parse_credentials(text: &str) -> Result<Credentials, CredentialError> {
    refuse_forbidden_bytes(text, LABEL).map_err(|_| CredentialError::Grammar)?;
    refuse_features(text, LABEL, RULES).map_err(|_| CredentialError::Grammar)?;
    let raw: RawCredentials = parse_document(text, LABEL).map_err(|_| CredentialError::Grammar)?;
    if username_ok(&raw.username) && password_ok(&raw.auth_password) && password_ok(&raw.priv_password) {
        Ok(Credentials {
            username: raw.username,
            auth_password: raw.auth_password,
            priv_password: raw.priv_password,
        })
    } else {
        Err(CredentialError::Grammar)
    }
}


/// At most `MAX_CREDENTIAL_BYTES` are accepted; one byte more is read to tell.
pub fn read_credentials_from(reader: &mut dyn Read) -> Result<Credentials, CredentialError> {
    let mut bytes = Zeroizing::new(Vec::new());
    reader.take(READ_LIMIT).read_to_end(&mut bytes).map_err(CredentialError::Read)?;
    if bytes.len() > MAX_CREDENTIAL_BYTES {
        Err(CredentialError::TooLarge)
    } else {
        let text = std::str::from_utf8(&bytes).map_err(|_| CredentialError::Grammar)?;
        parse_credentials(text)
    }
}


/// The reference must be plain segments (`[A-Za-z0-9._-]`, never `.` or `..`) whose first one is the entry's own tenant.
pub fn tenant_bound_path(entry: &PlanEntry) -> Result<&Path, CredentialError> {
    let segments: Vec<&str> = entry.credentials.split('/').collect();
    let plain = segments.iter().all(|segment| segment_ok(segment));
    if plain && segments.first() == Some(&entry.tenant.as_str()) && segments.len() > 1 {
        Ok(Path::new(&entry.credentials))
    } else {
        Err(CredentialError::Tenant)
    }
}


pub fn segment_ok(segment: &str) -> bool {
    !segment.is_empty() && segment != "." && segment != ".." && segment.bytes().all(username_byte)
}


pub fn open_error(error: SecretFileError) -> CredentialError {
    match error {
        SecretFileError::Mode { .. } => CredentialError::Mode(error),
        SecretFileError::Owner { .. } => CredentialError::Owner(error),
        _ => CredentialError::Open(error),
    }
}


pub fn read_credentials(secrets_dir: &Path, entry: &PlanEntry) -> Result<Credentials, CredentialError> {
    let relative = tenant_bound_path(entry)?;
    let mut file = open_secret(&secrets_dir.join(relative)).map_err(open_error)?;
    read_credentials_from(&mut file)
}
