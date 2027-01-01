//! The enrolment settings file: a strict ASCII reader, then typed checks that fail with fixed text (the command line's subset).

use crate::error::CliError;
use crate::limits::{MAX_CA_BYTES, MAX_PATH_CHARS, MAX_SETTINGS_BYTES};
use core_config::error::ConfigError;
use core_config::parse::{open_regular, parse_document, read_bytes_capped, read_text_capped};
use core_config::strict::{refuse, refuse_features, refuse_forbidden_bytes, Rules};
use data_encoding::HEXLOWER;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::CertificateDer;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};


pub const DEFAULT_SETTINGS_FILE: &str = "/etc/ostyr-agent-enrol/enrol.yaml";


pub const ACTOR: &str = "agent-enrol";


pub const INVALID_SYNTAX: &str = "the settings file is not valid YAML";


pub const SETTINGS_RULES: Rules<'static> = Rules {
    list_key: "none",
    invalid_text: INVALID_SYNTAX,
    allow_flow: false,
    show_line: false,
};


/// `pg_settings`, `ca_file` (the platform CA whose digest the operator hands to the device) and `audit_log` are absolute paths.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentEnrolSettings {
    pub pg_settings: PathBuf,
    pub ca_file: PathBuf,
    pub audit_log: PathBuf,
}


pub fn refused(file: &str, reason: &str) -> ConfigError {
    refuse(file, reason.to_owned())
}


/// Absolute, printable ASCII without space, no `.` or `..` component, no trailing `/`.
pub fn is_clean_path(path: &Path) -> bool {
    path.to_str().is_some_and(|text| {
        text.starts_with('/')
            && text.len() <= MAX_PATH_CHARS
            && !text.ends_with('/')
            && text.bytes().all(|byte| byte.is_ascii_graphic())
            && text.split('/').skip(1).all(|part| !part.is_empty() && part != "." && part != "..")
    })
}


/// The bytes are checked (ASCII, no tag, anchor, alias, escape or block scalar), then parsed typed and validated.
pub fn parse_agent_enrol_settings(text: &str, file: &str) -> Result<AgentEnrolSettings, ConfigError> {
    refuse_forbidden_bytes(text, file)?;
    refuse_features(text, file, SETTINGS_RULES)?;
    let settings: AgentEnrolSettings = parse_document(text, file)?;
    if [&settings.pg_settings, &settings.ca_file, &settings.audit_log]
        .into_iter()
        .all(|path| is_clean_path(path))
    {
        Ok(settings)
    } else {
        Err(refused(file, "pg_settings, ca_file and audit_log must be clean absolute paths"))
    }
}


/// One capped read of a regular file, judged on the opened handle.
pub fn load_agent_enrol_settings(path: &Path) -> Result<AgentEnrolSettings, ConfigError> {
    let file = path.display().to_string();
    let mut handle = open_regular(path, &file)?;
    let text = read_text_capped(&mut handle, &file, MAX_SETTINGS_BYTES)?;
    parse_agent_enrol_settings(&text, &file)
}


/// The SHA-256 of the DER of the one certificate the file holds, lowercase hex: what the device pins before it trusts the service.
pub fn ca_digest(path: &Path) -> Result<String, CliError> {
    let bytes = read_bytes_capped(path, MAX_CA_BYTES)?;
    let certificates = CertificateDer::pem_slice_iter(&bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_refused| CliError::CaFile)?;
    match certificates.as_slice() {
        [only] => Ok(HEXLOWER.encode(&Sha256::digest(only.as_ref()))),
        _other => Err(CliError::CaFile),
    }
}
