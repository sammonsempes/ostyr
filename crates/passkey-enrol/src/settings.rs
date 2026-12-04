//! The enrolment settings file: a strict ASCII reader, then typed checks that fail with fixed text.

use core_api::passkey::{valid_origin, valid_rp_id};
use core_api::zitadel_login::{bare_https_origin, is_digits, is_visible_text, ID_MAX_DIGITS};
use core_config::error::ConfigError;
use core_config::parse::{open_regular, parse_document, read_text_capped};
use core_config::strict::{refuse, refuse_features, refuse_forbidden_bytes, Rules};
use core_pg::scope::tenant_scope;
use serde::Deserialize;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use url::Url;


pub const MAX_SETTINGS_BYTES: u64 = 16_384;


pub const MAX_TENANTS: usize = 64;


pub const MAX_RP_NAME_CHARS: usize = 64;


pub const MAX_PATH_CHARS: usize = 255;


pub const INVALID_SYNTAX: &str = "the settings file is not valid YAML";


pub const SETTINGS_RULES: Rules<'static> = Rules {
    list_key: "tenants",
    invalid_text: INVALID_SYNTAX,
    allow_flow: false,
    show_line: false,
};


/// One tenant and the Zitadel organisation its users live in.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TenantOrganisation {
    pub tenant: String,
    pub organisation_id: String,
}


/// `pg_settings` and `credential_token_file` are absolute paths (the token is read per call, never here).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrolSettings {
    pub pg_settings: PathBuf,
    pub zitadel_base_url: String,
    pub credential_token_file: PathBuf,
    pub rp_id: String,
    pub rp_origin: String,
    pub rp_name: String,
    pub tenants: Vec<TenantOrganisation>,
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


pub fn check_paths(settings: &EnrolSettings, file: &str) -> Result<(), ConfigError> {
    if is_clean_path(&settings.pg_settings) && is_clean_path(&settings.credential_token_file) {
        Ok(())
    } else {
        Err(refused(file, "pg_settings and credential_token_file must be clean absolute paths"))
    }
}


pub fn check_relying_party(settings: &EnrolSettings, file: &str) -> Result<(), ConfigError> {
    let origin = Url::parse(&settings.rp_origin).map_err(|_| refused(file, "rp_origin is not a URL"))?;
    let name_ok = is_visible_text(&settings.rp_name.replace(' ', "_"), MAX_RP_NAME_CHARS);
    if !valid_rp_id(&settings.rp_id) || !valid_origin(&origin, &settings.rp_id) {
        Err(refused(file, "rp_id or rp_origin is not an https relying party"))
    } else if name_ok {
        Ok(())
    } else {
        Err(refused(file, "rp_name must be 1 to 64 printable ASCII characters"))
    }
}


pub fn check_tenants(settings: &EnrolSettings, file: &str) -> Result<(), ConfigError> {
    let tenants: BTreeSet<&str> = settings.tenants.iter().map(|entry| entry.tenant.as_str()).collect();
    let organisations: BTreeSet<&str> = settings.tenants.iter().map(|entry| entry.organisation_id.as_str()).collect();
    if settings.tenants.is_empty() || settings.tenants.len() > MAX_TENANTS {
        Err(refused(file, "tenants must hold 1 to 64 entries"))
    } else if settings.tenants.iter().any(|entry| tenant_scope(&entry.tenant).is_err()) {
        Err(refused(file, "a tenant is not a valid customer tenant name"))
    } else if settings.tenants.iter().any(|entry| !is_digits(&entry.organisation_id, ID_MAX_DIGITS)) {
        Err(refused(file, "an organisation_id must be digits"))
    } else if tenants.len() != settings.tenants.len() {
        Err(refused(file, "a tenant is listed twice"))
    } else if organisations.len() == settings.tenants.len() {
        Ok(())
    } else {
        Err(refused(file, "two tenants share one organisation"))
    }
}


/// The settings checked as a whole; `zitadel_base_url` must be a bare https origin.
pub fn validate_settings(settings: &EnrolSettings, file: &str) -> Result<(), ConfigError> {
    check_paths(settings, file)?;
    bare_https_origin(&settings.zitadel_base_url).ok_or_else(|| refused(file, "zitadel_base_url must be a bare https origin"))?;
    check_relying_party(settings, file)?;
    check_tenants(settings, file)
}


/// The bytes are checked (ASCII, no tag, anchor, alias, escape or block scalar), then parsed typed and validated.
pub fn parse_enrol_settings(text: &str, file: &str) -> Result<EnrolSettings, ConfigError> {
    refuse_forbidden_bytes(text, file)?;
    refuse_features(text, file, SETTINGS_RULES)?;
    let settings: EnrolSettings = parse_document(text, file)?;
    validate_settings(&settings, file)?;
    Ok(settings)
}


/// One capped read of a regular file, judged on the opened handle.
pub fn load_enrol_settings(path: &Path) -> Result<EnrolSettings, ConfigError> {
    let file = path.display().to_string();
    let mut handle = open_regular(path, &file)?;
    let text = read_text_capped(&mut handle, &file, MAX_SETTINGS_BYTES)?;
    parse_enrol_settings(&text, &file)
}
