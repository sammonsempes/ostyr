//! The enrolment settings file: a strict ASCII reader, then typed checks that fail with fixed text.

use core_api::passkey::{valid_origin, valid_rp_id};
use core_api::zitadel_login::{bare_https_origin, is_digits, is_visible_text, read_token, ID_MAX_DIGITS};
use core_config::error::ConfigError;
use core_config::parse::{open_regular, parse_document, read_text_capped};
use core_config::reload::{open_engine, ReloadContext, ReloadEngine};
use core_config::strict::{refuse, refuse_features, refuse_forbidden_bytes, Rules};
use core_config::types::{ConfigState, LoaderFn, SharedAuditFn};
use core_pg::scope::tenant_scope;
use serde::Deserialize;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use url::Url;


pub const MAX_SETTINGS_BYTES: u64 = 16_384;


pub const MAX_TENANTS: usize = 64;


pub const MAX_RP_NAME_CHARS: usize = 64;


pub const MAX_PATH_CHARS: usize = 255;


pub const MAX_SIGN_IN_URL_CHARS: usize = 300;


pub const SIGN_IN_SCHEME: &str = "https://";


pub const SIGN_IN_PATH: &str = "/login";


pub const MAX_PORT_DIGITS: usize = 5;


pub const FORBIDDEN_TOKEN_ROOTS: [&str; 3] = ["/proc", "/sys", "/dev"];


pub const ACTOR: &str = "passkey-enrol";


pub const AUDIT_TENANT: &str = "default";


pub const RELOAD_REQUEST: &str = "passkey-enrol-reload";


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


/// `pg_settings`, `credential_token_file`, `recorded_ids_file` and `ca_file` are absolute paths; `pg_settings` and `ca_file` are read at start only, the token and the recorded ids per use.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrolSettings {
    pub pg_settings: PathBuf,
    pub zitadel_base_url: String,
    pub credential_token_file: PathBuf,
    pub recorded_ids_file: PathBuf,
    #[serde(default)]
    pub ca_file: Option<PathBuf>,
    pub rp_id: String,
    pub rp_origin: String,
    pub rp_name: String,
    #[serde(default)]
    pub sign_in_url: Option<String>,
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
    let token = &settings.credential_token_file;
    if !(is_clean_path(&settings.pg_settings) && is_clean_path(token) && settings.ca_file.iter().all(|path| is_clean_path(path))) {
        Err(refused(
            file,
            "pg_settings, credential_token_file and ca_file must be clean absolute paths",
        ))
    } else if FORBIDDEN_TOKEN_ROOTS.iter().any(|root| token.starts_with(root)) {
        Err(refused(file, "credential_token_file must not be under /proc, /sys or /dev"))
    } else if !is_clean_path(&settings.recorded_ids_file) {
        Err(refused(file, "recorded_ids_file must be a clean absolute path"))
    } else if FORBIDDEN_TOKEN_ROOTS.iter().any(|root| settings.recorded_ids_file.starts_with(root)) {
        Err(refused(file, "recorded_ids_file must not be under /proc, /sys or /dev"))
    } else {
        Ok(())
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


/// `:` and a port of 1 to 65535 in plain digits with no leading zero, or nothing.
pub fn is_port_suffix(text: &str) -> bool {
    text.is_empty()
        || text
            .strip_prefix(':')
            .is_some_and(|port| is_digits(port, MAX_PORT_DIGITS) && !port.starts_with('0') && port.parse::<u16>().is_ok())
}


/// `https://`, `rp_id`, an optional port and `/login`, compared as text: nothing else fits, so the value needs no escaping in the page.
pub fn is_sign_in_url(url: &str, rp_id: &str) -> bool {
    url.len() <= MAX_SIGN_IN_URL_CHARS
        && url
            .strip_prefix(SIGN_IN_SCHEME)
            .and_then(|rest| rest.strip_prefix(rp_id))
            .and_then(|rest| rest.strip_suffix(SIGN_IN_PATH))
            .is_some_and(is_port_suffix)
}


pub fn check_sign_in_url(settings: &EnrolSettings, file: &str) -> Result<(), ConfigError> {
    if settings.sign_in_url.iter().all(|url| is_sign_in_url(url, &settings.rp_id)) {
        Ok(())
    } else {
        Err(refused(
            file,
            "sign_in_url must be https, the rp_id host, an optional port and the path /login, at most 300 characters",
        ))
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
    check_sign_in_url(settings, file)?;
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


/// One capped read of a regular file, judged on the opened handle; the token file is then opened through core-api's private open and judged on that handle.
pub fn load_enrol_settings(path: &Path) -> Result<EnrolSettings, ConfigError> {
    let file = path.display().to_string();
    let mut handle = open_regular(path, &file)?;
    let text = read_text_capped(&mut handle, &file, MAX_SETTINGS_BYTES)?;
    let settings = parse_enrol_settings(&text, &file)?;
    read_token(&settings.credential_token_file).map_err(|_| refused(&file, "credential_token_file is not a private regular file with a token"))?;
    Ok(settings)
}


/// The Zitadel origin every request path is built from: `bare_https_origin`'s result, never the settings text.
pub fn zitadel_origin(settings: &EnrolSettings) -> Result<String, ConfigError> {
    bare_https_origin(&settings.zitadel_base_url).ok_or_else(|| refused("settings", "zitadel_base_url must be a bare https origin"))
}


pub fn path_text(path: Option<&PathBuf>) -> String {
    path.map_or_else(String::new, |value| value.display().to_string())
}


/// One entry per setting, so the diff of a reload names what changed (a tenant map as `tenant=organisation` pairs).
pub fn enrol_state(settings: &EnrolSettings) -> ConfigState {
    let tenants: Vec<String> = settings
        .tenants
        .iter()
        .map(|entry| format!("{}={}", entry.tenant, entry.organisation_id))
        .collect();
    [
        ("pg_settings", settings.pg_settings.display().to_string()),
        ("zitadel_base_url", settings.zitadel_base_url.clone()),
        ("credential_token_file", settings.credential_token_file.display().to_string()),
        ("recorded_ids_file", settings.recorded_ids_file.display().to_string()),
        ("ca_file", path_text(settings.ca_file.as_ref())),
        ("rp_id", settings.rp_id.clone()),
        ("rp_origin", settings.rp_origin.clone()),
        ("rp_name", settings.rp_name.clone()),
        ("sign_in_url", settings.sign_in_url.as_deref().map_or_else(String::new, str::to_owned)),
        ("tenants", tenants.join(",")),
    ]
    .into_iter()
    .map(|(key, value)| (key.to_owned(), value))
    .collect()
}


/// The first call returns the baseline the caller read; a later one reads the file and refuses a changed `pg_settings` or `ca_file` (start only).
pub fn enrol_loader(path: PathBuf, baseline: EnrolSettings) -> Box<LoaderFn<EnrolSettings>> {
    let seeded = AtomicBool::new(false);
    Box::new(move || {
        if seeded.swap(true, Ordering::SeqCst) {
            let current = load_enrol_settings(&path)?;
            if current.pg_settings == baseline.pg_settings && current.ca_file == baseline.ca_file {
                Ok(current)
            } else {
                Err(refused(
                    "settings",
                    "pg_settings and ca_file are read at start only, restart the service to change them",
                ))
            }
        } else {
            Ok(baseline.clone())
        }
    })
}


/// The reload engine of the enrolment file over a baseline already read; a later invalid or start-only-changing file is refused and the old settings stay.
pub fn open_enrol_engine(path: PathBuf, baseline: EnrolSettings, audit: Box<SharedAuditFn>) -> Result<ReloadEngine<EnrolSettings>, ConfigError> {
    let context = ReloadContext {
        actor_id: ACTOR.to_owned(),
        tenant: AUDIT_TENANT.to_owned(),
        module: ACTOR.to_owned(),
        target: path.display().to_string(),
        origin: RELOAD_REQUEST.to_owned(),
    };
    open_engine(enrol_loader(path, baseline), enrol_state, Vec::new(), audit, context)
}
