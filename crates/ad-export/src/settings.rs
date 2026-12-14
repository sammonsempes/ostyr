//! The exporter's settings file: a strict ASCII reader, then typed checks that fail with fixed text naming the field, never its value.

use crate::directory::PARENT_GRACE_SECONDS;
use crate::heartbeat::{check_snapshot, threshold_fits};
use crate::types::CheckResult;
use core_config::error::ConfigError;
use core_config::parse::{open_regular, parse_document, read_text_capped};
use core_config::secret::SecretRef;
use core_config::sops::parse_reference;
use core_config::sops_run::SOPS_DEADLINE;
use core_config::strict::{refuse, refuse_features, refuse_forbidden_bytes, Rules};
use core_pg::scope::tenant_scope;
use serde::Deserialize;
use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::path::Path;


pub const MAX_SETTINGS_BYTES: u64 = 1_048_576;


pub const MAX_TENANTS: usize = 64;


pub const MIN_INTERVAL_SECONDS: u64 = 3_600;


pub const MAX_INTERVAL_SECONDS: u64 = 86_400;


pub const MAX_DEADLINE_SECONDS: u64 = 600;


pub const MAX_HOST_BYTES: usize = 253;


pub const MAX_LABEL_BYTES: usize = 63;


pub const MAX_DN_BYTES: usize = 512;


pub const MAX_PATH_BYTES: usize = 4_096;


pub const LDAPS_PREFIX: &str = "ldaps://";


pub const FIRST_PRINTABLE: u8 = 0x20;


pub const LAST_PRINTABLE: u8 = 0x7E;


pub const INVALID_SYNTAX: &str = "the settings file is not valid YAML";


pub const SETTINGS_RULES: Rules<'static> = Rules {
    list_key: "tenants",
    invalid_text: INVALID_SYNTAX,
    allow_flow: false,
    show_line: false,
};


/// One directory (one domain) of one tenant; every field is read again each round.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TenantEntry {
    pub name: String,
    pub snapshot_file: String,
    pub ldaps_url: String,
    pub bind_dn: String,
    pub base_dn: String,
    pub ca_file: String,
    pub bind_password: SecretRef,
}


/// `audit_file`, `secrets_dir` and `age_key_file` are start-only; the interval, the deadline and the tenants' directory fields are live.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdExportSettings {
    pub audit_file: String,
    pub secrets_dir: String,
    pub age_key_file: String,
    #[serde(default)]
    pub heartbeat_file: Option<String>,
    pub interval_seconds: u64,
    pub deadline_seconds: u64,
    pub tenants: Vec<TenantEntry>,
}


pub fn refused(file: &str, reason: &str) -> ConfigError {
    refuse(file, reason.to_owned())
}


pub fn tenant_refusal(file: &str, index: usize, field: &str, rule: &str) -> ConfigError {
    refuse(file, format!("settings.tenants[{index}].{field} {rule}"))
}


/// Absolute, printable ASCII without space, no empty, `.` or `..` component, no trailing `/`, at most 4096 bytes.
pub fn is_clean_path(text: &str) -> bool {
    text.starts_with('/')
        && text.len() <= MAX_PATH_BYTES
        && !text.ends_with('/')
        && text.bytes().all(|byte| byte.is_ascii_graphic())
        && text.split('/').skip(1).all(|part| !part.is_empty() && part != "." && part != "..")
}


pub fn is_edge_byte(byte: Option<&u8>) -> bool {
    matches!(byte, Some(b' ' | b'-'))
}


/// 1 to 512 ASCII printable bytes, neither end a space or `-` (non-ASCII text is written as RFC 4514 `\XX` escapes).
pub fn is_clean_dn(text: &str) -> bool {
    let bytes = text.as_bytes();
    (1..=MAX_DN_BYTES).contains(&bytes.len())
        && bytes.iter().all(|byte| (FIRST_PRINTABLE..=LAST_PRINTABLE).contains(byte))
        && !is_edge_byte(bytes.first())
        && !is_edge_byte(bytes.last())
}


pub fn is_dns_label(label: &str) -> bool {
    (1..=MAX_LABEL_BYTES).contains(&label.len())
        && label.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        && !label.starts_with('-')
        && !label.ends_with('-')
}


/// Labels joined by `.`, no trailing dot, and the last label holds a letter (so `127.1` is not a name).
pub fn is_dns_name(host: &str) -> bool {
    (1..=MAX_HOST_BYTES).contains(&host.len())
        && host.split('.').all(is_dns_label)
        && host
            .rsplit('.')
            .next()
            .is_some_and(|last| last.bytes().any(|byte| byte.is_ascii_alphabetic()))
}


pub fn is_port(text: &str) -> bool {
    text.bytes().all(|byte| byte.is_ascii_digit()) && !text.starts_with('0') && text.parse::<u16>().is_ok()
}


pub fn is_plain_authority(text: &str) -> bool {
    let (host, port) = text.split_once(':').map_or((text, None), |(host, port)| (host, Some(port)));
    (is_dns_name(host) || host.parse::<Ipv4Addr>().is_ok()) && port.is_none_or(is_port)
}


/// Exactly `ldaps://<host>[:<port>]`: a name or an IPv4 address; nothing after the authority, no bracketed IPv6 host (it can never connect).
pub fn is_ldaps_url(text: &str) -> bool {
    text.strip_prefix(LDAPS_PREFIX).is_some_and(is_plain_authority)
}


/// The longest one tenant can take: the SOPS run, the child's total deadline and the parent's grace.
pub fn tenant_seconds(deadline_seconds: u64) -> u64 {
    SOPS_DEADLINE.as_secs() + deadline_seconds + PARENT_GRACE_SECONDS
}


/// Every tenant at its longest, one after the other.
pub fn round_seconds(tenants: usize, deadline_seconds: u64) -> u64 {
    (tenants as u64).saturating_mul(tenant_seconds(deadline_seconds))
}


pub fn check_round_bound(settings: &AdExportSettings, file: &str) -> CheckResult {
    let bound = round_seconds(settings.tenants.len(), settings.deadline_seconds);
    (bound <= settings.interval_seconds).then_some(()).ok_or_else(|| {
        let tenants = settings.tenants.len();
        refused(
            file,
            &format!(
                "settings.deadline_seconds is too large for {tenants} tenants within settings.interval_seconds (a round can last {bound} seconds)"
            ),
        )
    })
}


pub fn check_top(settings: &AdExportSettings, file: &str) -> CheckResult {
    if !is_clean_path(&settings.audit_file) {
        Err(refused(file, "settings.audit_file must be a clean absolute path"))
    } else if !is_clean_path(&settings.secrets_dir) {
        Err(refused(file, "settings.secrets_dir must be a clean absolute path"))
    } else if !is_clean_path(&settings.age_key_file) {
        Err(refused(file, "settings.age_key_file must be a clean absolute path"))
    } else if !(MIN_INTERVAL_SECONDS..=MAX_INTERVAL_SECONDS).contains(&settings.interval_seconds) {
        Err(refused(file, "settings.interval_seconds must be 3600 to 86400"))
    } else if !(1..=MAX_DEADLINE_SECONDS).contains(&settings.deadline_seconds) {
        Err(refused(file, "settings.deadline_seconds must be 1 to 600"))
    } else if settings.tenants.is_empty() || settings.tenants.len() > MAX_TENANTS {
        Err(refused(file, "settings.tenants must hold 1 to 64 entries"))
    } else {
        check_round_bound(settings, file)
    }
}


pub fn check_password(entry: &TenantEntry, index: usize, file: &str) -> CheckResult {
    parse_reference(&entry.bind_password)
        .map(|_| ())
        .map_err(|error| tenant_refusal(file, index, "bind_password", &format!("is refused: {error}")))
}


pub fn check_entry(entry: &TenantEntry, index: usize, file: &str) -> CheckResult {
    if tenant_scope(&entry.name).is_err() {
        Err(tenant_refusal(file, index, "name", "is not a valid customer tenant name"))
    } else if !is_clean_path(&entry.snapshot_file) {
        Err(tenant_refusal(file, index, "snapshot_file", "must be a clean absolute path"))
    } else if !is_ldaps_url(&entry.ldaps_url) {
        Err(tenant_refusal(
            file,
            index,
            "ldaps_url",
            "must be ldaps://host[:port] with nothing after it",
        ))
    } else if !is_clean_dn(&entry.bind_dn) {
        Err(tenant_refusal(
            file,
            index,
            "bind_dn",
            "must be 1 to 512 printable ASCII bytes, no space or - at either end",
        ))
    } else if !is_clean_dn(&entry.base_dn) {
        Err(tenant_refusal(
            file,
            index,
            "base_dn",
            "must be 1 to 512 printable ASCII bytes, no space or - at either end",
        ))
    } else if !is_clean_path(&entry.ca_file) {
        Err(tenant_refusal(file, index, "ca_file", "must be a clean absolute path"))
    } else {
        check_password(entry, index, file)
    }
}


/// Names are unique, and a snapshot file is shared with no other tenant and equals no file the service reads or appends to.
pub fn check_uniqueness(settings: &AdExportSettings, file: &str) -> CheckResult {
    let names: BTreeSet<&str> = settings.tenants.iter().map(|entry| entry.name.as_str()).collect();
    let snapshots: BTreeSet<&str> = settings.tenants.iter().map(|entry| entry.snapshot_file.as_str()).collect();
    let others: BTreeSet<&str> = settings
        .tenants
        .iter()
        .map(|entry| entry.ca_file.as_str())
        .chain([settings.audit_file.as_str(), settings.age_key_file.as_str(), file])
        .collect();
    if names.len() != settings.tenants.len() {
        Err(refused(file, "settings.tenants lists a name twice"))
    } else if snapshots.len() != settings.tenants.len() {
        Err(refused(file, "settings.tenants lists a snapshot_file twice"))
    } else if snapshots.iter().any(|snapshot| others.contains(snapshot)) {
        Err(refused(
            file,
            "a snapshot_file is also a ca_file, the audit_file, the age_key_file or the settings file",
        ))
    } else {
        Ok(())
    }
}


/// With a heartbeat file the health threshold must fit `ostyr-healthcheck file-age`, and the path must keep clear of the service's own files.
pub fn check_heartbeat_setting(settings: &AdExportSettings, file: &str) -> CheckResult {
    settings.heartbeat_file.as_ref().map_or(Ok(()), |heartbeat| {
        if !is_clean_path(heartbeat) {
            Err(refused(file, "settings.heartbeat_file must be a clean absolute path"))
        } else if !threshold_fits(settings) {
            Err(refused(
                file,
                "settings.interval_seconds plus the longest round plus 300 seconds must be at most 86400 when settings.heartbeat_file is set",
            ))
        } else {
            check_snapshot(settings, Path::new(file)).map_err(|rule| refused(file, &format!("settings.heartbeat_file {rule}")))
        }
    })
}


pub fn validate_settings(settings: &AdExportSettings, file: &str) -> CheckResult {
    check_top(settings, file)?;
    settings
        .tenants
        .iter()
        .enumerate()
        .try_for_each(|(index, entry)| check_entry(entry, index, file))?;
    check_uniqueness(settings, file)?;
    check_heartbeat_setting(settings, file)
}


/// The bytes are checked (ASCII, no tag, anchor, alias, merge key, flow collection, escape or block scalar), then parsed typed and validated.
pub fn parse_ad_export_settings(text: &str, file: &str) -> Result<AdExportSettings, ConfigError> {
    refuse_forbidden_bytes(text, file)?;
    refuse_features(text, file, SETTINGS_RULES)?;
    let settings: AdExportSettings = parse_document(text, file)?;
    validate_settings(&settings, file)?;
    Ok(settings)
}


/// One capped read of a regular file, judged on the opened handle.
pub fn load_ad_export_settings(path: &Path) -> Result<AdExportSettings, ConfigError> {
    let file = path.display().to_string();
    let mut handle = open_regular(path, &file)?;
    let text = read_text_capped(&mut handle, &file, MAX_SETTINGS_BYTES)?;
    parse_ad_export_settings(&text, &file)
}
