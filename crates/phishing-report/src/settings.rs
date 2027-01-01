//! The operator file `phishing.yaml`: which senders may report, the tenant's internal domains and the trusted authserv ids.

use crate::policy::{is_ldh_domain, reporter_policy};
use core_config::error::ConfigError;
use core_config::parse::{open_regular, parse_document, read_text_capped};
use core_config::reload::{open_engine, ReloadContext, ReloadEngine};
use core_config::strict::{refuse, refuse_features, refuse_forbidden_bytes, Rules};
use core_config::types::{ConfigState, LoaderFn, SharedAuditFn};
use core_pg::scope::tenant_scope;
use serde::Deserialize;
use std::io::Read;
use std::path::{Path, PathBuf};


pub const MAX_COLLECTORS: usize = 32;


pub const MAX_TRUSTED_IDS: usize = 32;


pub const MAX_SETTINGS_FILE_BYTES: u64 = 524_288;


pub const COLLECTORS_KEY: &str = "collectors";


pub const INVALID_FILE: &str = "the document is not a valid phishing file";


pub const PHISHING_RULES: Rules<'static> = Rules {
    list_key: COLLECTORS_KEY,
    invalid_text: INVALID_FILE,
    allow_flow: false,
    show_line: false,
};


/// The tenant's policy; never a token, never a tenant name.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PhishingSettings {
    pub collectors: Vec<String>,
    pub internal_domains: Vec<String>,
    pub trusted_authserv_ids: Vec<String>,
}


pub fn first_bad_collector(collectors: &[String]) -> Option<usize> {
    collectors.iter().position(|name| tenant_scope(name).is_err())
}


pub fn first_bad_id(ids: &[String]) -> Option<usize> {
    ids.iter().position(|id| !is_ldh_domain(id))
}


/// Refuses the whole file on the first defect; a refusal names the key and the index, never the value.
pub fn validate_settings(file: &str, parsed: PhishingSettings) -> Result<PhishingSettings, ConfigError> {
    if parsed.collectors.len() > MAX_COLLECTORS {
        Err(refuse(file, format!("collectors[{MAX_COLLECTORS}]: too many collectors")))
    } else if let Some(index) = first_bad_collector(&parsed.collectors) {
        Err(refuse(file, format!("collectors[{index}] is outside its grammar")))
    } else if parsed.trusted_authserv_ids.len() > MAX_TRUSTED_IDS {
        Err(refuse(file, format!("trusted_authserv_ids[{MAX_TRUSTED_IDS}]: too many ids")))
    } else if let Some(index) = first_bad_id(&parsed.trusted_authserv_ids) {
        Err(refuse(file, format!("trusted_authserv_ids[{index}] is outside its grammar")))
    } else {
        reporter_policy(&parsed.internal_domains)
            .map(|policy| PhishingSettings {
                internal_domains: policy.internal_domains,
                ..parsed
            })
            .map_err(|_refused| refuse(file, "internal_domains holds a bad domain or too many".to_owned()))
    }
}


/// Reads at most `MAX_SETTINGS_FILE_BYTES` from `reader` and parses exactly those bytes.
pub fn parse_settings(reader: &mut dyn Read, file: &str) -> Result<PhishingSettings, ConfigError> {
    let text = read_text_capped(reader, file, MAX_SETTINGS_FILE_BYTES)?;
    refuse_forbidden_bytes(&text, file)?;
    refuse_features(&text, file, PHISHING_RULES)?;
    let parsed = parse_document::<PhishingSettings>(&text, file)?;
    validate_settings(file, parsed)
}


/// A FIFO or device at the path is refused on the opened handle.
pub fn load_settings(path: &Path) -> Result<PhishingSettings, ConfigError> {
    let file = path.display().to_string();
    let mut handle = open_regular(path, &file)?;
    parse_settings(&mut handle, &file)
}


pub fn settings_loader(path: PathBuf) -> Box<LoaderFn<PhishingSettings>> {
    Box::new(move || load_settings(&path))
}


/// One key per list, its entries joined: domains and ids are not secrets.
pub fn settings_state(settings: &PhishingSettings) -> ConfigState {
    [
        ("collectors", &settings.collectors),
        ("internal_domains", &settings.internal_domains),
        ("trusted_authserv_ids", &settings.trusted_authserv_ids),
    ]
    .into_iter()
    .map(|(key, values)| (key.to_owned(), values.join(",")))
    .collect()
}


/// Reads the file once (a bad first file is an error: the route never starts open); later reloads are audited through `audit`.
pub fn open_phishing(file: &Path, context: ReloadContext, audit: Box<SharedAuditFn>) -> Result<ReloadEngine<PhishingSettings>, ConfigError> {
    open_engine(settings_loader(file.to_path_buf()), settings_state, Vec::new(), audit, context)
}
