//! The service settings file with live reload: a strict ASCII reader, typed checks, the rights path read at start only.

use crate::key::valid_key_id;
use crate::limits::{MAX_LOGIN_URL_BYTES, MAX_PATH_CHARS, MAX_SESSION_SECONDS, MAX_SETTINGS_BYTES};
use crate::types::{KeyFile, KeyFiles};
use core_config::error::ConfigError;
use core_config::parse::{open_regular, parse_document, read_text_capped};
use core_config::reload::{open_engine, ReloadContext, ReloadEngine};
use core_config::strict::{refuse, refuse_features, refuse_forbidden_bytes, Rules};
use core_config::types::{ConfigState, LoaderFn, SharedAuditFn};
use serde::Deserialize;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};


pub const ACTOR: &str = "forward-auth";


pub const AUDIT_TENANT: &str = "default";


pub const RELOAD_REQUEST: &str = "forward-auth-reload";


pub const INVALID_SYNTAX: &str = "the settings file is not valid YAML";


pub const LOGIN_SCHEME: &str = "https://";


pub const SETTINGS_RULES: Rules<'static> = Rules {
    list_key: "none",
    invalid_text: INVALID_SYNTAX,
    allow_flow: false,
    show_line: false,
};


/// `rights_file` is read at start only; the login address, the lifetime and the two key labels and files reload live.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceSettings {
    pub rights_file: PathBuf,
    pub login_url: String,
    pub session_seconds: u64,
    pub current_key_id: String,
    pub current_key_file: PathBuf,
    pub previous_key_id: Option<String>,
    pub previous_key_file: Option<PathBuf>,
    #[serde(default)]
    pub oidc_file: Option<PathBuf>,
    #[serde(default)]
    pub oidc_secret_file: Option<PathBuf>,
    #[serde(default)]
    pub oidc_ca_file: Option<PathBuf>,
    #[serde(default)]
    pub zitadel_file: Option<PathBuf>,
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


/// An `https://` address of visible ASCII with no query and no fragment, so `?rd=` is always the only query.
pub fn is_login_url(url: &str) -> bool {
    url.len() <= MAX_LOGIN_URL_BYTES
        && url.len() > LOGIN_SCHEME.len()
        && url.starts_with(LOGIN_SCHEME)
        && url.bytes().all(|byte| byte.is_ascii_graphic() && byte != b'?' && byte != b'#')
}


/// Both previous fields or neither.
pub fn previous_pair(settings: &ServiceSettings) -> Option<(&String, &PathBuf)> {
    settings.previous_key_id.as_ref().zip(settings.previous_key_file.as_ref())
}


pub fn validate_service_settings(settings: &ServiceSettings, file: &str) -> Result<(), ConfigError> {
    let paths = [
        Some(&settings.rights_file),
        Some(&settings.current_key_file),
        settings.previous_key_file.as_ref(),
        settings.oidc_file.as_ref(),
        settings.oidc_secret_file.as_ref(),
        settings.oidc_ca_file.as_ref(),
        settings.zitadel_file.as_ref(),
    ];
    let login_files = [
        settings.oidc_file.is_some(),
        settings.oidc_secret_file.is_some(),
        settings.zitadel_file.is_some(),
    ];
    if !paths.into_iter().flatten().all(|path| is_clean_path(path)) {
        Err(refused(file, "the file settings must be clean absolute paths"))
    } else if login_files.iter().any(|set| *set) && !login_files.iter().all(|set| *set) {
        Err(refused(file, "oidc_file, oidc_secret_file and zitadel_file go together"))
    } else if settings.oidc_ca_file.is_some() && settings.oidc_file.is_none() {
        Err(refused(file, "oidc_ca_file needs oidc_file"))
    } else if settings.previous_key_id.is_some() != settings.previous_key_file.is_some() {
        Err(refused(file, "previous_key_id and previous_key_file go together"))
    } else if !is_login_url(&settings.login_url) {
        Err(refused(file, "login_url must be an https address with no query and no fragment"))
    } else if !(1..=MAX_SESSION_SECONDS).contains(&settings.session_seconds) {
        Err(refused(file, "session_seconds must be 1 to 86400"))
    } else if !std::iter::once(&settings.current_key_id)
        .chain(settings.previous_key_id.as_ref())
        .all(|id| valid_key_id(id))
    {
        Err(refused(file, "a key id is 1 to 16 characters of a-z, 0-9 and -"))
    } else {
        Ok(())
    }
}


/// The bytes are checked (ASCII, no tag, anchor, alias, escape or block scalar), then parsed typed and validated.
pub fn parse_service_settings(text: &str, file: &str) -> Result<ServiceSettings, ConfigError> {
    refuse_forbidden_bytes(text, file)?;
    refuse_features(text, file, SETTINGS_RULES)?;
    let settings: ServiceSettings = parse_document(text, file)?;
    validate_service_settings(&settings, file)?;
    Ok(settings)
}


/// One capped read of a regular file, judged on the opened handle.
pub fn load_service_settings(path: &Path) -> Result<ServiceSettings, ConfigError> {
    let file = path.display().to_string();
    let mut handle = open_regular(path, &file)?;
    let text = read_text_capped(&mut handle, &file, MAX_SETTINGS_BYTES)?;
    parse_service_settings(&text, &file)
}


/// The labels and files of the keys, as the key loader asks them on every reload.
pub fn key_files_of(settings: &ServiceSettings) -> KeyFiles {
    KeyFiles {
        current: KeyFile {
            id: settings.current_key_id.clone(),
            path: settings.current_key_file.clone(),
        },
        previous: previous_pair(settings).map(|(id, path)| KeyFile {
            id: id.clone(),
            path: path.clone(),
        }),
    }
}


pub fn optional_path(path: Option<&PathBuf>) -> String {
    path.map_or_else(String::new, |found| found.display().to_string())
}


/// One entry per setting, so the diff of a reload names what changed.
pub fn service_state(settings: &ServiceSettings) -> ConfigState {
    [
        ("rights_file", settings.rights_file.display().to_string()),
        ("login_url", settings.login_url.clone()),
        ("session_seconds", settings.session_seconds.to_string()),
        ("current_key_id", settings.current_key_id.clone()),
        ("current_key_file", settings.current_key_file.display().to_string()),
        ("previous_key_id", settings.previous_key_id.as_deref().unwrap_or("").to_owned()),
        (
            "previous_key_file",
            settings
                .previous_key_file
                .as_ref()
                .map_or_else(String::new, |path| path.display().to_string()),
        ),
        ("oidc_file", optional_path(settings.oidc_file.as_ref())),
        ("oidc_secret_file", optional_path(settings.oidc_secret_file.as_ref())),
        ("oidc_ca_file", optional_path(settings.oidc_ca_file.as_ref())),
        ("zitadel_file", optional_path(settings.zitadel_file.as_ref())),
    ]
    .into_iter()
    .map(|(key, value)| (key.to_owned(), value))
    .collect()
}


/// The first call returns the baseline the caller read; a later one reads the file and refuses a changed start-only key.
pub fn service_loader(path: PathBuf, baseline: ServiceSettings) -> Box<LoaderFn<ServiceSettings>> {
    let seeded = AtomicBool::new(false);
    Box::new(move || {
        if seeded.swap(true, Ordering::SeqCst) {
            let current = load_service_settings(&path)?;
            if current.rights_file == baseline.rights_file {
                Ok(current)
            } else {
                Err(refused("settings", "rights_file is read at start only, restart the service to change it"))
            }
        } else {
            Ok(baseline.clone())
        }
    })
}


pub fn reload_context(path: &Path) -> ReloadContext {
    ReloadContext {
        actor_id: ACTOR.to_owned(),
        tenant: AUDIT_TENANT.to_owned(),
        module: ACTOR.to_owned(),
        target: path.display().to_string(),
        origin: RELOAD_REQUEST.to_owned(),
    }
}


/// The reload engine over a baseline already read; an invalid or start-only-changing file is refused and the old settings stay.
pub fn open_service_engine(
    path: PathBuf,
    baseline: ServiceSettings,
    audit: Box<SharedAuditFn>,
) -> Result<ReloadEngine<ServiceSettings>, ConfigError> {
    let context = reload_context(&path);
    open_engine(service_loader(path, baseline), service_state, Vec::new(), audit, context)
}
