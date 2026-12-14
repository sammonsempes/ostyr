//! Live reload: the served settings with their salt, the field-keyed state the audit diffs, and the start-only check.

use crate::audit::{ACTOR, MODULE};
use crate::error::{ServiceError, StartOnlyError};
use crate::settings::{load_ad_export_settings, AdExportSettings};
use crate::types::{Salt, SALT_BYTES};
use core_audit::tenant::AUDIT_TENANT;
use core_config::error::ConfigError;
use core_config::reload::{ReloadContext, Subscriber};
use core_config::types::{BoxError, ConfigState, LoaderFn};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use tracing::info;


pub const URANDOM: &str = "/dev/urandom";


pub const SECTION: &str = "settings";


pub const RELOAD_TARGET: &str = "settings";


pub const RELOAD_REQUEST: &str = "reload";


/// The settings a round runs on and the per-process salt of the audited digests; no `Debug`, so the salt never prints.
pub struct Served {
    pub settings: AdExportSettings,
    pub salt: Salt,
}


/// What a reload may not change: the three start-only paths and the ordered `(name, snapshot_file)` pairs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartOnly {
    pub audit_file: String,
    pub secrets_dir: String,
    pub age_key_file: String,
    pub heartbeat_file: Option<String>,
    pub tenants: Vec<(String, String)>,
}


/// Exactly `SALT_BYTES` bytes from the reader; a short read is an error.
pub fn read_salt<Source: Read>(source: &mut Source) -> Result<Salt, ServiceError> {
    let mut salt: Salt = [0; SALT_BYTES];
    source.read_exact(&mut salt).map_err(ServiceError::Salt)?;
    Ok(salt)
}


pub fn fresh_salt_from(path: &Path) -> Result<Salt, ServiceError> {
    let mut source = std::fs::File::open(path).map_err(ServiceError::Salt)?;
    read_salt(&mut source)
}


pub fn fresh_salt() -> Result<Salt, ServiceError> {
    fresh_salt_from(Path::new(URANDOM))
}


pub fn start_only_of(settings: &AdExportSettings) -> StartOnly {
    StartOnly {
        audit_file: settings.audit_file.clone(),
        secrets_dir: settings.secrets_dir.clone(),
        age_key_file: settings.age_key_file.clone(),
        heartbeat_file: settings.heartbeat_file.clone(),
        tenants: settings
            .tenants
            .iter()
            .map(|entry| (entry.name.clone(), entry.snapshot_file.clone()))
            .collect(),
    }
}


/// The first difference from the start values, named by field.
pub fn check_start_only(start: &StartOnly, candidate: &Served) -> Result<(), StartOnlyError> {
    let now = start_only_of(&candidate.settings);
    if now.audit_file != start.audit_file {
        Err(StartOnlyError::Field("audit_file"))
    } else if now.secrets_dir != start.secrets_dir {
        Err(StartOnlyError::Field("secrets_dir"))
    } else if now.age_key_file != start.age_key_file {
        Err(StartOnlyError::Field("age_key_file"))
    } else if now.heartbeat_file != start.heartbeat_file {
        Err(StartOnlyError::Field("heartbeat_file"))
    } else if now.tenants.len() != start.tenants.len() {
        Err(StartOnlyError::TenantCount)
    } else {
        start
            .tenants
            .iter()
            .zip(&now.tenants)
            .enumerate()
            .try_for_each(|(index, (before, after))| {
                if before.0 != after.0 {
                    Err(StartOnlyError::TenantField { index, field: "name" })
                } else if before.1 != after.1 {
                    Err(StartOnlyError::TenantField {
                        index,
                        field: "snapshot_file",
                    })
                } else {
                    Ok(())
                }
            })
    }
}


/// The salted digest of a value that must not be audited: salt, key, then value.
pub fn salted_digest(salt: &Salt, key: &str, value: &str) -> String {
    let digest = Sha256::new()
        .chain_update(salt)
        .chain_update(key.as_bytes())
        .chain_update(value.as_bytes())
        .finalize();
    format!("{digest:x}")
}


/// One state entry per field, keyed `tenants[<i>].<field>`; the bind account and the password reference appear as salted digests only.
pub fn served_state(config: &Served) -> ConfigState {
    let settings = &config.settings;
    let top = [
        ("audit_file".to_owned(), settings.audit_file.clone()),
        ("secrets_dir".to_owned(), settings.secrets_dir.clone()),
        ("age_key_file".to_owned(), settings.age_key_file.clone()),
        ("heartbeat_file".to_owned(), settings.heartbeat_file.as_deref().unwrap_or("").to_owned()),
        ("interval_seconds".to_owned(), settings.interval_seconds.to_string()),
        ("deadline_seconds".to_owned(), settings.deadline_seconds.to_string()),
    ];
    let tenants = settings.tenants.iter().enumerate().flat_map(|(index, entry)| {
        let key = |field: &str| format!("tenants[{index}].{field}");
        [
            (key("name"), entry.name.clone()),
            (key("snapshot_file"), entry.snapshot_file.clone()),
            (key("ldaps_url"), entry.ldaps_url.clone()),
            (key("base_dn"), entry.base_dn.clone()),
            (key("ca_file"), entry.ca_file.clone()),
            (key("bind_dn"), salted_digest(&config.salt, &key("bind_dn"), &entry.bind_dn)),
            (
                key("bind_password"),
                salted_digest(&config.salt, &key("bind_password"), &entry.bind_password.0),
            ),
        ]
    });
    top.into_iter().chain(tenants).collect()
}


/// Loads the file and stamps the salt; every reload uses the process's one salt.
pub fn load_served(path: &Path, salt: Salt) -> Result<Served, ConfigError> {
    load_ad_export_settings(path).map(|settings| Served { settings, salt })
}


/// The first call hands out the settings read at start (the audit file and the start-only values come from them), later calls read the file.
pub fn first_then_file(first: Served, path: PathBuf) -> Box<LoaderFn<Served>> {
    let salt = first.salt;
    let pending = Mutex::new(Some(first));
    Box::new(move || {
        let handed = pending.lock().unwrap_or_else(PoisonError::into_inner).take();
        handed.map_or_else(|| load_served(&path, salt), Ok)
    })
}


pub fn announce(config: &Served) {
    let tenants = config.settings.tenants.len();
    info!(tenants, "the reloaded settings apply from the next round");
}


/// The one subscriber: it refuses a change of a start-only field; the audit of the refusal names the field.
pub fn subscriber(start: StartOnly) -> Subscriber<Served> {
    Subscriber {
        section: SECTION.to_owned(),
        validate: Box::new(move |candidate| check_start_only(&start, candidate).map_err(BoxError::from)),
        apply: Box::new(announce),
    }
}


pub fn reload_context() -> ReloadContext {
    ReloadContext {
        actor_id: ACTOR.to_owned(),
        tenant: AUDIT_TENANT.to_owned(),
        module: MODULE.to_owned(),
        target: RELOAD_TARGET.to_owned(),
        origin: RELOAD_REQUEST.to_owned(),
    }
}
