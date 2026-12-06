use crate::error::PlatformError;
use crate::model::Module;
use crate::types::LoadFn;
use axum::Router;
use core_api::types::SharedState;
use core_config::error::ConfigError;
use core_config::types::SettingsMap;
use core_pg::password::read_password;
use intel_feeds::api::{intel_router, ioc_backend, ioc_page, MAX_IOC_READS};
use intel_feeds::api_model::IocBackend;
use intel_feeds::config::FeedsFile;
use intel_feeds::export_config::{as_clickhouse, ExportReader};
use intel_feeds::load::agent_for;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::Semaphore;


pub const SETTING_INTEL_READER_FILE: &str = "intel.reader_file";


pub const SETTING_INTEL_LOADER_FEEDS_FILE: &str = "intel.loader_feeds_file";


/// The two start-only files: the module tenant's export reader and the tenant's `ostyr-intel` feeds file, which names the loader user.
#[derive(Clone, Debug)]
pub struct IntelFiles {
    pub reader_file: PathBuf,
    pub loader_feeds_file: PathBuf,
}


/// The reader of the module tenant, read once at start: a change of either file needs a restart.
#[derive(Clone)]
pub struct IntelRuntime {
    pub backend: IocBackend,
}


fn required(settings: &SettingsMap, key: &'static str) -> Result<PathBuf, PlatformError> {
    settings.get(key).map(PathBuf::from).ok_or(PlatformError::MissingIntelSetting(key))
}


/// The two paths, required (and used) only when `intel` is selected.
pub fn intel_files_of(settings: &SettingsMap, modules: &[Module]) -> Result<Option<IntelFiles>, PlatformError> {
    if modules.contains(&Module::Intel) {
        Ok(Some(IntelFiles {
            reader_file: required(settings, SETTING_INTEL_READER_FILE)?,
            loader_feeds_file: required(settings, SETTING_INTEL_LOADER_FEEDS_FILE)?,
        }))
    } else {
        Ok(None)
    }
}


/// A refusal names the key and a fixed category, never the file text.
pub fn intel_file_failure(key: &'static str, error: &ConfigError) -> PlatformError {
    match error {
        ConfigError::Io { .. } | ConfigError::TooLarge { .. } | ConfigError::NotUtf8 { .. } | ConfigError::WatchedFile { .. } => {
            PlatformError::IntelFile {
                key,
                reason: "cannot be read",
            }
        }
        _ => PlatformError::IntelFile { key, reason: "is invalid" },
    }
}


/// The password file and the CA are checked once, as events and metrics do at start; the values are dropped.
pub fn check_secrets(reader: &ExportReader) -> Result<(), PlatformError> {
    read_password(&reader.password_file).map_err(|_| PlatformError::IntelSecrets)?;
    agent_for(&as_clickhouse(reader)).map_err(|_| PlatformError::IntelSecrets)?;
    Ok(())
}


/// The loader's ClickHouse user, from the tenant's feeds file: present, and of the module tenant byte for byte.
pub fn loader_user_of(feeds: FeedsFile, module_tenant: &str) -> Result<String, PlatformError> {
    let loader = feeds.clickhouse.ok_or(PlatformError::IntelLoaderMissing)?;
    if loader.tenant == module_tenant {
        Ok(loader.user)
    } else {
        Err(PlatformError::IntelLoaderTenantMismatch)
    }
}


/// Reads each file once, checks the reader against the loader user and builds the one-entry backend of the module tenant.
pub fn open_intel(
    files: &IntelFiles,
    tenant: &str,
    load_reader: LoadFn<ExportReader>,
    load_feeds: LoadFn<FeedsFile>,
) -> Result<IntelRuntime, PlatformError> {
    let reader = load_reader(&files.reader_file).map_err(|error| intel_file_failure(SETTING_INTEL_READER_FILE, &error))?;
    let feeds = load_feeds(&files.loader_feeds_file).map_err(|error| intel_file_failure(SETTING_INTEL_LOADER_FEEDS_FILE, &error))?;
    let loader_user = loader_user_of(feeds, tenant)?;
    let secrets = reader.clone();
    let backend = ioc_backend(
        BTreeMap::from([(tenant.to_owned(), reader)]),
        &[loader_user.as_str()],
        ioc_page,
        MAX_IOC_READS,
    )
    .map_err(|_| PlatformError::IntelReader)?;
    check_secrets(&secrets)?;
    Ok(IntelRuntime { backend })
}


/// The module semaphore replaces the backend's own, so the module has one pool.
pub fn intel_mounted(runtime: &IntelRuntime, permits: &Arc<Semaphore>) -> Router<SharedState> {
    intel_router(IocBackend {
        permits: Arc::clone(permits),
        ..runtime.backend.clone()
    })
}
