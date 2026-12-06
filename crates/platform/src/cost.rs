use crate::error::PlatformError;
use crate::model::Module;
use crate::types::LoadFn;
use axum::Router;
use cloud_cost::api::{cost_backend, cost_router, read_cost, MAX_COST_READS};
use cloud_cost::api_model::CostBackend;
use cloud_cost::load::agent_for;
use cloud_cost::settings::CostLoadConfig;
use core_api::types::SharedState;
use core_config::error::ConfigError;
use core_config::types::SettingsMap;
use core_pg::password::read_password;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::Semaphore;


pub const SETTING_COST_READER_FILE: &str = "cost.reader_file";


pub const SETTING_COST_LOADER_FILE: &str = "cost.loader_file";


/// The two start-only files: the reader settings of the module tenant and the tenant's `ostyr-cost` settings, which name the loader user.
#[derive(Clone, Debug)]
pub struct CostFiles {
    pub reader_file: PathBuf,
    pub loader_file: PathBuf,
}


/// The reader of the module tenant, read once at start: a change of either file needs a restart.
#[derive(Clone)]
pub struct CostRuntime {
    pub backend: CostBackend,
}


fn required(settings: &SettingsMap, key: &'static str) -> Result<PathBuf, PlatformError> {
    settings.get(key).map(PathBuf::from).ok_or(PlatformError::MissingCostSetting(key))
}


/// The two paths, required (and used) only when `cost` is selected.
pub fn cost_files_of(settings: &SettingsMap, modules: &[Module]) -> Result<Option<CostFiles>, PlatformError> {
    if modules.contains(&Module::Cost) {
        Ok(Some(CostFiles {
            reader_file: required(settings, SETTING_COST_READER_FILE)?,
            loader_file: required(settings, SETTING_COST_LOADER_FILE)?,
        }))
    } else {
        Ok(None)
    }
}


/// A refusal names the key and a fixed category, never the file text.
pub fn cost_file_failure(key: &'static str, error: &ConfigError) -> PlatformError {
    match error {
        ConfigError::Io { .. } | ConfigError::TooLarge { .. } | ConfigError::NotUtf8 { .. } | ConfigError::WatchedFile { .. } => {
            PlatformError::CostFile {
                key,
                reason: "cannot be read",
            }
        }
        _ => PlatformError::CostFile { key, reason: "is invalid" },
    }
}


/// The password file and the CA are checked once at start; the values are dropped.
pub fn check_secrets(reader: &CostLoadConfig) -> Result<(), PlatformError> {
    read_password(&reader.password_file).map_err(|_| PlatformError::CostSecrets)?;
    agent_for(reader).map_err(|_| PlatformError::CostSecrets)?;
    Ok(())
}


/// Reads each file once, checks both tenants against the module tenant and the reader against the loader user, and builds the backend.
pub fn open_cost(
    files: &CostFiles,
    tenant: &str,
    load_reader: LoadFn<CostLoadConfig>,
    load_loader: LoadFn<CostLoadConfig>,
) -> Result<CostRuntime, PlatformError> {
    let reader = load_reader(&files.reader_file).map_err(|error| cost_file_failure(SETTING_COST_READER_FILE, &error))?;
    let loader = load_loader(&files.loader_file).map_err(|error| cost_file_failure(SETTING_COST_LOADER_FILE, &error))?;
    if loader.tenant != tenant {
        Err(PlatformError::CostLoaderTenantMismatch)
    } else if reader.tenant != tenant {
        Err(PlatformError::CostReaderTenantMismatch)
    } else {
        let secrets = reader.clone();
        let backend = cost_backend(reader, &[loader.user.as_str()], read_cost, MAX_COST_READS).map_err(|_| PlatformError::CostReader)?;
        check_secrets(&secrets)?;
        Ok(CostRuntime { backend })
    }
}


/// The module semaphore replaces the backend's own, so the module has one pool.
pub fn cost_mounted(runtime: &CostRuntime, permits: &Arc<Semaphore>) -> Router<SharedState> {
    cost_router(CostBackend {
        permits: Arc::clone(permits),
        ..runtime.backend.clone()
    })
}
