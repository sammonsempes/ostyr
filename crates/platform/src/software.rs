use crate::error::PlatformError;
use crate::model::Module;
use crate::types::ReadFn;
use axum::Router;
use core_api::types::SharedState;
use core_config::types::SettingsMap;
use software_catalog::api::software_router;
use software_catalog::api_model::PlanView;
use software_catalog::limits::Limits;
use software_catalog::read::{read_plan, SoftwareFiles};
use software_catalog::read_error::ReadError;
use software_catalog::types::PlanFn;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::Semaphore;
use tokio::task::JoinError;


pub const SETTING_CATALOGUE_FILE: &str = "software.catalogue_file";


pub const SETTING_ASSIGNMENT_FILE: &str = "software.assignment_file";


pub const SETTING_INVENTORY_DIR: &str = "software.inventory_dir";


/// The three start-only paths and the tenant of the process; the file contents are read per request.
#[derive(Clone, Debug)]
pub struct SoftwareRuntime {
    pub files: Arc<SoftwareFiles>,
    pub tenant: String,
}


fn required(settings: &SettingsMap, key: &'static str) -> Result<PathBuf, PlatformError> {
    settings.get(key).map(PathBuf::from).ok_or(PlatformError::MissingSoftwareSetting(key))
}


/// The three paths, required (and used) only when `software` is selected.
pub fn software_files_of(settings: &SettingsMap, modules: &[Module]) -> Result<Option<SoftwareFiles>, PlatformError> {
    if modules.contains(&Module::Software) {
        Ok(Some(SoftwareFiles {
            catalogue_file: required(settings, SETTING_CATALOGUE_FILE)?,
            assignment_file: required(settings, SETTING_ASSIGNMENT_FILE)?,
            inventory_dir: required(settings, SETTING_INVENTORY_DIR)?,
        }))
    } else {
        Ok(None)
    }
}


pub fn open_software(files: SoftwareFiles, tenant: &str) -> SoftwareRuntime {
    SoftwareRuntime {
        files: Arc::new(files),
        tenant: tenant.to_owned(),
    }
}


pub fn read_default(files: &SoftwareFiles, asset: &str) -> Result<PlanView, ReadError> {
    read_plan(files, asset, &Limits::default())
}


/// A read task that ended without a result (panic or cancellation) is the fixed `Internal` error.
pub fn joined(outcome: Result<Result<PlanView, ReadError>, JoinError>) -> Result<PlanView, ReadError> {
    outcome.unwrap_or(Err(ReadError::Internal))
}


/// The module permit is taken before the read starts (a full pool is the fixed 429) and moves into the blocking task that owns it until the files are read.
pub fn permitted_backend(permits: Arc<Semaphore>, files: Arc<SoftwareFiles>, read: ReadFn) -> PlanFn {
    Arc::new(move |asset| {
        let held_files = Arc::clone(&files);
        match Arc::clone(&permits).try_acquire_owned() {
            Ok(admitted) => Box::pin(async move {
                joined(
                    tokio::task::spawn_blocking(move || {
                        let _held = admitted;
                        read(&held_files, &asset)
                    })
                    .await,
                )
            }),
            Err(_full) => Box::pin(async { Err(ReadError::Busy) }),
        }
    })
}


pub fn software_mounted(runtime: &SoftwareRuntime, permits: &Arc<Semaphore>, read: ReadFn) -> Router<SharedState> {
    software_router(
        permitted_backend(Arc::clone(permits), Arc::clone(&runtime.files), read),
        runtime.tenant.clone(),
    )
}
