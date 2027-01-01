//! The `deployments` module needs a unix host (the commands runtime signs its orders): selecting it elsewhere refuses the start.
#![cfg(windows)]


use crate::error::PlatformError;
use crate::events::EventsRuntime;
use crate::model::Module;
use axum::Router;
use core_api::types::{AccessTable, SharedState};
use core_config::reload::ReloadEngine;
use core_config::types::SettingsMap;
use core_pg::migrate::Migration;
use core_pg::settings::PgSettings;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::Semaphore;
use utoipa::openapi::OpenApi as OpenApiDocument;


pub const SETTING_DEPLOYMENTS_FILE: &str = "deployments.file";


pub const SETTING_DEPLOY_SEED_FILE: &str = "commands.deploy_seed_file";


pub const MIGRATION_NAMESPACE: &str = "deployments";


pub const MIGRATIONS: [Migration; 0] = [];


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeploymentsFiles {
    pub deployments: PathBuf,
}


#[derive(Clone)]
pub struct DeploymentsRuntime;


pub fn deployments_files_of(_settings: &SettingsMap, modules: &[Module]) -> Result<Option<DeploymentsFiles>, PlatformError> {
    if modules.contains(&Module::Deployments) {
        Err(PlatformError::DeploymentsUnsupported)
    } else {
        Ok(None)
    }
}


pub fn deployments_mounted(
    _runtime: &DeploymentsRuntime,
    _engine: &Arc<ReloadEngine<PgSettings>>,
    _permits: &Arc<Semaphore>,
    _events: &EventsRuntime,
    _reads: &Arc<Semaphore>,
) -> Router<SharedState> {
    Router::new()
}


pub fn deployments_access() -> AccessTable {
    AccessTable::new()
}


pub fn deployments_document() -> OpenApiDocument {
    OpenApiDocument::new(utoipa::openapi::Info::new("deployments", "0"), utoipa::openapi::Paths::new())
}
