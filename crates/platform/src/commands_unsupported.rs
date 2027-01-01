//! The `commands` module needs a unix host (directory handles, file modes): selecting it elsewhere refuses the start.
#![cfg(windows)]


use crate::error::PlatformError;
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


pub const SETTING_NATS_FILE: &str = "commands.nats_file";


pub const SETTING_KEYS_FILE: &str = "commands.keys_file";


pub const SETTING_RELEASE_SEED_FILE: &str = "commands.release_seed_file";


pub const SETTING_POLICY_SEED_FILE: &str = "commands.policy_seed_file";


pub const SETTING_AV_SCAN_SEED_FILE: &str = "commands.av_scan_seed_file";


pub const SETTING_APPROVAL_POLICY_FILE: &str = "commands.approval_policy_file";


pub const SETTING_AGENT_MAP_FILE: &str = "commands.agent_map_file";


pub const SETTING_POLICIES_DIR: &str = "commands.policies_dir";


pub const MIGRATION_NAMESPACE: &str = "command_issue";


pub const MIGRATIONS: [Migration; 0] = [];


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandsFiles {
    pub nats: PathBuf,
    pub keys: PathBuf,
    pub seed: PathBuf,
}


#[derive(Clone)]
pub struct CommandsRuntime;


pub fn commands_files_of(_settings: &SettingsMap, modules: &[Module]) -> Result<Option<CommandsFiles>, PlatformError> {
    if modules.contains(&Module::Commands) {
        Err(PlatformError::CommandsUnsupported)
    } else {
        Ok(None)
    }
}


pub fn open_commands(
    _files: &CommandsFiles,
    _module_file: &std::path::Path,
    _tenant: &str,
    _module: &str,
    _listener: &core_api::types::SharedListener,
) -> Result<CommandsRuntime, Box<dyn std::error::Error>> {
    Err(Box::new(PlatformError::CommandsUnsupported))
}


pub fn commands_mounted(
    _runtime: &CommandsRuntime,
    _engine: &Arc<ReloadEngine<PgSettings>>,
    _permits: &Arc<Semaphore>,
    _events: Option<(&crate::events::EventsRuntime, &Arc<Semaphore>)>,
) -> Router<SharedState> {
    Router::new()
}


pub fn agents_mounted(_runtime: &crate::events::EventsRuntime, _permits: &Arc<Semaphore>) -> Router<SharedState> {
    Router::new()
}


pub fn agents_access() -> AccessTable {
    AccessTable::new()
}


pub fn agents_document() -> OpenApiDocument {
    OpenApiDocument::new(utoipa::openapi::Info::new("agents", "0"), utoipa::openapi::Paths::new())
}


pub fn software_list_mounted(_runtime: &crate::events::EventsRuntime, _permits: &Arc<Semaphore>) -> Router<SharedState> {
    Router::new()
}


pub fn software_list_access() -> AccessTable {
    AccessTable::new()
}


pub fn software_list_document() -> OpenApiDocument {
    OpenApiDocument::new(utoipa::openapi::Info::new("software_list", "0"), utoipa::openapi::Paths::new())
}


pub fn command_outcomes_mounted(_runtime: &crate::events::EventsRuntime, _permits: &Arc<Semaphore>) -> Router<SharedState> {
    Router::new()
}


pub fn command_outcomes_access() -> AccessTable {
    AccessTable::new()
}


pub fn command_outcomes_document() -> OpenApiDocument {
    OpenApiDocument::new(utoipa::openapi::Info::new("command_outcomes", "0"), utoipa::openapi::Paths::new())
}


pub fn commands_access() -> AccessTable {
    AccessTable::new()
}


pub fn commands_document() -> OpenApiDocument {
    OpenApiDocument::new(utoipa::openapi::Info::new("commands", "0"), utoipa::openapi::Paths::new())
}
