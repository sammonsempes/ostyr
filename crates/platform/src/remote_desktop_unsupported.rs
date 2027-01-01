//! The `remote_desktop` module needs a unix host (the commands runtime signs its orders): selecting it elsewhere refuses the start.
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


pub const SETTING_PEER_MAP_FILE: &str = "remote_desktop.peer_map_file";


pub const SETTING_POLICY_FILE: &str = "remote_desktop.policy_file";


pub const SETTING_AGENTS_FILE: &str = "remote_desktop.agents_file";


pub const SETTING_DESKTOP_SEED_FILE: &str = "commands.desktop_seed_file";


pub const SETTING_DESKTOP_KEY_ID: &str = "commands.desktop_key_id";


pub const MIGRATION_NAMESPACE: &str = "remote_desktop";


pub const MIGRATIONS: [Migration; 0] = [];


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesktopFiles {
    pub peers: PathBuf,
}


#[derive(Clone)]
pub struct DesktopRuntime;


pub fn remote_desktop_files_of(_settings: &SettingsMap, modules: &[Module]) -> Result<Option<DesktopFiles>, PlatformError> {
    if modules.contains(&Module::RemoteDesktop) {
        Err(PlatformError::RemoteDesktopUnsupported)
    } else {
        Ok(None)
    }
}


pub fn remote_desktop_mounted(_runtime: &DesktopRuntime, _engine: &Arc<ReloadEngine<PgSettings>>, _permits: &Arc<Semaphore>) -> Router<SharedState> {
    Router::new()
}


pub fn remote_desktop_access() -> AccessTable {
    AccessTable::new()
}


pub fn remote_desktop_document() -> OpenApiDocument {
    OpenApiDocument::new(utoipa::openapi::Info::new("remote_desktop", "0"), utoipa::openapi::Paths::new())
}
