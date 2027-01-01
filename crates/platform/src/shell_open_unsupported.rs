//! The shell open route needs a unix host (the commands runtime signs its orders): there is no route elsewhere.
#![cfg(windows)]


use crate::error::PlatformError;
use crate::model::Module;
use axum::Router;
use core_api::types::{AccessTable, SharedState};
use core_config::reload::ReloadEngine;
use core_config::types::SettingsMap;
use core_pg::settings::PgSettings;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::Semaphore;
use utoipa::openapi::OpenApi as OpenApiDocument;


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShellOpenFiles {
    pub agents: PathBuf,
}


#[derive(Clone)]
pub struct ShellOpenRuntime;


pub fn shell_open_files_of(_settings: &SettingsMap, _modules: &[Module]) -> Result<Option<ShellOpenFiles>, PlatformError> {
    Ok(None)
}


pub fn shell_open_mounted(_runtime: &ShellOpenRuntime, _engine: &Arc<ReloadEngine<PgSettings>>, _permits: &Arc<Semaphore>) -> Router<SharedState> {
    Router::new()
}


pub fn stop_terminals(_runtime: Option<&ShellOpenRuntime>, _cause: &'static str) {}


pub async fn drain_terminals(_runtime: Option<&ShellOpenRuntime>) {}


pub fn shell_open_access() -> AccessTable {
    AccessTable::new()
}


pub fn shell_open_document() -> OpenApiDocument {
    OpenApiDocument::new(utoipa::openapi::Info::new("shell_open", "0"), utoipa::openapi::Paths::new())
}
