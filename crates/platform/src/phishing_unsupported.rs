//! The `phishing` module needs a unix host (process groups, `prlimit`): selecting it elsewhere refuses the start.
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
use std::process::ExitCode;
use std::sync::Arc;
use tokio::sync::Semaphore;
use utoipa::openapi::OpenApi as OpenApiDocument;


pub const MIGRATION_NAMESPACE: &str = "phishing";


pub const MIGRATIONS: [Migration; 0] = [];


pub const SETTING_PHISHING_SETTINGS: &str = "phishing.settings_file";


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhishingFiles {
    pub settings: PathBuf,
    pub senders: PathBuf,
}


#[derive(Clone)]
pub struct PhishingRuntime;


pub fn phishing_files_of(_settings: &SettingsMap, modules: &[Module]) -> Result<Option<PhishingFiles>, PlatformError> {
    if modules.contains(&Module::Phishing) {
        Err(PlatformError::PhishingUnsupported)
    } else {
        Ok(None)
    }
}


pub fn phishing_mounted(_runtime: &PhishingRuntime, _engine: &Arc<ReloadEngine<PgSettings>>, _permits: &Arc<Semaphore>) -> Router<SharedState> {
    Router::new()
}


pub fn phishing_access() -> AccessTable {
    AccessTable::new()
}


pub fn phishing_document() -> OpenApiDocument {
    OpenApiDocument::default()
}


pub fn child_requested(_arguments: &[String]) -> bool {
    false
}


pub fn run_child() -> ExitCode {
    ExitCode::FAILURE
}
