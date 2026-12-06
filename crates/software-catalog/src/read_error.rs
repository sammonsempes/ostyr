//! What a plan read answers; no variant keeps text from a file.

use crate::error::{CatalogueError, InstalledError, PlanError};
use core_config::error::ConfigError;
use std::fmt::Display;
use thiserror::Error;


#[derive(Debug, Error, PartialEq, Eq)]
pub enum ReadError {
    #[error("the asset id is not valid")]
    BadAsset,
    #[error("no inventory for this asset")]
    NoInventory,
    #[error("the inventory cannot be read in full")]
    InventoryGap,
    #[error("the catalogue or the assignment is not valid")]
    CatalogueInvalid,
    #[error("the module tenant changed since the start")]
    TenantChanged,
    #[error("too many plans in flight")]
    Busy,
    #[error("the plan task failed")]
    Internal,
}


/// Logs the cause (operator files only, never a reply) and answers the fixed outcome.
pub fn refused(error: &dyn Display, outcome: ReadError) -> ReadError {
    let reason = error.to_string();
    tracing::warn!(reason, "software plan read refused");
    outcome
}


impl From<std::io::Error> for ReadError {
    fn from(error: std::io::Error) -> Self {
        refused(&error, Self::InventoryGap)
    }
}


impl From<InstalledError> for ReadError {
    fn from(error: InstalledError) -> Self {
        refused(&error, Self::InventoryGap)
    }
}


impl From<CatalogueError> for ReadError {
    fn from(error: CatalogueError) -> Self {
        refused(&error, Self::CatalogueInvalid)
    }
}


impl From<PlanError> for ReadError {
    fn from(error: PlanError) -> Self {
        refused(&error, Self::CatalogueInvalid)
    }
}


impl From<ConfigError> for ReadError {
    fn from(error: ConfigError) -> Self {
        refused(&error, Self::CatalogueInvalid)
    }
}
