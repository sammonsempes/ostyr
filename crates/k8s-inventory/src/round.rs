//! One round of `ostyr-k8s-inventory`: the read-only-verified fetch, then the CMDB sync; a refused fetch writes nothing.

use crate::cmdb_sync::{sync, SyncReport};
use crate::error::{FetchError, SyncError};
use crate::fetch::{fetch_with, open_session};
use crate::inventory::Inventory;
use crate::service::{limits_of, LiveSettings};
use crate::settings::FetchSettings;
use cmdb::pg::pg_executor;
use cmdb::types::TruthMap;
use core_pg::connect::connect;
use core_pg::error::PgError;
use core_pg::settings::PgSettings;
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;
use thiserror::Error;
use tracing::{info, warn};


#[derive(Debug, Error)]
pub enum RoundFault {
    #[error("the cluster fetch was refused: {0}")]
    Fetch(#[from] FetchError),
    #[error("the CMDB store is unreachable: {0}")]
    Pg(#[from] PgError),
    #[error("the CMDB sync failed: {0}")]
    Sync(#[from] SyncError),
}


pub const PARTIAL_CLASS: &str = "cmdb_partial";


pub const UNKNOWN_CLASS: &str = "cmdb_unknown";


pub fn fault_class(fault: &RoundFault) -> &'static str {
    match fault {
        RoundFault::Fetch(FetchError::WritableCredential { .. } | FetchError::RulesUnverifiable { .. } | FetchError::MissingRead { .. }) => {
            "not_read_only"
        }
        RoundFault::Fetch(_) => "fetch",
        RoundFault::Pg(_) => "cmdb_store",
        RoundFault::Sync(SyncError::Partial { .. }) => PARTIAL_CLASS,
        RoundFault::Sync(SyncError::Unknown { .. }) => UNKNOWN_CLASS,
        RoundFault::Sync(_) => "cmdb_sync",
    }
}


/// The settings are the engine's snapshot: the access check, the fetch and the sync all use that one value.
pub fn fetch_once(settings: &FetchSettings) -> Result<Inventory, FetchError> {
    let mut session = open_session(settings)?;
    fetch_with(&mut session, settings)
}


/// The fetch comes first, so a refusal never reaches the CMDB.
pub async fn one_round(pg: &PgSettings, live: &LiveSettings) -> Result<SyncReport, RoundFault> {
    let inventory = fetch_once(&live.fetch)?;
    let client = connect(pg).await?;
    let exec = pg_executor(&client, Duration::from_secs(pg.statement_timeout_secs));
    Ok(sync(&exec, &live.fetch, &inventory, &TruthMap::default(), &limits_of(&live.service)).await?)
}


/// The production round as a function pointer, for the service loop.
pub fn boxed_round<'a>(pg: &'a PgSettings, live: &'a LiveSettings) -> Pin<Box<dyn Future<Output = Result<SyncReport, RoundFault>> + 'a>> {
    Box::pin(one_round(pg, live))
}


pub fn log_round(result: &Result<SyncReport, RoundFault>) {
    match result {
        Ok(report) => {
            let SyncReport {
                created,
                updated,
                unchanged,
                conflicts,
                skipped,
                unapplied,
                ..
            } = report;
            info!(created, updated, unchanged, conflicts, skipped, unapplied, "k8s round done");
        }
        Err(fault) => {
            let class = fault_class(fault);
            let reason = fault.to_string();
            if class == UNKNOWN_CLASS {
                warn!(class, reason, "k8s round failed, the CMDB may hold the failed page or not");
            } else if class == PARTIAL_CLASS {
                warn!(class, reason, "k8s round failed, the CMDB holds a partial sync");
            } else {
                warn!(class, reason, "k8s round failed, the CMDB keeps the last sync");
            }
        }
    }
}
