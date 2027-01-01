use crate::error::StoreError;
use crate::model::{NewReport, Period, SlaFigure, StoreOutcome};


pub type FiguresError = Box<dyn std::error::Error + Send + Sync>;


pub type FiguresFn<'a> = dyn Fn(&str, &Period) -> Result<SlaFigure, FiguresError> + 'a;


/// The wall clock in seconds, one reading per round.
pub type NowFn<'a> = dyn Fn() -> u64 + 'a;


/// The pause between two rounds; it returns early once the stop flag is set.
pub type WaitFn<'a> = dyn Fn(std::time::Duration, &std::sync::atomic::AtomicBool) + 'a;


pub type LiveFn<'a> = dyn Fn() -> crate::settings::Live + 'a;


/// Runs one round for a snapshot at a reading of the clock.
pub type PassFn<'a> = dyn FnMut(&crate::settings::Live, u64) -> crate::serve::PassReport + 'a;


pub type StateMap = std::collections::BTreeMap<String, i64>;


pub type FiguresByService = std::collections::BTreeMap<String, std::collections::BTreeMap<String, SlaFigure>>;


#[cfg(unix)]
pub type EarlyStream = core_config::signal::EarlySignals;


#[cfg(not(unix))]
pub type EarlyStream = crate::serve::NoSignals;


/// One statement of the store: its text and its text parameters (after the tenant), every column read as text.
pub type ExecFn<'a> = dyn Fn(&'static str, Vec<String>) -> Result<Vec<Vec<String>>, StoreError> + 'a;


pub type RowsFuture = std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<Vec<String>>, core_pg::error::PgError>> + Send>>;


/// Runs one read statement for a tenant: the tenant is bound as `$1`, the parameters start at `$2`, every column comes back as text.
pub type RowsFn = std::sync::Arc<dyn Fn(core_pg::scope::TenantScope, &'static str, Vec<String>) -> RowsFuture + Send + Sync>;


/// Stores one finished report for the service tenant.
pub type StoreFn<'a> = dyn Fn(&NewReport) -> Result<StoreOutcome, StoreError> + 'a;


/// Renders the CSV answer of a decoded report while the read permit is held.
pub type CsvRender =
    fn(&crate::api_model::SlaState, &crate::api_model::StoredBody, usize) -> Result<axum::response::Response, core_api::model::ApiError>;


/// The spawn of a reload thread, injected so that a refusal can be tested.
#[cfg(unix)]
pub type ReloadSpawn = core_config::types::SpawnFn;


#[cfg(not(unix))]
pub type ReloadSpawn = bool;
