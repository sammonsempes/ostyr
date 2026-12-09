use crate::fetch_error::{HttpFailure, LedgerFailure};
use crate::fetch_model::{HttpRequest, HttpResponse};
use crate::load::{LoadError, LoadOutcome};
use crate::model::SkipReason;
use crate::source::Export;
use rust_decimal::Decimal;
use std::collections::BTreeMap;
use time::Date;


pub type CostKey = (Date, String, String);


pub type CostMap = BTreeMap<CostKey, Decimal>;


pub type DayMap = BTreeMap<Date, Decimal>;


/// First and last day of a range.
pub type DayRange = (Date, Date);


pub type SkipCounts = BTreeMap<SkipReason, u64>;


/// One stored aggregate key: day, billing account label, dimension, and the two key parts.
pub type StoredKey = (Date, String, &'static str, String, String);


pub type StoredMap = BTreeMap<StoredKey, Decimal>;


/// A cost point before the common columns are added: day, dimension, the two key parts and the amount.
pub type Point = (Date, String, &'static str, String, String, Decimal);


pub type HttpFn<'a> = dyn Fn(&HttpRequest) -> Result<HttpResponse, HttpFailure> + 'a;


/// The PostgreSQL ledger executor: a statement with `$n` text parameters in, rows of text columns out.
pub type ExecFn<'a> = dyn Fn(&str, &[String]) -> Result<Vec<Vec<String>>, LedgerFailure> + 'a;


/// The ClickHouse load of one export for one tenant.
pub type LoadFn<'a> = dyn Fn(&str, &Export) -> Result<LoadOutcome, LoadError> + 'a;


/// The tenant's load states as one pair: row count and sum of generations.
pub type LoadStamp = (u64, u64);


/// The time spent so far under one deadline, injected so tests never read the clock.
pub type ElapsedFn<'a> = dyn Fn() -> std::time::Duration + 'a;


/// True once the service was asked to stop: a round reads it between units of work and never inside one.
pub type StopFn<'a> = dyn Fn() -> bool + 'a;


/// One bounded read of the stored daily costs (`read_daily` of the service's settings, or a double in tests).
pub type ReadFn<'a> = dyn Fn(&crate::read::DailyQuery) -> Result<Vec<crate::read::DailyCost>, crate::read::ReadError> + 'a;


/// The ClickHouse load of one export under the start configuration, at a version and under a deadline clock.
pub type LoadTableFn<'a> =
    dyn Fn(&crate::settings::CostLoadConfig, &Export, u64, &dyn Fn() -> std::time::Duration) -> Result<LoadOutcome, LoadError> + 'a;


/// One bounded read of the stored daily costs under the start configuration (`read_daily`, or a double in tests).
pub type ReadConfigFn<'a> =
    dyn Fn(&crate::settings::CostLoadConfig, &str, &crate::read::DailyQuery) -> Result<Vec<crate::read::DailyCost>, crate::read::ReadError> + 'a;


/// The alert store of the round: batches in, how far they got out.
pub type StoreFn<'a> = dyn Fn(&[alerts::model::Alert]) -> crate::alerting::StoredAlerts + 'a;


/// The wall clock in milliseconds since the Unix epoch, 0 when it cannot be read.
pub type NowMsFn<'a> = dyn Fn() -> u64 + 'a;


/// One slice of the pause between two rounds.
pub type Sleep<'a> = dyn Fn(std::time::Duration) + 'a;


/// The one start read of the service file; production passes `load_service`.
pub type StartRead = fn(&std::path::Path) -> Result<crate::service::ServiceSettings, core_config::error::ConfigError>;


/// Where the stop flag comes from: the signals in production.
pub type StopSource = fn() -> std::io::Result<std::sync::Arc<std::sync::atomic::AtomicBool>>;


#[cfg(unix)]
pub type EarlyReload = core_config::signal::EarlySignals;


#[cfg(not(unix))]
pub type EarlyReload = crate::serve::NoSignals;


#[cfg(unix)]
pub type ReloadGuard = core_config::signal::SignalGuard;


#[cfg(not(unix))]
pub type ReloadGuard = crate::serve::NoSignals;


/// One bounded read of the stored daily costs for the route: settings, tenant, query and caps in, rows out (`read_cost`, or a double in tests).
pub type CostReadFn = fn(
    &crate::settings::CostLoadConfig,
    &str,
    &crate::read::DailyQuery,
    crate::read::ReadCaps,
) -> Result<Vec<crate::read::DailyCost>, crate::read::ReadError>;


/// The spawn of the reload thread, injected so that a refusal can be tested.
#[cfg(unix)]
pub type ReloadSpawn = core_config::types::SpawnFn;


#[cfg(not(unix))]
pub type ReloadSpawn = bool;
