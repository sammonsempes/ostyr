use crate::error::ReadError;
use crate::model::SkipReason;
use crate::read::RestoreTestList;
use core_pg::error::PgError;
use core_pg::scope::TenantScope;
use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use time::OffsetDateTime;


pub type SkipCounts = BTreeMap<SkipReason, u64>;


pub type Clock = fn() -> OffsetDateTime;


pub type Row = Vec<String>;


pub type RowFuture<'a> = Pin<Box<dyn Future<Output = Result<Vec<Row>, PgError>> + Send + 'a>>;


/// Runs one statement for a tenant: the tenant is bound as `$1`, the parameters start at `$2`, every column comes back as text.
pub type Executor<'a, 'b> = &'a (dyn Fn(TenantScope, &'static str, Vec<String>) -> RowFuture<'b> + Sync);


#[cfg(unix)]
pub type Identity = (u64, u64);


#[cfg(unix)]
pub type InterruptWait = Pin<Box<dyn Future<Output = std::io::Result<()>>>>;


#[cfg(unix)]
pub type SettingsReader =
    std::sync::Arc<dyn Fn(&std::path::Path) -> Result<crate::service::ServiceSettings, core_config::error::ConfigError> + Send + Sync>;


pub type ListFuture = Pin<Box<dyn Future<Output = Result<RestoreTestList, ReadError>> + Send>>;


/// Reads the first `limit` rows (plus the truncation flag) of one tenant.
pub type ListFn = Arc<dyn Fn(TenantScope, usize) -> ListFuture + Send + Sync>;


#[cfg(unix)]
pub type ElapsedClock = Arc<dyn Fn(tokio::time::Instant) -> u64 + Send + Sync>;


#[cfg(unix)]
pub type DueFuture = Pin<Box<dyn Future<Output = ()> + Send>>;


#[cfg(unix)]
pub type DueWait = Arc<dyn Fn(tokio::time::Instant, u64) -> DueFuture + Send + Sync>;
