use crate::error::StoreError;
use crate::model::{FindingsPage, PageCursor};
use core_pg::error::PgError;
use core_pg::scope::TenantScope;
use sha2::Sha256;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;


pub type Digest = sha2::digest::Output<Sha256>;


pub type RowFuture<'a> = Pin<Box<dyn Future<Output = Result<Vec<Vec<String>>, PgError>> + Send + 'a>>;


/// Runs one statement for a tenant: the tenant is bound as `$1`, the parameters start at `$2`, every column comes back as text.
pub type Executor<'a, 'b> = &'a (dyn Fn(TenantScope, &'static str, Vec<String>) -> RowFuture<'b> + Sync);


pub type PageFuture = Pin<Box<dyn Future<Output = Result<FindingsPage, StoreError>> + Send>>;


/// Reads one page for a tenant, an account, a cursor already parsed and a limit already checked.
pub type ReadFn = Arc<dyn Fn(TenantScope, String, Option<PageCursor>, usize) -> PageFuture + Send + Sync>;


/// One cluster scan, injected so a test can stand in for Prowler.
pub type ScanFn<'a> = dyn Fn(&crate::model::Cluster) -> Result<crate::model::Findings, crate::error::ScanError> + Sync + 'a;


/// The declarations snapshot in force now.
pub type SnapshotFn<'a> = dyn Fn() -> Arc<crate::model::Declarations> + Sync + 'a;


/// Microseconds since the Unix epoch, injected so a test freezes the clock.
pub type MicrosFn<'a> = dyn Fn() -> u64 + Sync + 'a;


/// Time elapsed since the cycle began, injected so a test freezes the clock.
pub type ElapsedFn<'a> = dyn Fn() -> std::time::Duration + Sync + 'a;


/// True once a stop was requested: the cycle starts no further cluster, the one in flight finishes.
pub type StopFn<'a> = dyn Fn() -> bool + Sync + 'a;


/// The read-only check of a credential, injected so a test can stand in for the cluster API.
#[cfg(unix)]
pub type AccessCheck = fn(&crate::credential::Credential, &crate::access::CheckLimits) -> Result<(), crate::error::AccessFault>;


/// Sleeps for the given time, injected so a test never waits on the clock.
pub type WaitFn<'a> = dyn Fn(std::time::Duration) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> + Sync + 'a;


/// One cluster scan under the settings of the cycle, injected so a test stands in for Prowler.
#[cfg(unix)]
pub type ClusterScanFn<'a> = dyn Fn(&crate::serve::Program, &crate::settings::PostureSettings, &crate::model::Cluster) -> Result<crate::model::Findings, crate::error::ScanError>
    + Sync
    + 'a;
