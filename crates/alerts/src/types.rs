use crate::error::StoreError;
use crate::model::{Alert, AlertDetail, AlertPage, DedupeInput, Page, TriageChange, Triaged};
use core_audit::error::AuditError;
use core_audit::model::NewEntry;
use core_pg::error::PgError;
use core_pg::scope::TenantScope;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;


pub type Row = Vec<String>;


pub type RowFuture<'a> = Pin<Box<dyn Future<Output = Result<Vec<Row>, PgError>> + Send + 'a>>;


/// Runs one statement for a tenant: the tenant is bound as `$1`, the parameters start at `$2`, every column comes back as text.
pub type Executor<'a, 'b> = &'a (dyn Fn(TenantScope, &'static str, Vec<String>) -> RowFuture<'b> + Sync);


/// One alert to store: the alert, its dedupe group and the agent id its producer took from the certificate.
pub type ItemParts<'a> = (&'a Alert, Option<&'a DedupeInput>, Option<&'a str>);


pub type StoreFuture<Output> = Pin<Box<dyn Future<Output = Result<Output, StoreError>> + Send>>;


pub type ListFn = Arc<dyn Fn(TenantScope, Page) -> StoreFuture<AlertPage> + Send + Sync>;


pub type GetFn = Arc<dyn Fn(TenantScope, String) -> StoreFuture<Option<AlertDetail>> + Send + Sync>;


pub type TriageFn = Arc<dyn Fn(TenantScope, String, TriageChange, Option<i64>) -> StoreFuture<Triaged> + Send + Sync>;


/// Microseconds since the Unix epoch.
pub type ClockFn = fn() -> u64;


/// Appends one record to the module audit log; injected so a test can make the append fail.
pub type AuditAppendFn<'a> = &'a (dyn Fn(NewEntry) -> Result<(), AuditError> + Sync);
