use crate::access_api_model::{ApproveInput, NewAccess, PendingInput};
use crate::approval_model::ApproverStanding;
use crate::command_request_model::CommandPendingPage;
use crate::error::{ApprovalError, RequestError, StoreError};
use crate::open::Approval;
use crate::request_model::{CreatedRequest, PendingPage, RequestRow};
use crate::store_model::{ListFilter, Page, SessionRow};
use agent_command::model::KeyClass;
use core_api::types::SharedState;
use core_audit::model::NewEntry;
use core_auth::types::RoleSet;
use core_pg::scope::TenantScope;
use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;


pub type Seconds = i64;


pub type ApproverRoles = BTreeMap<String, RoleSet>;


pub const HASH_LEN: usize = 32;


pub type ChainHash = [u8; HASH_LEN];


pub type Row = Vec<crate::store_model::Cell>;


pub type PageFuture = Pin<Box<dyn Future<Output = Result<Page, StoreError>> + Send>>;


pub type GetFuture = Pin<Box<dyn Future<Output = Result<Option<SessionRow>, StoreError>> + Send>>;


pub type ListFn = Arc<dyn Fn(TenantScope, ListFilter, Option<String>, u32) -> PageFuture + Send + Sync>;


pub type GetFn = Arc<dyn Fn(TenantScope, String) -> GetFuture + Send + Sync>;


pub type BoxedCause = Box<dyn std::error::Error + Send + Sync>;


/// The durable per-agent sequence allocator the sensitive key shares with patch-rollout: `(agent id, class)` to the next number.
pub type SequenceFn<'counter> = dyn FnMut(&str, KeyClass) -> Result<u64, BoxedCause> + 'counter;


/// The approver's roles read at decision time: `(tenant, approver)` to its standing; an unknown account has no roles.
pub type RolesFn<'borrowed> = dyn Fn(&str, &str) -> ApproverStanding + Send + Sync + 'borrowed;


pub type CreateFuture = Pin<Box<dyn Future<Output = Result<CreatedRequest, RequestError>> + Send>>;


pub type ApproveFuture = Pin<Box<dyn Future<Output = Result<Approval, ApprovalError>> + Send>>;


pub type PendingFuture = Pin<Box<dyn Future<Output = Result<PendingPage, RequestError>> + Send>>;


pub type CommandPendingFuture = Pin<Box<dyn Future<Output = Result<CommandPendingPage, RequestError>> + Send>>;


pub type ReadFuture = Pin<Box<dyn Future<Output = Result<Option<RequestRow>, RequestError>> + Send>>;


pub type ReadFn = Arc<dyn Fn(TenantScope, String) -> ReadFuture + Send + Sync>;


pub type CreateFn = Arc<dyn Fn(TenantScope, NewAccess, Seconds) -> CreateFuture + Send + Sync>;


pub type ApproveFn = Arc<dyn Fn(TenantScope, ApproveInput, Seconds) -> ApproveFuture + Send + Sync>;


pub type PendingFn = Arc<dyn Fn(TenantScope, PendingInput, Seconds) -> PendingFuture + Send + Sync>;


/// `(tenant, caller, now)` to the command requests the caller may approve.
pub type CommandPendingFn = Arc<dyn Fn(TenantScope, String, Seconds) -> CommandPendingFuture + Send + Sync>;


/// The process audit log, injected so a test can fail it.
pub type AppendFn = fn(&SharedState, NewEntry) -> Result<(), BoxedCause>;
