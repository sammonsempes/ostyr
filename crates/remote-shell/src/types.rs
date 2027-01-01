use crate::access_api_model::{ApproveInput, NewAccess, NewDeployment, PendingInput};
use crate::agent_map::AgentMap;
use crate::approval_model::ApproverStanding;
use crate::command_request_model::CommandPendingPage;
use crate::error::IssueFailure;
use crate::error::{ApprovalError, RequestError, StoreError};
use crate::open::Approval;
use crate::policy::ValidatedPolicy;
use crate::request_model::{CreatedRequest, PendingPage, RequestRow};
use crate::sign_model::{OrderRequest, Ordered};
use crate::store_model::{ListFilter, Page, SessionRow, Statement};
use agent_command::types::BoxError;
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


pub type StoreFuture = Pin<Box<dyn Future<Output = Result<Vec<Row>, StoreError>> + Send>>;


/// The executor the route's helpers take as a trait object: one instantiation, one set of coverage regions.
pub type StoreExec<'run> = dyn FnMut(&TenantScope, Statement) -> StoreFuture + Send + 'run;


/// Held for the length of one retention sweep: the platform keeps one for its whole life.
pub type SweepGate = tokio::sync::Mutex<()>;


/// One statement of one tenant, run on its own lease: the open route holds no connection across its steps.
pub type StoreFn = dyn Fn(TenantScope, Statement) -> StoreFuture + Send + Sync;


pub type SharedStore = Arc<StoreFn>;


pub type IssueFuture = Pin<Box<dyn Future<Output = Result<Ordered, IssueFailure>> + Send>>;


/// Signs and publishes one `OpenShell` order through the one allocator (command-issue `issue_order` in production).
pub type IssueFn = dyn Fn(OrderRequest) -> IssueFuture + Send + Sync;


pub type SharedIssue = Arc<IssueFn>;


/// Takes one snapshot of the shell pair per open: the key id and the signer come from the same pair.
pub type IssuerFn = Arc<dyn Fn() -> crate::open_api_model::Issuer + Send + Sync>;


/// The opening policy in force now.
pub type PolicyFn = Arc<dyn Fn() -> ValidatedPolicy + Send + Sync>;


/// The agent map snapshot in force for a tenant, read once per request.
pub type AgentsFn = Arc<dyn Fn(&str) -> Option<Arc<AgentMap>> + Send + Sync>;


/// The approver's roles read at decision time: `(tenant, approver)` to its standing; an unknown account has no roles.
pub type RolesFn<'borrowed> = dyn Fn(&str, &str) -> ApproverStanding + Send + Sync + 'borrowed;


pub type CreateFuture = Pin<Box<dyn Future<Output = Result<CreatedRequest, RequestError>> + Send>>;


pub type ApproveFuture = Pin<Box<dyn Future<Output = Result<Approval, ApprovalError>> + Send>>;


pub type PendingFuture = Pin<Box<dyn Future<Output = Result<PendingPage, RequestError>> + Send>>;


pub type CommandPendingFuture = Pin<Box<dyn Future<Output = Result<CommandPendingPage, RequestError>> + Send>>;


pub type ReadFuture = Pin<Box<dyn Future<Output = Result<Option<RequestRow>, RequestError>> + Send>>;


pub type ReadFn = Arc<dyn Fn(TenantScope, String) -> ReadFuture + Send + Sync>;


pub type CreateFn = Arc<dyn Fn(TenantScope, NewAccess, Seconds) -> CreateFuture + Send + Sync>;


pub type CreateDeploymentFn = Arc<dyn Fn(TenantScope, NewDeployment, Seconds) -> CreateFuture + Send + Sync>;


pub type ApproveFn = Arc<dyn Fn(TenantScope, ApproveInput, Seconds) -> ApproveFuture + Send + Sync>;


pub type PendingFn = Arc<dyn Fn(TenantScope, PendingInput, Seconds) -> PendingFuture + Send + Sync>;


/// `(tenant, caller, now)` to the command requests the caller may approve.
pub type CommandPendingFn = Arc<dyn Fn(TenantScope, String, Seconds) -> CommandPendingFuture + Send + Sync>;


/// The process audit log, injected so a test can fail it.
pub type AppendFn = fn(&SharedState, NewEntry) -> Result<(), BoxedCause>;


pub type NowFn = fn() -> u64;


pub type RespondFuture = Pin<Box<dyn Future<Output = Result<(), BoxError>> + Send>>;


/// Publishes the one reply of a request: the platform wraps the NATS reply subject.
pub type RespondFn = Box<dyn FnOnce(Vec<u8>) -> RespondFuture + Send>;


/// The refusals counted by counter name.
pub type RefusalCounts = std::sync::Mutex<BTreeMap<&'static str, u64>>;


/// A secret is kept under its tenant and session id.
pub type SecretKey = (String, String);


/// The source of a ticket's random bytes: `getrandom::fill` in production, a failing double in a test.
pub type RandomFn = fn(&mut [u8]) -> Result<(), getrandom::Error>;


/// SHA-256 of a ticket's 32 random bytes: the only form of a ticket the table keeps.
pub type TicketDigest = [u8; HASH_LEN];


pub type EventSource<'run> = dyn FnMut() -> crate::bridge_model::BridgeEvent + 'run;


pub type Clock<'run> = dyn FnMut() -> Seconds + 'run;


/// Bytes to the agent's shell.
pub type TerminalSink<'run> = dyn FnMut(&[u8]) -> Result<(), crate::bridge_model::PeerGone> + 'run;


/// Bytes to the browser's terminal.
pub type BrowserSink<'run> = dyn FnMut(&[u8]) -> Result<(), crate::bridge_model::PeerGone> + 'run;


pub type ResizeSink<'run> = dyn FnMut(u32, u32) -> Result<(), crate::bridge_model::PeerGone> + 'run;


/// Closes the register row with the recording's identity.
pub type CloseRow<'run> = dyn FnMut(&crate::store_model::CloseRecord) -> Result<(), StoreError> + 'run;


/// Closes the register row with no proved recording: `(reason, closed_at, bytes of the file left on disk)`, `None` when no file was made.
pub type CloseBare<'run> = dyn FnMut(crate::session::CloseReason, Seconds, Option<u64>) -> Result<(), StoreError> + 'run;


/// Audits one named event of a session: `(action, session id)`.
pub type SessionAudit<'run> = dyn FnMut(&str, &str) + 'run;


/// Tells the caller that the session is over, before the disk is waited for: it must return at once.
pub type EndNotice<'run> = dyn FnMut(crate::session::CloseReason) + 'run;


pub type Job = Box<dyn FnOnce() + Send + 'static>;


pub type SpawnFn = fn(Job) -> std::io::Result<()>;


/// The durability hook of the recording file, run once by the writer thread after the last flush.
pub type SyncFn = Box<dyn FnOnce() -> std::io::Result<()> + Send>;


/// The writer thread's answer to one frame: the bytes stored, or why they were not.
pub type FrameAnswer = Result<u64, std::io::ErrorKind>;


pub type SendFn = fn(&crate::recorder_model::Recorder, Vec<u8>, std::time::Duration) -> Result<(), crate::recorder_model::SendFault>;


pub type FinishFn = fn(crate::recorder_model::Recorder, std::time::Duration) -> crate::recorder_model::FinishReport;


/// Opens a name relative to a directory handle: `openat` in production, a double in a test.
#[cfg(unix)]
pub type OpenAtFn = fn(&std::fs::File, &str, rustix::fs::OFlags, rustix::fs::Mode) -> std::io::Result<std::fs::File>;


/// Asks the kernel for the attributes of a directory handle: `statx` in production, a double in a test.
#[cfg(unix)]
pub type AskMountFn = fn(&std::fs::File) -> std::io::Result<rustix::fs::Statx>;
