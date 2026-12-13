use crate::issue::Issued;
use crate::order::{Order, PublishRefusal};
use agent_command::types::BoxError;
use std::future::Future;
use std::pin::Pin;


pub type ClockFn = dyn Fn() -> u64 + Send + Sync;


/// Called after the allocation and before the commit; an error rolls back and refuses the issue.
pub type HookFn = dyn Fn(&Issued) -> Result<(), BoxError> + Send + Sync;


pub type PublishFuture = Pin<Box<dyn Future<Output = Result<(), PublishRefusal>> + Send>>;


/// Delivers one signed order after the commit; it carries its own deadline, and its refusal names what happened to the message.
pub type PublishFn = dyn Fn(Order) -> PublishFuture + Send + Sync;
