//! Type aliases.

use crate::api_model::PlanView;
use crate::read_error::ReadError;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;


pub type PlanFuture = Pin<Box<dyn Future<Output = Result<PlanView, ReadError>> + Send>>;


#[cfg(unix)]
pub type Directory = rustix::fd::OwnedFd;


#[cfg(not(unix))]
pub type Directory = std::path::PathBuf;


pub type PlanFn = Arc<dyn Fn(String) -> PlanFuture + Send + Sync>;
