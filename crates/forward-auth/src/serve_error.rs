//! The ways the service stops: fixed texts and causes that hold no peer bytes.

use core_api::error::StartupError;
use core_config::error::{ConfigError, WatchError};
use thiserror::Error;


#[derive(Debug, Error)]
pub enum ServeError {
    #[error("usage: ostyr-forward-auth <module.yaml> <service.yaml>")]
    Usage,
    #[error("settings: {0}")]
    Settings(#[from] ConfigError),
    #[error("server: {0}")]
    Server(#[from] StartupError),
    #[error("cannot watch a settings file: {0}")]
    Watch(#[from] WatchError),
    #[error("cannot register the reload signal: {0}")]
    Signals(#[from] std::io::Error),
    #[error("cannot install the log subscriber: {0}")]
    Subscriber(#[from] tracing::dispatcher::SetGlobalDefaultError),
}


/// The binary could not start its runtime (an OS refusal of a worker thread, for one).
#[derive(Debug, Error)]
pub enum StartError {
    #[error("cannot start the runtime: {0}")]
    Runtime(#[source] std::io::Error),
}
