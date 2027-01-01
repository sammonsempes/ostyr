#[cfg(target_os = "linux")]
use crate::site::{Answer, Desk};
#[cfg(target_os = "linux")]
use agent_channel::agent_app::AgentOutcome;
use agent_channel::error::{AppError, FetchError};
use agent_channel::model::Identity;
use agent_channel::proto::ShellFrame;
#[cfg(unix)]
use axum::body::Bytes;
#[cfg(unix)]
use hyper::body::Frame;
#[cfg(unix)]
use std::convert::Infallible;
use std::error::Error;
use std::sync::{Arc, Mutex};
use tokio::task::JoinHandle;
use tonic::Status;


pub type TestResult = Result<(), Box<dyn Error>>;


pub type Captured = Arc<Mutex<Vec<Vec<u8>>>>;


/// What a capturing subscriber wrote.
pub type Log = Arc<Mutex<Vec<u8>>>;


pub type Received = Vec<Result<ShellFrame, Status>>;


pub type RelayCall = (Identity, Vec<u8>);


pub type RelayCalls = Arc<Mutex<Vec<RelayCall>>>;


pub type Stored = Arc<Mutex<Vec<(Identity, u64)>>>;


/// Each heartbeat handed on: whose, and the version told.
pub type Told = Arc<Mutex<Vec<(Identity, String)>>>;


pub type Outcome = Result<(usize, String), FetchError>;


pub type ServerHandle = JoinHandle<Result<(), AppError>>;


#[cfg(unix)]
pub type BodyItem = Result<Frame<Bytes>, Infallible>;


#[cfg(target_os = "linux")]
pub type Picked = fn(&Desk) -> Answer;


#[cfg(target_os = "linux")]
pub type Ended = Result<AgentOutcome, AppError>;
