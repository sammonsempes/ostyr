use agent_channel::error::{AppError, FetchError};
use agent_channel::model::Identity;
use agent_channel::proto::ShellFrame;
use axum::body::Bytes;
use hyper::body::Frame;
use std::convert::Infallible;
use std::error::Error;
use std::sync::{Arc, Mutex};
use tokio::task::JoinHandle;
use tonic::Status;


pub type TestResult = Result<(), Box<dyn Error>>;


pub type Captured = Arc<Mutex<Vec<Vec<u8>>>>;


pub type Received = Vec<Result<ShellFrame, Status>>;


pub type RelayCall = (Identity, Vec<u8>);


pub type RelayCalls = Arc<Mutex<Vec<RelayCall>>>;


pub type Stored = Arc<Mutex<Vec<(Identity, u64)>>>;


pub type Outcome = Result<(usize, String), FetchError>;


pub type ServerHandle = JoinHandle<Result<(), AppError>>;


pub type BodyItem = Result<Frame<Bytes>, Infallible>;
