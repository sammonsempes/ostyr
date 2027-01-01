use crate::nats_stub::StubState;
use siem_ingest::model::Document;
use std::error::Error;


pub type TestResult = Result<(), Box<dyn Error + Send + Sync>>;


/// What the bus holds or answers from one cycle on.
pub type Step = Box<dyn Fn(&mut StubState)>;


/// The store's answer to one insert.
pub type Sink = Box<dyn Fn(&str, &[Document]) -> TestResult + Send + Sync>;
