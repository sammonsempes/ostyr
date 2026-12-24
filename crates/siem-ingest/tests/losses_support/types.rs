use crate::nats_stub::StubState;
use std::error::Error;


pub type TestResult = Result<(), Box<dyn Error + Send + Sync>>;


/// What the bus holds or answers from one cycle on.
pub type Step = Box<dyn Fn(&mut StubState)>;
