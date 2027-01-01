use remote_shell::error::StoreError;
use std::error::Error;


pub type TestResult = Result<(), TestError>;


pub type TestError = Box<dyn Error>;


pub type Failure = fn() -> StoreError;
