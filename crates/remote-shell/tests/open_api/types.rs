use std::error::Error;


pub type TestResult = Result<(), TestError>;


pub type TestError = Box<dyn Error>;


pub type FailPlan = Option<(&'static str, fn() -> remote_shell::error::StoreError)>;


pub type Case = (
    &'static str,
    fn() -> remote_shell::error::StoreError,
    axum::http::StatusCode,
    &'static str,
);
