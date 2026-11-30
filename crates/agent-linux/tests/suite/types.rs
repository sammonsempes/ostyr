use std::error::Error;


pub type TestResult = Result<(), Box<dyn Error>>;


pub type LoggedSchedule = Result<(Result<u64, &'static str>, String), Box<dyn Error>>;
