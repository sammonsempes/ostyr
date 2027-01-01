use std::error::Error;


pub type TestResult = Result<(), Box<dyn Error>>;


pub type Requests = Vec<Vec<String>>;


/// The poll's clock, and what runs when the main query starts.
pub type Clock<'a> = (fn() -> time::OffsetDateTime, &'a mut dyn FnMut());
