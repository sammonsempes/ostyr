use std::error::Error;


pub type Fallible<Output> = Result<Output, Box<dyn Error + Send + Sync>>;
