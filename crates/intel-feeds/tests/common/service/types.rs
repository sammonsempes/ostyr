use std::error::Error;


pub type Problem = Box<dyn Error>;


/// The wait of the feed loop, by the number of the pause step: `true` stops the service.
pub type Script = dyn Fn(usize) -> Result<bool, Problem> + Send + Sync;
