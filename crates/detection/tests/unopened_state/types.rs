use std::error::Error;
use std::io;
use std::path::Path;


pub type Fallible<Value> = Result<Value, Box<dyn Error + Send + Sync>>;


/// Puts at a path what the service must refuse to open.
pub type Plant = fn(&Path) -> io::Result<()>;
