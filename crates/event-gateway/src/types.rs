use crate::model::OrderCursor;
use std::path::Path;
use tokio::runtime::Runtime;


/// The settings a NATS connection is built from: address, files and user, then the three timings.
pub type ConnectionFields<'a> = (
    (&'a str, bool, Option<&'a Path>, Option<&'a Path>, Option<&'a str>, Option<&'a Path>),
    (u64, u64, u64),
);


/// Builds the multi-thread runtime of the service for a worker count; production passes the core-config checked build.
pub type RuntimeFn = fn(usize) -> std::io::Result<Runtime>;


/// What one step of the walk of an orders subject gives: the payload to relay (`None` for a skipped message) and the cursor after it.
pub type OrderStep = Option<(Option<Vec<u8>>, OrderCursor)>;
