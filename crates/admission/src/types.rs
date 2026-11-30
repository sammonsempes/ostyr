use std::sync::Arc;


/// Called with the new total each time a permit is taken or released, under the gate's lock.
pub type NotifyFn = Arc<dyn Fn(usize) + Send + Sync>;
