//! Agent channel event sink publishing every event to NATS JetStream subject `events.<tenant>` (spec section 4).


pub mod beat;
pub mod budget;
pub mod desktop;
pub mod error;
pub mod heartbeat;
pub mod model;
pub mod orders;
#[cfg(unix)]
pub mod packages;
pub mod publish;
pub mod run;
pub mod serve;
pub mod session;
pub mod settings;
pub mod shell_claim;
pub mod shell_gate;
pub mod shell_stream;
pub mod types;
