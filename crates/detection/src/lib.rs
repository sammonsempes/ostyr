//! Stream detection: events from NATS JetStream through the correlation engine into the alert store (spec section 4).

pub mod detect;
pub mod error;
pub mod events_lost;
pub mod heartbeat;
pub mod id;
pub mod logging;
pub mod model;
pub mod pg;
pub mod reload_signals;
pub mod retro;
pub mod retro_cursor;
#[cfg(unix)]
pub mod retro_cursor_file;
pub mod retro_round;
pub mod retro_rules;
pub mod retro_start;
pub mod retro_step;
#[cfg(unix)]
pub mod retro_thread;
pub mod run;
#[cfg(unix)]
pub mod serve;
pub mod settings;
pub mod share;
pub mod state_dir;
pub mod store;
pub mod subject;
pub mod types;
