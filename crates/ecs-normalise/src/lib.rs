//! Tetragon JSON events normalised to ECS and the Sigma Linux categories (spec section 4).

pub mod caddy;
pub mod cli;
pub mod convert;
pub mod defender_events;
pub mod dns;
pub mod docker;
pub mod error;
pub mod journald;
pub mod sshd;
pub mod stream;
pub mod suricata;
pub mod suricata_extra;
pub mod sysmon;
pub mod sysmon_input;
pub mod tetragon;
pub mod types;
pub mod winsec;
