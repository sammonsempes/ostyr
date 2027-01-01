//! Alerts, cases and the CMDB served by one core-api process (spec section 2).

pub mod agents;
pub mod command_approval;
#[cfg(unix)]
pub mod command_confirm;
pub mod command_outcomes;
pub mod command_requests;
pub mod commands;
#[cfg(unix)]
pub mod commands_nats;
#[cfg(windows)]
pub mod commands_unsupported;
pub mod cost;
pub mod database_health;
#[cfg(unix)]
pub mod deployments;
#[cfg(unix)]
pub mod deployments_advance;
#[cfg(unix)]
pub mod deployments_outcome;
#[cfg(unix)]
pub mod deployments_store;
#[cfg(windows)]
pub mod deployments_unsupported;
#[cfg(unix)]
pub mod desktop_claim;
pub mod error;
pub mod events;
pub mod intel;
pub mod merge;
pub mod metrics;
pub mod metrics_otlp;
pub mod model;
pub mod permits;
#[cfg(unix)]
pub mod phishing;
#[cfg(windows)]
pub mod phishing_unsupported;
pub mod policies;
#[cfg(unix)]
pub mod remote_desktop;
#[cfg(windows)]
pub mod remote_desktop_unsupported;
pub mod serve;
#[cfg(unix)]
pub mod shell_claim;
#[cfg(unix)]
pub mod shell_open;
#[cfg(windows)]
pub mod shell_open_unsupported;
pub mod sla;
pub mod software;
#[cfg(unix)]
pub mod software_list;
#[cfg(unix)]
pub mod terminal;
#[cfg(unix)]
pub mod terminal_bridge;
#[cfg(unix)]
pub mod terminal_caps;
#[cfg(unix)]
pub mod terminal_recheck;
pub mod terminal_record;
#[cfg(unix)]
pub mod terminal_route;
#[cfg(unix)]
pub mod terminal_socket;
#[cfg(unix)]
pub mod terminal_sweeps;
#[cfg(unix)]
pub mod terminal_wire;
pub mod traces;
pub mod types;
