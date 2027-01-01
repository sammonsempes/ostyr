//! gRPC channel between the endpoint agents and the management server over mutual TLS 1.3 (spec sections 4 and 12).


pub mod agent_app;
pub mod app;
pub mod authority;
pub mod blocking;
pub mod client;
pub mod commands;
pub mod desktop;
pub mod desktop_client;
pub mod error;
pub mod fetch;
#[cfg(unix)]
pub mod fetch_unix;
pub mod gate;
pub mod identity;
pub mod limits;
pub mod model;
pub mod outcome;
pub mod packages;
pub mod presence;
pub mod proto;
pub mod proxy;
pub mod relay;
pub mod revocation;
pub mod seal;
pub mod server;
pub mod server_app;
pub mod services;
pub mod session;
pub mod settings;
pub mod shell;
pub mod shell_claim;
pub mod shell_claim_client;
pub mod shell_client;
pub mod shell_gate;
pub mod shell_wire;
pub mod sink;
pub mod spool;
pub mod spool_dirs;
pub mod tls;
pub mod types;
