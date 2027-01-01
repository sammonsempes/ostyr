//! Short-lived signed relay session token for remote desktop (spec section 21).

pub mod admission;
#[cfg(unix)]
pub mod api;
#[cfg(unix)]
pub mod api_credentials;
#[cfg(unix)]
pub mod api_model;
#[cfg(unix)]
pub mod app;
pub mod claim_check;
pub mod claim_model;
pub mod claim_responder;
pub mod claims;
pub mod cli;
pub mod codec;
pub mod copy;
pub mod credentials;
pub mod device;
pub mod error;
pub mod frame;
pub mod gate;
pub mod gate_model;
pub mod heartbeat;
pub mod keys;
pub mod model;
pub mod pair;
#[cfg(unix)]
pub mod peer_map;
pub mod register;
pub mod register_model;
pub mod replay;
pub mod sign;
pub mod token;
pub mod types;
