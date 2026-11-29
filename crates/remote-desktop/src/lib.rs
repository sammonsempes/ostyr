//! Short-lived signed relay session token for remote desktop (spec section 21).

pub mod claims;
pub mod cli;
pub mod codec;
pub mod error;
pub mod frame;
pub mod keys;
pub mod model;
pub mod replay;
pub mod sign;
pub mod token;
pub mod types;
