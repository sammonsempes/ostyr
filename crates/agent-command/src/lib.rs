//! Signed, anti-replay command envelope for the endpoint agent (spec section 12).

pub mod action;
pub mod cli;
pub mod codec;
pub mod deploy;
pub mod desktop_claim;
pub mod error;
pub mod keys;
pub mod lookalike;
pub mod model;
pub mod release;
pub mod release_ledger;
pub mod shell_claim;
pub mod shell_frame;
pub mod sign;
pub mod store;
pub mod types;
pub mod verify;
