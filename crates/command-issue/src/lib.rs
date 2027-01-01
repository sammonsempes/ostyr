//! The one routine command allocator: sequences in PostgreSQL, signed envelopes published as JetStream orders (unix only).
#![cfg(unix)]

pub mod confirm;
pub mod error;
pub mod issue;
pub mod key;
pub mod limits;
pub mod order;
pub mod sequence;
pub mod types;
