//! ClickHouse table schema for ECS events, generated as code (spec sections 4 and 7).

pub mod column;
pub mod compose;
pub mod create;
pub mod error;
pub mod identifier;
pub mod metrics;
pub mod migrate;
pub mod schema;
pub mod traces;
pub mod ttl;
pub mod ttl_args;
