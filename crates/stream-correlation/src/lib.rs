//! Sigma correlation rules over a stream of ECS events, with persistent windows (spec sections 4 and 19).

pub mod base;
pub mod check;
pub mod checkpoint;
pub mod cli;
pub mod condition;
pub mod corpus;
pub mod correlation;
pub mod dedupe;
pub mod engine;
pub mod error;
pub mod exceptions;
pub mod field;
pub mod level;
pub mod pack;
pub mod pack_files;
pub mod pack_reload;
pub mod reload;
pub mod rules_cli;
pub mod ruleset;
pub mod selection;
pub mod trim;
pub mod types;
pub mod window;
