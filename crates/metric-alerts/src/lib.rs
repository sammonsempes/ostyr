//! Metric alert rules (spec section 20): rule files and their pure evaluation over a series.

pub mod alerting;
pub mod baseline;
pub mod close;
pub mod error;
pub mod evaluate;
pub mod fetch;
pub mod fetch_cli;
pub mod fingerprint;
pub mod fleet;
pub mod forecast;
pub mod hourly;
pub mod model;
pub mod query;
pub mod quiet;
pub mod recover;
pub mod round;
pub mod rules;
pub mod series;
pub mod serve;
pub mod service;
pub mod sets;
pub mod signals;
pub mod state;
pub mod token;
pub mod types;
pub mod windows;
