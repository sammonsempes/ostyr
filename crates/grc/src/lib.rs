//! GRC slice 1 (spec section 13): frameworks as code, deterministic control evaluation, hashed evidence.

pub mod api;
pub mod api_model;
pub mod backend;
pub mod builtin;
pub mod error;
pub mod evaluate;
pub mod evidence;
pub mod export;
pub mod inputs;
pub mod load;
pub mod model;
pub mod produce;
pub mod regulatory;
pub mod render;
pub mod report;
pub mod risk;
pub mod risk_eval;
pub mod round;
pub mod serve;
pub mod service;
pub mod store;
pub mod types;
