//! Remote shell (spec section 21), slice 1: the opening decision and the session lifetime, both pure.

pub mod agent_map;
pub mod api;
pub mod api_model;
pub mod approval;
pub mod approval_model;
pub mod audit;
pub mod backend;
pub mod cli;
pub mod command_request;
pub mod command_request_model;
pub mod error;
pub mod grammar;
pub mod open;
pub mod policy;
pub mod recording;
pub mod recording_cli;
pub mod request;
pub mod request_model;
pub mod serve;
pub mod session;
pub mod sign;
pub mod sign_model;
pub mod store;
pub mod store_model;
pub mod types;
