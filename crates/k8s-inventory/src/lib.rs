//! Bounded inventory of Kubernetes pods and nodes from the API list JSON, and the diff between two inventories (spec section 22).

pub mod access;
pub mod cmdb_sync;
pub mod diff;
pub mod error;
pub mod fetch;
pub mod heartbeat;
pub mod inventory;
pub mod limits;
pub mod model;
pub mod pages;
pub mod parse;
pub mod round;
pub mod serve;
pub mod service;
pub mod settings;
pub mod signals;
pub mod text;
pub mod types;
