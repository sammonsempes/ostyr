//! Parses one reported message into a triage record and its observables (spec section 9, T605).

#[cfg(unix)]
pub mod api;
pub mod auth;
#[cfg(unix)]
pub mod backend;
pub mod claim;
pub mod error;
#[cfg(unix)]
pub mod isolate;
pub mod limits;
pub mod mime;
pub mod model;
pub mod observables;
pub mod policy;
#[cfg(unix)]
pub mod raise;
pub mod region;
#[cfg(unix)]
pub mod report_error;
pub mod scan;
#[cfg(unix)]
pub mod settings;
pub mod shapes;
#[cfg(unix)]
pub mod store;
pub mod text;
pub mod triage;
pub mod types;
pub mod urls;
