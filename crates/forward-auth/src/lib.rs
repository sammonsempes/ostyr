//! The group-to-service rights file, the decision "may this set of groups reach this host and path", and the signed session cookie.

pub mod admission;
pub mod codes;
pub mod count;
pub mod decide;
#[cfg(unix)]
pub mod endpoint;
pub mod error;
#[cfg(unix)]
pub mod exchange;
pub mod key;
#[cfg(unix)]
pub mod keyfile;
pub mod limits;
#[cfg(unix)]
pub mod load;
#[cfg(unix)]
pub mod login;
#[cfg(unix)]
pub mod login_config;
#[cfg(unix)]
pub mod login_flow;
pub mod login_page;
pub mod login_rd;
pub mod login_state;
pub mod rights;
#[cfg(unix)]
pub mod serve;
pub mod serve_error;
#[cfg(unix)]
pub mod service_settings;
pub mod session;
pub mod session_error;
#[cfg(unix)]
pub mod start;
pub mod types;
pub mod verify;
