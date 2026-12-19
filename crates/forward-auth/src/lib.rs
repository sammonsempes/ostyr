//! The group-to-service rights file, the decision "may this set of groups reach this host and path", and the signed session cookie.

pub mod count;
pub mod decide;
pub mod error;
pub mod key;
#[cfg(unix)]
pub mod keyfile;
pub mod limits;
#[cfg(unix)]
pub mod load;
pub mod rights;
pub mod session;
pub mod session_error;
pub mod types;
