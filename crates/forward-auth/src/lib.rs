//! The group-to-service rights file and the decision "may this set of groups reach this host and path".

pub mod count;
pub mod decide;
pub mod error;
pub mod limits;
#[cfg(unix)]
pub mod load;
pub mod rights;
pub mod types;
