//! Patch rollout ring gating (spec sections 21 and 10): which ring may proceed and which devices may install or reboot now.

pub mod commands;
pub mod count;
pub mod decide;
pub mod deploy;
pub mod deploy_file;
#[cfg(unix)]
pub mod deploy_load;
pub mod error;
pub mod limits;
pub mod model;
pub mod policy;
pub mod types;


pub use deploy_file::valid_deployment_name;
pub use limits::MAX_DEPLOYMENT_NAME_BYTES;
