//! REST API skeleton every module mounts its routes on (spec sections 2, 4 and 13).

pub mod config;
pub mod error;
pub mod example;
pub mod failure;
pub mod idp_check;
pub mod idp_roles;
pub mod logging;
pub mod mfa_step_up;
pub mod middleware;
pub mod model;
pub mod oidc;
pub mod paging;
pub mod passkey;
pub mod previous;
pub mod reload;
pub mod routes;
pub mod server;
pub mod state;
pub mod types;
pub mod zitadel_flow;
pub mod zitadel_login;
pub mod zitadel_passkey;
pub mod zitadel_passkey_flow;
