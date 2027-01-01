#![cfg(unix)]

#[path = "../common/agent.rs"]
mod agent;
mod av_scan;
mod confirm;
mod deploy;
mod deploy_executor;
mod deploy_interrupted;
mod deploy_marker;
mod deploy_repair;
mod deploy_restart;
mod deploy_rollback;
mod deploy_wiring;
mod desktop;
mod dispatch;
#[path = "../executor_support/types.rs"]
mod executor_support;
mod isolation;
#[path = "../common/isolation.rs"]
mod isolation_common;
mod kill;
mod outcome;
#[path = "../../../sys-windows/tests/suite/pe.rs"]
mod pe;
mod release;
#[path = "../session_support/types.rs"]
mod session_support;
#[path = "../common/types.rs"]
mod types;
