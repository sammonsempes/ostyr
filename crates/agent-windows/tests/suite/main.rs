#[cfg(unix)]
#[path = "../common/agent.rs"]
mod agent;
#[cfg(unix)]
mod agent_file;
mod agent_log;
mod audit_file;
mod deploy_run;
mod deploy_show;
mod desktop_handoff;
mod desktop_unit;
#[path = "../common/engine.rs"]
mod engine;
#[cfg(unix)]
mod entries;
mod envelope;
mod install;
mod isolation_endpoints;
#[cfg(unix)]
mod lock;
mod metrics;
mod metrics_settings;
mod room;
#[cfg(unix)]
mod serve;
#[cfg(unix)]
mod session;
#[cfg(unix)]
#[path = "../common/session.rs"]
mod session_common;
#[cfg(unix)]
#[path = "../session_support/types.rs"]
mod session_support;
mod settings;
mod software;
#[path = "../common/types.rs"]
mod types;
mod units;
#[cfg(unix)]
mod update_confirm;
#[cfg(unix)]
mod update_install;
mod winget;
mod winget_find;
#[cfg(unix)]
mod winget_list;
