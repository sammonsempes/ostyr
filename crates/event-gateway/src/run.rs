use crate::error::GatewayError;
use crate::heartbeat::gateway_tick;
use crate::model::{GatewayFile, MODULE, RELOAD_REQUEST_ID, SUMMARY_INTERVAL_MS};
use crate::orders::orders_source;
use crate::publish::{gateway_sink, spawn_summary};
use crate::session::new_gateway;
use crate::settings::open_settings_guarding;
use agent_channel::app::{alerting_audit, debounce, keep_signals, reload_context, shared_log_audit};
use agent_channel::model::Sources;
use agent_channel::server_app::{run_server, run_server_ticking, ServerFile};
use agent_channel::types::{ReadySender, ShutdownSignal};
use core_audit::log::open_file_log;
use core_audit::tenant::PLATFORM_TENANT;
use core_config::load::load_file;
use core_config::watch::watch_files;
use siem_ingest::nats::millis;
use std::path::Path;
use std::sync::Arc;
use tokio::net::TcpListener;


pub fn load_gateway_file(path: &Path) -> Result<GatewayFile, GatewayError> {
    Ok(load_file::<GatewayFile>(path)?)
}


/// Serves the agent channel with the JetStream sink until `shutdown`; `ready` fires once every start file is open and the signal handlers are registered; the gateway settings reload on file change and on `SIGHUP`, each audited.
pub async fn run_gateway(
    server: ServerFile,
    gateway: GatewayFile,
    listener: TcpListener,
    relay: Option<TcpListener>,
    shutdown: ShutdownSignal,
    ready: Option<ReadySender>,
) -> Result<(), GatewayError> {
    let log = Arc::new(open_file_log(&gateway.audit_file).map_err(|source| GatewayError::AuditFile {
        path: gateway.audit_file.clone(),
        source,
    })?);
    let engine = Arc::new(open_settings_guarding(
        gateway.settings_file.clone(),
        alerting_audit(shared_log_audit(&log)),
        reload_context(&gateway.settings_file, MODULE, PLATFORM_TENANT, RELOAD_REQUEST_ID),
        gateway.heartbeat_file.clone(),
    )?);
    let _watch = watch_files(Arc::clone(&engine), std::slice::from_ref(&gateway.settings_file), debounce())?;
    let _signals = keep_signals(Arc::clone(&engine))?;
    let shared = Arc::new(new_gateway(engine));
    let _summary = spawn_summary(Arc::clone(&shared.refusals), millis(SUMMARY_INTERVAL_MS));
    let ticking = gateway.heartbeat_file.map(|path| gateway_tick(Arc::clone(&shared), path));
    let sources = Sources {
        commands: orders_source(Arc::clone(&shared)),
        events: gateway_sink(shared),
        packages: None,
        desktop: None,
    };
    match ticking {
        Some(tick) => Ok(run_server_ticking(server, (listener, relay), shutdown, sources, (ready, tick)).await?),
        None => Ok(run_server(server, listener, relay, shutdown, sources, ready).await?),
    }
}
