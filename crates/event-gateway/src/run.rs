use crate::beat::start_beats;
use crate::desktop::mounted_desktop;
use crate::error::GatewayError;
use crate::heartbeat::gateway_tick;
use crate::model::{Gateway, GatewayFile, SettingsGuard, MODULE, RELOAD_REQUEST_ID, SUMMARY_INTERVAL_MS};
use crate::orders::orders_source;
#[cfg(unix)]
use crate::packages::{package_cap, packages_source};
use crate::publish::{gateway_sink, spawn_summary};
use crate::session::new_gateway_with_cap;
use crate::settings::open_settings_guarded;
use crate::shell_claim::mounted_shell_claim;
use crate::shell_stream::mounted_shell;
use agent_channel::app::{alerting_audit, debounce, keep_signals, reload_context, shared_log_audit};
#[cfg(unix)]
use agent_channel::model::PackagesState;
use agent_channel::model::Sources;
#[cfg(unix)]
use agent_channel::packages::new_packages;
use agent_channel::server_app::{run_server, run_server_ticking, ServerFile};
use agent_channel::types::{ReadySender, SharedPackages, ShutdownSignal};
use core_audit::log::open_file_log;
use core_audit::tenant::PLATFORM_TENANT;
use core_config::load::load_file;
use core_config::watch::watch_files;
use siem_ingest::batcher::system_clock;
use siem_ingest::nats::millis;
use std::path::Path;
use std::sync::Arc;
use tokio::net::TcpListener;


pub fn load_gateway_file(path: &Path) -> Result<GatewayFile, GatewayError> {
    Ok(load_file::<GatewayFile>(path)?)
}


/// What a settings reload may not point the package directory at: the command directory, the heartbeat file and both audit files.
pub fn settings_guard(server: &ServerFile, gateway: &GatewayFile) -> SettingsGuard {
    SettingsGuard {
        heartbeat: gateway.heartbeat_file.clone(),
        reserved: [
            Some(server.commands_dir.clone()),
            gateway.heartbeat_file.clone(),
            Some(gateway.audit_file.clone()),
            Some(server.audit_file.clone()),
        ]
        .into_iter()
        .flatten()
        .collect(),
        package_cap: Arc::default(),
    }
}


/// The package store of the gateway: its source reads the settings snapshot of each fetch and its cap is the live cell.
#[cfg(unix)]
pub fn mounted_packages(shared: &Arc<Gateway>, guard: &SettingsGuard) -> Option<SharedPackages> {
    Some(Arc::new(PackagesState {
        max_concurrent: package_cap(guard),
        ..new_packages(packages_source(Arc::clone(shared)))
    }))
}


/// The package directory is a Unix feature; elsewhere no route is mounted.
#[cfg(not(unix))]
pub fn mounted_packages(_shared: &Arc<Gateway>, _guard: &SettingsGuard) -> Option<SharedPackages> {
    None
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
    let guard = settings_guard(&server, &gateway);
    let engine = Arc::new(open_settings_guarded(
        gateway.settings_file.clone(),
        alerting_audit(shared_log_audit(&log)),
        reload_context(&gateway.settings_file, MODULE, PLATFORM_TENANT, RELOAD_REQUEST_ID),
        guard.clone(),
    )?);
    let _watch = watch_files(Arc::clone(&engine), std::slice::from_ref(&gateway.settings_file), debounce())?;
    let _signals = keep_signals(Arc::clone(&engine))?;
    let shared = Arc::new(new_gateway_with_cap(engine, Arc::clone(&guard.package_cap)));
    let _summary = spawn_summary(Arc::clone(&shared.refusals), millis(SUMMARY_INTERVAL_MS));
    let ticking = gateway.heartbeat_file.map(|path| gateway_tick(Arc::clone(&shared), path));
    let (beats, _publishing) = start_beats(&shared, Box::new(system_clock));
    let sources = Sources {
        commands: orders_source(Arc::clone(&shared)),
        events: gateway_sink(Arc::clone(&shared)),
        packages: mounted_packages(&shared, &guard),
        desktop: Some(mounted_desktop(&shared)),
        shell_claim: Some(mounted_shell_claim(&shared)),
        shell: Some(mounted_shell(&shared)),
        beats: Some(beats),
    };
    match ticking {
        Some(tick) => Ok(run_server_ticking(server, (listener, relay), shutdown, sources, (ready, tick)).await?),
        None => Ok(run_server(server, listener, relay, shutdown, sources, ready).await?),
    }
}
