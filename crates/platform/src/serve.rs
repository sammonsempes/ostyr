//! The `ostyr-platform` service: serves the modules of `settings.modules`; `risk` also needs `settings.risk.weights_file`, `status` needs `settings.status.page_file` and `traces` needs three files and TLS.


#[cfg(unix)]
use crate::command_confirm::start_confirm_when_open;
#[cfg(unix)]
use crate::commands::{commands_files_of, open_commands};
#[cfg(windows)]
use crate::commands_unsupported::{commands_files_of, open_commands};
use crate::cost::{cost_files_of, open_cost};
#[cfg(unix)]
use crate::deployments::{deployments_files_of, deployments_startup, open_deployments};
#[cfg(windows)]
use crate::deployments_unsupported::{deployments_files_of, DeploymentsRuntime};
#[cfg(unix)]
use crate::desktop_claim::start_claims_when_open;
use crate::error::RuntimeError;
use crate::events::{events_file_of, open_events};
use crate::intel::{intel_files_of, open_intel};
use crate::merge::{
    check_page_tenant, load_page_services, migration_plan, module_parts, modules_of, page_file_of, silences_file_of, start_only_keys,
    weights_file_of, Runtimes, Selected, ACTOR,
};
use crate::metrics::{metrics_file_of, open_metrics};
use crate::metrics_otlp::{append_record, metrics_otlp_files_of, open_metrics_otlp};
use crate::model::Module;
use crate::permits::{module_semaphores, start_permits};
#[cfg(unix)]
use crate::phishing::{open_phishing_module, phishing_files_of, phishing_isolation, phishing_startup};
#[cfg(windows)]
use crate::phishing_unsupported::phishing_files_of;
#[cfg(unix)]
use crate::remote_desktop::{open_remote_desktop, remote_desktop_files_of};
#[cfg(windows)]
use crate::remote_desktop_unsupported::{remote_desktop_files_of, DesktopRuntime};
#[cfg(unix)]
use crate::shell_claim::start_shell_claims_when_open;
#[cfg(unix)]
use crate::shell_open::{drain_terminals, open_shell_open, shell_open_files_of, stop_terminals, ShellOpenRuntime};
#[cfg(windows)]
use crate::shell_open_unsupported::{drain_terminals, shell_open_files_of, stop_terminals, ShellOpenRuntime};
use crate::software::{open_software, software_files_of};
#[cfg(unix)]
use crate::terminal_sweeps::start_sweeps_when_open;
use crate::traces::{open_traces, require_tls, senders_startup, traces_files_of};
use crate::types::{InterruptWait, RuntimeFn, ServingFuture};
use alerts::backend::{lease, LOG_IGNORED_CRATE};
use alerts::settings::{api_startup_reloads, module_audit, open_pg_engine_from, DEFAULT_TENANT};
use cmdb::pg::report_legacy_macs;
#[cfg(unix)]
use command_issue::types::MonotonicFn;
use core_api::config::DEFAULT_LOG_LEVEL;
use core_api::error::StartupError;
use core_api::logging::reloadable_dispatch;
use core_api::server::{listening_address, new_listener, run_loaded, stop_listener};
use core_api::types::{SharedListener, StartupReloadFn};
use core_config::load::{load_file, load_module};
use core_config::main_helpers::runtime_workers;
use core_config::reload::{open_engine, reload, ReloadContext, ReloadEngine};
#[cfg(unix)]
use core_config::signal::reload_on_signals;
use core_config::watch::watch_files;
use core_pg::migrate::migrate_plan;
use core_pg::scope::tenant_scope;
use oncall::silence_file::open_live_silences;
use risk_score::weights::{weights_loader, weights_state};
use std::error::Error;
use std::io::{self, stdout};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
#[cfg(unix)]
use std::time::Instant;
use tokio::runtime::Runtime;
use tracing_subscriber::fmt::writer::BoxMakeWriter;


const SHUTDOWN_GRACE_SECONDS: u64 = 5;


/// The word of a refusal, of a session's end and of the log once the platform was asked to stop.
pub const PLATFORM_STOPPING: &str = "platform_stopping";


/// The terminals were stopped because the server ended by itself.
pub const SERVER_ENDED: &str = "server_ended";


const RELOAD_DEBOUNCE: Duration = Duration::from_millis(500);


const STARTUP_REQUEST: &str = "startup";


const USAGE: &str = "usage: ostyr-platform <module.yaml>";


/// More `log` targets never forwarded: tungstenite and tokio-tungstenite print the frames of a terminal at debug.
pub const FRAME_LOG_TARGETS: [&str; 2] = ["tungstenite", "tokio_tungstenite"];


/// The one bridge from `log` to `tracing`, installed once per process.
pub fn start_log_bridge() -> Result<(), log::SetLoggerError> {
    let quiet = tracing_log::LogTracer::builder().ignore_all(FRAME_LOG_TARGETS);
    quiet.ignore_crate(LOG_IGNORED_CRATE).init()
}


/// Registers SIGINT and SIGTERM at once, so a signal sent after the call is never lost; the wait resolves on the first, and a later one changes nothing.
#[cfg(unix)]
pub fn stop_signals() -> io::Result<InterruptWait> {
    use tokio::signal::unix::{signal, SignalKind};
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    Ok(Box::pin(async move {
        tokio::select! {
            _ = interrupt.recv() => Ok(()),
            _ = terminate.recv() => Ok(()),
        }
    }))
}


/// SIGTERM has no counterpart outside unix: the interrupt alone ends the wait.
#[cfg(not(unix))]
pub fn stop_signals() -> io::Result<InterruptWait> {
    Ok(Box::pin(tokio::signal::ctrl_c()))
}


/// The terminals are told before the listener: no session starts between the two.
pub async fn stop_on(listener: SharedListener, wait: InterruptWait, terminals: Option<ShellOpenRuntime>) {
    match wait.await {
        Ok(()) => {
            stop_terminals(terminals.as_ref(), PLATFORM_STOPPING);
            stop_listener(&listener, Some(Duration::from_secs(SHUTDOWN_GRACE_SECONDS)));
        }
        Err(error) => tracing::error!(%error, "cannot listen for the interrupt signal"),
    }
}


/// Serves, then ends the terminals whatever the result is, and gives that result once they are drained.
pub async fn serve_to_the_end(serving: ServingFuture<'_>, terminals: Option<&ShellOpenRuntime>) -> Result<(), StartupError> {
    let served = serving.await;
    stop_terminals(terminals, SERVER_ENDED);
    drain_terminals(terminals).await;
    served
}


/// Logs the bound address once the server listens, so a caller that asked for port 0 can find it.
pub async fn announce(listener: SharedListener) {
    let address = listening_address(&listener).await;
    address.iter().for_each(|bound| {
        let text = bound.to_string();
        tracing::info!(address = text, "serving");
    });
}


/// Watches the files and reloads on `SIGHUP`; drop the result to stop both.
#[cfg(unix)]
pub fn keep_live_all<Config: Send + Sync + 'static>(engine: &Arc<ReloadEngine<Config>>, files: &[PathBuf]) -> Result<impl Sized, Box<dyn Error>> {
    let watch = watch_files(Arc::clone(engine), files, RELOAD_DEBOUNCE)?;
    let signals = reload_on_signals(Arc::clone(engine), &[signal_hook::consts::SIGHUP])?;
    Ok((watch, signals))
}


/// Watches the files and reloads on change; drop the result to stop.
#[cfg(not(unix))]
pub fn keep_live_all<Config: Send + Sync + 'static>(engine: &Arc<ReloadEngine<Config>>, files: &[PathBuf]) -> Result<impl Sized, Box<dyn Error>> {
    Ok(watch_files(Arc::clone(engine), files, RELOAD_DEBOUNCE)?)
}


/// The watch of an optional sensitive pair: the module file, the keys file and its own seed file.
#[cfg(unix)]
pub fn keep_role_live(role: Option<&crate::commands::RolePair>, module_file: &str, keys: &Path) -> Result<Option<impl Sized>, Box<dyn Error>> {
    role.map(|held| keep_live_all(&held.engine, &[PathBuf::from(module_file), keys.to_path_buf(), held.seed.clone()]))
        .transpose()
}


/// The watch of the approval gate's two files: its policy and the agent map.
#[cfg(unix)]
pub fn keep_approval_live(gate: Option<&crate::command_approval::ApprovalRuntime>) -> Result<Option<impl Sized>, Box<dyn Error>> {
    gate.map(|held| Ok::<_, Box<dyn Error>>((keep_live(&held.policy, &held.policy_file)?, keep_live(&held.agents, &held.agent_file)?)))
        .transpose()
}


pub fn keep_live<Config: Send + Sync + 'static>(engine: &Arc<ReloadEngine<Config>>, file: &Path) -> Result<impl Sized, Box<dyn Error>> {
    keep_live_all(engine, &[file.to_path_buf()])
}


/// The runtime of the service, built by `build` with the available parallelism; a refused worker is a named error.
pub fn runtime_with(build: RuntimeFn) -> Result<Runtime, RuntimeError> {
    build(runtime_workers()).map_err(RuntimeError::Refused)
}


/// The whole service on a runtime built by `build`.
pub fn serve_with(arguments: &[String], build: RuntimeFn) -> Result<(), Box<dyn Error>> {
    runtime_with(build)?.block_on(run(arguments))
}


pub async fn run(arguments: &[String]) -> Result<(), Box<dyn Error>> {
    run_on(arguments, new_listener()).await
}


/// The service on a listener the caller holds, so a driver that links the platform in process can reach its state.
pub async fn run_on(arguments: &[String], listener: SharedListener) -> Result<(), Box<dyn Error>> {
    let stopped = stop_signals()?;
    let module_file = arguments.first().ok_or(USAGE)?;
    let loaded = load_module(Path::new(module_file))?;
    let modules = modules_of(&loaded.settings)?;
    let weights_file = weights_file_of(&loaded.settings, &modules)?;
    let traces_files = traces_files_of(&loaded.settings, &modules)?;
    let metrics_otlp_files = metrics_otlp_files_of(&loaded.settings, &modules)?;
    let phishing_files = phishing_files_of(&loaded.settings, &modules)?;
    require_tls(&loaded.settings, &modules)?;
    let commands_files = commands_files_of(&loaded.settings, &modules)?;
    let desktop_files = remote_desktop_files_of(&loaded.settings, &modules)?;
    let deployments_files = deployments_files_of(&loaded.settings, &modules)?;
    let shell_files = shell_open_files_of(&loaded.settings, &modules)?;
    let events_file = events_file_of(&loaded.settings, &modules)?;
    let metrics_file = metrics_file_of(&loaded.settings, &modules)?;
    let software_files = software_files_of(&loaded.settings, &modules)?;
    let intel_files = intel_files_of(&loaded.settings, &modules)?;
    let cost_files = cost_files_of(&loaded.settings, &modules)?;
    let page = page_file_of(&loaded.settings, &modules)?
        .map(|file| load_page_services(&file))
        .transpose()?
        .map(|services| check_page_tenant(services, loaded.tenant.as_deref().unwrap_or(DEFAULT_TENANT)))
        .transpose()?;
    let (dispatch, log) = reloadable_dispatch(BoxMakeWriter::new(stdout), DEFAULT_LOG_LEVEL);
    tracing::dispatcher::set_global_default(dispatch)?;
    start_log_bridge()?;
    let (opened, pg_file) = open_pg_engine_from(Path::new(module_file), &loaded, listener.clone(), ACTOR)?;
    let engine = Arc::new(opened);
    let _watch = watch_files(Arc::clone(&engine), &[PathBuf::from(module_file), pg_file], RELOAD_DEBOUNCE)?;
    #[cfg(unix)]
    let _signals = reload_on_signals(Arc::clone(&engine), &[signal_hook::consts::SIGHUP])?;
    let weights = match &weights_file {
        Some(file) => {
            let context = ReloadContext {
                actor_id: ACTOR.to_owned(),
                tenant: loaded.tenant.clone().unwrap_or_else(|| DEFAULT_TENANT.to_owned()),
                module: loaded.name.clone(),
                target: file.display().to_string(),
                origin: STARTUP_REQUEST.to_owned(),
            };
            Some(Arc::new(open_engine(
                weights_loader(file.clone()),
                weights_state,
                Vec::new(),
                module_audit(listener.clone()),
                context,
            )?))
        }
        None => None,
    };
    let _weights_watch = match (&weights, &weights_file) {
        (Some(weights_engine), Some(file)) => Some(watch_files(Arc::clone(weights_engine), std::slice::from_ref(file), RELOAD_DEBOUNCE)?),
        _ => None,
    };
    #[cfg(unix)]
    let _weights_signals = match &weights {
        Some(weights_engine) => Some(reload_on_signals(Arc::clone(weights_engine), &[signal_hook::consts::SIGHUP])?),
        None => None,
    };
    let tenant = loaded.tenant.clone().unwrap_or_else(|| DEFAULT_TENANT.to_owned());
    let (silence_engine, _silence_live) = match silences_file_of(&loaded.settings, &modules) {
        Some(file) => {
            let context = ReloadContext {
                actor_id: ACTOR.to_owned(),
                tenant: tenant.clone(),
                module: loaded.name.clone(),
                target: file.display().to_string(),
                origin: STARTUP_REQUEST.to_owned(),
            };
            let (first_silences, watched) = open_live_silences(&file, &tenant, module_audit(listener.clone()), context)?;
            let opened_silences = Arc::new(first_silences);
            let live_silences = keep_live_all(&opened_silences, &watched)?;
            (Some(opened_silences), Some(live_silences))
        }
        None => (None, None),
    };
    let traces = traces_files
        .as_ref()
        .map(|files| open_traces(files, &tenant, &loaded.name, &listener))
        .transpose()?;
    let _traces_live = match (&traces, &traces_files) {
        (Some(runtime), Some(files)) => Some((
            keep_live(&runtime.settings, &files.settings)?,
            keep_live(&runtime.sampling, &files.sampling)?,
            keep_live(&runtime.senders, &files.senders)?,
        )),
        _ => None,
    };
    let metrics_otlp = metrics_otlp_files
        .as_ref()
        .map(|files| open_metrics_otlp(files, &tenant, &loaded.name, &listener, append_record))
        .transpose()?;
    let _metrics_otlp_live = match (&metrics_otlp, &metrics_otlp_files) {
        (Some(runtime), Some(files)) => Some((
            keep_live(&runtime.settings, &files.settings)?,
            keep_live(&runtime.senders, &files.senders)?,
        )),
        _ => None,
    };
    let events = events_file
        .as_ref()
        .map(|file| open_events(file, &tenant, &loaded.name, &listener))
        .transpose()?;
    let _events_live = match (&events, &events_file) {
        (Some(runtime), Some(file)) => Some(keep_live(&runtime.settings, file)?),
        _ => None,
    };
    let metrics = metrics_file
        .as_ref()
        .map(|file| open_metrics(file, &tenant, &loaded.name, &listener))
        .transpose()?;
    let _metrics_live = match (&metrics, &metrics_file) {
        (Some(runtime), Some(file)) => Some(keep_live(&runtime.settings, file)?),
        _ => None,
    };
    let software = software_files.map(|files| open_software(files, &tenant));
    let intel = intel_files
        .as_ref()
        .map(|files| open_intel(files, &tenant, load_file, load_file))
        .transpose()?;
    let cost = cost_files
        .as_ref()
        .map(|files| open_cost(files, &tenant, load_file, load_file))
        .transpose()?;
    let commands = commands_files
        .as_ref()
        .map(|files| open_commands(files, Path::new(module_file), &tenant, &loaded.name, &listener))
        .transpose()?;
    #[cfg(unix)]
    let _commands_live = match (&commands, &commands_files) {
        (Some(runtime), Some(files)) => Some((
            keep_live(&runtime.keys, &files.keys)?,
            keep_live(&runtime.publisher.settings, &files.nats)?,
            keep_live_all(&runtime.pair, &[PathBuf::from(module_file), files.keys.clone(), files.seed.clone()])?,
            keep_role_live(runtime.release.as_ref(), module_file, &files.keys)?,
            keep_role_live(runtime.policy.as_ref(), module_file, &files.keys)?,
            keep_role_live(runtime.shell.as_ref(), module_file, &files.keys)?,
            keep_role_live(runtime.deploy.as_ref(), module_file, &files.keys)?,
            keep_role_live(runtime.av_scan.as_ref(), module_file, &files.keys)?,
            keep_approval_live(runtime.approval.as_ref())?,
        )),
        _ => None,
    };
    #[cfg(unix)]
    let remote_desktop = desktop_files
        .as_ref()
        .zip(commands.as_ref())
        .map(|(files, issuer)| open_remote_desktop(files, issuer, &tenant, &loaded.name, &listener))
        .transpose()?;
    #[cfg(unix)]
    let _desktop_live = match (&remote_desktop, &desktop_files) {
        (Some(runtime), Some(files)) => Some((
            keep_live(&runtime.peers, &files.peers)?,
            keep_live(&runtime.policy, &files.policy)?,
            keep_live(&runtime.agents, &files.agents)?,
            keep_live(&runtime.claims.revocation_engine, &files.claims.revocations)?,
        )),
        _ => None,
    };
    #[cfg(unix)]
    let shell_open = shell_files
        .as_ref()
        .zip(commands.as_ref())
        .map(|(files, issuer)| open_shell_open(files, issuer, &tenant, &loaded.name, &listener))
        .transpose()?;
    #[cfg(unix)]
    let _shell_live = match (&shell_open, &shell_files) {
        (Some(runtime), Some(files)) => Some((
            keep_live(&runtime.agents, &files.agents)?,
            keep_live(&runtime.policy, &files.policy)?,
            keep_live(&runtime.claims.revocation_engine, &files.claims.revocations)?,
        )),
        _ => None,
    };
    #[cfg(unix)]
    let deployments = deployments_files
        .as_ref()
        .zip(commands.as_ref())
        .map(|(files, issuer)| open_deployments(files, issuer, &tenant, &loaded.name, &listener));
    #[cfg(unix)]
    let _deployments_live = match (&deployments, &deployments_files) {
        (Some(runtime), Some(files)) => Some(keep_live(&runtime.file, &files.deployments)?),
        _ => None,
    };
    #[cfg(windows)]
    let deployments = deployments_files.as_ref().map(|_files| DeploymentsRuntime);
    #[cfg(windows)]
    let shell_open = shell_files.as_ref().map(|_files| ShellOpenRuntime);
    #[cfg(windows)]
    let remote_desktop = desktop_files.as_ref().map(|_files| DesktopRuntime);
    #[cfg(unix)]
    let phishing = match &phishing_files {
        Some(files) => Some(open_phishing_module(files, &tenant, &loaded.name, &listener, phishing_isolation()?)?),
        None => None,
    };
    #[cfg(unix)]
    let _phishing_live = match (&phishing, &phishing_files) {
        (Some(runtime), Some(files)) => Some((
            keep_live(&runtime.settings, &files.settings)?,
            keep_live(&runtime.senders, &files.senders)?,
        )),
        _ => None,
    };
    #[cfg(windows)]
    let phishing = phishing_files.as_ref().map(|_files| crate::phishing_unsupported::PhishingRuntime);
    let held = lease(&engine, &start_permits()).await?;
    for (namespace, applied) in migrate_plan(&held.client, &migration_plan(&modules), held.deadline).await? {
        tracing::info!(namespace, applied = applied.len(), "migrations checked");
    }
    if modules.contains(&Module::Cmdb) {
        report_legacy_macs(&held.client, held.deadline, &tenant_scope(&tenant)?).await;
    }
    drop(held);
    let semaphores = module_semaphores(&modules);
    #[cfg(unix)]
    let _claims = remote_desktop
        .as_ref()
        .zip(
            semaphores
                .iter()
                .find_map(|(module, cap_permits)| (*module == Module::RemoteDesktop).then_some(cap_permits)),
        )
        .map(|(runtime, permits)| start_claims_when_open(runtime, &engine, permits, listener.clone()));
    #[cfg(unix)]
    let _shell_claims = shell_open
        .as_ref()
        .zip(
            semaphores
                .iter()
                .find_map(|(module, cap_permits)| (*module == Module::RemoteShell).then_some(cap_permits)),
        )
        .map(|(runtime, permits)| start_shell_claims_when_open(runtime, &engine, permits, listener.clone()));
    #[cfg(unix)]
    let sweeps_scope = tenant_scope(&tenant)?;
    #[cfg(unix)]
    let started_sweeps = shell_open
        .as_ref()
        .map(|runtime| start_sweeps_when_open(runtime, &engine, &semaphores, sweeps_scope, listener.clone()));
    #[cfg(unix)]
    let _sweeps = started_sweeps.transpose()?;
    #[cfg(unix)]
    let _confirm = start_confirm_when_open(
        commands.as_ref(),
        events.as_ref(),
        &engine,
        &semaphores,
        &tenant,
        &(Arc::new(Instant::now) as Arc<MonotonicFn>),
        listener.clone(),
    )?;
    let (router, access, documents) = module_parts(
        &modules,
        &engine,
        &semaphores,
        Runtimes {
            weights: weights.as_ref(),
            page: page.as_ref(),
            traces: traces.as_ref(),
            commands: commands.as_ref(),
            events: events.as_ref(),
            events_permits: None,
            metrics_otlp: metrics_otlp.as_ref(),
            metrics: metrics.as_ref(),
            software: software.as_ref(),
            intel: intel.as_ref(),
            cost: cost.as_ref(),
            phishing: phishing.as_ref(),
            remote_desktop: remote_desktop.as_ref(),
            deployments: deployments.as_ref(),
            shell_open: shell_open.as_ref(),
            silences: silence_engine.as_ref(),
            clock: None,
        },
    )?;
    tokio::spawn(stop_on(listener.clone(), stopped, shell_open.clone()));
    tokio::spawn(announce(listener.clone()));
    let mut startup_reloads = api_startup_reloads(Arc::clone(&engine));
    if let Some(weights_engine) = weights {
        startup_reloads.push(Box::new(move || reload(&weights_engine)) as StartupReloadFn);
    }
    if let Some(held_silences) = &silence_engine {
        let startup_engine = Arc::clone(held_silences);
        startup_reloads.push(Box::new(move || reload(&startup_engine)) as StartupReloadFn);
    }
    if let Some(runtime) = &traces {
        startup_reloads.push(senders_startup(listener.clone(), Arc::clone(&runtime.senders)));
    }
    if let Some(runtime) = &metrics_otlp {
        startup_reloads.push(senders_startup(listener.clone(), Arc::clone(&runtime.senders)));
    }
    #[cfg(unix)]
    if let Some(runtime) = &phishing {
        startup_reloads.push(phishing_startup(listener.clone(), runtime.clone()));
    }
    #[cfg(unix)]
    if let Some(runtime) = &deployments {
        startup_reloads.push(deployments_startup(runtime));
    }
    let pinned = start_only_keys(Selected {
        page_selected: page.is_some(),
        traces_selected: traces.is_some() || metrics_otlp.is_some() || phishing.is_some(),
        commands_selected: commands.is_some(),
        silences_selected: silence_engine.is_some(),
        events_selected: events.is_some(),
        metrics_selected: metrics.is_some(),
        software_selected: software.is_some(),
        intel_selected: intel.is_some(),
        cost_selected: cost.is_some(),
        remote_desktop_selected: remote_desktop.is_some(),
        deployments_selected: deployments.is_some(),
    });
    let serving = run_loaded(
        Path::new(module_file),
        loaded,
        (router, access, documents),
        &pinned,
        listener,
        Some(log),
        startup_reloads,
    );
    Ok(serve_to_the_end(Box::pin(serving), shell_open.as_ref()).await?)
}
