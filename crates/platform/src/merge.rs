#[cfg(unix)]
use crate::agents::{agents_access, agents_document};
#[cfg(unix)]
use crate::command_approval::{SETTING_AGENT_MAP_FILE, SETTING_APPROVAL_POLICY_FILE};
#[cfg(unix)]
use crate::command_outcomes::{command_outcomes_access, command_outcomes_document, command_outcomes_mounted};
#[cfg(unix)]
use crate::commands::{
    commands_access, commands_document, commands_mounted, CommandsRuntime, MIGRATIONS as COMMANDS_MIGRATIONS,
    MIGRATION_NAMESPACE as COMMANDS_NAMESPACE, SETTING_AV_SCAN_SEED_FILE, SETTING_KEYS_FILE, SETTING_NATS_FILE, SETTING_POLICIES_DIR,
    SETTING_POLICY_SEED_FILE, SETTING_RELEASE_SEED_FILE,
};
#[cfg(windows)]
use crate::commands_unsupported::{
    agents_access, agents_document, command_outcomes_access, command_outcomes_document, command_outcomes_mounted, commands_access, commands_document,
    commands_mounted, software_list_access, software_list_document, CommandsRuntime, MIGRATIONS as COMMANDS_MIGRATIONS,
    MIGRATION_NAMESPACE as COMMANDS_NAMESPACE, SETTING_AGENT_MAP_FILE, SETTING_APPROVAL_POLICY_FILE, SETTING_AV_SCAN_SEED_FILE, SETTING_KEYS_FILE,
    SETTING_NATS_FILE, SETTING_POLICIES_DIR, SETTING_POLICY_SEED_FILE, SETTING_RELEASE_SEED_FILE,
};
use crate::cost::{cost_mounted, CostRuntime, SETTING_COST_LOADER_FILE, SETTING_COST_READER_FILE};
use crate::database_health::{database_health, database_health_access, database_health_document, database_health_router, pg_probe};
#[cfg(unix)]
use crate::deployments::{
    deployments_access, deployments_document, deployments_mounted, DeploymentsRuntime, SETTING_DEPLOYMENTS_FILE, SETTING_DEPLOY_SEED_FILE,
};
#[cfg(unix)]
use crate::deployments_store::{MIGRATIONS as DEPLOYMENTS_MIGRATIONS, MIGRATION_NAMESPACE as DEPLOYMENTS_NAMESPACE};
#[cfg(windows)]
use crate::deployments_unsupported::{
    deployments_access, deployments_document, deployments_mounted, DeploymentsRuntime, MIGRATIONS as DEPLOYMENTS_MIGRATIONS,
    MIGRATION_NAMESPACE as DEPLOYMENTS_NAMESPACE, SETTING_DEPLOYMENTS_FILE, SETTING_DEPLOY_SEED_FILE,
};
use crate::error::PlatformError;
use crate::events::{events_mounted, EventsRuntime, SETTING_EVENTS_SETTINGS};
use crate::intel::{intel_mounted, IntelRuntime, SETTING_INTEL_LOADER_FEEDS_FILE, SETTING_INTEL_READER_FILE};
use crate::metrics::{metrics_access, metrics_document, metrics_mounted, MetricsRuntime, SETTING_METRICS_FETCH_SETTINGS};
use crate::metrics_otlp::{metrics_otlp_access, metrics_otlp_document, metrics_otlp_router, MetricsOtlpRuntime, SETTING_METRICS_OTLP_SETTINGS};
use crate::model::Module;
use crate::permits::{counted, permits_of};
#[cfg(unix)]
use crate::phishing::{
    phishing_access, phishing_document, phishing_mounted, PhishingRuntime, MIGRATIONS as PHISHING_MIGRATIONS,
    MIGRATION_NAMESPACE as PHISHING_NAMESPACE, SETTING_PHISHING_SETTINGS,
};
#[cfg(windows)]
use crate::phishing_unsupported::{
    phishing_access, phishing_document, phishing_mounted, PhishingRuntime, MIGRATIONS as PHISHING_MIGRATIONS,
    MIGRATION_NAMESPACE as PHISHING_NAMESPACE, SETTING_PHISHING_SETTINGS,
};
#[cfg(unix)]
use crate::remote_desktop::{
    remote_desktop_access, remote_desktop_document, remote_desktop_mounted, DesktopRuntime, SETTING_AGENTS_FILE, SETTING_DESKTOP_KEY_ID,
    SETTING_DESKTOP_SEED_FILE, SETTING_PEER_MAP_FILE, SETTING_POLICY_FILE,
};
#[cfg(windows)]
use crate::remote_desktop_unsupported::{
    remote_desktop_access, remote_desktop_document, remote_desktop_mounted, DesktopRuntime, MIGRATIONS as DESKTOP_MIGRATIONS,
    MIGRATION_NAMESPACE as DESKTOP_NAMESPACE, SETTING_AGENTS_FILE, SETTING_DESKTOP_KEY_ID, SETTING_DESKTOP_SEED_FILE, SETTING_PEER_MAP_FILE,
    SETTING_POLICY_FILE,
};
#[cfg(unix)]
use crate::shell_open::{shell_open_access, shell_open_document, shell_open_mounted, ShellOpenRuntime};
#[cfg(windows)]
use crate::shell_open_unsupported::{shell_open_access, shell_open_document, shell_open_mounted, ShellOpenRuntime};
use crate::sla::sla_mounted;
use crate::software::{read_default, software_mounted, SoftwareRuntime, SETTING_ASSIGNMENT_FILE, SETTING_CATALOGUE_FILE, SETTING_INVENTORY_DIR};
#[cfg(unix)]
use crate::software_list::{software_list_access, software_list_document};
use crate::traces::{
    traces_access, traces_document, traces_router, TracesRuntime, SETTING_SENDERS_FILE, SETTING_TRACES_SAMPLING, SETTING_TRACES_SETTINGS,
};
use crate::types::{MigrationPlan, PageLoader, Parts, Permits};
use alerts::settings::SETTING_PG;
use alerts::store::{MIGRATIONS as ALERT_MIGRATIONS, MIGRATION_NAMESPACE as ALERT_NAMESPACE};
use attack_paths::store::{MIGRATIONS as ATTACK_MIGRATIONS, MIGRATION_NAMESPACE as ATTACK_NAMESPACE};
use axum::Router;
use backup_monitor::read::{MIGRATIONS as BACKUP_MIGRATIONS, MIGRATION_NAMESPACE as BACKUP_NAMESPACE};
use cases::store::{MIGRATIONS as CASE_MIGRATIONS, MIGRATION_NAMESPACE as CASE_NAMESPACE};
use cert_inventory::store::{MIGRATIONS as CERT_MIGRATIONS, MIGRATION_NAMESPACE as CERT_NAMESPACE};
use cloud_posture::store::{MIGRATIONS as POSTURE_MIGRATIONS, MIGRATION_NAMESPACE as POSTURE_NAMESPACE};
use cmdb::store::{MIGRATIONS as CMDB_MIGRATIONS, MIGRATION_NAMESPACE as CMDB_NAMESPACE};
use compliance::store::{MIGRATIONS as COMPLIANCE_MIGRATIONS, MIGRATION_NAMESPACE as COMPLIANCE_NAMESPACE};
use core_api::config::{SETTING_TLS_CERTIFICATE, SETTING_TLS_KEY};
use core_api::reload::TENANT_START_ONLY;
use core_api::routes::core_access;
use core_api::types::{AccessTable, SharedState};
use core_config::error::ConfigError;
use core_config::reload::ReloadEngine;
use core_config::types::SettingsMap;
use core_pg::migrate::Migration;
use core_pg::settings::PgSettings;
use dhcp_kea::cursor::{MIGRATIONS as DHCP_MIGRATIONS, MIGRATION_NAMESPACE as DHCP_NAMESPACE};
use grc::store::{MIGRATIONS as GRC_MIGRATIONS, MIGRATION_NAMESPACE as GRC_NAMESPACE};
use hunt_packs::store::{MIGRATIONS as HUNT_MIGRATIONS, MIGRATION_NAMESPACE as HUNT_NAMESPACE};
use oncall::api_model::OncallBackend;
use oncall::backend::with_silences;
use oncall::model::SilenceSnapshot;
use oncall::store::{MIGRATIONS as ONCALL_MIGRATIONS, MIGRATION_NAMESPACE as ONCALL_NAMESPACE};
use oncall::types::NowFn;
#[cfg(unix)]
use remote_desktop::register::{MIGRATIONS as DESKTOP_MIGRATIONS, MIGRATION_NAMESPACE as DESKTOP_NAMESPACE};
use remote_shell::store::{MIGRATIONS as RSHELL_MIGRATIONS, MIGRATION_NAMESPACE as RSHELL_NAMESPACE};
use response_playbooks::runs::{MIGRATIONS as PLAYBOOK_MIGRATIONS, MIGRATION_NAMESPACE as PLAYBOOK_NAMESPACE};
use risk_score::api::{risk_access, risk_document, risk_router};
use risk_score::backend::{pg_backend as risk_backend, system_clock};
use risk_score::cache::risk_state;
use risk_score::model::Weights;
use status_page::api_model::PageServices;
use status_page::config::load_config;
use status_page::error::StatusPageError;
use status_page::model::DEFAULT_LIMITS;
use status_page::publish::declared_services;
use status_page::store::{MIGRATIONS as STATUS_MIGRATIONS, MIGRATION_NAMESPACE as STATUS_NAMESPACE};
use std::iter::once;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::Semaphore;
use utoipa::openapi::OpenApi as OpenApiDocument;
use vuln_match::store::{MIGRATIONS as VULN_MIGRATIONS, MIGRATION_NAMESPACE as VULN_NAMESPACE};


pub const SETTING_MODULES: &str = "modules";


pub const SETTING_WEIGHTS_FILE: &str = "risk.weights_file";


pub const SETTING_PAGE_FILE: &str = "status.page_file";


/// Optional: the index of the per-tenant silence files, live-reloaded; without it the silence list answers 503.
pub const SETTING_SILENCES_FILE: &str = "oncall.silences_file";


pub const SETTING_AGENT_CA_FILE: &str = "remote_desktop.agent_ca_file";


pub const SETTING_REVOCATION_FILE: &str = "remote_desktop.revocation_file";


pub const SETTING_RELAY_SEED_FILE: &str = "remote_desktop.relay_seed_file";


pub const SETTING_RELAY_KEY_ID: &str = "remote_desktop.relay_key_id";


pub const SETTING_RELAY_KEYS_FILE: &str = "remote_desktop.relay_keys_file";


pub const SETTING_MAX_CLAIMS: &str = "remote_desktop.max_claims_in_flight";


pub const BASE_START_ONLY: [&str; 47] = [
    SETTING_PG,
    SETTING_MODULES,
    SETTING_WEIGHTS_FILE,
    SETTING_PAGE_FILE,
    SETTING_SILENCES_FILE,
    SETTING_TRACES_SETTINGS,
    SETTING_TRACES_SAMPLING,
    SETTING_SENDERS_FILE,
    SETTING_NATS_FILE,
    SETTING_KEYS_FILE,
    SETTING_RELEASE_SEED_FILE,
    SETTING_POLICY_SEED_FILE,
    SETTING_POLICIES_DIR,
    SETTING_APPROVAL_POLICY_FILE,
    SETTING_AGENT_MAP_FILE,
    SETTING_EVENTS_SETTINGS,
    SETTING_METRICS_OTLP_SETTINGS,
    SETTING_METRICS_FETCH_SETTINGS,
    SETTING_CATALOGUE_FILE,
    SETTING_ASSIGNMENT_FILE,
    SETTING_INVENTORY_DIR,
    SETTING_INTEL_READER_FILE,
    SETTING_INTEL_LOADER_FEEDS_FILE,
    SETTING_COST_READER_FILE,
    SETTING_COST_LOADER_FILE,
    SETTING_PHISHING_SETTINGS,
    SETTING_PEER_MAP_FILE,
    SETTING_POLICY_FILE,
    SETTING_AGENTS_FILE,
    SETTING_DESKTOP_SEED_FILE,
    SETTING_DESKTOP_KEY_ID,
    SETTING_AGENT_CA_FILE,
    SETTING_REVOCATION_FILE,
    SETTING_RELAY_SEED_FILE,
    SETTING_RELAY_KEY_ID,
    SETTING_RELAY_KEYS_FILE,
    SETTING_MAX_CLAIMS,
    SETTING_SHELL_SEED_FILE,
    SETTING_SHELL_KEY_ID,
    SETTING_SHELL_AGENTS_FILE,
    SETTING_SHELL_POLICY_FILE,
    SETTING_SHELL_AGENT_CA_FILE,
    SETTING_SHELL_REVOCATION_FILE,
    SETTING_SHELL_RECORDINGS_DIR,
    SETTING_DEPLOYMENTS_FILE,
    SETTING_DEPLOY_SEED_FILE,
    SETTING_AV_SCAN_SEED_FILE,
];


/// The TLS settings, start-only while `traces` is served: a live edit cannot take the transport away from a token.
pub const TLS_START_ONLY: [&str; 2] = [SETTING_TLS_CERTIFICATE, SETTING_TLS_KEY];


/// Which modules are served, for the start-only entries.
#[derive(Clone, Copy, Debug, Default)]
pub struct Selected {
    pub page_selected: bool,
    pub traces_selected: bool,
    pub commands_selected: bool,
    pub silences_selected: bool,
    pub events_selected: bool,
    pub metrics_selected: bool,
    pub software_selected: bool,
    pub intel_selected: bool,
    pub cost_selected: bool,
    pub remote_desktop_selected: bool,
    pub deployments_selected: bool,
}


/// The start-only entries: the settings read at start, the file `tenant` while the status page, traces, commands or the silence files are served (the page tenant was checked against it, and the traces reload engines audit under the start tenant), and the TLS settings while traces are served.
pub fn start_only_keys(selected: Selected) -> Vec<&'static str> {
    BASE_START_ONLY
        .iter()
        .copied()
        .chain(
            (selected.page_selected
                || selected.traces_selected
                || selected.commands_selected
                || selected.silences_selected
                || selected.events_selected
                || selected.metrics_selected
                || selected.software_selected
                || selected.intel_selected
                || selected.cost_selected
                || selected.remote_desktop_selected
                || selected.deployments_selected)
                .then_some(TENANT_START_ONLY),
        )
        .chain(selected.traces_selected.then_some(TLS_START_ONLY).into_iter().flatten())
        .collect()
}


pub const SETTING_SHELL_SEED_FILE: &str = "commands.shell_seed_file";


pub const SETTING_SHELL_KEY_ID: &str = "commands.shell_key_id";


pub const SETTING_SHELL_AGENTS_FILE: &str = "remote_shell.agents_file";


pub const SETTING_SHELL_POLICY_FILE: &str = "remote_shell.policy_file";


pub const SETTING_SHELL_AGENT_CA_FILE: &str = "remote_shell.agent_ca_file";


pub const SETTING_SHELL_REVOCATION_FILE: &str = "remote_shell.revocation_file";


/// Start-only: the directory of the terminal recordings, 0700 and owned by the service; opened once, required with the shell signing pair.
pub const SETTING_SHELL_RECORDINGS_DIR: &str = "remote_shell.recordings_dir";


pub const MAX_MODULES_CHARS: usize = 512;


pub const ACTOR: &str = "platform";


const ALERT_PLAN: &[Migration] = &ALERT_MIGRATIONS;


const CASE_PLAN: &[Migration] = &CASE_MIGRATIONS;


const CMDB_PLAN: &[Migration] = &CMDB_MIGRATIONS;


const HUNT_PLAN: &[Migration] = &HUNT_MIGRATIONS;


const CERT_PLAN: &[Migration] = &CERT_MIGRATIONS;


const ONCALL_PLAN: &[Migration] = &ONCALL_MIGRATIONS;


const DHCP_PLAN: &[Migration] = &DHCP_MIGRATIONS;


const COMPLIANCE_PLAN: &[Migration] = &COMPLIANCE_MIGRATIONS;


const VULN_PLAN: &[Migration] = &VULN_MIGRATIONS;


const RSHELL_PLAN: &[Migration] = &RSHELL_MIGRATIONS;


const POSTURE_PLAN: &[Migration] = &POSTURE_MIGRATIONS;


const STATUS_PLAN: &[Migration] = &STATUS_MIGRATIONS;


const GRC_PLAN: &[Migration] = &GRC_MIGRATIONS;


const ATTACK_PLAN: &[Migration] = &ATTACK_MIGRATIONS;


const PLAYBOOK_PLAN: &[Migration] = &PLAYBOOK_MIGRATIONS;


const BACKUP_PLAN: &[Migration] = &BACKUP_MIGRATIONS;


const COMMANDS_PLAN: &[Migration] = &COMMANDS_MIGRATIONS;


const PHISHING_PLAN: &[Migration] = &PHISHING_MIGRATIONS;


const DESKTOP_PLAN: &[Migration] = &DESKTOP_MIGRATIONS;


const DEPLOYMENTS_PLAN: &[Migration] = &DEPLOYMENTS_MIGRATIONS;


pub fn module_of(name: &str) -> Option<Module> {
    match name {
        "alerts" => Some(Module::Alerts),
        "cases" => Some(Module::Cases),
        "cmdb" => Some(Module::Cmdb),
        "risk" => Some(Module::Risk),
        "hunts" => Some(Module::Hunts),
        "certificates" => Some(Module::Certificates),
        "oncall" => Some(Module::Oncall),
        "dhcp" => Some(Module::Dhcp),
        "compliance" => Some(Module::Compliance),
        "vulnerabilities" => Some(Module::Vulnerabilities),
        "remote_shell" => Some(Module::RemoteShell),
        "posture" => Some(Module::Posture),
        "status" => Some(Module::Status),
        "grc" => Some(Module::Grc),
        "attack_paths" => Some(Module::AttackPaths),
        "playbooks" => Some(Module::Playbooks),
        "backups" => Some(Module::Backups),
        "traces" => Some(Module::Traces),
        "commands" => Some(Module::Commands),
        "events" => Some(Module::Events),
        "metrics_otlp" => Some(Module::MetricsOtlp),
        "metrics" => Some(Module::Metrics),
        "software" => Some(Module::Software),
        "sla" => Some(Module::Sla),
        "intel" => Some(Module::Intel),
        "cost" => Some(Module::Cost),
        "phishing" => Some(Module::Phishing),
        "remote_desktop" => Some(Module::RemoteDesktop),
        "deployments" => Some(Module::Deployments),
        _ => None,
    }
}


/// Strict comma separated list; an error names the entry index, never the text.
pub fn parse_modules(text: &str) -> Result<Vec<Module>, PlatformError> {
    if text.chars().nth(MAX_MODULES_CHARS).is_some() {
        Err(PlatformError::ModulesTooLong { limit: MAX_MODULES_CHARS })
    } else if text.trim().is_empty() {
        Err(PlatformError::EmptyModules)
    } else {
        text.split(',').enumerate().try_fold(Vec::new(), |mut found, (index, entry)| {
            let module = module_of(entry.trim()).ok_or(PlatformError::UnknownModule { index })?;
            if found.contains(&module) {
                Err(PlatformError::DuplicateModule { index })
            } else {
                found.push(module);
                Ok(found)
            }
        })
    }
}


pub fn modules_of(settings: &SettingsMap) -> Result<Vec<Module>, PlatformError> {
    parse_modules(settings.get(SETTING_MODULES).ok_or(PlatformError::MissingModules)?)
}


/// Union of the module tables; a key present twice, or equal to a core key, is refused.
pub fn merge_access(tables: Vec<AccessTable>) -> Result<AccessTable, PlatformError> {
    let core = core_access();
    tables.into_iter().try_fold(AccessTable::new(), |merged, table| {
        table.into_iter().try_fold(merged, |mut acc, (key, rule)| {
            if core.contains_key(&key) || acc.contains_key(&key) {
                Err(PlatformError::DuplicateRoute(key))
            } else {
                acc.insert(key, rule);
                Ok(acc)
            }
        })
    })
}


/// The weights file of the module file, required (and read) only when `risk` is selected.
pub fn weights_file_of(settings: &SettingsMap, modules: &[Module]) -> Result<Option<PathBuf>, PlatformError> {
    if modules.contains(&Module::Risk) {
        settings
            .get(SETTING_WEIGHTS_FILE)
            .map(|path| Some(PathBuf::from(path)))
            .ok_or(PlatformError::MissingWeightsFile)
    } else {
        Ok(None)
    }
}


/// The silence index of the module file, read only when `oncall` is selected and the setting is present.
pub fn silences_file_of(settings: &SettingsMap, modules: &[Module]) -> Option<PathBuf> {
    modules
        .contains(&Module::Oncall)
        .then(|| settings.get(SETTING_SILENCES_FILE).map(PathBuf::from))
        .flatten()
}


/// The page file of the module file, required (and read) only when `status` is selected.
pub fn page_file_of(settings: &SettingsMap, modules: &[Module]) -> Result<Option<PathBuf>, PlatformError> {
    if modules.contains(&Module::Status) {
        settings
            .get(SETTING_PAGE_FILE)
            .map(|path| Some(PathBuf::from(path)))
            .ok_or(PlatformError::MissingPageFile)
    } else {
        Ok(None)
    }
}


/// A refusal names the key and a fixed category, never the file text.
pub fn page_failure(error: &StatusPageError) -> PlatformError {
    match error {
        StatusPageError::Config(
            ConfigError::Io { .. } | ConfigError::TooLarge { .. } | ConfigError::NotUtf8 { .. } | ConfigError::WatchedFile { .. },
        ) => PlatformError::PageFile { reason: "cannot be read" },
        _ => PlatformError::PageFile { reason: "is invalid" },
    }
}


/// Reads the page file once through `load`; the page tenant and declared services are fixed for the life of the process.
pub fn page_services_of(file: &Path, load: PageLoader<'_>) -> Result<Arc<PageServices>, PlatformError> {
    let config = load(file).map_err(|error| page_failure(&error))?;
    Ok(Arc::new(PageServices {
        tenant: config.tenant.clone(),
        services: declared_services(&config).into_iter().collect(),
    }))
}


/// Refuses a page whose tenant is not exactly the module file tenant (byte comparison: no case folding, no trimming).
pub fn check_page_tenant(page: Arc<PageServices>, module_tenant: &str) -> Result<Arc<PageServices>, PlatformError> {
    if page.tenant == module_tenant {
        Ok(page)
    } else {
        Err(PlatformError::PageTenantMismatch)
    }
}


pub fn load_page_services(file: &Path) -> Result<Arc<PageServices>, PlatformError> {
    page_services_of(file, &|path| load_config(path, &DEFAULT_LIMITS))
}


/// The live engines and runtimes a module router may need; a module whose entry is absent is refused by name.
#[derive(Clone, Copy, Default)]
pub struct Runtimes<'a> {
    pub weights: Option<&'a Arc<ReloadEngine<Weights>>>,
    pub page: Option<&'a Arc<PageServices>>,
    pub traces: Option<&'a TracesRuntime>,
    pub commands: Option<&'a CommandsRuntime>,
    pub silences: Option<&'a Arc<ReloadEngine<SilenceSnapshot>>>,
    pub events: Option<&'a EventsRuntime>,
    /// The pool of the events module, which bounds every ClickHouse read of an outcome; `module_parts` fills it.
    pub events_permits: Option<&'a Arc<Semaphore>>,
    pub metrics_otlp: Option<&'a MetricsOtlpRuntime>,
    pub metrics: Option<&'a MetricsRuntime>,
    pub software: Option<&'a SoftwareRuntime>,
    pub intel: Option<&'a IntelRuntime>,
    pub cost: Option<&'a CostRuntime>,
    pub phishing: Option<&'a PhishingRuntime>,
    pub remote_desktop: Option<&'a DesktopRuntime>,
    pub deployments: Option<&'a DeploymentsRuntime>,
    pub shell_open: Option<&'a ShellOpenRuntime>,
    pub clock: Option<NowFn>,
}


pub fn module_router(
    module: Module,
    engine: &Arc<ReloadEngine<PgSettings>>,
    permits: &Arc<Semaphore>,
    runtimes: Runtimes<'_>,
) -> Result<Router<SharedState>, PlatformError> {
    let Runtimes {
        weights,
        page,
        traces,
        commands,
        silences,
        events,
        events_permits,
        metrics_otlp,
        metrics,
        software,
        intel,
        cost,
        phishing,
        remote_desktop,
        deployments,
        shell_open,
        clock,
    } = runtimes;
    match module {
        Module::Alerts => {
            let backend = alerts::backend::pg_backend(Arc::clone(engine), Arc::clone(permits));
            Ok(alerts::api::alerts_router(backend.clone()).merge(alert_grouping::route::alert_groups_router(backend)))
        }
        Module::Cases => Ok(cases::api::cases_router(cases::backend::pg_backend(
            Arc::clone(engine),
            Arc::clone(permits),
        ))),
        Module::Cmdb => Ok(cmdb::api::cmdb_router(cmdb::backend::pg_backend(Arc::clone(engine), Arc::clone(permits)))),
        Module::Hunts => Ok(hunt_packs::api::hunts_router(hunt_packs::backend::pg_backend(
            Arc::clone(engine),
            Arc::clone(permits),
        ))),
        Module::Certificates => Ok(cert_inventory::api::certificates_router(cert_inventory::backend::pg_backend(
            Arc::clone(engine),
            Arc::clone(permits),
        ))),
        Module::Oncall => {
            let backend = oncall::backend::pg_backend(Arc::clone(engine), Arc::clone(permits));
            let silenced = match silences {
                Some(live) => with_silences(backend, Arc::clone(live)),
                None => backend,
            };
            Ok(oncall::api::oncall_router(OncallBackend {
                clock: clock.unwrap_or(silenced.clock),
                ..silenced
            }))
        }
        Module::Dhcp => Ok(dhcp_kea::api::dhcp_router(dhcp_kea::backend::pg_backend(
            Arc::clone(engine),
            Arc::clone(permits),
        ))),
        Module::Compliance => Ok(compliance::api::compliance_router(compliance::backend::pg_backend(
            Arc::clone(engine),
            Arc::clone(permits),
        ))),
        Module::Vulnerabilities => Ok(vuln_match::api::vulnerabilities_router(vuln_match::backend::pg_backend(
            Arc::clone(engine),
            Arc::clone(permits),
        ))),
        Module::RemoteShell => Ok(
            remote_shell::api::remote_shell_router(remote_shell::backend::pg_backend(Arc::clone(engine), Arc::clone(permits)))
                .merge(remote_shell::access_api::access_router(remote_shell::backend::pg_access_backend(
                    Arc::clone(engine),
                    Arc::clone(permits),
                )))
                .merge(shell_open.map_or_else(Router::new, |held| shell_open_mounted(held, engine, permits))),
        ),
        Module::Posture => Ok(cloud_posture::api::posture_router(cloud_posture::backend::pg_backend(
            Arc::clone(engine),
            Arc::clone(permits),
        ))),
        Module::Backups => Ok(backup_monitor::api::backup_router(backup_monitor::backend::pg_backend(
            Arc::clone(engine),
            Arc::clone(permits),
        ))),
        Module::Grc => Ok(grc::api::grc_router(grc::backend::pg_backend(Arc::clone(engine), Arc::clone(permits)))),
        Module::AttackPaths => Ok(attack_paths::api::attack_paths_router(attack_paths::backend::pg_backend(
            Arc::clone(engine),
            Arc::clone(permits),
        ))),
        Module::Playbooks => Ok(response_playbooks::api::playbooks_router(response_playbooks::backend::pg_backend(
            Arc::clone(engine),
            Arc::clone(permits),
        ))),
        Module::Traces => traces.ok_or(PlatformError::MissingTracesRuntime).map(|held| traces_router(held.clone())),
        Module::MetricsOtlp => metrics_otlp
            .ok_or(PlatformError::MissingMetricsOtlpRuntime)
            .map(|held| metrics_otlp_router(held.clone())),
        Module::Metrics => metrics
            .ok_or(PlatformError::MissingMetricsRuntime)
            .map(|held| metrics_mounted(held, permits)),
        Module::Software => software
            .ok_or(PlatformError::MissingSoftwareRuntime)
            .map(|held| software_mounted(held, permits, read_default)),
        Module::Sla => Ok(sla_mounted(engine, permits)),
        Module::Intel => intel.ok_or(PlatformError::MissingIntelRuntime).map(|held| intel_mounted(held, permits)),
        Module::Cost => cost.ok_or(PlatformError::MissingCostRuntime).map(|held| cost_mounted(held, permits)),
        Module::Phishing => phishing
            .ok_or(PlatformError::MissingPhishingRuntime)
            .map(|held| phishing_mounted(held, engine, permits)),
        Module::RemoteDesktop => remote_desktop
            .ok_or(PlatformError::MissingRemoteDesktopRuntime)
            .map(|held| remote_desktop_mounted(held, engine, permits)),
        Module::Deployments => deployments.ok_or(PlatformError::MissingDeploymentsRuntime).and_then(|held| {
            let (reader, reads) = events.zip(events_permits).ok_or(PlatformError::DeploymentsNeedEvents)?;
            Ok(deployments_mounted(held, engine, permits, reader, reads))
        }),
        Module::Events => events
            .ok_or(PlatformError::MissingEventsRuntime)
            .map(|held| events_mounted(held, permits).merge(command_outcomes_mounted(held, permits))),
        Module::Commands => commands
            .ok_or(PlatformError::MissingCommandsRuntime)
            .map(|held| commands_mounted(held, engine, permits, events.zip(events_permits))),
        Module::Status => page.ok_or(PlatformError::MissingPageFile).map(|held| {
            status_page::api::status_router(status_page::backend::pg_backend(
                Arc::clone(engine),
                Arc::clone(permits),
                Arc::clone(held),
            ))
        }),
        Module::Risk => weights.ok_or(PlatformError::MissingWeightsFile).map(|held| {
            risk_router(risk_state(
                risk_backend(Arc::clone(engine), Arc::clone(permits)),
                Arc::clone(held),
                system_clock(),
            ))
        }),
    }
}


pub fn module_access(module: Module) -> AccessTable {
    match module {
        Module::Alerts => alerts::api::alerts_access()
            .into_iter()
            .chain(alert_grouping::route::alert_groups_access())
            .collect(),
        Module::Cases => cases::api::cases_access(),
        Module::Cmdb => cmdb::api::cmdb_access(),
        Module::Risk => risk_access(),
        Module::Hunts => hunt_packs::api::hunts_access(),
        Module::Certificates => cert_inventory::api::certificates_access(),
        Module::Oncall => oncall::api::oncall_access(),
        Module::Dhcp => dhcp_kea::api::dhcp_access(),
        Module::Compliance => compliance::api::compliance_access(),
        Module::Vulnerabilities => vuln_match::api::vulnerabilities_access(),
        Module::RemoteShell => remote_shell::api::remote_shell_access()
            .into_iter()
            .chain(remote_shell::access_api::access_requests_access())
            .collect(),
        Module::Posture => cloud_posture::api::posture_access(),
        Module::Status => status_page::api::status_access(),
        Module::Grc => grc::api::grc_access(),
        Module::Backups => backup_monitor::api::backup_access(),
        Module::AttackPaths => attack_paths::api::attack_paths_access(),
        Module::Playbooks => response_playbooks::api::playbooks_access(),
        Module::Traces => traces_access(),
        Module::Commands => commands_access(),
        Module::Events => hunt_packs::events_api::events_access()
            .into_iter()
            .chain(command_outcomes_access())
            .chain(agents_access())
            .chain(software_list_access())
            .collect(),
        Module::MetricsOtlp => metrics_otlp_access(),
        Module::Metrics => metrics_access(),
        Module::Software => software_catalog::api::software_access(),
        Module::Sla => sla_report::api::sla_access(),
        Module::Intel => intel_feeds::api::intel_access(),
        Module::Cost => cloud_cost::api::cost_access(),
        Module::Phishing => phishing_access(),
        Module::RemoteDesktop => remote_desktop_access(),
        Module::Deployments => deployments_access(),
    }
}


pub fn module_document(module: Module) -> OpenApiDocument {
    match module {
        Module::Alerts => {
            let mut document = alerts::api::alerts_document();
            document.merge(alert_grouping::route::alert_groups_document());
            document
        }
        Module::Cases => cases::api::cases_document(),
        Module::Cmdb => cmdb::api::cmdb_document(),
        Module::Risk => risk_document(),
        Module::Hunts => hunt_packs::api::hunts_document(),
        Module::Certificates => cert_inventory::api::certificates_document(),
        Module::Oncall => oncall::api::oncall_document(),
        Module::Dhcp => dhcp_kea::api::dhcp_document(),
        Module::Compliance => compliance::api::compliance_document(),
        Module::Vulnerabilities => vuln_match::api::vulnerabilities_document(),
        Module::RemoteShell => {
            let mut document = remote_shell::api::remote_shell_document();
            document.merge(remote_shell::access_api::access_requests_document());
            document
        }
        Module::Posture => cloud_posture::api::posture_document(),
        Module::Status => status_page::api::status_document(),
        Module::Grc => grc::api::grc_document(),
        Module::Backups => backup_monitor::api::backup_document(),
        Module::AttackPaths => attack_paths::api::attack_paths_document(),
        Module::Playbooks => response_playbooks::api::playbooks_document(),
        Module::Traces => traces_document(),
        Module::Commands => commands_document(),
        Module::Events => {
            let mut document = hunt_packs::events_api::events_document();
            document.merge(command_outcomes_document());
            document.merge(agents_document());
            document.merge(software_list_document());
            document
        }
        Module::MetricsOtlp => metrics_otlp_document(),
        Module::Metrics => metrics_document(),
        Module::Software => software_catalog::api::software_document(),
        Module::Sla => sla_report::api::sla_document(),
        Module::Intel => intel_feeds::api::intel_document(),
        Module::Cost => cloud_cost::api::cost_document(),
        Module::Phishing => phishing_document(),
        Module::RemoteDesktop => remote_desktop_document(),
        Module::Deployments => deployments_document(),
    }
}


/// Routers (each with its own semaphore from `permits`), merged access table and documents of the selected modules and of the database health route; the tables merge first, so a clash is an error before any router merge.
pub fn module_parts(
    modules: &[Module],
    engine: &Arc<ReloadEngine<PgSettings>>,
    permits: &Permits,
    runtimes: Runtimes<'_>,
) -> Result<Parts, PlatformError> {
    let tables = modules
        .iter()
        .map(|module| module_access(*module))
        .chain(runtimes.shell_open.map(|_held| shell_open_access()))
        .chain(once(database_health_access()))
        .collect();
    let access = merge_access(tables)?;
    let health = database_health(pg_probe(Arc::clone(engine)));
    let shared = Runtimes {
        events_permits: permits_of(permits, Module::Events).ok(),
        ..runtimes
    };
    let router = modules.iter().try_fold(database_health_router(health), |merged, module| {
        let held = permits_of(permits, *module)?;
        module_router(*module, engine, held, shared).map(|part| merged.merge(counted(part, *module)))
    })?;
    Ok((
        router,
        access,
        modules
            .iter()
            .map(|module| module_document(*module))
            .chain(runtimes.shell_open.map(|_held| shell_open_document()))
            .chain(once(database_health_document()))
            .collect(),
    ))
}


/// Namespaces to migrate in dependency order: `cases` needs `alerts` (alert links), and `risk` reads the alerts store.
pub fn migration_plan(modules: &[Module]) -> MigrationPlan {
    let wants = |wanted: &[Module]| modules.iter().any(|module| wanted.contains(module));
    [
        (wants(&[Module::Alerts, Module::Cases, Module::Risk]), ALERT_NAMESPACE, ALERT_PLAN),
        (wants(&[Module::Cases]), CASE_NAMESPACE, CASE_PLAN),
        (wants(&[Module::Cmdb, Module::Commands]), CMDB_NAMESPACE, CMDB_PLAN),
        (wants(&[Module::Hunts]), HUNT_NAMESPACE, HUNT_PLAN),
        (wants(&[Module::Certificates]), CERT_NAMESPACE, CERT_PLAN),
        (wants(&[Module::Oncall]), ONCALL_NAMESPACE, ONCALL_PLAN),
        (wants(&[Module::Dhcp]), DHCP_NAMESPACE, DHCP_PLAN),
        (wants(&[Module::Compliance]), COMPLIANCE_NAMESPACE, COMPLIANCE_PLAN),
        (wants(&[Module::Vulnerabilities]), VULN_NAMESPACE, VULN_PLAN),
        (
            wants(&[Module::RemoteShell, Module::Commands, Module::RemoteDesktop]),
            RSHELL_NAMESPACE,
            RSHELL_PLAN,
        ),
        (wants(&[Module::Posture]), POSTURE_NAMESPACE, POSTURE_PLAN),
        (wants(&[Module::Status]), STATUS_NAMESPACE, STATUS_PLAN),
        (wants(&[Module::Grc]), GRC_NAMESPACE, GRC_PLAN),
        (wants(&[Module::AttackPaths]), ATTACK_NAMESPACE, ATTACK_PLAN),
        (wants(&[Module::Playbooks]), PLAYBOOK_NAMESPACE, PLAYBOOK_PLAN),
        (wants(&[Module::Backups]), BACKUP_NAMESPACE, BACKUP_PLAN),
        (
            wants(&[Module::Commands, Module::RemoteDesktop, Module::RemoteShell]),
            COMMANDS_NAMESPACE,
            COMMANDS_PLAN,
        ),
        (wants(&[Module::Phishing]), PHISHING_NAMESPACE, PHISHING_PLAN),
        (wants(&[Module::RemoteDesktop]), DESKTOP_NAMESPACE, DESKTOP_PLAN),
        (wants(&[Module::Deployments]), DEPLOYMENTS_NAMESPACE, DEPLOYMENTS_PLAN),
    ]
    .into_iter()
    .filter(|(selected, _namespace, _migrations)| *selected)
    .map(|(_selected, namespace, migrations)| (namespace, migrations))
    .collect()
}
