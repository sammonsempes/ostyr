//! The `phishing` module: `POST /phishing/reports` of `phishing-report`, its settings engine and the senders file shared with the OTLP routes.


use crate::error::PlatformError;
use crate::model::Module;
use crate::traces::{context_of, hand_over_under_gate, push_senders, SENDERS_SECTION, SETTING_SENDERS_FILE};
use alerts::settings::module_audit;
use axum::Router;
use core_api::routes::route_key;
use core_api::state::replace_mail_senders;
use core_api::types::{SharedListener, SharedState, StartupReloadFn};
use core_config::error::ConfigError;
use core_config::reload::{open_engine, ReloadEngine, ReloadOutcome, Subscriber};
use core_config::strict::refuse;
use core_config::types::{LoaderFn, SettingsMap};
use core_pg::settings::PgSettings;
pub use phishing_report::api::{phishing_access, phishing_document};
use phishing_report::api::{phishing_router, REPORTS_PATH};
use phishing_report::backend::pg_backend;
use phishing_report::error::TriageError;
use phishing_report::isolate::{default_isolation, parse_child_main, Isolation, CHILD_ARGUMENT};
use phishing_report::settings::{load_settings, settings_state, PhishingSettings};
pub use phishing_report::store::{MIGRATIONS, MIGRATION_NAMESPACE};
use std::io::{stdin, stdout};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use tokio::sync::Semaphore;
use traces_ingest::senders::{senders_loader, senders_state};
use traces_ingest::types::SenderTable;


pub const SETTING_PHISHING_SETTINGS: &str = "phishing.settings_file";


pub const COLLECTORS_SECTION: &str = "collectors";


/// The two files of the module: the collector policy, and the senders file shared with every OTLP route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhishingFiles {
    pub settings: PathBuf,
    pub senders: PathBuf,
}


/// One live snapshot per engine, read once per request, and the isolation the triage children run under.
#[derive(Clone)]
pub struct PhishingRuntime {
    pub settings: Arc<ReloadEngine<PhishingSettings>>,
    pub senders: Arc<ReloadEngine<SenderTable>>,
    pub isolation: Isolation,
}


/// The files of the module, required (and read) only when `phishing` is selected.
pub fn phishing_files_of(settings: &SettingsMap, modules: &[Module]) -> Result<Option<PhishingFiles>, PlatformError> {
    if modules.contains(&Module::Phishing) {
        Ok(Some(PhishingFiles {
            settings: settings
                .get(SETTING_PHISHING_SETTINGS)
                .map(PathBuf::from)
                .ok_or(PlatformError::MissingPhishingSettings)?,
            senders: settings
                .get(SETTING_SENDERS_FILE)
                .map(PathBuf::from)
                .ok_or(PlatformError::MissingSendersFile)?,
        }))
    } else {
        Ok(None)
    }
}


/// A route with no collector would read as open to every sender of the shared table: an empty list is refused, at start and at every reload.
pub fn require_collector(path: &Path, settings: PhishingSettings) -> Result<PhishingSettings, ConfigError> {
    if settings.collectors.is_empty() {
        Err(refuse(
            &path.display().to_string(),
            "collectors: at least one collector is required".to_owned(),
        ))
    } else {
        Ok(settings)
    }
}


pub fn collector_loader(path: PathBuf) -> Box<LoaderFn<PhishingSettings>> {
    Box::new(move || require_collector(&path, load_settings(&path)?))
}


/// A failed lookup of the running executable keeps its fixed text and refuses the start.
pub fn isolation_of(found: Result<Isolation, TriageError>) -> Result<Isolation, PlatformError> {
    found.map_err(PlatformError::PhishingIsolation)
}


pub fn phishing_isolation() -> Result<Isolation, PlatformError> {
    isolation_of(default_isolation())
}


/// Hands the collectors to core-api, which refuses any other sender of the shared table on the route before the body; replaced whole.
pub fn push_collectors(listener: &SharedListener, settings: &PhishingSettings) {
    match listener.state.get() {
        Some(state) => replace_mail_senders(state, &route_key("POST", REPORTS_PATH), settings.collectors.iter().cloned().collect()),
        None => tracing::error!("core-api has no state yet: the collectors were not handed over"),
    }
}


pub fn collectors_subscriber(listener: &SharedListener) -> Subscriber<PhishingSettings> {
    let hand_over = listener.clone();
    Subscriber {
        section: COLLECTORS_SECTION.to_owned(),
        validate: Box::new(|_| Ok(())),
        apply: Box::new(move |settings: &PhishingSettings| push_collectors(&hand_over, settings)),
    }
}


/// Runs once at start, after core-api built its state and before it listens: hands over the first senders table and the first collectors.
pub fn phishing_startup(listener: SharedListener, runtime: PhishingRuntime) -> StartupReloadFn {
    Box::new(move || {
        hand_over_under_gate(&runtime.senders, &|table: &SenderTable| push_senders(&listener, table));
        hand_over_under_gate(&runtime.settings, &|settings: &PhishingSettings| push_collectors(&listener, settings));
        ReloadOutcome::Unchanged
    })
}


/// Reads both files once (a bad first file is an error: the route never starts open); later reloads are audited in the module audit log.
pub fn open_phishing_module(
    files: &PhishingFiles,
    tenant: &str,
    module: &str,
    listener: &SharedListener,
    isolation: Isolation,
) -> Result<PhishingRuntime, ConfigError> {
    let hand_over = listener.clone();
    let senders_subscriber = Subscriber {
        section: SENDERS_SECTION.to_owned(),
        validate: Box::new(|_| Ok(())),
        apply: Box::new(move |table: &SenderTable| push_senders(&hand_over, table)),
    };
    Ok(PhishingRuntime {
        settings: Arc::new(open_engine(
            collector_loader(files.settings.clone()),
            settings_state,
            vec![collectors_subscriber(listener)],
            module_audit(listener.clone()),
            context_of(tenant, module, &files.settings),
        )?),
        senders: Arc::new(open_engine(
            senders_loader(files.senders.clone()),
            senders_state,
            vec![senders_subscriber],
            module_audit(listener.clone()),
            context_of(tenant, module, &files.senders),
        )?),
        isolation,
    })
}


pub fn phishing_mounted(runtime: &PhishingRuntime, engine: &Arc<ReloadEngine<PgSettings>>, permits: &Arc<Semaphore>) -> Router<SharedState> {
    phishing_router(pg_backend(
        (Arc::clone(engine), Arc::clone(permits)),
        Arc::clone(&runtime.settings),
        runtime.isolation.clone(),
    ))
}


/// Whether the process was started as an isolated triage child: the answer comes before any other work.
pub fn child_requested(arguments: &[String]) -> bool {
    arguments.first().is_some_and(|first| first == CHILD_ARGUMENT)
}


/// The child entry: the request and the message on stdin, the record on stdout, the exit code.
pub fn run_child() -> ExitCode {
    ExitCode::from(parse_child_main(&mut stdin().lock(), &mut stdout().lock()))
}
