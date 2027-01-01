#[cfg(unix)]
use crate::agents::agents_mounted;
#[cfg(windows)]
use crate::commands_unsupported::{agents_mounted, software_list_mounted};
use crate::error::PlatformError;
use crate::metrics::secrets_usable;
use crate::model::Module;
#[cfg(unix)]
use crate::software_list::software_list_mounted;
use crate::traces::context_of;
use alerts::settings::module_audit;
use axum::Router;
use core_api::types::{SharedListener, SharedState};
use core_config::error::ConfigError;
use core_config::reload::{current_config, open_engine, ReloadEngine};
use core_config::types::{ConfigState, LoaderFn, SettingsMap};
use core_pg::scope::tenant_of;
use hunt_packs::events::{fetch_events, load_events_settings, EventsError, EventsSettingsError, FetchError, FetchSettings};
use hunt_packs::events_api::{events_router, joined};
use hunt_packs::types::{EventsFn, NowMsFn, SettingsFn};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::Semaphore;


pub const SETTING_EVENTS_SETTINGS: &str = "events.settings_file";


/// The live ClickHouse reader settings of the events module and its clock.
#[derive(Clone)]
pub struct EventsRuntime {
    pub settings: Arc<ReloadEngine<FetchSettings>>,
    pub now_ms: NowMsFn,
}


/// The settings file of the module, required (and read) only when `events` is selected.
pub fn events_file_of(settings: &SettingsMap, modules: &[Module]) -> Result<Option<PathBuf>, PlatformError> {
    if modules.contains(&Module::Events) {
        settings
            .get(SETTING_EVENTS_SETTINGS)
            .map(|file| Some(PathBuf::from(file)))
            .ok_or(PlatformError::MissingEventsSettings)
    } else {
        Ok(None)
    }
}


/// A refused file keeps its fixed text: a parse error as the engine's own, any other check by its `Display`.
pub fn settings_refusal(path: &Path, error: EventsSettingsError) -> ConfigError {
    match error {
        EventsSettingsError::Fetch(FetchError::Config(config)) => config,
        other => ConfigError::WatchedFile {
            file: path.display().to_string(),
            reason: other.to_string(),
        },
    }
}


pub fn load_usable(path: &Path) -> Result<FetchSettings, EventsSettingsError> {
    let settings = load_events_settings(path)?;
    secrets_usable(&settings)?;
    Ok(settings)
}


pub fn settings_loader(path: PathBuf) -> Box<LoaderFn<FetchSettings>> {
    Box::new(move || load_usable(&path).map_err(|error| settings_refusal(&path, error)))
}


/// The audited state of the settings: paths and numbers, never the password.
pub fn settings_state(settings: &FetchSettings) -> ConfigState {
    [
        ("url", settings.url.clone()),
        ("user", settings.user.clone()),
        ("password_file", settings.password_file.display().to_string()),
        (
            "ca_file",
            settings.ca_file.as_ref().map_or_else(String::new, |file| file.display().to_string()),
        ),
        ("database", settings.database.as_deref().map_or_else(String::new, ToOwned::to_owned)),
        ("timeout_ms", settings.timeout_ms.to_string()),
    ]
    .into_iter()
    .map(|(key, value)| (key.to_owned(), value))
    .collect()
}


pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| i64::try_from(elapsed.as_millis()).unwrap_or(i64::MAX))
}


/// Reads the file once (a bad first file is an error: the module never starts open); later reloads are audited in the module audit log.
pub fn open_events(file: &Path, tenant: &str, module: &str, listener: &SharedListener) -> Result<EventsRuntime, ConfigError> {
    Ok(EventsRuntime {
        settings: Arc::new(open_engine(
            settings_loader(file.to_path_buf()),
            settings_state,
            Vec::new(),
            module_audit(listener.clone()),
            context_of(tenant, module, file),
        )?),
        now_ms: Arc::new(now_ms),
    })
}


/// The module permit is taken before the read starts (a full pool is the fixed 503 with `Retry-After`) and moves into the blocking task, which owns it until the ClickHouse call ends.
pub fn permitted_backend(permits: Arc<Semaphore>, settings: SettingsFn) -> EventsFn {
    Arc::new(move |scope, request| {
        let snapshot = settings();
        let tenant = tenant_of(&scope).to_owned();
        match Arc::clone(&permits).try_acquire_owned() {
            Ok(admitted) => Box::pin(async move {
                joined(
                    tokio::task::spawn_blocking(move || {
                        let _held = admitted;
                        fetch_events(&snapshot, &tenant, &request)
                    })
                    .await,
                )
            }),
            Err(_full) => Box::pin(async { Err(EventsError::Unavailable) }),
        }
    })
}


/// `GET /events/search`, `GET /agents` and `GET /agents/{agent}/software`, on the same places and settings.
pub fn events_mounted(runtime: &EventsRuntime, permits: &Arc<Semaphore>) -> Router<SharedState> {
    let engine = Arc::clone(&runtime.settings);
    let settings: SettingsFn = Arc::new(move || FetchSettings::clone(&current_config(&engine)));
    events_router(permitted_backend(Arc::clone(permits), settings), Arc::clone(&runtime.now_ms))
        .merge(agents_mounted(runtime, permits))
        .merge(software_list_mounted(runtime, permits))
}
