//! The liveness file of `ostyr-cost`: touched after a healthy round and every `HEARTBEAT_PERIOD_SECONDS` of the pause that follows, never before the first healthy round.

use crate::fetch_error::Refusal;
use crate::round::RoundReport;
use crate::serve::PAUSE_SLICE;
use crate::service::{LiveConfig, ServiceSettings};
use core_config::heartbeat::{
    beat, check_heartbeat_path, remove_stale, HeartbeatError, HeartbeatState, HEARTBEAT_PERIOD_SECONDS, UNREACHED_RETRY_SECONDS,
};
use core_pg::settings::PgSettings;
use siem_ingest::error::InsertClass;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime};
use tracing::{info, warn};


/// The pause slices between two touches of one pause.
pub const SLICES_PER_BEAT: u128 = Duration::from_secs(HEARTBEAT_PERIOD_SECONDS).as_millis() / PAUSE_SLICE.as_millis();


/// What the last round says about the service; the fixed class is the first that applies, in this order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trouble {
    StoreUnreachable,
    ClockRefused,
    FailedSource,
    ObjectRefused,
    Unevaluated,
    AlertStore,
}


/// No round has ended yet, the last round was healthy, or it met a trouble.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Health {
    #[default]
    NotReadYet,
    Healthy,
    Unhealthy(Trouble),
}


/// The heartbeat file of the service and the state of its touches; no path means no heartbeat.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Heartbeat {
    pub path: Option<PathBuf>,
    pub state: HeartbeatState,
    pub health: Health,
}


/// The files and directories a heartbeat file must never be, or sit below.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Protected {
    pub files: Vec<PathBuf>,
    pub directories: Vec<PathBuf>,
    pub identities: Vec<PathBuf>,
}


/// Only a ClickHouse parse refusal is about the object's own data; every other class (and no class) is the store, which is unhealthy.
pub fn data_class(class: Option<InsertClass>) -> bool {
    matches!(class, Some(InsertClass::ParseError))
}


/// A refusal that says something about a store or the network, not about the object's content.
pub fn refusal_is_trouble(refusal: &Refusal) -> bool {
    match refusal {
        Refusal::TooLarge | Refusal::BadGzip | Refusal::Unreadable | Refusal::NoCoveredDay | Refusal::TooManyAccounts | Refusal::AccountTooLong => {
            false
        }
        Refusal::Status(_status) => true,
        Refusal::Transport(_class) => true,
        Refusal::Ledger | Refusal::LedgerUnknown => true,
        Refusal::Load(class) => !data_class(*class),
    }
}


/// The first trouble of a round, fail-closed: a store or a source that failed is never healthy, content refusals are.
pub fn trouble_of(report: &RoundReport) -> Option<Trouble> {
    if report.store_unreachable {
        Some(Trouble::StoreUnreachable)
    } else if report.clock_refused {
        Some(Trouble::ClockRefused)
    } else if !report.fetch.failed_sources.is_empty() {
        Some(Trouble::FailedSource)
    } else if report.fetch.refused.iter().any(|(_digest, refusal)| refusal_is_trouble(refusal)) {
        Some(Trouble::ObjectRefused)
    } else if report.evaluation.unevaluated > 0 {
        Some(Trouble::Unevaluated)
    } else if report.evaluation.store_failed + report.evaluation.store_unknown > 0 {
        Some(Trouble::AlertStore)
    } else {
        None
    }
}


pub fn health_of(report: &RoundReport) -> Health {
    trouble_of(report).map_or(Health::Healthy, Health::Unhealthy)
}


/// The fixed word of a health in a log line.
pub fn health_label(health: Health) -> &'static str {
    match health {
        Health::NotReadYet => "not_read_yet",
        Health::Healthy => "healthy",
        Health::Unhealthy(Trouble::StoreUnreachable) => "store_unreachable",
        Health::Unhealthy(Trouble::ClockRefused) => "clock_refused",
        Health::Unhealthy(Trouble::FailedSource) => "failed_source",
        Health::Unhealthy(Trouble::ObjectRefused) => "object_refused",
        Health::Unhealthy(Trouble::Unevaluated) => "unevaluated",
        Health::Unhealthy(Trouble::AlertStore) => "alert_store",
    }
}


/// The label to log: only when the health or its class changed.
pub fn changed_label(previous: Health, next: Health) -> Option<&'static str> {
    (previous != next).then(|| health_label(next))
}


/// Adopts the health of a finished round; a change of health or of class is logged once, in fixed words.
pub fn adopt_health(heartbeat: &mut Heartbeat, next: Health) {
    let changed = changed_label(heartbeat.health, next);
    match (changed, next) {
        (Some(class), Health::Healthy) => info!(class, "heartbeat resumed"),
        (Some(class), _unhealthy) => warn!(class, "heartbeat paused"),
        (None, _same) => {}
    }
    heartbeat.health = next;
}


/// One touch of the heartbeat file, if one is configured and the service is healthy; a failure is logged on change, counted, and never stops the service.
pub fn touch_if_healthy(heartbeat: &mut Heartbeat) {
    if heartbeat.health == Health::Healthy {
        if let Some(path) = &heartbeat.path {
            heartbeat.state = beat(path, SystemTime::now(), heartbeat.state);
        }
    }
}


/// The end of a round: its health is adopted and a healthy one touches the file.
pub fn conclude_round(heartbeat: &mut Heartbeat, report: &RoundReport) {
    adopt_health(heartbeat, health_of(report));
    touch_if_healthy(heartbeat);
}


/// The wait before the next round: the interval, at most `UNREACHED_RETRY_SECONDS` after a round that was not healthy.
pub fn next_wait(health: Health, interval: Duration) -> Duration {
    match health {
        Health::Healthy => interval,
        Health::NotReadYet | Health::Unhealthy(_) => interval.min(Duration::from_secs(UNREACHED_RETRY_SECONDS)),
    }
}


/// Lexically absolute and without `.` or `..`, so a relative path or a `..` cannot hide a directory; an empty path has none.
pub fn absolute_clean(path: &Path) -> Result<PathBuf, &'static str> {
    let absolute = std::path::absolute(path).map_err(|_failure| "a path of the service cannot be made absolute")?;
    Ok(absolute.components().fold(PathBuf::new(), |mut built, part| {
        match part {
            Component::ParentDir => {
                built.pop();
            }
            other => built.push(other.as_os_str()),
        }
        built
    }))
}


pub fn clean_all(paths: &[&Path]) -> Result<Vec<PathBuf>, &'static str> {
    paths.iter().map(|path| absolute_clean(path)).collect()
}


pub fn parents_of(paths: &[PathBuf]) -> Vec<PathBuf> {
    paths.iter().filter_map(|path| path.parent().map(Path::to_path_buf)).collect()
}


/// The service file is checked by `check_heartbeat` itself; the other files of the service are protected by name, the secrets, CA files, the audit file and the secrets directory by their directory, and every file by identity at removal.
pub fn protected_of(service_file: &Path, settings: &ServiceSettings, live: &LiveConfig, pg: Option<&PgSettings>) -> Result<Protected, &'static str> {
    let secret_paths: Vec<PathBuf> = [live.load.password_file.as_path()]
        .into_iter()
        .chain(live.load.ca_file.as_deref())
        .chain(live.fetch.sources.iter().filter_map(|source| source.ca_file.as_deref()))
        .chain(
            pg.iter()
                .flat_map(|database| [Path::new(&database.password_file), Path::new(&database.ca_file)]),
        )
        .map(absolute_clean)
        .collect::<Result<_, _>>()?;
    let audit = absolute_clean(&settings.audit_file)?;
    let service = absolute_clean(service_file)?;
    let files = clean_all(&[
        &settings.pg_settings,
        &settings.sources_file,
        &settings.budgets_file,
        &settings.clickhouse_settings,
    ])?;
    let secrets_dir = absolute_clean(&live.fetch.secrets_dir)?;
    let credentials: Vec<PathBuf> = live.fetch.sources.iter().map(|source| secrets_dir.join(&source.credentials)).collect();
    let directories: Vec<PathBuf> = parents_of(&secret_paths)
        .into_iter()
        .chain(parents_of(std::slice::from_ref(&audit)))
        .chain(std::iter::once(secrets_dir.clone()))
        .collect();
    let identities = files
        .iter()
        .chain(std::iter::once(&service))
        .chain(&secret_paths)
        .chain(&credentials)
        .chain(std::iter::once(&audit))
        .cloned()
        .collect();
    Ok(Protected {
        files,
        directories,
        identities,
    })
}


/// Whether the real directory of the heartbeat is, or is below, the real directory of a protected place (a symlinked directory in either path); a directory that does not exist has no real path and is left to the text rule.
pub fn below_canonical(heartbeat: &Path, directories: &[PathBuf]) -> bool {
    heartbeat
        .parent()
        .and_then(|parent| std::fs::canonicalize(parent).ok())
        .is_some_and(|real| {
            directories
                .iter()
                .filter_map(|directory| std::fs::canonicalize(directory).ok())
                .any(|protected| real.starts_with(protected))
        })
}


/// The real directory of a path joined to its own file name: the leaf is not followed, so a symlink leaf keeps its place; no real directory, no answer.
pub fn real_place(path: &Path) -> Option<PathBuf> {
    let name = path.file_name()?;
    path.parent()
        .and_then(|parent| std::fs::canonicalize(parent).ok())
        .map(|real| real.join(name))
}


/// Whether the heartbeat is, by real directory and file name, one of the protected files (a symlinked directory in either path); a file with no real directory is left to the text rule.
pub fn is_canonical_file(heartbeat: &Path, files: &[PathBuf]) -> bool {
    real_place(heartbeat).is_some_and(|place| files.iter().filter_map(|file| real_place(file)).any(|protected| protected == place))
}


/// The path rules of `heartbeat_file`: core-config's, plus never a file of the service and never below a directory of a secret, a CA file, the audit file or the secrets directory.
pub fn check_heartbeat(heartbeat: &Path, service_file: &Path, protected: &Protected) -> Result<(), &'static str> {
    let service = absolute_clean(service_file)?;
    let named: Vec<&Path> = protected.files.iter().map(PathBuf::as_path).collect();
    check_heartbeat_path(heartbeat, &service, &named)?;
    if protected.directories.iter().any(|directory| heartbeat.starts_with(directory))
        || below_canonical(heartbeat, &protected.directories)
        || is_canonical_file(heartbeat, &protected.files)
    {
        Err("must not be inside the directory of a secret, a CA file, the audit file or secrets_dir")
    } else {
        Ok(())
    }
}


/// The check of the start and of every reload, on the files one snapshot names (`pg` is known at start only, and fixed for the process).
pub fn check_snapshot(service_file: &Path, settings: &ServiceSettings, live: &LiveConfig, pg: Option<&PgSettings>) -> Result<(), &'static str> {
    settings.heartbeat_file.iter().try_for_each(|heartbeat| {
        let protected = protected_of(service_file, settings, live, pg)?;
        check_heartbeat(heartbeat, service_file, &protected)
    })
}


/// Why the start refused the heartbeat.
#[derive(Debug, thiserror::Error)]
pub enum PrepareError {
    #[error("heartbeat_file {0}")]
    Setting(&'static str),
    #[error("the stale heartbeat file cannot be removed")]
    Stale(#[from] HeartbeatError),
}


/// Start only, before serving: the checks, then removal of a stale file, from one list.
pub fn prepare_heartbeat(service_file: &Path, settings: &ServiceSettings, live: &LiveConfig, pg: &PgSettings) -> Result<(), PrepareError> {
    settings.heartbeat_file.iter().try_for_each(|heartbeat| {
        let protected = protected_of(service_file, settings, live, Some(pg)).map_err(PrepareError::Setting)?;
        check_heartbeat(heartbeat, service_file, &protected).map_err(PrepareError::Setting)?;
        let others: Vec<&Path> = protected.identities.iter().map(PathBuf::as_path).collect();
        Ok(remove_stale(heartbeat, &others)?)
    })
}
