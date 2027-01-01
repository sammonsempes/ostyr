use crate::error::GatewayError;
use crate::model::{GatewaySettings, SettingsGuard, LIMIT_AGENT_COST, LIMIT_COUNT, LIMIT_MS, MIN_AGENT_COST, SECTION};
use core_config::load::load_file;
use core_config::reload::{current_config, open_engine, ReloadContext, ReloadEngine, Subscriber};
use core_config::types::{BoxError, ConfigState, SharedAuditFn};
use siem_ingest::error::SettingsError;
use siem_ingest::nats_settings::{check_name, check_nats_url, check_optional_path};
use siem_ingest::settings::{check_order, check_range};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;


/// A user and its password file go together, and neither combines with a credentials file.
pub fn check_auth(settings: &GatewaySettings) -> Result<(), SettingsError> {
    let user = settings.nats_user.as_deref();
    let paired = user.is_some() == settings.nats_password_file.is_some();
    let single = user.is_none() || settings.nats_credentials_file.is_none();
    if paired && single {
        user.map_or(Ok(()), |name| check_name("nats_user", name))
    } else {
        Err(SettingsError::Invalid {
            field: "nats_user",
            reason: "needs nats_password_file, and excludes nats_credentials_file",
        })
    }
}


/// The budget has a floor as well as a ceiling: 0 is refused, never "no limit".
pub fn check_agent_cost(value: u64) -> Result<(), SettingsError> {
    if (MIN_AGENT_COST..=LIMIT_AGENT_COST).contains(&value) {
        Ok(())
    } else {
        Err(SettingsError::OutOfRange {
            field: "max_agent_cost_per_minute",
            value,
            min: MIN_AGENT_COST,
            max: LIMIT_AGENT_COST,
        })
    }
}


/// Every bound is nonzero and capped; the backoff starts below its ceiling.
pub fn validate_settings(settings: &GatewaySettings) -> Result<(), SettingsError> {
    check_nats_url(&settings.nats_url, settings.nats_tls_first)?;
    check_range("connect_timeout_ms", settings.connect_timeout_ms, LIMIT_MS)?;
    check_range("publish_timeout_ms", settings.publish_timeout_ms, LIMIT_MS)?;
    check_range("ping_interval_ms", settings.ping_interval_ms, LIMIT_MS)?;
    check_range("max_in_flight_batches", settings.max_in_flight_batches as u64, LIMIT_COUNT as u64)?;
    check_range("max_events_per_batch", settings.max_events_per_batch as u64, LIMIT_COUNT as u64)?;
    check_agent_cost(settings.max_agent_cost_per_minute)?;
    check_range("max_orders_fetches", settings.max_orders_fetches as u64, LIMIT_COUNT as u64)?;
    check_range("max_package_fetches", settings.max_package_fetches as u64, LIMIT_COUNT as u64)?;
    check_range("backoff_initial_ms", settings.backoff_initial_ms, LIMIT_MS)?;
    check_range("backoff_max_ms", settings.backoff_max_ms, LIMIT_MS)?;
    check_order(
        ("backoff_initial_ms", settings.backoff_initial_ms),
        ("backoff_max_ms", settings.backoff_max_ms),
    )?;
    check_optional_path("nats_ca_file", settings.nats_ca_file.as_ref())?;
    check_optional_path("nats_password_file", settings.nats_password_file.as_ref())?;
    check_optional_path("nats_credentials_file", settings.nats_credentials_file.as_ref())?;
    check_optional_path("packages_dir", settings.packages_dir.as_ref())?;
    check_packages_absolute(settings)?;
    check_auth(settings)
}


/// The package directory is an absolute path: a relative one would depend on the working directory.
pub fn check_packages_absolute(settings: &GatewaySettings) -> Result<(), SettingsError> {
    if settings.packages_dir.as_deref().is_some_and(|path| !path.is_absolute()) {
        Err(SettingsError::Invalid {
            field: "packages_dir",
            reason: "must be an absolute path",
        })
    } else {
        Ok(())
    }
}


/// The package directory never equals or lies below a file or directory the service writes or reads for itself.
pub fn check_packages_reserved(settings: &GatewaySettings, reserved: &[PathBuf]) -> Result<(), SettingsError> {
    if settings
        .packages_dir
        .as_deref()
        .is_some_and(|directory| reserved.iter().any(|path| directory.starts_with(path)))
    {
        Err(SettingsError::Invalid {
            field: "packages_dir",
            reason: "must not be a reserved path or below one",
        })
    } else {
        Ok(())
    }
}


pub fn path_text(path: Option<&PathBuf>) -> String {
    path.map_or_else(String::new, |present| present.display().to_string())
}


/// The reload diff and audit: paths and numbers only, a secret is never a setting value.
pub fn settings_state(settings: &GatewaySettings) -> ConfigState {
    [
        ("nats_url", settings.nats_url.clone()),
        ("nats_tls_first", settings.nats_tls_first.to_string()),
        ("nats_ca_file", path_text(settings.nats_ca_file.as_ref())),
        ("nats_credentials_file", path_text(settings.nats_credentials_file.as_ref())),
        ("nats_user", settings.nats_user.as_ref().map_or_else(String::new, Clone::clone)),
        ("nats_password_file", path_text(settings.nats_password_file.as_ref())),
        ("connect_timeout_ms", settings.connect_timeout_ms.to_string()),
        ("publish_timeout_ms", settings.publish_timeout_ms.to_string()),
        ("ping_interval_ms", settings.ping_interval_ms.to_string()),
        ("max_in_flight_batches", settings.max_in_flight_batches.to_string()),
        ("max_events_per_batch", settings.max_events_per_batch.to_string()),
        ("max_agent_cost_per_minute", settings.max_agent_cost_per_minute.to_string()),
        ("max_orders_fetches", settings.max_orders_fetches.to_string()),
        ("packages_dir", path_text(settings.packages_dir.as_ref())),
        ("max_package_fetches", settings.max_package_fetches.to_string()),
        ("backoff_initial_ms", settings.backoff_initial_ms.to_string()),
        ("backoff_max_ms", settings.backoff_max_ms.to_string()),
    ]
    .into_iter()
    .map(|(key, value)| (key.to_owned(), value))
    .collect()
}


/// The three NATS files are never the heartbeat file: a touch would bump the mtime of a secret.
pub fn check_heartbeat_clash(settings: &GatewaySettings, heartbeat: Option<&Path>) -> Result<(), SettingsError> {
    [
        ("nats_ca_file", settings.nats_ca_file.as_deref()),
        ("nats_credentials_file", settings.nats_credentials_file.as_deref()),
        ("nats_password_file", settings.nats_password_file.as_deref()),
    ]
    .into_iter()
    .try_for_each(|(field, file)| {
        if heartbeat.is_some() && file == heartbeat {
            Err(SettingsError::Invalid {
                field,
                reason: "must differ from heartbeat_file",
            })
        } else {
            Ok(())
        }
    })
}


pub fn validate_subscriber(guard: SettingsGuard) -> Subscriber<GatewaySettings> {
    let cap = Arc::clone(&guard.package_cap);
    Subscriber {
        section: SECTION.to_owned(),
        validate: Box::new(move |settings| {
            validate_settings(settings)
                .and_then(|()| check_heartbeat_clash(settings, guard.heartbeat.as_deref()))
                .and_then(|()| check_packages_reserved(settings, &guard.reserved))
                .map_err(BoxError::from)
        }),
        apply: Box::new(move |settings| cap.store(settings.max_package_fetches, Ordering::SeqCst)),
    }
}


/// Fails when the file is unreadable or its first settings are invalid; a later invalid file is refused by `reload` and the old settings stay.
pub fn open_settings(path: PathBuf, audit: Box<SharedAuditFn>, context: ReloadContext) -> Result<ReloadEngine<GatewaySettings>, GatewayError> {
    open_settings_guarding(path, audit, context, None)
}


/// `open_settings` whose reloads also refuse a NATS file equal to the heartbeat file.
pub fn open_settings_guarding(
    path: PathBuf,
    audit: Box<SharedAuditFn>,
    context: ReloadContext,
    heartbeat: Option<PathBuf>,
) -> Result<ReloadEngine<GatewaySettings>, GatewayError> {
    open_settings_guarded(
        path,
        audit,
        context,
        SettingsGuard {
            heartbeat,
            ..SettingsGuard::default()
        },
    )
}


/// The first settings and every reload are checked against the guard; each applied reload writes the live package cap.
pub fn open_settings_guarded(
    path: PathBuf,
    audit: Box<SharedAuditFn>,
    context: ReloadContext,
    guard: SettingsGuard,
) -> Result<ReloadEngine<GatewaySettings>, GatewayError> {
    let reserved = guard.reserved.clone();
    let cap = Arc::clone(&guard.package_cap);
    let engine = open_engine(
        Box::new(move || load_file(&path)),
        settings_state,
        vec![validate_subscriber(guard)],
        audit,
        context,
    )?;
    let first = current_config(&engine);
    validate_settings(&first)?;
    check_packages_reserved(&first, &reserved)?;
    cap.store(first.max_package_fetches, Ordering::SeqCst);
    Ok(engine)
}
