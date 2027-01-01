use crate::event_model::COLLECTOR_MODULE;
use crate::forward::{clean_text, file_bytes};
use crate::forward_model::MAX_AGENT_SPOOL_BYTES;
use crate::redfish_events_model::{
    RedfishCycle, RedfishError, MAX_DEVICES_PER_CYCLE, MAX_NAME_BYTES, MAX_REASONS, MAX_REASON_BYTES, ROLE_ADMINISTRATOR, ROLE_NOT_ADMINISTRATOR,
    ROLE_UNKNOWN,
};
use crate::types::PollFn;
use agent_channel::spool::{append_back, suffixed, SENDING_SUFFIX};
use core_export::collector_line::REDFISH_HEALTH_DATASET;
use core_export::ecs::{blank_event, to_json, EcsEvent, EventFields};
use core_export::types::LabelMap;
use core_pg::scope::TenantScope;
use hardware_health::error::FetchError;
use hardware_health::model::{BlindReason, DeviceReport, Health, RedfishDevice, RedfishLimits, RoleCheck};
use hardware_health::redfish_devices::parse_devices;
use std::path::Path;
use time::OffsetDateTime;


/// The device list of a devices file text; a refusal carries no file text.
pub fn load_devices(text: &str) -> Result<Vec<RedfishDevice>, RedfishError> {
    parse_devices(text).map_err(RedfishError::Devices)
}


pub fn health_word(health: &Health) -> &'static str {
    match health {
        Health::Healthy => "healthy",
        Health::Degraded(_) => "degraded",
        Health::Failing => "failing",
        Health::PredictiveFailure(_) => "predictive_failure",
        Health::BlindSpot(_) => "blind_spot",
    }
}


pub fn role_word(role: RoleCheck) -> &'static str {
    match role {
        RoleCheck::NotAdministrator => ROLE_NOT_ADMINISTRATOR,
        RoleCheck::Administrator => ROLE_ADMINISTRATOR,
        RoleCheck::Unknown => ROLE_UNKNOWN,
    }
}


/// A fixed word for a blind spot, or the cleaned and cut field name when the reason names one.
pub fn blind_text(reason: &BlindReason) -> String {
    match reason {
        BlindReason::ExitStatusMissing => "exit_status_missing".to_owned(),
        BlindReason::CommandFailed(_) => "command_failed".to_owned(),
        BlindReason::NoVerdict => "no_verdict".to_owned(),
        BlindReason::UnknownFormat => "unknown_format".to_owned(),
        BlindReason::UnreadableHealthField(field) => clean_text(field, MAX_REASON_BYTES),
        BlindReason::TooManyAttributes => "too_many_attributes".to_owned(),
    }
}


/// The error word of a failed poll, never `Display` text.
pub fn error_word(error: &FetchError) -> &'static str {
    match error {
        FetchError::InvalidDevice { .. } => "device",
        FetchError::Password(_) => "password",
        FetchError::CaFile(_) => "ca_file",
        FetchError::CaInvalid(_) => "ca_invalid",
        FetchError::DevicesTooLarge { .. } | FetchError::Devices { .. } | FetchError::TooManyDevices { .. } | FetchError::Tenant(_) => "other",
    }
}


pub fn reasons_of(health: &Health) -> &[String] {
    match health {
        Health::Degraded(reasons) | Health::PredictiveFailure(reasons) => reasons,
        Health::BlindSpot(_) | Health::Failing | Health::Healthy => &[],
    }
}


pub fn event_with(labels: LabelMap, now: OffsetDateTime) -> EcsEvent {
    EcsEvent {
        event: EventFields {
            kind: Some("event".to_owned()),
            module: Some(COLLECTOR_MODULE.to_owned()),
            dataset: Some(REDFISH_HEALTH_DATASET.to_owned()),
            ..EventFields::default()
        },
        labels,
        ..blank_event(now)
    }
}


pub fn common_labels(device: &str, health: &str, unverified_tls: bool, role: &str) -> Vec<(String, String)> {
    vec![
        ("redfish_device".to_owned(), clean_text(device, MAX_NAME_BYTES)),
        ("redfish_health".to_owned(), health.to_owned()),
        ("unverified_tls".to_owned(), unverified_tls.to_string()),
        ("redfish_role".to_owned(), role.to_owned()),
    ]
}


/// One state event of a device report: the verdict, at most `MAX_REASONS` cleaned and cut reasons, and the count left out.
pub fn health_event(report: &DeviceReport, now: OffsetDateTime) -> EcsEvent {
    let reasons = reasons_of(&report.health);
    let omitted = reasons.len().saturating_sub(MAX_REASONS);
    let reason_labels = reasons
        .iter()
        .take(MAX_REASONS)
        .enumerate()
        .map(|(index, reason)| (format!("redfish_reason_{index}"), clean_text(reason, MAX_REASON_BYTES)));
    let blind_label = match &report.health {
        Health::BlindSpot(reason) => Some(("redfish_blind".to_owned(), blind_text(reason))),
        Health::Degraded(_) | Health::PredictiveFailure(_) | Health::Failing | Health::Healthy => None,
    };
    let labels: LabelMap = common_labels(&report.device, health_word(&report.health), report.unverified_tls, role_word(report.role))
        .into_iter()
        .chain([("redfish_reasons_omitted".to_owned(), omitted.to_string())])
        .chain(reason_labels)
        .chain(blind_label)
        .collect();
    event_with(labels, now)
}


/// The blind-spot event of a device whose poll failed before any document: a fixed error word and no text of the failure.
pub fn error_event(device: &RedfishDevice, error: &FetchError, now: OffsetDateTime) -> EcsEvent {
    let labels: LabelMap = common_labels(&device.name, "blind_spot", device.insecure_skip_verify, ROLE_UNKNOWN)
        .into_iter()
        .chain([("redfish_error".to_owned(), error_word(error).to_owned())])
        .collect();
    event_with(labels, now)
}


/// True when the agent spool and its sending file together hold at least `MAX_AGENT_SPOOL_BYTES`.
pub fn spool_is_full(spool: &Path) -> Result<bool, RedfishError> {
    let pending = file_bytes(spool)?.saturating_add(file_bytes(&suffixed(spool, SENDING_SUFFIX))?);
    Ok(pending >= MAX_AGENT_SPOOL_BYTES)
}


/// The event of one poll and whether the poll failed.
pub fn poll_event(device: &RedfishDevice, tenant: &TenantScope, limits: &RedfishLimits, now: OffsetDateTime, poll: PollFn) -> (EcsEvent, bool) {
    match poll(device, tenant, limits) {
        Ok(report) => (health_event(&report, now), false),
        Err(error) => (error_event(device, &error, now), true),
    }
}


/// One blocking call polling at most `MAX_DEVICES_PER_CYCLE` devices from `start` and appending their events in one write; the spool is checked before the first poll and before the append.
pub fn redfish_cycle(
    devices: &[RedfishDevice],
    start: usize,
    tenant: &TenantScope,
    limits: &RedfishLimits,
    spool: &Path,
    now: OffsetDateTime,
    poll: PollFn,
) -> Result<RedfishCycle, RedfishError> {
    let total = devices.len();
    let first = start % total.max(1);
    if spool_is_full(spool)? {
        tracing::warn!(total, "the agent spool is full, no redfish device is polled");
        Ok(RedfishCycle {
            deferred: total as u64,
            refused_full: 1,
            next_start: first,
            ..RedfishCycle::default()
        })
    } else {
        let results = devices
            .iter()
            .cycle()
            .skip(first)
            .take(total.min(MAX_DEVICES_PER_CYCLE))
            .map(|device| poll_event(device, tenant, limits, now, poll))
            .collect::<Vec<_>>();
        let polled = results.len();
        let errors = results.iter().filter(|(_, failed)| *failed).count() as u64;
        if errors > 0 {
            tracing::warn!(errors, "redfish devices could not be polled");
        }
        let lines = results.iter().map(|(event, _)| to_json(event)).collect::<Result<Vec<_>, _>>()?;
        let full_now = spool_is_full(spool)?;
        let appended = if full_now || lines.is_empty() {
            0
        } else {
            append_back(lines.into_iter().map(Ok), spool)?;
            polled as u64
        };
        Ok(RedfishCycle {
            polled: polled as u64,
            appended,
            deferred: (total - polled) as u64,
            refused_full: u64::from(full_now),
            errors,
            next_start: (first + polled) % total.max(1),
        })
    }
}
