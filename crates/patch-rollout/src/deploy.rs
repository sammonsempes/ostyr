//! The wave decision: which devices of one deployment may be told now, and when it stops. Pure, no clock and no store.

use crate::error::RunError;
use crate::types::{Decision, Deployment, DeviceRun, DeviceStatus, FailureReason, HaltReason, StatusMap, Wave};
use std::collections::BTreeSet;
use time::{Duration, OffsetDateTime};


pub const ROLLBACK_FAILED: &str = "rollback_failed";


pub const INTERRUPTED: &str = "interrupted";


pub const PROTECTED_PACKAGE_LOST: &str = "protected_package_lost";


pub const TOO_MANY_FAILURES: &str = "too_many_failures";


/// The reason of an outcome word; any word but the three that stop at once is a plain failure.
pub fn failure_reason(word: &str) -> FailureReason {
    match word {
        ROLLBACK_FAILED => FailureReason::RollbackFailed,
        INTERRUPTED => FailureReason::Interrupted,
        PROTECTED_PACKAGE_LOST => FailureReason::ProtectedPackageLost,
        _ => FailureReason::Other,
    }
}


/// The fixed word of a stop, for an answer, an audit or a page.
pub fn halt_word(reason: HaltReason) -> &'static str {
    match reason {
        HaltReason::RollbackFailed => ROLLBACK_FAILED,
        HaltReason::Interrupted => INTERRUPTED,
        HaltReason::ProtectedPackageLost => PROTECTED_PACKAGE_LOST,
        HaltReason::TooManyFailures => TOO_MANY_FAILURES,
    }
}


/// Exactly one run per device of the deployment, all of its tenant: a missing one is refused, never read as not issued.
pub fn statuses_of<'runs>(deployment: &Deployment, runs: &'runs [DeviceRun]) -> Result<StatusMap<'runs>, RunError> {
    let known: BTreeSet<&str> = deployment.waves.iter().flat_map(|wave| wave.devices.iter().map(String::as_str)).collect();
    let statuses = runs.iter().try_fold(StatusMap::new(), |mut seen, run| {
        if run.tenant != deployment.tenant {
            Err(RunError::TenantMismatch)
        } else if !known.contains(run.device.as_str()) {
            Err(RunError::UnknownDevice)
        } else if seen.insert(run.device.as_str(), run.status).is_some() {
            Err(RunError::RepeatedDevice)
        } else {
            Ok(seen)
        }
    })?;
    if statuses.len() == known.len() {
        Ok(statuses)
    } else {
        Err(RunError::MissingDevice)
    }
}


pub fn wave_statuses<'a>(wave: &'a Wave, statuses: &'a StatusMap<'a>) -> impl Iterator<Item = (&'a String, DeviceStatus)> {
    wave.devices
        .iter()
        .filter_map(|device| statuses.get(device.as_str()).map(|status| (device, *status)))
}


/// A failure that stops at once whatever the threshold, else the failure that passes the threshold, counted over the whole deployment.
pub fn halt_of(deployment: &Deployment, statuses: &StatusMap<'_>) -> Option<Decision> {
    let failures: Vec<(usize, FailureReason)> = deployment
        .waves
        .iter()
        .enumerate()
        .flat_map(|(index, wave)| wave_statuses(wave, statuses).map(move |(_, status)| (index, status)))
        .filter_map(|(index, status)| match status {
            DeviceStatus::Failed { reason } => Some((index, reason)),
            _ => None,
        })
        .collect();
    failures
        .iter()
        .find_map(|(wave, reason)| match reason {
            FailureReason::RollbackFailed => Some((*wave, HaltReason::RollbackFailed)),
            FailureReason::Interrupted => Some((*wave, HaltReason::Interrupted)),
            FailureReason::ProtectedPackageLost => Some((*wave, HaltReason::ProtectedPackageLost)),
            FailureReason::Other => None,
        })
        .or_else(|| {
            failures
                .get(deployment.stop_after_failures)
                .map(|(wave, _)| (*wave, HaltReason::TooManyFailures))
        })
        .map(|(wave, reason)| Decision::Stopped { wave, reason })
}


/// The time of the last success of a wave, once every one of its devices succeeded.
pub fn wave_success(wave: &Wave, statuses: &StatusMap<'_>) -> Option<OffsetDateTime> {
    wave_statuses(wave, statuses)
        .map(|(_, status)| match status {
            DeviceStatus::Succeeded { at } => Some(at),
            _ => None,
        })
        .collect::<Option<Vec<OffsetDateTime>>>()
        .and_then(|times| times.into_iter().max())
}


/// What this wave holds the deployment on, or `None` once the next wave may open.
pub fn wave_hold(index: usize, wave: &Wave, statuses: &StatusMap<'_>, now: OffsetDateTime) -> Option<Decision> {
    let fresh: Vec<String> = wave_statuses(wave, statuses)
        .filter(|(_, status)| *status == DeviceStatus::NotIssued)
        .map(|(device, _)| device.clone())
        .collect();
    if fresh.is_empty() {
        wave_success(wave, statuses).map_or(Some(Decision::Waiting { wave: index }), |last| {
            let until = last.saturating_add(Duration::seconds(i64::from(wave.soak_seconds)));
            (now < until).then_some(Decision::Soaking { wave: index, until })
        })
    } else {
        Some(Decision::Issue { wave: index, devices: fresh })
    }
}


/// Decides one deployment: a stop first, then the first wave that is not over. A device already issued is never listed again.
pub fn next_devices(deployment: &Deployment, runs: &[DeviceRun], now: OffsetDateTime) -> Result<Decision, RunError> {
    let statuses = statuses_of(deployment, runs)?;
    let decision = halt_of(deployment, &statuses)
        .or_else(|| {
            deployment
                .waves
                .iter()
                .enumerate()
                .find_map(|(index, wave)| wave_hold(index, wave, &statuses, now))
        })
        .unwrap_or(Decision::Complete);
    Ok(decision)
}
