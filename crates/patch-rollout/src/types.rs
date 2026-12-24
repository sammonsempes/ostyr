use agent_command::model::{KeyClass, PackageManager};
use agent_command::types::BoxError;
use serde::Deserialize;
use std::collections::BTreeMap;
use time::OffsetDateTime;


/// The injected sequence counter: given an agent id and a key class it returns the next number of that agent and class, or the store failure.
pub type SequenceFn<'counter> = dyn FnMut(&str, KeyClass) -> Result<u64, BoxError> + 'counter;


/// What the reload engine holds: `None` until a first good file loads (the platform answers 503).
pub type LoadedDeployments = Option<DeploymentFile>;


/// The status of each device of one deployment, by device id.
pub type StatusMap<'runs> = BTreeMap<&'runs str, DeviceStatus>;


/// `file_digest` is the SHA-256 of the exact bytes read, for the audit only; a run is keyed by `Deployment::entry_digest`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeploymentFile {
    pub tenant: String,
    pub file_digest: String,
    pub deployments: Vec<Deployment>,
}


/// `entry_digest` is the SHA-256 of this entry's own validated values, in file order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Deployment {
    pub tenant: String,
    pub name: String,
    pub manager: PackageManager,
    pub package: String,
    pub version: String,
    pub service: Option<String>,
    pub settle_seconds: u32,
    pub stop_after_failures: usize,
    pub waves: Vec<Wave>,
    pub entry_digest: String,
}


/// `soak_seconds` runs from the last success of this wave to the opening of the next one, or to `Complete` after the last wave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wave {
    pub devices: Vec<String>,
    pub soak_seconds: u32,
}


#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawFile {
    pub tenant: String,
    pub deployments: Vec<RawDeployment>,
}


#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawDeployment {
    pub name: String,
    pub manager: ManagerWord,
    pub package: String,
    pub version: String,
    #[serde(default, deserialize_with = "crate::deploy_file::written_text")]
    pub service: Option<String>,
    #[serde(default)]
    pub settle_seconds: u32,
    #[serde(default)]
    pub stop_after_failures: usize,
    pub waves: Vec<RawWave>,
}


#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawWave {
    pub devices: Vec<String>,
    #[serde(default)]
    pub soak_seconds: u32,
}


/// The manager as written in the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ManagerWord {
    Apt,
    Winget,
}


/// The three reasons that stop a deployment at once, and every other one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureReason {
    RollbackFailed,
    Interrupted,
    ProtectedPackageLost,
    Other,
}


/// `Succeeded::at` is the platform's receive time, never an agent-reported one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceStatus {
    NotIssued,
    Issued { sequence: u64, issued_at: OffsetDateTime },
    Succeeded { at: OffsetDateTime },
    Failed { reason: FailureReason },
}


/// One device of one run; the caller gives exactly one per device of the deployment, `NotIssued` written out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceRun {
    pub tenant: String,
    pub device: String,
    pub status: DeviceStatus,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HaltReason {
    RollbackFailed,
    Interrupted,
    ProtectedPackageLost,
    TooManyFailures,
}


/// `wave` is the index in the file, from 0; `Waiting` holds on a device that has not succeeded, `Soaking` on the clock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Issue { wave: usize, devices: Vec<String> },
    Waiting { wave: usize },
    Soaking { wave: usize, until: OffsetDateTime },
    Stopped { wave: usize, reason: HaltReason },
    Complete,
}
