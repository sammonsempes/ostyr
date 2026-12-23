use agent_command::error::SignError;
use agent_command::types::BoxError;
use core_config::error::ConfigError;
use thiserror::Error;


/// The label of the deployment file in every refusal, never its path.
pub const DEPLOYMENTS_FILE: &str = "deployments";


pub const TOO_LARGE: &str = "too_large";


pub const NOT_UTF8: &str = "not_utf8";


pub const FORBIDDEN_CHARACTER: &str = "percent signs and comments are not allowed";


pub const INVALID_DOCUMENT: &str = "the document is not a valid deployment file";


pub const DUPLICATE_KEY: &str = "duplicate_key";


pub const NOT_DECIMAL: &str = "not_a_plain_decimal_number";


pub const TOO_DEEP: &str = "too_deep";


pub const TOO_MANY_DEPLOYMENTS: &str = "too_many_deployments";


pub const TOO_MANY_WAVES: &str = "too_many_waves";


pub const TOO_MANY_WAVE_DEVICES: &str = "too_many_wave_devices";


pub const TOO_MANY_DEVICES: &str = "too_many_devices";


pub const BAD_TENANT: &str = "bad_tenant";


pub const NO_DEPLOYMENT: &str = "no_deployment";


pub const BAD_NAME: &str = "bad_name";


pub const DUPLICATE_NAME: &str = "duplicate_name";


pub const STOP_AFTER_FAILURES_OVER: &str = "stop_after_failures_over";


pub const NO_WAVE: &str = "no_wave";


pub const EMPTY_WAVE: &str = "empty_wave";


pub const SOAK_OVER: &str = "soak_seconds_over";


pub const BAD_DEVICE: &str = "bad_device";


pub const DUPLICATE_DEVICE: &str = "duplicate_device";


#[derive(Debug, Error, PartialEq, Eq)]
pub enum ValidationError {
    #[error("ring `{ring}` names the unknown group `{group}`")]
    UnknownGroup { ring: String, group: String },
    #[error("ring `{ring}` names no device")]
    EmptyRing { ring: String },
    #[error("device `{device}` is in the rings `{first}` and `{second}`")]
    DeviceInTwoRings { device: String, first: String, second: String },
    #[error("device `{device}` is in the groups `{first}` and `{second}`")]
    DeviceInTwoGroups { device: String, first: String, second: String },
    #[error("the ring name `{ring}` is used twice")]
    DuplicateRing { ring: String },
    #[error("ring `{ring}` allows {percent} percent of failures, over 100")]
    PercentOver { ring: String, percent: usize },
    #[error("too many {what}: the cap is {max}")]
    TooMany { what: &'static str, max: usize },
}


#[derive(Debug, Error)]
pub enum PolicyError {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error("invalid rollout policy: {0}")]
    Invalid(#[from] ValidationError),
}


#[derive(Debug, Error, PartialEq, Eq)]
pub enum RolloutError {
    #[error("a state of tenant `{found}` was given for the policy of tenant `{expected}`")]
    TenantMismatch { expected: String, found: String },
    #[error("a state names the ring `{ring}` which is not in the policy")]
    UnknownRingState { ring: String },
    #[error("two states were given for the ring `{ring}`")]
    DuplicateRingState { ring: String },
    #[error("two states were given for the device `{device}`")]
    DuplicateDeviceState { device: String },
}


#[derive(Debug, Error)]
pub enum StepError {
    #[error("the reboot deadline is outside the command lifetime plus the window")]
    DeadlineOutOfBounds,
    #[error("cannot draw a nonce: {0}")]
    Nonce(#[source] getrandom::Error),
    #[error("cannot sign: {0}")]
    Sign(#[source] SignError),
    #[error("cannot get the next sequence: {0}")]
    Sequence(#[source] BoxError),
}


#[derive(Debug, Error)]
pub enum CommandError {
    #[error(transparent)]
    Rollout(#[from] RolloutError),
    #[error("the clock is before the Unix epoch")]
    ClockBeforeEpoch,
    #[error("the command lifetime must be between 1 and {max} seconds")]
    LifetimeOutOfBounds { max: u64 },
    #[error("the window must be at most {max} seconds")]
    WindowOutOfBounds { max: u64 },
    #[error("stopped after signing {signed} commands: {source}")]
    Batch {
        signed: usize,
        #[source]
        source: StepError,
    },
}


/// Why the runs given to `next_devices` decide nothing: fixed words, never a tenant or a device.
#[derive(Debug, Clone, Copy, Error, PartialEq, Eq)]
pub enum RunError {
    #[error("tenant_mismatch")]
    TenantMismatch,
    #[error("unknown_device")]
    UnknownDevice,
    #[error("repeated_device")]
    RepeatedDevice,
    #[error("missing_device")]
    MissingDevice,
}
