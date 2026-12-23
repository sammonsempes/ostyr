//! Every cap of the crate.

pub const DEFAULT_MAX_RINGS: usize = 32;


pub const DEFAULT_MAX_GROUPS: usize = 1024;


pub const DEFAULT_MAX_DEVICES: usize = 100_000;


/// The longest window a caller may pass to signing: one week.
pub const MAX_WINDOW_SECONDS: u64 = 604_800;


pub const PERCENT: usize = 100;


/// The deployment file, in bytes; also the cap of its read.
pub const MAX_DEPLOYMENT_FILE_BYTES: usize = 65_536;


pub const MAX_DEPLOYMENTS: usize = 64;


pub const MAX_WAVES: usize = 8;


pub const MAX_WAVE_DEVICES: usize = 256;


pub const MAX_DEPLOYMENT_DEVICES: usize = 1_024;


/// The longest soak between two waves: one week.
pub const MAX_SOAK_SECONDS: u32 = 604_800;


pub const MAX_STOP_AFTER_FAILURES: usize = 16;


pub const MAX_DEPLOYMENT_NAME_BYTES: usize = 64;


/// Caps checked when a policy loads (`max_groups`, and `max_devices` over all groups) and on every call (`max_rings`, `max_devices`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RolloutLimits {
    pub max_rings: usize,
    pub max_groups: usize,
    pub max_devices: usize,
}


impl Default for RolloutLimits {
    fn default() -> Self {
        Self {
            max_rings: DEFAULT_MAX_RINGS,
            max_groups: DEFAULT_MAX_GROUPS,
            max_devices: DEFAULT_MAX_DEVICES,
        }
    }
}
