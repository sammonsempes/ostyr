use hardware_health::error::FetchError;
use std::io;
use thiserror::Error;


pub const MAX_DEVICES_PER_CYCLE: usize = 64;


pub const MAX_REASONS: usize = 8;


pub const MAX_REASON_BYTES: usize = 128;


pub const MAX_NAME_BYTES: usize = 64;


pub const ROLE_NOT_ADMINISTRATOR: &str = "not_administrator";


pub const ROLE_ADMINISTRATOR: &str = "administrator";


pub const ROLE_UNKNOWN: &str = "unknown";


/// Counts of one call; `next_start` is the index the next call starts from so no device starves.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RedfishCycle {
    pub polled: u64,
    pub appended: u64,
    pub deferred: u64,
    pub refused_full: u64,
    pub errors: u64,
    pub next_start: usize,
}


#[derive(Debug, Error)]
pub enum RedfishError {
    #[error("the redfish device file is refused")]
    Devices(#[source] FetchError),
    #[error("the agent spool cannot be read or written")]
    Spool(#[from] io::Error),
    #[error("a redfish event cannot be encoded")]
    Encode(#[from] core_export::error::ExportError),
}
