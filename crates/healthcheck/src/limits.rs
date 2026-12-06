//! Fixed bounds of the arguments and of the clock skew.

pub const DEADLINE_MIN_MS: u64 = 100;


pub const DEADLINE_MAX_MS: u64 = 30_000;


pub const AGE_MIN_SECONDS: u64 = 1;


pub const AGE_MAX_SECONDS: u64 = 86_400;


pub const MAX_NUMBER_DIGITS: usize = 5;


pub const MAX_PATH_BYTES: usize = 4096;


pub const FUTURE_SKEW_SECONDS: u64 = 60;


pub const STATUS_OK: u8 = 0;


pub const STATUS_FAILED: u8 = 1;
