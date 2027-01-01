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


pub const MAX_SERVER_NAME_BYTES: usize = 253;


pub const MAX_REQUEST_PATH_BYTES: usize = 256;


pub const CA_MAX_BYTES: u64 = 65_536;


pub const CA_MAX_CERTIFICATES: usize = 16;


pub const REPLY_LINE_MAX: usize = 128;


pub const IO_STEPS_MAX: usize = 4096;


pub const STATUS_DIGITS: usize = 3;


pub const STATUS_HEALTHY: u16 = 200;


pub const DECIMAL_BASE_U16: u16 = 10;


pub const ALPN_HTTP11: &[u8] = b"http/1.1";
