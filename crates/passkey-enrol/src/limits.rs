/// Shortest lifetime of an issued code.
pub const MIN_TTL_SECONDS: u64 = 300;


/// Longest lifetime of an issued code.
pub const MAX_TTL_SECONDS: u64 = 86_400;


/// Shortest time a claim holds a code.
pub const MIN_CEREMONY_SECONDS: u64 = 60;


/// Longest time a claim holds a code.
pub const MAX_CEREMONY_SECONDS: u64 = 600;


/// Rows of one tenant, open or not yet purged, at which `issue` refuses.
pub const MAX_OPEN_CODES_PER_TENANT: i64 = 64;


/// A code is burnt after this many claims.
pub const MAX_CLAIMS: i32 = 5;


pub const CODE_BYTES: usize = 32;


/// 32 bytes in base64url without padding.
pub const CODE_CHARS: usize = 43;


pub const DIGEST_BYTES: usize = 32;


pub const MAX_USER_ID_CHARS: usize = 32;
