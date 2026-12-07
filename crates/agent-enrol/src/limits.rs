/// Shortest lifetime of an issued code, in minutes.
pub const MIN_TTL_MINUTES: u32 = 1;


/// Longest lifetime of an issued code, in minutes.
pub const MAX_TTL_MINUTES: u32 = 1_440;


/// Lifetime of an issued code when `--ttl` is absent, in minutes.
pub const DEFAULT_TTL_MINUTES: u32 = 60;


pub const SECONDS_PER_MINUTE: u64 = 60;


/// Shortest time a claim holds a code.
pub const MIN_CLAIM_SECONDS: u64 = 10;


/// Longest time a claim holds a code.
pub const MAX_CLAIM_SECONDS: u64 = 300;


/// Unspent rows of one tenant, open or not yet purged, at which `issue` refuses.
pub const MAX_OPEN_CODES_PER_TENANT: i64 = 64;


/// A code is burnt after this many claims.
pub const MAX_CLAIMS: i32 = 5;


/// A spent row is kept this many days as the record of the identity it minted, then purged by the next issue of its tenant.
pub const SPENT_RETENTION_DAYS: i32 = 30;


pub const CODE_BYTES: usize = 16;


/// 16 bytes in lowercase hex.
pub const CODE_CHARS: usize = 32;


pub const DIGEST_BYTES: usize = 32;


pub const SERIAL_BYTES: usize = 16;


/// Highest bit of the first serial byte: set would make the DER integer negative.
pub const SERIAL_SIGN_BIT: u8 = 0x80;


pub const AGENT_ID_PREFIX: &str = "android-";


/// 16 random bytes in lowercase hex.
pub const AGENT_ID_HEX_CHARS: usize = 32;


pub const MAX_TTL_DIGITS: usize = 4;


pub const MAX_SETTINGS_BYTES: u64 = 16_384;


pub const MAX_PATH_CHARS: usize = 255;


pub const MAX_CA_BYTES: u64 = 65_536;


/// A CSR in PEM is refused above this size before any decoding.
pub const MAX_CSR_PEM_BYTES: usize = 4_096;


/// An uncompressed P-256 point: `0x04`, X and Y.
pub const P256_POINT_BYTES: usize = 65;


pub const UNCOMPRESSED_POINT_TAG: u8 = 4;


/// Longest validity the service signs, in days.
pub const MAX_VALIDITY_DAYS: u32 = 825;


/// `not_before` is set this far in the past so a device clock a little behind still accepts the certificate.
pub const BACKDATE_MINUTES: i64 = 5;


/// Bit forced on in the first serial byte: the DER integer stays positive and non-zero.
pub const SERIAL_NONZERO_BIT: u8 = 0x40;


pub const SERIAL_VALUE_MASK: u8 = 0x7f;


/// Claim statements running at once, all sources together.
pub const ENROL_DB_PERMITS: usize = 8;


/// Largest private key file read for the signing authority.
pub const MAX_KEY_BYTES: u64 = 16_384;


/// The enrolment request body, read before any parse (core-api's own cap is the same).
pub const MAX_BODY_BYTES: usize = 16_384;


/// Times the audit log lock is tried before `issue-code` gives up.
pub const LOCK_ATTEMPTS: u32 = 20;


/// Pause between two tries of the audit log lock, in milliseconds.
pub const LOCK_PAUSE_MILLIS: u64 = 250;
