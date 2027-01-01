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


/// Encoded length of `attestationObject` and `clientDataJSON` (4 096 decoded bytes).
pub const ENCODED_BLOB_MAX: usize = 5_462;


pub const ENCODED_ID_MAX: usize = 1_366;


pub const CREDENTIAL_BODY_MAX: usize = 16_384;


pub const TRANSPORTS_MAX: usize = 8;


pub const CLIENT_DATA_KEYS_MAX: usize = 16;


pub const CREDENTIAL_ID_MAX: usize = 1_023;


pub const RP_ID_HASH_BYTES: usize = 32;


pub const FLAGS_INDEX: usize = 32;


pub const CREDENTIAL_LENGTH_INDEX: usize = 53;


pub const CREDENTIAL_ID_START: usize = 55;


pub const FLAG_USER_PRESENT: u8 = 0x01;


pub const FLAG_USER_VERIFIED: u8 = 0x04;


pub const FLAG_ATTESTED: u8 = 0x40;


pub const BYTE_BITS: u32 = 8;


pub const CHALLENGE_ENCODED_MIN: usize = 22;


pub const CHALLENGE_ENCODED_MAX: usize = 171;


pub const USER_HANDLE_ENCODED_MAX: usize = 86;


pub const OPTIONS_BODY_MAX: usize = 16_384;


/// Entries of Zitadel's `excludeCredentials` that are read, good or bad; every later one is left out unread.
pub const EXCLUDED_MAX: usize = 32;


pub const ES256: i32 = -7;


pub const RS256: i32 = -257;


pub const MILLIS_PER_SECOND: u64 = 1_000;


/// Reply cap of one Zitadel call (the creation options alone are capped at `OPTIONS_BODY_MAX`).
pub const ZITADEL_REPLY_MAX: u64 = 32_768;


pub const USER_NAME_CHARS_MAX: usize = 64;


pub const PASSKEY_NAME_PREFIX: &str = "Ostyr enrolment";


pub const DATE_CHARS_MAX: usize = 10;


/// Pending ceremonies one folded source may hold.
pub const ENROL_STARTS_PER_SOURCE: usize = 4;


/// Pending ceremonies one tenant may hold.
pub const ENROL_PENDING_PER_TENANT: usize = 16;


/// Pending ceremonies in the whole service.
pub const ENROL_PENDING_MAX: usize = 64;


/// Claim statements running at once.
pub const ENROL_DB_PERMITS: usize = 8;


/// How long a started ceremony (and its claim) holds a code.
pub const ENROL_CEREMONY_SECONDS: u64 = 300;


pub const CEREMONY_ID_BYTES: usize = 32;


/// Finish runs one folded source may have in flight.
pub const ENROL_FINISH_PER_SOURCE: usize = 2;


/// Finish runs in flight in the whole service.
pub const ENROL_FINISH_MAX: usize = 16;


/// The recorded ids file is a flat file of about 20 short lines.
pub const RECORDED_FILE_MAX: u64 = 8_192;


pub const SELFCHECK_SECONDS: u64 = 60;


/// Entries of one search reply that are parsed; one more is `extra_token` or `key_present` and nothing of the list is read further.
pub const LIST_ENTRIES_MAX: usize = 16;


/// Zitadel calls one check makes: two searches and one user read.
pub const SELFCHECK_CALLS: u64 = 3;


pub const MICROS_PER_SECOND: u64 = 1_000_000;


pub const NANOS_PER_MICRO: i128 = 1_000;


/// Tick count at which the ticker stops (a deterministic exit; about 1 900 years at one tick a minute).
pub const SELFCHECK_ROUNDS: u64 = 1_000_000_000;


/// Checks in a row without an answer before an outage is told: a restart of the server is shorter.
pub const UNAVAILABLE_CHECKS: u32 = 10;


/// Checks in a row that Zitadel refuses before it is told.
pub const REFUSED_CHECKS: u32 = 2;


/// Alerts waiting for a store that failed: the oldest are dropped, counted and warned, beyond this.
pub const PENDING_ALERTS_MAX: usize = 1_024;


/// An uncompressed P-256 point: `04 || x || y`.
pub const POINT_BYTES: usize = 65;


/// One affine coordinate of P-256.
pub const COORDINATE_BYTES: usize = 32;


/// Random credential id of the decoy passkey.
pub const DECOY_CREDENTIAL_BYTES: usize = 32;


/// The credential id length as the two big-endian bytes of authenticator data.
pub const DECOY_CREDENTIAL_LENGTH: [u8; 2] = [0, 32];


/// Signature counter (4 bytes) then AAGUID (16 bytes), all zero.
pub const COUNTER_AND_AAGUID_BYTES: usize = 20;


/// SEC1 tag of an uncompressed point.
pub const POINT_TAG: u8 = 4;


/// COSE EC2 key head: map of 5, kty 2, alg -7, crv 1, then the key `x` as a 32-byte string.
pub const COSE_HEAD: [u8; 10] = [0xA5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20];


/// COSE key `y` label and the head of its 32-byte string.
pub const COSE_Y_HEAD: [u8; 3] = [0x22, 0x58, 0x20];
