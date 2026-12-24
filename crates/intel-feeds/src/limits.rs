pub const MAX_LINE_BYTES: usize = 16_384;


pub const MAX_OBJECT_BYTES: usize = 65_536;


pub const MAX_DOCUMENT_BYTES: usize = 67_108_864;


pub const MAX_MISP_ATTRIBUTES: usize = 100_000;


pub const MAX_PATTERN_BYTES: usize = 4_096;


pub const MAX_COMPARISONS_PER_PATTERN: usize = 64;


pub const MAX_TAGS_PER_FIELD: usize = 16;


pub const MAX_TAG_BYTES: usize = 64;


pub const MAX_REPORTED_SKIPS: usize = 20;


pub const MAX_URL_BYTES: usize = 2_048;


pub const MAX_CONFIDENCE: u8 = 100;


pub const DEFAULT_CONFIDENCE: u8 = 50;


pub const MD5_HEX_LENGTH: usize = 32;


pub const SHA1_HEX_LENGTH: usize = 40;


pub const SHA256_HEX_LENGTH: usize = 64;


pub const DEFAULT_FEED_VERSION: &str = "unversioned";


pub const MAX_ROWS_PER_BATCH: usize = 10_000;


pub const MAX_BATCH_BYTES: usize = 1_048_576;


pub const MAX_IDENTIFIER_BYTES: usize = 64;


pub const DEFAULT_TTL_SECONDS: u32 = 2_592_000;


pub const DEFAULT_DICTIONARY_PORT: u16 = 9440;


pub const DEFAULT_DICTIONARY_USER: &str = "ostyr_dict";


pub const DEFAULT_TIMEOUT_MS: u64 = 30_000;


pub const MAX_TIMEOUT_MS: u64 = 600_000;


pub const MAX_USER_BYTES: usize = 64;


pub const MAX_READ_ROWS: usize = 250_000;


/// Rows one IOC read may scan from the table: feeds times their per-feed cap times the rows kept within the TTL (`MAX_FEEDS * MAX_FEED_IOCS * 1`, a few renames; an abuse.ch feed holds `ABUSECH_FEED_IOCS` but two such feeds already exceed the round cap).
pub const MAX_SCAN_ROWS: u64 = 4_000_000;


pub const MAX_FEEDS: usize = 32;


pub const MAX_FEED_NAME_BYTES: usize = 64;


pub const MAX_READ_BYTES: u64 = 67_108_864;


pub const MAX_SAMPLE_CHARS: usize = 128;


pub const MIN_IPV4_PREFIX: u8 = 8;


pub const MIN_IPV6_PREFIX: u8 = 16;


pub const EMBEDDING_PREFIX: u8 = 96;


pub const EMBEDDING_SHIFT: u32 = 32;


pub const MAPPED_HEAD: u128 = 0xffff;


pub const EMBEDDING_HEADS: [u128; 3] = [MAPPED_HEAD, 0, 0x0064_ff9b_0000_0000_0000_0000];


pub const LOCAL_NAT64_SHIFT: u32 = 80;


pub const LOCAL_NAT64_MIN_PREFIX: u8 = 104;


pub const LOCAL_NAT64_HEAD: u128 = 0x0064_ff9b_0001;


pub const EMBEDDING_BASES: [u128; 4] = [
    MAPPED_HEAD << EMBEDDING_SHIFT,
    0,
    0x0064_ff9b_0000_0000_0000_0000_0000_0000,
    0x0064_ff9b_0001_0000_0000_0000_0000_0000,
];


pub const MAX_TAXII_OBJECTS_PER_PAGE: usize = 1_000;


pub const MAX_TAXII_NEXT_BYTES: usize = 1_024;


pub const MAX_TAXII_COLLECTION_BYTES: usize = 64;


pub const MAX_TAXII_HEADER_BYTES: usize = 64;


pub const DEFAULT_TAXII_MAX_PAGES: u32 = 10;


pub const LIMIT_TAXII_MAX_PAGES: u32 = 100;


pub const DEFAULT_TAXII_PAGE_LIMIT: u32 = 500;


pub const LIMIT_TAXII_PAGE_LIMIT: u32 = 1_000;


pub const MAX_TAXII_IOCS: usize = 250_000;


pub const CURSOR_SKEW_SECONDS: i64 = 300;


pub const TAXII_ACCEPT: &str = "application/taxii+json;version=2.1";


pub const TAXII_DATE_HEADER: &str = "X-TAXII-Date-Added-Last";


pub const MAX_RETRO_MATCHES: usize = 499;


pub const MAX_RETRO_SECONDS: u32 = 600;


pub const MAX_RETRO_ROWS_TO_READ: u64 = 4_000_000_000;


pub const MAX_RETRO_ROWS_TO_GROUP: u64 = 10_000_000;


pub const MAX_RETRO_BYTES: u64 = (MAX_RETRO_MATCHES as u64 + 1) * MAX_LINE_BYTES as u64;


/// Values per `statements_for` call.
pub const MAX_RETRO_VALUES: usize = 500;


/// The whole request URL text of the real sender, under the 65 534 bytes `http` accepts in a path and query.
pub const MAX_RETRO_URL_BYTES: usize = 65_000;


/// An IP or CIDR value is at most 43 ASCII bytes (`[0-9a-f.:/]`, an IPv6 network with its prefix).
pub const MAX_RETRO_VALUE_BYTES: usize = 43;


pub const HEX_CHARS_PER_BYTE: usize = 2;


pub const MAX_RETRO_SCALAR_BYTES: u64 = 64;


/// Operator networks of one feeds file: 64 keep the worst measured match (10 s on 5 000 000 events) under the default reader timeout.
pub const MAX_RETRO_IGNORED_NETWORKS: usize = 64;


pub const MIN_IGNORED_IPV4_PREFIX: u8 = 16;


pub const MIN_IGNORED_IPV6_PREFIX: u8 = 32;


/// Inside an IPv4-embedding `/96` range: the `/16` of the embedded IPv4 address.
pub const MIN_IGNORED_EMBEDDED_PREFIX: u8 = 112;


/// Groups one indicator keeps per event day in a scheduled run.
pub const MAX_RETRO_GROUPS_PER_INDICATOR_DAY: u32 = 20;


/// Cut indicators named in one truncation alert, the rest counted.
pub const MAX_NAMED_CUTS: usize = 10;


pub const RETRO_HOST_CHARS: usize = 256;


pub const MIN_RETRO_INTERVAL_SECONDS: u64 = 60;


pub const MAX_RETRO_INTERVAL_SECONDS: u64 = 86_400;


pub const DEFAULT_RETRO_MARGIN_SECONDS: u64 = 300;


pub const MAX_RETRO_MARGIN_SECONDS: u64 = 3_600;


pub const MAX_RETRO_WINDOW_SECONDS: u64 = 604_800;


pub const NANOS_PER_MICRO: i128 = 1_000;


pub const MAX_PG_SETTINGS_BYTES: usize = 4_096;


pub const MAX_STATE_BYTES: u64 = 85;


pub const MAX_STATE_SKEW_SECONDS: i64 = 600;


pub const STATE_MODE: u32 = 0o600;


pub const STATE_RADIX: u32 = 10;


/// The deadline of a retro round's whole PostgreSQL step: connect, migrations and insert.
pub const RETRO_STORE_SECONDS: u64 = 120;


pub const MIN_INTERVAL_SECONDS: u64 = 60;


pub const MAX_INTERVAL_SECONDS: u64 = 86_400;


pub const MAX_ROUNDS: u64 = 10_000_000;


pub const MAX_LOGGED_FEED_NAMES: usize = 10;


pub const ROUND_CAP_EXIT_CODE: u8 = 3;


pub const MAX_FEED_FILE_BYTES: u64 = 268_435_456;


pub const MAX_FEED_IOCS: usize = 100_000;


/// Lines read from one line-oriented feed file, blank, comment, header and refused ones included.
pub const MAX_FEED_LINES: u64 = 1_000_000;


/// Per-feed IOC cap of the URLhaus and ThreatFox exports (181 367 and 194 265 rows measured), below `MAX_ROUND_IOCS`.
pub const ABUSECH_FEED_IOCS: usize = 249_999;


pub const MAX_ROUND_IOCS: usize = MAX_READ_ROWS;


pub const MAX_DOCUMENT_ITEMS: usize = 1_000_000;


pub const MAX_STIX_OBJECTS: usize = 1_000_000;


pub const MAX_MISP_OBJECTS: usize = 100_000;


pub const MAX_MISP_TAGS: usize = 1_000;


pub const MAX_READER_SKEW_SECONDS: i64 = 600;


pub const MAX_STORED_IOCS: usize = 2 * MAX_ROUND_IOCS;


/// A SHA-256 written in hexadecimal.
pub const DIGEST_HEX_CHARS: usize = 64;


pub const READ_BYTES_MARGIN: u64 = 1_048_576;


pub const READ_BYTES_BOUND: u64 = MAX_READ_BYTES - READ_BYTES_MARGIN;


/// The most objects one export page serves.
pub const MAX_EXPORT_LIMIT: usize = 500;


/// The longest `next` token read: the cursor of a 2 048-byte value is about 5 600 characters.
pub const MAX_EXPORT_NEXT_BYTES: usize = 8_192;


/// The bytes one export reply may hold: one probe row more than the page limit, each at the line cap.
pub const MAX_EXPORT_REPLY_BYTES: u64 = (MAX_EXPORT_LIMIT as u64 + 1) * MAX_LINE_BYTES as u64;


pub const MAX_OTX_PAGES: usize = 20;


pub const MAX_OTX_PULSES: usize = 1_000;


pub const MAX_OTX_INDICATORS: usize = 100_000;


pub const OTX_FRACTION_DIGITS: usize = 6;


pub const NANOSECOND_DIGITS: usize = 9;


/// An `Ioc` is 176 bytes plus up to 176 of `Vec` slack plus allocator rounding (measured with a counting allocator, R01TI1C).
pub const HELD_IOC_OVERHEAD: u64 = 300;


/// A `String` header (24 bytes) plus its allocator rounding.
pub const HELD_STRING_OVERHEAD: u64 = 48;


/// One feed's IOCs, one copy each: the URLhaus layout (119 MiB) and 249 999 short URLs (104 MiB) fit, 127 400 rows of 2 KB URLs (295 MiB) do not.
pub const FEED_HELD_BYTES: u64 = 167_772_160;


/// What a round retains (two copies and the key per kept IOC), the file buffer and the collector being parsed included; peak derivation in the crate notes.
pub const ROUND_HELD_BYTES: u64 = 301_989_888;


/// The record and the index copy of a kept IOC.
pub const COPIES_PER_KEPT_IOC: u64 = 2;


pub const TLP_RANK_BITS: u32 = 3;


pub const TLP_RANK_MASK: u64 = 7;


/// Links of an error chain written in one log line.
pub const MAX_CAUSE_LINKS: usize = 8;
