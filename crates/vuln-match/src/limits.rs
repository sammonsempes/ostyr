//! Every cap of the crate.

pub const MAX_RECORD_BYTES: usize = 8_388_608;


pub const MAX_RECORDS: usize = 100_000;


pub const MAX_AFFECTED_PER_RECORD: usize = 4096;


pub const MAX_RANGES_PER_AFFECTED: usize = 64;


pub const MAX_EVENTS_PER_RANGE: usize = 1024;


pub const MAX_VERSIONS_PER_AFFECTED: usize = 65_536;


pub const MAX_VERSION_BYTES: usize = 256;


/// Rows of the table of end dates, counted before the typed parse.
pub const MAX_EOL_ENTRIES: usize = 256;


pub const MAX_EOL_FILE_BYTES: u64 = 65_536;


pub const MAX_EOL_NAME_BYTES: usize = 32;


pub const MAX_EOL_SOURCE_BYTES: usize = 200;


pub const MIN_EOL_YEAR: i32 = 2000;


pub const MAX_EOL_YEAR: i32 = 2100;


/// Days before the end date from which a machine is told on the page.
pub const EOL_NOTICE_DAYS: i64 = 60;


/// Days before the end date from which the alert is `high`.
pub const EOL_URGENT_DAYS: i64 = 30;


/// Age of the table, in days since it was checked, past which the service warns.
pub const MAX_EOL_TABLE_AGE_DAYS: i64 = 400;


pub const MICROS_PER_DAY: u64 = 86_400_000_000;


/// Ubuntu's real archive is 970 MB; read as a stream, so it costs time and no memory.
pub const MAX_ARCHIVE_BYTES: u64 = 2_147_483_648;


/// Entries walked in one archive, retained or not: bounds time only.
pub const MAX_ARCHIVE_ENTRIES: usize = 1_000_000;


pub const MAX_ENTRY_BYTES: u64 = MAX_RECORD_BYTES as u64;


pub const MAX_TOTAL_BYTES: u64 = 268_435_456;


/// Inflated bytes of every entry of one archive, retained or not: one entry at a time is alive, so this bounds time, not memory.
pub const MAX_INFLATED_BYTES: u64 = 17_179_869_184;


/// Transient of one entry as a multiple of the entry cap: one copy of the text plus the parsed record; measured 15.3 times for one worst 8 MiB entry.
pub const ENTRY_TRANSIENT_FACTOR: u64 = 16;


pub const MAX_COMPRESSION_RATIO: u64 = 200;


pub const RATIO_FLOOR_BYTES: u64 = 65_536;


pub const MAX_LOGGED_NAME_CHARS: usize = 128;


/// Names of unparsable entries a load keeps for its one log line after the digest matched.
pub const MAX_REPORTED_BAD_ENTRIES: usize = 10;


pub const MAX_RETAINED_ITEMS: u64 = 4_100_000;


/// Memory budget of one feed load while the previous record set is alive; the archive is streamed, so it has no term.
pub const MAX_FEED_MEMORY_BYTES: u64 = 2_147_483_648;


/// Worst fixed bytes of one retained item: the 96-byte `Affected` plus the allocator slot overhead (4-byte header, 15 rounding) of its two strings.
pub const WORST_ITEM_FIXED_BYTES: u64 = 144;


/// Worst fixed bytes of one record: the `OsvRecord` struct, its id and its vector headers, slots included.
pub const WORST_RECORD_FIXED_BYTES: u64 = 512;


/// Distinct `(ecosystem, package name)` pairs one round's fleet may hold; past it the round loads nothing and says so.
pub const MAX_FLEET_NAMES: usize = 100_000;


/// Worst bytes of one pair in one set: two 128-byte strings (24-byte header, 4-byte slot header, 15 rounding each) and the tree slot of the tuple.
pub const WORST_PAIR_BYTES: u64 = 416;


/// Sets of pairs alive at the peak: the loaded one and the round's, each in two indexes (exact and bare family).
pub const FLEET_SETS_ALIVE: u64 = 4;


/// Record sets alive at the peak of a reload: the loaded one and the one being built.
pub const FEED_SETS_ALIVE: u64 = 2;


/// Archives one service loads together.
pub const MAX_FEEDS: usize = 8;


/// Ecosystems one feed setting may name.
pub const MAX_FEED_ECOSYSTEMS: usize = 16;


pub const MAX_ECOSYSTEM_CHARS: usize = 64;


pub const MAGIC_BYTES: usize = 4;


pub const LOCAL_SIGNATURE: [u8; 4] = [0x50, 0x4b, 0x03, 0x04];


pub const CENTRAL_SIGNATURE: [u8; 4] = [0x50, 0x4b, 0x01, 0x02];


pub const EOCD_SIGNATURE: [u8; 4] = [0x50, 0x4b, 0x05, 0x06];


pub const ZIP64_EOCD_SIGNATURE: [u8; 4] = [0x50, 0x4b, 0x06, 0x06];


pub const DESCRIPTOR_SIGNATURE: [u8; 4] = [0x50, 0x4b, 0x07, 0x08];


pub const DESCRIPTOR_LENGTHS: [usize; 2] = [12, 20];


pub const LOCAL_FIXED_BYTES: usize = 26;


pub const LOCAL_FLAGS_AT: usize = 2;


pub const LOCAL_METHOD_AT: usize = 4;


pub const LOCAL_COMPRESSED_AT: usize = 14;


pub const LOCAL_NAME_AT: usize = 22;


/// Offset of the uncompressed size in the 26 fixed bytes of a local header.
pub const LOCAL_UNCOMPRESSED_AT: usize = 18;


pub const LOCAL_EXTRA_AT: usize = 24;


pub const ENCRYPTED_FLAG: u16 = 1;


pub const DESCRIPTOR_FLAG: u16 = 8;


pub const METHOD_STORED: u16 = 0;


pub const METHOD_DEFLATED: u16 = 8;


pub const MAX_KEV_BYTES: u64 = 8_388_608;


pub const MAX_KEV_ENTRIES: usize = 100_000;


pub const MAX_EPSS_BYTES: u64 = 134_217_728;


pub const MAX_EPSS_ROWS: usize = 1_000_000;


pub const MAX_EPSS_LINE_BYTES: usize = 1024;


pub const MAX_CATALOGUE_TEXT_CHARS: usize = 128;


pub const CVE_ID_PREFIX: &str = "CVE";


pub const CVE_YEAR_DIGITS: usize = 4;


pub const CVE_SEQUENCE_MIN_DIGITS: usize = 4;


pub const CVE_SEQUENCE_MAX_DIGITS: usize = 7;


pub const CVE_ID_PARTS: usize = 3;


pub const CUT_MARKER: &str = "[cut]";


pub const EPSS_HEADER: &str = "cve,epss,percentile";


pub const EPSS_META_PREFIX: &str = "#";


pub const EPSS_MODEL_KEY: &str = "model_version";


pub const EPSS_DATE_KEY: &str = "score_date";


pub const MAX_OPEN_FINDINGS_PER_TENANT: u64 = 2_000_000;


pub const MAX_RESOLVED_FINDINGS_PER_TENANT: u64 = 1_000_000;


pub const MAX_RESOLVED_FINDINGS_PER_ASSET: u64 = 100_000;


/// Assets whose last complete look is dated, per tenant; over it the oldest date leaves and is counted.
pub const MAX_SCANNED_ASSETS: u64 = 10_000;


/// Machines the list of the tenant's machines serves; one more is fetched to set `truncated`.
pub const MAX_LISTED_MACHINES: usize = 500;


/// The longest platform or version of a system that is stored.
pub const MAX_SYSTEM_NAME_BYTES: usize = 32;


pub const MICROS_PER_MILLI: u64 = 1_000;


pub const LAST_SEEN_GRANULARITY_MICROS: u64 = 3_600_000_000;


pub const MAX_FINDINGS_PER_SCAN: usize = 50_000;


pub const MAX_FIELD_BYTES: usize = 128;


pub const MAX_ALIASES_PER_FINDING: usize = 100;


pub const MAX_PAGE_LIMIT: usize = 500;


pub const MAX_PRIORITY_DIGITS: usize = 10;


pub const CURSOR_FIELDS: usize = 5;


pub const MAX_CURSOR_BYTES: usize = MAX_PRIORITY_DIGITS + (CURSOR_FIELDS - 1) * MAX_FIELD_BYTES + CURSOR_FIELDS - 1;


/// Open findings one asset's detail serves; one more is fetched to set `truncated`.
pub const MAX_ASSET_FINDINGS: usize = 1_000;


pub const DEFAULT_PAGE_LIMIT: usize = 50;
