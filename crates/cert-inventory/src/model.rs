use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;


#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyType {
    Rsa,
    Ec,
    Other,
}


/// Inventory record; the SHA-256 fingerprint of the DER certificate is its identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertRecord {
    pub fingerprint_sha256: String,
    pub subject: String,
    pub issuer: String,
    pub dns_names: Vec<String>,
    pub not_before: i64,
    pub not_after: i64,
    pub key_type: KeyType,
    pub key_bits: Option<usize>,
    pub self_signed: bool,
}


#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ParseOutcome {
    pub records: Vec<CertRecord>,
    pub private_keys_refused: usize,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExpiryState {
    Valid,
    Crossed { threshold_days: u32 },
    Expired,
}


/// One parsed CT log entry; a precertificate's fingerprint is the SHA-256 of its TBS, not of a final certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CtEntry {
    pub record: CertRecord,
    pub all_dns_names: Vec<String>,
    pub subject_cns: Vec<String>,
    pub undecodable_cn: bool,
    pub serial: String,
    pub issuer_der_hex: String,
    pub issuer_key_hash: Option<String>,
    pub precert: bool,
    pub timestamp_ms: u64,
}


#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CtOutcome {
    pub entries: Vec<CtEntry>,
    pub skipped_malformed: usize,
    pub skipped_unsupported: usize,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CtLimits {
    pub max_json_bytes: usize,
    pub max_entries: usize,
    pub max_leaf_bytes: usize,
}


/// An inventoried precertificate identity: issuer DER hex, serial and RFC 6962 issuer key hash (hex), all required to match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownSerial {
    pub issuer_der_hex: String,
    pub serial: String,
    pub issuer_key_hash: String,
}


/// One certificate found by a scan with every path it was seen at (at most `MAX_PATHS_PER_CERT`, the rest counted).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoundCert {
    pub record: CertRecord,
    pub paths: Vec<String>,
    pub paths_omitted: usize,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SkipCounts {
    pub over_count: usize,
    pub not_regular: usize,
    pub too_large: usize,
    pub swapped: usize,
    pub unreadable: usize,
    pub vanished: usize,
}


#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ScanOutcome {
    pub records: Vec<FoundCert>,
    pub examined: usize,
    pub skipped: SkipCounts,
    pub malformed: BTreeMap<&'static str, usize>,
    pub max_open_dirs: usize,
    pub private_keys_refused: usize,
    pub roots_unreached: usize,
    pub roots_refused: usize,
    pub listing_cut: usize,
    pub errors: Vec<String>,
    pub errors_omitted: usize,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceKind {
    Scan,
    Ct,
    Probe,
}


/// Where a batch of records was seen: `reference` is an ASCII-allowlisted host plus path, or a CT log host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    pub kind: SourceKind,
    pub reference: String,
}


/// Per-tenant row caps, enforced by the store at commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoreLimits {
    pub max_certs: usize,
    pub max_sightings: usize,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StoreCounts {
    pub inserted: usize,
    pub seen_again: usize,
    pub refused_full: usize,
    pub refused_source: usize,
    pub refused_record: usize,
    pub duplicate_in_batch: usize,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredCert {
    pub record: CertRecord,
    pub first_seen: i64,
    pub last_seen: i64,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CertFilter {
    pub expiring_before: Option<i64>,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertPage {
    pub certs: Vec<StoredCert>,
    pub skipped: usize,
    pub next_cursor: Option<String>,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sighting {
    pub kind: SourceKind,
    pub reference: String,
    pub last_seen: i64,
}


/// The names an operator report prints and how many were cut.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamesShown {
    pub shown: Vec<String>,
    pub omitted: usize,
}


/// The sightings read for one certificate: bad rows are skipped and counted, `truncated` is set when the read cap was reached.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SightingPage {
    pub sightings: Vec<Sighting>,
    pub skipped: usize,
    pub truncated: bool,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertDetail {
    pub cert: StoredCert,
    pub sightings: SightingPage,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListRequest {
    pub filter: CertFilter,
    pub cursor: Option<String>,
    pub limit: usize,
}
