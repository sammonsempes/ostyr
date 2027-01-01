//! Data model: limits, components, SBOMs and diffs.

use crate::limits::{DEFAULT_MAX_BYTES, DEFAULT_MAX_COMPONENTS, DEFAULT_MAX_DEPTH, DEFAULT_MAX_STRING_BYTES};
use vuln_match::model::Package;


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub max_bytes: usize,
    pub max_components: usize,
    pub max_depth: usize,
    pub max_string_bytes: usize,
}


impl Default for Limits {
    fn default() -> Self {
        Self {
            max_bytes: DEFAULT_MAX_BYTES,
            max_components: DEFAULT_MAX_COMPONENTS,
            max_depth: DEFAULT_MAX_DEPTH,
            max_string_bytes: DEFAULT_MAX_STRING_BYTES,
        }
    }
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Component {
    pub name: String,
    pub version: Option<String>,
    pub kind: String,
    pub purl: Option<String>,
    pub key: String,
    pub package: Option<Package>,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sbom {
    pub tenant: String,
    pub artefact: String,
    pub components: Vec<Component>,
    pub skipped: usize,
    pub bad_purls: usize,
    pub unmapped: usize,
    pub extra_purls: usize,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionSet {
    pub key: String,
    pub versions: Vec<String>,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionChange {
    pub key: String,
    pub old_versions: Vec<String>,
    pub new_versions: Vec<String>,
}


#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SbomDiff {
    pub added: Vec<VersionSet>,
    pub removed: Vec<VersionSet>,
    pub changed: Vec<VersionChange>,
}


/// What one verified document held and what its parse skipped or could not map.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SideCounts {
    pub components: usize,
    pub skipped: usize,
    pub bad_purls: usize,
    pub unmapped: usize,
    pub extra_purls: usize,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffReport {
    pub diff: SbomDiff,
    pub old: SideCounts,
    pub new: SideCounts,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameKind {
    Root,
    Components,
    Component,
    Package,
    Refs,
    Ref,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Unknown,
    Cyclonedx,
    Spdx,
}


#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Partial {
    pub name: Option<String>,
    pub version: Option<String>,
    pub purl: Option<String>,
    pub kind: Option<String>,
    pub oversize: bool,
    pub ref_type: Option<String>,
    pub ref_category: Option<String>,
    pub refs: usize,
    pub extra_purls: usize,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub kind: FrameKind,
    pub partial: Partial,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseState {
    pub stack: Vec<Frame>,
    pub sbom: Sbom,
    pub seen: usize,
    pub format: Format,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    NoPurl,
    Malformed,
    Unmapped,
    Mapped,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Classified {
    pub key: String,
    pub package: Option<Package>,
    pub outcome: Outcome,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stderr {
    pub kept: Vec<u8>,
    pub total: u64,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocumentMeta {
    pub tenant: String,
    pub artefact: String,
    pub version: u64,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocumentSignature {
    pub key_id: String,
    pub bytes: Vec<u8>,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedKey {
    pub public_key: ed25519_dalek::VerifyingKey,
    pub not_before: u64,
    pub not_after: u64,
    pub revoked: bool,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedDocument {
    pub bytes: Vec<u8>,
    pub meta: DocumentMeta,
    pub signature: DocumentSignature,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Finished,
    TimedOut,
    DiskFull,
}


#[derive(Debug, Clone)]
pub struct WatchPlan {
    pub home: std::path::PathBuf,
    pub tick: std::time::Duration,
    pub ticks: u64,
    pub max_bytes: u64,
    pub max_entries: usize,
    pub expired: crate::types::DeadlineFn,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreMethod {
    Get,
    Put,
}


#[derive(Clone, PartialEq, Eq)]
pub struct HttpRequest {
    pub method: StoreMethod,
    pub url: String,
    pub body: Vec<u8>,
    pub max_response: usize,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub body: Vec<u8>,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectKeys {
    pub document: String,
    pub signature: String,
}


pub struct Store {
    pub bucket: rusty_s3::Bucket,
    pub credentials: rusty_s3::Credentials,
    pub expiry: std::time::Duration,
    pub http: Box<crate::types::HttpFn>,
}
