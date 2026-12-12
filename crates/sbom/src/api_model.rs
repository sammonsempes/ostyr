//! Data of the SBOM diff route: backend, query, failures and the reply views.

use crate::model::{Limits, Store, TrustedKey};
use crate::types::{DiffFn, NowFn, TenantsInFlight};
use axum::http::StatusCode;
use serde::Serialize;
use std::collections::BTreeMap;
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use tokio::sync::Semaphore;
use utoipa::{IntoParams, ToSchema};


/// Everything the route reads, built once by the caller: the store, the trusted keys, the limits, the clock and the injected read.
#[derive(Clone)]
pub struct SbomBackend {
    pub store: Arc<Store>,
    pub keys: Arc<BTreeMap<String, TrustedKey>>,
    pub limits: Limits,
    pub now: NowFn,
    pub diff: DiffFn,
    pub permits: Arc<Semaphore>,
    pub tenants: TenantsInFlight,
    pub busy: Arc<AtomicU64>,
}


/// A tenant's slot in the set of tenants with a diff in flight; released on drop.
pub struct TenantGuard {
    pub tenants: TenantsInFlight,
    pub tenant: String,
}


/// A parsed query: one artefact name and two versions, `old` below `new`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SbomQuery {
    pub artefact: String,
    pub old: u64,
    pub new: u64,
}


/// Why a query is refused: one fixed 400 naming the key, never its value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SbomQueryError {
    #[error("the query is too long or holds a byte outside the allowed set")]
    Shape,
    #[error("the query holds an empty pair or a pair without a value")]
    Pair,
    #[error("the query holds a key other than artefact, old and new")]
    UnknownKey,
    #[error("the query repeats the key {0}")]
    Repeated(&'static str),
    #[error("the query lacks the key {0}")]
    Missing(&'static str),
    #[error("the value of the key {0} is not valid")]
    Invalid(&'static str),
    #[error("old must be lower than new")]
    Order,
}


/// What a refused read is called, never the error behind it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    NotFound,
    Unavailable,
    SignatureRefused,
    TooLarge,
    Unusable,
    Internal,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SbomFailure {
    Query(SbomQueryError),
    Tenant,
    Busy,
    Join,
    Store(Refusal),
}


/// The status, fixed code, fixed message, logged category and whether the reply carries `Retry-After`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailureParts {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
    pub category: &'static str,
    pub retry: bool,
}


/// A string after the text check: hostile characters replaced, then cut on a character boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanText {
    pub text: String,
    pub replaced: usize,
    pub cut: bool,
}


/// A key and its versions in one document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct ItemView {
    pub key: String,
    pub versions: Vec<String>,
    pub omitted_versions: usize,
    pub cut: usize,
    pub replaced: usize,
}


/// A key held in both documents with different version sets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct ChangeView {
    pub key: String,
    pub old_versions: Vec<String>,
    pub new_versions: Vec<String>,
    pub omitted_versions: usize,
    pub cut: usize,
    pub replaced: usize,
}


/// Items left out of each list, by the item cap or the reply size cap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
pub struct Truncated {
    pub added: usize,
    pub removed: usize,
    pub changed: usize,
}


/// What one document's parse held and left out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
pub struct SideView {
    pub components: usize,
    pub skipped: usize,
    pub bad_purls: usize,
    pub unmapped: usize,
    pub extra_purls: usize,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
pub struct Gaps {
    pub old: SideView,
    pub new: SideView,
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct SbomReply {
    pub artefact: String,
    pub old: u64,
    pub new: u64,
    pub added: Vec<ItemView>,
    pub removed: Vec<ItemView>,
    pub changed: Vec<ChangeView>,
    pub truncated: Truncated,
    pub gaps: Gaps,
}


/// The query of `GET /sbom/diff`, for the OpenAPI document only: the route parses the raw query itself.
#[derive(IntoParams)]
#[into_params(parameter_in = Query)]
pub struct SbomQueryParams {
    /// Artefact name, 1 to 64 characters of `A-Za-z0-9._-`, starting with a letter or digit.
    pub artefact: String,
    /// Older version, a positive decimal without leading zero.
    pub old: u64,
    /// Newer version, above `old`.
    pub new: u64,
}
