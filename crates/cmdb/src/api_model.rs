use crate::stored::AssetSummary;
use crate::types::{DetailGetFn, ObserveFn, SummaryListFn};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use time::OffsetDateTime;
use utoipa::{IntoParams, ToSchema};


/// What the REST routes read through: injected, so a test serves the routes from memory.
#[derive(Clone)]
pub struct CmdbBackend {
    pub list: SummaryListFn,
    pub get: DetailGetFn,
    pub observe: ObserveFn,
}


/// `GET /assets` query: both values are checked by hand so a bad one is a stable 400.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct ListQuery {
    /// Opaque cursor from `next_cursor`.
    pub cursor: Option<String>,
    /// Page size, 1 to 100, default 50.
    pub limit: Option<String>,
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct AssetListView {
    pub items: Vec<AssetSummary>,
    pub next_cursor: Option<String>,
}


/// The body as documented: `kind`, at least one key, free-text `attributes`; the source is never a field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct ObservationRequest {
    pub kind: String,
    pub keys: BTreeMap<String, String>,
    pub attributes: BTreeMap<String, String>,
}


/// The request id and the injected clock reading that stamp the audit record of one write.
#[derive(Debug, Clone, Copy)]
pub struct AuditStamp<'a> {
    pub request_id: &'a str,
    pub timestamp: OffsetDateTime,
}
