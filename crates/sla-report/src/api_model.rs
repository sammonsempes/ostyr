use crate::model::Report;
use crate::types::RowsFn;
use core_api::model::ApiError;
use serde::{Deserialize, Serialize};
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use tokio::sync::Semaphore;
use utoipa::{IntoParams, ToSchema};


/// What the routes read through: the injected statement runner, the pool of concurrent reads and the count of refused ones.
#[derive(Clone)]
pub struct SlaState {
    pub rows: RowsFn,
    pub permits: Arc<Semaphore>,
    pub refused: Arc<AtomicU64>,
}


/// `GET /sla/reports` query: both values are checked by hand so a bad one is a stable 400; any other key is a 400.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct ListQuery {
    /// Number of reports, 1 to 200, default 50.
    pub limit: Option<String>,
    /// The `next_cursor` of the previous page: decimal digits without a leading zero.
    pub cursor: Option<String>,
}


/// The single-report routes take no query: any parameter is a 400.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NoQuery {}


/// Metadata of one stored report; the body is read with `GET /sla/reports/{id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct ReportItem {
    pub report_id: String,
    pub definition_id: String,
    pub period_start: i64,
    pub period_end: i64,
    /// Unix seconds.
    pub stored_at: i64,
    pub bytes: u64,
}


/// The newest reports first; `next_cursor` is absent on the last page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct ReportListView {
    pub items: Vec<ReportItem>,
    pub next_cursor: Option<String>,
}


/// A stored body that decoded as a `Report`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredBody {
    pub body: String,
    pub report: Report,
}


/// Why a read is refused: an API error, or the store being unavailable (a missing table: the platform may start before the service migrated).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteError {
    Api(ApiError),
    StoreUnavailable,
}


impl From<ApiError> for RouteError {
    fn from(error: ApiError) -> Self {
        Self::Api(error)
    }
}
