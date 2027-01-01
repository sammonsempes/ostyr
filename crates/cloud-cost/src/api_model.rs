use crate::read::ReadError;
use crate::settings::{CostLoadConfig, CostSettingsError};
use crate::types::CostReadFn;
use serde::Serialize;
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use tokio::sync::Semaphore;
use utoipa::{IntoParams, ToSchema};


/// The start-only reader settings, the injected read, the shared permits and the count of reads refused for want of one.
#[derive(Clone)]
pub struct CostBackend {
    pub config: Arc<CostLoadConfig>,
    pub read: CostReadFn,
    pub permits: Arc<Semaphore>,
    pub busy: Arc<AtomicU64>,
}


/// Why a query is refused: the caller sees one fixed 400 naming the key, never its value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CostQueryError {
    #[error("the query is too long or has too many pairs")]
    Shape,
    #[error("the query holds a key other than from, to, dimension and account")]
    UnknownKey,
    #[error("the query repeats the key {0}")]
    Repeated(&'static str),
    #[error("the query lacks the key {0}")]
    Missing(&'static str),
    #[error("the value of the key {0} is not valid")]
    Invalid(&'static str),
    #[error("the span is out of order, outside the date range or too long")]
    Span,
}


#[derive(Debug)]
pub enum CostFailure {
    Query(CostQueryError),
    Tenant,
    NotConfigured,
    Busy,
    Join,
    Read(ReadError),
}


#[derive(Debug, thiserror::Error)]
pub enum CostSetupError {
    #[error("the reader settings are refused")]
    Settings(#[source] CostSettingsError),
    #[error("the reader user is a loader user: the reader is never a writer")]
    ReaderIsLoader,
    #[error("timeout_ms is above the route's bound")]
    Timeout,
    #[error("the permits must be 1 to the route's bound")]
    Permits,
}


/// One stored aggregate as served; the cost is the exact decimal text and the labels are plain JSON strings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct CostRowView {
    pub day: String,
    pub account: String,
    pub source: String,
    pub dimension: String,
    pub key1: String,
    pub key2: String,
    pub cost: String,
    pub currency: String,
}


/// The whole list or an error, never a cut list; `row_cap` is the most rows one read returns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct CostReply {
    pub rows: Vec<CostRowView>,
    pub row_cap: usize,
}


/// The query of `GET /costs/daily`, for the OpenAPI document only: the route parses the raw query itself.
#[derive(IntoParams)]
#[into_params(parameter_in = Query)]
pub struct CostQueryParams {
    /// First day, `YYYY-MM-DD`.
    pub from: String,
    /// Last day, `YYYY-MM-DD`, at most 365 days after `from`.
    pub to: String,
    /// `total`, `account_service` or `tag`.
    pub dimension: String,
    /// One billing account label.
    pub account: Option<String>,
}
