use crate::export_config::ExportReader;
use crate::model::IocType;
use crate::read::ReadError;
use crate::types::IocReadFn;
use serde::Serialize;
use std::collections::BTreeMap;
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use time::OffsetDateTime;
use tokio::sync::Semaphore;
use utoipa::ToSchema;


/// The last row of a page: its type and the uppercase hex of its value, as the server wrote it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IocKeyset {
    pub ioc_type: IocType,
    pub value_hex: String,
}


/// A checked request: the page size, the optional kind and the decoded position.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IocRequest {
    pub limit: usize,
    pub kind: Option<IocType>,
    pub after: Option<IocKeyset>,
}


/// Why a query is refused: the caller sees one fixed 400, only the class is logged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum IocQueryError {
    #[error("the query is too long or has too many pairs")]
    Shape,
    #[error("the query holds a key other than limit, cursor and kind")]
    Key,
    #[error("the query repeats a key")]
    Repeated,
    #[error("the limit is not a number from 1 to the page cap")]
    Limit,
    #[error("the kind is not an IOC type")]
    Kind,
    #[error("the cursor is not one this route printed")]
    Cursor,
    #[error("the cursor holds a character outside base64url")]
    CursorCharset,
}


/// Rows left out of a page, by reason, plus the served rows whose feed name is withheld.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, ToSchema)]
pub struct IocSkips {
    pub not_utf8: u64,
    pub too_broad: u64,
    pub not_canonical: u64,
    pub unnamed_feed: u64,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IocItem {
    pub ioc_type: IocType,
    pub value: String,
    pub tlp_rank: u8,
    pub confidence: u8,
    pub feed: Option<String>,
    pub first_seen: OffsetDateTime,
    pub last_seen: OffsetDateTime,
    pub expires_at: OffsetDateTime,
}


/// `next` is the last row inside the page, skipped rows included, never the probe row; `more` says a row followed it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IocPage {
    pub items: Vec<IocItem>,
    pub skipped: IocSkips,
    pub next: Option<IocKeyset>,
    pub more: bool,
}


#[derive(Debug, Default)]
pub struct IocState {
    pub page: IocPage,
    pub seen: usize,
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct IocView {
    #[serde(rename = "type")]
    pub ioc_type: String,
    pub value: String,
    pub tlp: String,
    pub confidence: u8,
    pub feed: Option<String>,
    pub first_seen: String,
    pub last_seen: String,
    pub expires_at: String,
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct IocPageView {
    pub items: Vec<IocView>,
    pub skipped: IocSkips,
    pub next_cursor: Option<String>,
}


/// The start-only readers by tenant, the injected read, the shared permits and the count of reads refused for want of one.
#[derive(Clone)]
pub struct IocBackend {
    pub readers: Arc<BTreeMap<String, Arc<ExportReader>>>,
    pub read: IocReadFn,
    pub permits: Arc<Semaphore>,
    pub busy: Arc<AtomicU64>,
}


#[derive(Debug)]
pub enum IocFailure {
    Query(IocQueryError),
    Tenant,
    NotConfigured,
    Busy,
    Join,
    Read(ReadError),
}


#[derive(Debug, thiserror::Error)]
pub enum IocSetupError {
    #[error("an IOC reader is keyed by a name that is not a customer tenant")]
    Tenant(#[source] core_pg::error::PgError),
    #[error("an IOC reader is refused")]
    Reader(#[source] crate::export_config::ExportConfigError),
}
