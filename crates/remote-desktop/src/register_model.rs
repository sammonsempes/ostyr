use remote_shell::error::StoreError;
use thiserror::Error;


/// Whether the device's user must accept the session; written once by RD6C, never changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsentRule {
    Required,
    NotRequired,
}


/// The consent word of the agent-channel claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsentWord {
    Accepted,
    Refused,
    Missing,
}


/// Why a requested session was refused: a fixed word set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefusalReason {
    ConsentRefused,
    ConsentMissing,
    Rejected,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoredState {
    Requested,
    Issued,
    Closed,
    Refused,
}


/// The stored state, with `Expired` derived for a requested or issued row past its slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViewState {
    Requested,
    Issued,
    Closed,
    Refused,
    Expired,
}


/// What RD6C hands over at open time; `order_expires_at` is the signed order's expiry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenRow {
    pub session_id: String,
    pub requester: String,
    pub asset: String,
    pub agent_id: String,
    pub max_seconds: u32,
    pub consent_rule: ConsentRule,
    pub opened_at: i64,
    pub order_expires_at: u64,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionRecord {
    pub session_id: String,
    pub requester: String,
    pub asset: String,
    pub agent_id: String,
    pub state: StoredState,
    pub consent_rule: ConsentRule,
    pub consent: Option<ConsentWord>,
    pub refusal: Option<RefusalReason>,
    pub max_seconds: i64,
    pub opened_at: i64,
    pub live_until: i64,
    pub issued_at: Option<i64>,
    pub closed_at: Option<i64>,
}


#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListFilter {
    pub asset: Option<String>,
    pub requester: Option<String>,
}


/// The last row of the previous page: the next page starts strictly after it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cursor {
    pub opened_at: i64,
    pub session_id: String,
}


/// A served page: the decoded rows, the count of rows read and refused, and the cursor text of the next page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page {
    pub rows: Vec<SessionRecord>,
    pub skipped: usize,
    pub next_cursor: Option<String>,
}


/// Fixed texts: no session id, requester or stored value is ever part of a refusal.
#[derive(Debug, Error)]
pub enum RegisterError {
    #[error("field `{field}` is outside its grammar")]
    Invalid { field: &'static str },
    #[error("the tenant already holds the most live desktops")]
    TenantCap,
    #[error("the account already holds the most live desktops")]
    AccountCap,
    #[error("the device already holds a live desktop")]
    DeviceBusy,
    #[error("the session is already registered")]
    Duplicate,
    #[error("no such session for this tenant")]
    NotFound,
    #[error("the session is not in the state this change needs")]
    StateChanged,
    #[error("limit {limit} is outside 1..={max}")]
    LimitOutOfRange { limit: u32, max: u32 },
    #[error("value of `{field}` does not fit the store")]
    OutOfRange { field: &'static str },
    #[error("unexpected value in column `{column}`")]
    BadRow { column: &'static str },
    #[error("the page cursor is malformed")]
    BadCursor,
    #[error(transparent)]
    Store(#[from] StoreError),
}
