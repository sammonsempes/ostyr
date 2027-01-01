/// What the request opens: a shell, a remote desktop, a signed command to an agent, or the advance of a deployment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestKind {
    Shell,
    Desktop,
    Command,
    Deployment,
}


/// `Pending` until its one consumption; expiry is computed from `created_at`, never stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestState {
    Pending,
    Used,
}


/// What the requester names; the id and the time come from the store side.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NewRequest<'text> {
    pub requester: &'text str,
    pub kind: RequestKind,
    pub asset: &'text str,
    pub ticket: &'text str,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreatedRequest {
    pub request_id: String,
    pub created_at: i64,
}


/// The immutable fields of a request and its state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestRow {
    pub request_id: String,
    pub kind: RequestKind,
    pub requester: String,
    pub asset: String,
    pub ticket: String,
    pub created_at: i64,
    pub state: RequestState,
}


/// What an approver may approve: at most `PENDING_LIST_LIMIT` rows, `truncated` when more exist, `skipped` the rows the grammars refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingPage {
    pub rows: Vec<RequestRow>,
    pub skipped: usize,
    pub truncated: bool,
}
