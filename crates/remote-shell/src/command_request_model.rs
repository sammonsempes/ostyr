use crate::request_model::RequestRow;


/// What the platform computed for one command: the request is created from it, never from a client digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NewCommandRequest<'text> {
    pub requester: &'text str,
    pub asset: &'text str,
    pub ticket: &'text str,
    pub action: &'text str,
    pub digest: &'text str,
    pub summary: &'text str,
}


/// What one consume must match besides the requester: the agent, the action token and the action digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommandBinding<'text> {
    pub asset: &'text str,
    pub action: &'text str,
    pub digest: &'text str,
}


/// A request of kind `command` with its immutable binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandRow {
    pub request: RequestRow,
    pub action: String,
    pub digest: String,
    pub summary: String,
}


/// What an approver of a command may approve: at most `PENDING_LIST_LIMIT` rows, `truncated` when more exist, `skipped` the rows the grammars refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandPendingPage {
    pub rows: Vec<CommandRow>,
    pub skipped: usize,
    pub truncated: bool,
}
