use crate::request_model::RequestKind;
use crate::types::Seconds;


/// What the account store says of an approver at decision time: its roles, and the instant up to which its sessions are revoked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApproverStanding {
    pub roles: Vec<String>,
    pub sessions_valid_after: Option<Seconds>,
}


/// One stored approval and the kind of the request it was made for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredApproval {
    pub approver: String,
    pub approved_at: Seconds,
    pub kind: RequestKind,
}
