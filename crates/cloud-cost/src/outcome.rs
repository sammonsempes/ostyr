use crate::fetch_error::Refusal;
use crate::load::{BatchFailure, LoadError};
use alerts::error::StoreError;
use core_pg::error::PgError;
use siem_ingest::error::{InsertClass, InsertError};


pub const WORDING_LOAD_FAILED: &str = "load_failed";


pub const WORDING_LOAD_UNKNOWN: &str = "load_unknown";


pub const WORDING_LEDGER_UNKNOWN: &str = "ledger_unknown";


pub const WORDING_LEDGER_FAILED: &str = "ledger_failed";


pub const WORDING_ALERTS_FAILED: &str = "alerts_failed";


pub const WORDING_ALERTS_UNKNOWN: &str = "alerts_unknown";


pub const WORDING_REFUSED: &str = "refused";


/// What a failed step tells about its effect: `Failed` is a refusal by the server (nothing was kept), `Unknown` may have been applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Failed,
    Unknown,
}


/// A timeout or an unreachable server after the request went out may have applied it; every other class is the server's own refusal.
pub fn class_outcome(class: InsertClass) -> Outcome {
    match class {
        InsertClass::Timeout | InsertClass::Unavailable | InsertClass::TooManyParts => Outcome::Unknown,
        InsertClass::ParseError | InsertClass::Unauthorized | InsertClass::Rejected => Outcome::Failed,
    }
}


/// The fixed class of a failed load when it has one (the server's message is never read).
pub fn load_error_class(error: &LoadError) -> Option<InsertClass> {
    match error {
        LoadError::Replace { class, .. } | LoadError::Schema(class) | LoadError::State(class) | LoadError::Agent(InsertError::Class(class)) => {
            Some(*class)
        }
        _other => None,
    }
}


/// A load that ended in an error: `Unknown` only when a request failed with a timeout or an unreachable server.
pub fn load_error_outcome(error: &LoadError) -> Outcome {
    load_error_class(error).map_or(Outcome::Failed, class_outcome)
}


/// A load that stored fewer batches than planned.
pub fn batch_outcome(failure: &BatchFailure) -> Outcome {
    class_outcome(failure.class)
}


/// The alert store: a server refusal, a server-side timeout or a connect timeout is a failure; any other database error (a lost client deadline, a transport error) and a bad answer come after the send and may have inserted; a check refusal sent nothing.
pub fn store_error_outcome(error: &StoreError) -> Outcome {
    match error {
        StoreError::Pg(PgError::Server { .. } | PgError::StatementTimeout { .. } | PgError::ConnectTimeout { .. }) => Outcome::Failed,
        StoreError::Pg(_) | StoreError::BadRow { .. } | StoreError::BadNumber { .. } => Outcome::Unknown,
        _other => Outcome::Failed,
    }
}


pub fn alerts_wording(outcome: Outcome) -> &'static str {
    match outcome {
        Outcome::Failed => WORDING_ALERTS_FAILED,
        Outcome::Unknown => WORDING_ALERTS_UNKNOWN,
    }
}


pub fn load_wording(outcome: Outcome) -> &'static str {
    match outcome {
        Outcome::Failed => WORDING_LOAD_FAILED,
        Outcome::Unknown => WORDING_LOAD_UNKNOWN,
    }
}


/// The ledger write after a successful load is always unknown (its failure keeps no text); a read before the load is a plain failure.
pub fn refusal_outcome(refusal: &Refusal) -> Outcome {
    match refusal {
        Refusal::Load(class) => class.map_or(Outcome::Failed, class_outcome),
        Refusal::LedgerUnknown => Outcome::Unknown,
        _other => Outcome::Failed,
    }
}


/// One wording per cause: an unknown outcome is never worded as a failure or a success, and an object refused for its own content is only `refused`.
pub fn refusal_wording(refusal: &Refusal) -> &'static str {
    match refusal {
        Refusal::Load(_class) => load_wording(refusal_outcome(refusal)),
        Refusal::LedgerUnknown => WORDING_LEDGER_UNKNOWN,
        Refusal::Ledger => WORDING_LEDGER_FAILED,
        _other => WORDING_REFUSED,
    }
}
