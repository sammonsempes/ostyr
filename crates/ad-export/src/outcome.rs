//! The closed set of connect and bind outcomes: each is a unit variant with a fixed label, so nothing a peer sent can reach a message.

use thiserror::Error;


pub const OK_LABEL: &str = "ok";


/// The label is the `Display` text and the only text ever logged or printed for a failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ConnectOutcome {
    #[error("bad_url")]
    BadUrl,
    #[error("bad_credential")]
    BadCredential,
    #[error("ca_refused")]
    CaRefused,
    #[error("tls_untrusted")]
    TlsUntrusted,
    #[error("tls_failed")]
    TlsFailed,
    #[error("refused")]
    Refused,
    #[error("unreachable")]
    Unreachable,
    #[error("timeout")]
    Timeout,
    #[error("bind_denied")]
    BindDenied,
    #[error("bind_other")]
    BindOther,
    #[error("protocol")]
    Protocol,
    #[error("child_failed")]
    ChildFailed,
    #[error("child_unwaitable")]
    ChildUnwaitable,
    #[error("program_refused")]
    ProgramRefused,
}


pub const OUTCOMES: [ConnectOutcome; 14] = [
    ConnectOutcome::BadUrl,
    ConnectOutcome::BadCredential,
    ConnectOutcome::CaRefused,
    ConnectOutcome::TlsUntrusted,
    ConnectOutcome::TlsFailed,
    ConnectOutcome::Refused,
    ConnectOutcome::Unreachable,
    ConnectOutcome::Timeout,
    ConnectOutcome::BindDenied,
    ConnectOutcome::BindOther,
    ConnectOutcome::Protocol,
    ConnectOutcome::ChildFailed,
    ConnectOutcome::ChildUnwaitable,
    ConnectOutcome::ProgramRefused,
];


/// The outcome a child reply names; any other text is `None` (the parent then reports `child_failed`).
pub fn outcome_from_label(label: &str) -> Option<ConnectOutcome> {
    OUTCOMES.iter().copied().find(|outcome| outcome.to_string() == label)
}


/// The global bound a search hit: only these refuse the export (a per-entry bound never does).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bound {
    Entries,
    Bytes,
    Values,
    References,
}


/// Why a search ended without a complete snapshot; each is fixed text, nothing a peer sent reaches a label.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum SearchOutcome {
    #[error("{0}")]
    Connect(ConnectOutcome),
    #[error("empty")]
    Empty,
    #[error("no_domain_object")]
    NoDomainObject,
    #[error("over_cap")]
    OverCap { bound: Bound, observed: u64 },
    #[error("page_loop")]
    PageLoop,
    #[error("paging_missing")]
    PagingMissing,
    #[error("result_failed")]
    ResultFailed,
    #[error("range_failed")]
    RangeFailed,
}


/// The bound's name as logged: fixed text.
pub fn bound_name(bound: Bound) -> &'static str {
    match bound {
        Bound::Entries => "entries",
        Bound::Bytes => "bytes",
        Bound::Values => "values",
        Bound::References => "references",
    }
}


fn over_cap_of(bound: Bound) -> SearchOutcome {
    SearchOutcome::OverCap { bound, observed: 0 }
}


/// Every failure once, `OverCap` with a zero count: the position in this list plus one is the code of the end frame.
pub fn all_failures() -> Vec<SearchOutcome> {
    OUTCOMES
        .iter()
        .copied()
        .map(SearchOutcome::Connect)
        .chain([SearchOutcome::Empty, SearchOutcome::NoDomainObject])
        .chain([Bound::Entries, Bound::Bytes, Bound::Values, Bound::References].map(over_cap_of))
        .chain([
            SearchOutcome::PageLoop,
            SearchOutcome::PagingMissing,
            SearchOutcome::ResultFailed,
            SearchOutcome::RangeFailed,
        ])
        .collect()
}


pub fn without_count(outcome: SearchOutcome) -> SearchOutcome {
    match outcome {
        SearchOutcome::OverCap { bound, .. } => over_cap_of(bound),
        other => other,
    }
}


/// The end frame code of a failure (1 and up; 0 is a complete search).
pub fn failure_code(outcome: SearchOutcome) -> u8 {
    let plain = without_count(outcome);
    let position = all_failures().iter().position(|candidate| *candidate == plain).unwrap_or(0);
    u8::try_from(position + 1).unwrap_or(u8::MAX)
}


/// The failure a code names (an `OverCap` with a zero count: the caller knows the cap).
pub fn failure_of_code(code: u8) -> Option<SearchOutcome> {
    let position = usize::from(code).checked_sub(1)?;
    all_failures().get(position).copied()
}
