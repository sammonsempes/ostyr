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
