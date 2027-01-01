//! The admission of `GET /terminal/ws`, as functions: `admit_request` (steps 1 to 4), `checked_handshake` (step 5), `known_ticket` (before the lease). `terminal_route.rs` mounts it.
#![cfg(unix)]


use crate::serve::PLATFORM_STOPPING;
use crate::terminal_caps::{admit_terminal, JoinRefusal, SourcePermit, SourceRefusal, SourceTable};
use axum::extract::ws::rejection::WebSocketUpgradeRejection;
use axum::extract::ws::WebSocketUpgrade;
use axum::http::header::ORIGIN;
use axum::http::{HeaderMap, HeaderName, StatusCode, Uri};
use remote_shell::access_api::{BAD_REQUEST, INTERNAL, UNAVAILABLE};
use remote_shell::access_api_model::Refusal;
use remote_shell::attach_ticket::{locked, ticket_digest};
use remote_shell::attach_ticket_model::{Slot, TicketTable};
use remote_shell::types::{Seconds, TicketDigest};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;
use thiserror::Error;
use zeroize::Zeroizing;


pub const TICKET_HEADER: HeaderName = HeaderName::from_static("x-ostyr-terminal-ticket");


pub const ORIGIN_REFUSED: Refusal = Refusal {
    status: StatusCode::FORBIDDEN,
    code: "origin_refused",
    message: "a browser may not open this socket itself",
};


pub const TERMINAL_BUSY: Refusal = Refusal {
    status: StatusCode::TOO_MANY_REQUESTS,
    code: "busy",
    message: "too many terminals, retry later",
};


pub const SOURCES_FULL: Refusal = Refusal {
    status: StatusCode::TOO_MANY_REQUESTS,
    code: "sources_full",
    message: "too many sources, retry later",
};


pub const BAD_TICKET: Refusal = Refusal {
    status: StatusCode::BAD_REQUEST,
    code: "bad_ticket",
    message: "exactly one well-formed terminal ticket is required",
};


pub const BAD_HANDSHAKE: Refusal = Refusal {
    status: StatusCode::BAD_REQUEST,
    code: "bad_handshake",
    message: "the request is not a WebSocket handshake",
};


pub const TICKET_REFUSED: Refusal = Refusal {
    status: StatusCode::FORBIDDEN,
    code: "ticket_refused",
    message: "the terminal ticket is refused",
};


pub const NO_BRIDGE: Refusal = Refusal {
    status: StatusCode::CONFLICT,
    code: "no_bridge",
    message: "the terminal is over",
};


pub const ALREADY_JOINED: Refusal = Refusal {
    status: StatusCode::CONFLICT,
    code: "already_joined",
    message: "the terminal is already open elsewhere",
};


pub const BRIDGE_CLOSING: Refusal = Refusal {
    status: StatusCode::CONFLICT,
    code: "bridge_closing",
    message: "the terminal is closing",
};


pub const STOPPING: Refusal = Refusal {
    status: StatusCode::SERVICE_UNAVAILABLE,
    code: PLATFORM_STOPPING,
    message: "the platform is stopping, open again later",
};


/// Why a request is not admitted; the word is for the log and holds nothing of the request, `refusal_of` is what the client reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum AdmissionRefusal {
    #[error("origin_refused")]
    Origin,
    #[error("bad_request")]
    Query,
    #[error(transparent)]
    Source(#[from] SourceRefusal),
    #[error("bad_ticket")]
    BadTicket,
    #[error("bad_handshake")]
    Handshake(StatusCode),
    #[error("ticket_refused")]
    TicketRefused,
    #[error("pool_busy")]
    PoolBusy,
    #[error("unavailable")]
    Unavailable,
    #[error(transparent)]
    Join(#[from] JoinRefusal),
    #[error("audit_failed")]
    Audit,
}


/// What the checks read of one request; `source` is the client that core-api's `edge` resolved, never the TCP peer read again.
pub struct Attempt<'request> {
    pub headers: &'request HeaderMap,
    pub uri: &'request Uri,
    pub source: IpAddr,
    pub now: Instant,
}


/// A well-formed ticket, not known to be good; there is deliberately no `Debug`.
pub struct PresentedTicket {
    pub text: Zeroizing<String>,
    pub digest: TicketDigest,
}


/// The place of the source is held from here on: dropped with a refusal, else moved into the socket's task.
pub struct Admission {
    pub ticket: PresentedTicket,
    pub place: SourcePermit,
}


/// Any `Origin` at all, `null`, empty or repeated: only a browser sends one, and web-ui's server is the only client.
pub fn check_origin(headers: &HeaderMap) -> Result<(), AdmissionRefusal> {
    if headers.contains_key(ORIGIN) {
        Err(AdmissionRefusal::Origin)
    } else {
        Ok(())
    }
}


/// Any query at all, an empty one included: a ticket never travels in an address.
pub fn check_query(uri: &Uri) -> Result<(), AdmissionRefusal> {
    uri.query().map_or(Ok(()), |_query| Err(AdmissionRefusal::Query))
}


/// The header exactly once, one ticket in it.
pub fn presented_ticket(headers: &HeaderMap) -> Result<PresentedTicket, AdmissionRefusal> {
    let mut values = headers.get_all(TICKET_HEADER).iter();
    let first = values.next().filter(|_value| values.next().is_none());
    first
        .and_then(|value| value.to_str().ok())
        .and_then(|text| {
            ticket_digest(text).map(|digest| PresentedTicket {
                text: Zeroizing::new(text.to_owned()),
                digest,
            })
        })
        .ok_or(AdmissionRefusal::BadTicket)
}


/// Steps 1 to 4, the first refusal answers: `Origin`, query, source, ticket header. Nothing here reads the ticket table; `max_sources` is core-api's, read per request.
pub fn admit_request(sources: &Arc<SourceTable>, max_sources: usize, attempt: &Attempt<'_>) -> Result<Admission, AdmissionRefusal> {
    check_origin(attempt.headers)?;
    check_query(attempt.uri)?;
    let place = admit_terminal(sources, max_sources, attempt.source, attempt.now)?;
    let ticket = presented_ticket(attempt.headers)?;
    Ok(Admission { ticket, place })
}


/// Step 5, after `admit_request`: the route takes the extractor as a `Result`, or axum would answer before step 1.
pub fn checked_handshake(upgrade: Result<WebSocketUpgrade, WebSocketUpgradeRejection>) -> Result<WebSocketUpgrade, AdmissionRefusal> {
    upgrade.map_err(|rejection| AdmissionRefusal::Handshake(rejection.status()))
}


/// A look before the lease, so that a bad ticket takes no connection and another user's is not burnt. It spends nothing: `ticket_redeem` stays the only authority.
pub fn known_ticket(table: &TicketTable, digest: &TicketDigest, principal: (&str, &str), now: Seconds) -> Result<(), AdmissionRefusal> {
    let (tenant, subject) = principal;
    locked(table)
        .entries
        .get(digest)
        .is_some_and(|entry| entry.slot == Slot::Live && entry.expires_at > now && entry.binding.tenant == tenant && entry.binding.subject == subject)
        .then_some(())
        .ok_or(AdmissionRefusal::TicketRefused)
}


pub fn refusal_of(refusal: AdmissionRefusal) -> Refusal {
    match refusal {
        AdmissionRefusal::Origin => ORIGIN_REFUSED,
        AdmissionRefusal::Query => BAD_REQUEST,
        AdmissionRefusal::Source(SourceRefusal::Attempts | SourceRefusal::Sockets) | AdmissionRefusal::PoolBusy => TERMINAL_BUSY,
        AdmissionRefusal::Source(SourceRefusal::Table) => SOURCES_FULL,
        AdmissionRefusal::BadTicket => BAD_TICKET,
        AdmissionRefusal::Handshake(status) => Refusal { status, ..BAD_HANDSHAKE },
        AdmissionRefusal::TicketRefused => TICKET_REFUSED,
        AdmissionRefusal::Unavailable => UNAVAILABLE,
        AdmissionRefusal::Join(JoinRefusal::Unknown) => NO_BRIDGE,
        AdmissionRefusal::Join(JoinRefusal::Taken) => ALREADY_JOINED,
        AdmissionRefusal::Join(JoinRefusal::Closing) => BRIDGE_CLOSING,
        AdmissionRefusal::Join(JoinRefusal::Stopping) => STOPPING,
        AdmissionRefusal::Audit => INTERNAL,
    }
}
