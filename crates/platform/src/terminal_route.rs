//! `GET /terminal/ws`: the ticket is spent, the session joined and audited, then the socket handed to the pump and the recorder. The one way to a shell from outside.
#![cfg(unix)]


use crate::command_requests::hex_of;
use crate::commands::{append_record, issue_entry, Caller};
use crate::deployments::leased_store;
use crate::shell_open::ShellPath;
use crate::terminal::{admit_request, checked_handshake, known_ticket, refusal_of, Admission, AdmissionRefusal, Attempt, PresentedTicket};
use crate::terminal_caps::{join, CapTable, Joined, SourcePermit, SourceTable};
use crate::terminal_recheck::{recheck_parts, start_recheck, RecheckParts};
use crate::terminal_record::{record_session, recorder_parts, RecordError, RecorderParts};
use crate::terminal_socket::{pump, terminal_channels, terminal_upgrade, Revocation, SessionSide};
use crate::types::{EndCause, ReadStoreFn, TerminalAppendFn, TerminalSeat};
use agent_command::types::BoxError;
use axum::extract::ws::rejection::WebSocketUpgradeRejection;
use axum::extract::ws::{WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, Uri};
use axum::response::Response;
use axum::routing::get;
use axum::{Extension, Router};
use core_api::idp_check::HeldRequest;
use core_api::model::{ApiIdentity, Authenticated, ClientSource, ErrorBody, ForwardedBy, RequestId};
use core_api::routes::route_key;
use core_api::types::{AccessTable, SharedState};
use core_audit::log::append_declared;
use core_audit::model::{NewEntry, Outcome};
use core_pg::scope::TenantScope;
use remote_shell::access_api::{denied_outcome, no_store, refusal_response, rule_of, NO_TARGET, REASON_OK};
use remote_shell::api::scope_of;
use remote_shell::attach_ticket::ticket_redeem;
use remote_shell::attach_ticket_model::TicketTable;
use remote_shell::bridge_model::{BridgeOutcome, RowClose};
use remote_shell::error::StoreError;
use remote_shell::open::{permissions_of, AccessKind};
use remote_shell::serve::get_session;
use remote_shell::store::reason_token;
use remote_shell::store_model::SessionRow;
use remote_shell::types::Seconds;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::time::{sleep_until, Instant};
use utoipa::openapi::OpenApi as OpenApiDocument;
use utoipa::OpenApi;


pub const TERMINAL_PATH: &str = "/terminal/ws";


/// The socket must be there this long after the join: hyper gives it only once the client has read the 101, and a client may never do.
pub const UPGRADE_LIMIT_SECONDS: u64 = 10;


pub const AUDIT_ATTACH: &str = "shell.attach";


pub const AUDIT_CLOSE: &str = "shell.close";


/// `shell_id`, never `session_id`: the audit redacts every key with a `session` segment.
pub const TERMINAL_AUDIT_KEYS: [&str; 8] = ["shell_id", "source", "reason", "frames", "bytes", "hash", "row", "cause"];


/// Characters of the recording's hash in the audit, 6 of its bytes.
pub const HASH_PREFIX_CHARS: usize = 12;


pub const UPGRADE_FAILED: &str = "upgrade_failed";


pub const UPGRADE_TIMEOUT: &str = "upgrade_timeout";


pub const BRIDGE_CLOSED_FIRST: &str = "bridge_closing";


pub const POLICY_REFUSED: &str = "policy_refused";


pub const RECORDER_GONE: &str = "recorder_lost";


pub const ROW_CLOSED: &str = "closed";


pub const ROW_OPEN: &str = "open";


/// The row is closed by another part of the platform, which logs it.
pub const ROW_ELSEWHERE: &str = "elsewhere";


/// What the route calls; the ends a test replaces are `lease`, `recorder`, `append` and `recheck`.
#[derive(Clone)]
pub struct TerminalBackend {
    pub sources: Arc<SourceTable>,
    pub tickets: Arc<TicketTable>,
    pub terminal: Arc<CapTable>,
    pub recorder: RecorderParts,
    pub lease: ReadStoreFn,
    pub append: TerminalAppendFn,
    pub recheck: RecheckParts,
}


/// What the records of one attach say of it: the caller the guard admitted, the session, the client's address, and why the terminal was taken from him if it was.
pub struct Attachment {
    pub caller: Caller,
    pub session: String,
    pub source: String,
    pub append: TerminalAppendFn,
    pub cause: EndCause,
}


/// One attached session and all it holds, the caller's bearer included, so never `Debug`: dropped, it gives the source's place back and ends the session `channel_dead`.
pub struct Handover {
    pub place: SourcePermit,
    pub joined: Joined,
    pub recorder: RecorderParts,
    pub attachment: Attachment,
    pub held: HeldRequest,
    pub recheck: RecheckParts,
}


/// The end of one attach, for its record: fixed words and numbers only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ending {
    pub reason: &'static str,
    pub frames: u64,
    pub bytes: u64,
    pub hash: String,
    pub row: &'static str,
}


#[derive(OpenApi)]
#[openapi(paths(terminal_endpoint), components(schemas(ErrorBody)))]
pub struct TerminalDoc;


pub fn append_terminal(app: &SharedState, entry: NewEntry) -> Result<(), BoxError> {
    append_declared(&app.audit, entry, &TERMINAL_AUDIT_KEYS)
        .map(|_record| ())
        .map_err(BoxError::from)
}


/// The production ends: the one tables of the runtime, and one connection of the module's own pool per attach.
pub fn terminal_backend(path: &ShellPath) -> TerminalBackend {
    let (engine, permits) = (Arc::clone(&path.engine), Arc::clone(&path.permits));
    TerminalBackend {
        sources: Arc::clone(&path.runtime.sources),
        tickets: Arc::clone(&path.runtime.tickets),
        terminal: Arc::clone(&path.runtime.terminal),
        recorder: recorder_parts(path),
        lease: Arc::new(move || Box::pin(leased_store(Arc::clone(&engine), Arc::clone(&permits)))),
        append: Arc::new(append_terminal),
        recheck: recheck_parts(),
    }
}


/// One record of an attach; `target` and `shell_id` are the session.
pub fn append_attachment(attachment: &Attachment, action: &str, outcome: Outcome, more: Vec<(&'static str, String)>) -> Result<(), BoxError> {
    let session = attachment.session.as_str();
    let parameters = [("shell_id", session.to_owned())].into_iter().chain(more).collect();
    (attachment.append)(
        &attachment.caller.app,
        issue_entry(&attachment.caller, action, outcome, session, parameters),
    )
}


pub fn audit_attach(attachment: &Attachment, outcome: Outcome, reason: &str) -> Result<(), BoxError> {
    let more = vec![("source", attachment.source.clone()), ("reason", reason.to_owned())];
    append_attachment(attachment, AUDIT_ATTACH, outcome, more)
}


/// The one end record of an attach, with the cause when the terminal was taken from its user; when it cannot be written, one error names the session.
pub fn audit_close(attachment: &Attachment, ending: &Ending) {
    let taken = attachment.cause.get().map(|word| ("cause", (*word).to_owned()));
    let told = [
        ("reason", ending.reason.to_owned()),
        ("frames", ending.frames.to_string()),
        ("bytes", ending.bytes.to_string()),
        ("hash", ending.hash.clone()),
        ("row", ending.row.to_owned()),
    ];
    let more = told.into_iter().chain(taken).collect();
    let outcome = if ending.row == ROW_CLOSED { Outcome::Success } else { Outcome::Failure };
    if let Err(error) = append_attachment(attachment, AUDIT_CLOSE, outcome, more) {
        let (session, cause) = (attachment.session.as_str(), error.to_string());
        tracing::error!(session, terminal_close_unaudited = cause);
    }
}


/// An end with nothing recorded, or nothing known of the recording.
pub fn bare_ending(reason: &'static str) -> Ending {
    Ending {
        reason,
        frames: 0,
        bytes: 0,
        hash: NO_TARGET.to_owned(),
        row: ROW_ELSEWHERE,
    }
}


/// What a recorder's end says in the audit; the texts of a refused start and of a `RecordError` can come from PostgreSQL and stay out.
pub fn ending_of(outcome: &Result<BridgeOutcome, RecordError>) -> Ending {
    match outcome {
        Ok(ended) => Ending {
            reason: reason_token(ended.reason),
            frames: ended.frames,
            bytes: ended.bytes,
            hash: ended
                .final_hash
                .map_or_else(|| NO_TARGET.to_owned(), |hash| hex_of(&hash).chars().take(HASH_PREFIX_CHARS).collect()),
            row: match ended.row {
                RowClose::Closed { .. } => ROW_CLOSED,
                RowClose::Unrecorded => ROW_OPEN,
            },
        },
        Err(RecordError::Closing) => bare_ending(BRIDGE_CLOSED_FIRST),
        Err(RecordError::Policy(_)) => bare_ending(POLICY_REFUSED),
        Err(RecordError::Lost) => bare_ending(RECORDER_GONE),
    }
}


/// A failure of the register, for the server's log only.
pub fn store_refusal(error: &StoreError) -> AdmissionRefusal {
    let cause = error.to_string();
    tracing::warn!(terminal_store_failed = cause);
    match error {
        StoreError::Lease(alerts::error::StoreError::Busy) => AdmissionRefusal::PoolBusy,
        _other => AdmissionRefusal::Unavailable,
    }
}


/// The row is the ticket's own, still open, and the caller asked for it.
pub fn open_row_of(row: &SessionRow, session: &str, user: &str) -> bool {
    row.session_id == session && row.closed_at.is_none() && row.requester == user
}


/// Steps 6 to 8: the pool first, so that a full one leaves the ticket; the clock is read again after it, the row after the ticket is spent. `session` is known from the redeem on.
pub async fn joined_session(
    backend: &TerminalBackend,
    caller: &Caller,
    ticket: &PresentedTicket,
    session: &mut String,
) -> Result<Joined, AdmissionRefusal> {
    let (tenant, user) = (caller.identity.tenant.as_str(), caller.user.as_str());
    let now = || -> Seconds { (caller.app.clock)().unix_timestamp() };
    known_ticket(&backend.tickets, &ticket.digest, (tenant, user), now())?;
    let scope = scope_of(&caller.identity).map_err(|error| store_refusal(&error))?;
    let store = (backend.lease)().await.map_err(|error| store_refusal(&error))?;
    let binding = ticket_redeem(&backend.tickets, &ticket.text, Some((tenant, user)), now()).map_err(|_refused| AdmissionRefusal::TicketRefused)?;
    session.clone_from(&binding.session_id);
    let mut exec = |held: &TenantScope, statement| store(held.clone(), statement);
    let row = get_session(&mut exec, &scope, &binding.session_id)
        .await
        .map_err(|error| store_refusal(&error))?;
    drop(store);
    row.filter(|found| open_row_of(found, &binding.session_id, user))
        .ok_or(AdmissionRefusal::TicketRefused)?;
    let joined = join(&backend.terminal, tenant, &binding.session_id)?;
    (joined.requester == user).then_some(joined).ok_or(AdmissionRefusal::TicketRefused)
}


/// The fixed reply, and the word of the refusal in the log.
pub fn refused_upgrade(refusal: AdmissionRefusal) -> Response {
    let word = refusal.to_string();
    tracing::warn!(terminal_refused = word);
    no_store(refusal_response(&refusal_of(refusal)))
}


pub fn taken(seat: &TerminalSeat) -> Option<Handover> {
    seat.lock().unwrap_or_else(PoisonError::into_inner).take()
}


/// No socket will come for this session: its halves go first, so the bridge closes the row `channel_dead`, and its slot last, after the record.
pub fn give_up(seat: &TerminalSeat, reason: &'static str) {
    if let Some(Handover {
        place, joined, attachment, ..
    }) = taken(seat)
    {
        tracing::warn!(terminal_not_upgraded = reason);
        let slot = Arc::clone(&joined.reservation);
        drop(joined);
        drop(place);
        audit_close(&attachment, &bare_ending(reason));
        drop(slot);
    }
}


/// Records the session, then writes its end at once, whatever the client still reads; the slot is held until that record is written.
pub async fn record_to_the_end(recorder: RecorderParts, joined: Joined, side: SessionSide, attachment: Attachment) {
    let slot = Arc::clone(&joined.reservation);
    let outcome = record_session(recorder, joined, side).await;
    audit_close(&attachment, &ending_of(&outcome));
    drop(slot);
}


/// The recorder has its own task: neither the request nor the pump can cut it. The checks of the caller and the place of the source last until the pump returns.
pub async fn run_terminal(handover: Handover, socket: WebSocket) {
    let Handover {
        place,
        joined,
        recorder,
        attachment,
        held,
        recheck,
    } = handover;
    let (ends, side) = terminal_channels();
    let (checks, word) = start_recheck(Arc::clone(&attachment.caller.app), held, recheck);
    let revocation = Revocation {
        word,
        cause: Arc::clone(&attachment.cause),
        session: attachment.session.clone(),
    };
    tokio::spawn(record_to_the_end(recorder, joined, side, attachment));
    pump(socket, ends, revocation).await;
    drop(checks);
    drop(place);
}


/// The socket is there: it runs, unless the time was up first.
pub async fn seated(seat: TerminalSeat, socket: WebSocket) {
    match taken(&seat) {
        Some(handover) => run_terminal(handover, socket).await,
        None => drop(socket),
    }
}


/// The 101, the last act of the request. The socket, its failure and the time limit race for the seat: exactly one of them gets the session.
pub fn switch_over(handover: Handover, upgrade: WebSocketUpgrade) -> Response {
    let seat: TerminalSeat = Arc::new(Mutex::new(Some(handover)));
    let (failed, late) = (Arc::clone(&seat), Arc::clone(&seat));
    let limit = Instant::now() + Duration::from_secs(UPGRADE_LIMIT_SECONDS);
    tokio::spawn(async move {
        sleep_until(limit).await;
        give_up(&late, UPGRADE_TIMEOUT);
    });
    terminal_upgrade(upgrade)
        .on_failed_upgrade(move |_peer_text| give_up(&failed, UPGRADE_FAILED))
        .on_upgrade(move |socket| seated(seat, socket))
}


/// Steps 6 on, each end audited; the record of an attach is written before the 101, and without it there is no shell.
pub async fn attach(backend: &TerminalBackend, caller: Caller, held: HeldRequest, admission: Admission, upgrade: WebSocketUpgrade) -> Response {
    let Admission { ticket, place } = admission;
    let mut session = NO_TARGET.to_owned();
    let outcome = joined_session(backend, &caller, &ticket, &mut session).await;
    let attachment = Attachment {
        caller,
        session,
        source: held.source.address.ip().to_canonical().to_string(),
        append: Arc::clone(&backend.append),
        cause: EndCause::default(),
    };
    let judged = match &outcome {
        Ok(_joined) => (Outcome::Success, REASON_OK),
        Err(refusal) => {
            let reply = refusal_of(*refusal);
            (denied_outcome(&reply), reply.code)
        }
    };
    let audited = audit_attach(&attachment, judged.0, judged.1);
    if let Err(error) = &audited {
        let (named, cause) = (attachment.session.as_str(), error.to_string());
        tracing::error!(session = named, terminal_attach_unaudited = cause);
    }
    match (outcome, audited) {
        (Ok(joined), Ok(())) => switch_over(
            Handover {
                place,
                joined,
                recorder: backend.recorder.clone(),
                attachment,
                held,
                recheck: backend.recheck.clone(),
            },
            upgrade,
        ),
        (Ok(_unaudited), Err(_logged)) => refused_upgrade(AdmissionRefusal::Audit),
        (Err(refusal), _either) => refused_upgrade(refusal),
    }
}


#[utoipa::path(
    get,
    path = "/terminal/ws",
    params(("X-Ostyr-Terminal-Ticket" = String, Header, description = "The `attach_ticket` of the open, exactly once")),
    security(("bearer" = [])),
    responses(
        (status = 101, description = "The terminal of the ticket's session, binary messages only"),
        (status = 400, description = "A query string, a missing or malformed ticket, or no WebSocket handshake", body = ErrorBody),
        (status = 401, description = "No valid session", body = ErrorBody),
        (status = 403, description = "Permission denied, an `Origin` header, or a ticket that is unknown, used, expired or another user's", body = ErrorBody),
        (status = 409, description = "The terminal is over, closing or already open", body = ErrorBody),
        (status = 429, description = "Too many attempts or sockets of this source, or the pool is full", body = ErrorBody),
        (status = 503, description = "The register is unavailable, or the platform is stopping", body = ErrorBody)
    )
)]
pub async fn terminal_endpoint(
    State(app): State<SharedState>,
    guarded: (Extension<Arc<ApiIdentity>>, Extension<Authenticated>, Extension<RequestId>),
    came_from: (ConnectInfo<SocketAddr>, Option<Extension<ForwardedBy>>),
    Extension(backend): Extension<TerminalBackend>,
    asked: (HeaderMap, Uri, Result<WebSocketUpgrade, WebSocketUpgradeRejection>),
) -> Response {
    let (Extension(identity), Extension(session), Extension(request_id)) = guarded;
    let (ConnectInfo(client), forwarded) = came_from;
    let (headers, uri, upgrade) = asked;
    let attempt = Attempt {
        headers: &headers,
        uri: &uri,
        source: client.ip(),
        now: Instant::now().into_std(),
    };
    let max_sources = app.limits.load().max_sources;
    let admitted = admit_request(&backend.sources, max_sources, &attempt).and_then(|admission| Ok((admission, checked_handshake(upgrade)?)));
    let held = HeldRequest {
        route: route_key("GET", TERMINAL_PATH),
        bearer: session.token,
        source: ClientSource {
            address: client,
            forwarded_by: forwarded.map(|Extension(ForwardedBy(forwarder))| forwarder),
        },
        request_id: request_id.0.clone(),
        user: session.user.clone(),
    };
    let caller = Caller {
        app,
        identity,
        request_id: request_id.0,
        user: session.user,
        append: append_record,
        note: Vec::new(),
    };
    match admitted {
        Ok((admission, shaken)) => attach(&backend, caller, held, admission, shaken).await,
        Err(refusal) => refused_upgrade(refusal),
    }
}


pub fn terminal_router(backend: TerminalBackend) -> Router<SharedState> {
    Router::new().route(TERMINAL_PATH, get(terminal_endpoint)).layer(Extension(backend))
}


/// The permission of the open route, which the ticket's own binding narrows to its requester.
pub fn terminal_access() -> AccessTable {
    [(route_key("GET", TERMINAL_PATH), rule_of(permissions_of(AccessKind::Shell).open))]
        .into_iter()
        .collect()
}


pub fn terminal_document() -> OpenApiDocument {
    TerminalDoc::openapi()
}
