//! `GET /terminal/ws`: the checks of the browser's upgrade, the single-use handle, the dial, then the socket handed to the relay. The one way from a browser to a shell.

use crate::api::valid_desktop_id;
use crate::error::DialRefusal;
use crate::model::{Principal, WebState};
use crate::passkey::{json_refusal, require_json};
use crate::session::{drop_session, find_session};
use crate::terminal::{admit_relay, take, Opening, RelayPermit};
use crate::terminal_dial::{dial, MAX_WIRE_BYTES, MAX_WRITE_BUFFER_BYTES, READ_BUFFER_BYTES, WRITE_BUFFER_BYTES};
use crate::terminal_relay::{
    browser_side, part, platform_side, platform_words, relay, relay_run, RelayEnd, RelayRun, RelaySide, PLATFORM_SEND_SECONDS,
};
use crate::types::{BrowserUpgrade, Refused, SharedWeb, TerminalSeat};
use axum::extract::ws::{WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, State};
use axum::http::header::ORIGIN;
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri};
use axum::response::Response;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::time::{sleep_until, Instant};
use tracing::warn;


pub const TERMINAL_WS_PATH: &str = "/terminal/ws";


/// The whole query of the address is this and the handle.
pub const HANDLE_PREFIX: &str = "handle=";


/// The browser's socket must be there this long after the 101: hyper gives it only once the 101 is written, and a browser may never read it.
pub const UPGRADE_LIMIT_SECONDS: u64 = 10;


pub const UPGRADE_FAILED: &str = "upgrade_failed";


pub const UPGRADE_TIMEOUT: &str = "upgrade_timeout";


/// A browser that passed every check, and what it holds: its place in the caps and the platform's answer that its handle stood for.
pub struct Admitted {
    pub principal: Principal,
    pub permit: RelayPermit,
    pub opening: Opening,
    pub upgrade: WebSocketUpgrade,
}


/// The platform's side of a terminal, with the permit that its run holds, until the browser's socket is there.
pub struct Handover {
    pub run: RelayRun,
    pub platform: RelaySide,
}


/// Exactly one `Origin`, equal byte for byte to the public one: the barrier against the pages of other sites.
pub fn origin_matches(headers: &HeaderMap, public_origin: &str) -> bool {
    headers.get_all(ORIGIN).iter().map(HeaderValue::as_bytes).eq([public_origin.as_bytes()])
}


/// The handle of a query that is `handle=` and 32 lowercase hexadecimal digits, and nothing else.
pub fn handle_of(uri: &Uri) -> Option<&str> {
    uri.query()?.strip_prefix(HANDLE_PREFIX).filter(|handle| valid_desktop_id(handle))
}


/// What the browser is answered when the platform gave no terminal.
pub fn dial_status(refusal: DialRefusal) -> StatusCode {
    match refusal {
        DialRefusal::SignedOut => StatusCode::UNAUTHORIZED,
        DialRefusal::Refused => StatusCode::FORBIDDEN,
        DialRefusal::Busy => StatusCode::TOO_MANY_REQUESTS,
        DialRefusal::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
        DialRefusal::Broken => StatusCode::BAD_GATEWAY,
    }
}


/// Every check before the dial, in one step without a wait: the caps come before the handle, which only the last one spends.
pub fn admit(state: &WebState, source: IpAddr, headers: &HeaderMap, uri: &Uri, upgrade: BrowserUpgrade) -> Result<Admitted, Refused> {
    let refused = |status: StatusCode| Box::new(json_refusal(status));
    let snapshot = state.public_origin.load_full();
    let public_origin = snapshot.as_deref().ok_or_else(|| refused(StatusCode::NOT_FOUND))?;
    let principal = find_session(state, headers).ok_or_else(|| refused(StatusCode::UNAUTHORIZED))?;
    require_json(origin_matches(headers, public_origin), StatusCode::FORBIDDEN)?;
    let handle = handle_of(uri).ok_or_else(|| refused(StatusCode::BAD_REQUEST))?;
    let shaken = upgrade.map_err(|_rejection| refused(StatusCode::BAD_REQUEST))?;
    let permit = admit_relay(&state.relays, source, &principal.key).map_err(|_bound| refused(StatusCode::TOO_MANY_REQUESTS))?;
    let opening = take(&state.handles, handle, &principal.key, (state.clock)()).ok_or_else(|| refused(StatusCode::FORBIDDEN))?;
    Ok(Admitted {
        principal,
        permit,
        opening,
        upgrade: shaken,
    })
}


pub fn taken(seat: &TerminalSeat) -> Option<Handover> {
    seat.lock().unwrap_or_else(PoisonError::into_inner).take()
}


/// No browser will come for this terminal: the platform is told, then the place in the caps is free.
pub async fn give_up(seat: TerminalSeat, reason: &'static str) {
    if let Some(Handover { run, platform }) = taken(&seat) {
        let session_id = run.session_id.as_str();
        warn!(session_id, reason, "no browser took the terminal");
        part(
            platform,
            platform_words(RelayEnd::BrowserLost),
            Duration::from_secs(PLATFORM_SEND_SECONDS),
        )
        .await;
        drop(run);
    }
}


/// The browser's socket is there: it is relayed, unless the time was up first.
pub async fn seated(seat: TerminalSeat, socket: WebSocket) {
    match taken(&seat) {
        Some(Handover { run, platform }) => {
            relay(run, browser_side(socket), platform).await;
        }
        None => drop(socket),
    }
}


/// The sizes of the platform's side; without the last one a browser that pings and never reads fills the memory.
pub fn browser_sizes(upgrade: WebSocketUpgrade) -> WebSocketUpgrade {
    upgrade
        .max_message_size(MAX_WIRE_BYTES)
        .max_frame_size(MAX_WIRE_BYTES)
        .read_buffer_size(READ_BUFFER_BYTES)
        .write_buffer_size(WRITE_BUFFER_BYTES)
        .max_write_buffer_size(MAX_WRITE_BUFFER_BYTES)
}


/// The 101. The socket, its failure and the time limit race for the seat: exactly one of them gets the terminal.
pub fn switch_over(handover: Handover, upgrade: WebSocketUpgrade) -> Response {
    let seat: TerminalSeat = Arc::new(Mutex::new(Some(handover)));
    let (failed, late) = (Arc::clone(&seat), Arc::clone(&seat));
    let limit = Instant::now() + Duration::from_secs(UPGRADE_LIMIT_SECONDS);
    tokio::spawn(async move {
        sleep_until(limit).await;
        give_up(late, UPGRADE_TIMEOUT).await;
    });
    browser_sizes(upgrade)
        .on_failed_upgrade(move |_peer_text| {
            tokio::spawn(give_up(failed, UPGRADE_FAILED));
        })
        .on_upgrade(move |socket| seated(seat, socket))
}


/// The relay logs the id as it is: one of another shape is our own mistake, and nothing is dialed for it.
pub fn session_id_shaped(session_id: &str) -> bool {
    let shaped = valid_desktop_id(session_id);
    if !shaped {
        warn!("a terminal has a malformed session id");
    }
    shaped
}


/// The dial, then the 101; when the browser leaves meanwhile this future is dropped, and the platform's side with it.
pub async fn open_terminal(state: SharedWeb, source: IpAddr, admitted: Admitted) -> Result<Response, Refused> {
    let Admitted {
        principal,
        permit,
        opening,
        upgrade,
    } = admitted;
    let Opening { ticket, session_id } = opening;
    require_json(session_id_shaped(&session_id), StatusCode::BAD_GATEWAY)?;
    let dialed = dial(&state, source, &principal.token, ticket).await.map_err(|refusal| {
        if refusal == DialRefusal::SignedOut {
            drop_session(&state, &principal.key);
        }
        Box::new(json_refusal(dial_status(refusal)))
    })?;
    let handover = Handover {
        run: relay_run(state, permit, session_id),
        platform: platform_side(dialed),
    };
    Ok(switch_over(handover, upgrade))
}


pub async fn submit_terminal(
    state: SharedWeb,
    source: IpAddr,
    (headers, uri): (&HeaderMap, &Uri),
    upgrade: BrowserUpgrade,
) -> Result<Response, Refused> {
    let admitted = admit(&state, source, headers, uri, upgrade)?;
    open_terminal(state, source, admitted).await
}


pub async fn terminal_socket(
    State(state): State<SharedWeb>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    uri: Uri,
    upgrade: BrowserUpgrade,
) -> Response {
    submit_terminal(state, peer.ip(), (&headers, &uri), upgrade)
        .await
        .unwrap_or_else(|refused| *refused)
}
