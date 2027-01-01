//! The call that opens the platform's terminal WebSocket for a signed-in user and a ticket.

use crate::api::{forwarded_value, FORWARDED};
use crate::error::{unavailable, DialFault, DialRefusal};
use crate::model::{ApiClient, WebState};
use crate::routes::failure_class;
use crate::types::PlatformSocket;
use reqwest::header::{
    HeaderMap, HeaderName, HeaderValue, CONNECTION, SEC_WEBSOCKET_ACCEPT, SEC_WEBSOCKET_EXTENSIONS, SEC_WEBSOCKET_KEY, SEC_WEBSOCKET_PROTOCOL,
    SEC_WEBSOCKET_VERSION, UPGRADE,
};
use reqwest::{RequestBuilder, StatusCode};
use secrecy::{ExposeSecret, SecretString};
use std::net::IpAddr;
use tokio::time::{timeout_at, Instant};
use tokio_tungstenite::tungstenite::handshake::client::generate_key;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::{Role, WebSocketConfig};
use tokio_tungstenite::WebSocketStream;
use tracing::warn;


pub const TERMINAL_PATH: &str = "terminal/ws";


pub const TICKET_HEADER: HeaderName = HeaderName::from_static("x-ostyr-terminal-ticket");


pub const WEBSOCKET: &str = "websocket";


pub const WEBSOCKET_VERSION: &str = "13";


/// The platform's `MAX_WIRE_BYTES`.
pub const MAX_WIRE_BYTES: usize = 65_537;


/// The platform's `READ_BUFFER_BYTES`.
pub const READ_BUFFER_BYTES: usize = 16_384;


/// The platform's `WRITE_BUFFER_BYTES`.
pub const WRITE_BUFFER_BYTES: usize = 65_536;


/// The platform's `MAX_WRITE_BUFFER_BYTES`.
pub const MAX_WRITE_BUFFER_BYTES: usize = 262_144;


pub fn socket_config() -> WebSocketConfig {
    WebSocketConfig::default()
        .max_message_size(Some(MAX_WIRE_BYTES))
        .max_frame_size(Some(MAX_WIRE_BYTES))
        .read_buffer_size(READ_BUFFER_BYTES)
        .write_buffer_size(WRITE_BUFFER_BYTES)
        .max_write_buffer_size(MAX_WRITE_BUFFER_BYTES)
}


/// A failure of our own or of the exchange, named by a fixed word.
pub fn broken(class: &'static str) -> DialFault {
    DialFault {
        refusal: DialRefusal::Broken,
        class,
    }
}


/// Keeps the class of a transport error and drops the error, which can hold text of the peer.
pub fn transport_fault(error: reqwest::Error) -> DialFault {
    broken(failure_class(&unavailable(error)))
}


pub fn refusal_of(status: StatusCode) -> DialRefusal {
    match status {
        StatusCode::UNAUTHORIZED => DialRefusal::SignedOut,
        StatusCode::FORBIDDEN | StatusCode::CONFLICT => DialRefusal::Refused,
        StatusCode::TOO_MANY_REQUESTS => DialRefusal::Busy,
        StatusCode::SERVICE_UNAVAILABLE => DialRefusal::Unavailable,
        _other => DialRefusal::Broken,
    }
}


/// The request of one dial; the ticket is wiped at the end, the copy inside the header is not.
pub fn dial_request(client: &ApiClient, source: IpAddr, token: &SecretString, ticket: SecretString, key: &str) -> Result<RequestBuilder, DialFault> {
    let mut sealed = HeaderValue::from_str(ticket.expose_secret()).map_err(|_invalid| broken("ticket"))?;
    sealed.set_sensitive(true);
    Ok(client
        .http
        .get(format!("{}{TERMINAL_PATH}", client.base))
        .header(CONNECTION, "Upgrade")
        .header(UPGRADE, WEBSOCKET)
        .header(SEC_WEBSOCKET_VERSION, WEBSOCKET_VERSION)
        .header(SEC_WEBSOCKET_KEY, key)
        .header(FORWARDED, forwarded_value(source))
        .header(TICKET_HEADER, sealed)
        .bearer_auth(token.expose_secret()))
}


/// A 101 opens a socket only if it answers our key, once, and names no protocol and no extension: we offered none.
pub fn check_answer(headers: &HeaderMap, key: &str) -> Result<(), DialFault> {
    let upgrades = headers.get_all(UPGRADE).iter().map(|value| value.as_bytes().to_ascii_lowercase());
    let accepts = headers.get_all(SEC_WEBSOCKET_ACCEPT).iter().map(HeaderValue::as_bytes);
    if !upgrades.eq([WEBSOCKET.as_bytes()]) {
        Err(broken("upgrade"))
    } else if !accepts.eq([derive_accept_key(key.as_bytes()).as_bytes()]) {
        Err(broken("accept"))
    } else if headers.contains_key(SEC_WEBSOCKET_PROTOCOL) {
        Err(broken("protocol"))
    } else if headers.contains_key(SEC_WEBSOCKET_EXTENSIONS) {
        Err(broken("extensions"))
    } else {
        Ok(())
    }
}


/// No body is ever read: a refused answer is dropped with its connection.
pub async fn open_socket(client: &ApiClient, source: IpAddr, token: &SecretString, ticket: SecretString) -> Result<PlatformSocket, DialFault> {
    let key = generate_key();
    let request = dial_request(client, source, token, ticket, &key)?;
    let response = request.send().await.map_err(transport_fault)?;
    let status = response.status();
    if status == StatusCode::SWITCHING_PROTOCOLS {
        check_answer(response.headers(), &key)?;
        let stream = response.upgrade().await.map_err(transport_fault)?;
        Ok(WebSocketStream::from_raw_socket(stream, Role::Client, Some(socket_config())).await)
    } else {
        Err(DialFault {
            refusal: refusal_of(status),
            class: "status",
        })
    }
}


/// Opens the platform's terminal through the client the pages use, so with their trust; one deadline covers it all and it takes no `permits` of the pages.
pub async fn dial(state: &WebState, source: IpAddr, token: &SecretString, ticket: SecretString) -> Result<PlatformSocket, DialRefusal> {
    let client = state.api.load_full();
    let until = Instant::now() + client.deadline;
    let opened = timeout_at(until, open_socket(&client, source, token, ticket))
        .await
        .unwrap_or_else(|_elapsed| Err(broken("deadline")));
    opened.map_err(|fault| {
        let DialFault { refusal, class } = fault;
        warn!("no terminal from the platform: {refusal} ({class})");
        refusal
    })
}
