use crate::types::{TestError, TestResult};
use axum::extract::ws::rejection::WebSocketUpgradeRejection;
use axum::extract::ws::WebSocketUpgrade;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use axum::Router;
use hyper::server::conn::http1;
use hyper_util::rt::TokioIo;
use hyper_util::service::TowerToHyperService;
use platform::terminal::{admit_request, checked_handshake, known_ticket, refusal_of, AdmissionRefusal, Attempt, TICKET_HEADER};
use platform::terminal_caps::{held_sources, SourceRefusal, SourceTable};
use remote_shell::access_api::refusal_response;
use remote_shell::attach_ticket::{production_table, ticket_count, ticket_digest, ticket_fill, ticket_redeem, ticket_reserve};
use remote_shell::attach_ticket_model::{Binding, TicketTable, TICKET_SECONDS};
use remote_shell::types::TicketDigest;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;


const HANG_GUARD: Duration = Duration::from_secs(300);


const LINK_BYTES: usize = 65_536;


const MAX_SOURCES: usize = 4;


const SOURCE: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);


const ATTEMPTS: u32 = 20;


const ISSUED_AT: i64 = 1_000;


const TENANT: &str = "acme";


const USER: &str = "alice";


const MARKER: &str = "peer-marker";


const HANDSHAKE: &str =
    "Connection: Upgrade, close\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n";


#[derive(Clone)]
struct Door {
    sources: Arc<SourceTable>,
    tickets: Arc<TicketTable>,
}


/// A live ticket of `USER` and the table that holds it.
fn issued() -> Result<(String, Arc<TicketTable>), TestError> {
    let table = Arc::new(production_table());
    let binding = Binding {
        tenant: TENANT.to_owned(),
        subject: USER.to_owned(),
        session_id: "session-1".to_owned(),
    };
    let reserved = ticket_reserve(&table, &binding, ISSUED_AT)?;
    ticket_fill(&table, &reserved.digest, ISSUED_AT)?;
    Ok((reserved.ticket, table))
}


/// The steps in the order the route runs them; an admitted request is a 200.
fn pass(door: &Door, headers: &HeaderMap, uri: &Uri, upgrade: Result<WebSocketUpgrade, WebSocketUpgradeRejection>) -> Result<(), AdmissionRefusal> {
    let attempt = Attempt {
        headers,
        uri,
        source: SOURCE,
        now: Instant::now(),
    };
    let admission = admit_request(&door.sources, MAX_SOURCES, &attempt)?;
    let _upgrade = checked_handshake(upgrade)?;
    known_ticket(&door.tickets, &admission.ticket.digest, (TENANT, USER), ISSUED_AT)
}


async fn enter(State(door): State<Door>, headers: HeaderMap, uri: Uri, upgrade: Result<WebSocketUpgrade, WebSocketUpgradeRejection>) -> Response {
    match pass(&door, &headers, &uri, upgrade) {
        Ok(()) => StatusCode::OK.into_response(),
        Err(refusal) => refusal_response(&refusal_of(refusal)),
    }
}


/// One raw request over hyper, and all that comes back.
async fn answer(door: &Door, request: &[u8]) -> Result<String, TestError> {
    let (mut link, server) = duplex(LINK_BYTES);
    let router = Router::new().route("/terminal/ws", any(enter)).with_state(door.clone());
    tokio::spawn(
        http1::Builder::new()
            .serve_connection(TokioIo::new(server), TowerToHyperService::new(router))
            .with_upgrades(),
    );
    link.write_all(request).await?;
    let mut read = Vec::new();
    timeout(HANG_GUARD, link.read_to_end(&mut read)).await??;
    Ok(String::from_utf8(read)?)
}


fn request(first_line: &str, headers: &str) -> String {
    format!("{first_line}\r\nHost: localhost\r\n{headers}\r\n")
}


/// Each case on its own source table; the ticket is alive after them all.
#[tokio::test]
async fn each_refusal_has_its_code_and_leaves_the_ticket() -> TestResult {
    const GET: &str = "GET /terminal/ws HTTP/1.1";
    let (ticket, tickets) = issued()?;
    let good = format!("X-Ostyr-Terminal-Ticket: {ticket}\r\n");
    let shaken = format!("{HANDSHAKE}{good}");
    let garbage = "A".repeat(ticket.len());
    let cases = [
        (GET, format!("Origin: https://{MARKER}\r\n{shaken}"), "403 Forbidden", "origin_refused"),
        (GET, format!("Origin: null\r\n{shaken}"), "403 Forbidden", "origin_refused"),
        (GET, format!("Origin:\r\n{shaken}"), "403 Forbidden", "origin_refused"),
        (GET, format!("oRiGiN: a\r\nOrigin: b\r\n{shaken}"), "403 Forbidden", "origin_refused"),
        (
            "GET /terminal/ws?x HTTP/1.1",
            "Origin: null\r\nConnection: close\r\n".to_owned(),
            "403 Forbidden",
            "origin_refused",
        ),
        (
            "GET /terminal/ws?ticket=peer-marker HTTP/1.1",
            shaken.clone(),
            "400 Bad Request",
            "bad_request",
        ),
        ("GET /terminal/ws? HTTP/1.1", shaken.clone(), "400 Bad Request", "bad_request"),
        (
            "GET /terminal/ws?x HTTP/1.1",
            "Connection: close\r\n".to_owned(),
            "400 Bad Request",
            "bad_request",
        ),
        (GET, HANDSHAKE.to_owned(), "400 Bad Request", "bad_ticket"),
        (GET, "Connection: close\r\n".to_owned(), "400 Bad Request", "bad_ticket"),
        (GET, format!("{shaken}{good}"), "400 Bad Request", "bad_ticket"),
        (
            GET,
            format!("{shaken}X-Ostyr-Terminal-Ticket: {MARKER}\r\n"),
            "400 Bad Request",
            "bad_ticket",
        ),
        (
            GET,
            format!("{HANDSHAKE}X-Ostyr-Terminal-Ticket: {ticket},{ticket}\r\n"),
            "400 Bad Request",
            "bad_ticket",
        ),
        (
            GET,
            format!("{HANDSHAKE}X-Ostyr-Terminal-Ticket: {ticket}=\r\n"),
            "400 Bad Request",
            "bad_ticket",
        ),
        (
            GET,
            format!("{HANDSHAKE}X-Ostyr-Terminal-Ticket: {ticket}\u{e9}\r\n"),
            "400 Bad Request",
            "bad_ticket",
        ),
        (GET, format!("{HANDSHAKE}X-Ostyr-Terminal-Ticket:\r\n"), "400 Bad Request", "bad_ticket"),
        (GET, format!("Connection: close\r\n{good}"), "400 Bad Request", "bad_handshake"),
        (GET, format!("Connection: Upgrade, close\r\n{good}"), "400 Bad Request", "bad_handshake"),
        ("POST /terminal/ws HTTP/1.1", shaken.clone(), "405 Method Not Allowed", "bad_handshake"),
        ("GET /terminal/ws HTTP/1.0", shaken.clone(), "426 Upgrade Required", "bad_handshake"),
        (
            GET,
            format!("{HANDSHAKE}X-Ostyr-Terminal-Ticket: {garbage}\r\n"),
            "403 Forbidden",
            "ticket_refused",
        ),
    ];
    for (line, headers, status, code) in &cases {
        let door = Door {
            sources: Arc::default(),
            tickets: Arc::clone(&tickets),
        };
        let reply = answer(&door, request(line, headers).as_bytes()).await?;
        let (_version, shown) = reply.split_once(' ').ok_or("no status line")?;
        assert!(shown.starts_with(status), "{status} {code}: {reply}");
        assert!(reply.contains(&format!("\"code\":\"{code}\"")), "{code}: {reply}");
        assert!(!reply.contains(&ticket) && !reply.contains(MARKER), "{reply}");
        let counted: Vec<(u32, usize)> = held_sources(&door.sources)
            .values()
            .map(|entry| (entry.attempts, entry.sockets))
            .collect();
        let before_the_source = matches!(*code, "origin_refused" | "bad_request");
        assert_eq!(counted, if before_the_source { vec![] } else { vec![(1, 0)] }, "{code}");
    }
    let door = Door {
        sources: Arc::default(),
        tickets: Arc::clone(&tickets),
    };
    for value in [
        shaken,
        format!("{HANDSHAKE}Remote-User: mallory\r\nx-ostyr-terminal-ticket: \t{ticket} \t \r\n"),
    ] {
        let reply = answer(&door, request(GET, &value).as_bytes()).await?;
        assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    }
    assert_eq!(ticket_count(&tickets), 1);
    assert_eq!(ticket_redeem(&tickets, &ticket, Some((TENANT, USER)), ISSUED_AT)?.session_id, "session-1");
    Ok(())
}


#[test]
fn the_twenty_first_attempt_is_refused_whatever_its_ticket() -> TestResult {
    let (ticket, _tickets) = issued()?;
    let sources = Arc::new(SourceTable::default());
    let now = Instant::now();
    let uri = Uri::from_static("/terminal/ws");
    let empty = HeaderMap::new();
    let good = HeaderMap::from_iter([(TICKET_HEADER, HeaderValue::from_str(&ticket)?)]);
    let ask = |headers: &HeaderMap| {
        let attempt = Attempt {
            headers,
            uri: &uri,
            source: SOURCE,
            now,
        };
        admit_request(&sources, MAX_SOURCES, &attempt)
    };
    for _attempt in 0..ATTEMPTS {
        assert_eq!(ask(&empty).err(), Some(AdmissionRefusal::BadTicket));
    }
    assert_eq!(ask(&good).err(), Some(AdmissionRefusal::Source(SourceRefusal::Attempts)));
    Ok(())
}


#[test]
fn an_admission_holds_its_place_and_the_very_ticket_until_it_is_dropped() -> TestResult {
    let (ticket, _tickets) = issued()?;
    let sources = Arc::new(SourceTable::default());
    let headers = HeaderMap::from_iter([(TICKET_HEADER, HeaderValue::from_str(&ticket)?)]);
    let attempt = Attempt {
        headers: &headers,
        uri: &Uri::from_static("/terminal/ws"),
        source: SOURCE,
        now: Instant::now(),
    };
    let admission = admit_request(&sources, 1, &attempt)?;
    let sockets = || held_sources(&sources).values().map(|entry| entry.sockets).sum::<usize>();
    assert_eq!(sockets(), 1);
    assert_eq!(*admission.ticket.text, ticket);
    assert_eq!(Some(admission.ticket.digest), ticket_digest(&ticket));
    let foreign = Attempt {
        source: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        ..attempt
    };
    assert_eq!(
        admit_request(&sources, 1, &foreign).err(),
        Some(AdmissionRefusal::Source(SourceRefusal::Table))
    );
    drop(admission);
    assert_eq!(sockets(), 0);
    Ok(())
}


#[test]
fn the_early_look_refuses_every_bad_ticket_the_same_and_spends_none() -> TestResult {
    let (ticket, tickets) = issued()?;
    let digest = ticket_digest(&ticket).ok_or("a ticket has a digest")?;
    let last = ISSUED_AT + TICKET_SECONDS;
    let waiting = Binding {
        tenant: TENANT.to_owned(),
        subject: USER.to_owned(),
        session_id: "session-2".to_owned(),
    };
    let reserved = ticket_reserve(&tickets, &waiting, ISSUED_AT)?;
    let refused = Err(AdmissionRefusal::TicketRefused);
    assert_eq!(known_ticket(&tickets, &reserved.digest, (TENANT, USER), ISSUED_AT), refused);
    assert_eq!(known_ticket(&tickets, &TicketDigest::default(), (TENANT, USER), ISSUED_AT), refused);
    assert_eq!(known_ticket(&tickets, &digest, ("other", USER), ISSUED_AT), refused);
    assert_eq!(known_ticket(&tickets, &digest, (TENANT, "mallory"), ISSUED_AT), refused);
    assert_eq!(known_ticket(&tickets, &digest, (TENANT, USER), last), refused);
    assert_eq!(known_ticket(&tickets, &digest, (TENANT, USER), last - 1), Ok(()));
    assert_eq!(known_ticket(&tickets, &digest, (TENANT, USER), last - 1), Ok(()));
    assert!(ticket_redeem(&tickets, &ticket, Some((TENANT, USER)), last - 1).is_ok());
    assert_eq!(known_ticket(&tickets, &digest, (TENANT, USER), last - 1), refused);
    Ok(())
}


#[test]
fn every_refusal_has_a_fixed_word_for_the_log_and_a_fixed_reply() -> TestResult {
    let cases = [
        (AdmissionRefusal::Origin, "origin_refused", "origin_refused", StatusCode::FORBIDDEN),
        (AdmissionRefusal::Query, "bad_request", "bad_request", StatusCode::BAD_REQUEST),
        (SourceRefusal::Attempts.into(), "attempts_full", "busy", StatusCode::TOO_MANY_REQUESTS),
        (SourceRefusal::Sockets.into(), "sockets_full", "busy", StatusCode::TOO_MANY_REQUESTS),
        (SourceRefusal::Table.into(), "sources_full", "sources_full", StatusCode::TOO_MANY_REQUESTS),
        (AdmissionRefusal::BadTicket, "bad_ticket", "bad_ticket", StatusCode::BAD_REQUEST),
        (
            AdmissionRefusal::Handshake(StatusCode::UPGRADE_REQUIRED),
            "bad_handshake",
            "bad_handshake",
            StatusCode::UPGRADE_REQUIRED,
        ),
        (AdmissionRefusal::TicketRefused, "ticket_refused", "ticket_refused", StatusCode::FORBIDDEN),
    ];
    for (refusal, word, code, status) in cases {
        let reply = refusal_of(refusal);
        assert_eq!((refusal.to_string().as_str(), reply.code, reply.status), (word, code, status));
    }
    assert_eq!(TICKET_HEADER, HeaderName::from_bytes(b"X-Ostyr-Terminal-Ticket")?);
    Ok(())
}
