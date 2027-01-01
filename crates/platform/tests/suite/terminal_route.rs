use crate::commands::{audit_text, site, Site};
use crate::commands_site::{capture, logged};
use crate::shell_open::{path_of, plant, runtime_of, shell_site, POOL};
use crate::terminal_bridge::{bridge_on, rig_on, rows_closed_by};
use crate::terminal_recheck::always;
use crate::terminal_register::{held, register_opened_at, sql_store, Reads, ROW_SESSION, ROW_TENANT};
use crate::terminal_socket::{frame, BINARY, PING};
use crate::types::{AskedChecks, Entries, EntryHook, LeftBehind, Pairs, SqlSeen, StoreCase, TestError, TestResult};
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::StatusCode;
use axum::{Extension, Router};
use core_api::error::StartupError;
use core_api::idp_check::Held;
use core_api::model::{ApiIdentity, Authenticated, ForwardedBy, RequestId, Requirement};
use core_api::server::new_listener;
use core_api::state::lock_auth;
use core_api::types::SharedState;
use core_audit::model::{NewEntry, Outcome};
use core_auth::random::os_random;
use core_auth::session::revoke_session;
use core_auth::store::update_store_file;
use hyper::server::conn::http1;
use hyper_util::rt::TokioIo;
use hyper_util::service::TowerToHyperService;
use pg_fake::fake::{int8_cell, Reply, INT8_OID, TEXT_OID};
use platform::serve::{serve_to_the_end, stop_on};
use platform::shell_open::{drain_terminals, shell_open_access, shell_open_document, stop_terminals};
use platform::terminal_caps::{
    admit_terminal, held_sources, join, live_count, reserve, session_sides, AgentSide, CapTable, Joined, LiveKey, QueuedItem, Reservation,
    SessionTerms, SourceTable, STATE_CLOSING, STATE_RECORDED, TERMINAL_SOCKETS_PER_SOURCE,
};
use platform::terminal_recheck::{recheck_parts, RecheckParts};
use platform::terminal_record::{recorder_parts, RecordError, RecorderParts};
use platform::terminal_route::{
    append_terminal, bare_ending, ending_of, give_up, open_row_of, terminal_backend, terminal_router, Ending, TerminalBackend, AUDIT_ATTACH,
    AUDIT_CLOSE, ROW_CLOSED, ROW_ELSEWHERE, ROW_OPEN, TERMINAL_PATH, UPGRADE_FAILED, UPGRADE_LIMIT_SECONDS, UPGRADE_TIMEOUT,
};
use remote_shell::attach_ticket::{ticket_count, ticket_fill, ticket_reserve};
use remote_shell::attach_ticket_model::Binding;
use remote_shell::bridge_model::{BridgeOutcome, RowClose};
use remote_shell::error::StoreError;
use remote_shell::frames_model::AgentItem;
use remote_shell::policy::{validate_policy, ShellPolicy};
use remote_shell::recording::{read_recording, Limits};
use remote_shell::recording_start::RECORDING_USED_SQL;
use remote_shell::session::CloseReason;
use remote_shell::store::{CLOSE_SQL, SESSION_SQL};
use remote_shell::store_model::SessionRow;
use remote_shell::types::SharedStore;
use std::fs::File;
use std::future::ready;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::oneshot;
use tokio::task::yield_now;
use tokio::time::{timeout, Instant};
use zeroize::Zeroizing;


const HANG_GUARD: Duration = Duration::from_secs(300);


const LINK_BYTES: usize = 65_536;


/// Too small for the 101: the server waits until the client reads it.
const NARROW_BYTES: usize = 16;


const HEAD_BYTES: usize = 4_096;


const OPENED_AT: i64 = 1_000;


const MAX_SECONDS: u64 = 600;


/// The tickets of these tests are filled this far ahead of the wall clock, so none expires while a loaded machine runs a test.
const AHEAD: i64 = 3_600;


const ATTEMPTS: usize = 20;


const TURNS: u32 = 30_000;


const TURN: Duration = Duration::from_millis(1);


const PORT: u16 = 4_321;


const SOURCE: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7));


const OTHER_SOURCE: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 8));


const REQUESTER: &str = "alice";


const HASH_BYTE: u8 = 0xab;


const HASH_BYTES: usize = 32;


const HASH_CHARS: usize = 12;


const PAIR: usize = 2;


const THREE: usize = 3;


const JOINED: &str = "joined";


const WAITING: &str = "waiting";


const DRAIN_LIMIT: Duration = Duration::from_secs(75);


const FRAMES: u64 = 7;


const BYTES: u64 = 900;


const BYTEA_OID: i32 = 17;


const HANDSHAKE: &str = "Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n";


/// The recorder's last output: the end frame of `agent_exit`.
const END_AGENT_EXIT: &[u8] = b"\x82\x02\x03\x0b";


const END_CHANNEL_DEAD: &[u8; 4] = b"\x82\x02\x03\x04";


fn locked<Value>(mutex: &Mutex<Value>) -> MutexGuard<'_, Value> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}


/// The route over a real shell runtime, a register double and a bridge played by the test.
struct House {
    site: Site,
    app: SharedState,
    backend: TerminalBackend,
    register: SqlSeen,
    entries: Entries,
    leases: Arc<AtomicUsize>,
    agent: AgentSide,
    slot: Option<Arc<Reservation>>,
    ticket: String,
}


fn writing(entries: &Entries, hook: EntryHook) -> platform::types::TerminalAppendFn {
    let kept = Arc::clone(entries);
    Arc::new(move |app, entry: NewEntry| {
        hook(&entry)?;
        locked(&kept).push(entry.clone());
        append_terminal(app, entry)
    })
}


fn accepting() -> EntryHook {
    Arc::new(|_entry| Ok(()))
}


fn refusing(action: &'static str) -> EntryHook {
    Arc::new(move |entry| if entry.action == action { Err("the disk is full") } else { Ok(()) })
}


fn lending(leases: &Arc<AtomicUsize>, store: SharedStore) -> platform::types::ReadStoreFn {
    let count = Arc::clone(leases);
    Arc::new(move || {
        count.fetch_add(1, Ordering::SeqCst);
        let lent = Arc::clone(&store);
        Box::pin(async move { Ok(lent) })
    })
}


fn wall_seconds() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}


fn issued(backend: &TerminalBackend, tenant: &str, user: &str, ahead: i64) -> Result<String, TestError> {
    let at = wall_seconds() + ahead;
    let binding = Binding {
        tenant: tenant.to_owned(),
        subject: user.to_owned(),
        session_id: ROW_SESSION.to_owned(),
    };
    let reserved = ticket_reserve(&backend.tickets, &binding, at)?;
    ticket_fill(&backend.tickets, &reserved.digest, at)?;
    Ok(reserved.ticket)
}


/// One live session of `subject`: its bridge's halves and its slot, kept by the test.
fn live_session(backend: &TerminalBackend, subject: &str) -> Result<(AgentSide, Arc<Reservation>), TestError> {
    sides_of(&backend.terminal, subject, ROW_SESSION)
}


fn sides_of(table: &Arc<CapTable>, subject: &str, session: &str) -> Result<(AgentSide, Arc<Reservation>), TestError> {
    let (agent, client) = session_sides();
    let key = LiveKey {
        tenant: ROW_TENANT.to_owned(),
        subject: subject.to_owned(),
        session: session.to_owned(),
    };
    let terms = SessionTerms {
        max_seconds: MAX_SECONDS,
        clock: Arc::new(|| OPENED_AT.unsigned_abs()),
    };
    Ok((agent, reserve(table, key, terms, client)?))
}


/// A session opened by `subject`, its row and its ticket.
async fn house_of(subject: &str) -> Result<House, TestError> {
    let site = shell_site().await?;
    let app = Arc::clone(site.listener.state.get().ok_or("no state")?);
    let path = path_of(&site, POOL)?;
    let (register, entries, leases) = (register_opened_at(OPENED_AT), Entries::default(), Arc::new(AtomicUsize::new(0)));
    let store = sql_store(&register);
    let backend = TerminalBackend {
        recorder: RecorderParts {
            store: Arc::clone(&store),
            ..recorder_parts(&path)
        },
        lease: lending(&leases, store),
        append: writing(&entries, accepting()),
        recheck: always(Held::Alive),
        ..terminal_backend(&path)
    };
    let (agent, slot) = live_session(&backend, subject)?;
    let ticket = issued(&backend, ROW_TENANT, REQUESTER, AHEAD)?;
    Ok(House {
        site,
        app,
        backend,
        register,
        entries,
        leases,
        agent,
        slot: Some(slot),
        ticket,
    })
}


async fn house() -> Result<House, TestError> {
    house_of(REQUESTER).await
}


/// What the guard and the edge of core-api hand to the route.
#[derive(Clone)]
struct Visitor {
    tenant: String,
    user: String,
    source: IpAddr,
    bearer: String,
    forwarder: Option<IpAddr>,
}


fn alice() -> Visitor {
    Visitor {
        tenant: ROW_TENANT.to_owned(),
        user: REQUESTER.to_owned(),
        source: SOURCE,
        bearer: "bearer".to_owned(),
        forwarder: None,
    }
}


fn doors(house: &House, visitor: &Visitor) -> Router {
    let identity = Arc::new(ApiIdentity {
        module: "platform".to_owned(),
        tenant: visitor.tenant.clone(),
        generation: 0,
    });
    let session = Authenticated {
        user: visitor.user.clone(),
        token: visitor.bearer.clone().into(),
    };
    let mounted = terminal_router(house.backend.clone()).with_state(Arc::clone(&house.app));
    let forwarded = match visitor.forwarder {
        Some(address) => mounted.layer(Extension(ForwardedBy(address))),
        None => mounted,
    };
    forwarded
        .layer(Extension(identity))
        .layer(Extension(session))
        .layer(Extension(RequestId("request-1".to_owned())))
        .layer(Extension(ConnectInfo(SocketAddr::new(visitor.source, PORT))))
}


/// One raw request over hyper: the client's end of the connection.
async fn knocked(router: Router, request: &str, link_bytes: usize) -> Result<DuplexStream, TestError> {
    let (mut link, server) = duplex(link_bytes);
    tokio::spawn(
        http1::Builder::new()
            .serve_connection(TokioIo::new(server), TowerToHyperService::new(router))
            .with_upgrades(),
    );
    timeout(HANG_GUARD, link.write_all(request.as_bytes())).await??;
    Ok(link)
}


fn asking(uri: &str, headers: &str) -> String {
    format!("GET {uri} HTTP/1.1\r\nHost: localhost\r\n{headers}\r\n")
}


fn with_ticket(ticket: &str) -> String {
    format!("{HANDSHAKE}X-Ostyr-Terminal-Ticket: {ticket}\r\n")
}


async fn head_of(link: &mut DuplexStream) -> Result<String, TestError> {
    let mut head = Vec::new();
    for _byte in 0..HEAD_BYTES {
        if !head.ends_with(b"\r\n\r\n") {
            head.push(timeout(HANG_GUARD, link.read_u8()).await??);
        }
    }
    Ok(String::from_utf8(head)?)
}


/// The whole answer of a refused request.
async fn refusal(router: Router, uri: &str, headers: &str) -> Result<String, TestError> {
    let mut link = knocked(
        router,
        &asking(uri, &headers.replace("Connection: Upgrade", "Connection: Upgrade, close")),
        LINK_BYTES,
    )
    .await?;
    let mut read = Vec::new();
    timeout(HANG_GUARD, link.read_to_end(&mut read)).await??;
    Ok(String::from_utf8(read)?)
}


async fn turned_away(house: &House, visitor: &Visitor, ticket: &str) -> Result<String, TestError> {
    refusal(doors(house, visitor), TERMINAL_PATH, &with_ticket(ticket)).await
}


/// The socket of the house's own ticket, after its 101.
async fn let_in(house: &House) -> Result<DuplexStream, TestError> {
    let_in_as(house, &alice()).await
}


async fn let_in_as(house: &House, visitor: &Visitor) -> Result<DuplexStream, TestError> {
    let mut link = knocked(doors(house, visitor), &asking(TERMINAL_PATH, &with_ticket(&house.ticket)), LINK_BYTES).await?;
    let head = head_of(&mut link).await?;
    assert!(head.starts_with("HTTP/1.1 101"), "{head}");
    Ok(link)
}


async fn reached(condition: impl Fn() -> bool) -> TestResult {
    let mut met = condition();
    for _turn in 0..TURNS {
        if !met {
            std::thread::sleep(TURN);
            yield_now().await;
            met = condition();
        }
    }
    if met {
        Ok(())
    } else {
        Err("the condition was not reached".into())
    }
}


fn written(entries: &Entries, action: &str) -> Vec<NewEntry> {
    locked(entries).iter().filter(|entry| entry.action == action).cloned().collect()
}


/// The one record of `action`, as its outcome and its parameters but the session's.
fn the_record(entries: &Entries, action: &str) -> Result<(Outcome, String, Pairs), TestError> {
    let found = written(entries, action);
    assert_eq!(found.len(), 1, "{action}");
    let entry = found.into_iter().next().ok_or("no record")?;
    assert_eq!((entry.actor.id.as_str(), entry.tenant.as_str()), (REQUESTER, ROW_TENANT));
    assert_eq!(entry.parameters.get("shell_id"), Some(&entry.target));
    let others = entry.parameters.into_iter().filter(|(key, _value)| key != "shell_id").collect();
    Ok((entry.outcome, entry.target, others))
}


fn pairs(of: &[(&str, &str)]) -> Pairs {
    of.iter().map(|(key, value)| ((*key).to_owned(), (*value).to_owned())).collect()
}


fn close_of(reason: &str, row: &str) -> Pairs {
    pairs(&[("bytes", "0"), ("frames", "0"), ("hash", "-"), ("reason", reason), ("row", row)])
}


/// How many more sockets this source may open now.
fn places(table: &Arc<SourceTable>, source: IpAddr) -> usize {
    let sockets = held_sources(table).values().map(|entry| entry.sockets).sum::<usize>();
    assert!(held_sources(table).len() <= 1, "{source}");
    TERMINAL_SOCKETS_PER_SOURCE - sockets
}


fn session_untouched(house: &House) -> bool {
    !house.agent.items.is_closed() && held(&house.register).closed.is_none()
}


/// The bridge's own order at its end: the reason first, then the items are closed. What it still holds is given back.
fn agent_ends(agent: AgentSide, reason: CloseReason) -> Result<oneshot::Receiver<CloseReason>, TestError> {
    agent.client_end.send(reason).map_err(|_unheard| "the recorder is gone")?;
    Ok(agent.agent_end)
}


fn output(text: &str) -> QueuedItem {
    QueuedItem {
        item: AgentItem::Data(Zeroizing::new(text.as_bytes().to_vec())),
        room: None,
    }
}


#[tokio::test]
async fn a_refusal_before_the_lease_has_its_code_and_leaves_the_ticket() -> TestResult {
    let house = house().await?;
    let good = with_ticket(&house.ticket);
    let mallory = Visitor {
        user: "mallory".to_owned(),
        ..alice()
    };
    let elsewhere = Visitor {
        tenant: "globex".to_owned(),
        ..alice()
    };
    let cases = [
        (
            alice(),
            TERMINAL_PATH,
            format!("Origin: null\r\n{good}"),
            "403 Forbidden",
            "origin_refused",
        ),
        (alice(), "/terminal/ws?a", good.clone(), "400 Bad Request", "bad_request"),
        (alice(), TERMINAL_PATH, HANDSHAKE.to_owned(), "400 Bad Request", "bad_ticket"),
        (
            alice(),
            TERMINAL_PATH,
            good.replace("websocket", "h2c"),
            "400 Bad Request",
            "bad_handshake",
        ),
        (mallory, TERMINAL_PATH, good.clone(), "403 Forbidden", "ticket_refused"),
        (elsewhere, TERMINAL_PATH, good.clone(), "403 Forbidden", "ticket_refused"),
    ];
    for (visitor, uri, headers, status, code) in cases {
        let answer = refusal(doors(&house, &visitor), uri, &headers).await?;
        assert!(
            answer.starts_with(&format!("HTTP/1.1 {status}")) && answer.contains(code),
            "{code}: {answer}"
        );
        assert!(answer.contains("cache-control: no-store"), "{answer}");
    }
    assert_eq!((house.leases.load(Ordering::SeqCst), ticket_count(&house.backend.tickets)), (0, 1));
    assert!(session_untouched(&house));
    assert_eq!(places(&house.backend.sources, SOURCE), TERMINAL_SOCKETS_PER_SOURCE);
    let denied = written(&house.entries, AUDIT_ATTACH);
    let told: Vec<_> = denied
        .iter()
        .map(|entry| (entry.outcome, entry.actor.id.as_str(), entry.target.as_str()))
        .collect();
    assert_eq!(told, [(Outcome::Denied, "mallory", "-"), (Outcome::Denied, REQUESTER, "-")]);
    drop(let_in(&house).await?);
    Ok(())
}


#[tokio::test]
async fn every_bad_ticket_answers_the_same() -> TestResult {
    let house = house().await?;
    let bare = |answer: String| answer.lines().filter(|line| !line.starts_with("date:")).collect::<Vec<_>>().join("\n");
    let unknown = bare(turned_away(&house, &alice(), &"A".repeat(house.ticket.len())).await?);
    assert!(unknown.starts_with("HTTP/1.1 403") && unknown.contains("\"ticket_refused\""), "{unknown}");
    let mallory = Visitor {
        user: "mallory".to_owned(),
        ..alice()
    };
    assert_eq!(bare(turned_away(&house, &mallory, &house.ticket).await?), unknown);
    let expired = issued(&house.backend, ROW_TENANT, REQUESTER, -AHEAD)?;
    assert_eq!(bare(turned_away(&house, &alice(), &expired).await?), unknown);
    held(&house.register).known = false;
    assert_eq!(bare(turned_away(&house, &alice(), &house.ticket).await?), unknown);
    held(&house.register).known = true;
    assert_eq!(bare(turned_away(&house, &alice(), &house.ticket).await?), unknown);
    assert!(session_untouched(&house));
    Ok(())
}


#[tokio::test]
async fn a_ticket_of_a_closed_row_is_refused_and_closes_nothing() -> TestResult {
    let house = house().await?;
    let closed = Some((OPENED_AT, "abandoned".to_owned()));
    held(&house.register).closed.clone_from(&closed);
    let answer = turned_away(&house, &alice(), &house.ticket).await?;
    assert!(answer.starts_with("HTTP/1.1 403") && answer.contains("ticket_refused"), "{answer}");
    assert_eq!(held(&house.register).closed, closed);
    assert_eq!(ticket_count(&house.backend.tickets), 0);
    let (outcome, target, others) = the_record(&house.entries, AUDIT_ATTACH)?;
    assert_eq!((outcome, target.as_str()), (Outcome::Denied, ROW_SESSION));
    assert_eq!(others, pairs(&[("reason", "ticket_refused"), ("source", "192.0.2.7")]));
    assert!(written(&house.entries, AUDIT_CLOSE).is_empty());
    assert!(!house.agent.items.is_closed());
    drop(join(&house.backend.terminal, ROW_TENANT, ROW_SESSION)?);
    Ok(())
}


/// The ticket is alice's; the row, then the live session, is another's.
#[tokio::test]
async fn a_row_of_another_requester_is_refused() -> TestResult {
    let mut house = house().await?;
    let own = sql_store(&house.register);
    let foreign: SharedStore = Arc::new(move |scope, statement| {
        let read = own(scope, statement);
        Box::pin(async move {
            Ok(read
                .await?
                .into_iter()
                .map(|mut row| {
                    if let Some(cell) = row.get_mut(1) {
                        *cell = remote_shell::store_model::Cell::Text("mallory".to_owned());
                    }
                    row
                })
                .collect())
        })
    });
    house.backend.lease = lending(&house.leases, foreign);
    let answer = turned_away(&house, &alice(), &house.ticket).await?;
    assert!(answer.starts_with("HTTP/1.1 403") && answer.contains("ticket_refused"), "{answer}");
    assert!(session_untouched(&house));
    drop(join(&house.backend.terminal, ROW_TENANT, ROW_SESSION)?);
    Ok(())
}


#[tokio::test]
async fn a_live_session_of_another_requester_is_refused_and_ended() -> TestResult {
    let house = house_of("mallory").await?;
    let answer = turned_away(&house, &alice(), &house.ticket).await?;
    assert!(answer.starts_with("HTTP/1.1 403") && answer.contains("ticket_refused"), "{answer}");
    assert!(house.agent.items.is_closed());
    assert_eq!(the_record(&house.entries, AUDIT_ATTACH)?.0, Outcome::Denied);
    Ok(())
}


#[tokio::test]
async fn a_session_over_closing_or_taken_is_a_conflict_with_its_word() -> TestResult {
    let mut gone = house().await?;
    gone.slot = None;
    let closing = house().await?;
    closing.slot.as_ref().ok_or("no slot")?.state.store(STATE_CLOSING, Ordering::SeqCst);
    let taken = house().await?;
    let _joined = join(&taken.backend.terminal, ROW_TENANT, ROW_SESSION)?;
    for (house, code) in [(&gone, "no_bridge"), (&closing, "bridge_closing"), (&taken, "already_joined")] {
        let answer = turned_away(house, &alice(), &house.ticket).await?;
        assert!(answer.starts_with("HTTP/1.1 409") && answer.contains(&format!("\"{code}\"")), "{answer}");
        let (outcome, _target, others) = the_record(&house.entries, AUDIT_ATTACH)?;
        assert_eq!((outcome, others), (Outcome::Denied, pairs(&[("reason", code), ("source", "192.0.2.7")])));
    }
    Ok(())
}


/// The ticket is spent, the client is told to open again, and the refusal is in the audit as the server's own.
#[tokio::test]
async fn a_client_that_comes_after_the_stop_is_told_so() -> TestResult {
    let house = house().await?;
    stop_terminals(Some(runtime_of(&house.site)?), "test");
    let answer = turned_away(&house, &alice(), &house.ticket).await?;
    assert!(answer.starts_with("HTTP/1.1 503") && answer.contains("\"platform_stopping\""), "{answer}");
    let (outcome, _target, others) = the_record(&house.entries, AUDIT_ATTACH)?;
    let expected = pairs(&[("reason", "platform_stopping"), ("source", "192.0.2.7")]);
    assert_eq!((outcome, others), (Outcome::Failure, expected));
    assert!(session_untouched(&house));
    Ok(())
}


/// A client that has its seat and no socket yet: it leaves when the bridge says that the session is over.
async fn seat_until_the_end(mut seat: Joined) {
    let told = (&mut seat.client_end).await;
    tracing::debug!(?told, "the seat is left");
}


/// Three live sessions on real bridges, one that waits for its client, one joined and one recorded: all are over when the platform returns, by a signal or because its server failed.
async fn all_over_once_stopped(signalled: bool) -> TestResult {
    let (_guard, buffer) = capture();
    let house = house().await?;
    let _link = let_in(&house).await?;
    let runtime = runtime_of(&house.site)?.clone();
    let House {
        site,
        register,
        entries,
        agent,
        slot: reserved,
        ..
    } = house;
    let slot = reserved.ok_or("no slot")?;
    let state = Arc::clone(&slot.state);
    reached(|| state.load(Ordering::SeqCst) == STATE_RECORDED).await?;
    let rig = rig_on(&runtime.terminal).await?;
    bridge_on(&rig, ROW_SESSION, (agent, slot)).await?;
    for session in [JOINED, WAITING] {
        bridge_on(&rig, session, sides_of(&runtime.terminal, session, session)?).await?;
    }
    drop(tokio::spawn(seat_until_the_end(join(&runtime.terminal, ROW_TENANT, JOINED)?)));
    assert_eq!(live_count(&runtime.terminal), THREE);
    let served = if signalled {
        stop_on(new_listener(), Box::pin(ready(Ok(()))), Some(runtime.clone())).await;
        Ok(())
    } else {
        Err(StartupError::MissingSetting("a server that failed"))
    };
    let ended = timeout(HANG_GUARD, serve_to_the_end(Box::pin(ready(served)), Some(&runtime))).await?;
    assert_eq!(ended.is_ok(), signalled);
    assert_eq!(live_count(&runtime.terminal), 0);
    let bare = [JOINED, WAITING].map(|session| (session.to_owned(), "channel_dead".to_owned()));
    assert_eq!(rows_closed_by(&rig)?, bare);
    let proved = held(&register).closed.clone().map(|(_at, reason)| reason);
    assert_eq!(proved, Some("channel_dead".to_owned()));
    let (outcome, _target, told) = the_record(&entries, AUDIT_CLOSE)?;
    assert_eq!(outcome, Outcome::Success);
    assert!(
        told.contains(&("reason".to_owned(), "channel_dead".to_owned())) && told.contains(&("row".to_owned(), ROW_CLOSED.to_owned())),
        "{told:?}"
    );
    let mut file = File::open(site.dir.path().join("recordings").join(format!("{ROW_SESSION}.rec")))?;
    read_recording(&mut file, &Limits::default())?;
    let log = logged(&buffer);
    let cause = if signalled {
        "terminals_stopped=\"platform_stopping\""
    } else {
        "terminals_stopped=\"server_ended\""
    };
    assert_eq!(log.matches("terminals_stopped=").count(), 1, "{log}");
    assert!(log.contains(cause) && log.contains("live=3"), "{log}");
    let drained = log.lines().find(|line| line.contains("terminal_drain left=0")).ok_or("no drain")?;
    assert!(drained.contains("INFO") && !drained.contains("ERROR"), "{drained}");
    Ok(())
}


#[tokio::test]
async fn a_stop_ends_every_live_session_and_closes_its_row() -> TestResult {
    all_over_once_stopped(true).await
}


#[tokio::test]
async fn a_server_that_failed_ends_every_live_session_too() -> TestResult {
    all_over_once_stopped(false).await
}


/// Two sessions that never end: the wait stops at 75 s and one error says how many are left.
#[tokio::test]
async fn a_stuck_session_is_named_after_the_drain_limit() -> TestResult {
    let (_guard, buffer) = capture();
    let site = shell_site().await?;
    let runtime = runtime_of(&site)?;
    let _joined = sides_of(&runtime.terminal, JOINED, JOINED)?;
    let _waiting = sides_of(&runtime.terminal, WAITING, WAITING)?;
    tokio::time::pause();
    let began = Instant::now();
    timeout(DRAIN_LIMIT.saturating_add(DRAIN_LIMIT), drain_terminals(Some(runtime))).await?;
    let waited = began.elapsed();
    assert!(waited >= DRAIN_LIMIT && waited < DRAIN_LIMIT + Duration::from_secs(1), "{waited:?}");
    let log = logged(&buffer);
    let lines: Vec<_> = log.lines().filter(|line| line.contains("terminal_drain")).collect();
    assert_eq!(lines.len(), 1, "{log}");
    assert!(lines.iter().all(|line| line.contains("ERROR") && line.contains("left=2")), "{lines:?}");
    drain_terminals(None).await;
    assert_eq!(logged(&buffer).matches("terminal_drain").count(), 1);
    Ok(())
}


#[tokio::test]
async fn the_twenty_first_attempt_is_refused_before_the_redeem() -> TestResult {
    let house = house().await?;
    let garbage = "A".repeat(house.ticket.len());
    tokio::time::pause();
    for _attempt in 0..ATTEMPTS {
        assert!(turned_away(&house, &alice(), &garbage).await?.starts_with("HTTP/1.1 403"));
    }
    let answer = turned_away(&house, &alice(), &house.ticket).await?;
    assert!(answer.starts_with("HTTP/1.1 429") && answer.contains("\"busy\""), "{answer}");
    assert_eq!((house.leases.load(Ordering::SeqCst), ticket_count(&house.backend.tickets)), (0, 1));
    let elsewhere = Visitor {
        source: OTHER_SOURCE,
        ..alice()
    };
    let mut link = knocked(doors(&house, &elsewhere), &asking(TERMINAL_PATH, &with_ticket(&house.ticket)), LINK_BYTES).await?;
    assert!(head_of(&mut link).await?.starts_with("HTTP/1.1 101"));
    Ok(())
}


/// A pool or a register that fails is told apart; before the redeem the ticket is kept, after it the ticket is spent.
#[tokio::test]
async fn a_full_pool_leaves_the_ticket_and_a_failed_read_spends_it() -> TestResult {
    let (_guard, buffer) = capture();
    let mut house = house().await?;
    let good = Arc::clone(&house.backend.lease);
    let failing: [StoreCase; PAIR] = [
        (|| StoreError::Lease(alerts::error::StoreError::Busy), "HTTP/1.1 429", "busy"),
        (|| StoreError::StoredValue { field: "lease" }, "HTTP/1.1 503", "unavailable"),
    ];
    for (failure, status, code) in failing {
        house.backend.lease = Arc::new(move || Box::pin(async move { Err(failure()) }));
        let answer = turned_away(&house, &alice(), &house.ticket).await?;
        assert!(answer.starts_with(status) && answer.contains(code), "{answer}");
        assert_eq!(ticket_count(&house.backend.tickets), 1);
    }
    house.backend.lease = good;
    held(&house.register).reads = Reads::Refused;
    let answer = turned_away(&house, &alice(), &house.ticket).await?;
    assert!(answer.contains("HTTP/1.1 503") || answer.contains("HTTP/1.1 429"), "{answer}");
    assert_eq!(ticket_count(&house.backend.tickets), 0);
    assert!(session_untouched(&house));
    let log = logged(&buffer);
    assert!(
        log.contains("pool_busy") && log.contains("terminal_store_failed") && !log.contains(&house.ticket),
        "{log}"
    );
    Ok(())
}


/// The one read of the wall clock that counts is made with the lease in hand.
#[tokio::test]
async fn a_ticket_that_expires_while_the_pool_is_awaited_is_refused() -> TestResult {
    let mut house = house().await?;
    let (good, tickets) = (Arc::clone(&house.backend.lease), Arc::clone(&house.backend.tickets));
    house.backend.lease = Arc::new(move || {
        let lent = good();
        let over = wall_seconds() + 1;
        let mut state = tickets.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.entries.values_mut().for_each(|entry| entry.expires_at = over);
        drop(state);
        Box::pin(async move {
            for _turn in 0..TURNS {
                if wall_seconds() < over {
                    tokio::time::sleep(TURN).await;
                }
            }
            lent.await
        })
    });
    let answer = turned_away(&house, &alice(), &house.ticket).await?;
    assert!(answer.starts_with("HTTP/1.1 403") && answer.contains("ticket_refused"), "{answer}");
    assert!(session_untouched(&house));
    Ok(())
}


#[tokio::test]
async fn a_tenant_the_register_refuses_is_unavailable() -> TestResult {
    let house = house().await?;
    let odd = Visitor {
        tenant: "-x".to_owned(),
        ..alice()
    };
    let ticket = issued(&house.backend, &odd.tenant, REQUESTER, AHEAD)?;
    let answer = turned_away(&house, &odd, &ticket).await?;
    assert!(answer.starts_with("HTTP/1.1 503"), "{answer}");
    assert_eq!(house.leases.load(Ordering::SeqCst), 0);
    Ok(())
}


#[tokio::test]
async fn a_source_permit_lives_as_long_as_its_socket() -> TestResult {
    let mut house = house().await?;
    let link = let_in(&house).await?;
    house.slot = None;
    assert_eq!(places(&house.backend.sources, SOURCE), TERMINAL_SOCKETS_PER_SOURCE - 1);
    house.agent.items.try_send(output("hello"))?;
    assert_eq!(places(&house.backend.sources, SOURCE), TERMINAL_SOCKETS_PER_SOURCE - 1);
    drop(link);
    let sources = Arc::clone(&house.backend.sources);
    reached(|| places(&sources, SOURCE) == TERMINAL_SOCKETS_PER_SOURCE).await?;
    let _again = admit_terminal(&sources, 1, SOURCE, std::time::Instant::now())?;
    Ok(())
}


/// The client leaves while its attach is being recorded: the 101 cannot be written.
#[tokio::test]
async fn a_failed_upgrade_frees_the_permit_and_closes_the_row() -> TestResult {
    let mut house = house().await?;
    house.slot = None;
    let (agent, slot) = {
        house.backend.terminal.live.lock().unwrap_or_else(PoisonError::into_inner).entries.clear();
        live_session(&house.backend, REQUESTER)?
    };
    let kept: LeftBehind = Arc::new(Mutex::new((None, Some(slot))));
    let (left, table) = (Arc::clone(&kept), Arc::clone(&house.backend.terminal));
    let held_at_close = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&held_at_close);
    house.backend.append = writing(
        &house.entries,
        Arc::new(move |entry| {
            *locked(&left) = (None, None);
            if entry.action == AUDIT_CLOSE {
                seen.store(live_count(&table), Ordering::SeqCst);
            }
            Ok(())
        }),
    );
    let (mut link, server) = duplex(LINK_BYTES);
    link.write_all(asking(TERMINAL_PATH, &with_ticket(&house.ticket)).as_bytes()).await?;
    locked(&kept).0 = Some(link);
    let connection = http1::Builder::new()
        .serve_connection(TokioIo::new(server), TowerToHyperService::new(doors(&house, &alice())))
        .with_upgrades();
    drop(timeout(HANG_GUARD, tokio::spawn(connection)).await??);
    let entries = Arc::clone(&house.entries);
    reached(|| !written(&entries, AUDIT_CLOSE).is_empty()).await?;
    let (outcome, target, others) = the_record(&entries, AUDIT_CLOSE)?;
    assert_eq!((outcome, target.as_str()), (Outcome::Failure, ROW_SESSION));
    assert_eq!(others, close_of(UPGRADE_FAILED, ROW_ELSEWHERE));
    assert_eq!(the_record(&entries, AUDIT_ATTACH)?.0, Outcome::Success);
    assert!(agent.items.is_closed() && agent.client_end.is_closed());
    assert_eq!(held_at_close.load(Ordering::SeqCst), 1, "the slot is given back after the record");
    let sessions = Arc::clone(&house.backend.terminal);
    reached(|| live_count(&sessions) == 0).await?;
    assert_eq!(places(&house.backend.sources, SOURCE), TERMINAL_SOCKETS_PER_SOURCE);
    Ok(())
}


/// The client never reads the 101: the time limit takes the session, and a late reader finds a closed socket.
#[tokio::test]
async fn a_switch_never_read_ends_at_its_limit() -> TestResult {
    let mut house = house().await?;
    let sources = Arc::clone(&house.backend.sources);
    tokio::time::pause();
    let began = Instant::now();
    let mut link = knocked(doors(&house, &alice()), &asking(TERMINAL_PATH, &with_ticket(&house.ticket)), NARROW_BYTES).await?;
    let entries = Arc::clone(&house.entries);
    for _second in 0..=UPGRADE_LIMIT_SECONDS {
        if written(&entries, AUDIT_CLOSE).is_empty() {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }
    house.slot = None;
    assert!(began.elapsed() >= Duration::from_secs(UPGRADE_LIMIT_SECONDS));
    assert_eq!(the_record(&entries, AUDIT_CLOSE)?.2, close_of(UPGRADE_TIMEOUT, ROW_ELSEWHERE));
    assert!(house.agent.items.is_closed());
    assert_eq!(live_count(&house.backend.terminal), 0);
    assert_eq!(places(&sources, SOURCE), TERMINAL_SOCKETS_PER_SOURCE);
    assert!(head_of(&mut link).await?.starts_with("HTTP/1.1 101"));
    let mut rest = Vec::new();
    timeout(HANG_GUARD, link.read_to_end(&mut rest)).await??;
    assert!(rest.is_empty());
    assert_eq!(written(&entries, AUDIT_CLOSE).len(), 1);
    Ok(())
}


#[tokio::test]
async fn a_failed_attach_audit_refuses_the_upgrade() -> TestResult {
    let (_guard, buffer) = capture();
    let mut house = house().await?;
    house.backend.append = writing(&house.entries, refusing(AUDIT_ATTACH));
    let answer = turned_away(&house, &alice(), &house.ticket).await?;
    assert!(answer.starts_with("HTTP/1.1 500") && answer.contains("\"internal\""), "{answer}");
    assert!(house.agent.items.is_closed());
    assert!(locked(&house.entries).is_empty());
    assert_eq!(places(&house.backend.sources, SOURCE), TERMINAL_SOCKETS_PER_SOURCE);
    let again = turned_away(&house, &alice(), &house.ticket).await?;
    assert!(again.starts_with("HTTP/1.1 403") && again.contains("ticket_refused"), "{again}");
    let log = logged(&buffer);
    assert!(log.contains("terminal_attach_unaudited") && log.contains(ROW_SESSION), "{log}");
    Ok(())
}


#[tokio::test]
async fn a_close_that_cannot_be_recorded_is_one_error_naming_the_session() -> TestResult {
    let (_guard, buffer) = capture();
    let mut house = house().await?;
    house.backend.append = writing(&house.entries, refusing(AUDIT_CLOSE));
    let link = let_in(&house).await?;
    house.slot = None;
    drop(link);
    let table = Arc::clone(&house.backend.terminal);
    reached(|| live_count(&table) == 0).await?;
    let log = logged(&buffer);
    let errors: Vec<_> = log.lines().filter(|line| line.contains("terminal_close_unaudited")).collect();
    assert_eq!(errors.len(), 1, "{log}");
    assert!(
        errors.iter().all(|line| line.contains(ROW_SESSION) && line.contains("ERROR")),
        "{errors:?}"
    );
    Ok(())
}


/// The whole path of one session: what is typed reaches the agent, what it says the client, and the close record names the reason, the counts and the hash of the file.
#[tokio::test]
async fn the_close_record_names_reason_and_hash() -> TestResult {
    let mut house = house().await?;
    let (table, held_at_close) = (Arc::clone(&house.backend.terminal), Arc::new(AtomicUsize::new(0)));
    let seen = Arc::clone(&held_at_close);
    house.backend.append = writing(
        &house.entries,
        Arc::new(move |entry| {
            if entry.action == AUDIT_CLOSE {
                seen.store(live_count(&table), Ordering::SeqCst);
            }
            Ok(())
        }),
    );
    let mut link = let_in(&house).await?;
    house.slot = None;
    let (outcome, target, others) = the_record(&house.entries, AUDIT_ATTACH)?;
    assert_eq!((outcome, target.as_str()), (Outcome::Success, ROW_SESSION));
    assert_eq!(others, pairs(&[("reason", "ok"), ("source", "192.0.2.7")]));
    link.write_all(&frame(BINARY, b"\0typed")?).await?;
    let heard = timeout(HANG_GUARD, house.agent.input.recv()).await?;
    assert!(matches!(heard, Some(platform::terminal_wire::ClientItem::Data(bytes)) if bytes.as_slice() == b"typed"));
    house.agent.items.try_send(output("said"))?;
    let _told = agent_ends(house.agent, CloseReason::AgentExit)?;
    let mut read = vec![0; b"\x82\x05\0said".len() + END_AGENT_EXIT.len()];
    timeout(HANG_GUARD, link.read_exact(&mut read)).await??;
    assert_eq!(read, [b"\x82\x05\0said".as_slice(), END_AGENT_EXIT].concat());
    let entries = Arc::clone(&house.entries);
    reached(|| !written(&entries, AUDIT_CLOSE).is_empty()).await?;
    let mut file = File::open(house.site.dir.path().join("recordings").join(format!("{ROW_SESSION}.rec")))?;
    let length = file.metadata()?.len().to_string();
    let kept = read_recording(&mut file, &Limits::default())?;
    let hash: String = kept.final_hash.iter().map(|byte| format!("{byte:02x}")).collect();
    let (ended, _session, told) = the_record(&entries, AUDIT_CLOSE)?;
    let short = hash.get(..HASH_CHARS).ok_or("a short hash")?;
    let expected = pairs(&[
        ("bytes", &length),
        ("frames", "4"),
        ("hash", short),
        ("reason", "agent_exit"),
        ("row", ROW_CLOSED),
    ]);
    assert_eq!((ended, told), (Outcome::Success, expected));
    assert_eq!(held_at_close.load(Ordering::SeqCst), 1, "the slot is given back after the record");
    assert_eq!(
        held(&house.register).closed.clone().map(|(_at, reason)| reason),
        Some("agent_exit".to_owned())
    );
    let audit = audit_text(&house.site)?;
    let lines: Vec<_> = audit
        .lines()
        .filter(|line| line.contains("\"shell.attach\"") || line.contains("\"shell.close\""))
        .collect();
    assert_eq!(lines.len(), PAIR, "{audit}");
    assert!(
        lines
            .iter()
            .all(|line| !line.to_lowercase().contains("redacted") && line.contains(ROW_SESSION)),
        "{lines:?}"
    );
    assert!(!audit.contains(&house.ticket));
    Ok(())
}


/// The client reads nothing and answers no close: the record is written before the pump gives up on it.
#[tokio::test]
async fn a_slow_reader_does_not_delay_the_close_record() -> TestResult {
    let mut house = house().await?;
    let (sources, at_close) = (Arc::clone(&house.backend.sources), Arc::new(Mutex::new(None)));
    let noted = Arc::clone(&at_close);
    house.backend.append = writing(
        &house.entries,
        Arc::new(move |entry| {
            if entry.action == AUDIT_CLOSE {
                *locked(&noted) = Some((Instant::now(), places(&sources, SOURCE)));
            }
            Ok(())
        }),
    );
    tokio::time::pause();
    let _link = let_in(&house).await?;
    house.slot = None;
    let began = Instant::now();
    let _told = agent_ends(house.agent, CloseReason::AgentExit)?;
    let table = Arc::clone(&house.backend.sources);
    reached(|| locked(&at_close).is_some()).await?;
    let (at, free) = locked(&at_close).ok_or("no close")?;
    assert_eq!(free, TERMINAL_SOCKETS_PER_SOURCE - 1);
    assert!(at.duration_since(began) < Duration::from_secs(platform::terminal_socket::CLOSE_SECONDS));
    for _second in 0..=platform::terminal_socket::CLOSE_SECONDS {
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    reached(|| places(&table, SOURCE) == TERMINAL_SOCKETS_PER_SOURCE).await?;
    assert_eq!(written(&house.entries, AUDIT_CLOSE).len(), 1);
    Ok(())
}


/// The bridge closed its row while the 101 was on its way.
#[tokio::test]
async fn a_bridge_that_closed_first_is_recorded_by_name() -> TestResult {
    let mut house = house().await?;
    let state = Arc::clone(&house.slot.as_ref().ok_or("no slot")?.state);
    house.backend.append = writing(
        &house.entries,
        Arc::new(move |_entry| {
            state.store(STATE_CLOSING, Ordering::SeqCst);
            Ok(())
        }),
    );
    let _link = let_in(&house).await?;
    let _told = agent_ends(house.agent, CloseReason::ClaimFailed)?;
    let entries = Arc::clone(&house.entries);
    reached(|| !written(&entries, AUDIT_CLOSE).is_empty()).await?;
    assert_eq!(the_record(&entries, AUDIT_CLOSE)?.2, close_of("bridge_closing", ROW_ELSEWHERE));
    Ok(())
}


fn outcome_with(final_hash: Option<[u8; HASH_BYTES]>, row: RowClose) -> BridgeOutcome {
    BridgeOutcome {
        reason: CloseReason::RecordingFailed,
        trailer_reason: "a text of the disk".to_owned(),
        final_hash,
        frames: FRAMES,
        bytes: BYTES,
        row,
        resizes_refused: 0,
        recorder_detached: false,
        start_refusal: None,
    }
}


#[test]
fn every_end_of_a_recorder_has_fixed_words() -> TestResult {
    let ended = |hash: &str, row| Ending {
        reason: "recording_failed",
        frames: FRAMES,
        bytes: BYTES,
        hash: hash.to_owned(),
        row,
    };
    let closed = outcome_with(Some([HASH_BYTE; HASH_BYTES]), RowClose::Closed { attempts: 1 });
    assert_eq!(ending_of(&Ok(closed)), ended("abababababab", ROW_CLOSED));
    assert_eq!(ending_of(&Ok(outcome_with(None, RowClose::Unrecorded))), ended("-", ROW_OPEN));
    let refused = validate_policy(
        &ShellPolicy {
            idle_timeout_seconds: 0,
            ..ShellPolicy::default()
        },
        "a-path-of-the-host",
    )
    .err()
    .ok_or("an idle time of zero")?;
    for (error, word) in [
        (RecordError::Closing, "bridge_closing"),
        (RecordError::Policy(refused), "policy_refused"),
        (RecordError::Lost, "recorder_lost"),
    ] {
        assert_eq!(ending_of(&Err(error)), bare_ending(word));
    }
    Ok(())
}


/// Each of the three facts refuses alone.
#[test]
fn a_row_passes_only_open_of_its_session_and_its_requester() -> TestResult {
    let row = SessionRow {
        session_id: ROW_SESSION.to_owned(),
        requester: REQUESTER.to_owned(),
        asset: "web01".to_owned(),
        ticket: "INC-1".to_owned(),
        opened_at: OPENED_AT,
        closed_at: None,
        close_reason: None,
        recording_frames: None,
        recording_hash: None,
        recording_bytes: None,
        recording_partial_hash: None,
        recording_partial_bytes: None,
        recording_deleted_at: None,
    };
    assert!(open_row_of(&row, ROW_SESSION, REQUESTER));
    assert!(!open_row_of(&row, "fedcba9876543210fedcba9876543210", REQUESTER));
    assert!(!open_row_of(&row, ROW_SESSION, "mallory"));
    let closed = SessionRow {
        closed_at: Some(OPENED_AT),
        ..row
    };
    assert!(!open_row_of(&closed, ROW_SESSION, REQUESTER));
    Ok(())
}


#[test]
fn a_seat_already_taken_is_left_alone() -> TestResult {
    let seat = Arc::new(Mutex::new(None));
    give_up(&seat, UPGRADE_TIMEOUT);
    assert!(locked(&seat).is_none());
    Ok(())
}


#[tokio::test]
async fn the_route_needs_the_permission_and_the_shell_pair() -> TestResult {
    let key = format!("GET {TERMINAL_PATH}");
    let access = shell_open_access();
    let rule = access.get(&key).ok_or("no access entry")?;
    assert!(rule.sensitive);
    assert!(matches!(&rule.requirement, Requirement::Permission(name) if *name == "remote_shell.open"));
    let document = serde_json::to_value(shell_open_document())?;
    let paths = document.get("paths").ok_or("no paths")?;
    assert!(paths.get(TERMINAL_PATH).is_some() && paths.get("/remote-shell/sessions").is_some());
    let shell = shell_site().await?;
    for (permissions, status) in [
        (["remote_shell.approve"], StatusCode::FORBIDDEN),
        (["remote_shell.open"], StatusCode::BAD_REQUEST),
    ] {
        let token = plant(&shell, "approver", &permissions)?;
        let answer = crate::fixture::call(&shell.router, "GET", TERMINAL_PATH, Some(&token), Body::empty()).await?;
        assert_eq!(answer.status(), status);
    }
    let nobody = crate::fixture::call(&shell.router, "GET", TERMINAL_PATH, None, Body::empty()).await?;
    assert_eq!(nobody.status(), StatusCode::UNAUTHORIZED);
    let bare = site().await?;
    let token = plant(&bare, "approver", &["remote_shell.open"])?;
    for path in [TERMINAL_PATH, "/no/such/route"] {
        let answer = crate::fixture::call(&bare.router, "GET", path, Some(&token), Body::empty()).await?;
        assert_eq!(answer.status(), StatusCode::FORBIDDEN, "{path}");
    }
    Ok(())
}


fn text_cell(text: &str) -> Option<Vec<u8>> {
    Some(text.as_bytes().to_vec())
}


/// The register of the production store: the row, the budget and the close.
fn can(site: &Site, requester: &str) {
    let row = vec![
        text_cell(ROW_SESSION),
        text_cell(requester),
        text_cell("web01"),
        text_cell("INC-1"),
        int8_cell(OPENED_AT),
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
    ];
    let session = Reply::Typed {
        parameters: vec![TEXT_OID; PAIR],
        columns: vec![
            TEXT_OID, TEXT_OID, TEXT_OID, TEXT_OID, INT8_OID, INT8_OID, TEXT_OID, INT8_OID, BYTEA_OID, INT8_OID, BYTEA_OID, INT8_OID, INT8_OID,
        ],
        rows: vec![row],
    };
    let used = Reply::Typed {
        parameters: vec![TEXT_OID, INT8_OID, TEXT_OID],
        columns: vec![INT8_OID; PAIR],
        rows: vec![vec![int8_cell(0), int8_cell(1)]],
    };
    let closed = Reply::Typed {
        parameters: vec![
            TEXT_OID, TEXT_OID, INT8_OID, TEXT_OID, INT8_OID, BYTEA_OID, INT8_OID, TEXT_OID, TEXT_OID, TEXT_OID, INT8_OID,
        ],
        columns: vec![TEXT_OID],
        rows: vec![vec![text_cell(ROW_SESSION)]],
    };
    *locked(&site.script.canned) = vec![(CLOSE_SQL, closed), (RECORDING_USED_SQL, used), (SESSION_SQL, session)];
}


/// Everything as `main` mounts it: the guard, the edge, the leased connection, the recorder, the audit log.
#[tokio::test]
async fn an_accepted_socket_types_and_reads() -> TestResult {
    let site = shell_site().await?;
    let token = plant(&site, "approver", &["remote_shell.open"])?;
    can(&site, "approver");
    let backend = terminal_backend(&*path_of(&site, POOL)?);
    let (mut agent, slot) = live_session(&backend, "approver")?;
    let ticket = issued(&backend, ROW_TENANT, "approver", AHEAD)?;
    let router = site.router.clone().layer(Extension(ConnectInfo(SocketAddr::new(SOURCE, PORT))));
    let headers = format!("Authorization: Bearer {token}\r\n{}", with_ticket(&ticket));
    let mut link = knocked(router, &asking(TERMINAL_PATH, &headers), LINK_BYTES).await?;
    let head = head_of(&mut link).await?;
    assert!(head.starts_with("HTTP/1.1 101"), "{head}");
    drop(slot);
    link.write_all(&frame(BINARY, b"\0typed")?).await?;
    let heard = timeout(HANG_GUARD, agent.input.recv()).await?;
    assert!(matches!(heard, Some(platform::terminal_wire::ClientItem::Data(bytes)) if bytes.as_slice() == b"typed"));
    agent.items.try_send(output("said"))?;
    let _told = agent_ends(agent, CloseReason::AgentExit)?;
    let mut read = vec![0; b"\x82\x05\0said".len() + END_AGENT_EXIT.len()];
    timeout(HANG_GUARD, link.read_exact(&mut read)).await??;
    assert_eq!(read, [b"\x82\x05\0said".as_slice(), END_AGENT_EXIT].concat());
    reached(|| live_count(&backend.terminal) == 0).await?;
    let audit = audit_text(&site)?;
    for expected in ["\"shell.attach\"", "\"shell.close\"", "\"agent_exit\"", "\"closed\"", "\"192.0.2.7\""] {
        assert!(audit.contains(expected), "{expected} {audit}");
    }
    assert!(!audit.contains(&ticket) && !audit.contains(&token));
    Ok(())
}


/// The checks of production on the state of the house, and a live session of alice, whose bearer it gives.
fn really_checked(house: &mut House) -> Result<Visitor, TestError> {
    let path = path_of(&house.site, POOL)?;
    house.backend.recheck = terminal_backend(&path).recheck;
    let mut account = lock_auth(&house.app).accounts.get("approver").ok_or("no account")?.clone();
    account.username = REQUESTER.to_owned();
    update_store_file(&house.site.dir.path().join("accounts.json"), os_random, |stored, _| {
        stored.insert(REQUESTER.to_owned(), account);
        Ok(())
    })?
    .saved?;
    Ok(Visitor {
        bearer: plant(&house.site, REQUESTER, &["remote_shell.open"])?,
        ..alice()
    })
}


/// What the server has written so far, without a timer: on a paused clock one would wait for ever beside a busy thread.
async fn hears(link: &mut DuplexStream, heard: &mut Vec<u8>) -> TestResult {
    tokio::select! {
        biased;
        read = link.read_buf(heard) => {
            read?;
        }
        () = yield_now() => {}
    }
    Ok(())
}


/// The clock goes on by hand, since the recorder's thread holds it still; the client sends a ping each second for as long as its socket lives and keeps what it hears.
async fn a_second_passes(link: &mut DuplexStream, heard: &mut Vec<u8>) -> Result<bool, TestError> {
    let open = link.write_all(&frame(PING, &[])?).await.is_ok();
    tokio::time::advance(Duration::from_secs(1)).await;
    for _turn in 0..ATTEMPTS {
        yield_now().await;
    }
    hears(link, heard).await?;
    Ok(open)
}


fn was_told(heard: &[u8]) -> bool {
    heard.windows(END_CHANNEL_DEAD.len()).any(|bytes| bytes == END_CHANNEL_DEAD)
}


fn revoked_close(cause: &str, told: &Pairs) {
    for expected in [("cause", cause), ("reason", "channel_dead"), ("row", ROW_CLOSED)] {
        assert!(told.contains(&(expected.0.to_owned(), expected.1.to_owned())), "{expected:?} in {told:?}");
    }
}


/// A key that reached the agent proves the recorder's thread at work before the clock moves. Alive for two minutes of real checks, then his session goes, by a logout elsewhere or with his permission: over at the next turn, and another session of his changes nothing.
#[tokio::test]
async fn a_right_lost_in_the_middle_ends_the_socket_at_the_next_turn() -> TestResult {
    const TWO_MINUTES: u64 = 120;
    const ONE_TURN: u64 = 31;
    for (by_session, cause) in [(true, "session_ended"), (false, "permission_lost")] {
        let mut house = house().await?;
        let visitor = really_checked(&mut house)?;
        tokio::time::pause();
        let mut link = let_in_as(&house, &visitor).await?;
        link.write_all(&frame(BINARY, b"\x00k")?).await?;
        timeout(HANG_GUARD, house.agent.input.recv()).await?.ok_or("the recorder is gone")?;
        let mut heard = Vec::new();
        for _second in 0..TWO_MINUTES {
            assert!(a_second_passes(&mut link, &mut heard).await?, "{cause}");
        }
        assert!(written(&house.entries, AUDIT_CLOSE).is_empty() && !was_told(&heard), "{cause}");
        let went = Instant::now();
        if by_session {
            revoke_session(&mut lock_auth(&house.app).sessions, &visitor.bearer).ok_or("no session")?;
        } else {
            plant(&house.site, "approver", &["cmdb.read"])?;
        }
        let entries = Arc::clone(&house.entries);
        let mut ended = None;
        for _second in 0..ONE_TURN + ONE_TURN {
            if ended.is_none() && a_second_passes(&mut link, &mut heard).await? && was_told(&heard) {
                ended = Some(went.elapsed());
            }
        }
        let after = ended.ok_or("the client was not told")?;
        assert!(after <= Duration::from_secs(ONE_TURN), "{cause} {after:?}");
        reached(|| !written(&entries, AUDIT_CLOSE).is_empty()).await?;
        let (_outcome, _target, told) = the_record(&entries, AUDIT_CLOSE)?;
        revoked_close(cause, &told);
        let closed = held(&house.register).closed.clone().map(|(_at, reason)| reason);
        assert_eq!(closed.as_deref(), Some("channel_dead"));
        tokio::time::resume();
    }
    Ok(())
}


/// A bearer that was never a session, or was revoked before the socket came: the first check ends it, and the clock has not moved.
#[tokio::test]
async fn a_right_lost_before_the_seat_ends_at_the_first_check() -> TestResult {
    let mut house = house().await?;
    let visitor = really_checked(&mut house)?;
    revoke_session(&mut lock_auth(&house.app).sessions, &visitor.bearer).ok_or("no session")?;
    tokio::time::pause();
    let began = Instant::now();
    let mut link = let_in_as(&house, &visitor).await?;
    let mut heard = Vec::new();
    for _turn in 0..TURNS {
        if !was_told(&heard) {
            std::thread::sleep(TURN);
            hears(&mut link, &mut heard).await?;
        }
    }
    assert!(was_told(&heard));
    let entries = Arc::clone(&house.entries);
    reached(|| !written(&entries, AUDIT_CLOSE).is_empty()).await?;
    assert!(began.elapsed() < Duration::from_secs(1));
    revoked_close("session_ended", &the_record(&entries, AUDIT_CLOSE)?.2);
    let audit = audit_text(&house.site)?;
    assert!(
        audit.contains("\"cause\":\"session_ended\"") && !audit.contains(&visitor.bearer),
        "{audit}"
    );
    Ok(())
}


/// What each check asks: the route of the access table, the user of the request, its id and its source; its bearer is proved by the real checks above.
#[tokio::test]
async fn each_check_asks_for_the_caller_the_guard_admitted() -> TestResult {
    for forwarder in [None, Some(OTHER_SOURCE)] {
        let mut house = house().await?;
        let asked = AskedChecks::default();
        house.backend.recheck = crate::terminal_recheck::scripted(&asked, &[Held::Alive]);
        let visitor = Visitor { forwarder, ..alice() };
        let _link = let_in_as(&house, &visitor).await?;
        reached(|| !locked(&asked).is_empty()).await?;
        let (request, _at) = locked(&asked).first().cloned().ok_or("no check")?;
        assert_eq!((request.route.as_str(), request.user.as_str()), ("GET /terminal/ws", REQUESTER));
        assert_eq!(request.request_id, "request-1");
        assert_eq!(
            (request.source.address, request.source.forwarded_by),
            (SocketAddr::new(SOURCE, PORT), forwarder)
        );
        assert!(house.app.access.contains_key(&request.route));
    }
    Ok(())
}


/// The user closes, and the check that was on its way says that his right is gone: the record keeps `user_close` and names no cause.
#[tokio::test]
async fn a_close_by_the_user_has_no_cause() -> TestResult {
    let mut house = house().await?;
    let word = Arc::new(tokio::sync::Notify::new());
    let waited = Arc::clone(&word);
    house.backend.recheck = RecheckParts {
        check: Arc::new(move |_app, _held| {
            let said = Arc::clone(&waited);
            Box::pin(async move {
                said.notified().await;
                Held::Ended("permission_lost")
            })
        }),
        ..recheck_parts()
    };
    let mut link = let_in(&house).await?;
    link.write_all(&frame(BINARY, b"\x02")?).await?;
    let mut agent = house.agent;
    assert_eq!(timeout(HANG_GUARD, &mut agent.agent_end).await??, CloseReason::UserClose);
    word.notify_one();
    let entries = Arc::clone(&house.entries);
    reached(|| !written(&entries, AUDIT_CLOSE).is_empty()).await?;
    let (_outcome, _target, told) = the_record(&entries, AUDIT_CLOSE)?;
    assert!(told.contains(&("reason".to_owned(), "user_close".to_owned())), "{told:?}");
    assert!(told.iter().all(|(key, _value)| key != "cause"), "{told:?}");
    Ok(())
}
