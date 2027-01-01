#![cfg(unix)]


mod common;
#[path = "../../siem-ingest/tests/nats_stub/mod.rs"]
mod nats_stub;
mod shell_support;


use agent_channel::model::{
    AgentCloseReason, Identity, ShellEnd, ShellInput, ShellSinkEvent, MAX_SHELL_FRAME_BYTES, MAX_SHELL_SESSIONS, SHELL_OUTBOUND_CAPACITY,
};
use agent_channel::types::ShellInputStream;
use agent_command::shell_frame::MAX_SHELL_FRAME_BYTES as AGENT_COMMAND_FRAME_BYTES;
use async_nats::{Event, HeaderMap, Message, StatusCode, Subject};
use bytes::Bytes;
use common::types::TestResult;
use core_audit::log::{append, genesis_log};
use core_config::reload::ReloadContext;
use event_gateway::error::GatewayError;
use event_gateway::model::{Gateway, GatewaySettings, Pulse, RefusalCounts, ShellConnection, ShellEntry, ShellStop};
use event_gateway::publish::refusal_counts;
use event_gateway::session::{new_gateway, settings_of};
use event_gateway::settings::open_settings;
use event_gateway::shell_stream::open_shell_connection;
use event_gateway::shell_stream::{
    attached_client, checked_input, connection_is_fresh, count_stop, end_reason, forward_pulse, lookup_session, next_pulse, note_shell_event,
    open_input, publish_output, register_session, session_id_is_token, shell_connection, shell_message, shell_sink, shell_source, shell_subject,
    stop_reason, END_AGENT_ERROR, END_AGENT_EXITED, END_BAD_MESSAGE, END_BUDGET, END_DEAD, END_DROPPED, END_LIFETIME, END_MALFORMED, END_OVERSIZED,
    END_PLATFORM_DEAD, END_SEND_TIMEOUT, END_TRANSPORT, KIND_ATTACHED, KIND_END, KIND_FRAME, KIND_TAKEN, SHELL_CLIENT_CAPACITY, SHELL_IN_PREFIX,
    SHELL_OUT_PREFIX, SHELL_PLATFORM_DEAD_SECONDS, SHELL_SUBSCRIPTION_CAPACITY,
};
use futures_util::{FutureExt, StreamExt};
use nats_stub::{kill_connections, lock, start_stub, wait_until, Stub, StubState};
use shell_support::deliver_to_subscribers;
use std::fs;
use std::io;
use std::net::TcpListener;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tempfile::{tempdir, TempDir};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::task::{unconstrained, JoinHandle};
use tokio::time::{timeout, Instant};


const HANG_GUARD: Duration = Duration::from_secs(120);


const GENEROUS_MS: u64 = 20_000;


const SHORT_CONNECT_MS: u64 = 300;


const FAR_MS: u64 = 600_000;


const SESSION: &str = "s1";


const SUBJECT_OUT: &str = "shell.out.lab.agent-1.s1";


const SUBJECT_IN: &str = "shell.in.lab.agent-1.s1";


const POLL_ATTEMPTS: usize = 3000;


const POLL_PAUSE: Duration = Duration::from_millis(10);


const UNHEARD_MARKER: &str = "published-before-subscribe:";


const FLOOD: usize = 300;


const DRAIN_QUIET: Duration = Duration::from_millis(300);


const QUEUE_BOUND: usize = 40;


const FLOOD_PAUSE: Duration = Duration::from_millis(5);


const KIB: usize = 1024;


const FIRST_TEXT: &[u8] = b"first frame";


const SECOND_TEXT: &[u8] = b"second frame";


const SMALL_PAYLOAD: usize = 1;


const MANY_SESSIONS: usize = 200;


const TWO_MESSAGES: usize = 2;


const THREE_MESSAGES: usize = 3;


const BAD_KIND: u8 = 3;


const OVERSIZE_MARGIN: usize = 2;


const GATEWAY_REASONS: usize = 2;


const STALL_CAP: usize = 1000;


const CAPACITY_MARGIN: usize = 2;


const STALL_PUBLISH: Duration = Duration::from_millis(300);


const PINNED_CLIENT_CAPACITY: usize = 256;


const PINNED_CAPACITY: usize = 8;


const TWO_CONNECTIONS: usize = 2;


const TWO_FAILURES: u64 = 2;


const PINNED_DEAD_SECONDS: u64 = 60;


const DEAD_MARGIN: u64 = 10;


/// The deadline of a receipt is `publish_timeout_ms`; this much more on a paused clock is another deadline.
const DEADLINE_MARGIN: Duration = Duration::from_secs(1);


const OTHER_SESSION: &str = "s2";


const MARKER_SUBJECT: &str = "shell.out.lab.agent-1.marker";


const PASTED_MESSAGES: usize = 200;


/// One byte, a typical chunk, and a whole frame.
const PASTED_SIZES: [usize; 3] = [1, 700, MAX_SHELL_FRAME_BYTES];


const BYTE_VALUES: usize = 251;


struct Rig {
    _dir: TempDir,
    gateway: Arc<Gateway>,
}


fn engine_text(port: u16, extra: &str) -> String {
    format!("nats_url: \"nats://127.0.0.1:{port}\"\nconnect_timeout_ms: {GENEROUS_MS}\npublish_timeout_ms: {GENEROUS_MS}\n{extra}")
}


fn rig_text(text: &str) -> Result<Rig, Box<dyn std::error::Error + Send + Sync>> {
    let dir = tempdir()?;
    let path = dir.path().join("gateway.yaml");
    fs::write(&path, text)?;
    let log = genesis_log(io::sink());
    let engine = Arc::new(open_settings(
        path.clone(),
        Box::new(move |entry| append(&log, entry)),
        ReloadContext {
            actor_id: "test".to_owned(),
            tenant: core_audit::tenant::PLATFORM_TENANT.to_owned(),
            module: "event-gateway".to_owned(),
            target: path.display().to_string(),
            origin: "test".to_owned(),
        },
    )?);
    Ok(Rig {
        _dir: dir,
        gateway: Arc::new(new_gateway(engine)),
    })
}


fn rig(stub: &Stub) -> Result<Rig, Box<dyn std::error::Error + Send + Sync>> {
    rig_text(&engine_text(stub.port, ""))
}


fn identity() -> Identity {
    Identity {
        tenant: "lab".to_owned(),
        agent_id: "agent-1".to_owned(),
    }
}


fn counts(rig: &Rig) -> RefusalCounts {
    refusal_counts(&rig.gateway.refusals)
}


async fn until(stub: &Stub, condition: impl Fn(&StubState) -> bool + Send + 'static) -> TestResult {
    let shared = Stub {
        port: stub.port,
        hub: Arc::clone(&stub.hub),
    };
    tokio::task::spawn_blocking(move || wait_until(&shared, condition)).await??;
    Ok(())
}


fn published(stub: &Stub) -> Vec<(String, Vec<u8>)> {
    lock(&stub.hub)
        .published
        .iter()
        .map(|sent| (sent.subject.clone(), sent.payload.clone()))
        .collect()
}


fn frame_of(text: &[u8]) -> Vec<u8> {
    shell_message(KIND_FRAME, text).to_vec()
}


async fn next_input(inputs: &mut ShellInputStream) -> Result<Option<ShellInput>, Box<dyn std::error::Error + Send + Sync>> {
    Ok(timeout(HANG_GUARD, inputs.next()).await?)
}


async fn attached_as(stub: &Stub, rig: &Rig, session: &str) -> Result<ShellInputStream, Box<dyn std::error::Error + Send + Sync>> {
    let source = shell_source(Arc::clone(&rig.gateway));
    let inputs = source(identity(), session.to_owned());
    let (subject_in, subject_out) = (format!("shell.in.lab.agent-1.{session}"), format!("shell.out.lab.agent-1.{session}"));
    until(stub, move |state| {
        state.published.iter().any(|sent| sent.subject == subject_out) && state.subscribed.contains(&subject_in)
    })
    .await?;
    assert!(!lock(&stub.hub).subscribed.iter().any(|text| text.starts_with(UNHEARD_MARKER)));
    Ok(inputs)
}


async fn attached_session(stub: &Stub, rig: &Rig) -> Result<ShellInputStream, Box<dyn std::error::Error + Send + Sync>> {
    attached_as(stub, rig, SESSION).await
}


fn message(payload: Vec<u8>) -> Message {
    let length = payload.len();
    Message {
        subject: Subject::from(SUBJECT_IN),
        reply: None,
        payload: Bytes::from(payload),
        headers: None,
        status: None,
        description: None,
        length,
    }
}


#[tokio::test]
async fn output_is_published_byte_exact_in_order_after_attached_on_the_identity_subject() -> TestResult {
    let stub = start_stub(None, |_| {})?;
    let rig = rig(&stub)?;
    let _inputs = attached_session(&stub, &rig).await?;
    let sink = shell_sink(Arc::clone(&rig.gateway));
    timeout(
        HANG_GUARD,
        sink(identity(), SESSION.to_owned(), ShellSinkEvent::Output(FIRST_TEXT.to_vec())),
    )
    .await??;
    timeout(
        HANG_GUARD,
        sink(identity(), SESSION.to_owned(), ShellSinkEvent::Output(SECOND_TEXT.to_vec())),
    )
    .await??;
    until(&stub, |state| state.published.len() >= THREE_MESSAGES).await?;
    assert_eq!(
        published(&stub),
        vec![
            (SUBJECT_OUT.to_owned(), vec![KIND_ATTACHED]),
            (SUBJECT_OUT.to_owned(), frame_of(FIRST_TEXT)),
            (SUBJECT_OUT.to_owned(), frame_of(SECOND_TEXT)),
        ]
    );
    let seen = counts(&rig);
    assert_eq!(
        (seen.shell_sessions, seen.shell_bytes_out),
        (1, (FIRST_TEXT.len() + SECOND_TEXT.len()) as u64)
    );
    Ok(())
}


#[tokio::test]
async fn a_sink_never_publishes_before_the_attach_mark() -> TestResult {
    let stub = start_stub(None, |_| {})?;
    let rig = rig(&stub)?;
    let held = rig.gateway.shell_link.lock().await;
    let source = shell_source(Arc::clone(&rig.gateway));
    let mut inputs = source(identity(), SESSION.to_owned());
    let sink = shell_sink(Arc::clone(&rig.gateway));
    let mut call = sink(identity(), SESSION.to_owned(), ShellSinkEvent::Output(FIRST_TEXT.to_vec()));
    assert!((&mut call).now_or_never().is_none());
    (0..SMALL_PAYLOAD * KIB).for_each(|_| {
        assert!((&mut call).now_or_never().is_none());
    });
    tokio::task::yield_now().await;
    assert!(published(&stub).is_empty());
    drop(held);
    timeout(HANG_GUARD, call).await??;
    until(&stub, |state| state.published.len() >= TWO_MESSAGES).await?;
    assert_eq!(
        published(&stub),
        vec![
            (SUBJECT_OUT.to_owned(), vec![KIND_ATTACHED]),
            (SUBJECT_OUT.to_owned(), frame_of(FIRST_TEXT))
        ]
    );
    assert!(next_input(&mut inputs).now_or_never().is_none());
    Ok(())
}


#[tokio::test]
async fn input_frames_reach_the_agent_side_in_order_and_byte_exact() -> TestResult {
    let stub = start_stub(None, |_| {})?;
    let rig = rig(&stub)?;
    let mut inputs = attached_session(&stub, &rig).await?;
    assert_eq!(deliver_to_subscribers(&stub, SUBJECT_IN, None, &frame_of(FIRST_TEXT))?, 1);
    assert_eq!(deliver_to_subscribers(&stub, SUBJECT_IN, None, &frame_of(SECOND_TEXT))?, 1);
    assert_eq!(next_input(&mut inputs).await?, Some(ShellInput::Data(FIRST_TEXT.to_vec())));
    assert_eq!(next_input(&mut inputs).await?, Some(ShellInput::Data(SECOND_TEXT.to_vec())));
    let seen = counts(&rig);
    assert_eq!(seen.shell_bytes_in, (FIRST_TEXT.len() + SECOND_TEXT.len()) as u64);
    Ok(())
}


#[tokio::test]
async fn the_gateway_only_subscribes_to_shell_in_and_only_publishes_shell_out() -> TestResult {
    let stub = start_stub(None, |_| {})?;
    let rig = rig(&stub)?;
    let _inputs = attached_session(&stub, &rig).await?;
    let sink = shell_sink(Arc::clone(&rig.gateway));
    timeout(
        HANG_GUARD,
        sink(identity(), SESSION.to_owned(), ShellSinkEvent::Output(FIRST_TEXT.to_vec())),
    )
    .await??;
    until(&stub, |state| state.published.len() >= TWO_MESSAGES).await?;
    assert!(lock(&stub.hub)
        .subscribed
        .iter()
        .filter(|subject| subject.contains("shell"))
        .all(|subject| subject.starts_with("shell.in.")));
    assert!(published(&stub).iter().all(|(subject, _)| subject.starts_with("shell.out.")));
    Ok(())
}


#[tokio::test]
async fn the_subject_is_built_from_the_certificate_identity_and_a_dot_in_the_session_never_builds_one() -> TestResult {
    assert_eq!(shell_subject(SHELL_OUT_PREFIX, &identity(), SESSION)?, SUBJECT_OUT);
    assert_eq!(shell_subject(SHELL_IN_PREFIX, &identity(), "a_b-C9")?, "shell.in.lab.agent-1.a_b-C9");
    let other = Identity {
        tenant: "other".to_owned(),
        agent_id: "agent-2".to_owned(),
    };
    assert_eq!(shell_subject(SHELL_IN_PREFIX, &other, "s2")?, "shell.in.other.agent-2.s2");
    assert!(matches!(shell_subject(SHELL_OUT_PREFIX, &identity(), "a.b"), Err(GatewayError::Identity)));
    assert!(matches!(shell_subject(SHELL_OUT_PREFIX, &identity(), ""), Err(GatewayError::Identity)));
    assert!(matches!(shell_subject(SHELL_OUT_PREFIX, &identity(), "a>b"), Err(GatewayError::Identity)));
    let dotted = Identity {
        tenant: "la.b".to_owned(),
        agent_id: "agent-1".to_owned(),
    };
    assert!(matches!(shell_subject(SHELL_OUT_PREFIX, &dotted, SESSION), Err(GatewayError::Identity)));
    assert!(session_id_is_token("s1") && !session_id_is_token("s.1"));
    let stub = start_stub(None, |_| {})?;
    let rig = rig(&stub)?;
    let source = shell_source(Arc::clone(&rig.gateway));
    let mut inputs = source(identity(), "s.1".to_owned());
    assert_eq!(next_input(&mut inputs).await?, None);
    assert_eq!(counts(&rig).shell_refused, 1);
    assert!(lock(&stub.hub).subscribed.is_empty() && lock(&stub.hub).published.is_empty());
    Ok(())
}


#[tokio::test]
async fn a_bad_shell_in_message_ends_the_session_counted_and_tells_the_platform() -> TestResult {
    let stub = start_stub(None, |_| {})?;
    let rig = rig(&stub)?;
    let mut inputs = attached_session(&stub, &rig).await?;
    let oversized = vec![KIND_FRAME; MAX_SHELL_FRAME_BYTES + OVERSIZE_MARGIN];
    assert_eq!(deliver_to_subscribers(&stub, SUBJECT_IN, None, &oversized)?, 1);
    assert_eq!(next_input(&mut inputs).await?, None);
    until(&stub, |state| state.published.len() >= TWO_MESSAGES).await?;
    assert_eq!(published(&stub).last(), Some(&(SUBJECT_OUT.to_owned(), vec![KIND_END, END_BAD_MESSAGE])));
    assert_eq!(counts(&rig).shell_bad_message, 1);
    Ok(())
}


#[tokio::test]
async fn a_one_mebibyte_message_a_bad_kind_and_a_message_with_headers_each_end_a_session() -> TestResult {
    let stub = start_stub(None, |_| {})?;
    let rig = rig(&stub)?;
    let big = vec![KIND_FRAME; KIB * KIB - SMALL_PAYLOAD];
    let kinds = [vec![KIND_ATTACHED, 1], vec![KIND_END, 1], vec![BAD_KIND, 1], Vec::new(), vec![KIND_FRAME]];
    let mut ended = u64::MIN;
    for (index, payload) in std::iter::once(big).chain(kinds).enumerate() {
        let session = format!("bad{index}");
        let mut inputs = attached_as(&stub, &rig, &session).await?;
        deliver_to_subscribers(&stub, &format!("shell.in.lab.agent-1.{session}"), None, &payload)?;
        assert_eq!(next_input(&mut inputs).await?, None);
        ended += 1;
        assert_eq!(counts(&rig).shell_bad_message, ended);
    }
    let mut inputs = attached_as(&stub, &rig, "headed").await?;
    let headers = Some("NATS/1.0\r\nX-A: b\r\n\r\n".to_owned());
    deliver_to_subscribers(&stub, "shell.in.lab.agent-1.headed", headers, &frame_of(FIRST_TEXT))?;
    assert_eq!(next_input(&mut inputs).await?, None);
    assert_eq!(counts(&rig).shell_bad_message, ended + 1);
    assert!(lock(&stub.hub).published.iter().all(|sent| sent.headers.is_empty()));
    Ok(())
}


#[test]
fn the_message_grammar_is_checked_on_the_received_message() -> TestResult {
    assert_eq!(checked_input(&message(frame_of(FIRST_TEXT))), Ok(FIRST_TEXT.to_vec()));
    assert_eq!(
        checked_input(&message(frame_of(&vec![0; MAX_SHELL_FRAME_BYTES]))).map(|frame| frame.len()),
        Ok(MAX_SHELL_FRAME_BYTES)
    );
    assert_eq!(
        checked_input(&message(frame_of(&vec![0; MAX_SHELL_FRAME_BYTES + 1]))),
        Err(ShellStop::BadMessage)
    );
    assert_eq!(checked_input(&message(vec![KIND_FRAME])), Err(ShellStop::BadMessage));
    assert_eq!(checked_input(&message(Vec::new())), Err(ShellStop::BadMessage));
    assert_eq!(checked_input(&message(vec![KIND_ATTACHED, 1])), Err(ShellStop::BadMessage));
    assert_eq!(checked_input(&message(vec![KIND_END, 1])), Err(ShellStop::BadMessage));
    let mut headed = message(frame_of(FIRST_TEXT));
    headed.headers = Some(HeaderMap::new());
    assert_eq!(checked_input(&headed), Err(ShellStop::BadMessage));
    let mut status = message(frame_of(FIRST_TEXT));
    status.status = Some(StatusCode::OK);
    assert_eq!(checked_input(&status), Err(ShellStop::BadMessage));
    Ok(())
}


#[test]
fn every_end_has_its_own_named_byte_and_the_pump_stops_publish_theirs() -> TestResult {
    let ends = [
        (ShellEnd::AgentClosed(AgentCloseReason::Exited), END_AGENT_EXITED),
        (ShellEnd::AgentClosed(AgentCloseReason::AgentError), END_AGENT_ERROR),
        (ShellEnd::Dead, END_DEAD),
        (ShellEnd::Lifetime, END_LIFETIME),
        (ShellEnd::Budget, END_BUDGET),
        (ShellEnd::Malformed, END_MALFORMED),
        (ShellEnd::SendTimeout, END_SEND_TIMEOUT),
        (ShellEnd::Dropped, END_DROPPED),
        (ShellEnd::Transport, END_TRANSPORT),
        (ShellEnd::Oversized, END_OVERSIZED),
    ];
    ends.iter().for_each(|(end, byte)| assert_eq!(end_reason(*end), Some(*byte)));
    let mut bytes: Vec<u8> = ends.iter().map(|(_, byte)| *byte).chain([END_BAD_MESSAGE, END_PLATFORM_DEAD]).collect();
    bytes.sort_unstable();
    bytes.dedup();
    assert_eq!(bytes.len(), ends.len() + GATEWAY_REASONS);
    [ShellEnd::PlatformClosed, ShellEnd::SinkTimeout, ShellEnd::SinkFailed]
        .iter()
        .for_each(|end| assert_eq!(end_reason(*end), None));
    assert_eq!(stop_reason(ShellStop::BadMessage), Some(END_BAD_MESSAGE));
    assert_eq!(stop_reason(ShellStop::PlatformDead), Some(END_PLATFORM_DEAD));
    assert_eq!(stop_reason(ShellStop::NatsFailed), None);
    assert_eq!(stop_reason(ShellStop::Detached), None);
    assert_eq!(MAX_SHELL_FRAME_BYTES, AGENT_COMMAND_FRAME_BYTES);
    assert_eq!(SHELL_CLIENT_CAPACITY, PINNED_CLIENT_CAPACITY);
    assert_eq!(SHELL_SUBSCRIPTION_CAPACITY, PINNED_CAPACITY);
    Ok(())
}


#[test]
fn the_stops_are_counted_each_in_its_own_counter() -> TestResult {
    let stub_less = rig_text(&engine_text(1, ""))?;
    [ShellStop::BadMessage, ShellStop::NatsFailed, ShellStop::PlatformDead, ShellStop::Detached]
        .iter()
        .for_each(|stop| count_stop(&stub_less.gateway.refusals, *stop));
    let seen = counts(&stub_less);
    assert_eq!((seen.shell_bad_message, seen.shell_nats_failed, seen.shell_platform_dead), (1, 1, 1));
    Ok(())
}


#[test]
fn connection_events_wake_the_sessions_and_count_the_slow_consumers() -> TestResult {
    let rig = rig_text(&engine_text(1, ""))?;
    let dropped = std::sync::atomic::AtomicBool::new(false);
    let (notifier, watcher) = tokio::sync::watch::channel(u64::MIN);
    note_shell_event(&dropped, &notifier, &rig.gateway.refusals, &Event::Connected);
    assert!(!dropped.load(Ordering::SeqCst) && *watcher.borrow() == 0 && counts(&rig).shell_slow_consumer == 0);
    note_shell_event(&dropped, &notifier, &rig.gateway.refusals, &Event::SlowConsumer(1));
    assert_eq!(counts(&rig).shell_slow_consumer, 1);
    note_shell_event(&dropped, &notifier, &rig.gateway.refusals, &Event::Disconnected);
    assert!(dropped.load(Ordering::SeqCst) && *watcher.borrow() == 1);
    Ok(())
}


#[tokio::test]
async fn a_message_flood_against_an_unread_session_hits_the_small_subscription_capacity() -> TestResult {
    let stub = start_stub(None, |_| {})?;
    let rig = rig(&stub)?;
    let mut inputs = attached_session(&stub, &rig).await?;
    for _ in 0..FLOOD {
        deliver_to_subscribers(&stub, SUBJECT_IN, None, &frame_of(FIRST_TEXT))?;
        tokio::time::sleep(FLOOD_PAUSE).await;
    }
    let gateway = Arc::clone(&rig.gateway);
    let seen = tokio::task::spawn_blocking(move || {
        (0..POLL_ATTEMPTS).any(|_| {
            std::thread::sleep(POLL_PAUSE);
            gateway.refusals.shell_slow_consumer.load(Ordering::SeqCst) > 0
        })
    })
    .await?;
    assert!(seen);
    let mut received = usize::MIN;
    while received < FLOOD && timeout(DRAIN_QUIET, inputs.next()).await.is_ok() {
        received += 1;
    }
    assert!(received <= QUEUE_BOUND, "{received} frames were queued");
    Ok(())
}


#[tokio::test]
async fn the_shell_connection_is_its_own_and_is_reused_until_it_is_stale() -> TestResult {
    let stub = start_stub(None, |_| {})?;
    let rig = rig(&stub)?;
    let settings = settings_of(&rig.gateway);
    let (client, _jetstream) = event_gateway::session::session_for(&rig.gateway, &settings).await?;
    let first = shell_connection(&rig.gateway, &settings).await?;
    let second = shell_connection(&rig.gateway, &settings).await?;
    assert!(Arc::ptr_eq(&first, &second));
    assert_eq!(lock(&stub.hub).connections, TWO_CONNECTIONS);
    drop(client);
    assert!(connection_is_fresh(&first, &settings));
    let changed = GatewaySettings {
        nats_url: "nats://127.0.0.1:1".to_owned(),
        ..GatewaySettings::clone(&settings)
    };
    assert!(!connection_is_fresh(&first, &changed));
    first.dropped.store(true, Ordering::SeqCst);
    assert!(!connection_is_fresh(&first, &settings));
    let third = shell_connection(&rig.gateway, &settings).await?;
    assert!(!Arc::ptr_eq(&first, &third));
    Ok(())
}


#[tokio::test]
async fn a_lost_connection_ends_every_live_session_counted_and_never_hangs() -> TestResult {
    let stub = start_stub(None, |_| {})?;
    let rig = rig(&stub)?;
    let mut inputs = attached_session(&stub, &rig).await?;
    kill_connections(&stub);
    assert_eq!(next_input(&mut inputs).await?, None);
    assert_eq!(counts(&rig).shell_nats_failed, 1);
    Ok(())
}


#[tokio::test]
async fn a_payload_limit_makes_the_publish_fail_and_the_session_end() -> TestResult {
    let stub = start_stub(None, |state| state.max_payload = SMALL_PAYLOAD)?;
    let rig = rig(&stub)?;
    let mut inputs = attached_session(&stub, &rig).await?;
    let sink = shell_sink(Arc::clone(&rig.gateway));
    let refused = timeout(
        HANG_GUARD,
        sink(identity(), SESSION.to_owned(), ShellSinkEvent::Output(FIRST_TEXT.to_vec())),
    )
    .await?;
    assert!(refused.is_err());
    assert_eq!(counts(&rig).shell_nats_failed, 1);
    let ended = timeout(HANG_GUARD, sink(identity(), SESSION.to_owned(), ShellSinkEvent::Ended(ShellEnd::Dead))).await?;
    assert!(ended.is_err());
    assert_eq!(counts(&rig).shell_nats_failed, TWO_FAILURES);
    deliver_to_subscribers(&stub, SUBJECT_IN, None, &[BAD_KIND, 1])?;
    assert_eq!(next_input(&mut inputs).await?, None);
    assert_eq!(published(&stub), vec![(SUBJECT_OUT.to_owned(), vec![KIND_ATTACHED])]);
    Ok(())
}


#[tokio::test]
async fn a_failed_attach_ends_the_session_and_the_sink_fails_at_once() -> TestResult {
    let stub = start_stub(None, |state| state.max_payload = 0)?;
    let rig = rig(&stub)?;
    let source = shell_source(Arc::clone(&rig.gateway));
    let mut inputs = source(identity(), SESSION.to_owned());
    assert_eq!(next_input(&mut inputs).await?, None);
    assert_eq!(counts(&rig).shell_nats_failed, 1);
    assert_eq!(counts(&rig).shell_sessions, 0);
    let sink = shell_sink(Arc::clone(&rig.gateway));
    assert!(timeout(
        HANG_GUARD,
        sink(identity(), SESSION.to_owned(), ShellSinkEvent::Output(FIRST_TEXT.to_vec()))
    )
    .await?
    .is_err());
    Ok(())
}


#[tokio::test]
async fn a_silent_nats_server_fails_the_session_and_the_backoff_is_kept() -> TestResult {
    let silent = TcpListener::bind("127.0.0.1:0")?;
    let port = silent.local_addr()?.port();
    let rig = rig_text(
        &engine_text(
            port,
            &format!("connect_timeout_ms: {SHORT_CONNECT_MS}\nbackoff_initial_ms: {FAR_MS}\nbackoff_max_ms: {FAR_MS}\n"),
        )
        .replace(&format!("connect_timeout_ms: {GENEROUS_MS}\n"), ""),
    )?;
    let source = shell_source(Arc::clone(&rig.gateway));
    let mut inputs = source(identity(), SESSION.to_owned());
    assert_eq!(next_input(&mut inputs).await?, None);
    assert_eq!(counts(&rig).shell_nats_failed, 1);
    let settings = settings_of(&rig.gateway);
    assert!(matches!(shell_connection(&rig.gateway, &settings).await, Err(GatewayError::BackingOff)));
    let sink = shell_sink(Arc::clone(&rig.gateway));
    assert!(sink(identity(), SESSION.to_owned(), ShellSinkEvent::Ended(ShellEnd::Dead)).await.is_err());
    assert!(sink(identity(), SESSION.to_owned(), ShellSinkEvent::Output(FIRST_TEXT.to_vec()))
        .await
        .is_err());
    drop(silent);
    Ok(())
}


#[tokio::test]
async fn a_keepalive_and_the_ends_without_a_byte_publish_nothing_and_the_others_publish_theirs() -> TestResult {
    let stub = start_stub(None, |_| {})?;
    let rig = rig(&stub)?;
    let sink = shell_sink(Arc::clone(&rig.gateway));
    timeout(HANG_GUARD, sink(identity(), SESSION.to_owned(), ShellSinkEvent::Tick)).await??;
    timeout(
        HANG_GUARD,
        sink(identity(), SESSION.to_owned(), ShellSinkEvent::Ended(ShellEnd::SinkFailed)),
    )
    .await??;
    timeout(
        HANG_GUARD,
        sink(identity(), SESSION.to_owned(), ShellSinkEvent::Ended(ShellEnd::PlatformClosed)),
    )
    .await??;
    assert!(published(&stub).is_empty());
    timeout(
        HANG_GUARD,
        sink(
            identity(),
            SESSION.to_owned(),
            ShellSinkEvent::Ended(ShellEnd::AgentClosed(AgentCloseReason::Exited)),
        ),
    )
    .await??;
    until(&stub, |state| !state.published.is_empty()).await?;
    assert_eq!(published(&stub), vec![(SUBJECT_OUT.to_owned(), vec![KIND_END, END_AGENT_EXITED])]);
    let missing = publish_output(&rig.gateway, &identity(), "nope", FIRST_TEXT).await;
    assert!(matches!(missing, Err(GatewayError::ShellNotAttached)));
    Ok(())
}


#[tokio::test]
async fn the_registry_is_bounded_refuses_a_duplicate_and_gives_the_place_back_when_the_stream_drops() -> TestResult {
    let stub = start_stub(None, |_| {})?;
    let rig = rig(&stub)?;
    let ids: Vec<String> = (0..MANY_SESSIONS).map(|index| format!("id{index}")).collect();
    let taken: Vec<_> = ids
        .iter()
        .take(MAX_SHELL_SESSIONS)
        .map(|id| register_session(&rig.gateway, &identity(), id))
        .collect();
    assert!(taken.iter().all(Result::is_ok));
    let extra = ids.get(MAX_SHELL_SESSIONS).ok_or("no extra id")?;
    assert!(matches!(
        register_session(&rig.gateway, &identity(), extra),
        Err(GatewayError::ShellRegistry)
    ));
    let first = ids.first().ok_or("no id")?;
    assert!(matches!(
        register_session(&rig.gateway, &identity(), first),
        Err(GatewayError::ShellRegistry)
    ));
    assert!(lookup_session(&rig.gateway, &identity(), first).is_some());
    assert!(lookup_session(&rig.gateway, &identity(), extra).is_none());
    let other = rig_text(&engine_text(stub.port, ""))?;
    let inputs = open_input(&other.gateway, identity(), SESSION.to_owned());
    assert!(lookup_session(&other.gateway, &identity(), SESSION).is_some());
    let mut again = open_input(&other.gateway, identity(), SESSION.to_owned());
    assert_eq!(next_input(&mut again).await?, None);
    assert_eq!(counts(&other).shell_refused, 1);
    until(&stub, |state| state.subscribed.iter().any(|subject| subject == SUBJECT_IN)).await?;
    let sid = lock(&stub.hub)
        .subs
        .iter()
        .find(|(_, pattern, _)| pattern == SUBJECT_IN)
        .map(|(_, _, sid)| sid.clone())
        .ok_or("no subscription")?;
    drop(inputs);
    assert!(lookup_session(&other.gateway, &identity(), SESSION).is_none());
    until(&stub, move |state| state.unsubscribed.contains(&sid)).await?;
    Ok(())
}


#[tokio::test]
async fn a_mark_that_never_comes_waits_and_a_failed_one_refuses() -> TestResult {
    let stub = start_stub(None, |_| {})?;
    let rig = rig(&stub)?;
    let (entry, _subject) = register_session(&rig.gateway, &identity(), SESSION)?;
    let mut waiting = Box::pin(attached_client(&entry));
    assert!((&mut waiting).now_or_never().is_none());
    entry.mark.send_replace(event_gateway::model::ShellMark::Failed);
    assert!(matches!(waiting.await, Err(GatewayError::ShellNotAttached)));
    Ok(())
}


#[tokio::test]
async fn pulses_end_the_session_or_hand_the_frame_over() -> TestResult {
    let stub = start_stub(None, |_| {})?;
    let rig = rig(&stub)?;
    let (live, entry) = unpumped(&rig).await?;
    let (sender, mut receiver) = mpsc::channel(TWO_MESSAGES);
    let refusals = &rig.gateway.refusals;
    assert_eq!(
        forward_pulse(refusals, &live, &entry, &sender, Pulse::Silent).await,
        Err(ShellStop::PlatformDead)
    );
    assert_eq!(
        forward_pulse(refusals, &live, &entry, &sender, Pulse::Closed).await,
        Err(ShellStop::NatsFailed)
    );
    assert_eq!(
        forward_pulse(refusals, &live, &entry, &sender, Pulse::Disconnected).await,
        Err(ShellStop::NatsFailed)
    );
    assert_eq!(
        forward_pulse(refusals, &live, &entry, &sender, Pulse::Message(message(vec![BAD_KIND, 1]))).await,
        Err(ShellStop::BadMessage)
    );
    assert_eq!(
        forward_pulse(refusals, &live, &entry, &sender, Pulse::Message(message(frame_of(FIRST_TEXT)))).await,
        Ok(())
    );
    assert_eq!(receiver.recv().await, Some(ShellInput::Data(FIRST_TEXT.to_vec())));
    drop(receiver);
    assert_eq!(
        forward_pulse(refusals, &live, &entry, &sender, Pulse::Message(message(frame_of(FIRST_TEXT)))).await,
        Err(ShellStop::Detached)
    );
    assert_eq!(counts(&rig).shell_bytes_in, FIRST_TEXT.len() as u64);
    Ok(())
}


#[tokio::test]
async fn the_subscription_ends_and_the_silence_timer_are_pulses() -> TestResult {
    let stub = start_stub(None, |_| {})?;
    let client = async_nats::connect(format!("nats://127.0.0.1:{}", stub.port)).await?;
    assert!(next_pulse(None).await.is_none());
    let silent = client.subscribe(SUBJECT_IN).await?;
    tokio::time::pause();
    let waited = next_pulse(Some(silent)).await;
    assert!(matches!(waited, Some((Pulse::Silent, Some(_)))));
    tokio::time::resume();
    let closing = client.subscribe(SUBJECT_IN).await?;
    client.drain().await?;
    let closed = timeout(HANG_GUARD, next_pulse(Some(closing))).await?;
    assert!(matches!(closed, Some((Pulse::Closed, None))));
    assert_eq!(SHELL_PLATFORM_DEAD_SECONDS, PINNED_DEAD_SECONDS);
    Ok(())
}


#[tokio::test]
async fn a_platform_that_sends_nothing_after_attached_ends_the_session_dead() -> TestResult {
    let stub = start_stub(None, |_| {})?;
    let rig = rig_text(&engine_text(stub.port, &format!("ping_interval_ms: {FAR_MS}\n")))?;
    let mut inputs = attached_session(&stub, &rig).await?;
    tokio::time::pause();
    assert_eq!(
        timeout(Duration::from_secs(SHELL_PLATFORM_DEAD_SECONDS * DEAD_MARGIN), inputs.next()).await?,
        None
    );
    tokio::time::resume();
    until(&stub, |state| state.published.len() >= TWO_MESSAGES).await?;
    assert_eq!(
        published(&stub).last(),
        Some(&(SUBJECT_OUT.to_owned(), vec![KIND_END, END_PLATFORM_DEAD]))
    );
    assert_eq!(counts(&rig).shell_platform_dead, 1);
    Ok(())
}


#[tokio::test]
async fn subscribe_and_mark_errors_become_fixed_gateway_errors() -> TestResult {
    let subscribe = GatewayError::from(async_nats::SubscribeError::new(async_nats::client::SubscribeErrorKind::Other));
    assert!(matches!(subscribe, GatewayError::ShellSubscribe));
    let (sender, mut receiver) = tokio::sync::watch::channel(u8::MIN);
    drop(sender);
    let closed = GatewayError::from(receiver.changed().await.err().ok_or("the sender is gone")?);
    assert!(matches!(closed, GatewayError::ShellNotAttached));
    Ok(())
}


/// A server that answers the first PING and never reads again.
async fn stalled_server() -> io::Result<(u16, JoinHandle<io::Result<()>>)> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let server = tokio::spawn(async move {
        let (mut socket, _peer) = listener.accept().await?;
        socket
            .write_all(b"INFO {\"server_id\":\"stall\",\"max_payload\":1048576,\"proto\":1,\"headers\":true}\r\n")
            .await?;
        let mut seen = Vec::new();
        let mut chunk = [u8::MIN; KIB];
        while !seen.ends_with(b"PING\r\n") && seen.len() < KIB {
            let read = socket.read(&mut chunk).await?;
            seen.extend_from_slice(chunk.get(..read).ok_or(io::Error::other("range"))?);
        }
        socket.write_all(b"PONG\r\n").await?;
        std::future::pending::<()>().await;
        drop(socket);
        Ok(())
    });
    Ok((port, server))
}


#[tokio::test]
async fn the_shell_connection_queues_at_most_the_small_client_capacity() -> TestResult {
    let (port, server) = stalled_server().await?;
    let rig = rig_text(&engine_text(port, ""))?;
    let connection = timeout(
        HANG_GUARD,
        open_shell_connection(&settings_of(&rig.gateway), &Arc::clone(&rig.gateway.refusals)),
    )
    .await??;
    let frame = Bytes::from(vec![u8::MIN; MAX_SHELL_FRAME_BYTES]);
    let mut accepted = usize::MIN;
    while accepted < STALL_CAP
        && timeout(STALL_PUBLISH, connection.client.publish("shell.out.x", frame.clone()))
            .await
            .is_ok()
    {
        accepted += 1;
    }
    server.abort();
    assert!(accepted < CAPACITY_MARGIN * SHELL_CLIENT_CAPACITY, "{accepted} frames were queued");
    Ok(())
}


fn subject(direction: &str, session: &str) -> String {
    format!("shell.{direction}.lab.agent-1.{session}")
}


/// What the gateway published on one subject, in order.
fn sent_on(state: &StubState, wanted: &str) -> Vec<Vec<u8>> {
    state
        .published
        .iter()
        .filter(|sent| sent.subject == wanted)
        .map(|sent| sent.payload.clone())
        .collect()
}


fn receipts(state: &StubState, session: &str) -> usize {
    sent_on(state, &subject("out", session))
        .iter()
        .filter(|body| body.as_slice() == [KIND_TAKEN])
        .count()
}


fn send(stub: &Stub, session: &str, frame: &[u8]) -> TestResult {
    let message = shell_message(KIND_FRAME, frame);
    assert_eq!(deliver_to_subscribers(stub, &subject("in", session), None, &message)?, 1);
    Ok(())
}


async fn next_frame(inputs: &mut ShellInputStream) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
    match timeout(HANG_GUARD, inputs.next()).await? {
        Some(ShellInput::Data(frame)) => Ok(frame),
        _other => Err("no frame came".into()),
    }
}


/// The parts of one session with no pump: the test hands the pulses over itself.
async fn unpumped(rig: &Rig) -> Result<(Arc<ShellConnection>, Arc<ShellEntry>), GatewayError> {
    let connection = shell_connection(&rig.gateway, &settings_of(&rig.gateway)).await?;
    let (entry, _subject_in) = register_session(&rig.gateway, &identity(), SESSION)?;
    Ok((connection, entry))
}


fn pulse(frame: &[u8]) -> Pulse {
    Pulse::Message(message(frame_of(frame)))
}


#[tokio::test]
async fn a_receipt_follows_each_message_handed_over() -> TestResult {
    let stub = start_stub(None, |_| {})?;
    let rig = rig(&stub)?;
    let (connection, entry) = unpumped(&rig).await?;
    let (sender, mut held) = mpsc::channel(1);
    sender.send(ShellInput::Data(b"in the way".to_vec())).await?;
    let mut handing = Box::pin(forward_pulse(&rig.gateway.refusals, &connection, &entry, &sender, pulse(b"first")));
    assert!((&mut handing).now_or_never().is_none());
    connection.client.publish(MARKER_SUBJECT, Bytes::new()).await?;
    until(&stub, |state| !sent_on(state, MARKER_SUBJECT).is_empty()).await?;
    assert!(sent_on(&lock(&stub.hub), &subject("out", SESSION)).is_empty());
    assert_eq!(held.recv().await, Some(ShellInput::Data(b"in the way".to_vec())));
    assert_eq!(timeout(HANG_GUARD, handing).await?, Ok(()));
    assert_eq!(held.recv().await, Some(ShellInput::Data(b"first".to_vec())));
    until(&stub, |state| receipts(state, SESSION) == 1).await?;
    drop(held);
    let gone = forward_pulse(&rig.gateway.refusals, &connection, &entry, &sender, pulse(b"nobody")).await;
    assert_eq!(gone, Err(ShellStop::Detached));
    connection.client.publish(MARKER_SUBJECT, Bytes::new()).await?;
    until(&stub, |state| sent_on(state, MARKER_SUBJECT).len() == TWO_MESSAGES).await?;
    assert_eq!(receipts(&lock(&stub.hub), SESSION), 1);
    Ok(())
}


#[tokio::test]
async fn the_pump_answers_every_message_with_one_receipt() -> TestResult {
    let stub = start_stub(None, |_| {})?;
    let rig = rig(&stub)?;
    let mut inputs = attached_as(&stub, &rig, OTHER_SESSION).await?;
    for frame in [b"one".as_slice(), b"two", b"three"] {
        send(&stub, OTHER_SESSION, frame)?;
        assert_eq!(next_frame(&mut inputs).await?, frame);
    }
    let refused = shell_message(KIND_TAKEN, b"x");
    assert_eq!(deliver_to_subscribers(&stub, &subject("in", OTHER_SESSION), None, &refused)?, 1);
    assert_eq!(timeout(HANG_GUARD, inputs.next()).await?, None);
    until(&stub, |state| {
        sent_on(state, &subject("out", OTHER_SESSION)).contains(&vec![KIND_END, END_BAD_MESSAGE])
    })
    .await?;
    assert_eq!(
        sent_on(&lock(&stub.hub), &subject("out", OTHER_SESSION)),
        [
            vec![KIND_ATTACHED],
            vec![KIND_TAKEN],
            vec![KIND_TAKEN],
            vec![KIND_TAKEN],
            vec![KIND_END, END_BAD_MESSAGE]
        ]
    );
    Ok(())
}


#[tokio::test]
async fn a_refused_message_gets_no_receipt() -> TestResult {
    let stub = start_stub(None, |_| {})?;
    let rig = rig(&stub)?;
    let headers = Some("NATS/1.0\r\nX-A: b\r\n\r\n".to_owned());
    let refused = [
        ("headed", headers, shell_message(KIND_FRAME, b"x")),
        ("kind", None, shell_message(KIND_TAKEN, b"x")),
        ("oversized", None, shell_message(KIND_FRAME, &vec![0; MAX_SHELL_FRAME_BYTES + 1])),
    ];
    for (session, headed, message) in refused {
        let mut inputs = attached_as(&stub, &rig, session).await?;
        assert_eq!(deliver_to_subscribers(&stub, &subject("in", session), headed, &message)?, 1);
        assert_eq!(timeout(HANG_GUARD, inputs.next()).await?, None);
        let subject_out = subject("out", session);
        until(&stub, move |state| sent_on(state, &subject_out).len() >= TWO_MESSAGES).await?;
        assert_eq!(
            sent_on(&lock(&stub.hub), &subject("out", session)),
            [vec![KIND_ATTACHED], vec![KIND_END, END_BAD_MESSAGE]]
        );
    }
    Ok(())
}


#[tokio::test]
async fn a_receipt_that_cannot_leave_ends_the_pump() -> TestResult {
    let refusing = start_stub(None, |state| state.max_payload = 0)?;
    let refused = rig(&refusing)?;
    let (connection, entry) = unpumped(&refused).await?;
    let (sender, _held) = mpsc::channel(TWO_MESSAGES);
    let stop = forward_pulse(&refused.gateway.refusals, &connection, &entry, &sender, pulse(b"x")).await;
    assert_eq!(stop, Err(ShellStop::NatsFailed));

    let (port, server) = stalled_server().await?;
    let rig = rig_text(&engine_text(port, &format!("ping_interval_ms: {FAR_MS}\n")))?;
    let stalled = open_shell_connection(&settings_of(&rig.gateway), &rig.gateway.refusals).await?;
    let frame = Bytes::from(vec![u8::MIN; MAX_SHELL_FRAME_BYTES]);
    let mut accepted = usize::MIN;
    while accepted < STALL_CAP
        && timeout(STALL_PUBLISH, stalled.client.publish(MARKER_SUBJECT, frame.clone()))
            .await
            .is_ok()
    {
        accepted += 1;
    }
    assert!(unconstrained(stalled.client.publish(MARKER_SUBJECT, frame)).now_or_never().is_none());
    tokio::time::pause();
    let began = Instant::now();
    let late = timeout(HANG_GUARD, forward_pulse(&rig.gateway.refusals, &stalled, &entry, &sender, pulse(b"y"))).await;
    let spent = began.elapsed();
    tokio::time::resume();
    server.abort();
    assert_eq!(late?, Err(ShellStop::NatsFailed));
    let limit = Duration::from_millis(GENEROUS_MS);
    assert!(spent >= limit && spent < limit + DEADLINE_MARGIN, "{spent:?}");
    Ok(())
}


/// The platform's window, read where the platform defines it: this crate does not depend on it.
fn platform_window() -> Result<usize, Box<dyn std::error::Error + Send + Sync>> {
    let source = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../remote-shell/src/frames_model.rs"))?;
    let value = source
        .lines()
        .find_map(|line| line.strip_prefix("pub const INPUT_WINDOW: usize = "))
        .ok_or("the window is gone")?;
    Ok(value.trim_end_matches(';').parse()?)
}


fn frame_number(index: usize) -> Vec<u8> {
    let size = PASTED_SIZES.iter().cycle().nth(index).copied().unwrap_or(1);
    vec![u8::try_from(index % BYTE_VALUES).unwrap_or(u8::MAX); size]
}


/// Sends message `index` once the window allows it: fewer than `window` messages without a receipt.
async fn send_paced(stub: &Stub, window: usize, index: usize) -> TestResult {
    until(stub, move |state| index < receipts(state, SESSION) + window).await?;
    send(stub, SESSION, &frame_number(index))
}


/// A second session on the same connection: its receipt proves that the gateway has read everything sent before.
async fn all_read(stub: &Stub, other: &mut ShellInputStream, turn: usize) -> TestResult {
    send(stub, OTHER_SESSION, b"marker")?;
    assert_eq!(next_frame(other).await?, b"marker");
    until(stub, move |state| receipts(state, OTHER_SESSION) == turn).await
}


/// The agent's side stops until the window is closed, then reads all of it, again and again; at last it stops under the worst burst.
#[tokio::test]
async fn a_paste_never_overflows_the_real_subscription() -> TestResult {
    let window = platform_window()?;
    let stub = start_stub(None, |_| {})?;
    let rig = rig(&stub)?;
    let mut inputs = attached_as(&stub, &rig, SESSION).await?;
    let mut other = attached_as(&stub, &rig, OTHER_SESSION).await?;
    let slow = || counts(&rig).shell_slow_consumer;
    let held_back = SHELL_OUTBOUND_CAPACITY + window;
    let mut turn = usize::MIN;
    for first in (0..PASTED_MESSAGES).step_by(held_back) {
        let taken = first + held_back;
        for index in first..taken {
            send_paced(&stub, window, index).await?;
        }
        turn += 1;
        all_read(&stub, &mut other, turn).await?;
        assert_eq!(slow(), 0);
        assert_eq!(receipts(&lock(&stub.hub), SESSION), first + SHELL_OUTBOUND_CAPACITY);
        for index in first..taken {
            assert!(next_frame(&mut inputs).await? == frame_number(index), "message {index}");
        }
        until(&stub, move |state| receipts(state, SESSION) == taken).await?;
    }

    let sent = PASTED_MESSAGES.div_ceil(held_back) * held_back;
    let before_the_burst = sent + SHELL_OUTBOUND_CAPACITY + window - 1;
    for index in sent..before_the_burst {
        send_paced(&stub, window, index).await?;
    }
    let all = before_the_burst + TWO_MESSAGES + 1;
    for index in before_the_burst..all {
        send(&stub, SESSION, &frame_number(index))?;
    }
    all_read(&stub, &mut other, turn + 1).await?;
    assert_eq!(slow(), 0);
    for index in sent..all {
        assert!(next_frame(&mut inputs).await? == frame_number(index), "message {index} of the burst");
    }
    until(&stub, move |state| receipts(state, SESSION) == all).await?;
    assert_eq!(slow(), 0);
    Ok(())
}
