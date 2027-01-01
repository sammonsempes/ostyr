#![cfg(unix)]


mod common;
#[path = "../../siem-ingest/tests/nats_stub/mod.rs"]
mod nats_stub;


use agent_channel::commands::MAX_ENVELOPE_FILE_BYTES;
use agent_channel::model::{Identity, Subscription, MAX_SUBSCRIBE_ENVELOPES};
use agent_command::error::CommandError;
use agent_command::keys::open_keys_engine;
use agent_command::model::{Action, Command, KeyClass, Sequences, NONCE_LENGTH};
use agent_command::sign::{memory_signer, sign_command};
use agent_command::verify::{open_verifier_with, verify_command};
use common::types::TestResult;
use core_audit::log::{append, genesis_log, owner_only};
use core_config::reload::{ReloadContext, ReloadEngine};
use data_encoding::HEXLOWER;
use ed25519_dalek::SigningKey;
use event_gateway::error::GatewayError;
use event_gateway::model::{Gateway, GatewaySettings, RefusalCounts, DEFAULT_MAX_ORDERS_FETCHES};
use event_gateway::orders::{get_from_stream, get_order, order_stream, order_subject, orders_source};
use event_gateway::publish::refusal_counts;
use event_gateway::session::new_gateway;
use event_gateway::settings::{open_settings, settings_state, validate_settings};
use futures_util::StreamExt;
use nats_stub::{kill_connections, lock, start_stub, wait_until, StoredOrder, Stub, DIRECT_GET_SUBJECT};
use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::net::TcpListener;
use std::sync::atomic::Ordering;
use std::sync::{Arc, LazyLock, Mutex};
use tempfile::{tempdir, TempDir};
use tracing::instrument::WithSubscriber;
use tracing::Dispatch;


const GENEROUS_MS: u64 = 20_000;


const SHORT_MS: u64 = 300;


const LONG_BACKOFF_MS: u64 = 600_000;


const TWO: u64 = 2;


const THREE: u64 = 3;


const FOUR: u64 = 4;


const NAME_BYTES: usize = 64;


const SIX: u64 = 6;


const OVER_CAP: u64 = 70;


const KEY_SEED: u8 = 7;


const SEED_LENGTH: usize = 32;


const NOW: u64 = 1_700_000_000;


const LIFETIME: u64 = 60;


const KEY_VALIDITY: u64 = 3600;


const DEFAULT_TEXT: &str = "16";


const MARKER: &str = "MARKER-d41c9e";


static GLOBAL_LOG: LazyLock<Result<(), String>> = LazyLock::new(|| {
    tracing::subscriber::set_global_default(tracing_subscriber::fmt().with_writer(io::sink).finish()).map_err(|error| error.to_string())
});


struct Rig {
    _dir: TempDir,
    gateway: Arc<Gateway>,
}


fn yaml(port: u16, extra: &str) -> String {
    format!("nats_url: \"nats://127.0.0.1:{port}\"\nconnect_timeout_ms: {GENEROUS_MS}\npublish_timeout_ms: {GENEROUS_MS}\n{extra}")
}


fn rig(text: &str) -> Result<Rig, Box<dyn Error + Send + Sync>> {
    LazyLock::force(&GLOBAL_LOG).clone()?;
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


fn identity(tenant: &str, agent: &str) -> Identity {
    Identity {
        tenant: tenant.to_owned(),
        agent_id: agent.to_owned(),
    }
}


fn store(stub: &Stub, subject: &str, sequence: u64, payload: &[u8]) {
    lock(&stub.hub).orders.push(StoredOrder {
        subject: subject.to_owned(),
        sequence,
        payload: payload.to_vec(),
    });
}


fn asked(who: &Identity, wait: bool) -> Subscription {
    Subscription { identity: who.clone(), wait }
}


async fn relayed(rig: &Rig, who: &Identity) -> Vec<Vec<u8>> {
    order_stream(Arc::clone(&rig.gateway), &asked(who, false)).collect().await
}


fn counts(rig: &Rig) -> RefusalCounts {
    refusal_counts(&rig.gateway.refusals)
}


#[tokio::test]
async fn an_agent_receives_its_own_orders_in_order_and_only_those() -> TestResult {
    let stub = start_stub(None, |_| {})?;
    store(&stub, "orders.lab.agent-1", 1, b"one");
    store(&stub, "orders.lab.agent-2", TWO, b"other");
    store(&stub, "orders.lab.agent-1", THREE, b"two");
    store(&stub, "orders.lab.agent-1", FOUR, b"three");
    let rig = rig(&yaml(stub.port, ""))?;
    let captured = Arc::new(Mutex::new(Vec::new()));
    let writer = Capture(Arc::clone(&captured));
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || writer.clone())
        .finish();
    let first = relayed(&rig, &identity("lab", "agent-1"))
        .with_subscriber(Dispatch::new(subscriber))
        .await;
    assert_eq!(first, vec![b"one".to_vec(), b"two".to_vec(), b"three".to_vec()]);
    assert_eq!(counts(&rig).orders_failed, 0);
    let logs = String::from_utf8(captured.lock().map_err(|_| "poisoned")?.clone())?;
    assert!(!logs.contains("orders not relayed"), "{logs}");
    let second = relayed(&rig, &identity("lab", "agent-2")).await;
    assert_eq!(second, vec![b"other".to_vec()]);
    assert!(relayed(&rig, &identity("other", "agent-1")).await.is_empty());
    assert_eq!(counts(&rig).orders_delivered, FOUR);
    wait_until(&stub, |state| !state.requests.is_empty()).map_err(|error| error.to_string())?;
    let requests = lock(&stub.hub).requests.clone();
    assert!(requests.iter().all(|subject| subject == DIRECT_GET_SUBJECT), "{requests:?}");
    assert_eq!(rig.gateway.orders_in_flight.load(Ordering::SeqCst), 0);
    let nothing_published = lock(&stub.hub)
        .published
        .iter()
        .map(|sent| (sent.subject.clone(), sent.headers.clone(), sent.payload.clone()))
        .next();
    assert!(nothing_published.is_none());
    kill_connections(&stub);
    Ok(())
}


#[tokio::test]
async fn the_source_closure_builds_the_same_stream() -> TestResult {
    let stub = start_stub(None, |_| {})?;
    store(&stub, "orders.lab.agent-1", 1, b"one");
    let rig = rig(&yaml(stub.port, ""))?;
    let source = orders_source(Arc::clone(&rig.gateway));
    let collected: Vec<Vec<u8>> = source(asked(&identity("lab", "agent-1"), false)).collect().await;
    assert_eq!(collected, vec![b"one".to_vec()]);
    Ok(())
}


#[tokio::test]
async fn an_identity_the_grammar_refuses_gets_nothing_and_no_request() -> TestResult {
    let stub = start_stub(None, |_| {})?;
    store(&stub, "orders.a.b.agent-1", 1, b"x");
    store(&stub, "orders.*.*", TWO, b"x");
    let rig = rig(&yaml(stub.port, ""))?;
    for (tenant, agent) in [
        ("a.b", "agent-1"),
        ("lab", ""),
        ("lab", "a.b"),
        ("lab", "*"),
        ("*", "*"),
        ("-x", "agent-1"),
    ] {
        assert!(relayed(&rig, &identity(tenant, agent)).await.is_empty(), "{tenant} {agent}");
    }
    assert_eq!(counts(&rig).invalid_identity, SIX);
    assert!(lock(&stub.hub).requests.is_empty());
    Ok(())
}


#[tokio::test]
async fn the_subject_comes_from_the_identity_never_a_wildcard() -> TestResult {
    let stub = start_stub(None, |_| {})?;
    store(&stub, "orders.lab.agent-2", 1, b"not yours");
    let rig = rig(&yaml(stub.port, ""))?;
    assert!(relayed(&rig, &identity("lab", "agent-1")).await.is_empty());
    assert_eq!(order_subject("lab", "agent-1"), "orders.lab.agent-1");
    Ok(())
}


#[test]
fn the_subject_function_matches_command_issue() -> TestResult {
    let tenants = ["lab", "a", "t-1", "tenant_x", &"t".repeat(NAME_BYTES)];
    let agents = ["agent-1", "a", "A_b-9", &"a".repeat(NAME_BYTES)];
    for tenant in tenants {
        for agent in agents {
            assert_eq!(order_subject(tenant, agent), command_issue::order::order_subject(tenant, agent));
        }
    }
    Ok(())
}


#[tokio::test]
async fn at_most_the_subscribe_cap_of_gets_is_made() -> TestResult {
    let stub = start_stub(None, |_| {})?;
    (1..=OVER_CAP).for_each(|sequence| store(&stub, "orders.lab.agent-1", sequence, b"x"));
    let rig = rig(&yaml(stub.port, ""))?;
    assert_eq!(relayed(&rig, &identity("lab", "agent-1")).await.len(), MAX_SUBSCRIBE_ENVELOPES);
    let gets = lock(&stub.hub).requests.len();
    assert_eq!(gets, MAX_SUBSCRIBE_ENVELOPES);
    Ok(())
}


#[tokio::test]
async fn an_oversized_payload_is_skipped_and_the_next_one_delivered() -> TestResult {
    let stub = start_stub(None, |_| {})?;
    let big = vec![b'a'; usize::try_from(MAX_ENVELOPE_FILE_BYTES)? + 1];
    let exact = vec![b'b'; usize::try_from(MAX_ENVELOPE_FILE_BYTES)?];
    store(&stub, "orders.lab.agent-1", 1, &big);
    store(&stub, "orders.lab.agent-1", TWO, &exact);
    store(&stub, "orders.lab.agent-1", THREE, b"small");
    let rig = rig(&yaml(stub.port, ""))?;
    assert_eq!(relayed(&rig, &identity("lab", "agent-1")).await, vec![exact, b"small".to_vec()]);
    let seen = counts(&rig);
    assert_eq!((seen.orders_oversized, seen.orders_delivered), (1, TWO));
    Ok(())
}


#[tokio::test]
async fn oversized_replies_use_up_the_gets() -> TestResult {
    let stub = start_stub(None, |_| {})?;
    let big = vec![b'a'; usize::try_from(MAX_ENVELOPE_FILE_BYTES)? + 1];
    (1..=MAX_SUBSCRIBE_ENVELOPES as u64).for_each(|sequence| store(&stub, "orders.lab.agent-1", sequence, &big));
    store(&stub, "orders.lab.agent-1", MAX_SUBSCRIBE_ENVELOPES as u64 + 1, b"late");
    let rig = rig(&yaml(stub.port, ""))?;
    assert!(relayed(&rig, &identity("lab", "agent-1")).await.is_empty());
    assert_eq!(counts(&rig).orders_oversized, MAX_SUBSCRIBE_ENVELOPES as u64);
    Ok(())
}


#[tokio::test]
async fn nothing_is_removed_and_a_second_subscribe_relays_it_again() -> TestResult {
    let stub = start_stub(None, |_| {})?;
    store(&stub, "orders.lab.agent-1", 1, b"one");
    let rig = rig(&yaml(stub.port, ""))?;
    let who = identity("lab", "agent-1");
    assert_eq!(relayed(&rig, &who).await.len(), 1);
    assert_eq!(relayed(&rig, &who).await.len(), 1);
    assert_eq!(lock(&stub.hub).orders.len(), 1);
    Ok(())
}


#[tokio::test]
async fn a_busy_cap_ends_the_stream_and_counts_busy() -> TestResult {
    let stub = start_stub(None, |_| {})?;
    store(&stub, "orders.lab.agent-1", 1, b"one");
    let rig = rig(&yaml(stub.port, "max_orders_fetches: 1\n"))?;
    rig.gateway.orders_in_flight.fetch_add(1, Ordering::SeqCst);
    assert!(relayed(&rig, &identity("lab", "agent-1")).await.is_empty());
    let seen = counts(&rig);
    assert_eq!((seen.orders_busy, seen.orders_failed), (1, 0));
    assert!(lock(&stub.hub).requests.is_empty());
    rig.gateway.orders_in_flight.fetch_sub(1, Ordering::SeqCst);
    assert_eq!(relayed(&rig, &identity("lab", "agent-1")).await.len(), 1);
    Ok(())
}


#[tokio::test]
async fn a_slow_reader_holds_no_slot() -> TestResult {
    let stub = start_stub(None, |_| {})?;
    store(&stub, "orders.lab.agent-1", 1, b"one");
    store(&stub, "orders.lab.agent-1", TWO, b"two");
    store(&stub, "orders.lab.agent-2", THREE, b"other");
    let rig = rig(&yaml(stub.port, "max_orders_fetches: 1\n"))?;
    let mut slow = order_stream(Arc::clone(&rig.gateway), &asked(&identity("lab", "agent-1"), false));
    assert_eq!(slow.next().await, Some(b"one".to_vec()));
    assert_eq!(rig.gateway.orders_in_flight.load(Ordering::SeqCst), 0);
    assert_eq!(relayed(&rig, &identity("lab", "agent-2")).await, vec![b"other".to_vec()]);
    assert_eq!(slow.next().await, Some(b"two".to_vec()));
    assert_eq!(counts(&rig).orders_busy, 0);
    Ok(())
}


#[tokio::test]
async fn a_backing_off_session_gives_an_empty_stream_and_counts() -> TestResult {
    let held = TcpListener::bind("127.0.0.1:0")?;
    let port = held.local_addr()?.port();
    let rig = rig(&yaml(
        port,
        &format!("backoff_initial_ms: {LONG_BACKOFF_MS}\nbackoff_max_ms: {LONG_BACKOFF_MS}\n"),
    ))?;
    let who = identity("lab", "agent-1");
    assert!(relayed(&rig, &who).await.is_empty());
    assert_eq!(counts(&rig).orders_failed, 1);
    assert!(relayed(&rig, &who).await.is_empty());
    let seen = counts(&rig);
    assert_eq!((seen.orders_backing_off, seen.orders_failed), (1, 1));
    drop(held);
    Ok(())
}


#[tokio::test]
async fn a_failed_reply_never_reaches_an_error_a_source_or_the_log() -> TestResult {
    let stub = start_stub(None, |state| state.direct_status = Some(format!("503 {MARKER}")))?;
    store(&stub, "orders.lab.agent-1", 1, b"one");
    let rig = rig(&yaml(stub.port, ""))?;
    let captured = Arc::new(Mutex::new(Vec::new()));
    let writer = Capture(Arc::clone(&captured));
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || writer.clone())
        .finish();
    let who = identity("lab", "agent-1");
    let collected = relayed(&rig, &who).with_subscriber(Dispatch::new(subscriber)).await;
    assert!(collected.is_empty());
    assert_eq!(counts(&rig).orders_failed, 1);
    let error = get_order(&rig.gateway, "orders.lab.agent-1", 1).await.err().ok_or("expected an error")?;
    assert!(matches!(error, GatewayError::OrdersFailed));
    let shown = format!("{error} {error:?} {:?}", Error::source(&error).map(ToString::to_string));
    assert!(!shown.contains(MARKER), "{shown}");
    let logs = String::from_utf8(captured.lock().map_err(|_| "poisoned")?.clone())?;
    assert!(logs.contains("orders not relayed"), "{logs}");
    assert!(!logs.contains(MARKER), "{logs}");
    Ok(())
}


#[tokio::test]
async fn a_reply_for_another_subject_or_an_older_sequence_ends_the_stream() -> TestResult {
    let stub = start_stub(None, |state| state.direct_subject_header = Some("orders.lab.agent-2".to_owned()))?;
    store(&stub, "orders.lab.agent-1", 1, b"one");
    let rig = rig(&yaml(stub.port, ""))?;
    assert!(relayed(&rig, &identity("lab", "agent-1")).await.is_empty());
    assert_eq!(counts(&rig).orders_failed, 1);
    let older = start_stub(None, |state| state.direct_sequence_header = Some(1))?;
    store(&older, "orders.lab.agent-1", 1, b"one");
    store(&older, "orders.lab.agent-1", TWO, b"two");
    let second = rig_for(&older)?;
    assert_eq!(relayed(&second, &identity("lab", "agent-1")).await, vec![b"one".to_vec()]);
    assert_eq!(counts(&second).orders_failed, 1);
    Ok(())
}


fn rig_for(stub: &Stub) -> Result<Rig, Box<dyn Error + Send + Sync>> {
    rig(&yaml(stub.port, ""))
}


#[tokio::test]
async fn a_sequence_that_cannot_advance_ends_the_stream_as_failed() -> TestResult {
    let stub = start_stub(None, |state| state.direct_sequence_header = Some(u64::MAX))?;
    store(&stub, "orders.lab.agent-1", 1, b"one");
    let rig = rig_for(&stub)?;
    assert!(relayed(&rig, &identity("lab", "agent-1")).await.is_empty());
    let seen = counts(&rig);
    assert_eq!((seen.orders_failed, seen.orders_delivered), (1, 0));
    Ok(())
}


#[tokio::test]
async fn a_server_that_never_answers_a_get_ends_the_stream_at_the_deadline() -> TestResult {
    let stub = start_stub(None, |state| state.silent_direct = true)?;
    store(&stub, "orders.lab.agent-1", 1, b"one");
    let rig = rig(&format!(
        "nats_url: \"nats://127.0.0.1:{}\"\nconnect_timeout_ms: {GENEROUS_MS}\npublish_timeout_ms: {SHORT_MS}\n",
        stub.port
    ))?;
    assert!(relayed(&rig, &identity("lab", "agent-1")).await.is_empty());
    assert_eq!(counts(&rig).orders_failed, 1);
    Ok(())
}


#[tokio::test]
async fn a_closed_connection_mid_walk_ends_the_stream_with_what_was_relayed() -> TestResult {
    let stub = start_stub(None, |_| {})?;
    store(&stub, "orders.lab.agent-1", 1, b"one");
    store(&stub, "orders.lab.agent-1", TWO, b"two");
    let rig = rig(&format!(
        "nats_url: \"nats://127.0.0.1:{}\"\nconnect_timeout_ms: {GENEROUS_MS}\npublish_timeout_ms: {SHORT_MS}\n",
        stub.port
    ))?;
    let mut walk = order_stream(Arc::clone(&rig.gateway), &asked(&identity("lab", "agent-1"), false));
    assert_eq!(walk.next().await, Some(b"one".to_vec()));
    lock(&stub.hub).silent_direct = true;
    assert_eq!(walk.next().await, None);
    assert_eq!(counts(&rig).orders_failed, 1);
    Ok(())
}


#[test]
fn the_fetch_cap_is_bounded_and_reaches_the_reload_state() -> TestResult {
    assert_eq!(GatewaySettings::default().max_orders_fetches, DEFAULT_MAX_ORDERS_FETCHES);
    let zero = GatewaySettings {
        max_orders_fetches: 0,
        ..GatewaySettings::default()
    };
    assert!(validate_settings(&zero).is_err());
    let huge = GatewaySettings {
        max_orders_fetches: usize::MAX,
        ..GatewaySettings::default()
    };
    assert!(validate_settings(&huge).is_err());
    assert!(validate_settings(&GatewaySettings::default()).is_ok());
    assert_eq!(
        settings_state(&GatewaySettings::default()).get("max_orders_fetches").map(String::as_str),
        Some(DEFAULT_TEXT)
    );
    Ok(())
}


#[derive(Clone)]
struct Capture(Arc<Mutex<Vec<u8>>>);


impl Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().map_err(|_| io::Error::other("poisoned"))?.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


fn signed_for(agent: &str) -> Result<Vec<u8>, Box<dyn Error + Send + Sync>> {
    let command = Command {
        key_id: "routine-1".to_owned(),
        key_class: KeyClass::Routine,
        agent_id: agent.to_owned(),
        tenant: "lab".to_owned(),
        issued_at: NOW,
        expires_at: NOW + LIFETIME,
        sequence: 1,
        nonce: [1; NONCE_LENGTH],
        action: Action::Ping,
    };
    let key = SigningKey::from_bytes(&[KEY_SEED; SEED_LENGTH]);
    Ok(sign_command(&command, "routine-1", &memory_signer(key))?)
}


fn verifier_for(dir: &TempDir, agent: &str) -> Result<agent_command::model::Verifier, Box<dyn Error + Send + Sync>> {
    let key = SigningKey::from_bytes(&[KEY_SEED; SEED_LENGTH]);
    let path = dir.path().join("keys.yaml");
    let text = format!(
        "keys:\n  - id: routine-1\n    class: routine\n    public_key: {}\n    not_before: {}\n    not_after: {}\n    revoked: false\n",
        HEXLOWER.encode(&key.verifying_key().to_bytes()),
        NOW - LIFETIME,
        NOW + KEY_VALIDITY
    );
    owner_only(OpenOptions::new().write(true).create(true).truncate(true))
        .open(&path)?
        .write_all(text.as_bytes())?;
    let log = genesis_log(io::sink());
    let engine: Arc<ReloadEngine<_>> = Arc::new(open_keys_engine(
        path,
        Box::new(move |entry| append(&log, entry)),
        ReloadContext {
            actor_id: "agent-command".to_owned(),
            tenant: "lab".to_owned(),
            module: "agent-command".to_owned(),
            target: "keys.yaml".to_owned(),
            origin: "keys-reload".to_owned(),
        },
    )?);
    Ok(open_verifier_with(
        agent,
        "lab",
        engine,
        (
            Sequences {
                routine: 0,
                sensitive: 0,
                floor: 0,
            },
            false,
        ),
        &Arc::default(),
        0,
        Box::new(|_sequences| Ok(())),
    ))
}


#[tokio::test]
async fn the_agent_refuses_an_order_relayed_onto_another_identity_and_accepts_its_own() -> TestResult {
    let stub = start_stub(None, |_| {})?;
    store(&stub, "orders.lab.agent-1", 1, &signed_for("agent-2")?);
    store(&stub, "orders.lab.agent-2", TWO, &signed_for("agent-2")?);
    let rig = rig_for(&stub)?;
    let keys = tempdir()?;
    let agent_one = verifier_for(&keys, "agent-1")?;
    let misplaced = relayed(&rig, &identity("lab", "agent-1")).await;
    let envelope = misplaced.first().ok_or("nothing relayed")?;
    assert!(matches!(verify_command(&agent_one, envelope, NOW), Err(CommandError::WrongAgent)));
    let agent_two = verifier_for(&keys, "agent-2")?;
    let own = relayed(&rig, &identity("lab", "agent-2")).await;
    let accepted = verify_command(&agent_two, own.first().ok_or("nothing relayed")?, NOW)?;
    assert_eq!(accepted.agent_id, "agent-2");
    let mut tampered = own.first().ok_or("nothing relayed")?.clone();
    let last = tampered.last_mut().ok_or("empty")?;
    *last ^= 1;
    let fresh = verifier_for(&keys, "agent-2")?;
    assert!(verify_command(&fresh, &tampered, NOW).is_err());
    Ok(())
}


#[tokio::test]
async fn an_unusable_stream_name_is_a_failed_read() -> TestResult {
    let stub = start_stub(None, |_| {})?;
    let rig = rig_for(&stub)?;
    let error = get_from_stream(&rig.gateway, "", "orders.lab.agent-1", 1)
        .await
        .err()
        .ok_or("expected an error")?;
    assert!(matches!(error, GatewayError::OrdersFailed));
    assert_eq!(rig.gateway.orders_in_flight.load(Ordering::SeqCst), 0);
    Ok(())
}
