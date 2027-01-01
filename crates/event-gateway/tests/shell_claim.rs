#![cfg(unix)]


mod common;
#[path = "../../siem-ingest/tests/nats_stub/mod.rs"]
mod nats_stub;


use agent_channel::model::{Identity, RelayError, SHELL_CLAIM_RELAY_SECONDS, SHELL_CLAIM_SECONDS};
use agent_channel::shell_gate::gate_add;
use agent_command::shell_claim::MAX_SHELL_REPLY_BYTES;
use common::types::TestResult;
use core_audit::log::{append, genesis_log};
use core_config::reload::ReloadContext;
use event_gateway::error::GatewayError;
use event_gateway::model::{Gateway, RefusalCounts, DEFAULT_PUBLISH_TIMEOUT_MS};
use event_gateway::publish::refusal_counts;
use event_gateway::session::new_gateway;
use event_gateway::settings::open_settings;
use event_gateway::shell_claim::{
    mounted_shell_claim, relay_shell_claim, relay_shell_claim_within, shell_claim_subject, MAX_SHELL_CLAIMS_RELAYED_IN_FLIGHT, SHELL_CLAIM_REQUEST_MS,
};
use nats_stub::{kill_connections, lock, start_stub, wait_until, Stub};
use std::error::Error;
use std::fs;
use std::io::{self, Write};
use std::sync::atomic::Ordering;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;
use tempfile::{tempdir, TempDir};
use tokio::time::Instant;
use tracing::instrument::WithSubscriber;
use tracing::Dispatch;


const GENEROUS_MS: u64 = 20_000;


const SHORT_MS: u64 = 300;


const ONE_SECOND: Duration = Duration::from_secs(1);


const MARKER: &str = "MARKER-7c2e91";


static GLOBAL_LOG: LazyLock<Result<(), String>> = LazyLock::new(|| {
    tracing::subscriber::set_global_default(tracing_subscriber::fmt().with_writer(io::sink).finish()).map_err(|error| error.to_string())
});


struct Rig {
    _dir: TempDir,
    gateway: Arc<Gateway>,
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


fn engine_in(
    dir: &TempDir,
    port: u16,
    connect_ms: u64,
) -> Result<Arc<core_config::reload::ReloadEngine<event_gateway::model::GatewaySettings>>, Box<dyn Error + Send + Sync>> {
    LazyLock::force(&GLOBAL_LOG).clone()?;
    let path = dir.path().join("gateway.yaml");
    fs::write(
        &path,
        format!("nats_url: \"nats://127.0.0.1:{port}\"\nconnect_timeout_ms: {connect_ms}\npublish_timeout_ms: {GENEROUS_MS}\n"),
    )?;
    let log = genesis_log(io::sink());
    Ok(Arc::new(open_settings(
        path.clone(),
        Box::new(move |entry| append(&log, entry)),
        ReloadContext {
            actor_id: "test".to_owned(),
            tenant: core_audit::tenant::PLATFORM_TENANT.to_owned(),
            module: "event-gateway".to_owned(),
            target: path.display().to_string(),
            origin: "test".to_owned(),
        },
    )?))
}


fn granted(gateway: Gateway) -> Result<Arc<Gateway>, Box<dyn Error + Send + Sync>> {
    for agent in GRANTED {
        gate_add(&gateway.shell_gate, "lab", agent, "session-1", FAR_DEADLINE, SESSION_SECONDS)?;
    }
    Ok(Arc::new(gateway))
}


fn rig(port: u16) -> Result<Rig, Box<dyn Error + Send + Sync>> {
    rig_connecting(port, GENEROUS_MS)
}


fn rig_connecting(port: u16, connect_ms: u64) -> Result<Rig, Box<dyn Error + Send + Sync>> {
    let dir = tempdir()?;
    let engine = engine_in(&dir, port, connect_ms)?;
    Ok(Rig {
        _dir: dir,
        gateway: granted(new_gateway(engine))?,
    })
}


fn capped_rig(port: u16, cap: usize) -> Result<Rig, Box<dyn Error + Send + Sync>> {
    let connect_ms = GENEROUS_MS;
    let dir = tempdir()?;
    let engine = engine_in(&dir, port, connect_ms)?;
    Ok(Rig {
        _dir: dir,
        gateway: granted(Gateway {
            shell_claim_cap: cap,
            ..new_gateway(engine)
        })?,
    })
}


fn identity(tenant: &str, agent: &str) -> Identity {
    Identity {
        tenant: tenant.to_owned(),
        agent_id: agent.to_owned(),
    }
}


fn counts(rig: &Rig) -> RefusalCounts {
    refusal_counts(&rig.gateway.refusals)
}


fn claims_of(stub: &Stub) -> Vec<(String, Vec<u8>)> {
    lock(&stub.hub).claims.clone()
}


fn published_of(stub: &Stub) -> Vec<(String, String, Vec<u8>)> {
    lock(&stub.hub)
        .published
        .iter()
        .map(|sent| (sent.subject.clone(), sent.headers.clone(), sent.payload.clone()))
        .collect()
}


fn answering(stub: &Stub, reply: &[u8]) {
    let mut state = lock(&stub.hub);
    state.claim_reply = reply.to_vec();
    state.claim_silent = false;
    state.claim_status = None;
}


async fn warmed(rig: &Rig, stub: &Stub) -> TestResult {
    answering(stub, b"warm");
    relay_shell_claim(&rig.gateway, &identity("lab", "warm"), b"warm".to_vec()).await?;
    Ok(())
}


const FILL_PERIOD: usize = 251;


const FIVE: u64 = 5;


const TINY_PAYLOAD: usize = 4;


const TWO: usize = 2;


const TWO_RELAYED: u64 = 2;


const MS_PER_SECOND: u64 = 1_000;


const EIGHT_SECONDS_MS: u64 = 8_000;


const NINE: u64 = 9;


const TEN: u64 = 10;


const SIXTEEN: usize = 16;


const ONE_MEGABYTE: usize = 1_000_000;


const SIXTY_FOUR: usize = 64;


const FAR_DEADLINE: u64 = u64::MAX / 2;


const SESSION_SECONDS: u64 = 60;


const GRANTED: [&str; 4] = ["agent-1", "agent-2", "warm", "agent-3"];


#[test]
fn the_three_deadlines_are_ordered_eight_nine_ten() -> TestResult {
    let deadlines = [
        DEFAULT_PUBLISH_TIMEOUT_MS,
        SHELL_CLAIM_REQUEST_MS,
        SHELL_CLAIM_RELAY_SECONDS * MS_PER_SECOND,
        SHELL_CLAIM_SECONDS * MS_PER_SECOND,
    ];
    assert_eq!(
        deadlines,
        [FIVE * MS_PER_SECOND, EIGHT_SECONDS_MS, NINE * MS_PER_SECOND, TEN * MS_PER_SECOND]
    );
    assert!(deadlines.is_sorted_by(|left, right| left < right));
    assert_eq!(MAX_SHELL_CLAIMS_RELAYED_IN_FLIGHT, SIXTEEN);
    Ok(())
}


#[test]
fn the_subject_is_built_from_the_identity_with_the_order_grammar() -> TestResult {
    assert_eq!(shell_claim_subject(&identity("lab", "agent-1"))?, "shell.claim.lab.agent-1");
    let refused = [
        identity("a.b", "agent"),
        identity("lab", "a.b"),
        identity("*", "agent"),
        identity("lab", "*"),
        identity(">", "agent"),
        identity("lab", ">"),
        identity("", "agent"),
        identity("lab", ""),
        identity("la b", "agent"),
        identity("lab", "ag\nent"),
        identity("-lab", "agent"),
    ];
    for who in &refused {
        assert!(matches!(shell_claim_subject(who), Err(GatewayError::Identity)), "{who:?}");
    }
    Ok(())
}


#[tokio::test]
async fn a_claim_is_one_request_on_the_identity_subject_with_the_bytes_and_the_reply_untouched() -> TestResult {
    let stub = start_stub(None, |_| {})?;
    let reply: Vec<u8> = (0..MAX_SHELL_REPLY_BYTES)
        .map(|index| u8::try_from(index % FILL_PERIOD).unwrap_or(0))
        .collect();
    answering(&stub, &reply);
    let rig = rig(stub.port)?;
    let claim = b"shell.claim.victim.agent\0\xff\r\n".to_vec();
    let answered = relay_shell_claim(&rig.gateway, &identity("lab", "agent-1"), claim.clone()).await?;
    assert_eq!(answered, reply);
    assert_eq!(claims_of(&stub), vec![("shell.claim.lab.agent-1".to_owned(), claim)]);
    assert!(published_of(&stub).is_empty());
    assert_eq!(counts(&rig).shell_claim_relayed, 1);
    assert!(lock(&stub.hub).subscribed.iter().all(|subject| !subject.starts_with("shell.claim")));
    assert_eq!(rig.gateway.shell_claim_in_flight.load(Ordering::SeqCst), 0);
    kill_connections(&stub);
    Ok(())
}


#[tokio::test]
async fn a_refused_identity_is_counted_and_nothing_is_sent_or_connected() -> TestResult {
    let stub = start_stub(None, |_| {})?;
    let rig = rig(stub.port)?;
    for who in [
        identity("a.b", "x"),
        identity("lab", "*"),
        identity("lab", ">"),
        identity("", "x"),
        identity("lab", ""),
    ] {
        let outcome = relay_shell_claim(&rig.gateway, &who, b"claim".to_vec()).await;
        assert!(matches!(outcome, Err(GatewayError::ShellClaimUnavailable)), "{who:?}");
    }
    assert_eq!(counts(&rig).shell_claim_bad_identity, FIVE);
    assert_eq!(counts(&rig).shell_claim_relayed, 0);
    assert!(claims_of(&stub).is_empty());
    assert!(lock(&stub.hub).connects.is_empty());
    Ok(())
}


#[tokio::test]
async fn no_responder_is_unavailable_and_counted() -> TestResult {
    let stub = start_stub(None, |state| state.claim_status = Some("503".to_owned()))?;
    let rig = rig(stub.port)?;
    let outcome = relay_shell_claim(&rig.gateway, &identity("lab", "agent-1"), b"claim".to_vec()).await;
    assert!(matches!(outcome, Err(GatewayError::ShellClaimUnavailable)));
    assert_eq!((counts(&rig).shell_claim_no_responder, counts(&rig).shell_claim_failed), (1, 0));
    assert_eq!(claims_of(&stub).len(), 1);
    assert_eq!(rig.gateway.shell_claim_in_flight.load(Ordering::SeqCst), 0);
    Ok(())
}


#[tokio::test]
async fn nats_error_text_and_an_oversized_reply_never_reach_the_error() -> TestResult {
    let stub = start_stub(None, |state| state.claim_status = Some(format!("500 {MARKER}")))?;
    let rig = rig(stub.port)?;
    let failed = relay_shell_claim(&rig.gateway, &identity("lab", "agent-1"), b"claim".to_vec()).await;
    let text = format!("{failed:?}");
    assert!(matches!(failed, Err(GatewayError::ShellClaimUnavailable)));
    assert!(!text.contains(MARKER), "{text}");
    assert_eq!(counts(&rig).shell_claim_failed, 1);
    let mut oversized = MARKER.as_bytes().to_vec();
    oversized.resize(MAX_SHELL_REPLY_BYTES + 1, b'x');
    answering(&stub, &oversized);
    let refused = relay_shell_claim(&rig.gateway, &identity("lab", "agent-1"), b"claim".to_vec()).await;
    let refused_text = format!("{refused:?} {}", refused.as_ref().err().map_or_else(String::new, ToString::to_string));
    assert!(matches!(refused, Err(GatewayError::ShellClaimUnavailable)));
    assert!(!refused_text.contains(MARKER), "{refused_text}");
    assert_eq!((counts(&rig).shell_claim_reply_oversized, counts(&rig).shell_claim_relayed), (1, 0));
    assert!(std::error::Error::source(&GatewayError::ShellClaimUnavailable).is_none());
    Ok(())
}


#[tokio::test]
async fn a_request_the_client_refuses_is_a_failure_and_sends_nothing() -> TestResult {
    let stub = start_stub(None, |state| state.max_payload = TINY_PAYLOAD)?;
    let rig = rig(stub.port)?;
    let outcome = relay_shell_claim(&rig.gateway, &identity("lab", "agent-1"), b"a claim above the tiny payload".to_vec()).await;
    assert!(matches!(outcome, Err(GatewayError::ShellClaimUnavailable)));
    assert_eq!((counts(&rig).shell_claim_failed, counts(&rig).shell_claim_no_responder), (1, 0));
    assert!(claims_of(&stub).is_empty());
    assert_eq!(rig.gateway.shell_claim_in_flight.load(Ordering::SeqCst), 0);
    Ok(())
}


#[tokio::test]
async fn an_unreachable_nats_is_unavailable_and_counted() -> TestResult {
    let dead = std::net::TcpListener::bind("127.0.0.1:0")?;
    let rig = rig_connecting(dead.local_addr()?.port(), SHORT_MS)?;
    let outcome = relay_shell_claim_within(
        &rig.gateway,
        &identity("lab", "agent-1"),
        b"claim".to_vec(),
        Duration::from_secs(GENEROUS_MS),
    )
    .await;
    assert!(matches!(outcome, Err(GatewayError::ShellClaimUnavailable)));
    assert_eq!(counts(&rig).shell_claim_failed, 1);
    Ok(())
}


#[tokio::test]
async fn a_responder_that_never_answers_is_unavailable_at_eight_seconds_with_no_retry() -> TestResult {
    let stub = start_stub(None, |_| {})?;
    let rig = rig(stub.port)?;
    warmed(&rig, &stub).await?;
    lock(&stub.hub).claim_silent = true;
    tokio::time::pause();
    let started = Instant::now();
    let outcome = relay_shell_claim(&rig.gateway, &identity("lab", "agent-1"), b"claim".to_vec()).await;
    let waited = started.elapsed();
    tokio::time::resume();
    assert!(matches!(outcome, Err(GatewayError::ShellClaimUnavailable)));
    assert!(
        waited >= Duration::from_millis(SHELL_CLAIM_REQUEST_MS) && waited < Duration::from_secs(SHELL_CLAIM_RELAY_SECONDS),
        "{waited:?}"
    );
    assert_eq!(counts(&rig).shell_claim_timeout, 1);
    wait_until(&stub, |state| state.claims.len() > 1).map_err(|error| error.to_string())?;
    tokio::time::sleep(Duration::from_millis(SHORT_MS)).await;
    assert_eq!(claims_of(&stub).len(), TWO);
    assert_eq!(rig.gateway.shell_claim_in_flight.load(Ordering::SeqCst), 0);
    Ok(())
}


#[tokio::test]
async fn a_second_claim_over_the_cap_is_counted_and_sends_nothing_then_is_served_after_the_release() -> TestResult {
    let stub = start_stub(None, |_| {})?;
    let rig = capped_rig(stub.port, 1)?;
    warmed(&rig, &stub).await?;
    lock(&stub.hub).claim_silent = true;
    tokio::time::pause();
    let holder = identity("lab", "agent-1");
    let latecomer = identity("lab", "agent-2");
    let held = relay_shell_claim(&rig.gateway, &holder, b"first".to_vec());
    let over = async {
        tokio::time::sleep(ONE_SECOND).await;
        relay_shell_claim(&rig.gateway, &latecomer, b"second".to_vec()).await
    };
    let (first, second) = tokio::join!(held, over);
    tokio::time::resume();
    assert!(matches!(first, Err(GatewayError::ShellClaimUnavailable)));
    assert!(matches!(second, Err(GatewayError::ShellClaimUnavailable)));
    assert_eq!((counts(&rig).shell_claim_over_cap, counts(&rig).shell_claim_timeout), (1, 1));
    wait_until(&stub, |state| !state.claims.is_empty() && state.claims.len() > 1).map_err(|error| error.to_string())?;
    let sent: Vec<Vec<u8>> = claims_of(&stub).into_iter().map(|(_subject, payload)| payload).collect();
    assert_eq!(sent, vec![b"warm".to_vec(), b"first".to_vec()]);
    answering(&stub, b"served");
    let third = relay_shell_claim(&rig.gateway, &identity("lab", "agent-2"), b"third".to_vec()).await?;
    assert_eq!(third, b"served".to_vec());
    assert_eq!(counts(&rig).shell_claim_relayed, TWO_RELAYED);
    Ok(())
}


#[tokio::test]
async fn the_claim_and_the_reply_are_never_logged() -> TestResult {
    let stub = start_stub(None, |_| {})?;
    answering(&stub, format!("reply-{MARKER}").as_bytes());
    let rig = rig(stub.port)?;
    let captured = Arc::new(Mutex::new(Vec::new()));
    let writer = Capture(Arc::clone(&captured));
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || writer.clone())
        .finish();
    let claim = format!("claim-{MARKER}").into_bytes();
    let relayed = relay_shell_claim(&rig.gateway, &identity("lab", "agent-1"), claim.clone())
        .with_subscriber(Dispatch::new(subscriber))
        .await?;
    assert_eq!(relayed, format!("reply-{MARKER}").into_bytes());
    let refused = relay_shell_claim(&rig.gateway, &identity("a.b", "x"), claim).await;
    assert!(refused.is_err());
    let logs = String::from_utf8(captured.lock().map_err(|_| "poisoned")?.clone())?;
    assert!(!logs.contains(MARKER), "{logs}");
    Ok(())
}


#[tokio::test]
async fn the_mounted_state_pins_the_cap_and_relays_through_nats() -> TestResult {
    let stub = start_stub(None, |_| {})?;
    answering(&stub, b"mounted reply");
    let rig = rig(stub.port)?;
    let state = mounted_shell_claim(&rig.gateway);
    assert_eq!(state.max_concurrent, MAX_SHELL_CLAIMS_RELAYED_IN_FLIGHT);
    assert!(state.running.lock().map_err(|_| "poisoned")?.is_empty());
    let reply = (state.relay)(identity("lab", "agent-1"), b"claim".to_vec()).await?;
    assert_eq!(reply, b"mounted reply".to_vec());
    let refused = (state.relay)(identity("a.b", "agent-1"), b"claim".to_vec()).await;
    assert_eq!(refused, Err(RelayError::Failed));
    assert_eq!(claims_of(&stub), vec![("shell.claim.lab.agent-1".to_owned(), b"claim".to_vec())]);
    Ok(())
}


#[tokio::test]
async fn an_identity_without_a_live_gate_entry_is_refused_counted_and_sends_nothing() -> TestResult {
    let stub = start_stub(None, |_| {})?;
    let rig = rig(stub.port)?;
    let outcome = relay_shell_claim(&rig.gateway, &identity("lab", "no-entry"), b"claim".to_vec()).await;
    assert!(matches!(outcome, Err(GatewayError::ShellClaimUnavailable)));
    let other_tenant = relay_shell_claim(&rig.gateway, &identity("other", "agent-1"), b"claim".to_vec()).await;
    assert!(matches!(other_tenant, Err(GatewayError::ShellClaimUnavailable)));
    assert_eq!((counts(&rig).shell_claim_no_gate, counts(&rig).shell_claim_relayed), (TWO_RELAYED, 0));
    assert!(claims_of(&stub).is_empty());
    assert!(lock(&stub.hub).connects.is_empty());
    assert_eq!(rig.gateway.shell_claim_in_flight.load(Ordering::SeqCst), 0);
    Ok(())
}


#[tokio::test]
async fn an_expired_gate_entry_no_longer_admits_a_claim() -> TestResult {
    let stub = start_stub(None, |_| {})?;
    let rig = rig(stub.port)?;
    gate_add(&rig.gateway.shell_gate, "lab", "late", "session-9", 1, SESSION_SECONDS)?;
    let outcome = relay_shell_claim(&rig.gateway, &identity("lab", "late"), b"claim".to_vec()).await;
    assert!(matches!(outcome, Err(GatewayError::ShellClaimUnavailable)));
    assert_eq!(counts(&rig).shell_claim_no_gate, 1);
    assert!(claims_of(&stub).is_empty());
    Ok(())
}


#[tokio::test]
async fn a_claim_naming_another_agent_still_goes_to_the_identity_subject_only() -> TestResult {
    let stub = start_stub(None, |_| {})?;
    answering(&stub, b"ok");
    let rig = rig(stub.port)?;
    let claim = b"shell.claim.lab.agent-2 > * victim".to_vec();
    relay_shell_claim(&rig.gateway, &identity("lab", "agent-1"), claim.clone()).await?;
    assert_eq!(claims_of(&stub), vec![("shell.claim.lab.agent-1".to_owned(), claim)]);
    Ok(())
}


#[tokio::test]
async fn a_one_megabyte_reply_is_refused() -> TestResult {
    let stub = start_stub(None, |_| {})?;
    answering(&stub, &vec![b'x'; ONE_MEGABYTE]);
    let rig = rig(stub.port)?;
    let outcome = relay_shell_claim(&rig.gateway, &identity("lab", "agent-1"), b"claim".to_vec()).await;
    assert!(matches!(outcome, Err(GatewayError::ShellClaimUnavailable)));
    assert_eq!(counts(&rig).shell_claim_reply_oversized, 1);
    Ok(())
}


#[tokio::test]
async fn sixty_four_concurrent_claims_never_exceed_the_cap_and_the_rest_send_nothing() -> TestResult {
    let stub = start_stub(None, |_| {})?;
    let rig = capped_rig(stub.port, 1)?;
    warmed(&rig, &stub).await?;
    lock(&stub.hub).claim_silent = true;
    tokio::time::pause();
    let who = identity("lab", "agent-1");
    let attempts: Vec<_> = (0..SIXTY_FOUR)
        .map(|_| relay_shell_claim(&rig.gateway, &who, b"claim".to_vec()))
        .collect();
    let outcomes = futures_util::future::join_all(attempts).await;
    tokio::time::resume();
    assert!(outcomes.iter().all(Result::is_err));
    assert_eq!(counts(&rig).shell_claim_over_cap, SIXTY_FOUR as u64 - 1);
    Ok(())
}
