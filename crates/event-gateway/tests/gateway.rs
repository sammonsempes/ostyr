mod common;
#[path = "../../siem-ingest/tests/nats_stub/mod.rs"]
mod nats_stub;
#[path = "common/private.rs"]
mod private;


use agent_channel::model::Identity;
use agent_channel::proto::EventBatch;
use common::types::TestResult;
use core_audit::error::AuditError;
use core_audit::log::{append, genesis_log};
use core_audit::model::NewEntry;
use core_config::reload::{reload, ReloadContext, ReloadEngine, ReloadOutcome};
use event_gateway::error::{encode_failed, GatewayError};
use event_gateway::model::{Gateway, GatewaySettings};
use event_gateway::model::{Planned, RefusalCounts, Refusals, SUMMARY_INTERVAL_MS};
use event_gateway::publish::{
    admit, check_identity, count_refusal, events_of, forced_payload, gateway_sink, log_event_refusals, log_published, log_summary, message_id,
    outgoing_events, publish_batch, refusal_counts, spawn_summary,
};
use event_gateway::session::{backoff_delay, is_fresh, new_gateway, open_session, settings_of};
use event_gateway::settings::{open_settings, path_text, settings_state, validate_settings};
use nats_stub::{kill_connections, lock, start_stub, wait_until, Stub};
use nkeys::KeyPair;
use private::write_private;
use serde_json::{json, Value};
use siem_ingest::error::NatsError;
use std::error::Error;
use std::fs;
use std::io::{self, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;
use tempfile::{tempdir, TempDir};
use tokio::net::TcpSocket;
use tokio::time::sleep;
use tracing::instrument::WithSubscriber;
use tracing::level_filters::{LevelFilter, STATIC_MAX_LEVEL};
use tracing::Dispatch;


const TWO: usize = 2;


const SUMMARY_PERIOD_MS: u64 = 1000;


const FOUR: usize = 4;


const TWO_FAILURES: u32 = 2;


const THREE_FAILURES: u32 = 3;


const SECOND_SEQUENCE: u64 = 2;


const DEFAULT_EVENTS: usize = 1000;


const MS_OVER_LIMIT: u64 = 600_001;


const COUNT_OVER_LIMIT: usize = 100_001;


const INITIAL_ABOVE_MAX: u64 = 10;


const MAX_BELOW_INITIAL: u64 = 5;


const BASE_MS: u64 = 100;


const DOUBLE_MS: u64 = 200;


const QUADRUPLE_MS: u64 = 400;


const CEILING_MS: u64 = 1000;


const SETTINGS_FILE: &str = "gateway.yaml";


const POLLS: usize = 2000;


const POLL_MS: u64 = 5;


const OUTAGE_POLLS: usize = 200;


const SHORT_MS: u64 = 300;


const GENEROUS_MS: u64 = 20_000;


const LONG_BACKOFF_MS: u64 = 600_000;


const SEQUENCE: u64 = 7;


const SMALL_PAYLOAD_LIMIT: usize = 1024;


const BIG_EVENT_BYTES: usize = 2000;


const CROWD: usize = 24;


const CROWD_IN_FLIGHT: usize = 4;


const FAILURES_FAR: u32 = 4000;


const TRACE_PASSWORD: &str = "TRACEPW-9f3a7c1d";


const TRACE_JWT: &str = "TRACEJWT.9f3a7c1d.payload";


const TRACE_PAYLOAD: &str = "TRACEPAYLOAD-5e2b8d40";


const SEQ_TRACE: u64 = 4242;


fn identity(tenant: &str, agent: &str) -> Identity {
    Identity {
        tenant: tenant.to_owned(),
        agent_id: agent.to_owned(),
    }
}


fn batch(sequence: u64, lines: &[&str]) -> EventBatch {
    EventBatch {
        sequence,
        ecs_json: lines.join("\n").into_bytes(),
        tenant: String::new(),
        agent_id: String::new(),
    }
}


pub struct Rig {
    pub dir: TempDir,
    pub path: PathBuf,
    pub engine: Arc<ReloadEngine<GatewaySettings>>,
    pub gateway: Arc<Gateway>,
    pub audit: Arc<Mutex<Vec<NewEntry>>>,
}


fn yaml_with(port: u16, (connect_ms, publish_ms): (u64, u64), extra: &str) -> String {
    format!("nats_url: \"nats://127.0.0.1:{port}\"\nconnect_timeout_ms: {connect_ms}\npublish_timeout_ms: {publish_ms}\n{extra}")
}


fn yaml(port: u16, extra: &str) -> String {
    yaml_with(port, (GENEROUS_MS, GENEROUS_MS), extra)
}


fn rig(text: &str) -> Result<Rig, Box<dyn Error + Send + Sync>> {
    let dir = tempdir()?;
    let path = dir.path().join(SETTINGS_FILE);
    fs::write(&path, text)?;
    let audit = Arc::new(Mutex::new(Vec::new()));
    let kept = Arc::clone(&audit);
    let log = genesis_log(io::sink());
    let engine = Arc::new(open_settings(
        path.clone(),
        Box::new(move |entry: NewEntry| -> Result<_, AuditError> {
            kept.lock().map_err(|_| AuditError::LogPoisoned)?.push(entry.clone());
            append(&log, entry)
        }),
        ReloadContext {
            actor_id: "test".to_owned(),
            tenant: core_audit::tenant::PLATFORM_TENANT.to_owned(),
            module: "event-gateway".to_owned(),
            target: path.display().to_string(),
            origin: "test".to_owned(),
        },
    )?);
    let gateway = Arc::new(new_gateway(Arc::clone(&engine)));
    Ok(Rig {
        dir,
        path,
        engine,
        gateway,
        audit,
    })
}


fn dead_port() -> Result<(TcpSocket, u16), Box<dyn Error + Send + Sync>> {
    let socket = TcpSocket::new_v4()?;
    socket.bind("127.0.0.1:0".parse()?)?;
    let port = socket.local_addr()?.port();
    Ok((socket, port))
}


fn published(stub: &Stub) -> Vec<(String, String, Vec<u8>)> {
    lock(&stub.hub)
        .published
        .iter()
        .map(|message| (message.subject.clone(), message.headers.clone(), message.payload.clone()))
        .collect()
}


async fn eventually_in_flight(rig: &Rig, wanted: usize) -> TestResult {
    let mut reached = false;
    for _ in 0..POLLS {
        reached = reached || rig.gateway.in_flight.load(Ordering::SeqCst) == wanted;
        if !reached {
            sleep(Duration::from_millis(POLL_MS)).await;
        }
    }
    if reached {
        Ok(())
    } else {
        Err("the in-flight count was not reached".into())
    }
}


#[tokio::test]
async fn a_batch_is_published_per_event_with_subjects_and_message_ids() -> TestResult {
    let stub = start_stub(None, |_| ())?;
    let rig = rig(&yaml(stub.port, ""))?;
    let agent = identity("tenant-a", "agent-1");
    publish_batch(&rig.gateway, &agent, &batch(SEQUENCE, &["{\"event\":1}", "{\"event\":2}"])).await?;
    let sent = published(&stub);
    assert_eq!(sent.len(), TWO);
    assert!(sent.iter().all(|(subject, _, _)| subject == "events.tenant-a"));
    let mut identifiers: Vec<String> = sent
        .iter()
        .filter_map(|(_, headers, _)| headers.lines().find_map(|line| line.strip_prefix("Nats-Msg-Id: ")).map(str::to_owned))
        .collect();
    identifiers.sort();
    assert_eq!(identifiers, vec!["tenant-a:agent-1:7:0".to_owned(), "tenant-a:agent-1:7:1".to_owned()]);
    assert_eq!(settings_of(&rig.gateway).max_events_per_batch, DEFAULT_EVENTS);
    Ok(())
}


#[tokio::test]
async fn a_replayed_batch_carries_the_same_message_ids() -> TestResult {
    let stub = start_stub(None, |_| ())?;
    let rig = rig(&yaml(stub.port, ""))?;
    let agent = identity("tenant-a", "agent-1");
    let events = batch(SEQUENCE, &["{\"event\":1}", "{\"event\":2}"]);
    publish_batch(&rig.gateway, &agent, &events).await?;
    publish_batch(&rig.gateway, &agent, &events).await?;
    let sent = published(&stub);
    assert_eq!(sent.len(), FOUR);
    let ids_of =
        |range: std::ops::Range<usize>| -> Vec<String> { sent.get(range).into_iter().flatten().map(|(_, headers, _)| headers.clone()).collect() };
    let mut first = ids_of(0..TWO);
    let mut second = ids_of(TWO..FOUR);
    first.sort();
    second.sort();
    assert_eq!(first, second);
    assert_eq!(message_id(&agent, SEQUENCE, 1), "tenant-a:agent-1:7:1");
    Ok(())
}


#[tokio::test]
async fn the_sink_acknowledges_only_after_every_event_was_confirmed() -> TestResult {
    let stub = start_stub(None, |_| ())?;
    let rig = rig(&yaml(stub.port, ""))?;
    let sink = gateway_sink(Arc::clone(&rig.gateway));
    sink(identity("tenant-a", "agent-1"), batch(1, &["{\"event\":1}"])).await?;
    assert_eq!(published(&stub).len(), 1);
    lock(&stub.hub).fail_publish = true;
    let refused = sink(identity("tenant-a", "agent-1"), batch(SECOND_SEQUENCE, &["{\"event\":2}"])).await;
    assert!(refused.is_err());
    assert_eq!(rig.gateway.in_flight.load(Ordering::SeqCst), 0);
    Ok(())
}


#[tokio::test]
async fn a_stub_that_never_confirms_leaves_the_batch_unacknowledged_at_the_deadline() -> TestResult {
    let stub = start_stub(None, |state| state.silent_publish = true)?;
    let rig = rig(&yaml_with(stub.port, (GENEROUS_MS, SHORT_MS), ""))?;
    let outcome = publish_batch(&rig.gateway, &identity("tenant-a", "agent-1"), &batch(1, &["{\"event\":1}"])).await;
    assert!(matches!(outcome, Err(GatewayError::Publish(_))));
    assert_eq!(rig.gateway.in_flight.load(Ordering::SeqCst), 0);
    Ok(())
}


#[tokio::test]
async fn a_stub_that_refuses_the_publish_leaves_the_batch_unacknowledged() -> TestResult {
    let stub = start_stub(None, |state| state.fail_publish = true)?;
    let rig = rig(&yaml(stub.port, ""))?;
    let outcome = publish_batch(&rig.gateway, &identity("tenant-a", "agent-1"), &batch(1, &["{\"event\":1}"])).await;
    assert!(matches!(outcome, Err(GatewayError::Publish(_))));
    Ok(())
}


const MARKER_REPEATS: usize = 2000;


const API_CODE: u32 = 503;


const API_ERR_CODE: u32 = 10077;


fn chain_text(error: &(dyn Error + 'static)) -> String {
    std::iter::successors(Some(error), |cause: &&(dyn Error + 'static)| (**cause).source())
        .map(|cause| format!("{cause} {cause:?}"))
        .collect::<Vec<_>>()
        .join(" ")
}


async fn publish_error_text(body: Value) -> Result<String, Box<dyn Error + Send + Sync>> {
    let stub = start_stub(None, |state| state.publish_body = Some(body))?;
    let rig = rig(&yaml(stub.port, ""))?;
    let outcome = publish_batch(&rig.gateway, &identity("tenant-a", "agent-1"), &batch(1, &["{\"event\":1}"])).await;
    let error = outcome.err().ok_or("the publish was acknowledged")?;
    assert!(matches!(error, GatewayError::Publish(_)));
    Ok(chain_text(&error))
}


#[tokio::test]
async fn a_hostile_ack_or_api_error_text_never_reaches_the_publish_error() -> TestResult {
    let marker = format!("PEERMARKER{ESCAPE}").repeat(MARKER_REPEATS);
    let invalid_ack = publish_error_text(json!({"stream": marker, "seq": marker})).await?;
    let api_error = publish_error_text(json!({"error": {"code": API_CODE, "err_code": API_ERR_CODE, "description": marker}})).await?;
    [invalid_ack, api_error].iter().for_each(|text| {
        assert!(!text.contains("PEERMARKER"));
        assert!(!text.contains(ESCAPE));
        assert!(!text.is_empty());
    });
    Ok(())
}


#[tokio::test]
async fn a_payload_above_the_server_limit_is_refused_alone_and_its_neighbours_are_published() -> TestResult {
    let stub = start_stub(None, |state| state.max_payload = SMALL_PAYLOAD_LIMIT)?;
    let rig = rig(&yaml(stub.port, ""))?;
    let big = format!("{{\"data\":\"{}\"}}", "x".repeat(BIG_EVENT_BYTES));
    publish_batch(
        &rig.gateway,
        &identity("tenant-a", "agent-1"),
        &batch(1, &["{\"event\":1}", &big, "{\"event\":3}"]),
    )
    .await?;
    let mut identifiers: Vec<String> = published(&stub)
        .iter()
        .filter_map(|(_, headers, _)| headers.lines().find_map(|line| line.strip_prefix("Nats-Msg-Id: ")).map(str::to_owned))
        .collect();
    identifiers.sort();
    assert_eq!(identifiers, vec!["tenant-a:agent-1:1:0".to_owned(), "tenant-a:agent-1:1:2".to_owned()]);
    let counts = refusal_counts(&rig.gateway.refusals);
    assert_eq!(
        (counts.events_too_large, counts.events_not_an_object, counts.payload_too_large),
        (1, 0, 0)
    );
    Ok(())
}


#[tokio::test]
async fn too_many_events_refuse_the_batch() -> TestResult {
    let stub = start_stub(None, |_| ())?;
    let rig = rig(&yaml(stub.port, "max_events_per_batch: 1\n"))?;
    let outcome = publish_batch(&rig.gateway, &identity("tenant-a", "agent-1"), &batch(1, &["{\"a\":1}", "{\"b\":2}"])).await;
    assert!(matches!(outcome, Err(GatewayError::TooManyEvents { count: TWO, max: 1 })));
    assert!(published(&stub).is_empty());
    Ok(())
}


const SIXTY_FOUR: &str = "a234567890123456789012345678901234567890123456789012345678901234";


const SIXTY_FIVE: &str = "a2345678901234567890123456789012345678901234567890123456789012345";


#[tokio::test]
async fn an_identity_that_is_not_a_subject_token_is_refused() -> TestResult {
    assert!(check_identity(&identity("tenant-a", "agent-1")).is_ok());
    for tenant in ["a", "a-b", "Tenant", SIXTY_FOUR] {
        assert!(check_identity(&identity(tenant, "agent")).is_ok());
    }
    for (tenant, agent) in [
        ("a.b", "agent"),
        ("a b", "agent"),
        ("a>", "agent"),
        ("", "agent"),
        ("tenant", ""),
        ("tenant", "ag:ent"),
        ("-x", "agent"),
        ("_x", "agent"),
        (SIXTY_FIVE, "agent"),
    ] {
        assert!(matches!(check_identity(&identity(tenant, agent)), Err(GatewayError::Identity)));
    }
    let settings = GatewaySettings::default();
    assert!(matches!(
        outgoing_events(&identity("a.b", "agent"), &batch(1, &["{}"]), &settings, SMALL_PAYLOAD_LIMIT),
        Err(GatewayError::Identity)
    ));
    Ok(())
}


#[tokio::test]
async fn the_tenant_comes_from_the_identity_never_from_the_event() -> TestResult {
    let stub = start_stub(None, |_| ())?;
    let rig = rig(&yaml(stub.port, ""))?;
    let lines = [
        "{\"tenant\":\"b\",\"event\":1}",
        "{\"event\":2}",
        "{\"tenant\":\"a\",\"event\":3}",
        "{\"tenant\":\"b\",\"tenant\":\"a\",\"event\":4}",
    ];
    publish_batch(&rig.gateway, &identity("a", "agent-1"), &batch(1, &lines)).await?;
    let sent = published(&stub);
    assert_eq!(sent.len(), lines.len());
    assert!(sent.iter().all(|(subject, _, _)| subject == "events.a"));
    let payloads: Vec<String> = sent.iter().map(|(_, _, payload)| String::from_utf8_lossy(payload).into_owned()).collect();
    assert!(payloads
        .iter()
        .all(|text| text.matches("\"tenant\"").count() == 1 && text.contains("\"tenant\":\"a\"")));
    assert!(!payloads.iter().any(|text| text.contains("\"b\"")));
    assert_eq!(forced_payload(b"{\"tenant\":\"a\"}", "a")?.as_ref(), b"{\"tenant\":\"a\"}");
    assert_eq!(events_of(b"a\n\nb\n").len(), TWO);
    Ok(())
}


#[tokio::test]
async fn an_event_that_is_not_exactly_one_object_is_refused_alone() -> TestResult {
    let stub = start_stub(None, |_| ())?;
    let rig = rig(&yaml(stub.port, ""))?;
    let bad_events = [
        "{\"tenant\":\"b\",\"event\":1} x",
        "not json",
        "[1,2]",
        "{\"a\":1}{\"b\":2}",
        "{\"zz\":1e309}",
        "{\"n\":9",
    ];
    for bad in bad_events {
        publish_batch(
            &rig.gateway,
            &identity("a", "agent-1"),
            &batch(1, &["{\"event\":0}", bad, "{\"event\":2}"]),
        )
        .await?;
    }
    let counts = refusal_counts(&rig.gateway.refusals);
    assert_eq!(published(&stub).len(), bad_events.len() * TWO);
    assert_eq!(usize::try_from(counts.events_not_an_object)?, bad_events.len());
    assert_eq!(counts.not_an_object, 0);
    Ok(())
}


#[tokio::test]
async fn a_batch_of_only_refused_events_is_acknowledged_with_nothing_published() -> TestResult {
    let stub = start_stub(None, |_| ())?;
    let rig = rig(&yaml(stub.port, ""))?;
    publish_batch(&rig.gateway, &identity("a", "agent-1"), &batch(1, &["not json", "[1]"])).await?;
    assert!(published(&stub).is_empty());
    assert_eq!(usize::try_from(refusal_counts(&rig.gateway.refusals).events_not_an_object)?, TWO);
    Ok(())
}


#[test]
fn a_refused_event_keeps_the_line_index_of_its_neighbours_and_never_reaches_the_log() -> TestResult {
    LazyLock::force(&ANCHOR);
    let marker = "MARKER-7c1e";
    let bad = format!("{{\"{marker}\":1e309}}");
    let agent = identity("a", "agent-1");
    let plan = outgoing_events(
        &agent,
        &batch(SEQUENCE, &["{}", &bad, "{}"]),
        &GatewaySettings::default(),
        SMALL_PAYLOAD_LIMIT,
    )
    .map_err(|error| error.to_string())?;
    let ids: Vec<&str> = plan.events.iter().map(|event| event.id.as_str()).collect();
    assert_eq!(ids, vec!["a:agent-1:7:0", "a:agent-1:7:2"]);
    let captured = Arc::new(Mutex::new(Vec::new()));
    let writer = Capture(Arc::clone(&captured));
    let subscriber = tracing_subscriber::fmt().with_ansi(false).with_writer(move || writer.clone()).finish();
    let guard = tracing::subscriber::set_default(subscriber);
    log_event_refusals(&agent, SEQUENCE, &plan);
    log_event_refusals(&agent, SEQUENCE, &Planned::default());
    drop(guard);
    let logs = String::from_utf8(captured.lock().map_err(|error| error.to_string())?.clone())?;
    assert_eq!(logs.matches("events refused alone").count(), 1);
    assert!(logs.contains("agent-1") && logs.contains("malformed=1"), "{logs}");
    assert!(!logs.contains(marker), "{logs}");
    Ok(())
}


const HOSTILE_BYTES: usize = 100_000;


#[test]
fn a_hostile_json_string_never_reaches_the_not_an_object_error() -> TestResult {
    let hostile = format!("\"MARKER\\u001b{}\"", "a".repeat(HOSTILE_BYTES));
    let error = forced_payload(hostile.as_bytes(), "a")
        .err()
        .ok_or("a string was accepted as an object")?;
    assert!(matches!(error, GatewayError::NotAnObject { .. }));
    let encode = encode_failed(
        serde_json::from_str::<serde_json::Map<String, Value>>(&hostile)
            .err()
            .ok_or("no parse error")?,
    );
    assert!(matches!(encode, GatewayError::Encode { .. }));
    [error, encode].iter().for_each(|failure| {
        assert!(failure.source().is_none());
        for text in [failure.to_string(), format!("{failure:?}")] {
            assert!(!text.contains("MARKER") && !text.contains('\u{1b}') && text.len() < HOSTILE_BYTES);
        }
    });
    Ok(())
}


#[tokio::test]
async fn a_dead_server_fails_the_batch_then_backs_off() -> TestResult {
    let (_held, port) = dead_port()?;
    let rig = rig(&yaml(
        port,
        &format!("backoff_initial_ms: {LONG_BACKOFF_MS}\nbackoff_max_ms: {LONG_BACKOFF_MS}\n"),
    ))?;
    let agent = identity("tenant-a", "agent-1");
    let first = publish_batch(&rig.gateway, &agent, &batch(1, &["{}"])).await;
    assert!(matches!(first, Err(GatewayError::Nats(_))));
    let second = publish_batch(&rig.gateway, &agent, &batch(1, &["{}"])).await;
    assert!(matches!(second, Err(GatewayError::BackingOff)));
    assert_eq!(rig.gateway.in_flight.load(Ordering::SeqCst), 0);
    Ok(())
}


#[tokio::test]
async fn the_gateway_reconnects_when_the_server_comes_back_through_a_reload() -> TestResult {
    let stub = start_stub(None, |_| ())?;
    let (_held, port) = dead_port()?;
    let rig = rig(&yaml(port, "backoff_initial_ms: 1\nbackoff_max_ms: 1\n"))?;
    let agent = identity("tenant-a", "agent-1");
    assert!(publish_batch(&rig.gateway, &agent, &batch(1, &["{}"])).await.is_err());
    fs::write(&rig.path, yaml(stub.port, "backoff_initial_ms: 1\nbackoff_max_ms: 1\n"))?;
    assert!(matches!(reload(&rig.engine), ReloadOutcome::Applied { .. }));
    let mut recovered = false;
    for _ in 0..OUTAGE_POLLS {
        recovered = recovered || publish_batch(&rig.gateway, &agent, &batch(SECOND_SEQUENCE, &["{}"])).await.is_ok();
        sleep(Duration::from_millis(POLL_MS)).await;
    }
    assert!(recovered);
    assert!(!published(&stub).is_empty());
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_dropped_connection_is_replaced_on_the_next_publish() -> TestResult {
    let stub = start_stub(None, |_| ())?;
    let rig = rig(&yaml(stub.port, "backoff_initial_ms: 1\nbackoff_max_ms: 1\n"))?;
    let agent = identity("tenant-a", "agent-1");
    publish_batch(&rig.gateway, &agent, &batch(1, &["{}"])).await?;
    kill_connections(&stub);
    wait_until(&stub, |state| state.connections >= TWO)?;
    let mut recovered = false;
    for sequence in SECOND_SEQUENCE..(OUTAGE_POLLS as u64) {
        recovered = recovered || publish_batch(&rig.gateway, &agent, &batch(sequence, &["{}"])).await.is_ok();
        sleep(Duration::from_millis(POLL_MS)).await;
    }
    assert!(recovered);
    assert!(lock(&stub.hub).connects.len() >= TWO);
    Ok(())
}


#[tokio::test]
async fn a_session_whose_connection_dropped_is_stale_and_a_live_one_is_fresh() -> TestResult {
    let stub = start_stub(None, |_| ())?;
    let rig = rig(&yaml(stub.port, ""))?;
    let settings = settings_of(&rig.gateway);
    let session = open_session(&settings).await?;
    assert!(is_fresh(&session, &settings));
    session.dropped.store(true, Ordering::SeqCst);
    assert!(!is_fresh(&session, &settings));
    Ok(())
}


#[tokio::test]
async fn a_server_that_accepts_and_never_speaks_hits_the_deadline_and_frees_the_slot() -> TestResult {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let rig = rig(&yaml_with(
        port,
        (SHORT_MS, SHORT_MS),
        &format!("max_in_flight_batches: {CROWD_IN_FLIGHT}\nbackoff_initial_ms: 1\nbackoff_max_ms: 1\n"),
    ))?;
    let mut tasks = Vec::new();
    for sequence in 0..CROWD {
        let gateway = Arc::clone(&rig.gateway);
        tasks.push(tokio::spawn(async move {
            publish_batch(&gateway, &identity("tenant-a", "agent-1"), &batch(sequence as u64, &["{}"])).await
        }));
    }
    for task in tasks {
        assert!(task.await?.is_err());
    }
    assert_eq!(rig.gateway.in_flight.load(Ordering::SeqCst), 0);
    drop(listener);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn the_in_flight_cap_refuses_at_once_and_a_waiting_batch_ends_at_the_deadline() -> TestResult {
    let (_held, port) = dead_port()?;
    let rig = rig(&yaml_with(port, (GENEROUS_MS, GENEROUS_MS), "max_in_flight_batches: 1\n"))?;
    let held = rig.gateway.link.lock().await;
    let waiting_gateway = Arc::clone(&rig.gateway);
    let waiting = tokio::spawn(async move { publish_batch(&waiting_gateway, &identity("tenant-a", "agent-1"), &batch(1, &["{}"])).await });
    eventually_in_flight(&rig, 1).await?;
    let refused = publish_batch(&rig.gateway, &identity("tenant-a", "agent-2"), &batch(1, &["{}"])).await;
    assert!(matches!(refused, Err(GatewayError::Busy { max: 1 })));
    assert!(matches!(waiting.await?, Err(GatewayError::Timeout(_))));
    drop(held);
    eventually_in_flight(&rig, 0).await
}


#[tokio::test]
async fn admit_gives_the_place_back_when_the_slot_drops() -> TestResult {
    let counter = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let first = admit(&counter, 1)?;
    assert!(matches!(admit(&counter, 1), Err(GatewayError::Busy { max: 1 })));
    drop(first);
    assert_eq!(counter.load(Ordering::SeqCst), 0);
    assert!(admit(&counter, 1).is_ok());
    Ok(())
}


#[tokio::test]
async fn a_reload_applies_to_the_next_publish_and_an_invalid_one_is_refused_and_audited() -> TestResult {
    let stub = start_stub(None, |_| ())?;
    let rig = rig(&yaml(stub.port, ""))?;
    let agent = identity("tenant-a", "agent-1");
    publish_batch(&rig.gateway, &agent, &batch(1, &["{\"a\":1}", "{\"b\":2}"])).await?;
    fs::write(&rig.path, yaml(stub.port, "max_events_per_batch: 1\n"))?;
    assert!(matches!(reload(&rig.engine), ReloadOutcome::Applied { .. }));
    let tightened = publish_batch(&rig.gateway, &agent, &batch(SECOND_SEQUENCE, &["{\"a\":1}", "{\"b\":2}"])).await;
    assert!(matches!(tightened, Err(GatewayError::TooManyEvents { count: TWO, max: 1 })));
    fs::write(&rig.path, yaml(stub.port, "max_events_per_batch: 0\n"))?;
    assert!(matches!(reload(&rig.engine), ReloadOutcome::Refused { .. }));
    assert_eq!(settings_of(&rig.gateway).max_events_per_batch, 1);
    fs::write(&rig.path, yaml(stub.port, "max_events_per_batch: 1\n"))?;
    assert!(matches!(reload(&rig.engine), ReloadOutcome::Unchanged));
    let entries = rig.audit.lock().map_err(|error| error.to_string())?;
    assert_eq!(entries.len(), TWO);
    assert!(entries.iter().all(|entry| entry.action == "config.reload"));
    drop(entries);
    assert!(rig.dir.path().exists());
    Ok(())
}


#[test]
fn settings_are_validated() -> TestResult {
    assert!(validate_settings(&GatewaySettings::default()).is_ok());
    let base = GatewaySettings::default;
    let broken = [
        GatewaySettings {
            nats_url: "http://x".to_owned(),
            ..base()
        },
        GatewaySettings {
            connect_timeout_ms: 0,
            ..base()
        },
        GatewaySettings {
            publish_timeout_ms: MS_OVER_LIMIT,
            ..base()
        },
        GatewaySettings {
            ping_interval_ms: 0,
            ..base()
        },
        GatewaySettings {
            max_in_flight_batches: 0,
            ..base()
        },
        GatewaySettings {
            max_events_per_batch: COUNT_OVER_LIMIT,
            ..base()
        },
        GatewaySettings {
            backoff_initial_ms: 0,
            ..base()
        },
        GatewaySettings { backoff_max_ms: 0, ..base() },
        GatewaySettings {
            backoff_initial_ms: INITIAL_ABOVE_MAX,
            backoff_max_ms: MAX_BELOW_INITIAL,
            ..base()
        },
        GatewaySettings {
            nats_ca_file: Some(PathBuf::new()),
            ..base()
        },
        GatewaySettings {
            nats_password_file: Some(PathBuf::new()),
            nats_user: Some("u".to_owned()),
            ..base()
        },
        GatewaySettings {
            nats_credentials_file: Some(PathBuf::new()),
            ..base()
        },
        GatewaySettings {
            nats_user: Some("u".to_owned()),
            ..base()
        },
        GatewaySettings {
            nats_password_file: Some(PathBuf::from("/p")),
            ..base()
        },
        GatewaySettings {
            nats_user: Some("a.b".to_owned()),
            nats_password_file: Some(PathBuf::from("/p")),
            ..base()
        },
        GatewaySettings {
            nats_user: Some("a b".to_owned()),
            nats_password_file: Some(PathBuf::from("/p")),
            ..base()
        },
        GatewaySettings {
            nats_user: Some("a*".to_owned()),
            nats_password_file: Some(PathBuf::from("/p")),
            ..base()
        },
        GatewaySettings {
            nats_user: Some("a>".to_owned()),
            nats_password_file: Some(PathBuf::from("/p")),
            ..base()
        },
        GatewaySettings {
            nats_user: Some(String::new()),
            nats_password_file: Some(PathBuf::from("/p")),
            ..base()
        },
        GatewaySettings {
            nats_user: Some("u".to_owned()),
            nats_password_file: Some(PathBuf::from("/p")),
            nats_credentials_file: Some(PathBuf::from("/c")),
            ..base()
        },
    ];
    for settings in &broken {
        assert!(validate_settings(settings).is_err(), "{settings:?}");
    }
    let good = GatewaySettings {
        nats_user: Some("u".to_owned()),
        nats_password_file: Some(PathBuf::from("/p")),
        nats_ca_file: Some(PathBuf::from("/ca")),
        ..base()
    };
    assert!(validate_settings(&good).is_ok());
    let state = settings_state(&good);
    assert_eq!(state.get("nats_user").map(String::as_str), Some("u"));
    assert_eq!(state.get("nats_credentials_file").map(String::as_str), Some(""));
    assert_eq!(path_text(good.nats_ca_file.as_ref()), "/ca");
    assert!(!format!("{state:?}").contains("secret"));
    Ok(())
}


#[test]
fn the_backoff_doubles_and_stops_at_its_ceiling() -> TestResult {
    let settings = GatewaySettings {
        backoff_initial_ms: BASE_MS,
        backoff_max_ms: CEILING_MS,
        ..GatewaySettings::default()
    };
    assert_eq!(backoff_delay(&settings, 0), Duration::from_millis(BASE_MS));
    assert_eq!(backoff_delay(&settings, 1), Duration::from_millis(BASE_MS));
    assert_eq!(backoff_delay(&settings, TWO_FAILURES), Duration::from_millis(DOUBLE_MS));
    assert_eq!(backoff_delay(&settings, THREE_FAILURES), Duration::from_millis(QUADRUPLE_MS));
    assert_eq!(backoff_delay(&settings, FAILURES_FAR), Duration::from_millis(CEILING_MS));
    Ok(())
}


#[test]
fn a_bad_ca_or_credentials_file_is_a_typed_error_without_its_content() -> TestResult {
    let rig_dir = tempdir()?;
    let garbage = rig_dir.path().join("garbage");
    write_private(&garbage, "SECRET-CONTENT")?;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    for settings in [
        GatewaySettings {
            nats_ca_file: Some(garbage.clone()),
            ..GatewaySettings::default()
        },
        GatewaySettings {
            nats_credentials_file: Some(garbage.clone()),
            ..GatewaySettings::default()
        },
        GatewaySettings {
            nats_ca_file: Some(rig_dir.path().join("missing")),
            ..GatewaySettings::default()
        },
    ] {
        let outcome = runtime.block_on(event_gateway::session::open_session(&Arc::new(settings)));
        let error = outcome.err().ok_or("expected an error")?;
        assert!(matches!(
            error,
            GatewayError::Nats(NatsError::CaEmpty | NatsError::Credentials(_) | NatsError::File { .. })
        ));
        assert!(!error.to_string().contains("SECRET-CONTENT"));
    }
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


#[tokio::test]
async fn credentials_and_payloads_never_reach_a_trace_subscriber() -> TestResult {
    let captured = Arc::new(Mutex::new(Vec::new()));
    let writer = Capture(Arc::clone(&captured));
    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .try_init()
        .map_err(|error| error.to_string())?;
    let stub = start_stub(None, |state| state.nonce = true)?;
    let dir = tempdir()?;
    let password_path = dir.path().join("nats.password");
    write_private(&password_path, format!("{TRACE_PASSWORD}\n"))?;
    let extra = format!("nats_user: ops\nnats_password_file: \"{}\"\n", password_path.display());
    let first = rig(&yaml(stub.port, &extra))?;
    let event = format!("{{\"marker\":\"{TRACE_PAYLOAD}\"}}");
    let refused = format!("{{\"{TRACE_PAYLOAD}\":1e309}}");
    publish_batch(
        &first.gateway,
        &identity("tenant-a", "agent-trace-7c1"),
        &batch(SEQ_TRACE, &[&event, &refused]),
    )
    .await?;
    let subscribed = lock(&stub.hub).subscribed.clone();
    assert!(!subscribed.is_empty());
    assert!(subscribed.iter().all(|subject| subject.starts_with("_INBOX_ops.")));
    let credentials_stub = start_stub(None, |state| state.nonce = true)?;
    let pair = KeyPair::new_user();
    let seed = pair.seed()?;
    let credentials_path = dir.path().join("nats.creds");
    write_private(
        &credentials_path,
        format!("-----BEGIN NATS USER JWT-----\n{TRACE_JWT}\n------END NATS USER JWT------\n\n-----BEGIN USER NKEY SEED-----\n{seed}\n------END USER NKEY SEED------\n"),
    )?;
    let second = rig(&yaml(
        credentials_stub.port,
        &format!("nats_credentials_file: \"{}\"\n", credentials_path.display()),
    ))?;
    publish_batch(&second.gateway, &identity("tenant-a", "agent-trace-7c1"), &batch(SEQ_TRACE, &[&event])).await?;
    let connects = lock(&credentials_stub.hub).connects.clone();
    assert_eq!(
        connects.first().and_then(|connect| connect.get("jwt")).and_then(Value::as_str),
        Some(TRACE_JWT)
    );
    let logs = String::from_utf8(captured.lock().map_err(|error| error.to_string())?.clone())?;
    assert!(!logs.is_empty());
    let refusal_lines: Vec<&str> = logs
        .lines()
        .filter(|line| line.contains("events refused alone") && line.contains("agent-trace-7c1"))
        .collect();
    assert_eq!(refusal_lines.len(), 1);
    let refusal = refusal_lines.first().ok_or("no refusal line")?;
    for expected in ["malformed=1", "too_large=0", "tenant-a", "agent-trace-7c1", "sequence=4242"] {
        assert!(refusal.contains(expected), "{expected} missing in {refusal}");
    }
    for secret in [TRACE_PASSWORD, TRACE_JWT, seed.as_str(), TRACE_PAYLOAD] {
        assert!(!logs.contains(secret));
    }
    assert!(log::STATIC_MAX_LEVEL <= log::LevelFilter::Debug);
    assert!(STATIC_MAX_LEVEL <= LevelFilter::DEBUG);
    Ok(())
}


#[test]
fn missing_credential_files_and_a_valid_ca_are_handled_at_connect() -> TestResult {
    let dir = tempdir()?;
    let missing = dir.path().join("missing");
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    for settings in [
        GatewaySettings {
            nats_credentials_file: Some(missing.clone()),
            ..GatewaySettings::default()
        },
        GatewaySettings {
            nats_user: Some("ops".to_owned()),
            nats_password_file: Some(missing.clone()),
            ..GatewaySettings::default()
        },
    ] {
        let outcome = runtime.block_on(event_gateway::session::open_session(&Arc::new(settings)));
        assert!(matches!(outcome.err(), Some(GatewayError::Nats(NatsError::File { .. }))));
    }
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])?;
    let ca = dir.path().join("ca.pem");
    fs::write(&ca, certified.cert.pem())?;
    for tls_first in [false, true] {
        let settings = GatewaySettings {
            nats_ca_file: Some(ca.clone()),
            nats_tls_first: tls_first,
            ..GatewaySettings::default()
        };
        assert!(event_gateway::session::connect_options(&settings, Arc::new(std::sync::atomic::AtomicBool::new(false))).is_ok());
    }
    Ok(())
}


#[test]
fn a_first_settings_file_that_does_not_parse_is_refused() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join(SETTINGS_FILE);
    fs::write(&path, "unknown_key: 1\n")?;
    let context = ReloadContext {
        actor_id: "test".to_owned(),
        tenant: core_audit::tenant::PLATFORM_TENANT.to_owned(),
        module: "event-gateway".to_owned(),
        target: path.display().to_string(),
        origin: "test".to_owned(),
    };
    let log = genesis_log(io::sink());
    let outcome = open_settings(
        path,
        Box::new(move |entry: NewEntry| -> Result<_, AuditError> { append(&log, entry) }),
        context,
    );
    assert!(matches!(outcome.err(), Some(GatewayError::Config(_))));
    Ok(())
}


const WIDE_DIRECTIVES: &str = "trace,async_nats=trace,async_nats::connector=trace";


const MARKER: &str = "peer-san-marker";


const ESCAPE: char = '\u{1b}';


static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(tracing_subscriber::fmt().with_writer(io::sink).finish()));


fn hostile_server() -> Result<(Arc<rustls::ServerConfig>, String), Box<dyn Error + Send + Sync>> {
    let generated = rcgen::generate_simple_self_signed(vec![format!("{MARKER}{ESCAPE}.example")])?;
    let certificate = rustls::pki_types::CertificateDer::from(generated.cert.der().to_vec());
    let key = rustls::pki_types::PrivateKeyDer::from(rustls::pki_types::PrivatePkcs8KeyDer::from(generated.signing_key.serialize_der()));
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(vec![certificate], key)?;
    Ok((Arc::new(config), generated.cert.pem()))
}


async fn connect_logs(dispatch: Dispatch, captured: &Arc<Mutex<Vec<u8>>>) -> Result<String, Box<dyn Error + Send + Sync>> {
    let (server_config, ca_pem) = hostile_server()?;
    let stub = start_stub(Some(server_config), |_| ())?;
    let dir = tempdir()?;
    let ca_path = dir.path().join("ca.pem");
    fs::write(&ca_path, ca_pem)?;
    let extra = format!("nats_tls_first: true\nnats_ca_file: \"{}\"\n", ca_path.display());
    let rig = rig(&yaml(stub.port, &extra).replace("127.0.0.1", "localhost"))?;
    let settings = settings_of(&rig.gateway);
    let outcome = event_gateway::session::open_session(&settings).with_subscriber(dispatch).await;
    assert!(outcome.is_err());
    let bytes = captured.lock().map_err(|error| error.to_string())?.clone();
    Ok(String::from_utf8(bytes)?)
}


#[tokio::test]
async fn the_production_filter_keeps_peer_certificate_names_out_of_the_gateway_log() -> TestResult {
    LazyLock::force(&ANCHOR);
    let captured = Arc::new(Mutex::new(Vec::new()));
    let writer = Capture(Arc::clone(&captured));
    let subscriber = siem_ingest::logging::build_subscriber(move || writer.clone(), Some(WIDE_DIRECTIVES))?;
    let logs = connect_logs(Dispatch::new(subscriber), &captured).await?;
    assert!(!logs.contains(MARKER) && !logs.contains(ESCAPE), "{logs}");
    Ok(())
}


#[tokio::test]
async fn a_filter_without_the_cap_shows_the_marker_in_the_gateway_log() -> TestResult {
    LazyLock::force(&ANCHOR);
    let captured = Arc::new(Mutex::new(Vec::new()));
    let writer = Capture(Arc::clone(&captured));
    let uncapped = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || writer.clone())
        .finish();
    let logs = connect_logs(Dispatch::new(uncapped), &captured).await?;
    assert!(logs.contains(MARKER), "the probe must see the library line: {logs}");
    Ok(())
}


#[tokio::test]
async fn every_refusal_kind_increments_its_own_counter() -> TestResult {
    let stub = start_stub(None, |state| state.max_payload = SMALL_PAYLOAD_LIMIT)?;
    let rig = rig(&yaml(stub.port, "max_events_per_batch: 1\n"))?;
    let agent = identity("tenant-a", "agent-1");
    let big = format!("{{\"data\":\"{}\"}}", "x".repeat(BIG_EVENT_BYTES));
    count_refusal(&rig.gateway.refusals, &GatewayError::PayloadTooLarge { size: 1, max: 1 });
    count_refusal(
        &rig.gateway.refusals,
        &GatewayError::NotAnObject {
            category: serde_json::error::Category::Syntax,
            line: 1,
            column: 1,
        },
    );
    publish_batch(&rig.gateway, &agent, &batch(1, &["not json"])).await?;
    publish_batch(&rig.gateway, &agent, &batch(1, &[&big])).await?;
    publish_batch(&rig.gateway, &agent, &batch(1, &["{}", "{}"]))
        .await
        .err()
        .ok_or("expected a refusal")?;
    publish_batch(&rig.gateway, &identity("a.b", "agent-1"), &batch(1, &["{}"]))
        .await
        .err()
        .ok_or("expected a refusal")?;
    publish_batch(&rig.gateway, &agent, &batch(1, &["{}"])).await?;
    assert_eq!(
        refusal_counts(&rig.gateway.refusals),
        RefusalCounts {
            not_an_object: 1,
            payload_too_large: 1,
            too_many_events: 1,
            invalid_identity: 1,
            busy: 0,
            backing_off: 0,
            events_not_an_object: 1,
            events_too_large: 1,
            ..RefusalCounts::default()
        }
    );
    Ok(())
}


#[tokio::test]
async fn a_backing_off_gateway_counts_the_refusal_and_a_nats_failure_does_not() -> TestResult {
    let (_held, port) = dead_port()?;
    let rig = rig(&yaml(
        port,
        &format!("backoff_initial_ms: {LONG_BACKOFF_MS}\nbackoff_max_ms: {LONG_BACKOFF_MS}\n"),
    ))?;
    let agent = identity("tenant-a", "agent-1");
    publish_batch(&rig.gateway, &agent, &batch(1, &["{}"]))
        .await
        .err()
        .ok_or("expected a failure")?;
    assert_eq!(refusal_counts(&rig.gateway.refusals), RefusalCounts::default());
    publish_batch(&rig.gateway, &agent, &batch(1, &["{}"]))
        .await
        .err()
        .ok_or("expected a refusal")?;
    assert_eq!(refusal_counts(&rig.gateway.refusals).backing_off, 1);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_batch_refused_as_busy_is_counted() -> TestResult {
    let (_held, port) = dead_port()?;
    let rig = rig(&yaml_with(port, (GENEROUS_MS, GENEROUS_MS), "max_in_flight_batches: 1\n"))?;
    let held = rig.gateway.link.lock().await;
    let waiting_gateway = Arc::clone(&rig.gateway);
    let waiting = tokio::spawn(async move { publish_batch(&waiting_gateway, &identity("tenant-a", "agent-1"), &batch(1, &["{}"])).await });
    eventually_in_flight(&rig, 1).await?;
    publish_batch(&rig.gateway, &identity("tenant-a", "agent-2"), &batch(1, &["{}"]))
        .await
        .err()
        .ok_or("expected a refusal")?;
    assert_eq!(refusal_counts(&rig.gateway.refusals).busy, 1);
    waiting.await?.err().ok_or("expected a timeout")?;
    drop(held);
    Ok(())
}


#[tokio::test]
async fn the_counters_are_logged_by_the_summary() -> TestResult {
    let refusals = Refusals::default();
    count_refusal(&refusals, &GatewayError::Identity);
    let captured = Arc::new(Mutex::new(Vec::new()));
    let writer = Capture(Arc::clone(&captured));
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    let guard = tracing::subscriber::set_default(subscriber);
    let counts = log_summary(&refusals);
    drop(guard);
    assert_eq!(counts.invalid_identity, 1);
    let logs = String::from_utf8(captured.lock().map_err(|error| error.to_string())?.clone())?;
    assert!(logs.contains("invalid_identity: 1"));
    assert!(logs.contains("refused batches since the start"));
    Ok(())
}


const MANY_BATCHES: u64 = 100;


fn capture_at(level: tracing::Level) -> (Arc<Mutex<Vec<u8>>>, tracing::subscriber::DefaultGuard) {
    LazyLock::force(&ANCHOR);
    let captured = Arc::new(Mutex::new(Vec::new()));
    let writer = Capture(Arc::clone(&captured));
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(level)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    (captured, tracing::subscriber::set_default(subscriber))
}


fn taken(captured: &Arc<Mutex<Vec<u8>>>) -> Result<String, Box<dyn Error + Send + Sync>> {
    let bytes = std::mem::take(&mut *captured.lock().map_err(|error| error.to_string())?);
    Ok(String::from_utf8(bytes)?)
}


#[tokio::test]
async fn a_hundred_published_batches_give_one_line_a_minute_and_none_of_their_own() -> TestResult {
    let stub = start_stub(None, |_| ())?;
    let rig = rig(&yaml(stub.port, ""))?;
    let sink = gateway_sink(Arc::clone(&rig.gateway));
    let (captured, _guard) = capture_at(tracing::Level::INFO);
    for sequence in 1..=MANY_BATCHES {
        let agent = if sequence % SECOND_SEQUENCE == 0 { "agent-even" } else { "agent-odd" };
        sink(identity("tenant-a", agent), batch(sequence, &["{}", "{}"])).await?;
    }
    sink(identity("tenant-a", "agent-odd"), batch(MANY_BATCHES + 1, &["not json"])).await?;
    let own = taken(&captured)?;
    let told: Vec<&str> = own.lines().filter(|line| line.contains("event_gateway")).collect();
    assert_eq!(told.len(), 1, "{own}");
    assert!(own.contains("events refused alone") && !own.contains("published"), "{own}");
    tokio::time::pause();
    let _task = spawn_summary(Arc::clone(&rig.gateway.refusals), Duration::from_millis(SUMMARY_INTERVAL_MS));
    sleep(Duration::from_millis(SUMMARY_INTERVAL_MS - 1)).await;
    assert!(!taken(&captured)?.contains("batches published"));
    sleep(Duration::from_millis(TWO as u64)).await;
    let minute = taken(&captured)?;
    let lines: Vec<&str> = minute.lines().filter(|line| line.contains("batches published")).collect();
    assert_eq!(lines.len(), 1, "{minute}");
    let line = lines.first().ok_or("no line")?;
    assert!(
        line.contains(" INFO ") && line.ends_with("batches published since the last line batches=100"),
        "{line}"
    );
    assert!(!line.contains("tenant-a") && !line.contains("agent-"), "{line}");
    sleep(Duration::from_millis(SUMMARY_INTERVAL_MS)).await;
    let quiet = taken(&captured)?;
    assert!(
        quiet.contains("refused batches since the start") && !quiet.contains("batches published"),
        "{quiet}"
    );
    Ok(())
}


#[tokio::test]
async fn a_published_batch_is_still_told_at_debug() -> TestResult {
    let stub = start_stub(None, |_| ())?;
    let rig = rig(&yaml(stub.port, ""))?;
    let (captured, _guard) = capture_at(tracing::Level::DEBUG);
    gateway_sink(Arc::clone(&rig.gateway))(identity("tenant-a", "agent-1"), batch(SEQUENCE, &["{}"])).await?;
    let text = taken(&captured)?;
    let lines: Vec<&str> = text.lines().filter(|line| line.contains("a batch was published")).collect();
    assert_eq!(lines.len(), 1, "{text}");
    assert!(lines.iter().all(|line| line.contains("DEBUG") && line.contains("sequence=7")), "{text}");
    Ok(())
}


#[tokio::test]
async fn a_failed_batch_is_not_counted_as_published() -> TestResult {
    let stub = start_stub(None, |state| state.fail_publish = true)?;
    let rig = rig(&yaml(stub.port, ""))?;
    let failed = publish_batch(&rig.gateway, &identity("tenant-a", "agent-1"), &batch(1, &["{}"])).await;
    assert!(failed.is_err());
    assert_eq!(rig.gateway.refusals.batches_published.load(Ordering::SeqCst), 0);
    lock(&stub.hub).fail_publish = false;
    publish_batch(&rig.gateway, &identity("tenant-a", "agent-1"), &batch(1, &["{}"])).await?;
    assert_eq!(rig.gateway.refusals.batches_published.load(Ordering::SeqCst), 1);
    Ok(())
}


#[tokio::test]
async fn a_flood_of_refusals_of_one_agent_hides_none_of_another() -> TestResult {
    let stub = start_stub(None, |_| ())?;
    let rig = rig(&yaml(stub.port, "max_events_per_batch: 1\n"))?;
    let sink = gateway_sink(Arc::clone(&rig.gateway));
    let (captured, _guard) = capture_at(tracing::Level::INFO);
    let flood = |agent: &'static str| sink(identity("tenant-a", agent), batch(1, &["{}", "{}"]));
    for _ in 0..MANY_BATCHES {
        assert!(flood("agent-loud").await.is_err());
    }
    assert!(flood("agent-quiet").await.is_err());
    let text = taken(&captured)?;
    let told = |agent: &str| {
        text.lines()
            .filter(|line| line.contains(" WARN ") && line.contains("a batch was not published") && line.contains(agent))
            .count()
    };
    assert_eq!((told("agent-loud"), told("agent-quiet")), (usize::try_from(MANY_BATCHES)?, 1));
    log_published(&rig.gateway.refusals);
    assert!(!taken(&captured)?.contains("batches published"));
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn the_summary_task_logs_every_period_until_dropped() -> TestResult {
    let refusals = Arc::new(Refusals::default());
    let captured = Arc::new(Mutex::new(Vec::new()));
    let writer = Capture(Arc::clone(&captured));
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    let guard = tracing::subscriber::set_default(subscriber);
    let task = spawn_summary(Arc::clone(&refusals), Duration::from_millis(SUMMARY_PERIOD_MS));
    sleep(Duration::from_millis(SUMMARY_PERIOD_MS * TWO as u64 + 1)).await;
    drop(task);
    sleep(Duration::from_millis(SUMMARY_PERIOD_MS * TWO as u64)).await;
    drop(guard);
    let logs = String::from_utf8(captured.lock().map_err(|error| error.to_string())?.clone())?;
    assert_eq!(logs.matches("refused batches since the start").count(), TWO);
    Ok(())
}


#[cfg(unix)]
const LAX_MODE: u32 = 0o644;


#[cfg(unix)]
#[test]
fn a_lax_symlinked_or_fifo_nats_secret_file_is_refused_before_any_connect() -> TestResult {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let dir = tempdir()?;
    let lax = dir.path().join("lax");
    fs::write(&lax, "nats-lax-644")?;
    fs::set_permissions(&lax, fs::Permissions::from_mode(LAX_MODE))?;
    let private_file = dir.path().join("private");
    write_private(&private_file, "other-service-secret")?;
    let link = dir.path().join("link");
    symlink(&private_file, &link)?;
    let fifo = dir.path().join("fifo");
    assert!(std::process::Command::new("mkfifo").arg(&fifo).status()?.success());
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    for path in [&lax, &link, &fifo] {
        for settings in [
            GatewaySettings {
                nats_password_file: Some(path.clone()),
                nats_user: Some("ops".to_owned()),
                ..GatewaySettings::default()
            },
            GatewaySettings {
                nats_credentials_file: Some(path.clone()),
                ..GatewaySettings::default()
            },
        ] {
            let error = runtime
                .block_on(event_gateway::session::open_session(&Arc::new(settings)))
                .err()
                .ok_or("accepted")?;
            assert!(matches!(error, GatewayError::Nats(NatsError::SecretFile { .. })));
            assert!(!error.to_string().contains("nats-lax-644") && !error.to_string().contains("other-service-secret"));
        }
    }
    Ok(())
}


const PROBE_BYTES: usize = 2_000_000;


const LOG_BYTES_BOUND: usize = 4096;


fn pre_tls_server(form: &str) -> Result<u16, Box<dyn Error + Send + Sync>> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let quote = if form == "-ERR" { "'" } else { "" };
    let bytes = format!("{form} {quote}{MARKER}{ESCAPE}[31m{}\r\n", "A".repeat(PROBE_BYTES)).into_bytes();
    std::thread::spawn(move || -> io::Result<()> {
        let (mut stream, _) = listener.accept()?;
        stream.write_all(&bytes)?;
        io::copy(&mut stream, &mut io::sink()).map(|_| ())
    });
    Ok(port)
}


#[tokio::test]
async fn a_server_that_speaks_before_tls_leaves_no_text_in_the_gateway_error_or_log() -> TestResult {
    LazyLock::force(&ANCHOR);
    for form in ["-ERR", "BOGUS"] {
        let rig = rig(&yaml(pre_tls_server(form)?, ""))?;
        let settings = settings_of(&rig.gateway);
        let captured = Arc::new(Mutex::new(Vec::new()));
        let writer = Capture(Arc::clone(&captured));
        let subscriber = siem_ingest::logging::build_subscriber(move || writer.clone(), Some("trace"))?;
        let outcome = event_gateway::session::open_session(&settings)
            .with_subscriber(Dispatch::new(subscriber))
            .await;
        let error = outcome.err().ok_or("connected")?;
        let shown = std::iter::successors(Some(&error as &(dyn Error + 'static)), |inner| (*inner).source())
            .map(|inner| format!("{inner} {inner:?}"))
            .collect::<Vec<_>>()
            .join(" | ");
        let logs = String::from_utf8(captured.lock().map_err(|poisoned| poisoned.to_string())?.clone())?;
        for text in [&shown, &logs] {
            assert!(!text.contains(MARKER) && !text.contains(ESCAPE) && !text.contains("u{1b}"), "{text}");
        }
        assert!(logs.len() < LOG_BYTES_BOUND, "{} log bytes", logs.len());
    }
    Ok(())
}
