//! The budget of one certificate: what a line costs, who is refused and when, and what is told. The budget window and the summary interval are two clocks.


mod common;
#[path = "../../siem-ingest/tests/nats_stub/mod.rs"]
mod nats_stub;


use agent_channel::error::SinkRefusal;
use agent_channel::limits::{open_stream, system_now};
use agent_channel::model::{ChannelSettings, Counters, Identity, PushSession, ServerState};
use agent_channel::proto::EventBatch;
use agent_channel::services::acknowledge;
use agent_channel::settings::shared_settings;
use agent_channel::types::BoxError;
use common::types::TestResult;
use core_audit::error::AuditError;
use core_audit::log::{append, genesis_log};
use core_audit::model::NewEntry;
use core_config::reload::{reload, ReloadContext, ReloadEngine, ReloadOutcome};
use event_gateway::budget::{check_room, lock_costs, pay, COST_FLOOR, COST_WINDOW, MAX_WARNED_AGENTS};
use event_gateway::error::GatewayError;
use event_gateway::model::{AgentCosts, Gateway, GatewaySettings, Planned, DEFAULT_MAX_AGENT_COST, LIMIT_AGENT_COST, MIN_AGENT_COST};
use event_gateway::publish::{gateway_sink, log_summary, outgoing_events, HEADER_OVERHEAD};
use event_gateway::session::{new_gateway, session_for, settings_of};
use event_gateway::settings::open_settings;
use futures_util::stream;
use nats_stub::{kill_connections, lock, start_stub, wait_until, Stub};
use std::error::Error;
use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::mpsc::{channel, Sender};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;
use tempfile::{tempdir, TempDir};
use tokio::time::Instant;
use tonic::{Code, Status};
use tracing::subscriber::{set_default, DefaultGuard};
use tracing::Dispatch;


const HANG_GUARD: Duration = Duration::from_secs(600);


const MINUTE: Duration = Duration::from_secs(60);


const YIELDS: usize = 100_000;


const FLOOR: u64 = 2048;


const EIGHT_MIB: u64 = 8_388_608;


const NINE_MIB: u64 = 9_437_184;


const GIB: u64 = 1_073_741_824;


const SERVER_LIMIT: usize = 1_048_576;


const SMALL_SERVER_LIMIT: usize = 6_000;


const FULL_BATCH: usize = 1000;


const FULL_BATCH_COST: u64 = 2_048_000;


const LARGEST_BATCH: usize = 100_000;


const PLAIN_BYTES: usize = 5000;


const HEAVY_REPEATS: usize = 142_000;


const LONG_TEXT: usize = 1_000_000;


const GROWING_NUMBERS: usize = 1000;


const SHORT_LINES: u64 = 10;


const SHORT_LINES_COST: u64 = 20_480;


const FLEET: usize = 10_000;


const REFUSED_TIMES: u64 = 50;


const MANY_AGENTS: usize = 70;


const TWO: usize = 2;


const FOUR: usize = 4;


const FIVE: usize = 5;


const PING_MS: u64 = 600_000;


static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(tracing_subscriber::fmt().with_writer(io::sink).finish()));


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


fn capture() -> (Capture, DefaultGuard) {
    LazyLock::force(&ANCHOR);
    let kept = Capture(Arc::new(Mutex::new(Vec::new())));
    let writer = kept.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    (kept, set_default(subscriber))
}


fn warnings(kept: &Capture) -> Result<Vec<String>, Box<dyn Error + Send + Sync>> {
    let bytes = std::mem::take(&mut *kept.0.lock().map_err(|error| error.to_string())?);
    Ok(String::from_utf8(bytes)?
        .lines()
        .filter(|line| line.contains(" WARN "))
        .map(str::to_owned)
        .collect())
}


fn told(lines: &[String], text: &str) -> usize {
    lines.iter().filter(|line| line.contains(text)).count()
}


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
        ..EventBatch::default()
    }
}


/// One line that is no object, so it is refused alone, never published, and pays the bytes received.
fn junk(bytes: u64) -> Result<EventBatch, Box<dyn Error + Send + Sync>> {
    Ok(batch(1, &["x".repeat(usize::try_from(bytes)?).as_str()]))
}


/// Opens the NATS session on the running clock, then stops it: tokio's clock moves only when a test advances it: a running blocking task stops the automatic advance while real sockets are waited for.
struct Frozen {
    _release: Sender<()>,
}


async fn freeze(rig: &Rig) -> Result<Frozen, GatewayError> {
    session_for(&rig.gateway, &settings_of(&rig.gateway)).await?;
    let (release, released) = channel::<()>();
    tokio::task::spawn_blocking(move || released.recv_timeout(HANG_GUARD).is_ok());
    tokio::time::pause();
    Ok(Frozen { _release: release })
}


struct Rig {
    _dir: TempDir,
    path: PathBuf,
    port: u16,
    engine: Arc<ReloadEngine<GatewaySettings>>,
    gateway: Arc<Gateway>,
    audit: Arc<Mutex<Vec<NewEntry>>>,
}


fn yaml(port: u16, extra: &str) -> String {
    format!("nats_url: \"nats://127.0.0.1:{port}\"\nping_interval_ms: {PING_MS}\n{extra}")
}


fn budget_of(bytes: u64) -> String {
    format!("max_agent_cost_per_minute: {bytes}\n")
}


fn rig(port: u16, extra: &str) -> Result<Rig, Box<dyn Error + Send + Sync>> {
    let dir = tempdir()?;
    let path = dir.path().join("gateway.yaml");
    fs::write(&path, yaml(port, extra))?;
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
        _dir: dir,
        path,
        port,
        engine,
        gateway,
        audit,
    })
}


async fn send(rig: &Rig, who: &Identity, events: EventBatch) -> Result<(), BoxError> {
    gateway_sink(Arc::clone(&rig.gateway))(who.clone(), events).await
}


fn is_over_budget(outcome: &Result<(), BoxError>) -> bool {
    outcome
        .as_ref()
        .err()
        .and_then(|error| error.downcast_ref::<SinkRefusal>())
        .is_some_and(|refusal| *refusal == SinkRefusal::OverBudget)
}


fn spend(rig: &Rig, who: &Identity, cost: u64) -> Result<(), GatewayError> {
    pay(&mut lock_costs(&rig.gateway.costs), who, cost, u64::MAX, Instant::now())
}


fn spent(rig: &Rig, who: &Identity) -> Option<u64> {
    lock_costs(&rig.gateway.costs).spent.get(who).copied()
}


fn published(stub: &Stub) -> usize {
    lock(&stub.hub).published.len()
}


async fn eventually_in_flight(rig: &Rig, wanted: usize) -> TestResult {
    let mut reached = false;
    for _ in 0..YIELDS {
        reached = reached || rig.gateway.in_flight.load(Ordering::SeqCst) == wanted;
        if !reached {
            tokio::task::yield_now().await;
        }
    }
    if reached {
        Ok(())
    } else {
        Err("the in-flight count was not reached".into())
    }
}


#[tokio::test]
async fn an_agent_over_its_budget_is_refused_and_every_other_identity_still_publishes() -> TestResult {
    let stub = start_stub(None, |_| ())?;
    let rig = rig(stub.port, &budget_of(EIGHT_MIB))?;
    let _frozen = freeze(&rig).await?;
    let loud = identity("tenant-a", "agent-a");
    send(&rig, &loud, junk(EIGHT_MIB)?).await?;
    assert!(is_over_budget(&send(&rig, &loud, batch(1, &["{}"])).await));
    assert_eq!(published(&stub), 0);
    assert_eq!(rig.gateway.window_attempted.load(Ordering::SeqCst), 0);
    send(&rig, &identity("tenant-a", "agent-b"), batch(1, &["{}"])).await?;
    send(&rig, &identity("tenant-b", "agent-a"), batch(1, &["{}"])).await?;
    wait_until(&stub, |state| state.published.len() == TWO)?;
    let sent: Vec<String> = lock(&stub.hub)
        .published
        .iter()
        .map(|event| format!("{} {} {}", event.subject, event.headers.trim(), String::from_utf8_lossy(&event.payload)))
        .collect();
    assert_eq!((told(&sent, "events.tenant-a "), told(&sent, "events.tenant-b ")), (1, 1), "{sent:?}");
    assert_eq!(
        (told(&sent, "tenant-a:agent-b:1:0"), told(&sent, "tenant-b:agent-a:1:0")),
        (1, 1),
        "{sent:?}"
    );
    assert_eq!(told(&sent, "{\"tenant\":\"tenant-b\"}"), 1, "{sent:?}");
    kill_connections(&stub);
    Ok(())
}


fn plan_of(events: &EventBatch, max_payload: usize) -> Result<Planned, GatewayError> {
    outgoing_events(&identity("tenant-a", "agent-a"), events, &GatewaySettings::default(), max_payload)
}


#[test]
fn a_published_line_pays_its_published_size_and_never_less_than_the_floor() -> TestResult {
    let small = plan_of(&batch(1, &vec!["{}"; FULL_BATCH]), SERVER_LIMIT)?;
    assert_eq!((small.events.len(), small.cost), (FULL_BATCH, FULL_BATCH_COST));
    let plain = format!("{{\"data\":\"{}\"}}", "x".repeat(PLAIN_BYTES));
    let ordinary = plan_of(&batch(1, &[&plain]), SERVER_LIMIT)?;
    let sent = ordinary.events.first().ok_or("nothing planned")?;
    let size = sent.payload.len() + sent.id.len() + HEADER_OVERHEAD;
    assert!(size > plain.len());
    assert_eq!(ordinary.cost, u64::try_from(size)?);
    Ok(())
}


#[test]
fn a_line_that_shrinks_once_decoded_pays_the_bytes_that_were_decoded() -> TestResult {
    let line = format!("{{\"a\":\"{}\",\"a\":0}}", "x".repeat(LONG_TEXT));
    let plan = plan_of(&batch(1, &[&line]), SERVER_LIMIT)?;
    let sent = plan.events.first().ok_or("nothing planned")?;
    assert!(sent.payload.len() < COST_FLOOR);
    assert_eq!(plan.cost, u64::try_from(line.len())?);
    Ok(())
}


#[test]
fn a_line_refused_alone_pays_its_received_size_and_never_less_than_the_floor() -> TestResult {
    let short = plan_of(&batch(1, &["", "x", "", "x", "x", "x", "x", "x", "x", "x", "x", "x", ""]), SERVER_LIMIT)?;
    assert_eq!((short.not_an_object, short.cost), (SHORT_LINES, SHORT_LINES_COST));
    let cut = format!("{{\"a\":[{}", "{\"\":0},".repeat(HEAVY_REPEATS));
    let heavy = plan_of(&batch(1, &[&cut]), SERVER_LIMIT)?;
    assert_eq!((heavy.too_many_values, heavy.cost), (1, u64::try_from(cut.len())?));
    let few = format!("{{\"a\":\"{}", "x".repeat(LONG_TEXT));
    let malformed = plan_of(&batch(1, &[&few]), SERVER_LIMIT)?;
    assert_eq!((malformed.not_an_object, malformed.cost), (1, u64::try_from(few.len())?));
    Ok(())
}


#[test]
fn a_line_too_large_once_written_pays_what_was_written() -> TestResult {
    let line = format!("{{\"a\":[{}]}}", vec!["1e15"; GROWING_NUMBERS].join(","));
    let plan = plan_of(&batch(1, &[&line, "x"]), SMALL_SERVER_LIMIT)?;
    let written = match plan.first_refusal {
        Some(GatewayError::PayloadTooLarge { size, .. }) => Some(size),
        _ => None,
    };
    let size = written.ok_or("the line was not refused for its size")?;
    assert!(size > line.len());
    assert_eq!((plan.too_large, plan.cost), (1, u64::try_from(size)? + FLOOR));
    Ok(())
}


#[tokio::test]
async fn the_dearest_batch_passes_an_empty_window_and_the_next_is_refused_before_anything_is_looked_at() -> TestResult {
    let stub = start_stub(None, |_| ())?;
    let extra = format!(
        "{}max_events_per_batch: {LARGEST_BATCH}\nmax_in_flight_batches: 1\n",
        budget_of(EIGHT_MIB)
    );
    let rig = rig(stub.port, &extra)?;
    let _frozen = freeze(&rig).await?;
    let agent = identity("tenant-a", "agent-a");
    send(&rig, &agent, batch(1, &vec!["x"; LARGEST_BATCH])).await?;
    assert_eq!(spent(&rig, &agent), Some(FLOOR * u64::try_from(LARGEST_BATCH)?));
    assert!(is_over_budget(&send(&rig, &agent, batch(1, &vec!["x"; LARGEST_BATCH + 1])).await));
    rig.gateway.in_flight.fetch_add(1, Ordering::SeqCst);
    assert!(is_over_budget(&send(&rig, &agent, batch(1, &["{}"])).await));
    Ok(())
}


#[tokio::test]
async fn of_two_batches_past_the_first_check_with_room_for_one_exactly_one_is_published() -> TestResult {
    let stub = start_stub(None, |_| ())?;
    let rig = rig(stub.port, &budget_of(EIGHT_MIB))?;
    let _frozen = freeze(&rig).await?;
    let agent = identity("tenant-a", "agent-a");
    spend(&rig, &agent, EIGHT_MIB - 1)?;
    let held = rig.gateway.link.lock().await;
    let sink = gateway_sink(Arc::clone(&rig.gateway));
    let first = tokio::spawn(sink(agent.clone(), batch(1, &["{}"])));
    let second = tokio::spawn(sink(agent.clone(), batch(1, &["{}"])));
    eventually_in_flight(&rig, TWO).await?;
    drop(held);
    let outcomes = [first.await?, second.await?];
    assert_eq!(outcomes.iter().filter(|outcome| outcome.is_ok()).count(), 1);
    assert_eq!(outcomes.iter().filter(|outcome| is_over_budget(outcome)).count(), 1);
    assert_eq!(published(&stub), 1);
    assert_eq!(rig.gateway.window_attempted.load(Ordering::SeqCst), 1);
    assert_eq!(spent(&rig, &agent), Some(EIGHT_MIB - 1 + FLOOR));
    Ok(())
}


#[tokio::test]
async fn a_refused_batch_pays_nothing_and_passes_once_the_minute_is_over_never_before() -> TestResult {
    let stub = start_stub(None, |_| ())?;
    let rig = rig(stub.port, &budget_of(EIGHT_MIB))?;
    let _frozen = freeze(&rig).await?;
    let agent = identity("tenant-a", "agent-a");
    send(&rig, &agent, junk(EIGHT_MIB)?).await?;
    tokio::time::advance(MINUTE.saturating_sub(Duration::from_millis(1))).await;
    assert!(is_over_budget(&send(&rig, &agent, batch(1, &["{}"])).await));
    assert_eq!((spent(&rig, &agent), published(&stub)), (Some(EIGHT_MIB), 0));
    tokio::time::advance(Duration::from_millis(1)).await;
    send(&rig, &agent, batch(1, &["{}"])).await?;
    assert_eq!((spent(&rig, &agent), published(&stub)), (Some(FLOOR), 1));
    Ok(())
}


#[tokio::test]
async fn a_batch_is_paid_each_time_it_is_sent_even_when_its_publish_fails() -> TestResult {
    let stub = start_stub(None, |state| state.fail_publish = true)?;
    let rig = rig(stub.port, "")?;
    let _frozen = freeze(&rig).await?;
    let agent = identity("tenant-a", "agent-a");
    assert!(send(&rig, &agent, batch(1, &["{}"])).await.is_err());
    assert_eq!(spent(&rig, &agent), Some(FLOOR));
    lock(&stub.hub).fail_publish = false;
    send(&rig, &agent, batch(1, &["{}"])).await?;
    assert_eq!(spent(&rig, &agent), Some(FLOOR + FLOOR));
    Ok(())
}


fn rewrite(rig: &Rig, budget: u64) -> Result<ReloadOutcome, Box<dyn Error + Send + Sync>> {
    fs::write(&rig.path, yaml(rig.port, &budget_of(budget)))?;
    Ok(reload(&rig.engine))
}


#[tokio::test]
async fn a_reload_moves_the_budget_at_once_and_a_value_out_of_range_is_refused_and_audited() -> TestResult {
    let stub = start_stub(None, |_| ())?;
    let running = rig(stub.port, "")?;
    let _frozen = freeze(&running).await?;
    let agent = identity("tenant-a", "agent-a");
    send(&running, &agent, junk(EIGHT_MIB)?).await?;
    send(&running, &agent, batch(1, &["{}"])).await?;
    assert!(matches!(rewrite(&running, EIGHT_MIB)?, ReloadOutcome::Applied { .. }));
    assert!(is_over_budget(&send(&running, &agent, batch(1, &["{}"])).await));
    assert!(matches!(rewrite(&running, NINE_MIB)?, ReloadOutcome::Applied { .. }));
    send(&running, &agent, batch(1, &["{}"])).await?;
    for refused in [0, EIGHT_MIB - 1, GIB + 1] {
        assert!(matches!(rewrite(&running, refused)?, ReloadOutcome::Refused { .. }), "{refused}");
        assert_eq!(settings_of(&running.gateway).max_agent_cost_per_minute, NINE_MIB);
        assert!(rig(stub.port, &budget_of(refused)).is_err(), "{refused}");
    }
    assert_eq!(running.audit.lock().map_err(|error| error.to_string())?.len(), FIVE);
    assert!(matches!(rewrite(&running, GIB)?, ReloadOutcome::Applied { .. }));
    assert_eq!((MIN_AGENT_COST, LIMIT_AGENT_COST), (EIGHT_MIB, GIB));
    Ok(())
}


#[tokio::test]
async fn the_table_is_emptied_when_a_window_opens() -> TestResult {
    let mut costs = AgentCosts::default();
    let start = Instant::now();
    (0..FLEET).try_for_each(|index| pay(&mut costs, &identity("tenant-a", &format!("agent-{index}")), 1, EIGHT_MIB, start))?;
    assert_eq!(costs.spent.len(), FLEET);
    check_room(&mut costs, &identity("tenant-a", "agent-0"), 1, start + COST_WINDOW)?;
    assert!(costs.spent.is_empty());
    Ok(())
}


fn push_session(rig: &Rig, who: &Identity) -> Result<Arc<PushSession>, Status> {
    let log = genesis_log(io::sink());
    let state = Arc::new(ServerState {
        settings: shared_settings(ChannelSettings::default()),
        counters: Counters::default(),
        load: Mutex::default(),
        events: gateway_sink(Arc::clone(&rig.gateway)),
        commands: Box::new(|_identity| Box::pin(stream::empty())),
        presence: Mutex::default(),
        audit: Box::new(move |entry| append(&log, entry)),
        now: Box::new(system_now),
        beats: None,
    });
    let permit = open_stream(&state, who)?;
    Ok(Arc::new(PushSession {
        state,
        identity: who.clone(),
        permit,
    }))
}


async fn refused_status(session: &Arc<PushSession>) -> Result<Status, Box<dyn Error + Send + Sync>> {
    let answer = acknowledge(Arc::clone(session), Ok(batch(1, &["{}"]))).await;
    Ok(answer.err().ok_or("the batch was acknowledged")?)
}


#[tokio::test]
async fn an_agent_over_its_budget_is_named_once_per_summary_across_both_crates_and_counted_each_time() -> TestResult {
    let stub = start_stub(None, |_| ())?;
    let rig = rig(stub.port, "")?;
    let _frozen = freeze(&rig).await?;
    let agent = identity("tenant-a", "agent-a");
    let session = push_session(&rig, &agent)?;
    spend(&rig, &agent, DEFAULT_MAX_AGENT_COST)?;
    let (kept, _guard) = capture();
    for _ in 0..REFUSED_TIMES {
        assert_eq!(refused_status(&session).await?.code(), Code::Unavailable);
    }
    let lines = warnings(&kept)?;
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(told(&lines, "tenant=tenant-a agent=agent-a budget=25165824"), 1, "{lines:?}");
    assert_eq!(log_summary(&rig.gateway.refusals).over_budget, REFUSED_TIMES);
    assert!(warnings(&kept)?.is_empty());
    refused_status(&session).await?;
    assert_eq!(warnings(&kept)?.len(), 1);
    Ok(())
}


#[tokio::test]
async fn beyond_the_named_agents_the_summary_gives_the_number_of_the_others() -> TestResult {
    let stub = start_stub(None, |_| ())?;
    let rig = rig(stub.port, "")?;
    let _frozen = freeze(&rig).await?;
    let (kept, _guard) = capture();
    for index in 0..MANY_AGENTS {
        let agent = identity("tenant-a", &format!("agent-{index}"));
        spend(&rig, &agent, DEFAULT_MAX_AGENT_COST)?;
        refused_status(&push_session(&rig, &agent)?).await?;
    }
    assert_eq!(warnings(&kept)?.len(), MAX_WARNED_AGENTS);
    log_summary(&rig.gateway.refusals);
    let summary = warnings(&kept)?;
    assert_eq!((summary.len(), told(&summary, " unnamed=6")), (1, 1), "{summary:?}");
    log_summary(&rig.gateway.refusals);
    assert!(warnings(&kept)?.is_empty());
    Ok(())
}


#[tokio::test]
async fn any_other_refusal_is_still_told_each_time_by_both_crates_with_the_same_status() -> TestResult {
    let stub = start_stub(None, |state| state.fail_publish = true)?;
    let rig = rig(stub.port, "max_in_flight_batches: 1\n")?;
    let _frozen = freeze(&rig).await?;
    let agent = identity("tenant-a", "agent-a");
    let session = push_session(&rig, &agent)?;
    let (kept, _guard) = capture();
    let failed = refused_status(&session).await?;
    refused_status(&session).await?;
    let failures = warnings(&kept)?;
    assert_eq!(told(&failures, "a batch was not published"), TWO, "{failures:?}");
    assert_eq!(told(&failures, "event sink refused a batch"), TWO, "{failures:?}");
    rig.gateway.in_flight.fetch_add(1, Ordering::SeqCst);
    let busy = refused_status(&session).await?;
    refused_status(&session).await?;
    let refusals = warnings(&kept)?;
    assert_eq!(
        (refusals.len(), told(&refusals, "1 batches are already being published")),
        (FOUR, FOUR),
        "{refusals:?}"
    );
    spend(&rig, &agent, DEFAULT_MAX_AGENT_COST)?;
    let over = refused_status(&session).await?;
    [&failed, &busy, &over].into_iter().for_each(|status| {
        assert_eq!((status.code(), status.message()), (Code::Unavailable, "event batch not stored"));
    });
    Ok(())
}
