use crate::beat::log_lost_beats;
use crate::budget::{check_room, line_cost, lock_costs, log_unnamed, pay, warn_over_budget};
use crate::error::{encode_failed, not_an_object, GatewayError};
use crate::model::{Gateway, GatewaySettings, Planned, RefusalCounts, Refusals, Slot, SummaryTask, ValueScan};
use crate::session::{session_for, settings_of};
use crate::shell_gate::clear_warned;
use agent_channel::error::SinkRefusal;
use agent_channel::model::Identity;
use agent_channel::proto::EventBatch;
use agent_channel::types::{BoxError, EventSink};
use async_nats::header::NATS_MESSAGE_ID;
use async_nats::jetstream::context::PublishError;
use async_nats::jetstream::Context;
use async_nats::HeaderMap;
use bytes::Bytes;
use futures_util::future::try_join_all;
use futures_util::stream::{self, StreamExt};
use serde_json::{Map, Value};
use siem_ingest::nats::millis;
use siem_ingest::settings::DEFAULT_MAX_TENANT_BYTES;
use siem_ingest::tenant::{is_tenant_char, tenant_from_subject, EVENTS_SUBJECT_PREFIX};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;
use tracing::{debug, info, warn};


/// The top-level field an event may claim a tenant in; the identity tenant always wins.
pub const TENANT_FIELD: &str = "tenant";


/// Bytes a header block adds to a message: the status line, the header name and the line ends.
pub const HEADER_OVERHEAD: usize = 32;


/// Values one event may hold, itself included; the largest event of our agents holds about 420.
pub const MAX_EVENT_VALUES: usize = 4096;


/// One event ready to publish.
pub struct Outgoing {
    pub subject: String,
    pub id: String,
    pub payload: Bytes,
}


/// Takes one in-flight place, or refuses at once: the agent resends after its backoff.
pub fn admit(counter: &Arc<AtomicUsize>, max: usize) -> Result<Slot, GatewayError> {
    let before = counter.fetch_add(1, Ordering::SeqCst);
    let slot = Slot {
        counter: Arc::clone(counter),
    };
    if before >= max {
        Err(GatewayError::Busy { max })
    } else {
        Ok(slot)
    }
}


/// The tenant and agent id go into a NATS subject and a message id, so only the subject token characters pass.
pub fn check_identity(identity: &Identity) -> Result<(), GatewayError> {
    let subject = format!("{EVENTS_SUBJECT_PREFIX}.{}", identity.tenant);
    let tenant_usable = tenant_from_subject(&subject, EVENTS_SUBJECT_PREFIX, DEFAULT_MAX_TENANT_BYTES).is_ok();
    if tenant_usable && !identity.agent_id.is_empty() && identity.agent_id.chars().all(is_tenant_char) {
        Ok(())
    } else {
        Err(GatewayError::Identity)
    }
}


/// The events of a batch: one per non-empty line of `ecs_json`.
pub fn events_of(ecs_json: &[u8]) -> Vec<&[u8]> {
    ecs_json.split(|byte| *byte == b'\n').filter(|line| !line.is_empty()).collect()
}


/// Outside a text, each `,`, `{` and `[` announces at most one value; a text hides its marks, and a `\` in it hides the next byte.
pub fn scan_byte(scan: ValueScan, byte: &u8) -> Result<ValueScan, GatewayError> {
    let next = match (scan.in_text, byte) {
        _ if scan.escaped => ValueScan { escaped: false, ..scan },
        (true, b'\\') => ValueScan { escaped: true, ..scan },
        (in_text, b'"') => ValueScan { in_text: !in_text, ..scan },
        (false, b',' | b'{' | b'[') => ValueScan {
            count: scan.count + 1,
            ..scan
        },
        _ => scan,
    };
    if next.count > MAX_EVENT_VALUES {
        Err(GatewayError::TooManyValues { max: MAX_EVENT_VALUES })
    } else {
        Ok(next)
    }
}


/// Never fewer than the values a decode of these bytes would build, without any allocation; stops once over `MAX_EVENT_VALUES`.
pub fn count_values(event: &[u8]) -> Result<usize, GatewayError> {
    let root_alone = ValueScan {
        in_text: false,
        escaped: false,
        count: 1,
    };
    event.iter().try_fold(root_alone, scan_byte).map(|scan| scan.count)
}


/// Counted, then parsed as exactly one JSON object and re-encoded with the identity tenant written over `tenant`; anything else is refused.
pub fn forced_payload(event: &[u8], tenant: &str) -> Result<Bytes, GatewayError> {
    count_values(event)?;
    let mut fields = serde_json::from_slice::<Map<String, Value>>(event).map_err(not_an_object)?;
    fields.insert(TENANT_FIELD.to_owned(), Value::String(tenant.to_owned()));
    serde_json::to_vec(&fields).map(Bytes::from).map_err(encode_failed)
}


/// `<tenant>:<agent id>:<sequence>:<index>`: a replay of a batch gets the same ids, so the stream's duplicate window drops it.
pub fn message_id(identity: &Identity, sequence: u64, index: usize) -> String {
    format!("{}:{}:{sequence}:{index}", identity.tenant, identity.agent_id)
}


/// One event built and size-checked; its index is its line rank in the batch, so a replay gets the same ids.
pub fn plan_event(identity: &Identity, sequence: u64, max_payload: usize, (event, index): (&[u8], usize)) -> Result<Outgoing, GatewayError> {
    let payload = forced_payload(event, &identity.tenant)?;
    let id = message_id(identity, sequence, index);
    let size = payload.len() + id.len() + HEADER_OVERHEAD;
    if size > max_payload {
        Err(GatewayError::PayloadTooLarge { size, max: max_payload })
    } else {
        Ok(Outgoing {
            subject: format!("{EVENTS_SUBJECT_PREFIX}.{}", identity.tenant),
            id,
            payload,
        })
    }
}


/// The bytes a line became, id and header included; one too large for the server was written too, one refused before that never was.
pub fn written_size(outcome: &Result<Outgoing, GatewayError>) -> usize {
    match outcome {
        Ok(event) => event.payload.len() + event.id.len() + HEADER_OVERHEAD,
        Err(GatewayError::PayloadTooLarge { size, .. }) => *size,
        Err(_) => 0,
    }
}


/// Adds one line to the plan with its cost: an event refused alone is counted by kind, paid all the same, and only the first refusal is kept.
pub fn add_to_plan(mut plan: Planned, (received, outcome): (usize, Result<Outgoing, GatewayError>)) -> Planned {
    plan.cost = plan.cost.saturating_add(line_cost(received, written_size(&outcome)));
    match outcome {
        Ok(event) => plan.events.push(event),
        Err(error) => {
            match error {
                GatewayError::PayloadTooLarge { .. } => plan.too_large += 1,
                GatewayError::TooManyValues { .. } => plan.too_many_values += 1,
                _ => plan.not_an_object += 1,
            }
            plan.first_refusal = plan.first_refusal.take().or(Some(error));
        }
    }
    plan
}


/// The events of the batch, built and checked before anything is published; one that is no object, holds too much or does not fit is skipped alone.
pub fn outgoing_events(identity: &Identity, batch: &EventBatch, settings: &GatewaySettings, max_payload: usize) -> Result<Planned, GatewayError> {
    check_identity(identity)?;
    let events = events_of(&batch.ecs_json);
    if events.len() > settings.max_events_per_batch {
        Err(GatewayError::TooManyEvents {
            count: events.len(),
            max: settings.max_events_per_batch,
        })
    } else {
        Ok(events
            .into_iter()
            .zip(0..)
            .map(|pair| (pair.0.len(), plan_event(identity, batch.sequence, max_payload, pair)))
            .fold(Planned::default(), add_to_plan))
    }
}


/// Counts the events refused alone.
pub fn count_event_refusals(refusals: &Refusals, plan: &Planned) {
    refusals.events_not_an_object.fetch_add(plan.not_an_object, Ordering::SeqCst);
    refusals.events_too_large.fetch_add(plan.too_large, Ordering::SeqCst);
    refusals.events_too_many_values.fetch_add(plan.too_many_values, Ordering::SeqCst);
}


/// One line per batch that had an event refused alone: counts and the first refusal's fixed text, never event text.
pub fn log_event_refusals(identity: &Identity, sequence: u64, plan: &Planned) {
    if plan.not_an_object + plan.too_large + plan.too_many_values > 0 {
        let first = plan.first_refusal.as_ref().map_or_else(String::new, ToString::to_string);
        let (malformed, too_large, too_many_values) = (plan.not_an_object, plan.too_large, plan.too_many_values);
        warn!(tenant = %identity.tenant, agent = %identity.agent_id, sequence, malformed, too_large, too_many_values, first, "events refused alone");
    }
}


/// Sends one event and waits for the stream's confirmation.
pub async fn publish_one(jetstream: &Context, event: Outgoing) -> Result<(), GatewayError> {
    let mut headers = HeaderMap::new();
    headers.insert(NATS_MESSAGE_ID, event.id.as_str());
    let confirmation = jetstream
        .publish_with_headers(event.subject, headers, event.payload)
        .await
        .map_err(publish_failure)?;
    confirmation.await.map(|_| ()).map_err(publish_failure)
}


/// Only the fixed kind is kept: the ack payload and the server's error description are peer text and are dropped.
pub fn publish_failure(error: PublishError) -> GatewayError {
    GatewayError::Publish(error.kind())
}


/// Connect, check, pay, publish every event and wait for every confirmation; a publish that fails keeps its cost.
pub async fn deliver(gateway: &Gateway, settings: &Arc<GatewaySettings>, identity: &Identity, batch: &EventBatch) -> Result<(), GatewayError> {
    let (client, jetstream) = session_for(gateway, settings).await?;
    let plan = outgoing_events(identity, batch, settings, client.max_payload())?;
    let budget = settings.max_agent_cost_per_minute;
    pay(&mut lock_costs(&gateway.costs), identity, plan.cost, budget, Instant::now())?;
    count_event_refusals(&gateway.refusals, &plan);
    log_event_refusals(identity, batch.sequence, &plan);
    let planned = !plan.events.is_empty();
    count_attempt(gateway, planned);
    let outcome = try_join_all(plan.events.into_iter().map(|event| publish_one(&jetstream, event)))
        .await
        .map(|_| ());
    count_confirmation(gateway, planned, &outcome);
    outcome
}


/// A batch with at least one event to publish is an attempt of the heartbeat window; refusals before the publish count in neither counter.
pub fn count_attempt(gateway: &Gateway, planned: bool) {
    gateway.window_attempted.fetch_add(u64::from(planned), Ordering::SeqCst);
}


/// A planned batch whose every event JetStream confirmed is a confirmation of the heartbeat window and a batch of the next `log_published` line.
pub fn count_confirmation(gateway: &Gateway, planned: bool, outcome: &Result<(), GatewayError>) {
    let confirmed = u64::from(planned && outcome.is_ok());
    gateway.window_confirmed.fetch_add(confirmed, Ordering::SeqCst);
    gateway.refusals.batches_published.fetch_add(confirmed, Ordering::SeqCst);
}


/// Publishes a whole batch under one deadline and one in-flight place; the batch is acknowledged only when this returns `Ok`.
pub async fn publish_batch(gateway: &Gateway, identity: &Identity, batch: &EventBatch) -> Result<(), GatewayError> {
    let outcome = try_publish(gateway, identity, batch).await;
    if let Err(error) = &outcome {
        count_refusal(&gateway.refusals, error);
    }
    outcome
}


/// The counter of a refusal kind; failures of NATS itself are not refusals.
pub fn counter_for<'a>(refusals: &'a Refusals, error: &GatewayError) -> Option<&'a AtomicU64> {
    match error {
        GatewayError::NotAnObject { .. } => Some(&refusals.not_an_object),
        GatewayError::PayloadTooLarge { .. } => Some(&refusals.payload_too_large),
        GatewayError::TooManyEvents { .. } => Some(&refusals.too_many_events),
        GatewayError::Identity => Some(&refusals.invalid_identity),
        GatewayError::Busy { .. } => Some(&refusals.busy),
        GatewayError::BackingOff => Some(&refusals.backing_off),
        GatewayError::OverBudget { .. } => Some(&refusals.over_budget),
        _ => None,
    }
}


pub fn count_refusal(refusals: &Refusals, error: &GatewayError) {
    counter_for(refusals, error).iter().for_each(|counter| {
        counter.fetch_add(1, Ordering::SeqCst);
    });
}


pub fn refusal_counts(refusals: &Refusals) -> RefusalCounts {
    RefusalCounts {
        not_an_object: refusals.not_an_object.load(Ordering::SeqCst),
        payload_too_large: refusals.payload_too_large.load(Ordering::SeqCst),
        too_many_events: refusals.too_many_events.load(Ordering::SeqCst),
        invalid_identity: refusals.invalid_identity.load(Ordering::SeqCst),
        busy: refusals.busy.load(Ordering::SeqCst),
        backing_off: refusals.backing_off.load(Ordering::SeqCst),
        over_budget: refusals.over_budget.load(Ordering::SeqCst),
        events_not_an_object: refusals.events_not_an_object.load(Ordering::SeqCst),
        events_too_large: refusals.events_too_large.load(Ordering::SeqCst),
        events_too_many_values: refusals.events_too_many_values.load(Ordering::SeqCst),
        orders_delivered: refusals.orders_delivered.load(Ordering::SeqCst),
        orders_oversized: refusals.orders_oversized.load(Ordering::SeqCst),
        orders_busy: refusals.orders_busy.load(Ordering::SeqCst),
        orders_backing_off: refusals.orders_backing_off.load(Ordering::SeqCst),
        orders_failed: refusals.orders_failed.load(Ordering::SeqCst),
        packages_served: refusals.packages_served.load(Ordering::SeqCst),
        packages_bytes: refusals.packages_bytes.load(Ordering::SeqCst),
        packages_refused_name: refusals.packages_refused_name.load(Ordering::SeqCst),
        packages_refused_unset: refusals.packages_refused_unset.load(Ordering::SeqCst),
        packages_refused_missing: refusals.packages_refused_missing.load(Ordering::SeqCst),
        packages_refused_symlink: refusals.packages_refused_symlink.load(Ordering::SeqCst),
        packages_refused_not_regular: refusals.packages_refused_not_regular.load(Ordering::SeqCst),
        packages_refused_size: refusals.packages_refused_size.load(Ordering::SeqCst),
        packages_refused_link: refusals.packages_refused_link.load(Ordering::SeqCst),
        packages_refused_owner: refusals.packages_refused_owner.load(Ordering::SeqCst),
        packages_refused_mode: refusals.packages_refused_mode.load(Ordering::SeqCst),
        packages_refused_directory: refusals.packages_refused_directory.load(Ordering::SeqCst),
        packages_refused_unavailable: refusals.packages_refused_unavailable.load(Ordering::SeqCst),
        desktop_relayed: refusals.desktop_relayed.load(Ordering::SeqCst),
        desktop_no_responder: refusals.desktop_no_responder.load(Ordering::SeqCst),
        desktop_timeout: refusals.desktop_timeout.load(Ordering::SeqCst),
        desktop_over_cap: refusals.desktop_over_cap.load(Ordering::SeqCst),
        desktop_bad_identity: refusals.desktop_bad_identity.load(Ordering::SeqCst),
        desktop_reply_oversized: refusals.desktop_reply_oversized.load(Ordering::SeqCst),
        desktop_failed: refusals.desktop_failed.load(Ordering::SeqCst),
        shell_gate_added: refusals.shell_gate_added.load(Ordering::SeqCst),
        shell_gate_mismatch: refusals.shell_gate_mismatch.load(Ordering::SeqCst),
        shell_gate_expired: refusals.shell_gate_expired.load(Ordering::SeqCst),
        shell_gate_lifetime: refusals.shell_gate_lifetime.load(Ordering::SeqCst),
        shell_gate_full: refusals.shell_gate_full.load(Ordering::SeqCst),
        shell_gate_duplicate: refusals.shell_gate_duplicate.load(Ordering::SeqCst),
        shell_gate_tenant_full: refusals.shell_gate_tenant_full.load(Ordering::SeqCst),
        shell_gate_invalid: refusals.shell_gate_invalid.load(Ordering::SeqCst),
        shell_claim_relayed: refusals.shell_claim_relayed.load(Ordering::SeqCst),
        shell_claim_no_responder: refusals.shell_claim_no_responder.load(Ordering::SeqCst),
        shell_claim_timeout: refusals.shell_claim_timeout.load(Ordering::SeqCst),
        shell_claim_over_cap: refusals.shell_claim_over_cap.load(Ordering::SeqCst),
        shell_claim_bad_identity: refusals.shell_claim_bad_identity.load(Ordering::SeqCst),
        shell_claim_reply_oversized: refusals.shell_claim_reply_oversized.load(Ordering::SeqCst),
        shell_claim_failed: refusals.shell_claim_failed.load(Ordering::SeqCst),
        shell_claim_no_gate: refusals.shell_claim_no_gate.load(Ordering::SeqCst),
        shell_sessions: refusals.shell_sessions.load(Ordering::SeqCst),
        shell_bytes_out: refusals.shell_bytes_out.load(Ordering::SeqCst),
        shell_bytes_in: refusals.shell_bytes_in.load(Ordering::SeqCst),
        shell_bad_message: refusals.shell_bad_message.load(Ordering::SeqCst),
        shell_nats_failed: refusals.shell_nats_failed.load(Ordering::SeqCst),
        shell_slow_consumer: refusals.shell_slow_consumer.load(Ordering::SeqCst),
        shell_platform_dead: refusals.shell_platform_dead.load(Ordering::SeqCst),
        shell_refused: refusals.shell_refused.load(Ordering::SeqCst),
        beats_published: refusals.beats_published.load(Ordering::SeqCst),
        beats_skipped: refusals.beats_skipped.load(Ordering::SeqCst),
        beats_refused: refusals.beats_refused.load(Ordering::SeqCst),
        beats_table_full: refusals.beats_table_full.load(Ordering::SeqCst),
        beats_queue_full: refusals.beats_queue_full.load(Ordering::SeqCst),
        beats_late: refusals.beats_late.load(Ordering::SeqCst),
        beats_failed: refusals.beats_failed.load(Ordering::SeqCst),
    }
}


/// One line for the batches confirmed since the last one, over all agents, and none when there were none.
pub fn log_published(refusals: &Refusals) {
    let batches = refusals.batches_published.swap(0, Ordering::SeqCst);
    if batches > 0 {
        info!(batches, "batches published since the last line");
    }
}


/// Logs the counters and returns what was logged.
pub fn log_summary(refusals: &Refusals) -> RefusalCounts {
    let counts = refusal_counts(refusals);
    clear_warned(refusals);
    log_unnamed(refusals);
    log_published(refusals);
    log_lost_beats(refusals);
    info!(?counts, "refused batches since the start");
    counts
}


/// Logs the refusal counters every `period` until the returned task is dropped.
pub fn spawn_summary(refusals: Arc<Refusals>, period: Duration) -> SummaryTask {
    let ticks = stream::unfold((), move |()| async move {
        tokio::time::sleep(period).await;
        Some(((), ()))
    });
    let handle = tokio::spawn(ticks.for_each(move |()| {
        let shared = Arc::clone(&refusals);
        async move {
            log_summary(&shared);
        }
    }));
    SummaryTask { handle }
}


/// An agent over its budget is refused before a place is taken and before anything is parsed.
pub async fn try_publish(gateway: &Gateway, identity: &Identity, batch: &EventBatch) -> Result<(), GatewayError> {
    let settings = settings_of(gateway);
    let budget = settings.max_agent_cost_per_minute;
    check_room(&mut lock_costs(&gateway.costs), identity, budget, Instant::now())?;
    let _slot = admit(&gateway.in_flight, settings.max_in_flight_batches)?;
    let deadline = millis(settings.connect_timeout_ms + settings.publish_timeout_ms);
    tokio::time::timeout(deadline, deliver(gateway, &settings, identity, batch))
        .await
        .map_err(GatewayError::Timeout)
        .and_then(|delivered| delivered)
}


pub fn log_refusal(identity: &Identity, error: &GatewayError) {
    warn!(tenant = %identity.tenant, agent = %identity.agent_id, %error, "a batch was not published");
}


/// Tells a refused batch: each time, but once per summary interval for an agent over its budget.
pub fn tell_refusal(refusals: &Refusals, identity: &Identity, error: &GatewayError) {
    match error {
        GatewayError::OverBudget { max } => warn_over_budget(refusals, identity, *max),
        _ => log_refusal(identity, error),
    }
}


/// The error the channel gets: over budget is the channel's own refusal, which it does not warn about.
pub fn channel_error(error: GatewayError) -> BoxError {
    match error {
        GatewayError::OverBudget { .. } => BoxError::from(SinkRefusal::OverBudget),
        other => BoxError::from(other),
    }
}


/// The agent channel sink: `Ok` only after JetStream confirmed every event of the batch.
pub fn gateway_sink(shared: Arc<Gateway>) -> EventSink {
    Box::new(move |identity, batch| {
        let gateway = Arc::clone(&shared);
        Box::pin(async move {
            let outcome = publish_batch(&gateway, &identity, &batch).await;
            if let Err(error) = &outcome {
                tell_refusal(&gateway.refusals, &identity, error);
            } else {
                debug!(tenant = %identity.tenant, sequence = batch.sequence, "a batch was published");
            }
            outcome.map_err(channel_error)
        })
    })
}
