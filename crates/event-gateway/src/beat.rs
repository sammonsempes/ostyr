//! One line per machine on the event stream saying it was there and which agent version it announced, dated by its heartbeat.


use crate::error::GatewayError;
use crate::model::{BeatDesk, BeatEnd, BeatLine, Gateway, Refusals, SummaryTask};
use crate::publish::{check_identity, message_id, publish_one, Outgoing, TENANT_FIELD};
use crate::session::{session_for, settings_of};
use agent_channel::model::Identity;
use agent_channel::outcome::timestamp_text;
use agent_channel::types::BeatSink;
use bytes::Bytes;
use core_audit::ecs::ECS_VERSION;
use futures_util::stream::{self, StreamExt};
use serde_json::json;
use siem_ingest::nats::millis;
use siem_ingest::tenant::EVENTS_SUBJECT_PREFIX;
use siem_ingest::types::ClockFn;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::time::{timeout, Instant};
use tracing::warn;


pub const BEAT_DATASET: &str = "ostyr.agent.beat";


/// The package the version is that of: `package.*` are columns of the events table, `agent.version` is not.
pub const BEAT_PACKAGE: &str = "ostyr-agent";


pub const NANOS_PER_MILLI: i128 = 1_000_000;


/// The rank in the message id: above any line of a batch, so a beat never has the id of an event of the same agent.
pub const BEAT_INDEX: usize = u32::MAX as usize;


/// A machine gives at most one line in this time; its heartbeats are 30 to 60 s apart.
pub const BEAT_SPACING: Duration = Duration::from_secs(25);


/// Machines remembered at once.
pub const MAX_BEAT_AGENTS: usize = 10_000;


/// Lines waiting behind the one being published.
pub const BEAT_QUEUE: usize = 1024;


/// A line older than this when its turn comes is dropped.
pub const MAX_BEAT_AGE: Duration = Duration::from_secs(60);


/// No code holding the lock can panic, so a poisoned lock still guards consistent data.
pub fn lock_told(desk: &BeatDesk) -> MutexGuard<'_, HashMap<Identity, Instant>> {
    desk.told.lock().unwrap_or_else(PoisonError::into_inner)
}


pub fn beat_counter(refusals: &Refusals, end: BeatEnd) -> &AtomicU64 {
    match end {
        BeatEnd::Published => &refusals.beats_published,
        BeatEnd::Skipped => &refusals.beats_skipped,
        BeatEnd::Refused => &refusals.beats_refused,
        BeatEnd::TableFull => &refusals.beats_table_full,
        BeatEnd::QueueFull => &refusals.beats_queue_full,
        BeatEnd::Late => &refusals.beats_late,
        BeatEnd::Failed => &refusals.beats_failed,
    }
}


/// Counts the end of one heartbeat, and apart those that lost their line.
pub fn count_beat(refusals: &Refusals, end: BeatEnd) {
    beat_counter(refusals, end).fetch_add(1, Ordering::SeqCst);
    if matches!(end, BeatEnd::TableFull | BeatEnd::QueueFull | BeatEnd::Late | BeatEnd::Failed) {
        refusals.beats_lost.fetch_add(1, Ordering::SeqCst);
    }
}


/// One warning per summary when heartbeats lost their line: the machines they came from may look absent.
pub fn log_lost_beats(refusals: &Refusals) {
    let lost = refusals.beats_lost.swap(0, Ordering::SeqCst);
    if lost > 0 {
        warn!(lost, "heartbeats not published since the last line, their machines may look absent");
    }
}


/// True when the table has or can get a place for the machine: a full one first forgets, in one pass, every machine whose spacing is over.
pub fn has_place(told: &mut HashMap<Identity, Instant>, identity: &Identity, now: Instant) -> bool {
    let known = told.contains_key(identity);
    if !known && told.len() >= MAX_BEAT_AGENTS {
        told.retain(|_machine, last| now.duration_since(*last) < BEAT_SPACING);
    }
    known || told.len() < MAX_BEAT_AGENTS
}


/// Queues the line of one heartbeat, dated now, without ever waiting; the reason when there is none. Only a queued line starts the spacing.
pub fn queue_beat(desk: &BeatDesk, identity: &Identity, version: &str) -> Option<BeatEnd> {
    let mut told = lock_told(desk);
    let (heard, time) = (Instant::now(), (desk.clock)());
    if check_identity(identity).is_err() {
        Some(BeatEnd::Refused)
    } else if told.get(identity).is_some_and(|last| heard.duration_since(*last) < BEAT_SPACING) {
        Some(BeatEnd::Skipped)
    } else if !has_place(&mut told, identity, heard) {
        Some(BeatEnd::TableFull)
    } else {
        let line = BeatLine {
            identity: identity.clone(),
            version: version.to_owned(),
            at: timestamp_text(time),
            millis: u64::try_from(time.unix_timestamp_nanos() / NANOS_PER_MILLI).unwrap_or(0),
            heard,
        };
        match desk.queue.try_send(line) {
            Ok(()) => {
                told.insert(identity.clone(), heard);
                None
            }
            Err(_full) => Some(BeatEnd::QueueFull),
        }
    }
}


/// The event of one heartbeat: tenant and agent from the certificate, the time of the heartbeat, never the one of the publication.
pub fn beat_event(line: &BeatLine) -> Outgoing {
    let event = json!({
        "@timestamp": line.at,
        "ecs": {"version": ECS_VERSION},
        "event": {"kind": "state", "category": ["package"], "type": ["info"], "dataset": BEAT_DATASET},
        "package": {"name": BEAT_PACKAGE, "version": line.version},
        TENANT_FIELD: line.identity.tenant,
    });
    Outgoing {
        subject: format!("{EVENTS_SUBJECT_PREFIX}.{}", line.identity.tenant),
        id: message_id(&line.identity, line.millis, BEAT_INDEX),
        payload: Bytes::from(event.to_string()),
    }
}


/// Publishes on the shared session; it takes no in-flight place and counts in no window of the events.
pub async fn send_beat(gateway: &Gateway, line: &BeatLine) -> Result<(), GatewayError> {
    let settings = settings_of(gateway);
    let deadline = millis(settings.connect_timeout_ms + settings.publish_timeout_ms);
    let sending = async {
        let (_client, jetstream) = session_for(gateway, &settings).await?;
        publish_one(&jetstream, beat_event(line)).await
    };
    timeout(deadline, sending).await.map_err(GatewayError::Timeout).and_then(|sent| sent)
}


/// One line's turn: too old, it is dropped; a publish that fails is never tried again, the next heartbeat comes within a minute.
pub async fn publish_beat(gateway: &Gateway, line: BeatLine) -> BeatEnd {
    if line.heard.elapsed() > MAX_BEAT_AGE {
        BeatEnd::Late
    } else if send_beat(gateway, &line).await.is_ok() {
        BeatEnd::Published
    } else {
        BeatEnd::Failed
    }
}


/// Publishes the queued lines one after the other, in their order, until every sender is gone.
pub async fn publish_beats(gateway: Arc<Gateway>, queue: mpsc::Receiver<BeatLine>) {
    stream::unfold(queue, |mut waiting| async move { waiting.recv().await.map(|line| (line, waiting)) })
        .for_each(|line| async {
            let end = publish_beat(&gateway, line).await;
            count_beat(&gateway.refusals, end);
        })
        .await;
}


pub fn new_desk(refusals: &Arc<Refusals>, clock: Box<ClockFn>) -> (BeatDesk, mpsc::Receiver<BeatLine>) {
    let (queue, waiting) = mpsc::channel(BEAT_QUEUE);
    let desk = BeatDesk {
        refusals: Arc::clone(refusals),
        clock,
        told: Mutex::default(),
        queue,
    };
    (desk, waiting)
}


/// The channel's heartbeat listener and the task behind it, which stops when dropped: no line is awaited at the stop.
pub fn start_beats(gateway: &Arc<Gateway>, clock: Box<ClockFn>) -> (BeatSink, SummaryTask) {
    let (desk, waiting) = new_desk(&gateway.refusals, clock);
    let handle = tokio::spawn(publish_beats(Arc::clone(gateway), waiting));
    let sink: BeatSink = Arc::new(move |identity, version| {
        if let Some(end) = queue_beat(&desk, identity, version) {
            count_beat(&desk.refusals, end);
        }
    });
    (sink, SummaryTask { handle })
}
