use crate::identity::REFUSAL_CLASS_COUNT;
use crate::settings::IngestSettings;
use crate::types::{AckFn, AckToken, ClockFn, CutSenders, DeadLetterFn, FetchFn, PendingMap, ProgressFn, SenderKey, SinkFn, SleepFn};
use core_config::reload::ReloadEngine;
use serde::Deserialize;
use serde_json::error::Category;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use time::OffsetDateTime;


/// Bus payload, tenant (from the authenticated producer, never the payload) and ack token; no `Debug`, so logs never print event bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct Message {
    pub tenant: String,
    pub payload: Vec<u8>,
    pub token: AckToken,
    pub identity: Option<Identity>,
    pub agent_id: Option<String>,
}


/// The server-assigned identity of a stored message: its stream sequence and the stream's stored time (it separates a recreated stream).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Identity {
    pub sequence: u64,
    pub stored_nanos: u64,
}


/// A validated payload as the sink receives it; no `Debug`, so a log never prints event bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct Document {
    pub payload: Vec<u8>,
    pub timestamp: OffsetDateTime,
    pub identity: Option<Identity>,
    pub agent_id: Option<String>,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeadLetter {
    pub token: AckToken,
    pub reason: String,
}


/// The parts of an ECS document the batcher requires; every other field is left to the sink.
#[derive(Debug, Deserialize)]
pub struct EcsEnvelope {
    #[serde(rename = "@timestamp", with = "time::serde::rfc3339")]
    pub timestamp: OffsetDateTime,
    pub ecs: EcsVersion,
    pub event: serde_json::Map<String, serde_json::Value>,
}


/// Only `event.dataset`, read to skip the host metrics; every other field is ignored.
#[derive(Deserialize)]
pub struct DatasetProbe {
    pub event: Option<DatasetPart>,
}


#[derive(Deserialize)]
pub struct DatasetPart {
    pub dataset: Option<String>,
}


#[derive(Debug, Deserialize)]
pub struct EcsVersion {
    pub version: String,
}


#[derive(Default)]
pub struct Batch {
    pub tenant: Option<String>,
    pub documents: Vec<(AckToken, Document)>,
    pub dead: Vec<DeadLetter>,
    pub skipped: Vec<AckToken>,
    pub bytes: usize,
    pub opened_at: Option<OffsetDateTime>,
}


/// `acknowledge` is safe to ack on the bus; `unacknowledged` must be redelivered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlushReport {
    pub tenant: String,
    pub acknowledge: Vec<AckToken>,
    pub unacknowledged: Vec<AckToken>,
    pub dead_letters: Vec<DeadLetter>,
    pub delivered: usize,
    pub skipped: usize,
    pub sink_error: Option<String>,
}


/// One bus message as handed over: the subject carries the tenant, `message_ids` every `Nats-Msg-Id` value, `stored_nanos` the stored time, `stream_sequence` the stream sequence.
pub struct Delivery {
    pub subject: String,
    pub payload: Vec<u8>,
    pub token: AckToken,
    pub message_ids: Vec<String>,
    pub stored_nanos: Option<u64>,
    pub stream_sequence: Option<u64>,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AckAction {
    Ack,
    Nak,
}


/// Messages whose gateway header gave no usable agent id, by `IdentityRefusal` class in `REFUSAL_CLASSES` order; their rows hold an empty `agent.id`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct IdentityCounts {
    pub classes: [u64; REFUSAL_CLASS_COUNT],
}


#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct CycleReport {
    pub fetched: usize,
    pub refused: usize,
    pub acknowledged: usize,
    pub redelivered: usize,
    pub dead_lettered: usize,
    pub dead_letter_failed: usize,
    pub skipped: usize,
    pub ack_failures: usize,
    pub pull_byte_cap: u64,
    pub head_pulled_alone: u64,
    pub lost: u64,
    pub identity: IdentityCounts,
}


#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct LoopReport {
    pub cycles: u64,
    pub fetch_failures: u64,
    pub host_metrics_skipped: u64,
    pub dead_lettered: u64,
    pub dead_letter_failed: u64,
    pub dead_letter_backoffs: u64,
    pub pull_byte_cap: u64,
    pub head_pulled_alone: u64,
    pub lost: u64,
    pub identity: IdentityCounts,
}


pub struct Wiring {
    pub fetch: Box<FetchFn>,
    pub ack: Box<AckFn>,
    pub dead_letter: Box<DeadLetterFn>,
    pub progress: Arc<ProgressFn>,
    pub pulls: Arc<PullCounts>,
}


/// The batcher fed by the bus; `pending` keeps each in-flight message for dead-lettering, `carry` the ones refused until a flush.
pub struct Pipeline {
    pub batcher: Batcher,
    pub wiring: Wiring,
    pub pending: PendingMap,
    pub carry: Vec<Message>,
    pub dead_groups: DeadGroups,
    pub cut_senders: CutSenders,
}


pub struct Batcher {
    pub settings: Arc<ReloadEngine<IngestSettings>>,
    pub batch: Batch,
    pub sink: Box<SinkFn>,
    pub clock: Box<ClockFn>,
    pub sleep: Box<SleepFn>,
}


/// One NATS connection with its durable consumer; `held` keeps each delivered message until its acknowledgement.
pub struct Session {
    pub client: async_nats::Client,
    pub jetstream: async_nats::jetstream::Context,
    pub consumer: async_nats::jetstream::consumer::PullConsumer,
    pub held: HashMap<AckToken, async_nats::jetstream::Message>,
    pub dropped: Arc<AtomicBool>,
    pub settings: Arc<IngestSettings>,
}


/// What a caller pins on the session: the consumer's filter subject and the NATS connection name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionTarget {
    pub filter_subject: String,
    pub connection_name: String,
}


/// What the `Wiring` closures share; the session is replaced after any failure, the position on the bus is kept.
pub struct Link {
    pub runtime: tokio::runtime::Runtime,
    pub settings: Arc<ReloadEngine<IngestSettings>>,
    pub target: SessionTarget,
    pub session: Mutex<Option<Session>>,
    pub next_token: AtomicU64,
    pub refused_field: Mutex<Option<&'static str>>,
    pub pulls: Arc<PullCounts>,
    pub position: Mutex<Position>,
}


/// Where the reader stands on the stream: the highest sequence seen (0: none) and the holes, as first and last sequence, not yet known to be losses.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Position {
    pub highest: u64,
    pub suspected: Vec<(u64, u64)>,
    pub unsettled: Unsettled,
}


/// The messages read and not stored yet, by stream sequence: in flight (`given`, and `holders` for the latest token of each), or handed back to the bus.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Unsettled {
    pub given: HashMap<AckToken, u64>,
    pub holders: HashMap<u64, AckToken>,
    pub handed_back: BTreeSet<u64>,
}


/// Why a message was dead-lettered; the text of each class is fixed, never payload content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeadLetterClass {
    Oversize,
    NotEcs(Category),
    OutOfRange(&'static str),
    Poison,
    PoisonGroup,
    Identity(String),
    Other,
}


/// One cycle's confirmed dead letters by `(tenant, class text)`, at most `MAX_DEAD_LETTER_GROUPS` groups; `other_groups` counts the letters beyond.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DeadGroups {
    pub groups: BTreeMap<(String, String), u64>,
    pub other_groups: u64,
}


/// What the adapter counted: byte-cap ends, heads fetched alone and lost events since the last read, all lost events, and the sequence after the last hole.
#[derive(Debug, Default)]
pub struct PullCounts {
    pub byte_cap: AtomicU64,
    pub head_alone: AtomicU64,
    pub lost: AtomicU64,
    pub lost_total: AtomicU64,
    pub lost_before: AtomicU64,
}


/// What one fetch gathered: the messages, the pulls the server ended at the byte cap, and whether a head pull ran.
pub struct Collected {
    pub messages: Vec<async_nats::jetstream::Message>,
    pub byte_cap_ends: u64,
    pub head_pulled: bool,
}


/// One pull's messages and whether the server ended it with the byte-cap status.
pub struct Pulled {
    pub messages: Vec<async_nats::jetstream::Message>,
    pub byte_cap_end: bool,
}


/// Why the service loop returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ended {
    Stopped(LoopReport),
    CycleCap(LoopReport),
}


/// The flattened row of one event, the number of subtrees skipped for a key longer than any column, and the key bytes allocated.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Flattening {
    pub flat: serde_json::Map<String, serde_json::Value>,
    pub skipped: usize,
    pub key_bytes: usize,
}


/// How many payload keys a render dropped (claims on the authoritative columns, ASCII-case variants of any other column), and what it repaired.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ClaimCounts {
    pub tenant: usize,
    pub own_tenant: usize,
    pub tenant_tier: usize,
    pub agent_id: usize,
    pub sent_at: usize,
    pub case_variants: usize,
    pub repaired: RepairCounts,
    pub received: ReceiptCounts,
    pub cut: CutCounts,
}


/// What a render cut: how many values, in which columns of the schema, and from which agents of the gateway's header.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct CutCounts {
    pub values: usize,
    pub columns: BTreeSet<&'static str>,
    pub agents: BTreeSet<Option<String>>,
}


/// What a render made of `event.ingested`: a sender's time out of bounds replaced, one that nothing can judge removed.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ReceiptCounts {
    pub ingested_replaced: usize,
    pub ingested_removed: usize,
}


/// What a render changed so that a row fits the table: lone values made lists, rows whose lists were filled, unreadable times removed.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RepairCounts {
    pub listed: usize,
    pub padded: usize,
    pub times_removed: usize,
}


/// The inserts one top-level settle may spend on splitting refused batches, and when the bus was last told the messages are still in work.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SplitBudget {
    pub inserts: usize,
    pub groups: usize,
    pub stopped: bool,
    pub last_progress: Option<OffsetDateTime>,
}


/// The settings snapshot of one split, with single attempts, and the longest time without a progress acknowledgement.
pub struct SplitRules {
    pub single: IngestSettings,
    pub interval: Duration,
}


/// One sender's rows refused as a whole, and the inserts it may still spend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SenderGroup {
    pub sender: SenderKey,
    pub rows: Vec<AckToken>,
    pub allowance: usize,
}


/// What one range became: settled, to be halved for a bad row or for its days (252), or the end of the split.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RangeVerdict {
    Settled,
    Halve,
    HalveDays,
    Stop,
}
