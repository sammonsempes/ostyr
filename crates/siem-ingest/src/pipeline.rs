use crate::batcher::{backoff_delay, flush, flush_with, push, stage, tick};
use crate::dead::{class_of_reason, log_dead_groups, log_summary, record_dead_letter, summary_due};
use crate::error::{InsertClass, InsertError, PipelineError, PushError};
use crate::heartbeat::{hold_after_loss, pause_steps, pulse_once, real_now, BeatReport, Beating, Pulse};
use crate::identity::{add_counts, agent_from_ids, count_refusal, log_identity_counts, MAX_AGENT_ID_BYTES};
use crate::model::{
    AckAction, Batcher, CycleReport, Delivery, FlushReport, Identity, LoopReport, Message, Pipeline, RangeVerdict, SplitBudget, Wiring,
};
use crate::parse::truncate_reason;
use crate::settings::IngestSettings;
use crate::tenant::{tenant_from_subject, EVENTS_SUBJECT_PREFIX};
use crate::types::{AckToken, SharedRecord, StopFn};
use core_config::heartbeat::{beat_if_reached, next_verdict, next_wait, round_start, round_verdict, Verdict, VerdictState};
use core_config::reload::current_config;
use std::collections::HashSet;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tracing::{debug, info, warn};


pub const MAX_LOOP_CYCLES: u64 = 100_000;


pub const PARTITION_CHUNK: usize = 100;


/// Inserts one `settle` may spend bisecting; a leaf is at most 18 inserts deep at `LIMIT_MAX_BATCH_MESSAGES`, so every pass settles a row.
pub const SPLIT_INSERTS: usize = 64;


const HALVES: usize = 2;


const HALVES_U64: u64 = 2;


pub const POISON_REASON: &str = "ClickHouse refused the rows of this batch as unparsable";


pub fn new_pipeline(batcher: Batcher, wiring: Wiring) -> Pipeline {
    Pipeline {
        batcher,
        wiring,
        pending: Default::default(),
        carry: Vec::new(),
        dead_groups: Default::default(),
    }
}


/// The sink error text of a batch ClickHouse refused as unparsable: retrying it can never succeed.
pub fn poison_text() -> String {
    InsertError::Class(InsertClass::ParseError).to_string()
}


/// Acknowledges or negatively acknowledges one token; a bus failure is logged and counted, the bus redelivers.
pub fn answer(pipeline: &Pipeline, token: AckToken, action: AckAction, report: &mut CycleReport) {
    match (pipeline.wiring.ack)(token, action) {
        Ok(()) if action == AckAction::Ack => report.acknowledged += 1,
        Ok(()) => report.redelivered += 1,
        Err(error) => {
            warn!(token, ?action, error = %truncate_reason(&error.to_string()), "the bus refused an acknowledgement");
            report.ack_failures += 1;
        }
    }
}


/// Publishes to the dead-letter subject first and acknowledges only after that succeeded; otherwise the message is redelivered.
pub fn dead_letter(pipeline: &mut Pipeline, token: AckToken, reason: &str, report: &mut CycleReport) {
    let message = pipeline.pending.remove(&token);
    message
        .into_iter()
        .for_each(|held| match (pipeline.wiring.dead_letter)(&held.tenant, &held.payload, reason) {
            Ok(()) => {
                report.dead_lettered += 1;
                record_dead_letter(&mut pipeline.dead_groups, &held.tenant, &class_of_reason(reason));
                answer(pipeline, token, AckAction::Ack, report);
            }
            Err(error) => {
                warn!(token, error = %truncate_reason(&error.to_string()), "dead-letter publish failed, message left for redelivery");
                report.dead_letter_failed += 1;
                answer(pipeline, token, AckAction::Nak, report);
            }
        });
}


/// Acts on a flush: dead letters are published then acknowledged, a refused batch is redelivered, or dead-lettered if unparsable.
pub fn settle_flat(pipeline: &mut Pipeline, flushed: FlushReport, report: &mut CycleReport) {
    let dead_tokens: HashSet<AckToken> = flushed.dead_letters.iter().map(|dead| dead.token).collect();
    report.skipped += flushed.skipped;
    let poison = flushed.sink_error.as_deref() == Some(poison_text().as_str());
    for dead in &flushed.dead_letters {
        dead_letter(pipeline, dead.token, &dead.reason, report);
    }
    for token in flushed.acknowledge.iter().filter(|token| !dead_tokens.contains(token)) {
        pipeline.pending.remove(token);
        answer(pipeline, *token, AckAction::Ack, report);
    }
    for token in &flushed.unacknowledged {
        if poison {
            dead_letter(pipeline, *token, POISON_REASON, report);
        } else {
            pipeline.pending.remove(token);
            answer(pipeline, *token, AckAction::Nak, report);
        }
    }
}


/// Tells the bus the held messages are still in work when the interval has passed since the last progress; false once the bus refused it.
pub fn keep_alive(pipeline: &Pipeline, budget: &mut SplitBudget, interval: Duration) -> bool {
    let now = (pipeline.batcher.clock)();
    let due = budget.last_progress.is_none_or(|last| (now - last).abs() >= interval);
    if due {
        match (pipeline.wiring.progress)() {
            Ok(()) => {
                budget.last_progress = Some(now);
                true
            }
            Err(error) => {
                let reason = truncate_reason(&error.to_string());
                warn!(error = %reason, "the bus refused an in-progress acknowledgement, the split ends");
                false
            }
        }
    } else {
        true
    }
}


/// How long the held messages may go without a progress acknowledgement: half the ack wait, less one insert's deadline.
pub fn progress_interval(settings: &IngestSettings) -> Duration {
    Duration::from_millis((settings.nats_ack_wait_ms / HALVES_U64).saturating_sub(settings.insert_timeout_ms))
}


/// What a range's flush decides: a ParseError (or a 252 over `PARTITION_CHUNK` messages) on several rows halves it, any other refusal ends the split.
pub fn range_verdict(flushed: &FlushReport) -> RangeVerdict {
    let sent = flushed.unacknowledged.len();
    match flushed.sink_error.as_deref() {
        None => RangeVerdict::Settled,
        Some(text) if text == poison_text() => {
            if sent > 1 {
                RangeVerdict::Halve
            } else {
                RangeVerdict::Settled
            }
        }
        Some(text) if text == too_many_parts_text() && sent > PARTITION_CHUNK => RangeVerdict::Halve,
        Some(_) => RangeVerdict::Stop,
    }
}


/// Sends one range as a single-attempt batch and settles it; a halved range keeps only its dead letters and skipped rows settled.
pub fn run_range(pipeline: &mut Pipeline, tokens: &[AckToken], single: &IngestSettings, report: &mut CycleReport) -> RangeVerdict {
    tokens.iter().for_each(|token| {
        let held = pipeline.pending.get(token).cloned();
        held.into_iter().for_each(|message| {
            if let Err(refusal) = stage(&mut pipeline.batcher, single, &message) {
                warn!(%refusal, token = *token, "a split message was refused by the batcher, left for redelivery");
                hand_back(pipeline, *token, report);
            }
        });
    });
    let flushed = flush_with(&mut pipeline.batcher, single);
    let verdict = range_verdict(&flushed);
    let settled = if verdict == RangeVerdict::Halve { apart(flushed).0 } else { flushed };
    settle_flat(pipeline, settled, report);
    verdict
}


/// The two halves of a range, the right one first so that the left is popped first.
pub fn halves(tokens: &[AckToken]) -> Vec<Vec<AckToken>> {
    let (left, right) = tokens.split_at(tokens.len() / HALVES);
    vec![right.to_vec(), left.to_vec()]
}


/// Settles ranges of one batch, the last of `ranges` first: single-attempt inserts, a progress ack before each, at most `SPLIT_INSERTS` per `settle`.
pub fn isolate(pipeline: &mut Pipeline, ranges: Vec<Vec<AckToken>>, budget: &mut SplitBudget, report: &mut CycleReport) {
    let settings = current_config(&pipeline.batcher.settings);
    let single = IngestSettings {
        retry_attempts: 1,
        ..IngestSettings::clone(&settings)
    };
    let interval = progress_interval(&settings);
    let mut stack = ranges;
    let mut alive = true;
    while alive && !stack.is_empty() && budget.inserts < SPLIT_INSERTS {
        alive = keep_alive(pipeline, budget, interval);
        let next = if alive { stack.pop() } else { None };
        next.into_iter().for_each(|range| {
            budget.inserts += 1;
            match run_range(pipeline, &range, &single, report) {
                RangeVerdict::Halve => stack.extend(halves(&range)),
                RangeVerdict::Settled => {}
                RangeVerdict::Stop => alive = false,
            }
        });
    }
    stack.iter().flatten().for_each(|token| hand_back(pipeline, *token, report));
}


/// A report without its refused tokens and error, and those tokens.
pub fn apart(flushed: FlushReport) -> (FlushReport, Vec<AckToken>) {
    let tokens = flushed.unacknowledged.clone();
    let rest = FlushReport {
        unacknowledged: Vec::new(),
        sink_error: None,
        ..flushed
    };
    (rest, tokens)
}


/// The sink error text of a batch ClickHouse refused with TOO_MANY_PARTS (days over the partition cap, or merge back-pressure).
pub fn too_many_parts_text() -> String {
    InsertError::Class(InsertClass::TooManyParts).to_string()
}


/// Hands one pending message back to the bus unacknowledged, never dead-lettered.
pub fn hand_back(pipeline: &mut Pipeline, token: AckToken, report: &mut CycleReport) {
    pipeline.pending.remove(&token);
    answer(pipeline, token, AckAction::Nak, report);
}


/// A batch refused as unparsable is bisected; any other flush is acted on as it is.
pub fn settle_parse(pipeline: &mut Pipeline, flushed: FlushReport, budget: &mut SplitBudget, report: &mut CycleReport) {
    let split = flushed.sink_error.as_deref() == Some(poison_text().as_str()) && flushed.unacknowledged.len() > 1;
    let (rest, tokens) = if split { apart(flushed) } else { (flushed, Vec::new()) };
    settle_flat(pipeline, rest, report);
    if split {
        isolate(pipeline, halves(&tokens), budget, report);
    }
}


/// A TOO_MANY_PARTS batch of more than `PARTITION_CHUNK` messages is re-sent in chunks through `isolate`; one that is not larger is handed back whole.
pub fn settle(pipeline: &mut Pipeline, flushed: FlushReport, report: &mut CycleReport) {
    let chunked = flushed.sink_error.as_deref() == Some(too_many_parts_text().as_str()) && flushed.unacknowledged.len() > PARTITION_CHUNK;
    let mut budget = SplitBudget::default();
    if chunked {
        let (rest, tokens) = apart(flushed);
        settle_flat(pipeline, rest, report);
        let chunks: Vec<Vec<AckToken>> = tokens.chunks(PARTITION_CHUNK).rev().map(<[AckToken]>::to_vec).collect();
        isolate(pipeline, chunks, &mut budget, report);
    } else {
        settle_parse(pipeline, flushed, &mut budget, report);
    }
}


/// Payload bytes held for a possible dead-letter publish, dead letters included: they count against `max_buffered_bytes` too.
pub fn pending_bytes(pipeline: &Pipeline) -> usize {
    pipeline.pending.values().map(|held| held.payload.len()).sum()
}


/// The batcher's own refusal, or one for the pending total; an empty pending set always admits, so a lone large message cannot wedge the loop.
pub fn admit_message(pipeline: &mut Pipeline, message: &Message) -> Result<Option<FlushReport>, PushError> {
    let held = pending_bytes(pipeline);
    let cap = current_config(&pipeline.batcher.settings).max_buffered_bytes;
    if held > 0 && held + message.payload.len() > cap {
        Err(PushError::BufferFull { buffered: held, cap })
    } else {
        push(&mut pipeline.batcher, message)
    }
}


/// A message the batcher refuses (other tenant, full buffer) waits in `carry` while the open batch is flushed.
pub fn offer(pipeline: &mut Pipeline, message: Message, report: &mut CycleReport) {
    match admit_message(pipeline, &message) {
        Ok(flushed) => {
            pipeline.pending.insert(message.token, message);
            flushed.into_iter().for_each(|done| settle(pipeline, done, report));
        }
        Err(refusal) => {
            debug!(%refusal, "message carried over until the open batch is flushed");
            pipeline.carry.push(message);
            let done = flush(&mut pipeline.batcher);
            settle(pipeline, done, report);
        }
    }
}


/// The tenant comes from the subject; an unusable one is refused before the batcher and acknowledged, so it is not redelivered forever.
pub fn accept(pipeline: &mut Pipeline, settings: &IngestSettings, delivery: Delivery, report: &mut CycleReport) {
    match tenant_from_subject(&delivery.subject, EVENTS_SUBJECT_PREFIX, settings.max_tenant_bytes) {
        Ok(tenant) => {
            let agent_id = match agent_from_ids(&delivery.message_ids, tenant, MAX_AGENT_ID_BYTES) {
                Ok(agent) => Some(agent.to_owned()),
                Err(refusal) => {
                    count_refusal(&mut report.identity, refusal);
                    None
                }
            };
            let message = Message {
                tenant: tenant.to_owned(),
                payload: delivery.payload,
                token: delivery.token,
                agent_id,
                identity: delivery
                    .stream_sequence
                    .zip(delivery.stored_nanos)
                    .map(|(sequence, stored_nanos)| Identity { sequence, stored_nanos }),
            };
            offer(pipeline, message, report);
        }
        Err(error) => {
            warn!(%error, token = delivery.token, "message refused before the batcher");
            report.refused += 1;
            answer(pipeline, delivery.token, AckAction::Ack, report);
        }
    }
}


/// One pass: carried messages, then a fetch, then the age check. A fetch error is returned and nothing is lost.
pub fn run_cycle(pipeline: &mut Pipeline) -> Result<CycleReport, PipelineError> {
    let (report, outcome) = run_cycle_parts(pipeline);
    outcome.map(|()| report)
}


/// The cycle's counts and the fetch outcome apart, so a failed fetch still reports what the carried messages and the age check settled.
pub fn run_cycle_parts(pipeline: &mut Pipeline) -> (CycleReport, Result<(), PipelineError>) {
    let settings = current_config(&pipeline.batcher.settings);
    let mut report = CycleReport::default();
    let carried = std::mem::take(&mut pipeline.carry);
    carried.into_iter().for_each(|message| offer(pipeline, message, &mut report));
    let fetched = (pipeline.wiring.fetch)(settings.max_batch_messages).map_err(PipelineError::Fetch);
    log_dead_groups(&mut pipeline.dead_groups);
    let outcome = fetched.map(|deliveries| {
        report.fetched = deliveries.len();
        deliveries
            .into_iter()
            .for_each(|delivery| accept(pipeline, &settings, delivery, &mut report));
        drain_pull_counts(pipeline, &mut report);
        log_identity_counts(&report.identity);
    });
    let aged = tick(&mut pipeline.batcher);
    aged.into_iter().for_each(|done| settle(pipeline, done, &mut report));
    log_dead_groups(&mut pipeline.dead_groups);
    (report, outcome)
}


/// Moves the adapter's pull counts into the cycle report: one summary line for the byte-cap counts, one warning for a hole on the bus.
pub fn drain_pull_counts(pipeline: &Pipeline, report: &mut CycleReport) {
    report.pull_byte_cap = pipeline.wiring.pulls.byte_cap.swap(0, Ordering::SeqCst);
    report.head_pulled_alone = pipeline.wiring.pulls.head_alone.swap(0, Ordering::SeqCst);
    let (byte_cap, head_alone) = (report.pull_byte_cap, report.head_pulled_alone);
    if byte_cap > 0 || head_alone > 0 {
        info!(byte_cap, head_alone, "pulls ended at the byte cap, heads fetched alone");
    }
    report.lost = pipeline.wiring.pulls.lost.swap(0, Ordering::SeqCst);
    if report.lost > 0 {
        let (lost, sequence) = (report.lost, pipeline.wiring.pulls.lost_before.load(Ordering::SeqCst));
        warn!(lost, sequence, "events lost on the bus before they were read");
    }
}


/// Adds one cycle's counts to the loop's totals.
pub fn add_cycle(summary: &mut LoopReport, cycle: &CycleReport) {
    summary.host_metrics_skipped = summary.host_metrics_skipped.saturating_add(cycle.skipped as u64);
    summary.dead_lettered = summary.dead_lettered.saturating_add(cycle.dead_lettered as u64);
    summary.dead_letter_failed = summary.dead_letter_failed.saturating_add(cycle.dead_letter_failed as u64);
    summary.pull_byte_cap = summary.pull_byte_cap.saturating_add(cycle.pull_byte_cap);
    summary.head_pulled_alone = summary.head_pulled_alone.saturating_add(cycle.head_pulled_alone);
    summary.lost = summary.lost.saturating_add(cycle.lost);
    add_counts(&mut summary.identity, &cycle.identity);
}


/// Sleeps the batcher delay for this streak position in steps of at most one period, each followed by a boundary, and moves the streak on.
pub fn back_off(pipeline: &Pipeline, streak: &mut u32, beating: &Beating, pulse: Pulse, verdict: Verdict) -> Pulse {
    let settings = current_config(&pipeline.batcher.settings);
    let delay = next_wait(verdict, backoff_delay(&settings, *streak));
    *streak = streak.saturating_add(1);
    pause_steps(delay).into_iter().fold(pulse, |held, step| {
        (pipeline.batcher.sleep)(step);
        pulse_once(held, beating, verdict)
    })
}


/// Runs cycles until `stop` or `MAX_LOOP_CYCLES`; a failing fetch or a failed dead-letter publish backs off, restarting from the first delay after a clean cycle.
pub fn run_loop(pipeline: &mut Pipeline, stop: &StopFn) -> LoopReport {
    run_loop_capped(pipeline, stop, MAX_LOOP_CYCLES)
}


/// `run_loop` with an explicit cycle cap and no heartbeat.
pub fn run_loop_capped(pipeline: &mut Pipeline, stop: &StopFn, cap: u64) -> LoopReport {
    let record: SharedRecord = Arc::new(Mutex::new(round_start()));
    let beating = Beating {
        path: None,
        now: &real_now,
        touch: beat_if_reached,
        record: &record,
    };
    run_loop_beating(pipeline, stop, cap, &beating).0
}


/// The loop with a heartbeat: a boundary touches the file only while the cycle's verdict is `Reached` and no recent loss holds it.
pub fn run_loop_beating(pipeline: &mut Pipeline, stop: &StopFn, cap: u64, beating: &Beating) -> (LoopReport, BeatReport) {
    let mut summary = LoopReport::default();
    let mut streak: u32 = 0;
    let mut last_summary = (pipeline.batcher.clock)();
    let mut verdicts = VerdictState::default();
    let mut pulse = Pulse::default();
    while !stop() && summary.cycles < cap.min(MAX_LOOP_CYCLES) {
        summary.cycles += 1;
        *beating.record.lock().unwrap_or_else(PoisonError::into_inner) = round_start();
        let (cycle, outcome) = run_cycle_parts(pipeline);
        add_cycle(&mut summary, &cycle);
        let round = *beating.record.lock().unwrap_or_else(PoisonError::into_inner);
        verdicts = next_verdict(verdicts, round_verdict(&round, verdicts.verdict));
        pulse = hold_after_loss(pulse, beating, cycle.lost);
        pulse = pulse_once(pulse, beating, verdicts.verdict);
        match outcome {
            Err(error) => {
                let reason = truncate_reason(&error.to_string());
                warn!(error = %reason, streak, "bus fetch failed, backing off");
                pulse = back_off(pipeline, &mut streak, beating, pulse, verdicts.verdict);
                summary.fetch_failures += 1;
            }
            Ok(()) if cycle.dead_letter_failed > 0 => {
                let failed = cycle.dead_letter_failed;
                warn!(failed, streak, "dead-letter publish failed, backing off");
                pulse = back_off(pipeline, &mut streak, beating, pulse, verdicts.verdict);
                summary.dead_letter_backoffs += 1;
            }
            Ok(()) => streak = 0,
        }
        let now = (pipeline.batcher.clock)();
        if summary_due(last_summary, now) {
            log_summary(&summary);
            last_summary = now;
        }
    }
    let report = BeatReport {
        verdict_changes: verdicts.changes,
        touches: pulse.touches,
        touch_failures: pulse.state.failures,
    };
    (summary, report)
}
