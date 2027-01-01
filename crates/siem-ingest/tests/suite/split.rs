use crate::common::types::SentRow;
use core_audit::error::AuditError;
use core_audit::log::{append, genesis_log};
use core_audit::model::NewEntry;
use core_config::reload::{reload, ReloadEngine, ReloadOutcome};
use siem_ingest::batcher::new_batcher;
use siem_ingest::error::{InsertClass, InsertError};
use siem_ingest::model::{AckAction, CycleReport, Delivery, FlushReport, Message, Pipeline, SenderGroup, SplitBudget, Wiring};
use siem_ingest::pipeline::{
    allowance, isolate, new_pipeline, poison_text, settle, split_rules, PARTITION_CHUNK, POISON_GROUP_REASON, POISON_REASON, SPLIT_INSERTS,
};
use siem_ingest::settings::{open_settings, IngestSettings, LIMIT_MAX_BATCH_MESSAGES};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::error::Error;
use std::fs;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tempfile::{tempdir, TempDir};
use time::OffsetDateTime;


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Stored,
    Parse,
    Parts,
    Fail,
}


const START: i64 = 1_800_000_000;


const NEVER: usize = usize::MAX;


const TENANT_SUBJECT: &str = "events.tenant-a";


const SEEDS: u64 = 40;


const LCG_MULTIPLIER: u64 = 6_364_136_223_846_793_005;


const LCG_INCREMENT: u64 = 1_442_695_040_888_963_407;


const LCG_SHIFT: u32 = 33;


const ROWS_789: u64 = 789;


const BAD_ROW_789: u64 = 500;


const MAX_INSERTS_789: usize = 21;


const ROWS_1000: u64 = 1000;


const ROWS_250: u64 = 250;


const ROWS_8: u64 = 8;


const BAD_ROW_8: u64 = 6;


const STEP_SECONDS: i64 = 3;


const LARGE_ROWS: u64 = 5000;


const LARGEST_ALLOWANCE: usize = 34;


const RETRIES: u32 = 5;


const ACK_WAIT_MS: u64 = 20_000;


const INSERT_MS: u64 = 2_000;


const PROGRESS_EVERY: usize = 3;


const HALVED: usize = 2;


const HALVED_U64: u64 = 2;


const PAIR: usize = 2;


const MS_PER_SECOND: i64 = 1000;


const FETCH_SECONDS: i64 = 10;


const HOLD_BYTES: usize = 250;


const EVENT_BYTES: usize = 120;


const SEED_ROWS: u64 = 33;


const SEED_FAIL_CALLS: usize = 2;


const BAD_ONE_IN: u64 = 9;


const FAIL_CALL_MODULUS: u64 = 10;


pub struct State {
    pub calls: Mutex<Vec<Vec<String>>>,
    pub call_times: Mutex<Vec<i64>>,
    pub stored: Mutex<Vec<u64>>,
    pub acks: Mutex<Vec<(u64, AckAction)>>,
    pub dead: Mutex<Vec<u64>>,
    pub given: Mutex<Vec<u64>>,
    pub given_tries: AtomicUsize,
    pub given_fail_from: AtomicUsize,
    pub given_seconds: AtomicI64,
    pub given_times: Mutex<Vec<i64>>,
    pub queue: Mutex<VecDeque<u64>>,
    pub sent: Mutex<BTreeMap<u64, SentRow>>,
    pub deliveries: Mutex<BTreeMap<u64, usize>>,
    pub progress_times: Mutex<Vec<i64>>,
    pub progress_fail_at: AtomicUsize,
    pub progress_calls: AtomicUsize,
    pub clock: AtomicI64,
    pub delays: Mutex<Vec<Duration>>,
}


pub struct Rig {
    pub _dir: TempDir,
    pub path: PathBuf,
    pub engine: Arc<ReloadEngine<IngestSettings>>,
    pub pipeline: Pipeline,
    pub state: Arc<State>,
}


pub fn row_id(text: &str) -> Option<u64> {
    text.split("row-")
        .nth(1)
        .map(|rest| rest.chars().take_while(char::is_ascii_digit).collect::<String>())
        .and_then(|digits| digits.parse().ok())
}


pub fn payload(id: u64, bad: bool) -> String {
    let mark = if bad { "BAD" } else { "ok" };
    format!(r#"{{"@timestamp":"2026-01-01T00:00:00Z","ecs":{{"version":"8.11"}},"event":{{"kind":"event"}},"message":"row-{id}-{mark}"}}"#)
}


pub fn has_bad(texts: &[String]) -> bool {
    texts.iter().any(|text| text.contains("-BAD"))
}


pub fn parse_when_bad(texts: &[String], _call: usize) -> Verdict {
    if has_bad(texts) {
        Verdict::Parse
    } else {
        Verdict::Stored
    }
}


fn lock<Value>(mutex: &Mutex<Value>) -> Result<std::sync::MutexGuard<'_, Value>, Box<dyn Error>> {
    mutex.lock().map_err(|_| "poisoned".into())
}


pub fn rig<Rule>(yaml: &str, rule: Rule) -> Result<Rig, Box<dyn Error>>
where
    Rule: Fn(&[String], usize) -> Verdict + Send + Sync + 'static,
{
    let dir = tempdir()?;
    let path = dir.path().join("ingest.yaml");
    fs::write(&path, yaml)?;
    let log = genesis_log(io::sink());
    let engine = Arc::new(open_settings(
        path.clone(),
        Box::new(move |entry: NewEntry| -> Result<_, AuditError> { append(&log, entry) }),
    )?);
    let state = Arc::new(State {
        calls: Mutex::default(),
        call_times: Mutex::default(),
        stored: Mutex::default(),
        acks: Mutex::default(),
        dead: Mutex::default(),
        given: Mutex::default(),
        given_tries: AtomicUsize::new(0),
        given_fail_from: AtomicUsize::new(NEVER),
        given_seconds: AtomicI64::new(0),
        given_times: Mutex::default(),
        queue: Mutex::default(),
        sent: Mutex::default(),
        deliveries: Mutex::default(),
        progress_times: Mutex::default(),
        progress_fail_at: AtomicUsize::new(NEVER),
        progress_calls: AtomicUsize::new(0),
        clock: AtomicI64::new(START),
        delays: Mutex::default(),
    });
    let sink_state = Arc::clone(&state);
    let clock_state = Arc::clone(&state);
    let sleep_state = Arc::clone(&state);
    let ack_state = Arc::clone(&state);
    let dead_state = Arc::clone(&state);
    let progress_state = Arc::clone(&state);
    let fetch_state = Arc::clone(&state);
    let batcher = new_batcher(
        Arc::clone(&engine),
        Box::new(move |_tenant, documents| {
            let texts: Vec<String> = documents
                .iter()
                .map(|document| String::from_utf8_lossy(&document.payload).into_owned())
                .collect();
            let index = {
                let mut calls = sink_state.calls.lock().map_err(|_| "poisoned")?;
                calls.push(texts.clone());
                calls.len() - 1
            };
            sink_state
                .call_times
                .lock()
                .map_err(|_| "poisoned")?
                .push(sink_state.clock.load(Ordering::SeqCst));
            sink_state.clock.fetch_add(STEP_SECONDS, Ordering::SeqCst);
            match rule(&texts, index) {
                Verdict::Stored => {
                    let ids: Vec<u64> = texts.iter().filter_map(|text| row_id(text)).collect();
                    sink_state.stored.lock().map_err(|_| "poisoned")?.extend(ids);
                    Ok(())
                }
                Verdict::Parse => Err(Box::new(InsertError::Class(InsertClass::ParseError))),
                Verdict::Parts => Err(Box::new(InsertError::Class(InsertClass::TooManyParts))),
                Verdict::Fail => Err("sink down".into()),
            }
        }),
        Box::new(move || OffsetDateTime::from_unix_timestamp(clock_state.clock.load(Ordering::SeqCst)).unwrap_or(OffsetDateTime::UNIX_EPOCH)),
        Box::new(move |delay| {
            if let Ok(mut delays) = sleep_state.delays.lock() {
                delays.push(delay);
            }
        }),
    );
    let wiring = Wiring {
        fetch: Box::new(move |max| {
            fetch_state.clock.fetch_add(FETCH_SECONDS, Ordering::SeqCst);
            let mut queue = fetch_state.queue.lock().map_err(|_| "poisoned")?;
            let taken = max.min(queue.len());
            let ids: Vec<u64> = queue.drain(..taken).collect();
            let sent = fetch_state.sent.lock().map_err(|_| "poisoned")?;
            let mut counts = fetch_state.deliveries.lock().map_err(|_| "poisoned")?;
            ids.iter().for_each(|id| *counts.entry(*id).or_insert(0) += 1);
            Ok(ids.iter().filter_map(|id| sent.get(id).map(|row| delivery_of(*id, row))).collect())
        }),
        ack: Box::new(move |token, action| {
            ack_state.acks.lock().map_err(|_| "poisoned")?.push((token, action));
            if action == AckAction::Nak && ack_state.sent.lock().map_err(|_| "poisoned")?.contains_key(&token) {
                ack_state.queue.lock().map_err(|_| "poisoned")?.push_back(token);
            }
            Ok(())
        }),
        dead_letter: Box::new(move |_tenant, bytes, reason| {
            let id = row_id(&String::from_utf8_lossy(bytes)).ok_or("no id")?;
            if reason == POISON_GROUP_REASON {
                let try_number = dead_state.given_tries.fetch_add(1, Ordering::SeqCst);
                let now = dead_state
                    .clock
                    .fetch_add(dead_state.given_seconds.load(Ordering::SeqCst), Ordering::SeqCst);
                dead_state.given_times.lock().map_err(|_| "poisoned")?.push(now);
                if try_number >= dead_state.given_fail_from.load(Ordering::SeqCst) {
                    Err("dead stream down".into())
                } else {
                    dead_state.given.lock().map_err(|_| "poisoned")?.push(id);
                    Ok(())
                }
            } else {
                assert_eq!(reason, POISON_REASON);
                dead_state.dead.lock().map_err(|_| "poisoned")?.push(id);
                Ok(())
            }
        }),
        progress: Arc::new(move || {
            let call = progress_state.progress_calls.fetch_add(1, Ordering::SeqCst);
            progress_state
                .progress_times
                .lock()
                .map_err(|_| "poisoned")?
                .push(progress_state.clock.load(Ordering::SeqCst));
            if call == progress_state.progress_fail_at.load(Ordering::SeqCst) {
                Err("bus refused".into())
            } else {
                Ok(())
            }
        }),
        pulls: Default::default(),
    };
    Ok(Rig {
        _dir: dir,
        path,
        engine,
        pipeline: new_pipeline(batcher, wiring),
        state,
    })
}


pub fn delivery_of(id: u64, row: &SentRow) -> Delivery {
    let (subject, body, message_ids) = row.clone();
    Delivery {
        subject,
        payload: body.into_bytes(),
        token: id,
        message_ids,
        stored_nanos: Some(id),
        stream_sequence: Some(id),
    }
}


pub fn yaml(messages: u64, retries: u32, ack_wait_ms: u64, insert_ms: u64) -> String {
    format!("max_batch_messages: {messages}\nretry_attempts: {retries}\nnats_ack_wait_ms: {ack_wait_ms}\ninsert_timeout_ms: {insert_ms}\n")
}


pub fn plain(messages: u64) -> String {
    yaml(messages, RETRIES, ACK_WAIT_MS, INSERT_MS)
}


pub fn delivery(id: u64, bad: bool) -> Delivery {
    Delivery {
        subject: TENANT_SUBJECT.to_owned(),
        payload: payload(id, bad).into_bytes(),
        token: id,
        message_ids: Vec::new(),
        stored_nanos: None,
        stream_sequence: None,
    }
}


pub fn feed(rig: &mut Rig, rows: &[(u64, bool)]) -> Result<CycleReport, Box<dyn Error>> {
    let deliveries: Vec<Delivery> = rows.iter().map(|(id, bad)| delivery(*id, *bad)).collect();
    let mut report = CycleReport::default();
    deliveries
        .into_iter()
        .for_each(|item| siem_ingest::pipeline::accept(&mut rig.pipeline, &IngestSettings::default(), item, &mut report));
    let aged = siem_ingest::batcher::flush(&mut rig.pipeline.batcher);
    settle(&mut rig.pipeline, aged, &mut report);
    Ok(report)
}


pub fn rows(count: u64, bad: &[u64]) -> Vec<(u64, bool)> {
    (1..=count).map(|id| (id, bad.contains(&id))).collect()
}


pub struct Outcome {
    pub acked: BTreeSet<u64>,
    pub naked: BTreeSet<u64>,
    pub stored: Vec<u64>,
    pub dead: Vec<u64>,
    pub calls: usize,
}


pub fn outcome(rig: &Rig) -> Result<Outcome, Box<dyn Error>> {
    let acks = lock(&rig.state.acks)?.clone();
    let of = |wanted: AckAction| {
        acks.iter()
            .filter(|(_, action)| *action == wanted)
            .map(|(token, _)| *token)
            .collect::<BTreeSet<u64>>()
    };
    Ok(Outcome {
        acked: of(AckAction::Ack),
        naked: of(AckAction::Nak),
        stored: lock(&rig.state.stored)?.clone(),
        dead: lock(&rig.state.dead)?.clone(),
        calls: lock(&rig.state.calls)?.len(),
    })
}


pub fn once(values: &[u64]) -> bool {
    values.iter().collect::<BTreeSet<_>>().len() == values.len()
}


#[test]
fn one_bad_row_among_789_settles_in_log_inserts() -> Result<(), Box<dyn Error>> {
    let mut rig = rig(&plain(ROWS_789), parse_when_bad)?;
    let report = feed(&mut rig, &rows(ROWS_789, &[BAD_ROW_789]))?;
    let seen = outcome(&rig)?;
    assert!(seen.calls <= MAX_INSERTS_789, "{} sink calls", seen.calls);
    assert_eq!(seen.stored.len(), ROWS_789 as usize - 1);
    assert!(once(&seen.stored));
    assert_eq!(seen.dead, [BAD_ROW_789]);
    assert_eq!(report.dead_lettered, 1);
    assert_eq!(report.redelivered, 0);
    assert_eq!(seen.acked.len(), ROWS_789 as usize);
    assert!(seen.naked.is_empty());
    assert!(rig.pipeline.pending.is_empty());
    Ok(())
}


#[test]
fn parse_error_batch_is_not_retried() -> Result<(), Box<dyn Error>> {
    let mut rig = rig(&plain(HALVED as u64), parse_when_bad)?;
    feed(&mut rig, &rows(HALVED as u64, &[1]))?;
    let seen = outcome(&rig)?;
    assert_eq!(seen.calls, 1 + HALVED);
    assert!(lock(&rig.state.delays)?.is_empty());
    assert_eq!(seen.dead, [1]);
    assert_eq!(seen.stored, [HALVED as u64]);
    Ok(())
}


#[test]
fn any_other_refusal_of_the_first_insert_keeps_its_retries() -> Result<(), Box<dyn Error>> {
    let mut rig = rig(&plain(HALVED as u64), |_texts, _call| Verdict::Fail)?;
    let report = feed(&mut rig, &rows(HALVED as u64, &[]))?;
    assert_eq!(outcome(&rig)?.calls, RETRIES as usize);
    assert_eq!(lock(&rig.state.delays)?.len(), RETRIES as usize - 1);
    assert_eq!(report.redelivered, HALVED);
    Ok(())
}


#[test]
fn split_inserts_are_single_attempt() -> Result<(), Box<dyn Error>> {
    let rule = |texts: &[String], call: usize| match (call, texts.len()) {
        (0, _) => Verdict::Parse,
        _ => Verdict::Fail,
    };
    let mut rig = rig(&plain(ROWS_8 / HALVED_U64), rule)?;
    let report = feed(&mut rig, &rows(ROWS_8 / HALVED_U64, &[1]))?;
    let seen = outcome(&rig)?;
    assert_eq!(seen.calls, HALVED);
    assert!(lock(&rig.state.delays)?.is_empty());
    assert_eq!(report.redelivered, ROWS_8 as usize / HALVED);
    assert_eq!(report.dead_lettered, 0);
    assert!(seen.acked.is_empty());
    Ok(())
}


#[test]
fn an_all_bad_batch_of_one_sender_is_given_up_at_its_allowance() -> Result<(), Box<dyn Error>> {
    let mut rig = rig(&plain(ROWS_1000), parse_when_bad)?;
    let all: Vec<u64> = (1..=ROWS_1000).collect();
    let report = feed(&mut rig, &rows(ROWS_1000, &all))?;
    let seen = outcome(&rig)?;
    let given = lock(&rig.state.given)?.clone();
    assert_eq!(seen.calls, 1 + allowance(ROWS_1000 as usize));
    assert_eq!(seen.dead.len() + given.len(), ROWS_1000 as usize);
    assert!(!seen.dead.is_empty());
    assert!(seen.stored.is_empty());
    assert!(seen.naked.is_empty());
    assert_eq!(report.dead_lettered, ROWS_1000 as usize);
    assert!(rig.pipeline.pending.is_empty());
    Ok(())
}


#[test]
fn split_cap_reaches_a_leaf_at_the_largest_batch() -> Result<(), Box<dyn Error>> {
    assert_eq!(allowance(LIMIT_MAX_BATCH_MESSAGES), LARGEST_ALLOWANCE);
    let mut rig = rig(&plain(LARGE_ROWS), parse_when_bad)?;
    let report = feed(&mut rig, &rows(LARGE_ROWS, &[1]))?;
    let seen = outcome(&rig)?;
    assert_eq!(seen.dead, [1]);
    assert_eq!(report.redelivered, 0);
    assert!(seen.calls <= 1 + SPLIT_INSERTS);
    assert!(once(&seen.stored));
    Ok(())
}


#[test]
fn progress_is_sent_exactly_when_due() -> Result<(), Box<dyn Error>> {
    let mut rig = rig(&plain(ROWS_789), parse_when_bad)?;
    feed(&mut rig, &rows(ROWS_789, &[BAD_ROW_789]))?;
    let inserts = outcome(&rig)?.calls - 1;
    let progress = lock(&rig.state.progress_times)?.clone();
    let interval = (ACK_WAIT_MS / HALVED_U64 - INSERT_MS) as i64 / MS_PER_SECOND;
    assert_eq!(progress.len(), inserts.div_ceil(PROGRESS_EVERY));
    assert_eq!(progress.first(), Some(&(START + STEP_SECONDS)));
    assert!(progress
        .windows(PAIR)
        .all(|pair| pair.iter().skip(1).all(|later| *later - pair.first().copied().unwrap_or(0) >= interval)));
    let times = lock(&rig.state.call_times)?.clone();
    let since_progress = times.iter().skip(1).all(|at| {
        progress
            .iter()
            .filter(|sent| **sent <= *at)
            .max()
            .is_some_and(|last| *at - *last < interval + STEP_SECONDS)
    });
    assert!(since_progress);
    Ok(())
}


#[test]
fn progress_before_every_insert_when_the_interval_is_zero() -> Result<(), Box<dyn Error>> {
    let mut rig = rig(&yaml(ROWS_8, RETRIES, ACK_WAIT_MS, ACK_WAIT_MS), parse_when_bad)?;
    feed(&mut rig, &rows(ROWS_8, &[BAD_ROW_8]))?;
    let inserts = outcome(&rig)?.calls - 1;
    assert_eq!(lock(&rig.state.progress_times)?.len(), inserts);
    Ok(())
}


#[test]
fn failed_progress_ends_the_split() -> Result<(), Box<dyn Error>> {
    let mut rig = rig(&yaml(ROWS_8, RETRIES, ACK_WAIT_MS, ACK_WAIT_MS), parse_when_bad)?;
    rig.state.progress_fail_at.store(HALVED, Ordering::SeqCst);
    let report = feed(&mut rig, &rows(ROWS_8, &[BAD_ROW_8]))?;
    let seen = outcome(&rig)?;
    assert_eq!(seen.calls, 1 + HALVED);
    assert_eq!(rig.state.progress_calls.load(Ordering::SeqCst), HALVED + 1);
    assert_eq!(report.dead_lettered, 0);
    assert_eq!(seen.acked.len() + seen.naked.len(), ROWS_8 as usize);
    assert!(seen.acked.is_disjoint(&seen.naked));
    assert!(seen.stored.iter().all(|id| seen.acked.contains(id)));
    assert!(!seen.naked.is_empty());
    Ok(())
}


#[test]
fn a_progress_refused_at_the_start_runs_no_split_insert() -> Result<(), Box<dyn Error>> {
    let mut rig = rig(&plain(ROWS_8), parse_when_bad)?;
    rig.state.progress_fail_at.store(0, Ordering::SeqCst);
    let report = feed(&mut rig, &rows(ROWS_8, &[BAD_ROW_8]))?;
    let seen = outcome(&rig)?;
    assert_eq!(seen.calls, 1);
    assert_eq!(report.redelivered, ROWS_8 as usize);
    assert!(seen.acked.is_empty());
    Ok(())
}


#[test]
fn split_back_pressure_hands_back_and_dead_letters_nothing() -> Result<(), Box<dyn Error>> {
    let rule = |texts: &[String], _call: usize| {
        if has_bad(texts) {
            Verdict::Parse
        } else if texts.len() == ROWS_8 as usize / HALVED {
            Verdict::Parts
        } else {
            Verdict::Stored
        }
    };
    let mut rig = rig(&plain(ROWS_8), rule)?;
    let report = feed(&mut rig, &rows(ROWS_8, &[BAD_ROW_8]))?;
    let seen = outcome(&rig)?;
    assert_eq!(seen.calls, HALVED);
    assert_eq!(report.dead_lettered, 0);
    assert_eq!(report.redelivered, ROWS_8 as usize);
    assert!(seen.acked.is_empty());
    assert!(seen.stored.is_empty());
    Ok(())
}


#[test]
fn a_timeout_in_the_split_hands_back_and_dead_letters_nothing() -> Result<(), Box<dyn Error>> {
    let rule = |texts: &[String], call: usize| match call {
        0 => Verdict::Parse,
        _ if has_bad(texts) => Verdict::Fail,
        _ => Verdict::Stored,
    };
    let mut rig = rig(&plain(ROWS_8), rule)?;
    let report = feed(&mut rig, &rows(ROWS_8, &[BAD_ROW_8]))?;
    let seen = outcome(&rig)?;
    assert_eq!(report.dead_lettered, 0);
    assert_eq!(seen.acked.len(), ROWS_8 as usize / HALVED);
    assert_eq!(seen.naked.len(), ROWS_8 as usize / HALVED);
    assert!(seen.stored.iter().all(|id| seen.acked.contains(id)));
    Ok(())
}


#[test]
fn split_too_many_parts_on_a_large_range_halves() -> Result<(), Box<dyn Error>> {
    let rule = |texts: &[String], call: usize| {
        if call == 0 {
            Verdict::Parse
        } else if texts.len() > PARTITION_CHUNK {
            Verdict::Parts
        } else if has_bad(texts) {
            Verdict::Parse
        } else {
            Verdict::Stored
        }
    };
    let mut rig = rig(&plain(ROWS_250), rule)?;
    let report = feed(&mut rig, &rows(ROWS_250, &[ROWS_250 - 1]))?;
    let seen = outcome(&rig)?;
    assert_eq!(seen.dead, [ROWS_250 - 1]);
    assert_eq!(report.redelivered, 0);
    assert_eq!(seen.stored.len(), ROWS_250 as usize - 1);
    assert!(once(&seen.stored));
    Ok(())
}


#[test]
fn chunked_batch_shares_one_split_budget() -> Result<(), Box<dyn Error>> {
    let rule = |texts: &[String], _call: usize| {
        if texts.len() > PARTITION_CHUNK {
            Verdict::Parts
        } else if has_bad(texts) {
            Verdict::Parse
        } else {
            Verdict::Stored
        }
    };
    let mut rig = rig(&plain(ROWS_1000), rule)?;
    let all: Vec<u64> = (1..=ROWS_1000).collect();
    let report = feed(&mut rig, &rows(ROWS_1000, &all))?;
    let seen = outcome(&rig)?;
    let given = lock(&rig.state.given)?.len();
    assert_eq!(seen.calls, RETRIES as usize + SPLIT_INSERTS);
    assert!(!seen.naked.is_empty());
    assert_eq!(seen.dead.len() + given + seen.naked.len(), ROWS_1000 as usize);
    assert_eq!(report.dead_lettered, seen.dead.len() + given);
    Ok(())
}


#[test]
fn every_row_inserted_at_most_once_and_acked_iff_inserted() -> Result<(), Box<dyn Error>> {
    (0..SEEDS).try_for_each(|seed| -> Result<(), Box<dyn Error>> {
        let mut state = seed.wrapping_mul(LCG_MULTIPLIER).wrapping_add(LCG_INCREMENT);
        let mut next = move || {
            state = state.wrapping_mul(LCG_MULTIPLIER).wrapping_add(LCG_INCREMENT);
            state >> LCG_SHIFT
        };
        let count = SEED_ROWS + next() % SEED_ROWS;
        let bad: Vec<u64> = (1..=count).filter(|_| next() % BAD_ONE_IN == 0).collect();
        let failing = (next() % FAIL_CALL_MODULUS) as usize;
        let rule = move |texts: &[String], call: usize| {
            if call == failing + SEED_FAIL_CALLS {
                Verdict::Fail
            } else if has_bad(texts) {
                Verdict::Parse
            } else {
                Verdict::Stored
            }
        };
        let mut rig = rig(&plain(count), rule)?;
        feed(&mut rig, &rows(count, &bad))?;
        let seen = outcome(&rig)?;
        let every: BTreeSet<u64> = (1..=count).collect();
        assert!(once(&seen.stored), "seed {seed}");
        assert!(once(&seen.dead), "seed {seed}");
        assert!(seen.stored.iter().all(|id| seen.acked.contains(id)), "seed {seed}");
        assert!(seen.dead.iter().all(|id| seen.acked.contains(id)), "seed {seed}");
        assert!(
            seen.acked.iter().all(|id| seen.stored.contains(id) || seen.dead.contains(id)),
            "seed {seed}"
        );
        assert!(
            seen.naked.iter().all(|id| !seen.stored.contains(id) && !seen.dead.contains(id)),
            "seed {seed}"
        );
        assert!(seen.acked.is_disjoint(&seen.naked), "seed {seed}");
        assert_eq!(seen.acked.union(&seen.naked).copied().collect::<BTreeSet<u64>>(), every, "seed {seed}");
        assert!(seen.dead.iter().all(|id| bad.contains(id)), "seed {seed}");
        Ok(())
    })
}


#[test]
fn split_keeps_one_settings_snapshot() -> Result<(), Box<dyn Error>> {
    let slot: Arc<OnceLock<(PathBuf, Arc<ReloadEngine<IngestSettings>>)>> = Arc::default();
    let hook = Arc::clone(&slot);
    let applied = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&applied);
    let rule = move |texts: &[String], call: usize| {
        if let (1, Some((path, engine))) = (call, hook.get()) {
            let tiny = format!("{}max_message_bytes: 90\n", plain(ROWS_8));
            if fs::write(path, tiny).is_ok() && matches!(reload(engine), ReloadOutcome::Applied { .. }) {
                counted.fetch_add(1, Ordering::SeqCst);
            }
        }
        parse_when_bad(texts, call)
    };
    let mut rig = rig(&plain(ROWS_8), rule)?;
    slot.set((rig.path.clone(), Arc::clone(&rig.engine))).map_err(|_| "slot taken")?;
    feed(&mut rig, &rows(ROWS_8, &[BAD_ROW_8]))?;
    let seen = outcome(&rig)?;
    assert_eq!(applied.load(Ordering::SeqCst), 1);
    assert_eq!(seen.stored.len(), ROWS_8 as usize - 1);
    assert_eq!(seen.dead, [BAD_ROW_8]);
    assert!(seen.naked.is_empty());
    Ok(())
}


#[test]
fn a_re_pushed_row_the_batcher_refuses_is_handed_back() -> Result<(), Box<dyn Error>> {
    let tight = format!("max_message_bytes: {EVENT_BYTES}\nmax_batch_bytes: {HOLD_BYTES}\nmax_buffered_bytes: {HOLD_BYTES}\n");
    let mut rig = rig(&tight, parse_when_bad)?;
    let message = |token: u64| Message {
        tenant: "tenant-a".to_owned(),
        payload: payload(token, false).into_bytes(),
        token,
        identity: None,
        agent_id: None,
    };
    let tokens: Vec<u64> = (1..=ROWS_8 - HALVED_U64).collect();
    tokens.iter().for_each(|token| {
        rig.pipeline.pending.insert(*token, message(*token));
    });
    let mut report = CycleReport::default();
    let mut budget = SplitBudget::default();
    let group = SenderGroup {
        sender: ("tenant-a".to_owned(), None),
        allowance: allowance(tokens.len()),
        rows: tokens.clone(),
    };
    let rules = split_rules(&rig.pipeline);
    isolate(&mut rig.pipeline, &group, &rules, &mut budget, &mut report);
    assert_eq!(budget.inserts, HALVED);
    assert!(rig.pipeline.pending.is_empty());
    assert_eq!(report.acknowledged + report.redelivered, tokens.len());
    assert!(report.redelivered > 0);
    Ok(())
}


#[test]
fn a_flush_report_that_names_the_poison_text_is_split() -> Result<(), Box<dyn Error>> {
    let mut rig = rig(&plain(ROWS_8), parse_when_bad)?;
    let tokens: Vec<u64> = (1..=HALVED as u64).collect();
    tokens.iter().for_each(|token| {
        rig.pipeline.pending.insert(
            *token,
            Message {
                tenant: "tenant-a".to_owned(),
                payload: payload(*token, *token == 1).into_bytes(),
                token: *token,
                identity: None,
                agent_id: None,
            },
        );
    });
    let flushed = FlushReport {
        tenant: "tenant-a".to_owned(),
        acknowledge: Vec::new(),
        unacknowledged: tokens,
        dead_letters: Vec::new(),
        delivered: 0,
        skipped: 0,
        sink_error: Some(poison_text()),
    };
    let mut report = CycleReport::default();
    settle(&mut rig.pipeline, flushed, &mut report);
    let seen = outcome(&rig)?;
    assert_eq!(seen.dead, [1]);
    assert_eq!(seen.stored, [HALVED as u64]);
    Ok(())
}


const ROWS_7000: u64 = 7000;


const ROWS_CHUNKED_OUT: usize = 6400;


const CHUNK_TIMEOUT_CALL: usize = 2;


const CHUNK_REPORT_ROWS: u64 = 789;


const BAD_CHUNK_ROW: u64 = 500;


const SEVEN_CHUNKS: usize = 7;


const LAST_CHUNK_ROWS: usize = 89;


const RELOAD_CALL: usize = 1;


const TINY_BYTES: u64 = 90;


const SHORT_INTERVAL_INSERT_MS: u64 = 7_000;


fn parts_over_chunk(texts: &[String], _call: usize) -> Verdict {
    if texts.len() > PARTITION_CHUNK {
        Verdict::Parts
    } else {
        Verdict::Stored
    }
}


#[test]
fn chunk_inserts_are_single_attempt() -> Result<(), Box<dyn Error>> {
    let rule = |texts: &[String], _call: usize| {
        if texts.len() > PARTITION_CHUNK {
            Verdict::Parts
        } else {
            Verdict::Fail
        }
    };
    let mut rig = rig(&plain(ROWS_250), rule)?;
    let report = feed(&mut rig, &rows(ROWS_250, &[]))?;
    let seen = outcome(&rig)?;
    assert_eq!(seen.calls, RETRIES as usize + 1);
    assert_eq!(lock(&rig.state.delays)?.len(), RETRIES as usize - 1);
    assert_eq!(report.redelivered, ROWS_250 as usize);
    assert_eq!(report.dead_lettered, 0);
    assert!(seen.acked.is_empty());
    Ok(())
}


#[test]
fn chunk_path_sends_progress_when_due() -> Result<(), Box<dyn Error>> {
    let mut rig = rig(&yaml(ROWS_250, RETRIES, ACK_WAIT_MS, SHORT_INTERVAL_INSERT_MS), parts_over_chunk)?;
    feed(&mut rig, &rows(ROWS_250, &[]))?;
    let progress = lock(&rig.state.progress_times)?.clone();
    let first_chunk_at = START + STEP_SECONDS * RETRIES as i64;
    assert_eq!(
        progress,
        [
            first_chunk_at,
            first_chunk_at + STEP_SECONDS,
            first_chunk_at + STEP_SECONDS * HALVED as i64
        ]
    );
    Ok(())
}


#[test]
fn failed_progress_ends_the_chunk_path() -> Result<(), Box<dyn Error>> {
    let mut rig = rig(&yaml(ROWS_250, RETRIES, ACK_WAIT_MS, ACK_WAIT_MS), parts_over_chunk)?;
    rig.state.progress_fail_at.store(1, Ordering::SeqCst);
    let report = feed(&mut rig, &rows(ROWS_250, &[]))?;
    let seen = outcome(&rig)?;
    assert_eq!(seen.calls, RETRIES as usize + 1);
    assert_eq!(seen.acked.len(), PARTITION_CHUNK);
    assert_eq!(report.redelivered, ROWS_250 as usize - PARTITION_CHUNK);
    assert_eq!(report.dead_lettered, 0);
    Ok(())
}


#[test]
fn chunks_past_split_inserts_are_handed_back() -> Result<(), Box<dyn Error>> {
    let mut rig = rig(&yaml(ROWS_7000, 1, ACK_WAIT_MS, INSERT_MS), parts_over_chunk)?;
    let report = feed(&mut rig, &rows(ROWS_7000, &[]))?;
    let seen = outcome(&rig)?;
    assert_eq!(seen.calls, 1 + SPLIT_INSERTS);
    assert_eq!(seen.acked.len(), ROWS_CHUNKED_OUT);
    assert_eq!(seen.naked.len(), ROWS_7000 as usize - ROWS_CHUNKED_OUT);
    assert_eq!(report.dead_lettered, 0);
    assert!(once(&seen.stored));
    Ok(())
}


#[test]
fn a_chunk_refusal_other_than_parse_hands_back_the_rest() -> Result<(), Box<dyn Error>> {
    let rule = |texts: &[String], call: usize| {
        if texts.len() > PARTITION_CHUNK {
            Verdict::Parts
        } else if call == CHUNK_TIMEOUT_CALL {
            Verdict::Fail
        } else {
            Verdict::Stored
        }
    };
    let mut rig = rig(&yaml(ROWS_250, 1, ACK_WAIT_MS, INSERT_MS), rule)?;
    let report = feed(&mut rig, &rows(ROWS_250, &[]))?;
    let seen = outcome(&rig)?;
    assert_eq!(seen.calls, CHUNK_TIMEOUT_CALL + 1);
    assert_eq!(seen.acked.len(), PARTITION_CHUNK);
    assert_eq!(report.redelivered, ROWS_250 as usize - PARTITION_CHUNK);
    assert_eq!(report.dead_lettered, 0);
    Ok(())
}


#[test]
fn chunks_are_sent_in_order_after_the_whole_batch() -> Result<(), Box<dyn Error>> {
    let mut rig = rig(&yaml(CHUNK_REPORT_ROWS, 1, ACK_WAIT_MS, INSERT_MS), parts_over_chunk)?;
    feed(&mut rig, &rows(CHUNK_REPORT_ROWS, &[]))?;
    let calls = lock(&rig.state.calls)?.clone();
    let sizes: Vec<usize> = calls.iter().map(Vec::len).collect();
    let mut expected = vec![CHUNK_REPORT_ROWS as usize];
    expected.extend(std::iter::repeat_n(PARTITION_CHUNK, SEVEN_CHUNKS));
    expected.push(LAST_CHUNK_ROWS);
    assert_eq!(sizes, expected);
    let firsts: Vec<Option<u64>> = calls.iter().map(|texts| texts.first().and_then(|text| row_id(text))).collect();
    assert_eq!(firsts.get(1), Some(&Some(1)));
    assert_eq!(firsts.get(HALVED), Some(&Some(PARTITION_CHUNK as u64 + 1)));
    Ok(())
}


#[test]
fn a_bad_row_in_one_chunk_is_isolated_and_later_chunks_land() -> Result<(), Box<dyn Error>> {
    let rule = |texts: &[String], _call: usize| {
        if texts.len() > PARTITION_CHUNK {
            Verdict::Parts
        } else {
            parse_when_bad(texts, 0)
        }
    };
    let mut rig = rig(&yaml(CHUNK_REPORT_ROWS, 1, ACK_WAIT_MS, INSERT_MS), rule)?;
    let report = feed(&mut rig, &rows(CHUNK_REPORT_ROWS, &[BAD_CHUNK_ROW]))?;
    let seen = outcome(&rig)?;
    assert_eq!(seen.dead, [BAD_CHUNK_ROW]);
    assert_eq!(seen.stored.len(), CHUNK_REPORT_ROWS as usize - 1);
    assert!(once(&seen.stored));
    assert!(seen.naked.is_empty());
    assert_eq!(report.dead_lettered, 1);
    assert!(seen.calls > 1 + SEVEN_CHUNKS + 1);
    Ok(())
}


#[test]
fn chunk_path_keeps_one_settings_snapshot() -> Result<(), Box<dyn Error>> {
    let slot: Arc<OnceLock<(PathBuf, Arc<ReloadEngine<IngestSettings>>)>> = Arc::default();
    let hook = Arc::clone(&slot);
    let applied = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&applied);
    let rule = move |texts: &[String], call: usize| {
        if let (RELOAD_CALL, Some((path, engine))) = (call, hook.get()) {
            let tiny = format!("{}max_message_bytes: {TINY_BYTES}\n", yaml(ROWS_250, 1, ACK_WAIT_MS, INSERT_MS));
            if fs::write(path, tiny).is_ok() && matches!(reload(engine), ReloadOutcome::Applied { .. }) {
                counted.fetch_add(1, Ordering::SeqCst);
            }
        }
        parts_over_chunk(texts, call)
    };
    let mut rig = rig(&yaml(ROWS_250, 1, ACK_WAIT_MS, INSERT_MS), rule)?;
    slot.set((rig.path.clone(), Arc::clone(&rig.engine))).map_err(|_| "slot taken")?;
    let report = feed(&mut rig, &rows(ROWS_250, &[]))?;
    let seen = outcome(&rig)?;
    assert_eq!(applied.load(Ordering::SeqCst), 1);
    assert_eq!(report.dead_lettered, 0);
    assert!(seen.naked.is_empty());
    assert_eq!(seen.stored.len(), ROWS_250 as usize);
    Ok(())
}
