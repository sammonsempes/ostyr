use super::{
    alert, count_notes, db_with, exec_for, named_send, one_channel, sent_by, settings, source, write_channel, Db, Run, StoredAlert, TestResult,
    ANCHOR, FIVE, FOUR, HOLDER, SECOND, SIX, SUBSCRIBER, THREE, TWO,
};
use crate::capture::Capture;
use alert_meanings::load::parse_meanings;
use alert_meanings::model::{Language, Meanings};
use chrono::{DateTime, TimeDelta, Utc};
use core_audit::model::NewEntry;
use oncall::dispatch::{cause_of, dispatch_round, Cause, DispatchContext, DispatchCounts};
use oncall::error::{TransportError, TransportKind};
use oncall::limits::MAX_HELD_ALERTS;
use oncall::model::{Channel, Message, Wording};
use oncall::outage::{forget_alert, forget_gone, full_line, hold_alert, is_ripe, new_memory, Absence, Held};
use oncall::settings::TransportSettings;
use oncall::types::{DispatchMemory, SendFn};
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::fs::{read_to_string, OpenOptions};
use std::io::{ErrorKind, Write};
use std::sync::{Arc, LazyLock};
use tempfile::TempDir;
use tracing::instrument::WithSubscriber;
use tracing::{Dispatch, Level};


const WORDS: &str = "version: 1
entries:
  - rule: known.rule
    keep_title: false
    en:
      title: \"Known title\"
      meaning: \"Known meaning.\"
      action: \"Known action.\"
    fr:
      title: \"Titre connu\"
      meaning: \"Sens connu.\"
      action: \"Geste connu.\"
";


const INTERVAL: i64 = 10;


const ROUNDS: usize = 50;


const HOUR: i64 = 3_600;


const DAY: i64 = 86_400;


const FIRST_WAIT: i64 = 60;


const LONGEST_WAIT: i64 = 900;


const COPIES_FIRST_HOUR: usize = 7;


const COPIES_NEXT_HOUR: usize = 4;


const NEW_ALERT_EVERY: usize = 30;


const FIRST_NEW: i64 = 100;


const LINE_GAP: i64 = 600;


const MANY_ALERTS: i64 = 40;


const LIST_LIMIT: usize = 32;


const FULL_TEXT: &str = "holds 32 alerts of unknown delivery";


const PAUSE: i64 = 60;


/// More pauses of 60 s than the 900 s before the older ones may start again.
const PAUSES_IN_A_SWEEP: usize = 16;


const LATER: i64 = 1_000;


const WARM_SECONDS: i64 = 2_000;


const INTERVALS: [i64; 3] = [INTERVAL, 30, 60];


const REFUSED_ALERTS: [i64; 3] = [32, 33, 100];


const EIGHTEEN: usize = 18;


const FIRST_HOUR_BOUND: usize = 271;


const HOUR_BOUND: usize = 188;


/// 32 held alerts tried 7 times, and one more try a minute.
const UNRECORDED_FIRST_HOUR_BOUND: usize = 284;


const NOTHING_SENT: &str = "nothing was sent";


const CAN_COME_TWICE: &str = "can come twice";


const AWAY_START: &str = "channel file discord.yaml takes no message";


const AWAY_END: &str = "channel file discord.yaml takes messages again after";


/// The state that a service keeps from one round to the next, with a clock that the test moves. The live switch reads as on `enabled_reads` times; a test moves `rounds` itself.
pub struct Bench {
    pub db: RefCell<Db>,
    pub run: Run,
    pub clock: Cell<DateTime<Utc>>,
    pub memory: RefCell<DispatchMemory>,
    pub audited: RefCell<Vec<NewEntry>>,
    pub rounds: Cell<usize>,
    pub enabled_reads: Cell<usize>,
    pub explain: Cell<bool>,
    pub language: Cell<Language>,
    pub tenants: Cell<usize>,
    pub dir: TempDir,
}


pub fn bench(send: SendFn, alerts: Vec<StoredAlert>) -> Result<Bench, Box<dyn std::error::Error>> {
    LazyLock::force(&SUBSCRIBER);
    let (dir, mut run) = one_channel(send)?;
    run.notify.max_attempts = THREE;
    Ok(Bench {
        db: db_with(alerts),
        run,
        clock: Cell::new(DateTime::from_timestamp(HOUR * DAY, 0).ok_or("no time")?),
        memory: RefCell::default(),
        audited: RefCell::default(),
        rounds: Cell::new(0),
        enabled_reads: Cell::new(usize::MAX),
        explain: Cell::new(false),
        language: Cell::default(),
        tenants: Cell::new(usize::MAX),
        dir,
    })
}


pub fn pages(count: i64) -> Vec<StoredAlert> {
    (1..=count).map(|id| alert(id, "page", "disk")).collect()
}


pub async fn round_of(bench: &Bench) -> DispatchCounts {
    let mut source = source();
    source.tenants.truncate(bench.tenants.get());
    let table = parse_meanings(WORDS, "words.yaml").unwrap_or_else(|_refused| Meanings::default());
    let audit = |entry: NewEntry| {
        bench.audited.borrow_mut().push(entry);
        Ok(())
    };
    let context = DispatchContext {
        notify: &bench.run.notify,
        source: &source,
        wording: Wording {
            language: bench.language.get(),
            meanings: &table,
            public_url: Some("https://ostyr.example:9443"),
        },
        holder: HOLDER,
        send: bench.run.send,
        now: &|| bench.clock.get(),
        rounds: &Cell::new(bench.rounds.get()),
        memory: &bench.memory,
        explain: bench.explain.get(),
        still_enabled: &|| bench.enabled_reads.replace(bench.enabled_reads.get().saturating_sub(1)) > 0,
        audit: &audit,
    };
    let mut exec = exec_for(&bench.db);
    dispatch_round(&mut exec, &context).await
}


pub fn pass(bench: &Bench, seconds: i64) {
    bench.clock.set(bench.clock.get() + TimeDelta::seconds(seconds));
}


/// One round, then the interval.
pub async fn step(bench: &Bench, seconds: i64) -> DispatchCounts {
    let counts = round_of(bench).await;
    pass(bench, seconds);
    counts
}


pub async fn steps(bench: &Bench, count: usize, seconds: i64) -> DispatchCounts {
    let mut total = DispatchCounts::default();
    for _round in 0..count {
        let counts = step(bench, seconds).await;
        total.sent += counts.sent;
        total.failed += counts.failed;
        total.rate_limited += counts.rate_limited;
        total.unreachable += counts.unreachable;
        total.unanswered += counts.unanswered;
        total.folded += counts.folded;
    }
    total
}


pub async fn captured<Output>(work: impl std::future::Future<Output = Output>) -> Result<(Output, String), Box<dyn std::error::Error>> {
    LazyLock::force(&ANCHOR);
    let capture = Capture(Arc::default());
    let sink = capture.clone();
    let dispatch = Dispatch::new(
        tracing_subscriber::fmt()
            .with_max_level(Level::DEBUG)
            .with_ansi(false)
            .with_writer(move || sink.clone())
            .finish(),
    );
    let output = work.with_subscriber(dispatch).await;
    let text = String::from_utf8(capture.0.lock().map_err(|error| error.to_string())?.clone())?;
    Ok((output, text))
}


pub fn sent_ids(bench: &Bench) -> Vec<i64> {
    bench
        .db
        .borrow()
        .notes
        .iter()
        .filter(|note| note.outcome == "sent")
        .map(|note| note.alert)
        .collect()
}


pub fn ok(_transport: &TransportSettings, _channel: &Channel, _message: &Message) -> Result<(), TransportError> {
    Ok(())
}


/// Appends the subject of the message to the file that the settings name, then answers.
pub fn noted(transport: &TransportSettings, message: &Message, answer: Result<(), TransportError>) -> Result<(), TransportError> {
    let path = transport.ca_file.as_ref().ok_or(TransportError::Target)?;
    let mut file = OpenOptions::new().append(true).create(true).open(path).map_err(TransportError::Io)?;
    writeln!(file, "{}", message.subject).map_err(TransportError::Io)?;
    answer
}


pub fn noted_ok(transport: &TransportSettings, _channel: &Channel, message: &Message) -> Result<(), TransportError> {
    noted(transport, message, Ok(()))
}


pub fn noted_fault(transport: &TransportSettings, _channel: &Channel, message: &Message) -> Result<(), TransportError> {
    noted(transport, message, Err(TransportError::ServerFault))
}


pub fn noting(send: SendFn, count: i64) -> Result<Bench, Box<dyn std::error::Error>> {
    let mut noting = bench(send, (1..=count).map(|id| alert(id, "page", &format!("disk-{id}"))).collect())?;
    noting.run.notify.transport.ca_file = Some(noting.dir.path().join("copies").display().to_string());
    Ok(noting)
}


/// The subjects sent so far, in order.
pub fn copies(bench: &Bench) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    Ok(read_to_string(bench.dir.path().join("copies"))?.lines().map(str::to_owned).collect())
}


pub fn held_tries(bench: &Bench) -> Vec<(i64, u32)> {
    let memory = bench.memory.borrow();
    let mut held: Vec<(i64, u32)> = memory
        .values()
        .flat_map(|kept| kept.held.iter().map(|entry| (entry.alert, entry.tries)))
        .collect();
    held.sort_unstable();
    held
}


fn refused(_transport: &TransportSettings, _channel: &Channel, _message: &Message) -> Result<(), TransportError> {
    Err(TransportError::Request(TransportKind::Io {
        kind: ErrorKind::ConnectionRefused,
    }))
}


pub fn untrusted(_transport: &TransportSettings, _channel: &Channel, _message: &Message) -> Result<(), TransportError> {
    Err(TransportError::Request(TransportKind::Certificate))
}


pub fn mute(_transport: &TransportSettings, _channel: &Channel, _message: &Message) -> Result<(), TransportError> {
    Err(TransportError::Request(TransportKind::Timeout))
}


pub fn limited(_transport: &TransportSettings, _channel: &Channel, _message: &Message) -> Result<(), TransportError> {
    Err(TransportError::RateLimited)
}


fn rejected(_transport: &TransportSettings, _channel: &Channel, _message: &Message) -> Result<(), TransportError> {
    Err(TransportError::Status)
}


pub fn poisoned(_transport: &TransportSettings, _channel: &Channel, message: &Message) -> Result<(), TransportError> {
    if message.body.contains("poison") {
        Err(TransportError::ServerFault)
    } else {
        Ok(())
    }
}


fn dead_channel(transport: &TransportSettings, channel: &Channel, message: &Message) -> Result<(), TransportError> {
    named_send(transport, channel, message).map_err(|_refused| TransportError::Request(TransportKind::ConnectTimeout))
}


#[tokio::test]
async fn fifty_rounds_without_a_connection_lose_no_alert_and_keep_their_order() -> TestResult {
    let mut bench = bench(refused, pages(THREE as i64))?;
    let away = steps(&bench, ROUNDS, INTERVAL).await;
    assert_eq!((away.unreachable, away.unanswered, away.failed, away.sent), (ROUNDS, 0, 0, 0));
    assert!(bench.db.borrow().notes.is_empty() && bench.audited.borrow().is_empty());
    bench.run.send = ok;
    assert_eq!(step(&bench, INTERVAL).await.sent, THREE);
    assert_eq!(sent_ids(&bench), [1, SECOND, THREE as i64]);
    assert_eq!(step(&bench, INTERVAL).await, DispatchCounts::default());
    Ok(())
}


#[tokio::test]
async fn an_alert_without_an_answer_is_tried_again_after_a_wait_that_doubles_to_its_ceiling() -> TestResult {
    let bench = bench(mute, pages(1))?;
    let start = bench.clock.get();
    let mut tries = Vec::new();
    for _round in 0..(TWO as i64 * HOUR / INTERVAL) {
        let now = bench.clock.get();
        if step(&bench, INTERVAL).await.unanswered == 1 {
            tries.push((now - start).num_seconds());
        }
    }
    let gaps: Vec<i64> = tries.iter().zip(tries.iter().skip(1)).map(|(before, after)| after - before).collect();
    let double = FIRST_WAIT * SECOND;
    assert_eq!(
        gaps.iter().take(THREE + TWO).copied().collect::<Vec<_>>(),
        [FIRST_WAIT, double, double * SECOND, double * SECOND * SECOND, LONGEST_WAIT]
    );
    assert!(gaps.iter().skip(THREE + 1).all(|gap| *gap == LONGEST_WAIT));
    assert_eq!(tries.iter().filter(|at| **at < HOUR).count(), COPIES_FIRST_HOUR);
    assert_eq!(tries.iter().filter(|at| **at >= HOUR).count(), COPIES_NEXT_HOUR);
    assert!(bench.db.borrow().notes.is_empty() && bench.audited.borrow().is_empty());
    Ok(())
}


#[tokio::test]
async fn the_success_of_another_alert_never_shortens_the_wait_of_one_that_hangs() -> TestResult {
    let bench = bench(poisoned, vec![alert(1, "page", "poison")])?;
    let mut copies = Vec::new();
    for hour in 0..TWO {
        let mut tries = 0;
        for round in 0..(HOUR / INTERVAL) as usize {
            if round % NEW_ALERT_EVERY == 0 {
                let id = FIRST_NEW * (hour as i64 + 1) + (round / NEW_ALERT_EVERY) as i64;
                bench.db.borrow_mut().alerts.push(alert(id, "page", "new"));
            }
            tries += step(&bench, INTERVAL).await.unanswered;
        }
        copies.push(tries);
    }
    assert_eq!(copies, [COPIES_FIRST_HOUR, COPIES_NEXT_HOUR]);
    assert_eq!(sent_ids(&bench).len(), TWO * (HOUR / INTERVAL) as usize / NEW_ALERT_EVERY);
    Ok(())
}


#[tokio::test]
async fn an_alert_the_receiver_never_takes_does_not_hold_the_others() -> TestResult {
    let alerts = vec![alert(1, "page", "poison"), alert(SECOND, "page", "a"), alert(THREE as i64, "page", "b")];
    let bench = bench(poisoned, alerts)?;
    steps(&bench, THREE, INTERVAL).await;
    assert_eq!(sent_ids(&bench), [SECOND, THREE as i64]);
    Ok(())
}


/// Seconds of the moved clock until a new alert that is accepted leaves, behind `poison` alerts always answered 503.
async fn delay_behind(poison: i64, interval: i64) -> Result<i64, Box<dyn std::error::Error>> {
    let bench = bench(poisoned, (1..=poison).map(|id| alert(id, "page", "poison")).collect())?;
    steps(&bench, (WARM_SECONDS / interval) as usize, interval).await;
    bench.db.borrow_mut().alerts.push(alert(LATER, "page", "ransom"));
    let start = bench.clock.get();
    let mut waited = None;
    for _round in 0..ROUNDS {
        let now = (bench.clock.get() - start).num_seconds();
        step(&bench, interval).await;
        if waited.is_none() && sent_ids(&bench) == [LATER] {
            waited = Some(now);
        }
    }
    waited.ok_or_else(|| format!("never sent behind {poison} at {interval} s").into())
}


#[tokio::test]
async fn a_new_alert_leaves_at_the_next_try_whatever_the_number_the_receiver_refuses() -> TestResult {
    for interval in INTERVALS {
        for poison in REFUSED_ALERTS {
            let waited = delay_behind(poison, interval).await?;
            let longest = if poison == LIST_LIMIT as i64 { 0 } else { SECOND * PAUSE };
            assert!(waited <= longest, "{poison} refused, {interval} s: {waited} s");
        }
    }
    Ok(())
}


#[tokio::test]
async fn a_day_without_an_answer_tries_every_alert_and_bounds_the_copies() -> TestResult {
    let bench = noting(noted_fault, LATER)?;
    let mut before = 0;
    let mut first_tries = BTreeMap::new();
    for hour in 0..DAY / HOUR {
        let counts = steps(&bench, (HOUR / INTERVAL) as usize, INTERVAL).await;
        let all = copies(&bench)?;
        assert_eq!(all.len() - before, counts.unanswered);
        assert!(
            counts.unanswered <= if hour == 0 { FIRST_HOUR_BOUND } else { HOUR_BOUND },
            "{hour}: {}",
            counts.unanswered
        );
        let mut each: BTreeMap<String, usize> = BTreeMap::new();
        all.iter().skip(before).for_each(|subject| *each.entry(subject.clone()).or_insert(0) += 1);
        assert!(hour == 0 || each.values().all(|count| *count <= COPIES_NEXT_HOUR), "{each:?}");
        before = all.len();
        first_tries.append(&mut each);
    }
    assert_eq!(first_tries.len(), LATER as usize);
    assert_eq!(
        held_tries(&bench).iter().map(|(id, _tries)| *id).collect::<Vec<_>>(),
        (1..=LIST_LIMIT as i64).collect::<Vec<_>>()
    );
    Ok(())
}


/// No held alert is due in the next round.
pub fn held_just_tried(bench: &Bench) {
    let now = bench.clock.get();
    bench
        .memory
        .borrow_mut()
        .values_mut()
        .for_each(|kept| kept.held.iter_mut().for_each(|held| held.last_try = now));
}


#[tokio::test]
async fn after_a_pause_the_newest_and_the_older_ones_are_tried_in_turn_and_the_older_ones_start_again() -> TestResult {
    let bench = noting(noted_fault, LIST_LIMIT as i64 + THREE as i64)?;
    steps(&bench, LIST_LIMIT, 1).await;
    pass(&bench, -DAY);
    let mut tried = Vec::new();
    for _round in 0..EIGHTEEN {
        held_just_tried(&bench);
        let before = copies(&bench)?.len();
        step(&bench, PAUSE).await;
        tried.push(
            copies(&bench)?
                .iter()
                .skip(before)
                .map(|subject| subject.replace("Alert: disk-", ""))
                .collect::<Vec<_>>()
                .join("+"),
        );
    }
    let expected = ["35", "33", "34", "35", "", "", "", "", "", "", "", "", "", "", "", "", "33", "34"];
    assert_eq!(tried, expected);
    Ok(())
}


#[tokio::test]
async fn an_unreachable_receiver_never_sends_the_older_ones_back_to_the_first() -> TestResult {
    let mut bench = noting(noted_fault, LIST_LIMIT as i64 + SIX as i64)?;
    steps(&bench, LIST_LIMIT, 1).await;
    let before = copies(&bench)?.len();
    for (send, pauses) in [(noted_fault as SendFn, THREE), (refused, PAUSES_IN_A_SWEEP), (noted_fault, 1)] {
        bench.run.send = send;
        for _pause in 0..pauses {
            held_just_tried(&bench);
            step(&bench, PAUSE).await;
        }
    }
    let tried: Vec<String> = copies(&bench)?.split_off(before);
    assert_eq!(tried, ["Alert: disk-38", "Alert: disk-33", "Alert: disk-34", "Alert: disk-35"]);
    Ok(())
}


#[tokio::test]
async fn a_new_refused_alert_at_each_try_never_hides_the_older_ones() -> TestResult {
    let bench = noting(noted_fault, LIST_LIMIT as i64 + SECOND)?;
    steps(&bench, LIST_LIMIT, 1).await;
    let before = copies(&bench)?.len();
    for id in FIRST_NEW..FIRST_NEW + SIX as i64 {
        bench.db.borrow_mut().alerts.push(alert(id, "page", &format!("disk-{id}")));
        held_just_tried(&bench);
        step(&bench, PAUSE).await;
    }
    let tried: Vec<String> = copies(&bench)?
        .iter()
        .skip(before)
        .map(|subject| subject.replace("Alert: disk-", ""))
        .collect();
    assert_eq!(tried, ["100", "33", "102", "34", "104", "100"]);
    Ok(())
}


#[tokio::test]
async fn a_clock_that_goes_back_never_makes_a_pause_longer() -> TestResult {
    let bench = noting(noted_fault, MANY_ALERTS)?;
    steps(&bench, LIST_LIMIT + 1, 1).await;
    let before = copies(&bench)?.len();
    pass(&bench, -DAY);
    round_of(&bench).await;
    assert!(copies(&bench)?.iter().skip(before).any(|subject| subject == "Alert: disk-33"));
    Ok(())
}


#[tokio::test]
async fn with_a_full_list_the_new_and_the_held_ones_take_turns_and_a_failed_new_one_leaves_the_held_ones() -> TestResult {
    let mut bench = bench(mute, pages(MANY_ALERTS))?;
    steps(&bench, LIST_LIMIT, 1).await;
    pass(&bench, HOUR);
    let counts = round_of(&bench).await;
    assert_eq!((counts.unanswered, held_tries(&bench).first()), (TWO, Some(&(1, TWO as u32))));
    pass(&bench, PAUSE);
    bench.run.send = ok;
    assert_eq!(round_of(&bench).await.sent, FIVE);
    let first_free = LIST_LIMIT as i64 + 1;
    assert_eq!(sent_ids(&bench), [first_free, SECOND, first_free + 1, THREE as i64, first_free + SECOND]);
    steps(&bench, ROUNDS * TWO, INTERVAL).await;
    let mut ids = sent_ids(&bench);
    ids.sort_unstable();
    assert_eq!(ids, (1..=MANY_ALERTS).collect::<Vec<_>>());
    assert!(held_tries(&bench).is_empty());
    Ok(())
}


#[tokio::test]
async fn the_alerts_that_are_not_held_go_before_the_held_ones_that_are_due() -> TestResult {
    let mut bench = bench(mute, pages(1))?;
    step(&bench, FIRST_WAIT).await;
    bench.db.borrow_mut().alerts.push(alert(SECOND, "page", "new"));
    bench.run.send = ok;
    assert_eq!(round_of(&bench).await.sent, TWO);
    assert_eq!(sent_ids(&bench), [SECOND, 1]);
    Ok(())
}


#[tokio::test]
async fn a_full_list_is_told_when_it_becomes_full_then_every_hour() -> TestResult {
    let bench = bench(mute, pages(MANY_ALERTS))?;
    let (_first, during) = captured(steps(&bench, (HOUR / INTERVAL) as usize, INTERVAL)).await?;
    assert_eq!(during.matches(FULL_TEXT).count(), 1, "{during}");
    let (_later, text) = captured(steps(&bench, THREE * (HOUR / INTERVAL) as usize, INTERVAL)).await?;
    assert_eq!(text.matches(FULL_TEXT).count(), THREE, "{text}");
    Ok(())
}


#[tokio::test]
async fn a_message_accepted_without_its_row_waits_and_the_others_go_on() -> TestResult {
    let bench = noting(noted_ok, 1)?;
    bench.db.borrow_mut().fail_notify = true;
    let (_counts, text) = captured(steps(&bench, (HOUR / INTERVAL) as usize, INTERVAL)).await?;
    assert_eq!(copies(&bench)?.len(), COPIES_FIRST_HOUR);
    assert_eq!(text.matches("the outcome could not be recorded").count(), COPIES_FIRST_HOUR, "{text}");
    steps(&bench, (HOUR / INTERVAL) as usize, INTERVAL).await;
    assert_eq!(copies(&bench)?.len(), COPIES_FIRST_HOUR + COPIES_NEXT_HOUR);
    step(&bench, INTERVAL).await;
    bench
        .db
        .borrow_mut()
        .alerts
        .extend((SECOND..=FIVE as i64).map(|id| alert(id, "page", "new")));
    let before = copies(&bench)?.len();
    step(&bench, INTERVAL).await;
    assert_eq!(copies(&bench)?.len(), before + FOUR);
    bench.db.borrow_mut().fail_notify = false;
    steps(&bench, (LONGEST_WAIT / INTERVAL) as usize, INTERVAL).await;
    let mut ids = sent_ids(&bench);
    ids.sort_unstable();
    assert_eq!(ids, (1..=FIVE as i64).collect::<Vec<_>>());
    Ok(())
}


#[tokio::test]
async fn a_ledger_that_refuses_every_row_keeps_a_bound_of_copies() -> TestResult {
    let bench = noting(noted_ok, LATER)?;
    bench.db.borrow_mut().fail_notify = true;
    steps(&bench, (HOUR / INTERVAL) as usize, INTERVAL).await;
    let first = copies(&bench)?.len();
    steps(&bench, (HOUR / INTERVAL) as usize, INTERVAL).await;
    let second = copies(&bench)?.len() - first;
    assert!(first <= UNRECORDED_FIRST_HOUR_BOUND && second <= HOUR_BOUND, "{first} then {second}");
    assert_eq!(held_tries(&bench).len(), LIST_LIMIT);
    Ok(())
}


#[tokio::test]
async fn a_rate_limit_or_a_refusal_between_two_silences_keeps_the_growth_of_the_wait() -> TestResult {
    let between: [&[SendFn]; TWO] = [&[limited], &[limited, rejected]];
    for answers in between {
        let mut bench = bench(mute, pages(1))?;
        step(&bench, FIRST_WAIT).await;
        for answer in answers {
            bench.run.send = *answer;
            step(&bench, INTERVAL).await;
        }
        assert_eq!(held_tries(&bench), [(1, 1)]);
        bench.run.send = mute;
        assert_eq!(step(&bench, SECOND * FIRST_WAIT - 1).await.unanswered, 1);
        assert_eq!(step(&bench, 1).await.unanswered, 0);
        assert_eq!(step(&bench, 1).await.unanswered, 1);
    }
    Ok(())
}


#[tokio::test]
async fn a_channel_file_refused_for_one_round_keeps_its_waits() -> TestResult {
    let bench = bench(mute, pages(1))?;
    step(&bench, INTERVAL).await;
    let file = bench.dir.path().join("discord.yaml");
    let text = read_to_string(&file)?;
    std::fs::write(&file, "name: [")?;
    assert_eq!(step(&bench, INTERVAL).await.channel_refused, 1);
    std::fs::write(&file, text)?;
    assert_eq!(step(&bench, INTERVAL).await, DispatchCounts::default());
    assert_eq!(held_tries(&bench), [(1, 1)]);
    Ok(())
}


#[tokio::test]
async fn an_unreadable_row_counts_in_the_page_so_a_held_alert_past_its_end_keeps_its_tries() -> TestResult {
    let mut bench = bench(mute, pages(THREE as i64))?;
    steps(&bench, THREE, 1).await;
    pass(&bench, FIRST_WAIT);
    bench.run.notify.max_per_round = TWO;
    bench
        .db
        .borrow_mut()
        .alerts
        .iter_mut()
        .take(1)
        .for_each(|stored| stored.unreadable = true);
    let counts = round_of(&bench).await;
    assert_eq!((counts.unreadable, counts.unanswered), (1, 1));
    assert_eq!(held_tries(&bench), [(SECOND, TWO as u32), (THREE as i64, 1)]);
    Ok(())
}


#[tokio::test]
async fn a_failed_read_of_the_due_alerts_stops_the_round_and_keeps_the_held_ones() -> TestResult {
    let mut bench = bench(mute, pages(1))?;
    round_of(&bench).await;
    pass(&bench, FIRST_WAIT);
    bench.run.send = ok;
    bench.db.borrow_mut().fail_due = true;
    bench.db.borrow_mut().events.clear();
    assert_eq!(round_of(&bench).await, DispatchCounts::default());
    assert_eq!(bench.db.borrow().events, ["due"]);
    assert_eq!(held_tries(&bench), [(1, 1)]);
    bench.db.borrow_mut().fail_due = false;
    round_of(&bench).await;
    assert_eq!(sent_ids(&bench), [1]);
    Ok(())
}


#[tokio::test]
async fn a_channel_mended_in_its_file_is_tried_at_the_next_round() -> TestResult {
    let mut bench = bench(mute, pages(1))?;
    assert_eq!(step(&bench, INTERVAL).await.unanswered, 1);
    bench.run.send = ok;
    assert_eq!(step(&bench, INTERVAL).await, DispatchCounts::default());
    write_channel(bench.dir.path(), "discord.yaml", "pager", "acme", "webhook", TWO as u16)?;
    assert_eq!(step(&bench, INTERVAL).await.sent, 1);
    Ok(())
}


#[tokio::test]
async fn a_channel_edited_once_and_still_without_an_answer_waits_again() -> TestResult {
    let bench = bench(mute, pages(1))?;
    assert_eq!(step(&bench, INTERVAL).await.unanswered, 1);
    write_channel(bench.dir.path(), "discord.yaml", "pager", "acme", "webhook", TWO as u16)?;
    assert_eq!(step(&bench, INTERVAL).await.unanswered, 1);
    assert_eq!(step(&bench, INTERVAL).await, DispatchCounts::default());
    Ok(())
}


#[tokio::test]
async fn a_channel_that_leaves_the_settings_is_forgotten() -> TestResult {
    let mut bench = bench(mute, pages(1))?;
    write_channel(bench.dir.path(), "other.yaml", "other", "beta", "webhook", 1)?;
    round_of(&bench).await;
    assert_eq!(bench.memory.borrow().len(), 1);
    bench.run.notify.channels = vec!["other.yaml".to_owned()];
    round_of(&bench).await;
    assert_eq!(bench.memory.borrow().keys().cloned().collect::<Vec<_>>(), ["other.yaml"]);
    Ok(())
}


#[tokio::test]
async fn an_alert_resolved_during_its_wait_leaves_the_list_when_the_wait_ends() -> TestResult {
    let bench = bench(mute, pages(1))?;
    round_of(&bench).await;
    bench.db.borrow_mut().alerts.iter_mut().for_each(|stored| stored.resolved = true);
    pass(&bench, FIRST_WAIT);
    assert_eq!(round_of(&bench).await, DispatchCounts::default());
    assert!(bench.memory.borrow().values().all(|kept| kept.held.is_empty()));
    Ok(())
}


#[tokio::test]
async fn a_held_alert_after_the_end_of_a_full_page_keeps_its_place() -> TestResult {
    let mut bench = bench(mute, vec![alert(TWO as i64, "page", "disk")])?;
    bench.run.notify.max_per_round = 1;
    step(&bench, FIRST_WAIT).await;
    bench.db.borrow_mut().alerts.insert(0, alert(1, "page", "disk"));
    bench.run.send = ok;
    assert_eq!(round_of(&bench).await.sent, 1);
    let held: Vec<i64> = bench
        .memory
        .borrow()
        .values()
        .flat_map(|kept| kept.held.iter().map(|held| held.alert))
        .collect();
    assert_eq!((sent_ids(&bench), held), (vec![1], vec![TWO as i64]));
    Ok(())
}


#[tokio::test]
async fn a_held_alert_leaves_the_list_in_the_round_that_sends_it() -> TestResult {
    let mut bench = bench(mute, pages(1))?;
    step(&bench, FIRST_WAIT).await;
    bench.run.send = ok;
    assert_eq!(round_of(&bench).await.sent, 1);
    assert!(bench.memory.borrow().values().all(|kept| kept.held.is_empty()));
    Ok(())
}


#[tokio::test]
async fn a_held_alert_the_receiver_then_refuses_is_given_up_after_its_attempts() -> TestResult {
    let mut bench = bench(mute, pages(1))?;
    step(&bench, FIRST_WAIT).await;
    bench.run.send = rejected;
    assert_eq!(steps(&bench, THREE, INTERVAL).await.failed, THREE);
    assert!(bench.memory.borrow().values().all(|kept| kept.held.is_empty()));
    assert_eq!(steps(&bench, ROUNDS, INTERVAL).await, DispatchCounts::default());
    assert_eq!(count_notes(&bench.db.borrow(), 1, "pager", "failed"), THREE as i64);
    assert_eq!(bench.audited.borrow().len(), 1);
    Ok(())
}


#[tokio::test]
async fn a_dead_channel_never_stops_the_other_one() -> TestResult {
    let mut bench = bench(dead_channel, Vec::new())?;
    write_channel(bench.dir.path(), "bad.yaml", "bad", "acme", "webhook", 1)?;
    bench.run.notify = settings(bench.dir.path(), &["bad.yaml", "discord.yaml"]);
    for id in 1..=ROUNDS as i64 {
        bench.db.borrow_mut().alerts.push(alert(id, "page", "disk"));
        let counts = step(&bench, INTERVAL).await;
        assert_eq!((counts.sent, counts.unreachable), (1, 1));
    }
    assert_eq!((sent_by(&bench.db, "pager"), sent_by(&bench.db, "bad")), (ROUNDS, 0));
    Ok(())
}


#[tokio::test]
async fn a_rate_limit_keeps_its_count_and_holds_no_alert() -> TestResult {
    let mut bench = bench(limited, pages(TWO as i64))?;
    let counts = steps(&bench, THREE, INTERVAL).await;
    assert_eq!((counts.rate_limited, counts.unanswered, counts.unreachable), (THREE, 0, 0));
    bench.run.send = ok;
    step(&bench, INTERVAL).await;
    assert_eq!(sent_ids(&bench), [1, SECOND]);
    Ok(())
}


#[tokio::test]
async fn an_absence_has_one_start_line_and_one_end_line_with_its_length() -> TestResult {
    let mut bench = bench(refused, pages(MANY_ALERTS))?;
    let (_away, during) = captured(steps(&bench, ROUNDS, INTERVAL)).await?;
    assert_eq!(during.matches(AWAY_START).count(), 1, "{during}");
    assert!(!during.contains("notification failed") && !during.contains("localhost"), "{during}");
    assert_eq!(during.matches("unreachable:1 unanswered:0").count(), ROUNDS);
    bench.run.send = ok;
    let (_back, after) = captured(steps(&bench, TWO, INTERVAL)).await?;
    assert_eq!(after.matches(&format!("{AWAY_END} {} s", ROUNDS as i64 * INTERVAL)).count(), 1, "{after}");
    assert_eq!(after.matches(AWAY_END).count(), 1, "{after}");
    Ok(())
}


#[tokio::test]
async fn a_second_fall_is_told_only_ten_minutes_after_the_first_line() -> TestResult {
    let mut bench = bench(refused, pages(MANY_ALERTS))?;
    step(&bench, INTERVAL).await;
    bench.run.send = ok;
    step(&bench, INTERVAL).await;
    bench.run.send = refused;
    let quiet = (LINE_GAP / INTERVAL) as usize - TWO;
    let (_early, before) = captured(steps(&bench, quiet, INTERVAL)).await?;
    assert_eq!(before.matches("channel file").count(), 0, "{before}");
    let (_late, then) = captured(steps(&bench, ROUNDS, INTERVAL)).await?;
    assert_eq!(then.matches(AWAY_START).count(), 1, "{then}");
    Ok(())
}


#[tokio::test]
async fn an_end_is_not_told_when_the_start_was_not() -> TestResult {
    let mut bench = bench(refused, pages(MANY_ALERTS))?;
    step(&bench, INTERVAL).await;
    bench.run.send = ok;
    step(&bench, INTERVAL).await;
    bench.run.send = refused;
    step(&bench, INTERVAL).await;
    bench.run.send = ok;
    let (_back, text) = captured(step(&bench, INTERVAL)).await?;
    assert_eq!(text.matches("channel file").count(), 0, "{text}");
    Ok(())
}


#[tokio::test]
async fn a_refused_certificate_is_told_every_hour_and_never_given_up() -> TestResult {
    let bench = bench(untrusted, pages(1))?;
    let rounds = (TWO as i64 * HOUR / INTERVAL) as usize + 1;
    let (counts, text) = captured(steps(&bench, rounds, INTERVAL)).await?;
    assert_eq!((counts.unreachable, counts.failed), (rounds, 0));
    assert_eq!(text.matches("its certificate is refused").count(), THREE, "{text}");
    assert!(bench.db.borrow().notes.is_empty() && bench.audited.borrow().is_empty());
    Ok(())
}


#[tokio::test]
async fn an_absence_that_is_not_a_refused_certificate_is_told_once_however_long() -> TestResult {
    let bench = bench(refused, pages(1))?;
    let (_counts, text) = captured(steps(&bench, THREE * (HOUR / INTERVAL) as usize, INTERVAL)).await?;
    assert_eq!(text.matches(NOTHING_SENT).count(), 1, "{text}");
    Ok(())
}


#[tokio::test]
async fn an_absence_that_may_have_delivered_after_all_is_told_once_more() -> TestResult {
    let mut bench = bench(refused, pages(MANY_ALERTS))?;
    let (_first, start) = captured(steps(&bench, TWO, INTERVAL)).await?;
    assert_eq!(
        (start.matches(NOTHING_SENT).count(), start.matches(CAN_COME_TWICE).count()),
        (1, 0),
        "{start}"
    );
    bench.run.send = mute;
    let (_second, changed) = captured(steps(&bench, TWO, INTERVAL)).await?;
    assert_eq!(changed.matches(CAN_COME_TWICE).count(), 1, "{changed}");
    let (_third, after) = captured(async {
        for send in [refused as SendFn, mute, untrusted, mute] {
            bench.run.send = send;
            steps(&bench, (HOUR / INTERVAL) as usize, INTERVAL).await;
        }
    })
    .await?;
    assert_eq!(
        (after.matches(CAN_COME_TWICE).count(), after.matches("its certificate is refused").count()),
        (0, 1),
        "{after}"
    );
    Ok(())
}


#[tokio::test]
async fn a_rate_limit_ends_an_absence_in_the_log() -> TestResult {
    let mut bench = bench(refused, pages(1))?;
    step(&bench, INTERVAL).await;
    bench.run.send = limited;
    let (_counts, text) = captured(step(&bench, INTERVAL)).await?;
    assert_eq!(text.matches(AWAY_END).count(), 1, "{text}");
    Ok(())
}


#[tokio::test]
async fn a_clock_that_goes_back_never_makes_a_wait_longer() -> TestResult {
    let bench = bench(mute, pages(1))?;
    steps(&bench, (HOUR / INTERVAL) as usize, INTERVAL).await;
    pass(&bench, -DAY);
    assert_eq!(step(&bench, INTERVAL).await.unanswered, 1);
    let next = steps(&bench, (LONGEST_WAIT / INTERVAL) as usize, INTERVAL).await;
    assert_eq!(next.unanswered, 1);
    Ok(())
}


#[test]
fn a_wait_ends_at_its_second_and_not_at_the_instant_of_the_try() -> TestResult {
    let start = DateTime::from_timestamp(DAY, 0).ok_or("no time")?;
    let held = |tries: u32| Held {
        alert: 1,
        tries,
        last_try: start,
    };
    let ripe = |tries: u32, seconds: i64| is_ripe(&held(tries), start + TimeDelta::seconds(seconds));
    assert!(!ripe(1, 0) && !ripe(1, FIRST_WAIT - 1) && ripe(1, FIRST_WAIT) && ripe(1, -1));
    assert!(!ripe(u32::MAX, LONGEST_WAIT - 1) && ripe(u32::MAX, LONGEST_WAIT));
    Ok(())
}


#[test]
fn a_full_list_gives_no_place_to_a_new_alert_and_has_one_line_an_hour() -> TestResult {
    let start = DateTime::from_timestamp(DAY, 0).ok_or("no time")?;
    let at = |seconds: i64| start + TimeDelta::seconds(seconds);
    let channel = oncall::channel::parse_channel("name: a\ntenant: b\nkind: webhook\ntarget: https://localhost/\n", "a.yaml")?;
    let mut kept = new_memory(&channel);
    let last = LIST_LIMIT as i64;
    assert!((1..last).all(|id| hold_alert(&mut kept, id, start)));
    assert!(full_line(&mut kept, start).is_none());
    assert!(hold_alert(&mut kept, last, start));
    assert_eq!(MAX_HELD_ALERTS, LIST_LIMIT);
    assert!(full_line(&mut kept, start).is_some_and(|line| line.contains(FULL_TEXT)));
    assert!(!hold_alert(&mut kept, last + 1, at(1)) && hold_alert(&mut kept, last, at(1)));
    assert_eq!((kept.held.len(), kept.newcomers.paused), (LIST_LIMIT, Some(at(1))));
    assert!(full_line(&mut kept, at(HOUR - 1)).is_none() && full_line(&mut kept, at(HOUR)).is_some());
    forget_alert(&mut kept, last);
    assert!(full_line(&mut kept, at(DAY)).is_none());
    Ok(())
}


#[test]
fn only_an_alert_the_read_could_have_returned_is_forgotten() -> TestResult {
    let start = DateTime::from_timestamp(DAY, 0).ok_or("no time")?;
    let channel = oncall::channel::parse_channel("name: a\ntenant: b\nkind: webhook\ntarget: https://localhost/\n", "a.yaml")?;
    let left = |page: &[i64], rows: usize| {
        let mut kept = new_memory(&channel);
        (1..=THREE as i64).for_each(|id| {
            hold_alert(&mut kept, id, start);
        });
        forget_gone(&mut kept, &[1, SECOND], page, rows, TWO);
        kept.held.iter().map(|held| held.alert).collect::<Vec<_>>()
    };
    assert_eq!(left(&[], 0), [THREE as i64]);
    assert_eq!(left(&[1], 1), [1, THREE as i64]);
    assert_eq!(left(&[1, SECOND], TWO), [1, SECOND, THREE as i64]);
    assert_eq!(left(&[SECOND, FIRST_NEW], TWO), [SECOND, THREE as i64]);
    assert_eq!(left(&[0, 1], TWO), [1, SECOND, THREE as i64]);
    assert_eq!(left(&[], TWO), [1, SECOND, THREE as i64]);
    Ok(())
}


#[test]
fn each_failure_has_its_class_and_an_unknown_one_may_have_been_delivered() -> TestResult {
    let request = |kind: TransportKind| cause_of(&TransportError::Request(kind));
    let io = |kind: ErrorKind| request(TransportKind::Io { kind });
    let nothing_sent = [
        request(TransportKind::ConnectTimeout),
        request(TransportKind::Connect),
        io(ErrorKind::ConnectionRefused),
        io(ErrorKind::HostUnreachable),
        io(ErrorKind::NetworkUnreachable),
        io(ErrorKind::AddrNotAvailable),
        cause_of(&TransportError::Io(ErrorKind::ConnectionReset.into())),
        cause_of(&TransportError::NoAddress),
        cause_of(&TransportError::Deadline),
        cause_of(&TransportError::Closed),
        cause_of(&TransportError::Handshake),
        cause_of(&TransportError::ReplyTooLong),
        cause_of(&TransportError::ReplyFormat),
    ];
    assert!(nothing_sent.iter().all(|cause| *cause == Cause::Away(Absence::Unreachable)));
    let maybe = [
        request(TransportKind::Timeout),
        request(TransportKind::Tls),
        request(TransportKind::Protocol),
        io(ErrorKind::UnexpectedEof),
        io(ErrorKind::ConnectionReset),
        io(ErrorKind::BrokenPipe),
        io(ErrorKind::ConnectionAborted),
        io(ErrorKind::TimedOut),
        io(ErrorKind::Other),
        cause_of(&TransportError::ServerFault),
        cause_of(&TransportError::Unconfirmed(Box::new(TransportError::Deadline))),
    ];
    assert!(maybe.iter().all(|cause| *cause == Cause::Away(Absence::Unanswered)));
    let certificate = [request(TransportKind::Certificate), cause_of(&TransportError::Untrusted)];
    assert!(certificate.iter().all(|cause| *cause == Cause::Away(Absence::Untrusted)));
    let local = [
        request(TransportKind::Unbuilt),
        cause_of(&TransportError::Status),
        cause_of(&TransportError::NoStarttls),
        cause_of(&TransportError::NoAuth),
        cause_of(&TransportError::SecretFormat),
    ];
    assert!(local.iter().all(|cause| *cause == Cause::Refused));
    Ok(())
}
