use super::{
    alert, count_notes, db_with, exec_for, named_send, one_channel, sent_by, settings, source, write_channel, Db, Run, StoredAlert, TestResult,
    ANCHOR, HOLDER, SECOND, SUBSCRIBER, THREE, TWO,
};
use crate::capture::Capture;
use chrono::{DateTime, TimeDelta, Utc};
use core_audit::model::NewEntry;
use oncall::dispatch::{cause_of, dispatch_round, Cause, DispatchContext, DispatchCounts};
use oncall::error::{TransportError, TransportKind};
use oncall::limits::MAX_HELD_ALERTS;
use oncall::model::{Channel, Message};
use oncall::outage::{forget_alert, forget_gone, hold_alert, is_ripe, new_memory, Absence, Held, Pick, FULL_LINE};
use oncall::settings::TransportSettings;
use oncall::types::{DispatchMemory, SendFn};
use std::cell::{Cell, RefCell};
use std::io::ErrorKind;
use std::sync::{Arc, LazyLock};
use tempfile::TempDir;
use tracing::instrument::WithSubscriber;
use tracing::Dispatch;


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


const AWAY_START: &str = "channel file discord.yaml takes no message";


const AWAY_END: &str = "channel file discord.yaml takes messages again after";


/// The state that a service keeps from one round to the next, with a clock that the test moves.
pub struct Bench {
    pub db: RefCell<Db>,
    pub run: Run,
    pub clock: Cell<DateTime<Utc>>,
    pub memory: RefCell<DispatchMemory>,
    pub audited: RefCell<Vec<NewEntry>>,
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
        dir,
    })
}


pub fn pages(count: i64) -> Vec<StoredAlert> {
    (1..=count).map(|id| alert(id, "page", "disk")).collect()
}


pub async fn round_of(bench: &Bench) -> DispatchCounts {
    let source = source();
    let audit = |entry: NewEntry| {
        bench.audited.borrow_mut().push(entry);
        Ok(())
    };
    let context = DispatchContext {
        notify: &bench.run.notify,
        source: &source,
        holder: HOLDER,
        send: bench.run.send,
        now: &|| bench.clock.get(),
        rounds: &Cell::new(0),
        memory: &bench.memory,
        still_enabled: &|| true,
        audit: &audit,
    };
    let mut exec = exec_for(&bench.db);
    dispatch_round(&mut exec, &context).await
}


pub fn pass(bench: &Bench, seconds: i64) {
    bench.clock.set(bench.clock.get() + TimeDelta::seconds(seconds));
}


/// One round, then the interval.
async fn step(bench: &Bench, seconds: i64) -> DispatchCounts {
    let counts = round_of(bench).await;
    pass(bench, seconds);
    counts
}


async fn steps(bench: &Bench, count: usize, seconds: i64) -> DispatchCounts {
    let mut total = DispatchCounts::default();
    for _round in 0..count {
        let counts = step(bench, seconds).await;
        total.sent += counts.sent;
        total.failed += counts.failed;
        total.rate_limited += counts.rate_limited;
        total.unreachable += counts.unreachable;
        total.unanswered += counts.unanswered;
    }
    total
}


pub async fn captured<Output>(work: impl std::future::Future<Output = Output>) -> Result<(Output, String), Box<dyn std::error::Error>> {
    LazyLock::force(&ANCHOR);
    let capture = Capture(Arc::default());
    let sink = capture.clone();
    let dispatch = Dispatch::new(tracing_subscriber::fmt().with_ansi(false).with_writer(move || sink.clone()).finish());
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


fn ok(_transport: &TransportSettings, _channel: &Channel, _message: &Message) -> Result<(), TransportError> {
    Ok(())
}


fn refused(_transport: &TransportSettings, _channel: &Channel, _message: &Message) -> Result<(), TransportError> {
    Err(TransportError::Request(TransportKind::Io {
        kind: ErrorKind::ConnectionRefused,
    }))
}


fn untrusted(_transport: &TransportSettings, _channel: &Channel, _message: &Message) -> Result<(), TransportError> {
    Err(TransportError::Request(TransportKind::Certificate))
}


fn mute(_transport: &TransportSettings, _channel: &Channel, _message: &Message) -> Result<(), TransportError> {
    Err(TransportError::Request(TransportKind::Timeout))
}


fn limited(_transport: &TransportSettings, _channel: &Channel, _message: &Message) -> Result<(), TransportError> {
    Err(TransportError::RateLimited)
}


fn rejected(_transport: &TransportSettings, _channel: &Channel, _message: &Message) -> Result<(), TransportError> {
    Err(TransportError::Status)
}


fn poisoned(_transport: &TransportSettings, _channel: &Channel, message: &Message) -> Result<(), TransportError> {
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


#[tokio::test]
async fn a_full_list_stops_the_lane_until_one_of_its_alerts_is_due_and_says_so_once() -> TestResult {
    let mut bench = bench(mute, pages(MANY_ALERTS))?;
    let seconds = FIRST_WAIT as usize;
    let (total, text) = captured(steps(&bench, seconds, 1)).await?;
    assert_eq!(total.unanswered, LIST_LIMIT);
    assert_eq!(bench.db.borrow().events.iter().filter(|event| **event == "due").count(), LIST_LIMIT);
    assert_eq!(text.matches(FULL_LINE).count(), 1, "{text}");
    assert_eq!(step(&bench, 1).await.unanswered, 1);
    let held = |alert: i64| {
        bench
            .memory
            .borrow()
            .values()
            .any(|kept| kept.held.iter().any(|entry| entry.alert == alert && entry.tries == TWO as u32))
    };
    assert!(held(1) && !held(SECOND));
    bench.run.send = ok;
    steps(&bench, DAY as usize / HOUR as usize * INTERVAL as usize, INTERVAL).await;
    let mut ids = sent_ids(&bench);
    assert_eq!(ids.first(), Some(&SECOND));
    ids.sort_unstable();
    assert_eq!(ids, (1..=MANY_ALERTS).collect::<Vec<_>>());
    assert!(bench.memory.borrow().values().all(|kept| kept.held.is_empty()));
    Ok(())
}


#[tokio::test]
async fn with_a_full_list_a_due_alert_is_read_past_a_page_of_other_alerts() -> TestResult {
    let bench = bench(ok, pages(MANY_ALERTS))?;
    round_of(&bench).await;
    bench.db.borrow_mut().notes.clear();
    let old = bench.clock.get() - TimeDelta::seconds(FIRST_WAIT);
    let last = MANY_ALERTS;
    bench.memory.borrow_mut().values_mut().for_each(|kept| {
        kept.held = (0..MAX_HELD_ALERTS as i64)
            .map(|index| Held {
                alert: last + index,
                tries: 1,
                last_try: old,
            })
            .collect();
    });
    assert_eq!(round_of(&bench).await.sent, 1);
    assert_eq!(sent_ids(&bench), [last]);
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
fn a_list_that_becomes_full_is_told_once_in_ten_minutes_and_never_by_a_later_try() -> TestResult {
    let start = DateTime::from_timestamp(DAY, 0).ok_or("no time")?;
    let at = |seconds: i64| start + TimeDelta::seconds(seconds);
    let channel = oncall::channel::parse_channel("name: a\ntenant: b\nkind: webhook\ntarget: https://localhost/\n", "a.yaml")?;
    let mut kept = new_memory(&channel);
    let last = LIST_LIMIT as i64;
    assert!((1..last).all(|id| !hold_alert(&mut kept, id, start)));
    assert!(hold_alert(&mut kept, last, start));
    assert!(!hold_alert(&mut kept, last, at(HOUR)));
    forget_alert(&mut kept, last);
    assert!(!hold_alert(&mut kept, last + 1, at(LINE_GAP - 1)));
    forget_alert(&mut kept, last + 1);
    assert!(hold_alert(&mut kept, last + SECOND, at(LINE_GAP)));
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
        let picked = Pick {
            alerts: vec![THREE as i64],
            only: false,
            ripe: vec![1, SECOND],
        };
        forget_gone(&mut kept, &picked, page, rows, TWO);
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
