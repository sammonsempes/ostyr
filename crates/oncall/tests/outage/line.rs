use super::state::{bench, captured, pass, round_of, sent_ids, step, steps, untrusted, Bench};
use super::{alert, write_channel, StoredAlert, TestResult, FIVE, FOUR, SECOND, SEVEN, THREE, TWO};
use alert_meanings::model::Language;
use chrono::{DateTime, TimeDelta, Utc};
use oncall::alert::FailureReason;
use oncall::dispatch::Attempt;
use oncall::error::{TransportError, TransportKind};
use oncall::late::{late_notice, late_text, line_ready, note_line, note_sent, open_cut, span_text, widen_cut, Cut, LateFacts, Owed};
use oncall::model::{Channel, ChannelKind, Message};
use oncall::outage::{new_memory, Absence, ChannelMemory};
use oncall::render::render;
use oncall::settings::TransportSettings;
use oncall::types::SendFn;
use oncall::words::{word, Text};
use std::fs::{read_to_string, OpenOptions};
use std::io::{ErrorKind, Write};


pub const MINUTE: i64 = 60;


pub const HOUR: i64 = 3_600;


const DAY: i64 = 86_400;


pub const INTERVAL: i64 = 10;


const CUT_SECONDS: i64 = 2_400;


const CUT_ROUNDS: usize = 240;


const WAITING: i64 = 14;


const THOUSAND: i64 = 1_000;


pub const SHORTEST_CUT: i64 = 300;


const TENANT_LEN: usize = 64;


const LINE_WORDS: &str = "Messages were held";


fn is_line(message: &Message) -> bool {
    message.body.contains(LINE_WORDS)
}


/// Appends the body of the message to the file that the settings name, then answers.
pub fn noted(transport: &TransportSettings, message: &Message, answer: Result<(), TransportError>) -> Result<(), TransportError> {
    let path = transport.ca_file.as_ref().ok_or(TransportError::Target)?;
    let mut file = OpenOptions::new().append(true).create(true).open(path).map_err(TransportError::Io)?;
    writeln!(file, "{}", message.body).map_err(TransportError::Io)?;
    answer
}


pub fn fine(transport: &TransportSettings, _channel: &Channel, message: &Message) -> Result<(), TransportError> {
    noted(transport, message, Ok(()))
}


pub fn unreachable() -> TransportError {
    TransportError::Request(TransportKind::Io {
        kind: ErrorKind::ConnectionRefused,
    })
}


pub fn down(_transport: &TransportSettings, _channel: &Channel, _message: &Message) -> Result<(), TransportError> {
    Err(unreachable())
}


fn mute(_transport: &TransportSettings, _channel: &Channel, _message: &Message) -> Result<(), TransportError> {
    Err(TransportError::ServerFault)
}


fn line_answer(transport: &TransportSettings, message: &Message, error: TransportError) -> Result<(), TransportError> {
    noted(transport, message, if is_line(message) { Err(error) } else { Ok(()) })
}


fn line_fault(transport: &TransportSettings, _channel: &Channel, message: &Message) -> Result<(), TransportError> {
    line_answer(transport, message, TransportError::ServerFault)
}


fn line_refused(transport: &TransportSettings, _channel: &Channel, message: &Message) -> Result<(), TransportError> {
    line_answer(transport, message, TransportError::Status)
}


fn line_limited(transport: &TransportSettings, _channel: &Channel, message: &Message) -> Result<(), TransportError> {
    line_answer(transport, message, TransportError::RateLimited)
}


fn line_down(transport: &TransportSettings, _channel: &Channel, message: &Message) -> Result<(), TransportError> {
    line_answer(transport, message, unreachable())
}


fn poisoned(transport: &TransportSettings, _channel: &Channel, message: &Message) -> Result<(), TransportError> {
    if message.body.contains("poison") {
        Err(TransportError::ServerFault)
    } else {
        noted(transport, message, Ok(()))
    }
}


/// An alert opened `ago` seconds before the time of the bench.
fn opened(bench: &Bench, id: i64, ago: i64) -> StoredAlert {
    StoredAlert {
        opened: bench.clock.get() - TimeDelta::seconds(ago),
        ..alert(id, "page", &format!("disk-{id}"))
    }
}


pub fn push(bench: &Bench, id: i64, ago: i64) {
    let new = opened(bench, id, ago);
    bench.db.borrow_mut().alerts.push(new);
}


pub fn line_bench(send: SendFn, count: i64) -> Result<Bench, Box<dyn std::error::Error>> {
    let mut ready = bench(send, Vec::new())?;
    ready.run.notify.transport.ca_file = Some(ready.dir.path().join("messages").display().to_string());
    (1..=count).for_each(|id| push(&ready, id, SECOND * MINUTE));
    Ok(ready)
}


/// What the receiver was given, in order: the sentence of a line, or the title of an alert.
pub fn messages(bench: &Bench) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let path = bench.dir.path().join("messages");
    let text = if path.exists() { read_to_string(path)? } else { String::new() };
    text.lines()
        .map(|body| {
            let parsed: serde_json::Value = serde_json::from_str(body)?;
            let field = |name: &str| parsed.get(name).and_then(serde_json::Value::as_str).map(str::to_owned);
            let sentence = field("text").filter(|told| told.starts_with(LINE_WORDS));
            Ok(sentence
                .or_else(|| field("subject").map(|subject| subject.replace("Alert: ", "")))
                .ok_or("no subject")?)
        })
        .collect()
}


pub fn lines(bench: &Bench) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    Ok(messages(bench)?.into_iter().filter(|text| text.starts_with(LINE_WORDS)).collect())
}


pub fn titles(ids: impl Iterator<Item = i64>) -> Vec<String> {
    ids.map(|id| format!("disk-{id}")).collect()
}


/// A restart: the memory of the process is lost.
pub fn restart(bench: &Bench) {
    bench.memory.borrow_mut().clear();
}


#[tokio::test]
async fn after_forty_minutes_one_line_follows_the_first_alert_with_both_times_and_the_number() -> TestResult {
    let mut bench = line_bench(down, WAITING)?;
    steps(&bench, CUT_ROUNDS, INTERVAL).await;
    bench.run.send = fine;
    let counts = steps(&bench, FIVE, INTERVAL).await;
    let mut expected = titles(1..=1);
    expected.push("Messages were held from 1979-11-10 00:00 UTC to 00:40 UTC: 14 alerts are late".to_owned());
    expected.extend(titles(SECOND..=WAITING));
    assert_eq!(messages(&bench)?, expected);
    assert_eq!((counts.sent, sent_ids(&bench).len()), (expected.len(), WAITING as usize));
    push(&bench, WAITING + 1, 0);
    step(&bench, INTERVAL).await;
    restart(&bench);
    push(&bench, WAITING + SECOND, 0);
    step(&bench, INTERVAL).await;
    assert_eq!((messages(&bench)?.len(), lines(&bench)?.len()), (expected.len() + TWO, 1));
    Ok(())
}


async fn lines_after(seconds: i64) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let mut bench = line_bench(down, SECOND)?;
    step(&bench, seconds).await;
    bench.run.send = fine;
    steps(&bench, TWO, INTERVAL).await;
    assert_eq!(sent_ids(&bench), [1, SECOND]);
    lines(&bench)
}


#[tokio::test]
async fn a_cut_of_five_minutes_is_told_and_a_shorter_one_is_not() -> TestResult {
    assert!(lines_after(SHORTEST_CUT - 1).await?.is_empty());
    assert_eq!(
        lines_after(SHORTEST_CUT).await?,
        ["Messages were held from 1979-11-10 00:00 UTC to 00:05 UTC: 2 alerts are late"]
    );
    Ok(())
}


#[tokio::test]
async fn a_cut_by_a_refused_certificate_is_told_too() -> TestResult {
    let mut bench = line_bench(untrusted, SECOND)?;
    step(&bench, SHORTEST_CUT).await;
    bench.run.send = fine;
    steps(&bench, TWO, INTERVAL).await;
    assert_eq!(
        lines(&bench)?,
        ["Messages were held from 1979-11-10 00:00 UTC to 00:05 UTC: 2 alerts are late"]
    );
    Ok(())
}


#[tokio::test]
async fn a_switch_turned_off_after_the_first_alert_stops_the_line_until_it_is_on_again() -> TestResult {
    let mut bench = line_bench(down, SECOND)?;
    step(&bench, SHORTEST_CUT).await;
    bench.run.send = fine;
    bench.enabled_reads.set(1);
    step(&bench, INTERVAL).await;
    assert_eq!(messages(&bench)?, titles(1..=1));
    bench.enabled_reads.set(usize::MAX);
    step(&bench, INTERVAL).await;
    assert_eq!((lines(&bench)?.len(), sent_ids(&bench).len()), (1, TWO));
    Ok(())
}


#[tokio::test]
async fn the_number_is_exact_to_a_thousand_and_the_line_says_more_above() -> TestResult {
    for (count, words) in [(THOUSAND, ": 1000 alerts are late"), (THOUSAND + 1, ": more than 1000 alerts are late")] {
        let mut bench = line_bench(down, count)?;
        step(&bench, SHORTEST_CUT).await;
        bench.run.send = fine;
        round_of(&bench).await;
        assert!(lines(&bench)?.first().is_some_and(|line| line.ends_with(words)), "{:?}", lines(&bench)?);
    }
    Ok(())
}


#[tokio::test]
async fn only_the_late_alerts_that_this_channel_sends_are_counted() -> TestResult {
    let mut bench = line_bench(down, 1)?;
    step(&bench, SHORTEST_CUT).await;
    push(&bench, SECOND, MINUTE);
    push(&bench, THREE as i64, MINUTE - 1);
    push(&bench, FOUR as i64, 0);
    let later = StoredAlert {
        opened: bench.clock.get() + TimeDelta::seconds(1),
        ..opened(&bench, FIVE as i64, 0)
    };
    let foreign = StoredAlert {
        tenant: "beta",
        ..opened(&bench, SEVEN, HOUR)
    };
    let silent = StoredAlert {
        severity: "info",
        ..opened(&bench, SEVEN + 1, HOUR)
    };
    let closed = StoredAlert {
        resolved: true,
        ..opened(&bench, SEVEN + SECOND, HOUR)
    };
    bench.db.borrow_mut().alerts.extend([later, foreign, silent, closed]);
    bench.run.send = fine;
    steps(&bench, TWO, INTERVAL).await;
    assert_eq!(
        lines(&bench)?,
        ["Messages were held from 1979-11-10 00:00 UTC to 00:05 UTC: 2 alerts are late"]
    );
    Ok(())
}


#[tokio::test]
async fn the_alerts_that_wait_for_their_next_try_are_counted_too() -> TestResult {
    let mut bench = line_bench(mute, THREE as i64)?;
    steps(&bench, THREE, INTERVAL).await;
    pass(&bench, SHORTEST_CUT);
    push(&bench, FOUR as i64, SECOND * MINUTE);
    push(&bench, FIVE as i64, SECOND * MINUTE);
    let now = bench.clock.get();
    bench
        .memory
        .borrow_mut()
        .values_mut()
        .for_each(|kept| kept.held.iter_mut().for_each(|held| held.last_try = now));
    bench.run.send = fine;
    round_of(&bench).await;
    assert_eq!(sent_ids(&bench), [FOUR as i64, FIVE as i64]);
    assert!(lines(&bench)?.first().is_some_and(|line| line.ends_with(": 5 alerts are late")));
    Ok(())
}


#[tokio::test]
async fn with_a_budget_of_one_the_line_leaves_at_the_next_round_and_takes_its_budget() -> TestResult {
    let mut bench = line_bench(down, THREE as i64)?;
    bench.run.notify.max_per_round = 1;
    step(&bench, SHORTEST_CUT).await;
    bench.run.send = fine;
    step(&bench, INTERVAL).await;
    assert_eq!(messages(&bench)?, titles(1..=1));
    step(&bench, INTERVAL).await;
    assert_eq!((messages(&bench)?.len(), lines(&bench)?.len()), (TWO, 1));
    assert!(lines(&bench)?.first().is_some_and(|line| line.ends_with(": 3 alerts are late")));
    steps(&bench, TWO, INTERVAL).await;
    assert_eq!(sent_ids(&bench), [1, SECOND, THREE as i64]);
    Ok(())
}


#[tokio::test]
async fn the_line_is_the_one_message_of_its_channel_in_a_pass() -> TestResult {
    let mut bench = line_bench(down, SECOND)?;
    write_channel(bench.dir.path(), "second.yaml", "second", "acme", "webhook", 1)?;
    bench.run.notify.channels.push("second.yaml".to_owned());
    step(&bench, SHORTEST_CUT).await;
    bench.run.send = fine;
    step(&bench, INTERVAL).await;
    let line = "Messages were held from 1979-11-10 00:00 UTC to 00:05 UTC: 2 alerts are late";
    assert_eq!(messages(&bench)?, ["disk-1", "disk-1", line, line, "disk-2"]);
    Ok(())
}


#[tokio::test]
async fn a_line_never_leaves_once_another_channel_spent_the_budget() -> TestResult {
    let mut bench = line_bench(down, SECOND)?;
    write_channel(bench.dir.path(), "second.yaml", "second", "acme", "webhook", 1)?;
    bench.run.notify.channels.push("second.yaml".to_owned());
    bench.run.notify.max_per_round = THREE;
    step(&bench, SHORTEST_CUT).await;
    bench.run.send = fine;
    let line = "Messages were held from 1979-11-10 00:00 UTC to 00:05 UTC: 2 alerts are late";
    let expected = ["disk-1", "disk-1", line, "disk-2", line, "disk-2"];
    assert_eq!(step(&bench, INTERVAL).await.sent, THREE);
    assert_eq!(messages(&bench)?, expected.get(..THREE).ok_or("no first round")?);
    assert_eq!(step(&bench, INTERVAL).await.sent, THREE);
    assert_eq!(messages(&bench)?, expected);
    Ok(())
}


#[tokio::test]
async fn a_second_cut_before_the_line_left_gives_one_line_from_the_first_start() -> TestResult {
    let mut bench = line_bench(down, THREE as i64)?;
    bench.run.notify.max_per_round = 1;
    step(&bench, SHORTEST_CUT).await;
    bench.run.send = fine;
    step(&bench, INTERVAL).await;
    bench.run.send = down;
    bench.db.borrow_mut().fail_late = true;
    step(&bench, SHORTEST_CUT).await;
    bench.db.borrow_mut().fail_late = false;
    bench.run.send = fine;
    steps(&bench, FOUR, INTERVAL).await;
    let mut expected = titles(1..=SECOND);
    expected.push("Messages were held from 1979-11-10 00:00 UTC to 00:10 UTC: 3 alerts are late".to_owned());
    expected.extend(titles(THREE as i64..=THREE as i64));
    assert_eq!(messages(&bench)?, expected);
    Ok(())
}


/// The line tried by a receiver that answers it with `send`: when it was tried, in seconds since the return, and the log.
async fn line_tries(send: SendFn, rounds: usize) -> Result<(Bench, Vec<i64>, String), Box<dyn std::error::Error>> {
    let mut bench = line_bench(down, WAITING)?;
    step(&bench, SHORTEST_CUT).await;
    bench.run.send = send;
    let mut tries = Vec::new();
    let ((), log) = captured(async {
        for round in 0..rounds {
            let before = lines(&bench).map_or(0, |told| told.len());
            step(&bench, INTERVAL).await;
            if lines(&bench).map_or(0, |told| told.len()) > before {
                tries.push(round as i64 * INTERVAL);
            }
        }
    })
    .await?;
    Ok((bench, tries, log))
}


#[tokio::test]
async fn a_line_that_the_receiver_never_takes_is_dropped_after_its_attempts_and_holds_no_alert() -> TestResult {
    for send in [line_fault as SendFn, line_refused] {
        let (bench, tries, log) = line_tries(send, CUT_ROUNDS).await?;
        assert_eq!(tries, [0, MINUTE, THREE as i64 * MINUTE]);
        assert_eq!(sent_ids(&bench), (1..=WAITING).collect::<Vec<_>>());
        assert_eq!(bench.db.borrow().notes.len(), WAITING as usize);
        let dropped =
            "did not take the line about late alerts, dropped: Messages were held from 1979-11-10 00:00 UTC to 00:05 UTC: 14 alerts are late";
        assert_eq!(log.matches(dropped).count(), 1, "{log}");
    }
    Ok(())
}


#[tokio::test]
async fn the_alerts_of_the_round_leave_although_the_line_fails() -> TestResult {
    let (bench, _tries, _log) = line_tries(line_fault, 1).await?;
    assert_eq!(sent_ids(&bench), (1..=FOUR as i64).collect::<Vec<_>>());
    Ok(())
}


#[tokio::test]
async fn a_line_that_fails_twice_then_passes_is_told_once_with_the_same_number() -> TestResult {
    let (mut bench, tries, _log) = line_tries(line_fault, CUT_ROUNDS / INTERVAL as usize).await?;
    assert_eq!(tries, [0, MINUTE, THREE as i64 * MINUTE]);
    let (mut twice, before, _text) = line_tries(line_fault, SEVEN as usize).await?;
    assert_eq!(before, [0, MINUTE]);
    twice.run.send = fine;
    bench.run.send = fine;
    steps(&twice, CUT_ROUNDS, INTERVAL).await;
    steps(&bench, CUT_ROUNDS, INTERVAL).await;
    let told = lines(&twice)?;
    assert_eq!((told.len(), lines(&bench)?.len()), (THREE, THREE));
    assert!(told.iter().all(|line| line.ends_with(": 14 alerts are late")), "{told:?}");
    Ok(())
}


#[tokio::test]
async fn a_rate_limit_or_no_connection_never_drops_the_line() -> TestResult {
    for send in [line_limited as SendFn, line_down] {
        let (mut bench, tries, _log) = line_tries(send, CUT_ROUNDS).await?;
        assert_eq!(tries.len(), CUT_ROUNDS);
        bench.run.send = fine;
        steps(&bench, THREE, INTERVAL).await;
        assert_eq!(lines(&bench)?.len(), CUT_ROUNDS + 1);
    }
    Ok(())
}


#[tokio::test]
async fn a_lease_lost_between_the_alert_and_the_line_stops_the_line() -> TestResult {
    let mut bench = line_bench(down, SECOND)?;
    step(&bench, SHORTEST_CUT).await;
    bench.run.send = fine;
    bench.db.borrow_mut().leases = Some(TWO);
    round_of(&bench).await;
    assert_eq!(messages(&bench)?, titles(1..=1));
    bench.db.borrow_mut().leases = None;
    round_of(&bench).await;
    assert_eq!((lines(&bench)?.len(), sent_ids(&bench).len()), (1, TWO));
    Ok(())
}


#[tokio::test]
async fn one_alert_always_refused_among_others_that_leave_at_once_gives_no_line() -> TestResult {
    let bench = line_bench(poisoned, 0)?;
    let poison = StoredAlert {
        title: "poison".to_owned(),
        ..opened(&bench, 1, 0)
    };
    bench.db.borrow_mut().alerts.push(poison);
    for id in SECOND..SECOND + WAITING {
        steps(&bench, FIVE * SEVEN as usize, INTERVAL).await;
        push(&bench, id, 0);
        if id % SEVEN == 0 {
            restart(&bench);
        }
        step(&bench, INTERVAL).await;
    }
    assert_eq!(messages(&bench)?, titles(SECOND..SECOND + WAITING));
    Ok(())
}


#[tokio::test]
async fn a_restart_during_a_cut_still_gives_the_line_from_the_oldest_alert_not_sent() -> TestResult {
    let mut bench = line_bench(fine, 1)?;
    step(&bench, SHORTEST_CUT).await;
    bench.run.send = down;
    push(&bench, SECOND, 0);
    push(&bench, THREE as i64, 0);
    steps(&bench, THREE, SHORTEST_CUT).await;
    restart(&bench);
    step(&bench, MINUTE).await;
    bench.run.send = fine;
    push(&bench, FOUR as i64, 0);
    round_of(&bench).await;
    let told = lines(&bench)?;
    assert_eq!(told, ["Messages were held from 1979-11-10 00:05 UTC to 00:21 UTC: 2 alerts are late"]);
    Ok(())
}


#[tokio::test]
async fn after_a_restart_the_start_is_the_last_message_when_it_is_later_than_the_oldest_alert() -> TestResult {
    let mut bench = line_bench(fine, 1)?;
    let old = StoredAlert {
        id: SECOND,
        ..opened(&bench, SECOND, DAY)
    };
    step(&bench, MINUTE).await;
    bench.db.borrow_mut().alerts.push(old);
    restart(&bench);
    pass(&bench, CUT_SECONDS);
    bench.run.send = fine;
    round_of(&bench).await;
    assert_eq!(
        lines(&bench)?,
        ["Messages were held from 1979-11-10 00:00 UTC to 00:41 UTC: 1 alert is late"]
    );
    Ok(())
}


#[tokio::test]
async fn after_a_quiet_day_and_a_restart_a_delay_of_two_minutes_is_no_cut_of_a_day() -> TestResult {
    let bench = line_bench(fine, 1)?;
    step(&bench, INTERVAL).await;
    pass(&bench, DAY);
    push(&bench, SECOND, SECOND * MINUTE);
    restart(&bench);
    steps(&bench, THREE, INTERVAL).await;
    assert_eq!(messages(&bench)?, titles(1..=SECOND));
    Ok(())
}


#[tokio::test]
async fn a_channel_that_never_took_a_message_gives_no_line_for_its_old_alerts() -> TestResult {
    let bench = line_bench(fine, 0)?;
    (1..=WAITING).for_each(|id| push(&bench, id, DAY));
    steps(&bench, FIVE, INTERVAL).await;
    assert_eq!(messages(&bench)?, titles(1..=WAITING));
    assert_eq!(bench.db.borrow().events.iter().filter(|event| **event == "start").count(), 1);
    Ok(())
}


#[tokio::test]
async fn a_ledger_that_cannot_be_read_keeps_the_line_owed_and_the_alerts_leave() -> TestResult {
    let mut bench = line_bench(down, SEVEN)?;
    step(&bench, SHORTEST_CUT).await;
    bench.run.send = fine;
    bench.db.borrow_mut().fail_late = true;
    bench.db.borrow_mut().fail_start = true;
    let (_counts, log) = captured(step(&bench, INTERVAL)).await?;
    assert_eq!(messages(&bench)?, titles(1..=FIVE as i64));
    assert_eq!(log.matches("the late alerts cannot be counted").count(), 1, "{log}");
    assert_eq!(log.matches("the start of a cut cannot be read").count(), FIVE, "{log}");
    bench.db.borrow_mut().fail_late = false;
    bench.db.borrow_mut().negative_late = true;
    let (_more, again) = captured(step(&bench, INTERVAL)).await?;
    assert!(
        again.contains("the late alerts cannot be counted") && lines(&bench)?.is_empty(),
        "{again}"
    );
    bench.db.borrow_mut().negative_late = false;
    step(&bench, INTERVAL).await;
    assert!(lines(&bench)?.first().is_some_and(|line| line.ends_with(": 7 alerts are late")));
    Ok(())
}


#[tokio::test]
async fn a_receiver_that_falls_every_five_minutes_gives_at_most_one_line_a_cut() -> TestResult {
    let mut bench = line_bench(fine, 0)?;
    let cuts = WAITING;
    for cut in 0..cuts {
        bench.run.send = down;
        push(&bench, SECOND * cut + 1, 0);
        steps(&bench, THREE * INTERVAL as usize, INTERVAL).await;
        bench.run.send = fine;
        push(&bench, SECOND * cut + SECOND, 0);
        steps(&bench, THREE * INTERVAL as usize, INTERVAL).await;
    }
    let told = lines(&bench)?;
    assert_eq!((told.len(), sent_ids(&bench).len()), (cuts as usize, TWO * cuts as usize));
    assert!(told.iter().all(|line| line.ends_with(": 1 alert is late")), "{told:?}");
    Ok(())
}


#[tokio::test]
async fn a_clock_that_goes_back_during_the_cut_gives_a_line_without_an_hour() -> TestResult {
    let mut bench = line_bench(down, SECOND)?;
    step(&bench, -DAY).await;
    bench.run.send = fine;
    round_of(&bench).await;
    assert_eq!(lines(&bench)?, ["Messages were held for a time: 2 alerts are late"]);
    Ok(())
}


fn at(seconds: i64) -> Result<DateTime<Utc>, Box<dyn std::error::Error>> {
    Ok(DateTime::from_timestamp(DAY + seconds, 0).ok_or("no time")?)
}


#[test]
fn the_date_is_told_twice_only_when_the_days_differ() -> TestResult {
    let span = |since: DateTime<Utc>, until: DateTime<Utc>| span_text(since, until, Language::English);
    let french = |since: DateTime<Utc>, until: DateTime<Utc>| span_text(since, until, Language::French);
    assert_eq!(french(at(0)?, at(HOUR)?), "du 1970-01-02 à 00:00 UTC jusqu'à 01:00 UTC");
    assert_eq!(french(at(-MINUTE)?, at(0)?), "du 1970-01-01 à 23:59 UTC au 1970-01-02 à 00:00 UTC");
    assert_eq!(french(at(1)?, at(0)?), "pendant un moment");
    assert_eq!(span(at(0)?, at(HOUR)?), "from 1970-01-02 00:00 UTC to 01:00 UTC");
    assert_eq!(span(at(-MINUTE)?, at(0)?), "from 1970-01-01 23:59 UTC to 1970-01-02 00:00 UTC");
    assert_eq!(span(at(0)?, at(0)?), "from 1970-01-02 00:00 UTC to 00:00 UTC");
    assert_eq!(span(at(1)?, at(0)?), "for a time");
    Ok(())
}


fn owed(sent: usize) -> Result<Owed, Box<dyn std::error::Error>> {
    Ok(Owed {
        since: at(0)?,
        until: at(DAY)?,
        oldest: at(HOUR)?,
        sent,
        wait: None,
    })
}


#[test]
fn the_messages_are_held_from_the_first_late_alert_at_the_earliest() -> TestResult {
    let start = |oldest: Option<DateTime<Utc>>| {
        owed(1).map(|line| {
            let facts = LateFacts {
                owed: line,
                waiting: 1,
                closed: 0,
                oldest,
            };
            late_text(&facts, Language::English)
        })
    };
    assert!(start(None)?.contains("from 1970-01-02 01:00 UTC to 1970-01-03 00:00 UTC"));
    assert!(start(Some(at(MINUTE)?))?.contains("from 1970-01-02 00:01 UTC"));
    assert!(start(Some(at(-HOUR)?))?.contains("from 1970-01-02 00:00 UTC"));
    Ok(())
}


#[test]
fn every_kind_of_channel_shows_the_whole_sentence_behind_the_longest_tenant() -> TestResult {
    let facts = LateFacts {
        owed: owed(THOUSAND as usize + 1)?,
        waiting: 0,
        closed: THOUSAND as usize + 1,
        oldest: None,
    };
    let tenant = "t".repeat(TENANT_LEN);
    let kinds = [
        ChannelKind::Smtp,
        ChannelKind::Webhook,
        ChannelKind::Ntfy,
        ChannelKind::Teams,
        ChannelKind::Slack,
        ChannelKind::Sms,
        ChannelKind::Discord,
    ];
    for (kind, language) in kinds.into_iter().flat_map(|kind| [(kind, Language::English), (kind, Language::French)]) {
        let sentence = late_text(&facts, language);
        let channel = Channel {
            name: "pager".to_owned(),
            tenant: tenant.clone(),
            kind,
            target: "https://localhost/hook".to_owned(),
            secret_file: None,
        };
        let notice = late_notice(&tenant, &facts, language);
        assert_eq!((notice.language, notice.name.as_str()), (language, word(Text::LateTitle, language)));
        assert!(!notice.name.is_empty());
        let message = render(&notice, &channel)?;
        assert!(message.body.replace('\\', "").contains(&sentence), "{kind:?}: {}", message.body);
        assert!(!message.body.contains("label") && !message.body.contains("annotation"), "{kind:?}");
    }
    Ok(())
}


fn memory() -> Result<ChannelMemory, Box<dyn std::error::Error>> {
    let channel = oncall::channel::parse_channel("name: a\ntenant: b\nkind: webhook\ntarget: https://localhost/\n", "a.yaml")?;
    Ok(new_memory(&channel))
}


#[test]
fn a_cut_keeps_its_first_start_and_ends_at_the_first_message_until_a_late_alert_leaves() -> TestResult {
    let mut kept = memory()?;
    note_sent(&mut kept, at(-DAY)?, at(0)?);
    assert_eq!((kept.cut, kept.owed), (None, None));
    open_cut(&mut kept, at(0)?);
    open_cut(&mut kept, at(MINUTE)?);
    note_sent(&mut kept, at(HOUR)?, at(HOUR)?);
    let ended = Some(Cut {
        since: at(0)?,
        until: Some(at(HOUR)?),
    });
    assert_eq!((kept.cut, kept.owed), (ended, None));
    widen_cut(&mut kept, at(MINUTE)?);
    assert_eq!(kept.cut, ended);
    widen_cut(&mut kept, at(-MINUTE)?);
    note_sent(&mut kept, at(SECOND * MINUTE)?, at(SECOND * HOUR)?);
    let line = kept.owed.ok_or("no line")?;
    assert_eq!(
        (line.since, line.until, line.oldest, line.sent),
        (at(-MINUTE)?, at(HOUR)?, at(SECOND * MINUTE)?, 1)
    );
    note_sent(&mut kept, at(MINUTE)?, at(SECOND * HOUR)?);
    note_sent(&mut kept, at(SECOND * HOUR)?, at(SECOND * HOUR)?);
    let more = kept.owed.ok_or("no line")?;
    assert_eq!((more.oldest, more.sent, kept.cut), (at(MINUTE)?, TWO, None));
    Ok(())
}


#[test]
fn the_line_waits_while_the_channel_is_away_and_for_its_own_next_try() -> TestResult {
    let mut kept = memory()?;
    assert!(!line_ready(&kept, at(0)?));
    kept.owed = Some(owed(1)?);
    assert!(line_ready(&kept, at(0)?));
    open_cut(&mut kept, at(0)?);
    assert!(!line_ready(&kept, at(0)?));
    note_sent(&mut kept, at(HOUR)?, at(HOUR)?);
    assert!(kept.cut.is_some() && line_ready(&kept, at(HOUR)?));
    let silence = Attempt::Away(Absence::Unanswered);
    assert!(!note_line(&mut kept, silence, THREE, at(HOUR)?));
    assert!(!line_ready(&kept, at(HOUR + MINUTE - 1)?) && line_ready(&kept, at(HOUR + MINUTE)?));
    assert!(!note_line(&mut kept, Attempt::RateLimited, 1, at(HOUR)?));
    assert!(!note_line(&mut kept, Attempt::Away(Absence::Untrusted), 1, at(HOUR)?));
    assert!(!note_line(&mut kept, Attempt::Failed(FailureReason::SenderFailed), THREE, at(HOUR)?));
    assert!(kept.owed.and_then(|line| line.wait).is_some_and(|wait| wait.tries == TWO as u32));
    assert!(note_line(&mut kept, silence, THREE, at(HOUR)?) && kept.owed.is_none());
    kept.owed = Some(owed(1)?);
    assert!(!note_line(&mut kept, Attempt::Sent, 1, at(HOUR)?) && kept.owed.is_none());
    Ok(())
}
