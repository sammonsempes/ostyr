use super::line::{down, fine, line_bench, lines, messages, push, titles, HOUR, INTERVAL, MINUTE, SHORTEST_CUT};
use super::state::{captured, round_of, sent_ids, step, steps, Bench};
use super::{write_channel, TestResult, FIVE, FOUR, OPENED_MICROS, SECOND, SEVEN, THREE, TWO};
use chrono::{DateTime, TimeDelta, Utc};
use std::fs::read_to_string;


const THOUSAND: i64 = 1_000;


/// The state of `/alerts` for the alert `id`, written `ago` seconds before the time of the bench.
fn triage(bench: &Bench, id: i64, status: Option<&'static str>, ago: i64) {
    let at: DateTime<Utc> = bench.clock.get() - TimeDelta::seconds(ago);
    bench
        .db
        .borrow_mut()
        .alerts
        .iter_mut()
        .filter(|stored| stored.id == id)
        .for_each(|stored| stored.triage = status.map(|word| (word, at)));
}


#[tokio::test]
async fn a_closed_alert_is_not_sent_and_an_acknowledged_one_is() -> TestResult {
    let bench = line_bench(fine, FOUR as i64)?;
    triage(&bench, 1, Some("closed"), 0);
    triage(&bench, SECOND, Some("false_positive"), 0);
    triage(&bench, THREE as i64, Some("acknowledged"), 0);
    steps(&bench, TWO, INTERVAL).await;
    assert_eq!(sent_ids(&bench), [THREE as i64, FOUR as i64]);
    Ok(())
}


#[tokio::test]
async fn an_alert_closed_during_a_cut_is_not_sent_and_leaves_once_when_it_is_opened_again() -> TestResult {
    let mut bench = line_bench(down, 1)?;
    step(&bench, INTERVAL).await;
    triage(&bench, 1, Some("closed"), 0);
    bench.run.send = fine;
    steps(&bench, FIVE, INTERVAL).await;
    assert!(sent_ids(&bench).is_empty() && messages(&bench)?.is_empty());
    assert!(bench.db.borrow().notes.is_empty());
    triage(&bench, 1, Some("acknowledged"), 0);
    steps(&bench, FIVE, INTERVAL).await;
    assert_eq!(sent_ids(&bench), [1]);
    assert_eq!(messages(&bench)?, titles(1..=1));
    Ok(())
}


/// The line after a cut in which the first `closed` of `closed + 2` alerts were closed.
async fn line_after(closed: i64) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let mut bench = line_bench(down, closed + SECOND)?;
    step(&bench, SHORTEST_CUT).await;
    (1..=closed).for_each(|id| triage(&bench, id, Some("closed"), MINUTE));
    bench.run.send = fine;
    step(&bench, INTERVAL).await;
    lines(&bench)
}


#[tokio::test]
async fn the_line_names_the_alerts_that_were_closed_during_the_cut_apart() -> TestResult {
    let start = "Messages were held from 1979-11-10 00:00 UTC to 00:05 UTC: 2 alerts are late";
    let cases = [
        (0, ""),
        (1, ", 1 was closed meanwhile"),
        (SECOND, ", 2 were closed meanwhile"),
        (THOUSAND, ", 1000 were closed meanwhile"),
        (THOUSAND + 1, ", more than 1000 were closed meanwhile"),
    ];
    for (closed, words) in cases {
        assert_eq!(line_after(closed).await?, [format!("{start}{words}")]);
    }
    Ok(())
}


#[tokio::test]
async fn an_alert_closed_before_the_cut_is_not_named_by_the_line() -> TestResult {
    let mut bench = line_bench(down, FOUR as i64)?;
    triage(&bench, 1, Some("closed"), 1);
    triage(&bench, SECOND, Some("false_positive"), 0);
    step(&bench, SHORTEST_CUT).await;
    bench.run.send = fine;
    step(&bench, INTERVAL).await;
    assert!(lines(&bench)?
        .first()
        .is_some_and(|line| line.ends_with(": 2 alerts are late, 1 was closed meanwhile")));
    Ok(())
}


#[tokio::test]
async fn a_count_of_the_closed_alerts_that_cannot_be_read_keeps_the_line_owed() -> TestResult {
    let mut bench = line_bench(down, SEVEN)?;
    step(&bench, SHORTEST_CUT).await;
    bench.run.send = fine;
    bench.db.borrow_mut().fail_closed = true;
    step(&bench, INTERVAL).await;
    assert_eq!(messages(&bench)?, titles(1..=FIVE as i64));
    bench.db.borrow_mut().fail_closed = false;
    bench.db.borrow_mut().negative_closed = true;
    step(&bench, INTERVAL).await;
    assert!(lines(&bench)?.is_empty());
    bench.db.borrow_mut().negative_closed = false;
    step(&bench, INTERVAL).await;
    assert_eq!(lines(&bench)?.len(), 1);
    Ok(())
}


#[tokio::test]
async fn the_closed_alerts_of_every_channel_are_counted_once_a_round_for_a_reader_of_the_debug_lines() -> TestResult {
    let mut bench = line_bench(fine, FIVE as i64)?;
    write_channel(bench.dir.path(), "second.yaml", "second", "acme", "webhook", 1)?;
    bench.run.notify.channels.push("second.yaml".to_owned());
    (1..=THREE as i64).for_each(|id| triage(&bench, id, Some("closed"), HOUR));
    let (_counts, quiet) = captured(round_of(&bench)).await?;
    assert!(!quiet.contains("closed") && !bench.db.borrow().events.contains(&"closed"), "{quiet}");
    bench.explain.set(true);
    let (_more, told) = captured(round_of(&bench)).await?;
    assert_eq!(told.matches("notify: closed:6").count(), 1, "{told}");
    assert!(told.contains("DEBUG"), "{told}");
    bench.db.borrow_mut().fail_closed = true;
    push(&bench, SEVEN, 0);
    let (counts, failed) = captured(round_of(&bench)).await?;
    assert_eq!(failed.matches("the closed alerts cannot be counted").count(), TWO, "{failed}");
    assert_eq!(counts.sent, TWO);
    Ok(())
}


#[tokio::test]
async fn the_message_of_an_alert_says_when_its_event_happened() -> TestResult {
    let bench = line_bench(fine, 1)?;
    bench.db.borrow_mut().alerts.iter_mut().for_each(|stored| {
        stored.event = "2026-12-24T10:02:00Z";
        stored.created = OPENED_MICROS;
    });
    round_of(&bench).await;
    let body = read_to_string(bench.dir.path().join("messages"))?;
    let parsed: serde_json::Value = serde_json::from_str(&body)?;
    let text = parsed.get("text").and_then(serde_json::Value::as_str).ok_or("no text")?;
    assert!(
        text.starts_with("Time: 2026-12-24 10:02 UTC (seen at 10:09 UTC)\nlabel severity: page"),
        "{text}"
    );
    Ok(())
}
