use super::line::{down, fine, line_bench, lines, messages, push, titles, HOUR, INTERVAL, MINUTE, SHORTEST_CUT};
use super::state::{captured, round_of, sent_ids, step, steps, Bench};
use super::{write_channel, TestResult, EIGHT, FIVE, FOUR, OPENED_MICROS, SECOND, SEVEN, SOURCE_ID, THREE, TWO};
use alert_meanings::model::Language;
use chrono::{DateTime, TimeDelta, Utc};
use oncall::dispatch::PLATFORM_ACTOR;
use std::fs::read_to_string;


const THOUSAND: i64 = 1_000;


const PERSON: &str = "sam";


/// The state that a person gives to the alert `id`, written `ago` seconds before the time of the bench.
fn triage(bench: &Bench, id: i64, status: Option<&'static str>, ago: i64) {
    triage_by(bench, id, PERSON, status, ago);
}


fn triage_by(bench: &Bench, id: i64, actor: &'static str, status: Option<&'static str>, ago: i64) {
    let at: DateTime<Utc> = bench.clock.get() - TimeDelta::seconds(ago);
    bench
        .db
        .borrow_mut()
        .alerts
        .iter_mut()
        .filter(|stored| stored.id == id)
        .for_each(|stored| stored.triage = status.map(|word| (word, actor, at)));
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
        text.starts_with("Time: 2026-12-24 10:02 UTC (seen at 10:09 UTC)\nTenant: acme\nAccount: root"),
        "{text}"
    );
    Ok(())
}


/// The text of each message that the receiver was given, in order.
fn texts(bench: &Bench) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let path = bench.dir.path().join("messages");
    let all = if path.exists() { read_to_string(path)? } else { String::new() };
    all.lines()
        .map(|body| {
            let parsed: serde_json::Value = serde_json::from_str(body)?;
            Ok(parsed.get("text").and_then(serde_json::Value::as_str).ok_or("no text")?.to_owned())
        })
        .collect()
}


/// What the receiver gets after a cut in which the one alert, raised at 10:02, was given `states` one after the other, at 10:07.
async fn told_after(states: &[(&'static str, &'static str)]) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let mut bench = line_bench(down, 0)?;
    bench.clock.set("2026-12-24T10:02:00Z".parse()?);
    push(&bench, 1, 0);
    bench
        .db
        .borrow_mut()
        .alerts
        .iter_mut()
        .for_each(|stored| stored.event = "2026-12-24T10:02:00Z");
    step(&bench, SHORTEST_CUT).await;
    states.iter().for_each(|(status, actor)| triage_by(&bench, 1, actor, Some(status), 0));
    step(&bench, INTERVAL).await;
    bench.run.send = fine;
    steps(&bench, FIVE, INTERVAL).await;
    texts(&bench)
}


const TOLD: &str = "Time: 2026-12-24 10:02 UTC\n";


const LABELS: &str = "Tenant: acme\nAccount: root";


const LATE_ONE: &str = "Messages were held from 2026-12-24 10:02 UTC to 10:07 UTC: 1 alert is late";


#[tokio::test]
async fn an_alert_that_the_platform_closed_during_a_cut_is_told_once_with_both_times() -> TestResult {
    let told = told_after(&[("closed", PLATFORM_ACTOR)]).await?;
    assert_eq!(
        told,
        [format!("{TOLD}Back to normal at 2026-12-24 10:07 UTC\n{LABELS}"), LATE_ONE.to_owned()]
    );
    Ok(())
}


#[tokio::test]
async fn only_the_exact_name_of_the_platform_and_the_state_closed_let_the_message_leave() -> TestResult {
    let stopped = [
        ("closed", PERSON),
        ("false_positive", PLATFORM_ACTOR),
        ("false_positive", PERSON),
        ("closed", "Metric-Alerts"),
        ("closed", "metric-alerts "),
        ("closed", " metric-alerts"),
        ("closed", "metric-alerts2"),
        ("closed", ""),
    ];
    for state in stopped {
        assert!(told_after(&[state]).await?.is_empty(), "{state:?}");
    }
    Ok(())
}


#[tokio::test]
async fn an_alert_that_a_person_opened_again_after_the_platform_has_no_back_to_normal_line() -> TestResult {
    let told = told_after(&[("closed", PLATFORM_ACTOR), ("acknowledged", PERSON)]).await?;
    assert_eq!(told, [format!("{TOLD}{LABELS}"), LATE_ONE.to_owned()]);
    Ok(())
}


#[tokio::test]
async fn an_alert_already_sent_says_nothing_more_when_the_platform_closes_it() -> TestResult {
    let bench = line_bench(fine, 1)?;
    step(&bench, INTERVAL).await;
    triage_by(&bench, 1, PLATFORM_ACTOR, Some("closed"), 0);
    steps(&bench, FIVE, INTERVAL).await;
    assert_eq!((sent_ids(&bench), messages(&bench)?), (vec![1], titles(1..=1)));
    Ok(())
}


#[tokio::test]
async fn a_machine_that_flaps_during_a_cut_gives_one_message_an_alert_within_the_cap_of_a_round() -> TestResult {
    let mut bench = line_bench(down, SEVEN)?;
    step(&bench, SHORTEST_CUT).await;
    (1..=SEVEN).for_each(|id| triage_by(&bench, id, PLATFORM_ACTOR, Some("closed"), 0));
    triage(&bench, THREE as i64, Some("closed"), 0);
    bench.run.send = fine;
    assert_eq!(step(&bench, INTERVAL).await.sent, FIVE);
    steps(&bench, FIVE, INTERVAL).await;
    assert_eq!(sent_ids(&bench), [1, SECOND, FOUR as i64, FIVE as i64, SEVEN - 1, SEVEN]);
    assert_eq!(messages(&bench)?.len(), EIGHT - 1);
    let expected = "Messages were held from 1979-11-10 00:00 UTC to 00:05 UTC: 6 alerts are late, 1 was closed meanwhile";
    assert_eq!(lines(&bench)?, [expected]);
    Ok(())
}


#[tokio::test]
async fn a_message_has_the_words_of_its_rule_its_level_and_its_tenant_only_beside_another() -> TestResult {
    let bench = line_bench(fine, 1)?;
    bench
        .db
        .borrow_mut()
        .alerts
        .iter_mut()
        .for_each(|stored| stored.raised = Some(("known.rule", "high")));
    bench.language.set(Language::French);
    bench.tenants.set(1);
    round_of(&bench).await;
    push(&bench, SECOND, 0);
    bench.tenants.set(TWO);
    bench.language.set(Language::English);
    round_of(&bench).await;
    let told = texts(&bench)?;
    let link = format!("<https://ostyr.example:9443/alerts/{SOURCE_ID}>");
    assert_eq!(
        told.first(),
        Some(&format!(
            "Heure : inconnue\nGravité : élevée\nCompte : root\nSens connu.\nÀ faire : Geste connu.\n{link}"
        ))
    );
    assert_eq!(told.get(1).map(String::as_str), Some("Time: unknown\nTenant: acme\nAccount: root"));
    assert_eq!(messages(&bench)?.first().map(String::as_str), Some("Titre connu"));
    Ok(())
}
