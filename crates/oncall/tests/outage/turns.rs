use super::state::{
    bench, copies, held_just_tried, held_tries, limited, mute, noted, noted_fault, noted_ok, noting, ok, pages, pass, poisoned, round_of, sent_ids,
    step, steps, Bench,
};
use super::{alert, sent_by, settings, write_channel, TestResult, FIVE, FOUR, SECOND, THREE, TWO};
use oncall::error::{TransportError, TransportKind};
use oncall::model::{Channel, Message};
use oncall::settings::TransportSettings;
use oncall::types::SendFn;
use std::collections::BTreeMap;
use std::fs::read_to_string;
use std::io::ErrorKind;


const INTERVAL: i64 = 10;


const MINUTE: i64 = 60;


const HOUR: i64 = 3_600;


const LIST_LIMIT: i64 = 32;


const WARM_ROUNDS: usize = 40;


const FLOOD_ROUNDS: usize = 120;


const NEWEST: i64 = 100;


const THOUSAND: i64 = 1_000;


/// Small alerts born in the round where the serious one had no answer, then in each round.
const FLOODS: [(i64, i64); 7] = [(0, 0), (100, 0), (THOUSAND, 0), (0, 1), (0, 4), (0, 5), (0, 6)];


/// Interval, refused alerts, new ones a round, longest wait in rounds.
const REFUSED_AND_NEW: [(i64, i64, i64, usize); 9] = [
    (INTERVAL, 8, 2, 0),
    (INTERVAL, 8, 4, 0),
    (INTERVAL, 32, 2, 1),
    (INTERVAL, 32, 4, 1),
    (INTERVAL, 32, 5, 44),
    (MINUTE, 8, 2, 0),
    (MINUTE, 8, 4, 0),
    (MINUTE, 32, 2, 1),
    (MINUTE, 32, 4, 1),
];


/// Minutes of the outage, alerts that wait, seconds after the return until the first alert left, and until every held one did.
const OUTAGES: [(usize, i64, i64, i64); 4] = [
    (5, 100, 0, 110),
    (5, THOUSAND, 0, 110),
    (20, THOUSAND, 860, 890),
    (60, THOUSAND, 260, 730),
];


const GOOD_ALERTS: usize = 200;


const GOOD_ROUNDS: usize = 51;


/// Four held alerts (1 to 4) and four new ones.
const IN_TURN: [i64; 8] = [5, 1, 6, 2, 7, 3, 8, 4];


const COPIES_IN_AN_HOUR: usize = 7;


/// No answer to the first try of the serious alert, then every message is taken.
fn first_fault(transport: &TransportSettings, _channel: &Channel, message: &Message) -> Result<(), TransportError> {
    let path = transport.ca_file.as_ref().ok_or(TransportError::Target)?;
    let first = message.subject.contains("SERIOUS") && !read_to_string(path).is_ok_and(|seen| seen.contains("SERIOUS"));
    let answer = if first {
        Err(TransportError::Request(TransportKind::Timeout))
    } else {
        Ok(())
    };
    noted(transport, message, answer)
}


fn bad_is_mute(_transport: &TransportSettings, channel: &Channel, _message: &Message) -> Result<(), TransportError> {
    if channel.name == "bad" {
        Err(TransportError::Request(TransportKind::Timeout))
    } else {
        Ok(())
    }
}


fn on_poison(message: &Message, error: TransportError) -> Result<(), TransportError> {
    if message.subject.contains("poison") {
        Err(error)
    } else {
        Ok(())
    }
}


fn poison_limited(_transport: &TransportSettings, _channel: &Channel, message: &Message) -> Result<(), TransportError> {
    on_poison(message, TransportError::RateLimited)
}


fn poison_unreachable(_transport: &TransportSettings, _channel: &Channel, message: &Message) -> Result<(), TransportError> {
    let kind = ErrorKind::ConnectionRefused;
    on_poison(message, TransportError::Request(TransportKind::Io { kind }))
}


fn poison_rejected(_transport: &TransportSettings, _channel: &Channel, message: &Message) -> Result<(), TransportError> {
    on_poison(message, TransportError::Status)
}


/// Poison is refused by its content, anything else has no answer.
fn rejected_or_mute(transport: &TransportSettings, channel: &Channel, message: &Message) -> Result<(), TransportError> {
    poison_rejected(transport, channel, message).and_then(|()| mute(transport, channel, message))
}


fn noted_rejection(transport: &TransportSettings, _channel: &Channel, message: &Message) -> Result<(), TransportError> {
    noted(transport, message, Err(TransportError::Status))
}


fn push(bench: &Bench, ids: impl Iterator<Item = i64>, title: &str) {
    bench.db.borrow_mut().alerts.extend(ids.map(|id| alert(id, "page", title)));
}


/// Whether the serious alert left within `rounds` rounds of its first try, with a flood of small ones behind it.
async fn serious_leaves(budget: usize, flood: (i64, i64), rounds: i64) -> Result<bool, Box<dyn std::error::Error>> {
    let (at_once, each_round) = flood;
    let mut bench = noting(first_fault, 0)?;
    bench.run.notify.max_per_round = budget;
    push(&bench, 1..=1, "SERIOUS");
    step(&bench, INTERVAL).await;
    push(&bench, SECOND..SECOND + at_once, "small");
    let first = SECOND + at_once;
    for round in 0..rounds {
        push(&bench, first + round * each_round..first + (round + 1) * each_round, "small");
        step(&bench, INTERVAL).await;
    }
    Ok(sent_ids(&bench).contains(&1))
}


#[tokio::test]
async fn a_serious_alert_without_one_answer_leaves_at_the_end_of_its_wait_whatever_the_flood() -> TestResult {
    let wait = MINUTE / INTERVAL;
    for flood in FLOODS {
        assert!(!serious_leaves(FIVE, flood, wait - 1).await?, "{flood:?}");
        assert!(serious_leaves(FIVE, flood, wait).await?, "{flood:?}");
        assert!(serious_leaves(1, flood, wait + 1).await?, "a budget of 1: {flood:?}");
    }
    Ok(())
}


#[tokio::test]
async fn held_alerts_always_refused_never_hold_the_new_ones() -> TestResult {
    for (interval, refused, each_round, longest) in REFUSED_AND_NEW {
        let bench = bench(poisoned, Vec::new())?;
        push(&bench, 1..=refused, "poison");
        steps(&bench, WARM_ROUNDS, MINUTE).await;
        let mut born = BTreeMap::new();
        let mut seen = 0;
        for round in 0..FLOOD_ROUNDS {
            let first = THOUSAND + round as i64 * each_round;
            push(&bench, first..first + each_round, "new");
            born.extend((first..first + each_round).map(|id| (id, round)));
            step(&bench, interval).await;
            let sent = sent_ids(&bench);
            sent.iter().skip(seen).for_each(|id| {
                born.remove(id);
            });
            seen = sent.len();
            assert!(
                born.values().all(|birth| round - birth < longest.max(1)) && (longest > 0 || born.is_empty()),
                "{refused} refused, {each_round} new, {interval} s, round {round}: {born:?}"
            );
        }
    }
    Ok(())
}


#[tokio::test]
async fn after_an_outage_the_alerts_that_waited_leave_among_the_new_ones() -> TestResult {
    for (minutes, count, oldest, all_held) in OUTAGES {
        let mut bench = noting(noted_fault, count)?;
        steps(&bench, minutes * (MINUTE / INTERVAL) as usize, INTERVAL).await;
        let held: Vec<i64> = held_tries(&bench).iter().map(|(id, _tries)| *id).collect();
        bench.run.send = noted_ok;
        steps(&bench, (oldest / INTERVAL) as usize + 1, INTERVAL).await;
        assert!(sent_ids(&bench).contains(&1), "{minutes} min, {count} alerts");
        steps(&bench, ((all_held - oldest) / INTERVAL) as usize, INTERVAL).await;
        let sent = sent_ids(&bench);
        assert!(
            !held.is_empty() && held.iter().all(|id| sent.contains(id)),
            "{minutes} min, {count} alerts"
        );
    }
    Ok(())
}


/// The alerts that one channel sent, in order.
fn sent_on(bench: &Bench, channel: &str) -> Vec<i64> {
    let db = bench.db.borrow();
    let sent = db.notes.iter().filter(|note| note.channel == channel && note.outcome == "sent");
    sent.map(|note| note.alert).collect()
}


#[tokio::test]
async fn with_a_budget_of_one_the_turn_lasts_from_a_round_to_the_next_and_a_channel_without_budget_keeps_its_own() -> TestResult {
    for files in [&["discord.yaml"][..], &["discord.yaml", "second.yaml"]] {
        let mut bench = bench(mute, pages(FOUR as i64))?;
        write_channel(bench.dir.path(), "second.yaml", "second", "acme", "webhook", 1)?;
        bench.run.notify = settings(bench.dir.path(), files);
        steps(&bench, FOUR, 1).await;
        pass(&bench, HOUR);
        push(&bench, FIVE as i64..=(TWO * FOUR) as i64, "new");
        bench.run.notify.max_per_round = 1;
        bench.run.send = ok;
        for _round in 0..files.len() * IN_TURN.len() {
            assert_eq!(step(&bench, INTERVAL).await.sent, 1);
            bench.rounds.set(bench.rounds.get() + 1);
        }
        for channel in ["pager", "second"].iter().take(files.len()) {
            assert_eq!(sent_on(&bench, channel), IN_TURN, "{channel} of {files:?}");
        }
    }
    Ok(())
}


#[tokio::test]
async fn a_channel_that_never_answers_with_a_full_list_leaves_its_part_of_the_budget_to_the_other() -> TestResult {
    let mut bench = bench(bad_is_mute, pages(GOOD_ALERTS as i64))?;
    write_channel(bench.dir.path(), "bad.yaml", "bad", "acme", "webhook", 1)?;
    bench.run.notify = settings(bench.dir.path(), &["bad.yaml", "discord.yaml"]);
    steps(&bench, GOOD_ROUNDS, INTERVAL).await;
    assert_eq!((sent_by(&bench.db, "pager"), sent_by(&bench.db, "bad")), (GOOD_ALERTS, 0));
    Ok(())
}


/// One alert whose wait is over, and two new ones.
async fn one_held_two_new(titles: [&str; TWO]) -> Result<Bench, Box<dyn std::error::Error>> {
    let [held, new] = titles;
    let bench = bench(mute, Vec::new())?;
    push(&bench, 1..=1, held);
    step(&bench, MINUTE).await;
    push(&bench, SECOND..=THREE as i64, new);
    Ok(bench)
}


#[tokio::test]
async fn a_rate_limit_or_no_connection_ends_the_round_of_the_channel_for_the_new_and_the_held_ones() -> TestResult {
    for send in [poison_limited as SendFn, poison_unreachable] {
        let mut on_held = one_held_two_new(["poison", "new"]).await?;
        on_held.run.send = send;
        let after_new = round_of(&on_held).await;
        assert_eq!((after_new.sent, after_new.rate_limited + after_new.unreachable), (1, 1));
        let mut on_new = one_held_two_new(["old", "poison"]).await?;
        on_new.run.send = send;
        let first = round_of(&on_new).await;
        assert_eq!((first.sent, first.rate_limited + first.unreachable), (0, 1));
    }
    Ok(())
}


#[tokio::test]
async fn a_held_alert_without_an_answer_leaves_the_round_to_the_new_ones() -> TestResult {
    let mut bench = one_held_two_new(["poison", "new"]).await?;
    bench.run.send = poisoned;
    let counts = round_of(&bench).await;
    assert_eq!((counts.sent, counts.unanswered), (TWO, 1));
    assert_eq!(held_tries(&bench), [(1, TWO as u32)]);
    Ok(())
}


/// A full list, then alerts 33 to 37 and a newest one titled `title`; one round of `send`, and the ids that the next round sends.
async fn next_after_the_newest(title: &str, send: SendFn) -> Result<Vec<i64>, Box<dyn std::error::Error>> {
    let mut bench = bench(mute, pages(LIST_LIMIT))?;
    steps(&bench, LIST_LIMIT as usize, 1).await;
    pass(&bench, MINUTE);
    push(&bench, LIST_LIMIT + 1..=LIST_LIMIT + FIVE as i64, "older");
    push(&bench, NEWEST..=NEWEST, title);
    held_just_tried(&bench);
    bench.run.send = send;
    step(&bench, 1).await;
    let before = sent_ids(&bench).len();
    bench.run.send = if title == "limited" { ok } else { send };
    round_of(&bench).await;
    Ok(sent_ids(&bench).split_off(before))
}


#[tokio::test]
async fn with_a_full_list_an_answer_moves_on_to_the_older_ones_and_a_rate_limit_keeps_the_newest_first() -> TestResult {
    let older: Vec<i64> = (LIST_LIMIT + 1..=LIST_LIMIT + FIVE as i64).collect();
    assert_eq!(next_after_the_newest("taken", ok).await?, older);
    assert_eq!(next_after_the_newest("poison", poison_rejected).await?, older);
    assert_eq!(next_after_the_newest("limited", limited).await?, [NEWEST]);
    Ok(())
}


#[tokio::test]
async fn an_alert_tried_twice_before_the_list_is_full_is_not_left_behind_the_cursor() -> TestResult {
    let mut bench = bench(rejected_or_mute, pages(LIST_LIMIT - SECOND))?;
    steps(&bench, LIST_LIMIT as usize - TWO, 1).await;
    let refused = NEWEST..=NEWEST + 1;
    push(&bench, refused.clone(), "poison");
    push(&bench, NEWEST + SECOND..=NEWEST + THREE as i64, "disk");
    let counts = steps(&bench, TWO, 1).await;
    assert_eq!(
        (counts.failed, counts.unanswered, held_tries(&bench).len()),
        (FOUR, TWO, LIST_LIMIT as usize)
    );
    held_just_tried(&bench);
    bench.run.send = ok;
    round_of(&bench).await;
    assert_eq!(sent_ids(&bench), refused.collect::<Vec<_>>());
    Ok(())
}


#[tokio::test]
async fn a_refusal_without_its_row_waits_like_a_message_of_unknown_delivery() -> TestResult {
    let bench = noting(noted_rejection, 1)?;
    bench.db.borrow_mut().fail_notify = true;
    steps(&bench, (HOUR / INTERVAL) as usize, INTERVAL).await;
    assert_eq!(copies(&bench)?.len(), COPIES_IN_AN_HOUR);
    Ok(())
}


#[tokio::test]
async fn a_turn_kept_for_a_held_alert_that_was_resolved_never_stops_the_new_ones() -> TestResult {
    for budget in [1, FIVE] {
        let mut bench = bench(mute, pages(FOUR as i64))?;
        steps(&bench, FOUR, 1).await;
        pass(&bench, HOUR);
        bench.run.send = ok;
        bench.run.notify.max_per_round = budget;
        push(&bench, NEWEST..NEWEST + LIST_LIMIT, "new");
        assert_eq!(step(&bench, INTERVAL).await.sent, budget);
        bench
            .db
            .borrow_mut()
            .alerts
            .iter_mut()
            .filter(|kept| kept.id < NEWEST)
            .for_each(|kept| kept.resolved = true);
        assert!(steps(&bench, WARM_ROUNDS, INTERVAL).await.sent > 0, "budget {budget}");
        assert!((NEWEST..NEWEST + LIST_LIMIT).all(|id| sent_ids(&bench).contains(&id)), "budget {budget}");
    }
    Ok(())
}
