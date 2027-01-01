//! A burst of alerts of one rule from one machine: five messages of their own in an hour, then one that counts the others.

use super::line::{down, fine, line_bench, messages, noted, restart, unreachable, HOUR, INTERVAL, MINUTE};
use super::state::{captured, pass, round_of, sent_ids, step, steps, Bench};
use super::{alert, count_notes, write_channel, StoredAlert, TestResult, ATTEMPTS, FIVE, FOUR, NINE, SECOND, SIX, THREE, TWO};
use alert_meanings::model::Language;
use chrono::{DateTime, TimeDelta, Utc};
use oncall::alert::{Cell, FailureReason};
use oncall::burst::{count_pick, forget_counts, groups_text, note_count, owed_of_row, CountWait, Group};
use oncall::dispatch::{Attempt, DispatchCounts};
use oncall::error::TransportError;
use oncall::limits::MAX_COUNT_WAITS;
use oncall::model::{Channel, ChannelKind, Message};
use oncall::outage::{hold_alert, new_memory, Absence, Held};
use oncall::settings::TransportSettings;
use oncall::types::Row;


const BURST: i64 = 200;


const COUNT_AFTER: i64 = 600;


const YEAR: i64 = 31_536_000;


const DECOY: i64 = 1_000;


const TEN: i64 = 10;


const TWENTY: i64 = 20;


const PC1: &str = "pc1";


const COUNTED: &str = "other alert";


const STILL_DUE: &str = "did not take a count of alerts after 3 tries";


/// An alert of `rule.a`, level high, opened now, whose certificate and host are given.
fn stored(bench: &Bench, id: i64, agent: &str, host: &str) -> StoredAlert {
    StoredAlert {
        opened: bench.clock.get(),
        raised: Some(("rule.a", "high")),
        agent: agent.to_owned(),
        host: host.to_owned(),
        ..alert(id, "page", &format!("disk-{id}"))
    }
}


fn add(bench: &Bench, new: StoredAlert) {
    bench.db.borrow_mut().alerts.push(new);
}


fn flood(bench: &Bench, ids: std::ops::RangeInclusive<i64>) {
    ids.for_each(|id| add(bench, stored(bench, id, PC1, "")));
}


fn quiet_bench() -> Result<Bench, Box<dyn std::error::Error>> {
    line_bench(fine, 0)
}


fn lasting(count: i64) -> TimeDelta {
    TimeDelta::seconds(count)
}


/// The messages that count, by their titles.
fn counts(bench: &Bench) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    Ok(messages(bench)?.into_iter().filter(|title| title.contains(" other")).collect())
}


fn folded(bench: &Bench) -> usize {
    bench.db.borrow().notes.iter().filter(|note| note.outcome == "folded").count()
}


/// The seconds from the time of the bench at which a count was tried, over `rounds` rounds.
async fn count_tries(bench: &Bench, rounds: usize) -> Result<Vec<i64>, Box<dyn std::error::Error>> {
    let start = bench.clock.get();
    let mut tries = Vec::new();
    for _round in 0..rounds {
        let before = counts(bench)?.len();
        let now = bench.clock.get();
        step(bench, INTERVAL).await;
        if counts(bench)?.len() > before {
            tries.push((now - start).num_seconds());
        }
    }
    Ok(tries)
}


fn count_answer(transport: &TransportSettings, message: &Message, error: TransportError) -> Result<(), TransportError> {
    let counted = message.body.contains(COUNTED);
    noted(transport, message, if counted { Err(error) } else { Ok(()) })
}


fn count_refused(transport: &TransportSettings, _channel: &Channel, message: &Message) -> Result<(), TransportError> {
    count_answer(transport, message, TransportError::Status)
}


fn count_mute(transport: &TransportSettings, _channel: &Channel, message: &Message) -> Result<(), TransportError> {
    count_answer(transport, message, TransportError::ServerFault)
}


fn count_limited(transport: &TransportSettings, _channel: &Channel, message: &Message) -> Result<(), TransportError> {
    count_answer(transport, message, TransportError::RateLimited)
}


fn count_down(transport: &TransportSettings, _channel: &Channel, message: &Message) -> Result<(), TransportError> {
    count_answer(transport, message, unreachable())
}


fn all_refused(transport: &TransportSettings, _channel: &Channel, message: &Message) -> Result<(), TransportError> {
    noted(transport, message, Err(TransportError::Status))
}


fn all_mute(transport: &TransportSettings, _channel: &Channel, message: &Message) -> Result<(), TransportError> {
    noted(transport, message, Err(TransportError::ServerFault))
}


#[tokio::test]
async fn two_hundred_alerts_are_five_messages_then_one_that_counts_the_others_after_ten_minutes() -> TestResult {
    let bench = quiet_bench()?;
    flood(&bench, 1..=BURST);
    let tried = count_tries(&bench, (HOUR / INTERVAL) as usize).await?;
    assert_eq!(tried, [COUNT_AFTER]);
    let told = messages(&bench)?;
    assert_eq!(told, ["disk-1", "disk-2", "disk-3", "disk-4", "disk-5", "195 others: rule.a"]);
    assert_eq!((sent_ids(&bench).len(), folded(&bench)), (FIVE, (BURST - FIVE as i64) as usize));
    assert_eq!(step(&bench, INTERVAL).await, DispatchCounts::default());
    Ok(())
}


#[tokio::test]
async fn the_round_that_counts_says_how_many_alerts_got_no_message() -> TestResult {
    let bench = quiet_bench()?;
    flood(&bench, 1..=TEN);
    step(&bench, COUNT_AFTER).await;
    let (counts, log) = captured(round_of(&bench)).await?;
    assert_eq!((counts.sent, counts.folded), (1, FIVE));
    assert!(log.contains("notify: sent:1 ") && log.contains(" folded:5"), "{log}");
    Ok(())
}


#[tokio::test]
async fn the_sixth_waits_until_the_first_is_an_hour_old() -> TestResult {
    let bench = quiet_bench()?;
    flood(&bench, 1..=FIVE as i64);
    step(&bench, HOUR - 1).await;
    flood(&bench, SIX as i64..=SIX as i64);
    assert_eq!(step(&bench, 1).await.sent, 0);
    assert_eq!(step(&bench, INTERVAL).await.sent, 1);
    assert_eq!(sent_ids(&bench).last(), Some(&(SIX as i64)));
    Ok(())
}


#[tokio::test]
async fn the_places_come_back_one_by_one_and_the_oldest_alert_takes_each() -> TestResult {
    let mut bench = quiet_bench()?;
    bench.run.notify.max_same_per_hour = TWO;
    flood(&bench, 1..=1);
    step(&bench, MINUTE).await;
    flood(&bench, SECOND..=SECOND);
    step(&bench, HOUR - MINUTE - INTERVAL).await;
    flood(&bench, THREE as i64..=FIVE as i64);
    step(&bench, INTERVAL).await;
    assert_eq!(sent_ids(&bench), [1, SECOND]);
    step(&bench, MINUTE).await;
    assert_eq!(sent_ids(&bench), [1, SECOND, THREE as i64]);
    step(&bench, INTERVAL).await;
    assert_eq!(sent_ids(&bench), [1, SECOND, THREE as i64, FOUR as i64]);
    step(&bench, INTERVAL).await;
    assert_eq!(sent_ids(&bench).len(), FOUR);
    Ok(())
}


#[tokio::test]
async fn a_critical_alert_leaves_behind_five_high_ones_of_its_rule() -> TestResult {
    let bench = quiet_bench()?;
    flood(&bench, 1..=TEN);
    add(
        &bench,
        StoredAlert {
            raised: Some(("rule.a", "critical")),
            ..stored(&bench, DECOY, PC1, "")
        },
    );
    steps(&bench, TWO, INTERVAL).await;
    assert_eq!(sent_ids(&bench).last(), Some(&DECOY));
    Ok(())
}


#[tokio::test]
async fn a_certificate_is_one_machine_whatever_host_and_title_its_events_name() -> TestResult {
    let bench = quiet_bench()?;
    (1..=BURST).for_each(|id| add(&bench, stored(&bench, id, PC1, &format!("host-{id}"))));
    steps(&bench, FOUR, INTERVAL).await;
    assert_eq!(sent_ids(&bench).len(), FIVE);
    let shared = quiet_bench()?;
    (1..=TWENTY).for_each(|id| add(&shared, stored(&shared, id, if id % SECOND == 0 { PC1 } else { "pc2" }, "same")));
    steps(&shared, FOUR, INTERVAL).await;
    assert_eq!(sent_ids(&shared).len(), FIVE + FIVE);
    Ok(())
}


#[tokio::test]
async fn without_a_certificate_the_host_is_the_machine_and_an_alert_without_its_row_always_leaves() -> TestResult {
    let bench = quiet_bench()?;
    (1..=TWENTY).for_each(|id| add(&bench, stored(&bench, id, "", if id % SECOND == 0 { "h1" } else { "h2" })));
    steps(&bench, FOUR, INTERVAL).await;
    assert_eq!(sent_ids(&bench).len(), FIVE + FIVE);
    let nameless = quiet_bench()?;
    (1..=TWENTY).for_each(|id| add(&nameless, stored(&nameless, id, "", "")));
    steps(&nameless, FOUR, INTERVAL).await;
    assert_eq!(sent_ids(&nameless).len(), FIVE);
    let gone = quiet_bench()?;
    (1..=TWENTY).for_each(|id| {
        add(
            &gone,
            StoredAlert {
                raised: None,
                ..stored(&gone, id, PC1, "")
            },
        );
    });
    steps(&gone, FOUR, INTERVAL).await;
    assert_eq!(sent_ids(&gone).len(), TWENTY as usize);
    Ok(())
}


#[tokio::test]
async fn a_certificate_named_like_a_host_has_places_of_its_own() -> TestResult {
    let bench = quiet_bench()?;
    (1..=TEN).for_each(|id| add(&bench, stored(&bench, id, "", PC1)));
    (TEN + 1..=TWENTY).for_each(|id| add(&bench, stored(&bench, id, PC1, "")));
    steps(&bench, FOUR, INTERVAL).await;
    assert_eq!(sent_ids(&bench).len(), FIVE + FIVE);
    Ok(())
}


#[tokio::test]
async fn another_channel_and_another_tenant_have_places_of_their_own() -> TestResult {
    let mut bench = quiet_bench()?;
    write_channel(bench.dir.path(), "second.yaml", "second", "acme", "webhook", 1)?;
    write_channel(bench.dir.path(), "third.yaml", "third", "beta", "webhook", 1)?;
    bench.run.notify.channels.extend(["second.yaml".to_owned(), "third.yaml".to_owned()]);
    flood(&bench, 1..=TEN);
    (TEN + 1..=TWENTY).for_each(|id| {
        add(
            &bench,
            StoredAlert {
                tenant: "beta",
                ..stored(&bench, id, PC1, "")
            },
        );
    });
    steps(&bench, NINE, INTERVAL).await;
    let sent = |channel: &str| {
        let db = bench.db.borrow();
        (1..=TWENTY).map(|id| count_notes(&db, id, channel, "sent")).sum::<i64>()
    };
    assert_eq!((sent("pager"), sent("second"), sent("third")), (FIVE as i64, FIVE as i64, FIVE as i64));
    Ok(())
}


#[tokio::test]
async fn an_alert_of_another_machine_leaves_at_the_next_round_behind_two_hundred_of_one() -> TestResult {
    let bench = quiet_bench()?;
    flood(&bench, 1..=BURST);
    add(&bench, stored(&bench, DECOY, "pc2", ""));
    step(&bench, INTERVAL).await;
    assert_eq!(sent_ids(&bench).len(), FIVE);
    step(&bench, INTERVAL).await;
    assert_eq!(sent_ids(&bench).last(), Some(&DECOY));
    let many = quiet_bench()?;
    (0..TEN).for_each(|group| {
        (1..=TWENTY).for_each(|id| add(&many, stored(&many, group * TWENTY + id, &format!("pc{group}"), "")));
    });
    add(&many, stored(&many, DECOY, "decoy", ""));
    steps(&many, TEN as usize, INTERVAL).await;
    assert_eq!(sent_ids(&many).len(), TEN as usize * FIVE);
    step(&many, INTERVAL).await;
    assert_eq!(sent_ids(&many).last(), Some(&DECOY));
    Ok(())
}


#[tokio::test]
async fn a_page_holds_no_more_of_a_group_than_its_places_and_the_others_of_the_page_leave() -> TestResult {
    let bench = quiet_bench()?;
    flood(&bench, 1..=FOUR as i64);
    step(&bench, INTERVAL).await;
    flood(&bench, FIVE as i64..=SIX as i64);
    add(&bench, stored(&bench, DECOY, "pc2", ""));
    assert_eq!(step(&bench, INTERVAL).await.sent, TWO);
    assert_eq!(sent_ids(&bench).iter().skip(FOUR).copied().collect::<Vec<_>>(), [FIVE as i64, DECOY]);
    assert_eq!(step(&bench, INTERVAL).await.sent, 0);
    Ok(())
}


#[tokio::test]
async fn a_held_alert_and_a_new_one_of_the_same_group_share_its_last_place() -> TestResult {
    for held in [FIVE as i64, SIX as i64] {
        let bench = quiet_bench()?;
        flood(&bench, 1..=FOUR as i64);
        step(&bench, INTERVAL).await;
        flood(&bench, FIVE as i64..=SIX as i64);
        let long_ago = bench.clock.get() - lasting(HOUR);
        bench.memory.borrow_mut().values_mut().for_each(|kept| {
            assert!(hold_alert(kept, held, long_ago));
        });
        assert_eq!(step(&bench, INTERVAL).await.sent, 1);
        assert_eq!(sent_ids(&bench).last(), Some(&(FIVE as i64)));
        assert_eq!(step(&bench, INTERVAL).await.sent, 0);
    }
    Ok(())
}


#[tokio::test]
async fn after_a_restart_no_counted_alert_is_sent_and_an_owed_count_leaves_once() -> TestResult {
    let bench = quiet_bench()?;
    flood(&bench, 1..=TEN);
    step(&bench, COUNT_AFTER).await;
    restart(&bench);
    steps(&bench, THREE, INTERVAL).await;
    restart(&bench);
    steps(&bench, THREE, INTERVAL).await;
    assert_eq!(counts(&bench)?, ["5 others: rule.a"]);
    assert_eq!((sent_ids(&bench).len(), folded(&bench)), (FIVE, FIVE));
    Ok(())
}


#[tokio::test]
async fn six_minutes_after_a_burst_a_restart_gives_no_line_about_late_messages() -> TestResult {
    let bench = quiet_bench()?;
    flood(&bench, 1..=TWENTY);
    step(&bench, FOUR as i64 * MINUTE).await;
    add(&bench, stored(&bench, DECOY, "pc2", ""));
    pass(&bench, SECOND * MINUTE);
    restart(&bench);
    steps(&bench, TWO, INTERVAL).await;
    add(&bench, stored(&bench, DECOY + 1, "pc3", ""));
    pass(&bench, SECOND * MINUTE);
    steps(&bench, TWO, INTERVAL).await;
    assert_eq!(messages(&bench)?.iter().filter(|text| text.contains("held")).count(), 0);
    assert_eq!(sent_ids(&bench).len(), FIVE + TWO);
    Ok(())
}


#[tokio::test]
async fn an_alert_that_comes_after_a_count_is_still_due_and_goes_in_the_next_one() -> TestResult {
    let bench = quiet_bench()?;
    flood(&bench, 1..=TEN);
    step(&bench, COUNT_AFTER).await;
    step(&bench, INTERVAL).await;
    flood(&bench, TEN + 1..=TWENTY);
    let rounds = ((HOUR - COUNT_AFTER) / INTERVAL) as usize - 1;
    assert_eq!(steps(&bench, rounds, INTERVAL).await, DispatchCounts::default());
    let tried = count_tries(&bench, rounds).await?;
    assert_eq!(tried, [COUNT_AFTER]);
    assert_eq!(counts(&bench)?, ["5 others: rule.a", "5 others: rule.a"]);
    assert_eq!((sent_ids(&bench).len(), folded(&bench)), (FIVE + FIVE, FIVE + FIVE));
    Ok(())
}


/// The tries of a count that always gets the same answer, over two hours, beside one alert of another machine a round.
async fn tries_beside_alerts(send: oncall::types::SendFn) -> Result<(Vec<i64>, Bench), Box<dyn std::error::Error>> {
    let mut bench = quiet_bench()?;
    flood(&bench, 1..=TEN);
    step(&bench, COUNT_AFTER).await;
    bench.run.send = send;
    (1..=THREE as i64).for_each(|id| add(&bench, stored(&bench, DECOY + id, "pc2", "")));
    let sent = step(&bench, 0).await.sent;
    assert_eq!(sent, THREE);
    let first = counts(&bench)?.len() as i64;
    let mut tries = vec![0; first as usize];
    pass(&bench, INTERVAL);
    tries.extend(
        count_tries(&bench, COUNT_AFTER as usize / TEN as usize)
            .await?
            .iter()
            .map(|at| at + INTERVAL),
    );
    Ok((tries, bench))
}


#[tokio::test]
async fn a_count_that_is_refused_or_has_no_answer_waits_and_the_alerts_of_the_round_leave() -> TestResult {
    let doubled = [0, MINUTE, THREE as i64 * MINUTE, (THREE + FOUR) as i64 * MINUTE];
    for send in [count_refused as oncall::types::SendFn, count_mute] {
        let (tries, bench) = tries_beside_alerts(send).await?;
        assert_eq!(tries, doubled);
        assert_eq!(folded(&bench), 0);
    }
    Ok(())
}


#[tokio::test]
async fn a_count_that_was_not_sent_at_all_is_tried_at_each_round() -> TestResult {
    for send in [count_limited as oncall::types::SendFn, count_down] {
        let (tries, mut bench) = tries_beside_alerts(send).await?;
        assert_eq!(tries.len(), COUNT_AFTER as usize / TEN as usize + 1);
        assert!(bench.memory.borrow().values().all(|kept| kept.counts.is_empty()));
        bench.run.send = fine;
        assert_eq!(step(&bench, INTERVAL).await.folded, FIVE);
    }
    Ok(())
}


#[tokio::test]
async fn a_count_is_never_given_up_and_the_log_says_so_once() -> TestResult {
    let mut bench = line_bench(count_refused, 0)?;
    flood(&bench, 1..=TEN);
    step(&bench, COUNT_AFTER).await;
    let mut told = 0;
    let mut failed = 0;
    for _try in 0..TWENTY {
        let (counts, log) = captured(round_of(&bench)).await?;
        failed += counts.failed;
        told += log.matches(STILL_DUE).count();
        let recent = bench.clock.get();
        bench.db.borrow_mut().notes.iter_mut().for_each(|note| note.at = recent);
        pass(&bench, THREE as i64 * COUNT_AFTER);
    }
    assert_eq!((failed, told, folded(&bench)), (TWENTY as usize, 1, 0));
    bench.run.send = fine;
    assert_eq!(step(&bench, INTERVAL).await.folded, FIVE);
    assert!(bench.memory.borrow().values().all(|kept| kept.counts.is_empty()));
    Ok(())
}


#[tokio::test]
async fn a_count_that_left_without_its_rows_waits_and_its_alerts_stay_due() -> TestResult {
    let bench = quiet_bench()?;
    flood(&bench, 1..=TEN);
    step(&bench, COUNT_AFTER).await;
    bench.db.borrow_mut().fail_fold = true;
    let (counted, log) = captured(step(&bench, INTERVAL)).await?;
    assert_eq!((counted.sent, counted.folded, folded(&bench)), (1, 0, 0));
    assert!(log.contains("the counted alerts could not be recorded"), "{log}");
    bench.db.borrow_mut().fail_fold = false;
    let tried = count_tries(&bench, NINE).await?;
    assert_eq!((tried, folded(&bench)), (vec![MINUTE - INTERVAL], FIVE));
    Ok(())
}


#[tokio::test]
async fn a_count_that_cannot_be_read_costs_no_send_and_leaves_at_the_next_round() -> TestResult {
    let bench = quiet_bench()?;
    flood(&bench, 1..=TEN);
    step(&bench, COUNT_AFTER).await;
    bench.db.borrow_mut().fail_owed = true;
    add(&bench, stored(&bench, DECOY, "pc2", ""));
    let (missed, log) = captured(step(&bench, INTERVAL)).await?;
    assert_eq!((missed.sent, missed.folded), (1, 0));
    assert!(log.contains("the count of the alerts without a message cannot be read"), "{log}");
    bench.db.borrow_mut().fail_owed = false;
    assert_eq!(step(&bench, INTERVAL).await.folded, FIVE);
    Ok(())
}


#[tokio::test]
async fn no_count_is_read_without_the_switch_or_the_lease() -> TestResult {
    let bench = quiet_bench()?;
    flood(&bench, 1..=TEN);
    step(&bench, COUNT_AFTER).await;
    bench.db.borrow_mut().events.clear();
    bench.enabled_reads.set(0);
    step(&bench, INTERVAL).await;
    assert_eq!(bench.db.borrow().events, ["due"]);
    bench.enabled_reads.set(usize::MAX);
    bench.db.borrow_mut().lease_lost = true;
    step(&bench, INTERVAL).await;
    assert_eq!(bench.db.borrow().events, ["due", "due", "lease"]);
    assert_eq!(folded(&bench), 0);
    Ok(())
}


#[tokio::test]
async fn a_round_whose_first_alert_ended_the_lane_tries_no_count() -> TestResult {
    let mut bench = quiet_bench()?;
    flood(&bench, 1..=TEN);
    step(&bench, COUNT_AFTER).await;
    add(&bench, stored(&bench, DECOY, "pc2", ""));
    for send in [down, all_mute as oncall::types::SendFn] {
        bench.run.send = send;
        bench.db.borrow_mut().events.clear();
        step(&bench, INTERVAL).await;
        assert!(!bench.db.borrow().events.contains(&"owed"));
    }
    Ok(())
}


#[tokio::test]
async fn with_a_budget_of_one_the_count_waits_until_no_alert_is_due() -> TestResult {
    let mut bench = quiet_bench()?;
    bench.run.notify.max_per_round = 1;
    flood(&bench, 1..=TEN);
    steps(&bench, FIVE, COUNT_AFTER / FIVE as i64).await;
    (1..=THREE as i64).for_each(|id| add(&bench, stored(&bench, DECOY + id, "pc2", "")));
    assert_eq!(steps(&bench, THREE, INTERVAL).await.folded, 0);
    assert_eq!(step(&bench, INTERVAL).await.folded, FIVE);
    Ok(())
}


#[tokio::test]
async fn a_message_that_did_not_leave_takes_no_place() -> TestResult {
    let mut bench = line_bench(all_refused, 0)?;
    bench.run.notify.max_attempts = NINE;
    flood(&bench, 1..=TEN);
    assert_eq!(steps(&bench, ATTEMPTS, INTERVAL).await.failed, ATTEMPTS * FIVE);
    bench.run.send = down;
    steps(&bench, FIVE, INTERVAL).await;
    bench.run.send = fine;
    assert_eq!(step(&bench, INTERVAL).await.sent, FIVE);
    assert_eq!(step(&bench, INTERVAL).await.sent, 0);
    Ok(())
}


#[tokio::test]
async fn a_clock_set_back_a_year_holds_neither_a_message_nor_a_count() -> TestResult {
    let bench = quiet_bench()?;
    flood(&bench, 1..=FIVE as i64);
    step(&bench, 0).await;
    pass(&bench, -YEAR);
    flood(&bench, SIX as i64..=TWENTY);
    assert_eq!(step(&bench, INTERVAL).await.sent, FIVE);
    let future = bench.clock.get() + lasting(HOUR);
    bench.db.borrow_mut().alerts.iter_mut().for_each(|kept| kept.opened = future);
    let counted = step(&bench, INTERVAL).await;
    assert_eq!((counted.sent, counted.folded), (1, TEN as usize));
    Ok(())
}


#[tokio::test]
async fn an_alert_already_counted_is_not_among_the_late_ones() -> TestResult {
    let mut bench = quiet_bench()?;
    flood(&bench, 1..=TEN);
    step(&bench, COUNT_AFTER).await;
    step(&bench, INTERVAL).await;
    bench.run.send = down;
    (1..=THREE as i64).for_each(|id| add(&bench, stored(&bench, DECOY + id, "pc2", "")));
    step(&bench, COUNT_AFTER).await;
    bench.run.send = fine;
    step(&bench, INTERVAL).await;
    let told = messages(&bench)?;
    assert_eq!(told.iter().filter(|text| text.ends_with(": 3 alerts are late")).count(), 1, "{told:?}");
    Ok(())
}


#[tokio::test]
async fn a_new_number_in_the_settings_is_used_at_the_next_round() -> TestResult {
    let mut bench = quiet_bench()?;
    bench.run.notify.max_same_per_hour = TWO;
    flood(&bench, 1..=TEN);
    assert_eq!(step(&bench, INTERVAL).await.sent, TWO);
    bench.run.notify.max_same_per_hour = FOUR;
    assert_eq!(step(&bench, INTERVAL).await.sent, TWO);
    assert_eq!(step(&bench, INTERVAL).await.sent, 0);
    Ok(())
}


#[tokio::test]
async fn an_alert_closed_by_a_person_is_neither_sent_nor_counted() -> TestResult {
    let bench = quiet_bench()?;
    flood(&bench, 1..=TEN);
    let now = bench.clock.get();
    bench
        .db
        .borrow_mut()
        .alerts
        .iter_mut()
        .filter(|kept| kept.id > FIVE as i64 + SECOND)
        .for_each(|kept| kept.triage = Some(("closed", "sam", now)));
    step(&bench, COUNT_AFTER).await;
    step(&bench, INTERVAL).await;
    assert_eq!(counts(&bench)?, ["2 others: rule.a"]);
    Ok(())
}


#[tokio::test]
async fn the_group_that_waits_longest_is_counted_first_and_one_a_round() -> TestResult {
    let bench = quiet_bench()?;
    (1..=TEN).for_each(|id| add(&bench, stored(&bench, id, "pc2", "")));
    steps(&bench, TWO, INTERVAL).await;
    pass(&bench, MINUTE);
    (TEN + 1..=TWENTY).for_each(|id| {
        add(
            &bench,
            StoredAlert {
                raised: Some(("rule.b", "high")),
                ..stored(&bench, id, PC1, "")
            },
        );
    });
    step(&bench, COUNT_AFTER).await;
    steps(&bench, TWO, INTERVAL).await;
    assert_eq!(counts(&bench)?, ["5 others: rule.a", "5 others: rule.b"]);
    Ok(())
}


#[tokio::test]
async fn the_count_in_french_names_the_known_title_of_the_rule() -> TestResult {
    let bench = quiet_bench()?;
    bench.language.set(Language::French);
    (1..=SIX as i64).for_each(|id| {
        add(
            &bench,
            StoredAlert {
                raised: Some(("known.rule", "high")),
                ..stored(&bench, id, PC1, "")
            },
        );
    });
    step(&bench, COUNT_AFTER).await;
    step(&bench, INTERVAL).await;
    assert_eq!(messages(&bench)?.last().map(String::as_str), Some("1 autre : Titre connu"));
    Ok(())
}


fn group(name: usize) -> Group {
    Group {
        rule: "rule.a".to_owned(),
        machine: format!("a:pc{name}"),
        level: "high".to_owned(),
    }
}


fn channel() -> Channel {
    Channel {
        name: "pager".to_owned(),
        tenant: "acme".to_owned(),
        kind: ChannelKind::Webhook,
        target: "https://localhost/hook".to_owned(),
        secret_file: None,
    }
}


fn waiting(name: usize, last_try: DateTime<Utc>) -> CountWait {
    CountWait {
        group: group(name),
        wait: Held {
            alert: 0,
            tries: 1,
            last_try,
        },
    }
}


#[test]
fn a_full_list_of_waiting_counts_lets_only_its_own_groups_be_tried() -> TestResult {
    let now = DateTime::from_timestamp(YEAR, 0).ok_or("no time")?;
    let old = now - lasting(MINUTE);
    let mut kept = new_memory(&channel());
    let free = count_pick(&kept, now).ok_or("no read")?;
    assert_eq!((free.groups, free.only), (Vec::new(), false));
    kept.counts = (1..MAX_COUNT_WAITS).map(|name| waiting(name, now)).collect();
    kept.counts.push(waiting(0, old));
    let full = count_pick(&kept, now).ok_or("no read")?;
    assert_eq!((full.groups, full.only), (vec![group(0)], true));
    forget_counts(&mut kept, now);
    assert_eq!(kept.counts.len(), MAX_COUNT_WAITS - 1);
    let left = count_pick(&kept, now).ok_or("no read")?;
    assert_eq!((left.groups.len(), left.only), (MAX_COUNT_WAITS - 1, false));
    kept.counts.push(waiting(0, now));
    assert_eq!(count_pick(&kept, now), None);
    kept.counts = vec![waiting(1, old), waiting(TWO, now)];
    let one = count_pick(&kept, now).ok_or("no read")?;
    assert_eq!((one.groups, one.only), (vec![group(TWO)], false));
    Ok(())
}


#[test]
fn each_end_of_a_count_leaves_what_it_must() -> TestResult {
    let now = DateTime::from_timestamp(YEAR, 0).ok_or("no time")?;
    let mut kept = new_memory(&channel());
    kept.counts.push(waiting(TWO, now));
    let refused = Attempt::Failed(FailureReason::SenderFailed);
    let ends = [
        (Attempt::RateLimited, false, false),
        (Attempt::Away(Absence::Unreachable), false, false),
        (Attempt::Away(Absence::Untrusted), false, false),
        (refused, false, false),
        (Attempt::Away(Absence::Unanswered), false, false),
        (Attempt::Sent, false, true),
        (refused, false, false),
    ];
    let mut tries = Vec::new();
    for (attempted, marked, told) in ends {
        assert_eq!(note_count(&mut kept, &group(1), attempted, marked, THREE, now), told);
        tries.push(
            kept.counts
                .iter()
                .find(|entry| entry.group == group(1))
                .map_or(0, |entry| entry.wait.tries),
        );
    }
    assert_eq!(tries, [0, 0, 0, 1, SECOND as u32, THREE as u32, FOUR as u32]);
    assert!(!note_count(&mut kept, &group(1), Attempt::Sent, true, THREE, now));
    assert_eq!(kept.counts, [waiting(TWO, now)]);
    Ok(())
}


#[tokio::test]
async fn a_changed_channel_file_ends_the_wait_of_its_counts() -> TestResult {
    let mut bench = line_bench(count_refused, 0)?;
    flood(&bench, 1..=TEN);
    step(&bench, COUNT_AFTER).await;
    step(&bench, INTERVAL).await;
    assert_eq!(folded(&bench), 0);
    bench.run.send = fine;
    assert_eq!(step(&bench, INTERVAL).await.folded, 0);
    write_channel(bench.dir.path(), "discord.yaml", "pager", "acme", "webhook", TWO as u16)?;
    assert_eq!(step(&bench, INTERVAL).await.folded, FIVE);
    Ok(())
}


#[test]
fn an_owed_row_needs_every_column() -> TestResult {
    let full: Row = vec![
        Cell::Int(SECOND),
        Cell::Time(DateTime::from_timestamp(YEAR, 0)),
        Cell::Text("rule.a".to_owned()),
        Cell::Text("high".to_owned()),
        Cell::Text(PC1.to_owned()),
        Cell::Text("host".to_owned()),
        Cell::Text("a:pc1".to_owned()),
        Cell::Text("[1,2]".to_owned()),
    ];
    let owed = owed_of_row(&full)?;
    assert_eq!((owed.count, &owed.group), (TWO, &group(1)));
    assert_eq!((owed.agent.as_str(), owed.host.as_str(), owed.alerts.as_str()), (PC1, "host", "[1,2]"));
    for (column, _cell) in full.iter().enumerate() {
        let mut broken = full.clone();
        *broken.get_mut(column).ok_or("no column")? = Cell::Unreadable;
        assert!(owed_of_row(&broken).is_err(), "column {column}");
    }
    for (column, cell) in [(0, Cell::Int(-1)), (1, Cell::Time(None))] {
        let mut wrong = full.clone();
        *wrong.get_mut(column).ok_or("no column")? = cell;
        assert!(owed_of_row(&wrong).is_err(), "column {column}");
    }
    assert_eq!(
        groups_text(&[group(1), group(TWO)]),
        "[[\"rule.a\",\"a:pc1\",\"high\"],[\"rule.a\",\"a:pc2\",\"high\"]]"
    );
    Ok(())
}


#[tokio::test]
async fn while_every_place_of_the_waiting_counts_is_taken_no_other_count_is_read() -> TestResult {
    let bench = quiet_bench()?;
    flood(&bench, 1..=TEN);
    step(&bench, COUNT_AFTER).await;
    let now = bench.clock.get();
    bench.memory.borrow_mut().values_mut().for_each(|kept| {
        kept.counts = (TWO..TWO + MAX_COUNT_WAITS).map(|name| waiting(name, now)).collect();
    });
    bench.db.borrow_mut().events.clear();
    assert_eq!(step(&bench, MINUTE).await.folded, 0);
    assert_eq!(bench.db.borrow().events, ["due"]);
    assert_eq!(step(&bench, INTERVAL).await.folded, 0);
    assert!(bench.memory.borrow().values().all(|kept| kept.counts.is_empty()));
    assert_eq!(step(&bench, INTERVAL).await.folded, FIVE);
    Ok(())
}


#[tokio::test]
async fn the_long_read_runs_only_when_a_group_has_no_place_left() -> TestResult {
    let bench = quiet_bench()?;
    flood(&bench, 1..=FOUR as i64);
    step(&bench, INTERVAL).await;
    assert!(!bench.db.borrow().events.contains(&"owed"));
    flood(&bench, FIVE as i64..=TEN);
    step(&bench, COUNT_AFTER).await;
    for wrong in [Vec::new(), vec![vec![Cell::Text("x".to_owned())]]] {
        bench.db.borrow_mut().crowded_answer = Some(wrong);
        bench.db.borrow_mut().events.clear();
        let (counts, log) = captured(step(&bench, INTERVAL)).await?;
        assert_eq!((counts.folded, bench.db.borrow().events.contains(&"owed")), (0, false));
        assert!(log.contains("the count of the alerts without a message cannot be read"), "{log}");
    }
    bench.db.borrow_mut().crowded_answer = None;
    assert_eq!(step(&bench, INTERVAL).await.folded, FIVE);
    Ok(())
}


#[tokio::test]
async fn a_receiver_that_takes_the_count_and_never_answers_gets_seven_copies_until_the_places_are_back() -> TestResult {
    let mut bench = line_bench(count_mute, 0)?;
    bench.run.notify.max_same_per_hour = FIVE;
    flood(&bench, 1..=TEN);
    step(&bench, COUNT_AFTER).await;
    let tried = count_tries(&bench, ((HOUR - COUNT_AFTER) / INTERVAL) as usize).await?;
    let double = SECOND * MINUTE;
    let waits: Vec<i64> = tried.iter().zip(tried.iter().skip(1)).map(|(before, after)| after - before).collect();
    let longest = (FIVE * THREE) as i64 * MINUTE;
    assert_eq!(waits, [MINUTE, double, double * SECOND, double * FOUR as i64, longest, longest]);
    assert_eq!(folded(&bench), 0);
    Ok(())
}


#[tokio::test]
async fn a_clock_an_hour_ahead_gives_the_places_back_and_an_hour_behind_never_holds_an_alert() -> TestResult {
    let bench = quiet_bench()?;
    flood(&bench, 1..=TEN);
    step(&bench, INTERVAL).await;
    pass(&bench, HOUR);
    assert_eq!(step(&bench, INTERVAL).await.sent, FIVE);
    pass(&bench, -SECOND * HOUR);
    flood(&bench, TEN + 1..=TEN + SECOND);
    assert_eq!(step(&bench, INTERVAL).await.sent, TWO);
    Ok(())
}


#[tokio::test]
async fn a_mark_whose_answer_cannot_be_read_makes_the_count_wait() -> TestResult {
    for wrong in [Vec::new(), vec![vec![Cell::Int(-1)]], vec![vec![Cell::Unreadable]]] {
        let bench = quiet_bench()?;
        flood(&bench, 1..=TEN);
        step(&bench, COUNT_AFTER).await;
        bench.db.borrow_mut().fold_answer = Some(wrong);
        let (counted, log) = captured(step(&bench, INTERVAL)).await?;
        assert_eq!((counted.sent, counted.folded), (1, 0));
        assert!(log.contains("the counted alerts could not be recorded"), "{log}");
        assert_eq!(step(&bench, INTERVAL).await, DispatchCounts::default());
    }
    Ok(())
}


#[tokio::test]
async fn a_count_takes_a_send_of_the_round() -> TestResult {
    let mut bench = quiet_bench()?;
    flood(&bench, 1..=TEN);
    step(&bench, COUNT_AFTER).await;
    bench.run.notify.max_per_round = TWO;
    (1..=THREE as i64).for_each(|id| add(&bench, stored(&bench, DECOY + id, "pc2", "")));
    let round = step(&bench, INTERVAL).await;
    assert_eq!((round.sent, round.folded), (TWO, FIVE));
    assert_eq!(step(&bench, INTERVAL).await.sent, TWO);
    Ok(())
}


#[tokio::test]
async fn a_count_names_its_tenant_when_the_service_has_two() -> TestResult {
    let bench = quiet_bench()?;
    flood(&bench, 1..=TEN);
    step(&bench, COUNT_AFTER).await;
    step(&bench, INTERVAL).await;
    let text = std::fs::read_to_string(bench.dir.path().join("messages"))?;
    let told: Vec<&str> = text.lines().filter(|body| body.contains(" other alerts of the same kind")).collect();
    assert_eq!(told.len(), 1);
    assert!(told.iter().all(|body| body.contains("Tenant: acme")), "{told:?}");
    Ok(())
}


#[tokio::test]
async fn a_count_is_the_turn_of_its_channel_and_the_other_channel_keeps_its_own() -> TestResult {
    let mut bench = quiet_bench()?;
    write_channel(bench.dir.path(), "third.yaml", "third", "beta", "webhook", 1)?;
    flood(&bench, 1..=TEN);
    step(&bench, COUNT_AFTER).await;
    bench.run.notify.channels.push("third.yaml".to_owned());
    bench.run.notify.max_per_round = TWO + TWO;
    (1..=THREE as i64).for_each(|id| {
        add(&bench, stored(&bench, DECOY + id, "pc2", ""));
        let other = stored(&bench, DECOY + TEN + id, "pc3", "");
        add(&bench, StoredAlert { tenant: "beta", ..other });
    });
    bench.rounds.set(0);
    let round = step(&bench, INTERVAL).await;
    let sent = |channel: &str, first: i64| {
        let db = bench.db.borrow();
        (first + 1..=first + THREE as i64)
            .map(|id| count_notes(&db, id, channel, "sent"))
            .sum::<i64>()
    };
    assert_eq!((round.sent, round.folded), (TWO + TWO, FIVE));
    assert_eq!((sent("pager", DECOY), sent("third", DECOY + TEN)), (1, TWO as i64));
    Ok(())
}
