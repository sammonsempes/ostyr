//! A burst of alerts: how many of one group get a message of their own in an hour, and the one message that counts the others.

use crate::alert_source::{clean_cut, non_empty};
use crate::dispatch::{Attempt, Due};
use crate::error::StoreError;
use crate::late::LINE_KEY;
use crate::limits::{COUNT_AFTER_SECONDS, MAX_COUNT_WAITS, MAX_SHOWN_NAME_CHARS, SAME_WINDOW_SECONDS};
use crate::message::list_link_of;
use crate::model::{AlertNotice, Wording};
use crate::outage::{is_ripe, Absence, ChannelMemory, Held};
use crate::rows::{cell_int, cell_text, cell_time};
use crate::types::Row;
use crate::words::{moment, word, Text};
use alert_meanings::lookup::{entry_of, words_of};
use alert_meanings::model::Language;
use chrono::{DateTime, TimeDelta, Utc};
use std::collections::{BTreeMap, BTreeSet, VecDeque};


/// The alerts of one rule and level from one machine. `machine` is `a:` and the id of the certificate, else `h:` and the host that the event claims, else empty.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Group {
    pub rule: String,
    pub machine: String,
    pub level: String,
}


/// A group whose count did not leave, or left without its rows: it waits like an alert of unknown delivery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CountWait {
    pub group: Group,
    pub wait: Held,
}


/// The groups that the read of an owed count leaves out, or the only ones it returns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CountPick {
    pub groups: Vec<Group>,
    pub only: bool,
}


/// The count owed to one group: `since` is when the first of its alerts was opened, `alerts` the JSON list of the ids counted. `agent` and `host` are empty when there is none, `host` also when the alerts have several.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwedCount {
    pub count: usize,
    pub since: DateTime<Utc>,
    pub group: Group,
    pub agent: String,
    pub host: String,
    pub alerts: String,
}


pub const OWED_COUNT: usize = 0;


pub const OWED_SINCE: usize = 1;


pub const OWED_RULE: usize = 2;


pub const OWED_LEVEL: usize = 3;


pub const OWED_AGENT: usize = 4;


pub const OWED_HOST: usize = 5;


pub const OWED_MACHINE: usize = 6;


pub const OWED_ALERTS: usize = 7;


fn before(now: DateTime<Utc>, seconds: i64) -> DateTime<Utc> {
    now.checked_sub_signed(TimeDelta::seconds(seconds)).unwrap_or(now)
}


/// The messages after this time are in the hour.
pub fn hour_start(now: DateTime<Utc>) -> DateTime<Utc> {
    before(now, SAME_WINDOW_SECONDS)
}


/// An alert opened at this time or before has waited long enough for the others to be counted.
pub fn count_bound(now: DateTime<Utc>) -> DateTime<Utc> {
    before(now, COUNT_AFTER_SECONDS)
}


/// Keeps, over both queues, the oldest alerts of each group that still have a place among its `most` messages of the hour; the others are still due. An alert without a group always stays.
pub fn keep_within(newcomers: &mut VecDeque<Due>, held: &mut VecDeque<Due>, most: usize) {
    let mut ordered: Vec<&Due> = newcomers.iter().chain(held.iter()).collect();
    ordered.sort_by_key(|due| due.alert);
    let mut taken: BTreeMap<&Group, usize> = BTreeMap::new();
    let over: BTreeSet<i64> = ordered
        .into_iter()
        .filter(|due| {
            due.group.as_ref().is_some_and(|group| {
                let used = taken.entry(group).or_insert(due.told);
                *used += 1;
                *used > most
            })
        })
        .map(|due| due.alert)
        .collect();
    newcomers.retain(|due| !over.contains(&due.alert));
    held.retain(|due| !over.contains(&due.alert));
}


/// Which groups the next count may be about: all but those that wait or, with a full list, only those of the list whose wait is over; `None` when there is none.
pub fn count_pick(kept: &ChannelMemory, now: DateTime<Utc>) -> Option<CountPick> {
    let only = kept.counts.len() >= MAX_COUNT_WAITS;
    let groups: Vec<Group> = kept
        .counts
        .iter()
        .filter(|entry| is_ripe(&entry.wait, now) == only)
        .map(|entry| entry.group.clone())
        .collect();
    (!only || !groups.is_empty()).then_some(CountPick { groups, only })
}


/// No group is owed a count: those whose wait is over were read too, so nothing is left to try for them.
pub fn forget_counts(kept: &mut ChannelMemory, now: DateTime<Utc>) {
    kept.counts.retain(|entry| !is_ripe(&entry.wait, now));
}


/// What one try of a count leaves of it, true when it was the try number `max_attempts`: it is never given up. `marked` when its alerts have their rows. Without a connection, or after a 429, it is tried at the next round.
pub fn note_count(kept: &mut ChannelMemory, group: &Group, attempted: Attempt, marked: bool, max_attempts: usize, now: DateTime<Utc>) -> bool {
    match attempted {
        Attempt::RateLimited | Attempt::Away(Absence::Unreachable | Absence::Untrusted) => false,
        Attempt::Sent if marked => {
            kept.counts.retain(|entry| entry.group != *group);
            false
        }
        Attempt::Sent | Attempt::Failed(_) | Attempt::Away(Absence::Unanswered) => {
            let last = kept.counts.iter().find(|entry| entry.group == *group);
            let tries = last.map_or(1, |entry| entry.wait.tries.saturating_add(1));
            kept.counts.retain(|entry| entry.group != *group);
            kept.counts.push(CountWait {
                group: group.clone(),
                wait: Held {
                    alert: LINE_KEY,
                    tries,
                    last_try: now,
                },
            });
            tries as usize == max_attempts
        }
    }
}


pub fn owed_of_row(row: &Row) -> Result<OwedCount, StoreError> {
    let text = |index: usize, column: &'static str| cell_text(row, index, column).map(str::to_owned);
    Ok(OwedCount {
        count: usize::try_from(cell_int(row, OWED_COUNT, "counted")?).map_err(|_negative| StoreError::BadRow { column: "counted" })?,
        since: cell_time(row, OWED_SINCE, "oldest counted")?.ok_or(StoreError::BadRow { column: "oldest counted" })?,
        group: Group {
            rule: text(OWED_RULE, "rule_id")?,
            machine: text(OWED_MACHINE, "machine")?,
            level: text(OWED_LEVEL, "level")?,
        },
        agent: text(OWED_AGENT, "agent_id")?,
        host: text(OWED_HOST, "host")?,
        alerts: text(OWED_ALERTS, "alerts")?,
    })
}


/// The groups as the statement reads them.
pub fn groups_text(groups: &[Group]) -> String {
    let listed: Vec<Vec<&str>> = groups
        .iter()
        .map(|group| vec![group.rule.as_str(), group.machine.as_str(), group.level.as_str()])
        .collect();
    serde_json::Value::from(listed).to_string()
}


/// The word after the number in the title.
pub fn others_title(others: usize) -> Text {
    if others == 1 {
        Text::OneOtherTitle
    } else {
        Text::ManyOthersTitle
    }
}


/// `12 other alerts of the same kind from this machine since 2026-12-26 07:51 UTC. They have no message of their own...`
pub fn count_text(owed: &OwedCount, language: Language) -> String {
    let (kind, read) = if owed.count == 1 {
        (Text::OneOther, Text::ReadOther)
    } else {
        (Text::ManyOthers, Text::ReadOthers)
    };
    let machine = if owed.group.machine.is_empty() {
        ""
    } else {
        word(Text::FromMachine, language)
    };
    format!(
        "{} {}{machine} {}. {}",
        owed.count,
        word(kind, language),
        moment(owed.since, Text::Since, language),
        word(read, language)
    )
}


/// The message that counts: the number and the title of the rule (its id when it has no words), the level, the machine, one sentence and the list of the alerts.
pub fn count_notice(tenant: &str, owed: &OwedCount, wording: &Wording<'_>, shows_tenant: bool) -> AlertNotice {
    let language = wording.language;
    let title = entry_of(wording.meanings, &owed.group.rule).and_then(|entry| words_of(entry, language).title.clone());
    let name = |text: String| clean_cut(&text, MAX_SHOWN_NAME_CHARS);
    AlertNotice {
        tenant: tenant.to_owned(),
        language,
        stored_title: title.is_none(),
        others: Some(owed.count),
        name: title.unwrap_or_else(|| name(owed.group.rule.clone())),
        level: owed.group.level.parse().ok(),
        shows_tenant,
        host: non_empty(&owed.host).or_else(|| non_empty(&owed.agent)).map(name),
        meaning: Some(count_text(owed, language)),
        link: list_link_of(wording.public_url),
        rule: Some(owed.group.rule.clone()),
        ..AlertNotice::default()
    }
}
