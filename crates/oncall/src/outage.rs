//! What the dispatch remembers between two rounds, in the memory of the process only: the alerts whose delivery is not known, and since when a channel is away.

use crate::dispatch::NamedChannel;
use crate::limits::{AWAY_LINE_SECONDS, CERTIFICATE_LINE_SECONDS, FIRST_WAIT_SECONDS, MAX_HELD_ALERTS, MAX_WAIT_SECONDS, WAIT_FACTOR};
use crate::model::Channel;
use crate::types::DispatchMemory;
use chrono::{DateTime, Utc};
use std::collections::BTreeSet;


pub const FULL_LINE: &str = "has the most alerts of unknown delivery: no other alert is sent before one of them ends";


/// Why no answer came: nothing was sent (no connection, or a refused certificate), or the message may have been delivered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Absence {
    Unreachable,
    Untrusted,
    Unanswered,
}


/// An alert that may have been delivered already, sent again only after a wait that grows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Held {
    pub alert: i64,
    pub tries: u32,
    pub last_try: DateTime<Utc>,
}


/// `told` is true once the log said that the channel is away.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Away {
    pub since: DateTime<Utc>,
    pub told: bool,
}


/// The channel as it was read: `held` belongs to that content.
#[derive(Clone)]
pub struct ChannelMemory {
    pub channel: Channel,
    pub held: Vec<Held>,
    pub away: Option<Away>,
    pub last_told: Option<DateTime<Utc>>,
    pub last_full: Option<DateTime<Utc>>,
}


/// The ids a due read leaves out or, when `only` is set, the only ones it reads; `ripe` are the held alerts it can return.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Pick {
    pub alerts: Vec<i64>,
    pub only: bool,
    pub ripe: Vec<i64>,
}


pub fn new_memory(channel: &Channel) -> ChannelMemory {
    ChannelMemory {
        channel: channel.clone(),
        held: Vec::new(),
        away: None,
        last_told: None,
        last_full: None,
    }
}


/// The memory of one channel; when the content of its file changed, its held alerts are tried again at once.
pub fn memory_of<'memory>(memory: &'memory mut DispatchMemory, item: &NamedChannel) -> &'memory mut ChannelMemory {
    let kept = memory.entry(item.file.clone()).or_insert_with(|| new_memory(&item.channel));
    if kept.channel != item.channel {
        kept.channel = item.channel.clone();
        kept.held.clear();
    }
    kept
}


/// Whole seconds from `past` to `now`, or `None` when the clock went back before `past`.
pub fn elapsed(past: DateTime<Utc>, now: DateTime<Utc>) -> Option<i64> {
    (now >= past).then(|| now.signed_duration_since(past).num_seconds())
}


pub fn wait_seconds(tries: u32) -> i64 {
    WAIT_FACTOR
        .saturating_pow(tries.saturating_sub(1))
        .saturating_mul(FIRST_WAIT_SECONDS)
        .min(MAX_WAIT_SECONDS)
}


/// A clock that went back before the last try ends the wait: a wait never lasts longer than `MAX_WAIT_SECONDS`.
pub fn is_ripe(held: &Held, now: DateTime<Utc>) -> bool {
    elapsed(held.last_try, now).is_none_or(|seconds| seconds >= wait_seconds(held.tries))
}


/// `None`: the list is full and none of it is due again, so the lane neither reads nor sends.
pub fn pick(kept: &[Held], now: DateTime<Utc>) -> Option<Pick> {
    let (ripe, waiting): (Vec<&Held>, Vec<&Held>) = kept.iter().partition(|held| is_ripe(held, now));
    let ids = |list: &[&Held]| list.iter().map(|held| held.alert).collect::<Vec<i64>>();
    let only = kept.len() >= MAX_HELD_ALERTS;
    (!only || !ripe.is_empty()).then(|| Pick {
        alerts: if only { ids(&ripe) } else { ids(&waiting) },
        only,
        ripe: ids(&ripe),
    })
}


/// A ripe alert that the read could have returned and did not is no longer due: resolved, or its rows changed. `rows` is the length of the page.
pub fn forget_gone(kept: &mut ChannelMemory, picked: &Pick, page: &[i64], rows: usize, limit: usize) {
    let seen: BTreeSet<i64> = page.iter().copied().collect();
    let covered = |alert: i64| rows < limit || seen.last().is_some_and(|last| alert < *last);
    kept.held
        .retain(|held| !picked.ripe.contains(&held.alert) || seen.contains(&held.alert) || !covered(held.alert));
}


pub fn forget_alert(kept: &mut ChannelMemory, alert: i64) {
    kept.held.retain(|held| held.alert != alert);
}


/// Counts one more try of the alert. True when this made the list full and no line said so in the last `AWAY_LINE_SECONDS`.
pub fn hold_alert(kept: &mut ChannelMemory, alert: i64, now: DateTime<Utc>) -> bool {
    let tries = kept.held.iter().find(|held| held.alert == alert).map_or(0, |held| held.tries);
    forget_alert(kept, alert);
    kept.held.push(Held {
        alert,
        tries: tries.saturating_add(1),
        last_try: now,
    });
    let full = tries == 0 && kept.held.len() >= MAX_HELD_ALERTS && line_due(kept.last_full, now, AWAY_LINE_SECONDS);
    if full {
        kept.last_full = Some(now);
    }
    full
}


pub fn line_due(last: Option<DateTime<Utc>>, now: DateTime<Utc>, seconds: i64) -> bool {
    last.and_then(|past| elapsed(past, now)).is_none_or(|passed| passed >= seconds)
}


/// Fixed words: nothing of the target, of the receiver or of its answer.
pub fn absence_text(absence: Absence) -> &'static str {
    match absence {
        Absence::Unreachable => "takes no message (not reachable, nothing was sent): the alerts wait",
        Absence::Untrusted => "takes no message (its certificate is refused, nothing was sent): the alerts wait",
        Absence::Unanswered => "does not confirm a message (it may have been delivered and can come twice): the alerts wait",
    }
}


/// The line to log, if one is due: the start of an absence once, and a certificate that stays refused every hour.
pub fn note_away(kept: &mut ChannelMemory, absence: Absence, now: DateTime<Utc>) -> Option<&'static str> {
    let away = kept.away.unwrap_or(Away { since: now, told: false });
    let due = if away.told {
        absence == Absence::Untrusted && line_due(kept.last_told, now, CERTIFICATE_LINE_SECONDS)
    } else {
        line_due(kept.last_told, now, AWAY_LINE_SECONDS)
    };
    kept.away = Some(Away {
        since: away.since,
        told: away.told || due,
    });
    if due {
        kept.last_told = Some(now);
    }
    due.then(|| absence_text(absence))
}


/// The channel answered: the line to log when its absence was told.
pub fn back_line(kept: &mut ChannelMemory, now: DateTime<Utc>) -> Option<String> {
    kept.away.take().filter(|away| away.told).map(|away| {
        let seconds = elapsed(away.since, now).unwrap_or(0);
        format!("takes messages again after {seconds} s")
    })
}
