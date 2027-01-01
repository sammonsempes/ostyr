//! What the dispatch remembers between two rounds, in the memory of the process only: the alerts whose delivery is not known, and since when a channel is away.

use crate::burst::CountWait;
use crate::dispatch::NamedChannel;
use crate::late::{Cut, Owed};
use crate::limits::{
    AWAY_LINE_SECONDS, CERTIFICATE_LINE_SECONDS, FIRST_WAIT_SECONDS, FULL_LINE_SECONDS, MAX_HELD_ALERTS, MAX_WAIT_SECONDS, NEWCOMER_PAUSE_SECONDS,
    SWEEP_SECONDS, WAIT_FACTOR,
};
use crate::model::Channel;
use crate::types::DispatchMemory;
use chrono::{DateTime, Utc};
use std::collections::BTreeSet;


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


/// `told` is the class that the log named, once it said that the channel is away.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Away {
    pub since: DateTime<Utc>,
    pub told: Option<Absence>,
}


/// Where the lane is among the alerts that are not held while the list is full: `highest` is the highest id ever tried, `cursor` the last older one.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Newcomers {
    pub highest: i64,
    pub cursor: i64,
    pub swept: Option<DateTime<Utc>>,
    pub paused: Option<DateTime<Utc>>,
    pub older_first: bool,
}


/// The channel as it was read: `held`, `newcomers` and `counts` belong to that content. `looked` is true once the ledger was read for a cut older than the process, `held_turn` when a due held alert goes next.
#[derive(Clone)]
pub struct ChannelMemory {
    pub channel: Channel,
    pub held: Vec<Held>,
    pub newcomers: Newcomers,
    pub away: Option<Away>,
    pub last_told: Option<DateTime<Utc>>,
    pub last_full: Option<DateTime<Utc>>,
    pub cut: Option<Cut>,
    pub owed: Option<Owed>,
    pub looked: bool,
    pub held_turn: bool,
    pub counts: Vec<CountWait>,
}


/// Which due alerts one read returns: every one that is not held, the newest never tried, the older ones after the cursor, or the held ones alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PickKind {
    Free,
    Newest,
    Older,
    Held,
}


/// `alerts` are the held ids a read leaves out, or the only ones it returns (`Held`); ids are above `after` and at most `up_to`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pick {
    pub kind: PickKind,
    pub alerts: Vec<i64>,
    pub after: i64,
    pub up_to: i64,
}


pub fn new_memory(channel: &Channel) -> ChannelMemory {
    ChannelMemory {
        channel: channel.clone(),
        held: Vec::new(),
        newcomers: Newcomers::default(),
        away: None,
        last_told: None,
        last_full: None,
        cut: None,
        owed: None,
        looked: false,
        held_turn: false,
        counts: Vec::new(),
    }
}


/// The memory of one channel; when the content of its file changed, its held alerts and counts are tried again at once.
pub fn memory_of<'memory>(memory: &'memory mut DispatchMemory, item: &NamedChannel) -> &'memory mut ChannelMemory {
    let kept = memory.entry(item.file.clone()).or_insert_with(|| new_memory(&item.channel));
    if kept.channel != item.channel {
        kept.channel = item.channel.clone();
        kept.held.clear();
        kept.counts.clear();
        kept.newcomers = Newcomers::default();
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


pub fn is_full(kept: &ChannelMemory) -> bool {
    kept.held.len() >= MAX_HELD_ALERTS
}


/// The held alerts whose wait is over.
pub fn ripe_pick(kept: &ChannelMemory, now: DateTime<Utc>) -> Pick {
    Pick {
        kind: PickKind::Held,
        alerts: kept.held.iter().filter(|held| is_ripe(held, now)).map(|held| held.alert).collect(),
        after: 0,
        up_to: i64::MAX,
    }
}


/// The reads of the alerts that are not held, in the order they are tried: all of them or, with a full list, none during the pause, then the newest and the older ones in turn.
pub fn newcomer_picks(kept: &mut ChannelMemory, now: DateTime<Utc>) -> Vec<Pick> {
    let alerts: Vec<i64> = kept.held.iter().map(|held| held.alert).collect();
    let pick = |kind: PickKind, after: i64, up_to: i64| Pick {
        kind,
        alerts: alerts.clone(),
        after,
        up_to,
    };
    if !is_full(kept) {
        vec![pick(PickKind::Free, 0, i64::MAX)]
    } else if line_due(kept.newcomers.paused, now, NEWCOMER_PAUSE_SECONDS) {
        kept.newcomers.swept.get_or_insert(now);
        let newest = pick(PickKind::Newest, kept.newcomers.highest, i64::MAX);
        let older = pick(PickKind::Older, kept.newcomers.cursor, kept.newcomers.highest);
        let older_first = kept.newcomers.older_first;
        kept.newcomers.older_first = !older_first;
        if older_first {
            vec![older, newest]
        } else {
            vec![newest, older]
        }
    } else {
        Vec::new()
    }
}


/// No older alert is left after the cursor: it goes back to the first one, at most every `SWEEP_SECONDS`.
pub fn end_sweep(kept: &mut ChannelMemory, now: DateTime<Utc>) {
    if line_due(kept.newcomers.swept, now, SWEEP_SECONDS) {
        kept.newcomers.swept = Some(now);
        kept.newcomers.cursor = 0;
    }
}


/// Moves the marks of the alerts that are not held past one that was tried.
pub fn note_try(kept: &mut ChannelMemory, alert: i64) {
    if alert > kept.newcomers.highest {
        kept.newcomers.highest = alert;
    } else if is_full(kept) && !is_held(kept, alert) {
        kept.newcomers.cursor = alert;
    }
}


/// A ripe alert that the read could have returned and did not is no longer due: resolved, or its rows changed. `rows` is the length of the page.
pub fn forget_gone(kept: &mut ChannelMemory, ripe: &[i64], page: &[i64], rows: usize, limit: usize) {
    let seen: BTreeSet<i64> = page.iter().copied().collect();
    let covered = |alert: i64| rows < limit || seen.last().is_some_and(|last| alert < *last);
    kept.held
        .retain(|held| !ripe.contains(&held.alert) || seen.contains(&held.alert) || !covered(held.alert));
}


pub fn is_held(kept: &ChannelMemory, alert: i64) -> bool {
    kept.held.iter().any(|held| held.alert == alert)
}


pub fn forget_alert(kept: &mut ChannelMemory, alert: i64) {
    kept.held.retain(|held| held.alert != alert);
}


/// Counts one more try of the alert, true when it has a place in the list; with a full list a new one takes none and starts the pause of such tries.
pub fn hold_alert(kept: &mut ChannelMemory, alert: i64, now: DateTime<Utc>) -> bool {
    let tries = kept.held.iter().find(|held| held.alert == alert).map_or(0, |held| held.tries);
    let placed = tries > 0 || !is_full(kept);
    if placed {
        forget_alert(kept, alert);
        kept.held.push(Held {
            alert,
            tries: tries.saturating_add(1),
            last_try: now,
        });
    } else {
        kept.newcomers.paused = Some(now);
    }
    placed
}


/// The line to log while the list is full: when it becomes full, then every hour.
pub fn full_line(kept: &mut ChannelMemory, now: DateTime<Utc>) -> Option<String> {
    let due = is_full(kept) && line_due(kept.last_full, now, FULL_LINE_SECONDS);
    due.then(|| {
        kept.last_full = Some(now);
        let held = kept.held.len();
        format!("holds {held} alerts of unknown delivery, its most: after one that fails, the others wait {NEWCOMER_PAUSE_SECONDS} s")
    })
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


/// The line to log, if one is due: the start of an absence, once more if a message may then have been delivered, and a certificate that stays refused every hour.
pub fn note_away(kept: &mut ChannelMemory, absence: Absence, now: DateTime<Utc>) -> Option<&'static str> {
    let away = kept.away.unwrap_or(Away { since: now, told: None });
    let due = match away.told {
        None => line_due(kept.last_told, now, AWAY_LINE_SECONDS),
        Some(told) => {
            (absence == Absence::Unanswered && told != Absence::Unanswered)
                || (absence == Absence::Untrusted && line_due(kept.last_told, now, CERTIFICATE_LINE_SECONDS))
        }
    };
    if due {
        kept.last_told = Some(now);
    }
    let told = if due && away.told != Some(Absence::Unanswered) {
        Some(absence)
    } else {
        away.told
    };
    kept.away = Some(Away { since: away.since, told });
    due.then(|| absence_text(absence))
}


/// The channel answered: the line to log when its absence was told.
pub fn back_line(kept: &mut ChannelMemory, now: DateTime<Utc>) -> Option<String> {
    kept.away.take().filter(|away| away.told.is_some()).map(|away| {
        let seconds = elapsed(away.since, now).unwrap_or(0);
        format!("takes messages again after {seconds} s")
    })
}
