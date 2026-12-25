//! What the dispatch says once after an outage: since when the messages of a channel were held, and how many alerts are late.

use crate::dispatch::Attempt;
use crate::limits::{LATE_ALERT_SECONDS, LATE_NOTICE_SECONDS, MAX_LATE_COUNT};
use crate::model::AlertNotice;
use crate::outage::{elapsed, is_ripe, Absence, ChannelMemory, Held};
use crate::words::{moment, word, Text};
use alert_meanings::model::Language;
use chrono::{DateTime, TimeDelta, Utc};


/// The line has a wait of its own; no alert has this id.
pub const LINE_KEY: i64 = 0;


/// From the first message that did not leave to the first one that did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cut {
    pub since: DateTime<Utc>,
    pub until: Option<DateTime<Utc>>,
}


/// A line that has not left yet: `sent` late alerts left before it, `oldest` is when the first of them was opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Owed {
    pub since: DateTime<Utc>,
    pub until: DateTime<Utc>,
    pub oldest: DateTime<Utc>,
    pub sent: usize,
    pub wait: Option<Held>,
}


/// An owed line with its numbers: the late alerts still due, those closed meanwhile, and when the oldest due one was opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LateFacts {
    pub owed: Owed,
    pub waiting: usize,
    pub closed: usize,
    pub oldest: Option<DateTime<Utc>>,
}


/// An alert opened after this time is not late: it was opened less than `LATE_ALERT_SECONDS` before the return, or after it.
pub fn late_bound(since: DateTime<Utc>, until: DateTime<Utc>) -> DateTime<Utc> {
    let end = since.max(until);
    end.checked_sub_signed(TimeDelta::seconds(LATE_ALERT_SECONDS)).unwrap_or(end)
}


/// A message did not leave: the first start is kept until a late alert leaves.
pub fn open_cut(kept: &mut ChannelMemory, now: DateTime<Utc>) {
    let since = kept.cut.map_or(now, |cut| cut.since);
    kept.cut = Some(Cut { since, until: None });
}


/// The start that the ledger gives to a cut older than this process.
pub fn widen_cut(kept: &mut ChannelMemory, start: DateTime<Utc>) {
    kept.cut = Some(kept.cut.map_or(Cut { since: start, until: None }, |cut| Cut {
        since: cut.since.min(start),
        until: cut.until,
    }));
}


/// An alert left: the cut ends at the first one, and the first late one makes the line due; a short cut makes none.
pub fn note_sent(kept: &mut ChannelMemory, opened: DateTime<Utc>, now: DateTime<Utc>) {
    if let Some(cut) = kept.cut.take() {
        let until = cut.until.unwrap_or(now);
        let long = elapsed(cut.since, until).is_none_or(|seconds| seconds >= LATE_NOTICE_SECONDS);
        if long && opened <= late_bound(cut.since, until) {
            kept.owed = Some(Owed {
                since: kept.owed.map_or(cut.since, |owed| owed.since),
                until,
                oldest: kept.owed.map_or(opened, |owed| owed.oldest),
                sent: kept.owed.map_or(0, |owed| owed.sent),
                wait: None,
            });
        } else if long {
            kept.cut = Some(Cut {
                since: cut.since,
                until: Some(until),
            });
        }
    }
    if let Some(owed) = kept.owed.as_mut().filter(|owed| opened <= late_bound(owed.since, owed.until)) {
        owed.sent += 1;
        owed.oldest = owed.oldest.min(opened);
    }
}


/// The line may leave: its own wait is over and the last alert tried on the channel left.
pub fn line_ready(kept: &ChannelMemory, now: DateTime<Utc>) -> bool {
    kept.owed.is_some_and(|owed| owed.wait.is_none_or(|wait| is_ripe(&wait, now))) && kept.cut.is_none_or(|cut| cut.until.is_some())
}


/// What one try of the line leaves of it, true when it is dropped: only an answer other than 429, or none after the message left, counts as a try.
pub fn note_line(kept: &mut ChannelMemory, attempted: Attempt, max_attempts: usize, now: DateTime<Utc>) -> bool {
    let tries = kept.owed.and_then(|owed| owed.wait).map_or(1, |wait| wait.tries.saturating_add(1));
    let dropped = match attempted {
        Attempt::Failed(_) | Attempt::Away(Absence::Unanswered) => tries as usize >= max_attempts,
        Attempt::Sent | Attempt::RateLimited | Attempt::Away(_) => false,
    };
    if dropped || attempted == Attempt::Sent {
        kept.owed = None;
    } else if matches!(attempted, Attempt::Failed(_) | Attempt::Away(Absence::Unanswered)) {
        kept.owed = kept.owed.map(|owed| Owed {
            wait: Some(Held {
                alert: LINE_KEY,
                tries,
                last_try: now,
            }),
            ..owed
        });
    }
    dropped
}


/// Both times in UTC, the date once when it is the same; no hour at all when the clock went back during the cut.
pub fn span_text(since: DateTime<Utc>, until: DateTime<Utc>, language: Language) -> String {
    let end = if until.date_naive() == since.date_naive() {
        Text::HeldToHour
    } else {
        Text::HeldToDay
    };
    if until < since {
        word(Text::HeldForATime, language).to_owned()
    } else {
        format!("{} {}", moment(since, Text::HeldFrom, language), moment(until, end, language))
    }
}


/// One, a number, or more than `MAX_LATE_COUNT`.
pub fn counted(total: usize, one: Text, many: Text, language: Language) -> String {
    let words = word(many, language);
    if total == 1 {
        word(one, language).to_owned()
    } else if total > MAX_LATE_COUNT {
        format!("{} {MAX_LATE_COUNT} {words}", word(Text::MoreThan, language))
    } else {
        format!("{total} {words}")
    }
}


/// The alerts closed before they left are named apart: nobody else tells of them.
pub fn closed_text(closed: usize, language: Language) -> String {
    if closed == 0 {
        String::new()
    } else {
        format!(", {}", counted(closed, Text::OneClosed, Text::ManyClosed, language))
    }
}


/// The messages are held from the first late alert at the earliest.
pub fn late_text(facts: &LateFacts, language: Language) -> String {
    let owed = &facts.owed;
    let first = facts.oldest.map_or(owed.oldest, |opened| opened.min(owed.oldest));
    let span = span_text(owed.since.max(first), owed.until, language);
    let number = counted(owed.sent.saturating_add(facts.waiting), Text::OneLate, Text::ManyLate, language);
    let held = word(Text::Held, language);
    format!(
        "{held} {span}{} {number}{}",
        word(Text::Colon, language),
        closed_text(facts.closed, language)
    )
}


pub fn late_notice(tenant: &str, facts: &LateFacts, language: Language) -> AlertNotice {
    AlertNotice {
        tenant: tenant.to_owned(),
        language,
        name: word(Text::LateTitle, language).to_owned(),
        meaning: Some(late_text(facts, language)),
        ..AlertNotice::default()
    }
}
