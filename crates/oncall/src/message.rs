//! What a message says about one alert: the words of the table, the texts of the alert, and the lines in the room of a channel.

use crate::alert_source::{clean_cut, clean_text, SourceDetails};
use crate::limits::{MAX_NAME_LEN, MAX_SHOWN_NAME_CHARS, MIN_CUT_CHARS};
use crate::model::{AlertNotice, NoticeTime, Raised, Wording};
use crate::words::{level_word, word, Text};
use alert_meanings::lookup::{entry_of, words_of};
use alerts::id::is_alert_id;
use core_api::zitadel_login::bare_https_origin;


pub const ALERT_PATH: &str = "/alerts/";


pub const LIST_PATH: &str = "/alerts";


pub const CUT_MARK: char = '\u{2026}';


/// Which line keeps its room when there is not enough for all: the first of this list goes last.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Rank {
    Level,
    Machine,
    Account,
    Action,
    Tenant,
    Meaning,
}


/// `label` is ours; `foreign` when another may have chosen the value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoticeLine {
    pub rank: Rank,
    pub label: &'static str,
    pub value: String,
    pub foreign: bool,
}


pub fn one_line(text: &str) -> String {
    text.replace(['\r', '\n'], " ")
}


/// At most `max` characters, the mark of the cut included.
pub fn cut_visibly(text: &str, max: usize) -> String {
    if text.chars().count() > max {
        text.chars().take(max.saturating_sub(1)).chain([CUT_MARK]).take(max).collect()
    } else {
        text.to_owned()
    }
}


/// The address of the page of the alert: nothing but the origin that the settings check gives back, and a checked id.
pub fn link_of(public_url: Option<&str>, id: &str) -> Option<String> {
    public_url
        .and_then(bare_https_origin)
        .filter(|_origin| is_alert_id(id))
        .map(|origin| format!("{origin}{ALERT_PATH}{id}"))
}


/// The address of the page that lists the alerts, by the same origin.
pub fn list_link_of(public_url: Option<&str>) -> Option<String> {
    public_url.and_then(bare_https_origin).map(|origin| format!("{origin}{LIST_PATH}"))
}


/// `raised` is `None` when the row of `alerts` is gone: the stored title is then all that is left. A rule without words says so.
pub fn alert_notice(
    tenant: &str,
    details: &SourceDetails,
    time: NoticeTime,
    raised: Option<&Raised>,
    wording: &Wording<'_>,
    shows_tenant: bool,
) -> AlertNotice {
    let language = wording.language;
    let words = raised
        .and_then(|row| entry_of(wording.meanings, &row.rule))
        .map(|entry| words_of(entry, language));
    let title = words.and_then(|found| found.title.clone());
    let name = |text: &String| clean_cut(text, MAX_SHOWN_NAME_CHARS);
    let meaning = words.map(|found| found.meaning.clone());
    AlertNotice {
        tenant: tenant.to_owned(),
        language,
        stored_title: title.is_none(),
        others: None,
        name: title.unwrap_or_else(|| clean_text(&details.title)),
        time: Some(time),
        level: raised.and_then(|row| row.level),
        shows_tenant,
        host: details.host.as_ref().map(name),
        user: details.user.as_ref().map(name),
        meaning: meaning.or_else(|| raised.map(|_row| word(Text::NoWords, language).to_owned())),
        action: words.map(|found| found.action.clone()),
        link: raised.and_then(|row| link_of(wording.public_url, &row.id)),
        rule: raised.map(|row| row.rule.clone()),
    }
}


/// The lines between the time and the link, in the order they are read; one without a value is left out.
pub fn lines_of(alert: &AlertNotice) -> Vec<NoticeLine> {
    let ours = |text: &String| (one_line(text), false);
    let chosen = |text: &String| (one_line(text), true);
    let tenant = alert.shows_tenant.then(|| {
        let shown: String = alert.tenant.chars().take(MAX_NAME_LEN as usize).collect();
        (one_line(&shown), true)
    });
    let level = alert.level.map(|level| (level_word(level, alert.language).to_owned(), false));
    [
        (Rank::Level, Some(Text::Level), level),
        (Rank::Tenant, Some(Text::Tenant), tenant),
        (Rank::Machine, Some(Text::Machine), alert.host.as_ref().map(chosen)),
        (Rank::Account, Some(Text::Account), alert.user.as_ref().map(chosen)),
        (Rank::Meaning, None, alert.meaning.as_ref().map(ours)),
        (Rank::Action, Some(Text::Action), alert.action.as_ref().map(ours)),
    ]
    .into_iter()
    .filter_map(|(rank, label, value)| {
        value.map(|(text, foreign)| NoticeLine {
            rank,
            label: label.map_or("", |found| word(found, alert.language)),
            value: text,
            foreign,
        })
    })
    .collect()
}


/// The line within `room` characters, its line break included; `None` when too little of it would be left.
pub fn cut_line(line: NoticeLine, room: usize) -> Option<NoticeLine> {
    let left = room.saturating_sub(line.label.chars().count().saturating_add(1));
    let whole = line.value.chars().count() <= left;
    (whole || left >= MIN_CUT_CHARS).then(|| NoticeLine {
        value: cut_visibly(&line.value, left),
        ..line
    })
}


/// The room goes to the lines by their rank, and what is left keeps the order it is read in.
pub fn fit(lines: Vec<NoticeLine>, room: usize) -> Vec<NoticeLine> {
    let mut ranked: Vec<(usize, NoticeLine)> = lines.into_iter().enumerate().collect();
    ranked.sort_by_key(|(_place, line)| line.rank);
    let mut left = room;
    let mut fitted: Vec<(usize, NoticeLine)> = ranked
        .into_iter()
        .filter_map(|(place, line)| {
            let shown = cut_line(line, left)?;
            let used = shown.label.chars().count() + shown.value.chars().count() + 1;
            left = left.saturating_sub(used);
            Some((place, shown))
        })
        .collect();
    fitted.sort_by_key(|(place, _line)| *place);
    fitted.into_iter().map(|(_place, line)| line).collect()
}
