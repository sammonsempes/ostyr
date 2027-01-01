use crate::burst::others_title;
use crate::error::OncallError;
use crate::event_time::{time_field, time_line};
use crate::limits::{
    DISCORD_BODY_LEN, DISCORD_SUBJECT_LEN, LINK_ROOM, MAX_NAME_LEN, NTFY_BODY_LEN, NTFY_SUBJECT_LEN, SLACK_BODY_LEN, SLACK_SUBJECT_LEN, SMS_BODY_LEN,
    SMS_SUBJECT_LEN, SMTP_BODY_LEN, SMTP_SUBJECT_LEN, TEAMS_BODY_LEN, TEAMS_SUBJECT_LEN, WEBHOOK_BODY_LEN, WEBHOOK_SUBJECT_LEN,
};
use crate::message::{cut_visibly, fit, lines_of};
use crate::model::{AlertNotice, Channel, ChannelKind, Message};
use crate::words::{word, Text};
use serde_json::Value;


pub const MARKDOWN_SPECIAL: &str = "\\`*_{}[]()#+-.!|<>~&";


pub fn json_string(text: &str) -> String {
    Value::String(text.to_string()).to_string()
}


/// Maximum characters of (subject, body) for a kind, counted before escaping.
pub fn bounds(kind: ChannelKind) -> (usize, usize) {
    match kind {
        ChannelKind::Smtp => (SMTP_SUBJECT_LEN, SMTP_BODY_LEN),
        ChannelKind::Webhook => (WEBHOOK_SUBJECT_LEN, WEBHOOK_BODY_LEN),
        ChannelKind::Ntfy => (NTFY_SUBJECT_LEN, NTFY_BODY_LEN),
        ChannelKind::Teams => (TEAMS_SUBJECT_LEN, TEAMS_BODY_LEN),
        ChannelKind::Slack => (SLACK_SUBJECT_LEN, SLACK_BODY_LEN),
        ChannelKind::Sms => (SMS_SUBJECT_LEN, SMS_BODY_LEN),
        ChannelKind::Discord => (DISCORD_SUBJECT_LEN, DISCORD_BODY_LEN),
    }
}


pub fn truncate(text: &str, max: usize) -> String {
    text.chars().take(max).collect()
}


pub fn escape_markdown(text: &str) -> String {
    text.chars().fold(String::with_capacity(text.len()), |mut escaped, character| {
        if MARKDOWN_SPECIAL.contains(character) {
            escaped.push('\\');
        }
        escaped.push(character);
        escaped
    })
}


pub fn escape_slack(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}


pub fn check_no_line_break(field: &'static str, text: &str) -> Result<(), OncallError> {
    if text.contains(['\r', '\n']) {
        Err(OncallError::HeaderInjection { field })
    } else {
        Ok(())
    }
}


/// The text for the format of the channel. Discord makes a link of `https://3232235777/x`: in a text that another chose, the colon is escaped too.
pub fn escape(kind: ChannelKind, text: &str, foreign: bool) -> String {
    match kind {
        ChannelKind::Smtp | ChannelKind::Webhook | ChannelKind::Ntfy | ChannelKind::Sms => text.to_owned(),
        ChannelKind::Slack => escape_slack(text),
        ChannelKind::Teams => escape_markdown(text),
        ChannelKind::Discord if foreign => escape_markdown(text).replace(':', "\\:"),
        ChannelKind::Discord => escape_markdown(text),
    }
}


/// The address between `<` and `>`; an SMS has no room for it.
pub fn link_line(link: Option<&String>, kind: ChannelKind) -> String {
    link.filter(|_address| kind != ChannelKind::Sms)
        .map_or_else(String::new, |address| format!("<{address}>"))
}


/// What the link takes from the body before the cut: Discord counts after the escape, the others count characters.
pub fn room_of_link(link: &str, kind: ChannelKind) -> usize {
    if link.is_empty() {
        0
    } else if kind == ChannelKind::Discord {
        LINK_ROOM
    } else {
        link.chars().count()
    }
}


/// The first line: the title of the table as it is, a stored one behind a word of ours; the number of a count goes first, so that no cut hides it.
pub fn subject_of(alert: &AlertNotice, kind: ChannelKind, max: usize) -> String {
    let label = match alert.others {
        Some(others) => format!("{others} {}", word(others_title(others), alert.language)),
        None if alert.stored_title => word(Text::StoredTitle, alert.language).to_owned(),
        None => String::new(),
    };
    let title = cut_visibly(&alert.name, max.saturating_sub(label.chars().count()));
    format!("{label}{}", escape(kind, &title, alert.stored_title))
}


/// The time, then the lines that fit, then the link. The time and the link are ours: they are written after the escape and never cut.
pub fn text_of(alert: &AlertNotice, kind: ChannelKind, max: usize) -> String {
    let time = alert.time.map_or_else(String::new, |time| time_line(&time, kind, alert.language));
    let link = link_line(alert.link.as_ref(), kind);
    let room = max.saturating_sub(time.chars().count().saturating_add(room_of_link(&link, kind)));
    let lines: Vec<String> = fit(lines_of(alert), room)
        .iter()
        .map(|line| format!("{}{}", line.label, escape(kind, &line.value, line.foreign)))
        .chain((!link.is_empty()).then_some(link))
        .collect();
    format!("{time}{}", lines.join("\n"))
}


/// The fields for a program beside the text: the level is the English word of the alert's own row.
pub fn webhook_body(alert: &AlertNotice, subject: &str, text: &str) -> String {
    format!(
        "{{\"tenant\":{},\"subject\":{},\"text\":{},\"event_time\":{},\"rule_id\":{},\"level\":{},\"link\":{}}}",
        json_string(&truncate(&alert.tenant, MAX_NAME_LEN as usize)),
        json_string(subject),
        json_string(text),
        time_field(alert.time.as_ref()),
        Value::from(alert.rule.as_deref()),
        Value::from(alert.level.map(|level| level.to_string())),
        Value::from(alert.link.as_deref())
    )
}


/// One message for one channel: texts cut to the kind's bounds, then escaped for the target format.
pub fn render(alert: &AlertNotice, channel: &Channel) -> Result<Message, OncallError> {
    check_no_line_break("subject", &alert.name)?;
    check_no_line_break("subject", &alert.tenant)?;
    check_no_line_break("address", &channel.target)?;
    let (subject_len, body_len) = bounds(channel.kind);
    let subject = subject_of(alert, channel.kind, subject_len);
    let text = text_of(alert, channel.kind, body_len);
    let body = if channel.kind == ChannelKind::Webhook {
        webhook_body(alert, &subject, &text)
    } else {
        text
    };
    Ok(Message { subject, body })
}
