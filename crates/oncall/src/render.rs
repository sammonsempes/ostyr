use crate::error::OncallError;
use crate::event_time::{time_field, time_line};
use crate::limits::{
    DISCORD_BODY_LEN, DISCORD_SUBJECT_LEN, MAX_NAME_LEN, MAX_RENDER_ENTRIES, MAX_VALUE_LEN, NTFY_BODY_LEN, NTFY_SUBJECT_LEN, SLACK_BODY_LEN,
    SLACK_SUBJECT_LEN, SMS_BODY_LEN, SMS_SUBJECT_LEN, SMTP_BODY_LEN, SMTP_SUBJECT_LEN, TEAMS_BODY_LEN, TEAMS_SUBJECT_LEN, WEBHOOK_BODY_LEN,
    WEBHOOK_SUBJECT_LEN,
};
use crate::model::{AlertNotice, Channel, ChannelKind, Message};
use serde_json::Value;
use std::collections::BTreeMap;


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


pub fn one_line(text: &str, max: usize) -> String {
    truncate(text, max).replace(['\r', '\n'], " ")
}


pub fn section(title: &str, entries: &BTreeMap<String, String>) -> String {
    let omitted = entries.len().saturating_sub(MAX_RENDER_ENTRIES);
    let marker = (omitted > 0).then(|| format!("{title} ({omitted} not shown)"));
    let shown = entries.iter().take(MAX_RENDER_ENTRIES).map(|(key, value)| {
        format!(
            "{title} {}: {}",
            one_line(key, MAX_VALUE_LEN as usize),
            one_line(value, MAX_VALUE_LEN as usize)
        )
    });
    marker.into_iter().chain(shown).collect::<Vec<_>>().join("\n")
}


pub fn check_no_line_break(field: &'static str, text: &str) -> Result<(), OncallError> {
    if text.contains(['\r', '\n']) {
        Err(OncallError::HeaderInjection { field })
    } else {
        Ok(())
    }
}


/// One message for one channel: texts cut to the kind's bounds, then escaped for the target format. The time is ours: it goes first, never cut nor escaped, and takes its room from the rest.
pub fn render(alert: &AlertNotice, channel: &Channel) -> Result<Message, OncallError> {
    let tenant = truncate(&alert.tenant, MAX_NAME_LEN as usize);
    let raw_subject = format!("[{tenant}] {}", truncate(&alert.name, MAX_VALUE_LEN as usize));
    check_no_line_break("subject", &raw_subject)?;
    check_no_line_break("address", &channel.target)?;
    let (subject_len, body_len) = bounds(channel.kind);
    let subject = truncate(&raw_subject, subject_len);
    let entries = format!("{}\n{}", section("label", &alert.labels), section("annotation", &alert.annotations));
    let time = alert.time.map_or_else(String::new, |time| time_line(&time, channel.kind));
    let room = body_len.saturating_sub(time.chars().count());
    let body = truncate(alert.text.as_ref().unwrap_or(&entries), room);
    Ok(match channel.kind {
        ChannelKind::Smtp | ChannelKind::Ntfy | ChannelKind::Sms => Message {
            subject,
            body: format!("{time}{body}"),
        },
        ChannelKind::Teams | ChannelKind::Discord => Message {
            subject: escape_markdown(&subject),
            body: format!("{time}{}", escape_markdown(&body)),
        },
        ChannelKind::Slack => Message {
            subject: escape_slack(&subject),
            body: format!("{time}{}", escape_slack(&body)),
        },
        ChannelKind::Webhook => Message {
            body: format!(
                "{{\"tenant\":{},\"subject\":{},\"text\":{},\"event_time\":{}}}",
                json_string(&tenant),
                json_string(&subject),
                json_string(&format!("{time}{body}")),
                time_field(alert.time.as_ref())
            ),
            subject,
        },
    })
}
