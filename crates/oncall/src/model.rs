use alert_meanings::model::{EventTime, Language, Meanings};
use alerts::model::Severity;
use chrono::{DateTime, NaiveDate, NaiveDateTime, Utc};
use chrono_tz::Tz;
use serde::Deserialize;
use std::collections::BTreeMap;


/// A rotation: `participants` take turns every `period_days`, the first hand-off is `start` in the schedule's local time.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Layer {
    pub name: String,
    pub participants: Vec<String>,
    pub start: NaiveDateTime,
    pub period_days: u32,
}


#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Override {
    pub person: String,
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
}


#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HolidayRule {
    Nobody,
    Cover(Vec<String>),
}


#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Holiday {
    pub date: NaiveDate,
    pub rule: HolidayRule,
}


#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Schedule {
    pub name: String,
    pub time_zone: Tz,
    pub layers: Vec<Layer>,
    #[serde(default)]
    pub overrides: Vec<Override>,
    #[serde(default)]
    pub holidays: Vec<Holiday>,
}


#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Target {
    Person(String),
    Schedule(String),
}


/// `delay_seconds` is counted from the previous level (from the opening for the first one).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Level {
    pub delay_seconds: u32,
    pub targets: Vec<Target>,
}


#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub name: String,
    pub levels: Vec<Level>,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EscalationState {
    Acknowledged,
    Waiting,
    Level(usize),
}


#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchKind {
    Equal,
    Regex,
}


/// A regex matcher is anchored: it must match the whole label value.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Matcher {
    pub label: String,
    pub kind: MatchKind,
    pub value: String,
}


/// `expires_at` is required: a silence without an expiry is refused.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Silence {
    pub name: String,
    pub matchers: Vec<Matcher>,
    pub author: String,
    pub reason: String,
    pub starts_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}


#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SilenceFile {
    pub silences: Vec<Silence>,
    #[serde(default)]
    pub windows: Vec<Window>,
}


/// The index file of the silence files: one absolute path per tenant; the tenant comes from the key, never from a silence field.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SilenceIndex {
    pub tenants: BTreeMap<String, String>,
}


/// `version` is the SHA-256 (hex) of the bytes of the tenant's silence file that were parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantSilences {
    pub version: String,
    pub silences: Vec<Silence>,
    pub windows: Vec<Window>,
    pub refused_windows: Vec<RefusedWindow>,
}


/// A window of the file that failed a semantic rule and was skipped alone: its index and the fixed reason, never its text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusedWindow {
    pub index: usize,
    pub reason: String,
}


/// The content of one tenant file: the silences, the windows that passed and those skipped alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedFile {
    pub silences: Vec<Silence>,
    pub windows: Vec<Window>,
    pub refused_windows: Vec<RefusedWindow>,
}


/// The silences of the one tenant this instance loads: `tenant` is `None` for a backend with no silence engine, `silences` is `None` when the tenant has no file.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SilenceSnapshot {
    pub tenant: Option<String>,
    pub silences: Option<TenantSilences>,
}


/// The tenant's silence file path as the index held it at start, and the files to watch: the index and that file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SilenceStart {
    pub path: Option<String>,
    pub watch: Vec<std::path::PathBuf>,
}


#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Window {
    pub name: String,
    pub assets: Vec<String>,
    pub author: String,
    pub reason: String,
    pub starts_at: DateTime<Utc>,
    pub ends_at: DateTime<Utc>,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alert {
    pub fingerprint: String,
    pub labels: BTreeMap<String, String>,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertGroup {
    pub labels: BTreeMap<String, String>,
    pub alerts: Vec<Alert>,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChannelKind {
    Smtp,
    Webhook,
    Ntfy,
    Teams,
    Slack,
    Sms,
    Discord,
}


/// `secret_file` is the path of a file holding the secret; the secret itself is never a field.
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Channel {
    pub name: String,
    pub tenant: String,
    pub kind: ChannelKind,
    pub target: String,
    pub secret_file: Option<String>,
}


/// `seen` is when the platform raised the alert, present only when it is far from the time of the event; `back` is when the platform itself closed it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoticeTime {
    pub event: EventTime,
    pub seen: Option<DateTime<Utc>>,
    pub back: Option<DateTime<Utc>>,
}


/// The row of `alerts` that raised the on-call alert; `level` is its own, never the word of `severity_map`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Raised {
    pub id: String,
    pub rule: String,
    pub level: Option<Severity>,
}


/// What one message says, before any cut or escape. `stored_title`, `host` and `user` are texts that another may have chosen; `meaning` and `action` are ours.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AlertNotice {
    pub tenant: String,
    pub language: Language,
    pub name: String,
    pub stored_title: bool,
    pub others: Option<usize>,
    pub time: Option<NoticeTime>,
    pub level: Option<Severity>,
    pub shows_tenant: bool,
    pub host: Option<String>,
    pub user: Option<String>,
    pub meaning: Option<String>,
    pub action: Option<String>,
    pub link: Option<String>,
    pub rule: Option<String>,
}


/// The language, the table and the public address of one round, all from the one snapshot of the settings.
#[derive(Debug, Clone, Copy)]
pub struct Wording<'round> {
    pub language: Language,
    pub meanings: &'round Meanings,
    pub public_url: Option<&'round str>,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub subject: String,
    pub body: String,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotifyFailure {
    pub channel: String,
    pub reason: crate::alert::FailureReason,
}
