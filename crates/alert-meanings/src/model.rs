//! The table as it is written in the file, and as it is used once checked.

use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};


/// Written `en` or `fr` in a settings file.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Language {
    #[default]
    #[serde(rename = "en")]
    English,
    #[serde(rename = "fr")]
    French,
}


/// The time of an event as `alerts.event_time` holds it: an instant, a day alone, or a text that is none of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventTime {
    At(DateTime<Utc>),
    Day(NaiveDate),
    Unknown,
}


/// The texts of one entry in one language; there is no title when the entry keeps the stored one.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Words {
    pub title: Option<String>,
    pub meaning: String,
    pub action: String,
}


/// `rule` is a whole rule id, `family` the start of one; `keep_title` says that the stored title names the object and is shown.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub rule: Option<String>,
    pub family: Option<String>,
    pub keep_title: bool,
    pub en: Words,
    pub fr: Words,
}


#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Document {
    pub version: u32,
    pub entries: Vec<Entry>,
}


/// The checked table; the default one is empty, and every alert then shows its stored title alone.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Meanings {
    pub entries: Vec<Entry>,
}
