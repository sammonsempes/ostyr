//! What an alert says in the open: its words, its dates, and the entries of its summary that a person can use, each with a label.

use crate::model::{Alert, Fact, FactShape, Language};
use crate::pages::{clip, clip_identity, MAX_FIELD_CHARS, MAX_VALUE_CHARS};
use crate::strings::text;
use alert_meanings::event_time::{event_time_of, time_of_micros};
use alert_meanings::lookup::words_of;
use alert_meanings::model::{Entry, EventTime, Language as TableLanguage, Words};
use serde_json::{Map, Value};


/// The most entries of one `group` or `labels` shown in the open: the bound of detection.
pub const MAX_GROUP_ENTRIES: usize = 16;


/// The most texts of one list shown in the open.
pub const MAX_LISTED_TEXTS: usize = 16;


pub const DATE_FORM: &str = "%Y-%m-%d %H:%M:%S UTC";


pub const SUBJECT_PREFIX: &str = "subject.";


const MICROS_PER_MILLI: i64 = 1_000;


const SECONDS_PER_MINUTE: u64 = 60;


const MINUTES_PER_HOUR: u64 = 60;


/// The entries that hold the object of the alert, one text for each field.
pub const OBJECT_ENTRIES: [&str; 2] = ["group", "labels"];


/// The names of the fields of an event that have a label, in a `group`, in `labels` or after `subject.`.
pub const FIELD_LABELS: [(&str, &str); 16] = [
    ("source.ip", "fact_source_ip"),
    ("destination.ip", "fact_destination_ip"),
    ("destination.port", "fact_port"),
    ("rule.name", "fact_signature"),
    ("host.name", "fact_machine"),
    ("host.id", "fact_machine_id"),
    ("user.name", "fact_account"),
    ("process.name", "fact_program"),
    ("process.executable", "fact_program_path"),
    ("process.pid", "fact_process_number"),
    ("process.real_user.id", "fact_account_number"),
    ("ostyr.exec.paths", "fact_exec_paths"),
    ("file.path", "fact_file"),
    ("container.name", "fact_container"),
    ("container.id", "fact_container_id"),
    ("message", "fact_message"),
];


/// The keys of the summaries of every producer that name the object of the alert, in the order of the page.
pub const FACTS: [(&str, &str, FactShape); 44] = [
    ("package", "fact_package", FactShape::Text),
    ("installed_version", "fact_installed_version", FactShape::Text),
    ("fixed_version", "fact_fixed_version", FactShape::Text),
    ("cve", "fact_cve", FactShape::Text),
    ("product", "fact_system", FactShape::Text),
    ("cycle", "fact_system_version", FactShape::Text),
    ("end_date", "fact_end_date", FactShape::Text),
    ("subject_cn", "fact_subject_cn", FactShape::Text),
    ("not_after", "fact_not_after", FactShape::Text),
    ("address", "fact_address", FactShape::Text),
    ("ip", "fact_address", FactShape::Text),
    ("hostname", "fact_device_name", FactShape::Text),
    ("mac", "fact_mac", FactShape::Text),
    ("services", "fact_services", FactShape::Texts),
    ("asset", "fact_asset", FactShape::Text),
    ("lifecycle", "fact_lifecycle", FactShape::Text),
    ("indicator", "fact_indicator", FactShape::Text),
    ("matched_ip", "fact_matched_ip", FactShape::Text),
    ("feed", "fact_feed", FactShape::Text),
    ("baseline", "fact_baseline", FactShape::Text),
    ("control", "fact_control", FactShape::Text),
    ("file", "fact_file", FactShape::Text),
    ("start_line", "fact_line", FactShape::Count),
    ("commit", "fact_commit", FactShape::Text),
    ("check", "fact_check", FactShape::Text),
    ("locations", "fact_locations", FactShape::Texts),
    ("budget", "fact_budget", FactShape::Text),
    ("spent", "fact_spent", FactShape::Text),
    ("limit", "fact_limit", FactShape::Text),
    ("cost", "fact_cost", FactShape::Text),
    ("median", "fact_median", FactShape::Text),
    ("sender_domain", "fact_sender_domain", FactShape::Text),
    ("urls", "fact_urls", FactShape::Count),
    ("attachments", "fact_attachments", FactShape::Count),
    ("reason", "fact_reason", FactShape::Text),
    ("delay_seconds", "fact_delay", FactShape::Delay),
    ("first_ms", "fact_first", FactShape::Millis),
    ("last_ms", "fact_last", FactShape::Millis),
    ("first_time", "fact_first", FactShape::Time),
    ("last_time", "fact_last", FactShape::Time),
    ("window_start", "fact_window_start", FactShape::Time),
    ("window_end", "fact_window_end", FactShape::Time),
    ("events", "alert_events", FactShape::Count),
    ("matches", "alert_events", FactShape::Count),
];


/// The flags of a name that was cut, `true` when it was.
pub const CUT_FLAGS: [(&str, &str); 3] = [
    ("entity_host_cut", "warn_host_cut"),
    ("host_cut", "warn_host_cut"),
    ("entity_user_cut", "warn_user_cut"),
];


/// The flags of a name that was refused: a word that says why, or null.
pub const REFUSED_FLAGS: [(&str, &str); 3] = [
    ("entity_host_refused", "warn_host_refused"),
    ("host_refused", "warn_host_refused"),
    ("entity_user_refused", "warn_user_refused"),
];


pub fn table_words(entry: &Entry, language: Language) -> &Words {
    let asked = match language {
        Language::English => TableLanguage::English,
        Language::French => TableLanguage::French,
    };
    words_of(entry, asked)
}


/// The title of the table, or the stored one when no entry gives its own.
pub fn alert_title(language: Language, alert: &Alert, entry: Option<&Entry>) -> String {
    let own = entry.filter(|found| !found.keep_title).map(|found| table_words(found, language));
    let title = own.and_then(|words| words.title.as_deref()).unwrap_or(&alert.rule_title);
    clip(language, title, MAX_FIELD_CHARS)
}


/// `2026-12-24 10:02:05 UTC`, a day alone as a day, or the fixed "unknown": never the text itself.
pub fn stored_time(language: Language, stored: &str) -> String {
    match event_time_of(stored) {
        EventTime::At(at) => at.format(DATE_FORM).to_string(),
        EventTime::Day(day) => day.to_string(),
        EventTime::Unknown => text(language, "unknown").to_owned(),
    }
}


/// A count of milliseconds, never of microseconds: the two are told apart by their key, not by their size.
pub fn millis_time(language: Language, millis: i64) -> String {
    millis
        .checked_mul(MICROS_PER_MILLI)
        .and_then(time_of_micros)
        .map_or_else(|| text(language, "unknown").to_owned(), |at| at.format(DATE_FORM).to_string())
}


/// `45 s`, `12 min` or `3 h 5 min`, the same in both languages.
pub fn delay_text(seconds: u64) -> String {
    let minutes = seconds / SECONDS_PER_MINUTE;
    if minutes == 0 {
        format!("{seconds} s")
    } else if minutes < MINUTES_PER_HOUR {
        format!("{minutes} min")
    } else {
        format!("{} h {} min", minutes / MINUTES_PER_HOUR, minutes % MINUTES_PER_HOUR)
    }
}


pub fn full_text(value: &Value) -> Option<&str> {
    value.as_str().filter(|found| !found.is_empty())
}


/// The texts of a list joined, the ones over the bound counted; nothing when one of them is not a text.
pub fn listed_texts(language: Language, value: &Value) -> Option<String> {
    let texts = value.as_array()?.iter().map(full_text).collect::<Option<Vec<&str>>>()?;
    let omitted = texts.len().saturating_sub(MAX_LISTED_TEXTS);
    let shown = texts
        .iter()
        .take(MAX_LISTED_TEXTS)
        .map(|found| clip_identity(language, found, MAX_FIELD_CHARS))
        .collect::<Vec<String>>()
        .join(", ");
    (!texts.is_empty()).then(|| {
        if omitted == 0 {
            shown
        } else {
            format!("{shown} [{omitted} {}]", text(language, "omitted"))
        }
    })
}


/// The value as a person reads it, or nothing when it has not the type of its key: it then stays in the details only.
pub fn fact_value(language: Language, value: &Value, shape: FactShape) -> Option<String> {
    match shape {
        FactShape::Text => full_text(value).map(|found| clip_identity(language, found, MAX_VALUE_CHARS)),
        FactShape::Texts => listed_texts(language, value),
        FactShape::Count => value.as_u64().map(|count| count.to_string()),
        FactShape::Delay => value.as_u64().map(delay_text),
        FactShape::Millis => value.as_i64().map(|millis| millis_time(language, millis)),
        FactShape::Time => full_text(value).map(|stored| stored_time(language, stored)),
    }
}


pub fn field_label(language: Language, field: &str) -> Option<&'static str> {
    FIELD_LABELS.iter().find(|(name, _)| *name == field).map(|(_, key)| text(language, key))
}


/// The fields of a `group` or of `labels`, a line that counts the others; nothing when it is not an object of texts. An empty text hides no other field.
pub fn object_facts(language: Language, value: &Value) -> Vec<Fact> {
    let fields: Vec<(&str, &str)> = value
        .as_object()
        .and_then(|entries| {
            entries
                .iter()
                .map(|(name, held)| held.as_str().map(|found| (name.as_str(), found)))
                .collect::<Option<Vec<(&str, &str)>>>()
        })
        .into_iter()
        .flatten()
        .collect();
    let omitted = fields.len().saturating_sub(MAX_GROUP_ENTRIES);
    fields
        .iter()
        .take(MAX_GROUP_ENTRIES)
        .map(|(name, found)| Fact {
            label: field_label(language, name).map_or_else(|| clip_identity(language, name, MAX_FIELD_CHARS), str::to_owned),
            value: if found.is_empty() {
                text(language, "none_marker").to_owned()
            } else {
                clip_identity(language, found, MAX_VALUE_CHARS)
            },
        })
        .chain((omitted > 0).then(|| Fact {
            label: text(language, "fact_others").to_owned(),
            value: format!("{omitted} {}", text(language, "omitted")),
        }))
        .collect()
}


/// The fields that detection adds after `subject.`, only those that have a label.
pub fn subject_facts(language: Language, summary: &Map<String, Value>) -> Vec<Fact> {
    FIELD_LABELS
        .iter()
        .filter_map(|(field, key)| {
            let value = summary.get(&format!("{SUBJECT_PREFIX}{field}"))?;
            fact_value(language, value, FactShape::Text).map(|shown| Fact {
                label: text(language, key).to_owned(),
                value: shown,
            })
        })
        .collect()
}


/// The lines above the details: the object first, then the subject, then the known keys; the same line is written once.
pub fn facts_of(language: Language, summary: &Map<String, Value>) -> Vec<Fact> {
    let objects = OBJECT_ENTRIES
        .iter()
        .filter_map(|name| summary.get(*name))
        .flat_map(|value| object_facts(language, value));
    let known = FACTS.iter().filter_map(|(name, key, shape)| {
        fact_value(language, summary.get(*name)?, *shape).map(|value| Fact {
            label: text(language, key).to_owned(),
            value,
        })
    });
    objects
        .chain(subject_facts(language, summary))
        .chain(known)
        .fold(Vec::new(), |mut shown: Vec<Fact>, fact| {
            if !shown.contains(&fact) {
                shown.push(fact);
            }
            shown
        })
}


/// The text keys of what happened to the name of the machine or of the account, each once.
pub fn warnings_of(summary: &Map<String, Value>) -> Vec<&'static str> {
    let cut = CUT_FLAGS
        .iter()
        .filter(|(flag, _)| summary.get(*flag).and_then(Value::as_bool) == Some(true));
    let refused = REFUSED_FLAGS.iter().filter(|(flag, _)| summary.get(*flag).and_then(full_text).is_some());
    cut.chain(refused).fold(Vec::new(), |mut keys, (_, key)| {
        if !keys.contains(key) {
            keys.push(*key);
        }
        keys
    })
}
