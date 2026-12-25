use crate::pg::bounded_text;
use crate::types::Subject;
use alerts::store::MAX_SUMMARY_BYTES;
use serde_json::Value;
use stream_correlation::field::field_texts;


/// What an alert of one event shows of it, the most useful first: the last ones are left out when the summary is full. Never a command line, which may hold a password.
pub const SUBJECT_FIELDS: &[&str] = &[
    "file.path",
    "process.name",
    "process.executable",
    "ostyr.exec.paths",
    "process.pid",
    "process.real_user.id",
    "user.name",
    "container.name",
    "container.id",
    "source.ip",
    "destination.port",
    "ostyr.exec_probe.reason",
    "ostyr.exec_probe.cgroup_reason",
    "ostyr.file_probe.reason",
];


pub const MAX_SUBJECT_TEXT_CHARS: usize = 256;


/// Texts of one list shown.
pub const MAX_SUBJECT_TEXTS: usize = 4;


pub const TEXT_SEPARATOR: &str = " | ";


/// The most the fields may add to the summary, in bytes of JSON text.
pub const MAX_SUBJECT_BYTES: usize = 3000;


pub const SUBJECT_PREFIX: &str = "subject.";


pub const OMITTED_ENTRY: &str = "subject.omitted";


/// The colon and the comma of one more entry in a JSON object that is not empty.
const ENTRY_MARKS: usize = 2;


/// The texts of a scalar or of a list, each cut; nothing for an object, an absent field or empty texts.
pub fn subject_text(event: &Value, field: &str) -> Option<String> {
    let texts: Vec<String> = field_texts(event, field)?
        .iter()
        .filter(|text| !text.is_empty())
        .take(MAX_SUBJECT_TEXTS)
        .map(|text| bounded_text(text, MAX_SUBJECT_TEXT_CHARS))
        .collect();
    (!texts.is_empty()).then(|| texts.join(TEXT_SEPARATOR))
}


pub fn subject_of(event: &Value) -> Subject {
    SUBJECT_FIELDS
        .iter()
        .filter_map(|field| subject_text(event, field).map(|text| ((*field).to_owned(), text)))
        .collect()
}


/// The bytes one entry adds to a JSON object that is not empty.
fn entry_bytes((name, value): &(String, Value)) -> usize {
    Value::from(name.as_str()).to_string().len() + value.to_string().len() + ENTRY_MARKS
}


fn omitted_entry(omitted: usize) -> Option<(String, Value)> {
    (omitted > 0).then(|| (OMITTED_ENTRY.to_owned(), Value::from(omitted)))
}


/// The entries to add to a summary of `summary_bytes`: the first fields that leave it whole, then the number of the others; none when it is already cut.
pub fn subject_entries(summary_bytes: usize, subject: &Subject) -> Vec<(String, Value)> {
    let fields: Vec<(String, Value)> = SUBJECT_FIELDS
        .iter()
        .filter_map(|field| {
            subject
                .get(*field)
                .map(|text| (format!("{SUBJECT_PREFIX}{field}"), Value::from(text.as_str())))
        })
        .collect();
    let sizes: Vec<usize> = fields.iter().map(entry_bytes).collect();
    let fits = |kept: &usize| {
        let shown: usize = sizes.iter().take(*kept).sum();
        let count: usize = omitted_entry(sizes.len() - *kept).iter().map(entry_bytes).sum();
        shown <= MAX_SUBJECT_BYTES && summary_bytes + shown + count <= MAX_SUMMARY_BYTES
    };
    (0..=sizes.len()).rev().find(fits).map_or_else(Vec::new, |kept| {
        fields.into_iter().take(kept).chain(omitted_entry(sizes.len() - kept)).collect()
    })
}
