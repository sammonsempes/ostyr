//! Small tables written as text, one entry at a time.

pub const FILE: &str = "meanings.yaml";


/// One valid entry whose key line is `key`, for example `rule: a.b`.
pub fn entry(key: &str) -> String {
    format!(
        "  - {key}\n    keep_title: false\n    en:\n      title: \"Title of {tail}\"\n      meaning: \"Meaning\"\n      action: \"Action\"\n    \
         fr:\n      title: \"Titre\"\n      meaning: \"Sens\"\n      action: \"Geste\"\n",
        tail = key.replace(": ", " ")
    )
}


pub fn table(entries: &[String]) -> String {
    format!("version: 1\nentries:\n{}", entries.concat())
}
