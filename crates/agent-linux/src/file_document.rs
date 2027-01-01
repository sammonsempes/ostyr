//! The documents that are being rewritten, counted here and not from the lines of the files: a writer who rewrites many in five minutes is told by name, and so is what all writers rewrite together, so nobody hides behind others.


use crate::exec_events::{status_timestamp, with_host, ExecSink};
use crate::file_events::{action_of, is_other_mount, FileFacts, ACTION_CREATED, ACTION_REWRITTEN, DATASET_FILE};
use crate::file_group::{span_text, writer_of, Writer};
use crate::spool::append_within;
use core_audit::ecs::ECS_VERSION;
use ebpf_probes::record::FileRecord;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::io;


/// The different documents of one writer in `DOCUMENT_WINDOW_SECONDS` that make a line.
pub const DOCUMENTS_TOLD: usize = 300;


/// The documents of all writers together that make a line.
pub const DOCUMENTS_TOLD_TOGETHER: usize = DOCUMENTS_TOLD + DOCUMENTS_TOLD;


/// A document is counted this long after it was last seen, and a count that was told says nothing this long.
pub const DOCUMENT_WINDOW_SECONDS: u64 = 300;


/// The writers with a count of their own, besides the root of the host.
pub const MAX_DOCUMENT_WRITERS: usize = 8;


pub const REWRITTEN_ACTION: &str = "documents_rewritten";


pub const REWRITTEN_BY_MANY_ACTION: &str = "documents_rewritten_by_many";


/// The characters that follow the extension of a document in the name of its encrypted copy.
pub const FEWEST_ADDED_CHARACTERS: usize = 2;


pub const MOST_ADDED_CHARACTERS: usize = 100;


/// The digits of the time that Nextcloud adds to a deleted file or to an old version.
pub const VERSION_DIGITS: usize = 10;


/// The extensions of a document.
pub const DOCUMENT_EXTENSIONS: [&str; 37] = [
    "jpg", "jpeg", "png", "heic", "gif", "raw", "cr2", "nef", "arw", "dng", "tif", "tiff", "psd", "mp4", "mov", "mkv", "avi", "mp3", "flac", "m4a",
    "wav", "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "odt", "ods", "odp", "txt", "csv", "md", "epub", "kdbx", "zip",
];


/// The last parts of a name that ordinary programs add to the name of a document.
pub const HARMLESS_ENDINGS: [&str; 20] = [
    "xmp",
    "json",
    "aae",
    "pp3",
    "gz",
    "zst",
    "bak",
    "md5",
    "sha256",
    "part",
    "partial",
    "tmp",
    "crdownload",
    "dpkg-new",
    "dpkg-tmp",
    "asc",
    "sig",
    "webp",
    "orig",
    "old",
];


const VERSION_LETTERS: [char; 4] = ['d', 'D', 'v', 'V'];


const PREVIEW_OWNER: &str = "/appdata_";


const PREVIEW_FOLDER: &str = "preview/";


/// A line on its way to the spool, and the folder it names.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DocumentLine {
    pub text: String,
    pub folder: String,
}


/// The time after an accepted line: its count sends nothing, and what lies under the folder told is not counted.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DocumentSilence {
    pub since: u64,
    pub folder: String,
}


/// The documents of one writer, each with the second it was last seen, the line that waits and the silence after the last one.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DocumentCount {
    pub paths: BTreeMap<String, u64>,
    pub line: Option<DocumentLine>,
    pub silence: Option<DocumentSilence>,
}


/// The documents of the writers without a place, each with the second it was last seen; `ages` holds the same ones, the oldest first, so a flood searches nothing.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct OtherDocuments {
    pub paths: BTreeMap<String, u64>,
    pub ages: BTreeSet<(u64, String)>,
}


/// The counts, a writer seen from another disk apart from the same one on the host; `others` holds the documents of the writers without a place, `line` and `told` are those of all together.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DocumentWindows {
    pub writers: BTreeMap<(Writer, bool), DocumentCount>,
    pub others: OtherDocuments,
    pub line: Option<String>,
    pub told: Option<u64>,
}


fn is_extension(part: &str) -> bool {
    DOCUMENT_EXTENSIONS.iter().any(|extension| extension.eq_ignore_ascii_case(part))
}


/// Whether the last part of a name is one that ordinary programs add.
fn is_harmless(ending: &str) -> bool {
    HARMLESS_ENDINGS.iter().any(|known| known.eq_ignore_ascii_case(ending))
        || ending
            .strip_prefix(VERSION_LETTERS)
            .is_some_and(|digits| digits.len() == VERSION_DIGITS && digits.bytes().all(|byte| byte.is_ascii_digit()))
}


/// Whether something was added behind the extension of a document, as an encrypted copy has it.
fn has_second_extension(name: &str) -> bool {
    name.match_indices('.')
        .filter_map(|(at, _)| name.get(at + 1..).and_then(|rest| rest.split_once('.')))
        .any(|(part, added)| is_extension(part) && (FEWEST_ADDED_CHARACTERS..=MOST_ADDED_CHARACTERS).contains(&added.chars().count()))
}


/// Whether a path lies in the previews that Nextcloud makes: no original is there.
fn is_preview(path: &str) -> bool {
    path.split(PREVIEW_OWNER).skip(1).any(|rest| {
        rest.split_once('/').is_some_and(|(instance, inside)| {
            !instance.is_empty() && instance.bytes().all(|byte| byte.is_ascii_alphanumeric()) && inside.starts_with(PREVIEW_FOLDER)
        })
    })
}


/// Whether this path is counted: a document that is rewritten, or a document name with something added behind it.
pub fn is_document(path: &str, action: &str) -> bool {
    let name = path.rsplit_once('/').map_or(path, |(_, last)| last);
    let ending = name.rsplit_once('.').map_or("", |(_, last)| last);
    let rewritten = action == ACTION_REWRITTEN;
    let written = rewritten || action == ACTION_CREATED;
    let in_place = rewritten && is_extension(ending);
    let added = written && !name.starts_with('.') && !is_harmless(ending) && has_second_extension(name);
    (in_place || added) && !is_preview(path)
}


/// Whether a record of the kernel is a document that is counted, in a watched place too.
pub fn is_document_record(record: &FileRecord, created_unseen: bool) -> bool {
    let readable = !record.too_long && !record.path_error;
    readable && is_document(&record.path, action_of(record, created_unseen).0)
}


fn is_over(since: u64, now: u64) -> bool {
    now.saturating_sub(since) >= DOCUMENT_WINDOW_SECONDS
}


/// Forgets the documents and the silences that are over; a place is free when its count holds nothing.
pub fn sweep_documents(windows: &mut DocumentWindows, now: u64) {
    windows.writers.retain(|_, count| {
        count.paths.retain(|_, seen| !is_over(*seen, now));
        count.silence = count.silence.take().filter(|silence| !is_over(silence.since, now));
        !count.paths.is_empty() || count.line.is_some() || count.silence.is_some()
    });
    windows.others.paths.retain(|_, seen| !is_over(*seen, now));
    windows.others.ages.retain(|(seen, _)| !is_over(*seen, now));
    windows.told = windows.told.filter(|since| !is_over(*since, now));
}


/// Whether a writer has a count or can have one: the root of the host always, and nobody is ever pushed out.
fn has_place(windows: &DocumentWindows, writer: (Writer, bool)) -> bool {
    let taken = windows.writers.keys().filter(|(held, _)| *held != Writer::Host).count();
    writer.0 == Writer::Host || windows.writers.contains_key(&writer) || taken < MAX_DOCUMENT_WRITERS
}


/// The part of a folder that a path shares, up to a slash and with it.
fn shared_folder<'path>(folder: &'path str, path: &str) -> &'path str {
    let same = folder.bytes().zip(path.bytes()).take_while(|(left, right)| left == right).count();
    let last = folder.as_bytes().iter().take(same).rposition(|byte| *byte == b'/');
    last.and_then(|end| folder.get(..=end)).unwrap_or("")
}


/// The longest folder common to all paths, with its last slash.
pub fn common_folder(paths: &[&str]) -> String {
    let first = paths.first().copied().unwrap_or("");
    let shared = paths.iter().fold(first, |folder, path| shared_folder(folder, path));
    if shared.is_empty() { "/" } else { shared }.to_owned()
}


/// The line of a count; `who` names the writer when there is one.
fn told_line(action: &str, message: &str, folder: &str, stamp: &str, host: Option<&str>, who: Vec<(&str, Value)>) -> String {
    let event = json!({"kind": "event", "category": ["file"], "type": ["info"], "action": action, "dataset": DATASET_FILE});
    let fields: Map<String, Value> = [
        ("@timestamp", json!(stamp)),
        ("ecs", json!({"version": ECS_VERSION})),
        ("event", event),
        ("message", json!(message)),
        ("file", json!({"path": folder})),
    ]
    .into_iter()
    .chain(who)
    .map(|(key, value)| (key.to_owned(), value))
    .collect();
    with_host(Value::Object(fields), host).to_string()
}


/// The start of both sentences; `number` is the count, with what is said of it.
fn told_text(number: &str) -> String {
    let span = span_text(DOCUMENT_WINDOW_SECONDS);
    format!("{number} were rewritten, or written under a second extension, under this folder in {span}")
}


/// The line of one writer, with what the record of his last document says of him.
fn writer_line(record: &FileRecord, other_mount: bool, folder: &str, stamp: &str, host: Option<&str>) -> String {
    let view: Map<String, Value> = [("mount_namespace", json!(record.mount_namespace))]
        .into_iter()
        .chain(other_mount.then(|| ("other_mount", json!(1))))
        .map(|(key, value)| (key.to_owned(), value))
        .collect();
    let who = vec![
        ("process", json!({"pid": record.pid, "real_user": {"id": record.uid.to_string()}})),
        ("ostyr", json!({"file": view})),
    ];
    let message = format!("{} by one user", told_text(&format!("{DOCUMENTS_TOLD} documents")));
    told_line(REWRITTEN_ACTION, &message, folder, stamp, host, who)
}


/// Counts a document of a writer without a place; a full count gives up its oldest one, so its number never falls.
fn count_other(others: &mut OtherDocuments, path: &str, now: u64) {
    let full = others.paths.len() >= DOCUMENTS_TOLD_TOGETHER;
    let before = others.paths.get(path).map(|seen| (*seen, path.to_owned()));
    let leaves = before.or_else(|| others.ages.first().filter(|_| full).cloned());
    leaves.iter().for_each(|entry| {
        others.ages.remove(entry);
        others.paths.remove(&entry.1);
    });
    others.paths.insert(path.to_owned(), now);
    others.ages.insert((now, path.to_owned()));
}


/// Makes the line of all writers together when their counts reach the number and nothing was told lately; it empties nothing.
pub fn tell_together(windows: &mut DocumentWindows, stamp: &str, host: Option<&str>) {
    let number = windows.writers.values().map(|count| count.paths.len()).sum::<usize>() + windows.others.paths.len();
    if number >= DOCUMENTS_TOLD_TOGETHER && windows.line.is_none() && windows.told.is_none() {
        let own = windows.writers.values().flat_map(|count| count.paths.keys());
        let paths: Vec<&str> = own.chain(windows.others.paths.keys()).map(String::as_str).collect();
        let counted = told_text(&format!("{DOCUMENTS_TOLD_TOGETHER} documents or more"));
        let message = format!("{counted} by several users: one of them may hide another");
        let line = told_line(REWRITTEN_BY_MANY_ACTION, &message, &common_folder(&paths), stamp, host, Vec::new());
        windows.line = Some(line);
    }
}


/// Counts one document: with its writer, whose line is made and whose count is emptied at the number, else with the others; the sum is read after that.
pub fn count_document(windows: &mut DocumentWindows, record: &FileRecord, stamp: &str, other_mount: bool, host: Option<&str>, now: u64) {
    let writer = (writer_of(record, other_mount), other_mount);
    if has_place(windows, writer) {
        let count = windows.writers.entry(writer).or_default();
        let told = count.silence.as_ref().is_some_and(|silence| record.path.starts_with(&silence.folder));
        if count.line.is_none() && !told {
            count.paths.insert(record.path.clone(), now);
        }
        if count.paths.len() >= DOCUMENTS_TOLD {
            let folder = common_folder(&count.paths.keys().map(String::as_str).collect::<Vec<_>>());
            let text = writer_line(record, other_mount, &folder, stamp, host);
            count.line = Some(DocumentLine { text, folder });
            count.paths.clear();
        }
    } else {
        count_other(&mut windows.others, &record.path, now);
    }
    tell_together(windows, stamp, host);
}


/// Sends the lines that are due in one write against the whole bound, those held by a silence too when `all`; `false` when it was refused, and they all stay.
pub fn send_documents(sink: &ExecSink, windows: &mut DocumentWindows, now: u64, all: bool) -> io::Result<bool> {
    let due = |count: &DocumentCount| count.line.is_some() && (all || count.silence.is_none());
    let named = windows
        .writers
        .values()
        .filter(|count| due(count))
        .filter_map(|count| count.line.as_ref());
    let lines: Vec<String> = named.map(|line| line.text.clone()).chain(windows.line.clone()).collect();
    let bound = sink.settings.load().max_spool_bytes;
    let sent = lines.is_empty() || append_within(&sink.lock, &sink.spool, &sink.sending, bound, &lines)?;
    if sent {
        windows.writers.values_mut().filter(|count| due(count)).for_each(|count| {
            count.silence = count.line.take().map(|line| DocumentSilence {
                since: now,
                folder: line.folder,
            });
        });
        windows.told = windows.line.take().map(|_| now).or(windows.told);
    }
    Ok(sent)
}


/// The documents of one drain, counted and told before any other line of the files.
pub fn deliver_documents(
    sink: &ExecSink,
    windows: &mut DocumentWindows,
    facts: &FileFacts,
    records: &[(&FileRecord, String)],
    now: u64,
) -> io::Result<bool> {
    let host = sink.host.as_deref();
    sweep_documents(windows, now);
    records
        .iter()
        .filter(|(record, _)| is_document_record(record, facts.created_unseen))
        .for_each(|(record, stamp)| {
            let other_mount = is_other_mount(&facts.namespaces, record.mount_namespace);
            count_document(windows, record, stamp, other_mount, host, now);
        });
    status_timestamp((sink.offset)(), now)
        .iter()
        .for_each(|stamp| tell_together(windows, stamp, host));
    send_documents(sink, windows, now, false)
}
