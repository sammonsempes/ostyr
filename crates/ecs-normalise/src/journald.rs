//! `journalctl --output=json` entries mapped to ECS host events. Any local user can write an entry: only the `_`-prefixed fields are identity.

use crate::convert::Outcome;
use crate::error::JournalFault;
use crate::sshd::{sshd_login, SshLogin};
use crate::suricata::{clean, clean_identity, cut_text, is_unsafe, non_empty, with_labels, REPLACEMENT};
use crate::types::{ByteRule, Cursor, Label};
use core_export::ecs::{blank_event, EcsEvent, EndpointFields, EventFields, HostFields, ProcessFields, UserFields};
use regex::bytes::Regex;
use serde::de::IgnoredAny;
use serde::{Deserialize, Deserializer};
use serde_json::from_str;
use serde_json::value::RawValue;
use std::sync::LazyLock;
use time::{OffsetDateTime, UtcOffset};
use tracing::debug;


pub const MODULE: &str = "journald";


pub const DATASET_PREFIX: &str = "journald.";


pub const OTHER_TRANSPORT: &str = "other";


pub const TRANSPORTS: [&str; 5] = ["syslog", "journal", "stdout", "kernel", "audit"];


pub const BAD_LABEL_PREFIX: &str = "journal_bad_";


pub const TEXT_SHAPE: &str = "text";


pub const ARRAY_SHAPE: &str = "array";


pub const NULL_SHAPE: &str = "null";


pub const OMITTED_SHAPE: &str = "omitted";


pub const MAX_MESSAGE_CHARS: usize = 4_096;


pub const MAX_COMMAND_LINE_CHARS: usize = 4_096;


/// The most byte numbers one value may hold: journald prints a field of 4 096 bytes or more as `null`.
pub const MAX_VALUE_BYTES: usize = 4_096;


pub const MIN_REPEATED_VALUES: usize = 2;


/// The most values one repeated field may hold: journald keeps at most 1 024 fields per entry.
pub const MAX_MESSAGE_VALUES: usize = 1_024;


pub const VALUE_BREAK: &str = "[next value]";


pub const OVERLONG_VALUE: &str = "[value over 4 KiB]";


/// Colour codes (SGR), and title or hyperlink codes (OSC) with their body captured: what `journalctl` hides from its reader.
pub const TERMINAL_CODE_PATTERN: &str = r"(?-u)\x1b\[[0-9;:]*m|\x1b\]([^\x00-\x1f\x7f]*)(?:\x07|\x1b\\)";


pub static TERMINAL_CODE_RULE: LazyLock<ByteRule> = LazyLock::new(|| Regex::new(TERMINAL_CODE_PATTERN));


pub const MAX_DIGITS: usize = 20;


pub const MAX_MICROS: u64 = 253_402_300_799_999_999;


pub const NANOS_PER_MICRO: i128 = 1_000;


pub const MACHINE_ID_CHARS: usize = 32;


pub const MAX_CURSOR_BYTES: usize = 256;


pub const PRIORITIES: [&str; 8] = ["0", "1", "2", "3", "4", "5", "6", "7"];


pub const CURSOR_PARTS: [(&str, usize, usize); 6] = [("s=", 32, 32), ("i=", 1, 16), ("b=", 32, 32), ("m=", 1, 16), ("t=", 1, 16), ("x=", 1, 16)];


/// The only transport trusted for `sshd`: on its stderr a line feed in a peer's name starts a new entry.
pub const SYSLOG_TRANSPORT: &str = "syslog";


/// Where the distributions of the lab install the `sshd` program that writes the login lines.
pub const SSHD_PROGRAMS: [&str; 3] = ["/usr/sbin/sshd", "/usr/lib/openssh/sshd-session", "/usr/libexec/openssh/sshd-session"];


pub const SSHD_COMMANDS: [&str; 2] = ["sshd", "sshd-session"];


/// What the kernel adds to the path of a program whose file was replaced or removed (an upgraded package).
pub const DELETED_SUFFIX: &str = " (deleted)";


/// The keys the mapping reads; every other key, at every depth, is skipped by serde without being built, and a repeated key is refused.
#[derive(Debug, Deserialize)]
pub struct JournalLine {
    #[serde(rename = "__REALTIME_TIMESTAMP", default, deserialize_with = "present")]
    pub realtime: Option<Box<RawValue>>,
    #[serde(rename = "_SOURCE_REALTIME_TIMESTAMP", default, deserialize_with = "present")]
    pub source_realtime: Option<Box<RawValue>>,
    #[serde(rename = "__SEQNUM", default, deserialize_with = "present")]
    pub sequence: Option<Box<RawValue>>,
    #[serde(rename = "__CURSOR", default, deserialize_with = "present")]
    pub cursor: Option<Box<RawValue>>,
    #[serde(rename = "_MACHINE_ID", default, deserialize_with = "present")]
    pub machine_id: Option<Box<RawValue>>,
    #[serde(rename = "_BOOT_ID", default, deserialize_with = "present")]
    pub boot_id: Option<Box<RawValue>>,
    #[serde(rename = "_HOSTNAME", default, deserialize_with = "present")]
    pub hostname: Option<Box<RawValue>>,
    #[serde(rename = "_TRANSPORT", default, deserialize_with = "present")]
    pub transport: Option<Box<RawValue>>,
    #[serde(rename = "_PID", default, deserialize_with = "present")]
    pub pid: Option<Box<RawValue>>,
    #[serde(rename = "_UID", default, deserialize_with = "present")]
    pub uid: Option<Box<RawValue>>,
    #[serde(rename = "_EXE", default, deserialize_with = "present")]
    pub exe: Option<Box<RawValue>>,
    #[serde(rename = "_CMDLINE", default, deserialize_with = "present")]
    pub cmdline: Option<Box<RawValue>>,
    #[serde(rename = "_COMM", default, deserialize_with = "present")]
    pub comm: Option<Box<RawValue>>,
    #[serde(rename = "_SYSTEMD_UNIT", default, deserialize_with = "present")]
    pub unit: Option<Box<RawValue>>,
    #[serde(rename = "PRIORITY", default, deserialize_with = "present")]
    pub priority: Option<Box<RawValue>>,
    #[serde(rename = "SYSLOG_IDENTIFIER", default, deserialize_with = "present")]
    pub syslog_identifier: Option<Box<RawValue>>,
    #[serde(rename = "SYSLOG_PID", default, deserialize_with = "present")]
    pub syslog_pid: Option<Box<RawValue>>,
    #[serde(rename = "SYSLOG_FACILITY", default, deserialize_with = "present")]
    pub facility: Option<Box<RawValue>>,
    #[serde(rename = "MESSAGE", default, deserialize_with = "present")]
    pub message: Option<Box<RawValue>>,
}


/// What one declared key held: nothing, a JSON string, or a value of another shape (named, never copied).
#[derive(Debug, PartialEq, Eq)]
pub enum Field {
    Absent,
    Text(String),
    Bad(&'static str),
}


/// Keeps a JSON `null` as a present value (an `Option<Box<RawValue>>` field alone would read it as absent).
pub fn present<'de, Source: Deserializer<'de>>(source: Source) -> Result<Option<Box<RawValue>>, Source::Error> {
    Box::<RawValue>::deserialize(source).map(Some)
}


/// The shape word of a raw JSON value, from its first byte only.
pub fn shape(raw: &str) -> &'static str {
    match raw.bytes().next() {
        Some(b'[') => ARRAY_SHAPE,
        Some(b'{') => "object",
        Some(b'n') => NULL_SHAPE,
        Some(b't' | b'f') => "bool",
        Some(b'"') => TEXT_SHAPE,
        _ => "number",
    }
}


/// A raw value read as a JSON string; any other shape (or a string serde cannot decode) is named.
pub fn field_of(raw: Option<&RawValue>) -> Field {
    raw.map_or(Field::Absent, |found| match from_str::<String>(found.get()) {
        Ok(text) => Field::Text(text),
        Err(_) => Field::Bad(shape(found.get())),
    })
}


/// A label for a mapped field that could not be used: its fixed name and the shape word, never its content.
pub fn bad_label(name: &str, shown: &str) -> Label {
    debug!(name, shown, "a journal field is unusable");
    (format!("{BAD_LABEL_PREFIX}{name}"), shown.to_string())
}


/// The text of a mapped field; a wrong shape is the label `journal_bad_<name>`.
pub fn text_of(name: &str, raw: Option<&RawValue>) -> (Option<String>, Option<Label>) {
    match field_of(raw) {
        Field::Absent => (None, None),
        Field::Text(text) => (Some(text).filter(|found| !found.is_empty()), None),
        Field::Bad(found) => (None, Some(bad_label(name, found))),
    }
}


/// A text field passed through `cleaner`.
pub fn cleaned(name: &str, raw: Option<&RawValue>, cleaner: fn(&str) -> String) -> (Option<String>, Option<Label>) {
    let (found, bad) = text_of(name, raw);
    (found.as_deref().map(cleaner), bad)
}


/// Characters made safe to store, then cut at `max` with the usual marker.
pub fn clean_to(text: &str, max: usize) -> String {
    let printable: String = text.chars().map(|found| if is_unsafe(found) { REPLACEMENT } else { found }).collect();
    cut_text(&printable, max)
}


/// Bytes decoded, made safe and cut at `MAX_MESSAGE_CHARS`.
pub fn clean_decoded(bytes: &[u8]) -> String {
    clean_to(&String::from_utf8_lossy(bytes), MAX_MESSAGE_CHARS)
}


/// The bodies of the title codes joined by a space, cleaned and cut apart from the visible text; nothing when every body is empty.
pub fn hidden_suffix(bodies: &[&[u8]]) -> String {
    if bodies.is_empty() {
        String::new()
    } else {
        format!("[hidden: {}]", clean_decoded(&bodies.join(&b' ')))
    }
}


/// Message bytes with the terminal codes removed in one pass before any decoding; a rule that did not compile removes nothing.
pub fn clean_bytes_with(compiled: &ByteRule, bytes: &[u8]) -> String {
    match compiled {
        Ok(rule) => {
            let bodies: Vec<&[u8]> = rule
                .captures_iter(bytes)
                .filter_map(|found| found.get(1))
                .map(|body| body.as_bytes())
                .filter(|body| !body.is_empty())
                .collect();
            let visible = rule.replace_all(bytes, b"".as_slice());
            format!("{}{}", clean_decoded(&visible), hidden_suffix(&bodies))
        }
        Err(error) => {
            tracing::error!(%error, "terminal code pattern did not compile, codes kept");
            clean_decoded(bytes)
        }
    }
}


pub fn clean_message_bytes(bytes: &[u8]) -> String {
    clean_bytes_with(&TERMINAL_CODE_RULE, bytes)
}


pub fn clean_message(text: &str) -> String {
    clean_message_bytes(text.as_bytes())
}


pub fn clean_command_line(text: &str) -> String {
    clean_to(text, MAX_COMMAND_LINE_CHARS)
}


/// The raw text of a JSON array whose element count is in the range, counted without storing any element.
pub fn array_within(raw: &str, minimum: usize, maximum: usize) -> Option<&str> {
    from_str::<Vec<IgnoredAny>>(raw)
        .ok()
        .filter(|elements| (minimum..=maximum).contains(&elements.len()))
        .map(|_| raw)
}


/// One journald value printed as an array of 1 to `MAX_VALUE_BYTES` byte numbers.
pub fn bytes_of(raw: &str) -> Option<Vec<u8>> {
    array_within(raw, 1, MAX_VALUE_BYTES).and_then(|counted| from_str(counted).ok())
}


/// One value of a repeated `MESSAGE`, cleaned and cut alone; nothing for a shape journald does not write.
pub fn message_value(raw: &RawValue) -> Option<String> {
    match field_of(Some(raw)) {
        Field::Text(text) => Some(clean_message(&text)),
        Field::Bad(NULL_SHAPE) => Some(OVERLONG_VALUE.to_string()),
        Field::Bad(_) | Field::Absent => bytes_of(raw.get()).map(|bytes| clean_message_bytes(&bytes)),
    }
}


/// The first and the last value of a repeated `MESSAGE`, with the label word of what is missing from them.
pub fn joined_values(values: &[&RawValue]) -> Option<(String, Option<&'static str>)> {
    let omitted = values.len().saturating_sub(MIN_REPEATED_VALUES);
    let shown = values.first().copied().zip(values.last().copied());
    let overlong = shown.is_some_and(|(first, last)| shape(first.get()) == NULL_SHAPE || shape(last.get()) == NULL_SHAPE);
    let (separator, missing) = if omitted > 0 {
        (format!("[values omitted: {omitted}]"), Some(OMITTED_SHAPE))
    } else {
        (VALUE_BREAK.to_string(), overlong.then_some(NULL_SHAPE))
    };
    shown
        .and_then(|(first, last)| message_value(first).zip(message_value(last)))
        .map(|(first, last)| (format!("{first}{separator}{last}"), missing))
}


/// A `MESSAGE` printed as an array: one value of bytes, else a repeated field.
pub fn array_message(raw: &str) -> Option<(String, Option<&'static str>)> {
    bytes_of(raw).map(|bytes| (clean_message_bytes(&bytes), None)).or_else(|| {
        array_within(raw, MIN_REPEATED_VALUES, MAX_MESSAGE_VALUES)
            .and_then(|counted| from_str::<Vec<&RawValue>>(counted).ok())
            .and_then(|values| joined_values(&values))
    })
}


/// The text of `MESSAGE` in every shape journald prints, and the label `journal_bad_message` when some of it is missing; an empty text is absent.
pub fn message_of(raw: Option<&RawValue>) -> (Option<String>, Option<Label>) {
    let (found, missing) = match field_of(raw) {
        Field::Absent => (None, None),
        Field::Text(text) => (Some(clean_message(&text)), None),
        Field::Bad(NULL_SHAPE) => (Some(OVERLONG_VALUE.to_string()), Some(NULL_SHAPE)),
        Field::Bad(word) => raw
            .and_then(|value| array_message(value.get()))
            .map_or((None, Some(word)), |(text, omitted)| (Some(text), omitted)),
    };
    (found.filter(|text| !text.is_empty()), missing.map(|word| bad_label("message", word)))
}


/// `_CMDLINE`: a string, or one value of bytes (journald leaves an invalid byte raw); it is never a repeated field.
pub fn command_line_of(raw: Option<&RawValue>) -> (Option<String>, Option<Label>) {
    raw.and_then(|found| bytes_of(found.get())).map_or_else(
        || cleaned("cmdline", raw, clean_command_line),
        |bytes| (Some(clean_command_line(&String::from_utf8_lossy(&bytes))), None),
    )
}


/// 1 to 20 ASCII digits and nothing else (`u64::from_str` alone accepts a `+`), then the value.
pub fn digits(text: &str) -> Option<u64> {
    Some(text)
        .filter(|found| (1..=MAX_DIGITS).contains(&found.len()) && found.bytes().all(|symbol| symbol.is_ascii_digit()))
        .and_then(|found| found.parse().ok())
}


/// A number written as a JSON string of digits and at most `max`; anything else is the label `journal_bad_<name>` (shape `text`).
pub fn number_of(name: &str, raw: Option<&RawValue>, max: u64) -> (Option<u64>, Option<Label>) {
    match text_of(name, raw) {
        (Some(found), _) => match digits(&found).filter(|value| *value <= max) {
            Some(value) => (Some(value), None),
            None => (None, Some(bad_label(name, TEXT_SHAPE))),
        },
        (None, bad) => (None, bad),
    }
}


/// A number that must fit a `u32` (`_PID`, `_UID`).
pub fn small_of(name: &str, raw: Option<&RawValue>) -> (Option<u32>, Option<Label>) {
    let (found, bad) = number_of(name, raw, u64::from(u32::MAX));
    (found.and_then(|value| u32::try_from(value).ok()), bad)
}


/// `PRIORITY`: exactly one digit from 0 to 7.
pub fn priority_of(raw: Option<&RawValue>) -> (Option<u32>, Option<Label>) {
    match text_of("priority", raw) {
        (Some(found), _) => match PRIORITIES.iter().zip(u32::MIN..).find(|(word, _)| **word == found) {
            Some((_, level)) => (Some(level), None),
            None => (None, Some(bad_label("priority", TEXT_SHAPE))),
        },
        (None, bad) => (None, bad),
    }
}


/// Lowercase hexadecimal of exactly `length` characters.
pub fn is_hex(text: &str, length: usize) -> bool {
    text.len() == length && text.bytes().all(|symbol| symbol.is_ascii_digit() || (b'a'..=b'f').contains(&symbol))
}


/// A 128-bit identifier (`_MACHINE_ID`, `_BOOT_ID`): 32 lowercase hex characters, else the label `journal_bad_<name>`.
pub fn hex_id_of(name: &str, raw: Option<&RawValue>) -> (Option<String>, Option<Label>) {
    match text_of(name, raw) {
        (Some(found), _) if is_hex(&found, MACHINE_ID_CHARS) => (Some(found), None),
        (Some(_), _) => (None, Some(bad_label(name, TEXT_SHAPE))),
        (None, bad) => (None, bad),
    }
}


/// Microseconds since the epoch up to 9999-12-31T23:59:59.999999 as a UTC time.
pub fn time_from_micros(micros: u64) -> Result<OffsetDateTime, JournalFault> {
    Some(micros)
        .filter(|value| *value <= MAX_MICROS)
        .and_then(|value| OffsetDateTime::from_unix_timestamp_nanos(i128::from(value) * NANOS_PER_MICRO).ok())
        .and_then(|moment| moment.checked_to_offset(UtcOffset::UTC))
        .ok_or(JournalFault::Timestamp)
}


/// The event time: `__REALTIME_TIMESTAMP` only, as a JSON string of digits.
pub fn event_time(raw: Option<&RawValue>) -> Result<OffsetDateTime, JournalFault> {
    match field_of(raw) {
        Field::Text(found) => digits(&found).ok_or(JournalFault::Timestamp).and_then(time_from_micros),
        Field::Absent | Field::Bad(_) => Err(JournalFault::Timestamp),
    }
}


/// `_SOURCE_REALTIME_TIMESTAMP` (sender-influenced) kept as a label when it is a usable time, never as the event time.
pub fn source_realtime(raw: Option<&RawValue>) -> (Option<String>, Option<Label>) {
    match number_of("sourcerealtime", raw, MAX_MICROS) {
        (Some(value), _) => (Some(value.to_string()), None),
        (None, bad) => (None, bad),
    }
}


/// The dataset word: `_TRANSPORT` when it is one of the five known words, else `other`.
pub fn transport_of(raw: Option<&RawValue>) -> (&'static str, Option<Label>) {
    let (found, bad) = text_of("transport", raw);
    let word = TRANSPORTS
        .iter()
        .find(|known| Some(**known) == found.as_deref())
        .copied()
        .unwrap_or(OTHER_TRANSPORT);
    (word, bad)
}


/// The last path component of `_EXE`, the only source of `process.name`.
pub fn basename(path: &str) -> Option<&str> {
    Some(path.rsplit_once('/').map_or(path, |(_, tail)| tail)).filter(|found| !found.is_empty())
}


/// True when root's `sshd` wrote the entry through syslog: by its program path, by its command name only when journald found no path. No identifier is read.
pub fn is_sshd(line: &JournalLine) -> bool {
    let syslog = field_of(line.transport.as_deref()) == Field::Text(SYSLOG_TRANSPORT.to_string());
    let root = field_of(line.uid.as_deref()) == Field::Text("0".to_string());
    let program = match (field_of(line.exe.as_deref()), field_of(line.comm.as_deref())) {
        (Field::Text(path), _) => SSHD_PROGRAMS.contains(&path.strip_suffix(DELETED_SUFFIX).unwrap_or(&path)),
        (Field::Absent, Field::Text(command)) => SSHD_COMMANDS.contains(&command.as_str()),
        _ => false,
    };
    syslog && root && program
}


/// The login attempt of an entry that root's `sshd` wrote.
pub fn journal_login(line: &JournalLine, message: Option<&str>) -> Option<SshLogin> {
    message.filter(|_| is_sshd(line)).and_then(sshd_login)
}


fn label(key: &str, value: Option<String>) -> Option<Label> {
    value.map(|found| (key.to_string(), found))
}


/// The ECS event of one entry.
pub fn journal_event(line: &JournalLine) -> Result<EcsEvent, JournalFault> {
    let moment = event_time(line.realtime.as_deref())?;
    let (word, bad_transport) = transport_of(line.transport.as_deref());
    let (severity, bad_priority) = priority_of(line.priority.as_deref());
    let (sequence, bad_sequence) = number_of("seqnum", line.sequence.as_deref(), u64::MAX);
    let (message, bad_message) = message_of(line.message.as_deref());
    let (hostname, bad_hostname) = cleaned("hostname", line.hostname.as_deref(), clean_identity);
    let (machine_id, bad_machine_id) = hex_id_of("machineid", line.machine_id.as_deref());
    let (boot_id, bad_boot_id) = hex_id_of("bootid", line.boot_id.as_deref());
    let (pid, bad_pid) = small_of("pid", line.pid.as_deref());
    let (uid, bad_uid) = small_of("uid", line.uid.as_deref());
    let (exe_text, bad_exe) = text_of("exe", line.exe.as_deref());
    let (command_line, bad_command_line) = command_line_of(line.cmdline.as_deref());
    let (comm, bad_comm) = cleaned("comm", line.comm.as_deref(), clean);
    let (unit, bad_unit) = cleaned("unit", line.unit.as_deref(), clean);
    let (identifier, bad_identifier) = cleaned("syslogidentifier", line.syslog_identifier.as_deref(), clean);
    let (syslog_pid, bad_syslog_pid) = number_of("syslogpid", line.syslog_pid.as_deref(), u64::from(u32::MAX));
    let (facility, bad_facility) = number_of("facility", line.facility.as_deref(), u64::from(u32::MAX));
    let (source_time, bad_source_time) = source_realtime(line.source_realtime.as_deref());
    let login = journal_login(line, message.as_deref());
    let category = if login.is_some() { "authentication" } else { "host" };
    let writer = uid.filter(|_| login.is_none());
    let event = EcsEvent {
        event: EventFields {
            kind: Some("event".to_string()),
            category: vec![category.to_string()],
            types: vec!["info".to_string()],
            action: login.as_ref().map(|found| found.action.to_string()),
            outcome: login.as_ref().map(|found| found.outcome.to_string()),
            dataset: Some(format!("{DATASET_PREFIX}{word}")),
            module: Some(MODULE.to_string()),
            severity,
            sequence,
            ..EventFields::default()
        },
        message,
        host: non_empty(HostFields {
            name: hostname,
            id: machine_id,
            ..HostFields::default()
        }),
        source: non_empty(EndpointFields {
            ip: login.as_ref().and_then(|found| found.source).map(|address| address.to_string()),
            port: login.as_ref().and_then(|found| found.port),
            ..EndpointFields::default()
        }),
        user: non_empty(UserFields {
            name: login.and_then(|found| found.user),
            id: writer.map(|value| value.to_string()),
            ..UserFields::default()
        }),
        process: non_empty(ProcessFields {
            pid,
            name: exe_text.as_deref().and_then(basename).map(clean_identity),
            executable: exe_text.as_deref().map(clean_identity),
            command_line,
            ..ProcessFields::default()
        }),
        ..blank_event(moment)
    };
    let labels = [
        label("journal_comm", comm),
        label("journal_syslog_identifier", identifier),
        label("journal_syslog_pid", syslog_pid.map(|value| value.to_string())),
        label("journal_facility", facility.map(|value| value.to_string())),
        label("journal_source_realtime", source_time),
        label("journal_unit", unit),
        label("journal_boot_id", boot_id),
    ];
    let bad = [
        bad_transport,
        bad_priority,
        bad_sequence,
        bad_message,
        bad_hostname,
        bad_machine_id,
        bad_boot_id,
        bad_pid,
        bad_uid,
        bad_exe,
        bad_command_line,
        bad_comm,
        bad_unit,
        bad_identifier,
        bad_syslog_pid,
        bad_facility,
        bad_source_time,
    ];
    Ok(with_labels(event, labels.into_iter().chain(bad)))
}


/// Category, line and column of a serde error; a repeated declared key is told apart by serde's own wording, never copied.
pub fn json_fault(error: serde_json::Error) -> JournalFault {
    if error.to_string().contains("duplicate field") {
        JournalFault::Duplicate
    } else {
        JournalFault::NotJson {
            category: error.classify(),
            line: error.line(),
            column: error.column(),
        }
    }
}


/// The declared keys of one line: a JSON object only (a positional array would also satisfy a derived struct).
pub fn read_line(text: &str) -> Result<JournalLine, JournalFault> {
    Some(text)
        .filter(|found| found.trim_start().starts_with('{'))
        .ok_or(JournalFault::NotAnObject)
        .and_then(|found| from_str(found).map_err(json_fault))
}


/// Maps one entry: every parseable entry is an event, a valid `__REALTIME_TIMESTAMP` is the only requirement.
pub fn parse_journal(text: &str) -> Result<Outcome, JournalFault> {
    read_line(text)
        .and_then(|line| journal_event(&line))
        .map(|event| Outcome::Event(Box::new(event)))
}


/// True for `<prefix><hex of min to max characters>`.
pub fn cursor_part(part: &str, expected: &(&str, usize, usize)) -> bool {
    let (prefix, minimum, maximum) = *expected;
    part.strip_prefix(prefix).is_some_and(|hex| {
        (minimum..=maximum).contains(&hex.len()) && hex.bytes().all(|symbol| symbol.is_ascii_digit() || (b'a'..=b'f').contains(&symbol))
    })
}


/// True for the journal cursor grammar `s=<32 hex>;i=<hex>;b=<32 hex>;m=<hex>;t=<hex>;x=<hex>` within `MAX_CURSOR_BYTES`.
pub fn is_cursor(text: &str) -> bool {
    let parts: Vec<&str> = text.split(';').collect();
    text.len() <= MAX_CURSOR_BYTES
        && parts.len() == CURSOR_PARTS.len()
        && parts.iter().zip(CURSOR_PARTS.iter()).all(|(part, expected)| cursor_part(part, expected))
}


/// The `__CURSOR` of one line, read from the same typed parse, when it matches the grammar (never logged raw); a line refused as an event still has one.
pub fn journal_cursor(text: &str) -> Option<Cursor> {
    read_line(text)
        .ok()
        .and_then(|line| match field_of(line.cursor.as_deref()) {
            Field::Text(found) => Some(found),
            Field::Absent | Field::Bad(_) => None,
        })
        .filter(|found| is_cursor(found))
}
