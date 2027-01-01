use crate::types::LineNumber;
use serde_json::error::Category;
use std::io;
use std::num::ParseIntError;
use std::str::Utf8Error;
use thiserror::Error;


#[derive(Debug, Error)]
pub enum NormaliseError {
    #[error("invalid JSON: {0}")]
    Syntax(#[source] serde_json::Error),
    #[error("unexpected event shape: {0}")]
    Schema(#[source] serde_json::Error),
    #[error("the event has no `{0}` argument")]
    MissingField(&'static str),
    #[error("the line is longer than {max} bytes")]
    TooLong { max: u64 },
    #[error("the line is not valid UTF-8: {0}")]
    Utf8(#[from] Utf8Error),
    #[error("cannot serialise the ECS event: {0}")]
    Serialize(#[source] serde_json::Error),
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("invalid Sysmon event: {0}")]
    Sysmon(#[source] SysmonError),
    #[error("invalid Windows Security event: {0}")]
    WinSecurity(#[source] WinSecError),
    #[error("invalid Caddy line: {0}")]
    Caddy(#[source] CaddyError),
    #[error("invalid journald entry: {0}")]
    Journal(#[source] JournalFault),
    #[error("invalid Unbound log line: {0}")]
    Dns(#[source] DnsError),
    #[error("invalid Docker log line: {0}")]
    Docker(#[source] DockerFault),
    #[error("usage: normalise [--format tetragon|sysmon|suricata|winsec|caddy|journald|dns]")]
    Usage,
    #[error("unknown format `{0}` (expected tetragon, sysmon, suricata, winsec, caddy, journald or dns)")]
    UnknownFormat(String),
}


#[derive(Debug, Error)]
#[error("line {line}: {error}")]
pub struct LineError {
    pub line: LineNumber,
    #[source]
    pub error: NormaliseError,
}


#[derive(Debug, Error)]
pub enum SysmonError {
    #[error("the event is longer than {max} bytes")]
    TooLong { max: usize },
    #[error("the event has more than {max} fields")]
    TooManyFields { max: usize },
    #[error("a field name is longer than {max} bytes")]
    FieldTooLong { max: usize },
    #[error("the event has more than one `{0}`")]
    Duplicate(&'static str),
    #[error("the field name {0:?} is empty or holds a control character")]
    BadFieldName(String),
    #[error("`{0}` is missing its attribute")]
    MissingAttribute(&'static str),
    #[error("`{0}` is given with a namespace prefix")]
    PrefixedAttribute(String),
    #[error("the event ends before its root element is closed")]
    Truncated,
    #[error("an element inside a text element")]
    UnexpectedChild,
    #[error("the event has more than one root element")]
    MultipleRoots,
    #[error("the event has text outside its root element")]
    OutsideRoot,
    #[error("a JSON key is repeated: {0}")]
    DuplicateKey(#[source] serde_json::Error),
    #[error("invalid XML: {0}")]
    Xml(#[from] quick_xml::Error),
    #[error("invalid XML text: {0}")]
    Encoding(#[from] quick_xml::encoding::EncodingError),
    #[error("unknown XML entity `{0}`")]
    UnknownEntity(String),
    #[error("invalid JSON: {0}")]
    Json(#[source] serde_json::Error),
    #[error("the event has no `{0}`")]
    MissingField(&'static str),
    #[error("`{0}` is not an unsigned number")]
    BadEventId(String),
    #[error("the JSON field `{0}` is not a scalar")]
    BadValue(String),
    #[error("`{field}` is not a valid number: {source}")]
    BadNumber {
        field: String,
        #[source]
        source: ParseIntError,
    },
    #[error("invalid event time: {0}")]
    BadTime(#[source] time::error::Parse),
    #[error("a Hashes entry has no `=`")]
    BadHashes,
}


#[derive(Debug, Error)]
pub enum WinSecError {
    #[error("invalid event: {0}")]
    Event(#[from] SysmonError),
    #[error("the provider is not Microsoft-Windows-Security-Auditing: `{0}`")]
    Provider(String),
    #[error("the channel is not Security: `{0}`")]
    Channel(String),
    #[error("Windows Security event id {0} is not mapped")]
    Unknown(u32),
}


#[derive(Debug, Error)]
pub enum DefenderEventError {
    #[error("invalid event: {0}")]
    Event(#[from] SysmonError),
    #[error("the provider is not Microsoft-Windows-Windows Defender")]
    Provider,
    #[error("the channel is not Microsoft-Windows-Windows Defender/Operational")]
    Channel,
    #[error("Defender event id {0} is not mapped")]
    Unknown(u32),
}


#[derive(Debug, Error)]
pub enum CaddyError {
    #[error("the line is not a valid Caddy access record ({category:?}, line {line}, column {column})")]
    Json { category: Category, line: usize, column: usize },
    #[error("the line is not a JSON object")]
    NotObject,
    #[error("the field `{0}` has the wrong type")]
    BadField(&'static str),
    #[error("the line has no `{0}`")]
    MissingField(&'static str),
    #[error("the `ts` field is not a time that can be stored")]
    Time,
}


#[derive(Debug, Error)]
pub enum JournalFault {
    #[error("the entry is not a JSON object")]
    NotAnObject,
    #[error("the entry is not valid JSON ({category:?}, line {line}, column {column})")]
    NotJson { category: Category, line: usize, column: usize },
    #[error("a mapped key is repeated in the entry")]
    Duplicate,
    #[error("the entry has no `__REALTIME_TIMESTAMP` that can be stored")]
    Timestamp,
}


#[derive(Debug, Error)]
pub enum DnsError {
    #[error("the line does not start with `[epoch] unbound[pid:thread] kind: `")]
    BadPrefix,
    #[error("the epoch is not 1 to 12 digits within the supported range")]
    BadTimestamp,
    #[error("the line does not hold the exact field count of its kind")]
    BadFieldCount,
}


#[derive(Debug, Error)]
pub enum DockerFault {
    #[error("bad_json")]
    BadJson,
    #[error("duplicate_key")]
    DuplicateKey,
    #[error("missing_log")]
    MissingLog,
    #[error("bad_time")]
    BadTime,
    #[error("bad_stream")]
    BadStream,
    #[error("too_long")]
    TooLong,
    #[error("bad_container_id")]
    BadContainerId,
}
