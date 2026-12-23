use core_audit::tenant::{MAX_TENANT_BYTES, RESERVED_TENANTS};
use std::io;
use std::num::ParseIntError;
use std::str::Utf8Error;
use thiserror::Error;


#[derive(Debug, Error, PartialEq, Eq)]
pub enum ConfigError {
    #[error("the global rate must be above zero")]
    ZeroRate,
    #[error("the global burst must be above zero")]
    ZeroBurst,
    #[error("the per-source share must be between 1 and 99 percent")]
    BadShare,
    #[error("the undeclared sources share must be between 1 and 50 percent")]
    BadUnknownShare,
    #[error("a share of the global burst is smaller than one message")]
    ShareBelowOneMessage,
    #[error("the number of tracked sources must be above zero")]
    ZeroMaxSources,
    #[error("the trap varbind cap must be between 1 and its ceiling")]
    BadMaxVarbinds,
    #[error("the trap value length cap must be between 1 and its ceiling")]
    BadMaxValueChars,
    #[error("the flow record cap must be between 1 and its ceiling")]
    BadMaxFlowRecords,
    #[error("a flow template cap must be between 1 and its ceiling")]
    BadFlowTemplateLimit,
}


#[derive(Debug, Error, PartialEq, Eq)]
pub enum ParseError {
    #[error("the message is not valid UTF-8")]
    NotUtf8(#[from] Utf8Error),
    #[error("the message is neither RFC 5424 nor RFC 3164")]
    Malformed,
    #[error("the message carries no priority")]
    MissingPriority,
    #[error("the {0} field is too long")]
    FieldTooLong(&'static str),
    #[error("the structured data exceeds its bounds")]
    TooMuchStructuredData,
}


#[derive(Debug, Error)]
pub enum SpoolError {
    #[error("spool input/output failure")]
    Io(#[from] io::Error),
    #[error("the spool path is not a directory")]
    NotDirectory,
    #[error("the spool directory is not owned by the collector user")]
    WrongOwner,
    #[error("the spool directory is writable by others")]
    WritableByOthers,
    #[error("the segment size must hold one frame and the total size two segments")]
    BadSizes,
    #[error("the payload exceeds the record bound")]
    PayloadTooLarge,
    #[error("the spool directory holds too many segment files")]
    TooManySegments,
    #[error("the spool directory holds too many entries")]
    TooManyEntries,
    #[error("the spool needs a Unix host: the collector role is Linux-only")]
    Unsupported,
    #[error("a segment changed on disk: frame {0} is unreadable")]
    Corrupt(u64),
}


#[derive(Debug, Error)]
pub enum ListenError {
    #[error("the listen address is not a socket address")]
    BadAddress(#[source] std::net::AddrParseError),
    #[error("cannot bind the listening socket")]
    Bind(#[source] io::Error),
    #[error(
        "the tenant is not a valid customer tenant name: 1 to {} ASCII letters, digits, `_ . -`, starting with a letter or digit; {} are reserved",
        MAX_TENANT_BYTES,
        RESERVED_TENANTS.join(" and ")
    )]
    BadTenant,
    #[error("the forward batch must hold between 1 and 1000 records")]
    BadForwardBatch,
    #[error("the listener kind cannot change on reload: restart the collector")]
    KindChanged,
    #[error("{0} cannot change on reload: restart the collector")]
    StartOnly(&'static str),
    #[error("the settings file must name {0}")]
    MissingPath(&'static str),
    #[error("heartbeat_file needs agent_spool_file: with no agent spool nothing is forwarded")]
    HeartbeatWithoutAgentSpool,
    #[error("heartbeat_file {0}")]
    BadHeartbeat(&'static str),
    #[error("the admission limits are invalid")]
    Limits(#[from] ConfigError),
    #[error("the settings file cannot be loaded")]
    Settings(#[from] core_config::error::ConfigError),
}


#[derive(Debug, Error)]
pub enum ForwardError {
    #[error("spool failure")]
    Spool(#[from] SpoolError),
    #[error("forward input/output failure")]
    Io(#[from] io::Error),
    #[error("the forward cursor file is not a sequence number")]
    BadCursor(#[from] ParseIntError),
    #[error("a spooled record cannot be parsed")]
    Parse(#[from] ParseError),
    #[error("an event cannot be encoded")]
    Encode(#[from] core_export::error::ExportError),
    #[error("a spooled flow frame cannot be decoded")]
    Frame(#[from] FlowFrameError),
    #[error("a spooled trap frame cannot be decoded")]
    TrapFrame(#[from] TrapFrameError),
    #[error("a spooled syslog frame cannot be decoded")]
    SyslogFrame(#[from] SyslogFrameError),
}


#[derive(Debug, Error)]
pub enum SyslogFrameError {
    #[error("the syslog frame is {0} bytes, shorter than its header")]
    TooShort(usize),
}


#[derive(Debug, Error)]
pub enum FlowFrameError {
    #[error("the flow frame is {0} bytes, over the record bound")]
    TooLarge(usize),
    #[error("the flow frame is not a strict flow record")]
    Json(#[from] serde_json::Error),
    #[error("the flow frame has no integer version")]
    MissingVersion,
    #[error("the flow frame has version {0}, not a known one")]
    UnknownVersion(u64),
    #[error("the flow frame has no exporter")]
    MissingExporter,
}


#[derive(Debug, Error)]
pub enum TrapFrameError {
    #[error("the trap frame is {0} bytes, over the frame bound")]
    TooLarge(usize),
    #[error("the trap frame is not a strict trap record")]
    Json(#[from] serde_json::Error),
    #[error("the trap frame has no integer version")]
    MissingVersion,
    #[error("the trap frame has version {0}, not a known one")]
    UnknownVersion(u64),
    #[error("the trap frame has no source")]
    MissingSource,
    #[error("the trap frame has no record")]
    MissingRecord,
    #[error("the trap frame has a field it does not define")]
    ExtraField,
    #[error("the trap frame holds more varbinds than the ceiling")]
    TooManyVarbinds,
}


#[derive(Debug, Error)]
pub enum FlowStoreError {
    #[error("a flow record cannot be encoded")]
    Encode(#[from] serde_json::Error),
    #[error("a flow record cannot be appended to the spool")]
    Spool(#[from] SpoolError),
}


#[derive(Debug, Error)]
pub enum ServeError {
    #[error("usage: ostyr-site-collector <settings-file>")]
    Usage,
    #[error("the settings file cannot be loaded")]
    Settings(#[from] core_config::error::ConfigError),
    #[error("the settings are refused")]
    Listen(#[from] ListenError),
    #[error("the spool cannot be opened")]
    Spool(#[from] SpoolError),
    #[error("the agent spool directory is refused")]
    AgentSpool(#[from] agent_channel::error::AppError),
    #[error("the heartbeat file is refused")]
    Heartbeat(#[from] core_config::heartbeat::HeartbeatError),
    #[error("the audit file cannot be opened")]
    Audit(#[from] core_audit::error::AuditError),
    #[error("the settings file cannot be watched")]
    Watch(#[from] core_config::error::WatchError),
    #[error("the signals cannot be registered")]
    Signals(#[from] io::Error),
    #[error("the receive thread panicked")]
    WorkerPanicked,
}


#[derive(Debug, Error)]
pub enum DropsUnavailable {
    #[error("the inode of the listener socket cannot be read")]
    Inode(#[source] io::Error),
    #[error("the kernel UDP socket table cannot be read")]
    Table(#[source] io::Error),
    #[error("a row of the kernel UDP socket table holds a bad drops count")]
    Malformed(#[source] ParseIntError),
    #[error("the listener socket is not in the kernel UDP socket tables after {reads} reads")]
    NotListed { reads: usize },
}


#[derive(Debug, Error)]
pub enum KeaLineError {
    #[error("the event cannot be encoded")]
    Encode(#[from] core_export::error::ExportError),
    #[error("the event is refused by the collector line contract")]
    Contract(#[from] core_export::collector_line::CollectorLineError),
}


#[derive(Debug, Error)]
pub enum KeaServeError {
    #[error("usage: ostyr-site-kea <settings-file>")]
    Usage,
    #[error("the settings file cannot be loaded")]
    Settings(#[from] core_config::error::ConfigError),
    #[error("the settings are refused: {0}")]
    Invalid(&'static str),
    #[error("a start-only setting moved: {0}")]
    StartOnly(&'static str),
    #[error("the outbox directory is refused")]
    AgentSpool(#[from] agent_channel::error::AppError),
    #[error("the audit file cannot be opened")]
    Audit(#[from] core_audit::error::AuditError),
    #[error("the state directory is refused")]
    State(#[from] SpoolError),
    #[error("the state directory cannot be read")]
    StateIo(#[source] io::Error),
    #[error("the signals cannot be registered")]
    Signals(#[from] io::Error),
    #[error("the round cap was reached")]
    RoundCap,
}


#[derive(Debug, Error)]
pub enum CanaryServeError {
    #[error("usage: ostyr-site-canary <settings-file>")]
    Usage,
    #[error("the settings file cannot be loaded")]
    Settings(#[from] core_config::error::ConfigError),
    #[error("the settings are refused: {0}")]
    Invalid(&'static str),
    #[error("a start-only setting moved: {0}")]
    StartOnly(&'static str),
    #[error("the outbox directory is refused")]
    AgentSpool(#[from] agent_channel::error::AppError),
    #[error("the audit file cannot be opened or written")]
    Audit(#[from] core_audit::error::AuditError),
    #[error("the follower state or limits are refused")]
    Follower(#[from] ndr::error::NdrError),
    #[error("the signals cannot be registered")]
    Signals(#[from] io::Error),
    #[error("the round cap was reached")]
    RoundCap,
}


/// A refused canary line: fixed words only, never a byte of the line or a serde message, which repeats the peer's text.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CanaryLineError {
    #[error("the canary line exceeds the line limit")]
    Oversize,
    #[error("the canary line nests too deep or holds too many elements")]
    Shape,
    #[error("the canary line is not an OpenCanary log line ({0:?})")]
    NotJson(serde_json::error::Category),
    #[error("the canary line holds a source that is not an address")]
    BadAddress,
    #[error("the canary line holds a port outside 1 to 65535")]
    BadPort,
    #[error("the canary line holds a logtype outside 1 to 999999")]
    BadLogtype,
    #[error("the canary event cannot be encoded")]
    Encode,
    #[error("the canary event is refused by the collector line contract")]
    Contract(#[from] core_export::collector_line::CollectorLineError),
}
