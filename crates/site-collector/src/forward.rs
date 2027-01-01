use crate::dirfs::{open_read, write_text_atomic};
use crate::error::{FlowFrameError, ForwardError, TrapFrameError};
use crate::event::{flow_events, trap_event};
use crate::flow_frame::{decode_flow_frame, single_flow_batch};
use crate::forward_model::{
    EventLines, ForwardLimits, ForwardReport, CURSOR_FILE, CURSOR_MAX_BYTES, CURSOR_TEMPORARY, FACILITY_NAMES, FOLD_CLOSE, FOLD_OPEN, FOLD_PREFIX,
    MAX_FOLD_DIGITS, MAX_FORWARD_BATCH_RECORDS, MAX_FORWARD_HOST_BYTES, MAX_FORWARD_MESSAGE_BYTES, MAX_PASS_BATCHES, MAX_RAW_HOST_BYTES, MODULE,
    NANOS_PER_MILLI, SSHD_APPS, UNKNOWN_FACILITY,
};
use crate::listen_model::ListenerKind;
use crate::model::{SyslogRecord, FACILITY_WEIGHT, MAX_APP_BYTES};
use crate::parse::parse_syslog;
use crate::spool::{acknowledge, read_from};
use crate::spool_model::{Record, Spool};
use crate::syslog_frame::decode_syslog_frame;
use crate::trap_frame::decode_trap_frame;
use crate::types::{CursorWriter, DirHandle, SyncFn, UnixMillis};
use agent_channel::spool::{append_back, suffixed, SENDING_SUFFIX};
use core_export::collector_line::{LOGIN_CATEGORY, LOGIN_TYPE};
use core_export::ecs::{blank_event, to_json, EcsEvent, EndpointFields, EventFields, HostFields, UserFields};
use core_export::types::LabelMap;
use ecs_normalise::sshd::{sshd_login, SshLogin};
use ecs_normalise::suricata::{is_unsafe, non_empty};
use std::fs;
use std::io::{self, Read};
use std::net::IpAddr;
use std::path::Path;
use time::OffsetDateTime;


/// The next sequence to forward; a missing file is the start, a cursor file that is not a number is refused.
pub fn read_cursor(dir: &DirHandle) -> Result<u64, ForwardError> {
    match open_read(dir, CURSOR_FILE) {
        Ok(file) => {
            let mut text = String::new();
            file.take(CURSOR_MAX_BYTES).read_to_string(&mut text)?;
            Ok(text.trim().parse()?)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(0),
        Err(error) => Err(error.into()),
    }
}


/// Written to a temporary file in the spool directory, synced, renamed over the cursor, directory synced.
pub fn write_cursor(dir: &DirHandle, next: u64) -> io::Result<()> {
    write_text_atomic(dir, CURSOR_TEMPORARY, CURSOR_FILE, &format!("{next}\n"))
}


/// The size of a file, zero when it does not exist.
pub fn file_bytes(path: &Path) -> io::Result<u64> {
    match fs::metadata(path) {
        Ok(metadata) => Ok(metadata.len()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(0),
        Err(error) => Err(error),
    }
}


/// The text cut to at most `max` bytes on a character boundary, with a visible marker holding the number of bytes cut.
pub fn cut_text(text: &str, max: usize) -> String {
    let kept: String = text
        .chars()
        .scan(0usize, |used, character| {
            *used += character.len_utf8();
            (*used <= max).then_some(character)
        })
        .collect();
    if kept.len() < text.len() {
        format!("{kept}[+{} bytes cut]", text.len() - kept.len())
    } else {
        kept
    }
}


/// Characters the ecs-normalise classifier calls unsafe removed, then cut.
pub fn clean_text(text: &str, max: usize) -> String {
    cut_text(&text.chars().filter(|character| !is_unsafe(*character)).collect::<String>(), max)
}


/// Letters, digits, dot, dash, underscore and colon, never starting with a dash, within the host name limit.
pub fn valid_hostname(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= MAX_FORWARD_HOST_BYTES
        && !host.starts_with('-')
        && host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b':'))
}


pub fn facility_name(priority: u8) -> &'static str {
    FACILITY_NAMES
        .get(usize::from(priority / FACILITY_WEIGHT))
        .copied()
        .unwrap_or(UNKNOWN_FACILITY)
}


const YEAR_ZERO_UNIX_SECONDS: i64 = -62_167_219_200;


const YEAR_9999_END_UNIX_SECONDS: i64 = 253_402_300_799;


/// The time of a unix second count when it is a year 0 to 9999 time that JSON can encode.
pub fn representable_time(seconds: i64) -> Option<OffsetDateTime> {
    Some(seconds)
        .filter(|value| (YEAR_ZERO_UNIX_SECONDS..=YEAR_9999_END_UNIX_SECONDS).contains(value))
        .and_then(|value| OffsetDateTime::from_unix_timestamp(value).ok())
}


/// The record time, or the forward time when the record has none or an unrepresentable one; never logs, the caller counts.
pub fn event_time(timestamp: Option<i64>, now: OffsetDateTime) -> OffsetDateTime {
    timestamp.and_then(representable_time).unwrap_or(now)
}


/// True when the record carries a time that cannot be represented, so `event_time` replaces it.
pub fn time_out_of_range(timestamp: Option<i64>) -> bool {
    timestamp.is_some_and(|seconds| representable_time(seconds).is_none())
}


/// The receipt time of a unix millisecond count when it is a time JSON can encode.
pub fn receipt_time(milliseconds: UnixMillis) -> Option<OffsetDateTime> {
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(milliseconds) * NANOS_PER_MILLI)
        .ok()
        .filter(|time| representable_time(time.unix_timestamp()).is_some())
}


/// The moment a syslog line is judged at, at its receipt and at its forwarding: the receipt time, `absent` when there is none or JSON cannot encode it.
pub fn receipt_moment(received: Option<UnixMillis>, absent: OffsetDateTime) -> OffsetDateTime {
    received.and_then(receipt_time).unwrap_or(absent)
}


/// The line inside `message repeated <1 to 4 digits> times: [ <line>]`, the space after the bracket optional; a folded line inside is not opened.
pub fn folded_line(message: &str) -> Option<&str> {
    let (count, rest) = message.strip_prefix(FOLD_PREFIX)?.split_once(FOLD_OPEN)?;
    let line = rest
        .strip_suffix(FOLD_CLOSE)
        .filter(|_| (1..=MAX_FOLD_DIGITS).contains(&count.len()) && count.bytes().all(|symbol| symbol.is_ascii_digit()))?;
    Some(line.strip_prefix(' ').unwrap_or(line))
}


/// The login attempt a line states when its app, as parsed, is `sshd`; `message` is the cleaned text, the one that is stored.
pub fn syslog_login(app: Option<&str>, message: &str) -> Option<SshLogin> {
    app.filter(|name| SSHD_APPS.contains(name))
        .and_then(|_| sshd_login(folded_line(message).unwrap_or(message)))
}


pub fn build_event(sequence: u64, epoch: &str, parsed: &SyslogRecord, origin: (Option<IpAddr>, Option<UnixMillis>), now: OffsetDateTime) -> EcsEvent {
    let (peer, received) = origin;
    let facility = facility_name(parsed.priority);
    let valid_host = parsed.host.as_deref().filter(|host| valid_hostname(host));
    let raw_host = parsed.host.as_deref().filter(|host| !valid_hostname(host));
    let host_ip = peer.map(|address| address.to_canonical().to_string()).into_iter().collect::<Vec<_>>();
    let message = clean_text(&parsed.message, MAX_FORWARD_MESSAGE_BYTES);
    let login = syslog_login(parsed.app.as_deref(), &message);
    let labels: LabelMap = [
        Some(("syslog_facility", facility.to_owned())),
        Some(("syslog_severity", (parsed.priority % FACILITY_WEIGHT).to_string())),
        Some(("collector_sequence", sequence.to_string())),
        Some(("collector_epoch", epoch.to_owned())),
        parsed.app.as_deref().map(|app| ("syslog_app", clean_text(app, MAX_APP_BYTES))),
        raw_host.map(|host| ("syslog_host_raw", clean_text(host, MAX_RAW_HOST_BYTES))),
        parsed.host.as_ref().map(|_| ("syslog_host_claimed", "true".to_owned())),
    ]
    .into_iter()
    .flatten()
    .map(|(name, value)| (name.to_owned(), value))
    .collect();
    EcsEvent {
        event: EventFields {
            kind: Some("event".to_owned()),
            category: login.iter().map(|_| LOGIN_CATEGORY.to_owned()).collect(),
            types: login.iter().map(|_| LOGIN_TYPE.to_owned()).collect(),
            action: login.as_ref().map(|found| found.action.to_owned()),
            outcome: login.as_ref().map(|found| found.outcome.to_owned()),
            module: Some(MODULE.to_owned()),
            dataset: Some(format!("{MODULE}.{facility}")),
            ingested: received.and_then(receipt_time),
            severity: Some(u32::from(parsed.priority % FACILITY_WEIGHT)),
            ..EventFields::default()
        },
        message: Some(message),
        host: (valid_host.is_some() || !host_ip.is_empty()).then(|| HostFields {
            name: valid_host.map(str::to_owned),
            ip: host_ip,
            ..HostFields::default()
        }),
        source: non_empty(EndpointFields {
            ip: login.as_ref().and_then(|found| found.source).map(|address| address.to_string()),
            port: login.as_ref().and_then(|found| found.port),
            ..EndpointFields::default()
        }),
        user: non_empty(UserFields {
            name: login.and_then(|found| found.user),
            ..UserFields::default()
        }),
        labels,
        ..blank_event(event_time(parsed.timestamp, now))
    }
}


/// The number of record times replaced in a batch, logged once when above zero (never per record).
pub fn report_time_substitutions(produced: &[EventLines]) -> u64 {
    let time_substituted = produced.iter().map(|event| event.time_substituted).sum::<u64>();
    if time_substituted > 0 {
        tracing::warn!(time_substituted, "record times out of range, the forward time is used");
    }
    time_substituted
}


/// The event lines of a spooled record by listener kind: one for a syslog message or a flow frame, an error when the payload is not that kind's.
pub fn event_line(record: &Record, kind: ListenerKind, epoch: &str, now: OffsetDateTime) -> Result<EventLines, ForwardError> {
    match kind {
        ListenerKind::Syslog => {
            let (peer, received, datagram) = decode_syslog_frame(&record.payload)?;
            let parsed = parse_syslog(datagram, receipt_moment(received, now))?;
            Ok(EventLines {
                lines: vec![to_json(&build_event(record.sequence, epoch, &parsed, (peer, received), now))?],
                time_substituted: u64::from(time_out_of_range(parsed.timestamp)),
                unframed: u64::from(peer.is_none()),
                no_receipt: u64::from(received.is_none()),
            })
        }
        ListenerKind::Netflow => {
            let (exporter, flow) = decode_flow_frame(&record.payload)?;
            let batch = single_flow_batch(flow);
            let lines = flow_events(&batch, exporter, epoch, record.sequence, now)
                .iter()
                .map(to_json)
                .collect::<Result<Vec<_>, _>>()?;
            Ok(EventLines {
                lines,
                time_substituted: 0,
                unframed: 0,
                no_receipt: 0,
            })
        }
        ListenerKind::SnmpTrap => {
            let (source, trap) = decode_trap_frame(&record.payload)?;
            Ok(EventLines {
                lines: vec![to_json(&trap_event(&trap, source, epoch, record.sequence, now))?],
                time_substituted: 0,
                unframed: 0,
                no_receipt: 0,
            })
        }
    }
}


/// A fixed reduction of an error for the log: never a value quoted from a frame.
pub fn forward_error_kind(error: &ForwardError) -> String {
    match error {
        ForwardError::Frame(FlowFrameError::Json(source)) => format!(
            "the flow frame is not a strict flow record ({:?}, line {}, column {})",
            source.classify(),
            source.line(),
            source.column()
        ),
        ForwardError::Frame(inner) => inner.to_string(),
        ForwardError::TrapFrame(TrapFrameError::Json(source)) => format!(
            "the trap frame is not a strict trap record ({:?}, line {}, column {})",
            source.classify(),
            source.line(),
            source.column()
        ),
        ForwardError::TrapFrame(inner) => inner.to_string(),
        other => other.to_string(),
    }
}


pub fn is_unknown_version(error: &ForwardError) -> bool {
    matches!(
        error,
        ForwardError::Frame(FlowFrameError::UnknownVersion(_)) | ForwardError::TrapFrame(TrapFrameError::UnknownVersion(_))
    )
}


/// Reads the records after the cursor, syncs the segments and directory holding them (once, only for a non-empty batch) so every forwarded sequence is durable, appends their event lines to the agent spool in one call, then moves the cursor and acknowledges. A record that does not decode is counted, logged once for the batch, and the cursor moves past it.
pub fn forward_batch(
    spool: &mut Spool,
    agent_spool: &Path,
    limits: &ForwardLimits,
    now: OffsetDateTime,
    write_cursor_to: CursorWriter,
    sync_to: SyncFn,
    cursor: u64,
) -> Result<ForwardReport, ForwardError> {
    let records = read_from(spool, cursor, limits.max_records.min(MAX_FORWARD_BATCH_RECORDS))?;
    let outcomes = records
        .iter()
        .map(|record| event_line(record, limits.kind, &spool.epoch, now).map_err(|error| (record.sequence, error)))
        .collect::<Vec<_>>();
    let failures = outcomes.iter().filter_map(|outcome| outcome.as_ref().err()).collect::<Vec<_>>();
    let unknown_version = failures.iter().filter(|(_, error)| is_unknown_version(error)).count() as u64;
    let malformed = failures.len() as u64 - unknown_version;
    let first_failure = failures
        .first()
        .map(|(sequence, error)| format!("sequence {sequence}: {}", forward_error_kind(error)));
    if let Some(first) = first_failure {
        tracing::warn!(malformed, unknown_version, %first, "spooled records skipped");
    }
    let produced = outcomes.into_iter().flatten().collect::<Vec<_>>();
    let time_substituted = report_time_substitutions(&produced);
    let unframed = produced.iter().map(|event| event.unframed).sum::<u64>();
    let no_receipt = produced.iter().map(|event| event.no_receipt).sum::<u64>();
    let lines = produced.into_iter().flat_map(|event| event.lines).collect::<Vec<_>>();
    let forwarded = lines.len() as u64;
    if let Some(last) = records.last().map(|record| record.sequence) {
        sync_to(spool, cursor, last.saturating_add(1))?;
    }
    append_back(lines.into_iter().map(Ok), agent_spool)?;
    if let Some(last) = records.last().map(|record| record.sequence) {
        write_cursor_to(&spool.dir, last.saturating_add(1))?;
        acknowledge(spool, last)?;
    }
    Ok(ForwardReport {
        forwarded,
        skipped_unparsable: malformed,
        skipped_unknown_version: unknown_version,
        refused_full: 0,
        time_substituted,
        unframed,
        no_receipt,
    })
}


/// One forward pass. At least once: a failure between the append and the cursor write forwards the same batch again with the same `collector_sequence`.
pub fn forward_once(
    spool: &mut Spool,
    agent_spool: &Path,
    limits: &ForwardLimits,
    now: OffsetDateTime,
    write_cursor_to: CursorWriter,
    sync_to: SyncFn,
) -> Result<ForwardReport, ForwardError> {
    let cursor = read_cursor(&spool.dir)?.min(spool.next_sequence);
    let pending = file_bytes(agent_spool)?.saturating_add(file_bytes(&suffixed(agent_spool, SENDING_SUFFIX))?);
    if pending >= limits.agent_spool_max_bytes {
        tracing::warn!(pending, "the agent spool is full, the batch is not forwarded and the cursor stays");
        Ok(ForwardReport {
            refused_full: 1,
            ..ForwardReport::default()
        })
    } else {
        forward_batch(spool, agent_spool, limits, now, write_cursor_to, sync_to, cursor)
    }
}


pub fn add_reports(first: ForwardReport, second: ForwardReport) -> ForwardReport {
    ForwardReport {
        forwarded: first.forwarded.saturating_add(second.forwarded),
        skipped_unparsable: first.skipped_unparsable.saturating_add(second.skipped_unparsable),
        skipped_unknown_version: first.skipped_unknown_version.saturating_add(second.skipped_unknown_version),
        refused_full: first.refused_full.saturating_add(second.refused_full),
        time_substituted: first.time_substituted.saturating_add(second.time_substituted),
        unframed: first.unframed.saturating_add(second.unframed),
        no_receipt: first.no_receipt.saturating_add(second.no_receipt),
    }
}


/// A batch that read as many records as it may: more are probably waiting.
pub fn batch_was_full(report: &ForwardReport, limits: &ForwardLimits) -> bool {
    let handled = report
        .forwarded
        .saturating_add(report.skipped_unparsable)
        .saturating_add(report.skipped_unknown_version);
    report.refused_full == 0 && handled > 0 && handled >= limits.max_records.min(MAX_FORWARD_BATCH_RECORDS) as u64
}


/// One forward pass: batches follow each other while they come back full, at most `MAX_PASS_BATCHES`, so a pass keeps up with the admission rate.
pub fn forward_pass(
    spool: &mut Spool,
    agent_spool: &Path,
    limits: &ForwardLimits,
    now: OffsetDateTime,
    write_cursor_to: CursorWriter,
    sync_to: SyncFn,
) -> Result<ForwardReport, ForwardError> {
    (0..MAX_PASS_BATCHES)
        .try_fold((ForwardReport::default(), true), |(total, more), _| {
            if more {
                let report = forward_once(spool, agent_spool, limits, now, write_cursor_to, sync_to)?;
                Ok((add_reports(total, report), batch_was_full(&report, limits)))
            } else {
                Ok((total, false))
            }
        })
        .map(|(total, _)| total)
}
