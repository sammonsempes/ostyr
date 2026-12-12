//! Unbound `log-queries` and `log-replies` lines (with `log-tag-queryreply`) mapped to ECS DNS events. The name is the client's input: nothing is decoded.

use crate::convert::Outcome;
use crate::error::DnsError;
use crate::suricata::{clean, with_labels};
use crate::types::Label;
use core_export::ecs::{blank_event, DnsFields, DnsQuestion, EcsEvent, EndpointFields, EventFields};
use std::net::IpAddr;
use time::OffsetDateTime;


pub const MODULE: &str = "unbound";


pub const DATASET_QUERY: &str = "unbound.query";


pub const DATASET_REPLY: &str = "unbound.reply";


pub const OTHER_LINE: &str = "dns:other";


pub const RPZ_LINE: &str = "dns:rpz";


pub const RPZ_PREFIX: &str = "rpz: applied ";


pub const QUERY_KIND: &str = "query";


pub const REPLY_KIND: &str = "reply";


pub const INFO_KIND: &str = "info";


pub const IDENT_OPEN: &str = "] unbound[";


pub const MAX_EPOCH: u64 = 253_402_300_799;


pub const MAX_EPOCH_DIGITS: usize = 12;


pub const MAX_PID_DIGITS: usize = 10;


pub const MAX_THREAD_DIGITS: usize = 8;


pub const MAX_KIND_CHARS: usize = 16;


pub const MAX_NAME_CHARS: usize = 253;


pub const MAX_LABEL_CHARS: usize = 63;


pub const MAX_NUMBER_DIGITS: usize = 5;


pub const QUERY_FIELDS: usize = 4;


pub const REPLY_FIELDS: usize = 8;


pub const NULL_NAME: &str = "null";


pub const ABSENT: &str = "-";


pub const ROOT: &str = ".";


pub const REPLACED_LABEL: &str = "unbound_name_replaced";


pub const BAD_NAME_LABEL: &str = "unbound_bad_name";


pub const BAD_TYPE_LABEL: &str = "unbound_bad_type";


pub const BAD_CLASS_LABEL: &str = "unbound_bad_class";


pub const BAD_RCODE_LABEL: &str = "unbound_bad_rcode";


pub const BAD_CLIENT_LABEL: &str = "unbound_bad_client";


pub const CLASS_LABEL: &str = "unbound_question_class";


pub const QUERY_TYPE: &str = "query";


pub const REPLY_TYPE: &str = "answer";


pub const TYPES: &[&str] = &[
    "A",
    "NS",
    "CNAME",
    "SOA",
    "PTR",
    "MX",
    "TXT",
    "AAAA",
    "SRV",
    "NAPTR",
    "DS",
    "RRSIG",
    "DNSKEY",
    "NSEC",
    "NSEC3",
    "NSEC3PARAM",
    "HTTPS",
    "SVCB",
    "CAA",
    "ANY",
    "AXFR",
    "IXFR",
    "TLSA",
    "SSHFP",
    "DNAME",
    "HINFO",
    "CDS",
    "CDNSKEY",
];


pub const CLASSES: &[&str] = &["IN", "CH", "HS"];


pub const RCODES: &[&str] = &[
    "NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMPL", "REFUSED", "YXDOMAIN", "YXRRSET", "NXRRSET", "NOTAUTH", "NOTZONE",
];


/// The parsed start of a line: its time, its kind word (`query`, `reply`, `info`, ...) and the text after `kind: `.
#[derive(Debug, PartialEq, Eq)]
pub struct Prefix<'line> {
    pub time: OffsetDateTime,
    pub kind: &'line str,
    pub rest: &'line str,
}


/// The fields of a query or reply line; `rcode` is present on a reply only.
#[derive(Debug, PartialEq, Eq)]
pub struct Fields<'line> {
    pub client: &'line str,
    pub name: &'line str,
    pub qtype: &'line str,
    pub class: &'line str,
    pub rcode: Option<&'line str>,
}


/// The `[epoch]` digits as a UTC time: 1 to 12 ASCII digits, at most `MAX_EPOCH`.
pub fn epoch_time(digits: &str) -> Result<OffsetDateTime, DnsError> {
    Some(digits)
        .filter(|found| (1..=MAX_EPOCH_DIGITS).contains(&found.len()) && found.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|found| found.parse::<u64>().ok())
        .filter(|seconds| *seconds <= MAX_EPOCH)
        .and_then(|seconds| i64::try_from(seconds).ok())
        .and_then(|seconds| OffsetDateTime::from_unix_timestamp(seconds).ok())
        .ok_or(DnsError::BadTimestamp)
}


/// `<pid>:<thread>` of the log identity: decimal digits, a colon, lowercase hex.
pub fn valid_ids(ids: &str) -> bool {
    ids.split_once(':').is_some_and(|(pid, thread)| {
        (1..=MAX_PID_DIGITS).contains(&pid.len())
            && pid.bytes().all(|byte| byte.is_ascii_digit())
            && (1..=MAX_THREAD_DIGITS).contains(&thread.len())
            && thread.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}


/// Splits `[<epoch>] unbound[<pid>:<thread>] <kind>: <rest>`; a line of another shape is `BadPrefix`, a bad epoch `BadTimestamp`.
pub fn parse_prefix(line: &str) -> Result<Prefix<'_>, DnsError> {
    let body = line.strip_prefix('[').ok_or(DnsError::BadPrefix)?;
    let (digits, after) = body.split_once(IDENT_OPEN).ok_or(DnsError::BadPrefix)?;
    let time = epoch_time(digits)?;
    let (ids, tail) = after.split_once("] ").ok_or(DnsError::BadPrefix)?;
    let (kind, rest) = tail.split_once(": ").ok_or(DnsError::BadPrefix)?;
    let wellformed = valid_ids(ids) && (1..=MAX_KIND_CHARS).contains(&kind.len()) && kind.bytes().all(|byte| byte.is_ascii_lowercase());
    wellformed.then_some(Prefix { time, kind, rest }).ok_or(DnsError::BadPrefix)
}


/// The four fields of a query line, exactly; the split never yields more than five pieces.
pub fn query_fields(rest: &str) -> Result<Fields<'_>, DnsError> {
    let parts: Vec<&str> = rest.splitn(QUERY_FIELDS + 1, ' ').collect();
    match parts.as_slice() {
        [client, name, qtype, class] => Ok(Fields {
            client,
            name,
            qtype,
            class,
            rcode: None,
        }),
        _ => Err(DnsError::BadFieldCount),
    }
}


/// The eight fields of a reply line, exactly; a FORMERR reply ends with one space, which is dropped first.
pub fn reply_fields(rest: &str) -> Result<Fields<'_>, DnsError> {
    let trimmed = rest.strip_suffix(' ').unwrap_or(rest);
    let parts: Vec<&str> = trimmed.splitn(REPLY_FIELDS + 1, ' ').collect();
    match parts.as_slice() {
        [client, name, qtype, class, rcode, _time, _cached, _size] => Ok(Fields {
            client,
            name,
            qtype,
            class,
            rcode: Some(rcode),
        }),
        _ => Err(DnsError::BadFieldCount),
    }
}


/// One label: 1 to 63 characters of `[A-Za-z0-9_*?-]`.
pub fn valid_label(label: &str) -> bool {
    (1..=MAX_LABEL_CHARS).contains(&label.len())
        && label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'*' || byte == b'?' || byte == b'-')
}


/// The name as Unbound wrote it, ASCII-lowercased and without its final dot (the root stays `.`); `None` when it breaks the grammar.
pub fn valid_name(raw: &str) -> Option<String> {
    let trimmed = raw.strip_suffix('.')?;
    let grammar = trimmed.is_empty() || (trimmed.len() <= MAX_NAME_CHARS && trimmed.split('.').all(valid_label));
    grammar.then(|| {
        if trimmed.is_empty() {
            ROOT.to_string()
        } else {
            trimmed.to_ascii_lowercase()
        }
    })
}


/// `dns.question.name` and its labels: the bare `null` is no name, a `-` is no name when all_dashes (name, type and class are `-`), a bad name is only a label.
pub fn question_name(raw: &str, all_dashes: bool) -> (Option<String>, Vec<Label>) {
    if raw == NULL_NAME || all_dashes {
        (None, Vec::new())
    } else if let Some(name) = valid_name(raw) {
        let replaced = raw.matches('?').count();
        let label = Some(replaced)
            .filter(|count| *count > 0)
            .map(|count| (REPLACED_LABEL.to_string(), count.to_string()));
        (Some(name), label.into_iter().collect())
    } else {
        (None, vec![(BAD_NAME_LABEL.to_string(), clean(raw))])
    }
}


/// `<prefix>` followed by 1 to 5 ASCII digits.
pub fn numbered(prefix: &str, raw: &str) -> bool {
    raw.strip_prefix(prefix)
        .is_some_and(|digits| (1..=MAX_NUMBER_DIGITS).contains(&digits.len()) && digits.bytes().all(|byte| byte.is_ascii_digit()))
}


/// A token kept as is when it is in the allowlist or numbered; `-` is nothing; anything else is the cleaned label `bad`.
pub fn allowed(raw: &str, known: &[&str], numbered_prefix: Option<&str>, bad: &str) -> (Option<String>, Option<Label>) {
    if raw == ABSENT {
        (None, None)
    } else if known.contains(&raw) || numbered_prefix.is_some_and(|prefix| numbered(prefix, raw)) {
        (Some(raw.to_string()), None)
    } else {
        (None, Some((bad.to_string(), clean(raw))))
    }
}


/// The client as a canonical `IpAddr`, or the cleaned label `unbound_bad_client`.
pub fn client_address(raw: &str) -> (Option<String>, Option<Label>) {
    match raw.parse::<IpAddr>() {
        Ok(address) => (Some(address.to_canonical().to_string()), None),
        Err(_) => (None, Some((BAD_CLIENT_LABEL.to_string(), clean(raw)))),
    }
}


/// The ECS event of one query or reply line.
pub fn dns_event(prefix: &Prefix<'_>, fields: &Fields<'_>) -> EcsEvent {
    let reply = fields.rcode.is_some();
    let all_dashes = fields.name == ABSENT && fields.qtype == ABSENT && fields.class == ABSENT;
    let (name, name_labels) = question_name(fields.name, all_dashes);
    let (qtype, bad_type) = allowed(fields.qtype, TYPES, Some("TYPE"), BAD_TYPE_LABEL);
    let (class, bad_class) = allowed(fields.class, CLASSES, Some("CLASS"), BAD_CLASS_LABEL);
    let (rcode, bad_rcode) = allowed(fields.rcode.unwrap_or(ABSENT), RCODES, None, BAD_RCODE_LABEL);
    let (client, bad_client) = client_address(fields.client);
    let class_label = class.map(|found| (CLASS_LABEL.to_string(), found));
    let event = EcsEvent {
        event: EventFields {
            kind: Some("event".to_string()),
            category: vec!["network".to_string()],
            types: vec!["protocol".to_string()],
            dataset: Some(if reply { DATASET_REPLY } else { DATASET_QUERY }.to_string()),
            module: Some(MODULE.to_string()),
            ..EventFields::default()
        },
        source: Some(EndpointFields {
            ip: client,
            ..EndpointFields::default()
        })
        .filter(|found| *found != EndpointFields::default()),
        dns: Some(DnsFields {
            question: DnsQuestion { name, kind: qtype },
            kind: Some(if reply { REPLY_TYPE } else { QUERY_TYPE }.to_string()),
            response_code: rcode,
            resolved_ip: Vec::new(),
        }),
        ..blank_event(prefix.time)
    };
    let name_bad = name_labels.into_iter().map(Some);
    with_labels(event, name_bad.chain([bad_type, bad_class, bad_rcode, bad_client, class_label]))
}


/// Maps one Unbound log line: a query or reply is an event, an `rpz: applied` line is `dns:rpz`, any other well-formed line is `dns:other`.
pub fn parse_dns(line: &str) -> Result<Outcome, DnsError> {
    let prefix = parse_prefix(line)?;
    match prefix.kind {
        QUERY_KIND => query_fields(prefix.rest).map(|fields| Outcome::Event(Box::new(dns_event(&prefix, &fields)))),
        REPLY_KIND => reply_fields(prefix.rest).map(|fields| Outcome::Event(Box::new(dns_event(&prefix, &fields)))),
        INFO_KIND if prefix.rest.starts_with(RPZ_PREFIX) => Ok(Outcome::Unknown(RPZ_LINE.to_string())),
        _ => Ok(Outcome::Unknown(OTHER_LINE.to_string())),
    }
}
