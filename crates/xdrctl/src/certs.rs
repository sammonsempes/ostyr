use crate::alerts::NONE_MARK;
use crate::error::CliError;
use crate::model::{CertDetailReply, CertListReply, CertView, Context, Report, SightingView};
use crate::paste::{inert_text, paste_if, paste_name};
use crate::reports::{fetch, parse_reply, shown};
use crate::vulns::{decode_cursor, next_cursor_line};
use percent_encoding::utf8_percent_encode;


pub const LIST_PATH: &str = "/certificates";


pub const DEFAULT_LIMIT: u32 = 50;


pub const FINGERPRINT_LENGTH: usize = 64;


pub const MAX_CURSOR_CHARS: usize = 85;


pub const CURSOR_SEPARATOR: char = ':';


pub const UNUSABLE_FINGERPRINT: &str = "%%unusable-fingerprint";


pub const MAX_DNS_SHOWN: usize = 10;


pub const MAX_SIGHTINGS_SHOWN: usize = 100;


pub const TABLE_HEADER: &str = "fingerprint\tsubject\tissuer\tdns_names\tnot_before\tnot_after\tkey\tself_signed\texpiry";


/// A copy of cert-inventory's `is_fingerprint`: lowercase hexadecimal SHA-256, 64 characters.
pub fn valid_fingerprint(text: &str) -> bool {
    text.len() == FINGERPRINT_LENGTH && text.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}


/// The store's canonical cursor: a signed number and a fingerprint joined by one colon; a pre-filter, the server stays the authority.
pub fn valid_cert_cursor(cursor: &str) -> bool {
    cursor.len() <= MAX_CURSOR_CHARS
        && cursor.split_once(CURSOR_SEPARATOR).is_some_and(|(number, fingerprint)| {
            number.parse::<i64>().is_ok_and(|parsed| parsed.to_string() == number) && valid_fingerprint(fingerprint)
        })
}


/// An optional minus and ASCII digits within `i64`, rebuilt from the parsed number so nothing else reaches the query.
pub fn parse_expiring_before(text: &str) -> Option<i64> {
    let digits = text.strip_prefix('-').unwrap_or(text);
    (!digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit()))
        .then(|| text.parse::<i64>().ok())
        .flatten()
}


pub fn list_path(expiring_before: Option<&str>, limit: Option<u32>, cursor: Option<&str>) -> Result<String, CliError> {
    let seconds = expiring_before
        .map(|text| parse_expiring_before(text).ok_or(CliError::InvalidArgument("expiring-before")))
        .transpose()?;
    if cursor.is_some_and(|value| !valid_cert_cursor(value)) {
        Err(CliError::InvalidArgument("cursor"))
    } else {
        let query = seconds
            .map(|value| format!("expiring_before={value}"))
            .into_iter()
            .chain(limit.map(|value| format!("limit={value}")))
            .chain(cursor.map(|value| format!("cursor={}", utf8_percent_encode(value, crate::assets::ID_ENCODE_SET))))
            .collect::<Vec<_>>()
            .join("&");
        Ok(if query.is_empty() {
            LIST_PATH.to_owned()
        } else {
            format!("{LIST_PATH}?{query}")
        })
    }
}


pub fn dns_text(names: &[String]) -> String {
    let more = names.len().saturating_sub(MAX_DNS_SHOWN);
    let listed = names
        .iter()
        .take(MAX_DNS_SHOWN)
        .map(|name| paste_name(Some(name.as_str())))
        .collect::<Vec<_>>()
        .join(",");
    if more > 0 {
        format!("{listed},...[{more} more]")
    } else if listed.is_empty() {
        NONE_MARK.to_owned()
    } else {
        listed
    }
}


pub fn key_text(cert: &CertView) -> String {
    cert.key_bits
        .map_or_else(|| shown(&cert.key_type), |bits| format!("{} {bits}", shown(&cert.key_type)))
}


pub fn cert_row(cert: &CertView) -> String {
    [
        paste_if(&cert.fingerprint, valid_fingerprint, UNUSABLE_FINGERPRINT),
        inert_text(&cert.subject),
        inert_text(&cert.issuer),
        dns_text(&cert.dns_names),
        shown(&cert.not_before),
        shown(&cert.not_after),
        key_text(cert),
        cert.self_signed.to_string(),
        shown(&cert.expiry),
    ]
    .join("\t")
}


pub fn skipped_line(skipped: usize) -> Option<String> {
    (skipped > 0).then(|| format!("skipped: {skipped} stored certificates the server could not show"))
}


pub fn truncated_line(total: usize, cap: usize) -> Option<String> {
    (total > cap).then(|| format!("TRUNCATED: showing {cap} of {total} certificates"))
}


pub fn list_text(reply: &CertListReply, limit: Option<u32>) -> String {
    let cap = limit.unwrap_or(DEFAULT_LIMIT) as usize;
    let footer = reply
        .next_cursor
        .as_deref()
        .map_or_else(|| "no more certificates".to_owned(), |cursor| next_cursor_line(cursor, valid_cert_cursor));
    std::iter::once(TABLE_HEADER.to_owned())
        .chain(reply.items.iter().take(cap).map(cert_row))
        .chain(truncated_line(reply.items.len(), cap))
        .chain(skipped_line(reply.skipped))
        .chain(std::iter::once(footer))
        .collect::<Vec<_>>()
        .join("\n")
}


pub fn sighting_line(sighting: &SightingView) -> String {
    format!(
        "sighting: {}\t{}\t{}",
        shown(&sighting.kind),
        inert_text(&sighting.reference),
        shown(&sighting.last_seen)
    )
}


pub fn show_text(reply: &CertDetailReply) -> String {
    let cert = &reply.cert;
    let notices = [
        (reply.sightings.len() > MAX_SIGHTINGS_SHOWN)
            .then(|| format!("TRUNCATED: showing {MAX_SIGHTINGS_SHOWN} of {} sightings", reply.sightings.len())),
        (reply.sightings_skipped > 0).then(|| format!("skipped: {} stored sightings the server could not show", reply.sightings_skipped)),
        reply
            .sightings_truncated
            .then(|| "TRUNCATED: the server cut this certificate's sightings".to_owned()),
    ];
    [
        format!("fingerprint: {}", paste_if(&cert.fingerprint, valid_fingerprint, UNUSABLE_FINGERPRINT)),
        format!("subject: {}", inert_text(&cert.subject)),
        format!("issuer: {}", inert_text(&cert.issuer)),
        format!("dns names: {}", dns_text(&cert.dns_names)),
        format!("not before: {}", shown(&cert.not_before)),
        format!("not after: {}", shown(&cert.not_after)),
        format!("key: {}", key_text(cert)),
        format!("self signed: {}", cert.self_signed),
        format!("first seen: {}", shown(&cert.first_seen)),
        format!("last seen: {}", shown(&cert.last_seen)),
        format!("expiry: {}", shown(&cert.expiry)),
    ]
    .into_iter()
    .chain(reply.sightings.iter().take(MAX_SIGHTINGS_SHOWN).map(sighting_line))
    .chain(notices.into_iter().flatten())
    .collect::<Vec<_>>()
    .join("\n")
}


pub fn certs_list(ctx: &Context, expiring_before: Option<&str>, limit: Option<u32>, cursor: Option<&str>) -> Result<Report, CliError> {
    let wire_cursor = cursor.map(decode_cursor).transpose()?;
    let path = list_path(expiring_before, limit, wire_cursor.as_deref())?;
    let json = fetch(ctx, &path)?;
    let reply: CertListReply = parse_reply(&json)?;
    Ok(Report {
        text: list_text(&reply, limit),
        json,
    })
}


pub fn certs_show(ctx: &Context, fingerprint: &str) -> Result<Report, CliError> {
    if valid_fingerprint(fingerprint) {
        let json = fetch(ctx, &format!("{LIST_PATH}/{fingerprint}"))?;
        let reply: CertDetailReply = parse_reply(&json)?;
        Ok(Report {
            text: show_text(&reply),
            json,
        })
    } else {
        Err(CliError::InvalidArgument("fingerprint"))
    }
}
