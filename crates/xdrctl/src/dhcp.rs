use crate::alerts::NONE_MARK;
use crate::assets::ID_ENCODE_SET;
use crate::error::CliError;
use crate::model::{Context, LeaseReply, LeaseRow, Report};
use crate::reports::{fetch, parse_reply, shown, shown_if};
use percent_encoding::utf8_percent_encode;
use std::net::IpAddr;
use std::str::FromStr;
use time::OffsetDateTime;


pub const AT_PATH: &str = "/dhcp/leases/at";


pub const MAC_PATH: &str = "/dhcp/leases/mac";


pub const MAX_WINDOW_DAYS: i64 = 400;


pub const SECONDS_PER_DAY: i64 = 86_400;


pub const MAX_WINDOW_SECONDS: i64 = MAX_WINDOW_DAYS * SECONDS_PER_DAY;


pub const MAX_TIME_CHARS: usize = 20;


pub const MAX_DAY_SECONDS: i64 = 253_402_300_799;


pub const UNUSABLE_ADDRESS: &str = "<unusable address>";


pub const UNUSABLE_MAC: &str = "<unusable mac>";


pub const MAC_OCTETS: usize = 6;


pub const MAC_OCTET_DIGITS: usize = 2;


pub const MAX_INTERVALS_SHOWN: usize = 100;


pub const TABLE_HEADER: &str = "address\tmac\thostname\thostname_refused\tstarts\tends\taction\tsubnet";


/// A copy of dhcp-kea's `parse_time`: digits with an optional leading `-`, then the store's range (0 to year 9999).
pub fn parse_time(text: &str) -> Option<i64> {
    let unsigned = text.strip_prefix('-').unwrap_or(text);
    let plain = !unsigned.is_empty() && text.len() <= MAX_TIME_CHARS && unsigned.bytes().all(|byte| byte.is_ascii_digit());
    plain
        .then(|| text.parse::<i64>().ok())
        .flatten()
        .filter(|seconds| (0..=MAX_DAY_SECONDS).contains(seconds))
}


/// A copy of dhcp-kea's `normalise_mac`: six two-digit hexadecimal octets separated by `:` or `-`, rebuilt upper case and dash separated.
pub fn normalise_mac(text: &str) -> Option<String> {
    let octets: Vec<&str> = text.split([':', '-']).collect();
    let valid = octets.len() == MAC_OCTETS
        && octets
            .iter()
            .all(|octet| octet.len() == MAC_OCTET_DIGITS && octet.chars().all(|found| found.is_ascii_hexdigit()));
    valid.then(|| octets.join("-").to_ascii_uppercase())
}


pub fn valid_mac(text: &str) -> bool {
    normalise_mac(text).is_some_and(|normal| normal == text)
}


pub fn valid_address(text: &str) -> bool {
    IpAddr::from_str(text).is_ok_and(|parsed| parsed.to_string() == text)
}


pub fn now_seconds() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}


/// The checked time of an option, or `fallback` when it is absent.
pub fn time_or(text: Option<&str>, name: &'static str, fallback: i64) -> Result<i64, CliError> {
    text.map_or(Ok(fallback), |value| parse_time(value).ok_or(CliError::InvalidArgument(name)))
}


/// `to` defaults to `now` and `from` to the longest window before `to`; the window must be ordered and at most 400 days.
pub fn window(from: Option<&str>, to: Option<&str>, now: i64) -> Result<(i64, i64), CliError> {
    let end = time_or(to, "to", now)?;
    let start = time_or(from, "from", (end - MAX_WINDOW_SECONDS).max(0))?;
    if start <= end && end - start <= MAX_WINDOW_SECONDS {
        Ok((start, end))
    } else {
        Err(CliError::InvalidArgument("window"))
    }
}


pub fn at_path(address: &str, at: Option<&str>, now: i64) -> Result<String, CliError> {
    let parsed = IpAddr::from_str(address).map_err(|_| CliError::InvalidArgument("address"))?;
    let seconds = time_or(at, "at", now)?;
    Ok(format!(
        "{AT_PATH}?address={}&at={seconds}",
        utf8_percent_encode(&parsed.to_string(), ID_ENCODE_SET)
    ))
}


pub fn mac_path(mac: &str, from: Option<&str>, to: Option<&str>, now: i64) -> Result<String, CliError> {
    let normal = normalise_mac(mac).ok_or(CliError::InvalidArgument("mac"))?;
    let (start, end) = window(from, to, now)?;
    Ok(format!("{MAC_PATH}?mac={normal}&from={start}&to={end}"))
}


pub fn lease_row(lease: &LeaseRow) -> String {
    [
        shown_if(&lease.address, valid_address, UNUSABLE_ADDRESS),
        lease
            .mac
            .as_deref()
            .map_or_else(|| NONE_MARK.to_owned(), |mac| shown_if(mac, valid_mac, UNUSABLE_MAC)),
        lease.hostname.as_deref().map_or_else(|| NONE_MARK.to_owned(), shown),
        lease.hostname_refused.to_string(),
        shown(&lease.starts),
        shown(&lease.ends),
        shown(&lease.action),
        lease.subnet_id.to_string(),
    ]
    .join("\t")
}


pub fn skipped_line(skipped: usize) -> Option<String> {
    (skipped > 0).then(|| format!("skipped: {skipped} stored leases the server could not show"))
}


pub fn truncated_line(total: usize) -> Option<String> {
    (total > MAX_INTERVALS_SHOWN).then(|| format!("TRUNCATED: showing {MAX_INTERVALS_SHOWN} of {total} lease intervals"))
}


pub fn lookup_text(reply: &LeaseReply) -> String {
    std::iter::once(TABLE_HEADER.to_owned())
        .chain(reply.intervals.iter().take(MAX_INTERVALS_SHOWN).map(lease_row))
        .chain(truncated_line(reply.intervals.len()))
        .chain(skipped_line(reply.skipped))
        .chain(reply.truncated.then(|| "TRUNCATED: the server cut this lookup at its limit".to_owned()))
        .collect::<Vec<_>>()
        .join("\n")
}


pub fn lookup(ctx: &Context, path: &str) -> Result<Report, CliError> {
    let json = fetch(ctx, path)?;
    let reply: LeaseReply = parse_reply(&json)?;
    Ok(Report {
        text: lookup_text(&reply),
        json,
    })
}


pub fn dhcp_at(ctx: &Context, address: &str, at: Option<&str>) -> Result<Report, CliError> {
    lookup(ctx, &at_path(address, at, now_seconds())?)
}


pub fn dhcp_mac(ctx: &Context, mac: &str, from: Option<&str>, to: Option<&str>) -> Result<Report, CliError> {
    lookup(ctx, &mac_path(mac, from, to, now_seconds())?)
}
