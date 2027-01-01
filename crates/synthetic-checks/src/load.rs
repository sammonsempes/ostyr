use crate::error::CheckError;
use crate::model::{
    CertificateDay, Check, CheckFile, CheckKind, FailureRun, RawCheck, RawCheckFile, ICMP_HOST_EXTRA_CHARS, MAX_CERT_THRESHOLDS, MAX_CHECKS,
    MAX_INTERVAL_SECONDS, MAX_LOCATIONS, MAX_LOCATION_LEN, MAX_NAME_LEN, MAX_SCOPE_ENTRIES, MAX_TARGET_LEN, MAX_TIMEOUT_SECONDS,
    MIN_INTERVAL_SECONDS, NAT64_PREFIX_LENGTHS,
};
use core_config::error::ConfigError;
use core_config::parse::{parse_document, read_file};
use core_config::strict::{refuse_features, refuse_forbidden_bytes, Rules};
use ipnet::Ipv6Net;
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv6Addr};
use std::path::Path;
use url::{Host, Url};


pub const CHECKS_KEY: &str = "checks";


pub const CHECKS_INVALID: &str = "the document is not a valid checks file";


pub const CHECK_RULES: Rules<'static> = Rules {
    list_key: CHECKS_KEY,
    invalid_text: CHECKS_INVALID,
    allow_flow: true,
    show_line: true,
};


/// Reads the file once, refuses forbidden bytes and YAML features on those bytes, then parses exactly them.
pub fn load_checks(path: &Path) -> Result<CheckFile, ConfigError> {
    let file = path.display().to_string();
    let text = read_file(path)?;
    refuse_forbidden_bytes(&text, &file)?;
    refuse_features(&text, &file, CHECK_RULES)?;
    parse_document(&text, &file)
}


/// A runner location is ASCII and passes the checks file's text grammar.
pub fn runner_location_ok(location: &str) -> bool {
    location.is_ascii() && text_ok("location", location, MAX_LOCATION_LEN).is_ok()
}


pub fn within(field: &'static str, value: u64, min: u64, max: u64) -> Result<(), CheckError> {
    (min..=max)
        .contains(&value)
        .then_some(())
        .ok_or(CheckError::OutOfRange { field, min, max })
}


pub fn count_within(field: &'static str, count: usize, min: u64, max: usize) -> Result<(), CheckError> {
    within(field, count as u64, min, max as u64)
}


pub fn text_ok(field: &'static str, value: &str, max: usize) -> Result<(), CheckError> {
    let valid = !value.is_empty() && value.len() <= max && !value.chars().any(char::is_control);
    valid.then_some(()).ok_or(CheckError::BadText { field, max })
}


pub fn all_unique<'a>(field: &'static str, values: impl Iterator<Item = &'a String>) -> Result<(), CheckError> {
    let mut seen = BTreeSet::new();
    values
        .into_iter()
        .try_for_each(|value| seen.insert(value.as_str()).then_some(()).ok_or(CheckError::Duplicate { field }))
}


pub fn validate_nat64_prefix(prefix: Option<Ipv6Net>) -> Result<(), CheckError> {
    prefix.iter().try_for_each(|net| {
        (NAT64_PREFIX_LENGTHS.contains(&net.prefix_len()) && net.trunc() == *net)
            .then_some(())
            .ok_or(CheckError::BadNat64Prefix)
    })
}


/// The host of an ICMP target, parsed as TCP and TLS parse theirs: an IP literal first (bare IPv6 included), otherwise the host of an `https` authority.
pub fn icmp_host(target: &str) -> Option<Host<String>> {
    target
        .parse::<IpAddr>()
        .ok()
        .map(|address| match address {
            IpAddr::V4(v4) => Host::Ipv4(v4),
            IpAddr::V6(v6) => Host::Ipv6(v6),
        })
        .or_else(|| {
            Url::parse(&format!("https://{target}"))
                .ok()
                .and_then(|url| url.host().map(|found| found.to_owned()))
        })
}


/// An ICMP target is an IP literal or a plain host name the URL parser accepts: no port, path, userinfo or leading `-`.
pub fn icmp_target_ok(target: &str) -> bool {
    let name = !target.starts_with('-')
        && target
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || ICMP_HOST_EXTRA_CHARS.contains(&character));
    (name || target.parse::<IpAddr>().is_ok()) && icmp_host(target).is_some()
}


/// The host and port of a `connect` value: `<host>:<port>`, an IPv4 literal, a bracketed IPv6 literal or a plain name, a port from 1 to 65535.
pub fn parse_connect(connect: &str) -> Option<(Host<String>, u16)> {
    let (bracketed, host_text, port_text) = match connect.strip_prefix('[') {
        Some(rest) => rest.split_once("]:").map(|(inner, port)| (true, inner, port)),
        None => connect.rsplit_once(':').map(|(name, port)| (false, name, port)),
    }?;
    let port = (port_text.bytes().all(|byte| byte.is_ascii_digit()) && connect.len() <= MAX_TARGET_LEN)
        .then(|| port_text.parse::<u16>().ok())
        .flatten()
        .filter(|number| *number != 0)?;
    let host = if bracketed {
        host_text.parse::<Ipv6Addr>().ok().map(Host::Ipv6)
    } else {
        (!host_text.contains(':') && icmp_target_ok(host_text))
            .then(|| icmp_host(host_text))
            .flatten()
    };
    host.map(|found| (found, port))
}


/// The host of a check's target as the probe parses it: an `http` URL, or the `https` authority of a TCP or TLS target.
pub fn target_host(kind: CheckKind, target: &str) -> Option<Host<String>> {
    let url = match kind {
        CheckKind::Http => Url::parse(target),
        _ => Url::parse(&format!("https://{target}")),
    };
    url.ok().and_then(|parsed| parsed.host().map(|found| found.to_owned()))
}


pub fn borrowed_host(host: &Host<String>) -> Host<&str> {
    match host {
        Host::Ipv4(address) => Host::Ipv4(*address),
        Host::Ipv6(address) => Host::Ipv6(*address),
        Host::Domain(name) => Host::Domain(name.as_str()),
    }
}


pub fn validate_connect(raw: &RawCheck) -> Result<(), CheckError> {
    raw.connect.iter().try_for_each(|connect| {
        [CheckKind::Http, CheckKind::Tls]
            .contains(&raw.kind)
            .then_some(())
            .ok_or(CheckError::ConnectKind)?;
        parse_connect(connect).map(|_| ()).ok_or(CheckError::BadConnect)?;
        matches!(target_host(raw.kind, &raw.target), Some(Host::Domain(_)) | None)
            .then_some(())
            .ok_or(CheckError::ConnectWithLiteralHost)
    })
}


pub fn validate_check(raw: RawCheck) -> Result<Check, CheckError> {
    text_ok("name", &raw.name, MAX_NAME_LEN)?;
    text_ok("target", &raw.target, MAX_TARGET_LEN)?;
    (raw.kind != CheckKind::Icmp || icmp_target_ok(&raw.target))
        .then_some(())
        .ok_or(CheckError::BadIcmpTarget)?;
    within("interval_seconds", raw.interval_seconds, MIN_INTERVAL_SECONDS, MAX_INTERVAL_SECONDS)?;
    within("timeout_seconds", raw.timeout_seconds, 1, MAX_TIMEOUT_SECONDS)?;
    (raw.timeout_seconds <= raw.interval_seconds)
        .then_some(())
        .ok_or(CheckError::TimeoutAboveInterval)?;
    validate_nat64_prefix(raw.nat64_prefix)?;
    validate_connect(&raw)?;
    let consecutive_failures = FailureRun::try_from(raw.consecutive_failures)?;
    count_within("locations", raw.locations.len(), 1, MAX_LOCATIONS)?;
    raw.locations
        .iter()
        .try_for_each(|location| text_ok("locations", location, MAX_LOCATION_LEN))?;
    all_unique("locations", raw.locations.iter())?;
    within("min_failing_locations", raw.min_failing_locations, 1, raw.locations.len() as u64)?;
    count_within("certificate_days", raw.certificate_days.len(), 1, MAX_CERT_THRESHOLDS)?;
    let certificate_days = raw
        .certificate_days
        .iter()
        .map(|days| CertificateDay::try_from(*days))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Check {
        name: raw.name,
        kind: raw.kind,
        target: raw.target,
        interval_seconds: raw.interval_seconds,
        timeout_seconds: raw.timeout_seconds,
        consecutive_failures,
        locations: raw.locations,
        min_failing_locations: raw.min_failing_locations,
        certificate_days,
        nat64_prefix: raw.nat64_prefix,
        connect: raw.connect,
    })
}


pub fn validate_file(raw: RawCheckFile) -> Result<CheckFile, CheckError> {
    count_within("scope", raw.scope.len(), 0, MAX_SCOPE_ENTRIES)?;
    count_within("checks", raw.checks.len(), 0, MAX_CHECKS)?;
    all_unique("checks", raw.checks.iter().map(|check| &check.name))?;
    raw.ca_file.iter().try_for_each(|path| text_ok("ca_file", path, MAX_TARGET_LEN))?;
    Ok(CheckFile {
        scope: raw.scope,
        ca_file: raw.ca_file,
        checks: raw.checks,
    })
}


impl TryFrom<RawCheck> for Check {
    type Error = CheckError;

    fn try_from(raw: RawCheck) -> Result<Self, Self::Error> {
        validate_check(raw)
    }
}


impl TryFrom<RawCheckFile> for CheckFile {
    type Error = CheckError;

    fn try_from(raw: RawCheckFile) -> Result<Self, Self::Error> {
        validate_file(raw)
    }
}
