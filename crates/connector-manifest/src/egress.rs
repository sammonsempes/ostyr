use std::collections::BTreeSet;


pub const MAX_EGRESS_ENTRIES: usize = 16;


pub const MAX_HOST_BYTES: usize = 253;


pub const MAX_LABEL_BYTES: usize = 63;


pub const DEFAULT_PORT: u16 = 443;


pub const MAX_PORT_DIGITS: usize = 5;


/// One declared destination: an ASCII DNS name and a port.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct EgressEntry {
    pub host: String,
    pub port: u16,
}


pub fn label_character(character: char) -> bool {
    matches!(character, 'a'..='z' | '0'..='9' | '-')
}


pub fn valid_label(label: &str) -> bool {
    !label.is_empty() && label.len() <= MAX_LABEL_BYTES && label.chars().all(label_character) && !label.starts_with('-') && !label.ends_with('-')
}


/// A lower-case ASCII DNS name with a dot, whose last label starts with a letter (no IPv4 spelling a resolver reads as an address).
pub fn valid_host(host: &str) -> bool {
    host.len() <= MAX_HOST_BYTES
        && host.contains('.')
        && host.split('.').all(valid_label)
        && host
            .rsplit('.')
            .next()
            .is_some_and(|last| last.starts_with(|first: char| first.is_ascii_lowercase()))
}


/// One to five digits, no leading zero, 1 to 65535.
pub fn parse_port(text: &str) -> Option<u16> {
    let plain = !text.is_empty() && text.len() <= MAX_PORT_DIGITS && text.bytes().all(|byte| byte.is_ascii_digit()) && !text.starts_with('0');
    plain.then(|| text.parse::<u16>().ok()).flatten()
}


/// A manifest entry: `host` (port 443) or `host:port`, lower case only.
pub fn parse_entry(text: &str) -> Option<EgressEntry> {
    let (host, port) = match text.split_once(':') {
        Some((host, port)) => (host, parse_port(port)),
        None => (text, Some(DEFAULT_PORT)),
    };
    port.filter(|_| valid_host(host)).map(|number| EgressEntry {
        host: host.to_owned(),
        port: number,
    })
}


/// A `CONNECT` target: lower-cased, one trailing dot of the host dropped, the port required.
pub fn parse_connect_target(text: &str) -> Option<EgressEntry> {
    let lowered = text.to_ascii_lowercase();
    let (host, port) = lowered.split_once(':')?;
    let absolute = host.strip_suffix('.').unwrap_or(host);
    parse_port(port).filter(|_| valid_host(absolute)).map(|number| EgressEntry {
        host: absolute.to_owned(),
        port: number,
    })
}


/// Every entry parses and no two entries are the same destination.
pub fn valid_egress(entries: &[String]) -> bool {
    let parsed: Option<Vec<EgressEntry>> = entries.iter().map(|text| parse_entry(text)).collect();
    parsed.is_some_and(|list| list.iter().collect::<BTreeSet<_>>().len() == list.len())
}


/// The declared destinations of a manifest that passed `valid_egress`.
pub fn egress_entries(entries: &[String]) -> Vec<EgressEntry> {
    entries.iter().filter_map(|text| parse_entry(text)).collect()
}
