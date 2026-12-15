//! The allowlist of the NATS source mode: one line per agent with the address prefixes its site may hold.

use crate::history::{valid_source, LOCAL_SOURCE, MAX_KEA_SOURCES};
use crate::types::Prefix;
use core_config::error::ConfigError;
use core_config::parse::read_bytes_capped;
use core_config::reload::{check_watched_files, open_engine, ReloadContext, ReloadEngine};
use core_config::types::{ConfigState, SharedAuditFn};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::str::FromStr;


pub const MAX_SOURCE_FILE_BYTES: u64 = 65_536;


pub const MAX_PREFIXES_PER_SOURCE: usize = 64;


const SOURCES_REQUEST: &str = "kea-sources";


const MODULE: &str = "dhcp";


const IPV4_BITS: u8 = 32;


const IPV6_BITS: u8 = 128;


const LINE_FEED: u8 = b'\n';


const SPACE: u8 = b' ';


const MAX_LINE_TOKENS: usize = MAX_PREFIXES_PER_SOURCE + 2;


/// The agents a tenant's site collectors may report for, and the address prefixes of each.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Allowlist {
    pub agents: BTreeMap<String, Vec<Prefix>>,
}


pub fn sources_error(file: &str, reason: &str) -> ConfigError {
    ConfigError::WatchedFile {
        file: file.to_owned(),
        reason: reason.to_owned(),
    }
}


pub fn allowed_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'/' | b':' | b'-' | SPACE | LINE_FEED)
}


/// The prefix as text `<address>/<bits>`: the bits fit the family, no host bit is set and an IPv4-mapped address is refused.
pub fn parse_prefix(text: &str) -> Option<Prefix> {
    let (address_text, bits_text) = text.split_once('/')?;
    let address = IpAddr::from_str(address_text).ok()?;
    let bits = u8::from_str(bits_text).ok()?;
    let width = match address {
        IpAddr::V4(_) => IPV4_BITS,
        IpAddr::V6(_) => IPV6_BITS,
    };
    let mapped = address.to_canonical() != address;
    (bits <= width && !mapped && network_of(address, bits) == address).then_some((address, bits))
}


pub fn mask_v4(address: u32, bits: u8) -> u32 {
    let host = u32::from(IPV4_BITS).saturating_sub(u32::from(bits));
    address.checked_shr(host).unwrap_or(0).checked_shl(host).unwrap_or(0)
}


pub fn mask_v6(address: u128, bits: u8) -> u128 {
    let host = u32::from(IPV6_BITS.saturating_sub(bits));
    address.checked_shr(host).unwrap_or(0).checked_shl(host).unwrap_or(0)
}


/// The address with its host bits cleared.
pub fn network_of(address: IpAddr, bits: u8) -> IpAddr {
    match address {
        IpAddr::V4(found) => IpAddr::V4(Ipv4Addr::from(mask_v4(u32::from(found), bits))),
        IpAddr::V6(found) => IpAddr::V6(Ipv6Addr::from(mask_v6(u128::from(found), bits))),
    }
}


/// True when `address` is inside `prefix` and of the same family.
pub fn prefix_holds(prefix: &Prefix, address: IpAddr) -> bool {
    let (network, bits) = *prefix;
    network.is_ipv4() == address.is_ipv4() && network_of(address, bits) == network
}


/// `<agent> <prefix> [<prefix>...]`: single spaces, an agent as the history store names a source (never `.local`), at least one prefix.
pub fn parse_line(line: &str) -> Option<(String, Vec<Prefix>)> {
    let mut tokens = line.split(' ').take(MAX_LINE_TOKENS);
    let agent = tokens.next().filter(|found| valid_source(found) && *found != LOCAL_SOURCE)?;
    let prefixes: Option<Vec<Prefix>> = tokens.map(parse_prefix).collect();
    prefixes
        .filter(|found| !found.is_empty() && found.len() <= MAX_PREFIXES_PER_SOURCE)
        .map(|found| (agent.to_owned(), found))
}


/// The whole file or nothing: a byte allowlist before any split, then every line, no duplicate agent, at most `MAX_KEA_SOURCES` agents.
pub fn parse_allowlist(bytes: &[u8], file: &str) -> Result<Allowlist, ConfigError> {
    if !bytes.iter().copied().all(allowed_byte) {
        Err(sources_error(
            file,
            "only ASCII letters, digits and `_./:-`, spaces and line feeds are allowed",
        ))
    } else {
        let text: String = bytes.iter().copied().map(char::from).collect();
        let body = text.strip_suffix(char::from(LINE_FEED)).unwrap_or(&text);
        let lines = if text.is_empty() {
            Vec::new()
        } else {
            body.split(char::from(LINE_FEED)).collect()
        };
        if lines.len() as u64 > MAX_KEA_SOURCES {
            Err(sources_error(file, "names more agents than the history store has sources"))
        } else {
            let agents = lines.iter().enumerate().try_fold(BTreeMap::new(), |mut found, (number, line)| {
                let (agent, prefixes) =
                    parse_line(line).ok_or_else(|| sources_error(file, &format!("line {} is not an agent and prefixes", number + 1)))?;
                match found.insert(agent, prefixes) {
                    None => Ok(found),
                    Some(_repeated) => Err(sources_error(file, &format!("line {} repeats an agent", number + 1))),
                }
            })?;
            Ok(Allowlist { agents })
        }
    }
}


pub fn load_allowlist(path: &Path) -> Result<Allowlist, ConfigError> {
    parse_allowlist(&read_bytes_capped(path, MAX_SOURCE_FILE_BYTES)?, &path.display().to_string())
}


pub fn allowlist_state(list: &Allowlist) -> ConfigState {
    list.agents
        .iter()
        .map(|(agent, prefixes)| {
            let shown: Vec<String> = prefixes.iter().map(|(address, bits)| format!("{address}/{bits}")).collect();
            (format!("agent:{agent}"), shown.join(" "))
        })
        .collect()
}


pub fn open_allowlist(path: &Path, audit: Box<SharedAuditFn>) -> Result<ReloadEngine<Allowlist>, ConfigError> {
    check_watched_files(&[path.display().to_string()])?;
    let file = path.to_path_buf();
    open_engine(
        Box::new(move || load_allowlist(&file)),
        allowlist_state,
        Vec::new(),
        audit,
        ReloadContext {
            actor_id: MODULE.to_owned(),
            tenant: core_audit::tenant::AUDIT_TENANT.to_owned(),
            module: MODULE.to_owned(),
            target: path.display().to_string(),
            origin: SOURCES_REQUEST.to_owned(),
        },
    )
}


/// The agent is listed and the address is inside one of its prefixes: `Some(true)`; listed but outside: `Some(false)`; not listed: `None`.
pub fn agent_holds(list: &Allowlist, agent: &str, address: IpAddr) -> Option<bool> {
    list.agents
        .get(agent)
        .map(|prefixes| prefixes.iter().any(|prefix| prefix_holds(prefix, address)))
}
