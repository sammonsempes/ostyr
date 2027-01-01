use crate::deny::{parse_cidr, Cidr, IPV6_BITS, MAPPED_PREFIX_BITS};
use crate::error::ConnectorError;
use crate::package::io_at;
use core_config::trusted_dir::TrustedDirError;
use core_config::trusted_file::{read_trusted_file, TrustedFileError};
use std::io;
use std::net::Ipv4Addr;
use std::path::Path;


pub const NETWORKS_PATH: &str = "/etc/ostyr/connector-private-networks.txt";


pub const ROUTE_PATH: &str = "/proc/net/route";


pub const INET6_PATH: &str = "/proc/net/if_inet6";


pub const MAX_NETWORK_LINES: usize = 64;


pub const MAX_NETWORK_BYTES: u64 = 65_536;


pub const HEX_RADIX: u32 = 16;


pub const ROUTE_DESTINATION: usize = 1;


pub const ROUTE_GATEWAY: usize = 2;


pub const ROUTE_MASK: usize = 7;


pub const INET6_ADDRESS: usize = 0;


pub const INET6_PREFIX: usize = 2;


pub const REFUSED_BYTES: &str = "bytes";


pub const REFUSED_COUNT: &str = "lines";


pub const REFUSED_NETWORK: &str = "network";


pub const REFUSED_FILE: &str = "file";


pub fn network_byte(byte: u8) -> bool {
    matches!(byte, b'0'..=b'9' | b'a'..=b'f' | b'.' | b':' | b'/' | b'\n')
}


pub fn refused(reason: &'static str) -> ConnectorError {
    ConnectorError::PrivateNetworksInvalid { reason }
}


/// ASCII allowlist first, then at most 64 lines, each one canonical CIDR; no comment, no blank line, no partial list.
pub fn parse_networks(bytes: &[u8]) -> Result<Vec<Cidr>, ConnectorError> {
    let allowed = u64::try_from(bytes.len()).is_ok_and(|length| length <= MAX_NETWORK_BYTES) && bytes.iter().all(|byte| network_byte(*byte));
    allowed.then_some(()).ok_or(refused(REFUSED_BYTES))?;
    let text: String = bytes.iter().map(|byte| char::from(*byte)).collect();
    let body = text.strip_suffix('\n').unwrap_or(&text);
    (body.split('\n').take(MAX_NETWORK_LINES.saturating_add(1)).count() <= MAX_NETWORK_LINES)
        .then_some(())
        .ok_or(refused(REFUSED_COUNT))?;
    body.split('\n')
        .filter(|_| !body.is_empty())
        .map(parse_cidr)
        .collect::<Option<Vec<Cidr>>>()
        .ok_or(refused(REFUSED_NETWORK))
}


/// One snapshot: a missing file lifts nothing, an unreadable or invalid one refuses the run.
pub fn read_private_networks(path: &Path) -> Result<Vec<Cidr>, ConnectorError> {
    match read_trusted_file(path, MAX_NETWORK_BYTES) {
        Ok(bytes) => parse_networks(&bytes),
        Err(TrustedFileError::Io(error) | TrustedFileError::Directory(TrustedDirError::Io(error))) if error.kind() == io::ErrorKind::NotFound => {
            Ok(Vec::new())
        }
        Err(_) => Err(refused(REFUSED_FILE)),
    }
}


pub fn hex_field(fields: &[&str], position: usize) -> Option<u32> {
    fields.get(position).and_then(|text| u32::from_str_radix(text, HEX_RADIX).ok())
}


/// One connected IPv4 route of `/proc/net/route` (no gateway, a contiguous non-empty mask); the fields are in network order in memory.
pub fn route_network(line: &str) -> Option<Cidr> {
    let fields: Vec<&str> = line.split_whitespace().collect();
    let destination = hex_field(&fields, ROUTE_DESTINATION)?;
    let mask = u32::from_be_bytes(hex_field(&fields, ROUTE_MASK)?.to_ne_bytes());
    let prefix = u8::try_from(mask.leading_ones())
        .ok()
        .filter(|length| *length > 0 && mask.count_ones() == u32::from(*length))?;
    let network = Ipv4Addr::from(u32::from_be_bytes(destination.to_ne_bytes()) & mask);
    (hex_field(&fields, ROUTE_GATEWAY)? == 0).then(|| Cidr {
        base: u128::from(network.to_ipv6_mapped()),
        prefix: MAPPED_PREFIX_BITS.saturating_add(prefix),
    })
}


pub fn parse_routes(text: &str) -> Vec<Cidr> {
    text.lines().skip(1).filter_map(route_network).collect()
}


/// One line of `/proc/net/if_inet6`: 32 hex digits, index, prefix length in hex.
pub fn inet6_network(line: &str) -> Option<Cidr> {
    let fields: Vec<&str> = line.split_whitespace().collect();
    let address = fields.get(INET6_ADDRESS).and_then(|text| u128::from_str_radix(text, HEX_RADIX).ok())?;
    let prefix = fields
        .get(INET6_PREFIX)
        .and_then(|text| u8::from_str_radix(text, HEX_RADIX).ok())
        .filter(|length| *length > 0 && *length <= IPV6_BITS)?;
    let host_mask = u128::MAX.checked_shr(u32::from(prefix)).unwrap_or(0);
    Some(Cidr {
        base: address & !host_mask,
        prefix,
    })
}


pub fn parse_inet6(text: &str) -> Vec<Cidr> {
    text.lines().filter_map(inet6_network).collect()
}


/// A missing table (IPv6 disabled) is empty; any other failure is an error.
pub fn read_proc(path: &str) -> Result<String, ConnectorError> {
    match std::fs::read_to_string(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(String::new()),
        other => other.map_err(io_at(path)),
    }
}


/// Every subnet the runner is attached to, read once: a run can never reach them, whatever the operator file lifts.
pub fn own_subnets() -> Result<Vec<Cidr>, ConnectorError> {
    let routes = parse_routes(&read_proc(ROUTE_PATH)?);
    let inet6 = parse_inet6(&read_proc(INET6_PATH)?);
    Ok(routes.into_iter().chain(inet6).collect())
}
