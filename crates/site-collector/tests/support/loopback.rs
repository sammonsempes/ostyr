//! A test service binds port 0 on its own loopback address and learns its port from the kernel table, never from a probe socket that was dropped.

use std::collections::hash_map::DefaultHasher;
use std::fs;
use std::hash::{Hash, Hasher};
use std::io;
use std::net::Ipv4Addr;
use std::path::Path;
use std::thread;
use std::time::Duration;


const LOOPBACK_NETWORK: u32 = 0x7F00_0000;


const HOST_MASK: u32 = 0x007F_FFFE;


const UDP_TABLE: &str = "/proc/net/udp";


const POLL: Duration = Duration::from_millis(20);


const MAX_POLLS: u32 = 3000;


const HEX: u32 = 16;


pub fn unique_ip(directory: &Path) -> String {
    let mut hasher = DefaultHasher::new();
    directory.hash(&mut hasher);
    let host = u32::try_from(hasher.finish() & u64::from(HOST_MASK)).unwrap_or(0) | 1;
    Ipv4Addr::from(LOOPBACK_NETWORK | host).to_string()
}


fn port_in_table(wanted: &str) -> Option<u16> {
    let table = fs::read_to_string(UDP_TABLE)
        .inspect_err(|error| tracing::debug!(%error, "cannot read the udp table"))
        .ok()?;
    table
        .lines()
        .filter_map(|row| row.split_whitespace().nth(1))
        .find_map(|local| local.strip_prefix(wanted))
        .and_then(|port| u32::from_str_radix(port, HEX).ok())
        .and_then(|port| u16::try_from(port).ok())
}


pub fn bound_port(ip: &str) -> io::Result<u16> {
    let address: Ipv4Addr = ip.parse().map_err(io::Error::other)?;
    let [first, second, third, fourth] = address.octets();
    let wanted = format!("{fourth:02X}{third:02X}{second:02X}{first:02X}:");
    (0..MAX_POLLS)
        .find_map(|_| {
            let found = port_in_table(&wanted);
            if found.is_none() {
                thread::sleep(POLL);
            }
            found
        })
        .ok_or_else(|| io::Error::other(format!("no socket bound on {ip}")))
}
