use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;


pub const IPV4_BITS: u8 = 32;


pub const IPV4_BYTES: usize = 4;


pub const IPV6_BYTES: usize = 16;


pub const IPV6_BITS: u8 = 128;


pub const MAPPED_PREFIX_BITS: u8 = 96;


pub const MAX_PREFIX_DIGITS: usize = 3;


pub const HARD_V4: [(Ipv4Addr, u8); 10] = [
    (Ipv4Addr::new(0, 0, 0, 0), 8),
    (Ipv4Addr::new(127, 0, 0, 0), 8),
    (Ipv4Addr::new(169, 254, 0, 0), 16),
    (Ipv4Addr::new(192, 0, 0, 0), 24),
    (Ipv4Addr::new(100, 100, 100, 200), 32),
    (Ipv4Addr::new(198, 18, 0, 0), 15),
    (Ipv4Addr::new(224, 0, 0, 0), 4),
    (Ipv4Addr::new(240, 0, 0, 0), 4),
    (Ipv4Addr::new(255, 255, 255, 255), 32),
    (Ipv4Addr::new(192, 88, 99, 0), 24),
];


pub const PRIVATE_V4: [(Ipv4Addr, u8); 4] = [
    (Ipv4Addr::new(10, 0, 0, 0), 8),
    (Ipv4Addr::new(172, 16, 0, 0), 12),
    (Ipv4Addr::new(192, 168, 0, 0), 16),
    (Ipv4Addr::new(100, 64, 0, 0), 10),
];


pub const HARD_V6: [(Ipv6Addr, u8); 5] = [
    (Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0), 96),
    (Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
    (Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7),
    (Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8),
    (Ipv6Addr::new(0xfec0, 0, 0, 0, 0, 0, 0, 0), 10),
];


pub const NAT64_WELL_KNOWN: (Ipv6Addr, u8) = (Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0, 0), 96);


pub const NAT64_LOCAL: (Ipv6Addr, u8) = (Ipv6Addr::new(0x64, 0xff9b, 1, 0, 0, 0, 0, 0), 48);


pub const SIX_TO_FOUR: (Ipv6Addr, u8) = (Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0), 16);


pub const TEREDO: (Ipv6Addr, u8) = (Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0), 32);


pub const NAT64_WELL_KNOWN_POSITIONS: [usize; 4] = [12, 13, 14, 15];


pub const NAT64_LOCAL_POSITIONS: [usize; 4] = [6, 7, 9, 10];


pub const SIX_TO_FOUR_POSITIONS: [usize; 4] = [2, 3, 4, 5];


pub const TEREDO_SERVER_POSITIONS: [usize; 4] = [4, 5, 6, 7];


pub const TEREDO_CLIENT_POSITIONS: [usize; 4] = [12, 13, 14, 15];


/// A network in the 128-bit space: an IPv4 network is its mapped form with 96 more prefix bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Cidr {
    pub base: u128,
    pub prefix: u8,
}


/// What the destination policy says about one address; the worst of an address and every IPv4 it embeds counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Verdict {
    Allowed,
    Private,
    Hard,
}


pub fn to_wide(address: IpAddr) -> u128 {
    match address {
        IpAddr::V4(version4) => u128::from(version4.to_ipv6_mapped()),
        IpAddr::V6(version6) => u128::from(version6),
    }
}


pub fn cidr_contains(network: Cidr, address: IpAddr) -> bool {
    let shift = u32::from(IPV6_BITS.saturating_sub(network.prefix));
    to_wide(address)
        .checked_shr(shift)
        .zip(network.base.checked_shr(shift))
        .is_none_or(|(left, right)| left == right)
}


pub fn prefix_digits(text: &str) -> Option<u8> {
    let plain = !text.is_empty() && text.len() <= MAX_PREFIX_DIGITS && text.bytes().all(|byte| byte.is_ascii_digit());
    let single_zero = text == "0";
    (plain && (single_zero || !text.starts_with('0')))
        .then(|| text.parse::<u8>().ok())
        .flatten()
}


/// A canonical `address/prefix`: the text is what the address prints as, and no host bit is set.
pub fn parse_cidr(text: &str) -> Option<Cidr> {
    let (address_text, prefix_text) = text.split_once('/')?;
    let address = IpAddr::from_str(address_text).ok().filter(|parsed| parsed.to_string() == address_text)?;
    let prefix = prefix_digits(prefix_text)?;
    let (width, offset) = match address {
        IpAddr::V4(_) => (IPV4_BITS, MAPPED_PREFIX_BITS),
        IpAddr::V6(_) => (IPV6_BITS, 0),
    };
    let network = Cidr {
        base: to_wide(address),
        prefix: prefix.saturating_add(offset),
    };
    let host_bits = u32::from(IPV6_BITS.saturating_sub(network.prefix));
    let masked = network
        .base
        .checked_shr(host_bits)
        .map_or(0, |high| high.checked_shl(host_bits).unwrap_or(0));
    (prefix <= width && masked == network.base).then_some(network)
}


pub fn v4_in(address: Ipv4Addr, (network, prefix): (Ipv4Addr, u8)) -> bool {
    let shift = u32::from(IPV4_BITS.saturating_sub(prefix));
    u32::from(address)
        .checked_shr(shift)
        .zip(u32::from(network).checked_shr(shift))
        .is_some_and(|(left, right)| left == right)
}


pub fn v6_in(address: Ipv6Addr, (network, prefix): (Ipv6Addr, u8)) -> bool {
    let shift = u32::from(IPV6_BITS.saturating_sub(prefix));
    u128::from(address)
        .checked_shr(shift)
        .zip(u128::from(network).checked_shr(shift))
        .is_some_and(|(left, right)| left == right)
}


pub fn pick_v4(octets: &[u8; IPV6_BYTES], positions: [usize; IPV4_BYTES]) -> Option<Ipv4Addr> {
    let bytes: Option<Vec<u8>> = positions.iter().map(|position| octets.get(*position).copied()).collect();
    bytes.and_then(|list| <[u8; IPV4_BYTES]>::try_from(list).ok()).map(Ipv4Addr::from)
}


/// Every IPv4 address a translation or tunnel prefix carries, so `64:ff9b::7f00:1` is judged as 127.0.0.1.
pub fn embedded(address: Ipv6Addr) -> Vec<Ipv4Addr> {
    let octets = address.octets();
    let carried = [
        (NAT64_WELL_KNOWN_POSITIONS, NAT64_WELL_KNOWN, false),
        (NAT64_LOCAL_POSITIONS, NAT64_LOCAL, false),
        (SIX_TO_FOUR_POSITIONS, SIX_TO_FOUR, false),
        (TEREDO_SERVER_POSITIONS, TEREDO, false),
        (TEREDO_CLIENT_POSITIONS, TEREDO, true),
    ];
    carried
        .iter()
        .filter(|(_, prefix, _)| v6_in(address, *prefix))
        .filter_map(|(positions, _, inverted)| {
            pick_v4(&octets, *positions).map(|found| if *inverted { Ipv4Addr::from(!u32::from(found)) } else { found })
        })
        .collect()
}


pub fn hard_v4(address: Ipv4Addr, own: &[Cidr]) -> bool {
    HARD_V4.iter().any(|network| v4_in(address, *network)) || own.iter().any(|network| cidr_contains(*network, IpAddr::V4(address)))
}


pub fn hard_v6(address: Ipv6Addr, own: &[Cidr]) -> bool {
    HARD_V6.iter().any(|network| v6_in(address, *network)) || own.iter().any(|network| cidr_contains(*network, IpAddr::V6(address)))
}


pub fn judge_one(address: IpAddr, lifted: &[Cidr], own: &[Cidr]) -> Verdict {
    match address {
        IpAddr::V4(version4) if hard_v4(version4, own) => Verdict::Hard,
        IpAddr::V4(version4) if PRIVATE_V4.iter().any(|network| v4_in(version4, *network)) => {
            if lifted.iter().any(|network| cidr_contains(*network, address)) {
                Verdict::Allowed
            } else {
                Verdict::Private
            }
        }
        IpAddr::V6(version6) if hard_v6(version6, own) => Verdict::Hard,
        _ => Verdict::Allowed,
    }
}


/// The hard list holds whatever any file says; the private list is lifted only by the operator's networks.
pub fn classify(address: IpAddr, lifted: &[Cidr], own: &[Cidr]) -> Verdict {
    let canonical = address.to_canonical();
    let carried = match canonical {
        IpAddr::V6(version6) => embedded(version6),
        IpAddr::V4(_) => Vec::new(),
    };
    std::iter::once(canonical)
        .chain(carried.into_iter().map(IpAddr::V4))
        .map(|each| judge_one(each, lifted, own))
        .max()
        .unwrap_or(Verdict::Hard)
}
