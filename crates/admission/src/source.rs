use crate::model::IPV6_HOST_BITS;
use std::net::{IpAddr, Ipv6Addr};


/// The key a cap or bucket is counted on: IPv4 as is, an IPv4-mapped address as IPv4, any other IPv6 address as its /64.
pub fn source_key(address: IpAddr) -> IpAddr {
    match address.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(u128::from(v6) & (u128::MAX << IPV6_HOST_BITS))),
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}
