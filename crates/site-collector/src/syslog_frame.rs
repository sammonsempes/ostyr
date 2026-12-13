//! The spooled form of one syslog datagram: a mark byte, the datagram peer as 16 bytes, then the datagram as received.


use crate::error::SyslogFrameError;
use std::net::{IpAddr, Ipv6Addr};


pub const SYSLOG_FRAME_MARK: u8 = 1;


pub const SYSLOG_PEER_BYTES: usize = 16;


pub const SYSLOG_FRAME_HEADER_BYTES: usize = 1 + SYSLOG_PEER_BYTES;


/// The peer as 16 bytes: a v4 or v4-mapped address is written as the v4-mapped IPv6 address.
pub fn peer_bytes(peer: IpAddr) -> [u8; SYSLOG_PEER_BYTES] {
    match peer.to_canonical() {
        IpAddr::V4(address) => address.to_ipv6_mapped().octets(),
        IpAddr::V6(address) => address.octets(),
    }
}


pub fn encode_syslog_frame(peer: IpAddr, datagram: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(SYSLOG_FRAME_HEADER_BYTES + datagram.len());
    frame.push(SYSLOG_FRAME_MARK);
    frame.extend_from_slice(&peer_bytes(peer));
    frame.extend_from_slice(datagram);
    frame
}


/// The peer (none for a record stored before the frame existed, which starts with `<`) and the datagram of a spooled syslog record.
pub fn decode_syslog_frame(payload: &[u8]) -> Result<(Option<IpAddr>, &[u8]), SyslogFrameError> {
    if payload.first() == Some(&SYSLOG_FRAME_MARK) {
        let (header, datagram) = payload
            .split_at_checked(SYSLOG_FRAME_HEADER_BYTES)
            .ok_or(SyslogFrameError::TooShort(payload.len()))?;
        let peer: [u8; SYSLOG_PEER_BYTES] = header
            .get(1..)
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or(SyslogFrameError::TooShort(payload.len()))?;
        Ok((Some(IpAddr::V6(Ipv6Addr::from(peer)).to_canonical()), datagram))
    } else {
        Ok((None, payload))
    }
}
