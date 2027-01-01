//! The spooled form of one syslog datagram: a mark byte, the datagram peer as 16 bytes, for version 2 the receipt time, then the datagram as received.


use crate::error::SyslogFrameError;
use crate::types::{DecodedSyslogFrame, UnixMillis};
use std::net::{IpAddr, Ipv6Addr};


pub const SYSLOG_FRAME_MARK: u8 = 1;


pub const SYSLOG_FRAME_MARK_V2: u8 = 2;


pub const SYSLOG_PEER_BYTES: usize = 16;


pub const SYSLOG_RECEIPT_BYTES: usize = 8;


pub const SYSLOG_FRAME_HEADER_BYTES: usize = 1 + SYSLOG_PEER_BYTES;


pub const SYSLOG_FRAME_V2_HEADER_BYTES: usize = SYSLOG_FRAME_HEADER_BYTES + SYSLOG_RECEIPT_BYTES;


/// The peer as 16 bytes: a v4 or v4-mapped address is written as the v4-mapped IPv6 address.
pub fn peer_bytes(peer: IpAddr) -> [u8; SYSLOG_PEER_BYTES] {
    match peer.to_canonical() {
        IpAddr::V4(address) => address.to_ipv6_mapped().octets(),
        IpAddr::V6(address) => address.octets(),
    }
}


/// Version 2 when the receipt time (unix milliseconds, big-endian) is known, else version 1.
pub fn encode_syslog_frame(peer: IpAddr, received: Option<UnixMillis>, datagram: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(SYSLOG_FRAME_V2_HEADER_BYTES + datagram.len());
    frame.push(received.map_or(SYSLOG_FRAME_MARK, |_| SYSLOG_FRAME_MARK_V2));
    frame.extend_from_slice(&peer_bytes(peer));
    received.iter().for_each(|millis| frame.extend_from_slice(&millis.to_be_bytes()));
    frame.extend_from_slice(datagram);
    frame
}


/// The peer and receipt time (none for a record stored before the frame or its version 2 existed) and the datagram of a spooled syslog record.
pub fn decode_syslog_frame(payload: &[u8]) -> Result<DecodedSyslogFrame<'_>, SyslogFrameError> {
    let too_short = || SyslogFrameError::TooShort(payload.len());
    match payload.first() {
        Some(&SYSLOG_FRAME_MARK) => {
            let (header, datagram) = payload.split_first_chunk::<SYSLOG_FRAME_HEADER_BYTES>().ok_or_else(too_short)?;
            Ok((Some(peer_of(header)), None, datagram))
        }
        Some(&SYSLOG_FRAME_MARK_V2) => {
            let (header, after) = payload.split_first_chunk::<SYSLOG_FRAME_HEADER_BYTES>().ok_or_else(too_short)?;
            let (receipt, datagram) = after.split_first_chunk::<SYSLOG_RECEIPT_BYTES>().ok_or_else(too_short)?;
            Ok((Some(peer_of(header)), Some(UnixMillis::from_be_bytes(*receipt)), datagram))
        }
        _ => Ok((None, None, payload)),
    }
}


/// The peer of a header that starts with its mark byte.
pub fn peer_of(header: &[u8; SYSLOG_FRAME_HEADER_BYTES]) -> IpAddr {
    let [_mark, peer @ ..] = header;
    IpAddr::V6(Ipv6Addr::from(*peer)).to_canonical()
}
