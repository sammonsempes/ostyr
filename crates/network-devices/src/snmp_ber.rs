//! The few BER encoders one SNMP v3 GET needs: definite lengths up to two octets, minimal integers, OIDs.

use crate::snmp_error::CodecError;


pub const TAG_INTEGER: u8 = 0x02;


pub const TAG_OCTET_STRING: u8 = 0x04;


pub const TAG_NULL: u8 = 0x05;


pub const TAG_OID: u8 = 0x06;


pub const TAG_SEQUENCE: u8 = 0x30;


pub const TAG_TIME_TICKS: u8 = 0x43;


pub const TAG_PDU_BASE: u8 = 0xA0;


const SHORT_FORM_LIMIT: usize = 128;


const LONG_FORM_FLAG: u8 = 0x80;


const MAX_LENGTH_OCTETS: usize = 2;


const INTEGER_OCTETS: usize = 8;


const FILL_POSITIVE: u8 = 0x00;


const FILL_NEGATIVE: u8 = 0xFF;


const SIGN_BIT: u8 = 0x80;


const ARC_GROUP_BITS: u32 = 7;


const ARC_GROUPS: u32 = 10;


const ARC_GROUP_MASK: u64 = 0x7F;


const FIRST_ARC_FACTOR: u64 = 40;


const FIRST_ARC_MAX: u64 = 2;


const MIN_OID_ARCS: usize = 2;


/// The length octets of a definite-length encoding; at most two length octets (65 535 bytes).
pub fn length_octets(length: usize) -> Result<Vec<u8>, CodecError> {
    let significant: Vec<u8> = length.to_be_bytes().into_iter().skip_while(|octet| *octet == 0).collect();
    let count = u8::try_from(significant.len()).map_err(|_| CodecError::Length)?;
    match (length < SHORT_FORM_LIMIT, significant.len() <= MAX_LENGTH_OCTETS) {
        (true, _) => Ok(vec![u8::try_from(length).map_err(|_| CodecError::Length)?]),
        (false, true) => Ok([vec![LONG_FORM_FLAG | count], significant].concat()),
        (false, false) => Err(CodecError::Length),
    }
}


pub fn tlv(tag: u8, content: &[u8]) -> Result<Vec<u8>, CodecError> {
    Ok([vec![tag], length_octets(content.len())?, content.to_vec()].concat())
}


/// Minimal two's complement content octets.
pub fn integer_octets(value: i64) -> Vec<u8> {
    let octets = value.to_be_bytes();
    let redundant = (0..INTEGER_OCTETS - 1)
        .take_while(|index| match (octets.get(*index), octets.get(index + 1)) {
            (Some(&FILL_POSITIVE), Some(next)) => next & SIGN_BIT == 0,
            (Some(&FILL_NEGATIVE), Some(next)) => next & SIGN_BIT != 0,
            _ => false,
        })
        .count();
    octets.iter().skip(redundant).copied().collect()
}


pub fn integer(value: i64) -> Result<Vec<u8>, CodecError> {
    tlv(TAG_INTEGER, &integer_octets(value))
}


pub fn octet_string(content: &[u8]) -> Result<Vec<u8>, CodecError> {
    tlv(TAG_OCTET_STRING, content)
}


pub fn null() -> Result<Vec<u8>, CodecError> {
    tlv(TAG_NULL, &[])
}


pub fn sequence(parts: &[Vec<u8>]) -> Result<Vec<u8>, CodecError> {
    tlv(TAG_SEQUENCE, &parts.concat())
}


/// One sub-identifier in base 128, most significant group first, continuation bit on all but the last.
pub fn arc_octets(arc: u64) -> Vec<u8> {
    let groups: Vec<u8> = (0..ARC_GROUPS)
        .rev()
        .map(|index| ((arc >> (index * ARC_GROUP_BITS)) & ARC_GROUP_MASK) as u8)
        .collect();
    let leading = groups.iter().take(groups.len() - 1).take_while(|group| **group == 0).count();
    let kept: Vec<u8> = groups.iter().skip(leading).copied().collect();
    let last = kept.len() - 1;
    kept.iter()
        .enumerate()
        .map(|(index, group)| if index == last { *group } else { group | LONG_FORM_FLAG })
        .collect()
}


/// The first two arcs must be valid (first 0 or 1 with second below 40, or first 2).
pub fn oid(arcs: &[u64]) -> Result<Vec<u8>, CodecError> {
    let head = match (arcs.first(), arcs.get(1)) {
        (Some(first), Some(second)) if *first < FIRST_ARC_MAX && *second < FIRST_ARC_FACTOR => Some(first * FIRST_ARC_FACTOR + second),
        (Some(first), Some(second)) if *first == FIRST_ARC_MAX => second.checked_add(first * FIRST_ARC_FACTOR),
        _ => None,
    };
    let first_octets = arc_octets(head.ok_or(CodecError::Oid)?);
    let tail: Vec<u8> = arcs.iter().skip(MIN_OID_ARCS).flat_map(|arc| arc_octets(*arc)).collect();
    tlv(TAG_OID, &[first_octets, tail].concat())
}
