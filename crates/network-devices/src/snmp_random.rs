//! Request identifiers and the privacy salt seed: random per call, never a clock.

use crate::snmp_error::SnmpError;
use crate::snmp_usm::SALT_BYTES;
use crate::types::FillFn;


const ID_BYTES: usize = 4;


/// msgID and request id are INTEGER (0..2147483647) on the wire: Net-SNMP drops a larger one without answering.
pub const MAX_ID: u32 = 0x7FFF_FFFF;


/// A random identifier from the given filler, in the range the wire allows.
pub fn random_id_with(fill: FillFn) -> Result<u32, SnmpError> {
    let mut bytes = [0u8; ID_BYTES];
    fill(&mut bytes).map_err(|_| SnmpError::Entropy)?;
    Ok(u32::from_be_bytes(bytes) & MAX_ID)
}


pub fn random_id() -> Result<u32, SnmpError> {
    random_id_with(getrandom::fill)
}


/// The 64-bit start of the call's salt counter: each seal of the call adds one to it.
pub fn random_seed_with(fill: FillFn) -> Result<[u8; SALT_BYTES], SnmpError> {
    let mut bytes = [0u8; SALT_BYTES];
    fill(&mut bytes).map_err(|_| SnmpError::Entropy)?;
    Ok(bytes)
}


pub fn random_seed() -> Result<[u8; SALT_BYTES], SnmpError> {
    random_seed_with(getrandom::fill)
}
