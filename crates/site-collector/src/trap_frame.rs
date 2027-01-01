//! The spooled form of one SNMP trap: the parsed record and the datagram peer, never the datagram, so no community reaches the disk.


use crate::error::TrapFrameError;
use crate::model::{TrapRecord, MAX_TRAP_FRAME_BYTES, MAX_VARBINDS_CEILING, TRAP_FRAME_VERSION};
use serde::Serialize;
use serde_json::{Map, Value};
use std::net::IpAddr;


#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TrapFrame<'a> {
    #[serde(rename = "v")]
    pub version: u8,
    pub source: IpAddr,
    pub record: &'a TrapRecord,
}


pub fn encode_trap_frame(frame: &TrapFrame) -> Result<Vec<u8>, serde_json::Error> {
    serde_json::to_vec(frame)
}


pub fn frame_version(fields: &mut Map<String, Value>) -> Result<u64, TrapFrameError> {
    fields.remove("v").and_then(|value| value.as_u64()).ok_or(TrapFrameError::MissingVersion)
}


/// The source and the record of a frame: size bound first, then the version, then every field by name and type, then the varbind ceiling.
pub fn decode_trap_frame(payload: &[u8]) -> Result<(IpAddr, TrapRecord), TrapFrameError> {
    (payload.len() <= MAX_TRAP_FRAME_BYTES)
        .then_some(())
        .ok_or(TrapFrameError::TooLarge(payload.len()))?;
    let mut fields: Map<String, Value> = serde_json::from_slice(payload)?;
    let version = frame_version(&mut fields)?;
    (version == u64::from(TRAP_FRAME_VERSION))
        .then_some(())
        .ok_or(TrapFrameError::UnknownVersion(version))?;
    let source: IpAddr = serde_json::from_value(fields.remove("source").ok_or(TrapFrameError::MissingSource)?)?;
    let record: TrapRecord = serde_json::from_value(fields.remove("record").ok_or(TrapFrameError::MissingRecord)?)?;
    fields.is_empty().then_some(()).ok_or(TrapFrameError::ExtraField)?;
    (record.varbinds.len() <= MAX_VARBINDS_CEILING)
        .then_some(())
        .ok_or(TrapFrameError::TooManyVarbinds)?;
    Ok((source, record))
}
