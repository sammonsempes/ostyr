//! The wire between the exporter and its child: one length-prefixed JSON request frame in, one JSON reply out.

use crate::error::ChildError;
use crate::types::SerializeFn;
use serde::{Deserialize, Serialize};


pub const FRAME_PREFIX_BYTES: usize = 4;


pub const REQUEST_MAX_BYTES: usize = 4_096;


/// The harness request: an echo and the hooks the tests use to make the child fail; the LDAP request comes with the next slice.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Request {
    Echo { text: String },
    Overflow,
    Memory { bytes: u64 },
    Hang { millis: u64, note: String },
    Flood { bytes: u64 },
    Garbage,
    Exit { code: u8 },
    Panic,
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reply {
    pub text: String,
}


/// The length (4 bytes, big endian) then the JSON body, at most `REQUEST_MAX_BYTES`; the serializer is injected so a failing one is testable.
pub fn encode_frame(request: &Request, serialize: SerializeFn) -> Result<Vec<u8>, ChildError> {
    let body = serialize(request).or(Err(ChildError::Failed))?;
    (body.len() <= REQUEST_MAX_BYTES).then_some(()).ok_or(ChildError::Failed)?;
    let mut frame = (body.len() as u32).to_be_bytes().to_vec();
    frame.extend_from_slice(&body);
    Ok(frame)
}
