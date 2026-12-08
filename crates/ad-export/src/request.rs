//! The wire between the exporter and its child: one length-prefixed JSON request frame in, one JSON reply out.

use crate::directory::Deadlines;
use crate::error::ChildError;
use crate::types::SerializeFn;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;


pub const FRAME_PREFIX_BYTES: usize = 4;


pub const REQUEST_MAX_BYTES: usize = 131_072;


pub const PASSWORD_MAX_BYTES: usize = 1_024;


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
    Bind(BindRequest),
}


/// Everything the child needs to dial and bind but the password, which follows as its own frame; the CA certificates are base64 DER.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BindRequest {
    pub url: String,
    pub dn: String,
    pub ca: Vec<String>,
    pub deadlines: Deadlines,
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


/// The request frame then the password frame (4 bytes big endian length, the bytes); zeroized on drop, at most `PASSWORD_MAX_BYTES`.
pub fn encode_bind_frame(request: &BindRequest, password: &str, serialize: SerializeFn) -> Result<Zeroizing<Vec<u8>>, ChildError> {
    (!password.is_empty() && password.len() <= PASSWORD_MAX_BYTES)
        .then_some(())
        .ok_or(ChildError::Failed)?;
    let mut frame = Zeroizing::new(encode_frame(&Request::Bind(request.clone()), serialize)?);
    frame.extend_from_slice(&(password.len() as u32).to_be_bytes());
    frame.extend_from_slice(password.as_bytes());
    Ok(frame)
}
