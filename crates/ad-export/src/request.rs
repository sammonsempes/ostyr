//! The wire between the exporter and its child: one length-prefixed JSON request frame in, one JSON reply out.

use crate::directory::Deadlines;
use crate::error::ChildError;
use crate::types::SerializeFn;
use ad_posture::limits::Limits;
use serde::{Deserialize, Serialize};
use std::time::Duration;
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
    Search(SearchRequest),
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


/// The `ad-posture` limits as the child receives them (already lowered by the tenant).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireLimits {
    pub max_bytes: u64,
    pub max_entries: u64,
    pub max_values: u64,
    pub max_total_values: u64,
    pub max_text_bytes: u64,
}


/// How many pages and how many messages of one page the child reads; production sends `Caps::default()`, tests inject small ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Caps {
    pub pages: u64,
    pub messages: u64,
}


/// The bind, the base of the one subtree search, the wait for each reply message and the bounds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SearchRequest {
    pub bind: BindRequest,
    pub base_dn: String,
    pub page_deadline: Duration,
    pub limits: WireLimits,
    pub caps: Caps,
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


/// The search request frame then the password frame; zeroized on drop.
pub fn encode_search_frame(request: &SearchRequest, password: &str, serialize: SerializeFn) -> Result<Zeroizing<Vec<u8>>, ChildError> {
    (!password.is_empty() && password.len() <= PASSWORD_MAX_BYTES)
        .then_some(())
        .ok_or(ChildError::Failed)?;
    let mut frame = Zeroizing::new(encode_frame(&Request::Search(request.clone()), serialize)?);
    frame.extend_from_slice(&(password.len() as u32).to_be_bytes());
    frame.extend_from_slice(password.as_bytes());
    Ok(frame)
}


pub fn wire_limits(limits: &Limits) -> WireLimits {
    WireLimits {
        max_bytes: limits.max_bytes,
        max_entries: limits.max_entries as u64,
        max_values: limits.max_values as u64,
        max_total_values: limits.max_total_values as u64,
        max_text_bytes: limits.max_text_bytes as u64,
    }
}


/// The limits a request carries; a count that does not fit this platform saturates (a larger bound is never reached).
pub fn limits_of(wire: &WireLimits) -> Limits {
    let count = |value: u64| usize::try_from(value).unwrap_or(usize::MAX);
    Limits {
        max_bytes: wire.max_bytes,
        max_entries: count(wire.max_entries),
        max_values: count(wire.max_values),
        max_total_values: count(wire.max_total_values),
        max_text_bytes: count(wire.max_text_bytes),
    }
}
