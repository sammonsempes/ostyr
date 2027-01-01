use crate::types::{Nonce, SessionId};
use core_config::reload::ReloadEngine;
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;


pub const CLOCK_SKEW_SECONDS: u64 = 5;


pub const MAX_LIFETIME_SECONDS: u64 = 120;


pub const MAX_TOKEN_BYTES: usize = 512;


pub const ISSUE_LIFETIME_SECONDS: u64 = 60;


/// A compile-time check: the subtraction underflows, and the build fails, when the issue lifetime exceeds the verifier maximum.
const _: u64 = MAX_LIFETIME_SECONDS - ISSUE_LIFETIME_SECONDS;


pub const DEFAULT_LIVE_TOKENS: usize = 10_000;


pub const MAX_LIVE_TOKENS_CEILING: usize = 100_000;


/// Slack the register adds to a session end (`LIVE_SKEW_SECONDS`), allowed again between `not_before` and `session_until`.
pub const SESSION_SKEW_SECONDS: u64 = 5;


pub const MAX_PRUNE_PER_CALL: usize = 64;


pub const MAX_SUBJECT_BYTES: usize = 255;


pub const MAX_PEER_ID_DIGITS: usize = 20;


pub const MIN_CUSTOM_PEER_BYTES: usize = 6;


pub const MAX_CUSTOM_PEER_BYTES: usize = 16;


pub const MAX_KEY_ID_BYTES: usize = 64;


pub const MAX_SEED_FILE_BYTES: u64 = 128;


pub const GROUP_OTHER_MASK: u32 = 0o077;


pub const SEED_FILE_MODE: u32 = 0o600;


pub const PUBLIC_FILE_MODE: u32 = 0o644;


pub const NONCE_LENGTH: usize = 16;


pub const SESSION_ID_LENGTH: usize = 16;


pub const IDENTIFIER_COUNT: usize = 2;


/// A pair draws its session id, viewer nonce and device nonce in one buffer.
pub const PAIR_IDENTIFIER_COUNT: usize = 3;


pub const RELAY_SIGNING_CONTEXT: &[u8] = b"ostyr-relay-token-v1\0";


#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope {
    pub key_id: String,
    pub claims: Vec<u8>,
    pub signature: Vec<u8>,
}


/// Which half of a relay session the token admits: the viewer, or the device endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Viewer,
    Device,
}


/// The RustDesk `ConnType` values the product issues; today only `DEFAULT_CONN` (value 0 of `hbb_common` `rendezvous.proto`), a remote desktop.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnType {
    #[default]
    DefaultConn,
}


/// The claims layout before `role` and `conn_type` existed; decoded only to name a roleless token.
#[derive(Debug, Deserialize)]
pub struct LegacyClaims {
    pub key_id: String,
    pub tenant: String,
    pub session_id: [u8; SESSION_ID_LENGTH],
    pub device_peer_id: String,
    pub viewer_subject: String,
    pub not_before: u64,
    pub expires_at: u64,
    pub nonce: Nonce,
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayClaims {
    pub key_id: String,
    pub role: Role,
    pub conn_type: ConnType,
    pub tenant: String,
    pub session_id: [u8; SESSION_ID_LENGTH],
    pub device_peer_id: String,
    pub viewer_subject: String,
    pub not_before: u64,
    pub expires_at: u64,
    pub nonce: Nonce,
    pub session_until: u64,
}


/// When a pair is issued and how long its session may last.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionSpan {
    pub now: u64,
    pub session_seconds: u64,
}


/// The claims layout before `session_until` existed; decoded only to name a token that carries no session end.
#[derive(Debug, Deserialize)]
pub struct PreSessionClaims {
    pub key_id: String,
    pub role: Role,
    pub conn_type: ConnType,
    pub tenant: String,
    pub session_id: [u8; SESSION_ID_LENGTH],
    pub device_peer_id: String,
    pub viewer_subject: String,
    pub not_before: u64,
    pub expires_at: u64,
    pub nonce: Nonce,
}


/// What the example tool reads as `<claims-json>`: the tool fills the session id, the nonce and the times.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssueRequest {
    pub key_id: String,
    pub tenant: String,
    pub device_peer_id: String,
    pub role: Role,
    #[serde(default)]
    pub conn_type: ConnType,
    #[serde(default)]
    pub viewer_subject: String,
    #[serde(default)]
    pub session_id: Option<String>,
    pub lifetime_seconds: u64,
    pub session_seconds: u64,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RelayClass {
    Relay,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayKey {
    pub public_key: VerifyingKey,
    pub not_before: u64,
    pub not_after: u64,
    pub revoked: bool,
}


#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "RawKeyFile")]
pub struct RelayKeys {
    pub keys: BTreeMap<String, RelayKey>,
}


#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawKey {
    pub id: String,
    pub class: RelayClass,
    pub public_key: String,
    pub not_before: u64,
    pub not_after: u64,
    #[serde(default)]
    pub revoked: bool,
}


#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawKeyFile {
    pub keys: Vec<RawKey>,
}


/// `high_water` is the highest clock reading seen; `by_expiry` orders the nonces by `expires_at` so pruning never scans the set.
#[derive(Debug, Default)]
pub struct ReplaySet {
    pub nonces: BTreeSet<Nonce>,
    pub by_expiry: BTreeSet<(u64, Nonce)>,
    pub refused_full: u64,
    pub high_water: u64,
}


/// `replay` is locked from the check to the insertion, so two copies of one token never both pass.
pub struct Verifier {
    pub keys: Arc<ReloadEngine<RelayKeys>>,
    pub replay: Mutex<ReplaySet>,
    pub max_live_tokens: usize,
}


/// One line from the token stream: bounded, so a hostile peer cannot make the reader buffer an unbounded line.
#[derive(Debug, PartialEq, Eq)]
pub enum Line {
    Text(Vec<u8>),
    TooLong,
}


pub const MAX_FIRST_FRAME_BYTES: u32 = 1024;


pub const HEADER_LENGTH_MASK: u8 = 0x03;


pub const HEADER_LENGTH_SHIFT: u32 = 2;


pub const BITS_PER_BYTE: u32 = 8;


/// Largest body length each header length can carry (1, 2 and 3 bytes); a longer body takes a 4 byte header.
pub const HEADER_BODY_MAXIMA: [u32; 3] = [0x3F, 0x3FFF, 0x3F_FFFF];


/// RustDesk `rendezvous.proto` `RequestRelay` fields 1 to 8 (hbb_common, checked 2026-11-28); fields 9 to 11 are refused as unknown.
#[derive(Clone, PartialEq, prost::Message)]
pub struct RequestRelay {
    #[prost(string, tag = "1")]
    pub id: String,
    #[prost(string, tag = "2")]
    pub uuid: String,
    #[prost(bytes = "vec", tag = "3")]
    pub socket_addr: Vec<u8>,
    #[prost(string, tag = "4")]
    pub relay_server: String,
    #[prost(bool, tag = "5")]
    pub secure: bool,
    #[prost(string, tag = "6")]
    pub licence_key: String,
    #[prost(int32, tag = "7")]
    pub conn_type: i32,
    #[prost(string, tag = "8")]
    pub token: String,
}


/// The `union` oneof of `RendezvousMessage`, `request_relay` = 18 only.
#[derive(Clone, PartialEq, prost::Oneof)]
pub enum RendezvousUnion {
    #[prost(message, tag = "18")]
    RequestRelay(RequestRelay),
}


#[derive(Clone, PartialEq, prost::Message)]
pub struct RendezvousMessage {
    #[prost(oneof = "RendezvousUnion", tags = "18")]
    pub union: Option<RendezvousUnion>,
}


/// A viewer token and a device token of one session; no `Debug` and no `Display`, so a token never reaches a log or an error.
pub struct IssuedPair {
    pub session_id: [u8; SESSION_ID_LENGTH],
    pub viewer_token: String,
    pub device_token: String,
    pub expires_at: u64,
}


/// The tenant, the already signed session and the device peer a device token is issued for.
#[derive(Debug, Clone, Copy)]
pub struct DeviceTarget<'a> {
    pub scope: &'a str,
    pub session_id: SessionId,
    pub peer: &'a str,
    pub session_until: u64,
}


#[doc = "A device token and its session password; no `Debug`, `Display` or `Clone`.\n\n```compile_fail\nfn show(issued: &remote_desktop::model::IssuedDevice) -> String {\n    format!(\"{issued:?}\")\n}\n```\n\n```compile_fail\nfn show(issued: &remote_desktop::model::IssuedDevice) -> String {\n    issued.to_string()\n}\n```\n\n```compile_fail\nfn copy(issued: &remote_desktop::model::IssuedDevice) -> remote_desktop::model::IssuedDevice {\n    issued.clone()\n}\n```\n"]
pub struct IssuedDevice {
    pub device_token: String,
    pub password: Zeroizing<Vec<u8>>,
    pub expires_at: u64,
}


/// The key files the keys engine reads; a settings reload replaces them, the engine and its replay set stay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyPaths {
    pub keys: std::path::PathBuf,
    pub agent: Option<std::path::PathBuf>,
}
