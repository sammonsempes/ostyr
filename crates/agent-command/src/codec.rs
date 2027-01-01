use crate::error::CodecError;
use crate::model::{RELEASE_SIGNATURE_BYTES, SIGNING_CONTEXT};
use crate::types::SignatureHalves;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::array::from_fn;


/// Refuses trailing bytes so one value has exactly one encoding.
pub fn decode_exact<Value: DeserializeOwned>(bytes: &[u8]) -> Result<Value, CodecError> {
    let (value, rest) = postcard::take_from_bytes(bytes)?;
    if rest.is_empty() {
        Ok(value)
    } else {
        Err(CodecError::TrailingBytes)
    }
}


/// The bytes the signature covers: a domain separator followed by the serialised command.
pub fn signing_message(command: &[u8]) -> Vec<u8> {
    [SIGNING_CONTEXT, command].concat()
}


/// Two 32-byte tuples, so the wire holds the 64 raw bytes with no length prefix.
pub fn serialize_signature<Target: Serializer>(signature: &[u8; RELEASE_SIGNATURE_BYTES], serializer: Target) -> Result<Target::Ok, Target::Error> {
    let mut bytes = signature.iter().copied();
    let halves: SignatureHalves = (from_fn(|_| bytes.next().unwrap_or(0)), from_fn(|_| bytes.next().unwrap_or(0)));
    halves.serialize(serializer)
}


pub fn deserialize_signature<'de, Source: Deserializer<'de>>(deserializer: Source) -> Result<[u8; RELEASE_SIGNATURE_BYTES], Source::Error> {
    let (first, second) = SignatureHalves::deserialize(deserializer)?;
    let mut bytes = first.iter().chain(second.iter());
    Ok(from_fn(|_| bytes.next().copied().unwrap_or(0)))
}
