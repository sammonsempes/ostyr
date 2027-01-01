use crate::model::{Sequences, SIGNATURE_HALF_BYTES};
use crate::shell_frame::Role;
use chacha20poly1305::Error as AeadError;
use hkdf::InvalidLength;
use std::error::Error;
use std::io;
use std::sync::{Arc, Mutex};


pub type BoxError = Box<dyn Error + Send + Sync>;


pub type SignerFn = dyn Fn(&[u8]) -> Result<Vec<u8>, BoxError> + Send + Sync;


pub type SaveFn = dyn Fn(&Sequences) -> io::Result<()> + Send + Sync;


pub type FillFn = fn(&mut [u8]) -> Result<(), getrandom::Error>;


pub type ClaimSecret = <hpke::kem::X25519HkdfSha256 as hpke::Kem>::PrivateKey;


pub type SignatureHalves = ([u8; SIGNATURE_HALF_BYTES], [u8; SIGNATURE_HALF_BYTES]);


pub type ReleaseKeyId = String;


/// The SHA-256 (lower-case hex) of the keys file text last read by one loader; empty when the last load read no text.
pub type SeenDigest = Arc<Mutex<Option<String>>>;


/// A failure double for the key derivation of one direction: it gets the sending role only, never the secret, the `info` or the key.
pub type DeriveFault = fn(Role) -> Result<(), InvalidLength>;


/// A failure double run before each seal: it gets nothing, so it can neither read a body nor choose a nonce.
pub type SealFault = fn() -> Result<(), AeadError>;
