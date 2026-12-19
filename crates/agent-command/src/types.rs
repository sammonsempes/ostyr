use crate::model::{Sequences, SIGNATURE_HALF_BYTES};
use crate::shell_frame::{FrameState, FRAME_KEY_BYTES};
use chacha20poly1305::{Error as AeadError, Tag};
use hkdf::InvalidLength;
use std::error::Error;
use std::io;


pub type BoxError = Box<dyn Error + Send + Sync>;


pub type SignerFn = dyn Fn(&[u8]) -> Result<Vec<u8>, BoxError> + Send + Sync;


pub type SaveFn = dyn Fn(&Sequences) -> io::Result<()> + Send + Sync;


pub type FillFn = fn(&mut [u8]) -> Result<(), getrandom::Error>;


pub type ClaimSecret = <hpke::kem::X25519HkdfSha256 as hpke::Kem>::PrivateKey;


pub type SignatureHalves = ([u8; SIGNATURE_HALF_BYTES], [u8; SIGNATURE_HALF_BYTES]);


pub type ReleaseKeyId = String;


/// The expansion of one shell frame key, injected so a failing one can be tested.
pub type ExpandFn = fn(&[u8; FRAME_KEY_BYTES], &[u8], &mut [u8]) -> Result<(), InvalidLength>;


/// The in-place encryption of one shell frame body, injected so a failing one can be tested.
pub type EncryptFn = fn(&FrameState, u64, &mut [u8]) -> Result<Tag, AeadError>;
