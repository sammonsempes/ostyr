use crate::model::{Sequences, SIGNATURE_HALF_BYTES};
use std::error::Error;
use std::io;


pub type BoxError = Box<dyn Error + Send + Sync>;


pub type SignerFn = dyn Fn(&[u8]) -> Result<Vec<u8>, BoxError> + Send + Sync;


pub type SaveFn = dyn Fn(&Sequences) -> io::Result<()> + Send + Sync;


pub type FillFn = fn(&mut [u8]) -> Result<(), getrandom::Error>;


pub type ClaimSecret = <hpke::kem::X25519HkdfSha256 as hpke::Kem>::PrivateKey;


pub type SignatureHalves = ([u8; SIGNATURE_HALF_BYTES], [u8; SIGNATURE_HALF_BYTES]);


pub type ReleaseKeyId = String;
