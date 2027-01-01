//! SNMP v3 user-based security model (RFC 3414 key localisation, RFC 7860 HMAC-SHA-2, RFC 3826 AES-CFB) for the SHA-2 and AES families only.

use crate::model::{AuthProtocol, PrivProtocol};
use crate::snmp_error::CodecError;
use crate::types::{Aes128Decryptor, Aes128Encryptor, Aes192Decryptor, Aes192Encryptor, Aes256Decryptor, Aes256Encryptor, HashFn};
use aes::cipher::KeyIvInit;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256, Sha384, Sha512};
use zeroize::Zeroizing;


pub const PASSWORD_EXPANSION_BYTES: usize = 1_048_576;


pub const SALT_BYTES: usize = 8;


pub const IV_BYTES: usize = 16;


pub const MAC_BYTES_SHA256: usize = 24;


pub const MAC_BYTES_SHA384: usize = 32;


pub const MAC_BYTES_SHA512: usize = 48;


const KEY_BYTES_AES128: usize = 16;


const KEY_BYTES_AES192: usize = 24;


const KEY_BYTES_AES256: usize = 32;


/// Localised keys of one user at one engine; no `Debug`, wiped on drop.
pub struct UsmKeys {
    pub auth_protocol: AuthProtocol,
    pub priv_protocol: PrivProtocol,
    pub engine_id: Vec<u8>,
    pub auth_key: Zeroizing<Vec<u8>>,
    pub priv_key: Zeroizing<Vec<u8>>,
}


pub fn hash_sha256(parts: &[&[u8]]) -> Vec<u8> {
    let mut hasher = Sha256::new();
    parts.iter().for_each(|part| hasher.update(part));
    hasher.finalize().to_vec()
}


pub fn hash_sha384(parts: &[&[u8]]) -> Vec<u8> {
    let mut hasher = Sha384::new();
    parts.iter().for_each(|part| hasher.update(part));
    hasher.finalize().to_vec()
}


pub fn hash_sha512(parts: &[&[u8]]) -> Vec<u8> {
    let mut hasher = Sha512::new();
    parts.iter().for_each(|part| hasher.update(part));
    hasher.finalize().to_vec()
}


pub fn hash_function(protocol: AuthProtocol) -> HashFn {
    match protocol {
        AuthProtocol::Sha256 => hash_sha256,
        AuthProtocol::Sha384 => hash_sha384,
        AuthProtocol::Sha512 => hash_sha512,
    }
}


/// Length of the truncated HMAC carried in `msgAuthenticationParameters` (RFC 7860).
pub fn mac_bytes(protocol: AuthProtocol) -> usize {
    match protocol {
        AuthProtocol::Sha256 => MAC_BYTES_SHA256,
        AuthProtocol::Sha384 => MAC_BYTES_SHA384,
        AuthProtocol::Sha512 => MAC_BYTES_SHA512,
    }
}


pub fn key_bytes(protocol: PrivProtocol) -> usize {
    match protocol {
        PrivProtocol::Aes128 => KEY_BYTES_AES128,
        PrivProtocol::Aes192 => KEY_BYTES_AES192,
        PrivProtocol::Aes256 => KEY_BYTES_AES256,
    }
}


/// RFC 3414 A.2.1: the hash of the password repeated up to 1 MiB.
pub fn password_to_key(hash: HashFn, password: &[u8]) -> Zeroizing<Vec<u8>> {
    let expanded: Zeroizing<Vec<u8>> = Zeroizing::new(password.iter().cycle().take(PASSWORD_EXPANSION_BYTES).copied().collect());
    Zeroizing::new(hash(&[expanded.as_slice()]))
}


/// RFC 3414 A.2.2: the hash of the key, the engine id and the key again.
pub fn localise(hash: HashFn, key: &[u8], engine_id: &[u8]) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(hash(&[key, engine_id, key]))
}


/// Both keys are localised with the authentication hash; the privacy key is cut to the cipher key size (every SHA-2 output is long enough).
pub fn derive_keys(
    auth_protocol: AuthProtocol,
    priv_protocol: PrivProtocol,
    auth_password: &[u8],
    priv_password: &[u8],
    engine_id: &[u8],
) -> UsmKeys {
    let hash = hash_function(auth_protocol);
    let auth_key = localise(hash, &password_to_key(hash, auth_password), engine_id);
    let mut priv_key = localise(hash, &password_to_key(hash, priv_password), engine_id);
    priv_key.truncate(key_bytes(priv_protocol));
    UsmKeys {
        auth_protocol,
        priv_protocol,
        engine_id: engine_id.to_vec(),
        auth_key,
        priv_key,
    }
}


fn full_tag<Algorithm: Mac + hmac::digest::KeyInit>(key: &[u8], data: &[u8]) -> Result<Vec<u8>, CodecError> {
    <Algorithm as Mac>::new_from_slice(key)
        .map(|mut mac| {
            mac.update(data);
            mac.finalize().into_bytes().to_vec()
        })
        .map_err(|_| CodecError::Keys)
}


/// The authentication parameters of `data`, truncated as RFC 7860 says.
pub fn authenticate(keys: &UsmKeys, data: &[u8]) -> Result<Vec<u8>, CodecError> {
    let computed = match keys.auth_protocol {
        AuthProtocol::Sha256 => full_tag::<Hmac<Sha256>>(&keys.auth_key, data),
        AuthProtocol::Sha384 => full_tag::<Hmac<Sha384>>(&keys.auth_key, data),
        AuthProtocol::Sha512 => full_tag::<Hmac<Sha512>>(&keys.auth_key, data),
    };
    let mut tag = computed?;
    tag.truncate(mac_bytes(keys.auth_protocol));
    Ok(tag)
}


fn tag_matches<Algorithm: Mac + hmac::digest::KeyInit>(key: &[u8], data: &[u8], tag: &[u8]) -> Result<bool, CodecError> {
    <Algorithm as Mac>::new_from_slice(key)
        .map(|mut mac| {
            mac.update(data);
            mac.verify_truncated_left(tag).is_ok()
        })
        .map_err(|_| CodecError::Keys)
}


/// Constant-time check of the received authentication parameters against `data`.
pub fn verify(keys: &UsmKeys, data: &[u8], tag: &[u8]) -> Result<bool, CodecError> {
    let length_ok = tag.len() == mac_bytes(keys.auth_protocol);
    let computed = match keys.auth_protocol {
        AuthProtocol::Sha256 => tag_matches::<Hmac<Sha256>>(&keys.auth_key, data, tag),
        AuthProtocol::Sha384 => tag_matches::<Hmac<Sha384>>(&keys.auth_key, data, tag),
        AuthProtocol::Sha512 => tag_matches::<Hmac<Sha512>>(&keys.auth_key, data, tag),
    };
    let matches = computed?;
    Ok(length_ok && matches)
}


/// RFC 3826 section 3.1.2.1: engine boots, engine time and the salt.
pub fn initialisation_vector(engine_boots: u32, engine_time: u32, salt: &[u8; SALT_BYTES]) -> [u8; IV_BYTES] {
    let mut vector = [0u8; IV_BYTES];
    let parts = [
        engine_boots.to_be_bytes().as_slice(),
        engine_time.to_be_bytes().as_slice(),
        salt.as_slice(),
    ]
    .concat();
    vector.iter_mut().zip(parts.iter()).for_each(|(target, source)| *target = *source);
    vector
}


/// AES-CFB128 in place; the privacy key must already have the cipher's size.
pub fn encrypt(keys: &UsmKeys, vector: &[u8; IV_BYTES], data: &mut [u8]) -> Result<(), CodecError> {
    match keys.priv_protocol {
        PrivProtocol::Aes128 => Aes128Encryptor::new_from_slices(&keys.priv_key, vector).map(|cipher| cipher.encrypt(data)),
        PrivProtocol::Aes192 => Aes192Encryptor::new_from_slices(&keys.priv_key, vector).map(|cipher| cipher.encrypt(data)),
        PrivProtocol::Aes256 => Aes256Encryptor::new_from_slices(&keys.priv_key, vector).map(|cipher| cipher.encrypt(data)),
    }
    .map_err(|_| CodecError::Keys)
}


pub fn decrypt(keys: &UsmKeys, vector: &[u8; IV_BYTES], data: &mut [u8]) -> Result<(), CodecError> {
    match keys.priv_protocol {
        PrivProtocol::Aes128 => Aes128Decryptor::new_from_slices(&keys.priv_key, vector).map(|cipher| cipher.decrypt(data)),
        PrivProtocol::Aes192 => Aes192Decryptor::new_from_slices(&keys.priv_key, vector).map(|cipher| cipher.decrypt(data)),
        PrivProtocol::Aes256 => Aes256Decryptor::new_from_slices(&keys.priv_key, vector).map(|cipher| cipher.decrypt(data)),
    }
    .map_err(|_| CodecError::Keys)
}
