use crate::error::AppError;
use crate::model::DEFAULT_MAX_MESSAGE_BYTES;
#[cfg(unix)]
use crate::spool::{create_temporary, suffixed, TEMPORARY_SUFFIX};
#[cfg(unix)]
use crate::types::RemoveFn;
use crate::types::{BodyDecoder, RandomFn};
use core_config::secret_file::SecretFileError;
use data_encoding::{DecodeError, BASE64URL_NOPAD};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};
use ring::rand::{SecureRandom, SystemRandom};
use secrecy::{ExposeSecret, SecretBox};
#[cfg(unix)]
use std::fs::{self, File};
#[cfg(unix)]
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
#[cfg(unix)]
use std::path::Path;
use thiserror::Error;


/// Every sealed line starts with it; a line without it is plain text.
pub const SEAL_PREFIX: &str = "OSEAL1:";


/// The additional authenticated data is this constant followed by the key id, so a later format cannot be confused with this one.
pub const AAD_VERSION: &[u8] = b"ostyr-spool-line-v1";


pub const KEY_BYTES: usize = 32;


pub const KEY_ID_BYTES: usize = 8;


pub const NONCE_BYTES: usize = 12;


pub const TAG_BYTES: usize = 16;


/// The key file: the key id then the key.
pub const KEY_FILE_BYTES: usize = KEY_ID_BYTES + KEY_BYTES;


/// One byte over the key file, so a longer file is `KeyLength`.
pub const KEY_READ_CAP: u64 = KEY_FILE_BYTES as u64 + 1;


/// Random 96-bit nonces stop being safe past 2^32 seals under one key; a later slice rotates the key (new id, old key kept until drained) before this.
pub const MAX_SEALS_PER_KEY: u64 = u32::MAX as u64 + 1;


/// The longest plain line `seal_line` accepts.
pub const MAX_SEAL_PLAIN_BYTES: usize = DEFAULT_MAX_MESSAGE_BYTES;


/// The longest sealed text `open_line` decodes.
pub const MAX_SEALED_LINE_BYTES: usize = sealed_len(MAX_SEAL_PLAIN_BYTES);


const BITS_PER_BYTE: usize = 8;


const BITS_PER_BASE64_CHAR: usize = 6;


/// Why a seal, an open or a key file was refused: fixed text, never the line or any key byte.
#[derive(Debug, Error)]
pub enum SealError {
    #[error("the line is longer than the sealed line limit")]
    TooLong,
    #[error("the sealed line is not well formed")]
    Malformed,
    #[error("the sealed line failed authentication")]
    Authentication,
    #[error("the system random generator failed")]
    Random,
    #[error("the key file does not hold exactly one key")]
    KeyLength,
    #[error("the key file has more than one hard link")]
    KeyHardLinked,
    #[error("the key file is absent")]
    KeyAbsent,
    #[error("the key file is refused: {0}")]
    KeyFile(#[source] SecretFileError),
    #[error("the key directory is refused")]
    Directory(#[source] AppError),
    #[error("the key file could not be read or written")]
    Io(#[source] std::io::Error),
}


/// The line key and its 8-byte id; `Debug` is redacted and the key is zeroized on drop.
#[derive(Debug)]
pub struct SpoolKey {
    pub id: [u8; KEY_ID_BYTES],
    pub secret: SecretBox<[u8; KEY_BYTES]>,
}


/// A key and whether this call created the file (the caller audits it).
#[derive(Debug)]
pub struct KeyLoaded {
    pub key: SpoolKey,
    pub created: bool,
}


/// A line that is plain text as it came, or the plaintext of an authenticated sealed line.
#[derive(Debug, Eq, PartialEq)]
pub enum Opened<'a> {
    Plain(&'a str),
    Sealed(String),
}


/// The exact length of the sealed text of a plain line of `plain_len` bytes.
pub const fn sealed_len(plain_len: usize) -> usize {
    let raw_bits = (KEY_ID_BYTES + NONCE_BYTES + plain_len + TAG_BYTES) * BITS_PER_BYTE;
    SEAL_PREFIX.len() + raw_bits.div_ceil(BITS_PER_BASE64_CHAR)
}


/// Whether the text starts with the seal prefix.
pub fn is_sealed(text: &str) -> bool {
    text.starts_with(SEAL_PREFIX)
}


/// The system random generator.
pub fn system_random(buffer: &mut [u8]) -> Result<(), SealError> {
    SystemRandom::new().fill(buffer).map_err(|_| SealError::Random)
}


/// The canonical base64 decoder: URL-safe alphabet, no padding, no whitespace, no stray trailing bits.
pub fn decode_body(text: &str) -> Result<Vec<u8>, DecodeError> {
    BASE64URL_NOPAD.decode(text.as_bytes())
}


/// The additional authenticated data of a key.
pub fn aad_of(id: &[u8; KEY_ID_BYTES]) -> Vec<u8> {
    [AAD_VERSION, id.as_slice()].concat()
}


/// The ChaCha20-Poly1305 key of 32 bytes; any other length is refused.
pub fn cipher_of(secret: &[u8]) -> Result<LessSafeKey, SealError> {
    UnboundKey::new(&CHACHA20_POLY1305, secret)
        .map(LessSafeKey::new)
        .map_err(|_| SealError::KeyLength)
}


/// Every ring failure is reported with the same fixed error.
pub fn cipher_failed(_error: ring::error::Unspecified) -> SealError {
    SealError::Authentication
}


/// Seals bytes under a fresh random nonce: `OSEAL1:` and the base64 of id, nonce, ciphertext and tag.
pub fn seal_bytes(key: &SpoolKey, random: RandomFn, plain: &[u8]) -> Result<String, SealError> {
    seal_with(key.secret.expose_secret(), &key.id, random, plain)
}


/// `seal_bytes` over the raw key bytes, so a key of the wrong length is a tested refusal.
pub fn seal_with(secret: &[u8], id: &[u8; KEY_ID_BYTES], random: RandomFn, plain: &[u8]) -> Result<String, SealError> {
    let mut nonce_bytes = [0u8; NONCE_BYTES];
    random(&mut nonce_bytes)?;
    let cipher = cipher_of(secret)?;
    let mut body = plain.to_vec();
    cipher
        .seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce_bytes), Aad::from(aad_of(id)), &mut body)
        .map_err(cipher_failed)
        .map(|()| {
            let raw = [id.as_slice(), nonce_bytes.as_slice(), body.as_slice()].concat();
            format!("{SEAL_PREFIX}{}", BASE64URL_NOPAD.encode(&raw))
        })
}


/// One spool line, sealed, still one ASCII line.
pub fn seal_line(key: &SpoolKey, random: RandomFn, line: &str) -> Result<String, SealError> {
    if line.len() > MAX_SEAL_PLAIN_BYTES {
        Err(SealError::TooLong)
    } else {
        seal_bytes(key, random, line.as_bytes())
    }
}


/// `open_line` with the base64 decoder given; the length is checked before the decoder runs.
pub fn open_line_with<'a>(key: &SpoolKey, text: &'a str, decode: BodyDecoder) -> Result<Opened<'a>, SealError> {
    match text.strip_prefix(SEAL_PREFIX) {
        None => Ok(Opened::Plain(text)),
        Some(_) if text.len() > MAX_SEALED_LINE_BYTES => Err(SealError::TooLong),
        Some(encoded) => {
            let body = decode(encoded).map_err(|_| SealError::Malformed)?;
            open_body(key, body)
        }
    }
}


/// Authenticates and decrypts a decoded body (id, nonce, ciphertext, tag).
pub fn open_body<'a>(key: &SpoolKey, body: Vec<u8>) -> Result<Opened<'a>, SealError> {
    open_with(key.secret.expose_secret(), &key.id, body)
}


/// `open_body` over the raw key bytes, so a key of the wrong length is a tested refusal.
pub fn open_with<'a>(secret: &[u8], id: &[u8; KEY_ID_BYTES], mut body: Vec<u8>) -> Result<Opened<'a>, SealError> {
    if body.len() < KEY_ID_BYTES + NONCE_BYTES + TAG_BYTES {
        Err(SealError::Malformed)
    } else {
        let (header, sealed) = body.split_at_mut(KEY_ID_BYTES + NONCE_BYTES);
        let (claimed_id, nonce_part) = header.split_at(KEY_ID_BYTES);
        let mut nonce_bytes = [0u8; NONCE_BYTES];
        nonce_bytes.copy_from_slice(nonce_part);
        if claimed_id != id.as_slice() {
            Err(SealError::Authentication)
        } else {
            let cipher = cipher_of(secret)?;
            let plain = cipher
                .open_in_place(Nonce::assume_unique_for_key(nonce_bytes), Aad::from(aad_of(id)), sealed)
                .map_err(cipher_failed)?;
            String::from_utf8(plain.to_vec()).map(Opened::Sealed).map_err(|_| SealError::Malformed)
        }
    }
}


/// A plain line as it is, a sealed line authenticated and opened.
pub fn open_line<'a>(key: &SpoolKey, text: &'a str) -> Result<Opened<'a>, SealError> {
    open_line_with(key, text, decode_body)
}


/// The key of a key file's bytes: exactly 8 bytes of id then 32 of key.
pub fn key_from_bytes(bytes: &[u8]) -> Result<SpoolKey, SealError> {
    let array: &[u8; KEY_FILE_BYTES] = bytes.try_into().map_err(|_| SealError::KeyLength)?;
    let (id_part, secret_part) = array.split_at(KEY_ID_BYTES);
    let mut id = [0u8; KEY_ID_BYTES];
    id.copy_from_slice(id_part);
    let mut secret = [0u8; KEY_BYTES];
    secret.copy_from_slice(secret_part);
    Ok(SpoolKey {
        id,
        secret: SecretBox::new(Box::new(secret)),
    })
}


/// The key file read through the judged open: at most `KEY_READ_CAP` bytes, one hard link.
#[cfg(unix)]
pub fn read_key(path: &Path) -> Result<SpoolKey, SealError> {
    let handle = core_config::secret_file::open_secret(path).map_err(SealError::KeyFile)?;
    let (linked, bytes) = handle
        .metadata()
        .and_then(|metadata| {
            let mut bytes = Vec::new();
            handle.take(KEY_READ_CAP).read_to_end(&mut bytes).map(|_| (metadata.nlink(), bytes))
        })
        .map_err(SealError::Io)?;
    if linked == 1 {
        key_from_bytes(&bytes)
    } else {
        Err(SealError::KeyHardLinked)
    }
}


/// Whether a failed read says the key file is absent.
#[cfg(unix)]
pub fn is_absent(error: &SealError) -> bool {
    matches!(error, SealError::KeyFile(SecretFileError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound)
}


/// A missing leftover is fine, any other failure is an error.
#[cfg(unix)]
pub fn remove_if_present(path: &Path, remove: RemoveFn) -> Result<(), SealError> {
    match remove(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(SealError::Io(error)),
        _ => Ok(()),
    }
}


/// The read, with one recovery: a crash between the link and the removal of the temporary leaves two links, so the temporary is removed and the file read again.
#[cfg(unix)]
pub fn read_key_recovering(path: &Path, remove: RemoveFn) -> Result<SpoolKey, SealError> {
    match read_key(path) {
        Err(SealError::KeyHardLinked) => {
            remove_if_present(&suffixed(path, TEMPORARY_SUFFIX), remove)?;
            read_key(path)
        }
        read => read,
    }
}


/// Writes the bytes and syncs the file.
#[cfg(unix)]
pub fn write_synced(out: &mut File, bytes: &[u8]) -> io::Result<()> {
    out.write_all(bytes)?;
    out.sync_all()
}


/// Links the finished temporary to the key name (a lost race reads the winner), removes the temporary and syncs the directory; true when this call created the file.
#[cfg(unix)]
pub fn publish_key(directory: &File, temporary: &Path, path: &Path, remove: RemoveFn) -> Result<bool, SealError> {
    let linked = fs::hard_link(temporary, path);
    let removed = remove(temporary);
    let created = match linked {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(false),
        Err(error) => Err(SealError::Io(error)),
    }?;
    removed.map_err(SealError::Io)?;
    directory.sync_all().map_err(SealError::Io)?;
    Ok(created)
}


/// Creates the key file from fresh random bytes: a temporary at 0600 with `O_EXCL`, synced, linked to the final name.
#[cfg(unix)]
pub fn create_key(directory: &File, path: &Path, random: RandomFn, remove: RemoveFn) -> Result<bool, SealError> {
    let mut bytes = [0u8; KEY_FILE_BYTES];
    random(&mut bytes)?;
    let temporary = suffixed(path, TEMPORARY_SUFFIX);
    create_temporary(&temporary)
        .and_then(|mut out| write_synced(&mut out, &bytes))
        .map_err(SealError::Io)?;
    publish_key(directory, &temporary, path, remove)
}


/// The key file read when present, created when absent (never regenerated over an existing file, whatever its length).
#[cfg(unix)]
pub fn load_or_create_key_with(path: &Path, random: RandomFn, remove: RemoveFn) -> Result<KeyLoaded, SealError> {
    let (directory, _) = crate::spool_dirs::open_parent(path).map_err(SealError::Directory)?;
    match read_key_recovering(path, remove) {
        Ok(key) => Ok(KeyLoaded { key, created: false }),
        Err(error) if is_absent(&error) => {
            let created = create_key(&directory, path, random, remove)?;
            read_key_recovering(path, remove).map(|key| KeyLoaded { key, created })
        }
        Err(error) => Err(error),
    }
}


/// The key file read when present, created when absent.
#[cfg(unix)]
pub fn load_or_create_key(path: &Path, random: RandomFn) -> Result<KeyLoaded, SealError> {
    load_or_create_key_with(path, random, remove_path)
}


/// The production remover.
#[cfg(unix)]
pub fn remove_path(path: &Path) -> io::Result<()> {
    fs::remove_file(path)
}


/// The key file on Windows is read through the judged route and never created here: the installer or a sys-windows slice does it.
#[cfg(not(unix))]
pub fn load_or_create_key(path: &std::path::Path, _random: RandomFn) -> Result<KeyLoaded, SealError> {
    match sys_windows::native::read_judged_secret(path, KEY_READ_CAP) {
        Ok(bytes) => key_from_bytes(&bytes).map(|key| KeyLoaded { key, created: false }),
        Err(sys_windows::types::DirAclError::Open {
            kind: std::io::ErrorKind::NotFound,
            ..
        }) => Err(SealError::KeyAbsent),
        Err(error) => Err(SealError::Io(std::io::Error::other(error.to_string()))),
    }
}
