use crate::error::{CliError, TokenError};
use crate::gate_model::MAX_SESSION_SECONDS;
use crate::model::{
    IssueRequest, Line, RelayClaims, Role, SessionSpan, Verifier, GROUP_OTHER_MASK, MAX_SEED_FILE_BYTES, MAX_TOKEN_BYTES, PUBLIC_FILE_MODE,
    SEED_FILE_MODE, SESSION_ID_LENGTH,
};
use crate::pair::issue_pair;
use crate::sign::{memory_signer, new_identifiers};
use crate::token::{issue_token, verify_token};
use crate::types::FillFn;
use core_config::secret_file::{open_secret, SecretFileError};
use core_pg::password::read_secret;
use data_encoding::HEXLOWER;
use ed25519_dalek::{SigningKey, SECRET_KEY_LENGTH};
use std::fs::{File, Metadata};
use std::io::{self, BufRead, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use zeroize::Zeroizing;


pub const ISSUE_USAGE: &str = "issue <seed-file> <claims-json>";


pub const PAIR_USAGE: &str = "pair <seed-file> <key-id> <tenant> <viewer-subject> <device-peer-id> <session-seconds>";


/// A token, a carriage return and a line feed, plus one byte to tell an oversize line from a full one.
pub const LINE_LIMIT: usize = MAX_TOKEN_BYTES + 3;


/// Creates a new file that did not exist, with the given mode from the first byte; an existing path is refused and never followed.
#[cfg(unix)]
pub fn create_new_file(path: &Path, mode: u32) -> Result<File, CliError> {
    Ok(std::fs::OpenOptions::new().write(true).create_new(true).mode(mode).open(path)?)
}


#[cfg(not(unix))]
pub fn create_new_file(_path: &Path, _mode: u32) -> Result<File, CliError> {
    Err(CliError::Unsupported)
}


/// One hex text and a newline, written in a single `write_all` of a wiped buffer so the file never holds the hex without its newline.
pub fn write_hex_line<Output: Write>(out: &mut Output, hex: &[u8]) -> Result<(), CliError> {
    let mut line = Zeroizing::new(Vec::with_capacity(hex.len() + 1));
    line.extend_from_slice(hex);
    line.push(b'\n');
    out.write_all(&line)?;
    Ok(())
}


/// The public hex line; a failure is reported by kind, and the file is left behind.
pub fn write_public_hex<Output: Write>(out: &mut Output, hex: &[u8]) -> Result<(), CliError> {
    write_hex_line(out, hex).map_err(|cause| CliError::PublicWriteFailed(Box::new(cause)))
}


/// Judges the seed handle just created: mode and owner, the checks `issue` applies on its own handle.
pub fn check_seed_handle(file: &File) -> Result<(), CliError> {
    let metadata = file.metadata().map_err(CliError::Inspect)?;
    let (mode, owner, process_user) = mode_and_owners(&metadata)?;
    check_owner_and_mode(mode, owner, process_user)
}


/// The seed file is created and checked on its handle before any byte is written; a refusal leaves the empty file and removes nothing.
pub fn write_seed_file_checked(seed_path: &Path, seed_hex: &[u8], check: fn(&File) -> Result<(), CliError>) -> Result<(), CliError> {
    let mut seed_file = create_new_file(seed_path, SEED_FILE_MODE)?;
    check(&seed_file)?;
    write_hex_line(&mut seed_file, seed_hex)
}


/// Creates the public file (mode 644) then the seed file (mode 600), never overwriting; prints `public <hex>` only.
pub fn write_keypair_files<Output: Write>(
    fill: FillFn,
    seed_path: &Path,
    public_path: &Path,
    out: &mut Output,
    check: fn(&File) -> Result<(), CliError>,
) -> Result<(), CliError> {
    let mut seed = Zeroizing::new([0; SECRET_KEY_LENGTH]);
    fill(&mut *seed)?;
    let public = SigningKey::from_bytes(&seed).verifying_key();
    let public_hex = HEXLOWER.encode(&public.to_bytes());
    let mut seed_hex = Zeroizing::new(vec![0; HEXLOWER.encode_len(SECRET_KEY_LENGTH)]);
    HEXLOWER.encode_mut(seed.as_slice(), &mut seed_hex);
    write_public_hex(&mut create_new_file(public_path, PUBLIC_FILE_MODE)?, public_hex.as_bytes())?;
    write_seed_file_checked(seed_path, &seed_hex, check).map_err(|cause| CliError::PublicKept(Box::new(cause)))?;
    writeln!(out, "public {public_hex}")?;
    Ok(())
}


pub fn signing_key_from(seed_hex: &str) -> Result<SigningKey, CliError> {
    let input = seed_hex.as_bytes();
    let mut decoded = Zeroizing::new(vec![0; HEXLOWER.decode_len(input.len())?]);
    HEXLOWER.decode_mut(input, &mut decoded).map_err(|partial| partial.error)?;
    let seed = Zeroizing::new(<[u8; SECRET_KEY_LENGTH]>::try_from(decoded.as_slice()).map_err(|_| CliError::Seed)?);
    Ok(SigningKey::from_bytes(&seed))
}


/// Mode bits and owner of the opened handle, with the effective user of the process.
#[cfg(unix)]
pub fn mode_and_owners(metadata: &Metadata) -> Result<(u32, u32, u32), CliError> {
    Ok((metadata.mode(), metadata.uid(), rustix::process::geteuid().as_raw()))
}


#[cfg(not(unix))]
pub fn mode_and_owners(_metadata: &Metadata) -> Result<(u32, u32, u32), CliError> {
    Err(CliError::Unsupported)
}


/// The seed file must grant nothing to group or other and belong to the process user.
pub fn check_owner_and_mode(mode: u32, owner: u32, process_user: u32) -> Result<(), CliError> {
    if mode & GROUP_OTHER_MASK != 0 {
        Err(CliError::SeedMode)
    } else if owner != process_user {
        Err(CliError::SeedOwner)
    } else {
        Ok(())
    }
}


/// The refusal without the path text: a hex seed passed where the path belongs must never be echoed by the error chain.
pub fn without_path(error: SecretFileError) -> SecretFileError {
    let file = String::new();
    match error {
        SecretFileError::Io { source, .. } => SecretFileError::Io { file, source },
        SecretFileError::NotRegular { .. } => SecretFileError::NotRegular { file },
        SecretFileError::Symlink { .. } => SecretFileError::Symlink { file },
        SecretFileError::Mode { .. } => SecretFileError::Mode { file },
        SecretFileError::Owner { .. } => SecretFileError::Owner { file },
    }
}


/// Mode and owner refusals keep their own variants; every other refusal is `SeedOpen`, with its cause but not its path.
pub fn seed_refusal(error: SecretFileError) -> CliError {
    match error {
        SecretFileError::Mode { .. } => CliError::SeedMode,
        SecretFileError::Owner { .. } => CliError::SeedOwner,
        SecretFileError::Io { .. } | SecretFileError::NotRegular { .. } | SecretFileError::Symlink { .. } => CliError::SeedOpen(without_path(error)),
    }
}


/// The seed file checks need Unix modes and owners: elsewhere the seed is refused before any read.
#[cfg(unix)]
pub fn require_unix() -> Result<(), CliError> {
    Ok(())
}


#[cfg(not(unix))]
pub fn require_unix() -> Result<(), CliError> {
    Err(CliError::Unsupported)
}


/// Opened through the shared secret-file checks (no symlink, regular file, owner, mode), bounded read, then the hex seed.
pub fn read_signing_key(path: &Path) -> Result<SigningKey, CliError> {
    require_unix()?;
    let mut handle = open_secret(path).map_err(seed_refusal)?;
    let bytes = read_secret(&mut handle, MAX_SEED_FILE_BYTES, "").map_err(|_| CliError::SeedFile)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| CliError::SeedText)?;
    signing_key_from(text.trim())
}


/// A session length in seconds: from 1 to `MAX_SESSION_SECONDS`.
pub fn check_session_seconds(seconds: u64) -> Result<u64, CliError> {
    if (1..=MAX_SESSION_SECONDS).contains(&seconds) {
        Ok(seconds)
    } else {
        Err(CliError::SessionRange)
    }
}


/// The command-line form of a session length: ASCII digits only (no sign), then the range check.
pub fn parse_session_seconds(text: &str) -> Result<u64, CliError> {
    if text.bytes().all(|byte| byte.is_ascii_digit()) {
        check_session_seconds(text.parse()?)
    } else {
        Err(CliError::SessionRange)
    }
}


/// Writes the token as one line; the session id and the nonce are random, the token starts now.
pub fn write_issued<Output: Write>(args: &[&str], now: u64, fill: FillFn, out: &mut Output) -> Result<(), CliError> {
    match args {
        [seed_file, claims_json] => {
            let request: IssueRequest = serde_json::from_str(claims_json)?;
            let (drawn_session, nonce) = new_identifiers(fill)?;
            let session_id = request.session_id.as_deref().map_or(Ok(drawn_session), decode_session)?;
            let claims = RelayClaims {
                key_id: request.key_id,
                role: request.role,
                conn_type: request.conn_type,
                tenant: request.tenant,
                session_id,
                device_peer_id: request.device_peer_id,
                viewer_subject: request.viewer_subject,
                not_before: now,
                expires_at: now.saturating_add(request.lifetime_seconds),
                nonce,
                session_until: now.saturating_add(check_session_seconds(request.session_seconds)?),
            };
            let token = issue_token(&memory_signer(read_signing_key(Path::new(seed_file))?), &claims)?;
            writeln!(out, "{token}")?;
            Ok(())
        }
        _ => Err(CliError::Usage(ISSUE_USAGE)),
    }
}


/// Writes `session <hex>`, `viewer <token>` and `device <token>` of one freshly issued pair, nothing when any part fails.
pub fn write_pair<Output: Write>(args: &[&str], now: u64, fill: FillFn, out: &mut Output) -> Result<(), CliError> {
    match args {
        [seed_file, key_id, tenant, subject, peer, session_seconds] => {
            let signer = memory_signer(read_signing_key(Path::new(seed_file))?);
            let seconds = parse_session_seconds(session_seconds)?;
            let pair = issue_pair(
                &signer,
                key_id,
                fill,
                SessionSpan {
                    now,
                    session_seconds: seconds,
                },
                tenant,
                subject,
                peer,
            )?;
            let (viewer, device) = (&pair.viewer_token, &pair.device_token);
            let text = format!("session {}\nviewer {viewer}\ndevice {device}\n", HEXLOWER.encode(&pair.session_id));
            out.write_all(text.as_bytes())?;
            Ok(())
        }
        _ => Err(CliError::Usage(PAIR_USAGE)),
    }
}


/// A session id given on the request (the platform issues a viewer and a device token of one session): 32 hexadecimal characters.
pub fn decode_session(hex: &str) -> Result<[u8; SESSION_ID_LENGTH], CliError> {
    let bytes = HEXLOWER.decode(hex.as_bytes())?;
    <[u8; SESSION_ID_LENGTH]>::try_from(bytes.as_slice()).map_err(|_| CliError::SessionLength)
}


/// Reads at most `LINE_LIMIT` bytes of one line and skips the rest of an oversize one without buffering it.
pub fn read_line<Input: BufRead>(input: &mut Input) -> io::Result<Option<Line>> {
    let mut buffer = Vec::new();
    let read = input.by_ref().take(LINE_LIMIT as u64).read_until(b'\n', &mut buffer)?;
    if read == 0 {
        Ok(None)
    } else if buffer.ends_with(b"\n") || read < LINE_LIMIT {
        Ok(Some(Line::Text(buffer)))
    } else {
        input.skip_until(b'\n')?;
        Ok(Some(Line::TooLong))
    }
}


pub fn line_verdict(verifier: &Verifier, line: &Line, expected_role: Role, expected_peer: &str, expected_tenant: &str, now: u64) -> String {
    match line {
        Line::TooLong => format!("refused {}", TokenError::TooLarge),
        Line::Text(bytes) => match std::str::from_utf8(bytes) {
            Ok(text) => match verify_token(verifier, text.trim(), expected_role, expected_peer, expected_tenant, now) {
                Ok(claims) => format!("accepted {}", HEXLOWER.encode(&claims.session_id)),
                Err(refusal) => format!("refused {refusal}"),
            },
            Err(_) => "refused token is not text".to_owned(),
        },
    }
}


/// One token per line in; `accepted <session>` or `refused <reason>` per line out, flushed so a peer can read it live.
pub fn verify_session<Input: BufRead, Output: Write>(
    verifier: &Verifier,
    mut input: Input,
    out: &mut Output,
    clock: fn() -> u64,
    expected_role: Role,
    expected_peer: &str,
    expected_tenant: &str,
) -> Result<(), CliError> {
    std::iter::from_fn(|| read_line(&mut input).transpose()).try_for_each(|line| {
        let verdict = line_verdict(verifier, &line?, expected_role, expected_peer, expected_tenant, clock());
        writeln!(out, "{verdict}")?;
        Ok(out.flush()?)
    })
}
