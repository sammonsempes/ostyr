use crate::dirfs::open_read;
use crate::kea_model::{CursorRecord, CURSOR_MAX_BYTES, CURSOR_VERSION, DIGEST_HEX_BYTES, HEAD_LINES, HEAD_READ_BYTES};
use crate::types::DirHandle;
use dhcp_kea::follow::FollowState;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use tracing::warn;


const LINE_END: u8 = b'\n';


/// `v1 <dev> <ino> <offset> <since> <digest>`: ASCII digits, lower-case hex and single spaces.
pub fn format_cursor(record: &CursorRecord) -> String {
    format!(
        "{CURSOR_VERSION} {} {} {} {} {}",
        record.identity.0, record.identity.1, record.offset, record.since, record.digest
    )
}


fn digits(text: &str) -> Option<u64> {
    (!text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit()))
        .then(|| text.parse().ok())
        .flatten()
}


fn is_digest(text: &str) -> bool {
    text.len() == DIGEST_HEX_BYTES && text.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}


/// The cursor text read back; any other shape is `None`.
pub fn parse_cursor(text: &str) -> Option<CursorRecord> {
    let fields = text.split(' ').collect::<Vec<&str>>();
    let within = u64::try_from(text.len()).is_ok_and(|length| length <= CURSOR_MAX_BYTES);
    match fields.as_slice() {
        [version, device, inode, offset, since, digest] if within && *version == CURSOR_VERSION && is_digest(digest) => Some(CursorRecord {
            identity: (digits(device)?, digits(inode)?),
            offset: digits(offset)?,
            since: i64::try_from(digits(since)?).ok()?,
            digest: (*digest).to_owned(),
        }),
        _ => None,
    }
}


fn read_cursor_text(dir: &DirHandle, name: &str) -> io::Result<Option<String>> {
    match open_read(dir, name) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
        Ok(file) => {
            let mut bytes = Vec::new();
            file.take(CURSOR_MAX_BYTES + 1).read_to_end(&mut bytes)?;
            Ok(Some(String::from_utf8_lossy(&bytes).into_owned()))
        }
    }
}


/// The stored cursor: absent, unreadable and malformed are all `None`, the last two with one fixed `warn!`.
pub fn read_cursor_file(dir: &DirHandle, name: &str) -> Option<CursorRecord> {
    match read_cursor_text(dir, name) {
        Ok(None) => None,
        Ok(Some(text)) => {
            let record = parse_cursor(&text);
            if record.is_none() {
                warn!("the lease cursor file is malformed and ignored");
            }
            record
        }
        Err(error) => {
            warn!(kind = ?error.kind(), "the lease cursor file cannot be read and is ignored");
            None
        }
    }
}


/// SHA-256 of the header and the first data row of the open file (the header alone while there is no complete row).
pub fn head_digest(file: &File) -> io::Result<String> {
    let mut reader = file;
    reader.seek(SeekFrom::Start(0))?;
    let mut head = Vec::new();
    reader.take(HEAD_READ_BYTES).read_to_end(&mut head)?;
    let ends = head
        .iter()
        .enumerate()
        .filter(|(_, byte)| **byte == LINE_END)
        .map(|(position, _)| position + 1)
        .take(HEAD_LINES)
        .collect::<Vec<usize>>();
    let covered = head.get(..ends.last().copied().unwrap_or(0)).unwrap_or(&[]);
    Ok(format!("{:x}", Sha256::digest(covered)))
}


/// The cursor of the file the reader actually holds: its identity, offset and head digest, never the path's current file.
pub fn cursor_of(state: &FollowState, since: i64) -> Option<CursorRecord> {
    let identity = state.identity?;
    let file = state.open.as_ref()?;
    match head_digest(file) {
        Ok(digest) => Some(CursorRecord {
            identity,
            offset: state.offset,
            since,
            digest,
        }),
        Err(error) => {
            warn!(kind = ?error.kind(), "the head of the lease file cannot be read, no cursor is written");
            None
        }
    }
}


/// Two records name the same place; `since` is not part of it.
pub fn same_place(first: &CursorRecord, second: &CursorRecord) -> bool {
    first.identity == second.identity && first.offset == second.offset && first.digest == second.digest
}
