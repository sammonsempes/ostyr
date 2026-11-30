//! Records shared with the kernel programs; the byte layouts are listed in the crate rules file.

use std::io::Read;


pub const EXEC_HEADER_WORDS: usize = 12;


pub const EXEC_PATH_BYTES: usize = 256;


pub const EXEC_RECORD_BYTES: usize = EXEC_HEADER_WORDS * WORD_BYTES + EXEC_PATH_BYTES;


pub const LEGACY_EXEC_WORDS: usize = 10;


pub const FILENAME_CUT: u32 = 1;


pub const FILENAME_READ_ERROR: u32 = 2;


pub const FILENAME_UNAVAILABLE: u32 = 4;


pub const COMM_BYTES: usize = 16;


pub const WORD_BYTES: usize = 4;


pub const FILE_RECORD_KIND: u32 = 3;


pub const FILE_HEADER_WORDS: usize = 12;


pub const FILE_PATH_BYTES: usize = 256;


pub const FILE_RECORD_BYTES: usize = FILE_HEADER_WORDS * WORD_BYTES + FILE_PATH_BYTES;


pub const STATUS_TOO_LONG: u32 = 1;


pub const STATUS_PATH_ERROR: u32 = 2;


pub const STATUS_UNLINKED: u32 = 4;


pub const RECORD_WORDS: usize = LEGACY_EXEC_WORDS;


/// What the kernel could say about the executed file name.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FilenameStatus {
    Complete,
    Cut,
    ReadError,
    Unavailable,
}


#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExecRecord {
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub gid: u32,
    pub monotonic_ns: u64,
    pub comm: String,
    pub filename_status: FilenameStatus,
    pub filename_length: u32,
    pub filename: String,
}


#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileRecord {
    pub pid: u32,
    pub uid: u32,
    pub flags: u32,
    pub mode: u32,
    pub too_long: bool,
    pub path_error: bool,
    pub unlinked: bool,
    pub monotonic_ns: u64,
    pub device: u32,
    pub inode: u64,
    pub mount_namespace: u32,
    pub path: String,
}


#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DecodeError {
    WrongSize { got: usize },
    FileWrongSize { got: usize },
    FileWrongKind { got: u32 },
    FileUnknownStatus { got: u32 },
    ExecUnknownStatus { got: u32 },
}


impl std::fmt::Display for DecodeError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DecodeError::WrongSize { got } => write!(formatter, "exec record has {got} bytes, expected {EXEC_RECORD_BYTES}"),
            DecodeError::FileWrongSize { got } => write!(formatter, "file record has {got} bytes, expected {FILE_RECORD_BYTES}"),
            DecodeError::FileWrongKind { got } => write!(formatter, "file record has kind {got}, expected {FILE_RECORD_KIND}"),
            DecodeError::FileUnknownStatus { got } => write!(formatter, "file record has unknown status bits {got}"),
            DecodeError::ExecUnknownStatus { got } => write!(formatter, "exec record has unknown filename status {got}"),
        }
    }
}


impl std::error::Error for DecodeError {}


/// Decodes one exec record: exactly 304 bytes, a filename status that is none or exactly one known bit; the comm and the filename are cut at the first NUL and escaped as `escape_comm` does; a filename the kernel's own length does not confirm becomes a read error and the event is kept.
pub fn decode_exec(bytes: &[u8]) -> Result<ExecRecord, DecodeError> {
    let wrong_size = DecodeError::WrongSize { got: bytes.len() };
    let mut rest = bytes;
    let mut words = [[0u8; WORD_BYTES]; EXEC_HEADER_WORDS];
    words.iter_mut().try_for_each(|word| rest.read_exact(word)).map_err(|_| wrong_size)?;
    (rest.len() == EXEC_PATH_BYTES).then_some(()).ok_or(wrong_size)?;
    let [pid, ppid, uid, gid, ns_low, ns_high, comm_0, comm_1, comm_2, comm_3, status, length] = words.map(u32::from_le_bytes);
    let monotonic_ns = u64::from(ns_low) | (u64::from(ns_high) << u32::BITS);
    let comm_bytes = [comm_0, comm_1, comm_2, comm_3].map(u32::to_le_bytes).concat();
    let (filename_status, filename) = judge_filename(status, length, rest)?;
    Ok(ExecRecord {
        pid,
        ppid,
        uid,
        gid,
        monotonic_ns,
        comm: escape_comm(&comm_bytes),
        filename_status,
        filename_length: length,
        filename,
    })
}


fn judge_filename(status: u32, length: u32, field: &[u8]) -> Result<(FilenameStatus, String), DecodeError> {
    let text_bytes = field.iter().take_while(|byte| **byte != 0).count();
    let expected = usize::try_from(length).ok().and_then(|total| total.checked_sub(1));
    let confirmed = expected == Some(text_bytes);
    let kept = escape_comm(field);
    match status {
        0 if confirmed => Ok((FilenameStatus::Complete, kept)),
        FILENAME_CUT if text_bytes == EXEC_PATH_BYTES - 1 && usize::try_from(length).is_ok_and(|total| total > EXEC_PATH_BYTES) => {
            Ok((FilenameStatus::Cut, kept))
        }
        0 | FILENAME_CUT | FILENAME_READ_ERROR => Ok((FilenameStatus::ReadError, String::new())),
        FILENAME_UNAVAILABLE => Ok((FilenameStatus::Unavailable, String::new())),
        other => Err(DecodeError::ExecUnknownStatus { got: other }),
    }
}


/// Cuts at the first NUL and escapes every byte outside printable ASCII (space counts as printable; a backslash is escaped too, so the output is unambiguous).
pub fn escape_comm(raw: &[u8]) -> String {
    raw.iter().take_while(|byte| **byte != 0).map(|byte| escape_byte(*byte)).collect()
}


fn escape_byte(byte: u8) -> String {
    if (byte.is_ascii_graphic() || byte == b' ') && byte != b'\\' {
        char::from(byte).to_string()
    } else {
        format!("\\x{byte:02x}")
    }
}


/// Decodes one file-open record: any other length, kind or status bit is refused by name; the path is cut at its first NUL and escaped as `escape_comm` does; the kernel zeroes the path field when it flags `too_long` or `path_error`.
pub fn decode_file(bytes: &[u8]) -> Result<FileRecord, DecodeError> {
    let wrong_size = DecodeError::FileWrongSize { got: bytes.len() };
    let mut rest = bytes;
    let mut words = [[0u8; WORD_BYTES]; FILE_HEADER_WORDS];
    words.iter_mut().try_for_each(|word| rest.read_exact(word)).map_err(|_| wrong_size)?;
    let [kind, pid, uid, flags, mode, status, ns_low, ns_high, device, ino_low, ino_high, mount_namespace] = words.map(u32::from_le_bytes);
    (rest.len() == FILE_PATH_BYTES).then_some(()).ok_or(wrong_size)?;
    let known_status = STATUS_TOO_LONG | STATUS_PATH_ERROR | STATUS_UNLINKED;
    (kind == FILE_RECORD_KIND).then_some(()).ok_or(DecodeError::FileWrongKind { got: kind })?;
    (status & !known_status == 0)
        .then_some(())
        .ok_or(DecodeError::FileUnknownStatus { got: status })?;
    Ok(FileRecord {
        pid,
        uid,
        flags,
        mode,
        too_long: status & STATUS_TOO_LONG != 0,
        path_error: status & STATUS_PATH_ERROR != 0,
        unlinked: status & STATUS_UNLINKED != 0,
        monotonic_ns: u64::from(ns_low) | (u64::from(ns_high) << u32::BITS),
        device,
        inode: u64::from(ino_low) | (u64::from(ino_high) << u32::BITS),
        mount_namespace,
        path: escape_comm(rest),
    })
}


/// The kernel time of an exec record, for the limiter.
pub fn exec_time(record: &ExecRecord) -> u64 {
    record.monotonic_ns
}


/// The kernel time of a file record, for the limiter.
pub fn file_time(record: &FileRecord) -> u64 {
    record.monotonic_ns
}
