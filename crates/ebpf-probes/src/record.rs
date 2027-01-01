//! Records shared with the kernel programs; the byte layouts are listed in the crate rules file.

use crate::sample::{SAMPLE_RECORD_BYTES, SAMPLE_RECORD_KIND};
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};


pub const EXEC_HEADER_WORDS: usize = 14;


pub const EXEC_PATH_BYTES: usize = 256;


pub const EXEC_RECORD_BYTES: usize = EXEC_HEADER_WORDS * WORD_BYTES + EXEC_PATH_BYTES;


pub const LEGACY_EXEC_WORDS: usize = 10;


pub const FILENAME_CUT: u32 = 1;


pub const FILENAME_READ_ERROR: u32 = 2;


pub const FILENAME_UNAVAILABLE: u32 = 4;


pub const COMM_BYTES: usize = 16;


pub const WORD_BYTES: usize = 4;


pub const CGROUP_HEADER_WORDS: usize = 5;


pub const CGROUP_PATH_BYTES: usize = 256;


pub const CGROUP_RECORD_BYTES: usize = CGROUP_HEADER_WORDS * WORD_BYTES + CGROUP_PATH_BYTES;


pub const FILE_RECORD_KIND: u32 = 3;


pub const FILE_HEADER_WORDS: usize = 12;


pub const FILE_PATH_BYTES: usize = 256;


pub const FILE_RECORD_BYTES: usize = FILE_HEADER_WORDS * WORD_BYTES + FILE_PATH_BYTES;


pub const STATUS_TOO_LONG: u32 = 1;


pub const STATUS_PATH_ERROR: u32 = 2;


pub const STATUS_UNLINKED: u32 = 4;


pub const STATUS_DECOY: u32 = 8;


pub const RECORD_WORDS: usize = LEGACY_EXEC_WORDS;


pub const CONNECT_RECORD_KIND: u32 = 4;


pub const CONNECT_HEADER_WORDS: usize = 10;


pub const CONNECT_ADDRESS_BYTES: usize = 16;


pub const CONNECT_RECORD_BYTES: usize = CONNECT_HEADER_WORDS * WORD_BYTES + COMM_BYTES + CONNECT_ADDRESS_BYTES;


pub const AF_INET: u32 = 2;


pub const AF_INET6: u32 = 10;


pub const STATUS_ADDR_SHORT: u32 = 1;


pub const STATUS_ADDR_READ_ERROR: u32 = 4;


pub const CONNECT_ERRNO_MAX: u32 = 4095;


/// The socket address family of a connect record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConnectFamily {
    Inet,
    Inet6,
}


#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConnectRecord {
    pub pid: u32,
    pub uid: u32,
    pub family: ConnectFamily,
    pub destination: Option<SocketAddr>,
    pub addr_short: bool,
    pub addr_read_error: bool,
    pub errno: u32,
    pub monotonic_ns: u64,
    pub net_namespace: u32,
    pub socket_type: u32,
    pub comm: String,
}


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
    pub cgroup_id: u64,
}


/// One cgroup created in the default hierarchy by uid 0: its id, its level and the path from the hierarchy root as the kernel wrote it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CgroupRecord {
    pub id: u64,
    pub level: u32,
    pub path_status: FilenameStatus,
    pub path_length: u32,
    pub path: String,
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
    pub decoy: bool,
    pub monotonic_ns: u64,
    pub device: u32,
    pub inode: u64,
    pub mount_namespace: u32,
    pub path: String,
}


#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DecodeError {
    WrongSize { got: usize },
    CgroupWrongSize { got: usize },
    CgroupUnknownStatus { got: u32 },
    FileWrongSize { got: usize },
    FileWrongKind { got: u32 },
    FileUnknownStatus { got: u32 },
    ExecUnknownStatus { got: u32 },
    ConnectWrongSize { got: usize },
    ConnectWrongKind { got: u32 },
    ConnectUnknownFamily { got: u32 },
    ConnectBadPort { got: u32 },
    ConnectUnknownStatus { got: u32 },
    ConnectBadErrno { got: u32 },
    ConnectDirtyAddress,
    SampleWrongSize { got: usize },
    SampleWrongKind { got: u32 },
    SampleReservedSet { got: u32 },
    SampleUnknownStatus { got: u32 },
}


impl std::fmt::Display for DecodeError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DecodeError::WrongSize { got } => write!(formatter, "exec record has {got} bytes, expected {EXEC_RECORD_BYTES}"),
            DecodeError::CgroupWrongSize { got } => write!(formatter, "cgroup record has {got} bytes, expected {CGROUP_RECORD_BYTES}"),
            DecodeError::CgroupUnknownStatus { got } => write!(formatter, "cgroup record has unknown path status {got}"),
            DecodeError::FileWrongSize { got } => write!(formatter, "file record has {got} bytes, expected {FILE_RECORD_BYTES}"),
            DecodeError::FileWrongKind { got } => write!(formatter, "file record has kind {got}, expected {FILE_RECORD_KIND}"),
            DecodeError::FileUnknownStatus { got } => write!(formatter, "file record has unknown status bits {got}"),
            DecodeError::ExecUnknownStatus { got } => write!(formatter, "exec record has unknown filename status {got}"),
            DecodeError::ConnectWrongSize { got } => write!(formatter, "connect record has {got} bytes, expected {CONNECT_RECORD_BYTES}"),
            DecodeError::ConnectWrongKind { got } => write!(formatter, "connect record has kind {got}, expected {CONNECT_RECORD_KIND}"),
            DecodeError::ConnectUnknownFamily { got } => write!(formatter, "connect record has unknown family {got}"),
            DecodeError::ConnectBadPort { got } => write!(formatter, "connect record has port {got}, above 65535"),
            DecodeError::ConnectUnknownStatus { got } => write!(formatter, "connect record has unknown status bits {got}"),
            DecodeError::ConnectBadErrno { got } => write!(formatter, "connect record has errno {got}, above {CONNECT_ERRNO_MAX}"),
            DecodeError::ConnectDirtyAddress => write!(
                formatter,
                "connect record has a nonzero port or address byte where the kernel zeroes them"
            ),
            DecodeError::SampleWrongSize { got } => write!(formatter, "sample record has {got} bytes, expected {SAMPLE_RECORD_BYTES}"),
            DecodeError::SampleWrongKind { got } => write!(formatter, "sample record has kind {got}, expected {SAMPLE_RECORD_KIND}"),
            DecodeError::SampleReservedSet { got } => write!(formatter, "sample record has reserved word {got}, expected zero"),
            DecodeError::SampleUnknownStatus { got } => write!(formatter, "sample record has unknown status bits {got}"),
        }
    }
}


impl std::error::Error for DecodeError {}


/// Decodes one exec record: exactly 312 bytes, a filename status that is none or exactly one known bit; the comm and the filename are cut at the first NUL and escaped as `escape_comm` does; a filename the kernel's own length does not confirm becomes a read error and the event is kept.
pub fn decode_exec(bytes: &[u8]) -> Result<ExecRecord, DecodeError> {
    let wrong_size = DecodeError::WrongSize { got: bytes.len() };
    let mut rest = bytes;
    let mut words = [[0u8; WORD_BYTES]; EXEC_HEADER_WORDS];
    words.iter_mut().try_for_each(|word| rest.read_exact(word)).map_err(|_| wrong_size)?;
    (rest.len() == EXEC_PATH_BYTES).then_some(()).ok_or(wrong_size)?;
    let [pid, ppid, uid, gid, ns_low, ns_high, comm_0, comm_1, comm_2, comm_3, status, length, cgroup_low, cgroup_high] =
        words.map(u32::from_le_bytes);
    let monotonic_ns = u64::from(ns_low) | (u64::from(ns_high) << u32::BITS);
    let comm_bytes = [comm_0, comm_1, comm_2, comm_3].map(u32::to_le_bytes).concat();
    let (filename_status, filename) = judge_filename(status, length, rest).map_err(|got| DecodeError::ExecUnknownStatus { got })?;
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
        cgroup_id: u64::from(cgroup_low) | (u64::from(cgroup_high) << u32::BITS),
    })
}


/// Decodes one cgroup record: exactly 276 bytes, a path status that is none or exactly one known bit; the path is judged against the kernel's own length as an exec filename is, and escaped as `escape_comm` does, so a non-ASCII byte is never kept raw.
pub fn decode_cgroup(bytes: &[u8]) -> Result<CgroupRecord, DecodeError> {
    let wrong_size = DecodeError::CgroupWrongSize { got: bytes.len() };
    let mut rest = bytes;
    let mut words = [[0u8; WORD_BYTES]; CGROUP_HEADER_WORDS];
    words.iter_mut().try_for_each(|word| rest.read_exact(word)).map_err(|_| wrong_size)?;
    (rest.len() == CGROUP_PATH_BYTES).then_some(()).ok_or(wrong_size)?;
    let [id_low, id_high, level, status, length] = words.map(u32::from_le_bytes);
    let (path_status, path) = judge_filename(status, length, rest).map_err(|got| DecodeError::CgroupUnknownStatus { got })?;
    Ok(CgroupRecord {
        id: u64::from(id_low) | (u64::from(id_high) << u32::BITS),
        level,
        path_status,
        path_length: length,
        path,
    })
}


fn judge_filename(status: u32, length: u32, field: &[u8]) -> Result<(FilenameStatus, String), u32> {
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
        other => Err(other),
    }
}


const HEX_BASE: u8 = 16;


/// Cuts at the first NUL and escapes every byte outside printable ASCII (space counts as printable; a backslash is escaped too, so the output is unambiguous).
pub fn escape_comm(raw: &[u8]) -> String {
    let text = raw.iter().position(|byte| *byte == 0).and_then(|end| raw.get(..end)).unwrap_or(raw);
    text.iter().fold(String::with_capacity(text.len()), |mut escaped, byte| {
        push_escaped(&mut escaped, *byte);
        escaped
    })
}


fn push_escaped(escaped: &mut String, byte: u8) {
    if (byte.is_ascii_graphic() || byte == b' ') && byte != b'\\' {
        escaped.push(char::from(byte));
    } else {
        escaped.push_str("\\x");
        escaped.extend(
            [byte / HEX_BASE, byte % HEX_BASE]
                .into_iter()
                .filter_map(|digit| char::from_digit(u32::from(digit), u32::from(HEX_BASE))),
        );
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
    let known_status = STATUS_TOO_LONG | STATUS_PATH_ERROR | STATUS_UNLINKED | STATUS_DECOY;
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
        decoy: status & STATUS_DECOY != 0,
        monotonic_ns: u64::from(ns_low) | (u64::from(ns_high) << u32::BITS),
        device,
        inode: u64::from(ino_low) | (u64::from(ino_high) << u32::BITS),
        mount_namespace,
        path: escape_comm(rest),
    })
}


/// Decodes one connect record: exactly 72 bytes (read at most that, whatever the slice length); the destination is `None` exactly when the kernel flagged a short or unreadable sockaddr, and the zeroed fields are checked; the stored address is never normalised.
pub fn decode_connect(bytes: &[u8]) -> Result<ConnectRecord, DecodeError> {
    let wrong_size = DecodeError::ConnectWrongSize { got: bytes.len() };
    let mut rest = bytes;
    let mut words = [[0u8; WORD_BYTES]; CONNECT_HEADER_WORDS];
    let mut comm = [0u8; COMM_BYTES];
    let mut address = [0u8; CONNECT_ADDRESS_BYTES];
    words
        .iter_mut()
        .try_for_each(|word| rest.read_exact(word))
        .and_then(|()| rest.read_exact(&mut comm))
        .and_then(|()| rest.read_exact(&mut address))
        .map_err(|_| wrong_size)?;
    rest.is_empty().then_some(()).ok_or(wrong_size)?;
    let [kind, pid, uid, family_word, port_word, status_word, ns_low, ns_high, net_namespace, socket_type] = words.map(u32::from_le_bytes);
    (kind == CONNECT_RECORD_KIND)
        .then_some(())
        .ok_or(DecodeError::ConnectWrongKind { got: kind })?;
    let family = match family_word {
        AF_INET => Ok(ConnectFamily::Inet),
        AF_INET6 => Ok(ConnectFamily::Inet6),
        other => Err(DecodeError::ConnectUnknownFamily { got: other }),
    }?;
    let port = u16::try_from(port_word).map_err(|_| DecodeError::ConnectBadPort { got: port_word })?;
    let status = status_word & u32::from(u16::MAX);
    let errno = status_word >> u16::BITS;
    (status & !(STATUS_ADDR_SHORT | STATUS_ADDR_READ_ERROR) == 0)
        .then_some(())
        .ok_or(DecodeError::ConnectUnknownStatus { got: status })?;
    (errno <= CONNECT_ERRNO_MAX)
        .then_some(())
        .ok_or(DecodeError::ConnectBadErrno { got: errno })?;
    let has_address = status == 0;
    let [first, second, third, fourth, tail @ ..] = address;
    let dirty = match (has_address, family) {
        (false, _) => port != 0 || address.iter().any(|byte| *byte != 0),
        (true, ConnectFamily::Inet) => tail.iter().any(|byte| *byte != 0),
        (true, ConnectFamily::Inet6) => false,
    };
    (!dirty).then_some(()).ok_or(DecodeError::ConnectDirtyAddress)?;
    let destination = match (has_address, family) {
        (false, _) => None,
        (true, ConnectFamily::Inet) => Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(first, second, third, fourth)), port)),
        (true, ConnectFamily::Inet6) => Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(address)), port)),
    };
    Ok(ConnectRecord {
        pid,
        uid,
        family,
        destination,
        addr_short: status & STATUS_ADDR_SHORT != 0,
        addr_read_error: status & STATUS_ADDR_READ_ERROR != 0,
        errno,
        monotonic_ns: u64::from(ns_low) | (u64::from(ns_high) << u32::BITS),
        net_namespace,
        socket_type,
        comm: escape_comm(&comm),
    })
}


/// The destination IP with an IPv4-mapped IPv6 address read as the IPv4 address it reaches; the stored field is never changed.
pub fn connect_destination_ip(record: &ConnectRecord) -> Option<IpAddr> {
    record.destination.map(|destination| destination.ip().to_canonical())
}


/// The kernel time of a connect record, for the limiter.
pub fn connect_time(record: &ConnectRecord) -> u64 {
    record.monotonic_ns
}


/// The kernel time of an exec record, for the limiter.
pub fn exec_time(record: &ExecRecord) -> u64 {
    record.monotonic_ns
}


/// The real uid of an exec record in the initial user namespace, for the shares of the limiter.
pub fn exec_uid(record: &ExecRecord) -> u32 {
    record.uid
}


/// The kernel time of a file record, for the limiter.
pub fn file_time(record: &FileRecord) -> u64 {
    record.monotonic_ns
}


/// A cgroup record carries no clock; the limiter is never exhausted (`CGROUP_DECODER` budget `u32::MAX`), so the time only has to be constant.
pub fn cgroup_time(_record: &CgroupRecord) -> u64 {
    0
}
