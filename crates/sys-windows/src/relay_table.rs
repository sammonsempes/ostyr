use crate::sysmon_layout::words_to_bytes;
use crate::types::{RelayRow, RelayRows, TableCall, TableCap, TableError};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};


/// The default byte cap on one table answer (16 MiB).
pub const DEFAULT_TABLE_CAP_BYTES: usize = 16_777_216;


/// The size-then-read rounds before the table is called `Changing`.
pub const MAX_TABLE_ATTEMPTS: usize = 4;


/// The room added to a size answer for rows that appear between the two calls (never past the cap).
pub const SLACK_BYTES: usize = 4_096;


/// The largest buffer the API takes: a whole number of words below `u32::MAX`.
pub const API_LIMIT_BYTES: usize = 4_294_967_288;


pub const WORD_BYTES: usize = 8;


pub const ESTABLISHED: u32 = 5;


pub const CLOSE_WAIT: u32 = 8;


pub const TABLE_CLASS_OWNER_PID_CONNECTIONS: i32 = 4;


pub const FAMILY_V4: u32 = 2;


pub const FAMILY_V6: u32 = 23;


pub const ERROR_INSUFFICIENT_BUFFER: u32 = 122;


const HEADER_BYTES: usize = 4;


const PORT_BYTES: usize = 4;


const V4_OCTETS: usize = 4;


const V6_OCTETS: usize = 16;


/// One row layout of `MIB_TCPROW_OWNER_PID` or `MIB_TCP6ROW_OWNER_PID`: the row size and the offset of each field.
#[derive(Clone, Copy, Debug)]
pub struct RowLayout {
    pub row_bytes: usize,
    pub state: usize,
    pub pid: usize,
    pub local_address: usize,
    pub local_port: usize,
    pub remote_address: usize,
    pub remote_port: usize,
    pub v6: bool,
}


pub const LAYOUT_V4: RowLayout = RowLayout {
    row_bytes: 24,
    state: 0,
    local_address: 4,
    local_port: 8,
    remote_address: 12,
    remote_port: 16,
    pid: 20,
    v6: false,
};


pub const LAYOUT_V6: RowLayout = RowLayout {
    row_bytes: 56,
    local_address: 0,
    local_port: 20,
    remote_address: 24,
    remote_port: 44,
    state: 48,
    pid: 52,
    v6: true,
};


/// The number of words to allocate for a table of `needed` bytes: the size rounded up plus slack, never past the cap; over the cap is `TooLarge`.
pub fn buffer_words(needed: usize, cap: &TableCap) -> Result<usize, TableError> {
    let limit = cap.max_bytes.min(API_LIMIT_BYTES) / WORD_BYTES;
    let required = needed.div_ceil(WORD_BYTES);
    if required > limit {
        Err(TableError::TooLarge {
            bytes: needed,
            max: cap.max_bytes,
        })
    } else {
        Ok(required.saturating_add(SLACK_BYTES / WORD_BYTES).min(limit))
    }
}


/// Reads a table through `call`, which fills the word buffer it is given: `Ok(None)` is a full read, `Ok(Some(bytes))` a buffer too small for that many bytes.
pub fn read_table(cap: &TableCap, call: TableCall) -> Result<Vec<u8>, TableError> {
    let mut words: Vec<u64> = Vec::new();
    let mut done = false;
    let mut attempts = 0;
    while !done && attempts < MAX_TABLE_ATTEMPTS {
        attempts += 1;
        match call(&mut words)? {
            None => done = true,
            Some(needed) => words = vec![0; buffer_words(needed, cap)?],
        }
    }
    done.then(|| words_to_bytes(&words)).ok_or(TableError::Changing)
}


fn array_at<const LENGTH: usize>(row: &[u8], offset: usize) -> Result<[u8; LENGTH], TableError> {
    row.get(offset..)
        .and_then(|rest| rest.first_chunk::<LENGTH>())
        .copied()
        .ok_or(TableError::Malformed { what: "row field" })
}


fn number_at(row: &[u8], offset: usize) -> Result<u32, TableError> {
    array_at::<HEADER_BYTES>(row, offset).map(u32::from_le_bytes)
}


fn port_at(row: &[u8], offset: usize) -> Result<u16, TableError> {
    array_at::<PORT_BYTES>(row, offset).map(|[high, low, _, _]| u16::from_be_bytes([high, low]))
}


fn address_at(layout: &RowLayout, row: &[u8], offset: usize) -> Result<IpAddr, TableError> {
    if layout.v6 {
        array_at::<V6_OCTETS>(row, offset).map(|octets| IpAddr::V6(Ipv6Addr::from(octets)))
    } else {
        array_at::<V4_OCTETS>(row, offset).map(|octets| IpAddr::V4(Ipv4Addr::from(octets)))
    }
}


fn socket_at(layout: &RowLayout, row: &[u8], address: usize, port: usize) -> Result<SocketAddr, TableError> {
    Ok(SocketAddr::new(address_at(layout, row, address)?, port_at(row, port)?))
}


/// One row of the layout; a field outside the row is `Malformed`.
pub fn parse_row(layout: &RowLayout, row: &[u8]) -> Result<RelayRow, TableError> {
    Ok(RelayRow {
        pid: number_at(row, layout.pid)?,
        state: number_at(row, layout.state)?,
        local: socket_at(layout, row, layout.local_address, layout.local_port)?,
        remote: socket_at(layout, row, layout.remote_address, layout.remote_port)?,
    })
}


fn wanted(row: &RelayRow, pids: &[u32], remote_port: u16) -> bool {
    row.remote.port() == remote_port && pids.contains(&row.pid)
}


/// The rows of one table (`dwNumEntries` then the rows) owned by one of `pids` with `remote_port`; the entry count must fit the bytes.
pub fn parse_table(layout: &RowLayout, bytes: &[u8], pids: &[u32], remote_port: u16) -> Result<RelayRows, TableError> {
    let count = array_at::<HEADER_BYTES>(bytes, 0).map(u32::from_le_bytes)?;
    let end = usize::try_from(count)
        .unwrap_or(usize::MAX)
        .saturating_mul(layout.row_bytes)
        .saturating_add(HEADER_BYTES);
    let body = bytes.get(HEADER_BYTES..end).ok_or(TableError::Malformed {
        what: "entry count over the bytes",
    })?;
    body.chunks_exact(layout.row_bytes)
        .map(|row| parse_row(layout, row))
        .filter(|parsed| parsed.as_ref().map_or(true, |row| wanted(row, pids, remote_port)))
        .collect::<Result<Vec<_>, _>>()
        .map(|rows| RelayRows {
            rows,
            scanned: body.len() / layout.row_bytes,
        })
}


/// The rows of the IPv4 table and the IPv6 table together.
pub fn merge_rows(first: RelayRows, second: RelayRows) -> RelayRows {
    RelayRows {
        rows: first.rows.into_iter().chain(second.rows).collect(),
        scanned: first.scanned.saturating_add(second.scanned),
    }
}
