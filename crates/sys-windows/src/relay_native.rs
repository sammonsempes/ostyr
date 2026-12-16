#![cfg(windows)]
use crate::relay_table::{
    merge_rows, parse_table, read_table, ERROR_INSUFFICIENT_BUFFER, FAMILY_V4, FAMILY_V6, LAYOUT_V4, LAYOUT_V6, TABLE_CLASS_OWNER_PID_CONNECTIONS,
    WORD_BYTES,
};
use crate::types::{RelayRows, TableCap, TableError};
use std::ffi::c_void;
use windows::Win32::NetworkManagement::IpHelper::{GetExtendedTcpTable, TCP_TABLE_CLASS};


fn table_call(family: u32, words: &mut [u64]) -> Result<Option<usize>, TableError> {
    let mut size = u32::try_from(words.len().saturating_mul(WORD_BYTES)).unwrap_or(u32::MAX);
    let buffer = (!words.is_empty()).then(|| words.as_mut_ptr().cast::<c_void>());
    // SAFETY: a non-empty buffer is writable for `size` bytes and aligned for a table; an absent buffer only asks for the size; `size` is a valid out pointer.
    let code = unsafe { GetExtendedTcpTable(buffer, &mut size, false, family, TCP_TABLE_CLASS(TABLE_CLASS_OWNER_PID_CONNECTIONS), 0) };
    match code {
        0 => Ok(None),
        ERROR_INSUFFICIENT_BUFFER => Ok(Some(usize::try_from(size).unwrap_or(usize::MAX))),
        other => Err(TableError::Windows {
            operation: "GetExtendedTcpTable",
            code: other,
        }),
    }
}


fn family_rows(family: u32, layout: &crate::relay_table::RowLayout, cap: &TableCap, pids: &[u32], remote_port: u16) -> Result<RelayRows, TableError> {
    let bytes = read_table(cap, &mut |words| table_call(family, words))?;
    parse_table(layout, &bytes, pids, remote_port)
}


/// The rows of the system TCP tables (no listeners) owned by one of `pids` with `remote_port`, read under a byte cap: over it is `TooLarge`, never a cut list.
pub fn endpoint_relay_rows(pids: &[u32], remote_port: u16, cap: TableCap) -> Result<RelayRows, TableError> {
    let v4 = family_rows(FAMILY_V4, &LAYOUT_V4, &cap, pids, remote_port)?;
    let v6 = family_rows(FAMILY_V6, &LAYOUT_V6, &cap, pids, remote_port)?;
    Ok(merge_rows(v4, v6))
}
