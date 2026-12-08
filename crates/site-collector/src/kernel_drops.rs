//! Datagrams the kernel dropped for the listener's own socket: the `drops` column of `/proc/net/udp` and `/proc/net/udp6`, matched by inode.


use crate::error::DropsUnavailable;
use crate::listen_model::{Bound, SharedSocket};
use crate::serve::error_chain;
use crate::serve_model::{
    KernelMark, SocketDrops, DROPS_COLUMN, HEX_RADIX, INODE_COLUMN, MAX_TABLE_BYTES, MAX_TABLE_READS, QUEUE_COLUMN, UDP6_TABLE, UDP_TABLE,
};
use crate::types::{DropsFn, InodeFn, ParseFn, PendingFn, TableReadFn};
use std::fs::File;
use std::io::{self, Read};
use std::net::UdpSocket;
use std::path::Path;
use std::sync::atomic::Ordering;
use tracing::{info, warn};


pub fn socket_inode(socket: &UdpSocket) -> io::Result<u64> {
    rustix::fs::fstat(socket).map(|stat| stat.st_ino).map_err(io::Error::from)
}


/// The word at `column` of the table row holding `inode`.
pub fn row_field(text: &str, inode: u64, column: usize) -> Option<&str> {
    text.lines()
        .skip(1)
        .map(|line| line.split_whitespace().collect::<Vec<_>>())
        .find(|fields| fields.get(INODE_COLUMN).and_then(|word| word.parse::<u64>().ok()) == Some(inode))
        .and_then(|fields| fields.get(column).copied())
}


/// The drops count of the row holding `inode`; a row whose count is not a number is a named error, never a zero.
pub fn parse_drops(text: &str, inode: u64) -> Result<Option<u64>, DropsUnavailable> {
    row_field(text, inode, DROPS_COLUMN)
        .map(|word| word.parse::<u64>().map_err(DropsUnavailable::Malformed))
        .transpose()
}


/// The bytes queued for reading (`rx_queue`, hex after the colon of `tx_queue:rx_queue`) in the row holding `inode`.
pub fn parse_rx_queue(text: &str, inode: u64) -> Result<Option<u64>, DropsUnavailable> {
    row_field(text, inode, QUEUE_COLUMN)
        .map(|word| {
            let queued = word.split_once(':').map_or(word, |(_sent, received)| received);
            u64::from_str_radix(queued, HEX_RADIX).map_err(DropsUnavailable::Malformed)
        })
        .transpose()
}


pub fn read_table_text(path: &Path) -> io::Result<String> {
    let mut text = String::new();
    File::open(path).and_then(|file| file.take(MAX_TABLE_BYTES).read_to_string(&mut text))?;
    Ok(text)
}


pub fn read_table_with(path: &Path, inode: u64, parse: ParseFn, read_text: TableReadFn) -> Result<Option<u64>, DropsUnavailable> {
    let text = read_text(path).map_err(DropsUnavailable::Table)?;
    parse(&text, inode)
}


pub fn read_table(path: &Path, inode: u64) -> Result<Option<u64>, DropsUnavailable> {
    read_table_with(path, inode, parse_drops, read_table_text)
}


/// One round over every table: a row found, else the first read error, else `None` when every table was read and none lists the inode.
pub fn settle_round(inode: u64, tables: &[&Path], parse: ParseFn, read_text: TableReadFn) -> Option<Result<u64, DropsUnavailable>> {
    let reads = tables
        .iter()
        .map(|table| read_table_with(table, inode, parse, read_text))
        .collect::<Vec<_>>();
    let found = reads.iter().find_map(|read| read.as_ref().ok().copied().flatten());
    found.map(Ok).or_else(|| reads.into_iter().find_map(Result::err).map(Err))
}


/// The socket's value, tables read again for at most `MAX_TABLE_READS` rounds while none lists it and none failed; a read error ends it at once.
pub fn value_in_tables(inode: u64, tables: &[&Path], parse: ParseFn, read_text: TableReadFn) -> Result<u64, DropsUnavailable> {
    (0..MAX_TABLE_READS)
        .find_map(|_round| settle_round(inode, tables, parse, read_text))
        .unwrap_or(Err(DropsUnavailable::NotListed { reads: MAX_TABLE_READS }))
}


pub fn drops_in_tables(inode: u64, tables: &[&Path]) -> Result<SocketDrops, DropsUnavailable> {
    value_in_tables(inode, tables, parse_drops, read_table_text).map(|drops| SocketDrops { inode, drops })
}


pub fn read_socket_drops(socket: &UdpSocket, inode_of: InodeFn, tables: &[&Path]) -> Result<SocketDrops, DropsUnavailable> {
    let inode = inode_of(socket).map_err(DropsUnavailable::Inode)?;
    drops_in_tables(inode, tables)
}


/// Bytes still queued on the socket for reading, from the same table row as its drops.
pub fn read_socket_pending(socket: &UdpSocket, inode_of: InodeFn, tables: &[&Path]) -> Result<u64, DropsUnavailable> {
    let inode = inode_of(socket).map_err(DropsUnavailable::Inode)?;
    value_in_tables(inode, tables, parse_rx_queue, read_table_text)
}


pub fn socket_pending(socket: &UdpSocket) -> Result<u64, DropsUnavailable> {
    read_socket_pending(socket, socket_inode, &[Path::new(UDP_TABLE), Path::new(UDP6_TABLE)])
}


pub fn socket_drops(socket: &UdpSocket) -> Result<SocketDrops, DropsUnavailable> {
    read_socket_drops(socket, socket_inode, &[Path::new(UDP_TABLE), Path::new(UDP6_TABLE)])
}


/// The mark the first pass compares with: a socket this process bound starts at 0, so drops since the bind are named by the first pass.
pub fn start_mark(listen: &str, socket: &UdpSocket, read: DropsFn) -> KernelMark {
    match read(socket) {
        Ok(counted) => KernelMark::Counted(SocketDrops {
            inode: counted.inode,
            drops: 0,
        }),
        Err(failure) => {
            let reason = error_chain(&failure);
            warn!(listen, reason, "per-socket kernel drop reporting is unavailable");
            KernelMark::Unavailable
        }
    }
}


/// Datagrams of this socket lost since the last time any pass or swap named them: `named` is shared by both, so a read is never counted twice.
pub fn kernel_lost(previous: KernelMark, bound: &Bound, current: &Result<SocketDrops, DropsUnavailable>) -> u64 {
    match (previous, current) {
        (KernelMark::Counted(_), Ok(now)) => now.drops.saturating_sub(bound.named.fetch_max(now.drops, Ordering::SeqCst)),
        (KernelMark::Unavailable, Ok(now)) => now.drops.saturating_sub(bound.named.fetch_max(now.drops, Ordering::SeqCst)),
        _ => 0,
    }
}


/// A rise of the listener socket's own drop counter since the last pass is datagrams the kernel lost before this process saw them; returns the new mark and the loss named.
pub fn log_kernel_drops(bound: &Bound, previous: KernelMark, current: &Result<SocketDrops, DropsUnavailable>) -> (KernelMark, u64) {
    let lost = kernel_lost(previous, bound, current);
    let listen = bound.listen.as_str();
    let mark = match (previous, current) {
        (KernelMark::Counted(_), Ok(now)) => {
            if lost > 0 {
                warn!(listen, lost, "the kernel dropped datagrams of this listener");
            }
            KernelMark::Counted(*now)
        }
        (KernelMark::Unavailable, Ok(now)) => {
            if lost > 0 {
                warn!(listen, lost, "the kernel dropped datagrams of this listener");
            }
            info!(listen, "per-socket kernel drop reporting is available again");
            KernelMark::Counted(*now)
        }
        (KernelMark::Unavailable, Err(_)) => KernelMark::Unavailable,
        (KernelMark::Counted(_), Err(failure)) => {
            let reason = error_chain(failure);
            warn!(listen, reason, "per-socket kernel drop reporting stopped: kernel loss is not named");
            KernelMark::Unavailable
        }
    };
    (mark, lost)
}


/// The swap: the outgoing socket's final drops are read before it is released and named under its own address; what is still queued on it is logged as `pending_bytes`.
pub fn name_swapped_socket(shared: &SharedSocket, outgoing: &Bound, hooks: (DropsFn, PendingFn)) {
    let (read, pending_of) = hooks;
    let listen = outgoing.listen.as_str();
    match read(&outgoing.socket) {
        Ok(now) => {
            let lost = now.drops.saturating_sub(outgoing.named.fetch_max(now.drops, Ordering::SeqCst));
            shared.swap_lost.fetch_add(lost, Ordering::SeqCst);
            if lost > 0 {
                warn!(listen, lost, "the kernel dropped datagrams of this listener");
            }
        }
        Err(failure) => {
            let reason = error_chain(&failure);
            warn!(listen, reason, "the replaced socket drop count is unreadable");
        }
    }
    let pending = pending_of(&outgoing.socket).map_or_else(|failure| format!("unknown ({})", error_chain(&failure)), |bytes| bytes.to_string());
    if pending != "0" {
        warn!(listen, pending_bytes = %pending, "datagrams were still queued on the replaced socket and are lost");
    }
}
